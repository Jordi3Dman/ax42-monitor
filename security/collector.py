#!/usr/bin/env python3
"""
AX42 security collector -> InfluxDB.

Reads the host's SSH log, fail2ban log + database, firewall (UFW) log,
sshd config and authorized_keys files, looks up the country of each source
IP and writes the result to the same InfluxDB bucket that Telegraf uses.
The "Beveiliging" Grafana dashboard reads it from there.

Standard library only, so it runs on the stock `python:3.12-slim` image
without a build step (Coolify only fetches the compose file, see README).

Everything is read-only on the host. The collector never changes firewall
rules, fail2ban or sshd.

Measurements written
--------------------
sec_ssh        one point per SSH event (count=1)
               tags   result (accepted|failed|invalid_user|probe), method,
                      user, ip, country, trusted (ja|nee)
               fields count, fingerprint, key_comment (accepted only)
sec_f2b        one point per fail2ban Ban/Unban
               tags   action (ban|unban), jail, ip, country, trusted
               fields count
sec_fw         one point per firewall block log line
               tags   ip, country, proto, port, trusted
               fields count
sec_banned     snapshot of the active fail2ban bans (every SNAPSHOT_EVERY)
               tags   jail, ip, country
               fields until (unix seconds, -1 = permanent), bancount
sec_keys       snapshot of authorized_keys entries
               tags   user, fingerprint
               fields type, comment, restricted (bool)
sec_sshd       snapshot of the effective sshd settings
               fields password_login (0/1), root_login, pubkey, kbd_interactive, port
sec_collector  heartbeat: one field per source, 1 = readable, 0 = missing
"""

from __future__ import annotations

import base64
import bisect
import calendar
import csv
import glob
import gzip
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Iterable, Iterator

# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


@dataclass
class Config:
    influx_url: str = env("INFLUX_URL", "http://influxdb:8086")
    influx_token: str = env("INFLUX_TOKEN")
    influx_org: str = env("INFLUX_ORG", "fournico")
    influx_bucket: str = env("INFLUX_BUCKET", "server_health")
    auth_log: str = env("AUTH_LOG", "/host/log/auth.log")
    fail2ban_log: str = env("FAIL2BAN_LOG", "/host/log/fail2ban.log")
    fail2ban_db: str = env("FAIL2BAN_DB", "/host/fail2ban/fail2ban.sqlite3")
    fw_logs: str = env("FW_LOGS", "/host/log/ufw.log,/host/log/kern.log")
    fw_pattern: str = env("FW_PATTERN", r"\[UFW BLOCK\]")
    sshd_dir: str = env("SSHD_DIR", "/host/ssh")
    passwd: str = env("PASSWD_FILE", "/host/passwd")
    root_ssh: str = env("ROOT_SSH_DIR", "/host/root-ssh")
    home_dir: str = env("HOME_DIR", "/host/home")
    trusted: str = env("TRUSTED_IPS", "")
    state_dir: str = env("STATE_DIR", "/state")
    geoip_url: str = env(
        "GEOIP_URL", "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz"
    )
    interval: int = int(env("INTERVAL", "60"))
    snapshot_every: int = int(env("SNAPSHOT_EVERY", "300"))
    max_backfill_bytes: int = int(env("MAX_BACKFILL_BYTES", str(50 * 1024 * 1024)))


def log(msg: str) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%S"), msg, flush=True)


# --------------------------------------------------------------------------
# Line protocol
# --------------------------------------------------------------------------

_TAG_ESC = str.maketrans({",": r"\,", " ": r"\ ", "=": r"\="})


@dataclass
class Point:
    measurement: str
    tags: dict
    fields: dict
    ts_ns: int

    def line(self) -> str:
        tags = "".join(
            f",{k}={str(v).translate(_TAG_ESC)}"
            for k, v in sorted(self.tags.items())
            if v is not None and str(v) != ""
        )
        parts = []
        for k, v in self.fields.items():
            if v is None:
                continue
            if isinstance(v, bool):
                parts.append(f"{k}={'true' if v else 'false'}")
            elif isinstance(v, int):
                parts.append(f"{k}={v}i")
            elif isinstance(v, float):
                parts.append(f"{k}={v}")
            else:
                s = str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
                parts.append(f'{k}="{s}"')
        return f"{self.measurement}{tags} {','.join(parts)} {self.ts_ns}"


# --------------------------------------------------------------------------
# GeoIP (DB-IP "IP to Country Lite", CC BY 4.0, monthly CSV)
# --------------------------------------------------------------------------


class GeoIP:
    def __init__(self) -> None:
        self.v4_start: list[int] = []
        self.v4_rows: list[tuple[int, str]] = []
        self.v6_start: list[int] = []
        self.v6_rows: list[tuple[int, str]] = []
        self.cache: dict[str, str] = {}

    @classmethod
    def from_rows(cls, rows: Iterable[tuple[str, str, str]]) -> "GeoIP":
        g = cls()
        v4, v6 = [], []
        for start, end, cc in rows:
            try:
                s, e = ipaddress.ip_address(start), ipaddress.ip_address(end)
            except ValueError:
                continue
            (v4 if s.version == 4 else v6).append((int(s), int(e), cc.upper()))
        v4.sort()
        v6.sort()
        g.v4_start = [r[0] for r in v4]
        g.v4_rows = [(r[1], r[2]) for r in v4]
        g.v6_start = [r[0] for r in v6]
        g.v6_rows = [(r[1], r[2]) for r in v6]
        return g

    @classmethod
    def from_csv_gz(cls, path: str) -> "GeoIP":
        with gzip.open(path, "rt", newline="") as fh:
            return cls.from_rows((r[0], r[1], r[2]) for r in csv.reader(fh) if len(r) >= 3)

    def __len__(self) -> int:
        return len(self.v4_start) + len(self.v6_start)

    def country(self, ip: str) -> str:
        if ip in self.cache:
            return self.cache[ip]
        cc = self._lookup(ip)
        if len(self.cache) > 200_000:
            self.cache.clear()
        self.cache[ip] = cc
        return cc

    def _lookup(self, ip: str) -> str:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return "??"
        if getattr(a, "ipv4_mapped", None):
            a = a.ipv4_mapped
        if a.is_private or a.is_loopback or a.is_link_local:
            return "LAN"
        starts, rows = (self.v4_start, self.v4_rows) if a.version == 4 else (self.v6_start, self.v6_rows)
        n = int(a)
        i = bisect.bisect_right(starts, n) - 1
        if i >= 0 and n <= rows[i][0]:
            cc = rows[i][1]
            return cc if cc and cc != "ZZ" else "??"
        return "??"


GEOIP_USER_AGENT = "ax42-monitor/1.0 (+security-collector)"


def load_geoip(cfg: Config) -> GeoIP:
    """Use the cached CSV in STATE_DIR, download a fresh one if > 35 days old."""
    path = os.path.join(cfg.state_dir, "dbip-country-lite.csv.gz")
    fresh = os.path.exists(path) and time.time() - os.path.getmtime(path) < 35 * 86400
    if not fresh:
        now = time.gmtime()
        months = [time.strftime("%Y-%m", now)]
        prev = (now.tm_year, now.tm_mon - 1) if now.tm_mon > 1 else (now.tm_year - 1, 12)
        months.append(f"{prev[0]:04d}-{prev[1]:02d}")
        for month in months:
            url = cfg.geoip_url.format(month=month)
            try:
                tmp = path + ".tmp"
                # db-ip.com answers 403 to Python's default "Python-urllib" User-Agent.
                req = urllib.request.Request(url, headers={"User-Agent": GEOIP_USER_AGENT})
                with urllib.request.urlopen(req, timeout=60) as r, open(tmp, "wb") as out:
                    out.write(r.read())
                os.replace(tmp, path)
                log(f"geoip: downloaded {url}")
                break
            except (urllib.error.URLError, OSError) as exc:
                log(f"geoip: download {url} failed: {exc}")
    if os.path.exists(path):
        try:
            g = GeoIP.from_csv_gz(path)
            log(f"geoip: {len(g)} ranges loaded")
            return g
        except (OSError, EOFError, csv.Error) as exc:
            log(f"geoip: cannot read {path}: {exc}")
    log("geoip: no database, every country will be '??'")
    return GeoIP()


# --------------------------------------------------------------------------
# Trusted networks
# --------------------------------------------------------------------------


class Trusted:
    def __init__(self, spec: str) -> None:
        self.nets = []
        for part in re.split(r"[,\s]+", spec.strip()):
            if part:
                try:
                    self.nets.append(ipaddress.ip_network(part, strict=False))
                except ValueError:
                    log(f"TRUSTED_IPS: ignoring '{part}'")

    def __call__(self, ip: str) -> str:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return "nee"
        return "ja" if any(a in n for n in self.nets if n.version == a.version) else "nee"


# --------------------------------------------------------------------------
# Timestamps
# --------------------------------------------------------------------------

_ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?\s")
_SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})\s")
_F2B_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(\d{3})\s")
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def _local_to_epoch(tm: tuple) -> float:
    # tm in host local time; the container gets the host's /etc/localtime.
    return time.mktime(tm + (0, 0, -1))


def parse_ts(line: str, now: float | None = None) -> float | None:
    """Epoch seconds from an RFC3339 (rsyslog default on Ubuntu 24.04+),
    classic syslog ('Dec 12 13:15:28') or fail2ban timestamp."""
    m = _ISO_RE.match(line)
    if m:
        base = time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
        frac = float(m.group(2)) if m.group(2) else 0.0
        tz = m.group(3)
        if tz is None:
            return _local_to_epoch(base[:6]) + frac
        epoch = calendar.timegm(base)
        if tz != "Z":
            sign = 1 if tz[0] == "+" else -1
            hh, mm = int(tz[1:3]), int(tz[-2:])
            epoch -= sign * (hh * 3600 + mm * 60)
        return epoch + frac
    m = _F2B_TS_RE.match(line)
    if m:
        base = time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
        return _local_to_epoch(base[:6]) + int(m.group(2)) / 1000
    m = _SYSLOG_RE.match(line)
    if m:
        now = now or time.time()
        year = time.localtime(now).tm_year
        mon = _MONTHS.get(m.group(1), 1)
        tm = (year, mon, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))
        ts = _local_to_epoch(tm)
        if ts > now + 86400:  # 'Dec 31' read on Jan 1
            ts = _local_to_epoch((year - 1,) + tm[1:])
        return ts
    return None


# --------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------

_SSHD = r"sshd(?:-session)?\[(?P<pid>\d+)\]: "
_IP = r"(?P<ip>[0-9a-fA-F:.]+)"

SSH_PATTERNS = [
    ("accepted", re.compile(
        _SSHD + r"Accepted (?P<method>\S+) for (?P<user>\S+) from " + _IP
        + r" port \d+(?: ssh2)?(?:: (?P<ktype>\S+) (?P<fp>\S+))?")),
    ("invalid_user", re.compile(_SSHD + r"Invalid user (?P<user>.*?) from " + _IP + r"(?: port \d+)?\s*$")),
    ("failed_invalid", re.compile(
        _SSHD + r"Failed (?P<method>\S+) for invalid user (?P<user>.*?) from " + _IP + r" port")),
    ("failed", re.compile(_SSHD + r"Failed (?P<method>\S+) for (?P<user>\S+) from " + _IP + r" port")),
    ("preauth_user", re.compile(
        _SSHD + r"(?:Connection closed by|Disconnected from) authenticating user (?P<user>\S+) "
        + _IP + r" port \d+ \[preauth\]")),
    ("probe", re.compile(
        _SSHD + r"(?:Connection closed by|Disconnected from|Connection reset by|"
        r"Did not receive identification string from|banner exchange: Connection from) "
        + _IP + r" port \d+")),
]


@dataclass
class SshEvent:
    ts: float
    result: str
    ip: str
    user: str = ""
    method: str = ""
    fingerprint: str = ""


@dataclass
class SshParser:
    """Turns sshd lines into one event per connection attempt.

    One bad login can produce several lines ("Invalid user" + "Failed password
    for invalid user" + "Connection closed ... [preauth]"). We count the first
    meaningful line per sshd process and skip the follow-ups, so the numbers
    are attempts, not log lines.
    """

    known_users: set = field(default_factory=set)
    _seen: dict = field(default_factory=dict)  # pid -> ts of counted event

    def _counted(self, pid: str, ts: float) -> bool:
        t = self._seen.get(pid)
        return t is not None and ts - t < 3600

    def _mark(self, pid: str, ts: float) -> None:
        self._seen[pid] = ts
        if len(self._seen) > 50_000:
            cutoff = ts - 3600
            self._seen = {p: t for p, t in self._seen.items() if t >= cutoff}

    def user_tag(self, user: str) -> str:
        # Keep real accounts by name (root, deploy, ...). Attackers' guesses
        # collapse into one value so the series count stays small.
        if user in self.known_users:
            return user
        return "(bestaat niet)"

    def parse(self, line: str, ts: float) -> SshEvent | None:
        if "sshd" not in line:
            return None
        for kind, rx in SSH_PATTERNS:
            m = rx.search(line)
            if not m:
                continue
            pid, ip = m.group("pid"), m.group("ip")
            if kind == "accepted":
                return SshEvent(ts, "accepted", ip, m.group("user"), m.group("method"),
                                m.group("fp") or "")
            if kind == "failed" and m.group("user") == "invalid":
                kind = "failed_invalid"  # defensive; regex order should catch it
            if self._counted(pid, ts):
                return None
            self._mark(pid, ts)
            if kind in ("invalid_user", "failed_invalid"):
                method = m.group("method") if kind == "failed_invalid" else "none"
                return SshEvent(ts, "invalid_user", ip, "(bestaat niet)", method)
            if kind == "failed":
                return SshEvent(ts, "failed", ip, self.user_tag(m.group("user")), m.group("method"))
            if kind == "preauth_user":
                return SshEvent(ts, "failed", ip, self.user_tag(m.group("user")), "publickey")
            return SshEvent(ts, "probe", ip, "", "none")
        return None


F2B_RE = re.compile(r"fail2ban\.actions\s*\[\d+\]:\s*\w+\s+\[(?P<jail>[^\]]+)\]\s+(?P<action>Ban|Unban)\s+(?P<ip>\S+)")
FW_FIELD_RE = re.compile(r"\b(SRC|PROTO|DPT)=(\S+)")


def parse_f2b(line: str) -> tuple[str, str, str] | None:
    m = F2B_RE.search(line)
    if not m:
        return None
    return m.group("action").lower(), m.group("jail"), m.group("ip")


def parse_fw(line: str, pattern: re.Pattern) -> tuple[str, str, str] | None:
    if not pattern.search(line):
        return None
    f = dict(FW_FIELD_RE.findall(line))
    if "SRC" not in f:
        return None
    return f["SRC"], f.get("PROTO", "?").lower(), f.get("DPT", "")


# --------------------------------------------------------------------------
# sshd config + authorized_keys
# --------------------------------------------------------------------------

SSHD_DEFAULTS = {
    "passwordauthentication": "yes",
    "permitrootlogin": "prohibit-password",
    "pubkeyauthentication": "yes",
    "kbdinteractiveauthentication": "yes",
    "port": "22",
}


def read_sshd_config(sshd_dir: str) -> dict:
    """Effective values for a few settings. sshd uses the FIRST value it
    sees, and Include files are read at the point of the Include line."""
    found: dict[str, str] = {}

    def walk(path: str, depth: int = 0) -> None:
        if depth > 5:
            return
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
        except OSError:
            return
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            key = parts[0].lower()
            val = parts[1].strip() if len(parts) > 1 else ""
            if key == "match":
                return  # settings below Match only apply to some connections
            if key == "include":
                for pat in val.split():
                    pat = pat.replace("/etc/ssh", sshd_dir, 1) if pat.startswith("/etc/ssh") \
                        else os.path.join(sshd_dir, pat)
                    for inc in sorted(glob.glob(pat)):
                        walk(inc, depth + 1)
                continue
            if key == "challengeresponseauthentication":
                key = "kbdinteractiveauthentication"
            if key in SSHD_DEFAULTS and key not in found:
                found[key] = val.lower()

    walk(os.path.join(sshd_dir, "sshd_config"))
    out = dict(SSHD_DEFAULTS)
    out.update(found)
    out["_found"] = "1" if os.path.exists(os.path.join(sshd_dir, "sshd_config")) else "0"
    return out


KEY_TYPE_RE = re.compile(r"^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-\S+|sk-\S+@openssh\.com)$")


@dataclass
class AuthKey:
    user: str
    type: str
    fingerprint: str
    comment: str
    restricted: bool


def parse_authorized_keys(text: str, user: str) -> list[AuthKey]:
    keys = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # options may contain quoted spaces: split carefully
        tokens, cur, quoted = [], "", False
        for ch in line:
            if ch == '"':
                quoted = not quoted
            if ch.isspace() and not quoted:
                if cur:
                    tokens.append(cur)
                    cur = ""
            else:
                cur += ch
        if cur:
            tokens.append(cur)
        idx = next((i for i, t in enumerate(tokens) if KEY_TYPE_RE.match(t)), None)
        if idx is None or idx + 1 >= len(tokens):
            continue
        try:
            blob = base64.b64decode(tokens[idx + 1], validate=True)
        except ValueError:
            continue
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        keys.append(AuthKey(user, tokens[idx], fp, " ".join(tokens[idx + 2:]), idx > 0))
    return keys


def read_known_users(passwd: str) -> set:
    users = set()
    try:
        with open(passwd, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                name = line.split(":", 1)[0].strip()
                if name:
                    users.add(name)
    except OSError:
        pass
    return users


def collect_keys(cfg: Config) -> list[AuthKey]:
    files = []
    for name in ("authorized_keys", "authorized_keys2"):
        files.append(("root", os.path.join(cfg.root_ssh, name)))
        for path in sorted(glob.glob(os.path.join(cfg.home_dir, "*", ".ssh", name))):
            files.append((path.split(os.sep)[-3], path))
    keys = []
    for user, path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                keys.extend(parse_authorized_keys(fh.read(), user))
        except OSError:
            continue
    return keys


def read_active_bans(db_path: str, now: float) -> list[tuple[str, str, int, int]] | None:
    """(jail, ip, until, bancount) for bans that are still active."""
    if not os.path.exists(db_path):
        return None
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro&immutable=1", uri=True, timeout=5)
    except sqlite3.Error as exc:
        log(f"fail2ban db: {exc}")
        return None
    try:
        tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
        if "bips" in tables:  # fail2ban >= 0.11: one row per currently known ban
            rows = con.execute("select jail, ip, timeofban, bantime, bancount from bips").fetchall()
        elif "bans" in tables:
            rows = con.execute("select jail, ip, timeofban, -2, 1 from bans").fetchall()
        else:
            return []
    except sqlite3.Error as exc:
        log(f"fail2ban db: {exc}")
        return None
    finally:
        con.close()
    out = {}
    for jail, ip, tob, bantime, cnt in rows:
        if bantime == -2:  # old schema has no bantime column: assume fail2ban's 10 min default
            bantime = 600
        if bantime is None:
            continue
        until = -1 if bantime < 0 else int(tob + bantime)
        if until == -1 or until > now:
            key = (jail, ip)
            if key not in out or until == -1 or (out[key][0] != -1 and until > out[key][0]):
                out[key] = (until, int(cnt or 1))
    return [(j, ip, u, c) for (j, ip), (u, c) in out.items()]


# --------------------------------------------------------------------------
# Log tailing with rotation + persistent offsets
# --------------------------------------------------------------------------


class LogTail:
    """Yields (byte_offset, line) for new complete lines since the last call.

    Offsets live in STATE_DIR so a restart neither skips nor double-counts.
    Rotation (logrotate 'create' style) is handled by finishing the rotated
    file (path + '.1') when the inode changed.
    """

    def __init__(self, path: str, state: dict, max_backfill: int) -> None:
        self.path = path
        self.state = state
        self.max_backfill = max_backfill

    def exists(self) -> bool:
        return os.access(self.path, os.R_OK)

    def _read_from(self, path: str, offset: int) -> tuple[list[tuple[int, str]], int]:
        out = []
        with open(path, "rb") as fh:
            fh.seek(offset)
            pos = offset
            for raw in fh:
                if not raw.endswith(b"\n"):
                    break  # partial line: pick it up next time
                out.append((pos, raw.decode("utf-8", errors="replace").rstrip("\n")))
                pos += len(raw)
        return out, pos

    def poll(self) -> list[tuple[int, str]]:
        try:
            st = os.stat(self.path)
        except OSError:
            return []
        saved = self.state.get(self.path)
        lines: list[tuple[int, str]] = []
        if saved is None:
            start = max(0, st.st_size - self.max_backfill)
            if start:
                with open(self.path, "rb") as fh:
                    fh.seek(start)
                    start += len(fh.readline())
            offset = start
        elif saved["inode"] != st.st_ino:
            rotated = self.path + ".1"
            try:
                rst = os.stat(rotated)
                if rst.st_ino == saved["inode"] and rst.st_size >= saved["offset"]:
                    lines, _ = self._read_from(rotated, saved["offset"])
            except OSError:
                pass
            offset = 0
        elif st.st_size < saved["offset"]:
            offset = 0  # truncated (copytruncate)
        else:
            offset = saved["offset"]
        new, pos = self._read_from(self.path, offset)
        lines.extend(new)
        self.state[self.path] = {"inode": st.st_ino, "offset": pos}
        return lines


# --------------------------------------------------------------------------
# Writer
# --------------------------------------------------------------------------


class Influx:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    def write(self, points: list[Point]) -> None:
        if not points:
            return
        url = (f"{self.cfg.influx_url.rstrip('/')}/api/v2/write?"
               f"org={urllib.request.quote(self.cfg.influx_org)}"
               f"&bucket={urllib.request.quote(self.cfg.influx_bucket)}&precision=ns")
        for i in range(0, len(points), 5000):
            body = "\n".join(p.line() for p in points[i:i + 5000]).encode()
            req = urllib.request.Request(url, data=body, method="POST", headers={
                "Authorization": f"Token {self.cfg.influx_token}",
                "Content-Type": "text/plain; charset=utf-8",
            })
            with urllib.request.urlopen(req, timeout=30) as r:
                r.read()


# --------------------------------------------------------------------------
# Collector
# --------------------------------------------------------------------------


def event_ns(ts: float, offset: int) -> int:
    """Unique, deterministic timestamp per log line: re-reading the same
    line after a crash overwrites the same point instead of adding one."""
    return int(ts) * 1_000_000_000 + int(round((ts % 1) * 1000)) * 1_000_000 + offset % 1_000_000


class Collector:
    def __init__(self, cfg: Config, geo: GeoIP | None = None) -> None:
        self.cfg = cfg
        self.geo = geo if geo is not None else GeoIP()
        self.trusted = Trusted(cfg.trusted)
        self.state_path = os.path.join(cfg.state_dir, "offsets.json")
        self.state = self._load_state()
        self.ssh = SshParser(known_users=read_known_users(cfg.passwd))
        self.fw_re = re.compile(cfg.fw_pattern)
        mb = cfg.max_backfill_bytes
        self.auth = LogTail(cfg.auth_log, self.state, mb)
        self.f2b = LogTail(cfg.fail2ban_log, self.state, mb)
        fw_paths = [p.strip() for p in cfg.fw_logs.split(",") if p.strip()]
        # ufw.log and kern.log carry the same lines: use the first that exists.
        fw_path = next((p for p in fw_paths if os.access(p, os.R_OK)), fw_paths[0] if fw_paths else "")
        self.fw = LogTail(fw_path, self.state, mb) if fw_path else None
        self.keys_by_fp: dict[str, AuthKey] = {}
        self.last_snapshot = 0.0

    def _load_state(self) -> dict:
        try:
            with open(self.state_path) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def save_state(self) -> None:
        os.makedirs(self.cfg.state_dir, exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(self.state, fh)
        os.replace(tmp, self.state_path)

    def _ip_tags(self, ip: str) -> dict:
        return {"ip": ip, "country": self.geo.country(ip), "trusted": self.trusted(ip)}

    def ssh_points(self, lines: list[tuple[int, str]], now: float) -> list[Point]:
        pts = []
        for off, line in lines:
            ts = parse_ts(line, now)
            if ts is None:
                continue
            ev = self.ssh.parse(line, ts)
            if ev is None:
                continue
            tags = {"result": ev.result, "method": ev.method, "user": ev.user, **self._ip_tags(ev.ip)}
            fields: dict = {"count": 1}
            if ev.result == "accepted":
                fields["fingerprint"] = ev.fingerprint
                key = self.keys_by_fp.get(ev.fingerprint)
                fields["key_comment"] = key.comment if key else ""
            pts.append(Point("sec_ssh", tags, fields, event_ns(ts, off)))
        return pts

    def f2b_points(self, lines: list[tuple[int, str]], now: float) -> list[Point]:
        pts = []
        for off, line in lines:
            hit = parse_f2b(line)
            ts = parse_ts(line, now)
            if not hit or ts is None:
                continue
            action, jail, ip = hit
            pts.append(Point("sec_f2b", {"action": action, "jail": jail, **self._ip_tags(ip)},
                             {"count": 1}, event_ns(ts, off)))
        return pts

    def fw_points(self, lines: list[tuple[int, str]], now: float) -> list[Point]:
        pts = []
        for off, line in lines:
            hit = parse_fw(line, self.fw_re)
            ts = parse_ts(line, now)
            if not hit or ts is None:
                continue
            ip, proto, port = hit
            pts.append(Point("sec_fw", {"proto": proto, "port": port, **self._ip_tags(ip)},
                             {"count": 1}, event_ns(ts, off)))
        return pts

    def snapshot_points(self, now: float) -> list[Point]:
        ns = int(now) * 1_000_000_000
        pts = []
        keys, seen = [], set()
        for k in collect_keys(self.cfg):  # same key listed twice -> one row (first wins, like sshd)
            if (k.user, k.fingerprint) not in seen:
                seen.add((k.user, k.fingerprint))
                keys.append(k)
        self.keys_by_fp = {}
        for k in keys:
            self.keys_by_fp.setdefault(k.fingerprint, k)
        for k in keys:
            pts.append(Point("sec_keys", {"user": k.user, "fingerprint": k.fingerprint},
                             {"type": k.type, "comment": k.comment, "restricted": k.restricted}, ns))
        sshd = read_sshd_config(self.cfg.sshd_dir)
        if sshd["_found"] == "1":
            pts.append(Point("sec_sshd", {}, {
                "password_login": 1 if sshd["passwordauthentication"] == "yes" else 0,
                "root_login": sshd["permitrootlogin"],
                "pubkey": sshd["pubkeyauthentication"],
                "kbd_interactive": sshd["kbdinteractiveauthentication"],
                "port": sshd["port"],
            }, ns))
        bans = read_active_bans(self.cfg.fail2ban_db, now)
        for jail, ip, until, cnt in bans or []:
            pts.append(Point("sec_banned", {"jail": jail, "ip": ip, "country": self.geo.country(ip)},
                             {"until": until, "bancount": cnt}, ns))
        pts.append(Point("sec_banned_total", {}, {"active": len(bans or [])}, ns))
        self.ssh.known_users = read_known_users(self.cfg.passwd) or self.ssh.known_users
        pts.append(Point("sec_collector", {}, {
            "auth_log": int(self.auth.exists()),
            "fail2ban_log": int(self.f2b.exists()),
            "fail2ban_db": int(bans is not None),
            "fw_log": int(bool(self.fw and self.fw.exists())),
            "sshd_config": int(sshd["_found"] == "1"),
            "authorized_keys": len(keys),
            "geoip_ranges": len(self.geo),
        }, ns))
        return pts

    def run_once(self, now: float | None = None) -> list[Point]:
        now = now or time.time()
        pts: list[Point] = []
        if now - self.last_snapshot >= self.cfg.snapshot_every:
            pts += self.snapshot_points(now)
            self.last_snapshot = now
        pts += self.ssh_points(self.auth.poll(), now)
        pts += self.f2b_points(self.f2b.poll(), now)
        if self.fw:
            pts += self.fw_points(self.fw.poll(), now)
        return pts


def main() -> int:
    cfg = Config()
    if not cfg.influx_token:
        log("INFLUX_TOKEN is not set")
        return 1
    os.makedirs(cfg.state_dir, exist_ok=True)
    geo = load_geoip(cfg)
    geo_loaded = time.time()
    col = Collector(cfg, geo)
    influx = Influx(cfg)
    log(f"sources: auth={cfg.auth_log} ({'ok' if col.auth.exists() else 'MISSING'}), "
        f"fail2ban={cfg.fail2ban_log} ({'ok' if col.f2b.exists() else 'missing'}), "
        f"fw={col.fw.path if col.fw else '-'} ({'ok' if col.fw and col.fw.exists() else 'missing'})")
    pending: list[Point] = []
    while True:
        try:
            if time.time() - geo_loaded > 7 * 86400:
                col.geo = load_geoip(cfg)
                geo_loaded = time.time()
            pending += col.run_once()
            influx.write(pending)
            if pending:
                log(f"wrote {len(pending)} points")
            pending = []
            col.save_state()
        except urllib.error.URLError as exc:
            # Keep the points; offsets are only saved after a good write.
            log(f"influx write failed, retrying next round: {exc}")
            pending = pending[-200_000:]
        except Exception as exc:  # never die on one bad line or file
            log(f"error: {exc!r}")
        time.sleep(cfg.interval)


if __name__ == "__main__":
    sys.exit(main())
