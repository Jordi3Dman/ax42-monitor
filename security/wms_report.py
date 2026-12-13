#!/usr/bin/env python3
"""
AX42 security report -> WMS (Supabase edge function `security-report`).

Reads what the security collector wrote to InfluxDB and sends a compact
summary to the WMS page Server -> Beveiliging, every REPORT_INTERVAL seconds:

  hourly    totals per hour, kind and country for the last 48 hours
  ip_daily  per UTC day (yesterday + today), kind and source IP: count,
            first/last seen, usernames tried (SSH) or ports hit (firewall)
  logins    every successful SSH login of the last 48 hours
  state     latest snapshot: collector sources, sshd settings, SSH keys,
            fail2ban bans, trusted networks

Why push instead of letting the WMS query InfluxDB: InfluxDB stays on the
internal Docker network (no port opened on the server) and the server never
holds a Supabase service key. The edge function accepts one dedicated token
(SECURITY_INGEST_TOKEN) and replaces the whole 48-hour window each time, so
a missed or repeated report never double counts.

Standard library only, no host mounts: it talks to InfluxDB and HTTPS only.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

VERSION = "2"


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


INFLUX_URL = env("INFLUX_URL", "http://influxdb:8086").rstrip("/")
INFLUX_TOKEN = env("INFLUX_READ_TOKEN") or env("INFLUX_TOKEN")
INFLUX_ORG = env("INFLUX_ORG", "fournico")
INFLUX_BUCKET = env("INFLUX_BUCKET", "server_health")
REPORT_URL = env("SECURITY_REPORT_URL")
REPORT_TOKEN = env("SECURITY_INGEST_TOKEN")
HOST = env("REPORT_HOST", "ax42")
TRUSTED = env("TRUSTED_IPS", "")
INTERVAL = int(env("REPORT_INTERVAL", "300"))
WINDOW_HOURS = int(env("REPORT_WINDOW_HOURS", "48"))
MAX_IPS_PER_KIND_DAY = int(env("REPORT_MAX_IPS", "2000"))
TOP_DETAILS = 10  # usernames / ports per IP


def log(msg: str) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%S"), msg, flush=True)


# --------------------------------------------------------------------------
# InfluxDB
# --------------------------------------------------------------------------


def parse_flux_csv(text: str) -> list[dict]:
    """Influx CSV without annotations: tables separated by a blank line, each
    with its own header row. Returns one dict per data row."""
    rows: list[dict] = []
    header: list[str] | None = None
    for rec in csv.reader(io.StringIO(text)):
        if not rec or all(c == "" for c in rec):
            header = None
            continue
        if header is None:
            header = rec
            continue
        rows.append({k: v for k, v in zip(header, rec) if k and k not in ("result", "table")})
    return rows


def flux(query: str) -> list[dict]:
    body = json.dumps({
        "query": query, "type": "flux",
        "dialect": {"header": True, "annotations": [], "delimiter": ","},
    }).encode()
    req = urllib.request.Request(
        f"{INFLUX_URL}/api/v2/query?org={urllib.request.quote(INFLUX_ORG)}",
        data=body, method="POST", headers={
            "Authorization": f"Token {INFLUX_TOKEN}",
            "Content-Type": "application/json",
            "Accept": "application/csv",
        })
    with urllib.request.urlopen(req, timeout=60) as r:
        return parse_flux_csv(r.read().decode("utf-8", "replace"))


def rfc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def q_hourly(bucket: str, start: datetime, stop: datetime) -> str:
    return f'''
from(bucket: "{bucket}")
  |> range(start: {rfc(start)}, stop: {rfc(stop)})
  |> filter(fn: (r) => (r._measurement == "sec_ssh" or r._measurement == "sec_fw"
                        or (r._measurement == "sec_f2b" and r.action == "ban")) and r._field == "count")
  |> map(fn: (r) => ({{r with kind:
       if r._measurement == "sec_fw" then "fw_block"
       else if r._measurement == "sec_f2b" then "f2b_ban"
       else "ssh_" + (if exists r.result then r.result else "")}}))
  |> group(columns: ["kind", "country"])
  |> aggregateWindow(every: 1h, fn: sum, createEmpty: false, timeSrc: "_start")
  |> keep(columns: ["_time", "kind", "country", "_value"])
'''


def q_ips(bucket: str, start: datetime, stop: datetime) -> str:
    return f'''
from(bucket: "{bucket}")
  |> range(start: {rfc(start)}, stop: {rfc(stop)})
  |> filter(fn: (r) => (r._measurement == "sec_ssh" or r._measurement == "sec_fw"
                        or (r._measurement == "sec_f2b" and r.action == "ban")) and r._field == "count")
  |> map(fn: (r) => ({{r with kind:
       if r._measurement == "sec_fw" then "fw_block"
       else if r._measurement == "sec_f2b" then "f2b_ban"
       else "ssh_" + (if exists r.result then r.result else "")}}))
  |> group(columns: ["kind", "ip", "country", "trusted", "user", "port"])
  |> reduce(
       identity: {{n: 0, first: 0, last: 0}},
       fn: (r, accumulator) => ({{
         n: accumulator.n + int(v: r._value),
         first: if accumulator.first == 0 or int(v: r._time) < accumulator.first then int(v: r._time) else accumulator.first,
         last: if int(v: r._time) > accumulator.last then int(v: r._time) else accumulator.last,
       }}))
  |> keep(columns: ["kind", "ip", "country", "trusted", "user", "port", "n", "first", "last"])
'''


def q_logins(bucket: str, start: datetime, stop: datetime) -> str:
    return f'''
from(bucket: "{bucket}")
  |> range(start: {rfc(start)}, stop: {rfc(stop)})
  |> filter(fn: (r) => r._measurement == "sec_ssh" and r.result == "accepted")
  |> pivot(rowKey: ["_time"], columnKey: ["_field"], valueColumn: "_value")
  |> keep(columns: ["_time", "user", "ip", "country", "trusted", "method", "fingerprint", "key_comment"])
'''


def q_state(bucket: str) -> str:
    return f'''
from(bucket: "{bucket}")
  |> range(start: -20m)
  |> filter(fn: (r) => r._measurement == "sec_keys" or r._measurement == "sec_sshd"
                       or r._measurement == "sec_banned" or r._measurement == "sec_collector")
  |> pivot(rowKey: ["_time"], columnKey: ["_field"], valueColumn: "_value")
'''


# --------------------------------------------------------------------------
# Shaping
# --------------------------------------------------------------------------


KINDS = {"ssh_accepted", "ssh_failed", "ssh_invalid_user", "ssh_probe", "fw_block", "f2b_ban"}


def row_kind(r: dict) -> str | None:
    """The queries compute `kind` in Flux: the tag `result` of sec_ssh clashes
    with the CSV's own `result` column, so it never reaches Python intact."""
    k = r.get("kind")
    if k is not None:
        return k if k in KINDS else None
    return kind_of(r.get("_measurement", ""), r.get("result", ""))


def kind_of(measurement: str, result: str) -> str | None:
    if measurement == "sec_ssh":
        return f"ssh_{result}" if result in ("accepted", "failed", "invalid_user", "probe") else None
    if measurement == "sec_fw":
        return "fw_block"
    if measurement == "sec_f2b":
        return "f2b_ban"
    return None


def to_int(v, default: int = 0) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def ns_iso(ns: int) -> str | None:
    if not ns:
        return None
    return datetime.fromtimestamp(ns / 1e9, timezone.utc).isoformat()


def build_hourly(rows: list[dict]) -> list[dict]:
    out: dict[tuple, int] = {}
    for r in rows:
        kind = row_kind(r)
        n = to_int(r.get("_value"))
        if not kind or n <= 0 or not r.get("_time"):
            continue
        key = (r["_time"], kind, r.get("country") or "??")
        out[key] = out.get(key, 0) + n
    return [{"hour": h, "kind": k, "country": c, "count": n} for (h, k, c), n in sorted(out.items())]


def build_ip_daily(day: str, rows: list[dict], max_per_kind: int = MAX_IPS_PER_KIND_DAY) -> list[dict]:
    agg: dict[tuple, dict] = {}
    for r in rows:
        kind = row_kind(r)
        ip = r.get("ip") or ""
        n = to_int(r.get("n"))
        if not kind or not ip or n <= 0:
            continue
        a = agg.setdefault((kind, ip), {
            "count": 0, "first": 0, "last": 0, "country": r.get("country") or "??",
            "trusted": False, "users": {}, "ports": {},
        })
        a["count"] += n
        first, last = to_int(r.get("first")), to_int(r.get("last"))
        if first and (not a["first"] or first < a["first"]):
            a["first"] = first
        a["last"] = max(a["last"], last)
        a["trusted"] = a["trusted"] or r.get("trusted") == "ja"
        if r.get("country") and r["country"] != "??":
            a["country"] = r["country"]
        if r.get("user"):
            a["users"][r["user"]] = a["users"].get(r["user"], 0) + n
        if r.get("port"):
            a["ports"][r["port"]] = a["ports"].get(r["port"], 0) + n

    def top(d: dict) -> list[str]:
        return [k for k, _ in sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_DETAILS]]

    out: list[dict] = []
    by_kind: dict[str, list] = {}
    for (kind, ip), a in agg.items():
        by_kind.setdefault(kind, []).append((ip, a))
    for kind, items in sorted(by_kind.items()):
        items.sort(key=lambda t: (-t[1]["count"], t[0]))
        # Trusted sources always go along, the long tail of scanners is capped
        # (their totals are still in `hourly`).
        keep = items[:max_per_kind] + [t for t in items[max_per_kind:] if t[1]["trusted"]]
        for ip, a in keep:
            out.append({
                "day": day, "kind": kind, "ip": ip, "country": a["country"], "trusted": a["trusted"],
                "count": a["count"], "first_seen": ns_iso(a["first"]), "last_seen": ns_iso(a["last"]),
                "users": top(a["users"]), "ports": top(a["ports"]),
            })
    return out


def build_logins(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        if not r.get("_time"):
            continue
        out.append({
            "ts": r["_time"], "user": r.get("user") or "?", "ip": r.get("ip") or "?",
            "country": r.get("country") or "??", "trusted": r.get("trusted") == "ja",
            "method": r.get("method") or None, "fingerprint": r.get("fingerprint") or None,
            "key_comment": r.get("key_comment") or None,
        })
    out.sort(key=lambda x: x["ts"])
    return out


def _latest(rows: list[dict], measurement: str) -> list[dict]:
    rs = [r for r in rows if r.get("_measurement") == measurement and r.get("_time")]
    if not rs:
        return []
    t = max(r["_time"] for r in rs)
    return [r for r in rs if r["_time"] == t]


def _num(v):
    if v in (None, ""):
        return None
    try:
        f = float(v)
        return int(f) if f.is_integer() else f
    except ValueError:
        return v


def build_state(rows: list[dict], trusted_spec: str) -> dict:
    col = _latest(rows, "sec_collector")
    sshd = _latest(rows, "sec_sshd")
    keys = _latest(rows, "sec_keys")
    bans = _latest(rows, "sec_banned")
    skip = {"_time", "_start", "_stop", "_measurement"}
    state: dict = {
        "collector_seen_at": col[0]["_time"] if col else None,
        "sources": {k: _num(v) for k, v in col[0].items() if k not in skip} if col else None,
        "sshd": {k: _num(v) for k, v in sshd[0].items() if k not in skip} if sshd else None,
        "keys": sorted(({
            "user": r.get("user"), "fingerprint": r.get("fingerprint"), "type": r.get("type"),
            "comment": r.get("comment"), "restricted": r.get("restricted") == "true",
        } for r in keys), key=lambda k: (k["user"] or "", k["fingerprint"] or "")) if col else None,
        "bans": [{
            "jail": r.get("jail"), "ip": r.get("ip"), "country": r.get("country") or "??",
            "until": _num(r.get("until")), "bancount": _num(r.get("bancount")),
        } for r in bans] if col else None,
        "trusted_networks": trusted_networks(trusted_spec),
    }
    return state


def trusted_networks(spec: str) -> list[str]:
    nets = []
    for part in re.split(r"[,\s]+", spec.strip()):
        if part:
            try:
                nets.append(str(ipaddress.ip_network(part, strict=False)))
            except ValueError:
                pass
    return nets


def build_report(now: datetime, query=flux, bucket: str = INFLUX_BUCKET) -> dict:
    now = now.astimezone(timezone.utc)
    hour_now = now.replace(minute=0, second=0, microsecond=0)
    start = hour_now - timedelta(hours=WINDOW_HOURS)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    days = [today - timedelta(days=1), today]

    ip_daily: list[dict] = []
    for d in days:
        ip_daily += build_ip_daily(d.date().isoformat(), query(q_ips(bucket, d, min(d + timedelta(days=1), now))))

    return {
        "action": "report",
        "host": HOST,
        "reporter_version": VERSION,
        "generated_at": now.isoformat(),
        "window_start": start.isoformat(),
        "days": [d.date().isoformat() for d in days],
        "hourly": build_hourly(query(q_hourly(bucket, start, now))),
        "ip_daily": ip_daily,
        "logins": build_logins(query(q_logins(bucket, start, now))),
        "state": build_state(query(q_state(bucket)), TRUSTED),
    }


def send(report: dict) -> dict:
    body = json.dumps(report, separators=(",", ":")).encode()
    req = urllib.request.Request(REPORT_URL, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "X-Security-Token": REPORT_TOKEN,
        "User-Agent": f"ax42-security-report/{VERSION}",
    })
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode() or "{}")


def main(argv: list[str]) -> int:
    if "--dry-run" in argv:
        # Test on the server: query InfluxDB once and print a summary, send nothing.
        #   docker exec <security-report container> python /app/wms_report.py --dry-run
        rep = build_report(datetime.now(timezone.utc))
        print(json.dumps({
            "window_start": rep["window_start"], "days": rep["days"],
            "hourly_rows": len(rep["hourly"]), "ip_daily_rows": len(rep["ip_daily"]),
            "logins": len(rep["logins"]), "bytes": len(json.dumps(rep)),
            "totals": {k: sum(r["count"] for r in rep["hourly"] if r["kind"] == k)
                       for k in sorted({r["kind"] for r in rep["hourly"]})},
            "state": {k: (v if k in ("collector_seen_at", "sources", "sshd") else len(v or []))
                      for k, v in rep["state"].items()},
        }, indent=2))
        return 0
    if not (REPORT_URL and REPORT_TOKEN and INFLUX_TOKEN):
        # Not configured: stay idle instead of crash-looping under restart: unless-stopped.
        log("SECURITY_REPORT_URL / SECURITY_INGEST_TOKEN / INFLUX_TOKEN not set; WMS report is off")
        while True:
            time.sleep(3600)
    log(f"reporting to the WMS every {INTERVAL}s (window {WINDOW_HOURS}h)")
    while True:
        try:
            rep = build_report(datetime.now(timezone.utc))
            res = send(rep)
            log(f"sent: {len(rep['hourly'])} hourly, {len(rep['ip_daily'])} ip/day, "
                f"{len(rep['logins'])} logins -> {res.get('written')}")
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:300].decode("utf-8", "replace")
            log(f"report failed: HTTP {exc.code} {detail}")
        except Exception as exc:  # keep going; the next round sends the full window again
            log(f"report failed: {exc!r}")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
