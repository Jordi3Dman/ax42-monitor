"""Unit tests for the security collector. Run: python3 -m unittest security/test_collector.py"""

import base64
import gzip
import hashlib
import os
import sqlite3
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import collector as c  # noqa: E402

os.environ.setdefault("TZ", "UTC")
time.tzset()

ED_BLOB = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + b"\x00\x00\x00\x20" + b"k" * 32).decode()
ED_FP = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(ED_BLOB)).digest()).decode().rstrip("=")

AUTH_LOG = f"""\
2026-12-12T10:00:01.123456+00:00 ax42 sshd[100]: Accepted publickey for root from 84.80.1.2 port 50000 ssh2: ED25519 {ED_FP}
2026-12-12T10:00:05.000000+00:00 ax42 sshd[101]: Invalid user admin from 45.9.1.1 port 40000
2026-12-12T10:00:06.000000+00:00 ax42 sshd[101]: Failed password for invalid user admin from 45.9.1.1 port 40000 ssh2
2026-12-12T10:00:07.000000+00:00 ax42 sshd[101]: Connection closed by invalid user admin 45.9.1.1 port 40000 [preauth]
2026-12-12T10:00:08.000000+00:00 ax42 sshd[102]: Failed password for root from 45.9.1.1 port 40002 ssh2
2026-12-12T10:00:09.000000+00:00 ax42 sshd[102]: Failed password for root from 45.9.1.1 port 40002 ssh2
2026-12-12T10:00:10.000000+00:00 ax42 sshd[102]: Connection closed by authenticating user root 45.9.1.1 port 40002 [preauth]
2026-12-12T10:00:11.000000+00:00 ax42 sshd-session[103]: Connection closed by authenticating user root 2a01:4f8::1 port 40003 [preauth]
2026-12-12T10:00:12.000000+00:00 ax42 sshd[104]: Connection closed by 45.9.1.2 port 40004 [preauth]
2026-12-12T10:00:13.000000+00:00 ax42 CRON[105]: pam_unix(cron:session): session opened for user root
Dec 12 10:00:14 ax42 sshd[106]: Accepted password for deploy from 10.0.0.5 port 22 ssh2
"""


def geo():
    return c.GeoIP.from_rows([
        ("45.9.0.0", "45.9.255.255", "RU"),
        ("84.80.0.0", "84.80.255.255", "NL"),
        ("2a01:4f8::", "2a01:4f8:ffff:ffff:ffff:ffff:ffff:ffff", "DE"),
    ])


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.d = d
        for sub in ("log", "ssh/sshd_config.d", "root-ssh", "home/deploy/.ssh", "state", "f2b"):
            os.makedirs(os.path.join(d, sub), exist_ok=True)
        self.write("passwd", "root:x:0:0::/root:/bin/bash\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n")
        self.write("log/auth.log", AUTH_LOG)
        self.write("ssh/sshd_config",
                   "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nPort 22\n")
        self.write("ssh/sshd_config.d/50-hardening.conf",
                   "PasswordAuthentication no\nPermitRootLogin prohibit-password\n")
        self.write("root-ssh/authorized_keys",
                   f"ssh-ed25519 {ED_BLOB} jordi@laptop\n"
                   f'from="1.2.3.4",no-pty ssh-ed25519 {ED_BLOB} backup key\n')
        self.cfg = c.Config(
            influx_token="x",
            auth_log=f"{d}/log/auth.log",
            fail2ban_log=f"{d}/log/fail2ban.log",
            fail2ban_db=f"{d}/f2b/fail2ban.sqlite3",
            fw_logs=f"{d}/log/ufw.log,{d}/log/kern.log",
            sshd_dir=f"{d}/ssh",
            passwd=f"{d}/passwd",
            root_ssh=f"{d}/root-ssh",
            home_dir=f"{d}/home",
            trusted="84.80.0.0/16",
            state_dir=f"{d}/state",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text, mode="w"):
        with open(os.path.join(self.d, rel), mode) as fh:
            fh.write(text)


class TestSsh(Base):
    def test_events_one_per_attempt(self):
        col = c.Collector(self.cfg, geo())
        pts = [p for p in col.run_once(now=c.parse_ts("2026-12-12T11:00:00+00:00 x")) if p.measurement == "sec_ssh"]
        got = [(p.tags["result"], p.tags["user"], p.tags["ip"], p.tags["country"], p.tags["trusted"]) for p in pts]
        self.assertEqual(got, [
            ("accepted", "root", "84.80.1.2", "NL", "ja"),
            ("invalid_user", "(bestaat niet)", "45.9.1.1", "RU", "nee"),
            ("failed", "root", "45.9.1.1", "RU", "nee"),
            ("failed", "root", "2a01:4f8::1", "DE", "nee"),
            ("probe", "", "45.9.1.2", "RU", "nee"),
            ("accepted", "deploy", "10.0.0.5", "LAN", "nee"),
        ])
        acc = pts[0]
        self.assertEqual(acc.fields["fingerprint"], ED_FP)
        self.assertEqual(acc.fields["key_comment"], "jordi@laptop")  # first entry wins, like sshd
        self.assertEqual(pts[5].tags["method"], "password")

    def test_offsets_survive_restart_and_append(self):
        now = c.parse_ts("2026-12-12T11:00:00+00:00 x")
        col = c.Collector(self.cfg, geo())
        first = col.run_once(now=now)
        col.save_state()
        col2 = c.Collector(self.cfg, geo())
        col2.last_snapshot = now
        self.assertEqual([p for p in col2.run_once(now=now) if p.measurement == "sec_ssh"], [])
        self.write("log/auth.log",
                   "2026-12-12T10:01:00+00:00 ax42 sshd[200]: Invalid user test from 45.9.9.9 port 1\n", "a")
        new = [p for p in col2.run_once(now=now) if p.measurement == "sec_ssh"]
        self.assertEqual(len(new), 1)
        self.assertEqual(new[0].tags["ip"], "45.9.9.9")
        self.assertTrue(first)

    def test_rotation_finishes_old_file(self):
        now = c.parse_ts("2026-12-12T11:00:00+00:00 x")
        col = c.Collector(self.cfg, geo())
        col.run_once(now=now)
        self.write("log/auth.log",
                   "2026-12-12T10:02:00+00:00 ax42 sshd[300]: Invalid user a from 45.9.9.1 port 1\n", "a")
        os.rename(f"{self.d}/log/auth.log", f"{self.d}/log/auth.log.1")
        self.write("log/auth.log",
                   "2026-12-12T10:03:00+00:00 ax42 sshd[301]: Invalid user b from 45.9.9.2 port 1\n")
        ips = [p.tags["ip"] for p in col.run_once(now=now) if p.measurement == "sec_ssh"]
        self.assertEqual(ips, ["45.9.9.1", "45.9.9.2"])

    def test_timestamps_unique_and_stable(self):
        a = c.event_ns(1765533605.5, 1234)
        self.assertEqual(a, c.event_ns(1765533605.5, 1234))
        self.assertNotEqual(a, c.event_ns(1765533605.5, 1300))


class TestSnapshot(Base):
    def test_sshd_keys_bans(self):
        now = time.time()
        con = sqlite3.connect(self.cfg.fail2ban_db)
        con.execute("create table bips (ip text, jail text, timeofban int, bantime int, bancount int, data json)")
        con.executemany("insert into bips values (?,?,?,?,?,'{}')", [
            ("45.9.1.1", "sshd", int(now) - 60, 600, 1),
            ("45.9.1.3", "sshd", int(now) - 6000, 600, 1),   # expired
            ("45.9.1.4", "recidive", int(now) - 60, -1, 3),  # permanent
        ])
        con.commit()
        con.close()
        col = c.Collector(self.cfg, geo())
        pts = col.snapshot_points(now)
        by = {}
        for p in pts:
            by.setdefault(p.measurement, []).append(p)
        sshd = by["sec_sshd"][0].fields
        self.assertEqual(sshd["password_login"], 0)  # include file wins (first value)
        self.assertEqual(sshd["root_login"], "prohibit-password")
        self.assertEqual(len(by["sec_keys"]), 1)  # same fingerprint -> one series
        self.assertEqual({p.tags["ip"] for p in by["sec_banned"]}, {"45.9.1.1", "45.9.1.4"})
        self.assertEqual(by["sec_banned_total"][0].fields["active"], 2)
        hb = by["sec_collector"][0].fields
        self.assertEqual((hb["auth_log"], hb["fail2ban_db"], hb["fw_log"]), (1, 1, 0))

    def test_authorized_keys_parsing(self):
        keys = c.parse_authorized_keys(
            f'command="echo hi there",no-pty ssh-ed25519 {ED_BLOB} ci@github\n# comment\ngarbage\n', "root")
        self.assertEqual(len(keys), 1)
        self.assertEqual((keys[0].fingerprint, keys[0].comment, keys[0].restricted), (ED_FP, "ci@github", True))


class TestF2bFw(Base):
    def test_f2b_and_fw(self):
        self.write("log/fail2ban.log",
                   "2026-12-12 10:00:20,123 fail2ban.actions        [900]: NOTICE  [sshd] Ban 45.9.1.1\n"
                   "2026-12-12 10:10:20,123 fail2ban.actions        [900]: NOTICE  [sshd] Unban 45.9.1.1\n"
                   "2026-12-12 10:00:19,000 fail2ban.filter         [900]: INFO    [sshd] Found 45.9.1.1\n")
        self.write("log/kern.log",
                   "2026-12-12T10:00:30.000000+00:00 ax42 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.9.1.5 "
                   "DST=1.1.1.1 LEN=40 PROTO=TCP SPT=1234 DPT=3389 WINDOW=1024\n"
                   "2026-12-12T10:00:31.000000+00:00 ax42 kernel: [UFW ALLOW] IN=eth0 SRC=45.9.1.6 PROTO=TCP DPT=443\n")
        col = c.Collector(self.cfg, geo())
        pts = col.run_once(now=c.parse_ts("2026-12-12T11:00:00+00:00 x"))
        f2b = [(p.tags["action"], p.tags["ip"]) for p in pts if p.measurement == "sec_f2b"]
        self.assertEqual(f2b, [("ban", "45.9.1.1"), ("unban", "45.9.1.1")])
        fw = [(p.tags["ip"], p.tags["port"], p.tags["proto"]) for p in pts if p.measurement == "sec_fw"]
        self.assertEqual(fw, [("45.9.1.5", "3389", "tcp")])


class TestMisc(unittest.TestCase):
    def test_line_protocol_escaping(self):
        p = c.Point("m", {"user": "a b,c", "empty": ""}, {"s": 'x"y', "n": 1, "b": True}, 5)
        self.assertEqual(p.line(), 'm,user=a\\ b\\,c s="x\\"y",n=1i,b=true 5')

    def test_syslog_year_rollover(self):
        now = c.parse_ts("2027-01-01T00:00:10+00:00 x")
        ts = c.parse_ts("Dec 31 23:59:59 host x", now)
        self.assertEqual(time.gmtime(ts).tm_year, 2026)

    def test_geoip_csv(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "g.csv.gz")
            with gzip.open(path, "wt") as fh:
                fh.write("1.0.0.0,1.0.0.255,AU\n8.8.8.0,8.8.8.255,US\n")
            g = c.GeoIP.from_csv_gz(path)
        self.assertEqual((g.country("8.8.8.8"), g.country("9.9.9.9"), g.country("192.168.1.1")),
                         ("US", "??", "LAN"))

    def test_trusted(self):
        t = c.Trusted("84.80.0.0/16, 2a01::/16 bogus")
        self.assertEqual((t("84.80.3.4"), t("2a01::5"), t("1.1.1.1")), ("ja", "ja", "nee"))


if __name__ == "__main__":
    unittest.main()
