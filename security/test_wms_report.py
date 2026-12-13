"""Unit tests for the WMS security report. Run: python3 -m unittest security/test_wms_report.py"""

import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wms_report as w  # noqa: E402

HOURLY_CSV = (
    ",result,table,_time,_measurement,country,_value\r\n"
    ",_result,0,2026-12-13T09:00:00Z,sec_fw,US,12\r\n"
    ",_result,0,2026-12-13T10:00:00Z,sec_fw,US,3\r\n"
    "\r\n"
    ",result,table,_time,_measurement,country,_value\r\n"
    ",_result,1,2026-12-13T10:00:00Z,sec_ssh,CN,40\r\n"
)
# Same table split by result: the second header carries the result tag.
HOURLY_CSV_SSH = (
    ",result,table,_measurement,_time,_value,country\r\n"
    ",_result,0,sec_ssh,2026-12-13T10:00:00Z,7,??\r\n"
)

IPS_ROWS = [
    {"_measurement": "sec_ssh", "result": "failed", "ip": "45.9.1.1", "country": "??", "trusted": "nee",
     "user": "root", "n": "30", "first": "1765620000000000000", "last": "1765623600000000000"},
    {"_measurement": "sec_ssh", "result": "failed", "ip": "45.9.1.1", "country": "RU", "trusted": "nee",
     "user": "admin", "n": "5", "first": "1765610000000000000", "last": "1765615000000000000"},
    {"_measurement": "sec_fw", "ip": "9.9.9.9", "country": "US", "trusted": "nee", "port": "23", "n": "4",
     "first": "1765620000000000000", "last": "1765620000000000000"},
    {"_measurement": "sec_fw", "ip": "8.8.8.8", "country": "US", "trusted": "nee", "port": "22", "n": "1",
     "first": "1765620000000000000", "last": "1765620000000000000"},
    {"_measurement": "sec_fw", "ip": "84.80.1.2", "country": "NL", "trusted": "ja", "port": "22", "n": "1",
     "first": "1765620000000000000", "last": "1765620000000000000"},
    {"_measurement": "sec_ssh", "result": "weird", "ip": "1.1.1.1", "n": "1"},
]


class ParseTest(unittest.TestCase):
    def test_kind_column_from_flux(self):
        # Real output: the tag `result` collides with the CSV's own column,
        # so the queries send `kind` instead.
        csv_text = (
            ",result,table,_time,country,kind,_value\r\n"
            ",_result,0,2026-12-13T10:00:00Z,CN,ssh_failed,40\r\n"
            ",_result,1,2026-12-13T10:00:00Z,US,fw_block,3\r\n"
            ",_result,2,2026-12-13T10:00:00Z,US,ssh_,1\r\n"
        )
        h = w.build_hourly(w.parse_flux_csv(csv_text))
        self.assertEqual({(r["kind"], r["count"]) for r in h}, {("ssh_failed", 40), ("fw_block", 3)})
        out = w.build_ip_daily("2026-12-13", [{"kind": "ssh_invalid_user", "ip": "1.1.1.1", "n": "2", "user": "admin"}])
        self.assertEqual(out[0]["kind"], "ssh_invalid_user")

    def test_queries_group_on_kind(self):
        from datetime import datetime, timezone
        t = datetime(2026, 12, 13, tzinfo=timezone.utc)
        for q in (w.q_hourly("b", t, t), w.q_ips("b", t, t)):
            self.assertIn('group(columns: ["kind"', q)
            self.assertNotIn('"result"', q)

    def test_multi_table_csv(self):
        rows = w.parse_flux_csv(HOURLY_CSV)
        self.assertEqual(len(rows), 3)
        self.assertNotIn("table", rows[0])
        self.assertEqual(rows[2]["_measurement"], "sec_ssh")

    def test_hourly(self):
        rows = w.parse_flux_csv(HOURLY_CSV) + [dict(r, result="failed") for r in w.parse_flux_csv(HOURLY_CSV_SSH)]
        rows[2]["result"] = "invalid_user"
        h = w.build_hourly(rows)
        self.assertIn({"hour": "2026-12-13T09:00:00Z", "kind": "fw_block", "country": "US", "count": 12}, h)
        self.assertIn({"hour": "2026-12-13T10:00:00Z", "kind": "ssh_invalid_user", "country": "CN", "count": 40}, h)
        self.assertIn({"hour": "2026-12-13T10:00:00Z", "kind": "ssh_failed", "country": "??", "count": 7}, h)

    def test_ip_daily_merges_users_and_caps(self):
        out = w.build_ip_daily("2026-12-13", IPS_ROWS, max_per_kind=1)
        ssh = [r for r in out if r["kind"] == "ssh_failed"]
        self.assertEqual(len(ssh), 1)
        self.assertEqual(ssh[0]["count"], 35)
        self.assertEqual(ssh[0]["users"], ["root", "admin"])
        self.assertEqual(ssh[0]["country"], "RU")  # a real country wins over ??
        self.assertLess(ssh[0]["first_seen"], ssh[0]["last_seen"])
        fw = {r["ip"]: r for r in out if r["kind"] == "fw_block"}
        # cap of 1: the top scanner plus the trusted source, not 8.8.8.8
        self.assertEqual(set(fw), {"9.9.9.9", "84.80.1.2"})
        self.assertTrue(fw["84.80.1.2"]["trusted"])
        self.assertEqual(fw["9.9.9.9"]["ports"], ["23"])
        self.assertFalse(any(r["ip"] == "1.1.1.1" for r in out))

    def test_state_uses_latest_snapshot_only(self):
        rows = [
            {"_measurement": "sec_collector", "_time": "2026-12-13T10:55:00Z", "auth_log": "1", "fw_log": "0"},
            {"_measurement": "sec_collector", "_time": "2026-12-13T11:00:00Z", "auth_log": "1", "fw_log": "1"},
            {"_measurement": "sec_keys", "_time": "2026-12-13T10:55:00Z", "user": "root", "fingerprint": "SHA256:old"},
            {"_measurement": "sec_keys", "_time": "2026-12-13T11:00:00Z", "user": "root", "fingerprint": "SHA256:new",
             "type": "ssh-ed25519", "comment": "jordi", "restricted": "false"},
            {"_measurement": "sec_sshd", "_time": "2026-12-13T11:00:00Z", "password_login": "0", "root_login": "prohibit-password"},
        ]
        s = w.build_state(rows, "84.80.1.2, 10.0.0.0/8 bogus")
        self.assertEqual(s["collector_seen_at"], "2026-12-13T11:00:00Z")
        self.assertEqual(s["sources"], {"auth_log": 1, "fw_log": 1})
        self.assertEqual([k["fingerprint"] for k in s["keys"]], ["SHA256:new"])
        self.assertEqual(s["sshd"]["password_login"], 0)
        self.assertEqual(s["sshd"]["root_login"], "prohibit-password")
        self.assertEqual(s["trusted_networks"], ["84.80.1.2/32", "10.0.0.0/8"])
        self.assertEqual(s["bans"], [])

    def test_build_report_window(self):
        seen = []

        def fake(q):
            seen.append(q)
            return []
        rep = w.build_report(datetime(2026, 12, 13, 11, 23, 5, tzinfo=timezone.utc), query=fake, bucket="b")
        self.assertEqual(rep["window_start"], "2026-12-11T11:00:00+00:00")
        self.assertEqual(rep["days"], ["2026-12-12", "2026-12-13"])
        self.assertEqual(len(seen), 5)
        self.assertIn("range(start: 2026-12-13T00:00:00Z, stop: 2026-12-13T11:23:05Z)", seen[1])
        self.assertIn('from(bucket: "b")', seen[0])

    def test_logins(self):
        out = w.build_logins([{"_time": "2026-12-13T09:00:00Z", "user": "root", "ip": "84.80.1.2", "country": "NL",
                               "trusted": "ja", "method": "publickey", "key_comment": "jordi@laptop"}])
        self.assertEqual(out[0]["trusted"], True)
        self.assertEqual(out[0]["key_comment"], "jordi@laptop")
        self.assertIsNone(out[0]["fingerprint"])


if __name__ == "__main__":
    unittest.main()
