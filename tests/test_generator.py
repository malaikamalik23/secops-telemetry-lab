import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from siem_loggen import GenConfig, generate, write_outputs  # noqa: E402

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")]


def read(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


class GeneratorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = cls.tmp.name
        write_outputs(GenConfig(seed=1337), cls.out, labels=True)
        cls.auth = read(os.path.join(cls.out, "auth.jsonl"))
        cls.api = read(os.path.join(cls.out, "api.jsonl"))
        cls.labels = {r["event_id"]: r["scenario"] for r in read(os.path.join(cls.out, "labels.jsonl"))}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_deterministic_byte_identical(self):
        with tempfile.TemporaryDirectory() as d:
            write_outputs(GenConfig(seed=1337), d, labels=True)
            for name in ("auth.jsonl", "api.jsonl", "labels.jsonl"):
                with open(os.path.join(d, name), "rb") as a, open(os.path.join(self.out, name), "rb") as b:
                    self.assertEqual(a.read(), b.read(), name)

    def test_different_seed_differs(self):
        a = [e["event_id"] + e["ts"].isoformat() for e in generate(GenConfig(seed=1))]
        b = [e["event_id"] + e["ts"].isoformat() for e in generate(GenConfig(seed=2))]
        self.assertNotEqual(a, b)

    def test_sorted_and_in_window(self):
        for rows in (self.auth, self.api):
            ts = [r["ts"] for r in rows]
            self.assertEqual(ts, sorted(ts))
            self.assertTrue(all(t.startswith("2026-01-05") for t in ts))

    def test_only_reserved_ips(self):
        for r in self.auth + self.api:
            ip = ipaddress.ip_address(r["src_ip"])
            self.assertTrue(any(ip in n for n in DOC_NETS), r["src_ip"])

    def test_no_credentials_in_logs(self):
        blob = ""
        for name in ("auth.jsonl", "api.jsonl"):
            with open(os.path.join(self.out, name), encoding="utf-8") as f:
                blob += f.read()
        for needle in ("bearer", "BEGIN", "password\":", "eyJ"):
            self.assertNotIn(needle.lower(), blob.lower().replace('"reason":"bad_password"', ""))

    def test_baseline_is_mostly_healthy(self):
        base = [r for r in self.api if self.labels[r["event_id"]] == "baseline"]
        codes = Counter(r["status"] for r in base)
        self.assertGreater(codes[200] / len(base), 0.7)
        self.assertGreater(len(base), 3000)
        self.assertTrue(all(r["resource_owner"] in (r["user_id"], None) for r in base))
        base_auth = [r for r in self.auth if self.labels[r["event_id"]] == "baseline" and r["event"] == "login"]
        fail_rate = sum(r["outcome"] == "failure" for r in base_auth) / len(base_auth)
        self.assertTrue(0.01 < fail_rate < 0.2, fail_rate)

    def test_diurnal_pattern(self):
        hours = Counter(int(r["ts"][11:13]) for r in self.api if self.labels[r["event_id"]] == "baseline")
        self.assertGreater(sum(hours[h] for h in range(8, 17)), 3 * sum(hours[h] for h in range(0, 5)))

    def test_brute_force_signature(self):
        bf = [r for r in self.auth if self.labels[r["event_id"]] == "brute_force"]
        fails = [r for r in bf if r["outcome"] == "failure"]
        self.assertGreaterEqual(len(fails), 60)
        self.assertEqual(len({r["src_ip"] for r in bf}), 1)
        self.assertEqual(len({r["user_id"] for r in bf}), 1)
        self.assertEqual(bf[-1]["outcome"], "success")  # compromise at the end

    def test_password_spray_signature(self):
        sp = [r for r in self.auth if self.labels[r["event_id"]] == "password_spray"]
        self.assertGreaterEqual(len({r["user"] for r in sp}), 30)
        self.assertLessEqual(len({r["src_ip"] for r in sp}), 3)
        self.assertIn("unknown_user", {r["reason"] for r in sp})
        per_user = Counter(r["user"] for r in sp)
        self.assertEqual(max(per_user.values()), 1)  # low and slow: one try per account

    def test_idor_signature(self):
        idor = [r for r in self.api if self.labels[r["event_id"]] == "idor_probe"]
        self.assertGreaterEqual(len(idor), 100)
        self.assertEqual(len({r["user_id"] for r in idor}), 1)
        ids = [int(r["path"].rsplit("/", 1)[1]) for r in idor]
        self.assertEqual(ids, list(range(ids[0], ids[0] + len(ids))))  # sequential enumeration
        owners = {r["resource_owner"] for r in idor if r["resource_owner"]}
        self.assertGreater(len(owners), 3)  # touches many other users' objects
        codes = Counter(r["status"] for r in idor)
        self.assertGreater(codes[403], codes[200])
        self.assertGreater(codes[200], 0)  # some missing ownership checks leak data
        span = (datetime.fromisoformat(idor[-1]["ts"].replace("Z", "+00:00"))
                - datetime.fromisoformat(idor[0]["ts"].replace("Z", "+00:00"))).total_seconds()
        self.assertLess(span / len(idor), 1.0)  # machine-speed: <1s per request

    def test_no_attacks_flag(self):
        evs = generate(GenConfig(seed=5, attacks=False))
        self.assertEqual({e["_scenario"] for e in evs}, {"baseline"})

    def test_cli_runs(self):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([sys.executable, "-m", "siem_loggen", "--seed", "7", "--out", d],
                               cwd=ROOT, env={**os.environ, "PYTHONPATH": "src"}, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.exists(os.path.join(d, "auth.jsonl")))


if __name__ == "__main__":
    unittest.main()
