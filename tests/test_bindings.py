"""Regression tests for node identity, routed source addresses and strict exports."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LIB = Path(__file__).resolve().parents[1] / "lib"
sys.path.insert(0, str(LIB))
import bindings
import config_gen as gen


class Bindings(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tree = Path(tmp.name)
        self.meta, self.conf = self.tree / "meta", self.tree / "conf"
        self.opts = ["--conf-dir", self.conf, "--meta-dir", self.meta, "--state-dir", self.tree / "state"]
        self.cfg = self.tree / "config.json"
        self.add = ["add", "--proto", "socks", "--ip", "192.0.2.1", *self.opts]

    def gen(self, *args, check=True):
        env = dict(os.environ, SB_CF_TOKEN="")
        return subprocess.run([sys.executable, LIB / "config_gen.py", *args],
                              capture_output=True, text=True, check=check, env=env)

    def test_real_policy_order_and_idempotent_reconciliation(self):
        self.gen(*self.add, "--port", "30010", "--listen-ip", "127.0.0.1",
                 "--outbound-ip", "192.0.2.1")
        self.gen(*self.add, "--port", "30011", "--listen-ip", "::1",
                 "--outbound-ip", "2001:db8::2")
        allow = self.tree / "allow"
        allow.write_text("example.org\n")
        base = ["base-config", "--out", self.cfg, "--rules-dir", self.tree / "rules",
                "--allow-file", allow, "--cn-mode", "on"]
        self.gen(*base, "--meta-dir", self.meta)
        original = self.cfg.read_bytes()
        cfg = json.loads(original)
        rules = cfg["route"]["rules"]
        self.assertEqual(cfg["route"]["final"], "direct")
        self.assertEqual(cfg["outbounds"][1]["inet4_bind_address"], "192.0.2.1")
        self.assertEqual(cfg["outbounds"][2]["inet6_bind_address"], "2001:db8::2")
        self.assertEqual(rules[0]["action"], "sniff")
        self.assertIn({"ip_version": 6, "action": "reject", "inbound": ["socks-30010"]}, rules)
        self.assertIn({"ip_version": 4, "action": "reject", "inbound": ["socks-30011"]}, rules)
        self.assertTrue(all(x["outbound"].startswith(bindings.PREFIX) for x in rules[-2:]))
        self.assertLess(rules.index(gen.BASE_RULES[1]),
                        next(i for i, rule in enumerate(rules) if "outbound" in rule))
        for tag in bindings.ALLOW:
            matching = [r for r in rules if r.get("rule_set") == [tag]]
            self.assertEqual([r["outbound"] for r in matching],
                             ["sbkit-bind-socks-30010", "sbkit-bind-socks-30011", "direct"])
        self.gen(*base, "--existing-config", self.cfg)
        self.assertEqual(self.cfg.read_bytes(), original)
        self.gen("base-config", "--out", self.cfg, "--existing-config", self.cfg,
                 "--rules-dir", self.tree / "rules", "--cn-mode", "off")
        cfg = json.loads(self.cfg.read_text())
        self.assertNotIn("rule_set", cfg["route"])
        self.assertEqual(bindings.strip_bindings(cfg),
                         {"socks-30010": "192.0.2.1", "socks-30011": "2001:db8::2"})
        self.assertEqual(cfg["route"]["rules"], gen.BASE_RULES)

    def test_refuse_overwritten_routes_or_bad_addresses(self):
        original = {"route": {"final": "direct", "rules": copy.deepcopy(gen.BASE_RULES)},
                    "outbounds": [{"type": "direct", "tag": "direct"}]}
        bindings.apply_bindings(original, {"socks-1234": "192.0.2.1"})
        for field in ("rules", "outbounds"):
            cfg = copy.deepcopy(original)
            (cfg["route"]["rules"] if field == "rules" else cfg["outbounds"])[-1]["custom"] = True
            with self.assertRaises(ValueError):
                bindings.strip_bindings(cfg)
        for ip in ("::", "0.0.0.0", "not.an.ip", "198.51.100.1/24", "ff02::1", "fe80::1%lo"):
            with self.assertRaises(ValueError, msg=ip):
                bindings.address(ip)

    def test_keep_manual_listener_and_reject_other_drift(self):
        self.gen(*self.add, "--port", "30001")
        p = self.conf / "socks-30001.json"
        obj = json.loads(p.read_text())
        obj["inbounds"][0]["listen"] = "192.0.2.42"
        p.write_text(json.dumps(obj))
        self.gen("regen", *self.opts)
        self.assertEqual(json.loads(p.read_text()), obj)
        self.assertEqual(json.loads((self.meta / p.name).read_text())["listen_ip"], "192.0.2.42")
        obj["inbounds"][0]["tcp_fast_open"] = True
        p.write_text(json.dumps(obj))
        failed = self.gen("regen", *self.opts, check=False)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(json.loads(p.read_text()), obj)

    def test_environment_never_overrides_existing_certificate_selection(self):
        self.gen("add", "--proto", "anytls", "--ip", "192.0.2.1", "--port", "30001",
                 "--domain", "example.org", *self.opts)
        subprocess.run([sys.executable, LIB / "config_gen.py", "modify", "--tag", "anytls-30001",
                        "--remark", "new", *self.opts], check=True, capture_output=True,
                       env=dict(os.environ, SB_CF_TOKEN="not-used"))
        meta = json.loads((self.meta / "anytls-30001.json").read_text())
        self.assertEqual(meta["tls_mode"], "acme")
        self.assertNotIn("not-used", (self.conf / "anytls-30001.json").read_text())

    def test_never_export_a_partial_list(self):
        self.gen(*self.add, "--port", "30001")
        (self.meta / "socks-30002.json").write_text("{")
        for command in ("links", "yaml"):
            result = self.gen(command, "--meta-dir", self.meta, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn("socks-30002.json", result.stderr)
