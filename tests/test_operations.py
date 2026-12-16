"""Offline node planning and snapshot invariants."""
import contextlib
import io
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import operations as ops


class Operations(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stage = self.root / "candidate"
        self.snapshots = self.root / "backups" / "snapshots"
        for sub in ("meta", "conf"):
            (self.stage / sub).mkdir(parents=True)
        self.file = self.root / "input.json"
        self.args = SimpleNamespace(command="batch", tree=self.stage, version="1.14.4",
                                    binary=None, state=self.root / "state",
                                    input=str(self.file), snapshots=self.snapshots)
        self.add = {"action": "add", "proto": "socks", "port": 30501, "ip": "192.0.2.1"}

    def plan(self, *rows):
        self.file.write_text(json.dumps(rows))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            ops.prepare(self.args)
        return output.getvalue()

    def test_invalid_or_overlapping_edits_never_reach_output(self):
        for item in ({"port": True}, {"port": 0}, {"port": 65536}, {"ip": "bad"},
                     {"whitelist": "192.0.2.1"}, {"proto": "hy2"}, {"proto": "unknown"},
                     {"action": "unknown"}, {"action": "del", "tag": "../old-file"}):
            with self.assertRaises(ops.PlanError):
                self.plan(dict(self.add, **item))
        with self.assertRaises(ops.PlanError):
            self.plan(self.add, dict(self.add, proto="ss2022"))
        self.file.write_text('[{"action":"add","action":"del"}]')
        with self.assertRaises(ops.PlanError):
            ops.prepare(self.args)
        self.assertEqual(ops.load_nodes(self.stage), {})

    def test_keep_unmanaged_files(self):
        existing = self.stage / "conf" / "socks-30501.json"
        existing.write_text("{}")
        with self.assertRaises(ops.PlanError):
            self.plan(self.add)
        self.assertEqual(existing.read_text(), "{}")

    def test_shorthand_and_successive_changes_keep_latest_inbound(self):
        add = {"action": "add", "proto": "socks", "port": 30501, "bind_ip": "192.0.2.1"}
        for conflict in ("ip", "listen_ip", "outbound_ip"):
            with self.assertRaises(ops.PlanError):
                self.plan(dict(add, **{conflict: "192.0.2.2"}))
        change = {"action": "change", "tag": "socks-30501"}
        self.plan(add, dict(change, listen_ip="192.0.2.2"), dict(change, port=30502),
                  dict(change, tag="socks-30502", outbound_ip="192.0.2.3"))
        node = ops.load_nodes(self.stage)["socks-30502"]
        meta = node["meta"]
        self.assertEqual(meta["ip"], "192.0.2.1")
        self.assertEqual(meta["outbound_ip"], "192.0.2.3")
        self.assertEqual(node["conf"]["inbounds"][0]["listen"], "192.0.2.2")
        change["tag"] = "socks-30502"
        self.plan(dict(change, bind_ip="192.0.2.4"), dict(change, outbound_ip="192.0.2.5"))
        updated = ops.load_nodes(self.stage)["socks-30502"]
        self.assertEqual(updated["conf"]["inbounds"][0]["listen"], "192.0.2.4")
        self.assertEqual(updated["meta"]["password"], meta["password"])
        self.assertEqual(updated["meta"]["outbound_ip"], "192.0.2.5")
        (self.stage / "runtime").unlink()
        self.plan(dict(change, outbound_ip=""))
        self.assertTrue((self.stage / "runtime").exists())
        self.assertNotIn("outbound_ip", ops.load_nodes(self.stage)["socks-30502"]["meta"])

    def test_restrict_changes_to_protected_nodes(self):
        self.plan(self.add)
        path = self.stage / "meta" / "socks-30501.json"
        meta = ops.read_json(path)
        meta["whitelist"] = "192.0.2.2"
        path.write_text(json.dumps(meta))
        nodes = ops.load_nodes(self.stage)
        self.plan({"action": "change", "tag": meta["tag"], "remark": "label"})
        self.assertEqual(ops.read_json(path)["whitelist"], "192.0.2.2")
        for item in ({"action": "del"}, {"action": "change", "port": 32001}):
            with self.assertRaises(ops.PlanError):
                self.plan(dict(item, tag=meta["tag"]))
        nodes[meta["tag"]]["meta"]["whitelist"] = ""
        self.args.input = ops.save_snapshot(self.snapshots, nodes)
        self.args.command = "restore"
        with self.assertRaises(ops.PlanError):
            ops.prepare(self.args)
        self.assertEqual(ops.read_json(path)["whitelist"], "192.0.2.2")

    def test_no_staged_secrets_in_preview_or_insecure_backup(self):
        preview = self.plan(dict(self.add, remark="private-label"))
        nodes = ops.load_nodes(self.stage)
        meta = nodes["socks-30501"]["meta"]
        for key in ("username", "password", "remark"):
            self.assertNotIn(meta[key], preview)
        ident = ops.save_snapshot(self.snapshots, nodes)
        path = self.snapshots / (ident + ".json")
        self.assertEqual(stat.S_IMODE(self.snapshots.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(ops.load_snapshot(self.snapshots, ident), nodes)
        path.chmod(0o644)
        with self.assertRaises(ops.PlanError):
            ops.load_snapshot(self.snapshots, ident)
        path.chmod(0o600)
        data = ops.read_json(path)
        data["nodes"].clear()
        path.write_text(json.dumps(data))
        with self.assertRaises(ops.PlanError):
            ops.load_snapshot(self.snapshots, ident)
        self.snapshots.chmod(0o755)
        with self.assertRaises(ops.PlanError):
            ops.save_snapshot(self.snapshots, nodes)

    def test_all_protocols_need_no_network_or_certificate_creation(self):
        items = [dict(self.add, proto=proto, port=32100 + i) for i, proto in enumerate(ops.NETWORKS)]
        for item in items:
            if item["proto"] in ("hy2", "naive", "anytls"):
                item["domain"] = "test.example.org"
            if item["proto"] == "vless-reality":
                item["sni"] = "test.example.org"
        self.plan(*items)
        self.assertEqual(len(ops.load_nodes(self.stage)), len(items))
        self.assertFalse(self.args.state.exists())


if __name__ == "__main__":
    unittest.main()
