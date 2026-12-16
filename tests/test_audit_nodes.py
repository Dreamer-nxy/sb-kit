"""Offline audit regressions. No live systemd, listeners or network requests."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))
import audit_nodes  # noqa: E402
import config_gen  # noqa: E402


def socket_row(network, host, port, pid=52):
    state = "LISTEN" if network == "tcp" else "UNCONN"
    return f'{network} {state} 0 128 {host}:{port} *:* users:(("sing-box",pid={pid},fd=7))\n'


class TestAudit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ("conf", "meta", "logs", "bin"):
            (self.root / name).mkdir()
        (self.root / "config.json").write_text("{}")
        self.snapshot = ""
        self.executable("ss", 'cat "$FIXTURE/sockets"')
        env = {"PATH": str(self.root / "bin") + os.pathsep + os.environ["PATH"], "FIXTURE": str(self.root)}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        audit_nodes.certificate_dates.cache_clear()

    def executable(self, name, script):
        target = self.root / "bin" / name
        target.write_text("#!/bin/sh\n" + script + "\n")
        target.chmod(0o755)

    def node(self, proto="socks", port=42100, **kwargs):
        tag, conf, meta = config_gen.build_inbound_and_meta(
            proto, port, "192.0.2.4", "US", "1.14.4", self.root, **kwargs)
        for parent, data in (("meta", meta), ("conf", conf)):
            (self.root / parent / (tag + ".json")).write_text(json.dumps(data))
        return tag, conf, meta

    def run_audit(self, expected=0, probe=False):
        (self.root / "sockets").write_text(self.snapshot)
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            rc = audit_nodes.audit(self.root, self.root / "logs", 52, probe)
        self.assertEqual(rc, expected, stream.getvalue())
        return stream.getvalue()

    def test_local_socket_owner_address_and_network(self):
        self.node(listen_ip="192.0.2.8")
        self.node("ss2022", 42101, listen_ip="2001:db8::1")
        one = socket_row("tcp", "192.0.2.8", 42100)
        two = socket_row("tcp", "[2001:db8::1]", 42101)
        three = socket_row("udp", "[2001:db8::1]", 42101)
        self.snapshot = one + two + three
        self.assertIn("异常 0", self.run_audit())
        self.snapshot = one.replace("pid=52", "pid=520") + two
        result = self.run_audit(1)
        self.assertIn("异常 2", result)
        self.assertIn("TCP", result)
        self.assertIn("UDP", result)
        self.snapshot = one.replace("192.0.2.8", "192.0.2.18") + two + three
        self.assertIn("异常 1", self.run_audit(1))
        self.snapshot = one.replace("192.0.2.8", "*") + two + three
        self.assertIn("异常 1", self.run_audit(1))

    def test_files_credentials_logs_and_redaction(self):
        tag, conf, meta = self.node()
        self.snapshot = socket_row("tcp", "*", 42100)
        self.assertIn("异常 0", self.run_audit())
        conf["inbounds"][0]["users"][0]["password"] = "do-not-print"
        (self.root / "conf" / (tag + ".json")).write_text(json.dumps(conf))
        (self.root / "logs" / "error.log").write_text(
            f"ERROR [{tag}] old\n" + "x" * 262144 + f"\nERROR inbound/socks[{tag}]: do-not-print\n")
        (self.root / "conf/socks-42101.json").write_text("{}")
        (self.root / "meta/socks-42102.json").write_text("{}")
        (self.root / "meta/do-not-print.json").write_text("{")
        result = self.run_audit(1)
        for term in ("认证信息", "元数据缺失", "入站配置缺失", "1 条错误", "异常 4"):
            self.assertIn(term, result)
        for private in ("do-not-print", meta["password"], meta["username"], meta["ip"]):
            self.assertNotIn(private, result)

    def test_reality_without_network(self):
        with mock.patch.object(config_gen, "generate_reality_keypair", return_value=("private", "public")):
            self.node("vless-reality", 443, sni="sensitive.invalid")
        self.snapshot = socket_row("tcp", "[::]", 443)
        self.executable("openssl", 'touch "$FIXTURE/contact"; exit 1')
        self.assertNotIn("sensitive.invalid", self.run_audit())
        self.assertFalse((self.root / "contact").exists())

    def test_probe_uses_owned_local_bind_only(self):
        with mock.patch.object(config_gen, "generate_reality_keypair", return_value=("private", "public")):
            self.node("vless-reality", 443, sni="sensitive.invalid", listen_ip="127.0.0.8")
        self.executable("openssl", """echo "$3" >"$FIXTURE/contact"
echo "TLSv1.3 Verify return code: 0 (ok)"
""")
        self.snapshot = socket_row("tcp", "127.0.0.8", 443, pid=999)
        self.run_audit(1, probe=True)
        self.assertFalse((self.root / "contact").exists())
        self.snapshot = socket_row("tcp", "127.0.0.8", 443)
        self.assertIn("回落检查通过", self.run_audit(probe=True))
        self.assertEqual((self.root / "contact").read_text().strip(), "127.0.0.8:443")
        self.executable("openssl", "echo sensitive.invalid; exit 1")
        self.assertNotIn("sensitive.invalid", self.run_audit(1, probe=True))

    @unittest.skipUnless(shutil.which("openssl"), "certificate tool unavailable")
    def test_static_certificate_pair_and_expiry(self):
        _, _, meta = self.node("hy2", self_signed=True)
        self.snapshot = socket_row("udp", "*", 42100)
        self.assertIn("证书剩余", self.run_audit())
        with mock.patch.object(audit_nodes, "certificate_dates", return_value=(1, time.time() + 3600)):
            self.assertIn("即将到期", self.run_audit())
        with mock.patch.object(audit_nodes, "certificate_dates", return_value=(1, 2)):
            self.assertIn("已过期", self.run_audit(1))
        Path(meta["self_key"]).unlink()
        audit_nodes.certificate_dates.cache_clear()
        self.assertIn("私钥", self.run_audit(1))

    def test_acme_cache_and_binding_discrepancy(self):
        self.node("naive", domain="private.example", outbound_ip="192.0.2.7")
        self.snapshot = socket_row("tcp", "*", 42100) + socket_row("udp", "*", 42100)
        result = self.run_audit(1)
        self.assertIn("ACME", result)
        self.assertIn("出口绑定", result)
        self.assertNotIn("private.example", result)

    @unittest.skipUnless(shutil.which("openssl"), "certificate tool unavailable")
    def test_acme_cache_valid_and_local_exposure_warnings(self):
        self.node("anytls", domain="node.example")
        cert, key, _ = config_gen.generate_self_signed_cert(self.root)
        cache = self.root / "acme/certificates/issuer/node.example"
        cache.mkdir(parents=True)
        shutil.copyfile(cert, cache / "node.example.crt")
        shutil.copyfile(key, cache / "node.example.key")
        self.snapshot = socket_row("tcp", "*", 42100)
        result = self.run_audit()
        self.assertIn("证书剩余", result)
        self.snapshot += socket_row("tcp", "0.0.0.0", 2053, 7)
        self.snapshot += socket_row("tcp", "0.0.0.0", 5201, 8).replace("sing-box", "iperf3")
        result = self.run_audit(1)
        self.assertIn("面板端口", result)
        self.assertIn("iperf3", result)

    def test_shell_aggregates_errors_without_stopping_early(self):
        self.node()
        (self.root / "sockets").write_text(socket_row("tcp", "*", 42100))
        self.executable("sing-box", 'echo "sing-box version 1.14.4"')
        self.executable("systemctl", """case "$*" in
            is-active*) exit 0 ;;
            *MainPID*) echo 52 ;;
            *User*) echo sing-box ;;
            *) exit 99 ;;
        esac""")
        for cmd in ("ip", "sysctl", "sshd"):
            self.executable(cmd, "exit 1")
        lib = self.root / "lib"
        lib.mkdir()
        for name in ("audit_nodes.py", "config_gen.py", "bindings.py"):
            shutil.copyfile(ROOT / "lib" / name, lib / name)
        script = (ROOT / "lib/audit.sh").read_text()
        script = script.replace("/usr/local/bin/sing-box", str(self.root / "bin/sing-box"))
        script = script.replace("/etc/sing-box", str(self.root)).replace("/var/log/sing-box", str(self.root / "logs"))
        (lib / "audit.sh").write_text(script)
        for route_rc, expected in ((1, 1), (0, 0)):
            (self.root / "sbctl.sh").write_text(f'exit {route_rc}\n')
            result = subprocess.run(["bash", str(lib / "audit.sh")], capture_output=True, text=True)
            self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
            self.assertIn("SSH", result.stdout)


if __name__ == "__main__":
    unittest.main()
