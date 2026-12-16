#!/usr/bin/env python3
"""Inspect local files and ss. Only --probe connects to owned local listeners."""
import hashlib
import ipaddress
import json
import re
import ssl
import subprocess
import sys
import time
from collections import Counter
from functools import lru_cache
from pathlib import Path

sys.dont_write_bytecode = True
import bindings
import config_gen

# SOCKS opens UDP relay sockets on demand, not on its TCP control port.
PROTOCOLS = {
    "socks": ("socks", ("tcp",)),
    "ss2022": ("shadowsocks", ("tcp", "udp")),
    "vless-reality": ("vless", ("tcp",)),
    "naive": ("naive", ("tcp", "udp")),
    "hy2": ("hysteria2", ("udp",)),
    "anytls": ("anytls", ("tcp",)),
}
NODE_ERRORS = (ValueError, TypeError, AttributeError, KeyError, IndexError, OSError, subprocess.SubprocessError)


def sockets(snapshot, pid):
    """Do not mistake a different process on this port for the managed service."""
    listeners = set()
    public = set()
    for line in snapshot.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] not in ("tcp", "udp"):
            continue
        host, _, port = fields[4].rpartition(":")
        host = host.strip("[]").split("%")[0]
        try:
            ip = ipaddress.ip_address(host) if host != "*" else None
            port = int(port)
        except ValueError:
            continue
        if not ip or not ip.is_loopback:
            if '"iperf3"' in line:
                public.add("iperf3")
            if fields[0] == "tcp" and port in (2053, 54321):
                public.add("panel")
        if pid and str(pid) in re.findall(r"\bpid=(\d+)\b", line):
            listeners.add((fields[0], str(ip) if ip else "*", port))
    return listeners, public


def log_counts(path):
    # Bound the cost even when rotation has failed. Never print a line or exception.
    if not path.is_file() or path.is_symlink():
        return Counter()
    with path.open("rb") as log:
        log.seek(max(0, path.stat().st_size - 262144))
        data = log.read(262144).decode("utf-8", "replace")
    counts = Counter()
    for line in data.splitlines():
        if "ERROR" in line or "FATAL" in line:
            counts.update(set(re.findall(r"\[([a-z0-9-]+)\]", line)))
        for label in ("flow mismatch", "REALITY: processed invalid connection"):
            if label in line:
                counts[label] += 1
    return counts


@lru_cache(maxsize=512)
def certificate_dates(cert, key):
    if not cert.is_file() or not key.is_file():
        raise ValueError
    # Check that the key matches, without prompting for passwords or starting TLS.
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(cert), str(key), password=b"")
    dates = subprocess.check_output(
        ["openssl", "x509", "-in", str(cert), "-noout", "-dates"],
        stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=5, text=True,
    )
    fields = dict(line.split("=", 1) for line in dates.splitlines())
    return tuple(ssl.cert_time_to_seconds(fields[key]) for key in ("notBefore", "notAfter"))


@lru_cache(maxsize=16)
def acme_certificates(directory):
    """Index CertMagic's shared cache once, even with many ACME nodes."""
    latest = {}
    for path in directory.glob("*/*/*.crt"):
        domain = path.stem.lower()
        if path.is_file() and (domain not in latest or path.stat().st_mtime_ns > latest[domain].stat().st_mtime_ns):
            latest[domain] = path
    return latest


def certificate(meta, tls, problems, warnings, notes):
    try:
        if meta["tls_mode"].startswith("acme"):
            provider = tls.get("certificate_provider") or tls["acme"]
            directory = Path(provider["data_directory"]) / "certificates"
            domain = meta["domain"].lower()
            if domain != tls.get("server_name", "").lower() or domain not in provider.get("domain", []):
                problems.append("ACME 域名与元数据不一致")
            cert = acme_certificates(directory).get(domain)
            if not cert:
                problems.append("未找到本地 ACME 证书，请检查签发状态")
                return
            key = cert.with_suffix(".key")
        else:
            cert, key = Path(tls["certificate_path"]), Path(tls["key_path"])
            if meta["tls_mode"] == "custom-cert" and (cert, key) != (Path(meta["cert"]), Path(meta["key"])):
                problems.append("证书路径与元数据不一致")
            if meta["tls_mode"] == "self-signed":
                if not cert.is_file():
                    raise ValueError
                der = ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))
                if hashlib.sha256(der).hexdigest() != meta["pin_sha256"].replace(":", "").lower():
                    problems.append("自签证书指纹与元数据不符")
        start, end = certificate_dates(cert, key)
    except NODE_ERRORS:
        problems.append("无法验证证书或私钥，请检查文件、配对及 OpenSSL")
        return
    now = time.time()
    if start > now:
        problems.append("证书尚未生效")
    elif end <= now:
        problems.append("证书已过期")
    else:
        days = int((end - now) / 86400)
        if days < 14:
            warnings.append(f"证书即将到期，剩余 {days} 天")
        else:
            notes.append(f"证书剩余 {days} 天")


def probe_reality(address, port, sni):
    if address.is_unspecified:
        address = ipaddress.ip_address("127.0.0.1" if address.version == 4 else "::1")
    elif not address.is_loopback:
        bindings.check_local({str(address)})
    endpoint = f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"
    output = subprocess.check_output(
        ["openssl", "s_client", "-connect", endpoint, "-servername", sni, "-alpn", "h2,http/1.1"],
        input=b"", stderr=subprocess.STDOUT, timeout=6,
    )
    return b"TLSv1.3" in output and b"Verify return code: 0 (ok)" in output


def inspect_node(meta, inbound, listeners, outbound, problems, warnings, notes, probe):
    proto, tag, port = meta["proto"], meta["tag"], meta["port"]
    kind, networks = PROTOCOLS[proto]
    if (inbound.get("tag"), inbound.get("type"), inbound.get("listen_port")) != (tag, kind, port):
        problems.append("节点标识、协议或端口与元数据不一致")
    address = ipaddress.ip_address(inbound["listen"])
    if meta.get("listen_ip") and address != ipaddress.ip_address(meta["listen_ip"]):
        problems.append("监听 IP 与元数据不一致")
    if (bindings.address(meta["outbound_ip"]) if meta.get("outbound_ip") else "") != outbound.get(tag, ""):
        problems.append("出口绑定与元数据不一致")
    if listeners is None:
        problems.append("无法核实监听")
    else:
        for network in networks:
            if ((network, str(address), port) not in listeners
                    and not (address.is_unspecified and (network, "*", port) in listeners)):
                problems.append(f"未在指定地址发现本服务的 {network.upper()} 监听")
    tls = inbound.get("tls", {})
    if proto == "vless-reality":
        reality = tls.get("reality", {})
        if (not tls.get("enabled") or not reality.get("enabled")
                or meta["sni"] != tls.get("server_name")
                or meta["sni"] != reality.get("handshake", {}).get("server")
                or meta["short_id"] not in reality.get("short_id", [])
                or meta["private_key"] != reality.get("private_key")
                or not any(user.get("uuid") == meta["uuid"] for user in inbound.get("users", []))):
            problems.append("REALITY 配置与元数据不一致")
        if not reality.get("max_time_difference"):
            warnings.append("未设置 max_time_difference")
        if port != 443:
            warnings.append("REALITY 使用非 443 端口")
        if meta["sni"] in {"www.paypal.com", "www.amazon.com", "aws.amazon.com", "www.cloudflare.com", "dash.cloudflare.com"}:
            warnings.append("请复核常见的 REALITY 域名")
        if probe and not problems:
            try:
                healthy = probe_reality(address, port, meta["sni"])
            except NODE_ERRORS:
                healthy = False
            if healthy:
                notes.append("本机 REALITY 回落检查通过")
            else:
                problems.append("无法验证本机 REALITY 回落，请检查本机监听和上游证书")
    else:
        users = [inbound] if proto == "ss2022" else inbound.get("users", [])
        if not any(user.get("password") == meta["password"] and user.get("username") == meta.get("username")
                   for user in users):
            problems.append("节点认证信息与元数据不一致")
        if proto in ("naive", "anytls", "hy2"):
            if not tls.get("enabled"):
                problems.append("TLS 未启用")
            certificate(meta, tls, problems, warnings, notes)


def audit(root, log_dir, pid, probe=False):
    acme_certificates.cache_clear()
    certificate_dates.cache_clear()
    failed = 0
    try:
        snapshot = subprocess.check_output(["ss", "-H", "-lntup"], text=True, timeout=10,
                                           stderr=subprocess.DEVNULL)
        listeners, exposed = sockets(snapshot, pid)
        if "iperf3" in exposed:
            print("[RISK] iperf3 在非回环地址监听，请检查用途")
            failed += 1
        if "panel" in exposed:
            print("[WARN] 常见面板端口在非回环地址监听，请确认访问范围")
        if not pid:
            raise ValueError
    except NODE_ERRORS:
        print("[RISK] 无法核对监听归属，请检查 ss 和 sing-box 主进程")
        listeners = None
        failed += 1
    try:
        outbound = bindings.strip_bindings(config_gen.read_base(root / "config.json"))
        if set(outbound) - set(bindings.node_map(root / "meta")):
            print("[RISK] 主配置存在缺少节点元数据的出口绑定")
            failed += 1
    except NODE_ERRORS:
        print("[RISK] 主配置或节点出口绑定异常")
        failed += 1
        outbound = {}
    try:
        counts = log_counts(log_dir / "error.log")
    except OSError:
        print("[WARN] 无法读取错误日志")
        counts = Counter()
    if counts["flow mismatch"] or counts["REALITY: processed invalid connection"]:
        print(f"[WARN] 最近 256 KiB 日志内流控不匹配 {counts['flow mismatch']} 次，"
              f"无效握手 {counts['REALITY: processed invalid connection']} 次")
    names = {p.name for p in (root / "meta").glob("*.json")}
    # A custom config fragment without sb-kit metadata need not define a node.
    names.update(p.name for p in (root / "conf").glob("*.json") if bindings.TAG.fullmatch(p.stem))
    bad = 0
    for index, name in enumerate(sorted(names), 1):
        tag = Path(name).stem
        label = tag if bindings.TAG.fullmatch(tag) else f"未知节点 #{index}"
        conf, meta = root / "conf" / name, root / "meta" / name
        problems, warnings, notes = [], [], []
        for path, what in ((meta, "元数据"), (conf, "入站配置")):
            if path.is_symlink() or not path.is_file():
                problems.append(f"{what}缺失或非普通文件")
        if not problems:
            try:
                record = config_gen.read_node_meta(meta)
                inbound, = json.loads(conf.read_text(encoding="utf-8"))["inbounds"]
                inspect_node(record, inbound, listeners, outbound, problems, warnings, notes, probe)
            except NODE_ERRORS:
                problems.append("配置或元数据格式异常")
        if counts[tag]:
            warnings.append(f"最近 256 KiB 日志内有 {counts[tag]} 条错误")
        if problems:
            bad += 1
        status = "RISK" if problems else "WARN" if warnings else "OK"
        details = "，".join(problems + warnings + notes) or "配置与监听正常"
        print(f"[{status}] {label}  {details}")
    print(f"节点共 {len(names)} 个，异常 {bad} 个")
    if not names:
        print("[RISK] 未发现节点")
    return int(bool(failed or bad or not names))


if __name__ == "__main__":
    try:
        sys.exit(audit(Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3]), sys.argv[4:] == ["--probe"]))
    except NODE_ERRORS:
        sys.exit("[RISK] 无法完成本地节点检查，请核对服务、目录及权限")
