"""Reconcile per-node source addresses without putting terminal routes ahead of policy."""
import argparse
import copy
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

PREFIX = "sbkit-bind-"
TAG = re.compile(r"(?:vless-reality|hy2|naive|anytls|ss2022|socks)-[1-9][0-9]{0,4}\Z")
ALLOW = {"sbkit-cn-builtin-allow", "sbkit-cn-user-allow"}


def address(value, listen=False):
    if not isinstance(value, str) or "%" in value or "/" in value:
        raise ValueError("请指定单个 IPv4 或 IPv6 地址")
    ip = ipaddress.ip_address(value)
    if ip.is_multicast or (not listen and ip.is_unspecified) or getattr(ip, "ipv4_mapped", None):
        raise ValueError("无效的绑定地址")
    return str(ip)


def check_local(ips):
    if not ips:
        return
    if sys.platform.startswith("linux"):
        data = subprocess.check_output(["ip", "-j", "address", "show"], timeout=8)
        local = {str(ipaddress.ip_address(info["local"])) for nic in json.loads(data)
                 for info in nic.get("addr_info", []) if info.get("local")
                 and not info.get("tentative") and not info.get("dadfailed")}
        missing = sorted(ips - local)
        if missing:
            raise ValueError("未在本机网卡找到地址 " + ", ".join(missing))
    else:
        for ip in ips:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.bind((ip, 0))


def guards(bindings):
    # Match only the configured address family, including when a domain has A and AAAA.
    rules = []
    for version in (4, 6):
        tags = sorted(t for t, ip in bindings.items() if ipaddress.ip_address(ip).version == version)
        if tags:
            rules.extend([
                {"inbound": tags, "action": "resolve", "strategy": f"ipv{version}_only"},
                {"inbound": tags, "ip_version": 10 - version, "action": "reject"},
            ])
    return rules


def apply_bindings(cfg, bindings):
    if not bindings:
        return
    route = cfg.setdefault("route", {})
    if not cfg.get("outbounds") and not route.get("final"):
        raise ValueError("请先配置默认出口，再绑定节点出口")
    for tag, ip in sorted(bindings.items()):
        family = ipaddress.ip_address(ip).version
        cfg.setdefault("outbounds", []).append({
            "type": "direct", "tag": PREFIX + tag, f"inet{family}_bind_address": ip,
        })
    rules = []
    targets = [{"inbound": [tag], "action": "route", "outbound": PREFIX + tag}
               for tag in sorted(bindings)]
    for rule in route.get("rules", []):
        groups = rule.get("rule_set")
        if isinstance(groups, str):
            groups = [groups]
        # Keep allowlist precedence but select the correct source address.
        if (groups and len(groups) == 1 and groups[0] in ALLOW and
                rule.get("action", "route") == "route" and
                set(rule) <= {"rule_set", "outbound", "action"}):
            rules.extend(dict(target, rule_set=groups) for target in targets)
        rules.append(rule)
    pos = 0
    while pos < len(rules) and rules[pos].get("action") == "sniff":
        pos += 1
    rules[pos:pos] = guards(bindings)
    route["rules"] = rules + targets


def strip_bindings(cfg):
    """Only remove an intact, recognizable managed group, including its companion rules."""
    current = {}
    keep = []
    for obj in cfg.get("outbounds", []):
        if not isinstance(obj, dict):
            raise ValueError("无效的出站配置")
        name = obj.get("tag", "")
        if not name.startswith(PREFIX):
            keep.append(obj)
            continue
        tag = name[len(PREFIX):]
        if not TAG.fullmatch(tag) or tag in current or obj.get("type") != "direct":
            raise ValueError("手工出站与 sb-kit 绑定命名冲突")
        ip = address(obj.get("inet4_bind_address") or obj.get("inet6_bind_address"))
        if set(obj) != {"type", "tag", f"inet{ipaddress.ip_address(ip).version}_bind_address"}:
            raise ValueError(f"{name} 已被手工修改，请先核对")
        current[tag] = ip
    rules = cfg.get("route", {}).get("rules", [])
    if not current:
        if any(str(r.get("outbound", "")).startswith(PREFIX) for r in rules):
            raise ValueError("存在无对应出站的节点绑定规则")
        return {}
    guard_rules = guards(current)

    def normalized(r):
        obj = dict(r)
        for key in ("inbound", "rule_set"):
            if isinstance(obj.get(key), str):
                obj[key] = [obj[key]]
        obj.setdefault("action", "route")
        return obj
    cfg["outbounds"] = keep
    cfg["route"]["rules"] = [r for r in rules if not str(r.get("outbound", "")).startswith(PREFIX)
                              and normalized(r) not in guard_rules]
    expected = copy.deepcopy(cfg)
    apply_bindings(expected, current)
    if list(map(normalized, expected["route"]["rules"])) != list(map(normalized, rules)):
        raise ValueError("绑定路由顺序或内容已改变，保留原配置，请先核对")
    return current


def node_map(directory):
    return {p.stem: p for p in directory.glob("*.json") if TAG.fullmatch(p.stem)}


def read_addresses(paths, validate=False):
    bindings = {}
    ips = set()
    for tag, path in paths.items():
        if path.is_symlink():
            raise ValueError(f"节点元数据为链接 {path.name}")
        m = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(m, dict) or m.get("tag") != tag:
            raise ValueError(f"节点标记不匹配 {path.name}")
        if m.get("outbound_ip"):
            bindings[tag] = address(m["outbound_ip"])
            ips.add(bindings[tag])
        if m.get("listen_ip"):
            ip = address(m["listen_ip"], listen=True)
            if not ipaddress.ip_address(ip).is_unspecified:
                ips.add(ip)
    if validate:
        check_local(ips)
    return bindings


def prepare(config, live_meta, stage, delta=False, remove="", offline=False):
    live = node_map(live_meta)
    paths = live.copy() if delta else {}
    if remove:
        paths.pop(remove, None)
    paths.update(node_map(stage / "meta"))
    wanted = read_addresses(paths, not offline)
    if not config.is_file():
        if wanted:
            raise ValueError("缺少主配置，不能设置节点出口")
        return
    if config.is_symlink():
        raise ValueError("主配置是符号链接，已取消操作")
    backup = stage / "orig-config.json"
    shutil.copy2(config, backup)
    cfg = json.loads(backup.read_text(encoding="utf-8"))
    original = copy.deepcopy(cfg)
    old = strip_bindings(cfg)
    # Removing a node keeps its metadata until firewall cleanup succeeds.
    # A retry may therefore see an already removed binding for this tag.
    previous = read_addresses(live)
    if remove and remove not in paths and remove not in old:
        previous.pop(remove, None)
    if old != previous:
        raise ValueError("现有节点出口与元数据不一致，请先核对主配置")
    apply_bindings(cfg, wanted)
    dest = stage / "config.json"
    if cfg == original:
        shutil.copy2(backup, dest)
    else:
        dest.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("config", type=Path)
    parser.add_argument("live", type=Path)
    parser.add_argument("stage", type=Path)
    parser.add_argument("--delta", action="store_true")
    parser.add_argument("--remove", default="")
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    try:
        prepare(args.config, args.live, args.stage, args.delta, args.remove, args.offline)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"节点地址或配置检查失败，未发布变更。{exc}")
