#!/usr/bin/env python3
"""Plan managed-node edits in an isolated copy. Only the shell publishes it."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
from bindings import address
import config_gen as gen


SNAPSHOT_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}")
CHANGE_FIELDS = {"port", "ip", "listen_ip", "outbound_ip", "remark"}
ADD_FIELDS = CHANGE_FIELDS | {"proto", "country", "sni", "domain"}
NETWORKS = {"socks": "tu", "ss2022": "tu", "naive": "tu", "hy2": "u",
            "vless-reality": "t", "anytls": "t"}


class PlanError(Exception):
    """Error safe to display without printing node secrets or user input."""


def check(condition, message):
    if not condition:
        raise PlanError(message)


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result, "JSON 对象中有重复字段")
        result[key] = value
    return result


def read_json(path):
    check(path.is_file() and not path.is_symlink(), "需要普通文件，不支持符号链接")
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)


def load_nodes(tree):
    """A node is owned only when its metadata and inbound agree."""
    nodes = {}
    for path in sorted((tree / "meta").glob("*.json")):
        check(not path.is_symlink() and path.is_file(), "元数据文件类型异常")
        meta = gen.read_node_meta(path)
        tag = meta["tag"]
        conf = read_json(tree / "conf" / path.name)
        entries = conf.get("inbounds", [])
        check(len(entries) == 1 and entries[0].get("tag") == tag
              and entries[0].get("listen_port") == meta["port"],
              f"{tag} 的配置与元数据不一致，请先核对")
        nodes[tag] = {"conf": conf, "meta": meta}
    return nodes


def private_directory(directory, create=False):
    parent = directory.parent
    if create:
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if not parent.exists() and not parent.is_symlink():
        return False
    info = parent.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022,
          "备份目录归属或权限异常")
    if create:
        directory.mkdir(mode=0o700, exist_ok=True)
    if not directory.exists() and not directory.is_symlink():
        return False
    info = directory.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
          and stat.S_IMODE(info.st_mode) == 0o700, "快照目录必须归当前用户所有且权限为 0700")
    return True


def digest(nodes):
    data = json.dumps(nodes, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def tree_digest(tree):
    # Directory exchange also carries operator files. Abort if they changed
    # between copying the live tree and publishing the candidate.
    files = {}
    for sub in ("conf", "meta"):
        folder = tree / sub
        for path in [folder, *sorted(folder.rglob("*"))]:
            info = path.lstat()
            value = ""
            if stat.S_ISREG(info.st_mode):
                value = hashlib.sha256(path.read_bytes()).hexdigest()
            elif stat.S_ISLNK(info.st_mode):
                value = os.readlink(path)
            else:
                check(stat.S_ISDIR(info.st_mode), "节点目录含特殊文件，已取消操作")
            files[str(path.relative_to(tree))] = [info.st_mode, info.st_uid, info.st_gid, value]
    return digest(files)


def save_snapshot(directory, nodes):
    private_directory(directory, create=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"{stamp}-{secrets.token_hex(6)}"
    payload = {"version": 1, "nodes": nodes, "sha256": digest(nodes)}
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        file = Path(tmp) / "snapshot.json"
        gen.atomic_write_json(file, payload, 0o600)
        with file.open("rb") as handle:
            os.fsync(handle.fileno())
        os.link(file, directory / f"{name}.json")
    return name


def load_snapshot(directory, name):
    check(SNAPSHOT_ID.fullmatch(name) and private_directory(directory), "无效的快照 ID 或快照目录")
    path = directory / f"{name}.json"
    check(path.is_file() and not path.is_symlink(), "快照不存在或文件类型异常")
    info = path.lstat()
    check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
          "快照文件必须归当前用户所有且权限为 0600")
    data = read_json(path)
    nodes = data.get("nodes")
    check(data.get("version") == 1 and isinstance(nodes, dict)
          and data.get("sha256") == digest(nodes), "快照版本或校验值不匹配")
    for tag, item in nodes.items():
        meta = item["meta"]
        check(meta["proto"] in gen.PROTO_LABELS and type(meta["port"]) is int
              and 1 <= meta["port"] <= 65535 and tag == f"{meta['proto']}-{meta['port']}",
              "快照节点标识无效")
    return nodes


def validate_fields(row, action):
    allowed = {"add": ADD_FIELDS, "change": CHANGE_FIELDS | {"tag"}, "del": {"tag"}}
    check(action in allowed, "action 仅支持 add、change、del")
    if "bind_ip" in row:
        fields = {"ip", "listen_ip", "outbound_ip"}
        check(not (row.keys() & fields), "bind_ip 与 ip、listen_ip、outbound_ip 不能同时指定")
        row.update(dict.fromkeys(fields, row.pop("bind_ip")))
    check(row.keys() <= allowed[action], "存在不支持的字段，白名单、端口跳跃等请使用单节点命令")
    for key, value in row.items():
        if key == "port":
            check(type(value) is int and 1 <= value <= 65535, "port 必须为 1–65535 的整数")
        else:
            check(isinstance(value, str) and value == value.strip() and value.isprintable(),
                  f"{key} 必须为不含控制字符、首尾空格的字符串")
            if key in ("ip", "listen_ip", "outbound_ip") and (key == "ip" or value):
                try:
                    row[key] = address(value, listen=key == "listen_ip")
                except ValueError:
                    raise PlanError(f"{key} 需要有效 IP 地址") from None
    if action == "add":
        check({"proto", "port", "ip"} <= row.keys(), "add 需要 proto、port 和 ip")
        proto = row["proto"]
        check(proto in gen.PROTO_LABELS, "未知协议，请使用完整协议名")
        for key, protocols in (("domain", {"hy2", "anytls", "naive"}), ("sni", {"vless-reality"})):
            if proto in protocols:
                check(bool(row.get(key)), f"{proto} 需要 {key}，其他证书方式请使用单节点命令")
                row[key] = gen.normalize_domain(row[key])
            else:
                check(key not in row, f"{proto} 不支持 {key}")
    elif action == "change":
        check(len(row) > 1, "change 需要指定要修改的字段")


def apply_row(nodes, row, args):
    check(isinstance(row, dict), "需要 JSON 对象")
    action = row.pop("action", None)
    validate_fields(row, action)
    if action == "add":
        row.setdefault("country", "VPS")
        tag, conf, meta = gen.build_inbound_and_meta(
            sb_ver=args.version, sb_bin=args.binary, state_dir=args.state, **row)
    else:
        tag = row.pop("tag", None)
        check(tag in nodes, "找不到指定 tag 的托管节点")
        old = nodes.pop(tag)
        if action == "del":
            return
        if row.keys() <= {"remark", "ip"}:
            # Never reinterpret credentials or change a custom listener for an export-only edit.
            conf, meta = old["conf"], dict(old["meta"], **row)
        else:
            # The preceding row might have added, moved or edited this node.
            # Pass that exact inbound to the generator's custom-config check.
            previous = args.tree / "previous"
            gen.atomic_write_json(previous / f"{tag}.json", old["conf"], 0o600)
            tag, conf, meta = gen.rebuild_from_meta(
                old["meta"], previous, args.state, args.version, args.binary, **row)
    check(tag not in nodes, f"{tag} 已存在")
    nodes[tag] = {"conf": conf, "meta": meta}


def batch(args, before):
    rows = read_json(Path(args.input))
    check(isinstance(rows, list) and rows, "批量文件需要非空 JSON 数组")
    nodes = before.copy()
    for index, row in enumerate(rows, 1):
        try:
            apply_row(nodes, row, args)
        except PlanError as exc:
            raise PlanError(f"第 {index} 项：{exc}") from None
        except (ValueError, TypeError, KeyError, OSError):
            raise PlanError(f"第 {index} 项：生成失败，请核对配置和地址") from None
    return nodes


def sockets(nodes):
    owners = {}
    for tag, node in nodes.items():
        meta = node["meta"]
        for network in NETWORKS[meta["proto"]]:
            key = (network, meta["port"])
            check(key not in owners, f"{tag} 与其他节点端口冲突")
            owners[key] = tag
    return owners


def guards(nodes):
    return {tag: (node["conf"], {k: v for k, v in node["meta"].items() if k != "remark"})
            for tag, node in nodes.items() if node["meta"].get("whitelist") or node["meta"].get("hop_range")}


def prepare(args):
    tree = args.tree
    before = load_nodes(tree)
    (tree / "original").write_text(tree_digest(tree))
    after = (batch(args, before) if args.command == "batch"
             else load_snapshot(args.snapshots, args.input))
    check(guards(before) == guards(after), "白名单或跳跃节点仅可修改备注，其他变更请使用单节点命令")
    new_ports = sorted(sockets(after).keys() - sockets(before).keys())
    for node in after.values():
        hop = node["meta"].get("hop_range")
        if hop:
            low, high = map(int, re.split("[:-]", hop))
            check(not any(net == "u" and low <= p <= high for net, p in new_ports),
                  "新增端口和已有 UDP 跳跃区间冲突")
    (tree / "ports").write_text("".join(f"{net} {p}\n" for net, p in new_ports))
    runtime = False
    for tag in sorted(before.keys() | after.keys()):
        old, new = before.get(tag), after.get(tag)
        if old == new:
            continue
        conf = tree / "conf" / f"{tag}.json"
        meta = tree / "meta" / f"{tag}.json"
        if old is None:
            check(not os.path.lexists(conf) and not os.path.lexists(meta),
                  f"{tag} 与已有文件冲突，已保留原文件")
        if new is None:
            print(f"- 删除 {tag}")
            conf.unlink()
            meta.unlink()
            runtime = True
            continue
        if old is None or old["conf"] != new["conf"]:
            gen.atomic_write_json(conf, new["conf"], 0o640)
            if os.geteuid() == 0:
                os.chown(conf, 0, conf.parent.stat().st_gid)
            runtime = True
        if old and old["meta"].get("outbound_ip", "") != new["meta"].get("outbound_ip", ""):
            runtime = True  # Outbound selection lives in the base config, not the inbound.
        gen.atomic_write_json(meta, new["meta"], 0o600)
        if old is None:
            print(f"+ 新增 {tag}")
        else:
            changed = [key for key in sorted(CHANGE_FIELDS)
                       if old["meta"].get(key) != new["meta"].get(key)]
            if old["conf"] != new["conf"]:
                changed.append("节点配置")
            print(f"~ 修改 {tag} ({', '.join(changed) or '元数据'})")
    check(load_nodes(tree) == after, "暂存节点校验失败")
    if before != after:
        (tree / ("runtime" if runtime else "metadata")).touch()
    print(f"托管节点 {len(before)} → {len(after)}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("save", "list", "batch", "restore"))
    parser.add_argument("--snapshots", type=Path, required=True)
    parser.add_argument("--tree", type=Path)
    parser.add_argument("--state", type=Path)
    parser.add_argument("--version")
    parser.add_argument("--binary")
    parser.add_argument("--input")
    args = parser.parse_args()
    if args.command == "list":
        if private_directory(args.snapshots):
            for file in sorted(args.snapshots.glob("*.json"), reverse=True):
                if SNAPSHOT_ID.fullmatch(file.stem) and not file.is_symlink() and file.is_file():
                    print(file.stem)
    elif args.command == "save":
        nodes = load_nodes(args.tree)
        if args.input:
            check(tree_digest(args.tree) == Path(args.input).read_text(), "原节点或手工文件已变化，请重新预览")
        print(save_snapshot(args.snapshots, nodes))
    else:
        prepare(args)


if __name__ == "__main__":
    try:
        main()
    except PlanError as error:
        sys.exit(f"错误：{error}")
    except (KeyError, TypeError, AttributeError, ValueError, OSError, IndexError):
        sys.exit("错误：无法读取或校验批量文件、节点或快照，请核对内容、权限与磁盘空间")
