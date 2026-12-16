#!/usr/bin/env bash
# Real config/metadata/route publication with mock systemd and local addresses only.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=/dev/null
source "$root/sbctl.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export SB_DIR="$work/etc" SB_BIN="$work/core" SB_STATE_DIR="$work/state" SB_UNIT="$work/units/sing-box.service"
export SB_CONF_DIR="$SB_DIR/conf" SB_META_DIR="$SB_DIR/meta" SB_CONFIG="$SB_DIR/config.json"
export SB_RULES_DIR="$SB_DIR/rules" NFT_DIR="$work/nft" SB_BACKUP_ROOT="$work/backup"
mkdir -p "$SB_CONF_DIR" "$SB_META_DIR" "$SB_STATE_DIR" "$SB_RULES_DIR"
echo '#!/bin/sh' >"$SB_BIN"
echo 'echo sing-box version 1.14.4' >>"$SB_BIN"
chmod 700 "$SB_BIN"
: >"$work/events"
need_root() { :; }
acquire_lock() { :; }
is_port_busy() { return 1; }
is_staging_copy() { return 1; }
chown() { :; }
apply_node_firewall() { echo firewall >>"$work/events"; }
remove_node_firewall() { echo remove >>"$work/events"; }
systemctl() {
  case "$1" in
    is-active) [[ -f "$work/active" ]] ;;
    stop) rm -f "$work/active" ;;
    *) return 1 ;;
  esac
}
validate_config() { echo check >>"$work/events"; }
validate_and_restart() {
  echo restart >>"$work/events"
  if [[ -e "$work/reject" ]]; then rm "$work/reject"; return 1; fi
  touch "$work/active"
}
run() { main "$@" >"$work/output"; }
reject() {
  if run "$@" 2>"$work/error"; then echo "operation should have failed" >&2; exit 1; fi
}
python3 "$LIB_DIR/config_gen.py" base-config --out "$SB_CONFIG"
cp "$SB_CONFIG" "$work/base"
run a socks --port 27101 --bind-ip 127.0.0.1 --country US --non-interactive
grep -q '"inet4_bind_address": "127.0.0.1"' "$SB_CONFIG"
grep -q '"listen": "127.0.0.1"' "$SB_CONF_DIR/socks-27101.json"
run nodes
grep -q 'socks-27101' "$work/output"
if grep -Eq 'password|socks5://' "$work/output"; then exit 1; fi
reject a socks --port 27102 --bind-ip 192.0.2.17 --non-interactive --country US
[[ ! -e "$SB_META_DIR/socks-27102.json" ]]
cp "$SB_CONFIG" "$work/original"
cp "$SB_CONF_DIR/socks-27101.json" "$work/orig-node"
: >"$work/events"
run c socks-27101 --remark renamed
run c socks-27101 --ip 192.0.2.1
cmp "$SB_CONFIG" "$work/original"
cmp "$SB_CONF_DIR/socks-27101.json" "$work/orig-node"
[[ ! -s "$work/events" ]]
grep -q renamed "$SB_META_DIR/socks-27101.json"
touch "$work/reject"
reject c socks-27101 --port 27103
cmp "$SB_CONFIG" "$work/original"
cmp "$SB_CONF_DIR/socks-27101.json" "$work/orig-node"
[[ ! -f "$SB_META_DIR/socks-27103.json" ]]
run c socks-27101 --port 27103
grep -q sbkit-bind-socks-27103 "$SB_CONFIG"
if grep -q sbkit-bind-socks-27101 "$SB_CONFIG"; then exit 1; fi
rm -f "$work/active"
run c socks-27103 --clear-outbound-ip --clear-listen-ip
cmp "$SB_CONFIG" "$work/base"
[[ ! -f "$work/active" ]]
run c socks-27103 --bind-ip 127.0.0.1
run d socks-27103
cmp "$SB_CONFIG" "$work/base"
[[ ! -f "$work/active" ]]
run a socks --bind-ip 2001:db8::42 --port 29000 --country US --generate-only --out-dir "$work/preview"
grep -q '"inet6_bind_address": "2001:db8::42"' "$work/preview/config.json"
grep -q '\[2001:db8::42\]:29000' "$work/output"
echo 'address binding, remark, rollback, preview and deletion OK'
