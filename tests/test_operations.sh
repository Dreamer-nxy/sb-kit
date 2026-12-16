#!/usr/bin/env bash
# Simulate systemd, ss, renameat2 and base publication. No root or network needed.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/sbctl.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/operations.sh"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export SB_DIR="$WORK/etc" SB_BACKUP_ROOT="$WORK/backups" SB_STATE_DIR="$WORK/state"
export SB_CONF_DIR="$SB_DIR/conf" SB_META_DIR="$SB_DIR/meta" SB_CONFIG="$SB_DIR/config.json"
export SB_BIN="$WORK/bin" SB_GROUP=test LIB_DIR="$ROOT/lib"
mkdir -p "$SB_CONF_DIR" "$SB_META_DIR" "$SB_STATE_DIR"
echo original > "$SB_CONFIG"
touch "$SB_BIN" "$WORK/events" "$WORK/active"
chmod 700 "$SB_BIN"
file="$WORK/batch.json"
snapshots="$SB_BACKUP_ROOT/snapshots"

need_root() { :; }
acquire_lock() { :; }
require_managed_installation() { :; }
chown() { :; }
sb_version() { echo 1.14.4; }
ss() {
  if [[ -f "$WORK/busy" && "$1" == -tlnH ]]; then echo 'LISTEN 0 20 *:30501 *:*'; fi
}
run_as_service_user() {
  [[ "$2" == check && -f "$4" && -d "$6" ]] || return 1
  echo check >> "$WORK/events"
  [[ ! -f "$WORK/fail-check" ]]
}
systemctl() {
  case "$1" in
    show) if [[ -e "$WORK/active" ]]; then echo active; else echo inactive; fi ;;
    stop) echo stop >> "$WORK/events"; rm -f "$WORK/active" ;;
    *) return 1 ;;
  esac
}
validate_and_restart() {
  echo restart >> "$WORK/events"
  touch "$WORK/active"
  if [[ -e "$WORK/fail-restart" ]]; then
    rm "$WORK/fail-restart" "$WORK/active"
    return 1
  fi
}
prepare_node_base() {
  cp "$SB_CONFIG" "$1/orig-config.json" || return 1
  echo candidate >"$1/config.json"
}
publish_node_base() {
  cp "$1/config.json" "$SB_CONFIG" && [[ ! -e "$WORK/fail-base" ]]
}
restore_node_base() { cp "$1/orig-config.json" "$SB_CONFIG"; }
exchange_regen_dirs() {
  local dir
  for dir in meta conf; do
    if [[ "$dir" == conf && "$2" == meta-only ]]; then continue; fi
    mv "$SB_DIR/$dir" "$1/temp" && mv "$1/$dir" "$SB_DIR/$dir" && mv "$1/temp" "$1/$dir" || return 1
  done
}
run_ctl() { ( "$@" ) >"$WORK/last" 2>&1; }
reject() {
  if run_ctl "$@"; then echo "expected rejection: $*" >&2; exit 1; fi
}
save_input() { printf '%s\n' "$1" >"$file"; }
save_input '[{"action":"add","proto":"socks","ip":"192.0.2.1","port":30501,"remark":"private-note"},
             {"action":"add","proto":"ss2022","ip":"192.0.2.2","port":30502}]'
run_ctl cmd_batch "$file" --dry-run || { cat "$WORK/last"; exit 1; }
grep -q '新增 socks-30501' "$WORK/last"
! grep -q private-note "$WORK/last" || exit 1
[[ ! -e "$snapshots" && ! -e "$SB_CONF_DIR/socks-30501.json" && "$(cat "$WORK/events")" == check ]]

for fault in fail-check busy fail-base fail-restart; do
  touch "$WORK/$fault"
  reject cmd_batch "$file"
  rm -f "$WORK/$fault"
  [[ ! -e "$SB_META_DIR/socks-30501.json" && ! -e "$SB_CONF_DIR/ss2022-30502.json" ]]
  [[ "$(cat "$SB_CONFIG")" == original && -e "$WORK/active" ]]
done
[[ "$(grep -c restart "$WORK/events")" == 2 ]]

: >"$WORK/events"
echo '{}' >"$SB_CONF_DIR/manual.json"
run_ctl cmd_batch "$file" || { cat "$WORK/last"; exit 1; }
[[ "$(grep -c restart "$WORK/events")" == 1 ]]
[[ -f "$SB_META_DIR/socks-30501.json" && -f "$SB_CONF_DIR/ss2022-30502.json" ]]
reject cmd_batch "$file"
snapshot=$(cmd_snapshot save)
cmd_snapshot list | grep -Fx "$snapshot" >/dev/null
cp "$SB_META_DIR/socks-30501.json" "$WORK/old"
: > "$WORK/events"
save_input '[{"action":"change","tag":"socks-30501","remark":"renamed"}]'
run_ctl cmd_batch "$file"
grep -q renamed "$SB_META_DIR/socks-30501.json"
run_ctl cmd_snapshot restore "$snapshot" --dry-run
grep -q renamed "$SB_META_DIR/socks-30501.json"
run_ctl cmd_snapshot restore "$snapshot"
cmp "$WORK/old" "$SB_META_DIR/socks-30501.json"
[[ ! -s "$WORK/events" ]]
save_input '[{"action":"del","tag":"socks-30501"},{"action":"del","tag":"missing"}]'
reject cmd_batch "$file"
cmp "$WORK/old" "$SB_META_DIR/socks-30501.json"
save_input '[{"action":"change","tag":"socks-30501","port":30510},{"action":"del","tag":"ss2022-30502"}]'
rm "$WORK/active"
run_ctl cmd_batch "$file"
[[ -f "$SB_CONF_DIR/socks-30510.json" && ! -f "$SB_META_DIR/ss2022-30502.json" ]]
echo 'updated' > "$SB_CONF_DIR/manual.json"
run_ctl cmd_snapshot restore "$snapshot"
cmp "$WORK/old" "$SB_META_DIR/socks-30501.json"
[[ "$(cat "$SB_CONF_DIR/manual.json")" == updated && ! -e "$WORK/active" ]]
if grep -q restart "$WORK/events"; then exit 1; fi
rm "$SB_CONF_DIR/manual.json"
touch "$WORK/active"
save_input '[{"action":"del","tag":"socks-30501"},{"action":"del","tag":"ss2022-30502"}]'
run_ctl cmd_batch "$file"
[[ ! -e "$WORK/active" && ! -f "$SB_META_DIR/socks-30501.json" ]]
run_ctl cmd_snapshot restore "$snapshot"
cmp "$WORK/old" "$SB_META_DIR/socks-30501.json"
[[ ! -e "$WORK/active" ]]
reject cmd_snapshot restore "../$snapshot"
echo '{}' > "$snapshots/$snapshot.json"
reject cmd_snapshot restore "$snapshot"
reject cmd_snapshot restore
reject cmd_batch
reject cmd_batch "$file" --bogus
if compgen -G "$SB_DIR/.nodes.*" >/dev/null; then echo "staging directory leaked"; exit 1; fi
echo "batch, preview and snapshot lifecycle tests passed"
