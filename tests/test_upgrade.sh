#!/usr/bin/env bash
# Exercise the real downloader, candidate, publication and rollback with
# synthetic release files and a recorded service lifecycle. No root/network.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=../sbctl.sh
source "$repo/sbctl.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export TMPDIR="$work/tmp"
SB_DIR="$work/etc"; SB_CONFIG="$SB_DIR/config.json"; SB_CONF_DIR="$SB_DIR/conf"
SB_BIN="$work/bin/sing-box"
events="$work/events"
mkdir -p "$TMPDIR" "$SB_CONF_DIR" "$work/bin" "$work/release"
echo '{}' >"$SB_CONFIG"
echo '{}' >"$SB_CONF_DIR/node.json"

fail() { echo "FAIL: $*" >&2; cat "$events" >&2; exit 1; }
need_root() { :; }
acquire_lock() { :; }
is_staging_copy() { return 1; }
detect_arch() { echo amd64; }
fix_runtime_perms() { :; }
sleep() { :; }
run_as_service_user() {
  [[ "$*" == "$1 check -c $SB_CONFIG -C $SB_CONF_DIR" ]] || return 1
  if [[ "$1" != "$SB_BIN" ]]; then
    # The old file must still be in place when the candidate is validated.
    cmp -s "$SB_BIN" "$work/old" || return 1
    [[ "$1" == "$SB_BIN".* && -x "$1" ]] || return 1
  fi
  printf 'check %s\n' "$("$1" version)" >>"$events"
  "$@"
}
systemctl() {
  case "$*" in
    'show -p ActiveState --value sing-box.service')
      [[ "$scenario" != bus-failed ]] || return 1
      cat "$work/state" ;;
    'restart sing-box')
      local current
      current=$(sb_version)
      echo "restart $current" >>"$events"
      if [[ "$scenario" == fail-all || ( "$scenario" == fail-new && "$current" == 1.14.4 ) ]]; then
        echo failed >"$work/state"
        return 1
      fi
      echo active >"$work/state" ;;
    'is-active --quiet sing-box') grep -Fxq active "$work/state" ;;
    *) echo "unexpected $*" >>"$events"; return 1 ;;
  esac
}
download_release_file() {
  case "$1" in
    https://api.github.com/repos/SagerNet/sing-box/releases/*) cp "$work/metadata" "$2" ;;
    mock://archive) echo download >>"$events"; cp "$work/archive.tar.gz" "$2" ;;
    *) return 1 ;;
  esac
}
cat >"$work/old" <<'CORE'
#!/bin/sh
case "$1" in
  version) echo "sing-box version 1.13.14" ;;
  check) exit 0 ;;
  *) exit 1 ;;
esac
CORE
cat >"$work/release/sing-box" <<'CORE'
#!/bin/sh
case "$1" in
  version) echo "sing-box version 1.14.4" ;;
  check) [ "$scenario" != reject ] ;;
  *) exit 1 ;;
esac
CORE
chmod 755 "$work/old" "$work/release/sing-box"
tar -czf "$work/archive.tar.gz" -C "$work/release" sing-box
sha=$(sha256sum "$work/archive.tar.gz" | awk '{print $1}')
printf '{"tag_name":"v1.14.4","assets":[{"name":"sing-box-1.14.4-linux-amd64.tar.gz","digest":"sha256:%s","browser_download_url":"mock://archive"}]}\n' "$sha" >"$work/metadata"

export scenario
run_update() {
  local state=$1 expected=$3 rc=0
  scenario=$2
  shift 3
  : >"$events"
  echo "$state" >"$work/state"
  cp "$work/old" "$SB_BIN"
  if [[ "$scenario" == current ]]; then cp "$work/release/sing-box" "$SB_BIN"; fi
  main u "$@" >"$work/output" 2>&1 || rc=$?
  if [[ "$rc" != "$expected" ]]; then cat "$work/output" >&2; fail "$scenario returned $rc"; fi
  [[ -z "$(ls -A "$TMPDIR")" ]] || fail "leaked download directory"
  if compgen -G "$SB_BIN.*" >/dev/null; then fail "leaked candidate or backup"; fi
}
for previous in active inactive; do
  run_update "$previous" current 0
  [[ ! -s "$events" ]] || fail "reinstalled the current version"
  run_update "$previous" current 0 --force v1.14.4
  [[ $(cat "$events") == download ]] || fail "forced verification restarted an identical binary"
  run_update "$previous" reject 1
  [[ $(cat "$events") == $'download\ncheck sing-box version 1.14.4' ]] || fail "restarted after candidate rejection"
  cmp "$work/old" "$SB_BIN"
  [[ $(cat "$work/state") == "$previous" ]] || fail "changed state after rejection"
  run_update "$previous" accept 0 1.14.4
  cmp "$work/release/sing-box" "$SB_BIN"
  expected=$'download\ncheck sing-box version 1.14.4'
  if [[ "$previous" == active ]]; then expected+=$'\nrestart 1.14.4'; fi
  [[ $(cat "$events") == "$expected" && $(cat "$work/state") == "$previous" ]] || fail "changed state or restarted unnecessarily"
done
run_update active bus-failed 1
cmp "$work/old" "$SB_BIN"
if grep -q '^restart' "$events"; then fail "restarted without knowing service state"; fi
run_update active fail-new 1
cmp "$work/old" "$SB_BIN"
[[ $(grep '^restart' "$events") == $'restart 1.14.4\nrestart 1.13.14' ]] || fail "did not restart the restored version"
[[ $(cat "$work/state") == active ]] || fail "did not recover the old service"
run_update active fail-all 1
cmp "$work/old" "$SB_BIN"
grep -q '原核心已恢复，但服务重启失败' "$work/output" || fail "misreported an unsuccessful rollback"
echo "core upgrade and rollback OK"
