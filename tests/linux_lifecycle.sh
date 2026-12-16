#!/usr/bin/env bash
# Run as root on a disposable systemd VM. This test uses the public installer
# and the installed sb CLI, and checks the running service and kernel rules.
set -euo pipefail

version=${1:?usage: linux_lifecycle.sh SING_BOX_VERSION}
repo=$(cd "$(dirname "$0")/.." && pwd)
ctl=/usr/local/bin/sb
legacy_ctl=/usr/local/bin/sbctl
core=/usr/local/bin/sing-box
service=sing-box.service
config=/etc/sing-box
guard=sbkit_wl_socks_39183
failed_guard=sbkit_wl_socks_39184
dropin=/etc/systemd/system/${failed_guard}.service.d

fail() { echo "FAIL: $*" >&2; exit 1; }
listening() { [[ -n "$(ss -H -lnt "sport = :$1")" ]]; }
wait_for_listener() {
  local i
  for ((i=0; i<50; i++)); do
    if listening "$1"; then return 0; fi
    sleep 0.1
  done
  return 1
}
[[ $(id -u) == 0 && -d /run/systemd/system ]] || fail "requires a root shell in a systemd VM"
for path in "$ctl" "$legacy_ctl" "$core" "$config" /var/lib/sing-box /var/log/sing-box /usr/local/lib/sb-kit "$dropin"; do
  [[ ! -e "$path" && ! -L "$path" ]] || fail "expected a fresh VM; found $path"
done
[[ $(systemctl show "$service" -p LoadState --value) == not-found ]] || fail "existing service"

echo "== Install sing-box $version through the sb-kit installer"
bash "$repo/sbctl.sh" install --block-cn --version "$version" --proto socks --port 39182 \
  --ip 127.0.0.1 --no-tune --non-interactive >/dev/null
[[ $("$core" version | awk 'NR==1 {print $3}') == "$version" ]] || fail "installed version"
[[ $(command -v sb) == "$ctl" ]] || fail "sb is not on the command path"
[[ ! -e "$legacy_ctl" && ! -L "$legacy_ctl" ]] || fail "installed an obsolete sbctl entry"
original_version=$(sb v)
[[ "$original_version" == "sb-kit "*" (sing-box: $version)" && $(sb --version) == "$original_version" ]] || fail "version output differs"
[[ $(sb i) == *"socks5://"* && $(sb clash) == *"proxies:"* ]] || fail "short node export commands"
sb s >/dev/null
systemctl is-active --quiet "$service" && listening 39182 || fail "initial listener"
[[ $(systemctl show "$service" -p User --value) == sing-box ]] || fail "runtime user"
[[ -s "$config/rules/geosite-category-netdisk-cn.srs" ]] || fail "fresh install missing CN rules"
systemctl is-active --quiet sbkit-rules-update.timer || fail "fresh install missing update timer"
"$core" check -c "$config/config.json" -C "$config/conf"
SB_RULES_CACHE_DIR="$config/rules" bash "$repo/tests/integration_check.sh" "$core"
fixtures=$(mktemp -d)
trap 'rm -rf "$fixtures"' EXIT
cp "$core" "$fixtures/native-core"

echo "== Sync a new CLI and helper from the checkout while sing-box is serving"
invocation=$(systemctl show "$service" -p InvocationID --value)
node_hash=$(sha256sum "$config/conf/socks-39182.json" "$config/meta/socks-39182.json")
checkout="$fixtures/checkout"
mkdir "$checkout"
cp -R "$repo/lib" "$checkout/lib"
sed -E 's/^SBKIT_VERSION="[^"]+"$/SBKIT_VERSION="91.0.2"/' "$repo/sbctl.sh" >"$checkout/sbctl.sh"
printf '#!/usr/bin/env bash\necho synced-helper-91.0.2\n' >"$checkout/lib/audit.sh"
bash "$checkout/sbctl.sh" cn >/dev/null
bash "$checkout/sbctl.sh" add socks --help >/dev/null
if bash "$checkout/sbctl.sh" misspelled-command >/dev/null 2>&1; then fail "accepted an unknown command"; fi
[[ $("$ctl" --version) == "$original_version" ]] || fail "a read-only or invalid staged command published the candidate"
(cd "$checkout" && "$ctl" sync)
[[ $("$ctl" --version) == "sb-kit 91.0.2 (sing-box: $version)" ]] || fail "sync did not publish the new CLI"
[[ $("$ctl" check) == synced-helper-91.0.2 ]] || fail "sync did not publish the matching helper"
(cd "$fixtures" && bash "$repo/sbctl.sh" sync)
[[ $("$ctl" --version) == "$original_version" ]] || fail "staged sync did not restore the repository version"
[[ $(systemctl show "$service" -p InvocationID --value) == "$invocation" ]] && listening 39182 || fail "sync interrupted the service"
[[ $(sha256sum "$config/conf/socks-39182.json" "$config/meta/socks-39182.json") == "$node_hash" ]] || fail "sync changed the node"

echo "== Preview, apply and restore a node batch with loopback binding"
systemctl reset-failed "$service"
snapshot=$("$ctl" snapshot save)
[[ -n "$snapshot" ]] && "$ctl" snapshot list | grep -Fx "$snapshot" >/dev/null || fail "snapshot not listed"
batch="$fixtures/nodes.json"
cat >"$batch" <<'JSON'
[
  {"action":"add","proto":"socks","port":39190,"ip":"127.0.0.1","listen_ip":"127.0.0.1","outbound_ip":"127.0.0.1"},
  {"action":"add","proto":"socks","port":39191,"ip":"127.0.0.1","listen_ip":"127.0.0.1"}
]
JSON
invocation=$(systemctl show "$service" -p InvocationID --value)
before=$(sha256sum "$config/config.json" "$config"/conf/*.json "$config"/meta/*.json)
"$ctl" batch "$batch" --dry-run
[[ $(systemctl show "$service" -p InvocationID --value) == "$invocation" ]] || fail "preview restarted service"
[[ $(sha256sum "$config/config.json" "$config"/conf/*.json "$config"/meta/*.json) == "$before" ]] || fail "preview wrote changes"
"$ctl" batch "$batch"
[[ $(systemctl show "$service" -p InvocationID --value) != "$invocation" ]] || fail "batch did not restart service"
wait_for_listener 39190 && listening 39191 && listening 39182 || fail "batch listeners"
[[ $(ss -H -lnt "sport = :39190") == *127.0.0.1:39190* ]] || fail "wrong listen address"
grep -Fq 'sbkit-bind-socks-39190' "$config/config.json" || fail "missing source binding"
invocation=$(systemctl show "$service" -p InvocationID --value)
echo '[{"action":"change","tag":"socks-39190","remark":"ci-only"}]' >"$batch"
"$ctl" batch "$batch"
grep -Fq 'ci-only' "$config/meta/socks-39190.json" || fail "remark not saved"
[[ $(systemctl show "$service" -p InvocationID --value) == "$invocation" ]] || fail "remark restarted service"
echo '[{"action":"change","tag":"socks-39190","port":39192},{"action":"del","tag":"socks-39191"}]' >"$batch"
"$ctl" batch "$batch"
[[ $(systemctl show "$service" -p InvocationID --value) != "$invocation" ]] || fail "port move did not restart service"
if listening 39190 || listening 39191; then fail "retired batch port is still live"; fi
wait_for_listener 39192 && grep -Fq 'sbkit-bind-socks-39192' "$config/config.json" || fail "binding lost on port move"
invocation=$(systemctl show "$service" -p InvocationID --value)
"$ctl" snapshot restore "$snapshot" --dry-run
[[ $(systemctl show "$service" -p InvocationID --value) == "$invocation" ]] && listening 39192 || fail "restore preview changed service"
"$ctl" snapshot restore "$snapshot"
[[ $(systemctl show "$service" -p InvocationID --value) != "$invocation" ]] && wait_for_listener 39182 || fail "restore did not activate"
if listening 39192 || grep -Fq 'sbkit-bind-socks-' "$config/config.json"; then fail "binding survived restore"; fi
for port in 39190 39191 39192; do
  [[ ! -e "$config/meta/socks-$port.json" && ! -e "$config/conf/socks-$port.json" ]] || fail "batch node survived restore"
done
[[ $(sha256sum "$config/conf/socks-39182.json" "$config/meta/socks-39182.json") == "$node_hash" ]] || fail "restore changed original node"
grep -Fq 'geosite-category-netdisk-cn' "$config/config.json" || fail "restore removed existing CN policy"
systemctl reset-failed "$service"

echo "== Reject a firewall unit failure and retain the original service"
mkdir -p "$dropin"
printf '[Service]\nExecStartPre=/bin/false\n' >"$dropin/fail-start.conf"
systemctl daemon-reload
if "$ctl" add socks --port 39184 --ip 127.0.0.1 --country US \
    --whitelist 192.0.2.1 --non-interactive >/dev/null; then
  fail "add accepted a failed firewall unit"
fi
[[ ! -e "$config/conf/socks-39184.json" && ! -e "$config/meta/socks-39184.json" ]] || fail "failed node persisted"
if listening 39184; then fail "failed node opened a listener"; fi
systemctl is-active --quiet "$service" && listening 39182 || fail "lost original listener"
rm "$dropin/fail-start.conf"
rmdir "$dropin"
systemctl daemon-reload

echo "== Add a protected node, restart, regenerate and remove it"
"$ctl" a socks --port 39183 --ip 127.0.0.1 --country US \
  --whitelist 192.0.2.1,2001:db8::1 --non-interactive >/dev/null
[[ " $(systemctl show "$service" -p Requires --value) " == *" ${guard}.service "* ]] || fail "missing required guard"
"$ctl" r >/dev/null
systemctl is-active --quiet "${guard}.service" && wait_for_listener 39183 || fail "protected listener"
rules=$(nft list table inet "$guard")
[[ "$rules" == *192.0.2.1* && "$rules" == *2001:db8::1* && "$rules" == *drop* ]] || fail "missing guard rules"
echo "== A cold start must require the existing firewall unit"
systemctl stop "$service" "${guard}.service"
guard_dropin=/etc/systemd/system/${guard}.service.d
mkdir "$guard_dropin"
printf '[Service]\nExecStartPre=/bin/false\n' >"$guard_dropin/fail-start.conf"
systemctl daemon-reload
if systemctl start "$service"; then fail "cold start succeeded without a working guard"; fi
if listening 39183; then fail "protected listener opened after guard failure"; fi
rm "$guard_dropin/fail-start.conf"
rmdir "$guard_dropin"
systemctl daemon-reload
systemctl reset-failed "${guard}.service" "$service"
systemctl start "$service"
wait_for_listener 39183 || fail "listener did not recover with its guard"
"$ctl" c socks-39183 --remark ci-protected >/dev/null

echo "== A failed rebuild must leave both live directories unchanged"
printf '{' >"$config/meta/zz-invalid.json"
before=$(sha256sum "$config"/conf/*.json "$config"/meta/*.json)
if "$ctl" rebuild >/dev/null; then fail "regen accepted corrupt metadata"; fi
[[ $(sha256sum "$config"/conf/*.json "$config"/meta/*.json) == "$before" ]] || fail "regen changed the live files"
rm "$config/meta/zz-invalid.json"
# Fail only the candidate's first start. The rollback must restore the original
# bytes (including whitespace) and start the previous configuration.
main_dropin=/etc/systemd/system/sing-box.service.d
mkdir -p "$main_dropin"
printf '\n' >>"$config/conf/socks-39182.json"
before=$(sha256sum "$config"/conf/*.json "$config"/meta/*.json)
touch /var/lib/sing-box/.ci-fail-first-start
cat >"$main_dropin/ci-start-failure.conf" <<'UNIT'
[Service]
ExecStartPre=/bin/sh -c 'if test -f /var/lib/sing-box/.ci-fail-first-start; then rm /var/lib/sing-box/.ci-fail-first-start; exit 1; fi'
UNIT
systemctl daemon-reload
# Earlier scenarios restart this same unit. Give the injected failure and its
# rollback a fresh start counter while keeping the runner's normal rate limit.
systemctl reset-failed "$service"
if "$ctl" rebuild >/dev/null; then fail "regen accepted an unsuccessful service start"; fi
[[ ! -e /var/lib/sing-box/.ci-fail-first-start ]] || fail "candidate never reached the injected start failure"
[[ $(sha256sum "$config"/conf/*.json "$config"/meta/*.json) == "$before" ]] || fail "service rollback changed original files"
systemctl is-active --quiet "$service" && wait_for_listener 39182 || fail "rollback lost original service"
rm "$main_dropin/ci-start-failure.conf"
rmdir "$main_dropin"
systemctl daemon-reload
systemctl reset-failed "$service"
"$ctl" rebuild >/dev/null
systemctl is-active --quiet "$service" && listening 39183 || fail "regen lost listener"
"$ctl" d socks-39183 >/dev/null
if listening 39183 || nft list table inet "$guard" >/dev/null 2>&1; then fail "node or rule survived deletion"; fi
listening 39182 || fail "deletion removed the other node"

echo "== Reuse a self-signed node's old port without replacing its certificate"
hy_args=(--self-signed --ip 127.0.0.1 --country US --non-interactive)
"$ctl" add hy2 --port 39187 "${hy_args[@]}" >/dev/null
old_cert=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["self_cert"])' "$config/meta/hy2-39187.json")
old_hash=$(sha256sum "$old_cert")
"$ctl" c hy2-39187 --port 39188 >/dev/null
"$ctl" add hy2 --port 39187 "${hy_args[@]}" >/dev/null
[[ $(sha256sum "$old_cert") == "$old_hash" ]] || fail "port reuse overwrote the certificate"
for port in 39187 39188; do
  [[ -n $(ss -H -lnu "sport = :$port") ]] || fail "missing Hy2 UDP listener on $port"
done

echo "== Enable CN block, custom allow/block lists, regen & timer"
"$ctl" cn on >/dev/null
[[ -f "$config/rules/route-state.json" && -f "$config/rules/geosite-category-netdisk-cn.srs" ]] || fail "CN block rules missing"
systemctl is-enabled --quiet sbkit-rules-update.timer || fail "rules update timer not enabled"
"$ctl" allow example.cn >/dev/null
"$ctl" block blocked.example.com >/dev/null
[[ $("$ctl" allow) == example.cn && $("$ctl" block) == blocked.example.com ]] || fail "domain lists"
grep -Fq '"example.cn"' "$config/config.json" && grep -Fq '"blocked.example.com"' "$config/config.json" || fail "custom lists not rendered"
"$ctl" rebuild >/dev/null
grep -Fq '"geosite-category-netdisk-cn"' "$config/config.json" && grep -Fq '"example.cn"' "$config/config.json" || fail "regen lost CN block route config"
systemctl is-active --quiet "$service" && listening 39182 || fail "listener lost after route/regen"

"$ctl" allow del example.cn >/dev/null
"$ctl" block del blocked.example.com >/dev/null
if grep -Fq '"example.cn"' "$config/config.json" || grep -Fq '"blocked.example.com"' "$config/config.json"; then
  fail "deleted domain still active"
fi

echo "== Uninstall, preserve an unrelated file, refuse unmanaged uninstall"
"$ctl" c socks-39182 --whitelist 192.0.2.2 >/dev/null
nft list table inet sbkit_wl_socks_39182 >/dev/null
printf '%s\n' preserve >"$config/operator-note.txt"
"$ctl" uninstall --keep-tcpfit >/dev/null
if listening 39182 || systemctl is-active --quiet "$service"; then fail "service survived uninstall"; fi
[[ $(systemctl show "$service" -p LoadState --value) == not-found ]] || fail "unit survived uninstall"
[[ $(systemctl show sbkit-rules-update.timer -p LoadState --value) == not-found ]] || fail "rules update timer survived uninstall"
[[ ! -e "$config/rules/geosite-category-netdisk-cn.srs" && ! -e "$config/rules/route-state.json" ]] || fail "managed route rules survived uninstall"
if nft list table inet sbkit_wl_socks_39182 >/dev/null 2>&1; then fail "uninstall left a kernel filter"; fi
[[ ! -e "$ctl" && ! -e "$core" && ! -e "$config/config.json" && ! -e "$config/.managed-by-sb-kit" ]] || fail "managed installation remained"
[[ ! -e /usr/local/lib/sb-kit && ! -L "$ctl" && ! -e "$legacy_ctl" && ! -L "$legacy_ctl" ]] || fail "synced toolkit remained after uninstall"
[[ $(cat "$config/operator-note.txt") == preserve ]] || fail "operator file lost"
[[ ! -e "$old_cert" ]] || fail "managed certificate survived uninstall"
if bash "$repo/sbctl.sh" uninstall --keep-tcpfit >/dev/null; then fail "unmanaged uninstall accepted"; fi
[[ $(cat "$config/operator-note.txt") == preserve ]] || fail "unmanaged data changed"
rm "$config/operator-note.txt"
rmdir "$config"

echo "== Take over an existing non-root installation and restore it on uninstall"
native_unit=/etc/systemd/system/sing-box.service
native_group=$(id -gn nobody)
install -m 755 "$fixtures/native-core" "$core"
install -d -m 750 -o root -g "$native_group" "$config"
install -d -m 750 -o nobody -g "$native_group" /var/log/sing-box /var/lib/sing-box
cat >"$config/config.json" <<'JSON'
{"log":{"output":"/var/log/sing-box/native.log"},"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":39186}]}
JSON
chown root:"$native_group" "$config/config.json"
chmod 640 "$config/config.json"
cp "$config/config.json" "$fixtures/native-config"
cat >"$native_unit" <<'UNIT'
[Unit]
Description=Existing private sing-box
[Service]
User=nobody
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
[Install]
WantedBy=multi-user.target
UNIT
cp "$native_unit" "$fixtures/native-unit"
systemctl daemon-reload
systemctl enable --now "$service"
wait_for_listener 39186 || fail "native fixture failed to start"
bash "$repo/sbctl.sh" install --version "$version" --proto socks --port 39182 \
  --ip 127.0.0.1 --no-tune --non-interactive >/dev/null
listening 39182 || fail "takeover failed"
"$ctl" uninstall --keep-tcpfit >/dev/null
cmp "$native_unit" "$fixtures/native-unit"
cmp "$config/config.json" "$fixtures/native-config"
cmp "$core" "$fixtures/native-core"
systemctl is-enabled --quiet "$service" && wait_for_listener 39186 || fail "native service not restored"
systemctl disable --now "$service"
rm "$native_unit" "$core" "$config/config.json" /var/log/sing-box/native.log
rmdir "$config" /var/log/sing-box /var/lib/sing-box
systemctl daemon-reload
echo "== Linux lifecycle OK (sing-box $version)"
