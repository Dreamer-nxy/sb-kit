#!/usr/bin/env bash
# lib/audit.sh — Local read-only health check. TLS probe requires explicit opt-in.

set -euo pipefail

[[ $# == 0 || ( $# == 1 && "$1" == --probe ) ]] || { echo "用法: sb check [--probe]" >&2; exit 1; }
SB_BIN="/usr/local/bin/sing-box"
SB_DIR="/etc/sing-box"
LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
failures=0
main_pid=0
SB_LOG_DIR="/var/log/sing-box"

if [[ -t 1 ]]; then
  C_RED='\033[0;31m'; C_GREEN='\033[0;32m'; C_YELLOW='\033[0;33m'
  C_CYAN='\033[0;36m'; C_NC='\033[0m'
else
  C_RED=''; C_GREEN=''; C_YELLOW=''; C_CYAN=''; C_NC=''
fi

ok()   { printf '%b[OK]%b   %s\n' "$C_GREEN" "$C_NC" "$*"; }
warn() { printf '%b[WARN]%b %s\n' "$C_YELLOW" "$C_NC" "$*"; }
fail() { failures=$((failures+1)); printf '%b[RISK]%b %s\n' "$C_RED" "$C_NC" "$*"; }
hdr()  { printf '\n%b=== %s ===%b\n' "$C_CYAN" "$*" "$C_NC"; }

hdr "1. sing-box 核心与权限"
if [[ -x "$SB_BIN" ]]; then
  if version=$("$SB_BIN" version 2>/dev/null | awk 'NR==1{print $3}') && [[ -n "$version" ]]; then
    ok "版本: $version"
  else
    fail "无法读取 sing-box 版本"
  fi
else
  fail "未找到 ${SB_BIN}"
fi

if systemctl is-active --quiet sing-box 2>/dev/null; then
  main_pid=$(systemctl show -p MainPID --value sing-box 2>/dev/null) || main_pid=0
  run_user=$(systemctl show -p User --value sing-box 2>/dev/null || echo "root")
  if [[ "$run_user" == "root" || -z "$run_user" ]]; then
    warn "sing-box 当前以 root 权限运行，建议切回非特权用户 sing-box"
  else
    ok "运行中 (User=${run_user})"
  fi
else
  fail "sing-box 未处于 active 状态"
fi

hdr "2. BBR / TCP 调优状态"
cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "unknown")
qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "unknown")
initcwnd=$(ip -4 route show default 2>/dev/null | grep -oE 'initcwnd [0-9]+' | awk '{print $2}' | head -n1 || true)
if [[ "$cc" == "bbr" && "$qdisc" == "fq" ]]; then
  ok "拥塞控制=${cc}, qdisc=${qdisc}, initcwnd=${initcwnd:-默认}"
else
  warn "拥塞控制=${cc}, qdisc=${qdisc}（可运行 sb bbr 启用 BBR+fq）"
fi
if [[ -f /etc/sysctl.d/99-tcpfit.conf ]]; then
  ok "已由 tcpfit 纳管 (/etc/sysctl.d/99-tcpfit.conf)"
fi

hdr "3. 节点配置、监听、证书与近期错误"
if ! python3 -B "$LIB_DIR/audit_nodes.py" "$SB_DIR" "$SB_LOG_DIR" "$main_pid" "$@"; then
  fail "本地节点检查未通过"
fi

hdr "4. 日志体积与轮转"
if [[ -f /etc/logrotate.d/sing-box ]]; then
  ok "已配置 /etc/logrotate.d/sing-box"
else
  warn "未检测到 /etc/logrotate.d/sing-box，日志存在涨爆磁盘风险"
fi

for lf in "${SB_LOG_DIR}"/*.log; do
  [[ -f "$lf" ]] || continue
  sz_mb=$(du -m "$lf" 2>/dev/null | awk '{print $1}') || { warn "无法统计日志体积"; continue; }
  if [[ "$sz_mb" -ge 50 ]]; then
    warn "日志 ${lf} 体积较大 (${sz_mb} MB)"
  else
    ok "日志 ${lf} 大小正常 (${sz_mb} MB)"
  fi
done

hdr "5. 回国阻断路由与规则集状态"
if [[ ! -f "$SB_DIR/config.json" ]]; then
  fail "未找到主配置"
elif ! bash "$LIB_DIR/../sbctl.sh" cn; then
  fail "路由检查未通过，请检查上方错误"
fi

hdr "6. SSH 基础安全"
if command -v sshd >/dev/null 2>&1; then
  pa=$(sshd -T 2>/dev/null | awk '$1=="passwordauthentication"{print $2; exit}' || true)
  if [[ "$pa" == "yes" ]]; then
    warn "SSH 当前允许密码登录（PasswordAuthentication yes），建议改用密钥登录"
  elif [[ "$pa" == "no" ]]; then
    ok "SSH 已关闭密码登录（仅密钥）"
  fi
fi

if [[ "$failures" -gt 0 ]]; then
  printf '\n巡检发现 %s 项异常，请检查上方 RISK 提示。\n' "$failures"
  exit 1
fi
ok "本地巡检完成，未发现阻断性异常"
