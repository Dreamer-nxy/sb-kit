#!/usr/bin/env bash
# Sourced by sbctl.sh. The public commands use its lock, service and base-config helpers.

node_operations() {
  python3 "$LIB_DIR/operations.py" "$1" --snapshots "$SB_BACKUP_ROOT/snapshots" "${@:2}"
}

# Only check newly occupied ports. Existing listeners belong to the running
# configuration and may stay live throughout staging. Two ss calls per batch.
check_batch_ports() {
  local path="$1" net
  [[ -s "$path/ports" ]] || return 0
  for net in t u; do
    ss "-${net}lnH" | awk -v net="$net" '{sub(/^.*:/,"",$4); print net, $4}' || return 1
  done >"$path/busy"
  awk 'FILENAME == ARGV[1] {busy[$0]=1; next}
       $0 in busy {print "端口已占用: " ($1 == "t" ? "TCP/" : "UDP/") $2; bad=1}
       END {exit bad}' "$path/busy" "$path/ports" >&2
}

# Called on normal exit, errors and caught termination while applying a batch.
finish_node_operations() {
  local failed=0
  trap '' INT HUP TERM
  if [[ "$switched" == 1 ]]; then
    exchange_regen_dirs "$stage" "$scope" || failed=1
    if [[ "$scope" == all ]]; then
      restore_node_base "$stage" || failed=1
      if [[ "$failed" == 0 && "$service_changed" == 1 ]]; then
        validate_and_restart || failed=1
      fi
    fi
    if [[ "$failed" == 1 ]]; then
      warn "回滚尚未完成，请保留并核对 $stage 和快照 $snapshot"
      return 1
    fi
    warn "已恢复变更前的节点和服务状态"
  fi
  rm -rf -- "$stage"
}

apply_node_operations() (
  local action="$1" input="$2" dry="$3" scope=all switched=0 service_changed=0
  local stage snapshot="" version status action_text cancelled=0
  need_root
  if [[ "$dry" == 1 && ( -e "$SB_DIR/.sb-kit-route.pending" || -L "$SB_DIR/.sb-kit-route.pending" ) ]]; then
    die "存在未恢复的路由事务，请先恢复再预览"
  fi
  acquire_lock
  require_managed_installation
  [[ -x "$SB_BIN" ]] || die "未检测到 sing-box"
  version=$(sb_version) && [[ -n "$version" ]] || die "无法读取 sing-box 版本"
  stage=$(mktemp -d "$SB_DIR/.nodes.XXXXXXXX") || die "无法创建批量暂存目录"
  trap finish_node_operations EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM HUP
  cp -a "$SB_CONF_DIR" "$stage/conf" && cp -a "$SB_META_DIR" "$stage/meta" ||
    die "复制原节点失败"
  node_operations "$action" --tree "$stage" --state "$SB_STATE_DIR" --version "$version" \
    --binary "$SB_BIN" --input="$input" || die "未应用任何节点变更"
  if [[ -f "$stage/metadata" ]]; then
    scope=meta-only
    action_text="仅更新元数据，不重启服务"
  elif [[ -f "$stage/runtime" ]]; then
    check_batch_ports "$stage" || die "新端口不可用或无法读取监听状态"
    chown root:"$SB_GROUP" "$stage" && chmod 710 "$stage" || die "无法设置暂存目录权限"
    prepare_node_base "$stage" "$dry" || die "无法生成节点基础配置"
    run_as_service_user "$SB_BIN" check -c "$stage/config.json" -C "$stage/conf" >/dev/null 2>&1 ||
      die "sing-box 候选配置校验失败，原配置不变"
    status=$(systemctl show -p ActiveState --value sing-box.service) || die "无法读取服务状态"
    case "$status" in
      active)
        if compgen -G "$stage/conf/*.json" >/dev/null; then
          action_text="重启一次 sing-box"
        else
          action_text="停止 sing-box（无剩余入站配置）"
        fi ;;
      inactive|failed) action_text="保持停服" ;;
      *) die "服务状态正在变化，请稍后重试" ;;
    esac
  else
    ok "节点没有变化"
    return 0
  fi
  if [[ "$dry" == 1 ]]; then
    ok "预览通过，执行时将${action_text}。本次未写入节点或快照"
    if [[ "$scope" == all ]]; then info "本机地址归属将在实际应用时校验"; fi
    return 0
  fi

  snapshot=$(node_operations save --tree "$SB_DIR" --input "$stage/original") ||
    die "变更前快照保存失败，已放弃变更"
  info "变更前快照 $snapshot"
  # Defer cancellation until we know which side of the exchange is live.
  trap 'cancelled=1' INT HUP TERM
  (trap '' INT HUP TERM; exchange_regen_dirs "$stage" "$scope") ||
    die "切换节点目录失败，已保留变更前快照"
  switched=1
  trap 'exit 130' INT
  trap 'exit 143' TERM HUP
  [[ "$cancelled" == 0 ]] || die "操作中止，正在回滚"
  if [[ "$scope" == all ]]; then
    publish_node_base "$stage" || die "更新基础配置失败"
    if [[ "$status" == active ]]; then
      service_changed=1
      if compgen -G "$SB_CONF_DIR/*.json" >/dev/null; then
        validate_and_restart || die "节点启用失败，正在回滚"
      else
        systemctl stop sing-box || die "停服失败，正在回滚"
      fi
    fi
  fi
  switched=0
  ok "节点变更完成（${action_text}）"
)

cmd_batch() {
  if [[ $# == 1 && ( "$1" == --help || "$1" == -h ) ]]; then
    echo "用法: sb batch FILE [--dry-run]，FILE 为 add / change / del 操作的 JSON 数组"
    return 0
  fi
  [[ $# == 1 || ( $# == 2 && "$2" == --dry-run ) ]] && [[ -f "$1" && ! -L "$1" ]] ||
    die "用法: sb batch FILE [--dry-run]，请指定 JSON 普通文件"
  local dry=0
  if [[ $# == 2 ]]; then dry=1; fi
  apply_node_operations batch "$1" "$dry"
}

cmd_snapshot() (
  local usage="用法: sb snapshot save | list | restore ID [--dry-run]" dry=0
  case "${1:-}" in
    save)
      [[ $# == 1 ]] || die "$usage"
      need_root
      acquire_lock
      require_managed_installation
      node_operations save --tree "$SB_DIR" ;;
    list)
      [[ $# == 1 ]] || die "$usage"
      need_root
      node_operations list ;;
    restore)
      [[ $# == 2 || ( $# == 3 && "$3" == --dry-run ) ]] || die "$usage"
      if [[ $# == 3 ]]; then dry=1; fi
      apply_node_operations restore "$2" "$dry" ;;
    -h|--help) echo "$usage" ;;
    *) die "$usage" ;;
  esac
)
