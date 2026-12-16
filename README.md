# sb-kit

面向自用 VPS 的**纯 `sing-box` + `tcpfit` 精简部署与管理工具**。
适用系统：`Debian 11+ / Ubuntu 20.04+`（`systemd` + `glibc`，`amd64 / arm64`）。

## 一键安装

在全新的 Debian 或 Ubuntu VPS 上，以 **root** 登录，在 Bash 终端粘贴这一行（需要 `curl`）。请确认 TCP 443 空闲，并在 VPS 的入站防火墙或云安全组放行该端口。

```bash
(set -o pipefail; curl -fsSL https://github.com/Dreamer-nxy/sb-kit/raw/main/install.sh | bash)
```

安装器会自动补齐 Git 等依赖，通过公开 HTTPS 拉取源码，创建 VLESS-REALITY 节点并启动 sing-box。默认自动选择 SNI，保留当前 TCP 和 BBR 设置，源码保存在 `/root/sb-kit`。若已有其他程序占用 `sb`，安装器会显示它的路径并退出。

**进入管理菜单**：在 VPS 的 SSH 终端输入 `sb`。普通账号用 `sudo sb`。输入 `sb i` 可直接查看节点链接。

## 常用命令

输入 `sb` 打开数字菜单。日常管理也可以直接用四个单词的首字母。

| 操作 | 快捷命令 | 完整写法 |
|---|---|---|
| 添加节点，按提示选协议 | `sb a` | `sb add` |
| 修改节点 | `sb c` | `sb change` |
| 查看节点和连接链接 | `sb i` | `sb info` |
| 删除节点 | `sb d` | `sb del` |

知道协议时可以直接输入 `sb a r`（REALITY）、`sb a hy`（Hysteria2）、`sb a ss`（Shadowsocks 2022）或 `sb a socks`。要给 Clash / Mihomo 导出代理配置片段，用 `sb clash`。

服务状态用 `sb s`（`sb status`），重启用 `sb r`（`sb restart`）。命令命名参考了 [233boy/sing-box 的快捷命令](https://github.com/233boy/sing-box/blob/6082f1bf70ed4550a5fbd5c9fe147ba5228189d5/src/help.sh)。

## 回国阻断与名单

| 想做什么 | 命令 |
|---|---|
| 看回国阻断状态 | `sb cn` |
| 开启或关闭 | `sb cn on`、`sb cn off` |
| 立即更新规则集 | `sb cn update` |
| 放行域名 | `sb allow example.cn` |
| 拦截域名 | `sb block example.com` |

单独输入 `sb allow` 或 `sb block` 可查看对应名单。删条目时在域名前加 `del`，例如 `sb allow del example.cn`。

其他维护命令见 `sb h`（`sb help`）。用 `sb v` 查看版本，`sb u` 升级 sing-box 核心，`sb check` 巡检服务与配置。需要回滚 TCP 调优时用 `sb bbr reset`。

## v0.5.0 多 IP 节点

旧节点沿用原来的默认监听方式和系统出口。输入 `sb` 后选 **12** 可查看绑定并添加节点，选 **3 → 8** 可修改绑定。命令行用 `sb nodes` 查看各节点的分享、监听和出口地址，不显示账号密码。

下面的地址用于示例。换成本机网卡已经拥有的地址，使用不同端口。每个节点继续按「协议-端口」命名，例如 `socks-31001`。同一协议即使监听地址不同，也需要分配不同端口。

```bash
sb a socks --port 31001 --bind-ip 192.0.2.10
sb a socks --port 31002 --bind-ip 192.0.2.11
sb c socks-31001 --remark "主节点"
sb nodes
```

| 选项 | 作用 |
|---|---|
| `--bind-ip IP` | 同时指定链接 IP、本机监听地址和直连出口源地址。也可用于 `sb install` |
| `--ip IP` | 单独指定链接里显示的 IP，适合 NAT 映射。使用域名证书的协议仍优先分享域名 |
| `--listen-ip IP` | 指定本机监听地址，单独添加节点时也用作默认分享 IP |
| `--outbound-ip IP` | 指定直连出口的本机源地址，保留拦截规则及管理员原有的优先路由 |
| `--clear-listen-ip`、`--clear-outbound-ip` | 用于 `sb c`，分别恢复默认监听和系统出口，不改变分享 IP |

`--bind-ip` 与三个独立选项分开使用。添加和修改时先确认本机地址，管理工具不会给网卡增加 IP。显式绑定 IPv4 出口时该节点使用 IPv4 解析并拒绝 IPv6 目的地址，绑定 IPv6 时反之。上游 NAT、已有优先路由或云厂商网络策略可能影响实际公网出口。查看链接时请避免把凭据写入公开日志。

只改备注或分享 IP 不重启服务。需要改变运行配置时，多个节点仍共用一个进程，正常重启会影响现有连接。重新生成时会保留旧版节点手工指定的监听 IP，遇到无法保留的入站改动会中止并提示核对。

## 批量变更与节点快照

菜单 **13** 支持预览、应用、保存和恢复。命令行使用本机 JSON 文件。下面演示在已存在 `socks-31001` 和 `socks-31002` 的情况下，添加一个节点、改一个备注、删除另一个节点。请按需删除示例中不需要的操作。

```json
[
  {"action":"add","proto":"socks","port":31003,"bind_ip":"192.0.2.12"},
  {"action":"change","tag":"socks-31001","remark":"主节点"},
  {"action":"del","tag":"socks-31002"}
]
```

将计划保存为 `nodes.json`。先预览，再确认执行。每次批量应用或恢复有变更时会自动保存变更前的节点快照。恢复前请将变量 `ID` 设为列表中要恢复的快照编号。

```bash
sb batch nodes.json --dry-run
sb batch nodes.json
sb snapshot save
sb snapshot list
sb snapshot restore "$ID" --dry-run
sb snapshot restore "$ID"
```

- `add` 使用完整协议名，需提供端口和 `bind_ip`，或 `ip` 搭配可选的 `listen_ip`、`outbound_ip`。支持 `remark`、`country`。VLESS-REALITY 须指定 `sni`，Hy2、AnyTLS 和 Naive 须提供 `domain`。自签、自备证书、DNS-01 和防火墙设置使用单节点命令。
- `change` 按 `tag` 修改端口、地址或备注。传空字符串清除 `listen_ip` 或 `outbound_ip`。白名单或端口跳跃节点仅可批量修改备注，恢复快照也不能覆盖不同的防火墙策略。
- 全批统一校验。运行中有实际运行配置变更时正常重启最多一次，删除最后一个节点时停服。原本停服的批量操作保持停服。预览不会切换配置，预览和应用都会检查新增绑定地址是否在本机。失败回滚可能需要额外重启。
- 快照目录为 `/var/backups/sb-kit/snapshots/`，目录权限 0700，文件权限 0600。**快照含节点凭据**，请妥善保管。快照仅保存托管节点配置和元数据，恢复时按当前基础策略重建绑定。外部证书、私钥文件、规则库和系统设置需要另行备份。卸载后快照仍保留。

## 维护与巡检

- `sb check` 从本机检查节点配置、进程监听、证书期限、错误统计和规则完整性。服务、节点或路由检查异常时返回非零。可用 `sb check --probe` 额外检查本机 REALITY 回落，此操作可能使服务访问配置的握手上游。
- `sb i` 和 `sb clash` 遇到损坏的元数据会报告异常文件名，停止输出。自动保存导出时请先写临时文件，命令成功后再替换旧文件。
- 规则更新会核对已记录的上游提交和本地文件校验值，内容未变时免重复下载或重启。路由自动恢复发现手工改动时会保留现场，请先核对提示中的事务备份。
- `sb u` 在切换核心前校验配置，保持原有启停状态。相同版本默认跳过下载，`sb u --force` 重新下载并校验，相同二进制不会触发重启。使用 v0.3.1 周更任务时，从新版源码运行 `bash ./sbctl.sh sync` 可迁移归属明确且未手改的定时任务。


## 设计原则

- **纯 `sing-box` 单内核**：无 Web 面板、无 Nginx/Caddy、无二维码（仅输出纯净节点链接），自动适配 `sing-box 1.13` 与 `1.14+`（`acme` / `certificate_provider`），并内置 `sb rebuild` 支持跨版本一键重建入站配置。
- **低指纹防探测**：`VLESS-Reality` 默认 `443`（可自由修改）+ 分区并发测速与四重实时 SNI 体检 + 随机 16 位 `short_id` + `max_time_difference: 5m`；各协议默认端口彼此错开避免冲突。
- **精准回国阻断开关（参照杜甫 `v2fly` 方案）**：开/关二选一。开启后基于 `SagerNet/sing-geosite` 21 个细分类（影音/网盘/社交/银行证券/PT）+ 24 条显式补充域名精准拦截，内置指纹浏览器/飞书/1688/TikTok 放行名单（不碰 `geosite:cn`/`geoip:cn`），支持自定义 `allow`/`block` 名单、事务校验回滚与每周日自动更新定时器（`sbkit-rules-update.timer`）。
- **自动 BBR / TCP 调优**：内置锁定版本的 `Kylin010/tcpfit v0.5.9`（每次强校 SHA-256 + 强制 `TCPFIT_NO_TELEMETRY=1` 禁用遥测），按机房地区自动匹配参考 RTT、小内存自动 1G Swap 兜底、支持 33 项出厂快照一键回滚。
- **统一 `nftables` 防护 + 零暴力侵入**：白名单（IPv4/IPv6/CIDR）与 Hysteria2 端口跳跃（IPv4/IPv6）统一使用独立 `nftables` 表且先上白名单再启动服务；不做全量 `apt upgrade`、不关系统防火墙、不 `kill -9` 冲突端口、不改时区/DNS；装机检测到旧配置先自动冷备份到 `/var/backups/sb-kit/`。
- **最小权限与可信供应链**：官方 Release 二进制强校 **SHA-256**，升级核心失败自动回滚旧二进制；专用非 `root` 用户 `sing-box` + `CAP_NET_BIND_SERVICE` + `ProtectSystem=strict` / `ProtectHome` / `ProtectKernel*` 沙盒；以 `sing-box` 用户身份跑 `sing-box check`；`flock` 防并发竞争；`error` 级日志 + `logrotate`。

## 支持协议（单 `sing-box` 进程，默认端口互不冲突）

| 协议 | 默认端口 | 用途 | 域名要求 | 说明 |
|---|---|---|---|---|
| `vless-reality` | `TCP 443` | 主力节点（默认） | 免域名 | Vision 流控，默认 `443` 可调，四重 SNI 体检 |
| `hy2` | `UDP 8443` | 晚高峰 / 丢包线路 | 推荐灰云子域名 | 原生 ACME 正规证书；支持 `masquerade` 伪装与自定义 `nftables` 端口跳跃 |
| `naive` | `TCP+UDP 9443` | 强隐蔽 HTTPS (H2/H3) | 必须灰云子域名 | `sing-box` 原生 QUIC BBR + 正规证书 |
| `anytls` | `TCP 10443` | 轻量抗审查新协议 | 推荐灰云子域名 | `sing-box 1.12+` 原生支持 |
| `ss2022` | `随机高端口` | 中转 / 家宽落地 | 免域名 | `2022-blake3-aes-256-gcm`（SIP002 链接）+ 可选 IPv4/IPv6 `nftables` 白名单 |
| `socks` | `随机高端口` | 指纹浏览器专用 | 免域名 | 强账密 + 可选 IPv4/IPv6 白名单，附 `ip:port:user:pass` 格式 |

## 更新已安装的管理工具

在 VPS 上运行以下命令，更新源码、`sb` 和配套脚本。正在运行的 sing-box 会继续使用原配置。

```bash
cd /root/sb-kit && git pull --ff-only && bash ./sbctl.sh sync
```

如果 v0.2.2 已启用 `geoip-cn`，同步后用 `sb cn` 确认当前策略。运行 `sb cn update` 可迁移到新版域名分类策略，运行 `sb cn off` 可关闭旧策略。新版将 21 个规则文件固定到同一个上游 Git 提交，`sb cn` 会显示完整 SHA。停服期间的定时更新在下次启动时生效。

从 v0.2.0 升级时，先同步管理工具，再运行 `sb rebuild` 重建节点。重建会校验全部节点，将原有 SOCKS 和 SS2022 白名单加到 sing-box 的启动依赖中。服务启动失败时会恢复上一套配置。

接管已有 sing-box 实例时，安装器先备份原配置、核心和服务状态。卸载会检查托管标记，保留手工文件，并按接管记录恢复原实例。早期版本留下的空标记缺少原实例归属记录，可在 `/var/backups/sb-kit/` 查阅历史备份。
