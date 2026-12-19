#!/usr/bin/env bash
# hen.sh - hen install and management script (Debian / Ubuntu)
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/DarkJimiHole/hen/main/hen.sh)
#
# Three roles, one per machine:
#   Bot          on the wg.sh server (C): Telegram bot, 30s patrol, DDNS, pushes to relays
#   Node agent   on the dynamic-IP machine (A): changes and queries the IP via the provider API
#   Relay agent  on the easynftables relay (B): calls nf to update forwarding on a new IP
# Set up the network with wg.sh first (C as server, A and B as clients), then install hen.
# After installing, manage with: sudo hen
set -euo pipefail

VERSION=0.1.3
APP_DIR=/opt/hen
ETC_DIR=/etc/hen
ENV_FILE=$ETC_DIR/hen.env
DATA_DIR=/var/lib/hen
SERVICE=hen
SERVICE_FILE=/etc/systemd/system/$SERVICE.service
CTL=/usr/local/bin/hen
SVC_USER=hen
DEFAULT_PORT=18731
WG_DIR=/etc/wireguard
WG_MARK="# managed-by: wg.sh"
REPO_RAW=https://raw.githubusercontent.com/DarkJimiHole/hen
RAW_BASE="${HEN_RAW_BASE:-$REPO_RAW/main}"

# ---------------------------------------------------------------- output
if [ -t 1 ]; then R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'; else R=; G=; Y=; B=; N=; fi
info() { echo "${G}==>${N} $*"; }
warn() { echo "${Y}警告：${N}$*" >&2; }
die()  { echo "${R}错误：${N}$*" >&2; exit 1; }
hr()   { echo "------------------------------------------------------------"; }

# Interactive input: read stdin if it is a terminal; under curl | bash stdin is the script itself, so read /dev/tty
if [ -t 0 ]; then IN=/dev/stdin
elif { : < /dev/tty; } 2>/dev/null; then IN=/dev/tty
else IN=/dev/stdin; fi

# ask "prompt" "default" -> result in $REPLY
ask() {
    local prompt="$1" def="${2:-}"
    if [ -n "$def" ]; then printf '%s [%s]: ' "$prompt" "$def"; else printf '%s: ' "$prompt"; fi
    IFS= read -r REPLY < "$IN" || REPLY=""
    REPLY="${REPLY#"${REPLY%%[![:space:]]*}"}"; REPLY="${REPLY%"${REPLY##*[![:space:]]}"}"
    [ -n "$REPLY" ] || REPLY="$def"
}
confirm() {   # confirm "question" y|n(default)
    local def="${2:-y}"
    ask "$1 (y/n)" "$def"
    [[ "$REPLY" =~ ^[Yy] ]]
}
# ask_keep "prompt" current_value -> $REPLY. Never echoes the current value (secrets); Enter keeps it, "-" clears it
ask_keep() {
    if [ -n "$2" ]; then
        ask "$1（已设置，回车保持不变，输入 - 清除）" ""
        [ -n "$REPLY" ] || REPLY="$2"
        [ "$REPLY" != "-" ] || REPLY=""
    else
        ask "$1" ""
    fi
}

# ---------------------------------------------------------------- environment
need_root() { [ "$(id -u)" -eq 0 ] || die "请用 root 运行：sudo bash $0"; }

install_deps() {
    local pkgs=()
    command -v python3 >/dev/null || pkgs+=(python3)
    command -v curl >/dev/null || pkgs+=(curl ca-certificates)
    [ ${#pkgs[@]} -eq 0 ] && return 0
    command -v apt-get >/dev/null || die "缺少 ${pkgs[*]}，请先手动安装"
    info "安装 ${pkgs[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}" >/dev/null
}

env_get() { [ -f "$ENV_FILE" ] && sed -n "s/^$1=//p" "$ENV_FILE" | tail -1 || true; }
current_role() { env_get HEN_ROLE; }
role_name() {
    case "$1" in bot) echo "Bot" ;; node) echo "落地 agent" ;; relay) echo "中转 agent" ;; *) echo "未安装" ;; esac
}

# Write the config file: write_env KEY=VALUE ...
write_env() {
    local tmp kv
    mkdir -p "$ETC_DIR"; chmod 755 "$ETC_DIR"
    tmp=$(mktemp "$ETC_DIR/.hen.env.XXXXXX")
    {
        echo "# hen 配置，修改请运行：sudo hen config"
        for kv in "$@"; do printf '%s\n' "$kv"; done
    } > "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$ENV_FILE"
}

# Directory of this script (empty under bash <(curl ...))
script_dir() {
    local s="${BASH_SOURCE[0]:-}"
    case "$s" in ""|/dev/*|/proc/*) return 0 ;; esac
    [ -f "$s" ] && (cd "$(dirname "$s")" && pwd)
    return 0
}

# fetch relative_path dest mode: use the copy next to this script if there is one (repo checkout), otherwise download.
# Write a temp file and then mv, so a running hen.sh is never overwritten in place.
fetch() {
    local rel="$1" dest="$2" mode="$3" dir tmp
    dir=$(script_dir)
    tmp=$(mktemp "$(dirname "$dest")/.hen.XXXXXX")
    if [ -n "$dir" ] && [ -f "$dir/hen.py" ] && [ -f "$dir/$rel" ]; then
        cp "$dir/$rel" "$tmp"
    elif ! curl -fsSL --retry 3 --connect-timeout 15 "$RAW_BASE/$rel" -o "$tmp"; then
        rm -f "$tmp"; die "下载失败：$RAW_BASE/$rel"
    fi
    chmod "$mode" "$tmp"
    mv -f "$tmp" "$dest"
}

install_files() {
    mkdir -p "$APP_DIR"
    fetch hen.py "$APP_DIR/hen.py" 755
    fetch hen.sh "$CTL" 755
}

ensure_user() {
    id "$SVC_USER" >/dev/null 2>&1 && return 0
    useradd --system --home-dir "$DATA_DIR" --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
}

# ---------------------------------------------------------------- wg.sh detection
wg_ifaces() {   # wg_ifaces server|client
    local f
    for f in "$WG_DIR"/*.conf; do
        [ -f "$f" ] || continue
        grep -qx "$WG_MARK" "$f" && grep -qx "# wg.sh role=$1" "$f" && basename "$f" .conf
    done
    return 0
}

pick_wg() {   # pick_wg server|client -> $WG_IFACE
    local list=() f
    mapfile -t list < <(wg_ifaces "$1")
    case ${#list[@]} in
        0) return 1 ;;
        1) WG_IFACE="${list[0]}" ;;
        *) while :; do
               ask "本机有多个 wg.sh 接口（${list[*]}），选择" "${list[0]}"
               for f in "${list[@]}"; do [ "$f" = "$REPLY" ] && { WG_IFACE="$f"; return 0; }; done
               echo "没有这个接口"
           done ;;
    esac
}

wg_addr()    { sed -n 's/^Address *= *\([0-9.]*\).*/\1/p' "$WG_DIR/$1.conf" | head -1; }
wg_peer_ip() { sed -n 's/^AllowedIPs *= *\([0-9.]*\).*/\1/p' "$WG_DIR/$1.conf" | head -1; }
wg_net()     { sed -n 's/^# wg.sh net=//p' "$WG_DIR/$1.conf" | head -1; }

valid_ipv4() {
    local o='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
    [[ "$1" =~ ^$o\.$o\.$o\.$o$ ]]
}

# Agent side: detect the wg.sh client -> WG_IFACE LISTEN HUB
detect_client() {
    if pick_wg client; then
        LISTEN=$(wg_addr "$WG_IFACE"); HUB=$(wg_peer_ip "$WG_IFACE")
        if valid_ipv4 "$LISTEN" && valid_ipv4 "$HUB"; then
            info "检测到 wg.sh 客户端：接口 $WG_IFACE，本机隧道地址 $LISTEN，Bot（服务端）$HUB"
            return 0
        fi
        warn "$WG_DIR/$WG_IFACE.conf 里没读到隧道地址"
    else
        warn "没找到 wg.sh 客户端配置。请先在本机运行 wg.sh 安装客户端，连到 Bot 所在的服务端。"
    fi
    confirm "手动填写 wg 信息？" n || exit 1
    ask "wg 接口名" "wg0"; WG_IFACE="$REPLY"
    while :; do ask "本机隧道地址" ""; valid_ipv4 "$REPLY" && break; echo "请输入 IPv4，例如 10.66.66.2"; done; LISTEN="$REPLY"
    while :; do ask "Bot 所在服务端的隧道地址" ""; valid_ipv4 "$REPLY" && break; echo "请输入 IPv4，例如 10.66.66.1"; done; HUB="$REPLY"
}

# ---------------------------------------------------------------- systemd / firewall
write_service() {   # write_service role iface
    local role="$1" iface="$2" extra=""
    case "$role" in
        bot)   extra="User=$SVC_USER
Group=$SVC_USER
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=$DATA_DIR" ;;
        node)  extra="# runs as root: after an IP change it runs wg set <iface> listen-port and systemctl restart
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true" ;;
        relay) extra="# runs as root: nf rewrites /etc/nftables.conf and reloads nftables" ;;
    esac
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=hen ($(role_name "$role"))
After=network-online.target wg-quick@$iface.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=$ENV_FILE
ExecStart=/usr/bin/python3 $APP_DIR/hen.py run
Restart=always
RestartSec=5
$extra

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$SERVICE_FILE"
    systemctl daemon-reload
}

start_service() {
    systemctl enable "$SERVICE" >/dev/null 2>&1
    systemctl restart "$SERVICE"
    sleep 2
    if systemctl is-active --quiet "$SERVICE"; then
        info "服务已启动"
    else
        warn "服务没有正常运行，最近的日志："
        journalctl -u "$SERVICE" -n 20 --no-pager || true
    fi
}

ufw_active() { command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; }
open_ufw() {   # open_ufw iface hub port
    ufw_active || return 0
    ufw allow in on "$1" from "$2" to any port "$3" proto tcp comment hen >/dev/null && info "ufw 已放行 $2 → TCP $3（接口 $1）"
}
close_ufw() {
    local iface hub port
    iface=$(env_get HEN_IFACE); hub=$(env_get HEN_HUB); port=$(env_get HEN_PORT)
    [ -n "$iface" ] && [ -n "$hub" ] && [ -n "$port" ] && ufw_active || return 0
    ufw delete allow in on "$iface" from "$hub" to any port "$port" proto tcp >/dev/null 2>&1 || true
}

# ---------------------------------------------------------------- install: Bot (C)
install_bot() {
    hr; echo "${B}安装 Bot${N}（装在 wg.sh 服务端这台机器上）"; hr
    local net self token chats cf_token cf_zone
    if pick_wg server; then
        net=$(wg_net "$WG_IFACE"); self=$(wg_addr "$WG_IFACE")
        info "检测到 wg.sh 服务端：接口 $WG_IFACE，网段 $net.0/24，本机隧道地址 $self"
    else
        warn "没找到 wg.sh 服务端配置。建议先在本机运行 wg.sh 安装服务端，再装 hen。"
        confirm "手动填写 wg 信息？" n || exit 1
        ask "wg 接口名" "wg0"; WG_IFACE="$REPLY"
        while :; do ask "本机隧道地址" "10.66.66.1"; valid_ipv4 "$REPLY" && break; echo "请输入 IPv4"; done
        self="$REPLY"; net="${self%.*}"
    fi

    echo
    echo "Telegram Bot Token 找 @BotFather 创建。${Y}不要和 ippanelbot 用同一个 Token${N}（同一个 Token 只能有一个程序收消息）。"
    while :; do
        ask_keep "Telegram Bot Token" "$(env_get TELEGRAM_BOT_TOKEN)"; token="$REPLY"
        [[ "$token" =~ ^[0-9]+:[A-Za-z0-9_-]{20,}$ ]] && break
        echo "格式不对，应该像 123456789:AAxxxx…"
    done
    echo "允许使用 Bot 的 Telegram chat ID，可以给 @userinfobot 发消息查看；多个用逗号分隔。"
    while :; do
        ask "chat ID" "$(env_get TELEGRAM_ALLOWED_CHAT_IDS)"; chats="${REPLY// /}"
        [[ "$chats" =~ ^-?[0-9]+(,-?[0-9]+)*$ ]] && break
        echo "格式不对，例如 123456789 或 123456789,987654321"
    done

    echo
    echo "DDNS（可选）：需要 Cloudflare API Token（DNS 编辑权限）和 Zone ID。不用 DDNS 直接回车跳过。"
    ask_keep "Cloudflare API Token" "$(env_get CLOUDFLARE_API_TOKEN)"; cf_token="$REPLY"
    cf_zone=""
    if [ -n "$cf_token" ]; then
        while :; do ask "Cloudflare Zone ID" "$(env_get CLOUDFLARE_ZONE_ID)"; [[ "$REPLY" =~ ^[0-9a-f]{32}$ ]] && break; echo "Zone ID 是 32 位十六进制"; done
        cf_zone="$REPLY"
    fi

    install_deps; install_files; ensure_user
    install -d -m 750 -o "$SVC_USER" -g "$SVC_USER" "$DATA_DIR"
    write_env HEN_ROLE=bot "HEN_IFACE=$WG_IFACE" "HEN_NET=$net" "HEN_SELF_IP=$self" "HEN_PORT=$DEFAULT_PORT" \
        "TELEGRAM_BOT_TOKEN=$token" "TELEGRAM_ALLOWED_CHAT_IDS=$chats" \
        "CLOUDFLARE_API_TOKEN=$cf_token" "CLOUDFLARE_ZONE_ID=$cf_zone"
    write_service bot "$WG_IFACE"
    start_service
    hr
    info "Bot 已安装。在 Telegram 里给 Bot 发 /start"
    echo "  落地机、中转机装好 agent 后，在 Telegram 里点「扫描机器」（Bot 每 10 分钟也会自动扫描一次）"
    hr
}

# ---------------------------------------------------------------- install: node agent (A)
install_node() {
    hr; echo "${B}安装落地 agent${N}（装在动态 IP 的机器上）"; hr
    detect_client
    install_deps; install_files

    local providers=() i provider name cur ip
    mapfile -t providers < <(python3 "$APP_DIR/hen.py" providers)
    cur=$(env_get HEN_PROVIDER)
    echo "服务商："
    for i in "${!providers[@]}"; do echo "  $((i + 1))) ${providers[$i]}"; done
    while :; do
        ask "选择服务商" "1"
        if [[ "$REPLY" =~ ^[0-9]+$ ]] && [ "$REPLY" -ge 1 ] && [ "$REPLY" -le ${#providers[@]} ]; then
            provider="${providers[$((REPLY - 1))]}"; break
        fi
        echo "请输入 1-${#providers[@]}"
    done
    [ -n "$cur" ] && [ "$cur" != "$provider" ] && info "服务商：$cur → $provider"

    while :; do
        ask "机器名（Telegram 里显示）" "$(env_get HEN_NAME | grep . || hostname)"; name="$REPLY"
        [[ -n "$name" && "$name" != *[\"\'\\\$\`]* ]] && break
        echo "不能为空，也不能包含引号、反斜杠、\$ 和反引号"
    done

    # Services whose long-lived connections stay on the old IP (probe agents etc.); restart them after an IP change
    local known=(komari-agent nezha-agent) detected=() svc services bad def
    for svc in "${known[@]}"; do systemctl cat "$svc.service" >/dev/null 2>&1 && detected+=("$svc"); done
    if grep -q '^HEN_RESTART_SERVICES=' "$ENV_FILE" 2>/dev/null; then def=$(env_get HEN_RESTART_SERVICES); else def="${detected[*]}"; fi
    echo
    echo "IP 变化后需要重启的服务：探针等长连接会卡在旧 IP 上，重启后才会重新连接。"
    [ ${#detected[@]} -gt 0 ] && echo "检测到：${detected[*]}"
    while :; do
        ask "需要重启的服务（多个用空格分隔，输入 - 表示不重启）" "$def"
        services="$REPLY"; [ "$services" != "-" ] || services=""
        bad=""
        for svc in $services; do
            [[ "$svc" =~ ^[A-Za-z0-9@._:-]+$ ]] && systemctl cat "$svc" >/dev/null 2>&1 || bad="$bad $svc"
        done
        [ -z "$bad" ] && break
        echo "找不到这些服务：$bad"
    done

    info "测试服务商接口…"
    if ip=$(HEN_ENV_FILE=/dev/null HEN_PROVIDER="$provider" python3 "$APP_DIR/hen.py" getip 2>&1); then
        info "当前公网 IP：$ip"
    else
        warn "查询 IP 失败：$ip"
        confirm "仍然继续安装？" n || exit 1
    fi

    write_env HEN_ROLE=node "HEN_IFACE=$WG_IFACE" "HEN_LISTEN=$LISTEN" "HEN_HUB=$HUB" "HEN_PORT=$DEFAULT_PORT" \
        "HEN_NAME=$name" "HEN_PROVIDER=$provider" "HEN_RESTART_SERVICES=$services"
    write_service node "$WG_IFACE"
    open_ufw "$WG_IFACE" "$HUB" "$DEFAULT_PORT"
    start_service
    hr
    info "落地 agent 已安装：$name（$provider），监听 $LISTEN:$DEFAULT_PORT，只接受 $HUB"
    [ -n "$services" ] && echo "  IP 变化后会重启：$services"
    echo "  在 Telegram 里点「扫描机器」就能看到这台机器"
    hr
}

# ---------------------------------------------------------------- install: relay agent (B)
NFT_DIR=/etc/nft-forward
install_relay() {
    hr; echo "${B}安装中转 agent${N}（装在 easynftables 中转机上）"; hr
    [ -f /usr/local/sbin/nf ] || [ -f /usr/local/bin/nf ] || die "没找到 easynftables 的 nf 命令，请先安装 easynftables"
    [ -f "$NFT_DIR/forwards.db" ] || die "没找到 $NFT_DIR/forwards.db，请先用 nf 添加转发规则"
    detect_client
    install_deps; install_files

    local name count nf
    while :; do
        ask "机器名（Telegram 里显示）" "$(env_get HEN_NAME | grep . || hostname)"; name="$REPLY"
        [[ -n "$name" && "$name" != *[\"\'\\\$\`]* ]] && break
        echo "不能为空，也不能包含引号、反斜杠、\$ 和反引号"
    done

    count=$(HEN_ENV_FILE=/dev/null python3 "$APP_DIR/hen.py" rules | wc -l)
    info "读到 $count 条转发规则。Bot 按「备注」绑定，要同步的规则请先在 nf 里设置备注。"

    # easynftables' whitelist would also block the Bot's requests (they arrive over wg from the hub tunnel IP)
    if grep -q '^WHITELIST_ENABLE=1' "$NFT_DIR/config.env" 2>/dev/null \
        && ! grep -Eqx "$HUB(/32)?" "$NFT_DIR/manual_whitelist.list" 2>/dev/null; then
        warn "easynftables 白名单已开启，Bot（$HUB）的请求会被拦截"
        if confirm "把 $HUB 加入 easynftables 手动白名单？" y; then
            nf=/usr/local/sbin/nf; [ -f "$nf" ] || nf=/usr/local/bin/nf
            printf '%s\n' "$HUB" >> "$NFT_DIR/manual_whitelist.list"
            bash "$nf" --apply-rules >/dev/null && info "已加入白名单并重新应用规则" || warn "nf --apply-rules 失败，请手动检查"
        else
            warn "请稍后在 nf 的白名单菜单里手动添加 $HUB"
        fi
    fi

    write_env HEN_ROLE=relay "HEN_IFACE=$WG_IFACE" "HEN_LISTEN=$LISTEN" "HEN_HUB=$HUB" "HEN_PORT=$DEFAULT_PORT" \
        "HEN_NAME=$name"
    write_service relay "$WG_IFACE"
    open_ufw "$WG_IFACE" "$HUB" "$DEFAULT_PORT"
    start_service
    hr
    info "中转 agent 已安装：$name，监听 $LISTEN:$DEFAULT_PORT，只接受 $HUB"
    echo "  在 Telegram 里点「扫描机器」，再到「中转绑定」里选择要同步的备注"
    hr
}

# ---------------------------------------------------------------- management
do_install() {   # do_install bot|node|relay
    local want="$1" cur; cur=$(current_role)
    if [ -n "$cur" ] && [ "$cur" != "$want" ]; then
        confirm "本机已安装为「$(role_name "$cur")」，改装为「$(role_name "$want")」？" n || return 0
        systemctl stop "$SERVICE" 2>/dev/null || true
        close_ufw
        rm -f "$ENV_FILE"
    fi
    case "$want" in bot) install_bot ;; node) install_node ;; relay) install_relay ;; esac
}

do_config() {
    local cur; cur=$(current_role)
    [ -n "$cur" ] || die "还没有安装"
    [ "$cur" = bot ] || close_ufw
    do_install "$cur"
}

do_update() {
    local ref="${1:-}" cur
    [ -n "$ref" ] && [ -z "${HEN_RAW_BASE:-}" ] && RAW_BASE="$REPO_RAW/$ref"
    install_deps; install_files
    info "已更新到 $(python3 "$APP_DIR/hen.py" version)（来源 $RAW_BASE）"
    cur=$(current_role)
    if [ -n "$cur" ]; then
        write_service "$cur" "$(env_get HEN_IFACE)"
        start_service
    fi
}

do_status() {
    local cur; cur=$(current_role)
    echo "hen $(python3 "$APP_DIR/hen.py" version 2>/dev/null || echo "$VERSION")　角色：$(role_name "$cur")"
    [ -n "$cur" ] || return 0
    systemctl --no-pager status "$SERVICE" 2>/dev/null | head -n 4 || true
    case "$cur" in
        bot)   echo "wg 网段：$(env_get HEN_NET).0/24　本机：$(env_get HEN_SELF_IP)" ;;
        node)  echo "服务商：$(env_get HEN_PROVIDER)　监听：$(env_get HEN_LISTEN):$(env_get HEN_PORT)"
               echo "IP 变化后重启：$(env_get HEN_RESTART_SERVICES | grep . || echo 无)"
               echo "当前公网 IP：$(python3 "$APP_DIR/hen.py" getip 2>&1)" ;;
        relay) echo "监听：$(env_get HEN_LISTEN):$(env_get HEN_PORT)"
               echo "转发规则（ID / 入口端口 / 目标 / 备注）："
               python3 "$APP_DIR/hen.py" rules | sed 's/^/  /' ;;
    esac
}

do_uninstall() {
    local cur; cur=$(current_role)
    confirm "确定卸载 hen？" n || return 0
    systemctl disable --now "$SERVICE" >/dev/null 2>&1 || true
    close_ufw
    rm -f "$SERVICE_FILE"; systemctl daemon-reload
    if [ "$cur" = bot ] && [ -d "$DATA_DIR" ] && confirm "同时删除 Bot 的数据（机器列表、中转和 DDNS 绑定）？" n; then
        rm -rf "$DATA_DIR"
    fi
    rm -rf "$APP_DIR" "$ETC_DIR"
    id "$SVC_USER" >/dev/null 2>&1 && userdel "$SVC_USER" 2>/dev/null || true
    info "已卸载（中转机上的转发规则、wg 组网都保持不变）"
    rm -f "$CTL"
}

menu() {
    local cur
    while :; do
        cur=$(current_role)
        hr
        echo "${B}hen $VERSION${N} - 动态 IP 管理　当前：$(role_name "$cur")"
        hr
        echo "  1) 安装 Bot（C：wg.sh 服务端）"
        echo "  2) 安装落地 agent（A：动态 IP 机器）"
        echo "  3) 安装中转 agent（B：easynftables 中转机）"
        echo "  4) 修改配置"
        echo "  5) 更新"
        echo "  6) 查看状态"
        echo "  7) 查看日志"
        echo "  8) 重启"
        echo "  9) 卸载"
        echo "  0) 退出"
        ask "请选择" ""
        case "$REPLY" in
            1) do_install bot ;;
            2) do_install node ;;
            3) do_install relay ;;
            4) do_config ;;
            5) do_update ;;
            6) do_status ;;
            7) journalctl -u "$SERVICE" -n 100 --no-pager ;;
            8) systemctl restart "$SERVICE" && info "已重启" ;;
            9) do_uninstall; [ -f "$CTL" ] || exit 0 ;;
            0|q) exit 0 ;;
            *) echo "无效选项" ;;
        esac
    done
}

usage() {
    cat <<EOF
用法：sudo hen [命令]
  （不带命令）           打开菜单
  install bot|node|relay  安装 Bot / 落地 agent / 中转 agent
  config                  修改配置
  update [版本]           更新程序（配置保留），可指定 git 标签或分支，例如 hen update v0.1.0
  status                  查看状态
  logs                    查看日志（持续输出）
  restart                 重启
  uninstall               卸载
EOF
}

main() {
    local cmd="${1:-menu}"
    shift || true
    case "$cmd" in
        -h|--help|help) usage; return 0 ;;
    esac
    need_root
    case "$cmd" in
        menu) menu ;;
        install)
            case "${1:-}" in bot|node|relay) do_install "$1" ;; *) usage; die "install 后面要写 bot、node 或 relay" ;; esac ;;
        config) do_config ;;
        update) do_update "${1:-}" ;;
        status) do_status ;;
        logs) journalctl -u "$SERVICE" -n 100 -f ;;
        restart) systemctl restart "$SERVICE" && info "已重启" ;;
        uninstall) do_uninstall ;;
        *) usage; die "未知命令：$cmd" ;;
    esac
}

main "$@"; exit $?
