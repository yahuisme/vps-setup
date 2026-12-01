#!/usr/bin/env bash
# IPv4 port forwarding for Debian / Ubuntu with systemd.
set -euo pipefail
umask 077
export LC_ALL=C

RULES=/etc/vps-setup-nft-forward.nft
UNIT=vps-setup-nft-forward.service
UNIT_PATH=/etc/systemd/system/$UNIT
LOCK=/run/vps-setup-nft-forward.lock
TABLE=vps_setup_forward
HEADER='# vps-setup nft-forward v1'
rows=()
stage=''

die() { printf '错误：%s\n' "$*" >&2; exit 1; }

usage() {
    printf '%s\n' \
        '用法（IPv4）：' \
        '  bash nft-forward.sh                                                 交互添加' \
        '  bash nft-forward.sh add 本机IPv4 入口端口 目标IPv4 目标端口 [tcp|udp|both]' \
        '  bash nft-forward.sh list                                            查看保存的规则' \
        '  bash nft-forward.sh remove 本机IPv4 入口端口                         删除规则' \
        '  bash nft-forward.sh --help' \
        '默认转发 TCP 和 UDP；相同本机地址及端口的 add 会更新原规则。'
}

valid_ip() {
    local a b c d n
    [[ $1 =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] || return 1
    IFS=. read -r a b c d <<< "$1"
    (( a > 0 && a != 127 && a < 224 )) || return 1
    for n in "$b" "$c" "$d"; do (( n <= 255 )) || return 1; done
}

valid_port() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (( $1 <= 65535 )); }
valid_proto() { [[ $1 == tcp || $1 == udp || $1 == both ]]; }

validate() {
    valid_ip "$1" || die '本机地址须为有效的非回环 IPv4。'
    valid_port "$2" || die '入口端口须为 1–65535 的十进制整数，不带前导零。'
    if (( $# == 5 )); then
        valid_ip "$3" || die '目标地址须为有效的非回环 IPv4。'
        valid_port "$4" || die '目标端口须为 1–65535 的十进制整数，不带前导零。'
        valid_proto "$5" || die '协议须为 tcp、udp 或 both。'
    fi
}

load_rows() {
    local line src port dst target proto extra
    [[ ! -L $RULES ]] || die "拒绝读取符号链接 $RULES。"
    [[ -e $RULES ]] || return 0
    [[ -f $RULES && -r $RULES ]] || die "无法读取 $RULES。"
    {
        if ! IFS= read -r line || [[ $line != "$HEADER" ]]; then
            die "不是本脚本管理的文件：$RULES"
        fi
        while IFS= read -r line && [[ $line == '# map '* ]]; do
            read -r src port dst target proto extra <<< "${line#\# map }"
            [[ -z $extra ]] || die "规则记录无效：$RULES"
            validate "$src" "$port" "$dst" "$target" "$proto"
            rows+=("$src $port $dst $target $proto")
        done
        [[ $line == "add table ip $TABLE" && ${#rows[@]} -gt 0 ]] || die "规则文件不完整：$RULES"
    } < "$RULES"
    cmp -s -- "$RULES" <(render_rules) || die "规则文件被手动修改或损坏：$RULES"
}

render_rules() {
    local row src port dst target proto match
    printf '%s\n' "$HEADER"
    for row in "${rows[@]}"; do printf '# map %s\n' "$row"; done
    # Replace (or remove) only our own table in one nft transaction.
    printf 'add table ip %s\ndelete table ip %s\n' "$TABLE" "$TABLE"
    (( ${#rows[@]} )) || return 0
    printf 'table ip %s {\n' "$TABLE"
    printf '%s\n' '    chain prerouting {' \
        '        type nat hook prerouting priority dstnat; policy accept;' \
        '        fib daddr type != local return'
    for row in "${rows[@]}"; do
        read -r src port dst target proto <<< "$row"
        match="meta l4proto $proto"
        [[ $proto != both ]] || match='meta l4proto { tcp, udp }'
        printf '        ip daddr %s %s th dport %s counter dnat to %s:%s\n' "$src" "$match" "$port" "$dst" "$target"
    done
    printf '%s\n' '    }' '    chain postrouting {' \
        '        type nat hook postrouting priority srcnat; policy accept;'
    for row in "${rows[@]}"; do
        read -r src port dst target proto <<< "$row"
        match="meta l4proto $proto"
        [[ $proto != both ]] || match='meta l4proto { tcp, udp }'
        printf '        %s ct status dnat ct original ip daddr %s ct original proto-dst %s ip daddr %s th dport %s counter masquerade\n' \
            "$match" "$src" "$port" "$dst" "$target"
    done
    printf '%s\n' '    }' '}'
}

check_endpoints() {
    local src=$1 port=$2 dst=$3 proto=$4 found
    found=$(ip -4 -o address show to "$src/32") || die '无法查询本机地址。'
    [[ -n $found ]] || die "$src 未配置在本机；云公网 NAT 请填写 VPS 网卡上的 IPv4。"
    found=$(ip -4 -o address show to "$dst/32") || die '无法查询目标地址。'
    [[ -z $found ]] || die '目标必须是另一台主机，而不是本机地址。'
    if [[ $proto != udp ]]; then
        found=$(ss -Hltn "sport = :$port") || die '无法检查 TCP 监听端口。'
        [[ -z $found ]] || die "TCP $port 已有本机监听；请选择空闲入口端口。"
    fi
    if [[ $proto != tcp ]]; then
        found=$(ss -Haun "sport = :$port") || die '无法检查 UDP 端口。'
        [[ -z $found ]] || die "UDP $port 已被本机使用；请选择空闲入口端口。"
    fi
}

ensure_unit() {
    printf '%s\n' \
        '[Unit]' \
        'Description=VPS setup IPv4 port forwarding' \
        'After=systemd-sysctl.service nftables.service ufw.service firewalld.service netfilter-persistent.service' \
        "ConditionPathExists=$RULES" \
        '' '[Service]' \
        'Type=oneshot' \
        "ExecStart=:/usr/bin/flock -x $LOCK /bin/sh -ec 'export PATH=/usr/sbin:/usr/bin:/sbin:/bin; test -f \"\$1\" || exit 0; nft -f \"\$1\"; forward=\$(sysctl -n net.ipv4.ip_forward); test \"\$forward\" = 1 || exec sysctl -w net.ipv4.ip_forward=1' sh $RULES" \
        '' '[Install]' 'WantedBy=multi-user.target' > "$stage/unit" || die '无法生成 systemd 单元。'
    [[ ! -L $UNIT_PATH ]] || die "拒绝覆盖符号链接 $UNIT_PATH。"
    if [[ -e $UNIT_PATH ]]; then
        if [[ ! -f $UNIT_PATH ]] || ! cmp -s -- "$stage/unit" "$UNIT_PATH"; then
            die "拒绝覆盖现有单元 $UNIT_PATH。"
        fi
    else
        chmod 644 "$stage/unit" || die '无法设置 systemd 单元权限。'
        ln -T -- "$stage/unit" "$UNIT_PATH" || die "无法创建 $UNIT_PATH。"
    fi
    if [[ $(systemctl is-enabled "$UNIT" 2>/dev/null) != enabled ]]; then
        systemctl enable "$UNIT" || die '无法启用开机加载；本次未应用规则。'
    fi
}

rollback() {
    if (( restore_file )); then
        if [[ -e $stage/previous ]]; then
            if ! mv -fT -- "$stage/previous" "$RULES"; then
                printf '恢复不完整：无法恢复 %s。\n' "$RULES" >&2
            fi
        elif ! rm -f -- "$RULES"; then
            printf '恢复不完整：请检查 %s。\n' "$RULES" >&2
        fi
    elif [[ -e $stage/previous ]]; then
        rm -f -- "$stage/previous"
    fi
}

apply_rules() (
    # Let the short file/kernel transaction finish before handling a terminal signal.
    trap '' HUP INT TERM
    local action=$1 forward=1 restore_file=0 input=$stage/next
    trap 'if (( $? != 0 )); then rollback; fi' EXIT
    if [[ $action == add ]]; then
        forward=$(sysctl -n net.ipv4.ip_forward) || die '无法读取 IPv4 转发状态。'
        [[ $forward == 0 || $forward == 1 ]] || die 'IPv4 转发状态未知。'
    fi
    if [[ -e $RULES ]]; then
        ln -T -- "$RULES" "$stage/previous" || die '无法备份原规则。'
        if (( ${#rows[@]} )); then
            mv -fT -- "$input" "$RULES" || die '无法保存规则。'
            input=$RULES
        else
            rm -- "$RULES" || die '无法移除规则文件。'
        fi
    else
        ln -T -- "$input" "$RULES" || die '无法保存新规则。'
    fi
    restore_file=1
    nft -f "$input" || die '加载规则失败；保留原有内核规则，并尝试恢复保存的配置。'
    # Toggling ip_forward also changes per-interface IPv4 settings. Never do
    # so for a failed nft transaction or when merely removing a mapping.
    trap - EXIT
    rm -f -- "$stage/previous" || die '规则已生效，但无法删除旧配置备份。'
    if [[ $forward == 0 ]]; then
        sysctl -w net.ipv4.ip_forward=1 >/dev/null ||
            die '规则已加载并保存，但无法启用 IPv4 转发；请检查 net.ipv4.ip_forward 后重试。'
    fi
)

cleanup() {
    [[ -n $stage ]] || return 0
    if [[ -e $stage/previous ]]; then
        printf '旧规则备份保留在 %s/previous。\n' "$stage" >&2
    else
        rm -rf -- "$stage"
    fi
}

main() {
    local action=${1-} src port dst target proto row tables found=0
    local -a kept=()
    case $action in
        -h|--help) [[ $# == 1 ]] || die '用法见 --help。'; usage; return ;;
        '')
            [[ $# == 0 && -t 0 ]] || die '非交互执行请指定命令，见 --help。'
            (( EUID == 0 )) || die '请以 root 运行。'
            read -r -p '本机网卡 IPv4：' src || die '输入已取消。'
            read -r -p '入口端口：' port || die '输入已取消。'
            read -r -p '目标 IPv4：' dst || die '输入已取消。'
            read -r -p '目标端口：' target || die '输入已取消。'
            read -r -p '协议 [tcp/udp/both，默认 both]：' proto || die '输入已取消。'
            set -- add "$src" "$port" "$dst" "$target" "${proto:-both}"
            action=add ;;
        add|remove|list) ;;
        *) die '未知命令，用法见 --help。' ;;
    esac
    case $action in
        add) (( $# == 5 || $# == 6 )) || die 'add 参数个数错误，见 --help。'; validate "$2" "$3" "$4" "$5" "${6-both}" ;;
        remove) (( $# == 3 )) || die 'remove 参数个数错误，见 --help。'; validate "$2" "$3" ;;
        list) (( $# == 1 )) || die 'list 不需要参数。' ;;
    esac
    (( EUID == 0 )) || die '请以 root 运行。'
    if [[ $action == list ]]; then
        load_rows
        if (( ${#rows[@]} == 0 )); then printf '没有保存的规则。\n'; fi
        for row in "${rows[@]}"; do
            read -r src port dst target proto <<< "$row"
            printf '%s:%s -> %s:%s (%s)\n' "$src" "$port" "$dst" "$target" "$proto"
        done
        return
    fi

    command -v nft >/dev/null || die '请先安装 nftables。'
    [[ -d /run/systemd/system ]] || die '需要运行 systemd 的 Debian / Ubuntu。'
    exec 9>> "$LOCK" || die "无法打开锁 $LOCK。"
    flock -x 9 || die '无法锁定规则配置。'
    load_rows
    if [[ $action == add ]]; then check_endpoints "$2" "$3" "$4" "${6-both}"; fi
    if (( ${#rows[@]} == 0 )); then
        tables=$(nft list tables) || die '无法查询 nftables，请检查内核和权限。'
        [[ $'\n'$tables$'\n' != *$'\n'"table ip $TABLE"$'\n'* ]] || die "已有同名表 ip $TABLE，但没有本脚本的配置；拒绝覆盖。"
    fi
    for row in "${rows[@]}"; do
        if [[ $row == "$2 $3 "* ]]; then found=1; else kept+=("$row"); fi
    done
    rows=("${kept[@]}")
    if [[ $action == add ]]; then
        rows+=("$2 $3 $4 $5 ${6-both}")
    elif (( ! found )); then
        die "未保存 $2:$3 的转发规则。"
    fi

    trap cleanup EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    stage=$(mktemp -d -- "$RULES.XXXXXXXX") || die '无法创建暂存目录。'
    render_rules > "$stage/next" || die '无法生成 nftables 规则。'
    nft -c -f "$stage/next" || die '规则校验未通过，未应用任何规则。'
    if [[ $action == add ]]; then ensure_unit; fi
    apply_rules "$action"
    if [[ $action == add ]]; then
        printf '已应用并保存：%s:%s -> %s:%s (%s)。\n' "$2" "$3" "$4" "$5" "${6-both}"
    else
        printf '已删除：%s:%s。已有连接可能暂时保留原映射；IPv4 转发开关不变。\n' "$2" "$3"
    fi
}

main "$@"
