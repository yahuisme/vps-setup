#!/usr/bin/env bash
# IPv4 port forwarding for Debian / Ubuntu with systemd.
# 版本: v26.12.31
set -euo pipefail
umask 077
export LC_ALL=C

SCRIPT_VERSION="v26.12.31"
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
        "nftables IPv4 端口转发 $SCRIPT_VERSION" '' \
        '用法（IPv4）：' \
        '  bash nft-forward.sh                                                 交互添加' \
        '  bash nft-forward.sh add 本机IPv4 入口端口 目标IPv4 目标端口 [tcp|udp|both]' \
        '  bash nft-forward.sh list                                            查看保存的规则' \
        '  bash nft-forward.sh remove 本机IPv4 入口端口                         删除规则' \
        '  bash nft-forward.sh --help' \
        '  bash nft-forward.sh --version' \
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
    local row
    printf '%s\n' "$HEADER"
    for row in "${rows[@]}"; do printf '# map %s\n' "$row"; done
    # Replace (or remove) only our own table in one nft transaction.
    printf 'add table ip %s\ndelete table ip %s\n' "$TABLE" "$TABLE"
    (( ${#rows[@]} )) || return 0
    render_table
}

render_table() {
    local row src port dst target proto match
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

check_port() {
    local options=$1 protocol=$2 endpoint=$3 conflict=$4 filter=$5 matches address
    matches=$(ss "$options" "$filter") || die "无法检查 $protocol 端口。"
    [[ -n $matches ]] || return 0
    while read -r _ _ _ address _; do
        # ss renders the IPv6 wildcard as [::] only for IPv6-only sockets;
        # the dual-stack wildcard is *, based on INET_DIAG_SKV6ONLY.
        case $address in
            '[::]:'*|'[::]%'*:*) ;;
            *) die "$protocol $endpoint $conflict；请选择空闲入口端口。" ;;
        esac
    done <<< "$matches"
}

check_endpoints() {
    local src=$1 port=$2 dst=$3 proto=$4 found filter
    found=$(ip -4 -o address show to "$src/32") || die '无法查询本机地址。'
    [[ -n $found ]] || die "$src 未配置在本机；云公网 NAT 请填写 VPS 网卡上的 IPv4。"
    found=$(ip -4 -o address show to "$dst/32") || die '无法查询目标地址。'
    [[ -z $found ]] || die '目标必须是另一台主机，而不是本机地址。'
    filter="sport = :$port and ( src = $src or src = 0.0.0.0 or src = [::ffff:$src] or src = [::ffff:0.0.0.0] or src = [::] )"
    if [[ $proto != udp ]]; then
        check_port -Hltn TCP "$src:$port" '已有本机监听' "$filter"
    fi
    if [[ $proto != tcp ]]; then
        check_port -Haun UDP "$src:$port" '已被本机使用' "$filter"
    fi
}

has_table() { [[ $'\n'$1$'\n' == *$'\n'"table ip $TABLE"$'\n'* ]]; }

normalize_table() {
    # Stateless dumps omit counter values. nft may fold a single-protocol match
    # into the port expression and print NAT priorities by name or number.
    sed -E '
        s/^[[:space:]]+//; s/[[:space:]]+$//; /^$/d
        s/^(type nat hook prerouting priority )-100;/\1dstnat;/
        s/^(type nat hook postrouting priority )100;/\1srcnat;/
        s/^(ip daddr [0-9.]+) meta l4proto (tcp|udp) th dport /\1 \2 dport /
        s/^meta l4proto (tcp|udp) (ct status dnat ct original ip daddr [0-9.]+ ct original proto-dst [0-9]+ ip daddr [0-9.]+) th dport /\2 \1 dport /
    '
}

# 0: exact stateless match, 1: drift, 2: query or rendering failure.
table_matches() {
    local rules actual expected
    rules=$(nft -s list table ip "$TABLE") || return 2
    actual=$(normalize_table <<< "$rules") || return 2
    expected=$(render_table | normalize_table) || return 2
    [[ $actual == "$expected" ]]
}

list_rules() {
    local row src port dst target proto tables forward
    if (( ${#rows[@]} == 0 )); then
        printf '没有保存的规则。\n'
        return
    fi
    for row in "${rows[@]}"; do
        read -r src port dst target proto <<< "$row"
        printf '%s:%s -> %s:%s (%s)\n' "$src" "$port" "$dst" "$target" "$proto"
    done
    if ! tables=$(nft list tables); then
        printf '警告：无法查询内核转发规则；以上仅为已保存的规则。\n' >&2
    elif ! has_table "$tables"; then
        printf '警告：转发规则已保存但未加载；运行 systemctl start %s 重新加载。\n' "$UNIT" >&2
    elif table_matches; then
        if ! forward=$(sysctl -n net.ipv4.ip_forward) || [[ $forward != 0 && $forward != 1 ]]; then
            printf '警告：无法确认 IPv4 转发状态；请检查 net.ipv4.ip_forward。\n' >&2
        elif [[ $forward == 0 ]]; then
            printf '警告：规则已加载，但 IPv4 转发未启用；运行 systemctl start %s 恢复。\n' "$UNIT" >&2
        fi
    elif [[ $? == 1 ]]; then
        printf '警告：内核转发规则不完整或与保存的配置不一致；运行 systemctl start %s 重新加载。\n' "$UNIT" >&2
    else
        printf '警告：无法查询内核转发规则；以上仅为已保存的规则。\n' >&2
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
    local state rc=0
    state=$(systemctl is-enabled "$UNIT" 2>/dev/null) || rc=$?
    case "$rc:$state" in
        0:enabled) return 0 ;;
        1:disabled|0:enabled-runtime) ;;
        *) die '无法确认开机加载状态；本次未应用规则。' ;;
    esac
    if ! systemctl enable "$UNIT" || ! state=$(systemctl is-enabled "$UNIT") || [[ $state != enabled ]]; then
        die '无法启用开机加载；本次未应用规则。'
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
    if (( unchanged )); then
        # Repair only runtime drift; a switch-only repair preserves counters.
        if table_matches 2>/dev/null; then
            input=''
        elif [[ $? == 2 ]]; then
            # A failed dump can mean a missing table or an unreadable live one.
            local tables
            if ! tables=$(nft list tables) || has_table "$tables"; then
                die '无法查询内核转发规则；本次未重新加载规则。'
            fi
        fi
    elif [[ -e $RULES ]]; then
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
    if (( ! unchanged )); then restore_file=1; fi
    if [[ -n $input ]]; then
        nft -f "$input" || die '加载规则失败；保留原有内核规则，并尝试恢复保存的配置。'
    fi
    # Toggling ip_forward also changes per-interface IPv4 settings. Never do
    # so for a failed nft transaction or when merely removing a mapping.
    trap - EXIT
    if [[ -e $stage/previous ]]; then
        rm -f -- "$stage/previous" || die '规则已生效，但无法删除旧配置备份。'
    fi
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
    local action=${1-} src port dst target proto tables i found=0 unchanged=0 lock_mode=-x
    case $action in
        -h|--help) [[ $# == 1 ]] || die '用法见 --help。'; usage; return ;;
        --version) [[ $# == 1 ]] || die '用法见 --help。'; printf '%s\n' "$SCRIPT_VERSION"; return ;;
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
        lock_mode=-s
    else
        command -v nft >/dev/null || die '请先安装 nftables。'
        [[ -d /run/systemd/system ]] || die '需要运行 systemd 的 Debian / Ubuntu。'
    fi
    exec 9>> "$LOCK" || die "无法打开锁 $LOCK。"
    flock "$lock_mode" 9 || die '无法锁定规则配置。'
    load_rows
    case $action in
        list) list_rules; return ;;
        add) check_endpoints "$2" "$3" "$4" "${6-both}" ;;
    esac
    if (( ${#rows[@]} == 0 )); then
        tables=$(nft list tables) || die '无法查询 nftables，请检查内核和权限。'
        ! has_table "$tables" || die "已有同名表 ip $TABLE，但没有本脚本的配置；拒绝覆盖。"
    fi
    for i in "${!rows[@]}"; do
        [[ ${rows[i]} == "$2 $3 "* ]] || continue
        found=1
        if [[ $action == add && ${rows[i]} == "$2 $3 $4 $5 ${6-both}" ]]; then
            unchanged=1
        else
            unset 'rows[i]'
        fi
    done
    if [[ $action == add ]]; then
        if (( ! unchanged )); then rows+=("$2 $3 $4 $5 ${6-both}"); fi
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
