#!/bin/sh
# ============================================================================
# rollback-phase4.sh — 回滚 Phase 4（Normal TPROXY / Meta TUN 退役），回到 pre-phase4
# 位置建议: /usr/sbin/rollback-phase4.sh
# 严格 POSIX sh（BusyBox ash）。
# ----------------------------------------------------------------------------
# 前提: 用 phase0-backup.sh 打一张「Phase 3 稳定态」的快照（例如 label=phase4-pre），
#       该快照必须包含 iptables.save / ip6tables.save / etc/mihomo.yml / etc/config/*。
#
# 做什么（顺序固定）:
#   1) 回滚前再拍一张快照
#   2) 卸载 MIHOMO_NORMAL（规则/规则路由/ipset/sysctl accept_local）
#   3) 用快照的 iptables.save / ip6tables.save 整表还原（ss-redir、uot2、fw3 规则一并回来）
#   4) 还原 /etc/config/network、/etc/config/firewall（UCI）+ network reload
#   5) 还原 /etc/mihomo.yml，restart mihomo
#   6) **显式**执行 /usr/sbin/setup-udp-tun.sh（恢复 Meta TUN 与 table 200）
#   7) 补回 ss-redir 的 ip rule（pref 5100 / 5205）与 table 100 路由
#   8) 若存在 ss-redir / uot2 的 init 脚本，重启它们；否则打印人工步骤
#
# 不做什么:
#   - 绝不 `ip rule flush`、绝不 `iptables -F` 全表清空（只用 iptables-restore 还原快照）
#   - 不删除 sni-gate（回滚目标是 Phase 3 稳定态；如快照本无 sni-gate，跳过即可）
#
# 用法: rollback-phase4.sh [--from DIR] [--latest] [--yes] [--dry-run]
# ============================================================================

set -u
LC_ALL=C
export LC_ALL

PROG=$(basename "$0")
BASE=${BACKUP_BASE:-/root/sni-gate-backup}
SNAP=
YES=0
DRY=0

info() { printf '%s: %s\n' "$PROG" "$*"; }
warn() { printf '%s: WARN: %s\n' "$PROG" "$*" >&2; }
die()  { printf '%s: ERROR: %s\n' "$PROG" "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

latest_snapshot() {
	if [ -f "$BASE/LATEST" ]; then
		_l=$(cat "$BASE/LATEST" 2>/dev/null)
		if [ -n "$_l" ] && [ -d "$_l" ]; then printf '%s\n' "$_l"; return 0; fi
	fi
	_l=$(ls -1d "$BASE"/*/ 2>/dev/null | sed 's:/$::' | sort | tail -n 1)
	[ -n "$_l" ] || die "在 $BASE 下找不到任何快照"
	printf '%s\n' "$_l"
}

while [ $# -gt 0 ]; do
	case $1 in
		--from)   SNAP=$2; shift 2 ;;
		--latest) SNAP=__LATEST__; shift ;;
		--yes|-y) YES=1; shift ;;
		--dry-run) DRY=1; shift ;;
		-h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		*) die "未知参数: $1" ;;
	esac
done

[ "$(id -u)" = 0 ] || die "需要 root"

[ "$SNAP" = __LATEST__ ] && SNAP=
[ -n "$SNAP" ] || SNAP=$(latest_snapshot)
[ -d "$SNAP" ] || die "快照目录不存在: $SNAP"
[ -f "$SNAP/MANIFEST.txt" ] || die "$SNAP 缺 MANIFEST.txt，拒绝操作"

echo "=================================================================="
echo " 回滚 Phase 4 -> 快照: $SNAP"
sed -n '1,6p' "$SNAP/MANIFEST.txt" | sed 's/^/   /'
echo "=================================================================="
echo " 步骤: 卸 MIHOMO_NORMAL -> iptables/ip6tables 整表还原 -> UCI 还原"
echo "       -> mihomo.yml 还原 -> restart mihomo -> setup-udp-tun.sh"
echo "       -> 补 ss-redir ip rule -> 重启 ss-redir/uot2（存在 init 时）"
echo " 风险: iptables-restore 会用快照覆盖当前全部表；回滚前会自动快照。"
echo "=================================================================="

if [ "$DRY" = 1 ]; then
	info "dry-run 结束，未做任何修改"
	for f in iptables.save ip6tables.save etc/mihomo.yml etc/config/network etc/config/firewall iproute-100.txt; do
		if [ -e "$SNAP/$f" ]; then
			printf '  有: %s\n' "$f"
		else
			printf '  缺: %s  (对应步骤会被跳过)\n' "$f"
		fi
	done
	exit 0
fi

if [ "$YES" != 1 ]; then
	printf '确认回滚到 pre-phase4? 输入 yes 继续: '
	read -r _ans || _ans=
	[ "$_ans" = yes ] || die "已取消"
fi

# 1) 回滚前快照
if [ -x /usr/sbin/phase0-backup.sh ]; then
	/usr/sbin/phase0-backup.sh --label pre-rollback-phase4 --base "$BASE" \
		|| warn "回滚前快照失败，继续"
else
	warn "找不到 /usr/sbin/phase0-backup.sh，跳过回滚前快照"
fi

# 2) 卸 Normal TPROXY
if [ -x /usr/sbin/mihomo-normal-tproxy-fw.sh ]; then
	/usr/sbin/mihomo-normal-tproxy-fw.sh remove || warn "MIHOMO_NORMAL 卸载报错，继续"
else
	warn "缺少 /usr/sbin/mihomo-normal-tproxy-fw.sh，跳过（残留规则会被下一步的 iptables-restore 清掉）"
fi

# 3) iptables / ip6tables 快照还原
restore_tables() { # file cmd label
	_f=$1
	_cmd=$2
	_lbl=$3
	if [ ! -s "$_f" ]; then
		warn "$_lbl 快照缺失或为空，跳过"
		return 0
	fi
	case $(head -n 1 "$_f") in
		\**) ;;
		*) warn "$_lbl 快照首行不是表头（可能写坏），拒绝 restore"; return 0 ;;
	esac
	if ! have "$_cmd"; then
		warn "$_cmd 不存在，跳过 $_lbl 还原"
		return 0
	fi
	if "$_cmd" < "$_f"; then
		info "$_lbl 已还原"
	else
		warn "$_lbl 还原失败（检查 $_f）"
	fi
}

restore_tables "$SNAP/iptables.save" iptables-restore "iptables"
restore_tables "$SNAP/ip6tables.save" ip6tables-restore "ip6tables"

# 4) UCI
for c in network firewall dhcp; do
	if [ -f "$SNAP/etc/config/$c" ]; then
		cp -p "/etc/config/$c" "/etc/config/$c.pre-rb4.$(date +%Y%m%d%H%M%S)" 2>/dev/null || true
		cp "$SNAP/etc/config/$c" "/etc/config/$c" || warn "还原 /etc/config/$c 失败"
		have uci && uci commit "$c" >/dev/null 2>&1 || true
		info "/etc/config/$c 已还原"
	fi
done
if [ -x /etc/init.d/network ]; then
	/etc/init.d/network reload || warn "network reload 失败"
fi

# 5) mihomo.yml + restart
if [ -f "$SNAP/etc/mihomo.yml" ]; then
	cp -p /etc/mihomo.yml "/etc/mihomo.yml.pre-rb4.$(date +%Y%m%d%H%M%S)" 2>/dev/null || true
	cp "$SNAP/etc/mihomo.yml" /etc/mihomo.yml || die "覆盖 /etc/mihomo.yml 失败"
	info "/etc/mihomo.yml 已还原"
else
	warn "快照内无 etc/mihomo.yml，保留当前配置"
fi
if [ -x /etc/init.d/mihomo ]; then
	/etc/init.d/mihomo restart || warn "mihomo restart 失败"
fi

# 6) 关键：显式恢复 Meta TUN / table 200
if [ -x /usr/sbin/setup-udp-tun.sh ]; then
	/usr/sbin/setup-udp-tun.sh || warn "setup-udp-tun.sh 失败：uot2 的 Meta TUN/table 200 未恢复！"
	info "setup-udp-tun.sh 已执行（Meta TUN / table 200）"
else
	warn "缺少 /usr/sbin/setup-udp-tun.sh！mihomo 重启后 uot2 会断流，必须人工恢复 Meta TUN。"
fi

# 7) ss-redir 的 ip rule 与 table 100（只补缺失项，不 flush）
ensure_rule_pref() { # pref args...
	_p=$1
	shift
	if ip rule show 2>/dev/null | grep -q "^${_p}:"; then
		info "ip rule pref $_p 已存在"
		return 0
	fi
	if ip rule add pref "$_p" "$@"; then
		info "ip rule pref $_p 已补回: $*"
	else
		warn "ip rule pref $_p 添加失败"
	fi
}

ensure_rule_pref 5100 fwmark 0x1 lookup 100
ensure_rule_pref 5205 fwmark 0xff lookup main

if [ -f "$SNAP/iproute-100.txt" ]; then
	_t100=$(mktemp /tmp/rb4-t100.XXXXXX) || die "mktemp 失败"
	grep -v '^#' "$SNAP/iproute-100.txt" 2>/dev/null | grep -v '^# command failed' > "$_t100"
	while IFS= read -r _r; do
		[ -n "$_r" ] || continue
		ip route add $_r table 100 2>/dev/null || true
	done < "$_t100"
	rm -f "$_t100"
	info "table 100 路由已尽力补回（来自快照 iproute-100.txt）"
fi

# 8) ss-redir / uot2 进程（存在 init 脚本才动）
if have pidof; then
	pidof ss-redir >/dev/null 2>&1 && info "ss-redir: running" || warn "ss-redir 未运行"
	pidof uot2 >/dev/null 2>&1 && info "uot2: running" || warn "uot2 未运行"
fi

_restarted=0
for _init in /etc/init.d/ss-redir /etc/init.d/shadowsocks /etc/init.d/shadowsocks-libev; do
	[ -x "$_init" ] && { "$_init" restart 2>/dev/null && { info "已重启 $_init"; _restarted=1; }; }
done
for _init in /etc/init.d/*uot*; do
	[ -x "$_init" ] && { "$_init" restart 2>/dev/null && { info "已重启 $_init"; _restarted=1; }; }
done
[ "$_restarted" = 1 ] || warn "未找到 ss-redir/uot2 的 init 脚本：请按快照 ps.txt 里的原始命令行人工拉起"

# 9) 若 Phase 3 的 sni-gate 仍在位，重放一次（iptables-restore 可能抹掉了自建链）
if [ -x /etc/init.d/sni-gate ] && [ -x /usr/sbin/sni-gate-fw.sh ]; then
	/usr/sbin/sni-gate-fw.sh apply || warn "sni-gate 规则重放失败"
	info "sni-gate 沙箱规则已按名单重放"
fi

echo "---- 校验清单 ----"
ip rule show 2>/dev/null | grep -E '^(5100|5205|5206|5208):' | sed 's/^/  /' || true
ip route show table 200 2>/dev/null | head -n 3 | sed 's/^/  table200: /' || true
ip link show Meta >/dev/null 2>&1 && echo "  Meta TUN: present" || echo "  Meta TUN: MISSING（uot2 将不可用）"
iptables -t mangle -S PREROUTING 2>/dev/null | grep MIHOMO_NORMAL && echo "  !! MIHOMO_NORMAL 仍挂载" || echo "  MIHOMO_NORMAL: 已卸载"
info "Phase 4 回滚完成。建议人工验证: 从 10.0.1.x 主机 curl -4 https://ifconfig.me , 观察 mihomo 日志与 uot2 状态"
