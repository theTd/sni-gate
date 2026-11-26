#!/bin/sh
# ============================================================================
# rollback-phase3.sh — 回滚 Phase 3（sni-gate 沙箱 + Phase 2 mihomo 增量）
# 位置建议: /usr/sbin/rollback-phase3.sh
# 严格 POSIX sh（BusyBox ash）。
# ----------------------------------------------------------------------------
# 做什么:
#   1) 回滚前再拍一张快照（phase0-backup.sh --label pre-rollback-phase3）
#   2) 停用并 disable sni-gate，卸载 SNI_GATE* 规则（sni-gate-fw.sh remove）
#   3) 用快照里的 /etc/mihomo.yml 覆盖当前配置（去掉 否决/出口-* 增量）
#   4) restart mihomo，并**显式**执行 /usr/sbin/setup-udp-tun.sh
#      （mihomo restart 会清掉 Meta TUN 与 table 200，不跑这步 uot2 立即断流）
#
# 不做什么:
#   - 不碰 ss-redir / uot2 的进程与 iptables 规则（Phase 3 未改动它们）
#   - 绝不执行 `ip rule flush` / `iptables -F` 全表清空
#
# 用法: rollback-phase3.sh [--from DIR] [--latest] [--yes] [--dry-run]
# 默认快照: $BASE/LATEST（/root/sni-gate-backup/LATEST）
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

latest_snapshot() {
	if [ -f "$BASE/LATEST" ]; then
		_l=$(cat "$BASE/LATEST" 2>/dev/null)
		if [ -n "$_l" ] && [ -d "$_l" ]; then
			printf '%s\n' "$_l"
			return 0
		fi
	fi
	_l=$(ls -1d "$BASE"/*/ 2>/dev/null | sed 's:/$::' | sort | tail -n 1)
	[ -n "$_l" ] || die "在 $BASE 下找不到任何快照；先用 phase0-backup.sh 建一个"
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
[ -f "$SNAP/MANIFEST.txt" ] || die "$SNAP 不像 phase0-backup.sh 产生的快照（缺 MANIFEST.txt）"

echo "=================================================================="
echo " 回滚 Phase 3 -> 快照: $SNAP"
sed -n '1,6p' "$SNAP/MANIFEST.txt" | sed 's/^/   /'
echo "=================================================================="
echo " 将被停止/卸载: sni-gate 服务、SNI_GATE* iptables/ipset/ip rule(5090)"
echo " 将被覆盖    : /etc/mihomo.yml"
echo " 之后执行    : /etc/init.d/mihomo restart + /usr/sbin/setup-udp-tun.sh"
echo " 不会触碰    : ss-redir、uot2、tailscale、10.0.0.0/24 的直连语义"
echo "=================================================================="

if [ "$DRY" = 1 ]; then
	info "dry-run 结束，未做任何修改"
	exit 0
fi

if [ "$YES" != 1 ]; then
	printf '确认回滚? 输入 yes 继续: '
	read -r _ans || _ans=
	[ "$_ans" = yes ] || die "已取消"
fi

# 1) 回滚前快照
if [ -x /usr/sbin/phase0-backup.sh ]; then
	/usr/sbin/phase0-backup.sh --label pre-rollback-phase3 --base "$BASE" \
		|| warn "回滚前快照失败，继续（当前状态未保存）"
else
	warn "找不到 /usr/sbin/phase0-backup.sh，跳过回滚前快照"
fi

# 2) 停 sni-gate + 卸规则
if [ -f /etc/init.d/sni-gate ]; then
	/etc/init.d/sni-gate stop 2>/dev/null || true
	/etc/init.d/sni-gate disable 2>/dev/null || true
	info "sni-gate 已停止并 disable（二进制与配置保留）"
fi
if [ -x /usr/sbin/sni-gate-fw.sh ]; then
	/usr/sbin/sni-gate-fw.sh remove || warn "sni-gate-fw.sh remove 报错，请检查 iptables -S"
else
	warn "缺少 /usr/sbin/sni-gate-fw.sh，跳过规则卸载"
fi

# 3) 还原 mihomo.yml
if [ -f "$SNAP/etc/mihomo.yml" ]; then
	cp -p /etc/mihomo.yml "/etc/mihomo.yml.pre-rb3.$(date +%Y%m%d%H%M%S)" 2>/dev/null || true
	cp "$SNAP/etc/mihomo.yml" /etc/mihomo.yml || die "覆盖 /etc/mihomo.yml 失败"
	info "/etc/mihomo.yml 已还原"
else
	warn "快照内无 etc/mihomo.yml，保留当前配置（Phase 2 组仍会存在）"
fi

# 4) 重启 mihomo + 恢复 Meta TUN（关键顺序）
if [ -x /etc/init.d/mihomo ]; then
	/etc/init.d/mihomo restart || warn "mihomo restart 失败"
else
	warn "找不到 /etc/init.d/mihomo，请手动重启 mihomo"
fi
if [ -x /usr/sbin/setup-udp-tun.sh ]; then
	/usr/sbin/setup-udp-tun.sh || warn "setup-udp-tun.sh 失败：Meta TUN/table 200 未恢复，uot2 可能断流"
	info "setup-udp-tun.sh 已执行"
else
	warn "缺少 /usr/sbin/setup-udp-tun.sh：mihomo 重启后 Meta TUN / table 200 未恢复！"
fi

# 5) 校验
echo "---- 校验 ----"
iptables -t mangle -S PREROUTING 2>/dev/null | grep -E 'SNI_GATE|MIHOMO_NORMAL' || echo "  mangle PREROUTING: 已无 sni-gate/normal 挂载"
ip rule show 2>/dev/null | grep '^5090:' || echo "  ip rule 5090: 已移除"
ip route show table 200 2>/dev/null | head -n 3 | sed 's/^/  table200: /' || true
pidof mihomo >/dev/null 2>&1 && echo "  mihomo: running" || echo "  mihomo: NOT running (检查日志)"
info "Phase 3 回滚完成。若 uot2 仍异常，确认 Meta TUN: ip link show Meta"
