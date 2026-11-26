#!/bin/sh
# ============================================================================
# mihomo-normal-tproxy-fw.sh — Phase 4 Normal TPROXY 防火墙（单事务原子替换）
# 严格 POSIX sh：无 bashism。
# ----------------------------------------------------------------------------
# 源集合（硬编码，绝不包含 10.0.0.0/24）:
#   10.0.1.0/24   lan_autoproxy
#   10.0.2.0/24   tun0 (OpenVPN)
#   10.0.3.0/24   wgs  (WireGuard)
#   10.10.10.0/24 LAN_PROXYALL
#   100.64.0.0/10 Tailscale CGNAT
#
# 数据面（通过 iptables-restore --noflush 单次内核 COMMIT 原子替换整链）:
#   ipset mihomo_normal_src hash:net
#   ipset mihomo_cn_bypass  hash:net (from /etc/chinadns_chnroute.txt)
#   ip rule  pref 5100 fwmark 0x100/0x100 lookup 100
#   ip route table 100: local default dev lo
#   ip rule  pref 5205 fwmark 0xff lookup main
#   sysctl net.ipv4.conf.{eth0,tun0,wgs,tailscale0,acc}.accept_local=1
#   mangle PREROUTING: 挂载点**插在 SNI_GATE 之后**（沙箱永远优先于 Normal）
# ============================================================================

set -u
LC_ALL=C
export LC_ALL

PROG=$(basename "$0")
LOCK_FILE=${PROXY_FW_LOCK:-/var/lock/proxy-fw.lock}
IPSET_NAME=mihomo_normal_src
CN_IPSET=mihomo_cn_bypass
CN_FILE=${MIHOMO_CN_FILE:-/etc/chinadns_chnroute.txt}
DIRECT4_IPSET=domain_direct4
PROXYALL_NET=10.10.10.0/24
MARK=0x100
TABLE=${MIHOMO_NORMAL_TABLE:-100}
PREF=${MIHOMO_NORMAL_PREF:-5100}
PREF_MAIN=5205
PORT=${MIHOMO_TPROXY_PORT:-7893}
CH=MIHOMO_NORMAL
IFACES="eth0 tun0 wgs tailscale0 acc"

NETS="10.0.1.0/24 10.0.2.0/24 10.0.3.0/24 10.10.10.0/24 100.64.0.0/10"
RETURNS="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4"

_TMP_SRC=""
_TMP_CN=""
_CLEANUP_FILES=""

info() { printf '%s: %s\n' "$PROG" "$*"; }
warn() { printf '%s: WARN: %s\n' "$PROG" "$*" >&2; }
die()  { printf '%s: ERROR: %s\n' "$PROG" "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
ipt()         { iptables -w 10 "$@"; }
ipt_restore() { iptables-restore --noflush -w 10 "$@"; }

cleanup_tmp() {
	if [ -n "$_CLEANUP_FILES" ]; then
		rm -f $_CLEANUP_FILES 2>/dev/null || true
	fi
	if have ipset; then
		[ -n "$_TMP_SRC" ] && ipset destroy "$_TMP_SRC" 2>/dev/null || true
		[ -n "$_TMP_CN" ] && ipset destroy "$_TMP_CN" 2>/dev/null || true
	fi
}
trap cleanup_tmp EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

acquire_lock() {
	_lk_dir=$(dirname "$LOCK_FILE")
	[ -d "$_lk_dir" ] || mkdir -p "$_lk_dir" || die "无法创建锁目录 $_lk_dir"
	exec 9>"$LOCK_FILE" || die "无法打开锁文件 $LOCK_FILE"
	_lk_w=0
	while ! flock -x -n 9; do
		[ "$_lk_w" -ge 30 ] && die "获取锁超时 (${LOCK_FILE})"
		sleep 1
		_lk_w=$((_lk_w + 1))
	done
}

set_sysctl() {
	[ -w "/proc/sys/$1" ] || return 0
	printf '%s\n' "$2" > "/proc/sys/$1" || warn "写 /proc/sys/$1 失败"
}

apply_sysctl() {
	for _i in $IFACES; do
		set_sysctl "net/ipv4/conf/$_i/accept_local" 1
	done
	set_sysctl "net/ipv4/conf/all/src_valid_mark" 1
	_fwd=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)
	[ "$_fwd" = 1 ] || warn "net.ipv4.ip_forward=$_fwd（转发未开启，TPROXY 流量到不了 mihomo）"
}

apply_mangle_atomic() {
	_am_has_cn=$1
	_am_has_d4=$2
	_am_try=0
	while [ "$_am_try" -lt 2 ]; do
		_am_try=$((_am_try + 1))
		_am_cur=$(mktemp /tmp/mihomo-normal-cur.XXXXXX) || return 1
		_am_rf=$(mktemp /tmp/mihomo-normal-rf.XXXXXX) || { rm -f "$_am_cur"; return 1; }
		_CLEANUP_FILES="$_CLEANUP_FILES $_am_cur $_am_rf"
		ipt -t mangle -S PREROUTING > "$_am_cur" 2>/dev/null || : > "$_am_cur"

		_sni_last=$(awk 'NR > 1 && $0 ~ / -j SNI_GATE($| )/ { l = NR - 1 } END { print l + 0 }' "$_am_cur")
		_norm_cnt=$(awk -v ch="$CH" 'NR > 1 && $0 ~ (" -j " ch "($| )") { c++ } END { print c + 0 }' "$_am_cur")
		_norm_pos=$(awk -v ch="$CH" 'NR > 1 && $0 ~ (" -j " ch "($| )") { print NR - 1; exit }' "$_am_cur")
		[ -n "$_norm_pos" ] || _norm_pos=0
		_want_pos=$((_sni_last + 1))
		_want_rule="-A PREROUTING -m set --match-set $IPSET_NAME src -j $CH"

		_am_fix=1
		if [ "$_norm_cnt" -eq 1 ] && [ "$_norm_pos" -eq "$_want_pos" ]; then
			_got_rule=$(sed -n "$((_want_pos + 1))p" "$_am_cur")
			[ "$_got_rule" = "$_want_rule" ] && _am_fix=0
		fi

		if [ "$_sni_last" -eq 0 ]; then
			warn "PREROUTING 未见 SNI_GATE；MIHOMO_NORMAL 先插到第 1 位。请先执行 /usr/sbin/sni-gate-fw.sh apply。"
		fi

		{
			printf '*mangle\n'
			printf ':%s - [0:0]\n' "$CH"
			printf -- '-F %s\n' "$CH"
			printf -- '-A %s -i pppoe-wan -j ACCEPT\n' "$CH"
			printf -- '-A %s -i eth3 -j ACCEPT\n' "$CH"
			printf -- '-A %s -p udp --dport 53 -j ACCEPT\n' "$CH"
			printf -- '-A %s -p tcp --dport 53 -j ACCEPT\n' "$CH"
			for _net in $RETURNS; do
				printf -- '-A %s -d %s -j ACCEPT\n' "$CH" "$_net"
			done
			if [ "$_am_has_cn" = 1 ]; then
				printf -- '-A %s ! -s %s -m set --match-set %s dst -j ACCEPT\n' "$CH" "$PROXYALL_NET" "$CN_IPSET"
			fi
			if [ "$_am_has_d4" = 1 ]; then
				printf -- '-A %s ! -s %s -m set --match-set %s dst -j ACCEPT\n' "$CH" "$PROXYALL_NET" "$DIRECT4_IPSET"
			fi
			printf -- '-A %s -p tcp -j TPROXY --on-port %s --tproxy-mark %s/%s\n' "$CH" "$PORT" "$MARK" "$MARK"
			printf -- '-A %s -p udp -j TPROXY --on-port %s --tproxy-mark %s/%s\n' "$CH" "$PORT" "$MARK" "$MARK"
			printf -- '-A %s -j ACCEPT\n' "$CH"
			if [ "$_am_fix" = 1 ]; then
				_before_sni=$(awk -v ch="$CH" -v sl="$_sni_last" 'NR > 1 && $0 ~ (" -j " ch "($| )") && (NR - 1) < sl { c++ } END { print c + 0 }' "$_am_cur")
				awk -v ch="$CH" 'NR > 1 && $0 ~ (" -j " ch "($| )") { print NR - 1 }' "$_am_cur" \
					| sort -rn | while IFS= read -r _idx; do
						[ -n "$_idx" ] && printf -- '-D PREROUTING %s\n' "$_idx"
					done
				_ins_pos=$((_sni_last - _before_sni + 1))
				[ "$_ins_pos" -lt 1 ] && _ins_pos=1
				printf -- '-I PREROUTING %s -m set --match-set %s src -j %s\n' "$_ins_pos" "$IPSET_NAME" "$CH"
			fi
			printf 'COMMIT\n'
		} > "$_am_rf"

		if ipt_restore < "$_am_rf"; then
			if [ "$_am_fix" = 1 ]; then
				info "MIHOMO_NORMAL 已原子挂载于 PREROUTING 第 ${_ins_pos} 位（SNI_GATE 之后）"
			else
				info "MIHOMO_NORMAL 已单事务原子更新（PREROUTING 第 ${_want_pos} 位无间隙保持）"
			fi
			rm -f "$_am_cur" "$_am_rf"
			return 0
		fi
		rm -f "$_am_cur" "$_am_rf"
		[ "$_am_fix" = 0 ] && break
	done
	return 1
}

apply_rules() {
	[ "$(id -u)" = 0 ] || die "需要 root"
	for _c in ip iptables iptables-restore ipset; do have "$_c" || die "缺少命令: $_c"; done
	_err=0

	# --- ipset（独立 PID 临时集 + 原子 swap，固定内容）---
	_TMP_SRC="${IPSET_NAME}_$$"
	ipset -exist create "$IPSET_NAME" hash:net || die "ipset create 失败"
	ipset destroy "$_TMP_SRC" 2>/dev/null || true
	ipset create "$_TMP_SRC" hash:net || die "ipset create 临时集失败"
	for _n in $NETS; do
		ipset add "$_TMP_SRC" "$_n" -exist || { warn "ipset add $_n 失败"; _err=1; }
	done
	if ! ipset swap "$_TMP_SRC" "$IPSET_NAME"; then
		warn "ipset swap 失败"
		_err=1
	fi
	ipset destroy "$_TMP_SRC" 2>/dev/null || true
	_TMP_SRC=""
	info "ipset $IPSET_NAME: $(ipset list "$IPSET_NAME" 2>/dev/null | awk -F': ' '/^Number of entries/{print $2}') 条（10.0.0.0/24 明确排除）"

	# --- 国内 chnroute 内核直通集合（独立 PID 临时集 + 原子 restore + swap）---
	_has_cn=0
	if [ -s "$CN_FILE" ]; then
		_TMP_CN="${CN_IPSET}_$$"
		ipset -exist create "$CN_IPSET" hash:net maxelem 65536 || { warn "ipset create $CN_IPSET 失败"; _err=1; }
		ipset destroy "$_TMP_CN" 2>/dev/null || true
		_cn_tmp=$(mktemp /tmp/mihomo-cn.XXXXXX) || die "mktemp 失败"
		_CLEANUP_FILES="$_CLEANUP_FILES $_cn_tmp"
		{
			printf 'create %s hash:net family inet hashsize 4096 maxelem 65536\n' "$_TMP_CN"
			awk -v s="$_TMP_CN" '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { printf "add %s %s -exist\n", s, $0 }' "$CN_FILE"
		} > "$_cn_tmp"
		if ipset restore < "$_cn_tmp"; then
			if ipset swap "$_TMP_CN" "$CN_IPSET"; then
				_has_cn=1
			else
				warn "ipset swap $CN_IPSET 失败"
				_err=1
			fi
		else
			warn "ipset restore $CN_IPSET 失败"
			_err=1
		fi
		rm -f "$_cn_tmp"
		ipset destroy "$_TMP_CN" 2>/dev/null || true
		_TMP_CN=""
		if [ "$_has_cn" = 1 ]; then
			info "ipset $CN_IPSET: $(ipset list "$CN_IPSET" 2>/dev/null | awk -F': ' '/^Number of entries/{print $2}') 条（内核直通，排除 $PROXYALL_NET）"
		fi
	fi

	apply_sysctl

	# --- 策略路由（已就绪则无间隙保持）---
	ip route replace local default dev lo table "$TABLE" || { warn "table $TABLE 设置 local default 失败"; _err=1; }
	_r_cnt=$(ip rule show 2>/dev/null | grep -c "^${PREF}:" || true)
	_r_ok=$(ip rule show 2>/dev/null | grep -c "^${PREF}:.*fwmark ${MARK}/${MARK} lookup ${TABLE}[[:space:]]*$" || true)
	if [ "$_r_cnt" != "1" ] || [ "$_r_ok" != "1" ]; then
		while ip rule show 2>/dev/null | grep -q "^${PREF}:"; do
			ip rule del pref "$PREF" 2>/dev/null || break
		done
		ip rule add pref "$PREF" fwmark "$MARK/$MARK" lookup "$TABLE" || { warn "ip rule pref $PREF 失败"; _err=1; }
	fi
	_rm_cnt=$(ip rule show 2>/dev/null | grep -c "^${PREF_MAIN}:" || true)
	_rm_ok=$(ip rule show 2>/dev/null | grep -c "^${PREF_MAIN}:.*fwmark 0xff lookup main[[:space:]]*$" || true)
	if [ "$_rm_cnt" != "1" ] || [ "$_rm_ok" != "1" ]; then
		while ip rule show 2>/dev/null | grep -q "^${PREF_MAIN}:"; do
			ip rule del pref "$PREF_MAIN" 2>/dev/null || break
		done
		ip rule add pref "$PREF_MAIN" fwmark 0xff lookup main || { warn "ip rule pref $PREF_MAIN 失败"; _err=1; }
	fi

	_use_cn=0
	if [ "$_has_cn" = 1 ] || ipset list "$CN_IPSET" >/dev/null 2>&1; then _use_cn=1; fi
	_use_d4=0
	if ipset list "$DIRECT4_IPSET" >/dev/null 2>&1; then _use_d4=1; fi

	apply_mangle_atomic "$_use_cn" "$_use_d4" || { warn "mangle $CH 原子提交失败（xt_TPROXY?）"; _err=1; }

	if [ "$_err" -ne 0 ]; then
		warn "Normal TPROXY apply 存在错误 (rc=$_err)"
		return 1
	fi
	info "Normal TPROXY 就绪: 源集合 -> 127.0.0.1:$PORT (mark $MARK, table $TABLE, pref $PREF)"
	return 0
}

remove_rules() {
	[ "$(id -u)" = 0 ] || die "需要 root"
	while ipt -t mangle -D PREROUTING -m set --match-set "$IPSET_NAME" src -j "$CH" 2>/dev/null; do :; done
	while ipt -t mangle -D PREROUTING -i eth0 -m set --match-set "$IPSET_NAME" src -j "$CH" 2>/dev/null; do :; done
	ipt -t mangle -F "$CH" 2>/dev/null || true
	ipt -t mangle -X "$CH" 2>/dev/null || true
	while ip rule show 2>/dev/null | grep -q "^${PREF}:"; do
		ip rule del pref "$PREF" 2>/dev/null || break
	done
	while ip rule show 2>/dev/null | grep -q "^${PREF_MAIN}:"; do
		ip rule del pref "$PREF_MAIN" 2>/dev/null || break
	done
	ip route del local default dev lo table "$TABLE" 2>/dev/null || true
	if have ipset; then
		ipset destroy "$IPSET_NAME" 2>/dev/null || true
		ipset destroy "${IPSET_NAME}_new" 2>/dev/null || true
		ipset destroy "$CN_IPSET" 2>/dev/null || true
		ipset destroy "${CN_IPSET}_new" 2>/dev/null || true
	fi
	info "Normal TPROXY 已卸载。ss-redir 的 pref $PREF / table $TABLE 需由 rollback-phase4.sh 还原。"
}

show_status() {
	echo "== ipset $IPSET_NAME =="
	ipset list "$IPSET_NAME" 2>/dev/null | sed -n '1,20p' || echo "  (不存在)"
	echo "== ip rule =="
	ip rule show 2>/dev/null | grep -E "^(${PREF}|${PREF_MAIN}):" || echo "  (无)"
	echo "== table $TABLE =="
	ip route show table "$TABLE" 2>/dev/null | sed 's/^/  /'
	echo "== mangle $CH =="
	ipt -t mangle -S "$CH" 2>/dev/null || echo "  (链不存在)"
	echo "== PREROUTING 顺序 =="
	ipt -t mangle -S PREROUTING 2>/dev/null | grep -E 'SNI_GATE|MIHOMO_NORMAL' || echo "  (两者均未挂载)"
	echo "== accept_local =="
	for _i in $IFACES; do
		printf '  %s: %s\n' "$_i" "$(cat "/proc/sys/net/ipv4/conf/$_i/accept_local" 2>/dev/null || echo '?')"
	done
}

case ${1:-} in
	apply)  acquire_lock; apply_rules ;;
	remove) acquire_lock; remove_rules ;;
	status) show_status ;;
	-h|--help|help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//' ;;
	*) die "用法: $PROG apply|remove|status" ;;
esac
