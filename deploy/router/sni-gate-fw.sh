#!/bin/sh
# ============================================================================
# sni-gate-fw.sh — sni-gate 沙箱防火墙（Phase 4，fail-closed，单事务原子替换）
# 环境: OpenWrt 18.06.4 / BusyBox ash / iptables 1.6.2 / ip6tables 1.6.2 / ipset 6.38
# 严格 POSIX sh：无 bashism（无 local / [[ ]] / 数组 / pipefail）
# ----------------------------------------------------------------------------
# 数据面（全部由本脚本独占，前缀 SNI_GATE；通过 iptables-restore --noflush
# 单次内核 COMMIT 原子替换整链，重放期间零空链/零无挂载窗口）:
#   mangle PREROUTING  -i eth0 / tailscale0 -m set --match-set sni_gate_src src -j SNI_GATE
#   ip rule  pref 5090 fwmark 0x200/0x200 lookup 102
#   ip route table 102: local default dev lo
#   nat PREROUTING     -i eth0 / tailscale0 -m set --match-set sni_gate_src src -j SNI_GATE_NAT
#   nat OUTPUT:        -d 127.0.0.0/8 RETURN；-m mark --mark 0xff/0xff RETURN
#   filter FORWARD     -m set --match-set sni_gate_src src -j SNI_GATE_FWD
#   ip6tables FORWARD  -i eth0 -j SNI_GATE_V6_FWD
#
# 用法:
#   sni-gate-fw.sh apply                       # 按名单全量原子重建（幂等，带互斥锁与原子 swap）
#   sni-gate-fw.sh remove                      # 卸载全部规则/规则路由/ipset（保留名单文件）
#   sni-gate-fw.sh add-cidr <cidr> [mac]       # 加条目 + 立即 apply
#   sni-gate-fw.sh del-cidr <cidr>             # 删条目 + 立即 apply
#   sni-gate-fw.sh status                      # 只读展示
# ============================================================================

set -u
LC_ALL=C
export LC_ALL

PROG=$(basename "$0")
CONF=${SNI_GATE_CONF:-/etc/sni-gate/sandbox-cidrs.conf}
LOCK_FILE=${PROXY_FW_LOCK:-/var/lock/proxy-fw.lock}
IPSET_NAME=sni_gate_src
# 必须用高位 0x200/0x200：0x2/0x2 会与 mihomo/sni-gate 的 0xff (255) 按位重叠
MARK=0x200
TABLE=102
RULE_PREF=5090
CH_MANGLE=SNI_GATE
CH_NAT=SNI_GATE_NAT
CH_FWD=SNI_GATE_FWD
CH_V6=SNI_GATE_V6_FWD
GATE_PORT=${SNI_GATE_PORT:-18443}
DNS_UPSTREAM=${SNI_GATE_DNS_UPSTREAM:-10.0.0.1:53}
SANDBOX_IF=${SNI_GATE_IFACE:-eth0}
# 额外三层入站接口（空格分隔）；绝不可包含 pppoe-wan
SANDBOX_EXTRA_IFACES=${SNI_GATE_EXTRA_IFACES:-tailscale0}
LEASES=${SNI_GATE_LEASES:-/tmp/dhcp.leases}

_TMP_IPSET=""
_CLEANUP_FILES=""

info() { printf '%s: %s\n' "$PROG" "$*"; }
warn() { printf '%s: WARN: %s\n' "$PROG" "$*" >&2; }
die()  { printf '%s: ERROR: %s\n' "$PROG" "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
need_cmd() { have "$1" || die "缺少命令: $1"; }
need_root() { [ "$(id -u)" = 0 ] || die "需要 root"; }
ipt()          { iptables -w 10 "$@"; }
ipt6()         { ip6tables -w 10 "$@"; }
ipt_restore()  { iptables-restore --noflush -w 10 "$@"; }
ipt6_restore() { ip6tables-restore --noflush -w 10 "$@"; }

cleanup_tmp() {
	if [ -n "$_CLEANUP_FILES" ]; then
		rm -f $_CLEANUP_FILES 2>/dev/null || true
	fi
	if [ -n "$_TMP_IPSET" ] && have ipset; then
		ipset destroy "$_TMP_IPSET" 2>/dev/null || true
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

# ------------------------------------------------------------------ 校验

validate_cidr() {
	_vc=$1
	case $_vc in *[!0-9./]*) return 1 ;; esac
	case $_vc in *.*/*) ;; *) return 1 ;; esac
	_vc_pfx=${_vc#*/}
	case $_vc_pfx in ''|*[!0-9]*) return 1 ;; esac
	[ "$_vc_pfx" -le 32 ] || return 1
	_vc_ip=${_vc%/*}
	_n=0
	IFS=.
	for _oct in $_vc_ip; do
		_n=$((_n + 1))
		case $_oct in ''|*[!0-9]*) unset IFS; return 1 ;; esac
		[ "$_oct" -le 255 ] || { unset IFS; return 1; }
	done
	unset IFS
	[ "$_n" -eq 4 ] || return 1
	return 0
}

validate_mac() {
	case $1 in
		[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]) return 0 ;;
	esac
	return 1
}

is_cgnat_cidr() {
	_ic_ip=${1%%/*}
	case $1 in
		*/*)
			_ic_pfx=${1#*/}
			case $_ic_pfx in ''|*[!0-9]*) return 1 ;; esac
			[ "$_ic_pfx" -ge 10 ] || return 1
			;;
	esac
	case $_ic_ip in
		100.*.*.*) ;;
		*) return 1 ;;
	esac
	_ic_rest=${_ic_ip#100.}
	_ic_o2=${_ic_rest%%.*}
	case $_ic_o2 in ''|*[!0-9]*) return 1 ;; esac
	[ "$_ic_o2" -ge 64 ] && [ "$_ic_o2" -le 127 ]
}

# ------------------------------------------------------------------ 名单读写

conf_lines() {
	[ -f "$CONF" ] || return 0
	while IFS= read -r _line || [ -n "$_line" ]; do
		_line=$(printf '%s\n' "$_line" | sed 's/#.*//; s/^[[:space:]]*//; s/[[:space:]]*$//')
		[ -n "$_line" ] || continue
		printf '%s\n' "$_line"
	done < "$CONF"
}

entry_cidr() { printf '%s\n' "${1%% *}"; }

entry_mac() {
	case $1 in
		*' '*) printf '%s\n' "${1#* }" ;;
		*)     printf '\n' ;;
	esac
}

atomic_write_conf() {
	_aw_src=$1
	_aw_dir=$(dirname "$CONF")
	[ -d "$_aw_dir" ] || mkdir -p "$_aw_dir" || die "无法创建 $_aw_dir"
	_aw_tmp="$_aw_dir/.$(basename "$CONF").tmp.$$"
	_CLEANUP_FILES="$_CLEANUP_FILES $_aw_tmp"
	: > "$_aw_tmp" || die "无法创建临时文件 $_aw_tmp"
	chmod 600 "$_aw_tmp" 2>/dev/null || true
	cat "$_aw_src" > "$_aw_tmp" || die "写入 $_aw_tmp 失败"
	mv -f "$_aw_tmp" "$CONF" || die "原子替换 $CONF 失败"
}

conf_set() {
	_cs_cidr=$1
	_cs_mac=${2:-}
	_cs_in=$(mktemp /tmp/sni-gate-conf.XXXXXX) || die "mktemp 失败"
	_cs_out="$_cs_in.new"
	_CLEANUP_FILES="$_CLEANUP_FILES $_cs_in $_cs_out"
	conf_lines > "$_cs_in"
	: > "$_cs_out"
	_cs_found=0
	while IFS= read -r _l; do
		_c=$(entry_cidr "$_l")
		_m=$(entry_mac "$_l")
		if [ "$_c" = "$_cs_cidr" ]; then
			_cs_found=1
			if [ -n "$_cs_mac" ]; then _m=$_cs_mac; fi
		fi
		if [ -n "$_m" ]; then
			printf '%s %s\n' "$_c" "$_m" >> "$_cs_out"
		else
			printf '%s\n' "$_c" >> "$_cs_out"
		fi
	done < "$_cs_in"
	if [ "$_cs_found" = 0 ]; then
		if [ -n "$_cs_mac" ]; then
			printf '%s %s\n' "$_cs_cidr" "$_cs_mac" >> "$_cs_out"
		else
			printf '%s\n' "$_cs_cidr" >> "$_cs_out"
		fi
	fi
	atomic_write_conf "$_cs_out"
	rm -f "$_cs_in" "$_cs_out"
}

conf_set_cidr_only() {
	_cso_cidr=$1
	_cso_in=$(mktemp /tmp/sni-gate-conf.XXXXXX) || die "mktemp 失败"
	_cso_out="$_cso_in.new"
	_CLEANUP_FILES="$_CLEANUP_FILES $_cso_in $_cso_out"
	conf_lines > "$_cso_in"
	: > "$_cso_out"
	_cso_found=0
	while IFS= read -r _l; do
		_c=$(entry_cidr "$_l")
		if [ "$_c" = "$_cso_cidr" ]; then
			_cso_found=1
			printf '%s\n' "$_c" >> "$_cso_out"
			continue
		fi
		printf '%s\n' "$_l" >> "$_cso_out"
	done < "$_cso_in"
	[ "$_cso_found" = 1 ] || printf '%s\n' "$_cso_cidr" >> "$_cso_out"
	atomic_write_conf "$_cso_out"
	rm -f "$_cso_in" "$_cso_out"
}

conf_del() {
	_cd_cidr=$1
	[ -f "$CONF" ] || return 0
	_cd_in=$(mktemp /tmp/sni-gate-conf.XXXXXX) || die "mktemp 失败"
	_cd_out="$_cd_in.new"
	_CLEANUP_FILES="$_CLEANUP_FILES $_cd_in $_cd_out"
	conf_lines > "$_cd_in"
	: > "$_cd_out"
	_cd_hit=0
	while IFS= read -r _l; do
		_c=$(entry_cidr "$_l")
		if [ "$_c" = "$_cd_cidr" ]; then
			_cd_hit=1
			continue
		fi
		printf '%s\n' "$_l" >> "$_cd_out"
	done < "$_cd_in"
	atomic_write_conf "$_cd_out"
	rm -f "$_cd_in" "$_cd_out"
	[ "$_cd_hit" = 1 ] || warn "名单中没有 $_cd_cidr，已按原样保留其余条目"
}

# ------------------------------------------------------------------ MAC 发现

neigh_macs() {
	_nm_cidr=$1
	_nm_ip=${_nm_cidr%/*}
	_nm_pfx=${_nm_cidr#*/}
	case $_nm_pfx in ''|*[!0-9]*) return 1 ;; esac
	[ "$_nm_pfx" -le 32 ] || return 1
	ip neigh show dev "$SANDBOX_IF" 2>/dev/null | awk -v ip="$_nm_ip" -v pfx="$_nm_pfx" '
		function ipnum(s,   p) {
			split(s, p, ".")
			return p[1] * 16777216 + p[2] * 65536 + p[3] * 256 + p[4] + 0
		}
		BEGIN {
			block = 2 ^ (32 - pfx)
			net = int(ipnum(ip) / block) * block
		}
		{
			if (index($1, ":") > 0) next
			mac = ""
			bad = 0
			for (i = 1; i <= NF; i++) {
				if ($i == "lladdr") mac = $(i + 1)
				if ($i == "FAILED" || $i == "INCOMPLETE") bad = 1
			}
			if (mac == "" || bad) next
			if (int(ipnum($1) / block) * block == net) print tolower(mac)
		}'
}

leases_macs() {
	_lm_cidr=$1
	_lm_ip=${_lm_cidr%/*}
	_lm_pfx=${_lm_cidr#*/}
	case $_lm_pfx in ''|*[!0-9]*) return 1 ;; esac
	[ "$_lm_pfx" -le 32 ] || return 1
	[ -r "$LEASES" ] || return 0
	awk -v ip="$_lm_ip" -v pfx="$_lm_pfx" '
		function ipnum(s,   p) {
			split(s, p, ".")
			return p[1] * 16777216 + p[2] * 65536 + p[3] * 256 + p[4] + 0
		}
		BEGIN {
			block = 2 ^ (32 - pfx)
			net = int(ipnum(ip) / block) * block
		}
		NF >= 3 {
			mac = $2
			if ($3 !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) next
			if (mac !~ /^[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]$/) next
			if (int(ipnum($3) / block) * block == net) print tolower(mac)
		}' "$LEASES"
}

discover_macs() {
	{ neigh_macs "$1"; leases_macs "$1"; } | sort -u
}

discover_mac() {
	_dm_mac=$(neigh_macs "$1" | head -n 1)
	if [ -z "$_dm_mac" ]; then
		_dm_mac=$(leases_macs "$1" | head -n 1)
	fi
	printf '%s\n' "$_dm_mac"
}

resolve_missing_macs() {
	[ -f "$CONF" ] || return 0
	_rm_in=$(mktemp /tmp/sni-gate-conf.XXXXXX) || die "mktemp 失败"
	_rm_out="$_rm_in.new"
	_CLEANUP_FILES="$_CLEANUP_FILES $_rm_in $_rm_out"
	conf_lines > "$_rm_in"
	: > "$_rm_out"
	_rm_changed=0
	while IFS= read -r _l; do
		_c=$(entry_cidr "$_l")
		_m=$(entry_mac "$_l")
		_rm_pfx=${_c#*/}
		if [ -z "$_m" ] && [ "$_rm_pfx" = 32 ] && ! is_cgnat_cidr "$_c"; then
			_m=$(discover_mac "$_c")
			if [ -n "$_m" ]; then
				_rm_changed=1
				info "自动发现 $_c -> $_m"
			fi
		fi
		if [ -n "$_m" ]; then
			printf '%s %s\n' "$_c" "$_m" >> "$_rm_out"
		else
			printf '%s\n' "$_c" >> "$_rm_out"
		fi
	done < "$_rm_in"
	if [ "$_rm_changed" = 1 ]; then
		atomic_write_conf "$_rm_out"
	fi
	rm -f "$_rm_in" "$_rm_out"
}

# ------------------------------------------------------------------ 原子表提交辅助

# 构造有效入站接口列表（首个为 SANDBOX_IF，其后为去重且不含 pppoe-wan 的额外接口）
sandbox_ifaces_ordered() {
	_sio_out="$SANDBOX_IF"
	for _sio_i in $SANDBOX_EXTRA_IFACES; do
		case $_sio_i in ''|"$SANDBOX_IF"|pppoe-wan) continue ;; esac
		case " $_sio_out " in
			*" $_sio_i "*) continue ;;
		esac
		_sio_out="$_sio_out $_sio_i"
	done
	printf '%s\n' "$_sio_out"
}

# 检查 PREROUTING 顶部是否已是精确的一组 <iface> -> <target_chain> 跳转且无多余副本
# 参数: $1=snapshot_file $2=target_chain $3=ordered_ifaces
prerouting_jumps_exact() {
	_pje_file=$1
	_pje_ch=$2
	_pje_ifs=$3
	_pje_k=0
	for _pje_i in $_pje_ifs; do _pje_k=$((_pje_k + 1)); done
	_pje_tot=$(awk -v ch="$_pje_ch" 'NR > 1 && $0 ~ (" -j " ch "($| )") { c++ } END { print c+0 }' "$_pje_file")
	[ "$_pje_tot" -eq "$_pje_k" ] || return 1
	_pje_ln=2
	for _pje_i in $_pje_ifs; do
		_pje_want="-A PREROUTING -i $_pje_i -m set --match-set $IPSET_NAME src -j $_pje_ch"
		_pje_got=$(sed -n "${_pje_ln}p" "$_pje_file")
		[ "$_pje_got" = "$_pje_want" ] || return 1
		_pje_ln=$((_pje_ln + 1))
	done
	return 0
}

# 生成 PREROUTING 的原子替换指令（仅当不精确时调用）：逆序删除旧跳转 + 逆序头插新跳转
emit_prerouting_jump_fix() {
	_epf_file=$1
	_epf_ch=$2
	_epf_ifs=$3
	awk -v ch="$_epf_ch" 'NR > 1 && $0 ~ (" -j " ch "($| )") { print NR - 1 }' "$_epf_file" | sort -rn | while IFS= read -r _idx; do
		[ -n "$_idx" ] && printf -- '-D PREROUTING %s\n' "$_idx"
	done
	_epf_rev=""
	for _epf_i in $_epf_ifs; do
		_epf_rev="$_epf_i $_epf_rev"
	done
	for _epf_i in $_epf_rev; do
		printf -- '-I PREROUTING 1 -i %s -m set --match-set %s src -j %s\n' "$_epf_i" "$IPSET_NAME" "$_epf_ch"
	done
}

apply_mangle_atomic() {
	_ama_ifs=$1
	_ama_try=0
	while [ "$_ama_try" -lt 2 ]; do
		_ama_try=$((_ama_try + 1))
		_ama_cur=$(mktemp /tmp/sni-gate-mcur.XXXXXX) || return 1
		_ama_rf=$(mktemp /tmp/sni-gate-mrf.XXXXXX) || { rm -f "$_ama_cur"; return 1; }
		_CLEANUP_FILES="$_CLEANUP_FILES $_ama_cur $_ama_rf"
		ipt -t mangle -S PREROUTING > "$_ama_cur" 2>/dev/null || : > "$_ama_cur"
		_ama_fix=0
		prerouting_jumps_exact "$_ama_cur" "$CH_MANGLE" "$_ama_ifs" || _ama_fix=1
		_onip=""
		[ -n "${SNI_GATE_TPROXY_ONIP:-}" ] && _onip="--on-ip $SNI_GATE_TPROXY_ONIP"
		{
			printf '*mangle\n'
			printf ':%s - [0:0]\n' "$CH_MANGLE"
			printf -- '-F %s\n' "$CH_MANGLE"
			printf -- '-A %s -p udp --dport 53 -j ACCEPT\n' "$CH_MANGLE"
			printf -- '-A %s -p tcp --dport 53 -j ACCEPT\n' "$CH_MANGLE"
			for _net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4; do
				printf -- '-A %s -d %s -j ACCEPT\n' "$CH_MANGLE" "$_net"
			done
			printf -- '-A %s -p tcp -j TPROXY %s --on-port %s --tproxy-mark %s/%s\n' "$CH_MANGLE" "$_onip" "$GATE_PORT" "$MARK" "$MARK"
			printf -- '-A %s -p udp -j TPROXY %s --on-port %s --tproxy-mark %s/%s\n' "$CH_MANGLE" "$_onip" "$GATE_PORT" "$MARK" "$MARK"
			printf -- '-A %s -j ACCEPT\n' "$CH_MANGLE"
			if [ "$_ama_fix" = 1 ]; then
				emit_prerouting_jump_fix "$_ama_cur" "$CH_MANGLE" "$_ama_ifs"
			fi
			printf 'COMMIT\n'
		} > "$_ama_rf"
		if ipt_restore < "$_ama_rf"; then
			rm -f "$_ama_cur" "$_ama_rf"
			return 0
		fi
		rm -f "$_ama_cur" "$_ama_rf"
		[ "$_ama_fix" = 0 ] && break
	done
	return 1
}

apply_nat_atomic() {
	_ana_ifs=$1
	_ana_try=0
	while [ "$_ana_try" -lt 2 ]; do
		_ana_try=$((_ana_try + 1))
		_ana_pre=$(mktemp /tmp/sni-gate-npre.XXXXXX) || return 1
		_ana_out=$(mktemp /tmp/sni-gate-nout.XXXXXX) || { rm -f "$_ana_pre"; return 1; }
		_ana_rf=$(mktemp /tmp/sni-gate-nrf.XXXXXX) || { rm -f "$_ana_pre" "$_ana_out"; return 1; }
		_CLEANUP_FILES="$_CLEANUP_FILES $_ana_pre $_ana_out $_ana_rf"
		ipt -t nat -S PREROUTING > "$_ana_pre" 2>/dev/null || : > "$_ana_pre"
		ipt -t nat -S OUTPUT > "$_ana_out" 2>/dev/null || : > "$_ana_out"

		_ana_fix_pre=0
		prerouting_jumps_exact "$_ana_pre" "$CH_NAT" "$_ana_ifs" || _ana_fix_pre=1

		_ana_fix_out=1
		_o1=$(sed -n '2p' "$_ana_out")
		_o2=$(sed -n '3p' "$_ana_out")
		_o_lo_c=$(grep -c '^-A OUTPUT -d 127\.0\.0\.0/8 -j RETURN$' "$_ana_out" || true)
		_o_ff_c=$(grep -c '^-A OUTPUT -m mark --mark 0xff/0xff -j RETURN$' "$_ana_out" || true)
		if [ "$_o1" = "-A OUTPUT -d 127.0.0.0/8 -j RETURN" ] \
			&& [ "$_o2" = "-A OUTPUT -m mark --mark 0xff/0xff -j RETURN" ] \
			&& [ "$_o_lo_c" -eq 1 ] && [ "$_o_ff_c" -eq 1 ]; then
			_ana_fix_out=0
		fi

		{
			printf '*nat\n'
			printf ':%s - [0:0]\n' "$CH_NAT"
			printf -- '-F %s\n' "$CH_NAT"
			printf -- '-A %s -p udp --dport 53 -j DNAT --to-destination %s\n' "$CH_NAT" "$DNS_UPSTREAM"
			printf -- '-A %s -p tcp --dport 53 -j DNAT --to-destination %s\n' "$CH_NAT" "$DNS_UPSTREAM"
			printf -- '-A %s -j ACCEPT\n' "$CH_NAT"
			if [ "$_ana_fix_pre" = 1 ]; then
				emit_prerouting_jump_fix "$_ana_pre" "$CH_NAT" "$_ana_ifs"
			fi
			if [ "$_ana_fix_out" = 1 ]; then
				awk 'NR > 1 && ($0 == "-A OUTPUT -d 127.0.0.0/8 -j RETURN" || $0 == "-A OUTPUT -m mark --mark 0xff/0xff -j RETURN") { print NR - 1 }' "$_ana_out" \
					| sort -rn | while IFS= read -r _idx; do
						[ -n "$_idx" ] && printf -- '-D OUTPUT %s\n' "$_idx"
					done
				printf -- '-I OUTPUT 1 -m mark --mark 0xff/0xff -j RETURN\n'
				printf -- '-I OUTPUT 1 -d 127.0.0.0/8 -j RETURN\n'
			fi
			printf 'COMMIT\n'
		} > "$_ana_rf"
		if ipt_restore < "$_ana_rf"; then
			rm -f "$_ana_pre" "$_ana_out" "$_ana_rf"
			return 0
		fi
		rm -f "$_ana_pre" "$_ana_out" "$_ana_rf"
		[ "$_ana_fix_pre" = 0 ] && [ "$_ana_fix_out" = 0 ] && break
	done
	return 1
}

apply_filter_atomic() {
	_afa_try=0
	while [ "$_afa_try" -lt 2 ]; do
		_afa_try=$((_afa_try + 1))
		_afa_cur=$(mktemp /tmp/sni-gate-fcur.XXXXXX) || return 1
		_afa_rf=$(mktemp /tmp/sni-gate-frf.XXXXXX) || { rm -f "$_afa_cur"; return 1; }
		_CLEANUP_FILES="$_CLEANUP_FILES $_afa_cur $_afa_rf"
		ipt -S FORWARD > "$_afa_cur" 2>/dev/null || : > "$_afa_cur"

		_afa_fix=1
		_f1=$(sed -n '2p' "$_afa_cur")
		_fc=$(awk -v ch="$CH_FWD" 'NR > 1 && $0 ~ (" -j " ch "($| )") { c++ } END { print c+0 }' "$_afa_cur")
		if [ "$_f1" = "-A FORWARD -m set --match-set $IPSET_NAME src -j $CH_FWD" ] && [ "$_fc" -eq 1 ]; then
			_afa_fix=0
		fi

		{
			printf '*filter\n'
			printf ':%s - [0:0]\n' "$CH_FWD"
			printf -- '-F %s\n' "$CH_FWD"
			printf -- '-A %s -o %s -j RETURN\n' "$CH_FWD" "$SANDBOX_IF"
			printf -- '-A %s -o tailscale0 -d 100.64.0.0/10 -j RETURN\n' "$CH_FWD"
			printf -- '-A %s -j REJECT --reject-with icmp-port-unreachable\n' "$CH_FWD"
			if [ "$_afa_fix" = 1 ]; then
				awk -v ch="$CH_FWD" 'NR > 1 && $0 ~ (" -j " ch "($| )") { print NR - 1 }' "$_afa_cur" \
					| sort -rn | while IFS= read -r _idx; do
						[ -n "$_idx" ] && printf -- '-D FORWARD %s\n' "$_idx"
					done
				printf -- '-I FORWARD 1 -m set --match-set %s src -j %s\n' "$IPSET_NAME" "$CH_FWD"
			fi
			printf 'COMMIT\n'
		} > "$_afa_rf"
		if ipt_restore < "$_afa_rf"; then
			rm -f "$_afa_cur" "$_afa_rf"
			return 0
		fi
		rm -f "$_afa_cur" "$_afa_rf"
		[ "$_afa_fix" = 0 ] && break
	done
	return 1
}

apply_v6_atomic() {
	_av6_macfile=$1
	_av6_try=0
	while [ "$_av6_try" -lt 2 ]; do
		_av6_try=$((_av6_try + 1))
		_av6_cur=$(mktemp /tmp/sni-gate-v6cur.XXXXXX) || return 1
		_av6_rf=$(mktemp /tmp/sni-gate-v6rf.XXXXXX) || { rm -f "$_av6_cur"; return 1; }
		_CLEANUP_FILES="$_CLEANUP_FILES $_av6_cur $_av6_rf"
		ipt6 -S FORWARD > "$_av6_cur" 2>/dev/null || : > "$_av6_cur"

		_av6_fix=1
		_v1=$(sed -n '2p' "$_av6_cur")
		_vc=$(awk -v ch="$CH_V6" 'NR > 1 && $0 ~ (" -j " ch "($| )") { c++ } END { print c+0 }' "$_av6_cur")
		if [ "$_v1" = "-A FORWARD -i $SANDBOX_IF -j $CH_V6" ] && [ "$_vc" -eq 1 ]; then
			_av6_fix=0
		fi

		{
			printf '*filter\n'
			printf ':%s - [0:0]\n' "$CH_V6"
			printf -- '-F %s\n' "$CH_V6"
			while IFS= read -r _mu; do
				[ -n "$_mu" ] || continue
				printf -- '-A %s -m mac --mac-source %s ! -o %s -j REJECT\n' "$CH_V6" "$_mu" "$SANDBOX_IF"
			done < "$_av6_macfile"
			if [ "$_av6_fix" = 1 ]; then
				awk -v ch="$CH_V6" 'NR > 1 && $0 ~ (" -j " ch "($| )") { print NR - 1 }' "$_av6_cur" \
					| sort -rn | while IFS= read -r _idx; do
						[ -n "$_idx" ] && printf -- '-D FORWARD %s\n' "$_idx"
					done
				printf -- '-I FORWARD 1 -i %s -j %s\n' "$SANDBOX_IF" "$CH_V6"
			fi
			printf 'COMMIT\n'
		} > "$_av6_rf"
		if ipt6_restore < "$_av6_rf"; then
			rm -f "$_av6_cur" "$_av6_rf"
			return 0
		fi
		rm -f "$_av6_cur" "$_av6_rf"
		[ "$_av6_fix" = 0 ] && break
	done
	return 1
}

# ------------------------------------------------------------------ 规则

apply_rules() {
	need_root
	need_cmd ip
	need_cmd iptables
	need_cmd iptables-restore
	need_cmd ip6tables
	need_cmd ip6tables-restore
	need_cmd ipset

	_err=0
	resolve_missing_macs

	# --- ipset：新建独立 PID 临时集再原子 swap，避免并发覆盖或重建窗口期漏拦 ---
	_TMP_IPSET="${IPSET_NAME}_$$"
	ipset -exist create "$IPSET_NAME" hash:net || die "ipset create $IPSET_NAME 失败"
	ipset destroy "$_TMP_IPSET" 2>/dev/null || true
	ipset create "$_TMP_IPSET" hash:net || die "ipset create $_TMP_IPSET 失败"
	_ip_list=$(mktemp /tmp/sni-gate-set.XXXXXX) || die "mktemp 失败"
	_CLEANUP_FILES="$_CLEANUP_FILES $_ip_list"
	conf_lines > "$_ip_list"
	_ip_cnt=0
	while IFS= read -r _l; do
		_c=$(entry_cidr "$_l")
		if ! validate_cidr "$_c"; then
			warn "忽略非法 CIDR: $_c"
			continue
		fi
		if ipset add "$_TMP_IPSET" "$_c" -exist; then
			_ip_cnt=$((_ip_cnt + 1))
		else
			warn "ipset add $_c 失败"
			_err=1
		fi
	done < "$_ip_list"
	rm -f "$_ip_list"
	if ! ipset swap "$_TMP_IPSET" "$IPSET_NAME"; then
		warn "ipset swap 失败，保留旧集"
		_err=1
	fi
	ipset destroy "$_TMP_IPSET" 2>/dev/null || true
	_TMP_IPSET=""
	info "ipset $IPSET_NAME: $_ip_cnt 条"

	# --- 策略路由（table 102 承载 TPROXY 的 local 路由；已就绪则无间隙保持）---
	ip route replace local default dev lo table "$TABLE" || { warn "ip route table $TABLE 设置失败"; _err=1; }
	_rule_cnt=$(ip rule show 2>/dev/null | grep -c "^${RULE_PREF}:" || true)
	_rule_ok=$(ip rule show 2>/dev/null | grep -c "^${RULE_PREF}:.*fwmark ${MARK}/${MARK} lookup ${TABLE}[[:space:]]*$" || true)
	if [ "$_rule_cnt" != "1" ] || [ "$_rule_ok" != "1" ]; then
		while ip rule show 2>/dev/null | grep -q "^${RULE_PREF}:"; do
			ip rule del pref "$RULE_PREF" 2>/dev/null || break
		done
		ip rule add pref "$RULE_PREF" fwmark "$MARK/$MARK" lookup "$TABLE" || { warn "ip rule pref $RULE_PREF 添加失败"; _err=1; }
	fi

	_ordered_ifs=$(sandbox_ifaces_ordered)

	# --- 单事务原子应用 mangle / nat / filter ---
	apply_mangle_atomic "$_ordered_ifs" || { warn "mangle $CH_MANGLE 原子提交失败（xt_TPROXY?）"; _err=1; }
	apply_nat_atomic "$_ordered_ifs" || { warn "nat $CH_NAT 原子提交失败"; _err=1; }
	apply_filter_atomic || { warn "filter $CH_FWD 原子提交失败"; _err=1; }

	# --- ip6tables：收集全部有效 MAC 后单事务原子提交 ---
	_v6in=$(mktemp /tmp/sni-gate-v6.XXXXXX) || die "mktemp 失败"
	_v6all="$_v6in.macs"
	_v6uniq="$_v6in.uniq"
	_v6valid="$_v6in.valid"
	_CLEANUP_FILES="$_CLEANUP_FILES $_v6in $_v6all $_v6uniq $_v6valid"
	conf_lines > "$_v6in"
	: > "$_v6all"
	: > "$_v6valid"
	_v6n=0
	_v6missing=0
	while IFS= read -r _l; do
		_c=$(entry_cidr "$_l")
		_m=$(entry_mac "$_l")
		if is_cgnat_cidr "$_c"; then
			continue
		fi
		_had=0
		if [ -n "$_m" ]; then
			printf '%s\n' "$_m" >> "$_v6all"
			_had=1
		fi
		_need=0
		case $_c in
			*/*) _p=${_c#*/} ;;
			*)   _p= ;;
		esac
		if [ -n "$_p" ]; then
			if [ "$_p" = 32 ]; then
				[ -n "$_m" ] || _need=1
			else
				_need=1
			fi
		fi
		if [ "$_need" = 1 ]; then
			_dm=$(discover_macs "$_c")
			if [ -n "$_dm" ]; then
				printf '%s\n' "$_dm" >> "$_v6all"
				_had=1
			fi
		fi
		if [ "$_had" = 0 ]; then
			_v6missing=$((_v6missing + 1))
			warn "条目 $_c 该网段内未发现任何 MAC"
		fi
	done < "$_v6in"
	tr 'A-F' 'a-f' < "$_v6all" | sort -u > "$_v6uniq"
	while IFS= read -r _mu; do
		[ -n "$_mu" ] || continue
		if ! validate_mac "$_mu"; then
			warn "忽略非法 MAC: $_mu"
			continue
		fi
		printf '%s\n' "$_mu" >> "$_v6valid"
		_v6n=$((_v6n + 1))
	done < "$_v6uniq"
	apply_v6_atomic "$_v6valid" || { warn "ip6tables $CH_V6 原子提交失败（xt_mac?）"; _err=1; }
	rm -f "$_v6in" "$_v6all" "$_v6uniq" "$_v6valid"
	info "IPv6 按 MAC 阻断: $_v6n 条"
	if [ "$_v6missing" -gt 0 ]; then
		warn "有 $_v6missing 条名单没解析到 MAC —— 这些设备/网段仍可能用 IPv6 直出 WAN！"
		warn "设备上线后重跑 '$PROG apply'，或 '$PROG add-cidr <cidr> <mac>' 显式指定。"
	fi

	if [ "$_err" -ne 0 ]; then
		warn "apply 存在错误 (rc=$_err)"
		return 1
	fi
	info "apply 完成（单事务原子提交）。沙箱出口 = TPROXY 127.0.0.1:$GATE_PORT，直连 WAN 已 REJECT。"
	return 0
}

remove_rules() {
	need_root
	need_cmd ip
	need_cmd iptables
	while ipt -t mangle -D PREROUTING -i "$SANDBOX_IF" -m set --match-set "$IPSET_NAME" src -j "$CH_MANGLE" 2>/dev/null; do :; done
	while ipt -t mangle -D PREROUTING -m set --match-set "$IPSET_NAME" src -j "$CH_MANGLE" 2>/dev/null; do :; done
	while ipt -t nat -D PREROUTING -i "$SANDBOX_IF" -m set --match-set "$IPSET_NAME" src -j "$CH_NAT" 2>/dev/null; do :; done
	while ipt -t nat -D PREROUTING -m set --match-set "$IPSET_NAME" src -j "$CH_NAT" 2>/dev/null; do :; done
	for _if in $SANDBOX_EXTRA_IFACES; do
		case $_if in ''|"$SANDBOX_IF"|pppoe-wan) continue ;; esac
		while ipt -t mangle -D PREROUTING -i "$_if" -m set --match-set "$IPSET_NAME" src -j "$CH_MANGLE" 2>/dev/null; do :; done
		while ipt -t nat -D PREROUTING -i "$_if" -m set --match-set "$IPSET_NAME" src -j "$CH_NAT" 2>/dev/null; do :; done
	done
	while ipt -D FORWARD -m set --match-set "$IPSET_NAME" src -j "$CH_FWD" 2>/dev/null; do :; done
	while ipt -t nat -D OUTPUT -d 127.0.0.0/8 -j RETURN 2>/dev/null; do :; done
	while ipt -t nat -D OUTPUT -m mark --mark 0xff/0xff -j RETURN 2>/dev/null; do :; done
	if have ip6tables; then
		while ipt6 -D FORWARD -i "$SANDBOX_IF" -j "$CH_V6" 2>/dev/null; do :; done
		ipt6 -F "$CH_V6" 2>/dev/null || true
		ipt6 -X "$CH_V6" 2>/dev/null || true
	fi
	for _pair in "mangle:$CH_MANGLE" "nat:$CH_NAT" "filter:$CH_FWD"; do
		_tbl=${_pair%%:*}
		_chn=${_pair#*:}
		ipt -t "$_tbl" -F "$_chn" 2>/dev/null || true
		ipt -t "$_tbl" -X "$_chn" 2>/dev/null || true
	done
	while ip rule show 2>/dev/null | grep -q "^${RULE_PREF}:"; do
		ip rule del pref "$RULE_PREF" 2>/dev/null || break
	done
	ip route del local default dev lo table "$TABLE" 2>/dev/null || true
	if have ipset; then
		ipset destroy "$IPSET_NAME" 2>/dev/null || true
		ipset destroy "${IPSET_NAME}_new" 2>/dev/null || true
		if ipset list "$IPSET_NAME" >/dev/null 2>&1; then
			warn "ipset $IPSET_NAME 仍存在（可能仍被其他链引用）"
		fi
	fi
	info "remove 完成；名单文件 $CONF 保留未动。"
}

show_status() {
	echo "== 名单 ($CONF) =="
	conf_lines | sed 's/^/  /'
	echo "== ipset ($IPSET_NAME) =="
	if have ipset && ipset list "$IPSET_NAME" 2>/dev/null; then :; else echo "  (不存在)"; fi
	echo "== ip rule (pref $RULE_PREF) =="
	ip rule show 2>/dev/null | grep "^${RULE_PREF}:" || echo "  (无)"
	echo "== table $TABLE =="
	ip route show table "$TABLE" 2>/dev/null | sed 's/^/  /' || true
	echo "== mangle $CH_MANGLE / nat $CH_NAT / filter $CH_FWD =="
	ipt -t mangle -S "$CH_MANGLE" 2>/dev/null || echo "  (mangle 链不存在)"
	ipt -t nat -S "$CH_NAT" 2>/dev/null || echo "  (nat 链不存在)"
	ipt -S "$CH_FWD" 2>/dev/null || echo "  (filter 链不存在)"
	echo "== ip6tables $CH_V6 =="
	ipt6 -S "$CH_V6" 2>/dev/null || echo "  (链不存在)"
	echo "== gate 监听 (:$GATE_PORT) =="
	_hex=$(printf '%04X' "$GATE_PORT")
	_listen=$(awk -v p=":$_hex" 'NR > 1 && $4 == "0A" && index($2, p) > 0 {print $2}' /proc/net/tcp /proc/net/tcp6 2>/dev/null)
	if [ -n "$_listen" ]; then
		printf '  %s\n' $_listen
	else
		warn "没有任何套接字监听 :$GATE_PORT —— gate 未启动，TPROXY 会丢弃沙箱流量"
	fi
	echo "== 挂载点 =="
	ipt -t mangle -S PREROUTING 2>/dev/null | grep "$CH_MANGLE" || echo "  (mangle PREROUTING 未挂载)"
	ipt -t nat -S PREROUTING 2>/dev/null | grep "$CH_NAT" || echo "  (nat PREROUTING 未挂载)"
	ipt -S FORWARD 2>/dev/null | grep "$CH_FWD" || echo "  (FORWARD 未挂载)"
	ipt6 -S FORWARD 2>/dev/null | grep "$CH_V6" || echo "  (ip6tables FORWARD 未挂载)"
}

cmd_add_cidr() {
	[ -n "${1:-}" ] || die "用法: $PROG add-cidr <cidr> [mac]"
	validate_cidr "$1" || die "非法 CIDR: $1（例: 10.99.0.23/32 或 10.99.0.0/24）"
	_add_pfx=${1#*/}
	[ "$_add_pfx" -ge 16 ] || die "拒绝过宽网段: $1（前缀必须 >= 16，与 UI 的 /16～/32 限制一致）"
	if is_cgnat_cidr "$1"; then
		conf_set_cidr_only "$1"
		info "sandbox += $1（Tailscale 三层接口，无 MAC）"
	elif [ -n "${2:-}" ]; then
		_add_mac=$(printf '%s' "$2" | tr 'A-F' 'a-f')
		validate_mac "$_add_mac" || die "非法 MAC: $2"
		conf_set "$1" "$_add_mac"
		info "sandbox += $1 (mac $_add_mac)"
	elif [ "$_add_pfx" = 32 ]; then
		_add_mac=$(discover_mac "$1")
		_add_mac=$(printf '%s' "$_add_mac" | tr 'A-F' 'a-f')
		conf_set "$1" "$_add_mac"
		if [ -n "$_add_mac" ]; then
			info "sandbox += $1 (mac $_add_mac)"
		else
			warn "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
			warn "无法从 'ip neigh show dev $SANDBOX_IF' 解析 $1 的 MAC！"
			warn "该条目不会被 IPv6 阻断；也绝不会退化成「封整段 eth0 的 IPv6」。"
			warn "设备上线后重试: $PROG add-cidr $1"
			warn "或显式指定:     $PROG add-cidr $1 aa:bb:cc:dd:ee:ff"
			warn "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
		fi
	else
		conf_set_cidr_only "$1"
		info "sandbox += $1（网段：apply 时动态收集该网段内全部 MAC）"
	fi
	apply_rules
}

cmd_del_cidr() {
	[ -n "${1:-}" ] || die "用法: $PROG del-cidr <cidr>"
	validate_cidr "$1" || die "非法 CIDR: $1"
	conf_del "$1"
	info "sandbox -= $1"
	apply_rules
}

usage() {
	awk 'NR > 1 { if ($0 !~ /^#/) exit; sub(/^# ?/, ""); print }' "$0"
}

case ${1:-} in
	apply)     acquire_lock; apply_rules ;;
	remove)    acquire_lock; remove_rules ;;
	status)    show_status ;;
	add-cidr)  acquire_lock; shift; cmd_add_cidr "${1:-}" "${2:-}" ;;
	del-cidr)  acquire_lock; shift; cmd_del_cidr "${1:-}" ;;
	-h|--help|help) usage ;;
	*) die "用法: $PROG apply|remove|add-cidr <cidr> [mac]|del-cidr <cidr>|status" ;;
esac
