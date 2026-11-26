#!/bin/sh
# ============================================================================
# phase0-backup.sh — 任何改动前的状态快照（可重复执行，每次一目录）
# 位置建议: /usr/sbin/phase0-backup.sh
# 严格 POSIX sh（BusyBox ash）。
# ----------------------------------------------------------------------------
# 快照内容:
#   etc/*            network / firewall / dhcp / mihomo.yml / Caddyfile / init 脚本 / sni-gate 配置
#   iptables.save    iptables-save 全表（没有该命令时退化为逐表 -S）
#   ip6tables.save   ip6tables-save
#   ipset.save       ipset save
#   iprule.txt       ip rule show
#   iproute-*.txt    table main/100/102/200
#   sysctl.txt       accept_local / src_valid_mark / ip_forward 等关键值
#   ports.txt        监听端口与所属进程（ss / netstat）
#   ps.txt           完整进程表（用于辨认 ss-redir / uot2 / mihomo 的真实命令行）
#   uci-*.txt        uci export network / firewall
#   mihomo-test.txt  mihomo -v 与 mihomo -t 的输出
#   MANIFEST.txt     本目录包含什么、主机信息、失败/跳过项
#
# 用法: phase0-backup.sh [--base DIR] [--label LABEL]
# 默认: --base /root/sni-gate-backup  --label phase0
# 环境变量: BACKUP_BASE
# ============================================================================

set -u
LC_ALL=C
export LC_ALL

PROG=$(basename "$0")
BASE=${BACKUP_BASE:-/root/sni-gate-backup}
LABEL=phase0

info() { printf '%s: %s\n' "$PROG" "$*"; }
warn() { printf '%s: WARN: %s\n' "$PROG" "$*" >&2; }
die()  { printf '%s: ERROR: %s\n' "$PROG" "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

while [ $# -gt 0 ]; do
	case $1 in
		--base)  BASE=$2; shift 2 ;;
		--label) LABEL=$2; shift 2 ;;
		-h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		*) die "未知参数: $1" ;;
	esac
done

[ "$(id -u)" = 0 ] || die "需要 root"

TS=$(date +%Y%m%dT%H%M%S)
DIR="$BASE/${TS}_${LABEL}"
mkdir -p "$DIR" || die "无法创建 $DIR"
chmod 700 "$BASE" "$DIR" 2>/dev/null || true

MAN="$DIR/MANIFEST.txt"
: > "$MAN"
{
	echo "sni-gate backup"
	echo "host      : $(uname -n)"
	echo "kernel    : $(uname -s) $(uname -r) $(uname -m)"
	echo "created   : $(date '+%Y-%m-%dT%H:%M:%S%z')"
	echo "label     : $LABEL"
	echo "dir       : $DIR"
	echo
} >> "$MAN"

# ---------------------------------------------------------------- 文件

keep() {
	_src=$1
	if [ ! -e "$_src" ]; then
		printf 'missing: %s\n' "$_src" >> "$MAN"
		return 0
	fi
	_rel=${_src#/}
	_dst="$DIR/$_rel"
	mkdir -p "$(dirname "$_dst")"
	if cp -p "$_src" "$_dst" 2>/dev/null; then
		printf 'copy: %s\n' "$_src" >> "$MAN"
	else
		printf 'copy-FAILED: %s\n' "$_src" >> "$MAN"
		warn "复制失败: $_src"
	fi
}

for f in \
	/etc/config/network \
	/etc/config/firewall \
	/etc/config/dhcp \
	/etc/mihomo.yml \
	/etc/caddy/Caddyfile \
	/etc/init.d/mihomo \
	/etc/init.d/sni-gate \
	/etc/rc.local \
	/etc/crontabs/root \
	/etc/hosts \
	/etc/sni-gate/config.yaml \
	/etc/sni-gate/sandbox-cidrs.conf \
	/usr/sbin/setup-udp-tun.sh \
	/usr/sbin/sni-gate-fw.sh \
	/usr/sbin/mihomo-normal-tproxy-fw.sh \
	/etc/firewall.sni-gate
do
	keep "$f"
done

# ---------------------------------------------------------------- 命令转储

dump() { # outfile cmd...
	_out=$1
	shift
	{
		if "$@" 2>&1; then :; else printf '# command failed: %s\n' "$*"; fi
	} > "$_out" 2>&1
}

if have iptables-save; then
	dump "$DIR/iptables.save" iptables-save
else
	: > "$DIR/iptables.save"
	for _t in filter nat mangle raw; do
		printf '*%s\n' "$_t" >> "$DIR/iptables.save"
		iptables -t "$_t" -S >> "$DIR/iptables.save" 2>&1 || true
		printf 'COMMIT\n' >> "$DIR/iptables.save"
	done
fi

if have ip6tables-save; then
	dump "$DIR/ip6tables.save" ip6tables-save
else
	: > "$DIR/ip6tables.save"
	for _t in filter nat mangle raw; do
		printf '*%s\n' "$_t" >> "$DIR/ip6tables.save"
		ip6tables -t "$_t" -S >> "$DIR/ip6tables.save" 2>&1 || true
		printf 'COMMIT\n' >> "$DIR/ip6tables.save"
	done
fi

have ipset && dump "$DIR/ipset.save" ipset save
dump "$DIR/iprule.txt" ip rule show
dump "$DIR/iproute-main.txt" ip route show table main
dump "$DIR/iproute-100.txt" ip route show table 100
dump "$DIR/iproute-102.txt" ip route show table 102
dump "$DIR/iproute-200.txt" ip route show table 200
dump "$DIR/ipaddr.txt" ip addr show
dump "$DIR/ps.txt" ps w
if have ss; then
	dump "$DIR/ports.txt" ss -lntup
elif have netstat; then
	dump "$DIR/ports.txt" netstat -lntup
else
	printf '# no ss/netstat\n' > "$DIR/ports.txt"
fi
have uci && dump "$DIR/uci-network.txt" uci export network
have uci && dump "$DIR/uci-firewall.txt" uci export firewall
if [ -x /usr/local/bin/mihomo ]; then
	dump "$DIR/mihomo-test.txt" /usr/local/bin/mihomo -d /root -f /etc/mihomo.yml -t
fi

# ---------------------------------------------------------------- sysctl

{
	echo "net.ipv4.ip_forward=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo '?')"
	for i in all eth0 tun0 wgs tailscale0 acc pppoe-wan lo; do
		for k in accept_local src_valid_mark; do
			v=$(cat "/proc/sys/net/ipv4/conf/$i/$k" 2>/dev/null || echo '?')
			echo "net.ipv4.conf.$i.$k=$v"
		done
	done
	echo "net.ipv4.conf.all.rp_filter=$(cat /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || echo '?')"
} > "$DIR/sysctl.txt"

# ---------------------------------------------------------------- 收尾

printf '\nfiles: %s\n' "$(find "$DIR" -type f | wc -l | tr -d ' ')" >> "$MAN"
printf 'size : %s\n' "$(du -sk "$DIR" 2>/dev/null | awk '{print $1 " KiB"}')" >> "$MAN"
printf '%s\n' "$DIR" > "$BASE/LATEST.new" && mv "$BASE/LATEST.new" "$BASE/LATEST"
ln -sfn "$DIR" "$BASE/latest" 2>/dev/null || true

info "快照完成: $DIR"
info "回滚用法: rollback-phase3.sh --from '$DIR'   或   rollback-phase4.sh --from '$DIR'"
