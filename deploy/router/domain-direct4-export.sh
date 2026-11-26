#!/bin/sh
# ============================================================================
# domain-direct4-export.sh — domain_direct4 源列表 -> mihomo direct4 rule-provider
# 位置: /usr/sbin/domain-direct4-export.sh
# 严格 POSIX sh（BusyBox ash）。
# ----------------------------------------------------------------------------
# 流程:
#   1) 读取源列表（默认 /root/.config/mihomo/rules/domain-direct4.src，可多份 --src）
#   2) 归一化成 classical rule-provider 文本（DOMAIN-SUFFIX / IP-CIDR / IP-CIDR6 ...）
#   3) 原子写入 /root/.config/mihomo/rules/direct4.txt（保留 .bak）
#   4) PUT /providers/rules/direct4 触发 mihomo 热重载（失败不致命，文件已就位）
#
# 源列表行格式（# 注释、空行忽略）:
#   example.com               -> DOMAIN-SUFFIX,example.com
#   +.example.com             -> DOMAIN-SUFFIX,example.com
#   exact:www.example.com     -> DOMAIN,www.example.com
#   1.2.3.4                   -> IP-CIDR,1.2.3.4,no-resolve
#   10.0.0.0/8                -> IP-CIDR,10.0.0.0/8,no-resolve
#   2001:db8::/48            -> IP-CIDR6,2001:db8::/48,no-resolve
#   DOMAIN,foo.example        -> 原样透传（已带规则类型的行不做转换）
#
# 用法:
#   domain-direct4-export.sh [--src FILE]... [--out FILE] [--controller URL]
#                            [--secret-file FILE] [--secret TOKEN]
#                            [--no-put] [--dry-run] [--allow-empty]
# 环境变量: MIHOMO_CONTROLLER / MIHOMO_SECRET / MIHOMO_SECRET_FILE
#
# 退出码: 0 成功；2 参数/输入错误；3 热更新失败（文件已写）
# ============================================================================

set -u
LC_ALL=C
export LC_ALL

PROG=$(basename "$0")
DEFAULT_SRC=/root/.config/mihomo/rules/domain-direct4.src
OUT=/root/.config/mihomo/rules/direct4.txt
CONTROLLER=${MIHOMO_CONTROLLER:-http://127.0.0.1:9092}
SECRET_FILE=${MIHOMO_SECRET_FILE:-/etc/sni-gate/mihomo.secret}
SECRET=${MIHOMO_SECRET:-}
DO_PUT=1
DRY=0
ALLOW_EMPTY=0

info() { printf '%s: %s\n' "$PROG" "$*"; }
warn() { printf '%s: WARN: %s\n' "$PROG" "$*" >&2; }
die()  { printf '%s: ERROR: %s\n' "$PROG" "$*" >&2; exit 2; }

usage() {
	sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
}

SRC_LIST=$(mktemp /tmp/direct4-src.XXXXXX) || die "mktemp 失败"
: > "$SRC_LIST"

while [ $# -gt 0 ]; do
	case $1 in
		--src)        printf '%s\n' "$2" >> "$SRC_LIST"; shift 2 ;;
		--out)        OUT=$2; shift 2 ;;
		--controller) CONTROLLER=${2%/}; shift 2 ;;
		--secret-file) SECRET_FILE=$2; shift 2 ;;
		--secret)     SECRET=$2; shift 2 ;;
		--no-put)     DO_PUT=0; shift ;;
		--dry-run)    DRY=1; shift ;;
		--allow-empty) ALLOW_EMPTY=1; shift ;;
		-h|--help)    usage; rm -f "$SRC_LIST"; exit 0 ;;
		*) die "未知参数: $1（--help 查看用法）" ;;
	esac
done

[ -s "$SRC_LIST" ] || printf '%s\n' "$DEFAULT_SRC" >> "$SRC_LIST"

# ------------------------------------------------------------------ 校验

is_ipv4_cidr() {
	printf '%s\n' "$1" | awk '
		function ok4(s,   o, m, i) {
			m = split(s, o, ".")
			if (m != 4) return 0
			for (i = 1; i <= 4; i++) {
				if (o[i] !~ /^[0-9][0-9]*$/) return 0
				if (o[i] + 0 > 255) return 0
			}
			return 1
		}
		{
			n = split($0, p, "/")
			if (n > 2) exit 1
			if (!ok4(p[1])) exit 1
			if (n == 2 && (p[2] !~ /^[0-9][0-9]*$/ || p[2] + 0 > 32)) exit 1
			exit 0
		}'
}

is_ipv6_cidr() {
	case $1 in
		*:*) ;;
		*) return 1 ;;
	esac
	case $1 in
		*[!0-9a-fA-F:./]*) return 1 ;;
	esac
	return 0
}

# ------------------------------------------------------------------ 归一化

emit_rule() {
	_er=$1
	case $_er in
		DOMAIN,*|DOMAIN-SUFFIX,*|DOMAIN-KEYWORD,*|IP-CIDR,*|IP-CIDR6,*|\
		GEOSITE,*|GEOIP,*|SRC-IP-CIDR,*|RULE-SET,*|PROCESS-NAME,*|AND,*|OR,*|NOT,*)
			printf '%s\n' "$_er"
			return 0
			;;
	esac
	case $_er in
		exact:*)
			printf 'DOMAIN,%s\n' "${_er#exact:}"
			return 0
			;;
	esac
	if is_ipv4_cidr "$_er"; then
		printf 'IP-CIDR,%s,no-resolve\n' "$_er"
		return 0
	fi
	if is_ipv6_cidr "$_er"; then
		printf 'IP-CIDR6,%s,no-resolve\n' "$_er"
		return 0
	fi
	case $_er in
		+.*)  printf 'DOMAIN-SUFFIX,%s\n' "${_er#+.}"; return 0 ;;
		\*.*) printf 'DOMAIN-SUFFIX,%s\n' "${_er#\*.}"; return 0 ;;
	esac
	case $_er in
		*.*) printf 'DOMAIN-SUFFIX,%s\n' "$_er"; return 0 ;;
	esac
	warn "跳过无法识别的行: $_er"
	return 1
}

RAW=$(mktemp /tmp/direct4-raw.XXXXXX) || die "mktemp 失败"
: > "$RAW"

_skipped=0
while IFS= read -r _srcfile; do
	[ -n "$_srcfile" ] || continue
	if [ ! -r "$_srcfile" ]; then
		warn "源文件不可读，跳过: $_srcfile"
		continue
	fi
	while IFS= read -r _line || [ -n "$_line" ]; do
		_line=$(printf '%s' "$_line" | tr -d '\r')
		_line=$(printf '%s\n' "$_line" | sed 's/#.*//; s/^[[:space:]]*//; s/[[:space:]]*$//')
		[ -n "$_line" ] || continue
		emit_rule "$_line" >> "$RAW" || _skipped=$((_skipped + 1))
	done < "$_srcfile"
done < "$SRC_LIST"
rm -f "$SRC_LIST"

DEDUP=$(mktemp /tmp/direct4-out.XXXXXX) || die "mktemp 失败"
awk '!seen[$0]++' "$RAW" > "$DEDUP"
_kept=$(wc -l < "$DEDUP" | tr -d ' ')
rm -f "$RAW"

info "规则统计: 保留 $_kept 条，跳过 $_skipped 条"

if [ "$_kept" -eq 0 ] && [ "$ALLOW_EMPTY" = 0 ]; then
	rm -f "$DEDUP"
	die "归一化结果为空，拒绝覆盖 $OUT（如确需清空请加 --allow-empty）"
fi

if [ "$DRY" = 1 ]; then
	info "dry-run: 预览前 20 条 ->"
	sed -n '1,20p' "$DEDUP" | sed 's/^/  /'
	rm -f "$DEDUP"
	exit 0
fi

mkdir -p "$(dirname "$OUT")" || die "无法创建 $(dirname "$OUT")"
if [ -f "$OUT" ]; then
	cp -p "$OUT" "$OUT.bak" || warn "备份 $OUT 失败"
fi
mv "$DEDUP" "$OUT" || die "写入 $OUT 失败"
chmod 644 "$OUT"
info "已写入 $OUT"

[ "$DO_PUT" = 1 ] || { info "--no-put：跳过热更新"; exit 0; }

if ! command -v curl >/dev/null 2>&1; then
	warn "系统无 curl，无法热更新（opkg install curl），文件已就位，下次 mihomo reload 生效"
	exit 3
fi

if [ -z "$SECRET" ] && [ -r "$SECRET_FILE" ]; then
	SECRET=$(cat "$SECRET_FILE")
fi

if [ -n "$SECRET" ]; then
	_code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
		-X PUT -H "Authorization: Bearer $SECRET" \
		"$CONTROLLER/providers/rules/direct4" 2>/dev/null || echo 000)
else
	_code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
		-X PUT "$CONTROLLER/providers/rules/direct4" 2>/dev/null || echo 000)
fi

case $_code in
	2*) info "mihomo provider direct4 热更新 OK (HTTP $_code)" ;;
	*)  warn "热更新失败 (HTTP $_code)。文件已更新；检查 $CONTROLLER 与 secret，"
	    warn "或先执行 /etc/init.d/mihomo reload。"
	    exit 3
	    ;;
esac

exit 0
