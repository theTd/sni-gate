#!/bin/sh
# ============================================================================
# seed-doh-rules.sh — 幂等注入 DoH 保护规则（OpenWrt / BusyBox，无需 jq / python）
# ----------------------------------------------------------------------------
# 为什么需要它：
#   sni-gate 的 DoH 保护规则（domain_suffix + exit-deny）是「路由器自己也要能解析」
#   的前提。它不会被导出到 Mihomo 的 exit-deny.txt，也会在「清空规则」时被保留，
#   但换机 / 重建 state.json 后需要重新种一遍。
#
# 做法：
#   1) 读 doh-baseline.json（或 $1 指定的文件）；
#   2) GET /api/rules，把已存在的 (match_type, pattern, action) 记下来；
#   3) 只 POST 缺失的那些 —— 重复执行不会产生重复规则。
#
# 用法：
#   ./seed-doh-rules.sh                                  # 用同目录/默认路径的基线
#   ./seed-doh-rules.sh /etc/sni-gate/doh-baseline.json
#   SNI_GATE_API=http://127.0.0.1:18080 ./seed-doh-rules.sh --dry-run
#   ./seed-doh-rules.sh --api http://10.0.0.1:18080 --dry-run
#
# 依赖：curl（OpenWrt: opkg install curl）+ awk/sed（BusyBox 自带）。
# 注意：JSON 解析故意做得很轻 —— 只认「扁平对象、字段都是字符串」这一种形状，
#       正好覆盖 doh-baseline.json 与 /api/rules 的返回。
# ============================================================================
set -u
LC_ALL=C
export LC_ALL

PROG=$(basename "$0")
API=${SNI_GATE_API:-http://127.0.0.1:18080}
SRC=
DRY_RUN=0
NOTE="seed-doh-rules"

warn() { printf '%s: WARN: %s\n' "$PROG" "$*" >&2; }
info() { printf '%s: %s\n' "$PROG" "$*"; }
die()  { printf '%s: ERROR: %s\n' "$PROG" "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
	awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); if ($0 ~ /^===/) next; print; next } NR > 1 { exit }' "$0"
	exit 0
}

while [ $# -gt 0 ]; do
	case $1 in
		--api)     API=$2; shift 2 ;;
		--note)    NOTE=$2; shift 2 ;;
		--dry-run) DRY_RUN=1; shift ;;
		-h|--help) usage ;;
		--*)       die "未知参数: $1（--help 查看用法）" ;;
		*)         SRC=$1; shift ;;
	esac
done

[ -n "$SRC" ] || {
	_dir=$(dirname "$0")
	# 依次尝试：路由器上的落盘位置 -> 仓库里的模板位置 -> 当前目录
	for _cand in \
		/etc/sni-gate/doh-baseline.json \
		"$_dir/doh-baseline.json" \
		"$_dir/../deploy/router/doh-baseline.json" \
		./deploy/router/doh-baseline.json \
		./doh-baseline.json
	do
		if [ -f "$_cand" ]; then
			SRC=$_cand
			break
		fi
	done
	: "${SRC:=./doh-baseline.json}"
}
[ -r "$SRC" ] || die "基线文件不可读: $SRC"
have curl || die "缺少 curl（OpenWrt: opkg install curl）"
have awk  || die "缺少 awk"

API=${API%/}

# ---------------------------------------------------------------- JSON 展平

# flatten_obj JSON -> 每行 "match_type<TAB>pattern<TAB>action"
# 只处理扁平对象数组：[{..},{..}]（doh-baseline.json 与 /api/rules 都是这种形状）
flatten() {
	awk '
	function field(rec, key,    s) {
		if (!match(rec, "\"" key "\": *\"[^\"]*\"")) return ""
		s = substr(rec, RSTART, RLENGTH)
		sub(/^"[^"]*": *"/, "", s)
		sub(/"$/, "", s)
		return s
	}
	{ gsub(/\r/, ""); buf = buf $0 " " }
	END {
		n = split(buf, recs, "} *,")
		cnt = 0
		for (i = 1; i <= n; i++) {
			mt = field(recs[i], "match_type")
			if (mt == "") continue
			pat = field(recs[i], "pattern")
			act = field(recs[i], "action")
			if (pat == "" || act == "") continue
			printf "%s\t%s\t%s\n", mt, pat, act
			cnt++
		}
		if (cnt == 0) exit 1
	}' "$1"
}

BASELINE=$(flatten "$SRC") || die "基线文件里没解析出任何规则: $SRC"
_total=$(printf '%s\n' "$BASELINE" | awk 'NF{n++} END{print n+0}')
[ "$_total" -gt 0 ] || die "基线为空: $SRC"
info "基线: $SRC（$_total 条）"

# ---------------------------------------------------------------- 已存在的规则

TMP_EXIST=$(mktemp /tmp/doh-existing.XXXXXX) || die "mktemp 失败"
TMP_BODY=$(mktemp /tmp/doh-body.XXXXXX) || die "mktemp 失败"
trap 'rm -f "$TMP_EXIST" "$TMP_BODY"' EXIT INT TERM

_code=$(curl -sS --connect-timeout 3 --max-time 10 -o "$TMP_BODY" -w '%{http_code}' "$API/api/rules" 2>/dev/null || echo 000)
case $_code in
	200) : ;;
	000) die "连不上 sni-gate: $API（先用 /etc/init.d/sni-gate start 起服务）" ;;
	*)   die "GET $API/api/rules 返回 HTTP $_code（期望 200）" ;;
esac

flatten "$TMP_BODY" > "$TMP_EXIST" 2>/dev/null || : > "$TMP_EXIST"
_existing=$(awk 'NF{n++} END{print n+0}' "$TMP_EXIST")
info "现有规则: $_existing 条"

# ---------------------------------------------------------------- 逐条补种

_added=0
_skipped=0
_failed=0
_seen=0

IFS='
'
for row in $BASELINE; do
	_seen=$((_seen + 1))
	mt=$(printf '%s' "$row" | cut -f1)
	pat=$(printf '%s' "$row" | cut -f2)
	act=$(printf '%s' "$row" | cut -f3)
	[ -n "$mt" ] && [ -n "$pat" ] && [ -n "$act" ] || { warn "第 $_seen 条基线破损，跳过"; continue; }

	# 防御：这三个值都会进 JSON 与 URL，只接受可打印的安全字符集
	case "$mt$pat$act" in
		*\**|*'"'*|*\\*|*' '*)
			warn "跳过非法字符: $mt / $pat / $act"; _failed=$((_failed + 1)); continue ;;
	esac

	_key=$(printf '%s\t%s\t%s' "$mt" "$pat" "$act")
	if grep -Fxq "$_key" "$TMP_EXIST"; then
		_skipped=$((_skipped + 1))
		continue
	fi

	if [ "$DRY_RUN" = 1 ]; then
		info "would add: $mt $pat -> $act"
		_added=$((_added + 1))
		continue
	fi

	_body=$(printf '{"match_type":"%s","pattern":"%s","action":"%s","note":"%s"}' \
		"$mt" "$pat" "$act" "$NOTE")
	_code=$(curl -sS --connect-timeout 3 --max-time 10 -o /dev/null -w '%{http_code}' \
		-X POST -H 'Content-Type: application/json' \
		-d "$_body" "$API/api/rules" 2>/dev/null || echo 000)
	case $_code in
		200|201|204)
			_added=$((_added + 1))
			printf '%s\t%s\t%s\n' "$mt" "$pat" "$act" >> "$TMP_EXIST"
			;;
		*)
			warn "POST 失败 HTTP $_code: $mt $pat -> $act"
			_failed=$((_failed + 1))
			;;
	esac
done
IFS=' 
'

info "结果: 新增 $_added / 已存在 $_skipped / 失败 $_failed（共 $_total 条）"
[ "$DRY_RUN" = 1 ] && info "（--dry-run：没有真的写任何规则）"
[ "$_failed" -eq 0 ] || exit 1
exit 0
