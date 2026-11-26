#!/bin/sh
# setup-crystal-vps.sh — crystal VPS 上 sing-box Trojan+TLS :2053 的预检 / 渲染 / 落盘脚本
# ----------------------------------------------------------------------------
# 严格 POSIX sh（dash / BusyBox ash 兼容，无 bashism）。
#
# 设计红线:
#   1) 默认只做只读预检，不改系统。
#   2) 绝不 stop/restart/触碰既有 nginx:443、ss-server:8443、uot2:52000；本脚本只关心 sing-box-sni。
#   3) 写文件前一律备份；已存在的 systemd unit / nginx 站点不覆盖（除非显式 --force-*）。
#
# 用法:
#   setup-crystal-vps.sh                      # 只读预检（默认）
#   setup-crystal-vps.sh --config PATH        # 预检指定配置（默认 /etc/sing-box/config.json）
#   setup-crystal-vps.sh --render DEST        # 渲染模板 -> DEST（密钥从环境变量取）
#   setup-crystal-vps.sh --write-unit         # 写 /etc/systemd/system/sing-box-sni.service（不存在时）
#   setup-crystal-vps.sh --write-healthz      # 落 nginx /healthz:8080 站点并 reload
#   setup-crystal-vps.sh --start              # systemctl enable --now sing-box-sni（显式要求）
#
# --render 所需环境变量（也可先 `set -a; . ./secrets.env; set +a`）:
#   CRYSTAL_TLS_SNI  CRYSTAL_TLS_CERT  CRYSTAL_TLS_KEY
#   TROJAN_PW_CRYSTAL_DIRECT  TROJAN_PW_CRYSTAL_CF_WARP
#   WARP_IPV4  WARP_IPV6  WARP_PRIVATE_KEY
#   WARP_PEER_ENDPOINT  WARP_PEER_PORT  WARP_PEER_PUBKEY
#   WARP_RESERVED_0  WARP_RESERVED_1  WARP_RESERVED_2
# 允许字符集: A-Za-z0-9._+/=:- （避免 sed 注入；口令请用 openssl rand -base64 24 | tr -d '\n'）
# 推荐做法：直接 `python scripts/render-configs.py` 在仓库里渲染，再把 build/vps/sing-box-config.json
# 推上 VPS；本脚本的 --render 只是「没有 Python 时的单机兜底」。

set -u
LC_ALL=C
export LC_ALL

PROG=$(basename "$0")
_near_tmpl=$(dirname "$0")/sing-box-crystal.json.tmpl
if [ -f "$_near_tmpl" ]; then
	TEMPLATE=${TEMPLATE:-$_near_tmpl}
elif [ -f /usr/local/share/sing-box/sing-box-crystal.json.tmpl ]; then
	TEMPLATE=${TEMPLATE:-/usr/local/share/sing-box/sing-box-crystal.json.tmpl}
else
	TEMPLATE=${TEMPLATE:-$_near_tmpl}
fi
CONFIG=/etc/sing-box/config.json
SINGBOX=/usr/local/bin/sing-box
UNIT=/etc/systemd/system/sing-box-sni.service
NGINX_SITE=/etc/nginx/sites-available/sni-healthz
NGINX_LINK=/etc/nginx/sites-enabled/sni-healthz
_near_conf=$(dirname "$0")/nginx-sni-healthz.conf
HEALTHZ_CONF=${HEALTHZ_CONF:-$_near_conf}

# 证书位置（证书/私钥只在这台机器上，绝不入库；这里只给默认路径）
CRYSTAL_TLS_SNI=${CRYSTAL_TLS_SNI:-}
CRYSTAL_TLS_CERT=${CRYSTAL_TLS_CERT:-/etc/sing-box/certs/example.com.fullchain}
CRYSTAL_TLS_KEY=${CRYSTAL_TLS_KEY:-/etc/sing-box/certs/example.com.key}

MODE=check
RENDER_DEST=
WRITE_UNIT=0
WRITE_HEALTHZ=0
DO_START=0
FORCE_UNIT=0
FORCE_HEALTHZ=0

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
		--config)       CONFIG=$2; shift 2 ;;
		--render)       MODE=render; RENDER_DEST=$2; shift 2 ;;
		--write-unit)   WRITE_UNIT=1; shift ;;
		--write-healthz) WRITE_HEALTHZ=1; shift ;;
		--force-unit)   FORCE_UNIT=1; shift ;;
		--force-healthz) FORCE_HEALTHZ=1; shift ;;
		--start)        DO_START=1; shift ;;
		-h|--help)      usage ;;
		*) die "未知参数: $1（--help 查看用法）" ;;
	esac
done

# ---------------------------------------------------------------- 预检工具

# port_listening PORT -> 0/1（读 /proc/net，无外部依赖）
port_listening() {
	_h=$(printf '%04X' "$1")
	for f in /proc/net/tcp /proc/net/tcp6; do
		[ -r "$f" ] || continue
		awk -v p=":$_h" '
			NR > 1 && $4 == "0A" && index($2, p) > 0 { found = 1 }
			END { exit found ? 0 : 1 }
		' "$f" && return 0
	done
	return 1
}

port_owner() {
	if have ss; then
		ss -lntp 2>/dev/null | awk -v p=":$1" 'NR > 1 && index($4, p) { print; exit }'
	fi
}

check_cert() {
	if [ ! -r "$CRYSTAL_TLS_CERT" ]; then
		warn "证书缺失: $CRYSTAL_TLS_CERT（sing-box 无法完成 TLS 握手）"
		return 1
	fi
	if [ ! -r "$CRYSTAL_TLS_KEY" ]; then
		warn "私钥缺失: $CRYSTAL_TLS_KEY"
		return 1
	fi
	if have openssl; then
		if ! openssl x509 -in "$CRYSTAL_TLS_CERT" -noout -checkend 604800 >/dev/null 2>&1; then
			warn "证书 7 天内到期或无法解析: $CRYSTAL_TLS_CERT"
		fi
		_end=$(openssl x509 -in "$CRYSTAL_TLS_CERT" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
		[ -n "$_end" ] && info "证书到期: $_end"
		# SNI 是否被证书 SAN 覆盖，用 openssl 粗查（不打印任何密钥内容）
		if [ -n "$CRYSTAL_TLS_SNI" ]; then
			if openssl x509 -in "$CRYSTAL_TLS_CERT" -noout -text 2>/dev/null | grep -q "$CRYSTAL_TLS_SNI"; then
				info "证书覆盖 SNI: $CRYSTAL_TLS_SNI"
			else
				warn "证书文本中未见 SNI $CRYSTAL_TLS_SNI，请人工确认（注意通配符与大小写差异）"
			fi
		else
			warn "CRYSTAL_TLS_SNI 未设置，跳过 SNI 覆盖检查"
		fi
	else
		warn "openssl 不存在，跳过证书有效期检查"
	fi
	return 0
}

# 端口语义:
#   2053 = sing-box Trojan（本脚本拥有，必须空闲）
#   8080 = /healthz（nginx 站点，必须空闲，供 TRANSIT-JP 探活）
#   443  = 既有 nginx（只读确认，绝不触碰）
#   8443 / 52000 = 既有 ss-server / uot2（只读确认，绝不触碰）
check_ports() {
	_rc=0
	for p in 2053 8080; do
		if port_listening "$p"; then
			warn "端口 $p 已被占用（应为空，留给 sing-box:2053 / healthz:8080）: $(port_owner "$p")"
			_rc=1
		else
			info "端口 $p 空闲 OK"
		fi
	done
	for p in 443 8443 52000; do
		if port_listening "$p"; then
			info "端口 $p 已被既有服务占用（预期；本脚本不会 stop 它）"
		else
			warn "端口 $p 未监听：既有 nginx/ss-server/uot2 可能未运行，请人工确认（本脚本不会去启动/停止它们）"
		fi
	done
	return "$_rc"
}

# ---------------------------------------------------------------- 渲染

validate_token() { # $1=名字 $2=值  $3=允许空
	case $2 in
		'') [ "${3:-0}" = 1 ] && return 0; return 1 ;;
		*[!A-Za-z0-9._+/=:-]*) return 1 ;;
	esac
	return 0
}

validate_port() {
	case $2 in ''|*[!0-9]*) die "$1 必须是数字" ;; esac
	[ "$2" -ge 1 ] && [ "$2" -le 65535 ] || die "$1 越界: $2"
}

validate_byte() { # reserved 字节 0..255
	case $2 in ''|*[!0-9]*) die "$1 必须是 0..255 的整数" ;; esac
	[ "$2" -ge 0 ] && [ "$2" -le 255 ] || die "$1 越界: $2"
}

render_template() {
	_dest=$1
	[ -r "$TEMPLATE" ] || die "模板不存在: $TEMPLATE"

	# 口令/密钥默认空（缺失即报错）；peer 端口等给安全兜底
	: "${TROJAN_PW_CRYSTAL_DIRECT:=}"
	: "${TROJAN_PW_CRYSTAL_CF_WARP:=}"
	: "${WARP_IPV4:=}"
	: "${WARP_IPV6:=}"
	: "${WARP_PRIVATE_KEY:=}"
	: "${WARP_PEER_ENDPOINT:=162.159.192.6}"
	: "${WARP_PEER_PORT:=2408}"
	: "${WARP_PEER_PUBKEY:=bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=}"
	: "${WARP_RESERVED_0:=0}"
	: "${WARP_RESERVED_1:=0}"
	: "${WARP_RESERVED_2:=0}"

	for _v in CRYSTAL_TLS_SNI CRYSTAL_TLS_CERT CRYSTAL_TLS_KEY \
		TROJAN_PW_CRYSTAL_DIRECT TROJAN_PW_CRYSTAL_CF_WARP \
		WARP_IPV4 WARP_IPV6 WARP_PRIVATE_KEY WARP_PEER_ENDPOINT WARP_PEER_PUBKEY; do
		eval "_val=\${$_v:-}"
		[ -n "$_val" ] || die "$_v 未设置（--render 需要全部模板变量）"
		validate_token "$_v" "$_val" 0 || die "$_v 含非法字符（仅 A-Za-z0-9._+/=:-）"
	done
	validate_port WARP_PEER_PORT "$WARP_PEER_PORT"
	validate_byte WARP_RESERVED_0 "$WARP_RESERVED_0"
	validate_byte WARP_RESERVED_1 "$WARP_RESERVED_1"
	validate_byte WARP_RESERVED_2 "$WARP_RESERVED_2"

	_merged=$(mktemp /tmp/sing-box-render.XXXXXX) || die "mktemp 失败"
	: > "$_merged"
	while IFS= read -r line || [ -n "$line" ]; do
		for name in CRYSTAL_TLS_SNI CRYSTAL_TLS_CERT CRYSTAL_TLS_KEY \
			TROJAN_PW_CRYSTAL_DIRECT TROJAN_PW_CRYSTAL_CF_WARP \
			WARP_IPV4 WARP_IPV6 WARP_PRIVATE_KEY WARP_PEER_ENDPOINT \
			WARP_PEER_PORT WARP_PEER_PUBKEY \
			WARP_RESERVED_0 WARP_RESERVED_1 WARP_RESERVED_2; do
			eval "value=\${$name:-}"
			line=$(printf '%s\n' "$line" | sed "s|{{$name}}|$value|g")
		done
		printf '%s\n' "$line" >> "$_merged"
	done < "$TEMPLATE"

	if grep -q '{{' "$_merged"; then
		rm -f "$_merged"
		die "渲染后仍残留 {{...}} 占位符，检查模板/环境变量"
	fi

	# 数字字段去引号：sing-box 要求 listen_port / port / reserved 是整数
	# （模板为保持纯 JSON 先引用，渲染后再还原）
	_norm=$(mktemp /tmp/sing-box-norm.XXXXXX) || die "mktemp 失败"
	sed -e 's/"listen_port": "\([0-9][0-9]*\)"/"listen_port": \1/' \
	    -e 's/"port": "\([0-9][0-9]*\)"/"port": \1/' \
	    -e 's/"reserved": \["\([0-9][0-9]*\)", "\([0-9][0-9]*\)", "\([0-9][0-9]*\)"\]/"reserved": [\1, \2, \3]/' \
		"$_merged" > "$_norm" || die "数字字段规范化失败"
	mv "$_norm" "$_merged"

	if [ -x "$SINGBOX" ]; then
		"$SINGBOX" check -c "$_merged" || die "渲染结果未通过 sing-box check（先装 sing-box >= 1.14）"
	fi

	_destdir=$(dirname "$_dest")
	[ -d "$_destdir" ] || mkdir -p "$_destdir" || die "无法创建 $_destdir"
	if [ -f "$_dest" ]; then
		cp -p "$_dest" "$_dest.bak.$(date +%Y%m%d%H%M%S)" || warn "备份 $_dest 失败"
	fi
	mv "$_merged" "$_dest" || die "写入 $_dest 失败"
	chmod 600 "$_dest"
	info "已渲染: $_dest"
}

# ---------------------------------------------------------------- systemd unit

write_unit() {
	[ -f "$UNIT" ] && [ "$FORCE_UNIT" = 0 ] && die "$UNIT 已存在；如确需覆盖请加 --force-unit"
	[ -f "$UNIT" ] && cp -p "$UNIT" "$UNIT.bak.$(date +%Y%m%d%H%M%S)" && warn "已备份旧 unit"
	mkdir -p "$(dirname "$UNIT")"
	_neigh_unit=$(dirname "$0")/sing-box-sni.service
	if [ -r "$_neigh_unit" ]; then
		cp "$_neigh_unit" "$UNIT" || die "复制 $_neigh_unit 失败"
	else
		die "$_neigh_unit 不存在（请从仓库 deploy/vps/ 一并拷贝）"
	fi
	chmod 644 "$UNIT"
	info "已写入 $UNIT"
	systemctl daemon-reload || warn "systemctl daemon-reload 失败"
	info "下一步（手动执行，脚本不代劳）: systemctl enable --now sing-box-sni"
}

write_healthz() {
	[ -r "$HEALTHZ_CONF" ] || die "找不到 $HEALTHZ_CONF"
	have nginx || die "nginx 不存在"
	if [ -f "$NGINX_SITE" ] && [ "$FORCE_HEALTHZ" = 0 ]; then
		die "$NGINX_SITE 已存在；如确需覆盖请加 --force-healthz"
	fi
	[ -f "$NGINX_SITE" ] && cp -p "$NGINX_SITE" "$NGINX_SITE.bak.$(date +%Y%m%d%H%M%S)"
	install -m 0644 "$HEALTHZ_CONF" "$NGINX_SITE" || die "写入 $NGINX_SITE 失败"
	ln -sf "$NGINX_SITE" "$NGINX_LINK" || die "创建符号链接失败"
	nginx -t || die "nginx -t 失败，未 reload（请检查站点文件）"
	nginx -s reload || die "nginx -s reload 失败"
	info "healthz 已就绪: http://127.0.0.1:8080/healthz (期望 204)"
}

# ---------------------------------------------------------------- main

[ "$MODE" = check ] || [ "$MODE" = render ] || die "未知模式"

if [ "$MODE" = render ]; then
	[ "$(id -u)" = 0 ] || die "--render 需要 root（目标目录 /etc）"
	render_template "${RENDER_DEST:-$CONFIG}"
	MODE=check
fi

info "== 预检: $(uname -s) $(uname -r) $(uname -m) =="

[ "$(id -u)" = 0 ] || warn "非 root：端口/证书检查可能不完整，--write-unit/--write-healthz/--start 会失败"

if [ -x "$SINGBOX" ]; then
	_ver=$("$SINGBOX" version 2>/dev/null | head -n 1)
	info "sing-box: $_ver"
	_ver_num=$(printf '%s' "$_ver" | sed -n 's/.*version \([0-9][0-9.]*\).*/\1/p')
	_major=${_ver_num%%.*}
	_rest=${_ver_num#*.}
	_minor=${_rest%%.*}
	case ${_major:-} in ''|*[!0-9]*) _major=0 ;; esac
	case ${_minor:-} in ''|*[!0-9]*) _minor=0 ;; esac
	if [ "$_major" -lt 1 ] || { [ "$_major" -eq 1 ] && [ "$_minor" -lt 14 ]; }; then
		warn "sing-box ${_ver_num:-?} < 1.14：endpoints(wireguard) 与 auth_user 分流需要 >= 1.14，请升级"
	fi
else
	die "缺少 sing-box 可执行文件: $SINGBOX（先装 1.14 及以上）"
fi

info "配置: $CONFIG"
if [ -f "$CONFIG" ]; then
	"$SINGBOX" check -c "$CONFIG" && info "sing-box check: OK" || die "sing-box check 失败: $CONFIG"
else
	warn "配置不存在，跳过 sing-box check（先 --render 生成或从仓库推 build/vps/sing-box-config.json）"
fi

check_cert || true
check_ports || true

if have systemctl; then
	_state=$(systemctl is-active sing-box-sni 2>/dev/null || true)
	info "sing-box-sni 服务状态: ${_state:-unknown}"
else
	warn "systemctl 不存在：这不是 systemd 系统，请自行用 supervise/runit 托管"
fi

if [ "$WRITE_UNIT" = 1 ]; then
	write_unit
fi

if [ "$WRITE_HEALTHZ" = 1 ]; then
	write_healthz
fi

if [ "$DO_START" = 1 ]; then
	[ -f "$CONFIG" ] || die "--start 前必须有 $CONFIG"
	"$SINGBOX" check -c "$CONFIG" || die "配置校验失败，拒绝启动"
	systemctl enable --now sing-box-sni || die "systemctl enable --now sing-box-sni 失败"
	info "sing-box-sni 已启动。验证（在路由器上）:"
	info "  curl -s --max-time 5 http://203.0.113.10:8080/healthz -o /dev/null -w '%{http_code}'   (期望 204)"
fi

info "== 预检结束；未触碰 nginx:443 / ss-server:8443 / uot2:52000 =="
