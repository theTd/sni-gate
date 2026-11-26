#!/bin/sh
# ============================================================================
# scripts/build.sh — 交叉编译 OpenWrt(linux/amd64) 用的静态 sni-gate
# ----------------------------------------------------------------------------
# 产物: dist/sni-gate-linux-amd64（CGO 关闭、-trimpath、-s -w，可直接 scp 上路由器）
# 用法: scripts/build.sh            # 在仓库任意位置执行都行
#      OUTPUT=/tmp/sni-gate scripts/build.sh
# ============================================================================
set -eu

cd "$(dirname "$0")/.."

PKG=./cmd/sni-gate
OUT=${OUTPUT:-dist/sni-gate-linux-amd64}
GOOS_TARGET=${GOOS_TARGET:-linux}
GOARCH_TARGET=${GOARCH_TARGET:-amd64}

command -v go >/dev/null 2>&1 || { echo "build: 找不到 go（需要 Go 1.21+）" >&2; exit 1; }

mkdir -p "$(dirname "$OUT")"

echo "build: GOOS=$GOOS_TARGET GOARCH=$GOARCH_TARGET -> $OUT"
GOOS="$GOOS_TARGET" GOARCH="$GOARCH_TARGET" CGO_ENABLED=0 \
	go build -trimpath -ldflags="-s -w" -o "$OUT" "$PKG"

# 校验产物确实是目标平台 + 静态链接（file 不在就跳过，不阻断构建）
if command -v file >/dev/null 2>&1; then
	file "$OUT" || true
fi

echo "build: 完成"
if command -v sha256sum >/dev/null 2>&1; then
	sha256sum "$OUT" | tee "$OUT.sha256"
elif command -v shasum >/dev/null 2>&1; then
	shasum -a 256 "$OUT" | tee "$OUT.sha256"
else
	echo "build: 没有 sha256sum/shasum，无法打印校验和" >&2
fi
