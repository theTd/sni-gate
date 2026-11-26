# ============================================================================
# scripts/build.ps1 — Windows 上交叉编译 OpenWrt(linux/amd64) 用的静态 sni-gate
# ----------------------------------------------------------------------------
# 产物: dist\sni-gate-linux-amd64（CGO 关闭、-trimpath、-s -w）
# 用法: pwsh -File scripts\build.ps1
#      pwsh -File scripts\build.ps1 -Output dist\sni-gate-router
# 说明: 编译产物是 Linux ELF，能在 Windows 上 build，但只能在路由器上运行。
# ============================================================================
[CmdletBinding()]
param(
    [string]$Output = $(if ($env:OUTPUT) { $env:OUTPUT } else { 'dist\sni-gate-linux-amd64' }),
    [string]$GOOS = 'linux',
    [string]$GOARCH = 'amd64'
)

$ErrorActionPreference = 'Stop'
Set-Location (Resolve-Path (Join-Path $PSScriptRoot '..'))

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw 'build: 找不到 go（需要 Go 1.21+）'
}

$outDir = Split-Path -Parent $Output
if ($outDir -and -not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}

$prev = @{
    GOOS        = $env:GOOS
    GOARCH      = $env:GOARCH
    CGO_ENABLED = $env:CGO_ENABLED
}
try {
    $env:GOOS = $GOOS
    $env:GOARCH = $GOARCH
    $env:CGO_ENABLED = '0'

    Write-Host "build: GOOS=$GOOS GOARCH=$GOARCH -> $Output"
    & go build -trimpath '-ldflags=-s -w' -o $Output ./cmd/sni-gate
    if ($LASTEXITCODE -ne 0) { throw "go build 失败 (exit $LASTEXITCODE)" }
}
finally {
    foreach ($k in $prev.Keys) {
        if ($null -eq $prev[$k]) { Remove-Item "env:$k" -ErrorAction SilentlyContinue }
        else { Set-Item "env:$k" $prev[$k] }
    }
}

$size = (Get-Item $Output).Length
Write-Host ("build: 完成 ({0:N0} 字节)" -f $size)

$hash = Get-FileHash -Path $Output -Algorithm SHA256
Write-Host ("SHA-256  {0}  {1}" -f $hash.Hash.ToLower(), $Output)
