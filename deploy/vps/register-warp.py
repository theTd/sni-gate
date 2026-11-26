#!/usr/bin/env python3
# ============================================================================
# register-warp.py — 为 Cloudflare WARP 申请一个免费 WireGuard 账号（零依赖）
# ----------------------------------------------------------------------------
# 它做四件事：
#   1) 生成一对 X25519 密钥（优先 `wg genkey`，没装 wg 时用纯 Python 实现）；
#   2) 调 https://api.cloudflareclient.com/v0a2158/reg 注册；
#   3) 把返回的 client_id（base64）解成 3 个 reserved 字节，端口 0 归一成 2408；
#   4) 打印 secrets.env 需要的 WARP_* 行（私钥只在本地输出，绝不入库）。
#
# 用法:
#   ./register-warp.py                        # 打印 WARP_* 行到 stdout
#   ./register-warp.py --out warp.env         # 同时写盘（0600）
#   ./register-warp.py --json warp-reg.json   # 另存原始响应（同样 0600，且已 gitignore）
#   ./register-warp.py --peer-endpoint 162.159.192.6 --peer-port 2408
#
# 说明:
#   * 只用标准库（json / base64 / urllib / secrets / subprocess / shutil）。
#   * stdout 只有 `KEY=VALUE`，可直接 `./register-warp.py >> secrets.env`；
#     所有提示与告警都走 stderr，便于管道使用。
#   * 每次运行都会注册一个新设备；旧的 WARP 账号可以留着，互不影响。
# ============================================================================
"""
register-warp.py — zero-dependency Cloudflare WARP WireGuard account registration.

Emits the WARP_* variables consumed by scripts/render-configs.py and
deploy/vps/sing-box-crystal.json.tmpl. Nothing secret is ever written into the
repository: private keys go to stdout / a 0600 file chosen by the operator.
"""

import argparse
import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

REGISTER_URL = "https://api.cloudflareclient.com/v0a2158/reg"
DEFAULT_ENDPOINT = "162.159.192.6"
DEFAULT_PORT = 2408
# Cloudflare 公开的 WARP peer 公钥（不是机密）。
DEFAULT_PEER_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
CLIENT_VERSION = "a-6.10-1269"


def warn(msg):
    print("register-warp: " + msg, file=sys.stderr)


# ---------------------------------------------------------------- X25519

_P = 2 ** 255 - 19
_A24 = 121665


def _x25519(scalar, base=None):
    """RFC 7748 X25519: 32-byte scalar + 32-byte u-coordinate -> 32 bytes."""
    base = base or (b"\x09" + b"\x00" * 31)
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k_int = int.from_bytes(bytes(k), "little")
    x1 = int.from_bytes(base, "little")

    x2, z2 = 1, 0
    x3, z3 = x1, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k_int >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) % _P
        x3 = x3 * x3 % _P
        z3 = (da - cb) % _P
        z3 = z3 * z3 % _P
        z3 = z3 * x1 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P

    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def _x25519_selftest():
    """RFC 7748 §6.1 test vector, so a broken ladder can never ship a key."""
    sk = bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    )
    want = bytes.fromhex(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    )
    if _x25519(sk) != want:
        raise SystemExit("register-warp: X25519 self-test failed, refusing to continue")


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def gen_keypair():
    """Return (private_key_b64, public_key_b64)."""
    wg = shutil.which("wg")
    if wg:
        try:
            priv = subprocess.run(
                [wg, "genkey"], check=True, capture_output=True, text=True
            ).stdout.strip()
            pub = subprocess.run(
                [wg, "pubkey"],
                input=priv + "\n",
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            if priv and pub:
                return priv, pub
        except (subprocess.CalledProcessError, OSError) as exc:
            warn("wg 生成密钥失败（%s），改用纯 Python X25519" % exc)

    _x25519_selftest()
    raw = bytearray(secrets.token_bytes(32))
    # 与 wg genkey 一致：clamp 后再当私钥用，公钥直接由它导出。
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    base = _x25519(bytes(raw))
    return _b64(bytes(raw)), _b64(base)


# ---------------------------------------------------------------- 注册


def register(public_key, timeout=30):
    body = {
        "key": public_key,
        "install_id": "",
        "fcm_token": "",
        "tos": "2024-01-01T00:00:00.000Z",
        "model": "PC",
        "type": "Linux",
        "locale": "en_US",
    }
    req = urllib.request.Request(
        REGISTER_URL,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "CF-Client-Version": CLIENT_VERSION,
            "User-Agent": "okhttp/3.12.1",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:400]
        raise SystemExit(
            "register-warp: HTTP %s from %s: %s" % (exc.code, REGISTER_URL, detail)
        )
    except urllib.error.URLError as exc:
        raise SystemExit("register-warp: 无法连接 %s: %s" % (REGISTER_URL, exc.reason))


def decode_reserved(client_id):
    """client_id(base64) -> 3 个 reserved 字节；解析失败时退回 0,0,0。"""
    try:
        raw = base64.b64decode(client_id + "=" * (-len(client_id) % 4))
    except (ValueError, TypeError):
        return [0, 0, 0]
    if len(raw) < 3:
        return [0, 0, 0]
    return list(raw[:3])


def split_host_port(value, default_host, default_port):
    """'engage.cloudflareclient.com:2408' / '1.2.3.4' / '[::1]:2408' -> (host, port)."""
    host, port = value, 0
    if value.startswith("["):
        host, _, rest = value.partition("]")
        host = host.lstrip("[")
        if rest.startswith(":"):
            port = rest[1:]
    elif value.count(":") == 1:
        host, port = value.split(":", 1)
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 0
    if port <= 0:  # API 会返回 0 表示「未指定」
        port = default_port
    return host or default_host, port


def extract(reg, peer_endpoint=None, peer_port=0):
    """从注册响应里取出渲染需要的全部字段。

    peer_endpoint / peer_port 非零时视为运维强制覆盖（绕过 API 返回值）。
    """
    cfg = reg.get("config") or {}
    iface = cfg.get("interface") or {}
    addrs = iface.get("addresses") or {}
    v4 = addrs.get("v4") or "172.16.0.2"
    if "/" not in v4:
        v4 += "/32"
    v6 = addrs.get("v6") or "2606:4700:110:8a36:df92:102a:9602:fa18"
    if "/" not in v6:
        v6 += "/128"

    peers = cfg.get("peers") or [{}]
    peer = peers[0] if peers else {}
    endpoint = peer.get("endpoint") or {}
    if peer_endpoint:
        host, port = peer_endpoint, peer_port or DEFAULT_PORT
    else:
        raw_ep = endpoint.get("v4") or endpoint.get("host") or ""
        host, port = split_host_port(raw_ep, DEFAULT_ENDPOINT, DEFAULT_PORT)

    reserved = decode_reserved(cfg.get("client_id") or "")
    pubkey = peer.get("public_key") or DEFAULT_PEER_PUBKEY
    return v4, v6, host, port, reserved, pubkey


# ---------------------------------------------------------------- 输出


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="register-warp.py",
        description="注册一个免费 Cloudflare WARP WireGuard 账号，并输出 WARP_* 环境变量。",
        epilog="输出直接 `>> secrets.env` 即可；私钥不会写进仓库。",
    )
    ap.add_argument("--out", metavar="FILE", help="把 WARP_* 行写入该文件（0600）")
    ap.add_argument("--json", dest="json_out", metavar="FILE",
                    help="另存注册原始响应（0600；warp-reg.json 已被 .gitignore 忽略）")
    ap.add_argument("--peer-endpoint", default=None,
                    help="强制指定 peer 地址（默认取 API 返回值，兜底 %s）" % DEFAULT_ENDPOINT)
    ap.add_argument("--peer-port", type=int, default=0,
                    help="强制指定 peer 端口（默认取 API 返回值；为 0 时用 %d）" % DEFAULT_PORT)
    ap.add_argument("--timeout", type=int, default=30, help="HTTP 超时秒数（默认 %(default)s）")
    ap.add_argument("-q", "--quiet", action="store_true", help="不打印进度提示")
    args = ap.parse_args(argv)

    if not args.quiet:
        warn("生成 X25519 密钥对 ...")
    priv, pub = gen_keypair()

    if not args.quiet:
        warn("注册 WARP 账号 ...")
    reg = register(pub, timeout=args.timeout)

    v4, v6, host, port, reserved, peer_pubkey = extract(
        reg, args.peer_endpoint, args.peer_port
    )
    if not args.quiet:
        warn("账号 id: %s" % (reg.get("id") or "-"))

    lines = [
        "WARP_IPV4=%s" % v4,
        "WARP_IPV6=%s" % v6,
        "WARP_PRIVATE_KEY=%s" % priv,
        "WARP_PEER_ENDPOINT=%s" % host,
        "WARP_PEER_PORT=%d" % port,
        "WARP_PEER_PUBKEY=%s" % peer_pubkey,
        "WARP_RESERVED_0=%d" % reserved[0],
        "WARP_RESERVED_1=%d" % reserved[1],
        "WARP_RESERVED_2=%d" % reserved[2],
    ]
    text = "\n".join(lines) + "\n"

    if args.out:
        _write_private(args.out, text)
        if not args.quiet:
            warn("已写入 %s（权限 0600）" % args.out)
    if args.json_out:
        _write_private(args.json_out, json.dumps(reg, indent=2, ensure_ascii=False) + "\n")

    sys.stdout.write(text)
    return 0


def _write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


if __name__ == "__main__":
    sys.exit(main())
