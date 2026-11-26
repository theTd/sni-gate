#!/usr/bin/env python3
"""render-configs.py — 把 secrets.env 渲染成可直接落盘的配置（零第三方依赖）

读取仓库里的模板（deploy/**/*.tmpl、deploy/router/caddy-approve.snippet），
把 {{VAR}} 占位符换成 secrets.env 里的真实值，输出到 build/ 下：

  build/vps/sing-box-config.json      deploy/vps/sing-box-crystal.json.tmpl
  build/router/mihomo.yml             deploy/router/mihomo.yml.tmpl
  build/router/caddy-approve.snippet  deploy/router/caddy-approve.snippet
  build/router/mihomo.secret          MIHOMO_API_SECRET + 换行

约定与保证：
  * 只用标准库；装了 PyYAML 就顺手用它做一次真正的 YAML 解析，没装则退回内置结构检查。
  * 模板里的数字占位符（peer port、WARP reserved 等）在渲染时还原成 JSON 整数，
    因为 sing-box 拒绝字符串形式的 port / reserved。
  * 渲染后若仍残留 {{...}}、JSON 解析失败、YAML 行结构破损，一律非零退出，不产出半成品。
  * 任何时刻都不会打印真实密钥内容，只打印「文件 / 大小 / 校验结果」。

用法：
  python scripts/render-configs.py                     # 读 secrets.env，写 build/
  python scripts/render-configs.py --dummy --out build_test
  python scripts/render-configs.py --env /tmp/my.env --out /tmp/out
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_FILE = ROOT / "secrets.env.example"

SINGBOX_TMPL = ROOT / "deploy" / "vps" / "sing-box-crystal.json.tmpl"
MIHOMO_TMPL = ROOT / "deploy" / "router" / "mihomo.yml.tmpl"
CADDY_TMPL = ROOT / "deploy" / "router" / "caddy-approve.snippet"

# 渲染需要的全部变量；与 secrets.env.example 必须一一对应（脚本会交叉校验）。
REQUIRED_KEYS = [
    # 路由器 / Mihomo
    "MIHOMO_API_SECRET",
    "PROVIDER_URL_TRANSIT_3",
    "PROVIDER_URL_TRANSIT_4",
    "PROVIDER_URL_TRANSIT_1",
    "PROVIDER_URL_TRANSIT_2",
    # VPS / Crystal Trojan
    "CRYSTAL_IP",
    "CRYSTAL_TLS_SNI",
    "CRYSTAL_TLS_CERT",
    "CRYSTAL_TLS_KEY",
    "TROJAN_PW_CRYSTAL_DIRECT",
    "TROJAN_PW_CRYSTAL_CF_WARP",
    # Cloudflare WARP (WireGuard on crystal)
    "WARP_IPV4",
    "WARP_IPV6",
    "WARP_PRIVATE_KEY",
    "WARP_PEER_ENDPOINT",
    "WARP_PEER_PORT",
    "WARP_PEER_PUBKEY",
    "WARP_RESERVED_0",
    "WARP_RESERVED_1",
    "WARP_RESERVED_2",
    # 台湾住宅 SOCKS5
    "TW_RES_HOST",
    "TW_RES_PORT",
    "TW_RES_USER",
    "TW_RES_PASS",
    # Caddy 审批 UI
    "APPROVE_DOMAIN",
    "APPROVE_TLS_CERT",
    "APPROVE_TLS_KEY",
    "APPROVE_ADMIN_USER",
    "APPROVE_BASIC_AUTH_HASH",
]

# --dummy：供 CI / 离线演练的合成值。全部明显非真实，也不含任何可用的凭据。
DUMMY_VALUES = {
    "MIHOMO_API_SECRET": "dummy-mihomo-api-secret",
    "PROVIDER_URL_TRANSIT_3": "https://example.com/dummy/transit3.yaml",
    "PROVIDER_URL_TRANSIT_4": "https://example.com/dummy/transit3-fallback.yaml",
    "PROVIDER_URL_TRANSIT_1": "https://example.com/dummy/transit1.yaml",
    "PROVIDER_URL_TRANSIT_2": "https://example.com/dummy/transit2.yaml",
    "CRYSTAL_IP": "203.0.113.10",
    "CRYSTAL_TLS_SNI": "dummy.example.com",
    "CRYSTAL_TLS_CERT": "/etc/sing-box/certs/dummy.example.com.fullchain",
    "CRYSTAL_TLS_KEY": "/etc/sing-box/certs/dummy.example.com.key",
    "TROJAN_PW_CRYSTAL_DIRECT": "dummy-trojan-crystal-direct",
    "TROJAN_PW_CRYSTAL_CF_WARP": "dummy-trojan-crystal-cf-warp",
    "WARP_IPV4": "172.16.0.2/32",
    "WARP_IPV6": "2606:4700:110:8a36:df92:102a:9602:fa18/128",
    "WARP_PRIVATE_KEY": "dummyWARPPrivateKeyAAAAAAAAAAAAAAAAAAAAA=",
    "WARP_PEER_ENDPOINT": "162.159.192.6",
    "WARP_PEER_PORT": "2408",
    "WARP_PEER_PUBKEY": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
    "WARP_RESERVED_0": "0",
    "WARP_RESERVED_1": "0",
    "WARP_RESERVED_2": "0",
    "TW_RES_HOST": "198.51.100.7",
    "TW_RES_PORT": "12324",
    "TW_RES_USER": "dummy-tw-res-user",
    # 故意带 : / + 等字符，用来验证 YAML 渲染时的引号处理
    "TW_RES_PASS": "dummy:tw-res:pa/ss+word",
    "APPROVE_DOMAIN": "approve.example.com",
    "APPROVE_TLS_CERT": "/etc/haproxy/certs/dummy.example.com.fullchain",
    "APPROVE_TLS_KEY": "/etc/haproxy/certs/dummy.example.com.key",
    "APPROVE_ADMIN_USER": "admin",
    "APPROVE_BASIC_AUTH_HASH": "dummy-bcrypt-hash-please-regenerate",
}

PLACEHOLDER_RE = re.compile(r"\{\{([A-Z0-9_]+)\}\}")
# 「整个值就是一个占位符」的行，例如 `port: {{TW_RES_PORT}}` 或 `- name: {{X}}`
ENTIRE_VALUE_RE = re.compile(
    r"^(\s*(?:-\s+)?[A-Za-z0-9_.-]+:\s*)\{\{([A-Z0-9_]+)\}\}\s*(\S.*)?$"
)
SAFE_PLAIN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
INT_KEYS = {"port", "listen_port", "server_port", "mtu"}


class RenderError(RuntimeError):
    pass


# ---------------------------------------------------------------- env 读取


def parse_env_file(path: Path) -> dict:
    """解析 KEY=VALUE 文件；不做 shell 展开，也不认行尾注释。"""
    values = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            raise RenderError("%s:%d 不是 KEY=VALUE 行" % (path, lineno))
        key, _, val = line.partition("=")
        key = key.strip()
        if not re.fullmatch(r"[A-Z0-9_]+", key):
            raise RenderError("%s:%d 变量名非法: %r" % (path, lineno, key))
        val = val.strip()
        # 用户手写的成对引号是常见的；剥掉一层，避免渲染出带引号的密码
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        values[key] = val
    return values


def load_values(env_path: Path, dummy: bool) -> dict:
    if dummy:
        values = dict(DUMMY_VALUES)
        missing = [k for k in REQUIRED_KEYS if k not in values]
        if missing:
            raise RenderError("--dummy 缺少合成值: %s" % ", ".join(missing))
        source = "内置合成值（--dummy）"
    else:
        if env_path.is_file():
            values = parse_env_file(env_path)
            source = str(env_path)
        elif env_path.exists():
            raise RenderError("%s 不是普通文件" % env_path)
        else:
            values = {}
            source = "（没有 %s，仅用环境变量）" % env_path
        # 显式环境变量优先，方便 CI/容器注入而不落盘
        for key in REQUIRED_KEYS:
            if key in os.environ:
                values[key] = os.environ[key]

    missing = [k for k in REQUIRED_KEYS if not values.get(k)]
    if missing:
        raise RenderError(
            "%s 缺少必需变量（%d 个）：%s\n提示：cp secrets.env.example secrets.env 后逐项填写，"
            "或加 --dummy 做离线演练。"
            % (source, len(missing), ", ".join(missing))
        )
    return values


def cross_check_example() -> str:
    """secrets.env.example 与 REQUIRED_KEYS 必须同步，否则文档会骗人。"""
    if not EXAMPLE_FILE.is_file():
        return "跳过（%s 不存在）" % EXAMPLE_FILE.name
    example_keys = parse_env_file(EXAMPLE_FILE)
    documented = set(example_keys.keys())
    required = set(REQUIRED_KEYS)
    extra = sorted(documented - required)
    missing = sorted(required - documented)
    if extra or missing:
        raise RenderError(
            "secrets.env.example 与 REQUIRED_KEYS 不一致：未声明的必需键=%s；多余的示例键=%s"
            % (missing, extra)
        )
    return "%d 个变量与示例文件一致" % len(required)


# ---------------------------------------------------------------- 替换引擎


def _escape_in_quotes(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _yaml_scalar(key: str, value: str) -> str:
    """决定 YAML 里该值要不要加双引号（并保证数字端口落成整数）。"""
    if key in INT_KEYS:
        if not value.isdigit():
            raise RenderError("%s 必须是整数，得到 %r" % (key, value))
        return value
    if SAFE_PLAIN_RE.match(value):
        return value
    return '"' + _escape_in_quotes(value) + '"'


def substitute(text: str, values: dict, *, yaml_mode: bool = False, escape_quotes: bool = False) -> str:
    """替换占位符。

    yaml_mode   开启「整个值是一个占位符」时的 YAML 标量决策（加引号 / 数字整数）。
    escape_quotes 在双引号内部转义 `\\` 与 `"`：JSON 与 YAML 双引号都需要它。
    """
    out_lines = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if yaml_mode:
            m = ENTIRE_VALUE_RE.match(line)
            if m:
                prefix, key, tail = m.group(1), m.group(2), m.group(3) or ""
                if key not in values:
                    raise RenderError("第 %d 行引用了未定义变量 {{%s}}" % (lineno, key))
                if tail.strip() and not tail.strip().startswith("#"):
                    raise RenderError("第 %d 行占位符后有多余内容: %r" % (lineno, tail))
                keyname = prefix.rstrip().rstrip(":").split()[-1]
                out_lines.append(prefix + _yaml_scalar(keyname, values[key]) + tail)
                continue

        pieces, cursor = [], 0
        for m in PLACEHOLDER_RE.finditer(line):
            key = m.group(1)
            if key not in values:
                raise RenderError("第 %d 行引用了未定义变量 {{%s}}" % (lineno, key))
            pieces.append(line[cursor:m.start()])
            in_quote = line[: m.start()].count('"') % 2 == 1
            value = values[key]
            pieces.append(_escape_in_quotes(value) if (escape_quotes and in_quote) else value)
            cursor = m.end()
        pieces.append(line[cursor:])
        out_lines.append("".join(pieces))

    rendered = "\n".join(out_lines)
    if text.endswith("\n"):
        rendered += "\n"
    leftovers = PLACEHOLDER_RE.findall(rendered)
    if leftovers:
        raise RenderError("渲染后仍残留占位符: %s" % ", ".join("{{%s}}" % k for k in leftovers))
    return rendered


# ---------------------------------------------------------------- 校验


def _check_balanced_quotes(text: str, label: str) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        if "\t" in line:
            raise RenderError("%s:%d 含制表符（YAML 禁止）" % (label, lineno))
        if line.count('"') % 2:
            raise RenderError("%s:%d 双引号不成对: %r" % (label, lineno, line))


def validate_yaml(text: str, label: str) -> str:
    _check_balanced_quotes(text, label)
    if not text.lstrip().startswith("secret:"):
        raise RenderError("%s 结构异常：首行应为 secret:" % label)
    try:
        import yaml  # type: ignore
    except ImportError:
        # 没有 PyYAML：退回到针对本模板的强结构断言
        need = ("proxy-providers:", "proxies:", "proxy-groups:", "rules:", "listeners:")
        missing = [k for k in need if k not in text]
        if missing:
            raise RenderError("%s 缺少必需的顶层键: %s" % (label, ", ".join(missing)))
        return "内置结构检查"
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict) or "secret" not in doc:
        raise RenderError("%s 不是合法 YAML 映射" % label)
    for key in ("proxy-providers", "proxies", "proxy-groups", "rules", "listeners"):
        if key not in doc:
            raise RenderError("%s 缺少顶层键 %s" % (label, key))
    tw = [p for p in doc["proxies"] if p.get("name") == "socks-tw-res"]
    if not tw or not isinstance(tw[0].get("port"), int):
        raise RenderError("%s: socks-tw-res 的 port 必须是整数" % label)
    return "PyYAML"


def validate_singbox(text: str, label: str) -> dict:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RenderError("%s 不是合法 JSON: %s" % (label, exc))
    try:
        inbound = doc["inbounds"][0]
        peer = doc["endpoints"][0]["peers"][0]
    except (KeyError, IndexError, TypeError) as exc:
        raise RenderError("%s 结构异常: %s" % (label, exc))
    if inbound.get("type") != "trojan" or inbound.get("listen_port") != 2053:
        raise RenderError("%s: inbounds[0] 必须是 trojan:2053" % label)
    users = [u.get("name") for u in inbound.get("users", [])]
    if users != ["crystal-direct", "crystal-cf-warp"]:
        raise RenderError("%s: users 顺序/名称不符: %s" % (label, users))
    nrules = len(doc.get("route", {}).get("rules", []))
    if not nrules or "out-cf-warp" not in json.dumps(doc["route"]):
        raise RenderError("%s: cf-warp 路由规则缺失" % label)
    if not isinstance(peer.get("port"), int):
        raise RenderError("%s: peer port 渲染后必须是整数（当前 %r）" % (label, peer.get("port")))
    reserved = peer.get("reserved")
    if not isinstance(reserved, list) or not all(isinstance(v, int) for v in reserved) or len(reserved) != 3:
        raise RenderError("%s: reserved 必须是 3 个整数（当前 %r）" % (label, reserved))
    if doc["outbounds"][0].get("tag") != "out-direct":
        raise RenderError("%s: outbounds[0] 必须是 out-direct" % label)
    return doc


# ---------------------------------------------------------------- 落盘


def write_output(path: Path, text: str, mode: int) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    os.chmod(path, mode)
    return path.stat().st_size


def _mode_str(mode: int) -> str:
    return "%03o" % (mode & 0o777)


def _read(path: Path) -> str:
    if not path.is_file():
        raise RenderError("模板不存在: %s" % path)
    return path.read_text(encoding="utf-8")


# ---------------------------------------------------------------- main


def render(env_path: Path, out_dir: Path, dummy: bool) -> int:
    values = load_values(env_path, dummy)
    example_status = cross_check_example()

    singbox_text = substitute(_read(SINGBOX_TMPL), values, escape_quotes=True)
    # 数字占位符在模板里是带引号的字符串，这里还原成 JSON 整数
    singbox_text = re.sub(r'"(listen_port|port)": "([0-9]+)"', r'"\1": \2', singbox_text)
    singbox_text = re.sub(
        r'"reserved": \["([0-9]+)", "([0-9]+)", "([0-9]+)"\]',
        r'"reserved": [\1, \2, \3]',
        singbox_text,
    )
    validate_singbox(singbox_text, "sing-box-config.json")

    mihomo_text = substitute(_read(MIHOMO_TMPL), values, yaml_mode=True, escape_quotes=True)
    yaml_check = validate_yaml(mihomo_text, "mihomo.yml")

    caddy_text = substitute(_read(CADDY_TMPL), values)
    if "reverse_proxy http://127.0.0.1:18080" not in caddy_text:
        raise RenderError("caddy-approve.snippet 渲染结果异常：反代目标缺失")

    secret_text = values["MIHOMO_API_SECRET"] + "\n"

    rows = [
        ("vps/sing-box-config.json", singbox_text, 0o600, "JSON + 结构断言"),
        ("router/mihomo.yml", mihomo_text, 0o600, yaml_check),
        ("router/caddy-approve.snippet", caddy_text, 0o644, "占位符已全部替换"),
        ("router/mihomo.secret", secret_text, 0o600, "单行纯文本"),
    ]
    for rel, text, mode, check in rows:
        size = write_output(out_dir / rel, text, mode)
        print("  %-32s %6d B  %s  %s" % (rel, size, _mode_str(mode), check))

    print("render: 完成 -> %s" % out_dir)
    print("render: 变量来源=%s；示例文件=%s" % ("--dummy" if dummy else env_path, example_status))
    if dummy:
        print("render: 注意 —— 这些是合成值，绝不能直接上生产设备。")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="render-configs.py",
        description="把 secrets.env 渲染成 deploy 用的 sing-box / mihomo / caddy 配置。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
        "  python scripts/render-configs.py\n"
        "  python scripts/render-configs.py --dummy --out build_test\n",
    )
    ap.add_argument("--env", default=str(ROOT / "secrets.env"),
                    help="密钥文件（默认仓库根 secrets.env；显式环境变量优先）")
    ap.add_argument("--out", default=str(ROOT / "build"), help="输出目录（默认 build/）")
    ap.add_argument("--dummy", action="store_true",
                    help="用内置合成值渲染，不读 secrets.env / 环境变量（CI 与离线校验用）")
    args = ap.parse_args(argv)

    out_dir = Path(args.out).expanduser()
    try:
        return render(Path(args.env).expanduser(), out_dir, args.dummy)
    except RenderError as exc:
        print("render: 失败 —— %s" % exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print("render: 文件操作失败 —— %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
