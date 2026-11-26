#!/usr/bin/env python3
"""check-secrets.py — 提交前的「密钥泄漏」闸门（标准库，零依赖）

它把「会被 Git 跟踪的文件」（= 仓库内所有未被 .gitignore 匹配的文件）逐个扫一遍，
命中任意一条规则就以非零码退出，并只报告 `文件:行 规则名`（绝不回显密钥内容）。

检查项：
  1. bcrypt 口令哈希（2a/2b/2y 前缀）——应只存在于 secrets.env / .local-*.env
  2. PEM 私钥块
  3. deploy/ 与 secrets.env.example 里的非占位符口令/密钥
     （允许 {{...}}、CHANGE_ME、EXAMPLE、DUMMY、%s、{fmt} 之类的占位符）
  4. 带 token / sub / key 等查询凭据的机场订阅 URL（文档域与公共 CDN 域除外）
  5. secrets.env 或 .local-*.env 竟然没有被 .gitignore 忽略

用法：
  python scripts/check-secrets.py            # 扫全仓库（默认）
  python scripts/check-secrets.py --root .   # 指定仓库根
  python scripts/check-secrets.py -v         # 顺带打印扫描统计
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

# 明确跳过：版本库元数据、渲染/编译产物、缓存、本机取证记录、本脚本自身
SKIP_DIRS = {".git", "build", "dist", "build_test", "__pycache__", ".venv", "node_modules"}
SKIP_SUFFIXES = (".exe", ".pyc", ".bak", ".tmp", ".sha256")
SKIP_FILES = {"crystal_preflight.md", "check-secrets.py"}

SENSITIVE_KEY_RE = re.compile(
    r'^[ \t-]*"?(password|passwd|secret|private_key|private-key|api_secret|token)"?[ \t]*:[ \t]*(.*)$',
    re.I,
)
SENSITIVE_ENV_RE = re.compile(
    r"^[ \t]*(?:export[ \t]+)?([A-Z][A-Z0-9_]*(?:PASS|PW|SECRET|TOKEN|PRIVATE_KEY|HASH)[A-Z0-9_]*)"
    r"[ \t]*=[ \t]*(.*)$"
)
PLACEHOLDER_RE = re.compile(
    r"(\{\{|CHANGE[_-]?ME|EXAMPLE|REPLACE[_-]?WITH|DUMMY|YOUR[_-]|XXXX|%s|%\(|<[^>]*>|\$\{|请填|待填|占位)",
    re.I,
)
BCRYPT_RE = re.compile(r"\$(?:2a|2b|2y)\$\d{2}\$")
# 拼接构造，避免本文件自己被规则 2 命中
PEM_PRIVATE_RE = re.compile("-----BEGIN" + r"\s+[A-Z0-9 ]*PRIVATE KEY-----")
URL_RE = re.compile(r"https?://[^\s\"'<>`]+")
# 查询串里的凭据参数：只有「值本身不是占位符」才算泄漏
SUB_PARAM_RE = re.compile(
    r"(?:^|[?&])(token|sub|sub_token|key|uuid|auth|password|passwd|code|t)=([^&\s#]+)", re.I
)
ALLOWED_URL_HOSTS = (
    "docs.", "example.com", "example.net", "example.org", "github.com",
    "githubusercontent.com", "metacube", "gstatic.com", "cloudflare", "google",
    "alidns.com", "doh.pub", "sagernet.org", "clash", "linux.do",
)


class Finding:
    __slots__ = ("path", "line", "rule")

    def __init__(self, path: str, line: int, rule: str):
        self.path, self.line, self.rule = path, line, rule


# ---------------------------------------------------------------- .gitignore

def _glob_to_regex(pattern: str) -> str:
    out, i = [], 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*":
            if pattern.startswith("**", i):
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "[":
            j = pattern.find("]", i + 1)
            if j == -1:
                out.append(r"\[")
            else:
                out.append(pattern[i:j + 1])
                i = j + 1
                continue
        else:
            out.append(re.escape(ch))
        i += 1
    return "".join(out)


class GitIgnore:
    """够用的 .gitignore 解释器：`!` 反选、`dir/`、`/` 锚定、`*` `**` `?`。"""

    def __init__(self, root: Path):
        self.rules: list[tuple[bool, re.Pattern]] = []
        path = root / ".gitignore"
        if not path.is_file():
            return
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            negate = line.startswith("!")
            if negate:
                line = line[1:].strip()
            if not line:
                continue
            dir_only = line.endswith("/")
            line = line.rstrip("/")
            anchored = line.startswith("/")
            line = line.lstrip("/")
            if not line:
                continue
            rx = _glob_to_regex(line)
            expr = (r"^" + rx) if (anchored or "/" in line) else (r"^(?:.*/)?" + rx)
            if dir_only:
                expr += r"(?:/.*)?"
            self.rules.append((negate, re.compile(expr + r"$")))

    def match(self, rel: str) -> bool:
        ignored = False
        for negate, rx in self.rules:
            if rx.match(rel):
                ignored = not negate
        return ignored


def ignored_path(gi: GitIgnore, rel: str) -> bool:
    """父目录被忽略 => 其下文件也被忽略。"""
    parts = rel.split("/")
    for i in range(1, len(parts)):
        if gi.match("/".join(parts[:i])):
            return True
    return gi.match(rel)


# ---------------------------------------------------------------- 扫描

def iter_candidates(root: Path, gi: GitIgnore):
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}".lstrip("/")
            if d in SKIP_DIRS or ignored_path(gi, rel):
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            rel = f"{rel_dir}/{name}".lstrip("/")
            if name in SKIP_FILES or name.endswith(SKIP_SUFFIXES):
                continue
            if ignored_path(gi, rel):
                continue
            yield rel, Path(dirpath) / name


def scan_text(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    in_deploy = rel.startswith("deploy/") or rel == "secrets.env.example"
    for lineno, line in enumerate(text.splitlines(), 1):
        if BCRYPT_RE.search(line):
            findings.append(Finding(rel, lineno, "bcrypt 口令哈希"))
        if PEM_PRIVATE_RE.search(line):
            findings.append(Finding(rel, lineno, "PEM 私钥块"))
        for m in URL_RE.finditer(line):
            url = m.group(0)
            host = re.sub(r"^\w+://", "", url).split("/")[0]
            if any(h in host for h in ALLOWED_URL_HOSTS):
                continue
            for pm in SUB_PARAM_RE.finditer(url):
                val = pm.group(2)
                if not PLACEHOLDER_RE.search(val) and len(val) >= 8:
                    findings.append(Finding(rel, lineno, "疑似机场订阅 URL（查询串里带凭据）"))
                    break
        if in_deploy:
            m = SENSITIVE_KEY_RE.match(line) or SENSITIVE_ENV_RE.match(line)
            if m:
                value = m.group(2).strip().rstrip(",").strip().strip('"').strip("'")
                if value and not PLACEHOLDER_RE.search(value) and value not in ("null", "false"):
                    findings.append(Finding(rel, lineno, "非占位符的敏感值"))
    return findings


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="check-secrets.py",
        description="扫描仓库里会被 Git 跟踪的文件，发现真实凭据就以退出码 1 失败。",
    )
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent),
                    help="仓库根（默认脚本所在目录的上一级）")
    ap.add_argument("-v", "--verbose", action="store_true", help="打印扫描统计")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve()
    if not root.is_dir():
        print("check-secrets: 仓库根不存在: %s" % root, file=sys.stderr)
        return 2

    gi = GitIgnore(root)
    findings: list[Finding] = []
    scanned = binary = 0

    for rel, path in iter_candidates(root, gi):
        name = Path(rel).name
        if rel == "secrets.env" or (name.startswith(".local-") and name.endswith(".env")):
            # 能走到这里说明 .gitignore 没盖住它 —— 这是最危险的一类
            findings.append(Finding(rel, 0, "本机密钥文件没有被 .gitignore 忽略"))
            continue
        try:
            raw = path.read_bytes()
        except OSError as exc:
            print("check-secrets: 读取失败 %s: %s" % (rel, exc), file=sys.stderr)
            findings.append(Finding(rel, 0, "文件不可读"))
            continue
        if b"\x00" in raw[:4096]:
            binary += 1
            continue
        scanned += 1
        text = raw.decode("utf-8-sig", errors="replace")
        findings.extend(scan_text(rel, text))

    if args.verbose:
        print("check-secrets: 扫描 %d 个文本文件，跳过 %d 个二进制" % (scanned, binary))

    if findings:
        print("check-secrets: 发现 %d 处疑似真实凭据（取值已隐去）:" % len(findings), file=sys.stderr)
        for f in findings:
            where = "%s:%d" % (f.path, f.line) if f.line else f.path
            print("  %-52s %s" % (where, f.rule), file=sys.stderr)
        print("提示: 把真实取值移到 secrets.env（已被忽略），仓库里只保留占位符。", file=sys.stderr)
        return 1

    print("check-secrets: 通过（0 处发现，扫描 %d 个文件）" % scanned, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
