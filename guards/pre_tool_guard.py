#!/usr/bin/env python3
"""Unified PreToolUse safety guard for Claude Code, Antigravity (agy), and Codex.

Auto-detects the calling runtime from stdin JSON:
- Antigravity (agy): camelCase `toolCall` -> stdout `{"decision": "allow"|"deny", "reason": "..."}`, exit 0.
- Claude Code / Codex: snake_case `tool_name`/`tool_input` -> stderr message + exit 2 on block.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys

SEG = r"(?:^|[;&|(\n]|&&|\|\|)\s*(?:\w+=\S+\s+)*"
HEREDOC = re.compile(r"<<-?\s*['\"]?(\w+)['\"]?[^\n]*\n.*?\n\1(?=\s|$)", re.S)
BY_PATTERN = re.compile(SEG + r"(?:sudo\s+)?(?:/usr/bin/)?(pkill|killall)\b", re.M)
GIT_COMMIT = re.compile(SEG + r"(?:/usr/bin/)?git(?:\s+-C\s+(\S+))?\s+commit\b", re.M)
LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock")
CODE_EXTS = (
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".rb", ".go", ".java",
    ".php", ".c", ".cpp", ".cs", ".rs", ".sh", ".sql", ".yaml", ".yml", ".tf", ".html",
)
SKIP_DIRS = ("node_modules", "dist", "build", ".next", "vendor", "__pycache__")
DEFAULT_RULES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules", "semgrep-security.yml")


def git_out(repo: str, args: list[str], timeout: int = 8) -> tuple[int, str]:
    try:
        res = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, timeout=timeout)
        return res.returncode, res.stdout
    except Exception:
        return 1, ""


def resolve_git_dir(cmd: str, match: re.Match[str], cwd: str) -> str:
    base = cwd
    cds = re.findall(r"(?:^|[;&|(\n])\s*cd\s+([^\s;&|]+)", cmd[: match.start() + 1])
    if cds:
        target = os.path.expanduser(cds[-1].strip("\"'"))
        base = target if os.path.isabs(target) else os.path.join(cwd, target)
    if match.group(1):
        cdir = os.path.expanduser(match.group(1).strip("\"'"))
        return cdir if os.path.isabs(cdir) else os.path.join(base, cdir)
    return base


def check_process_kill(clean_cmd: str, raw_cmd: str) -> str | None:
    if "KILL_BY_PATTERN_OK=1" in raw_cmd or os.environ.get("KILL_BY_PATTERN_OK") == "1":
        return None
    m = BY_PATTERN.search(clean_cmd)
    if not m:
        return None
    return (
        f"Blocked `{m.group(1)}`: killing processes by pattern risks terminating unrelated apps "
        "(especially on macOS where trailing flags become patterns). Kill only a PID you spawned "
        "(`kill <pid>`), or prefix with KILL_BY_PATTERN_OK=1 if explicitly approved."
    )


def check_lockfile_sync(repo: str) -> str | None:
    rc, out = git_out(repo, ["diff", "--cached", "--name-only"])
    if rc != 0:
        return None
    staged = [line.strip() for line in out.splitlines() if line.strip()]
    pkg_files = [f for f in staged if f == "package.json" or f.endswith("/package.json")]
    if not pkg_files:
        return None
    dep_keys = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
    deps_changed = False
    for f in pkg_files:
        rc_s, s_raw = git_out(repo, ["show", f":{f}"])
        if rc_s != 0:
            continue
        try:
            s_obj = json.loads(s_raw)
        except Exception:
            continue
        rc_h, h_raw = git_out(repo, ["show", f"HEAD:{f}"])
        try:
            h_obj = json.loads(h_raw) if rc_h == 0 else {}
        except Exception:
            h_obj = {}
        s_deps = {k: s_obj.get(k) or {} for k in dep_keys}
        h_deps = {k: h_obj.get(k) or {} for k in dep_keys}
        if s_deps != h_deps and any(s_deps.values()):
            deps_changed = True
            break
    if deps_changed and not any(os.path.basename(f) in LOCKFILES for f in staged):
        return (
            "Lockfile out of sync: package.json dependencies changed without a staged lockfile "
            "(package-lock.json / pnpm-lock.yaml / yarn.lock). Run install and stage the lockfile."
        )
    return None


def check_gitleaks(repo: str, raw_cmd: str) -> str | None:
    if "GITLEAKS_SKIP=1" in raw_cmd or os.environ.get("GITLEAKS_SKIP") == "1":
        return None
    gitleaks = shutil.which("gitleaks")
    if not gitleaks:
        return None
    rc_root, root = git_out(repo, ["rev-parse", "--show-toplevel"])
    root = root.strip()
    if rc_root != 0 or not root:
        return None
    args = [gitleaks, "git", "--staged", "--no-banner", "--redact"]
    cfg = os.path.join(root, ".gitleaks.toml")
    if os.path.isfile(cfg):
        args.extend(["--config", cfg])
    args.append(root)
    try:
        res = subprocess.run(args, capture_output=True, text=True, timeout=15)
    except Exception:
        return None
    if res.returncode != 0:
        out = re.sub(r"\x1b\[[0-9;]*m", "", res.stdout + "\n" + res.stderr)
        lines = [l for l in out.splitlines() if re.search(r"Finding|Secret|RuleID|File|Line|leaks", l, re.I)][:25]
        return "Secret detected in staged changes (gitleaks). Remove and rotate before committing:\n" + "\n".join(lines)
    return None


def check_semgrep(repo: str, raw_cmd: str) -> str | None:
    if "SEMGREP_SKIP=1" in raw_cmd or os.environ.get("SEMGREP_SKIP") == "1":
        return None
    semgrep = shutil.which("semgrep")
    rules = os.environ.get("SEMGREP_RULES", DEFAULT_RULES)
    if not semgrep or not os.path.isfile(rules):
        return None
    rc_root, root = git_out(repo, ["rev-parse", "--show-toplevel"])
    root = root.strip()
    if rc_root != 0 or not root:
        return None
    rc, out = git_out(root, ["diff", "--cached", "--name-only", "--diff-filter=ACM"])
    if rc != 0:
        return None
    targets = [
        os.path.join(root, rel.strip())
        for rel in out.splitlines()
        if rel.strip()
        and os.path.basename(rel.strip()) not in LOCKFILES
        and not any(p in SKIP_DIRS for p in rel.strip().split("/"))
        and rel.strip().endswith(CODE_EXTS)
        and os.path.isfile(os.path.join(root, rel.strip()))
    ]
    if not targets:
        return None
    try:
        res = subprocess.run(
            [semgrep, "scan", "--config", rules, "--quiet", "--no-git-ignore", "--metrics", "off", "--disable-version-check", "--json", *targets],
            capture_output=True, text=True, timeout=25,
        )
        data = json.loads(res.stdout)
    except Exception:
        return None
    errs = [r for r in data.get("results", []) if r.get("extra", {}).get("severity") == "ERROR"]
    if not errs:
        return None
    lines = [
        f"{r.get('path','?')}:{r.get('start',{}).get('line','?')} [{(r.get('check_id') or '').split('.')[-1]}] "
        f"{((r.get('extra',{}).get('message') or '').splitlines() or [''])[0][:140]}"
        for r in errs[:20]
    ]
    return "Static-analysis ERROR finding (semgrep) in staged code:\n" + "\n".join(lines)


def evaluate_command(cmd: str, cwd: str) -> str | None:
    if not cmd:
        return None
    clean_cmd = HEREDOC.sub("", cmd)
    err = check_process_kill(clean_cmd, cmd)
    if err:
        return err
    for m in GIT_COMMIT.finditer(clean_cmd):
        repo = resolve_git_dir(clean_cmd, m, cwd)
        for checker in (
            lambda r: check_lockfile_sync(r),
            lambda r: check_gitleaks(r, cmd),
            lambda r: check_semgrep(r, cmd),
        ):
            err = checker(repo)
            if err:
                return err
    return None


def main() -> None:
    try:
        data = json.load(sys.stdin)
    except Exception:
        sys.exit(0)

    is_antigravity = "toolCall" in data
    cwd = data.get("cwd") or os.getcwd()

    if is_antigravity:
        tc = data.get("toolCall") or {}
        if tc.get("name") != "run_command":
            sys.stdout.write(json.dumps({"decision": "allow"}))
            return
        args = tc.get("args") or {}
        cmd = args.get("CommandLine") or args.get("commandLine") or ""
        reason = evaluate_command(cmd, cwd)
        if reason:
            sys.stdout.write(json.dumps({"decision": "deny", "reason": reason}))
        else:
            sys.stdout.write(json.dumps({"decision": "allow"}))
        return

    if data.get("tool_name") != "Bash":
        sys.exit(0)
    cmd = (data.get("tool_input") or {}).get("command", "")
    reason = evaluate_command(cmd, cwd)
    if reason:
        sys.stdout.write(json.dumps({"decision": "block", "reason": reason}))
        print(reason, file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
