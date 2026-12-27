#!/usr/bin/env python3
"""Post-edit god-file guard: flags code files exceeding MAX_LOC (default 400)."""
from __future__ import annotations

import json
import os
import sys

MAX_LOC = int(os.environ.get("MAX_LOC", "400"))
CODE_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs", ".rb", ".java", ".swift", ".kt")
EXEMPT_SUBSTRINGS = ("node_modules/", "/dist/", "/build/", "/.next/", "/migrations/", ".min.", ".generated.", ".d.ts")


def check_file(path: str, max_loc: int = MAX_LOC) -> str | None:
    if not path or not os.path.isfile(path):
        return None
    if not path.endswith(CODE_EXTS) or any(tok in path for tok in EXEMPT_SUBSTRINGS):
        return None
    with open(path, encoding="utf-8", errors="ignore") as f:
        loc = sum(1 for _ in f)
    if loc > max_loc:
        return f"[loc-guard] {path} has {loc} LOC (> {max_loc}). Split by responsibility (~200 LOC target)."
    return None


def main() -> None:
    try:
        data = json.load(sys.stdin)
    except Exception:
        sys.exit(0)
    ti = data.get("tool_input") or (data.get("toolCall") or {}).get("args") or {}
    path = ti.get("file_path") or ti.get("path") or ti.get("Path") or ""
    msg = check_file(path)
    if msg:
        print(msg, file=sys.stderr)


if __name__ == "__main__":
    main()
