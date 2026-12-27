import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRE_GUARD = str(ROOT / "guards" / "pre_tool_guard.py")
LOC_GUARD = str(ROOT / "guards" / "loc_guard.py")


def run_pre(payload: dict) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["python3", PRE_GUARD],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=False,
    )


class TestPreToolGuard(unittest.TestCase):
    def test_antigravity_allows_benign(self):
        res = run_pre({"toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}, "cwd": "/tmp"})
        self.assertEqual(res.returncode, 0)
        self.assertEqual(json.loads(res.stdout)["decision"], "allow")

    def test_antigravity_denies_pkill(self):
        res = run_pre({"toolCall": {"name": "run_command", "args": {"CommandLine": "pkill -f next"}}, "cwd": "/tmp"})
        self.assertEqual(res.returncode, 0)
        out = json.loads(res.stdout)
        self.assertEqual(out["decision"], "deny")
        self.assertIn("pkill", out["reason"])

    def test_antigravity_allows_pkill_with_override(self):
        res = run_pre({"toolCall": {"name": "run_command", "args": {"CommandLine": "KILL_BY_PATTERN_OK=1 pkill -f next"}}, "cwd": "/tmp"})
        self.assertEqual(res.returncode, 0)
        self.assertEqual(json.loads(res.stdout)["decision"], "allow")

    def test_claude_blocks_killall_with_exit_2(self):
        res = run_pre({"tool_name": "Bash", "tool_input": {"command": "killall node"}, "cwd": "/tmp"})
        self.assertEqual(res.returncode, 2)
        self.assertEqual(json.loads(res.stdout)["decision"], "block")

    def test_lockfile_sync_blocks_missing_lockfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "-C", tmp, "init", "-q"], check=True)
            subprocess.run(["git", "-C", tmp, "config", "user.email", "test@example.com"], check=True)
            subprocess.run(["git", "-C", tmp, "config", "user.name", "Test"], check=True)
            pkg = Path(tmp) / "package.json"
            pkg.write_text(json.dumps({"name": "demo", "dependencies": {"zod": "^3.0.0"}}))
            subprocess.run(["git", "-C", tmp, "add", "package.json"], check=True)
            res = run_pre({
                "toolCall": {"name": "run_command", "args": {"CommandLine": "GITLEAKS_SKIP=1 SEMGREP_SKIP=1 git commit -m 'chore: deps'"}},
                "cwd": tmp,
            })
            out = json.loads(res.stdout)
            self.assertEqual(out["decision"], "deny")
            self.assertIn("Lockfile out of sync", out["reason"])

            # Now stage a lockfile -> should allow
            (Path(tmp) / "package-lock.json").write_text("{}")
            subprocess.run(["git", "-C", tmp, "add", "package-lock.json"], check=True)
            res2 = run_pre({
                "toolCall": {"name": "run_command", "args": {"CommandLine": "GITLEAKS_SKIP=1 SEMGREP_SKIP=1 git commit -m 'chore: deps'"}},
                "cwd": tmp,
            })
            self.assertEqual(json.loads(res2.stdout)["decision"], "allow")

    def test_loc_guard_flags_large_code_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "big.ts"
            big.write_text("\n".join(f"export const v{i} = {i};" for i in range(420)))
            res = subprocess.run(
                ["python3", LOC_GUARD],
                input=json.dumps({"tool_input": {"file_path": str(big)}}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0)
            self.assertIn("420 LOC", res.stderr)


if __name__ == "__main__":
    unittest.main()
