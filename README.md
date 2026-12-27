# claude-code-guards

Deterministic, offline, zero-bloat safety hooks for **Claude Code**, **Gemini Antigravity CLI (`agy`)**, and **Codex**.

One rule set, three agent adapters, zero cloud dependencies.

## What it blocks (before damage happens)

| Guard | When | What it catches | Escape hatch |
| --- | --- | --- | --- |
| `process-kill-guard` | Before shell command | `pkill` / `killall` by pattern (on macOS, flags placed after a pattern become patterns and SIGTERM unrelated apps) | `KILL_BY_PATTERN_OK=1` |
| `lockfile-sync` | Before `git commit` | `package.json` dependency edits committed without a staged lockfile (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) | Stage the lockfile |
| `gitleaks-staged` | Before `git commit` | API keys, tokens, private keys, or connection strings in staged changes (`gitleaks git --staged --redact`) | `GITLEAKS_SKIP=1` |
| `semgrep-staged` | Before `git commit` | High-confidence `ERROR` findings from the bundled offline ruleset (SQLi concat, `eval`/`exec`, shell injection, weak crypto, TLS verify disabled) | `# nosemgrep: <id>` or `SEMGREP_SKIP=1` |
| `loc-guard` | After file edit / on commit | God files exceeding 400 LOC (configurable via `MAX_LOC`) | Split by responsibility |
| `no-emdash` | Optional pre-commit | Em-dashes (`—`) in user-facing copy | `ALLOW_EMDASH=1` |

## Why one repo for Claude Code, Antigravity, and Codex

Each CLI uses a slightly different hook wire format:
- **Claude Code**: `snake_case` stdin (`tool_name`, `tool_input.command`), exit code `2` + stderr/JSON to block.
- **Antigravity (`agy`)**: strict `camelCase` protojson stdin (`toolCall.name == "run_command"`, `toolCall.args.CommandLine`), exit code `0` + `{"decision": "deny", "reason": "..."}` on stdout.
- **Codex**: `hooks.managed.json` shell hooks on `PreToolUse` / `PostToolUse`.

`guards/pre_tool_guard.py` auto-detects the payload shape (`toolCall` vs `tool_name`) and emits the exact protocol expected by the calling runtime.

## Quick start

```bash
git clone https://github.com/monsiaz/claude-code-guards.git
cd claude-code-guards
python3 -m unittest discover -s tests -v
```

### Antigravity CLI (`~/.gemini/config/hooks.json`)

Copy `adapters/antigravity/hooks.json` and point the script path to your clone of `guards/pre_tool_guard.py`.

### Claude Code (`~/.claude/settings.json`)

Merge the `PreToolUse` snippet from `adapters/claude/settings.hooks.json` into `~/.claude/settings.json`.

### Codex (`~/.codex/hooks.managed.json`)

Merge `adapters/codex/hooks.managed.json` into your Codex hooks config.

## Optional scanner dependencies

- `brew install gitleaks` (secret scan)
- `brew install semgrep` (static analysis with bundled offline `rules/semgrep-security.yml`)

If a scanner is not installed, the guard fails open cleanly rather than blocking unrelated work.

## License

MIT
