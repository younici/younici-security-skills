# Cross-Harness Bootstrap (`AGENTS.md`)

Entry point: [SKILL.md](SKILL.md). Apply the adapter matching your runtime before spawning agents or running `deep` mode:

- **Antigravity (`agy`):** follow [SKILL.md](SKILL.md) natively.
- **Claude Code (`claude`):** read [CLAUDE.md](CLAUDE.md) and [HARNESSES.md](HARNESSES.md).
- **Codex / OpenCode / GitHub Copilot CLI / Oh My Pi (`omp`):** read [HARNESSES.md](HARNESSES.md) first (on Codex, never use write-enabled native subagents — use `run-agents.cjs --harness codex`).
- **Paths & safety:** resolve `SKILL_DIR` dynamically (never hardcode host paths), set `CF_DIR="$SKILL_DIR/engines/cloudflare"`, keep `<scratch_dir>` outside `<repo_root>`, and extract diffs via `scripts/triage-diff.cjs` (never raw `git`).
- **Syncing both skills (run from `security/`):** `node scripts/sync-shared.cjs --apply && node scripts/sync-shared.cjs --check`.
- **Licenses:** [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
