# Claude Code Adapter (`CLAUDE.md`)

You are running this skill inside **Claude Code**. Follow [SKILL.md](SKILL.md) with these overrides (full matrix in [HARNESSES.md](HARNESSES.md)):

- **`SKILL_DIR`:** resolve dynamically from this directory (never hardcode `/Users/...`); set `CF_DIR="$SKILL_DIR/engines/cloudflare"` and keep `<scratch_dir>` outside `<repo_root>`.
- **Subagents (`invoke_subagent` → `Agent` / `Task`):** use `subagent_type: "general-purpose"` (never `Explore` for deep security) with strict read-only instructions; always use a fresh verifier.
- **Models (`flash_lite` / `flash` / `pro`):** map to `haiku` / `sonnet` / `opus` (or omit to inherit); pass `--worker-model sonnet --verifier-model opus` to `scripts/triage-diff.cjs --delegate`.
- **Large `deep` audits (`run_workflow` → CLI):** use `node "$CF_DIR/delegate/run-agents.cjs" --harness claude --self-test --yes ...` (tested; enforces `--tools Read,Grep,Glob --permission-mode dontAsk --strict-mcp-config`).
- **Safe Git & large docs:** use `scripts/triage-diff.cjs --blame-removed --dump-diff "<scratch_dir>/diff.patch"` instead of raw `git`; read `UNIT-REVIEW.md` / `ATTACK-CLASSES.md` via `Read` with `offset`/`limit`.
