# Cross-Harness Adapter Guide

This skill's playbooks (`SKILL.md`, `ORCHESTRATION.md`, `modes/*.md`) use **Google Antigravity (`agy`)** tool and tier names by default, while all deterministic scripts (`scripts/triage-diff.cjs` and `engines/cloudflare/*.cjs`) are **100% harness-agnostic Node.js** (zero external npm dependencies).

If you are running in **Claude Code**, **OpenAI Codex**, **OpenCode**, **GitHub Copilot CLI**, or **Oh My Pi (OMP)**, apply the mappings below before running any mode.

---

## 1. Dynamic `SKILL_DIR` & `<scratch_dir>` Resolution (Zero Hardcoded Paths)

Never hardcode a user home directory (`/Users/...` or `/home/...`). Always resolve:
- **`SKILL_DIR`**: the directory containing this `SKILL.md` in your current installation:
  - Antigravity: `~/.gemini/config/skills/<skill>` or `.agents/skills/<skill>`
  - Claude Code: `~/.claude/skills/<skill>` or `.claude/skills/<skill>`
  - Codex: `~/.codex/skills/<skill>` or `.agents/skills/<skill>`
  - OpenCode: `~/.config/opencode/skills/<skill>` or `.opencode/skills/<skill>`
  - Copilot / Cursor / Generic: resolved directory of `SKILL.md`
- **`CF_DIR`**: `"$SKILL_DIR/engines/cloudflare"`
- **`<scratch_dir>`**: a writable directory strictly **outside** `<repo_root>` (for example `$TMPDIR/sec-audit-<id>` or `~/security-audit-skill/<repo-name>/scratch`). `triage-diff.cjs --dump-diff` rejects any path inside `<repo_root>`.

---

## 2. Tool & Isolation Mapping Across Harnesses

| Playbook Concept | Antigravity (`agy`) | Claude Code (`claude`) | OpenAI Codex (`codex`) | OpenCode (`opencode`) | GitHub Copilot CLI (`copilot`) | Oh My Pi (`omp`) |
| --- | --- | --- | --- | --- | --- | --- |
| **Read-only subagent** (1–4 workers) | `invoke_subagent` (`TypeName: "research"`) | `Agent` / `Task` (`subagent_type: "general-purpose"`, strict read-only prompt; avoid `Explore` for deep security) | **Do NOT use native subagents** (they keep write access). Use `run-agents.cjs --harness codex` (`--sandbox read-only`) | `Task` (deny `skill`/plugins) or `run-agents.cjs --harness opencode` | `run-agents.cjs --harness copilot` | Native `audit-packet-reader` + `audit_source` (see `engines/cloudflare/DELEGATION.md`) |
| **Large fan-out** (`deep`, >4 units) | `run_workflow` (Path B in `ORCHESTRATION.md`) or `run-agents.cjs --harness agy` (only with `BypassSandbox: true`) | `run-agents.cjs --harness claude` (**tested**; enforces `--tools Read,Grep,Glob --permission-mode dontAsk --strict-mcp-config`) | `run-agents.cjs --harness codex` (`read-only` OS sandbox) | `run-agents.cjs --harness opencode` (**tested**; read-only config, MCP disabled) | `run-agents.cjs --harness copilot` (`--available-tools=view,grep,rg,glob`) | Native OMP `task` batches (<=4) |
| **File reading (large docs)** | `read_file` (46 KB / 800-line window — read `UNIT-REVIEW.md` & `ATTACK-CLASSES.md` in chunks) | `Read` (`offset` / `limit`) | Read-only shell (`sed -n`, `head`, `rg`) | `read` (`offset` / `limit`) | `view` / `rg` / `glob` | `audit_source` |
| **Shell execution (Tier 0 scripts)** | `run_command` (sandboxed by default) | `Bash` | Shell tool | `bash` | Shell / runner | Driver shell / Python eval |

---

## 3. Model-Tier Mapping (`triage-diff.cjs` & Subagents)

Playbooks refer to three model-agnostic tiers (`flash_lite`, `flash`, `pro`/`inherit`). Pass `--worker-model` and `--verifier-model` to `scripts/triage-diff.cjs` so the generated `Delegation Plan` matches your harness:

| Tier | Role | Antigravity (`agy`) | Claude Code (`claude`) | OpenAI Codex (`codex`) | OpenCode / Copilot / Generic |
| --- | --- | --- | --- | --- | --- |
| **Tier 1** | Fast Scout / Inventory (`quick` LOW, `deps`, `ci` discovery) | `flash_lite` | `haiku` | Smallest fast model (`--effort low/medium`) | Cheapest fast model |
| **Tier 2** | Standard Hunter / Unit Reviewer | `flash` | `sonnet` | Default coding model (`--effort medium/high`) | Mid-tier coding model |
| **Tier 3** | Escalated Verifier / Deep FP / Cross-Unit | `pro` *(or `inherit` if Orchestrator is lighter)* | `opus` *(or omit to inherit session model)* | Flagship reasoning model (`--effort high`) | Strongest available model (never weaker than Tier 2) |

**Example triage command on Claude Code:**
```bash
node "$SKILL_DIR/scripts/triage-diff.cjs" --repo "<repo_root>" --delegate --blame-removed \
  --worker-model sonnet --verifier-model opus --dump-diff "<scratch_dir>/pr.diff"
```

---

## 4. Running `deep` Mode via `run-agents.cjs` on Non-Antigravity Harnesses

Always run `--self-test --yes` once before dispatching unit packets (after user approval), and verify exit status `0`:

```bash
CF_DIR="$SKILL_DIR/engines/cloudflare"

# Claude Code (tested)
node "$CF_DIR/delegate/run-agents.cjs" --harness claude --self-test --yes \
  --replies "$OUT/results" --repo "<repo_root>" --model "<claude_model_slug>"
node "$CF_DIR/delegate/run-agents.cjs" --harness claude --packets "$OUT/plan/packets" \
  --replies "$OUT/results" --repo "<repo_root>" --marker "=== REVIEW DATA ===" \
  --model "<claude_model_slug>" --parallel 4 --yes

# OpenCode (tested)
node "$CF_DIR/delegate/run-agents.cjs" --harness opencode --self-test --yes \
  --replies "$OUT/results" --repo "<repo_root>" --model "<provider/model>"

# Codex (read-only sandbox; see DELEGATION.md for nested-sandbox note)
node "$CF_DIR/delegate/run-agents.cjs" --harness codex --self-test --yes \
  --replies "$OUT/results" --repo "<repo_root>" --model "<codex_model>"

# GitHub Copilot CLI
node "$CF_DIR/delegate/run-agents.cjs" --harness copilot --self-test --yes \
  --replies "$OUT/results" --repo "<repo_root>" --model "<copilot_model>"
```

For full harness-specific isolation details (including Oh My Pi native reviewers), read `engines/cloudflare/DELEGATION.md`.
