# Mode: `pr` — Delegated Differential Review + Blast Radius + Escalated Verification

Use for **PRs, branch diffs, medium/large changes, or any change touching HIGH-risk surfaces** (auth, crypto, agent-steering files, native/unsafe, outbound calls, SQL/commands, or removed security checks).

## Procedure

### Step 1: Zero-Token Triage & Safe Git Artifacts (Orchestrator)

1. Run triage, delegation planner, removed-line history, and safe diff dump in **one command** (never run raw `git` outside `safe-git.cjs`):
   ```bash
   node "$SKILL_DIR/scripts/triage-diff.cjs" --repo "<repo_root>" --base "<base_ref>" --head "<head_ref>" \
     --delegate --blame-removed --dump-diff "<scratch_dir>/pr.diff"
   ```
   *(Use `--head WORKTREE` or omit `--base` for uncommitted + untracked worktree changes; use `--commit <sha>` for a single commit.)*
   - If `Recommended Mode: skip` → report skipped files and stop (`0` workers).

2. **Choose Interactive PR Path (default) vs Formal Cloudflare Gate Path:**
   - **Path 1 — Interactive Multi-Worker PR (default):** Use `<scratch_dir>/pr.diff` and the `Delegation Plan` printed by `triage-diff.cjs`. If `Delegation Plan` lists **> 3 initial workers**, show the worker table to the user and get approval first. Proceed to Step 2A.
   - **Path 2 — Formal Baseline / SARIF Gate (ONLY when user provides `baseline.json` or asks for SARIF / CI gate output):**
     ```bash
     CF_DIR="$SKILL_DIR/engines/cloudflare"
     node "$CF_DIR/diff-review/build-packet.cjs" --repo "<repo_root>" --base "<base_ref>" --head "<head_ref>" \
       --out "<out_dir>/review-packet.md" --meta "<out_dir>/review-meta.json" [--baseline "<baseline.json>"]
     ```
     Proceed directly to Step 2B (do NOT mix `HunterResult` JSON with `gate.cjs`!).

### Step 2A: Interactive Parallel Workers (Tier 2 `"flash"`, Max 4 Concurrent)

Launch the planned workers from `Delegation Plan` in parallel in one turn (`invoke_subagent`, `TypeName: "research"`), using the Section 3 Worker Prompt Template (`HunterResult` JSON) from [ORCHESTRATION.md](../ORCHESTRATION.md):
- **`Regression & Blast Radius Scout`** (`Model: "flash"`): receives `<scratch_dir>/pr.diff`, the `Removed Security-Relevant Lines` + `History:` output from Step 1, and `$SKILL_DIR/engines/trailofbits/differential-review/methodology.md` ONLY. Traces callers across the repo (flags caller count > 10), checks whether removed guards regress prior fixes, and flags missing negative tests.
- **`Diff Surface Hunter(s)`** (`Model: "flash"`): each hunter owns its non-overlapping slice of `scope_files` and reads ONLY its slice's surface references (plus repo `THREAT-MODEL.md` / `.security-audit/context.md` if present).

Wait reactively for all workers to finish, then deduplicate findings by `(file, line, root_cause)` and check `leads` across workers for cross-worker exploit chains.
- **Conditional Step 3A (Tier 3 Verifier):** If any `Medium+` candidate, removed-check regression, or cross-worker chain exists, spawn **1 fresh verifier** (`invoke_subagent`, `TypeName: "research"`, `Role: "Adversarial FP Verifier"`, `Model: "pro"` — or `"inherit"` if Orchestrator is `Hydrogen`/`flash`) with `$SKILL_DIR/engines/trailofbits/fp-check/references/gate-reviews.md` + `false-positive-patterns.md`, returning `VerifierResult` JSON. Proceed to Step 4.

### Step 2B: Formal Cloudflare Packet & Gate Workers (Cloudflare Schema ONLY)

1. Spawn **1 read-only worker** (`invoke_subagent`, `TypeName: "research"`, `Role: "Diff Packet Reviewer"`, `Model: "flash"`, fallback `"inherit"`) using the **Section 4 Cloudflare Packet Prompt** in [ORCHESTRATION.md](../ORCHESTRATION.md) (`MARKER` = `=== CHANGE DATA ===`, packet = `<out_dir>/review-packet.md`). Do **NOT** attach `HunterResult`!
2. Save its raw reply unchanged to `<out_dir>/review-output.txt` and run:
   ```bash
   node "$CF_DIR/diff-review/gate.cjs" --input "<out_dir>/review-output.txt" --meta "<out_dir>/review-meta.json" \
     --repo "<repo_root>" --fail-on medium --markdown "<out_dir>/review-comment.md" --sarif "<out_dir>/review.sarif" \
     --json "<out_dir>/review-result.json" --check-packet "<out_dir>/review-check.md" --packet "<out_dir>/review-packet.md"
   ```
3. Only if `gate.cjs` exits with status `3`, spawn **1 fresh verifier** (`TypeName: "research"`, `Role: "Gate Second Checker"`, `Model: "pro"` or `"inherit"`) using the **Section 4 Cloudflare Packet Prompt** (`MARKER` = `=== FINDINGS TO CHECK ===`, packet = `<out_dir>/review-check.md`), save its raw reply unchanged to `<out_dir>/review-verdicts.txt`, and re-run `gate.cjs` replacing `--check-packet`/`--packet` with `--verdicts "<out_dir>/review-verdicts.txt"`.

### Step 4: Unified Final Output (Orchestrator)

Deliver one clean report:
- Risk, blast radius & delegation summary (changed files, removed-check history findings, test gaps, models used per stage)
- Confirmed findings ordered `Critical → Low` (`file:line`, class, exploit path, minimal fix) + any confirmed cross-worker exploit chains
- `Needs Validation` items (if an external/deployment fact decides it)
- Refuted candidates (1 line each with blocking guard) and explicit coverage boundaries
