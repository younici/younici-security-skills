# Mode: `quick` — Delegated Surface-Scoped Check for Small Edits

Optimized for **minimum Orchestrator context and low cost** on small fixes or routine commits (typically 1–6 files).

## Procedure

### Step 1: Zero-Token Triage & Safe Diff Dump (Orchestrator — 0 Model Tokens)

1. Run triage + safe diff extraction in one command (includes untracked files safely via `target-files.cjs`):
   ```bash
   node "$SKILL_DIR/scripts/triage-diff.cjs" --repo "<repo_root>" --delegate --blame-removed \
     --dump-diff "<scratch_dir>/quick.diff"
   ```
   *(Add `--commit <sha>`, `--base <ref> --head <ref>`, or `--files <p1,p2>` as needed.)*
   - If `Recommended Mode: skip` → stop immediately, list skipped non-security files, spawn **0 workers**.
   - If `Recommended Mode: pr` → switch to [pr.md](pr.md).
   - If `Recommended Mode: targeted:*` → switch to [targeted.md](targeted.md).
   - Do **not** read target source files or reference docs in the Orchestrator session.

### Step 2: Single Bounded Worker Review (Tier 1 or Tier 2)

2. Launch **1 read-only worker** (`invoke_subagent`, `TypeName: "research"`, `Role: "Surface Diff Reviewer"`):
   - **Model:** from `Delegation Plan` (`"flash_lite"` for `LOW` risk, `"flash"` for `MEDIUM`/`HIGH`, or user override; fallback `"inherit"`).
   - **Prompt:** Fill the Universal Interactive Worker Prompt Template from [ORCHESTRATION.md](../ORCHESTRATION.md) Section 3 with `<scratch_dir>/quick.diff`, `reviewable_files`, `Minimal References to Read`, and `HunterResult` JSON schema.

### Step 3: Conditional Escalated Verification (Tier 3 — ONLY if Candidates Exist)

3. Parse the worker's `HunterResult` JSON:
   - If `candidates` is empty → go directly to Step 4.
   - If any `Medium+` candidate exists → spawn **1 fresh independent read-only verifier** (`invoke_subagent`, `TypeName: "research"`, `Role: "Adversarial FP Verifier"`, `Model: "pro"` for `High`/`Critical` or `"flash"` for `Medium`; use `"inherit"` if Orchestrator is `Hydrogen`/`flash`):
     - Pass the candidate JSON + `$SKILL_DIR/engines/trailofbits/fp-check/references/gate-reviews.md` + `false-positive-patterns.md`.
     - Require `VerifierResult` JSON (`ORCHESTRATION.md` Contract B), actively attempting to refute the claim from source.

### Step 4: Concise Inline Output (Orchestrator)

4. Report concisely (no report files written to repo):
   - Scope, risk tier, and models used per stage.
   - Confirmed findings ordered `Critical → Low` (`file:line`, class, concrete path, minimal fix) — or explicit `No verified security defects introduced in this change`.
   - Refuted candidates (1 line each, if verifier dropped any) and brief out-of-scope note.
