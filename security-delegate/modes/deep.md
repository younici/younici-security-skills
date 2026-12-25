# Mode: `deep` — Orchestrated Full or Incremental Deep Codebase Audit

Use **ONLY** when the user explicitly requests a full, comprehensive, release, or end-to-end security audit (or an incremental re-audit against a previous baseline).
**Primary Engine:** `$SKILL_DIR/engines/cloudflare/` (`CF_DIR="$SKILL_DIR/engines/cloudflare"`)
**Complementary Engines (non-overlapping):** `insecure-defaults`, `agentic-actions-auditor` (only if AI workflows exist), `audit-context-building` (optional pre-hunt).

> **Important path & read-window rules:** Always set `CF_DIR="$SKILL_DIR/engines/cloudflare"` in shell commands (inside `engines/cloudflare/*.md`, `$SKILL_DIR` refers to `$CF_DIR`). The Orchestrator acts strictly as the **audit driver** — it never reads packet files or reviews units itself. Note that `UNIT-REVIEW.md` (~63 KB) and `ATTACK-CLASSES.md` (~51 KB) exceed a single 46 KB `read_file` window; if you ever need a specific subsection, read it in chunks (`StartLine`/`EndLine`).

---

## Step 1: Mandatory Planning & Cost Approval (Zero Agents Launched Yet)

1. Run Cloudflare's zero-token read-only advisor:
   ```bash
   CF_DIR="$SKILL_DIR/engines/cloudflare"
   node "$CF_DIR/advise.cjs" --repo "<repo_root>" [--scope "<path>"] [--exclude "<path>"]
   ```
   *(If exit status `11`, git tracks symlinks — show the exact symlink list to the user and ask whether to pass `--accept-symlinks` or `--skip-symlinks`. Never decide silently.)*

2. Check two lightweight read-only signals:
   - Does `.github/workflows/` contain AI coding actions (`claude-code-action`, `run-gemini-cli`, `gemini-cli-action`, `codex-action`, `ai-inference`)? Include `agentic-actions-auditor` ONLY if YES.
   - Does a prior `baseline.json` exist? If YES, offer **incremental mode** (`--baseline <file> --stale-only`), reviewing **only changed units**.

3. **Present the tiered delegation plan to the user and WAIT for explicit approval:**
   - Scope, unit/agent counts, max concurrency (`<= 4`), and time/cost estimate from `advise.cjs`.
   - **Default model tiers** (user may override with named models):
     - Unit reviewers & specialist sweeps: `"flash"`
     - Second-check verifiers, cross-unit, lifecycle, variant & chain passes: `"pro"` *(or `"inherit"` if Orchestrator runs on `Hydrogen`/`flash`)*
   - **Execution path on Antigravity (`agy`):**
     - **Path A — Batched `invoke_subagent` (`TypeName: "research"`, max 4 concurrent):** Best for small repos (`<= 8` units).
     - **Path B — Fault-Tolerant `run_workflow` Python Script (Recommended inside sandbox for `> 8` units):** Uses the exact `run_units.py` template in [ORCHESTRATION.md](../ORCHESTRATION.md) Section 2 Path B (`try/except` per unit + `json.dumps` to `$OUT/results/<unit_id>.txt`).
     - **Path C — External CLI `run-agents.cjs --harness agy` (ONLY outside sandbox with `BypassSandbox: true`):** Requires user approval for `BypassSandbox: true`, `--launcher "$(which agy)"`, an exact `agy models` slug for `--model`, and a passing `--self-test` before launching workers.

---

## Step 2: Coordinated Tiered Pipeline (External Output Dir Only)

Store ALL outputs outside the repository (`OUT=~/security-audit-skill/<repo-name>/run-<N>`). Never write audit files inside `<repo_root>`.

1. **Optional Context Dossier (Tier 2 `"flash"` — unfamiliar/complex repos only):**
   - Run [targeted.md](targeted.md) Sub-mode C (`context`) or Sub-mode D (`threat-model`) if requested.

2. **Cloudflare Unit Review (Core Engine — Tier 2 `"flash"` Workers):**
   - Plan units:
     ```bash
     node "$CF_DIR/unit-review/plan-units.cjs" --repo "<repo_root>" --out "$OUT/plan" [--baseline "<baseline.json>" --stale-only]
     ```
   - Do **not** read `$OUT/plan/packets/*.md` in the Orchestrator session.
   - Dispatch 1 worker per packet (`<= 4` concurrent) via Path A, B, or C using **ONLY the Section 4 Cloudflare Packet Prompt** in [ORCHESTRATION.md](../ORCHESTRATION.md) (`MARKER` = `=== REVIEW DATA ===`). Do **NOT** attach `HunterResult`!
   - Ensure each raw JSON reply is saved unchanged once in `$OUT/results/<unit_id>.txt`, then merge (always pass `--baseline` when running incrementally so carried-over findings are preserved):
     ```bash
     node "$CF_DIR/unit-review/merge-units.cjs" --plan "$OUT/plan/plan.json" --results "$OUT/results" \
       --out "$OUT/report" --repo "<repo_root>" --sarif "$OUT/report/audit.sarif" [--baseline "<baseline.json>"] \
       --model "<worker_model>" --effort "<effort>"
     ```
   - If `merge-units.cjs` exits `3` (`INCOMPLETE`), re-run only the `Not reviewed` units once (escalate stubborn units from `"flash"` → `"pro"` / `"inherit"`, moving any invalid output file aside if needed) and merge again. Keep `$OUT/report/baseline.json`!

3. **Complementary Specialist Sweeps (Tier 1/2 Workers — Non-Overlapping):**
   - **Config & Fail-Open Sweep:** Run [targeted.md](targeted.md) Sub-mode A (`defaults`).
   - **CI AI-Agent Sweep (conditional):** ONLY if Step 1 detected AI actions, run [targeted.md](targeted.md) Sub-mode B (`ci`).
   - **Dependency Check (conditional — ask before network):** Run [targeted.md](targeted.md) Sub-mode F (`deps`).

4. **Escalated Adversarial Second Check (Tier 3 `"pro"` / `"inherit"` Verifiers):**
   - Generate Cloudflare check packets (preserving `[--baseline "<baseline.json>"]` on incremental runs):
     ```bash
     node "$CF_DIR/unit-review/merge-units.cjs" --plan "$OUT/plan/plan.json" --results "$OUT/results" \
       --out "$OUT/report" --repo "<repo_root>" [--baseline "<baseline.json>"] \
       --check-packets "$OUT/check" --check-severity low
     ```
   - Dispatch fresh Tier 3 verifiers (`"pro"` or `"inherit"`, never the worker that hunted the unit) on `$OUT/check/check-*.md` using **ONLY the Section 4 Cloudflare Packet Prompt** (`MARKER` = `=== FINDINGS TO CHECK ===` — do NOT attach `VerifierResult` or `fp-check/gate-reviews.md` so Cloudflare's `verdicts` JSON contract stays intact!), save raw replies to `$OUT/check-results/`, and merge with `--verdicts "$OUT/check-results" --check-severity low [--baseline "<baseline.json>"]` (matching the exact `--check-severity` and `--baseline` used in Step 2).

5. **Cross-Unit, Lifecycle, Entry-Point, Variant & Chain Passes (Tier 3 — Ask Approval for Extra Passes):**
   - Follow `next:` commands printed by `merge-units.cjs` (`cross-unit.cjs`, lifecycle, entry-point, history, variants, chains), using `"flash"` for mechanical inventories (`e001`, `l000`) and `"pro"` / `"inherit"` for resolution, flows, variants, and chains (always with the matching Section 4 marker and second check of new findings).
   - Build the unified Cloudflare report after round 1 and after each pass:
     ```bash
     node "$CF_DIR/unit-review/final-report.cjs" --out "$OUT" --repo "<repo_root>"
     ```

---

## Step 3: Unified Final Report (Orchestrator — Tier 4)

Deliver one deduplicated report combining `$OUT/FINAL-REPORT.md` + unique verified specialist findings (`defaults` / `ci`):
1. Executive summary + coverage & delegation statement (scope, mode, models used per stage, saved `baseline.json` path, any audit gaps)
2. Confirmed findings ranked `Critical → Low` (`file:line`, trust boundary, attack path, smallest effective fix)
3. Exploit chains / primitives (if any)
4. `Needs Validation` items (owner/deployment checks, no severity assigned)
5. Refuted hypotheses (1 line each with reason)
