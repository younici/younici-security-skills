# Mode: `deep` — Full or Incremental Deep Codebase Audit

Use **ONLY** when the user explicitly requests a full, comprehensive, release, or end-to-end security audit (or an incremental re-audit against a previous baseline).
**Primary Engine:** `engines/cloudflare/` (`CF_DIR="$SKILL_DIR/engines/cloudflare"`)
**Complementary Engines (non-overlapping):** `insecure-defaults`, `agentic-actions-auditor` (only if AI workflows exist), `audit-context-building` (optional pre-hunt for unfamiliar repos).

> **Important path & read-window rules:** Always use `CF_DIR="$SKILL_DIR/engines/cloudflare"` when running scripts mentioned in `engines/cloudflare/UNIT-REVIEW.md` (inside Cloudflare's docs, `$SKILL_DIR` refers to `$CF_DIR`). Note that `UNIT-REVIEW.md` (~63 KB) and `ATTACK-CLASSES.md` (~51 KB) exceed a single 46 KB `read_file` window — if you inspect them directly, read only the needed section in chunks (`StartLine`/`EndLine` or `ByteOffset`).

## Step 1: Mandatory Planning & Cost Approval (Zero Agents Launched Yet)

1. Run Cloudflare's zero-token read-only advisor first:
   ```bash
   CF_DIR="$SKILL_DIR/engines/cloudflare"
   node "$CF_DIR/advise.cjs" --repo "<repo_root>" [--scope "<path>"] [--exclude "<path>"]
   ```
   *(If exit status `11`, git tracks symlinks — show the exact symlink list to the user and ask whether to pass `--accept-symlinks` or `--skip-symlinks`. Never decide silently.)*

2. Check two lightweight read-only signals:
   - Does `.github/workflows/` contain AI coding actions (`claude-code-action`, `run-gemini-cli`, `gemini-cli-action`, `codex-action`, `ai-inference`)? Include `agentic-actions-auditor` ONLY if YES.
   - Does a prior `baseline.json` exist? If YES, offer **incremental mode** (`--baseline <file> --stale-only`), which reviews **only changed units** and cuts token spend dramatically.

3. **Present the plan to the user and WAIT for explicit approval before launching agents:**
   - Scope (full vs incremental `--stale-only` vs `--scope`/`--exclude`), unit/agent counts, concurrency (`<= 4`), model, and time/cost estimate from `advise.cjs`.
   - **Execution path on Antigravity (`agy`):**
     - **Path 1 (Default inside Antigravity sandbox, small/medium repos):** Batched read-only `invoke_subagent` (`TypeName: "research"`, max 4 concurrent) or `run_workflow` Python fan-out, saving each raw JSON reply unchanged to `$OUT/results/<unit_id>.txt`.
     - **Path 2 (Large repos via CLI process runner — requires `BypassSandbox: true`):** `node "$CF_DIR/delegate/run-agents.cjs" --harness agy --launcher "$(which agy)"` — note that nested `agy --sandbox` and the `127.0.0.1` `--self-test` server **cannot** start inside `BypassSandbox: false`. Run `--self-test` first only with user approval!

## Step 2: Coordinated Multi-Engine Pipeline (External Output Dir Only)

Store ALL outputs outside the repository (`OUT=~/security-audit-skill/<repo-name>/run-<N>`). Never write audit files inside the checkout.

1. **Optional Context Dossier (only for unfamiliar / complex architecture):**
   - Use `engines/trailofbits/audit-context-building/resources/ANALYSIS_FORMAT.md` to map entry points, trust boundaries, and `nothing found` assumptions (or draft `THREAT-MODEL.md` if requested).
2. **Cloudflare Unit Review (Core Engine):**
   - Plan units:
     ```bash
     node "$CF_DIR/unit-review/plan-units.cjs" --repo "<repo_root>" --out "$OUT/plan" [--baseline "<baseline.json>" --stale-only]
     ```
   - Dispatch 1 read-only reviewer per packet in `$OUT/plan/packets/*.md` (<= 4 parallel) using the exact fixed prompt from `UNIT-REVIEW.md` (`=== REVIEW DATA ===` marker) and save each raw JSON reply unchanged to `$OUT/results/<unit_id>.txt`.
   - Merge results (always pass `--baseline` when running incrementally so unchanged-unit findings are carried over):
     ```bash
     node "$CF_DIR/unit-review/merge-units.cjs" --plan "$OUT/plan/plan.json" --results "$OUT/results" \
       --out "$OUT/report" --repo "<repo_root>" --sarif "$OUT/report/audit.sarif" [--baseline "<baseline.json>"] \
       --model "<model>" --effort "<effort>"
     ```
   - Save `$OUT/report/baseline.json` for future cheap `pr` / incremental runs.
3. **Complementary Specialist Sweeps (Non-Overlapping):**
   - **Config & Fail-Open Sweep:** Run [targeted.md](targeted.md) Sub-mode A (`defaults`).
   - **CI AI-Agent Sweep (conditional):** ONLY if Step 1 found AI actions in `.github/workflows/`, run [targeted.md](targeted.md) Sub-mode B (`ci`).
   - **Dependency Check (conditional, ask before network):** Run [targeted.md](targeted.md) Sub-mode F (`deps`).
4. **Adversarial Second Check (Zero-FP Gate):**
   - For **Cloudflare unit findings**: generate `--check-packets "$OUT/check" --check-severity low` via `merge-units.cjs` (preserving `[--baseline "<baseline.json>"]` on incremental runs), pass each `check-*.md` packet **unchanged** (`=== FINDINGS TO CHECK ===`, using **only** Cloudflare's embedded `unit-review/verify.md` JSON schema — do NOT mix `fp-check` prose/schemas into `merge-units.cjs`!), save replies to `$OUT/check-results/`, and merge via `merge-units.cjs --verdicts "$OUT/check-results" --check-severity low [--baseline "<baseline.json>"]` (matching the exact `--check-severity` and `--baseline` used in Step 2).
   - For **specialist sweep findings** (`insecure-defaults` / `ci`): verify `Medium+` candidates with a fresh `research` subagent using `engines/trailofbits/fp-check/references/gate-reviews.md`.
5. **Cross-Unit, Lifecycle, Entry-Point, Variant & Chain Passes:**
   - Follow `next:` commands printed by `merge-units.cjs` (`cross-unit.cjs`, lifecycle, entry-point, history, variants, chains; ask user approval before extra agent passes) and run `node "$CF_DIR/unit-review/final-report.cjs" --out "$OUT" --repo "<repo_root>"`.

## Step 3: Unified Final Report

Deliver one deduplicated report combining `$OUT/FINAL-REPORT.md` + unique verified specialist findings:
1. Executive summary + coverage statement (scope, mode, saved `baseline.json` path, any audit gaps)
2. Confirmed findings ranked `Critical → Low` (`file:line`, trust boundary, attack path, smallest effective fix)
3. Exploit chains / primitives (if any)
4. `Needs Validation` items (owner/deployment checks, no severity assigned)
5. Refuted hypotheses (1 line each)
