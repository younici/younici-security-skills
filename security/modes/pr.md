# Mode: `pr` — Differential Review + Blast Radius + Adversarial Verification

Use for **PRs, branch diffs, medium/large changes, or any change touching HIGH-risk surfaces** (auth, crypto, agent-steering files, native/unsafe, outbound calls, SQL/commands, or removed security checks).

## Procedure

1. **Zero-token triage, safe diff dump & removed-check history:**
   ```bash
   SCRATCH_DIFF="<scratch_dir>/pr.diff"
   node "$SKILL_DIR/scripts/triage-diff.cjs" --repo "<repo_root>" --base "<base_ref>" --head "<head_ref>" \
     --blame-removed --dump-diff "$SCRATCH_DIFF" --no-delegate
   ```
   *(Use `--worktree` or `--head WORKTREE` when uncommitted/untracked files are included.)*
   Read **only** the references listed by triage (which automatically includes `engines/trailofbits/differential-review/methodology.md`).

2. **Phase A — Regression & Blast Radius (Read-Only):**
   - **History on removed checks:** Inspect `History:` lines printed under `Removed Security-Relevant Lines:` by `triage-diff.cjs --blame-removed`. Re-introducing a previously fixed security/CVE/bug guard is an immediate `HIGH`/`CRITICAL` escalation.
   - **Blast radius:** For modified security-critical functions/middleware, search for callers across the repo. High caller count (>10) elevates impact.
   - **Test coverage:** Check whether modified security-relevant code has negative tests covering the new/changed paths. Flag untested HIGH-risk paths.

3. **Phase B — Deep Diff Audit:**
   - **Lightweight interactive PR (default):** Read `$SCRATCH_DIFF` + surrounding context and 1-hop dependencies against the loaded surface references and (if present in repo) `THREAT-MODEL.md` / `.security-audit/context.md`.
   - **Formal CI / Baseline-aware PR (when user has a `baseline.json` from a prior `deep` audit or requests SARIF/gate output):**
     ```bash
     CF_DIR="$SKILL_DIR/engines/cloudflare"
     node "$CF_DIR/diff-review/build-packet.cjs" --repo "<repo_root>" --base "<base_ref>" --head "<head_ref>" \
       --out "<out_dir>/review-packet.md" --meta "<out_dir>/review-meta.json" [--baseline "<baseline.json>"]
     ```
     Follow `<out_dir>/review-packet.md` strictly using **its own embedded JSON output schema**, save raw JSON to `<out_dir>/review-output.txt`, and run `node "$CF_DIR/diff-review/gate.cjs"` per `engines/cloudflare/DIFF-REVIEW.md`.

4. **Phase C — Independent Adversarial Second Check (only if candidates exist):**
   - **Interactive PR:** If Phase A/B produced any `Medium+` finding, launch **one** fresh read-only subagent (`invoke_subagent`, `TypeName: "research"`) whose sole job is to **refute** each candidate against repo source using `engines/trailofbits/fp-check/references/gate-reviews.md` and `false-positive-patterns.md`.
   - **Formal gate mode:** On `gate.cjs` exit status `3`, pass `<out_dir>/review-check.md` as the **sole** prompt to one fresh `research` subagent (do NOT mix `fp-check` schemas into `gate.cjs`), save its raw reply to `<out_dir>/review-verdicts.txt`, and re-run `gate.cjs --verdicts`.

5. **Output:**
   - Risk & blast radius summary (changed files, removed-check history findings, test gaps)
   - Confirmed findings ordered `Critical → Low` (`file:line`, class, exploit path, minimal fix)
   - Refuted candidates (1 line each) and explicit coverage boundaries
