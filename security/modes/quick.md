# Mode: `quick` — Surface-Scoped Check for Small Edits

Optimized for **minimum token usage** after small fixes or routine commits (typically 1–6 files, low/medium risk).
Checks **only** what the edit could actually break — never scans untouched subsystems.

## Procedure

1. **Run zero-token triage & safe diff dump** (never run raw `git` outside `safe-git.cjs`; `<scratch_dir>` must be outside `<repo_root>`):
   ```bash
   node "$SKILL_DIR/scripts/triage-diff.cjs" --repo "<repo_root>" --no-delegate --blame-removed \
     --dump-diff "<scratch_dir>/quick.diff"
   ```
   *(Add `--commit <sha>`, `--base <ref> --head <ref>`, or `--files <p1,p2>` as needed.)*
   - If `Recommended Mode: skip` → stop and report which non-security files were skipped.
   - If `Recommended Mode: pr` → escalate to [pr.md](pr.md) instead of staying in `quick`.
   - If `Recommended Mode: targeted:*` → switch to [targeted.md](targeted.md).

2. **Load ONLY the listed references** (`Minimal References to Read` from triage output — typically 1–2 short files from `engines/vibesec/references/` and/or `engines/trailofbits/insecure-defaults/references/`). Do **not** load Cloudflare full-audit docs or unrelated Trail of Bits modules.

3. **Bounded single-pass review (no subagents unless needed):**
   - Read `<scratch_dir>/quick.diff` (which safely includes untracked files) plus surrounding function context (and immediate 1-hop callers only if a function signature or guard changed).
   - Trace untrusted input → sink strictly for the `Touched Surfaces`.
   - Check whether existing upstream middleware, validators, or ORM bounds already block exploitation.

4. **Fast FP filter on any candidate:**
   - Before reporting a finding, verify all 4 points:
     1. Concrete untrusted source / lower-trust principal.
     2. Real trust boundary crossed (not self-impact or unreachable code).
     3. No upstream check already neutralizes it.
     4. Concrete impact + minimal fix.
   - If a candidate is `High`/`Critical` and ambiguous, spawn **one** independent read-only verifier (`invoke_subagent` with `TypeName: "research"`) to try to refute it before reporting.

5. **Output (concise, inline — no report files created in `<repo_root>`):**
   - Scope & risk (`triage` summary in 1–2 lines)
   - Verified findings ordered by severity (`file:line`, class, concrete path, minimal fix) — or explicit `No verified security defects introduced in this change`
   - Brief note of what was out of scope (partial/change-only coverage)
