# Differential Review Methodology

Detailed phase-by-phase workflow for security-focused code review.

## Pre-Analysis: Read-Only Baseline Context Building

**STRICT READ-ONLY & SAFE-GIT RULE:** Never run `git checkout`, never modify the working tree, and never run raw `git` on an untrusted repository outside `safe-git.cjs`. Extract diffs and removed-line history through `triage-diff.cjs --blame-removed --dump-diff "<scratch_dir>/pr.diff"`, then inspect the dumped diff and repository files read-only.

**Capture from baseline & surrounding context:**
- System-wide invariants (what must ALWAYS be true across touched modules)
- Trust boundaries and privilege levels (who can reach modified functions)
- Validation patterns (where auth, ownership, and input bounds are enforced)
- Callers and callees of modified security-critical functions (1-hop by default; deeper on HIGH-risk paths)
- External dependencies and trust assumptions

---

## Phase 0: Intake & Triage

**Extract changes (via `triage-diff.cjs`, which wraps `safe-git.cjs`):**
```bash
node "$SKILL_DIR/scripts/triage-diff.cjs" --repo "<repo_root>" --base "<base>" --head "<head>" \
  --blame-removed --dump-diff "<scratch_dir>/pr.diff"
```

**Assess codebase size:**
```bash
find . -name "*.sol" -o -name "*.rs" -o -name "*.go" -o -name "*.ts" | wc -l
```

**Classify complexity:**
- **SMALL**: <20 files → Deep analysis (read all deps)
- **MEDIUM**: 20-200 files → Focused analysis (1-hop deps)
- **LARGE**: 200+ files → Surgical (critical paths only)

**Risk score each file:**
- **HIGH**: Auth, crypto, external calls, value transfer, validation removal
- **MEDIUM**: Business logic, state changes, new public APIs
- **LOW**: Comments, tests, UI, logging

---

## Phase 1: Changed Code Analysis

For each changed file:

1. **Read both versions** (baseline and changed)

2. **Analyze each diff region:**
   ```
   BEFORE: [exact code]
   AFTER: [exact code]
   CHANGE: [behavioral impact]
   SECURITY: [implications]
   ```

3. **History on removed code (from `triage-diff.cjs --blame-removed`):**
   Inspect the `History:` lines returned under `Removed Security-Relevant Lines:` (if deeper read-only history is needed, invoke git only through `engines/cloudflare/safe-git.cjs`, never raw `git`).

   **Red flags:**
   - Removed code from "fix", "security", "CVE" commits → CRITICAL
   - Recently added (<1 month) then removed → HIGH

4. **Check for regressions (re-added vulnerable patterns):**
   Compare removed/added hunks in `<scratch_dir>/pr.diff` and history notes: code added → removed for security → re-added now = REGRESSION.

5. **Micro-adversarial analysis** for each change:
   - What attack did removed code prevent?
   - What new surface does new code expose?
   - Can modified logic be bypassed?
   - Are checks weaker? Edge cases covered?

6. **Generate concrete attack scenarios:**
   ```
   SCENARIO: [attack goal]
   PRECONDITIONS: [required state]
   STEPS:
     1. [specific action]
     2. [expected outcome]
     3. [exploitation]
   WHY IT WORKS: [reference code change]
   IMPACT: [severity + scope]
   ```

---

## Phase 2: Test Coverage Analysis

**Identify coverage gaps:**
- Compare `reviewable_files` vs `skipped_files` (`reason: test`) from `triage-diff.cjs`.
- For each modified security-critical function, search test directories read-only (`grep`/`rg` or codebase search) for negative tests covering unauthorized, malformed, and boundary inputs.

**Risk elevation rules:**
- NEW function + NO tests → Elevate risk MEDIUM→HIGH
- MODIFIED validation + UNCHANGED tests → HIGH RISK
- Complex logic (>20 lines) + NO tests → HIGH RISK

---

## Phase 3: Blast Radius Analysis

**Calculate impact:**
```bash
# Count callers for each modified function
grep -r "functionName(" --include="*.sol" . | wc -l
```

**Classify blast radius:**
- 1-5 calls: LOW
- 6-20 calls: MEDIUM
- 21-50 calls: HIGH
- 50+ calls: CRITICAL

**Priority matrix:**

| Change Risk | Blast Radius | Priority | Analysis Depth |
|-------------|--------------|----------|----------------|
| HIGH | CRITICAL | P0 | Deep + all deps |
| HIGH | HIGH/MEDIUM | P1 | Deep |
| HIGH | LOW | P2 | Standard |
| MEDIUM | CRITICAL/HIGH | P1 | Standard + callers |

---

## Phase 4: Deep Context Analysis

**For each HIGH RISK changed function**, trace the code and callers read-only to answer:

1. **Map complete function flow:**
   - Entry conditions (preconditions, requires, modifiers)
   - State reads (which variables accessed)
   - State writes (which variables modified)
   - External calls (to contracts, APIs, system)
   - Return values and side effects

2. **Trace internal calls:**
   - List all functions called
   - Recursively map their flows
   - Build complete call graph

3. **Trace external calls:**
   - Identify trust boundaries crossed
   - List assumptions about external behavior
   - Check for reentrancy risks

4. **Identify invariants:**
   - What must ALWAYS be true?
   - What must NEVER happen?
   - Are invariants maintained after changes?

5. **Five Whys root cause:**
   - WHY was this code changed?
   - WHY did the original code exist?
   - WHY might this break?
   - WHY is this approach chosen?
   - WHY could this fail in production?

Perform this line-by-line analysis read-only using file-read and search tools.

**Cross-cutting pattern detection:**
Search sibling files read-only for repeated validation/auth guards (e.g., `require(...)`, `Depends(...)`, `onlyOwner`, `WHERE ... owner_id`) and verify in `<scratch_dir>/pr.diff` whether any path dropped a guard that siblings still enforce.

**Flag if removal breaks defense-in-depth.**

---

**Next steps:**
- For HIGH RISK changes, proceed to [adversarial.md](adversarial.md)
- For report generation, see [reporting.md](reporting.md)
