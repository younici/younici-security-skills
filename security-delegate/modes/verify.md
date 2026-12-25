# Mode: `verify` — Delegated False Positive Check (Adversarial Verification)

Use when the user asks: *"Is this bug real?"*, *"Verify this finding"*, *"Check if this is a false positive"*, or hands you a scanner/AI audit report to triage.
**Do NOT hunt for new bugs in this mode.**
**Engine:** `$SKILL_DIR/engines/trailofbits/fp-check/`

## Procedure

### Step 0: Claim Normalization & Fast Collapse (Orchestrator — Tier 4)

1. Restate every claim precisely before spawning any worker:
   - Exact vulnerability claim, alleged root cause, supposed trigger, claimed impact, threat model (attacker privilege level), and bug class.
   - If a claim is incoherent or self-contradictory, collapse/clarify it immediately with **0 workers spawned**.
   - Classify each surviving claim as **Standard** vs **Deep**:
     - **Standard:** single component, clear bug class, straightforward source → sink, no async/race.
     - **Deep:** cross-component (3+ modules), race/TOCTOU, logic bug without clear spec, `High`/`Critical` with non-obvious guards, or escalated from Standard (`"escalate_to_deep": true`).

### Step 1: Tiered Read-Only Verifier Dispatch

*(Ask user approval first if batch triage needs > 3 workers.)*

- **Standard claims (1–3 parallel Tier 2 workers):**
  - Spawn `invoke_subagent` (`TypeName: "research"`, `Role: "Standard FP Verifier"`, `Model: "flash"`, fallback `"inherit"`).
  - **References:** ONLY `$SKILL_DIR/engines/trailofbits/fp-check/references/standard-verification.md`, `gate-reviews.md`, and `false-positive-patterns.md`.
  - **Contract:** Section 3 Worker Prompt Template + `VerifierResult` JSON (`ORCHESTRATION.md` Contract B). Instruct the worker to set `"escalate_to_deep": true` if it encounters 3+ module hops, race conditions, or unresolved upstream guards.

- **Deep claims (or any claim returning `"escalate_to_deep": true`):**
  - Spawn a fresh higher-tier Devil's Advocate (`invoke_subagent`, `TypeName: "research"`, `Role: "Deep Devil's Advocate"`, `Model: "pro"` — or `"inherit"` if Orchestrator is `Hydrogen`/`flash`).
  - **References:** `$SKILL_DIR/engines/trailofbits/fp-check/references/deep-verification.md`, `bug-class-verification.md`, `gate-reviews.md`, and `false-positive-patterns.md`.
  - **Contract:** Evaluate all 6 gates in `gate-reviews.md` (record `failed_gate` if refuted), actively try to refute the claim from source, and return `VerifierResult` JSON.

### Step 2: Cross-Finding Exploit Chain Check & Final Verdict (Orchestrator — Tier 4)

2. Collect all `VerifierResult` JSON replies:
   - For batch triage, check whether individually weak/refuted primitives combine into a viable **exploit chain** (if plausible, verify end-to-end with 1 `"pro"` / `"inherit"` verifier).
   - Output:
     - **Counts:** `X TRUE POSITIVES`, `Y FALSE POSITIVES`, `Z NEEDS VALIDATION` (+ models used)
     - **TRUE POSITIVES:** `file:line`, concrete source→sink trace, calibrated severity, minimal fix
     - **FALSE POSITIVES:** failed gate + exact `file:line` of blocking guard or failure reason
     - **NEEDS VALIDATION:** exact missing external/deployment fact and safe owner check
