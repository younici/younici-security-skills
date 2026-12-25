# Mode: `verify` — False Positive Check (Adversarial Verification)

Use when the user asks: *"Is this bug real?"*, *"Verify this finding"*, *"Check if this is a false positive"*, or hands you a scanner/AI audit report to triage.
**Do NOT hunt for new bugs in this mode.**
**Engine:** `engines/trailofbits/fp-check/`

## Procedure

1. **Step 0 — Restate every claim precisely** (before reading deep code):
   - Exact claim, alleged root cause, trigger, claimed impact, threat model (attacker privilege level), and bug class.
   - If the claim is incoherent or self-contradictory, stop and clarify (many FPs collapse here).

2. **Choose path (Standard vs Deep):**
   - **Standard** (default — single component, straightforward source→sink, no async/race):
     Read `engines/trailofbits/fp-check/references/standard-verification.md` + `gate-reviews.md` + `false-positive-patterns.md`.
   - **Deep** (cross-component 3+ modules, race/TOCTOU, logic bug without clear spec, or escalated from Standard):
     Read `engines/trailofbits/fp-check/references/deep-verification.md` + `bug-class-verification.md` + `gate-reviews.md`.
     Use an independent read-only `research` subagent for the Devil's Advocate / refutation pass so confirmation bias is eliminated.

3. **Trace real data flow & evaluate all mandatory gates** (`gate-reviews.md`):
   - Reachability from untrusted input
   - Attacker control over the critical value/condition
   - Absence of effective upstream/framework mitigations
   - Real trust boundary violation & demonstrable impact (separate severity from confidence)
   - For batch triage (multiple findings): verify each independently, then check if individually-weak findings form an **exploit chain**.

4. **Output format:**
   - **Counts:** `X TRUE POSITIVES`, `Y FALSE POSITIVES`, `Z NEEDS VALIDATION` (only when a decisive deployment/runtime fact is outside source)
   - **TRUE POSITIVES:** `file:line`, concrete source→sink trace, calibrated severity, minimal fix
   - **FALSE POSITIVES:** exact file:line of the blocking guard or reason the claim fails
   - **NEEDS VALIDATION:** exact missing external fact and safe local/owner check
