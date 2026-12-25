# Mode: `targeted` — Delegated Focused Single-Domain Checks

Use when the user (or `triage-diff.cjs`) selects one focused check without auditing the whole codebase. Pick **only** the matching sub-mode below. Use the Universal Interactive Worker Prompt Template from [ORCHESTRATION.md](../ORCHESTRATION.md) Section 3.

---

## Sub-mode A: `defaults` — Insecure Defaults & Fail-Open Config Audit
**Engine:** `$SKILL_DIR/engines/trailofbits/insecure-defaults/`

1. **Partition & dispatch (Tier 2 `"flash"`):**
   - Small folder/diff: **1 `research` worker** (`Role: "Insecure Defaults Auditor"`, `Model: "flash"`).
   - Whole repo: **2 parallel `research` workers** (`Model: "flash"`):
     - Worker 1 (`Secrets & Auth Defaults Scout`): `fallback-secrets.md`, `default-credentials.md`, `fail-open-security.md`
     - Worker 2 (`Crypto & Access Defaults Scout`): `weak-crypto.md`, `permissive-access.md`, `debug-features.md`
   - Require `HunterResult` JSON.
2. **Conditional Refutation (Tier 3):** If candidates exist, spawn **1 fresh `research` verifier** (`Role: "Runtime Decision Verifier"`, `Model: "pro"` if `High`/`Critical` else `"flash"`; `"inherit"` if Orchestrator is `Hydrogen`/`flash`) with `engines/trailofbits/fp-check/references/gate-reviews.md` returning `VerifierResult` JSON.

---

## Sub-mode B: `ci` — Agentic GitHub Actions Audit (`targeted:ci`)
**Engine:** `$SKILL_DIR/engines/trailofbits/agentic-actions-auditor/`

1. **Fast Discovery (`"flash_lite"` or zero-token check):**
   - Check `.github/workflows/*.yml` (`.yaml`). If **zero** AI action steps (`claude-code-action`, `run-gemini-cli`, `gemini-cli-action`, `codex-action`, `ai-inference`) exist, report `"Analyzed N workflows, 0 AI action steps"` and **stop immediately** (`0` auditors spawned).
2. **Vector Audit (Tier 2 `"flash"`):**
   - Spawn **1–2 `research` workers** (`Role: "AI Workflow Auditor"`, `Model: "flash"`) reading `$SKILL_DIR/engines/trailofbits/agentic-actions-auditor/GUIDE.md`, `references/foundations.md`, `references/action-profiles.md`, `references/cross-file-resolution.md`, and matching `references/vector-*.md`. Never execute workflow YAML. Return `HunterResult` JSON.
3. **Conditional Verifier (Tier 3):** Verify `Medium+` findings with 1 fresh `"pro"` (or `"inherit"`) verifier (`VerifierResult` JSON).

---

## Sub-mode C: `context` — Pre-Hunt Architecture & Invariant Map
**Engine:** `$SKILL_DIR/engines/trailofbits/audit-context-building/`

1. Partition target directories into 1–4 subsystems (ask user approval if >3 workers needed).
2. Spawn parallel `research` workers (`Role: "Subsystem Context Mapper"`, `Model: "flash"`), each reading `$SKILL_DIR/engines/trailofbits/audit-context-building/resources/ANALYSIS_FORMAT.md` (plus `DOMAIN_NOTES.md` for non-web/low-level code) and returning `ContextDossier` JSON (`ORCHESTRATION.md` Contract C — no severity ratings or speculative fixes).
3. Orchestrator merges all dossiers into one unified trust-boundary & `nothing found` assumption map.

---

## Sub-mode D: `threat-model` — Draft or Update Repository Threat Model
**Engine:** `$SKILL_DIR/engines/cloudflare/THREAT-MODEL.md`

1. Spawn **1 `research` worker** (`Role: "Threat Model Recon Scout"`, `Model: "flash"`) reading `$SKILL_DIR/engines/cloudflare/THREAT-MODEL.md` (`Write the first version`) to inventory entry points, principals, assets, data stores, external integrations, and any existing threat model.
2. Orchestrator drafts `THREAT-MODEL.md` (or proposes a diff if one already exists), marking inferred statements as `(assumed)`.

---

## Sub-mode E: `path` — Scoped Audit of One Directory or Subsystem

1. Run `node "$SKILL_DIR/scripts/triage-diff.cjs" --repo "<repo_root>" --files "<target_paths>" --delegate`.
2. Dispatch the 1–2 planned `research` workers (`Model: "flash"`) for `<target_paths>` + 1-hop callers/callees using ONLY the listed references (`HunterResult` JSON).
3. Verify any `Medium+` candidate with 1 fresh `research` verifier (`"flash"` for `Medium`, `"pro"` / `"inherit"` for `High`/`Critical`, `VerifierResult` JSON).

---

## Sub-mode F: `deps` — Dependency Manifest, Lockfile & OSV Advisory Check (`targeted:deps`)
**Engine:** `$SKILL_DIR/engines/cloudflare/deps/scan-deps.cjs`

1. **Manifest & Lockfile Diff Scout (Tier 1 `"flash_lite"`):**
   - If inspecting a change, dump the safe diff first:
     ```bash
     node "$SKILL_DIR/scripts/triage-diff.cjs" --repo "<repo_root>" --delegate --dump-diff "<scratch_dir>/deps.diff"
     ```
   - Dispatch **1 `research` worker** (`Role: "Dependency Diff Reviewer"`, `Model: "flash_lite"`, fallback `"flash"`) with `<scratch_dir>/deps.diff` to check added/downgraded/unpinned packages, git/tarball URLs, registry overrides, or install hooks (`HunterResult` JSON).
2. **Optional OSV Network Check (Orchestrator — ask user first):**
   - Preview without sending network requests:
     ```bash
     CF_DIR="$SKILL_DIR/engines/cloudflare"
     node "$CF_DIR/deps/scan-deps.cjs" --repo "<repo_root>" --out "<external_out_dir>/deps" --advisories
     ```
   - Show package counts and public hosts to the user. Only after approval, run with `--yes` (and `BypassSandbox: true` if standard sandbox blocks network), then dispatch 1 `"flash"` `research` worker to verify reachability of any `Medium+` production advisory.
