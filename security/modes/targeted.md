# Mode: `targeted` — Focused Single-Domain Checks

Use when the user asks for one specific kind of check without auditing the whole codebase. Pick **only** the matching sub-mode below.

---

## Sub-mode A: `defaults` — Insecure Defaults & Fail-Open Config Audit
**Use for:** auditing `.env*`, Docker/compose, CORS, auth fallbacks, TLS/crypto settings, debug flags across a folder or repo.
**Engine:** `engines/trailofbits/insecure-defaults/`

1. Read only the relevant category docs in `references/`:
   - `fallback-secrets.md`
   - `default-credentials.md`
   - `fail-open-security.md`
   - `weak-crypto.md`
   - `permissive-access.md`
   - `debug-features.md`
2. Sweep the target scope for candidates (for large repos, parallelize 2–3 read-only `research` subagents grouped by category).
3. Run a **refuting verifier** pass (separate read-only `research` subagent): trace every candidate to the actual runtime security decision (check env overrides, framework guards, unreachable dev-only branches).
4. Report only confirmed insecure defaults (`file:line`, category, failure mode, minimal fix) + short list of refuted candidates.

---

## Sub-mode B: `ci` — Agentic GitHub Actions Audit
**Use for:** auditing `.github/workflows/*.yml` that invoke Claude Code Action, Gemini CLI, OpenAI Codex, or GitHub AI Inference.
**Engine:** `engines/trailofbits/agentic-actions-auditor/`

1. Follow `GUIDE.md` Steps 1–4 (discover `.github/workflows/*.yml`, identify AI action steps, capture `with:` / triggers / `env:` / permissions, check cross-file `uses:`).
2. If **zero** AI action steps exist, report `"Analyzed N workflows, 0 AI action steps"` and stop (do not load vector references).
3. Only when AI action steps are found, read matching vector files in `references/vector-*.md` and `references/cross-file-resolution.md`.
4. Never execute fetched YAML or shell commands with workflow content.

---

## Sub-mode C: `context` — Pre-Hunt Architecture & Invariant Map
**Use for:** building a deep mental model of unfamiliar or complex code **before** hunting for bugs (assumptions marked `nothing found`, cross-function contracts, trust boundaries).
**Engine:** `engines/trailofbits/audit-context-building/`

1. Read `resources/ANALYSIS_FORMAT.md` (and `resources/DOMAIN_NOTES.md` if analyzing non-web/low-level code).
2. Follow the call graph across the target module/files. For larger scopes, delegate per-subsystem read-only `research` subagents returning compact structured summaries (invariants, assumptions + what enforces them or `nothing found`, external calls, open questions).
3. Do **not** rate severity or invent fixes in this mode — deliver a clean dossier of trust boundaries, `nothing found` assumptions, and open questions to feed `quick`, `pr`, or `deep`.

---

## Sub-mode D: `threat-model` — Draft or Update Repository Threat Model
**Use for:** creating `THREAT-MODEL.md` so future `pr` and `deep` audits focus on real attacker models and skip noise.
**Engine:** `engines/cloudflare/THREAT-MODEL.md`

1. Follow `Write the first version` in `THREAT-MODEL.md` (one bounded read-only pass, no audit).
2. Mark assumed entries clearly as `(assumed)` for owner review; if a threat model already exists, propose a diff rather than overwriting.

---

## Sub-mode E: `path` — Scoped Audit of One Directory or Subsystem
**Use for:** "audit only `backend/auth/`" or "check `backend/utils/parser.py`".
1. Run `node "$SKILL_DIR/scripts/triage-diff.cjs" --repo "<repo_root>" --files "<target_paths>" --no-delegate` to identify exact surfaces and references.
2. Audit those files + 1-hop callers/callees using only the listed references; verify any `Medium+` finding with an independent read-only `research` subagent.

---

## Sub-mode F: `deps` — Dependency Manifest, Lockfile & OSV Advisory Check
**Use for:** `Recommended Mode: targeted:deps` or auditing changes to `package*.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements*.txt`, `pyproject.toml`, `Cargo.*`, `go.mod`/`go.sum`, `pom.xml`.
**Engine:** `engines/cloudflare/deps/scan-deps.cjs`

1. **Offline manifest/lockfile diff inspection (0 network):**
   - Check added, downgraded, unpinned, git/tarball URL, or custom-registry packages, and verify no suspicious `preinstall`/`install`/`postinstall` hooks or `setup.py` / `build.rs` code execution slipped in.
2. **Optional OSV advisory scan (ask user before network access):**
   - Run preview first (sends nothing):
     ```bash
     CF_DIR="$SKILL_DIR/engines/cloudflare"
     node "$CF_DIR/deps/scan-deps.cjs" --repo "<repo_root>" --out "<external_out_dir>/deps" --advisories
     ```
   - Show the package count and public registry/OSV hosts to the user. Only after approval, re-run with `--yes` (and `BypassSandbox: true` if standard sandbox blocks outbound network) and trace whether any reported `Medium+` production advisory is actually reachable from untrusted input.
