# Mode: `build` — Delegated Secure Coding Brief & Post-Edit Gate

Use when **implementing or modifying** code touching a security surface while keeping bulky checklists out of the Orchestrator's context.
**Engine:** `$SKILL_DIR/engines/vibesec/` (+ `fail-open-security.md` for env/config auth; `MEMORY-SAFETY-AND-BINARY.md` for unsafe/FFI).

## Procedure

### Phase 1: Pre-Implementation Security Brief (Fast-Path vs Tier 2 Worker)

1. Map touched surfaces from the user's request to `$SKILL_DIR/engines/vibesec/references/`:
   - Auth, sessions, JWT, OAuth, webhooks, passwords, RBAC, IDOR, rate limiting → `auth-and-access.md`
   - HTML/Markdown/SVG/PDF rendering, `postMessage`, CSP, CSRF, CORS, client secrets → `client-and-browser.md`
   - SQL/ORM queries, mass assignment, GraphQL, path traversal, OS commands, SSTI, races → `server-and-data.md`
   - Outbound HTTP/URLs (SSRF), redirects, file uploads, archives, XML/XXE → `urls-files.md`
   - Env-driven auth, feature switches, or fallback config → also `$SKILL_DIR/engines/trailofbits/insecure-defaults/references/fail-open-security.md`
   - Native/unsafe/FFI memory or process execution → also `$SKILL_DIR/engines/cloudflare/MEMORY-SAFETY-AND-BINARY.md`

2. **Choose Fast-Path or Delegated Brief:**
   - **Fast-Path (0 pre-brief subagents):** If the edit is small (`< 50` lines) and touches **only 1** familiar surface, skip spawning the Phase 1 worker to save latency — proceed directly to Phase 2 invariants + Phase 3 post-edit gate.
   - **Delegated Brief (2+ surfaces or unfamiliar existing auth/ORM codebase):** Spawn **1 read-only worker** (`invoke_subagent`, `TypeName: "research"`, `Role: "Secure Design Briefer"`, `Model: "flash"`, fallback `"inherit"`) with the user's goal, existing target file paths, and ONLY the matching reference paths above. Ask for a `<= 25`-line bulleted contract: (1) local auth/ORM invariants to preserve, (2) specific bypass traps to avoid, (3) negative test cases to add.

### Phase 2: Implementation (Orchestrator)

3. Implement the requested code enforcing the always-on invariants:
   - Authorize at the **data layer** (`WHERE id = $1 AND owner_id = $2`), never trust client `userId`/`role`; return `404` (not `403`) on unauthorized object lookups.
   - **Fail closed** on missing env secrets, invalid tokens, or auth errors; keep secrets strictly server-side.
   - Explicitly allowlist mutable fields; parameterize all SQL queries and OS commands (`shell=False`, arg arrays).
   - Validate untrusted input server-side; keep error responses opaque; set baseline security headers.
   - Add negative security tests when a test suite exists (`401`, `503`/closed, `404` cross-tenant, `400`/`422`).

### Phase 3: Mandatory Post-Edit Diff Gate (Tier 2 Worker)

4. Run zero-token triage + safe diff dump on the worktree:
   ```bash
   node "$SKILL_DIR/scripts/triage-diff.cjs" --repo "<repo_root>" --worktree --delegate --blame-removed \
     --dump-diff "<scratch_dir>/build.diff"
   ```
   - If `Recommended Mode: skip` → done.
   - Otherwise spawn **1 fresh read-only worker** (`invoke_subagent`, `TypeName: "research"`, `Role: "Post-Edit Security Reviewer"`, `Model: "flash"`, fallback `"inherit"`) using the Section 3 Worker Prompt Template in [ORCHESTRATION.md](../ORCHESTRATION.md) (`HunterResult` JSON) with `<scratch_dir>/build.diff` and `Minimal References to Read`.
   - Fix any confirmed issue before finishing and summarize the enforced invariants + negative tests added.
