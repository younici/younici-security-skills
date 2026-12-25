# Mode: `build` — Secure Coding While Writing Code

Use when **implementing or modifying** web/backend/frontend code that touches a security surface.
**Engine:** `engines/vibesec/` (zero extra audit overhead).

## Procedure

1. **Identify touched surfaces** from the user's task and read **only** matching reference file(s) under `engines/vibesec/references/`:
   - Auth, sessions, JWT, OAuth, webhooks, passwords, RBAC, IDOR, rate limiting → `auth-and-access.md`
   - HTML/Markdown/SVG/PDF rendering, `postMessage`, CSP, CSRF, CORS, client secrets → `client-and-browser.md`
   - SQL/ORM queries, mass assignment, GraphQL, path traversal, OS commands, SSTI, races → `server-and-data.md`
   - Outbound HTTP/URLs (SSRF), redirects, file uploads, archives, XML/XXE → `urls-files.md`
   - Native/FFI/unsafe memory or process execution (Rust/C/C++/Go/Java) → `engines/cloudflare/MEMORY-SAFETY-AND-BINARY.md` + `server-and-data.md`
   - Also read `engines/trailofbits/insecure-defaults/references/fail-open-security.md` if adding env-driven auth, feature switches, or fallback config.

2. **Apply Always-On Invariants** (from `engines/vibesec/GUIDE.md`):
   - Authorize at the **data layer** (`WHERE id = $1 AND owner_id = $2`), not only middleware; never trust client `userId`/`role`.
   - Return `404` (not `403`) on unauthorized object lookups to prevent ID enumeration.
   - **Fail closed** on missing env secrets, invalid tokens, or auth errors — never use hardcoded fallback secrets.
   - Keep secrets strictly server-side (never in `VITE_*` / `NEXT_PUBLIC_*` / client bundles).
   - Explicitly allowlist mutable fields (Pydantic/Zod stripping unknown keys); never pass raw request bodies to ORM create/update.
   - Parameterize all SQL queries and OS commands (`shell=False`, argument arrays).
   - Validate untrusted input server-side; keep error responses opaque (log details server-side only).
   - Set baseline headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cache-Control: no-store` on sensitive routes).

3. **Self-check, zero-token worktree triage & negative tests:**
   - Run `node "$SKILL_DIR/scripts/triage-diff.cjs" --repo "<repo_root>" --worktree --blame-removed --no-delegate` and inspect your diff against the loaded reference file(s), ensuring no existing guard was weakened and no fail-open fallback was introduced.
   - When a test suite exists, add negative security tests for new/modified routes (unauthenticated → `401`, unset secret → `503`/closed, cross-user → `404`, invalid/SSRF/extra fields → `400`/`422`).
