---
name: insecure-defaults
description: >-
  Audit a file, directory, or whole repository for insecure default configuration:
  fallback secrets, default credentials, fail-open switches, weak crypto,
  permissive access (CORS/ACL), and debug leakage. Uses parallel sweeps plus an
  independent refuting verifier that traces each candidate to the security
  decision it reaches before reporting.
---

# Insecure Defaults Audit (Trail of Bits)

Audit code and configuration for fail-open and insecure default patterns using the bundled reference corpus in `references/`.

## Workflow

1. **Read the reference corpus** in `references/`:
   - `references/fallback-secrets.md` — hardcoded/fallback JWT, API, signing, or session secrets
   - `references/default-credentials.md` — default/hardcoded passwords, admin credentials, seed accounts
   - `references/fail-open-security.md` — auth/authz/validation checks that silently pass when config or env is missing
   - `references/weak-crypto.md` — insecure hashes, weak ciphers, disabled TLS verification, predictable RNG
   - `references/permissive-access.md` — wildcard CORS with credentials, open ACLs, unauthenticated internal services
   - `references/debug-features.md` — debug modes, stack traces, or dev bypasses left enabled in production
2. **Sweep candidates** across the target scope (parallelize by category via subagents for larger codebases).
3. **Adversarial verification:** For every candidate, trace the real execution path from config/input to the security decision and try to refute it (check env overrides, framework guards, unreachable paths).
4. **Report only confirmed findings** with `file:line`, category, concrete failure mode, and minimal fix, plus a brief list of refuted candidates.
