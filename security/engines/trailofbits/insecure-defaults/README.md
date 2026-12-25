# Insecure Defaults Detection Corpus

Reference corpus adapted from Trail of Bits' insecure-defaults methodology for auditing fail-open and insecure default configurations. See [GUIDE.md](GUIDE.md) for the workflow inside this skill.

## Categories

| Category | Example | Reference |
| --- | --- | --- |
| Fallback secrets | `SECRET = env.get('KEY') or 'dev'` | [fallback-secrets.md](references/fallback-secrets.md) |
| Default credentials | seeded `admin` / `admin123` | [default-credentials.md](references/default-credentials.md) |
| Fail-open switches | `getenv('REQUIRE_AUTH', 'false')` | [fail-open-security.md](references/fail-open-security.md) |
| Weak crypto | `hashlib.md5(password)` | [weak-crypto.md](references/weak-crypto.md) |
| Permissive access | `ACL='public-read'`, `0o666`, CORS `*` | [permissive-access.md](references/permissive-access.md) |
| Debug leakage | `traceback.format_exc()` in a response | [debug-features.md](references/debug-features.md) |

## Verification Criteria

Candidates come in two shapes:
- **Configurable:** a lookup with an insecure fallback (`env.get('K', 'x')`). Only a bug if the app runs with it in production (failing closed when unset is safe).
- **Unconditional:** insecure as written with no configuration override (a missing env var does not refute it).

Before reporting any candidate, an independent verifier traces it to the actual runtime security decision:
1. Is the file reachable in production?
2. Does the insecure value actually execute (not overridden or fail-closed)?
3. Is the value actually insecure?
4. Does it reach a security decision? Cite the sink.
5. Does deployment always supply the variable? (Configurable only.)
