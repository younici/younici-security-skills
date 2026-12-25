# Third-Party Licenses and Attribution (`NOTICE`)

This unified security skill packages deterministic triage/orchestration wrappers together with adapted reference corpora and engines from three open-source security projects. No hardcoded host paths are used.

---

## 1. Bundled Third-Party Components

| Directory | Upstream Project | License | Bundled License File | Source |
| --- | --- | --- | --- | --- |
| `engines/cloudflare/` | Cloudflare `security-audit-skill` | **MIT License** | [engines/cloudflare/LICENSE](engines/cloudflare/LICENSE) | https://github.com/cloudflare/security-audit-skill |
| `engines/trailofbits/` | Trail of Bits `skills` (`differential-review`, `insecure-defaults`, `fp-check`, `audit-context-building`, `agentic-actions-auditor`) | **CC-BY-SA-4.0** | [engines/trailofbits/LICENSE](engines/trailofbits/LICENSE) | https://github.com/trailofbits/skills |
| `engines/vibesec/` | BehiSecc `VibeSec-Skill` | **Apache License 2.0** | [engines/vibesec/LICENSE](engines/vibesec/LICENSE) | https://github.com/BehiSecc/VibeSec-Skill |
| Root playbooks & scripts | Unified wrapper layer (`younici`) | **Apache License 2.0** | [LICENSE](LICENSE) | https://github.com/younici/younici-security-skills |

---

## 2. Summary of Modifications to Upstream Materials

In accordance with **CC-BY-SA-4.0**, **Apache-2.0**, and **MIT** attribution and modification-notice requirements, the following changes were made to the bundled copies:

### `engines/trailofbits/` (CC-BY-SA-4.0 — modified derivatives remain under CC-BY-SA-4.0)
- Removed Claude-plugin-only harness files not used by this skill (`insecure-defaults/workflows/`, `insecure-defaults/tests/`, `.claude-plugin/`, `commands/`, `agents/openai.yaml`, SVG assets).
- Sanitized `{baseDir}/references/...` template strings into standard relative Markdown links (`references/...` or sibling filenames) across `fp-check/` and `agentic-actions-auditor/`.
- Updated `differential-review/methodology.md`, `differential-review/GUIDE.md`, `fp-check/GUIDE.md`, `fp-check/references/deep-verification.md`, `audit-context-building/GUIDE.md`, and `insecure-defaults/README.md` to enforce strict read-only inspection (removed destructive `git checkout <baseline_commit>`, unregistered plugin subagent references, mandatory report-file writes, and executable PoC generation).

### `engines/cloudflare/` (MIT License)
- Added `GUIDE.md` wrapper header noting internal `$SKILL_DIR` path semantics (`CF_DIR`).
- Updated `attack-classes.test.cjs` to fall back to directory listing when executed outside a `.git` repository.
- Updated `delegate/run-agents.cjs` (`writeAgyAgent` to include `write_file` / `edit_file` alongside legacy write tool names when `--write` is passed, and replaced `Date.now()` with `crypto.randomUUID()` for parallel temp/prompt filenames to prevent same-millisecond collisions), and updated `DELEGATION.md` with Antigravity (`agy`) sandbox notes.

### `engines/vibesec/` (Apache License 2.0)
- Bundled `GUIDE.md` and `references/*.md` as the compact web secure-coding and bypass reference corpus, routed by `scripts/triage-diff.cjs` and `modes/build.md`.

---

## 3. License Texts (Reference Links)

- **MIT License:** https://opensource.org/license/mit
- **Apache License 2.0:** https://www.apache.org/licenses/LICENSE-2.0
- **Creative Commons Attribution-ShareAlike 4.0 International (CC-BY-SA-4.0):** https://creativecommons.org/licenses/by-sa/4.0/legalcode

If you redistribute this skill publicly, keep this `NOTICE.md` intact and preserve the `CC-BY-SA-4.0` license for any redistributed or modified files under `engines/trailofbits/`.
