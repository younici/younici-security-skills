# Third-Party Licenses and Attribution (`NOTICE`)

This repository distributes two standalone security skills (`security/` and `security-delegate/`) built by `younici` under the **Apache License 2.0**, bundling adapted reference corpora and engines from three upstream open-source security projects.

---

## 1. Component License Matrix

| Path (in `security/` and `security-delegate/`) | Upstream Project | License | Bundled License File | Source |
| --- | --- | --- | --- | --- |
| Root wrapper, playbooks, adapters & scripts (`SKILL.md`, `ORCHESTRATION.md`, `HARNESSES.md`, `CLAUDE.md`, `AGENTS.md`, `modes/*.md`, `scripts/triage-diff*.cjs`, `scripts/sync-shared.cjs`) | `younici-security-skills` (`younici`) | **Apache License 2.0** | [LICENSE](LICENSE) | https://github.com/younici/younici-security-skills |
| `engines/cloudflare/` | Cloudflare `security-audit-skill` | **MIT License** | [security/engines/cloudflare/LICENSE](security/engines/cloudflare/LICENSE) | https://github.com/cloudflare/security-audit-skill |
| `engines/vibesec/` | BehiSecc `VibeSec-Skill` | **Apache License 2.0** | [security/engines/vibesec/LICENSE](security/engines/vibesec/LICENSE) | https://github.com/BehiSecc/VibeSec-Skill |
| `engines/trailofbits/` | Trail of Bits `skills` (`differential-review`, `insecure-defaults`, `fp-check`, `audit-context-building`, `agentic-actions-auditor`) | **CC-BY-SA-4.0** | [security/engines/trailofbits/LICENSE](security/engines/trailofbits/LICENSE) | https://github.com/trailofbits/skills |

---

## 2. Summary of Modifications to Upstream Materials

- **`engines/trailofbits/` (CC-BY-SA-4.0 — modified derivatives remain under CC-BY-SA-4.0):** removed unused Claude-plugin-only files (`workflows/`, `tests/`, `.claude-plugin/`, `commands/`, `agents/openai.yaml`, SVG assets); replaced `{baseDir}/references/...` placeholders with standard relative Markdown links; enforced strict read-only and safe-git workflows (removed `git checkout <baseline_commit>`, raw `git` invocations, mandatory report-file writes, and executable PoC creation instructions).
- **`engines/cloudflare/` (MIT License):** added internal `$SKILL_DIR` / `$CF_DIR` path note in `GUIDE.md`; added non-git directory fallback in `attack-classes.test.cjs`; updated `delegate/run-agents.cjs` (`writeAgyAgent` write tools and `crypto.randomUUID()` for parallel prompt/temp filenames to prevent same-millisecond race collisions) and `DELEGATION.md` Antigravity sandbox notes.
- **`engines/vibesec/` (Apache License 2.0):** bundled `GUIDE.md` and `references/*.md` as the compact web secure-coding and bypass reference corpus routed by `scripts/triage-diff.cjs` and `modes/build.md`.
