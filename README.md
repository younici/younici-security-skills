# younici-security-skills

Unified, token-efficient security audit & secure-coding skills built primarily for **Google Antigravity (`agy`)**, with experimental cross-harness adapter docs (`CLAUDE.md`, `AGENTS.md`, `HARNESSES.md`) for **Claude Code**, **OpenAI Codex**, **OpenCode**, **GitHub Copilot CLI**, and **Oh My Pi**. *(All Node.js scripts and Cloudflare's `claude`/`opencode` CLI runners are tested; live multi-agent orchestration outside Antigravity is currently experimental.)*

Combines three complementary open-source security engines behind one deterministic zero-token triage script (`scripts/triage-diff.cjs`) with zero overlapping runs:
- **VibeSec** — secure coding invariants & compact web bypass checklists (`build`, `quick`)
- **Trail of Bits** — differential review, insecure defaults, 6-gate false-positive verification, pre-hunt context mapping, and agentic GitHub Actions auditing (`pr`, `targeted`, `verify`)
- **Cloudflare `security-audit-skill`** — safe git/file wrappers, unit-review & diff-review packet/gate pipelines, incremental baselines, OSV dependency checking, and adversarial second checks (`pr` gate, `targeted:deps`, `deep`)

---

## Included Skills

| Skill | Best For | Architecture |
| --- | --- | --- |
| [`security/`](security/SKILL.md) | Inline security reviews, secure coding while building, quick diff/PR checks, and bug verification in the current session | Inline-first with zero-token triage (`triage-diff.cjs`) and optional independent read-only verifier |
| [`security-delegate/`](security-delegate/SKILL.md) | Large PRs, deep codebase audits, lower token spend via cheaper workers, keeping the main Orchestrator context clean | Strict Orchestrator / Worker separation: zero-token scripts → `flash_lite`/`flash` read-only workers → independent `pro`/`inherit` verifiers |

Both skills are **100% standalone** (no cross-directory runtime dependency) and kept in byte-for-byte sync for shared assets via `security/scripts/sync-shared.cjs`.

---

## Six Modes (Both Skills)

| Mode | Purpose |
| --- | --- |
| **`build`** | Secure coding while writing auth, DB, API, browser, URL/upload, XML, or native/unsafe code + post-edit triage gate |
| **`quick`** | Surface-scoped check on small diffs / commits — loads only references for actually touched surfaces (`skip` on docs/CSS/tests) |
| **`pr`** | Differential review: removed-check git history (`--blame-removed`), blast radius, test gaps, surface hunting + adversarial verification (plus optional Cloudflare baseline/SARIF gate) |
| **`targeted`** | Single-domain checks: `defaults`, `ci` (AI GitHub Actions), `context`, `threat-model`, `path`, `deps` |
| **`verify`** | 6-gate TRUE POSITIVE / FALSE POSITIVE / NEEDS VALIDATION refutation of suspected bugs or scanner reports |
| **`deep`** | Full or incremental (`--baseline --stale-only`) multi-agent codebase audit with mandatory `advise.cjs` cost/scope approval first |

---

## Key Security & Reliability Features

- **Zero-token deterministic triage (`scripts/triage-diff.cjs`):** skips non-security assets while never skipping agent-steering files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.mcp.json`), catches unauthenticated API routes/Server Actions/ORMs (Prisma, Drizzle, SQLAlchemy 1.x/2.0, Django, FastAPI `Depends(current_user)`), Go/Rust/Java sinks, and `package.json` lifecycle scripts.
- **Hostile-repository hardened:** wraps all git operations via `safe-git.cjs` (`GIT_CONFIG_COUNT` driver overrides, `diff.noprefix=false`, `diff.mnemonicPrefix=false`, `--` option termination), reads files via `target-files.cjs` (`O_NOFOLLOW`), and writes `--dump-diff` atomically outside `--repo` with canonical symlink & hardlink protection.
- **Cross-harness ready:** tested natively on Antigravity (`agy`), with experimental drop-in adapter guides in `HARNESSES.md`, `CLAUDE.md` (Claude Code), and `AGENTS.md` (Codex, OpenCode, Copilot CLI, OMP). Zero hardcoded host paths.

---

## Installation

Requires **Node.js 18+** (zero external npm dependencies).

### Google Antigravity (`agy`) *(Primary / Tested)*
```bash
git clone https://github.com/younici/younici-security-skills.git
mkdir -p ~/.gemini/config/skills
cp -r younici-security-skills/security younici-security-skills/security-delegate ~/.gemini/config/skills/
```

### Claude Code *(Experimental Adapter)*
```bash
git clone https://github.com/younici/younici-security-skills.git
mkdir -p ~/.claude/skills
cp -r younici-security-skills/security younici-security-skills/security-delegate ~/.claude/skills/
```
*(See `CLAUDE.md` and `HARNESSES.md` inside each skill for automatic `Agent`/`Task`, `haiku`/`sonnet`/`opus`, and `run-agents.cjs --harness claude` mappings.)*

### Codex / OpenCode / Project-Local (`.agents/skills/`) *(Experimental Adapters)*
```bash
# Codex global
mkdir -p ~/.codex/skills
cp -r younici-security-skills/security younici-security-skills/security-delegate ~/.codex/skills/

# OpenCode global
mkdir -p ~/.config/opencode/skills
cp -r younici-security-skills/security younici-security-skills/security-delegate ~/.config/opencode/skills/

# Or project-local
mkdir -p .agents/skills
cp -r younici-security-skills/security younici-security-skills/security-delegate .agents/skills/
```

---

## Running Tests & Parity Checks

```bash
# Verify byte-for-byte parity of all 143 shared files between security/ and security-delegate/
node security/scripts/sync-shared.cjs --check

# Run triage-diff unit tests (both skills)
node --test security/scripts/triage-diff.test.cjs security-delegate/scripts/triage-diff.test.cjs

# Run full Cloudflare engine test suite
node --test security/engines/cloudflare/*.test.cjs security/engines/cloudflare/*/*.test.cjs
```

If you edit shared files inside `security/`, propagate changes to `security-delegate/` with:
```bash
node security/scripts/sync-shared.cjs --apply
```

---

## License

The unified wrapper, playbooks, cross-harness adapters, and scripts (`SKILL.md`, `ORCHESTRATION.md`, `HARNESSES.md`, `CLAUDE.md`, `AGENTS.md`, `modes/*.md`, `scripts/*.cjs`) are licensed under the **Apache License 2.0** (`Copyright 2026 younici`) — see [LICENSE](LICENSE).

Bundled third-party engines retain their original upstream licenses (see [NOTICE.md](NOTICE.md)):
- `engines/cloudflare/` — **MIT License** (Cloudflare, Inc.)
- `engines/vibesec/` — **Apache License 2.0** (BehiSecc)
- `engines/trailofbits/` — **CC-BY-SA-4.0** (Trail of Bits, Inc.; modified derivatives remain under CC-BY-SA-4.0)
