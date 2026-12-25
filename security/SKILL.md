---
name: security
description: >-
  Inline-first unified security suite (VibeSec + Trail of Bits + Cloudflare)
  with optional independent read-only verification. Supports build, quick, pr,
  targeted (defaults, ci, context, threat-model, path, deps), verify, and deep
  modes. Use for security reviews, secure coding, PR/diff checks, bug
  verification, or config/CI hardening in the current session. For multi-agent
  orchestration with cheaper worker models, use security-delegate instead. Do
  not load for pure styling, copy, or static docs edits.
---

# Unified Security Suite (Inline Mode)

One entry point, zero overlapping runs, progressive disclosure by touched surface.
Let `SKILL_DIR` = the directory containing this `SKILL.md` (for example `~/.gemini/config/skills/security` or `.agents/skills/security`).
Let `<scratch_dir>` = a writable directory strictly **outside** `<repo_root>` (for example `<artifact_dir>/scratch` or `~/security-audit-skill/<repo-name>/scratch`).
*(Note: inside `engines/cloudflare/*.md`, Cloudflare's own docs use `$SKILL_DIR` to mean `$SKILL_DIR/engines/cloudflare` — always define `CF_DIR="$SKILL_DIR/engines/cloudflare"` in shell commands so the two never collide.)*
*(**Using Claude Code, Codex, OpenCode, Copilot CLI, or OMP?** Read [HARNESSES.md](HARNESSES.md) — or [CLAUDE.md](CLAUDE.md) / [AGENTS.md](AGENTS.md) — first to map subagent tools, model tiers, and `run-agents.cjs` flags to your environment. Licenses: [NOTICE.md](NOTICE.md).)*

## Step 1: Pick Exactly ONE Mode

Choose the **cheapest mode that matches the request** (or follow the mode the user explicitly names):

| Mode | When to use | Cost / Agents | Playbook (read ONLY this one) |
|---|---|---|---|
| **`build`** | Writing or modifying code touching auth, DB, APIs, HTML/SVG/CORS, URLs, uploads, native/unsafe, or XML | Very low (inline, 0 subagents) | [modes/build.md](modes/build.md) |
| **`quick`** | Small edits / recent commit / uncommitted diff — check **only** what the change could affect | Low (triage script + 1–3 refs, 0–1 subagent) | [modes/quick.md](modes/quick.md) |
| **`pr`** | Medium/large PR, branch diff, high-risk change (auth/crypto/removed checks), regression check | Medium (1 pass + optional independent verifier) | [modes/pr.md](modes/pr.md) |
| **`targeted`** | Narrow focus: `defaults`, `ci` (AI GitHub Actions), `context`, `threat-model`, `path`, or `deps` | Low–Medium (scoped strictly to target) | [modes/targeted.md](modes/targeted.md) |
| **`verify`** | Confirm or refute a specific suspected bug / audit finding ("is this real or a false positive?") | Low (0 hunting, 1 verification path) | [modes/verify.md](modes/verify.md) |
| **`deep`** | Explicit request for full / comprehensive / release codebase audit or incremental re-audit since baseline | High (always run `advise.cjs` & ask user first) | [modes/deep.md](modes/deep.md) |

### Automatic Routing for Unspecified Change Checks

When the user asks to "check my changes / last commit / recent edits" without specifying a mode, **always run the zero-token triage script first**:

```bash
node "$SKILL_DIR/scripts/triage-diff.cjs" --repo "<repo_root>" --no-delegate
```

(Add `--commit <sha>`, `--base <ref> --head <ref>`, `--files <p1,p2>`, or `--blame-removed` when appropriate.)

Follow its `Recommended Mode`:
- `skip` → Tell the user only non-security files changed (list skipped files) and stop. **Do not load any references.**
- `quick` → Read [modes/quick.md](modes/quick.md) and **only** the files in `Minimal References to Read`.
- `pr` → Read [modes/pr.md](modes/pr.md) and **only** the listed references.
- `targeted:defaults` | `targeted:ci` | `targeted:deps` → Read [modes/targeted.md](modes/targeted.md) for the matching sub-mode.

## Non-Negotiable Rules (All Modes)

1. **Progressive disclosure only.** Never read all engine docs at once. Load one mode playbook + only the surface references that match touched code.
2. **Never overlap engines.** Each engine has one job:
   - `engines/vibesec/` → secure coding invariants & compact web bypass checklists (`build`, `quick`)
   - `engines/trailofbits/differential-review/` → history on removed checks, blast radius, test coverage (`pr`)
   - `engines/trailofbits/insecure-defaults/` → 6 fail-open/default config categories (`quick`, `targeted:defaults`, `deep`)
   - `engines/trailofbits/agentic-actions-auditor/` → GitHub Actions with AI agents (`targeted:ci`, `deep` only if AI actions exist)
   - `engines/trailofbits/fp-check/` → 6-gate TRUE/FALSE POSITIVE proof (`verify`, interactive adversarial checks)
   - `engines/trailofbits/audit-context-building/` → pre-hunt invariant/assumption map (`targeted:context`, optional in `deep`)
   - `engines/cloudflare/` → full/incremental unit review, diff-review packet+gate, threat model, dependency OSV check, memory-safety refs (`pr` gate, `targeted:deps`, `deep`)
3. **Safe Git & Antigravity (`agy`) native execution.**
   - Never run raw `git` without `safe-git.cjs` on an untrusted repository: use `triage-diff.cjs` (`--dump-diff`, `--blame-removed`), `build-packet.cjs`, `advise.cjs`, or `plan-units.cjs`.
   - For independent read-only verifiers (1–4 concurrent), use `invoke_subagent` with `TypeName: "research"`.
   - Note on `run-agents.cjs --harness agy`: it spawns nested `agy --sandbox` processes and binds a loopback HTTP probe, so it **cannot** run inside Antigravity's standard terminal sandbox (`BypassSandbox: false`); prefer native `research` subagents or `run_workflow`, or request `BypassSandbox: true` only after explicit user approval.
4. **Defensive & read-only by default.** Audits never modify target source, never run `git checkout`, never probe live production hosts, and never generate weaponized exploit scripts. Only modify code in `build` mode or when explicitly asked to fix.
5. **Strict finding bar.** Report only source-verified issues crossing a real trust boundary, ordered `Critical → High → Medium → Low`, each with `file:line`, vulnerability class, concrete attack/data-flow path, and smallest effective fix.
6. **Approval before heavy spend.** Never launch `deep` or >3 subagents without first showing scope, agent count, and estimate (`advise.cjs`) and getting user approval.
