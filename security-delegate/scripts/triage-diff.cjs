#!/usr/bin/env node
"use strict";

/**
 * Zero-token security triage & safe git-artifact extractor for git diffs, commits, PRs, or explicit file lists.
 * Reads repository metadata and diffs strictly read-only via safe-git.cjs and target-files.cjs; never executes target code.
 * Works identically in both `security` and `security-delegate` (auto-enables delegation_plan when run from
 * `security-delegate` or with `--delegate`).
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const SKILL_DIR = path.resolve(__dirname, "..");
const CF_DIR = path.join(SKILL_DIR, "engines", "cloudflare");
const { GitRefused, gitTarget, rethrowRefused } = require(path.join(CF_DIR, "safe-git.cjs"));
const targetFiles = require(path.join(CF_DIR, "target-files.cjs"));

const DEFAULT_DELEGATE = path.basename(SKILL_DIR) === "security-delegate";
const MAX_READ_BYTES = 512 * 1024;

const SKIP_EXTENSIONS = new Set([
  ".md", ".mdx", ".txt", ".rst", ".adoc",
  ".css", ".scss", ".sass", ".less", ".styl",
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".avif",
  ".woff", ".woff2", ".ttf", ".eot", ".otf",
  ".mp3", ".mp4", ".wav", ".webm", ".pdf", ".map",
]);

// Files that steer AI coding agents, hooks, permissions, or IDE execution must NEVER be skipped even if .md/.txt.
const AGENT_STEERING_RE = /(?:^|\/)(?:AGENTS\.md|CLAUDE\.md|GEMINI\.md|SKILL\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md|hooks\.json|mcp_config\.json|\.mcp\.json|settings\.json)$|(?:^|\/)(?:\.agents?|_agents?|\.claude|\.cursor|\.github\/instructions|\.github\/agents)\//i;

const LOCKFILE_RE = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.ya?ml|bun\.lockb?|poetry\.lock|pipfile\.lock|uv\.lock|cargo\.lock|go\.sum|gemfile\.lock|composer\.lock)$/i;
const DEP_MANIFEST_RE = /(?:^|\/)(?:package\.json|requirements(?:[-_.][a-z0-9_.-]+)?\.txt|requirements\/[^/]+\.txt|constraints(?:[-_.][a-z0-9_.-]+)?\.txt|pyproject\.toml|setup\.py|setup\.cfg|pipfile|cargo\.toml|build\.rs|go\.mod|gemfile|composer\.json|pom\.xml|build\.gradle(?:\.kts)?)$/i;
const EXEC_MANIFEST_RE = /(?:^|\/)(?:setup\.py|build\.rs|build\.gradle(?:\.kts)?)$/i;
const PKG_LIFECYCLE_SCRIPT_RE = /"(?:preinstall|install|postinstall|prepare|prepublish|prepack)"\s*:/i;

const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|spec|specs|fixtures?|mocks?)\/|(?:^|\/)test_[^/]+\.py$|\.(?:test|spec)\.[cm]?[jt]sx?$/i;
const WORKFLOW_PATH_RE = /^\.github\/workflows\/.+\.ya?ml$/i;
const ACTION_PATH_RE = /(?:^|\/)action\.ya?ml$/i;
const OTHER_CI_PATH_RE = /^(?:\.gitlab-ci\.ya?ml|Jenkinsfile|\.circleci\/config\.ya?ml|azure-pipelines\.ya?ml|bitbucket-pipelines\.ya?ml)$/i;
const CONFIG_PATH_RE = /(?:^|\/)(?:dockerfile(?:\.[^/]+)?|containerfile(?:\.[^/]+)?|docker-compose[^/]*\.ya?ml|compose[^/]*\.ya?ml|\.env(?:\.[^/]+)?|nginx[^/]*\.conf|caddyfile|traefik[^/]*\.ya?ml|vercel\.json|netlify\.toml|next\.config\.[^/]+|vite\.config\.[^/]+|wrangler\.[^/]+|[^/]+\.tf|[^/]+\.tfvars)$/i;
const FRONTEND_EXT_RE = /\.(?:jsx|tsx|vue|svelte|html|htm|svg)$/i;

const AI_ACTION_RE = /(?:anthropics\/claude-code-action|google-github-actions\/run-gemini-cli|google-gemini\/gemini-cli-action|openai\/codex-action|actions\/ai-inference)/i;

function pathTokens(relPath) {
  const noExt = relPath.replace(/\.[A-Za-z0-9]+$/, "");
  return new Set(
    noExt
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter(Boolean)
      .flatMap((t) => (t.length > 3 && t.endsWith("s") ? [t, t.slice(0, -1)] : [t]))
  );
}
const words = (list) => new Set(list.split(/\s+/).filter(Boolean));

const SURFACE_RULES = [
  {
    id: "auth",
    risk: "HIGH",
    // Includes route/controller/handler/api/action tokens so newly added unauthenticated endpoints trigger auth/IDOR review.
    pathWords: words("auth authn authz authentication authorization login logout signin signup session token jwt oauth oauth2 sso rbac acl permission perm admin webhook password passwd secret credential middleware route router controller handler endpoint api action resolver rpc view viewset"),
    codeRe: /(?:\b(?:password|passwd|secret|jwt|oauth|bearer|cookie|set_cookie|session|compare_digest|hmac|is_admin|isAdmin|require_admin|requireAdmin|require_auth|requireAuth|checkAuth|authorize|permission|permission_required|has_?role|hasRole|require_?role|requireRole|user_?role|roles?\.includes|webhook|signature|rate_?limit|login|login_required|logout|reset_password|magic_link|otp|mfa|publicProcedure|protectedProcedure|current_user|get_current_user|HTTPBearer|OAuth2PasswordBearer|owner_id|ownerId|tenant_id|tenantId|csrf_exempt|IsAuthenticated|AllowAny|PreAuthorize|Secured)\b|request\.user\b|(?:\.user_id\b|\buser_id\s*[=!]=|\buserId\s*[=!]=)|\b(?:Depends|Security)\s*\(|['"]use server['"]|@(?:app|router|bp|blueprint)\.(?:route|get|post|put|patch|delete)\b|@(?:Get|Post|Put|Patch|Delete)Mapping\b|\b(?:router|app)\.(?:get|post|put|patch|delete|use)\s*\(|\bhttp\.HandleFunc\s*\()/i,
    refs: [
      "engines/vibesec/references/auth-and-access.md",
      "engines/trailofbits/insecure-defaults/references/fail-open-security.md",
      "engines/trailofbits/insecure-defaults/references/default-credentials.md",
      "engines/trailofbits/insecure-defaults/references/fallback-secrets.md",
    ],
  },
  {
    id: "server-data",
    risk: "HIGH",
    pathWords: words("db database orm sql model query repository repo storage exec shell template upload migration dao schema prisma drizzle"),
    skipCodeInFrontend: true,
    codeRe: /(?:\b(?:select[ \t]+(?:\*|distinct\b|[\w., \t()"`']+[ \t]+from\b)|insert[ \t]+into|update[ \t]+\w+[ \t]+set|delete[ \t]+from|raw_?sql|queryRaw|queryRawUnsafe|executeRawUnsafe|subprocess|os\.system|os\.popen|execFile|execSync|spawnSync|child_process|pickle|yaml\.load|realpath|commonpath|jinja|render_template|render_template_string|FOR UPDATE|prisma\.\w+|drizzle|supabase\.from|db\.query(?:Row)?|session\.(?:query|execute|scalars?)|get_object_or_404|filepath\.Join)\b|Command::new\s*\(|\.(?:findUnique|findFirst|findMany|findById|findOneAndUpdate|findOneAndDelete|createMany|updateMany|deleteMany|upsert|filter_by)\s*\(|\.objects\.(?:get|filter|raw|create|update|delete|exclude|bulk_create|bulk_update)\s*\(|\.filter\(\s*\w+\.\w+\s*(?:==|!=|<|>|\.(?:in_|like|ilike|contains)\b)|\b(?:select|delete|update)\(\s*\w+(?:\s*,\s*\w+)*\s*\)\s*\.(?:where|join|filter|options|order_by)\b|\bexecute\(|(?<!\.)\b(?:eval|exec)\(|\b(?:db|tx|conn|cursor|stmt|pool|client|child_process)\.exec(?:Context)?\(|\bnew Function\b|\bshell\s*=\s*True|\bsequelize\.literal|\bknex\.raw|\bos\.path\.join\b|\bpath\.join\()/i,
    refs: [
      "engines/vibesec/references/server-and-data.md",
    ],
  },
  {
    id: "urls-files",
    risk: "HIGH",
    pathWords: words("fetch proxy parser scrape crawl upload archive zip xml pdf redirect webhook download multipart s3"),
    codeRe: /(?:\b(?:requests\.(?:get|post|put|delete|request)|aiohttp|httpx|urllib|axios|undici|http\.(?:Get|Post|NewRequest|Redirect)|HttpClient|HttpURLConnection|RedirectResponse|send_file|FileResponse|zipfile|tarfile|ZipInputStream|xml\.etree|lxml|defusedxml|libxmljs|DocumentBuilderFactory|BeautifulSoup|multipart|UploadFile)\b|reqwest::|\bfetch\(|\bredirect\()/i,
    refs: [
      "engines/vibesec/references/urls-files.md",
    ],
  },
  {
    id: "crypto-tls",
    risk: "HIGH",
    pathWords: words("crypto cipher tls ssl cert certificate hash sign signature encrypt encryption decrypt kms"),
    skipCodeInFrontend: true,
    codeRe: /\b(?:md5|sha1|ssl\s*[:=]\s*False|verify\s*[:=]\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify|AES\.MODE_ECB|AES\/ECB|random\.(?:choice|randint|random)|Math\.random|RC4|PBKDF2|bcrypt|argon2|scrypt|cryptography|openssl)\b/i,
    refs: [
      "engines/trailofbits/insecure-defaults/references/weak-crypto.md",
    ],
  },
  {
    id: "systems-runtime",
    risk: "HIGH",
    pathWords: words("ffi unsafe jni native wasm bpf syscall ioctl"),
    skipCodeInFrontend: true,
    codeRe: /(?:\b(?:transmute|from_raw_parts(?:_mut)?|get_unchecked(?:_mut)?|memcpy|memmove|strcpy|strncpy|sprintf|vsprintf|gets|realloc|alloca|dlopen|ObjectInputStream|readObject|XMLDecoder|ProcessBuilder|delegatecall|selfdestruct)\b|\bunsafe\s*\{|\bunsafe\s+fn\b|\bextern\s+"C"|\bunsafe\.Pointer\b|\bexec\.Command(?:Context)?\b|\bRuntime\.getRuntime\(\)\.exec\b)/,
    refs: [
      "engines/cloudflare/MEMORY-SAFETY-AND-BINARY.md",
      "engines/vibesec/references/server-and-data.md",
    ],
  },
  {
    id: "client",
    risk: "MEDIUM",
    pathWords: words("cors csp helmet sanitize sanitizer markdown iframe postmessage dompurify"),
    codeRe: /(?:\b(?:dangerouslySetInnerHTML|innerHTML|outerHTML|v-html|postMessage|CORSMiddleware|allow_origins|allow_credentials|localStorage|sessionStorage)\b|document\.write|@html|Content-Security-Policy|Access-Control-Allow|window\.open|javascript:|\b(?:VITE|NEXT_PUBLIC|REACT_APP|NUXT_PUBLIC)_)/i,
    refs: [
      "engines/vibesec/references/client-and-browser.md",
      "engines/trailofbits/insecure-defaults/references/permissive-access.md",
    ],
  },
  {
    id: "config-deploy",
    risk: "MEDIUM",
    pathRe: CONFIG_PATH_RE,
    codeRe: /(?:\bDEBUG\s*[:=]\s*(?:true|1)\b|\ballow_origins\b|\b0\.0\.0\.0\b|\bports:|\bUSER\s+root\b|\bprivileged:\s*true\b|\bnetwork_mode:\s*host\b|\bhostNetwork:\s*true\b|\brequirepass\b|\bgetenv\([^)]+\)\s+or\s+["']|\bprocess\.env\.[A-Z0-9_]+\s*(?:\|\||\?\?)\s*["'])/i,
    refs: [
      "engines/trailofbits/insecure-defaults/references/fallback-secrets.md",
      "engines/trailofbits/insecure-defaults/references/default-credentials.md",
      "engines/trailofbits/insecure-defaults/references/permissive-access.md",
      "engines/trailofbits/insecure-defaults/references/debug-features.md",
    ],
  },
];

const REMOVED_SECURITY_RE = /\b(?:auth(?:n|z|enticat\w*|oriz\w*)?|verify\w*|validate\w*|compare_digest|timingSafeEqual|hmac|sanitiz\w*|escape\w*|csrf\w*|permission\w*|is_admin|isAdmin|require_admin|requireAdmin|require_auth|requireAuth|require_role|requireRole|check_?auth|checkAuth|has_?role|hasRole|has_?permission|hasPermission|is_valid_\w*|allow_origins|allow_credentials|ssl|tls|rate_?limit\w*|check_rate\w*|onlyOwner|nonReentrant|current_user|get_current_user|login_required|permission_required|IsAuthenticated|PreAuthorize|Secured|owner_id|ownerId|tenant_id|tenantId|StatusUnauthorized|StatusForbidden)\b|\brequest\.user\b|(?:\.user_id\b|\buser_id\s*[=!]=|\buserId\s*[=!]=)|\b(?:Depends|Security)\(|\bstatus_code\s*=\s*40[13]\b|\.status\(\s*40[13]\s*\)/i;

const BLAME_NOISE_WORDS = new Set([
  "const", "let", "var", "return", "async", "await", "export", "import", "from",
  "function", "class", "public", "private", "protected", "static", "final", "void",
  "def", "self", "this", "true", "false", "null", "none", "user", "item", "data",
  "req", "res", "request", "response", "context", "params", "args", "kwargs",
]);

const GENERIC_BLAME_WRAPPERS = new Set(["depends", "security"]);

function extractBlameToken(line) {
  const globalRe = new RegExp(REMOVED_SECURITY_RE.source, "gi");
  let fallbackSec = null;
  for (const m of line.matchAll(globalRe)) {
    const clean = m[0].replace(/\($/, "").trim();
    if (clean.length < 3) continue;
    if (!GENERIC_BLAME_WRAPPERS.has(clean.toLowerCase()) && !/^status_code/i.test(clean)) {
      return clean;
    }
    if (!fallbackSec) fallbackSec = clean;
  }
  if (fallbackSec) return fallbackSec;
  for (const m of line.matchAll(/[A-Za-z_][A-Za-z0-9_]{3,40}/g)) {
    if (!BLAME_NOISE_WORDS.has(m[0].toLowerCase())) return m[0];
  }
  return null;
}

function printHelp() {
  console.log(`Usage: node triage-diff.cjs [options]

Zero-token security triage & safe git-artifact extractor for git changes or explicit file paths.

Options:
  --repo <dir>             Repository root (default: cwd)
  --worktree               Inspect uncommitted changes + untracked files only (no HEAD~1 fallback; pairs with --base)
  --commit <sha>           Inspect a single commit (<sha>~1..<sha>, or root commit)
  --base <ref>             Base git ref (e.g. origin/main, HEAD~3)
  --head <ref>             Head git ref (default: HEAD when --base is set; pass WORKTREE for base..worktree)
  --files <p1,p2,...>      Inspect specific repo-relative files/dirs without git diff
  --dump-diff <file>       Write plain safe diff (including untracked reviewable files) to <file> outside repo
  --blame-removed          Run bounded safe-git log -S history check on removed security-relevant lines
  --delegate               Include multi-agent Delegation Plan (auto-enabled inside security-delegate)
  --no-delegate            Omit Delegation Plan even inside security-delegate
  --worker-model <model>   Override worker model in Delegation Plan (default: flash / flash_lite)
  --verifier-model <model> Override escalated verifier model in Delegation Plan (default: pro / inherit)
  --json                   Output machine-readable JSON
  --help                   Show this help
`);
}

function parseArgs(argv) {
  const opts = {
    repo: process.cwd(),
    worktree: false,
    commit: null,
    base: null,
    head: null,
    files: null,
    dumpDiff: null,
    blameRemoved: false,
    delegate: DEFAULT_DELEGATE,
    workerModel: null,
    verifierModel: null,
    json: false,
    help: false,
  };
  const takeValue = (flag, idx) => {
    const val = argv[idx + 1];
    if (!val || val.startsWith("-")) {
      throw new Error(`Invalid or missing value for ${flag}: ${val || "(missing)"}`);
    }
    return val;
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--help" || a === "-h") opts.help = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--worktree") opts.worktree = true;
    else if (a === "--blame-removed") opts.blameRemoved = true;
    else if (a === "--delegate") opts.delegate = true;
    else if (a === "--no-delegate") opts.delegate = false;
    else if (a === "--repo") { opts.repo = path.resolve(takeValue(a, i)); i += 1; }
    else if (a === "--commit") { opts.commit = takeValue(a, i); i += 1; }
    else if (a === "--base") { opts.base = takeValue(a, i); i += 1; }
    else if (a === "--head") { opts.head = takeValue(a, i); i += 1; }
    else if (a === "--dump-diff") { opts.dumpDiff = path.resolve(takeValue(a, i)); i += 1; }
    else if (a === "--worker-model") { opts.workerModel = takeValue(a, i); i += 1; }
    else if (a === "--verifier-model") { opts.verifierModel = takeValue(a, i); i += 1; }
    else if (a === "--files") { opts.files = takeValue(a, i).split(",").map((s) => s.trim()).filter(Boolean); i += 1; }
    else {
      throw new Error(`Unknown or incomplete option: ${a}`);
    }
  }
  if (opts.head && !opts.base) {
    throw new Error("--head requires --base");
  }
  return opts;
}

function runGit(repo, args, allowFailure = false) {
  try {
    return gitTarget(repo, args, {
      encoding: "utf8",
      maxBuffer: 25 * 1024 * 1024,
      config: [["diff.noprefix", "false"], ["diff.mnemonicPrefix", "false"]],
    });
  } catch (err) {
    rethrowRefused(err);
    if (allowFailure) return null;
    throw err;
  }
}

function realpathSafe(p) {
  try {
    return fs.realpathSync.native ? fs.realpathSync.native(p) : fs.realpathSync(p);
  } catch (_) {
    return null;
  }
}

/**
 * Resolves a path canonically even when tail directories/files do not exist yet OR when a symlink is dangling.
 * Prevents symlink escapes (e.g. /tmp/ext-link -> /repo or /tmp/dangling.diff -> /repo/new.diff).
 */
function resolveCanonicalPath(p, depth = 0) {
  if (depth > 40) throw new Error(`Too many symbolic link levels while resolving: ${p}`);
  let cur = path.resolve(p);
  const tail = [];
  while (true) {
    let st = null;
    try {
      st = fs.lstatSync(cur);
    } catch (_) {
      st = null;
    }
    if (st) {
      if (st.isSymbolicLink()) {
        const target = fs.readlinkSync(cur);
        // Canonicalize the parent directory BEFORE resolving a relative symlink target!
        const parentDir = path.dirname(cur);
        const parentReal = parentDir === cur ? cur : (realpathSafe(parentDir) || resolveCanonicalPath(parentDir, depth + 1));
        const next = path.resolve(parentReal, target);
        return resolveCanonicalPath(tail.length ? path.join(next, ...tail.reverse()) : next, depth + 1);
      }
      const real = realpathSafe(cur) || cur;
      return tail.length ? path.join(real, ...tail.reverse()) : real;
    }
    const parent = path.dirname(cur);
    if (parent === cur) return tail.length ? path.join(cur, ...tail.reverse()) : cur;
    tail.push(path.basename(cur));
    cur = parent;
  }
}

const normCase = (p) => (process.platform === "darwin" || process.platform === "win32" ? p.toLowerCase() : p);

function isInsideRepo(repo, candidate) {
  const realRepo = normCase(resolveCanonicalPath(repo));
  const realCand = normCase(resolveCanonicalPath(candidate));
  const rel = path.relative(realRepo, realCand);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function writeSafeDiffFile(repo, dumpPath, content) {
  if (isInsideRepo(repo, dumpPath)) {
    throw new Error(`--dump-diff path must be outside --repo (${repo}): got ${dumpPath}`);
  }
  try {
    if (fs.lstatSync(dumpPath).isSymbolicLink()) {
      throw new Error(`--dump-diff path must not be a symbolic link: ${dumpPath}`);
    }
  } catch (err) {
    if (err && err.code !== "ENOENT") throw err;
  }
  fs.mkdirSync(path.dirname(dumpPath), { recursive: true });
  const realParent = realpathSafe(path.dirname(dumpPath)) || resolveCanonicalPath(path.dirname(dumpPath));
  const safeTarget = path.join(realParent, path.basename(dumpPath));
  if (isInsideRepo(repo, safeTarget)) {
    throw new Error(`--dump-diff path resolved inside --repo (${repo}): got ${dumpPath}`);
  }
  // Write to a fresh exclusive temp file in realParent and atomically rename into place:
  // prevents both symlink leaf traversal (O_NOFOLLOW) and overwriting a repo file via a pre-existing hardlink!
  const tmpTarget = path.join(realParent, `.triage-diff-${process.pid}-${crypto.randomUUID()}.tmp`);
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(tmpTarget, flags, 0o600);
  try {
    fs.writeFileSync(fd, content || "", "utf8");
  } catch (err) {
    try { fs.closeSync(fd); } catch (_) {}
    try { fs.rmSync(tmpTarget, { force: true }); } catch (_) {}
    throw err;
  }
  fs.closeSync(fd);
  try {
    fs.renameSync(tmpTarget, safeTarget);
  } catch (err) {
    try { fs.rmSync(tmpTarget, { force: true }); } catch (_) {}
    throw err;
  }
}

function safeReadRepoFile(repo, relPath) {
  const norm = relPath.split(path.sep).join("/");
  if (!norm || norm.startsWith("..") || path.isAbsolute(norm)) return "";
  try {
    const res = targetFiles.readTarget(repo, norm, { maxBytes: MAX_READ_BYTES, acceptLinks: false });
    return typeof res.text === "string" ? res.text : "";
  } catch (_) {
    return "";
  }
}

function unquoteGitPath(raw) {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('"') || !trimmed.endsWith('"')) return trimmed;
  const inner = trimmed.slice(1, -1);
  const bytes = [];
  for (let i = 0; i < inner.length; i += 1) {
    if (inner[i] !== "\\") {
      bytes.push(...Buffer.from(inner[i], "utf8"));
      continue;
    }
    i += 1;
    if (i >= inner.length) break;
    const c = inner[i];
    if (c >= "0" && c <= "7") {
      let oct = c;
      while (oct.length < 3 && i + 1 < inner.length && inner[i + 1] >= "0" && inner[i + 1] <= "7") oct += inner[++i];
      bytes.push(parseInt(oct, 8));
    } else if (c === "n") bytes.push(10);
    else if (c === "t") bytes.push(9);
    else if (c === "r") bytes.push(13);
    else if (c === "\\" || c === '"') bytes.push(c.charCodeAt(0));
    else bytes.push(...Buffer.from(c, "utf8"));
  }
  return Buffer.from(bytes).toString("utf8");
}

function stripDiffPrefix(p, prefix) {
  const u = unquoteGitPath(p);
  if (u === "/dev/null") return null;
  return u.startsWith(prefix) ? u.slice(prefix.length) : u;
}

function extractDiffHeaderPath(line) {
  const rest = line.slice("diff --git ".length);
  if (rest.startsWith('"')) {
    let i = 1;
    while (i < rest.length) {
      if (rest[i] === "\\") { i += 2; continue; }
      if (rest[i] === '"') break;
      i += 1;
    }
    const first = rest.slice(0, i + 1);
    const second = rest.slice(i + 2).trim();
    return stripDiffPrefix(second, "b/") || stripDiffPrefix(first, "a/");
  }
  if (rest.startsWith("a/")) {
    const body = rest.slice(2);
    if (body.length >= 3) {
      const mid = (body.length - 3) / 2;
      if (Number.isInteger(mid) && mid > 0 && body.slice(mid, mid + 3) === " b/" && body.slice(0, mid) === body.slice(mid + 3)) {
        return body.slice(0, mid);
      }
    }
    const quotedIdx = rest.indexOf(' "b/');
    if (quotedIdx !== -1 && rest.endsWith('"')) {
      return stripDiffPrefix(rest.slice(quotedIdx + 1), "b/");
    }
    const idx = rest.lastIndexOf(" b/");
    if (idx !== -1) return rest.slice(idx + 3);
  }
  return null;
}

function parseUnifiedDiff(diffText) {
  const files = new Map();
  let current = null;
  let tentativeKey = null;
  let inHunk = false;

  const ensureEntry = (rel) => {
    if (!rel) return null;
    if (!files.has(rel)) {
      files.set(rel, { path: rel, added: [], removed: [], modeChanged: null, deleted: false });
    }
    return files.get(rel);
  };

  const rebindCurrent = (newRel) => {
    if (!newRel) return;
    if (current && tentativeKey && tentativeKey !== newRel && current.added.length === 0 && current.removed.length === 0) {
      files.delete(tentativeKey);
      current.path = newRel;
      files.set(newRel, current);
      tentativeKey = newRel;
      return;
    }
    current = ensureEntry(newRel);
    tentativeKey = newRel;
  };

  for (const line of diffText.split("\n")) {
    if (line.startsWith("diff --git ")) {
      inHunk = false;
      const hdr = extractDiffHeaderPath(line);
      tentativeKey = hdr && !files.has(hdr) ? hdr : null;
      current = ensureEntry(hdr);
      continue;
    }
    if (!current && !line.startsWith("+++ ") && !line.startsWith("--- ") && !line.startsWith("rename to ")) continue;
    if (!inHunk) {
      if (line.startsWith("rename to ")) {
        rebindCurrent(unquoteGitPath(line.slice("rename to ".length)));
        continue;
      }
      if (line.startsWith("new mode ") || line.startsWith("new file mode ")) {
        if (current) current.modeChanged = line.trim();
        continue;
      }
      if (line.startsWith("deleted file mode ")) {
        if (current) current.deleted = true;
        continue;
      }
      if (line.startsWith("--- ")) {
        const oldP = stripDiffPrefix(line.slice(4), "a/");
        if (!current && oldP) {
          tentativeKey = oldP;
          current = ensureEntry(oldP);
        }
        continue;
      }
      if (line.startsWith("+++ ")) {
        const newP = stripDiffPrefix(line.slice(4), "b/");
        if (newP && (!current || current.path !== newP)) rebindCurrent(newP);
        else if (!newP && current) current.deleted = true;
        continue;
      }
      if (line.startsWith("@@ ")) {
        inHunk = true;
        tentativeKey = null;
      }
      continue;
    }
    if (line.startsWith("@@ ")) continue;
    if (line.startsWith("+")) current.added.push(line.slice(1));
    else if (line.startsWith("-")) current.removed.push(line.slice(1));
  }
  return files;
}

function pathMatches(rule, relPath) {
  if (rule.pathRe) return rule.pathRe.test(relPath);
  if (!rule.pathWords) return false;
  for (const t of pathTokens(relPath)) if (rule.pathWords.has(t)) return true;
  return false;
}

function hasSymlinkComponentInsideRepo(realRepo, fullTarget) {
  const rel = path.relative(realRepo, fullTarget);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) return false;
  let cur = realRepo;
  for (const seg of rel.split(path.sep).filter(Boolean)) {
    cur = path.join(cur, seg);
    try {
      if (fs.lstatSync(cur).isSymbolicLink()) return true;
    } catch (_) {
      return true;
    }
  }
  return false;
}

function walkFiles(repo, relTarget, outSet) {
  const realRepo = resolveCanonicalPath(repo);
  const full = path.resolve(realRepo, relTarget);
  if (!isInsideRepo(realRepo, full)) return;
  let st;
  try { st = fs.lstatSync(full); } catch (_) { return; }
  if (st.isSymbolicLink() || hasSymlinkComponentInsideRepo(realRepo, full)) return;
  const realFull = resolveCanonicalPath(full);
  const rel = path.relative(realRepo, realFull).split(path.sep).join("/");
  if (rel.startsWith("..") || path.isAbsolute(rel)) return;
  if (st.isFile()) {
    if (rel) outSet.add(rel);
    return;
  }
  if (st.isDirectory()) {
    const base = path.basename(full);
    if (base === ".git" || base === "node_modules" || base === ".venv" || base === "venv" || base === "dist" || base === "__pycache__") {
      return;
    }
    let entries;
    try { entries = fs.readdirSync(full); } catch (_) { return; }
    for (const entry of entries) {
      walkFiles(realRepo, path.join(rel, entry), outSet);
    }
  }
}

function classifyFileKind(relPath) {
  const norm = relPath.split(path.sep).join("/");
  const lower = norm.toLowerCase();
  const ext = path.extname(lower);

  if (AGENT_STEERING_RE.test(norm)) return "agent-steering";
  if (WORKFLOW_PATH_RE.test(norm) || ACTION_PATH_RE.test(norm)) return "ci-workflow";
  if (OTHER_CI_PATH_RE.test(norm)) return "ci-other";
  if (LOCKFILE_RE.test(norm)) return "lockfile";
  if (DEP_MANIFEST_RE.test(norm)) return "dep-manifest";
  if (CONFIG_PATH_RE.test(norm)) return "config";
  if (TEST_PATH_RE.test(norm)) return "test";
  if (SKIP_EXTENSIONS.has(ext)) return "non-security-asset";
  return "code";
}

function collectInput(opts) {
  if (opts.files && opts.files.length > 0) {
    const fileSet = new Set();
    for (const f of opts.files) walkFiles(opts.repo, f, fileSet);
    const fileList = Array.from(fileSet);
    const files = new Map();
    const synthChunks = [];
    for (const rel of fileList) {
      const content = safeReadRepoFile(opts.repo, rel);
      const lines = content ? content.split("\n") : [];
      files.set(rel, { path: rel, added: lines, removed: [], modeChanged: null, deleted: false, untracked: false });
      if (opts.dumpDiff && content) {
        synthChunks.push(`diff --git a/${rel} b/${rel}\n--- /dev/null\n+++ b/${rel}\n@@ -0,0 +1,${lines.length} @@\n${lines.map((l) => `+${l}`).join("\n")}\n`);
      }
    }
    return { scopeLabel: `explicit files (${fileList.length})`, baseRef: null, files, fullDiffText: synthChunks.join("\n") };
  }

  if (opts.commit) {
    const parentExists = runGit(opts.repo, ["rev-parse", "--verify", `${opts.commit}~1`], true);
    const triageDiff = parentExists
      ? runGit(opts.repo, ["diff", "--unified=0", `${opts.commit}~1`, opts.commit, "--"])
      : runGit(opts.repo, ["show", "--root", "--format=", "--unified=0", opts.commit, "--"]);
    const fullDiffText = opts.dumpDiff
      ? (parentExists
        ? runGit(opts.repo, ["diff", "--unified=3", `${opts.commit}~1`, opts.commit, "--"])
        : runGit(opts.repo, ["show", "--root", "--format=", "--unified=3", opts.commit, "--"]))
      : "";
    return {
      scopeLabel: `commit ${opts.commit}`,
      baseRef: parentExists ? `${opts.commit}~1` : null,
      files: parseUnifiedDiff(triageDiff || ""),
      fullDiffText: fullDiffText || "",
    };
  }

  if (opts.base) {
    const head = opts.head || (opts.worktree ? "WORKTREE" : "HEAD");
    const isWorktreeHead = head === "WORKTREE";
    const mb = runGit(opts.repo, ["merge-base", opts.base, isWorktreeHead ? "HEAD" : head], true);
    const fromRef = mb ? mb.trim() : opts.base;
    const diffArgs = isWorktreeHead ? ["diff", "--unified=0", fromRef, "--"] : ["diff", "--unified=0", fromRef, head, "--"];
    const diffText = runGit(opts.repo, diffArgs);
    const files = parseUnifiedDiff(diffText || "");
    let fullDiffText = opts.dumpDiff
      ? (runGit(opts.repo, isWorktreeHead ? ["diff", "--unified=3", fromRef, "--"] : ["diff", "--unified=3", fromRef, head, "--"]) || "")
      : "";
    if (isWorktreeHead) {
      fullDiffText = appendUntrackedFiles(opts, files, fullDiffText);
    }
    return { scopeLabel: `diff ${opts.base}...${head}`, baseRef: fromRef, files, fullDiffText };
  }

  const hasHead = Boolean(runGit(opts.repo, ["rev-parse", "--verify", "HEAD"], true));
  let wtDiff = "";
  let fullDiffText = "";
  if (hasHead) {
    wtDiff = runGit(opts.repo, ["diff", "--unified=0", "HEAD", "--"], true) || "";
    if (opts.dumpDiff) fullDiffText = runGit(opts.repo, ["diff", "--unified=3", "HEAD", "--"], true) || "";
  } else {
    const cached0 = runGit(opts.repo, ["diff", "--cached", "--unified=0", "--"], true) || "";
    const unstaged0 = runGit(opts.repo, ["diff", "--unified=0", "--"], true) || "";
    wtDiff = `${cached0}\n${unstaged0}`;
    if (opts.dumpDiff) {
      const cached3 = runGit(opts.repo, ["diff", "--cached", "--unified=3", "--"], true) || "";
      const unstaged3 = runGit(opts.repo, ["diff", "--unified=3", "--"], true) || "";
      fullDiffText = `${cached3}\n${unstaged3}`;
    }
  }
  const files = parseUnifiedDiff(wtDiff);
  fullDiffText = appendUntrackedFiles(opts, files, fullDiffText);

  if (files.size > 0 || opts.worktree) {
    return {
      scopeLabel: files.size > 0 ? "worktree (uncommitted changes)" : "worktree (clean, no uncommitted changes)",
      baseRef: hasHead ? "HEAD" : null,
      files,
      fullDiffText,
    };
  }

  if (hasHead) {
    const hasParent = Boolean(runGit(opts.repo, ["rev-parse", "--verify", "HEAD~1"], true));
    const shortSha = (runGit(opts.repo, ["rev-parse", "--short", "HEAD"], true) || "HEAD").trim();
    const lastDiff = hasParent
      ? (runGit(opts.repo, ["diff", "--unified=0", "HEAD~1", "HEAD", "--"], true) || "")
      : (runGit(opts.repo, ["show", "--root", "--format=", "--unified=0", "HEAD", "--"], true) || "");
    if (opts.dumpDiff) {
      fullDiffText = hasParent
        ? (runGit(opts.repo, ["diff", "--unified=3", "HEAD~1", "HEAD", "--"], true) || "")
        : (runGit(opts.repo, ["show", "--root", "--format=", "--unified=3", "HEAD", "--"], true) || "");
    }
    return {
      scopeLabel: hasParent
        ? `clean worktree -> last commit ${shortSha} (HEAD~1..HEAD)`
        : `clean worktree -> initial commit ${shortSha} (root)`,
      baseRef: hasParent ? "HEAD~1" : null,
      files: parseUnifiedDiff(lastDiff),
      fullDiffText,
    };
  }

  return { scopeLabel: "empty (no changes)", baseRef: null, files: new Map(), fullDiffText: "" };
}

function appendUntrackedFiles(opts, files, fullDiffText) {
  const untrackedRaw = runGit(opts.repo, ["ls-files", "-z", "--others", "--exclude-standard"], true) || "";
  const extraChunks = [];
  for (const rel of untrackedRaw.split("\0").filter(Boolean)) {
    if (files.has(rel)) continue;
    const content = safeReadRepoFile(opts.repo, rel);
    const lines = content ? content.split("\n") : [];
    files.set(rel, { path: rel, added: lines, removed: [], modeChanged: null, deleted: false, untracked: true });
    if (opts.dumpDiff && classifyFileKind(rel) !== "non-security-asset" && classifyFileKind(rel) !== "test" && content) {
      extraChunks.push(`diff --git a/${rel} b/${rel}\nnew file mode 100644\n--- /dev/null\n+++ b/${rel}\n@@ -0,0 +1,${lines.length} @@\n${lines.map((l) => `+${l}`).join("\n")}\n`);
    }
  }
  return extraChunks.length > 0 ? `${fullDiffText}\n${extraChunks.join("\n")}` : fullDiffText;
}

function enrichRemovedBlame(repo, removedChecks, baseRef = null) {
  for (const item of removedChecks.slice(0, 10)) {
    const token = extractBlameToken(item.line);
    if (!token) continue;
    const logArgs = baseRef
      ? ["log", baseRef, "-S", token, "--oneline", "-n", "3", "--", item.file]
      : ["log", "-S", token, "--oneline", "-n", "3", "--", item.file];
    const logOut = runGit(repo, logArgs, true);
    if (logOut && logOut.trim()) {
      item.recent_history = logOut.trim().split("\n").map((s) => s.trim());
    }
  }
}

function rankRisk(a, b) {
  const order = { NONE: 0, LOW: 1, MEDIUM: 2, HIGH: 3 };
  return order[a] >= order[b] ? a : b;
}

function buildDelegationPlan(summary, opts) {
  const {
    recommended_mode: mode,
    overall_risk: risk,
    surfaces,
    reviewable_files: files,
    removed_security_checks: removed,
    references_to_read: allRefs,
  } = summary;

  if (mode === "skip") {
    return {
      workers: [],
      conditional_verifier: null,
      orchestrator_only: true,
      note: "No security-relevant files touched; spawn 0 subagents and load 0 references.",
    };
  }

  const lightWorker = opts.workerModel || "flash_lite";
  const stdWorker = opts.workerModel || "flash";
  const stdVerifier = opts.verifierModel || (risk === "HIGH" || removed.length > 0 ? "pro" : "flash");
  const fallbackVerifier = "inherit";

  const refsBySurface = new Map();
  for (const rule of SURFACE_RULES) {
    refsBySurface.set(rule.id, rule.refs.map((r) => path.join(SKILL_DIR, r)));
  }
  refsBySurface.set("ci-agentic", [
    path.join(SKILL_DIR, "engines/trailofbits/agentic-actions-auditor/GUIDE.md"),
    path.join(SKILL_DIR, "engines/trailofbits/agentic-actions-auditor/references/foundations.md"),
    path.join(SKILL_DIR, "engines/trailofbits/agentic-actions-auditor/references/action-profiles.md"),
    path.join(SKILL_DIR, "engines/trailofbits/agentic-actions-auditor/references/cross-file-resolution.md"),
  ]);
  refsBySurface.set("ci-standard", [path.join(SKILL_DIR, "engines/vibesec/references/server-and-data.md")]);
  refsBySurface.set("agent-steering", [
    path.join(SKILL_DIR, "engines/trailofbits/agentic-actions-auditor/references/foundations.md"),
    path.join(SKILL_DIR, "engines/vibesec/references/server-and-data.md"),
  ]);
  refsBySurface.set("deps", []);
  refsBySurface.set("general-code", [path.join(SKILL_DIR, "engines/vibesec/GUIDE.md")]);

  const workers = [];

  if (mode === "quick") {
    workers.push({
      role: "Surface Diff Reviewer",
      model: risk === "LOW" && !opts.workerModel ? lightWorker : stdWorker,
      fallback_model: "inherit",
      scope_files: files.map((f) => f.path),
      references: allRefs,
      task: "Review diff + surrounding function context strictly for touched surfaces; return HunterResult JSON.",
    });
    return {
      workers,
      conditional_verifier: {
        role: "Adversarial FP Verifier",
        model: stdVerifier,
        fallback_model: fallbackVerifier,
        trigger: "Spawn ONLY if worker reports a Medium+ (or ambiguous High/Critical) candidate.",
        references: [
          path.join(SKILL_DIR, "engines/trailofbits/fp-check/references/gate-reviews.md"),
          path.join(SKILL_DIR, "engines/trailofbits/fp-check/references/false-positive-patterns.md"),
        ],
      },
      orchestrator_only: false,
      note: "Use model-agnostic Antigravity tier aliases unless user explicitly requested a named model.",
    };
  }

  if (mode === "targeted:ci") {
    workers.push({
      role: "CI AI-Action Auditor",
      model: stdWorker,
      fallback_model: "inherit",
      scope_files: files.map((f) => f.path),
      references: allRefs,
      task: "Audit touched GitHub Actions workflows with AI agent steps against agentic-actions-auditor vectors.",
    });
    return {
      workers,
      conditional_verifier: {
        role: "Adversarial FP Verifier",
        model: stdVerifier,
        fallback_model: fallbackVerifier,
        trigger: "Spawn ONLY if worker reports exploitable workflow injection or privilege escalation candidates.",
        references: [path.join(SKILL_DIR, "engines/trailofbits/fp-check/references/gate-reviews.md")],
      },
      orchestrator_only: false,
      note: "Never execute workflow YAML; inspect strictly read-only.",
    };
  }

  if (mode === "targeted:defaults") {
    workers.push({
      role: "Insecure Defaults Auditor",
      model: stdWorker,
      fallback_model: "inherit",
      scope_files: files.map((f) => f.path),
      references: allRefs,
      task: "Check touched config/deploy files for fallback secrets, default creds, fail-open auth, permissive access, and debug flags.",
    });
    return {
      workers,
      conditional_verifier: {
        role: "Runtime Decision Verifier",
        model: stdVerifier,
        fallback_model: fallbackVerifier,
        trigger: "Spawn ONLY if candidate insecure defaults are found; verify whether runtime guards neutralize them.",
        references: [path.join(SKILL_DIR, "engines/trailofbits/fp-check/references/gate-reviews.md")],
      },
      orchestrator_only: false,
      note: "Keep scope strictly on config/deploy files and their runtime consumers.",
    };
  }

  if (mode === "targeted:deps") {
    workers.push({
      role: "Dependency Diff Reviewer",
      model: lightWorker,
      fallback_model: "flash",
      scope_files: files.map((f) => f.path),
      references: [],
      task: "Inspect added/downgraded/unpinned dependencies, install scripts, or registry overrides in manifest/lockfile diff.",
    });
    return {
      workers,
      conditional_verifier: null,
      orchestrator_only: false,
      note: "Ask user before any network OSV query via engines/cloudflare/deps/scan-deps.cjs.",
    };
  }

  // PR mode
  if (removed.length > 0 || files.length > 3) {
    workers.push({
      role: "Regression & Blast Radius Scout",
      model: stdWorker,
      fallback_model: "inherit",
      scope_files: removed.length > 0 ? Array.from(new Set(removed.map((r) => r.file))) : files.map((f) => f.path),
      references: [path.join(SKILL_DIR, "engines/trailofbits/differential-review/methodology.md")],
      task: "Trace callers of modified security-critical functions, evaluate blast radius, check negative test coverage, and inspect triage-supplied git history on removed checks.",
    });
  }

  if (files.length > 6 && surfaces.length >= 2) {
    const groups = [
      { id: "auth-crypto", label: "Auth & Crypto Hunter", ids: new Set(["auth", "crypto-tls", "agent-steering"]) },
      { id: "data-io", label: "Server Data, Runtime & SSRF Hunter", ids: new Set(["server-data", "urls-files", "systems-runtime", "ci-agentic", "ci-standard"]) },
      { id: "client-cfg", label: "Client & Config Hunter", ids: new Set(["client", "config-deploy", "deps", "general-code"]) },
    ];
    for (const g of groups) {
      const matchedSurfaces = surfaces.filter((s) => g.ids.has(s.id));
      if (matchedSurfaces.length === 0) continue;
      const gFiles = Array.from(new Set(matchedSurfaces.flatMap((s) => s.files)));
      const gRefs = Array.from(new Set(matchedSurfaces.flatMap((s) => refsBySurface.get(s.id) || [])));
      workers.push({
        role: g.label,
        model: stdWorker,
        fallback_model: "inherit",
        scope_files: gFiles,
        references: gRefs.length > 0 ? gRefs : [path.join(SKILL_DIR, "engines/vibesec/GUIDE.md")],
        task: `Audit changed files + 1-hop dependencies for surfaces [${matchedSurfaces.map((s) => s.id).join(", ")}].`,
      });
    }
  } else {
    const hunterRefs = allRefs.filter((r) => !r.endsWith("methodology.md"));
    workers.push({
      role: "Diff Surface Hunter",
      model: stdWorker,
      fallback_model: "inherit",
      scope_files: files.map((f) => f.path),
      references: hunterRefs.length > 0 ? hunterRefs : [path.join(SKILL_DIR, "engines/vibesec/GUIDE.md")],
      task: "Trace untrusted input -> sink across changed files + 1-hop dependencies using only listed surface references.",
    });
  }

  return {
    workers,
    conditional_verifier: {
      role: "Adversarial FP Verifier",
      model: stdVerifier,
      fallback_model: fallbackVerifier,
      trigger: "Spawn ONLY after hunters finish AND if >= 1 Medium+ candidate finding exists.",
      references: [
        path.join(SKILL_DIR, "engines/trailofbits/fp-check/references/gate-reviews.md"),
        path.join(SKILL_DIR, "engines/trailofbits/fp-check/references/false-positive-patterns.md"),
      ],
    },
    orchestrator_only: false,
    note: "Parallelize scout + surface hunters (max 4 concurrent), then run conditional verifier only on surviving Medium+ candidates.",
  };
}

function analyze(opts) {
  if (opts.dumpDiff) {
    if (isInsideRepo(opts.repo, opts.dumpDiff)) {
      throw new Error(`--dump-diff path must be outside --repo (${opts.repo}): got ${opts.dumpDiff}`);
    }
    try {
      if (fs.lstatSync(opts.dumpDiff).isSymbolicLink()) {
        throw new Error(`--dump-diff path must not be a symbolic link: ${opts.dumpDiff}`);
      }
    } catch (err) {
      if (err && err.code !== "ENOENT") throw err;
    }
  }
  const { scopeLabel, baseRef, files, fullDiffText } = collectInput(opts);

  const reviewableFiles = [];
  const skippedFiles = [];
  const surfaces = new Map();
  const removedSecurityChecks = [];
  let totalAdded = 0;
  let totalRemoved = 0;
  let hasAiWorkflow = false;
  let hasStandardWorkflow = false;
  let hasDeps = false;

  const addSurface = (id, risk, filePath, refs) => {
    if (!surfaces.has(id)) {
      surfaces.set(id, { id, risk, files: new Set(), refs: new Set() });
    }
    const entry = surfaces.get(id);
    entry.risk = rankRisk(entry.risk, risk);
    entry.files.add(filePath);
    for (const r of refs) entry.refs.add(r);
  };

  for (const [relPath, entry] of files.entries()) {
    const kind = classifyFileKind(relPath);
    const addedCount = entry.added.length;
    const removedCount = entry.removed.length;

    if (kind === "non-security-asset" || kind === "test") {
      skippedFiles.push({ path: relPath, reason: kind });
      continue;
    }

    const addedText = entry.added.join("\n");
    const removedText = entry.removed.join("\n");
    const combinedText = `${addedText}\n${removedText}`;

    if (kind === "lockfile" || kind === "dep-manifest") {
      hasDeps = true;
      reviewableFiles.push({ path: relPath, kind, added: addedCount, removed: removedCount });
      const hasExecHook = EXEC_MANIFEST_RE.test(relPath) || (/package\.json$/i.test(relPath) && PKG_LIFECYCLE_SCRIPT_RE.test(combinedText));
      if (!hasExecHook) {
        addSurface("deps", "LOW", relPath, []);
        continue;
      }
      addSurface("deps", "HIGH", relPath, ["engines/vibesec/references/server-and-data.md"]);
      addSurface("server-data", "HIGH", relPath, ["engines/vibesec/references/server-and-data.md"]);
    } else {
      reviewableFiles.push({ path: relPath, kind, added: addedCount, removed: removedCount });
    }

    totalAdded += addedCount;
    totalRemoved += removedCount;

    if (kind === "agent-steering") {
      addSurface("agent-steering", "HIGH", relPath, [
        "engines/trailofbits/agentic-actions-auditor/references/foundations.md",
        "engines/vibesec/references/server-and-data.md",
      ]);
    }

    if (kind === "ci-workflow" || kind === "ci-other") {
      const diskContent = safeReadRepoFile(opts.repo, relPath);
      const fullContent = diskContent || combinedText;
      if (kind === "ci-workflow" && AI_ACTION_RE.test(fullContent)) {
        hasAiWorkflow = true;
        addSurface("ci-agentic", "HIGH", relPath, [
          "engines/trailofbits/agentic-actions-auditor/GUIDE.md",
          "engines/trailofbits/agentic-actions-auditor/references/foundations.md",
          "engines/trailofbits/agentic-actions-auditor/references/action-profiles.md",
          "engines/trailofbits/agentic-actions-auditor/references/cross-file-resolution.md",
        ]);
      } else {
        hasStandardWorkflow = true;
        addSurface("ci-standard", "MEDIUM", relPath, [
          "engines/vibesec/references/server-and-data.md",
        ]);
      }
    }

    if (entry.modeChanged && /100755/.test(entry.modeChanged)) {
      addSurface("server-data", "MEDIUM", relPath, ["engines/vibesec/references/server-and-data.md"]);
    }

    for (const line of entry.removed) {
      if (REMOVED_SECURITY_RE.test(line)) {
        removedSecurityChecks.push({ file: relPath, line: line.trim().slice(0, 140) });
      }
    }

    let matchedAnySurface = kind === "agent-steering" || kind === "ci-workflow" || kind === "ci-other";
    for (const rule of SURFACE_RULES) {
      const pathHit = pathMatches(rule, relPath);
      const codeHit = !(rule.skipCodeInFrontend && FRONTEND_EXT_RE.test(relPath)) && rule.codeRe.test(combinedText);
      if (pathHit || codeHit) {
        matchedAnySurface = true;
        addSurface(rule.id, rule.risk, relPath, rule.refs);
      }
    }

    if (FRONTEND_EXT_RE.test(relPath) && !surfaces.get("client")?.files.has(relPath)) {
      if (/\b(?:href|src|action|formAction)\s*=/.test(combinedText)) {
        matchedAnySurface = true;
        addSurface("client", "LOW", relPath, [
          "engines/vibesec/references/client-and-browser.md",
        ]);
      }
    }

    if (!matchedAnySurface && kind === "code") {
      addSurface("general-code", "LOW", relPath, ["engines/vibesec/GUIDE.md"]);
    }
  }

  if (opts.blameRemoved && removedSecurityChecks.length > 0) {
    enrichRemovedBlame(opts.repo, removedSecurityChecks, baseRef);
  }

  let dumpedDiffPath = null;
  if (opts.dumpDiff && reviewableFiles.length > 0) {
    writeSafeDiffFile(opts.repo, opts.dumpDiff, fullDiffText || "");
    dumpedDiffPath = opts.dumpDiff;
  }

  let overallRisk = "NONE";
  if (reviewableFiles.length > 0) overallRisk = "LOW";
  for (const s of surfaces.values()) {
    overallRisk = rankRisk(overallRisk, s.risk);
  }

  const escalations = [];
  if (removedSecurityChecks.length > 0) {
    overallRisk = "HIGH";
    escalations.push(`Removed ${removedSecurityChecks.length} line(s) matching security controls -> inspect git history on removed checks`);
  }
  if (reviewableFiles.length > 15) {
    overallRisk = rankRisk(overallRisk, "HIGH");
    escalations.push(`Large change (${reviewableFiles.length} reviewable files) -> consider PR mode or incremental deep audit`);
  }
  if (totalAdded + totalRemoved > 400) {
    overallRisk = rankRisk(overallRisk, "MEDIUM");
    escalations.push(`Large diff (${totalAdded + totalRemoved} changed lines)`);
  }

  let recommendedMode = "skip";
  let modePlaybook = null;
  let rationale = "No security-relevant files touched.";

  const surfaceIds = Array.from(surfaces.keys());
  const allCiWorkflows = reviewableFiles.length > 0 && reviewableFiles.every((f) => f.kind === "ci-workflow");
  const allConfigs = reviewableFiles.length > 0 && reviewableFiles.every((f) => f.kind === "config");
  if (reviewableFiles.length === 0) {
    recommendedMode = "skip";
    rationale = "Only docs, tests, styles, or static assets changed — skip security audit to save tokens.";
  } else if (allCiWorkflows && hasAiWorkflow) {
    recommendedMode = "targeted:ci";
    modePlaybook = "modes/targeted.md";
    rationale = "Only AI-agent GitHub Actions workflow(s) changed -> run Trail of Bits agentic-actions-auditor (Sub-mode B: ci).";
  } else if (allConfigs && removedSecurityChecks.length === 0) {
    recommendedMode = "targeted:defaults";
    modePlaybook = "modes/targeted.md";
    rationale = "Only deployment/config files changed -> run targeted insecure-defaults check (Sub-mode A: defaults).";
  } else if (surfaceIds.length === 1 && surfaceIds[0] === "deps" && overallRisk === "LOW") {
    recommendedMode = "targeted:deps";
    modePlaybook = "modes/targeted.md";
    rationale = "Only dependency manifests/lockfiles changed -> run dependency diff & advisory check (Sub-mode F: deps).";
  } else if (
    removedSecurityChecks.length > 0 ||
    reviewableFiles.length > 6 ||
    totalAdded + totalRemoved > 250 ||
    (overallRisk === "HIGH" && (reviewableFiles.length > 3 || totalAdded + totalRemoved > 100))
  ) {
    recommendedMode = "pr";
    modePlaybook = "modes/pr.md";
    rationale = "High-risk surface, removed security check, or medium/large diff -> run differential review (history + blast radius + surface refs + second check on findings).";
  } else {
    recommendedMode = "quick";
    modePlaybook = "modes/quick.md";
    rationale = "Small, bounded change -> run surface-scoped quick review reading only the listed references.";
  }

  const refSet = new Set();
  for (const s of surfaces.values()) {
    for (const r of s.refs) refSet.add(r);
  }
  if (recommendedMode === "pr") {
    refSet.add("engines/trailofbits/differential-review/methodology.md");
  }
  if (reviewableFiles.length > 0 && refSet.size === 0 && recommendedMode !== "targeted:deps") {
    refSet.add("engines/vibesec/GUIDE.md");
  }

  const result = {
    skill_dir: SKILL_DIR,
    scope: scopeLabel,
    overall_risk: overallRisk,
    recommended_mode: recommendedMode,
    mode_playbook: modePlaybook ? path.join(SKILL_DIR, modePlaybook) : null,
    rationale,
    dumped_diff_path: dumpedDiffPath,
    stats: {
      reviewable_files: reviewableFiles.length,
      skipped_files: skippedFiles.length,
      lines_added: totalAdded,
      lines_removed: totalRemoved,
      has_ai_workflow: hasAiWorkflow,
      has_standard_workflow: hasStandardWorkflow,
      has_dep_changes: hasDeps,
    },
    surfaces: Array.from(surfaces.values()).map((s) => ({
      id: s.id,
      risk: s.risk,
      files: Array.from(s.files),
    })),
    references_to_read: Array.from(refSet).map((r) => path.join(SKILL_DIR, r)),
    escalations,
    removed_security_checks: removedSecurityChecks.slice(0, 15),
    reviewable_files: reviewableFiles,
    skipped_files: skippedFiles,
  };
  if (opts.delegate) {
    result.delegation_plan = buildDelegationPlan(result, opts);
  }
  return result;
}

function formatText(res) {
  const lines = [];
  lines.push("=== SECURITY TRIAGE SUMMARY ===");
  lines.push(`Scope:            ${res.scope}`);
  lines.push(`Overall Risk:     ${res.overall_risk}`);
  lines.push(`Recommended Mode: ${res.recommended_mode}`);
  if (res.mode_playbook) lines.push(`Playbook:         ${res.mode_playbook}`);
  if (res.dumped_diff_path) lines.push(`Dumped Diff:      ${res.dumped_diff_path}`);
  lines.push(`Rationale:        ${res.rationale}`);
  lines.push(
    `Files:            ${res.stats.reviewable_files} reviewable, ${res.stats.skipped_files} skipped (+${res.stats.lines_added}/-${res.stats.lines_removed} lines)`
  );

  if (res.surfaces.length > 0) {
    lines.push("");
    lines.push("Touched Surfaces:");
    for (const s of res.surfaces) {
      lines.push(`  - [${s.risk}] ${s.id}: ${s.files.join(", ")}`);
    }
  }

  if (res.escalations.length > 0) {
    lines.push("");
    lines.push("Escalation Triggers:");
    for (const e of res.escalations) lines.push(`  ! ${e}`);
  }

  if (res.removed_security_checks.length > 0) {
    lines.push("");
    lines.push("Removed Security-Relevant Lines:");
    for (const r of res.removed_security_checks.slice(0, 8)) {
      lines.push(`  - ${r.file}: ${r.line}`);
      if (r.recent_history && r.recent_history.length > 0) {
        lines.push(`      History: ${r.recent_history.join(" | ")}`);
      }
    }
  }

  if (res.references_to_read.length > 0) {
    lines.push("");
    lines.push("Minimal References to Read (load ONLY these):");
    for (const ref of res.references_to_read) lines.push(`  * ${ref}`);
  }

  if (res.delegation_plan && res.delegation_plan.workers.length > 0) {
    lines.push("");
    lines.push("Delegation Plan (Orchestrator -> Lower-Tier Workers):");
    for (const w of res.delegation_plan.workers) {
      lines.push(`  - [Model: ${w.model} | fallback: ${w.fallback_model}] ${w.role} (${w.scope_files.length} file(s))`);
      lines.push(`      Task: ${w.task}`);
    }
    if (res.delegation_plan.conditional_verifier) {
      const v = res.delegation_plan.conditional_verifier;
      lines.push(`  - [CONDITIONAL -> Model: ${v.model} | fallback: ${v.fallback_model}] ${v.role}`);
      lines.push(`      Trigger: ${v.trigger}`);
    }
  }

  if (res.skipped_files.length > 0) {
    lines.push("");
    lines.push("Skipped Non-Security Files:");
    for (const sf of res.skipped_files.slice(0, 10)) {
      lines.push(`  - ${sf.path} (${sf.reason})`);
    }
    if (res.skipped_files.length > 10) {
      lines.push(`  ... and ${res.skipped_files.length - 10} more`);
    }
  }

  return lines.join("\n");
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(err.message);
    process.exit(2);
  }
  if (opts.help) {
    printHelp();
    process.exit(0);
  }
  let result;
  try {
    result = analyze(opts);
  } catch (err) {
    if (err instanceof GitRefused || /^--dump-diff path /.test(err.message || "")) {
      console.error(err.message);
      process.exit(2);
    }
    throw err;
  }
  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(formatText(result));
  }
}

if (require.main === module) main();

module.exports = { analyze, classifyFileKind, extractBlameToken, extractDiffHeaderPath, isInsideRepo, parseArgs, parseUnifiedDiff, resolveCanonicalPath, unquoteGitPath };
