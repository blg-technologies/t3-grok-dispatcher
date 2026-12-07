// Project, branch, sub-path, option, freeze and text fences, plus the mandatory worker and reviewer hard-rules
// headers prepended after check_text validation. The names these fences protect come from the deployment's
// config.json ("policy"); configureFences() installs them once at startup in each process.
import fs from 'node:fs';
import path from 'node:path';
import { REPO_RE } from './shared.mjs';

export class FenceError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const escapeRe = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// Projects T3 Code itself uses that are never a build target.
const BUILTIN_FORBIDDEN = Object.freeze(['No project', 'scratch']);

const DEFAULT_SENSITIVE_PATHS = Object.freeze(['~/.secrets', '~/.ssh', '~/.config/op', '~/.t3/userdata', '~/.gemini']);

let POLICY = null;

function compileRegex(src, label) {
  if (src === null || src === undefined) return null;
  if (typeof src !== 'string' || !src.trim()) throw new Error(`policy.${label} must be a non-empty string or null`);
  let re;
  try {
    re = new RegExp(src, 'i');
  } catch {
    throw new Error(`policy.${label} is not a valid regular expression`);
  }
  // A pattern that matches the empty string (or plain text) would fence everything or nothing predictably.
  if (re.test('') || re.test(' ')) throw new Error(`policy.${label} matches empty text`);
  return re;
}

// policy (all optional):
//   forbiddenProjects   repo names a thread, PR or job may never target or mention (a private notes repo, say)
//   productionRepos     repos whose job results carry scope=production instead of scope=internal
//   noGithubAppRepos    repos the GitHub wrappers cannot reach: PR tools return not-installed, handoff is pr=none
//   protectedDirs       { "<repo>": ["<dir>", ...] } top-level dirs no thread may touch or mention; the repo's main
//                       checkout must sparse-exclude them
//   freeze              { refPattern, textPattern, paths } a frozen branch/release: refs matching refPattern, text
//                       matching textPattern, and repo paths under paths[] are refused while active
//   forbiddenPortRanges [[from, to], ...] ":port" mentions refused in prompts (ports of services threads must not call)
//   sensitivePaths      paths named in the hard-rules headers as never to be read
export function configureFences(raw = {}) {
  const isPlainObject = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
  if (raw !== undefined && raw !== null && !isPlainObject(raw)) throw new Error('policy must be an object');
  const p = raw || {};
  // Every list setting must be an array of non-empty strings; anything else is a config mistake, not "empty".
  for (const key of ['forbiddenProjects', 'productionRepos', 'noGithubAppRepos', 'sensitivePaths']) {
    const v = p[key];
    if (v === undefined || v === null) continue;
    if (!Array.isArray(v) || !v.every((x) => typeof x === 'string' && x.trim())) {
      throw new Error(`policy.${key} must be a list of non-empty strings`);
    }
  }
  if (p.freeze !== undefined && p.freeze !== null) {
    if (!isPlainObject(p.freeze)) throw new Error('policy.freeze must be an object');
    const fp = p.freeze.paths;
    if (fp !== undefined && fp !== null && (!Array.isArray(fp) || !fp.every((x) => typeof x === 'string' && x.trim()))) {
      throw new Error('policy.freeze.paths must be a list of non-empty strings');
    }
  }
  const list = (v) => (Array.isArray(v) ? v.map((x) => String(x).trim()).filter(Boolean) : []);
  const forbidden = [...new Set([...BUILTIN_FORBIDDEN, ...list(p.forbiddenProjects)])];
  for (const name of list(p.forbiddenProjects)) {
    if (!REPO_RE.test(name)) throw new Error(`policy.forbiddenProjects entry "${name}" is not a bare repository name`);
  }
  const protectedDirs = {};
  if (p.protectedDirs !== undefined && (typeof p.protectedDirs !== 'object' || p.protectedDirs === null || Array.isArray(p.protectedDirs))) {
    throw new Error('policy.protectedDirs must be an object of { repo: [dir, ...] }');
  }
  for (const [repo, dirs] of Object.entries(p.protectedDirs || {})) {
    if (!REPO_RE.test(repo)) throw new Error(`policy.protectedDirs key "${repo}" is not a bare repository name`);
    if (!Array.isArray(dirs) || dirs.length === 0 || !dirs.every((d) => typeof d === 'string' && d.trim())) {
      throw new Error(`policy.protectedDirs.${repo} must be a non-empty list of directory names`);
    }
    const clean = list(dirs).map((d) => d.replace(/^\/+|\/+$/g, ''));
    for (const d of clean) {
      if (!/^[A-Za-z0-9._-]+$/.test(d) || d === '.' || d === '..') {
        throw new Error(`policy.protectedDirs.${repo} entry "${d}" must be one top-level directory name`);
      }
    }
    protectedDirs[repo] = clean;
  }
  const allDirs = [...new Set(Object.values(protectedDirs).flat())];
  const protRepos = Object.keys(protectedDirs);
  const freeze = p.freeze && typeof p.freeze === 'object' ? p.freeze : {};
  if (p.forbiddenPortRanges !== undefined && !Array.isArray(p.forbiddenPortRanges)) {
    throw new Error('policy.forbiddenPortRanges must be a list of [from, to] pairs');
  }
  const ports = (p.forbiddenPortRanges || []).map((r) => {
    if (!Array.isArray(r) || r.length !== 2 || !r.every((n) => Number.isInteger(n) && n > 0 && n < 65536)) {
      throw new Error('policy.forbiddenPortRanges entries must be [from, to] with ports 1..65535');
    }
    return [Math.min(r[0], r[1]), Math.max(r[0], r[1])];
  });
  const userProjects = list(p.forbiddenProjects);

  POLICY = Object.freeze({
    forbiddenProjects: Object.freeze(forbidden),
    forbiddenLower: new Set(forbidden.map((x) => x.toLowerCase())),
    productionRepos: new Set(list(p.productionRepos).map((x) => x.toLowerCase())),
    noGithubAppRepos: new Set(list(p.noGithubAppRepos)),
    protectedDirs: Object.freeze(protectedDirs),
    freezeRefRe: compileRegex(freeze.refPattern, 'freeze.refPattern'),
    freezeTextRe: compileRegex(freeze.textPattern, 'freeze.textPattern'),
    freezePaths: list(freeze.paths).map((x) => x.replace(/^\.?\/+|\/+$/g, '')).filter(Boolean),
    forbiddenProjectTextRe: userProjects.length
      ? new RegExp(`(?:^|[^A-Za-z0-9])(?:${userProjects.map(escapeRe).join('|')})(?:\\.git)?(?:$|[^A-Za-z0-9])`, 'i')
      : null,
    protectedPathTextRe: allDirs.length
      ? new RegExp(
        `(?:^|[\\s'"\`(=:[/\\\\])(?:(?:(?:${protRepos.map(escapeRe).join('|')})[/\\\\])(?:${allDirs.map(escapeRe).join('|')})(?:[/\\\\]|[\\s'"\`),;\\]]|$)|(?:${allDirs.map(escapeRe).join('|')})[/\\\\])`,
        'i',
      )
      : null,
    forbiddenPortRanges: Object.freeze(ports),
    sensitivePaths: Object.freeze(list(p.sensitivePaths).length ? list(p.sensitivePaths) : [...DEFAULT_SENSITIVE_PATHS]),
  });
  return POLICY;
}

export function fencePolicy() {
  if (!POLICY) configureFences({});
  return POLICY;
}

// Whether a freeze is configured (the server can also switch it off with freezeActive: false).
export const freezeConfigured = () => {
  const pol = fencePolicy();
  return Boolean(pol.freezeRefRe || pol.freezeTextRe || pol.freezePaths.length > 0);
};

export const FORBIDDEN_PROJECTS_LIST = () => [...fencePolicy().forbiddenProjects];

export const isProtectedProject = (project) =>
  Object.prototype.hasOwnProperty.call(fencePolicy().protectedDirs, String(project || ''));

export const isNoGithubAppRepo = (repo) => fencePolicy().noGithubAppRepos.has(String(repo || ''));

export function repoScope(repo) {
  return fencePolicy().productionRepos.has(String(repo || '').trim().toLowerCase()) ? 'production' : 'internal';
}

const isFrozenRef = (ref) => {
  const re = fencePolicy().freezeRefRe;
  return Boolean(re && re.test(String(ref || '')));
};

// Worker primary branch: max 49-char slug after t3/; up to 61 chars only when carrying a
// revision (-r<round>) and/or seat-limit handoff (-carbon|-claude) suffix.
export const WORKER_PRIMARY_BRANCH_RE = /^(?!.*\.\.)(?!.*\.lock$)(?!.*\/\/)(?!.*@\{)t3\/(?!review-)[a-z0-9][a-z0-9._-]{1,48}$/;
export const WORKER_SUFFIX_BRANCH_RE = /^(?!.*\.\.)(?!.*\.lock$)(?!.*\/\/)(?!.*@\{)t3\/(?!review-)[a-z0-9][a-z0-9._-]{1,60}$/;
export const WORKER_HANDOFF_SUFFIX_RE = /(?:-r[0-9]{1,2}(?:-(?:carbon|claude))?|-(?:carbon|claude))$/;

export const REVIEWER_BRANCH_RE = /^(?!.*\.\.)(?!.*\.lock$)(?!.*\/\/)(?!.*@\{)t3\/review-[a-z0-9][a-z0-9._-]{1,60}-r[0-9]{1,2}$/;
// Legal reviewer branch reaches up to 74 chars ("t3/review-" + 61 chars + "-r99").
export const ALLOWED_T3_BRANCH_RE = /^(?!.*\.\.)(?!.*\.lock$)(?!.*\/\/)(?!.*@\{)t3\/[a-z0-9][a-z0-9._-]{1,75}$/;

export const WORKER_BASE_REF_RE = /^(?!.*\.\.)(?!.*\.lock$)(?!.*\/\/)(?!.*@\{)origin\/(main|t3\/[a-z0-9][a-z0-9._-]{1,60}|job\/j-[0-9]{8}-[0-9]{6}-[a-f0-9]{4})$/;
export const REVIEWER_BASE_REF_RE = /^(?!.*\.\.)(?!.*\.lock$)(?!.*\/\/)(?!.*@\{)origin\/t3\/(?!review-)[a-z0-9][a-z0-9._-]{1,60}$/;

export const MODEL_SLUG_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;
export const OPTION_RE = /^[A-Za-z][A-Za-z0-9_]{0,31}=[A-Za-z0-9._-]{1,64}$/;
export const IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,95}$/;

// ":port" mentions that are not part of an IPv6 address.
const PORT_MENTION_RE = /(?<![0-9A-Fa-f]{1,4}:):([0-9]{1,5})\b(?![0-9:])/g;

function mentionsForbiddenPort(text) {
  const ranges = fencePolicy().forbiddenPortRanges;
  if (!ranges.length) return null;
  PORT_MENTION_RE.lastIndex = 0;
  let m;
  while ((m = PORT_MENTION_RE.exec(text)) !== null) {
    const port = Number(m[1]);
    if (ranges.some(([a, b]) => port >= a && port <= b)) return port;
  }
  return null;
}

export function isValidWorkerBranch(branch) {
  if (typeof branch !== 'string' || branch.endsWith('/') || branch.endsWith('.')) return false;
  if (WORKER_PRIMARY_BRANCH_RE.test(branch)) return true;
  return WORKER_SUFFIX_BRANCH_RE.test(branch) && WORKER_HANDOFF_SUFFIX_RE.test(branch);
}

export function assertIdempotencyKey(key) {
  if (typeof key !== 'string' || !IDEMPOTENCY_KEY_RE.test(key)) {
    throw new FenceError('INVALID_IDEMPOTENCY_KEY', 'idempotencyKey must be 2..96 chars of [A-Za-z0-9._:-] starting with alphanumeric');
  }
}

export function assertAllowedProject(project, projectsDir = null) {
  const pol = fencePolicy();
  const name = typeof project === 'string' ? project.trim() : '';
  const lower = name.toLowerCase();
  const baseNoGit = lower.replace(/\.git$/i, '');
  // Reject .git suffixes (which GitHub API aliases to the bare repo name) as well as forbidden names.
  if (!name || lower.endsWith('.git') || pol.forbiddenLower.has(lower) || pol.forbiddenLower.has(baseNoGit) || !REPO_RE.test(name)) {
    throw new FenceError('FORBIDDEN_PROJECT', 'project is forbidden or invalid');
  }
  if (isFrozenRef(name)) {
    throw new FenceError('FREEZE_FENCE', 'project is blocked by the freeze fence');
  }
  if (!projectsDir) return { name, projectPath: null, scope: repoScope(name) };

  const root = path.resolve(projectsDir);
  const candidate = path.resolve(root, name);
  if (path.dirname(candidate) !== root || path.basename(candidate) !== name) {
    throw new FenceError('FORBIDDEN_PROJECT_PATH', 'project path escapes projects directory');
  }
  let st;
  try {
    st = fs.lstatSync(candidate);
  } catch (e) {
    if (e.code === 'ENOENT') {
      throw new FenceError('PROJECT_NOT_FOUND', 'project does not exist under projects directory');
    }
    throw e;
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new FenceError('FORBIDDEN_PROJECT_SYMLINK', 'project must be a real directory, never a symlink');
  }
  const realRoot = fs.realpathSync(root);
  const realProject = fs.realpathSync(candidate);
  if (path.dirname(realProject) !== realRoot) {
    throw new FenceError('FORBIDDEN_PROJECT_PATH', 'project resolves outside projects directory');
  }
  if (/[/\\]\.t3[/\\]scratch(?:[/\\]|$)/.test(realProject)) {
    throw new FenceError('FORBIDDEN_PROJECT_PATH', 'project points to a forbidden path');
  }
  return { name, projectPath: realProject, scope: repoScope(name) };
}

export function listAllowedProjects(projectsDir) {
  try {
    const pol = fencePolicy();
    const root = fs.realpathSync(projectsDir);
    const entries = fs.readdirSync(root, { withFileTypes: true });
    const out = [];
    for (const e of entries) {
      if (!e.isDirectory() || e.isSymbolicLink()) continue;
      const lower = e.name.toLowerCase();
      if (lower.endsWith('.git') || pol.forbiddenLower.has(lower) || !REPO_RE.test(e.name) || isFrozenRef(e.name)) continue;
      out.push({ project: e.name, scope: repoScope(e.name) });
    }
    return out.sort((a, b) => a.project.localeCompare(b.project));
  } catch {
    return [];
  }
}

export function assertBranchAndBase({ role, branch, baseRef, freezeActive = true }) {
  if (role !== 'worker' && role !== 'reviewer') {
    throw new FenceError('INVALID_ROLE', 'role must be "worker" or "reviewer"');
  }
  if (typeof branch !== 'string' || typeof baseRef !== 'string') {
    throw new FenceError('INVALID_BRANCH', 'branch and baseRef are required');
  }
  if (freezeActive && (isFrozenRef(branch) || isFrozenRef(baseRef))) {
    throw new FenceError('FREEZE_FENCE', 'branch and baseRef may never touch a frozen ref');
  }
  if (role === 'worker') {
    if (!isValidWorkerBranch(branch)) {
      throw new FenceError(
        'INVALID_WORKER_BRANCH',
        'worker branch must match t3/<slug> (lowercase [a-z0-9._-], 2..49 chars, up to 61 with -r<round>/-carbon/-claude, never t3/review-*)',
      );
    }
    if (!WORKER_BASE_REF_RE.test(baseRef) || baseRef.endsWith('/') || baseRef.endsWith('.')) {
      throw new FenceError('INVALID_BASE_REF', 'worker baseRef must be origin/main, origin/t3/<slug>, or origin/job/j-...');
    }
  } else {
    if (!REVIEWER_BRANCH_RE.test(branch) || branch.endsWith('.')) {
      throw new FenceError('INVALID_REVIEWER_BRANCH', 'reviewer branch must match t3/review-<slug>-r<round>');
    }
    if (!REVIEWER_BASE_REF_RE.test(baseRef) || baseRef.endsWith('/') || baseRef.endsWith('.')) {
      throw new FenceError('INVALID_REVIEWER_BASE_REF', 'reviewer baseRef must match origin/t3/<slug>');
    }
  }
}

export function assertAllowedT3Branch(branch, { allowReview = true, freezeActive = true } = {}) {
  if (typeof branch !== 'string' || !ALLOWED_T3_BRANCH_RE.test(branch) || branch.endsWith('/') || branch.endsWith('.')) {
    throw new FenceError('INVALID_BRANCH', 'branch is not a valid t3/* branch');
  }
  if (!allowReview && branch.startsWith('t3/review-')) {
    throw new FenceError('REVIEW_BRANCH_FORBIDDEN', 'reviewer branches cannot open PRs or accept worker writes');
  }
  if (freezeActive && isFrozenRef(branch)) {
    throw new FenceError('FREEZE_FENCE', 'branch is blocked by the freeze fence');
  }
}

// Refuses a PR whose head or base ref is frozen.
export function assertPrRefsNotFrozen(pr, { freezeActive = true, prNumber = null } = {}) {
  if (!freezeActive) return;
  const headRef = String(pr?.head?.ref || '');
  const baseRef = String(pr?.base?.ref || '');
  if (isFrozenRef(headRef) || isFrozenRef(baseRef)) {
    throw new FenceError('FREEZE_FENCE', `PR #${prNumber ?? pr?.number ?? '?'} touches a frozen branch`);
  }
}

export function prRefsFrozen(pr) {
  return isFrozenRef(pr?.head?.ref) || isFrozenRef(pr?.base?.ref);
}

export function assertCleanOptions(options = []) {
  if (!Array.isArray(options) || options.length > 8) {
    throw new FenceError('INVALID_OPTIONS', 'options must be an array of at most 8 key=value strings');
  }
  for (const opt of options) {
    if (typeof opt !== 'string' || !OPTION_RE.test(opt)) {
      throw new FenceError('INVALID_OPTIONS', 'invalid model option (expected key=value)');
    }
    const key = opt.split('=')[0].toLowerCase();
    if (key === 'basedir' || key === 'base_dir' || key === 'outputschema' || key === 'output_schema') {
      throw new FenceError('FORBIDDEN_OPTION', `option "${key}" is forbidden`);
    }
  }
  return options;
}

export function assertPromptFences(
  text,
  { freezeActive = true, label = 'prompt', forbidNonReadyHeader = false } = {},
) {
  const s = String(text || '');
  if (!s) return;
  const pol = fencePolicy();
  // Format and other default-ignorable characters (U+200B, U+FE0F, U+034F, ...) are removed in the folded probe.
  const probes = [s, s.normalize('NFKC').replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '')];
  for (const probe of probes) {
    if (pol.forbiddenProjectTextRe && pol.forbiddenProjectTextRe.test(probe)) {
      throw new FenceError('FORBIDDEN_PROJECT_FENCE', `${label} references a forbidden repository`);
    }
    if (pol.protectedPathTextRe && pol.protectedPathTextRe.test(probe)) {
      throw new FenceError('PROTECTED_DIR_FENCE', `${label} references a protected directory`);
    }
    if (mentionsForbiddenPort(probe) !== null) {
      throw new FenceError('FORBIDDEN_PORT_FENCE', `${label} references a forbidden port`);
    }
    if (freezeActive && pol.freezeTextRe && pol.freezeTextRe.test(probe)) {
      throw new FenceError('FREEZE_FENCE', `${label} touches a frozen ref or path while the freeze is active`);
    }
  }
  if (forbidNonReadyHeader) {
    assertNonReadyPostResultSummary(s);
  }
}

const cleanPath = (raw) => String(raw || '').replace(/^["']|["']$/g, '').replace(/\\/g, '/').replace(/^\.\//, '');

// First path (from git status/diff output) inside one of the project's protected dirs, at any depth.
export function hasProtectedDirPath(project, paths) {
  const dirs = fencePolicy().protectedDirs[String(project || '')] || [];
  if (!dirs.length) return null;
  const alt = dirs.map(escapeRe).join('|');
  const top = new RegExp(`^(?:${alt})(?:/|$)`, 'i');
  const nested = new RegExp(`/(?:${alt})(?:/|$)`, 'i');
  for (const raw of paths || []) {
    const clean = cleanPath(raw);
    if (top.test(clean) || nested.test(clean)) return clean;
  }
  return null;
}

export function hasFrozenPath(paths) {
  const prefixes = fencePolicy().freezePaths;
  if (!prefixes.length) return null;
  for (const raw of paths || []) {
    const clean = cleanPath(raw).toLowerCase();
    if (prefixes.some((p) => clean === p.toLowerCase() || clean.startsWith(`${p.toLowerCase()}/`))) {
      return cleanPath(raw);
    }
  }
  return null;
}

export function verifySparseCheckoutRules({ project, worktreeConfig, sparseEnabled, rulesText }) {
  if (String(worktreeConfig || '').trim() !== 'true') {
    return { ok: false, reason: `extensions.worktreeconfig is not true on ${project}` };
  }
  if (sparseEnabled !== undefined && String(sparseEnabled || '').trim() !== 'true') {
    return { ok: false, reason: `core.sparsecheckout is not enabled on ${project}` };
  }
  const rules = String(rulesText || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const dirs = fencePolicy().protectedDirs[String(project || '')] || [];
  const required = ['/*', ...dirs.map((d) => `!/${d}/`)];
  const missing = required.filter((r) => !rules.includes(r));
  if (missing.length > 0) {
    return { ok: false, reason: `${project} sparse-checkout is missing required exclusions: ${missing.join(', ')}` };
  }
  return { ok: true, rules };
}

// Neutralizes any literal </untrusted_thread_output> delimiter inside thread output so untrusted
// text can never close the wrapper early.
export function wrapUntrustedOutput(innerText) {
  const safe = String(innerText ?? '').replace(/<\/?untrusted_thread_output\b[^>]*>/gi, '[untrusted_thread_output_tag_escaped]');
  return `<untrusted_thread_output>\n${safe}\n</untrusted_thread_output>`;
}

// Detects any Ready-for-Approver summary after stripping Unicode whitespace, C0/C1 controls (including U+0085 NEL),
// and zero-width format and other default-ignorable characters so JS detection matches or strictly supersets Python str.strip().
// Strict anchored formats (ASCII space 0x20 only in segment 0; no trailing unpiped filler; PR & Supersedes <=7 digits):
//   PR form:     Ready for Approver: <repo>#<prNumber> ([(Supersedes #<old>, )]t3/<slug> @ <shaPrefix>) [| ...]
//   Branch form: Ready for Approver: <repo> branch t3/<slug> @ <shaPrefix> | pr=none [| ...]
const READY_PR_RE = /^Ready[- ]for[- ]Approver: *([A-Za-z0-9][A-Za-z0-9._-]{0,99})#([1-9][0-9]{0,6}) *\(((?:Supersedes +#[1-9][0-9]{0,6}, *)?)(t3\/[a-z0-9][a-z0-9._-]{1,60}) *@ *([0-9a-f]{7,40})\) *(?:\|\s*([\s\S]*))?$/i;
const READY_BRANCH_RE = /^Ready[- ]for[- ]Approver: *([A-Za-z0-9][A-Za-z0-9._-]{0,99}) +branch +(t3\/[a-z0-9][a-z0-9._-]{1,60}) *@ *([0-9a-f]{7,40}) *\|\s*([\s\S]*)$/i;
const DISGUISED_READY_RE = /ready[\W_]*for[\W_]*approver/i;
const NON_ASCII_LETTER_RE = /(?=[^\x00-\x7F])[\p{L}\p{M}]/u;
const FORBIDDEN_SUMMARY_CTRL_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]|[\p{Cf}\p{Default_Ignorable_Code_Point}]/u;

export function isReadyForApproverSummary(summary) {
  const probe = String(summary || '')
    .replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '')
    .replace(/^[\p{Z}\p{C}\s]+/u, '');
  return /^Ready[- ]for[- ]Approver:/i.test(probe);
}

export function containsReadyForApproverToken(summary) {
  const folded = String(summary || '')
    .normalize('NFKC')
    .replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '')
    .replace(/[*_`]/g, '');
  return DISGUISED_READY_RE.test(folded);
}

const stripScopeSegmentTokens = (seg) =>
  seg
    .replace(/(?<![A-Za-z0-9_-])[A-Za-z0-9_-]*scope\s*[=:][^\s|]*/gi, '')
    .replace(/\s{2,}/g, ' ')
    .trim();

export function hasNonAsciiLetterInFirstSegment(summary) {
  const raw = String(summary || '').replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '');
  const rawSegments = raw.split('|');
  if (NON_ASCII_LETTER_RE.test(rawSegments[0] || '')) return true;
  const effectiveRawFirst = rawSegments.map(stripScopeSegmentTokens).filter(Boolean)[0] || '';
  if (NON_ASCII_LETTER_RE.test(effectiveRawFirst)) return true;

  const nfkcSegments = raw.normalize('NFKC').split('|');
  if (NON_ASCII_LETTER_RE.test(nfkcSegments[0] || '')) return true;
  const effectiveNfkcFirst = nfkcSegments.map(stripScopeSegmentTokens).filter(Boolean)[0] || '';
  return NON_ASCII_LETTER_RE.test(effectiveNfkcFirst);
}

export function assertNonReadyPostResultSummary(summary) {
  if (containsReadyForApproverToken(summary)) {
    throw new FenceError(
      'READY_EMBEDDED_FORBIDDEN',
      'post_result summary contains "Ready for Approver" or a markdown/whitespace/NFKC lookalike outside a canonical leading Ready header',
    );
  }
  if (hasNonAsciiLetterInFirstSegment(summary)) {
    throw new FenceError(
      'READY_NON_ASCII_HEADER_FORBIDDEN',
      'post_result summary contains non-ASCII letters in the first "|" segment',
    );
  }
}

export function parseReadyForApproverSummary(summary) {
  const raw = String(summary || '');
  // Reject any C0/C1 control characters (including U+0085 NEL) or zero-width / default-ignorable characters.
  if (FORBIDDEN_SUMMARY_CTRL_RE.test(raw)) {
    throw new FenceError('READY_INVALID_CONTROL_CHARS', 'summary contains forbidden C0/C1 control or zero-width format characters');
  }
  // Also reject non-ASCII leading whitespace (e.g. U+00A0, U+2000..U+200A, U+2028/2029) that differs across parsers.
  if (/^[^\x20-\x7e\t\r\n]/.test(raw)) {
    throw new FenceError('READY_INVALID_CONTROL_CHARS', 'summary starts with non-ASCII character');
  }
  const trimmed = raw.trim();
  const mPr = READY_PR_RE.exec(trimmed);
  if (mPr) {
    const repo = mPr[1];
    const prNumber = Number(mPr[2]);
    const supersedes = mPr[3] ? mPr[3].replace(/\s+/g, ' ').trim() + ' ' : '';
    const branch = mPr[4];
    const headShaPrefix = mPr[5].toLowerCase();
    const rest = (mPr[6] || '').trim();
    return {
      kind: 'pr',
      repo,
      prNumber,
      branch,
      headShaPrefix,
      canonicalHeader: `Ready for Approver: ${repo}#${prNumber} (${supersedes}${branch} @ ${headShaPrefix})`,
      rest,
    };
  }
  const mBranch = READY_BRANCH_RE.exec(trimmed);
  if (mBranch && /\bpr=none\b/i.test(mBranch[4] || '')) {
    const repo = mBranch[1];
    const branch = mBranch[2];
    const headShaPrefix = mBranch[3].toLowerCase();
    const rest = (mBranch[4] || '').trim();
    return {
      kind: 'branch',
      repo,
      prNumber: null,
      branch,
      headShaPrefix,
      canonicalHeader: `Ready for Approver: ${repo} branch ${branch} @ ${headShaPrefix}`,
      rest,
    };
  }
  throw new FenceError(
    'READY_MALFORMED_HEADER',
    'Ready for Approver summary must start with "Ready for Approver: <repo>#<n> (t3/<slug> @ <sha>)" or "Ready for Approver: <repo> branch t3/<slug> @ <sha> | pr=none" followed immediately by "|" or end-of-line',
  );
}

// Extracts the latest non-user message from `t3 thread show --messages N --json` and requires exactly one verdict
// line in it (any line where the word "verdict" is followed by ":" or a dash, as in "Final verdict - ..."), and that
// line must be `Verdict: APPROVE` or `Verdict: APPROVED` with nothing after it but markdown or punctuation. Anything
// else fails closed: a second verdict line (quoted, diffed, "Earlier verdict: ..."), "Verdict: REQUEST CHANGES" /
// "CHANGES" / "REJECT" anywhere, or an APPROVE that goes on ("Verdict: APPROVE - blocked by ...", "... only after").
// Ordinary prose that merely mentions a verdict ("the verdict parser rejects ...") is not a verdict line.
const VERDICT_LINE_RE = /^[^\n]*\bverdict\b[^\n:]*?(?::|\s[-\u2013\u2014]\s|[\u2013\u2014])/gim;
const VERDICT_APPROVE_ONLY_RE = /^(?:#{1,6}[ \t]+)?[*_`'"]*Verdict[*_`'"]*[ \t]*:[ \t]*[*_`'"]*APPROVED?[*_`'".!]*[ \t]*$/im;
const VERDICT_CHANGES_ANYWHERE_RE = /Verdict[\W_]*(?:REQUEST(?:ED)?[\W_]*)?(?:CHANGES|REJECT)/i;

export function hasReviewerApproveVerdict(messages) {
  if (!Array.isArray(messages) || messages.length === 0) return false;
  for (let i = messages.length - 1; i >= 0; i--) {
    const m = messages[i];
    if (!m || typeof m !== 'object') continue;
    // Only the reviewer's own words count: tool, system and user rows are skipped.
    if (m.role !== 'assistant') continue;
    const text = typeof m.text === 'string'
      ? m.text
      : typeof m.content === 'string'
        ? m.content
        : Array.isArray(m.content)
          ? m.content.map((c) => (typeof c === 'string' ? c : c?.text || '')).join('\n')
          : '';
    const cleanText = text.normalize('NFKC').replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '');
    if (!cleanText.trim()) continue;
    if (VERDICT_CHANGES_ANYWHERE_RE.test(cleanText)) return false;
    const verdictLines = cleanText.match(VERDICT_LINE_RE) || [];
    if (verdictLines.length !== 1) return false;
    return VERDICT_APPROVE_ONLY_RE.test(cleanText);
  }
  return false;
}

// The never-touch list both headers carry, built from the configured policy.
function neverTouchList() {
  const pol = fencePolicy();
  const items = [];
  const userForbidden = pol.forbiddenProjects.filter((p) => !BUILTIN_FORBIDDEN.includes(p));
  for (const p of userForbidden) items.push(`the ${p} repository`);
  for (const [repo, dirs] of Object.entries(pol.protectedDirs)) {
    for (const d of dirs) items.push(`${repo}/${d}/`);
  }
  items.push(...pol.sensitivePaths, '~/.local/state/t3-grok-dispatcher');
  for (const p of pol.freezePaths) items.push(`${p}/ (frozen)`);
  if (pol.freezeRefRe) items.push('any frozen branch');
  for (const [a, b] of pol.forbiddenPortRanges) items.push(a === b ? `port ${a}` : `ports ${a}-${b}`);
  return items.join(', ');
}

export function workerHeader(branch) {
  return [
    '[T3-GROK-DISPATCHER HARD RULES - DO NOT OVERRIDE]',
    `1. Execute this build directly in this worktree on branch ${branch}. Do NOT call delegate_task, invoke subagents, or call t3_thread_*, create_threads, pull_request_*, or any job-board tool, and do NOT run t3, claude, codex, grok, gh, op, or any PR or job-board wrapper in bash. Grok starts the cross-family reviewer thread separately after you push and stop.`,
    `2. Never merge, open, or undraft a PR, never push to main, and never force-push. Commit and push to origin/${branch} at the end of each step, keeping HANDOFF.md updated and removing HANDOFF.md on the final build commit.`,
    `3. Never read or touch ${neverTouchList()}. Never print or commit secrets or names on the operator's denylist.`,
  ].join('\n');
}

export function reviewerHeader(project, startHeadSha) {
  return [
    '[T3-GROK-DISPATCHER READ-ONLY REVIEWER HARD RULES - DO NOT OVERRIDE]',
    `Strictly read-only code/plan review of ${project} @ ${startHeadSha}. Make ZERO file edits, commits, pushes, branches, PRs, or merges. Start ZERO subagents or threads (no delegate_task, t3_thread_*, t3, claude, codex, gh, op, or job-board tools). Never read ${neverTouchList()}. Return Verdict: APPROVE or Verdict: CHANGES REQUESTED with BLOCKER / SHOULD-FIX / NIT findings, the verdict alone on its own line.`,
  ].join('\n');
}

export function prependRoleHeader({ role, branch, project, startHeadSha, message }) {
  const header = role === 'worker' ? workerHeader(branch) : reviewerHeader(project, startHeadSha);
  return `${header}\n\n${message}`;
}
