// Narrow, stateless Streamable HTTP MCP server for Grok Bot.
// Binds strictly to 127.0.0.1 behind a Tailscale Serve door, enforces dual-layer auth
// (Tailscale-App-Capabilities + SHA-256 hashed Bearer token), and exposes 15 execFile-only tools.
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';

import { AuditLogger, sha256Hex } from './audit.mjs';
import {
  assertAllowedProject,
  assertAllowedT3Branch,
  assertBranchAndBase,
  assertCleanOptions,
  assertIdempotencyKey,
  assertNonReadyPostResultSummary,
  assertPrRefsNotFrozen,
  assertPromptFences,
  configureFences,
  FenceError,
  FORBIDDEN_PROJECTS_LIST,
  freezeConfigured,
  hasFrozenPath,
  hasProtectedDirPath,
  hasReviewerApproveVerdict,
  isNoGithubAppRepo,
  isProtectedProject,
  isReadyForApproverSummary,
  listAllowedProjects,
  parseReadyForApproverSummary,
  prependRoleHeader,
  prRefsFrozen,
  repoScope,
  verifySparseCheckoutRules,
  wrapUntrustedOutput,
} from './fences.mjs';
import {
  checkPlace,
  ENDED,
  findThread,
  GIT_UPLOAD_PACK_ARG,
  MODELS as DEFAULT_MODELS,
  parseRun,
  REPO_RE,
  scrub,
  stillRunning,
  t3Env,
  validThreadId,
  verifyBearer,
} from './shared.mjs';
import { mergeConfig, providerEntry, providerRole, setProviders } from './config.mjs';
import { BuildLedger, SingleFlightError } from './ledger.mjs';
import { NotifyWatcher } from './notify.mjs';
import { LIMITS, RateLimiter, RateLimitError } from './ratelimit.mjs';
import { RelayClient, RelayError } from './relay-client.mjs';
import { enabledProviders, SeatManager, SeatStopError } from './seats.mjs';
import { inspectLinkedWorktree } from './worktree.mjs';
import { execGitFile, runGitChecked, runGitCheckedSync } from './gitsafe.mjs';

export const VERSION = '0.1.0';
export const SERVER_NAME = 't3-grok-dispatcher';
const GITHUB_OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;

// Paths go back to Grok with the service account's home directory shown as "~", so the account name stays here.
// A "~/..." path Grok sends back is expanded the same way.
export function displayPath(p, home = os.homedir()) {
  const s = typeof p === 'string' ? p : '';
  if (!s || !home || home === '/') return s || null;
  if (s === home) return '~';
  return s.startsWith(`${home}${path.sep}`) ? `~${s.slice(home.length)}` : s;
}

export function expandHomePath(p, home = os.homedir()) {
  const s = typeof p === 'string' ? p : '';
  if (s === '~') return home;
  return s.startsWith('~/') ? path.join(home, s.slice(2)) : s;
}

// Tools that change something. Only a token with role "worker" may call them; "poster" (and any unknown or missing
// role, which verifyBearer maps to "poster") gets the read-only tools only.
export const WRITE_TOOLS = Object.freeze(new Set([
  't3_thread_start',
  't3_thread_send',
  't3_gh_pr_open',
  't3_gh_pr_comment',
  'jb_job_lifecycle',
]));

const MAX_SHOW_BYTES = 32 * 1024;

export function gitCommit(dir = path.dirname(fileURLToPath(import.meta.url))) {
  try {
    const out = String(runGitCheckedSync(dir, ['rev-parse', 'HEAD'])).trim();
    return /^[0-9a-f]{40}$/.test(out) ? out : null;
  } catch {
    return null;
  }
}

export function assertLoopbackHost(host) {
  if (host !== '127.0.0.1') {
    throw new Error(`t3-grok-dispatcher refuses to bind "${host}"; strictly 127.0.0.1 is allowed`);
  }
}

export function verifyTailscaleCapHeader(rawHeader, capKey, wantRole = 'build-manager') {
  if (typeof capKey !== 'string' || !capKey.trim()) {
    return { ok: false, reason: 'no Tailscale application capability is configured' };
  }
  if (typeof rawHeader !== 'string' || !rawHeader.trim()) {
    return { ok: false, reason: 'missing Tailscale-App-Capabilities header' };
  }
  let parsed;
  try {
    parsed = JSON.parse(rawHeader);
  } catch {
    return { ok: false, reason: 'malformed Tailscale-App-Capabilities JSON' };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, reason: 'Tailscale-App-Capabilities must be a JSON object' };
  }
  const grants = parsed[capKey];
  if (!Array.isArray(grants) || grants.length === 0) {
    return { ok: false, reason: `missing capability ${capKey}` };
  }
  let matchedRole = null;
  for (const g of grants) {
    if (!g || typeof g !== 'object' || Array.isArray(g)) continue;
    if (g.role === wantRole) {
      matchedRole = wantRole;
      break;
    }
  }
  if (!matchedRole) {
    return { ok: false, reason: `capability role is not ${wantRole}` };
  }
  return { ok: true, tailscaleCap: matchedRole };
}

export async function readBody(req, limit = LIMITS.maxBodyBytes) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) {
      throw Object.assign(new Error('body too large'), { status: 413 });
    }
    chunks.push(chunk);
  }
  if (!size) return undefined;
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function sendJson(res, status, obj, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(obj));
}

// Safe execFile wrapper: shell is ALWAYS false, env defaults to t3Env(), and stdin is piped when input !== null.
export function runExecFile(bin, args, {
  input = null,
  timeout = 30_000,
  cwd = undefined,
  env = undefined,
  envSrc = process.env,
} = {}) {
  const safeEnv = env || t3Env(envSrc);
  return new Promise((resolve, reject) => {
    const child = execFile(
      bin,
      args,
      {
        cwd,
        env: safeEnv,
        timeout,
        maxBuffer: 8 * 1024 * 1024,
        shell: false,
      },
      (error, stdout, stderr) => {
        if (error) {
          error.stdout = stdout;
          error.stderr = stderr;
          reject(error);
          return;
        }
        resolve({ stdout, stderr });
      },
    );
    if (child.stdin) {
      child.stdin.on('error', () => {});
      if (input !== null && input !== undefined) {
        child.stdin.end(String(input), 'utf8');
      } else {
        child.stdin.end();
      }
    }
  });
}

function parsePorcelainZ(bufText) {
  const tokens = String(bufText || '').split('\0').filter(Boolean);
  const paths = [];
  for (let i = 0; i < tokens.length; i++) {
    const entry = tokens[i];
    if (entry.length < 4) continue;
    const xy = entry.slice(0, 2);
    const p1 = entry.slice(3);
    paths.push(p1);
    if (xy[0] === 'R' || xy[0] === 'C') {
      // In -z mode, rename/copy adds a second NUL-terminated path token.
      if (i + 1 < tokens.length) {
        paths.push(tokens[i + 1]);
        i += 1;
      }
    }
  }
  return paths;
}

function extractMetaIds(body, extra) {
  const bMeta = body?.params?._meta;
  const eMeta = extra?._meta;
  return {
    genAiConversationId: eMeta?.['gen_ai.conversation.id'] ?? bMeta?.['gen_ai.conversation.id'] ?? null,
    genAiToolCallId: eMeta?.['gen_ai.tool.call.id'] ?? bMeta?.['gen_ai.tool.call.id'] ?? null,
  };
}

function mcpText(obj) {
  return { content: [{ type: 'text', text: typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2) }] };
}

function mcpFail(code, msg, extra = {}) {
  return {
    isError: true,
    content: [{ type: 'text', text: JSON.stringify({ ok: false, code, error: scrub(String(msg || code)), ...extra }) }],
  };
}

export function capUtf8(text, maxBytes) {
  const s = String(text || '');
  const buf = Buffer.from(s, 'utf8');
  if (buf.length <= maxBytes) return s;
  const kb = Math.max(1, Math.round(maxBytes / 1024));
  const suffix = `\n...[truncated at ${kb}KB]`;
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  let end = Math.max(0, maxBytes - suffixBytes);
  // Walk back past UTF-8 continuation bytes (10xxxxxx); because subarray(0, end) excludes buf[end],
  // stopping on the lead byte (11xxxxxx) or ASCII byte cleanly drops only the split codepoint.
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  return buf.subarray(0, Math.max(0, end)).toString('utf8') + suffix;
}

// Refusals that fail a whole t3_wake_context call instead of becoming an error field in it: fences, and a checkout
// whose git config, origin, objects or worktree record cannot be trusted.
const FAIL_CALL_CODES = new Set([
  'PROTECTED_DIR_VIOLATION', 'FREEZE_FENCE', 'GIT_REMOTE_CHANGED', 'GIT_HOOK_CONFIGURED', 'GIT_CONFIG_UNSAFE',
  'GIT_CONFIG_UNREADABLE', 'GIT_OBJECTS_INVALID', 'WORKTREE_GITDIR_INVALID',
]);

export function createGrokMcpServer(rawCfg = {}) {
  // Settings come from config.json (src/config.mjs), which the daemon checks before it gets here; tests pass the same
  // keys directly.
  if (rawCfg.policy) configureFences(rawCfg.policy);
  if (rawCfg.providers) setProviders(rawCfg.providers);
  const cfg = mergeConfig(rawCfg);
  const projectsDir = cfg.projectsDir;
  const usageRepoDir = cfg.usageRepoDir;
  const policyFile = cfg.policyFile;
  const tokensFile = cfg.tokensFile;
  const stateDir = cfg.stateDir;
  const auditFile = cfg.auditFile;
  const promptsDir = cfg.promptsDir;
  const t3Bin = cfg.t3Bin;
  const ghReadBin = cfg.ghReadBin;
  const ghPrBin = cfg.ghPrBin;
  const tailscaleBin = cfg.tailscaleBin;
  const relaySocketPath = cfg.relaySocketPath;
  const githubOwner = typeof cfg.githubOwner === 'string' && GITHUB_OWNER_RE.test(cfg.githubOwner) ? cfg.githubOwner : null;
  const freezeActive = cfg.freezeActive !== false && freezeConfigured();
  const envSrc = cfg.envSrc || process.env;
  const nowFn = cfg.now || (() => new Date());
  const commit = cfg.commit !== undefined ? cfg.commit : gitCommit();
  const allowedHosts = (Array.isArray(cfg.allowedHosts) ? cfg.allowedHosts : [])
    .map((h) => String(h).trim().toLowerCase())
    .filter(Boolean);
  const tailscaleCap = cfg.tailscaleCap;
  const tailscaleCapRole = cfg.tailscaleCapRole || 'build-manager';
  const jbModels = Array.isArray(cfg.jobboard?.models) && cfg.jobboard.models.length
    ? cfg.jobboard.models.map(String)
    : DEFAULT_MODELS;

  const ghRepoPath = (repo) => {
    if (!githubOwner) throw new FenceError('GITHUB_OWNER_UNSET', 'githubOwner is not configured');
    return `repos/${githubOwner}/${repo}`;
  };

  const audit = cfg.audit || new AuditLogger({ auditFile, promptsDir, now: nowFn });
  const ledger = cfg.ledger || new BuildLedger({ stateDir, now: nowFn });
  const ratelimit = cfg.ratelimit || new RateLimiter({
    stateDir,
    limits: cfg.limits,
    tarpitMinMs: cfg.tarpitMinMs ?? 2000,
    tarpitMaxMs: cfg.tarpitMaxMs ?? 10000,
    now: () => nowFn().getTime(),
  });
  const relay = cfg.relay || new RelayClient({ socketPath: relaySocketPath });
  // Origin URLs pinned in config, by project name. A project checkout is <projectsDir>/<name> at its realpath, which is
  // how assertAllowedProject hands it over.
  const originPins = cfg.originPins && typeof cfg.originPins === 'object' && !Array.isArray(cfg.originPins) ? cfg.originPins : {};
  const originPinFor = (dir) => {
    if (!projectsDir || !dir) return null;
    let root;
    try { root = fs.realpathSync(projectsDir); } catch { return null; }
    let resolved;
    try { resolved = fs.realpathSync(dir); } catch { resolved = path.resolve(dir); }
    if (path.dirname(resolved) !== root) return null;
    const name = path.basename(resolved);
    return Object.prototype.hasOwnProperty.call(originPins, name) && typeof originPins[name] === 'string' ? originPins[name] : null;
  };
  const seats = cfg.seats || new SeatManager({
    usageRepoDir: cfg.usageRepoDir,
    usage: cfg.usage,
    spendCaps: cfg.spendCaps,
    policyFile,
    stateDir,
    audit,
    hasRunningReserveThreadFn: () => {
      const data = ledger.loadBuilds();
      return Object.values(data.builds).some((b) =>
        !['ready_for_approver', 'failed_spawn', 'cancelled'].includes(b.state)
        && (
          (b.seat === 'reserve_seat' && b.state === 'spawning')
          || Object.values(b.threads || {}).some(
            (th) => (th.seat === 'reserve_seat' || providerRole(th.provider) === 'reserve') && stillRunning(th.status, th.activeRunId),
          )
        ));
    },
    fetchEveryMs: cfg.seatFetchEveryMs ?? 60_000,
    execGit: cfg.execUsageGit
      || (usageRepoDir ? ((args) => runGitChecked(execGitFile({ envSrc }), usageRepoDir, args, {
        // usage.originUrl, or the project pin when the usage checkout is one of the project clones.
        expectedOrigin: cfg.usage?.originUrl ?? originPinFor(usageRepoDir),
      })) : null),
    now: nowFn,
  });

  const execT3Json = async (args, { input = null, timeout = 30_000 } = {}) => {
    const { stdout } = await runExecFile(t3Bin, args, { input, timeout, envSrc });
    const parsed = parseRun(stdout);
    if (parsed) return parsed;
    return JSON.parse(stdout);
  };

  // Worktrees that passed inspectLinkedWorktree, with their checked GIT_DIR / GIT_COMMON_DIR / GIT_WORK_TREE. Git run
  // in one of them uses these instead of whatever the thread has since written into .git or its record's commondir.
  const worktreeGitEnv = new Map();
  const verifyWorktreeForGit = (worktreePath, projectPath) => {
    const res = inspectLinkedWorktree(worktreePath, projectPath);
    if (res.gitEnv) worktreeGitEnv.set(res.gitEnv.GIT_WORK_TREE, res.gitEnv);
    return res;
  };
  // Hook-key checks before and after, no outside GIT_* variables, pinned worktree env and origin (src/gitsafe.mjs).
  const execGit = async (dir, args, { timeout = 30_000 } = {}) =>
    runGitChecked(execGitFile({ envSrc, extraEnv: worktreeGitEnv.get(dir) || {}, timeout }), dir, args, { expectedOrigin: originPinFor(dir) });

  const execGhRead = async (apiPath) => {
    if (!ghReadBin) throw new FenceError('GH_WRAPPER_UNSET', 'ghReadBin is not configured');
    const { stdout } = await runExecFile(ghReadBin, [apiPath], { timeout: 30_000, envSrc });
    return JSON.parse(stdout);
  };

  // Resolve a branch's worktree path strictly from builds.json or `git worktree list --porcelain`
  // (never trusting an arbitrary caller-supplied filesystem path).
  async function resolveVerifiedWorktree(projectPath, project, branch, callerWorktreePath = null) {
    let foundPath = null;
    const build = ledger.findBuild({ project, branch });
    if (build) {
      for (const t of Object.values(build.threads || {})) {
        if (t.branch === branch && t.worktreePath && fs.existsSync(t.worktreePath)) {
          foundPath = t.worktreePath;
          break;
        }
      }
    }
    if (!foundPath) {
      const { stdout } = await execGit(projectPath, ['worktree', 'list', '--porcelain']);
      let currentWt = null;
      let currentBranch = null;
      for (const line of stdout.split('\n')) {
        if (line.startsWith('worktree ')) {
          currentWt = line.slice('worktree '.length).trim();
          currentBranch = null;
        } else if (line.startsWith('branch ')) {
          currentBranch = line.slice('branch '.length).trim().replace(/^refs\/heads\//, '');
          if (currentBranch === branch && currentWt) {
            foundPath = currentWt;
            break;
          }
        }
      }
    }
    if (!foundPath || !fs.existsSync(foundPath)) {
      throw new FenceError('WORKTREE_NOT_FOUND', `no worktree found for ${project} branch ${branch}`);
    }
    const realWt = fs.realpathSync(foundPath);
    const realProj = fs.realpathSync(projectPath);
    if (realWt === realProj || realWt.startsWith(`${realProj}${path.sep}`)) {
      throw new FenceError('WORKTREE_INSIDE_CLONE', 'refusing worktree pointing inside primary project checkout');
    }
    // Also for a path taken from builds.json: the thread may have repointed its .git since it started.
    const wtCheck = verifyWorktreeForGit(realWt, realProj);
    if (wtCheck.problem) throw new FenceError('WORKTREE_GITDIR_INVALID', wtCheck.problem);
    if (callerWorktreePath) {
      let realCaller;
      try { realCaller = fs.realpathSync(callerWorktreePath); } catch {
        throw new FenceError('WORKTREE_MISMATCH', 'caller worktreePath does not exist');
      }
      if (realCaller !== realWt) {
        throw new FenceError('WORKTREE_MISMATCH', 'caller worktreePath does not match verified branch worktree');
      }
    }
    return realWt;
  }

  async function verifyProtectedSparseCheckout(project, projectPath) {
    let wtCfg = '';
    let spCfg = '';
    let listOut = '';
    try {
      wtCfg = (await execGit(projectPath, ['config', '--bool', 'extensions.worktreeconfig'])).stdout.trim();
      spCfg = (await execGit(projectPath, ['config', '--bool', 'core.sparsecheckout'])).stdout.trim();
      listOut = (await execGit(projectPath, ['sparse-checkout', 'list'])).stdout;
    } catch (e) {
      throw new FenceError('SPARSE_CHECKOUT_MISSING', `${project} sparse-checkout check failed (git error)`);
    }
    const check = verifySparseCheckoutRules({ project, worktreeConfig: wtCfg, sparseEnabled: spCfg, rulesText: listOut });
    if (!check.ok) {
      throw new FenceError('SPARSE_CHECKOUT_MISSING', check.reason);
    }
  }

  // A reviewer worktree that is present but not a linked worktree of its own project counts as mutated; git never runs
  // in it. One that is gone (cleaned up) is reported as missing, not as a mutation.
  async function localWorktreeCheck(worktreePath, projectPath) {
    const wt = projectPath ? verifyWorktreeForGit(worktreePath, projectPath) : { problem: 'no project path', missing: false };
    if (wt.missing) return { headSha: null, dirtyCount: 0, missing: true };
    if (wt.problem) return { headSha: null, dirtyCount: 1, gitdirInvalid: true };
    const dir = wt.gitEnv.GIT_WORK_TREE;
    const headSha = (await execGit(dir, ['rev-parse', 'HEAD'])).stdout.trim();
    const { stdout: statusZ } = await execGit(dir, ['status', '--porcelain', '-z', '--untracked-files=all']);
    const dirtyPaths = parsePorcelainZ(statusZ);
    // Refs follow the record's commondir even with the pinned environment: a record changed meanwhile = mutated.
    const after = inspectLinkedWorktree(dir, projectPath);
    if (after.problem || after.gitEnv?.GIT_DIR !== wt.gitEnv.GIT_DIR) return { headSha: null, dirtyCount: 1, gitdirInvalid: true };
    return { headSha, dirtyCount: dirtyPaths.length };
  }

  async function inspectWorktreePathsFence({ project, worktreePath, baseSha = null }) {
    // Every thread can write the project's object store. Git does not re-hash objects when it diffs, so a loose object
    // copied over another (a reviewed tree in place of a changed one) would hide paths from every check below. fsck
    // re-hashes them; any error fails closed.
    try {
      await execGit(worktreePath, ['fsck', '--no-dangling', '--no-progress'], { timeout: 120_000 });
    } catch {
      throw new FenceError('GIT_OBJECTS_INVALID', `${project} repository failed git fsck; its history cannot be trusted`);
    }
    const { stdout: statusZ } = await execGit(worktreePath, ['status', '--porcelain', '-z', '--untracked-files=all']);
    const dirtyPaths = parsePorcelainZ(statusZ);
    const mustVerifyDiff = isProtectedProject(project) || freezeActive;

    let base = baseSha;
    if (!base) {
      try {
        base = (await execGit(worktreePath, ['merge-base', 'origin/main', 'HEAD'])).stdout.trim();
      } catch (e) {
        if (mustVerifyDiff) {
          throw new FenceError('DIFF_BASE_UNRESOLVABLE', `cannot resolve merge-base for ${project} fence check (git error)`);
        }
        base = null;
      }
    }
    let committedPaths = [];
    if (base && /^[0-9a-f]{7,40}$/i.test(base)) {
      try {
        const { stdout: diffZ } = await execGit(worktreePath, ['diff', '--no-renames', '--no-ext-diff', '--name-only', '-z', `${base}..HEAD`]);
        committedPaths = diffZ.split('\0').map((s) => s.trim()).filter(Boolean);
      } catch (e) {
        if (mustVerifyDiff) {
          throw new FenceError('DIFF_CHECK_FAILED', `cannot inspect committed paths for ${project} fence check (git error)`);
        }
      }
    } else if (mustVerifyDiff) {
      throw new FenceError('DIFF_BASE_UNRESOLVABLE', `missing valid base SHA for ${project} fence check`);
    }

    const allTouched = [...dirtyPaths, ...committedPaths];
    if (isProtectedProject(project)) {
      const bad = hasProtectedDirPath(project, allTouched);
      if (bad) {
        throw new FenceError('PROTECTED_DIR_VIOLATION', `${project} worktree touched a protected directory`);
      }
    }
    if (freezeActive) {
      const badDemo = hasFrozenPath(allTouched);
      if (badDemo) {
        throw new FenceError('FREEZE_FENCE', 'worktree touched a frozen path');
      }
    }
    return { dirtyPaths, committedPaths };
  }

  async function computeGitStatus({ project, branch, worktreePath = null, reviewedSha = null }) {
    const { projectPath } = assertAllowedProject(project, projectsDir);
    assertAllowedT3Branch(branch, { allowReview: true, freezeActive });
    const realWt = await resolveVerifiedWorktree(projectPath, project, branch, worktreePath);
    const build = ledger.findBuild({ project, branch });
    const { dirtyPaths } = await inspectWorktreePathsFence({
      project,
      worktreePath: realWt,
      baseSha: build?.baseSha || null,
    });

    // Query origin directly via `git ls-remote` so a forged local tracking ref cannot fake push state.
    const headSha = (await execGit(realWt, ['rev-parse', 'HEAD'])).stdout.trim();
    let originSha = null;
    try {
      const { stdout: lsOut } = await execGit(projectPath, ['ls-remote', GIT_UPLOAD_PACK_ARG, '--heads', 'origin', `refs/heads/${branch}`]);
      const remoteSha = String(lsOut || '').trim().split(/\s+/)[0] || '';
      originSha = /^[0-9a-f]{40}$/i.test(remoteSha) ? remoteSha.toLowerCase() : null;
    } catch (e) {
      // A refused checkout (origin not matching its pin, hook or unsafe config) fails the call; a network error only
      // leaves the origin head unknown.
      if (e instanceof FenceError) throw e;
      originSha = null;
    }
    if (originSha) {
      await execGit(projectPath, ['fetch', '-q', GIT_UPLOAD_PACK_ARG, '--prune', 'origin']).catch((e) => {
        if (e instanceof FenceError) throw e;
      });
    }

    let ahead = null;
    let behind = null;
    if (originSha) {
      try {
        const counts = (await execGit(realWt, ['rev-list', '--left-right', '--count', `${originSha}...HEAD`])).stdout.trim();
        const [b, a] = counts.split(/\s+/).map((n) => Number(n));
        if (Number.isFinite(a) && Number.isFinite(b)) {
          ahead = a;
          behind = b;
        }
      } catch { /* ignore */ }
    }

    let handoffTracked = false;
    try {
      await execGit(realWt, ['ls-files', '--error-unmatch', 'HANDOFF.md']);
      handoffTracked = true;
    } catch {
      handoffTracked = false;
    }
    const handoffPresent = handoffTracked || fs.existsSync(path.join(realWt, 'HANDOFF.md'));

    let sinceReviewedPaths = null;
    let reviewedIsAncestor = null;
    if (reviewedSha !== undefined && reviewedSha !== null && reviewedSha !== '') {
      if (!/^[0-9a-f]{7,40}$/i.test(String(reviewedSha))) {
        throw new FenceError('INVALID_REVIEWED_SHA', 'reviewedSha must be a 7..40-char git hex SHA');
      }
      try {
        await execGit(realWt, ['merge-base', '--is-ancestor', reviewedSha, 'HEAD']);
        reviewedIsAncestor = true;
      } catch {
        reviewedIsAncestor = false;
      }
      // --no-renames: a rename lists both its old and new path, so moving a file out of a fenced or reviewed path
      // cannot hide where it came from.
      const { stdout: revDiff } = await execGit(realWt, ['diff', '--no-renames', '--no-ext-diff', '--name-only', '-z', `${reviewedSha}..HEAD`]);
      sinceReviewedPaths = revDiff.split('\0').filter(Boolean);
    }

    // The pinned environment keeps objects, config and the index on the checked record, but git still reads refs
    // through the record's commondir: re-check the record now, and discard everything above if it changed meanwhile.
    const after = inspectLinkedWorktree(realWt, projectPath);
    if (after.problem || after.gitEnv?.GIT_DIR !== worktreeGitEnv.get(realWt)?.GIT_DIR) {
      throw new FenceError('WORKTREE_GITDIR_INVALID', 'worktree record changed while it was being checked');
    }

    // Batch dirtyPaths + sinceReviewedPaths into a single check_text call (0 calls when both are empty).
    const combinedPaths = [...dirtyPaths, ...(sinceReviewedPaths || [])];
    const guardedCombined = await relay.guardOutboundStrings(combinedPaths);
    const guardedDirty = guardedCombined.slice(0, dirtyPaths.length);
    const guardedSince = sinceReviewedPaths ? guardedCombined.slice(dirtyPaths.length) : null;

    return {
      worktreePath: displayPath(realWt),
      branch,
      headSha,
      originSha,
      ahead,
      behind,
      clean: dirtyPaths.length === 0,
      dirtyPaths: guardedDirty,
      handoffPresent,
      ...(sinceReviewedPaths !== null ? { reviewedSha, reviewedIsAncestor, sinceReviewedPaths: guardedSince } : {}),
    };
  }

  async function readGithubPr({ repo, prNumber = null, branch = null, onRedact = null }) {
    assertAllowedProject(repo);
    if (isNoGithubAppRepo(repo)) {
      return { ok: false, reason: 'not-installed' };
    }
    let num = prNumber;
    if (!num) {
      if (!branch) throw new FenceError('MISSING_PR_SELECTOR', 'provide prNumber or branch');
      assertAllowedT3Branch(branch, { allowReview: false, freezeActive });
      const list = await execGhRead(`${ghRepoPath(repo)}/pulls?state=all&head=${githubOwner}:${encodeURIComponent(branch)}`);
      const first = Array.isArray(list) ? list[0] : null;
      if (!first) return { ok: true, found: false, prNumber: null };
      num = first.number;
    }
    if (!Number.isInteger(Number(num)) || Number(num) <= 0) {
      throw new FenceError('INVALID_PR_NUMBER', 'prNumber must be a positive integer');
    }

    const pr = await execGhRead(`${ghRepoPath(repo)}/pulls/${Number(num)}`);
    assertPrRefsNotFrozen(pr, { freezeActive, prNumber: num });
    const headSha = pr?.head?.sha || null;
    const [checks, reviewsRaw, commentsRaw] = await Promise.all([
      readCheckRuns(repo, headSha),
      execGhRead(`${ghRepoPath(repo)}/pulls/${Number(num)}/reviews`).catch(() => []),
      execGhRead(`${ghRepoPath(repo)}/issues/${Number(num)}/comments`).catch(() => []),
    ]);

    const { ciRollup, failedChecks } = checks;

    // Scrub whole review bodies BEFORE slicing to 500 chars, and batch-guard reviews + failedChecks together.
    const rawReviewList = Array.isArray(reviewsRaw) ? reviewsRaw : [];
    const preScrubbedBodies = rawReviewList.map((rv) => scrub(String(rv?.body || '')).slice(0, 500));
    const logins = rawReviewList.map((rv) => scrub(String(rv?.user?.login || 'unknown')));
    const tail = [pr.html_url || '', pr.merged_by?.login ? scrub(String(pr.merged_by.login)) : ''];
    const guardedAll = await relay.guardOutboundStrings([...preScrubbedBodies, ...failedChecks, ...logins, ...tail], { onRedact });
    const nB = preScrubbedBodies.length;
    const nF = failedChecks.length;
    const guardedReviewBodies = guardedAll.slice(0, nB);
    const guardedFailed = guardedAll.slice(nB, nB + nF);
    const guardedLogins = guardedAll.slice(nB + nF, nB + nF + logins.length);
    const [guardedUrl, guardedMergedBy] = guardedAll.slice(nB + nF + logins.length);

    const reviews = rawReviewList.map((rv, idx) => ({
      user: guardedLogins[idx],
      state: String(rv?.state || ''),
      submittedAt: rv?.submitted_at || null,
      commitId: rv?.commit_id || null,
      body: guardedReviewBodies[idx],
    }));

    const comments = Array.isArray(commentsRaw) ? commentsRaw : [];
    const hasReadyComment = comments.some((c) => /Handoff:\s*Ready for Approver\b/i.test(String(c?.body || '')));

    return {
      ok: true,
      found: true,
      prNumber: Number(pr.number),
      url: guardedUrl || null,
      state: pr.merged ? 'merged' : String(pr.state || 'open'),
      merged: Boolean(pr.merged),
      draft: Boolean(pr.draft),
      headSha,
      baseRef: pr.base?.ref || null,
      headRef: pr.head?.ref || null,
      headRepo: pr.head?.repo?.full_name || null,
      ciRollup,
      failedChecks: guardedFailed,
      reviews,
      hasReadyComment,
      mergedBy: guardedMergedBy || null,
    };
  }

  // Check runs for one commit. Any failure to read them (permissions, rate limit, a page that does not hold every run)
  // is "unknown", never "no checks": the Ready gate refuses unknown CI.
  async function readCheckRuns(repo, headSha) {
    if (typeof headSha !== 'string' || !/^[0-9a-f]{40}$/i.test(headSha)) return { ciRollup: 'unknown', failedChecks: [] };
    let raw;
    try {
      raw = await execGhRead(`${ghRepoPath(repo)}/commits/${headSha}/check-runs?per_page=100`);
    } catch {
      return { ciRollup: 'unknown', failedChecks: [] };
    }
    const runs = Array.isArray(raw?.check_runs) ? raw.check_runs : null;
    if (!runs || (Number.isInteger(raw?.total_count) && raw.total_count > runs.length)) {
      return { ciRollup: 'unknown', failedChecks: [] };
    }
    const failedChecks = [];
    let anyPending = false;
    for (const r of runs) {
      if (r.status !== 'completed') anyPending = true;
      else if (!['success', 'neutral', 'skipped'].includes(String(r.conclusion || '').toLowerCase())) {
        failedChecks.push(String(r.name || 'unnamed-check'));
      }
    }
    const ciRollup = runs.length === 0 ? 'no-checks' : failedChecks.length > 0 ? 'fail' : anyPending ? 'pending' : 'green';
    return { ciRollup, failedChecks };
  }

  // Lightweight 2-call PR CI + merge poller for notify.mjs (skipping reviews & comments endpoints
  // and relay check_text so a PR stuck for 4h stays within a small GitHub call budget).
  async function pollGithubPrCi({ repo, prNumber }) {
    assertAllowedProject(repo);
    if (isNoGithubAppRepo(repo)) return { ok: false, reason: 'not-installed' };
    const num = Number(prNumber);
    if (!Number.isInteger(num) || num <= 0) return { ok: false, reason: 'invalid-pr' };

    const pr = await execGhRead(`${ghRepoPath(repo)}/pulls/${num}`);
    if (freezeActive && prRefsFrozen(pr)) {
      return { ok: false, reason: 'freeze-fenced' };
    }
    const merged = Boolean(pr?.merged);
    const state = merged ? 'merged' : String(pr?.state || 'open');
    const headSha = pr?.head?.sha || null;
    const mergedBy = pr?.merged_by?.login ? scrub(String(pr.merged_by.login)) : null;

    if (merged || state !== 'open' || !headSha) {
      return { ok: true, prNumber: num, state, merged, headSha, ciRollup: null, mergedBy };
    }

    const { ciRollup } = await readCheckRuns(repo, headSha);
    return { ok: true, prNumber: num, state, merged, headSha, ciRollup, mergedBy };
  }

  // One build-changing call at a time: t3_thread_start, t3_thread_send and jb_job_lifecycle share this queue, so a
  // send or start can never land while a Ready post is being verified, posted and recorded.
  let readyChain = Promise.resolve();
  const withReadyLock = (fn) => {
    const next = readyChain.then(fn, fn);
    readyChain = next.catch(() => {});
    return next;
  };
  const serializedWithReady = (fn) => (args, ctx) => withReadyLock(() => fn(args, ctx));

  const notify = cfg.notify || new NotifyWatcher({
    ledger,
    seats,
    audit,
    relay,
    ratelimit,
    stateDir,
    watermarkIso: cfg.watermarkIso || null,
    t3Bin,
    tailscaleBin,
    botHostPrefix: cfg.botHostPrefix,
    botTag: cfg.botTag,
    caller: cfg.jobboard?.caller,
    alertRepo: cfg.jobboard?.alertRepo || null,
    mergeApprovers: cfg.mergeApprovers,
    readPrFn: ({ repo, prNumber }) => readGithubPr({ repo, prNumber }),
    pollPrCiFn: ({ repo, prNumber }) => pollGithubPrCi({ repo, prNumber }),
    localWorktreeCheckFn: (wt, proj) => localWorktreeCheck(wt, proj),
    watchedProjects: cfg.watchedProjects || [],
    listWatchedProjectsFn: () => listAllowedProjects(projectsDir).map((p) => path.join(projectsDir, p.project)),
    execT3: cfg.execNotifyT3 || null,
    execTailscale: cfg.execTailscale || null,
    now: nowFn,
  });

  // Error text going back to Grok or into the audit log. Errors this server builds itself (fences, seat stops, rate
  // limits, relay refusals) hold no outside text beyond what already passed the inbound guard; any other error (a
  // child process's stderr inside execFile's message, a gh-read or job board failure) goes through the relay guard.
  const OWN_ERRORS = [FenceError, SeatStopError, RateLimitError, RelayError, SingleFlightError];
  async function guardedErrorText(e, onRedact = null) {
    const text = scrub(String(e?.message || e || 'error'));
    if (OWN_ERRORS.some((cls) => e instanceof cls)) return text;
    try {
      return (await relay.guardOutboundText(text, { onRedact })).text;
    } catch {
      return '[withheld]';
    }
  }

  // The day's alert rows in a seat-usage reading quote thread-reported providers/models and GitHub logins: guard the
  // strings before they go to Grok (one relay call for the whole batch, none when there are no alerts).
  async function guardUsageAlerts(usage, onRedact = null) {
    const fields = {
      unledgeredThreadAlerts: ['threadId', 'reason', 'provider', 'model'],
      unauthorizedMergeAlerts: ['reason', 'project', 'branch'],
    };
    const slots = [];
    for (const [list, keys] of Object.entries(fields)) {
      for (const row of Array.isArray(usage?.[list]) ? usage[list] : []) {
        for (const k of keys) if (typeof row?.[k] === 'string') slots.push([row, k]);
      }
    }
    if (slots.length === 0) return usage;
    const guarded = await relay.guardOutboundStrings(slots.map(([row, k]) => row[k]), { onRedact });
    slots.forEach(([row, k], i) => { row[k] = guarded[i]; });
    return usage;
  }

  function buildMcp({ caller, tailscaleCap, reqBody }) {
    const server = new McpServer({ name: SERVER_NAME, version: VERSION });

    const withToolAudit = (toolName, handler) => async (args = {}, extra = {}) => {
      const startedMs = nowFn().getTime();
      const reqId = crypto.randomUUID();
      const { genAiConversationId, genAiToolCallId } = extractMetaIds(reqBody, extra);
      const auditBase = {
        reqId,
        idempotencyKey: args?.idempotencyKey ?? null,
        genAiConversationId,
        genAiToolCallId,
        caller: caller.machine,
        tailscaleCap,
        tool: toolName,
        project: args?.project ?? args?.repo ?? null,
        branch: args?.branch ?? null,
        role: args?.role ?? null,
        provider: args?.provider ?? null,
        model: args?.model ?? null,
        options: Array.isArray(args?.options) ? args.options : null,
        seatReason: args?.seatReason ?? null,
      };

      let inboundGuardPassed = false;
      const markInboundClean = () => {
        inboundGuardPassed = true;
      };

      const logRedact = (kind) => {
        audit.write({
          ...auditBase,
          decision: 'redact',
          alert: 'GUARD_REDACT',
          reason: `outbound ${toolName} text withheld by ${kind} guard`,
          durationMs: nowFn().getTime() - startedMs,
        });
      };

      try {
        if (WRITE_TOOLS.has(toolName) && caller.role !== 'worker') {
          throw new FenceError('ROLE_FORBIDDEN', `token role "${scrub(String(caller.role))}" may not call ${toolName}`);
        }
        ratelimit.checkAndRecordRead(toolName);
        const out = await handler(args, { reqId, auditBase, logRedact, markInboundClean });
        const auditExtra = out?._audit || {};
        if (out && typeof out === 'object' && '_audit' in out) delete out._audit;
        audit.write({
          ...auditBase,
          ...auditExtra,
          decision: 'allow',
          reason: null,
          durationMs: nowFn().getTime() - startedMs,
        });
        return mcpText(out);
      } catch (e) {
        const code = e.code || 'TOOL_ERROR';
        const errText = await guardedErrorText(e, logRedact);
        const redactCallerFields = !inboundGuardPassed || code === 'DENYLIST_REFUSED' || code === 'SECRET_REFUSED';
        const safeDenyBase = redactCallerFields
          ? {
            ...auditBase,
            idempotencyKey: auditBase.idempotencyKey ? '[REDACTED_PRE_GUARD_DENY]' : null,
            project: auditBase.project ? '[REDACTED_PRE_GUARD_DENY]' : null,
            branch: auditBase.branch ? '[REDACTED_PRE_GUARD_DENY]' : null,
            provider: auditBase.provider ? '[REDACTED_PRE_GUARD_DENY]' : null,
            model: auditBase.model ? '[REDACTED_PRE_GUARD_DENY]' : null,
            options: null,
            seatReason: auditBase.seatReason ? '[REDACTED_PRE_GUARD_DENY]' : null,
          }
          : auditBase;
        audit.write({
          ...safeDenyBase,
          ...(e.details?.usage ? {
            primaryPctAtStart: {
              fiveHour: e.details.usage.primary?.fiveHour ?? null,
              weeklyAll: e.details.usage.primary?.weeklyAll ?? null,
              weeklyFable: e.details.usage.primary?.weeklyFable ?? null,
              stale: e.details.usage.primary?.stale ?? true,
            },
            reservePctAtStart: {
              fiveHour: e.details.usage.reserve?.fiveHour ?? null,
              weeklyAll: e.details.usage.reserve?.weeklyAll ?? null,
              weeklyFable: e.details.usage.reserve?.weeklyFable ?? null,
              stale: e.details.usage.reserve?.stale ?? true,
            },
            spendTelemetry: e.details.usage.spendTelemetry ?? null,
          } : {}),
          decision: 'deny',
          reason: `${code}: ${errText}`,
          durationMs: nowFn().getTime() - startedMs,
        });
        return mcpFail(code, errText, e.existingThreadId ? { existingThreadId: e.existingThreadId } : {});
      }
    };

    // 1. t3_whoami
    server.registerTool('t3_whoami', {
      title: 'Dispatcher identity & policy',
      description: 'Returns server version, commit, caller, enabled provider instances/model hints, allowed projects, rate-limit counters, active thread count, and relay denylist confirmation.',
      inputSchema: {},
      annotations: { readOnlyHint: true },
    }, withToolAudit('t3_whoami', async () => {
      const relayHealth = await relay.healthCheck();
      const pol = enabledProviders(policyFile);
      if (!pol.ok) throw new SeatStopError('POLICY_UNREADABLE', pol.reason);
      return {
        version: VERSION,
        commit,
        caller: caller.machine,
        callerRole: caller.role,
        tailscaleCap,
        enabledProviders: pol.providers,
        allowedProjects: await (async () => {
          const list = listAllowedProjects(projectsDir);
          const names = await relay.guardOutboundStrings(list.map((p) => p.project));
          return list.map((p, i) => ({ ...p, project: names[i] }));
        })(),
        forbiddenProjects: await relay.guardOutboundStrings(FORBIDDEN_PROJECTS_LIST()),
        rateLimits: ratelimit.snapshot(),
        activeThreadCount: ledger.countActiveThreads(),
        denylistLoaded: relayHealth.denylistLoaded,
      };
    }));

    // 2. t3_seat_usage
    server.registerTool('t3_seat_usage', {
      title: 'Claude seat usage, staleness, 90% stops & today telemetry',
      description: 'Reads the primary and reserve seat readings from the usage repository (60s cache, 150m staleness, ignoring expired resetsAt <= now) plus today start counts, alerts, and QUOTA hits.',
      inputSchema: {},
      annotations: { readOnlyHint: true },
    }, withToolAudit('t3_seat_usage', async (args, { logRedact }) => guardUsageAlerts(await seats.readUsage({ nowDate: nowFn() }), logRedact)));

    // 3. t3_wake_context
    server.registerTool('t3_wake_context', {
      title: 'Single-call wake context bundle',
      description: 'Resolves an eventId (or buildId / branch) from events.json + builds.json and returns event details, build row, seat usage, git status, latest thread state, open Revise brief, and PR rollup in one call.',
      inputSchema: {
        eventId: z.string().optional(),
        buildId: z.string().optional(),
        branch: z.string().optional(),
      },
      annotations: { readOnlyHint: true },
    }, withToolAudit('t3_wake_context', async (args, { logRedact }) => {
      if (!args.eventId && !args.buildId && !args.branch) {
        throw new FenceError('MISSING_WAKE_SELECTOR', 'provide eventId, buildId, or branch');
      }
      const event = ledger.lookupEvent({
        eventId: args.eventId || null,
        buildId: args.buildId || null,
        branch: args.branch || null,
      }, nowFn());
      const build = ledger.findBuild({
        buildId: args.buildId || (event?.buildId && event.buildId !== 'none' ? event.buildId : null),
        branch: args.branch || event?.branch || null,
        project: event?.project || null,
      });

      const seatUsage = await guardUsageAlerts(await seats.readUsage({ nowDate: nowFn() }), logRedact);

      let gitStatus = null;
      if (build?.project && build?.branch) {
        gitStatus = await computeGitStatus({
          project: build.project,
          branch: build.branch,
          reviewedSha: build.reviewedSha || null,
        }).catch((e) => {
          if (FAIL_CALL_CODES.has(e.code)) throw e;
          return guardedErrorText(e, logRedact).then((error) => ({ error }));
        });
      }

      let thread = null;
      const targetThreadId = event?.threadId || build?.workerThreadId || null;
      const targetProj = build?.project || event?.project || null;
      if (targetThreadId && validThreadId(targetThreadId) && targetProj) {
        try {
          const { name: projName, projectPath: projPath } = assertAllowedProject(targetProj, projectsDir);
          const shown = await execT3Json(['thread', 'show', targetThreadId, '--messages', '2', '--json']);
          const st = shown?.thread;
          if (!st || !st.worktreePath) throw new FenceError('MISSING_WORKTREE', 'thread reported no worktreePath');
          assertAllowedT3Branch(String(st.branch || ''), { allowReview: true, freezeActive });
          const verifiedWt = await resolveVerifiedWorktree(projPath, projName, st.branch, st.worktreePath);
          if (isProtectedProject(projName) || freezeActive) {
            await inspectWorktreePathsFence({
              project: projName,
              worktreePath: verifiedWt,
              baseSha: build?.baseSha || null,
            });
          }
          const rawMsgs = JSON.stringify(shown?.messages || []);
          const guarded = await relay.guardOutboundText(rawMsgs, { onRedact: logRedact });
          thread = {
            threadId: targetThreadId,
            status: st.status || null,
            activeRunId: st.activeRunId || null,
            provider: st.providerInstanceId || null,
            model: st.model || null,
            messages: wrapUntrustedOutput(capUtf8(guarded.text, 8192)),
          };
        } catch (e) {
          if (FAIL_CALL_CODES.has(e.code)) throw e;
          thread = { threadId: targetThreadId, error: await guardedErrorText(e, logRedact) };
        }
      }

      let reviseJob = null;
      const jobId = event?.jobId || (event?.event === 'job.revise_queued' ? build?.jobId : null);
      if (jobId) {
        reviseJob = await relay.jbCall('job_status', { id: jobId })
          .catch(async (e) => ({ error: await guardedErrorText(e, logRedact) }));
      }

      let pr = null;
      const prNum = event?.prNumber ?? build?.prNumber ?? null;
      const prRepo = event?.project || build?.project || null;
      if (prNum && prRepo && !isNoGithubAppRepo(prRepo)) {
        pr = await readGithubPr({ repo: prRepo, prNumber: prNum, onRedact: logRedact })
          .catch(async (e) => ({ error: await guardedErrorText(e, logRedact) }));
      }

      let buildRow = build ? ledger.projectRow(build) : null;
      if (buildRow) {
        const [alertText, prUrl] = await relay.guardOutboundStrings([buildRow.unledgeredAlert || '', buildRow.prUrl || ''], { onRedact: logRedact });
        buildRow = { ...buildRow, unledgeredAlert: buildRow.unledgeredAlert ? alertText : null, prUrl: buildRow.prUrl ? prUrl : null };
      }

      return {
        event,
        build: buildRow,
        seatUsage,
        gitStatus,
        thread,
        reviseJob,
        pr,
      };
    }));

    // 4. t3_build_list
    server.registerTool('t3_build_list', {
      title: 'List ledgered builds',
      description: 'Returns in-flight (or all) rows from builds.json for 4-hour reconciliation sweeps.',
      inputSchema: {
        activeOnly: z.boolean().optional(),
      },
      annotations: { readOnlyHint: true },
    }, withToolAudit('t3_build_list', async (args, { logRedact }) => {
      const rows = ledger.listRows({ activeOnly: args.activeOnly !== false });
      // Alert text and PR URLs pass the guard in one batch (a thread or GitHub may have put a denylisted name there).
      const guarded = await relay.guardOutboundStrings(rows.flatMap((r) => [r.unledgeredAlert || '', r.prUrl || '']), { onRedact: logRedact });
      return {
        builds: rows.map((r, i) => ({
          ...r,
          unledgeredAlert: r.unledgeredAlert ? guarded[2 * i] : null,
          prUrl: r.prUrl ? guarded[2 * i + 1] : null,
        })),
      };
    }));

    // 5. t3_thread_list
    server.registerTool('t3_thread_list', {
      title: 'List T3 threads in an allowed project',
      description: 'Wraps t3 thread list --project <project> --json, filtering status and slicing limit (1..50, default 20) with secret & denylist scrubbing.',
      inputSchema: {
        project: z.string(),
        status: z.string().optional(),
        limit: z.number().int().min(1).max(50).optional(),
      },
      annotations: { readOnlyHint: true },
    }, withToolAudit('t3_thread_list', async (args, { logRedact }) => {
      const { projectPath } = assertAllowedProject(args.project, projectsDir);
      const raw = await execT3Json(['thread', 'list', '--project', projectPath, '--json']);
      let rows = Array.isArray(raw) ? raw : Array.isArray(raw?.threads) ? raw.threads : [];
      if (args.status) {
        const want = args.status.toLowerCase();
        rows = rows.filter((t) => {
          const st = String(t?.status || '');
          if (want === 'active') return stillRunning(st, t?.activeRunId);
          if (want === 'ended') return ENDED.test(st) && !t?.activeRunId;
          return st.toLowerCase() === want;
        });
      }
      const limit = args.limit ?? 20;
      const sliced = rows.slice(0, limit);
      const guardedTitles = await relay.guardOutboundStrings(sliced.map((t) => String(t?.title || '')), { onRedact: logRedact });
      const threads = sliced.map((t, idx) => ({
        threadId: t.threadId ?? t.id,
        title: guardedTitles[idx],
        status: t.status ?? null,
        createdAt: t.createdAt ?? null,
        updatedAt: t.updatedAt ?? null,
      }));
      return { count: threads.length, threads };
    }));

    // 6. t3_thread_show
    server.registerTool('t3_thread_show', {
      title: 'Show T3 thread state and latest messages',
      description: 'Wraps t3 thread show <threadId> --messages <0..10> --json (32 KB cap), enforcing allowed project/branch, protected-directory git checks, scrub(), denylist guard, and <untrusted_thread_output> delimiters.',
      inputSchema: {
        threadId: z.string(),
        project: z.string(),
        messages: z.number().int().min(0).max(10).optional(),
      },
      annotations: { readOnlyHint: true },
    }, withToolAudit('t3_thread_show', async (args, { logRedact }) => {
      if (!validThreadId(args.threadId)) throw new FenceError('INVALID_THREAD_ID', 'invalid T3 threadId');
      const { name: projectName, projectPath } = assertAllowedProject(args.project, projectsDir);
      const msgCount = args.messages ?? 3;

      const shown = await execT3Json(['thread', 'show', args.threadId, '--messages', String(msgCount), '--json']);
      const t = shown?.thread;
      if (!t || typeof t !== 'object') {
        throw new FenceError('THREAD_NOT_FOUND', `thread ${args.threadId} returned no thread record`);
      }

      // Verify thread belongs to an allowed t3/* branch and belongs to this project.
      assertAllowedT3Branch(String(t.branch || ''), { allowReview: true, freezeActive });
      if (!t.worktreePath) {
        throw new FenceError('MISSING_WORKTREE', `thread ${args.threadId} reported no worktreePath`);
      }
      if (t.project) {
        let realThreadProj = null;
        try { realThreadProj = fs.realpathSync(t.project); } catch { realThreadProj = null; }
        if (!realThreadProj || realThreadProj !== fs.realpathSync(projectPath)) {
          throw new FenceError('THREAD_PROJECT_MISMATCH', `thread ${args.threadId} project path does not match ${projectName}`);
        }
      }
      const ledgerRec = ledger.findThreadRecord(args.threadId);
      if (ledgerRec && ledgerRec.build.project !== projectName) {
        throw new FenceError('THREAD_PROJECT_MISMATCH', `thread ${args.threadId} belongs to ${ledgerRec.build.project}, not ${projectName}`);
      }
      const verifiedWt = await resolveVerifiedWorktree(projectPath, projectName, t.branch, t.worktreePath);

      if (isProtectedProject(projectName) || freezeActive) {
        await inspectWorktreePathsFence({
          project: projectName,
          worktreePath: verifiedWt,
          baseSha: ledgerRec?.build?.baseSha || null,
        });
      }

      // Scrub whole BEFORE capping at 32 KB so a cut never splits a secret token, and batch messages + error into 1 check_text call.
      const serializedMsgs = JSON.stringify(shown?.messages || [], null, 2);
      const rawErr = shown?.error ? String(shown.error) : '';
      const guardedBatch = await relay.guardOutboundStrings(rawErr ? [serializedMsgs, rawErr] : [serializedMsgs], {
        onRedact: logRedact,
      });
      const guardedMsgs = guardedBatch[0];
      const errGuarded = rawErr ? guardedBatch[1] : null;

      const makeEnvelope = (innerText) => ({
        thread: {
          threadId: t.threadId ?? args.threadId,
          project: projectName,
          branch: t.branch,
          worktreePath: displayPath(verifiedWt),
          status: t.status ?? null,
          activeRunId: t.activeRunId ?? null,
          provider: t.providerInstanceId ?? t.provider ?? null,
          model: t.model ?? null,
        },
        error: errGuarded,
        output: wrapUntrustedOutput(innerText),
      });

      const fullEnvelope = makeEnvelope(guardedMsgs);
      if (Buffer.byteLength(JSON.stringify(fullEnvelope, null, 2), 'utf8') <= MAX_SHOW_BYTES) {
        return fullEnvelope;
      }
      // Shrink inner text accounting for JSON escaping until total serialized JSON <= 32 KB.
      let budget = Math.max(512, MAX_SHOW_BYTES - Buffer.byteLength(JSON.stringify(makeEnvelope(''), null, 2), 'utf8') - 128);
      let candidate = makeEnvelope(capUtf8(guardedMsgs, budget));
      while (budget > 256 && Buffer.byteLength(JSON.stringify(candidate, null, 2), 'utf8') > MAX_SHOW_BYTES) {
        budget = Math.floor(budget * 0.8);
        candidate = makeEnvelope(capUtf8(guardedMsgs, budget));
      }
      return candidate;
    }));

    // 7. t3_git_status
    server.registerTool('t3_git_status', {
      title: 'Read-only git status for an allowed t3/* worktree',
      description: 'Runs read-only git status/rev-parse/diff in the verified worktree without exposing file contents.',
      inputSchema: {
        project: z.string(),
        branch: z.string(),
        worktreePath: z.string().optional(),
        reviewedSha: z.string().optional(),
      },
      annotations: { readOnlyHint: true },
    }, withToolAudit('t3_git_status', async (args) => computeGitStatus({
      project: args.project,
      branch: args.branch,
      worktreePath: args.worktreePath ? expandHomePath(args.worktreePath) : null,
      reviewedSha: args.reviewedSha || null,
    })));

    // 8. t3_thread_start
    server.registerTool('t3_thread_start', {
      title: 'Start a worker or read-only reviewer T3 thread',
      description: 'Single-flight locked, rate-limited, 90%-bar checked async t3 thread start (--worktree, stdin prompt, prepended hard-lines header, zero --base-dir/--output-schema).',
      inputSchema: {
        project: z.string(),
        branch: z.string(),
        baseRef: z.string(),
        role: z.enum(['worker', 'reviewer']),
        provider: z.string(),
        model: z.string(),
        options: z.array(z.string()).max(8).optional(),
        title: z.string().min(3).max(120),
        message: z.string().min(1).max(60000),
        idempotencyKey: z.string(),
        seatReason: z.string().min(3).max(300),
        jobId: z.string().optional(),
      },
      annotations: { readOnlyHint: false },
    }, withToolAudit('t3_thread_start', serializedWithReady(async (args, { reqId, markInboundClean }) => {
      assertIdempotencyKey(args.idempotencyKey);
      const { name: projectName, projectPath } = assertAllowedProject(args.project, projectsDir);
      assertBranchAndBase({ role: args.role, branch: args.branch, baseRef: args.baseRef, freezeActive });
      const cleanOpts = assertCleanOptions(args.options || []);
      const cleanTitle = args.title.replace(/\s+/g, ' ').trim();

      // Check all caller-controlled strings (including provider, model, branch, baseRef, idempotencyKey, jobId, options)
      // against compiled fences + t3-grok-relay check_text BEFORE prepending role header!
      const allStartInbound = [
        projectName,
        args.provider,
        args.model,
        args.branch,
        args.baseRef,
        cleanTitle,
        args.message,
        args.seatReason,
        args.idempotencyKey,
        args.jobId || '',
        ...cleanOpts,
      ].join('\n');
      assertPromptFences(cleanTitle, { freezeActive, label: 'title' });
      assertPromptFences(args.message, { freezeActive, label: 'message' });
      assertPromptFences(args.seatReason, { freezeActive, label: 'seatReason' });
      assertPromptFences(`${args.branch}\n${args.baseRef}\n${args.provider}\n${args.model}\n${args.idempotencyKey}\n${args.jobId || ''}\n${cleanOpts.join('\n')}`, {
        freezeActive,
        label: 'metadata',
      });
      await relay.assertInboundClean(allStartInbound, 't3_thread_start input');
      markInboundClean();

      // Fast-path idempotency replay before seat/rate checks.
      const fastReplay = ledger.getIdempotent(args.idempotencyKey);
      if (fastReplay && fastReplay.kind === 'start') {
        return {
          buildId: fastReplay.buildId,
          threadId: fastReplay.threadId,
          branch: fastReplay.branch,
          baseSha: fastReplay.baseSha,
          headSha: fastReplay.headSha,
          worktreePath: displayPath(fastReplay.worktreePath),
          seat: fastReplay.seat,
          provider: fastReplay.provider,
          model: fastReplay.model,
          idempotentReplay: true,
          _audit: {
            idempotentReplay: true,
            seat: fastReplay.seat,
            threadId: fastReplay.threadId,
            promptSha256: sha256Hex(args.message),
            promptChars: args.message.length,
          },
        };
      }

      if (isProtectedProject(projectName)) {
        await verifyProtectedSparseCheckout(projectName, projectPath);
      }

      const seatCheck = await seats.checkSeatAllowed({
        provider: args.provider,
        model: args.model,
        nowDate: nowFn(),
      });

      return ledger.withLock(async () => {
        const data = ledger.loadBuilds();
        const replay = data.idempotency[args.idempotencyKey];
        if (replay && replay.kind === 'start') {
          return {
            buildId: replay.buildId,
            threadId: replay.threadId,
            branch: replay.branch,
            baseSha: replay.baseSha,
            headSha: replay.headSha,
            worktreePath: displayPath(replay.worktreePath),
            seat: replay.seat,
            provider: replay.provider,
            model: replay.model,
            idempotentReplay: true,
            _audit: {
              idempotentReplay: true,
              seat: replay.seat,
              threadId: replay.threadId,
              primaryPctAtStart: seatCheck.primaryPctAtStart,
              reservePctAtStart: seatCheck.reservePctAtStart,
              spendTelemetry: seatCheck.spendTelemetry,
              promptSha256: sha256Hex(args.message),
              promptChars: args.message.length,
            },
          };
        }

        const listThreads = (proj) => {
          const p = proj === projectName ? projectPath : assertAllowedProject(proj, projectsDir).projectPath;
          return execT3Json(['thread', 'list', '--project', p, '--json']);
        };
        const showThread = (tid) => execT3Json(['thread', 'show', tid, '--messages', '0', '--json']);

        await ledger.sweepOrphanedSpawns({
          data,
          project: projectName,
          listThreads,
          showThread,
          onAdopt: ({
            build: adoptedBuild,
            threadId: adoptedTid,
            adoptedRole,
            adoptedProvider,
            adoptedModel,
            adoptedSeat,
            violation,
            reason,
            idemKey,
          }) => {
            const prov = adoptedProvider || adoptedBuild.provider;
            const mod = adoptedModel || adoptedBuild.model;
            const st = adoptedSeat || adoptedBuild.seat;
            if (!adoptedBuild.startCounted) {
              ratelimit.recordThreadStart({ provider: prov, model: mod });
              adoptedBuild.startCounted = true;
            }
            audit.write({
              caller: caller.machine,
              tailscaleCap,
              idempotencyKey: idemKey,
              tool: 't3_thread_start',
              project: adoptedBuild.project,
              branch: adoptedBuild.branch,
              role: adoptedRole || adoptedBuild.role,
              seat: st,
              provider: prov,
              model: mod,
              threadId: adoptedTid,
              decision: violation ? 'deny' : 'allow',
              reason: violation ? reason : 'adopted post-timeout/crash spawn',
            });
          },
          nowDate: nowFn(),
        });

        // Re-check idempotency in case sweepOrphanedSpawns just adopted this key!
        if (data.idempotency[args.idempotencyKey]?.kind === 'start') {
          const adopted = data.idempotency[args.idempotencyKey];
          return {
            ...adopted,
            worktreePath: displayPath(adopted.worktreePath),
            idempotentReplay: true,
            _audit: { idempotentReplay: true, seat: adopted.seat, threadId: adopted.threadId },
          };
        }

        const parentBranch = args.role === 'reviewer' ? args.baseRef.replace(/^origin\//, '') : null;
        const { activeGrokThreads } = await ledger.inspectLiveThreads({
          data,
          project: projectName,
          branch: args.branch,
          parentBranch,
          listThreads,
          showThread,
        });

        ratelimit.checkThreadStart({
          provider: args.provider,
          model: args.model,
          activeLiveThreads: activeGrokThreads,
        });

        // Fetch origin & resolve baseRef to exact commit SHA.
        await execGit(projectPath, ['fetch', '-q', GIT_UPLOAD_PACK_ARG, 'origin']);
        let baseSha;
        try {
          baseSha = (await execGit(projectPath, ['rev-parse', '--verify', `${args.baseRef}^{commit}`])).stdout.trim();
        } catch {
          throw new FenceError('BASE_REF_NOT_FOUND', `could not resolve ${args.baseRef} in ${projectName}`);
        }

        const taggedTitle = `[idem:${args.idempotencyKey}] ${cleanTitle}`.slice(0, 140);
        const nowIso = nowFn().toISOString();

        // Find active non-terminal parent build (for reviewer) or allocate new build row, marking state:"spawning" on disk before execFile.
        let targetBuild = parentBranch
          ? Object.values(data.builds)
            .filter((b) => b.project === projectName && b.branch === parentBranch && !['failed_spawn', 'cancelled', 'ready_for_approver'].includes(b.state))
            .sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')))[0] || null
          : null;
        const createdNewBuild = !targetBuild;
        const previousBuildState = targetBuild ? targetBuild.state : null;

        if (!targetBuild) {
          const buildId = ledger.nextBuildId(data, nowFn());
          targetBuild = {
            buildId,
            project: projectName,
            projectPath,
            branch: args.branch,
            baseRef: args.baseRef,
            baseSha,
            headSha: baseSha,
            startHeadSha: args.role === 'reviewer' ? baseSha : null,
            reviewTargetSha: args.role === 'reviewer' ? baseSha : null,
            reviewedSha: null,
            workerThreadId: null,
            reviewerThreadIds: [],
            activeBranchLock: args.branch,
            role: args.role,
            seat: seatCheck.seat,
            provider: args.provider,
            model: args.model,
            state: 'spawning',
            prNumber: null,
            prUrl: null,
            jobId: args.jobId || null,
            threads: {},
            createdAt: nowIso,
            updatedAt: nowIso,
          };
          data.builds[buildId] = targetBuild;
        } else {
          targetBuild.state = 'spawning';
          targetBuild.activeBranchLock = args.branch;
          if (args.role === 'reviewer') targetBuild.reviewTargetSha = baseSha;
          if (args.jobId && !targetBuild.jobId) targetBuild.jobId = args.jobId;
          targetBuild.updatedAt = nowIso;
        }
        const clearSpawnFields = (b) => {
          delete b.spawningTitle;
          delete b.spawningIdempotencyKey;
          delete b.spawningRole;
          delete b.spawningBranch;
          delete b.spawningProvider;
          delete b.spawningModel;
          delete b.spawningSeat;
          delete b.spawningPreviousState;
          delete b.spawningCreatedNew;
        };

        targetBuild.spawningTitle = taggedTitle;
        targetBuild.spawningIdempotencyKey = args.idempotencyKey;
        targetBuild.spawningRole = args.role;
        targetBuild.spawningBranch = args.branch;
        targetBuild.spawningProvider = args.provider;
        targetBuild.spawningModel = args.model;
        targetBuild.spawningSeat = seatCheck.seat;
        targetBuild.spawningPreviousState = previousBuildState;
        targetBuild.spawningCreatedNew = createdNewBuild;
        targetBuild.startCounted = false;
        ledger.saveBuilds(data);

        const fullPrompt = prependRoleHeader({
          role: args.role,
          branch: args.branch,
          project: projectName,
          startHeadSha: baseSha,
          message: args.message,
        });

        const cliArgs = [
          'thread', 'start',
          '--provider', args.provider,
          '--model', args.model,
          ...cleanOpts.flatMap((o) => ['--option', o]),
          '--title', taggedTitle,
          '--worktree', baseSha,
          '--branch', args.branch,
          '--json',
          projectPath,
          '-',
        ];

        let startedThreadId = null;
        let startCountedNow = false;
        const chargeStartOnce = () => {
          if (startCountedNow) return;
          startCountedNow = true;
          ratelimit.recordThreadStart({ provider: args.provider, model: args.model });
        };

        try {
          const startRes = await execT3Json(cliArgs, { input: fullPrompt, timeout: 45_000 });
          // `t3 thread start` exited 0: charge start immediately BEFORE listThreads fallback so a listThreads error never skips accounting.
          chargeStartOnce();
          startedThreadId = startRes?.threadId ?? startRes?.id ?? null;
          if (!validThreadId(startedThreadId)) {
            const listAfter = await listThreads(projectName).catch(() => null);
            startedThreadId = listAfter ? (findThread(listAfter, taggedTitle)?.threadId || null) : null;
          }
          if (!validThreadId(startedThreadId)) {
            throw Object.assign(new Error('t3 thread start returned no valid threadId'), { keepSpawning: true });
          }
        } catch (spawnErr) {
          // On timeout/signal or exit-0 missing threadId, T3 Code may still have created the thread:
          // charge start rate limit once, persist startCounted=true, and keep state:"spawning" for 120s sweep.
          if (spawnErr.killed || spawnErr.signal || spawnErr.keepSpawning) {
            chargeStartOnce();
            const pendingData = ledger.loadBuilds();
            const bPend = pendingData.builds[targetBuild.buildId];
            if (bPend) {
              bPend.startCounted = true;
              ledger.saveBuilds(pendingData);
            }
          } else {
            const rollbackData = ledger.loadBuilds();
            const b = rollbackData.builds[targetBuild.buildId];
            if (b) {
              if (createdNewBuild) {
                delete rollbackData.builds[targetBuild.buildId];
              } else {
                b.state = previousBuildState || 'completed';
                b.activeBranchLock = b.branch;
                clearSpawnFields(b);
                delete b.startCounted;
              }
              ledger.saveBuilds(rollbackData);
            }
          }
          throw spawnErr;
        }

        // Immediately verify placement & worktreePath via t3 thread show --messages 0 --json.
        let shown;
        let t;
        let realWt;
        try {
          shown = await showThread(startedThreadId);
          if (args.provider === 'antigravity') {
            const cp = checkPlace(shown, args.model);
            if (!cp.ok) throw new FenceError('PROVIDER_PLACEMENT_MISMATCH', cp.why);
          }
          t = shown?.thread || {};
          const actualProvider = t.providerInstanceId ?? t.provider ?? null;
          const actualModel = t.model ?? null;
          if (actualProvider !== args.provider || actualModel !== args.model) {
            throw new FenceError(
              'PROVIDER_PLACEMENT_MISMATCH',
              `thread ${startedThreadId} ran on ${scrub(String(actualProvider))}/${scrub(String(actualModel))}, expected ${args.provider}/${args.model}`,
            );
          }
          if (!t.worktreePath || !fs.existsSync(t.worktreePath)) {
            throw new FenceError('MISSING_WORKTREE', `thread ${startedThreadId} reported no valid worktreePath`);
          }
          realWt = fs.realpathSync(t.worktreePath);
          const realProj = fs.realpathSync(projectPath);
          if (realWt === realProj || realWt.startsWith(`${realProj}${path.sep}`)) {
            throw new FenceError('WORKTREE_IS_PROJECT_CLONE', 'thread started in or inside the project checkout instead of an isolated worktree');
          }
          const wtCheck = verifyWorktreeForGit(realWt, realProj);
          if (wtCheck.problem) throw new FenceError('WORKTREE_GITDIR_INVALID', wtCheck.problem);
        } catch (placeErr) {
          // Clear spawning reservation and mark violation so sweepOrphanedSpawns never adopts a misplaced thread.
          const vioData = ledger.loadBuilds();
          const bVio = vioData.builds[targetBuild.buildId];
          if (bVio) {
            bVio.state = 'violation';
            bVio.activeBranchLock = null;
            bVio.startCounted = true;
            // Only the error code: the message can quote thread-reported paths, and this text is later sent to Grok.
            bVio.unledgeredAlert = `Placement verification failed on ${startedThreadId}: ${scrub(String(placeErr.code || 'error'))}`;
            clearSpawnFields(bVio);
            ledger.saveBuilds(vioData);
          }
          throw placeErr;
        }

        let headSha = baseSha;
        try {
          headSha = (await execGit(realWt, ['rev-parse', 'HEAD'])).stdout.trim();
        } catch { /* keep baseSha */ }

        chargeStartOnce();
        audit.archivePrompt({ reqId, tool: 't3_thread_start', prompt: fullPrompt, nowDate: nowFn() });

        const freshData = ledger.loadBuilds();
        const b = freshData.builds[targetBuild.buildId];
        const threadRunning = stillRunning(t.status, t.activeRunId);
        b.state = threadRunning ? 'running' : 'completed';
        b.startCounted = true;
        b.activeBranchLock = b.branch;
        if (args.role === 'reviewer') {
          if (!b.reviewerThreadIds.includes(startedThreadId)) b.reviewerThreadIds.push(startedThreadId);
          b.reviewTargetSha = baseSha;
        } else {
          b.workerThreadId = startedThreadId;
          b.headSha = headSha;
          b.seat = seatCheck.seat;
          b.provider = args.provider;
          b.model = args.model;
        }
        b.threads = b.threads || {};
        b.threads[startedThreadId] = {
          threadId: startedThreadId,
          role: args.role,
          branch: args.branch,
          worktreePath: realWt,
          provider: args.provider,
          model: args.model,
          seat: seatCheck.seat,
          startHeadSha: args.role === 'reviewer' ? baseSha : null,
          idempotencyKey: args.idempotencyKey,
          status: t.status || 'running',
          activeRunId: t.activeRunId || null,
          createdAt: nowIso,
          updatedAt: nowIso,
        };
        clearSpawnFields(b);
        b.updatedAt = nowFn().toISOString();

        const resultPayload = {
          buildId: b.buildId,
          threadId: startedThreadId,
          branch: args.branch,
          baseSha,
          headSha,
          worktreePath: realWt,
          seat: seatCheck.seat,
          provider: args.provider,
          model: args.model,
        };
        freshData.idempotency[args.idempotencyKey] = {
          kind: 'start',
          ...resultPayload,
          recordedAt: b.updatedAt,
        };
        ledger.saveBuilds(freshData);

        return {
          ...resultPayload,
          worktreePath: displayPath(resultPayload.worktreePath),
          _audit: {
            seat: seatCheck.seat,
            threadId: startedThreadId,
            primaryPctAtStart: seatCheck.primaryPctAtStart,
            reservePctAtStart: seatCheck.reservePctAtStart,
            spendTelemetry: seatCheck.spendTelemetry,
            promptSha256: sha256Hex(fullPrompt),
            promptChars: fullPrompt.length,
          },
        };
      });
    })));

    // 9. t3_thread_send
    server.registerTool('t3_thread_send', {
      title: 'Send follow-up message to an existing worker thread',
      description: 'Wraps async t3 thread send <threadId> --json - (stdin), refusing reviewer threads, unledgered/forbidden branches, >6 sends per thread, or seats now >= 90%.',
      inputSchema: {
        threadId: z.string(),
        project: z.string(),
        message: z.string().min(1).max(60000),
        idempotencyKey: z.string(),
        seatReason: z.string().max(300).optional(),
      },
      annotations: { readOnlyHint: false },
    }, withToolAudit('t3_thread_send', serializedWithReady(async (args, { reqId, markInboundClean }) => {
      if (!validThreadId(args.threadId)) throw new FenceError('INVALID_THREAD_ID', 'invalid T3 threadId');
      assertIdempotencyKey(args.idempotencyKey);
      const { name: projectName, projectPath } = assertAllowedProject(args.project, projectsDir);
      assertPromptFences(args.message, { freezeActive, label: 'message' });
      assertPromptFences(`${args.idempotencyKey}\n${args.seatReason || ''}`, { freezeActive, label: 'metadata' });
      await relay.assertInboundClean(
        [projectName, args.threadId, args.message, args.seatReason || '', args.idempotencyKey].join('\n'),
        't3_thread_send input',
      );
      markInboundClean();

      return ledger.withLock(async () => {
        const replay = ledger.getIdempotent(args.idempotencyKey);
        if (replay && replay.kind === 'send') {
          return { ...replay.response, idempotentReplay: true, _audit: { threadId: args.threadId, seat: replay.seat } };
        }

        const rec = ledger.findThreadRecord(args.threadId);
        if (!rec || rec.build.project !== projectName) {
          throw new FenceError('UNLEDGERED_THREAD', `thread ${args.threadId} is not a ledgered Grok worker thread in ${projectName}`);
        }
        if (['ready_for_approver', 'cancelled', 'failed_spawn'].includes(rec.build.state)) {
          throw new FenceError('BUILD_FINISHED', `build ${rec.build.buildId} is ${rec.build.state}; start a new build instead`);
        }
        if (rec.thread.role === 'reviewer') {
          throw new FenceError('SEND_FORBIDDEN_REVIEWER_THREAD', 't3_thread_send is forbidden on read-only reviewer threads');
        }
        if (rec.build.state === 'violation' || Object.values(rec.build.threads || {}).some((th) => Boolean(th?.violation))) {
          throw new FenceError('BUILD_IN_VIOLATION', `build ${rec.build.buildId} has a recorded worktree or placement violation`);
        }
        if (rec.build.unledgeredAlert) {
          throw new FenceError('BUILD_UNLEDGERED_ALERT', `build ${rec.build.buildId} has an unledgered-thread or placement alert (see t3_build_list)`);
        }
        assertAllowedT3Branch(rec.thread.branch, { allowReview: false, freezeActive });

        const shown = await execT3Json(['thread', 'show', args.threadId, '--messages', '0', '--json']);
        const t = shown?.thread;
        if (!t) throw new FenceError('THREAD_NOT_FOUND', `thread ${args.threadId} not found in T3 Code`);
        // The live thread must still be the ledgered one: same branch, provider, model and worktree. A thread that has
        // moved itself (worktree handoff) or been reconfigured onto another provider gets no more turns from here.
        const liveProvider = t.providerInstanceId ?? t.provider ?? null;
        if (t.branch !== rec.thread.branch || liveProvider !== rec.thread.provider || (t.model ?? null) !== rec.thread.model) {
          throw new FenceError('THREAD_PLACEMENT_CHANGED', `thread ${args.threadId} no longer runs on its ledgered branch, provider and model`);
        }
        let liveWt = null;
        let ledgerWt = null;
        try { liveWt = t.worktreePath ? fs.realpathSync(t.worktreePath) : null; } catch { liveWt = null; }
        try { ledgerWt = rec.thread.worktreePath ? fs.realpathSync(rec.thread.worktreePath) : null; } catch { ledgerWt = null; }
        if (!liveWt || liveWt !== ledgerWt) {
          throw new FenceError('THREAD_PLACEMENT_CHANGED', `thread ${args.threadId} no longer runs in its ledgered worktree`);
        }
        assertAllowedT3Branch(t.branch, { allowReview: false, freezeActive });

        // The worker's worktree must still be a linked worktree of this project, and what it has touched so far must
        // pass the path fences, before it gets another turn.
        const sendWt = await resolveVerifiedWorktree(projectPath, projectName, rec.thread.branch, liveWt);
        await inspectWorktreePathsFence({ project: projectName, worktreePath: sendWt, baseSha: rec.build.baseSha || null });

        const provider = liveProvider;
        const model = t.model;
        ratelimit.checkThreadSend({ threadId: args.threadId });
        let seatCheck;
        try {
          seatCheck = await seats.checkSeatAllowed({ provider, model, nowDate: nowFn() });
        } catch (seatErr) {
          if (seatErr.code === 'STOP_90_PRIMARY' || seatErr.code === 'STOP_90_PRIMARY_FABLE') {
            ledger.updateBuild(rec.build.buildId, (b) => { b.quotaStopped = true; });
          }
          throw seatErr;
        }

        const sendRes = await execT3Json(['thread', 'send', args.threadId, '--json', '-'], {
          input: args.message,
          timeout: 30_000,
        });

        const sendCount = ratelimit.recordThreadSend({ threadId: args.threadId });
        audit.archivePrompt({ reqId, tool: 't3_thread_send', prompt: args.message, nowDate: nowFn() });

        ledger.updateBuild(rec.build.buildId, (b, data) => {
          b.state = 'running';
          b.quotaStopped = false;
          if (b.threads[args.threadId]) {
            b.threads[args.threadId].sendCount = sendCount;
            b.threads[args.threadId].status = 'running';
          }
          data.idempotency[args.idempotencyKey] = {
            kind: 'send',
            seat: seatCheck.seat,
            recordedAt: nowFn().toISOString(),
            response: {
              ok: true,
              threadId: args.threadId,
              runId: sendRes?.runId ?? null,
              sendCount,
            },
          };
        });

        return {
          ok: true,
          threadId: args.threadId,
          runId: sendRes?.runId ?? null,
          sendCount,
          _audit: {
            seat: seatCheck.seat,
            provider,
            model,
            branch: rec.thread.branch,
            role: 'worker',
            threadId: args.threadId,
            primaryPctAtStart: seatCheck.primaryPctAtStart,
            reservePctAtStart: seatCheck.reservePctAtStart,
            spendTelemetry: seatCheck.spendTelemetry,
            promptSha256: sha256Hex(args.message),
            promptChars: args.message.length,
          },
        };
      });
    })));

    // 10. t3_gh_pr_read
    server.registerTool('t3_gh_pr_read', {
      title: 'Read GitHub PR status, CI checks & reviews',
      description: 'Read-only wrapper around the configured gh-read script for <githubOwner>/* repos (never a forbidden repo; repos without the GitHub App return not-installed).',
      inputSchema: {
        repo: z.string(),
        prNumber: z.number().int().positive().optional(),
        branch: z.string().optional(),
      },
      annotations: { readOnlyHint: true },
    }, withToolAudit('t3_gh_pr_read', async (args, { logRedact }) => readGithubPr({
      repo: args.repo,
      prNumber: args.prNumber || null,
      branch: args.branch || null,
      onRedact: logRedact,
    })));

    // 11. t3_gh_pr_open
    server.registerTool('t3_gh_pr_open', {
      title: 'Open a draft GitHub PR (never undrafts or merges)',
      description: 'Opens a draft PR into main via the configured gh-pr script after verifying clean worktree, headSha === originSha, HANDOFF.md removed, and denylist check. Returns structured 422 info on draft rejection.',
      inputSchema: {
        repo: z.string(),
        branch: z.string(),
        title: z.string().min(3).max(200),
        body: z.string().min(3).max(40000),
        idempotencyKey: z.string(),
      },
      annotations: { readOnlyHint: false },
    }, withToolAudit('t3_gh_pr_open', async (args, { markInboundClean, logRedact }) => {
      assertIdempotencyKey(args.idempotencyKey);
      assertAllowedProject(args.repo);
      assertAllowedT3Branch(args.branch, { allowReview: false, freezeActive });
      // The title goes to the gh-pr wrapper on argv: no leading "-" or "@", no control or zero-width characters.
      if (/^[\s\p{Cf}\p{Default_Ignorable_Code_Point}]*[-@]/u.test(args.title)
        || /[\x00-\x1f\x7f-\x9f\p{Cf}\p{Default_Ignorable_Code_Point}]/u.test(args.title)) {
        throw new FenceError('INVALID_PR_TITLE', 'PR title may not start with "-" or "@" or hold control characters');
      }
      assertPromptFences(args.title, { freezeActive, label: 'PR title' });
      assertPromptFences(args.body, { freezeActive, label: 'PR body' });
      assertPromptFences(args.idempotencyKey, { freezeActive, label: 'idempotencyKey' });
      assertPromptFences(args.branch, { freezeActive, label: 'branch' });
      await relay.assertInboundClean(
        [args.repo, args.branch, args.title, args.body, args.idempotencyKey].join('\n'),
        't3_gh_pr_open',
      );
      markInboundClean();

      if (isNoGithubAppRepo(args.repo)) {
        const gs = await computeGitStatus({ project: args.repo, branch: args.branch }).catch(() => null);
        return {
          ok: false,
          reason: 'not-installed',
          branch: args.branch,
          headSha: gs?.headSha || null,
        };
      }

      const replay = ledger.getIdempotent(args.idempotencyKey);
      if (replay && replay.kind === 'pr_open') {
        return { ...replay.response, idempotentReplay: true };
      }

      const gs = await computeGitStatus({ project: args.repo, branch: args.branch });
      if (!gs.clean) {
        throw new FenceError('DIRTY_WORKTREE', `worktree for ${args.branch} has uncommitted files`);
      }
      if (!gs.originSha || gs.headSha !== gs.originSha) {
        throw new FenceError('UNPUSHED_HEAD', `local headSha (${gs.headSha}) does not match origin/${args.branch} (${gs.originSha || 'unpushed'})`);
      }
      if (gs.handoffPresent) {
        throw new FenceError('HANDOFF_PRESENT', 'HANDOFF.md must be removed and pushed before opening a PR');
      }

      ratelimit.checkAndRecordPrWrite();

      // Check if an open PR already exists for <owner>:<branch>.
      const openList = await execGhRead(
        `${ghRepoPath(args.repo)}/pulls?state=open&head=${githubOwner}:${encodeURIComponent(args.branch)}`,
      );
      if (Array.isArray(openList) && openList.length > 0) {
        const existing = openList[0];
        const resp = {
          ok: true,
          alreadyOpen: true,
          prNumber: Number(existing.number),
          url: (await relay.guardOutboundStrings([existing.html_url || '']))[0] || null,
          draft: Boolean(existing.draft),
          branch: args.branch,
          headSha: gs.headSha,
        };
        const b = ledger.findBuild({ project: args.repo, branch: args.branch });
        if (b) {
          await ledger.updateBuildLocked(b.buildId, (row) => {
            row.prNumber = resp.prNumber;
            row.prUrl = resp.url;
            row.headSha = gs.headSha;
          });
        }
        await ledger.recordIdempotentLocked(args.idempotencyKey, { kind: 'pr_open', response: resp });
        return resp;
      }

      if (!ghPrBin) throw new FenceError('GH_WRAPPER_UNSET', 'ghPrBin is not configured');
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 't3-grok-dispatcher-pr-'));
      fs.chmodSync(tmpDir, 0o700);
      const bodyFile = path.join(tmpDir, 'body.md');
      fs.writeFileSync(bodyFile, scrub(args.body), { mode: 0o600 });

      try {
        const { stdout } = await runExecFile(ghPrBin, ['open', args.repo, args.branch, args.title, bodyFile], {
          timeout: 30_000,
          envSrc,
        });
        const url = stdout.trim().split('\n').pop()?.trim() || '';
        const prNumber = Number(/\/pull\/(\d+)\b/.exec(url)?.[1] || 0) || null;
        const resp = {
          ok: true,
          prNumber,
          url: (await relay.guardOutboundStrings([url]))[0] || null,
          draft: true,
          branch: args.branch,
          headSha: gs.headSha,
        };
        const b = ledger.findBuild({ project: args.repo, branch: args.branch });
        if (b) {
          await ledger.updateBuildLocked(b.buildId, (row) => {
            row.prNumber = prNumber;
            row.prUrl = resp.url;
            row.headSha = gs.headSha;
          });
        }
        await ledger.recordIdempotentLocked(args.idempotencyKey, { kind: 'pr_open', response: resp });
        return resp;
      } catch (e) {
        const stderr = String(e.stderr || '').trim();
        let parsedErr = null;
        for (const line of stderr.split('\n').reverse()) {
          if (line.trim().startsWith('{')) {
            try { parsedErr = JSON.parse(line); break; } catch { /* ignore */ }
          }
        }
        const is422 = parsedErr?.httpStatus === 422 || /\b422\b/.test(stderr);
        if (is422) {
          const detailMsgs = [
            parsedErr?.message,
            ...(Array.isArray(parsedErr?.errors) ? parsedErr.errors.map((x) => x?.message || JSON.stringify(x)) : []),
          ].filter(Boolean).join('; ') || stderr || 'HTTP 422 Unprocessable Entity';
          const guardedMsg = await relay.guardOutboundText(scrub(detailMsgs), { onRedact: logRedact })
            .catch(() => ({ text: '[withheld]' }));
          const scrubbedMsg = capUtf8(guardedMsg.text, 500);
          return {
            ok: false,
            httpStatus: 422,
            githubMessage: scrubbedMsg,
            draftRejected: /draft/i.test(scrubbedMsg),
            branch: args.branch,
            headSha: gs.headSha,
          };
        }
        const guardedErr = await relay.guardOutboundText(scrub(stderr || e.message || 'gh-pr open failed'), { onRedact: logRedact })
          .catch(() => ({ text: '[withheld]' }));
        throw new Error(`gh-pr open failed: ${capUtf8(guardedErr.text, 500)}`);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    }));

    // 12. t3_gh_pr_comment
    server.registerTool('t3_gh_pr_comment', {
      title: 'Post a comment on an open PR in the configured GitHub owner',
      description: 'Calls the configured gh-pr script: comment <repo> <prNumber> <bodyFile>, after check_text + scrub().',
      inputSchema: {
        repo: z.string(),
        prNumber: z.number().int().positive(),
        body: z.string().min(3).max(20000),
        idempotencyKey: z.string(),
      },
      annotations: { readOnlyHint: false },
    }, withToolAudit('t3_gh_pr_comment', async (args, { markInboundClean }) => {
      assertIdempotencyKey(args.idempotencyKey);
      assertAllowedProject(args.repo);
      if (isNoGithubAppRepo(args.repo)) {
        return { ok: false, reason: 'not-installed' };
      }
      assertPromptFences(args.body, { freezeActive, label: 'PR comment' });
      assertPromptFences(args.idempotencyKey, { freezeActive, label: 'idempotencyKey' });
      await relay.assertInboundClean([args.repo, args.body, args.idempotencyKey].join('\n'), 't3_gh_pr_comment');
      markInboundClean();

      const replay = ledger.getIdempotent(args.idempotencyKey);
      if (replay && replay.kind === 'pr_comment') {
        return { ...replay.response, idempotentReplay: true };
      }

      // Only PRs from a t3/* worker branch of this repo, and never frozen ones.
      const commentPr = await execGhRead(`${ghRepoPath(args.repo)}/pulls/${Number(args.prNumber)}`);
      assertPrRefsNotFrozen(commentPr, { freezeActive, prNumber: args.prNumber });
      assertAllowedT3Branch(String(commentPr?.head?.ref || ''), { allowReview: false, freezeActive });
      if (String(commentPr?.head?.repo?.full_name || '').toLowerCase() !== `${githubOwner}/${args.repo}`.toLowerCase()) {
        throw new FenceError('PR_NOT_FROM_THIS_REPO', `PR #${args.prNumber} does not come from a branch of ${args.repo}`);
      }

      ratelimit.checkAndRecordPrWrite();

      if (!ghPrBin) throw new FenceError('GH_WRAPPER_UNSET', 'ghPrBin is not configured');
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 't3-grok-dispatcher-comment-'));
      fs.chmodSync(tmpDir, 0o700);
      const bodyFile = path.join(tmpDir, 'comment.md');
      fs.writeFileSync(bodyFile, scrub(args.body), { mode: 0o600 });
      try {
        const { stdout } = await runExecFile(ghPrBin, ['comment', args.repo, String(args.prNumber), bodyFile], {
          timeout: 30_000,
          envSrc,
        });
        const resp = { ok: true, commentUrl: (await relay.guardOutboundStrings([stdout.trim()]))[0] || null };
        await ledger.recordIdempotentLocked(args.idempotencyKey, { kind: 'pr_comment', response: resp });
        return resp;
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    }));

    // 13. jb_list_jobs
    server.registerTool('jb_list_jobs', {
      title: 'List public jobs on the job board',
      description: 'Proxied through t3-grok-relay: omits private jobs and jobs on forbidden repos, and scrubs summaries.',
      inputSchema: {
        status: z.enum(['open', 'claimed', 'done', 'failed', 'cancelled', 'active', 'any']).optional(),
        target: z.string().optional(),
        limit: z.number().int().min(1).max(100).optional(),
      },
      annotations: { readOnlyHint: true },
    }, withToolAudit('jb_list_jobs', async (args) => relay.jbCall('list_jobs', args)));

    // 14. jb_job_status
    server.registerTool('jb_job_status', {
      title: 'Read one public job on the job board',
      description: 'Proxied through t3-grok-relay: refuses private jobs and jobs on forbidden repos, and scrubs brief + result.summary.',
      inputSchema: {
        id: z.string(),
      },
      annotations: { readOnlyHint: true },
    }, withToolAudit('jb_job_status', async (args) => relay.jbCall('job_status', { id: args.id })));

    // 15. jb_job_lifecycle
    server.registerTool('jb_job_lifecycle', {
      title: 'Scoped job board lifecycle (post_tracking, claim, post_result, cancel)',
      description: 'Proxied through t3-grok-relay enforcing target=<relay caller>, private=false, uses=[], postedBy=<relay caller> on cancel, and server-verified scope=<internal|production>.',
      inputSchema: {
        action: z.enum(['post_tracking', 'claim', 'post_result', 'cancel']),
        id: z.string().optional(),
        title: z.string().min(3).max(120).optional(),
        brief: z.string().min(10).max(20000).optional(),
        repo: z.string().optional(),
        priority: z.enum(['high', 'normal', 'low']).optional(),
        model: z.enum(jbModels).optional(),
        minutes: z.number().int().min(5).max(180).optional(),
        status: z.enum(['done', 'failed']).optional(),
        summary: z.string().min(3).max(3800).optional(),
        links: z.array(z.string().max(500)).max(10).optional(),
        reason: z.string().max(300).optional(),
        branch: z.string().optional(),
      },
      annotations: { readOnlyHint: false },
    }, withToolAudit('jb_job_lifecycle', async (args, { markInboundClean }) => {
      if (args.repo) {
        assertAllowedProject(args.repo);
      }
      if (args.branch) {
        assertAllowedT3Branch(args.branch, { allowReview: false, freezeActive });
      }
      await relay.assertInboundClean(
        [args.repo || '', args.branch || '', args.title || '', args.brief || '', args.summary || '', args.reason || '',
          ...(args.links || [])].join('\n'),
        'jb_job_lifecycle input',
      );
      markInboundClean();
      if (Array.isArray(args.links) && args.links.length) {
        assertPromptFences(args.links.join('\n'), { freezeActive, label: 'job links' });
      }

      if (args.action === 'post_tracking') {
        if (!args.repo) {
          throw new FenceError('MISSING_REPO', 'post_tracking requires a target repo name');
        }
        assertPromptFences(`${args.title || ''}\n${args.brief || ''}`, { freezeActive, label: 'tracking job' });
        ratelimit.checkAndRecordPostTracking();
        ratelimit.checkAndRecordJbWrite();
      } else {
        assertPromptFences(`${args.summary || ''}\n${args.reason || ''}`, { freezeActive, label: 'job lifecycle' });
        if (args.action === 'post_result') {
          if (isReadyForApproverSummary(args.summary)) {
            parseReadyForApproverSummary(args.summary);
          } else {
            assertPromptFences(args.summary, {
              freezeActive,
              label: 'post_result summary',
              forbidNonReadyHeader: true,
            });
          }
        }
        ratelimit.checkAndRecordJbWrite();
      }

      return withReadyLock(async () => {
        let finalizeReadyFn = null;

        // Enforce machine-verified preconditions before posting Ready for Approver (fail-closed if no build resolves):
        if (args.action === 'post_result' && isReadyForApproverSummary(args.summary)) {
          const parsedReady = parseReadyForApproverSummary(args.summary);
          const { name: sumRepo } = assertAllowedProject(parsedReady.repo, projectsDir);
          assertAllowedT3Branch(parsedReady.branch, { allowReview: false, freezeActive });

          if (args.repo && args.repo !== sumRepo) {
            throw new FenceError('READY_REPO_MISMATCH', `args.repo ("${scrub(args.repo)}") does not match Ready summary repo ("${sumRepo}")`);
          }
          if (args.branch && args.branch !== parsedReady.branch) {
            throw new FenceError('READY_BRANCH_MISMATCH', `args.branch ("${scrub(args.branch)}") does not match Ready summary branch ("${parsedReady.branch}")`);
          }

          const b = ledger.findBuild({
            project: sumRepo,
            branch: parsedReady.branch,
          });
          if (!b || b.project !== sumRepo || b.branch !== parsedReady.branch) {
            throw new FenceError(
              'READY_PRECONDITION_BUILD_NOT_FOUND',
              `Ready for Approver requires a ledgered build matching ${sumRepo} branch ${parsedReady.branch} in builds.json`,
            );
          }
          if (!b.jobId || !args.id || b.jobId !== args.id) {
            throw new FenceError(
              'READY_JOB_MISMATCH',
              `build ${b.buildId} must be bound to the job being finished (bound: ${b.jobId || 'none'})`,
            );
          }
          if (b.state === 'ready_for_approver') {
            throw new FenceError('READY_ALREADY_POSTED', `build ${b.buildId} was already reported ready`);
          }
          if (!b.workerThreadId || b.state === 'spawning') {
            throw new FenceError('READY_PRECONDITION_NO_WORKER', `build ${b.buildId} has no started worker thread`);
          }
          if (b.unledgeredAlert) {
            throw new FenceError('READY_PRECONDITION_UNLEDGERED_ALERT', `build ${b.buildId} has an unledgered-thread or placement alert (see t3_build_list)`);
          }
          if (b.state === 'violation' || Object.values(b.threads || {}).some((th) => Boolean(th?.violation))) {
            throw new FenceError('READY_PRECONDITION_VIOLATION', 'worktree or placement violation recorded on build');
          }
          if (b.workerThreadId) {
            const shown = await execT3Json(['thread', 'show', b.workerThreadId, '--messages', '0', '--json']);
            if (stillRunning(shown?.thread?.status, shown?.thread?.activeRunId)) {
              throw new FenceError('READY_PRECONDITION_THREAD_RUNNING', 'worker thread is still running');
            }
            const liveWorker = shown?.thread?.providerInstanceId ?? shown?.thread?.provider ?? null;
            const ledgerWorker = b.threads?.[b.workerThreadId]?.provider || b.provider || null;
            if (!liveWorker || liveWorker !== ledgerWorker) {
              throw new FenceError('READY_PRECONDITION_PROVIDER_CHANGED', 'worker thread no longer runs on its ledgered provider');
            }
          }
          const reviewerIds = Array.isArray(b.reviewerThreadIds) ? b.reviewerThreadIds : [];
          const latestRevId = reviewerIds.length > 0 ? reviewerIds[reviewerIds.length - 1] : null;
          const targetReviewSha = latestRevId ? (b.threads?.[latestRevId]?.startHeadSha || null) : null;
          if (reviewerIds.length === 0) {
            throw new FenceError('READY_PRECONDITION_NO_REVIEW', 'no reviewer thread ran on this build');
          }
          // Cross-family review: every reviewer of the latest SHA must run on a different provider driver than the worker.
          const driverOf = (provider) => (provider ? providerEntry(provider)?.driver || null : null);
          const workerDriver = driverOf(b.threads?.[b.workerThreadId]?.provider || b.provider);
          let verifiedReviewerSha = null;
          for (let i = 0; i < reviewerIds.length; i++) {
            const rtId = reviewerIds[i];
            const rtMeta = b.threads?.[rtId];
            if (rtMeta?.violation) {
              throw new FenceError('READY_PRECONDITION_VIOLATION', rtMeta.violation);
            }
            const rtStartSha = rtMeta?.startHeadSha || null;
            // Require APPROVE from EVERY reviewer that reviewed the latest SHA (for example, two reviewers from different model families).
            const mustApprove = Boolean(targetReviewSha && rtStartSha === targetReviewSha);
            const rtShown = await execT3Json(['thread', 'show', rtId, '--messages', mustApprove ? '3' : '0', '--json']);
            const rtStatus = rtShown?.thread?.status || null;
            const liveReviewer = rtShown?.thread?.providerInstanceId ?? rtShown?.thread?.provider ?? null;
            if (!liveReviewer || liveReviewer !== rtMeta?.provider) {
              throw new FenceError('READY_PRECONDITION_PROVIDER_CHANGED', `reviewer thread ${rtId} no longer runs on its ledgered provider`);
            }
            if (stillRunning(rtStatus, rtShown?.thread?.activeRunId)) {
              throw new FenceError('READY_PRECONDITION_REVIEWER_RUNNING', `reviewer thread ${rtId} is still running`);
            }
            const rtWt = rtMeta?.worktreePath || rtShown?.thread?.worktreePath || null;
            if (!rtWt || !rtStartSha) {
              throw new FenceError('READY_PRECONDITION_REVIEW_INCOMPLETE', `reviewer thread ${rtId} is missing worktree or startHeadSha`);
            }
            const localGs = await localWorktreeCheck(rtWt, b.projectPath);
            if (localGs.missing) {
              // Nothing to verify the review against; refused, but not recorded as a violation (it may be cleaned up).
              throw new FenceError('READY_PRECONDITION_REVIEW_WORKTREE_GONE', `reviewer thread ${rtId} worktree no longer exists`);
            }
            if (localGs.headSha !== rtStartSha || localGs.dirtyCount > 0) {
              throw new FenceError('READY_PRECONDITION_VIOLATION', `reviewer thread ${rtId} mutated its worktree`);
            }
            if (mustApprove) {
              const reviewerDriver = driverOf(rtMeta?.provider);
              if (!workerDriver || !reviewerDriver || reviewerDriver === workerDriver) {
                throw new FenceError(
                  'READY_PRECONDITION_SAME_FAMILY',
                  `reviewer thread ${rtId} must run on a different provider driver than the worker`,
                );
              }
              if (rtStatus !== 'completed' && rtStatus !== 'idle') {
                throw new FenceError('READY_PRECONDITION_REVIEW_INCOMPLETE', `reviewer thread ${rtId} ended with status "${rtStatus}"`);
              }
              if (!hasReviewerApproveVerdict(rtShown?.messages)) {
                throw new FenceError('READY_PRECONDITION_REVIEW_NOT_APPROVED', `reviewer thread ${rtId} did not return Verdict: APPROVE`);
              }
              verifiedReviewerSha = rtStartSha;
            }
          }
          if (!verifiedReviewerSha) {
            throw new FenceError('READY_PRECONDITION_REVIEW_INCOMPLETE', 'no reviewer thread completed cleanly with Verdict: APPROVE');
          }
          const gs = await computeGitStatus({
            project: b.project,
            branch: b.branch,
            reviewedSha: verifiedReviewerSha,
          });
          if (!gs.clean) throw new FenceError('READY_PRECONDITION_DIRTY', 'worktree is not clean');
          if (!gs.originSha || gs.headSha !== gs.originSha) {
            throw new FenceError('READY_PRECONDITION_UNPUSHED', 'headSha does not match originSha');
          }
          if (gs.handoffPresent) {
            throw new FenceError('READY_PRECONDITION_HANDOFF', 'HANDOFF.md is still present');
          }
          if (!gs.headSha.toLowerCase().startsWith(parsedReady.headShaPrefix)) {
            throw new FenceError(
              'READY_SHA_MISMATCH',
              `Ready summary SHA (${parsedReady.headShaPrefix}) does not match verified branch HEAD (${gs.headSha})`,
            );
          }
          if (gs.headSha !== verifiedReviewerSha) {
            if (!gs.reviewedIsAncestor) {
              throw new FenceError('READY_PRECONDITION_REVIEW_ANCESTRY', 'reviewedSha is not an ancestor of headSha');
            }
            const nonReview = (gs.sinceReviewedPaths || []).filter((p) => !p.startsWith('reviews/'));
            if (nonReview.length > 0) {
              throw new FenceError(
                'READY_PRECONDITION_POST_REVIEW_DIFF',
                `commits since reviewedSha touched non-reviews/ paths: ${scrub(nonReview.join(', '))}`,
              );
            }
          }

          if (parsedReady.kind === 'pr') {
            if (b.prNumber && b.prNumber !== parsedReady.prNumber) {
              throw new FenceError('READY_PR_MISMATCH', `Ready summary PR #${parsedReady.prNumber} does not match build PR #${b.prNumber}`);
            }
            if (isNoGithubAppRepo(b.project)) {
              throw new FenceError('READY_PR_UNSUPPORTED_REPO', `${b.project} uses pr=none branch handoff`);
            }
            const prInfo = await readGithubPr({ repo: b.project, prNumber: parsedReady.prNumber });
            if (!prInfo.ok || !prInfo.found || prInfo.merged || prInfo.state !== 'open') {
              throw new FenceError('READY_PR_NOT_OPEN', `PR ${b.project}#${parsedReady.prNumber} is not open`);
            }
            if (prInfo.headRef !== b.branch || prInfo.baseRef !== 'main'
              || String(prInfo.headRepo || '').toLowerCase() !== `${githubOwner}/${b.project}`.toLowerCase()) {
              throw new FenceError('READY_PR_REF_MISMATCH', `PR #${parsedReady.prNumber} is not ${b.branch} of ${b.project} into main`);
            }
            if (prInfo.headSha !== gs.headSha) {
              throw new FenceError('READY_PR_SHA_MISMATCH', `PR #${parsedReady.prNumber} headSha (${prInfo.headSha}) does not match branch headSha (${gs.headSha})`);
            }
            if (prInfo.ciRollup !== 'green' && prInfo.ciRollup !== 'no-checks') {
              throw new FenceError('READY_PRECONDITION_CI_NOT_GREEN', `PR #${parsedReady.prNumber} CI is ${prInfo.ciRollup}`);
            }
            // Independent of the local object store: GitHub's own compare of reviewed..head must show head ahead of
            // the reviewed SHA and only reviews/ files changed (head already equals origin and the PR head here).
            if (gs.headSha !== verifiedReviewerSha) {
              const cmp = await execGhRead(`${ghRepoPath(b.project)}/compare/${verifiedReviewerSha}...${gs.headSha}`).catch(() => null);
              const files = Array.isArray(cmp?.files) ? cmp.files : null;
              const reviewsOnly = (f) => String(f?.filename || '').startsWith('reviews/')
                && (!f?.previous_filename || String(f.previous_filename).startsWith('reviews/'));
              if (!cmp || cmp.status !== 'ahead' || !files || files.length === 0 || files.length >= 300 || !files.every(reviewsOnly)) {
                throw new FenceError(
                  'READY_PRECONDITION_GITHUB_DIFF',
                  `GitHub does not show ${b.project} head as the reviewed SHA plus reviews/ changes only`,
                );
              }
            }
          } else if (b.prNumber) {
            throw new FenceError('READY_PR_OMITTED', `build ${b.buildId} has open PR #${b.prNumber}; use <repo>#<pr> Ready format instead of pr=none`);
          }

          // The watcher can still record a violation or an alert while the checks above run (sends and starts
          // wait on this queue); re-read the row just before posting, and never overwrite a recorded violation.
          const stillClean = (row) => Boolean(row)
            && !['violation', 'ready_for_approver', 'cancelled', 'failed_spawn', 'spawning'].includes(row.state)
            && row.workerThreadId === b.workerThreadId
            && !row.unledgeredAlert
            && !Object.values(row.threads || {}).some((th) => Boolean(th?.violation));
          if (!stillClean(ledger.findBuild({ buildId: b.buildId }))) {
            throw new FenceError('READY_PRECONDITION_CHANGED', `build ${b.buildId} changed while Ready was being verified`);
          }
          finalizeReadyFn = () => ledger.updateBuildLocked(b.buildId, (row) => {
            if (!stillClean(row)) {
              audit.write({
                tool: 'jb_job_lifecycle',
                project: b.project,
                branch: b.branch,
                decision: 'alert',
                alert: 'READY_POSTED_BUILD_CHANGED',
                reason: `build ${b.buildId} changed between the Ready post and its ledger update; state left as "${row?.state}"`,
              });
              return;
            }
            row.state = 'ready_for_approver';
            row.headSha = gs.headSha;
            if (parsedReady.kind === 'pr' && !row.prNumber) row.prNumber = parsedReady.prNumber;
            row.reviewedSha = verifiedReviewerSha;
          });
        } else if (args.action === 'post_result') {
          assertNonReadyPostResultSummary(args.summary);
        }

        const jbResult = await relay.jbCall('lifecycle', args);
        if (finalizeReadyFn) {
          await finalizeReadyFn();
        }
        return jbResult;
      });
    }));

    return server;
  }

  const httpServer = http.createServer(async (req, res) => {
    const startedMs = nowFn().getTime();
    const url = new URL(req.url || '/', 'http://localhost');

    try {
      const hostHeader = String(req.headers.host || '').trim().toLowerCase();

      if (url.pathname === '/healthz' && req.method === 'GET') {
        const isLoopbackHost = /^(?:127\.0\.0\.1|localhost)(?::\d{1,5})?$/.test(hostHeader);
        if (!hostHeader || (!allowedHosts.includes(hostHeader) && !isLoopbackHost)) {
          return sendJson(res, 403, { error: 'host not allowed' });
        }
        const locked = notify.isLockedDown();
        return sendJson(res, locked ? 503 : 200, {
          ok: !locked,
          version: VERSION,
          lockdown: locked ? (notify.getLockdownState().reason || 'UNTAGGED_PEER_LOCKDOWN') : null,
        });
      }

      if (url.pathname !== '/mcp') {
        return sendJson(res, 404, { error: 'not found' });
      }

      if (notify.isLockedDown()) {
        return sendJson(res, 503, { error: notify.getLockdownState().reason || 'UNTAGGED_PEER_LOCKDOWN' });
      }

      if (!hostHeader || !allowedHosts.includes(hostHeader)) {
        audit.write({
          tool: 'http.auth',
          decision: 'deny',
          reason: `FORBIDDEN_HOST: ${scrub(hostHeader || '(missing)')}`,
          durationMs: nowFn().getTime() - startedMs,
        });
        return sendJson(res, 403, { error: 'host not allowed' });
      }

      // Layer 1: Tailscale Serve Application Capability header (instant 403, zero counter increment).
      const capRes = verifyTailscaleCapHeader(req.headers['tailscale-app-capabilities'], tailscaleCap, tailscaleCapRole);
      if (!capRes.ok) {
        audit.write({
          tool: 'http.auth',
          decision: 'deny',
          reason: `MISSING_TAILSCALE_CAP: ${capRes.reason}`,
          durationMs: nowFn().getTime() - startedMs,
        });
        return sendJson(res, 403, { error: 'forbidden: missing Tailscale application capability' });
      }

      // Layer 2: SHA-256 hashed Bearer token (re-read fresh per request; 2s..10s tarpit on 401 ONLY).
      const caller = verifyBearer(req.headers.authorization, tokensFile);
      if (!caller) {
        const delayMs = ratelimit.recordBadBearer();
        audit.write({
          tool: 'http.auth',
          tailscaleCap: capRes.tailscaleCap,
          decision: 'deny',
          alert: 'AUTH_FAIL_ALERT',
          reason: `BAD_BEARER_TOKEN (tarpit ${delayMs}ms)`,
          durationMs: delayMs,
        });
        if (delayMs > 0) {
          await new Promise((r) => setTimeout(r, delayMs));
        }
        return sendJson(
          res,
          401,
          { error: 'unauthorized' },
          { 'www-authenticate': 'Bearer realm="t3-grok-dispatcher"' },
        );
      }

      if (req.method !== 'POST') {
        return sendJson(
          res,
          405,
          { jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed.' }, id: null },
          { allow: 'POST' },
        );
      }

      // Authenticated transport burst limit (60 req/min).
      try {
        ratelimit.checkAndRecordHttp();
      } catch (rlErr) {
        if (rlErr instanceof RateLimitError) {
          audit.write({
            caller: caller.machine,
            tailscaleCap: capRes.tailscaleCap,
            tool: 'http.transport',
            decision: 'deny',
            reason: rlErr.code,
            durationMs: nowFn().getTime() - startedMs,
          });
          return sendJson(
            res,
            429,
            { error: 'too many requests', retryAfter: rlErr.retryAfterSec },
            { 'retry-after': String(rlErr.retryAfterSec) },
          );
        }
        throw rlErr;
      }

      res.setTimeout(LIMITS.handlerTimeoutMs, () => {
        if (!res.headersSent) {
          sendJson(res, 504, { error: 'handler timeout' });
        } else {
          res.destroy();
        }
      });

      const body = await readBody(req, LIMITS.maxBodyBytes);
      // Reject JSON-RPC batch arrays so 1 HTTP POST never multiplexes multiple tool calls past the 60 req/min burst cap.
      if (Array.isArray(body)) {
        audit.write({
          caller: caller.machine,
          tailscaleCap: capRes.tailscaleCap,
          tool: 'http.transport',
          decision: 'deny',
          reason: 'JSONRPC_BATCH_FORBIDDEN',
          durationMs: nowFn().getTime() - startedMs,
        });
        return sendJson(res, 400, {
          jsonrpc: '2.0',
          error: { code: -32600, message: 'JSON-RPC batch requests are not supported' },
          id: null,
        });
      }
      const mcp = buildMcp({ caller, tailscaleCap: capRes.tailscaleCap, reqBody: body });
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });
      res.on('close', () => {
        transport.close();
        mcp.close();
      });
      await mcp.connect(transport);
      await transport.handleRequest(req, res, body);
    } catch (e) {
      if (!res.headersSent) {
        const status = e.status || (e instanceof SyntaxError ? 400 : 500);
        const errMsg = status === 413 ? 'body too large' : status === 400 ? 'bad request' : 'internal server error';
        sendJson(res, status, { error: errMsg });
      }
    }
  });

  return {
    httpServer,
    audit,
    ledger,
    ratelimit,
    seats,
    relay,
    notify,
    listen(port = 8788, host = '127.0.0.1') {
      assertLoopbackHost(host);
      return new Promise((resolve, reject) => {
        httpServer.once('error', reject);
        httpServer.listen(port, host, () => {
          httpServer.removeListener('error', reject);
          resolve(httpServer.address());
        });
      });
    },
    async close() {
      notify.stop();
      await new Promise((resolve) => httpServer.close(() => resolve()));
    },
  };
}
