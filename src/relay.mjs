// Separate-UID relay core: holds the denylist, the webhook config and the job board token
// in memory only, exposing strictly three narrow JSON actions over relay.sock:
//   1. check_text  (30 checks/min max; fails closed; exits 66 at startup if denylist is missing/empty)
//   2. jb_call     (job board proxy scoped to one caller name; zero file tools; private:false, uses:[])
//   3. webhook_wake (strict 4-field <= 256-byte schema; 15 logical wakes/hour; retry reuses eventId)
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { isAllowedJobboardUrl } from './config.mjs';
import {
  assertAllowedProject,
  assertNonReadyPostResultSummary,
  assertPromptFences,
  configureFences,
  isReadyForApproverSummary,
  parseReadyForApproverSummary,
  repoScope,
} from './fences.mjs';
import {
  checkText,
  connectJobboard,
  loadDenylist,
  MODELS as DEFAULT_MODELS,
  REPO_RE,
  scrub,
} from './shared.mjs';

export const ALLOWED_WAKE_EVENTS = Object.freeze([
  'thread.completed',
  'thread.failed',
  'thread.waiting',
  'thread.stalled_20m',
  'ci.failed',
  'ci.passed',
  'job.revise_queued',
  'seat.crossed_90',
  'seat.crossed_below_90',
]);

const EVENT_ID_RE = /^[a-f0-9]{64}$/;
const BUILD_ID_RE = /^(?:b-[0-9]{8}-[0-9]{2,4}|none)$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const JOB_ID_RE = /^j-\d{8}-\d{6}-[0-9a-f]{4}$/;

const MAX_SOCKET_REQ_BYTES = 256 * 1024;
const CHECK_TEXT_PER_MIN = 30;
const WEBHOOK_WAKES_PER_HOUR = 15;
const WAKE_TTL_MS = 24 * 3600 * 1000;

export class RelayStartupError extends Error {
  constructor(message, exitCode = 66) {
    super(message);
    this.exitCode = exitCode;
  }
}

export function loadRequiredDenylist(denylistFile) {
  if (!denylistFile) {
    throw new RelayStartupError('denylist path is missing', 66);
  }
  let entries;
  try {
    entries = loadDenylist(denylistFile);
  } catch (e) {
    throw new RelayStartupError(`cannot read denylist (${e.code || e.name})`, 66);
  }
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new RelayStartupError('denylist is missing or empty (refusing to start; exit 66)', 66);
  }
  return entries;
}

export function loadWebhookConfig(webhookFile, { allowLoopbackHttp = false } = {}) {
  if (!webhookFile) return null;
  let raw;
  try {
    raw = fs.readFileSync(webhookFile, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw new Error(`cannot read webhook config (${e.code || 'IO_ERROR'})`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('malformed webhook config');
  }
  const url = String(parsed?.url || parsed?.webhookUrl || '').trim();
  const token = String(parsed?.token || parsed?.key || parsed?.bearer || '').trim();
  if (!url || !token) throw new Error('webhook config requires "url" and "token"');
  if (/<[^<>]*>|\.\.\./.test(url) || /<[^<>]*>|^\.\.\.$/.test(token)) throw new Error('webhook config still holds a placeholder');
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new Error('invalid url in webhook config');
  }
  const isLoopback = allowLoopbackHttp && u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost');
  if (u.protocol !== 'https:' && !isLoopback) {
    throw new Error('webhook config url must use https://');
  }
  return { url, token };
}

export function loadJobboardToken(jbTokenFile) {
  if (!jbTokenFile) return null;
  try {
    const t = fs.readFileSync(jbTokenFile, 'utf8').trim();
    if (t && /<[^<>]*>|\s/.test(t)) throw new Error('jobboard token file still holds a placeholder or more than one value');
    return t || null;
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
}

export function classifyGuardHit(text, denylist) {
  const s = String(text || '');
  if (!s) return { ok: true, kind: null };
  if (checkText(s, [])) return { ok: false, kind: 'secret' };
  if (checkText(s, denylist)) return { ok: false, kind: 'denylist' };
  return { ok: true, kind: null };
}

function scrubWithDenylist(text, denylist) {
  if (text === null || text === undefined) return text;
  const scrubbed = scrub(String(text));
  if (checkText(scrubbed, denylist)) {
    return '[WITHHELD BY DENYLIST GUARD]';
  }
  return scrubbed;
}

export function enforceVerifiedScope(summary, repo) {
  const rawSummary = String(summary || '');
  if (/^[^\x20-\x7e\t\r\n]|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(rawSummary)) {
    throw new Error('summary contains forbidden control or non-ASCII leading characters');
  }
  const verified = `scope=${repoScope(repo)}`;
  // Strip zero-width format characters and leading/trailing Unicode whitespace/C0/C1 controls.
  const cleaned = rawSummary
    .replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '')
    .replace(/^[\p{Z}\p{C}\s]+|[\p{Z}\p{C}\s]+$/gu, '');
  const stripScopeTokens = (seg) =>
    seg
      .replace(/(?<![A-Za-z0-9_-])[A-Za-z0-9_-]*scope\s*[=:][^\s|]*/gi, '')
      .replace(/\s{2,}/g, ' ')
      .trim();

  if (isReadyForApproverSummary(cleaned)) {
    const parsed = parseReadyForApproverSummary(cleaned);
    const tailSegments = parsed.rest
      ? parsed.rest.split(/\s*\|\s*/).map(stripScopeTokens).filter(Boolean)
      : [];
    if (tailSegments.some((s) => /scope\s*[=:]/i.test(s))) {
      throw new Error('summary contains unremovable scope= lookalike token');
    }
    return [parsed.canonicalHeader, verified, ...tailSegments].join(' | ');
  }

  assertNonReadyPostResultSummary(summary);
  const segments = cleaned.split(/\s*\|\s*/).map(stripScopeTokens).filter(Boolean);
  if (segments.some((s) => /scope\s*[=:]/i.test(s))) {
    throw new Error('summary contains unremovable scope= lookalike token');
  }
  if (segments.length === 0) return verified;
  const out = segments[0].length <= 160
    ? [segments[0], verified, ...segments.slice(1)].join(' | ')
    : [verified, ...segments].join(' | ');
  if (isReadyForApproverSummary(out)) {
    throw new Error('non-Ready summary cannot contain or become Ready for Approver');
  }
  assertNonReadyPostResultSummary(out);
  return out;
}

// The job board URL: https://, or http:// only to loopback or a Tailscale MagicDNS name (*.ts.net, where WireGuard
// already encrypts the hop). Never credentials in the URL.
export { isAllowedJobboardUrl };

export function createRelayService({
  denylistFile,
  webhookFile = null,
  jbTokenFile = null,
  stateFile = null,
  jbUrl = null,
  caller = 'build-manager',
  models = DEFAULT_MODELS,
  privateBriefMarkers = [],
  policy = null,
  allowLoopbackHttpWebhook = false,
  fetchFn = globalThis.fetch,
  jbConnectFn = connectJobboard,
  checkTextCapPerMin = CHECK_TEXT_PER_MIN,
  webhookCapPerHour = WEBHOOK_WAKES_PER_HOUR,
  retryBaseDelayMs = 2000,
  autoRetryWebhooks = false,
  // The daemon sets this: a missing or empty webhook config or job board token stops startup (exit 78).
  requireCredentials = false,
  now = () => Date.now(),
  log = () => {},
} = {}) {
  if (policy) configureFences(policy);
  // No URL leaves the job board unconfigured (every job board call fails); a URL that is set must be safe to send a
  // token to.
  if (jbUrl !== null && jbUrl !== undefined && !isAllowedJobboardUrl(jbUrl)) {
    throw new RelayStartupError('jobboard url must be https://, or http:// to loopback or a *.ts.net name, with no credentials', 78);
  }
  if (typeof caller !== 'string' || !/^[a-z][a-z0-9-]{0,30}$/.test(caller)) {
    throw new RelayStartupError('jobboard caller name is invalid', 78);
  }
  const MODELS = Array.isArray(models) && models.length ? models.map(String) : DEFAULT_MODELS;
  const denylist = loadRequiredDenylist(denylistFile);
  // A broken webhook config or token file is a config error no restart can fix (exit 78), not a crash loop.
  let webhookCfg;
  let jbToken;
  try {
    webhookCfg = loadWebhookConfig(webhookFile, { allowLoopbackHttp: allowLoopbackHttpWebhook });
    jbToken = loadJobboardToken(jbTokenFile);
  } catch (e) {
    throw new RelayStartupError(e.message || 'unreadable relay secret file', 78);
  }
  if (requireCredentials) {
    if (!webhookCfg) throw new RelayStartupError('webhook config is missing', 78);
    if (!jbToken) throw new RelayStartupError('jobboard token is missing or empty', 78);
  }

  let checkTextHits = [];
  let logicalWakeHits = [];
  const wakeStates = new Map(); // eventId -> { state: 'in_flight'|'delivered'|'retrying'|'dropped', firstAt, updatedAt, attempts }
  const retryTimers = new Set();

  function loadPersistedState() {
    if (!stateFile) return;
    const initMs = now();
    try {
      const raw = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('invalid relay state');
      checkTextHits = (Array.isArray(raw.checkTextHits) ? raw.checkTextHits : [])
        .filter((t) => typeof t === 'number' && initMs - t < 60_000);
      logicalWakeHits = (Array.isArray(raw.logicalWakeHits) ? raw.logicalWakeHits : [])
        .filter((t) => typeof t === 'number' && initMs - t < 3_600_000);
      if (raw.wakeStates && typeof raw.wakeStates === 'object') {
        for (const [id, st] of Object.entries(raw.wakeStates)) {
          if (!EVENT_ID_RE.test(id) || !st || typeof st !== 'object') continue;
          if (typeof st.firstAt !== 'number' || initMs - st.firstAt > WAKE_TTL_MS) continue;
          wakeStates.set(id, {
            state: st.state === 'in_flight' ? 'retrying' : st.state,
            firstAt: st.firstAt,
            updatedAt: typeof st.updatedAt === 'number' ? st.updatedAt : st.firstAt,
            attempts: typeof st.attempts === 'number' ? st.attempts : 1,
          });
        }
      }
    } catch (e) {
      if (e.code === 'ENOENT') return;
      log('ALERT: corrupt relay state file; saturating windows fail-closed');
      checkTextHits = Array(checkTextCapPerMin).fill(initMs);
      logicalWakeHits = Array(webhookCapPerHour).fill(initMs);
    }
  }

  function savePersistedState() {
    if (!stateFile) return;
    try {
      const dir = path.dirname(stateFile);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const tmp = `${stateFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
      const wakeObj = {};
      for (const [id, st] of wakeStates.entries()) wakeObj[id] = st;
      fs.writeFileSync(tmp, JSON.stringify({
        checkTextHits,
        logicalWakeHits,
        wakeStates: wakeObj,
      }) + '\n', { mode: 0o600 });
      try { fs.chmodSync(tmp, 0o600); } catch { /* ignore */ }
      fs.renameSync(tmp, stateFile);
    } catch { /* best effort if read-only tmp */ }
  }

  loadPersistedState();

  function pruneTimers(nowMs) {
    checkTextHits = checkTextHits.filter((t) => nowMs - t < 60_000);
    logicalWakeHits = logicalWakeHits.filter((t) => nowMs - t < 3_600_000);
    for (const [id, st] of wakeStates.entries()) {
      if (nowMs - st.firstAt > WAKE_TTL_MS) wakeStates.delete(id);
    }
  }

  function handleCheckText(req) {
    if (typeof req.text !== 'string') {
      return { ok: false, error: 'INVALID_CHECK_TEXT_INPUT', kind: null, denylistLoaded: true };
    }
    if (req.text === '' && req.healthProbe === true) {
      return { ok: true, kind: null, denylistLoaded: true };
    }
    const nowMs = now();
    pruneTimers(nowMs);
    if (checkTextHits.length >= checkTextCapPerMin) {
      log('ALERT: relay check_text burst cap (30/min) exceeded; failing closed');
      return { ok: false, kind: 'rate_limit', error: 'RATE_LIMIT_RELAY_CHECK_TEXT', denylistLoaded: true };
    }
    checkTextHits.push(nowMs);
    savePersistedState();
    const res = classifyGuardHit(req.text, denylist);
    return { ...res, denylistLoaded: true };
  }

  async function withJb(fn) {
    if (!jbToken) throw new Error('jobboard token is not configured in t3-grok-relay');
    if (!jbUrl) throw new Error('jobboard url is not configured in t3-grok-relay');
    const conn = await jbConnectFn({ url: jbUrl, token: jbToken, name: 't3-grok-relay' });
    try {
      return await fn(conn.call);
    } finally {
      await conn.close().catch(() => {});
    }
  }

  function isForbiddenJob(job) {
    if (!job || typeof job !== 'object') return true;
    if (job.private === true) return true;
    const repo = String(job.repo || '').trim();
    if (repo) {
      try {
        assertAllowedProject(repo);
      } catch {
        return true;
      }
    }
    if (typeof job.brief === 'string' && privateBriefMarkers.some((m) => m && job.brief.includes(String(m)))) return true;
    // A job whose own text names a forbidden repo, a protected directory or a forbidden port stays hidden too.
    try {
      const resultText = job.result && typeof job.result === 'object' ? String(job.result.summary || '') : '';
      const historyText = (Array.isArray(job.history) ? job.history : [])
        .map((h) => (h && typeof h === 'object' && typeof h.note === 'string' ? h.note : '')).join('\n');
      const resultLinks = job.result && Array.isArray(job.result.links) ? job.result.links.map(String).join('\n') : '';
      assertPromptFences([job.title, job.brief, resultText, resultLinks, historyText].map((x) => String(x || '')).join('\n'), { label: 'job' });
    } catch (e) {
      // Logged (id and fence code only) so a hidden Revise job is not silently lost.
      const id = JOB_ID_RE.test(String(job.id || '')) ? job.id : '(invalid id)';
      log(`job ${id} hidden from Grok by the ${e.code || 'text'} fence`);
      return true;
    }
    return false;
  }

  // Only these job fields go back to the MCP server, every string scrubbed and denylist-checked.
  const JOB_FIELDS = ['id', 'title', 'brief', 'target', 'repo', 'priority', 'model', 'minutes', 'uses', 'private',
    'origin', 'status', 'postedBy', 'postedAt', 'claimedBy', 'claimedAt'];
  const cleanValue = (v) => {
    if (typeof v === 'string') return scrubWithDenylist(v, denylist);
    if (typeof v === 'number' || typeof v === 'boolean' || v === null) return v;
    if (Array.isArray(v)) return v.filter((x) => typeof x === 'string').map((x) => scrubWithDenylist(x, denylist));
    return undefined;
  };
  const pick = (src, keys) => {
    const out = {};
    for (const k of keys) {
      if (!Object.prototype.hasOwnProperty.call(src, k)) continue;
      const v = cleanValue(src[k]);
      if (v !== undefined) out[k] = v;
    }
    return out;
  };

  function scrubJobRow(j) {
    if (!j || typeof j !== 'object') return {};
    const out = pick(j, JOB_FIELDS);
    if (j.result && typeof j.result === 'object') out.result = pick(j.result, ['status', 'summary', 'links', 'at', 'by']);
    if (Array.isArray(j.history)) {
      out.history = j.history
        .filter((h) => h && typeof h === 'object' && !Array.isArray(h))
        .map((h) => pick(h, ['at', 'by', 'event', 'note']));
    }
    return out;
  }

  function assertSafeInboundText(label, ...parts) {
    const joined = parts.filter(Boolean).join('\n');
    assertPromptFences(joined, { label });
    const hit = classifyGuardHit(joined, denylist);
    if (!hit.ok) {
      throw new Error(`${label} refused by ${hit.kind} guard`);
    }
  }

  async function handleJbCall(req) {
    const op = req.op;
    const args = req.args && typeof req.args === 'object' ? req.args : {};

    if (op === 'list_jobs') {
      return withJb(async (call) => {
        const limit = Number.isInteger(args.limit) ? Math.min(Math.max(args.limit, 1), 100) : 25;
        const res = await call('list_jobs', {
          status: args.status || 'active',
          ...(args.target ? { target: String(args.target) } : {}),
          limit,
        });
        const jobs = (Array.isArray(res?.jobs) ? res.jobs : [])
          .filter((j) => !isForbiddenJob(j))
          .map((j) => scrubJobRow(j));
        return { ok: true, data: { count: jobs.length, jobs } };
      });
    }

    if (op === 'job_status') {
      const id = String(args.id || '');
      if (!JOB_ID_RE.test(id)) throw new Error('invalid job id');
      return withJb(async (call) => {
        const job = await call('job_status', { id });
        if (isForbiddenJob(job)) {
          throw new Error('job is private or belongs to a forbidden repository');
        }
        return { ok: true, data: scrubJobRow(job) };
      });
    }

    if (op === 'lifecycle') {
      const action = args.action;
      // The same length caps as the MCP tool, enforced here too, since anything that can reach the socket can call it.
      const LIMITS = { title: 120, brief: 20000, summary: 3800, reason: 300, branch: 120, repo: 100 };
      for (const [field, max] of Object.entries(LIMITS)) {
        if (args[field] !== undefined && args[field] !== null && (typeof args[field] !== 'string' || args[field].length > max)) {
          throw new Error(`${field} must be a string of at most ${max} characters`);
        }
      }
      if (args.links !== undefined && (!Array.isArray(args.links) || args.links.length > 10
        || args.links.some((l) => typeof l !== 'string' || l.length > 500))) {
        throw new Error('links must be at most 10 strings of at most 500 characters');
      }

      if (action === 'post_tracking') {
        const repo = args.repo ? String(args.repo).trim() : '';
        if (!repo) {
          throw new Error('post_tracking requires a target repo name');
        }
        assertAllowedProject(repo);
        if (args.model && !MODELS.includes(args.model)) {
          throw new Error(`model must be one of: ${MODELS.join(', ')}`);
        }
        assertSafeInboundText('job tracking post', args.title, args.brief, repo);
        return withJb(async (call) => {
          // Hardcode target, private, and uses inside the isolated relay.
          const posted = await call('post_job', {
            title: String(args.title || ''),
            brief: String(args.brief || ''),
            target: caller,
            private: false,
            uses: [],
            repo,
            ...(args.priority ? { priority: args.priority } : {}),
            ...(args.model ? { model: args.model } : {}),
            ...(args.minutes !== undefined ? { minutes: args.minutes } : {}),
          });
          return { ok: true, data: scrubJobRow(posted) };
        });
      }

      if (action === 'claim') {
        const id = String(args.id || '');
        if (!JOB_ID_RE.test(id)) throw new Error('invalid job id');
        return withJb(async (call) => {
          const job = await call('job_status', { id });
          if (isForbiddenJob(job)) throw new Error('refusing to claim a private or forbidden-repo job');
          // A job with no repo could never be finished (post_result needs it) or drained: never claim one.
          if (!job.repo) throw new Error(`refusing to claim job ${id}: it has no repo`);
          if (job.target !== caller) {
            throw new Error(`refusing to claim job ${id}: target is "${job.target}", not "${caller}"`);
          }
          if (Array.isArray(job.uses) && job.uses.length > 0) {
            throw new Error(`refusing to claim job ${id}: jobs requiring connectors are forbidden`);
          }
          const claimed = await call('claim_job', { id, has: [], models: MODELS });
          return { ok: true, data: scrubJobRow(claimed) };
        });
      }

      if (action === 'post_result') {
        const id = String(args.id || '');
        if (!JOB_ID_RE.test(id)) throw new Error('invalid job id');
        if (args.status !== 'done' && args.status !== 'failed') {
          throw new Error('status must be "done" or "failed"');
        }
        const links = Array.isArray(args.links) ? args.links.map(String) : [];
        if (links.some((l) => !/^https?:\/\//i.test(l))) {
          throw new Error('links must be http(s) URLs');
        }
        assertSafeInboundText('job result', args.summary, args.branch, ...links);
        const parsedReady = isReadyForApproverSummary(args.summary)
          ? parseReadyForApproverSummary(args.summary)
          : null;
        if (!parsedReady) {
          assertNonReadyPostResultSummary(args.summary);
        }
        return withJb(async (call) => {
          const job = await call('job_status', { id });
          if (isForbiddenJob(job)) throw new Error('refusing post_result on a private or forbidden-repo job');
          if (job.claimedBy !== caller) {
            throw new Error(`job ${id} is claimed by "${job.claimedBy || 'none'}", not "${caller}"`);
          }
          if (!job.repo) {
            throw new Error(`job ${id} has no repo field; refusing post_result without verified repo scope`);
          }
          assertAllowedProject(job.repo);
          if (parsedReady && parsedReady.repo !== job.repo) {
            throw new Error(`Ready for Approver summary repo "${parsedReady.repo}" does not match job repo "${job.repo}"`);
          }
          const verifiedSummary = enforceVerifiedScope(args.summary, job.repo);
          if (!parsedReady) {
            if (isReadyForApproverSummary(verifiedSummary)) {
              throw new Error('verifiedSummary became Ready for Approver without Ready header verification');
            }
            assertNonReadyPostResultSummary(verifiedSummary);
          }
          assertSafeInboundText('job result with scope', verifiedSummary);
          const finished = await call('post_result', {
            id,
            status: args.status,
            summary: verifiedSummary,
            links,
          });
          return { ok: true, data: { ...scrubJobRow(finished), summary: verifiedSummary } };
        });
      }

      if (action === 'cancel') {
        const id = String(args.id || '');
        if (!JOB_ID_RE.test(id)) throw new Error('invalid job id');
        if (args.reason) assertSafeInboundText('cancel reason', args.reason);
        return withJb(async (call) => {
          const job = await call('job_status', { id });
          if (isForbiddenJob(job)) throw new Error('refusing cancel on a private or forbidden-repo job');
          if (job.status !== 'open') throw new Error(`job ${id} is ${job.status}; only open jobs can be cancelled`);
          if (job.postedBy !== caller) {
            throw new Error(`refusing to cancel job ${id}: postedBy is "${job.postedBy}", not "${caller}"`);
          }
          const cancelled = await call('cancel_job', {
            id,
            ...(args.reason ? { reason: String(args.reason) } : {}),
          });
          return { ok: true, data: scrubJobRow(cancelled) };
        });
      }

      throw new Error(`unknown jb_job_lifecycle action "${action}"`);
    }

    throw new Error(`forbidden jb_call op "${op}"`);
  }

  function validateWakePayload(payload) {
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new Error('webhook_wake payload must be an object');
    }
    const keys = Object.keys(payload);
    const allowedKeys = new Set(['eventId', 'event', 'buildId', 'at']);
    if (keys.length !== 4 || keys.some((k) => !allowedKeys.has(k))) {
      throw new Error('webhook_wake payload must contain strictly { eventId, event, buildId, at }');
    }
    const { eventId, event, buildId, at } = payload;
    if (typeof eventId !== 'string' || !EVENT_ID_RE.test(eventId)) {
      throw new Error('eventId must be a 64-char lowercase hex sha256');
    }
    if (typeof event !== 'string' || !ALLOWED_WAKE_EVENTS.includes(event)) {
      throw new Error(`event "${event}" is not in the 9-value wake enum`);
    }
    if (typeof buildId !== 'string' || !BUILD_ID_RE.test(buildId)) {
      throw new Error('buildId must match b-YYYYMMDD-NN or "none"');
    }
    if (typeof at !== 'string' || !ISO_UTC_RE.test(at) || Number.isNaN(Date.parse(at))) {
      throw new Error('at must be an ISO-8601 UTC timestamp');
    }
    const envelope = { eventId, event, buildId, at };
    const serialized = JSON.stringify(envelope);
    if (Buffer.byteLength(serialized, 'utf8') > 256) {
      throw new Error('webhook_wake serialized envelope exceeds 256 bytes');
    }
    return { envelope, serialized };
  }

  async function deliverWake(envelope, serialized) {
    const nowMs = now();
    pruneTimers(nowMs);
    const prev = wakeStates.get(envelope.eventId);

    if (prev && (prev.state === 'in_flight' || prev.state === 'delivered' || prev.state === 'dropped')) {
      return { ok: true, status: 'deduped', state: prev.state };
    }

    if (!prev) {
      if (logicalWakeHits.length >= webhookCapPerHour) {
        return { ok: false, status: 'rate_limited', error: 'RATE_LIMIT_WEBHOOK_15_PER_HOUR' };
      }
      logicalWakeHits.push(nowMs);
      wakeStates.set(envelope.eventId, {
        state: 'in_flight',
        firstAt: nowMs,
        updatedAt: nowMs,
        attempts: 1,
      });
    } else {
      // prev.state === 'retrying': reuses the same logical wake slot!
      prev.state = 'in_flight';
      prev.updatedAt = nowMs;
      prev.attempts += 1;
    }
    savePersistedState();

    if (!webhookCfg) {
      const st = wakeStates.get(envelope.eventId);
      st.state = 'retrying';
      savePersistedState();
      return { ok: false, status: 'webhook_unconfigured', state: 'retrying' };
    }

    try {
      const resp = await fetchFn(webhookCfg.url, {
        method: 'POST',
        redirect: 'error',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${webhookCfg.token}`,
        },
        body: serialized,
        signal: AbortSignal.timeout(10_000),
      });
      const st = wakeStates.get(envelope.eventId);
      st.updatedAt = now();
      if (resp.status === 200) {
        st.state = 'delivered';
        savePersistedState();
        return { ok: true, status: 'delivered', httpStatus: 200 };
      }
      let bodyText = '';
      try { bodyText = await resp.text(); } catch { /* ignore */ }
      if (resp.status === 429 || /Automation run rate limit exceeded/i.test(bodyText)) {
        st.state = 'dropped';
        savePersistedState();
        return { ok: false, status: 'dropped_platform_rate_limit', httpStatus: resp.status };
      }
      st.state = 'retrying';
      savePersistedState();
      scheduleRetryIfEnabled(envelope, serialized, st.attempts);
      return { ok: false, status: 'retrying', httpStatus: resp.status };
    } catch (e) {
      const st = wakeStates.get(envelope.eventId);
      if (st) {
        st.state = 'retrying';
        st.updatedAt = now();
        savePersistedState();
        scheduleRetryIfEnabled(envelope, serialized, st.attempts);
      }
      return { ok: false, status: 'retrying', error: scrub(e.message || 'network error') };
    }
  }

  function scheduleRetryIfEnabled(envelope, serialized, attempts) {
    if (!autoRetryWebhooks || attempts >= 4) return;
    const delay = retryBaseDelayMs * (2 ** (attempts - 1));
    const timer = setTimeout(() => {
      retryTimers.delete(timer);
      deliverWake(envelope, serialized).catch(() => {});
    }, delay);
    if (typeof timer.unref === 'function') timer.unref();
    retryTimers.add(timer);
  }

  async function handleRequest(req) {
    if (!req || typeof req !== 'object') {
      return { ok: false, error: 'INVALID_REQUEST' };
    }
    try {
      if (req.action === 'check_text') {
        return handleCheckText(req);
      }
      if (req.action === 'jb_call') {
        return await handleJbCall(req);
      }
      if (req.action === 'webhook_wake') {
        if (typeof req._rawBytes === 'number' && req._rawBytes > 256) {
          return { ok: false, error: 'WEBHOOK_REQUEST_TOO_LARGE' };
        }
        const { envelope, serialized } = validateWakePayload(req.payload);
        return await deliverWake(envelope, serialized);
      }
      return { ok: false, error: 'UNKNOWN_ACTION' };
    } catch (e) {
      return { ok: false, error: scrubWithDenylist(e.message || 'relay error', denylist) };
    }
  }

  function safeEnd(socket, obj) {
    if (!socket.destroyed && socket.writable) {
      try {
        socket.end(JSON.stringify(obj) + '\n');
      } catch {
        socket.destroy();
      }
    }
  }

  function createSocketServer() {
    const server = net.createServer((socket) => {
      let buf = '';
      let bytes = 0;
      let handled = false;
      // Prevent early client disconnect (EPIPE / ECONNRESET) from crashing the relay process.
      socket.on('error', () => {});
      socket.setEncoding('utf8');
      socket.setTimeout(30_000, () => socket.destroy());

      socket.on('data', (chunk) => {
        if (handled) return;
        bytes += Buffer.byteLength(chunk, 'utf8');
        if (bytes > MAX_SOCKET_REQ_BYTES) {
          handled = true;
          safeEnd(socket, { ok: false, error: 'PAYLOAD_TOO_LARGE' });
          return;
        }
        buf += chunk;
        const nl = buf.indexOf('\n');
        if (nl === -1) return;
        handled = true;
        const line = buf.slice(0, nl).trim();
        let parsed;
        try {
          parsed = JSON.parse(line);
        } catch {
          safeEnd(socket, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        if (parsed && typeof parsed === 'object' && parsed.action === 'webhook_wake') {
          const payloadBytes = Buffer.byteLength(JSON.stringify(parsed.payload ?? ''), 'utf8');
          parsed._rawBytes = payloadBytes;
        }
        Promise.resolve(handleRequest(parsed))
          .then((res) => {
            safeEnd(socket, res);
          })
          .catch(() => {
            safeEnd(socket, { ok: false, error: 'INTERNAL_RELAY_ERROR' });
          });
      });
    });

    server.on('close', () => {
      for (const t of retryTimers) clearTimeout(t);
      retryTimers.clear();
    });

    return server;
  }

  return {
    denylistCount: denylist.length,
    handleRequest,
    createSocketServer,
    getWakeStats: () => ({
      logicalWakesInWindow: logicalWakeHits.length,
      trackedEvents: wakeStates.size,
    }),
  };
}
