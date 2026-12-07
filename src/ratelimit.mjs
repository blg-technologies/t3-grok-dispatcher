// Durable sliding-window rate limits, per-thread 6-send cap, concurrency cap (4 live threads),
// PR & jobboard write caps, and 401 tarpit calculation (persisted in <stateDir>/ratelimit.json, 0600).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { defaultStateDir, providerRole } from './config.mjs';

const MIN_MS = 60_000;
const MIN15_MS = 15 * MIN_MS;
const HOUR_MS = 60 * MIN_MS;
const DAY_MS = 24 * HOUR_MS;

export const LIMITS = Object.freeze({
  httpBurstPerMin: 60,
  maxBodyBytes: 128 * 1024,
  handlerTimeoutMs: 65_000,
  maxConcurrentThreads: 4,
  startPer15m: 6,
  startPer24h: 30,
  reserveStartPer1h: 6,
  reserveStartPer24h: 12,
  apiStartPer24h: 8,
  primaryFableStartPer24h: 10,
  sendPer15m: 12,
  sendPer24h: 60,
  sendPerThread: 6,
  postTrackingPer15m: 4,
  postTrackingPer24h: 15,
  jbWritePer15m: 12,
  jbWritePer24h: 48,
  prWritePer15m: 8,
  prWritePer24h: 30,
  readPerMin: 30,
  alertPostPer15m: 4,
  alertPostPer24h: 24,
});

export const READ_RATE_LIMITED_TOOLS = new Set([
  't3_wake_context',
  't3_thread_list',
  't3_thread_show',
  't3_git_status',
  't3_gh_pr_read',
]);

export class RateLimitError extends Error {
  constructor(code, message, retryAfterSec = 60) {
    super(message);
    this.code = code;
    this.retryAfterSec = Math.max(1, Math.ceil(retryAfterSec));
  }
}

function emptyState() {
  return {
    http: [],
    startsAll: [],
    startsReserve: [],
    startsApi: [],
    startsPrimaryFable: [],
    sendsAll: [],
    sendsByThread: {},
    postTracking: [],
    alertPosts: [],
    jbWrites: [],
    prWrites: [],
    reads: [],
    badBearer: [],
  };
}

export class RateLimiter {
  constructor({
    stateDir = defaultStateDir(),
    limits = LIMITS,
    tarpitMinMs = 2000,
    tarpitMaxMs = 10000,
    now = () => Date.now(),
  } = {}) {
    this.stateDir = stateDir;
    this.file = path.join(stateDir, 'ratelimit.json');
    this.limits = { ...LIMITS, ...limits };
    this.tarpitMinMs = tarpitMinMs;
    this.tarpitMaxMs = tarpitMaxMs;
    this.now = now;
    this.corrupt = false;
    this.lastBadBearerSaveMs = 0;
    this.state = this.load();
  }

  load() {
    try {
      const raw = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        this.corrupt = true;
        return emptyState();
      }
      return { ...emptyState(), ...raw, sendsByThread: { ...(raw?.sendsByThread || {}) } };
    } catch (e) {
      if (e.code === 'ENOENT') return emptyState();
      // Fail closed if an existing ratelimit.json was corrupted on disk rather than resetting counters to 0.
      this.corrupt = true;
      return emptyState();
    }
  }

  assertStateHealthy() {
    if (this.corrupt) {
      throw new RateLimitError('RATE_LIMIT_STATE_CORRUPT', 'ratelimit.json is unreadable or corrupt; failing closed', 300);
    }
  }

  save() {
    fs.mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(this.stateDir, 0o700); } catch { /* ignore */ }
    const tmp = `${this.file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state) + '\n', { mode: 0o600 });
    try { fs.chmodSync(tmp, 0o600); } catch { /* ignore */ }
    fs.renameSync(tmp, this.file);
  }

  prune(nowMs = this.now()) {
    const keep = (arr, windowMs) => (Array.isArray(arr) ? arr.filter((t) => typeof t === 'number' && nowMs - t < windowMs) : []);
    this.state.http = keep(this.state.http, MIN_MS);
    this.state.startsAll = keep(this.state.startsAll, DAY_MS);
    this.state.startsReserve = keep(this.state.startsReserve, DAY_MS);
    this.state.startsApi = keep(this.state.startsApi, DAY_MS);
    this.state.startsPrimaryFable = keep(this.state.startsPrimaryFable, DAY_MS);
    this.state.sendsAll = keep(this.state.sendsAll, DAY_MS);
    this.state.postTracking = keep(this.state.postTracking, DAY_MS);
    this.state.alertPosts = keep(this.state.alertPosts, DAY_MS);
    this.state.jbWrites = keep(this.state.jbWrites, DAY_MS);
    this.state.prWrites = keep(this.state.prWrites, DAY_MS);
    this.state.reads = keep(this.state.reads, MIN_MS);
    this.state.badBearer = keep(this.state.badBearer, HOUR_MS).slice(-32);

    const threadTtlMs = 30 * DAY_MS;
    for (const [tid, entry] of Object.entries(this.state.sendsByThread || {})) {
      if (entry && typeof entry === 'object' && typeof entry.updatedAt === 'number' && nowMs - entry.updatedAt > threadTtlMs) {
        delete this.state.sendsByThread[tid];
      }
    }
  }

  windowCheck(arr, windowMs, cap, code, label, nowMs) {
    this.assertStateHealthy();
    const recent = arr.filter((t) => nowMs - t < windowMs);
    if (recent.length >= cap) {
      const oldest = Math.min(...recent);
      const retrySec = Math.max(1, Math.ceil((oldest + windowMs - nowMs) / 1000));
      throw new RateLimitError(code, `rate limit exceeded for ${label} (max ${cap})`, retrySec);
    }
  }

  checkAndRecordHttp(nowMs = this.now()) {
    this.prune(nowMs);
    this.windowCheck(this.state.http, MIN_MS, this.limits.httpBurstPerMin, 'RATE_LIMIT_HTTP_BURST', 'HTTP transport (60/min)', nowMs);
    this.state.http.push(nowMs);
    this.save();
  }

  recordBadBearer(nowMs = this.now()) {
    this.prune(nowMs);
    this.state.badBearer = [...this.state.badBearer, nowMs].slice(-32);
    // Throttle disk writes under 401 floods to at most once every 2 seconds while keeping in-memory tarpit exact.
    if (nowMs - this.lastBadBearerSaveMs >= 2000) {
      this.lastBadBearerSaveMs = nowMs;
      try { if (!this.corrupt) this.save(); } catch { /* ignore */ }
    }
    const n = this.state.badBearer.length;
    if (this.tarpitMaxMs <= 0) return 0;
    const delay = this.tarpitMinMs * (2 ** Math.min(4, n - 1));
    return Math.min(this.tarpitMaxMs, Math.max(this.tarpitMinMs, delay));
  }

  checkAndRecordRead(toolName, nowMs = this.now()) {
    this.assertStateHealthy();
    if (!READ_RATE_LIMITED_TOOLS.has(toolName)) return;
    this.prune(nowMs);
    this.windowCheck(this.state.reads, MIN_MS, this.limits.readPerMin, 'RATE_LIMIT_READ_TOOLS', 'read tools (30/min)', nowMs);
    this.state.reads.push(nowMs);
    this.save();
  }

  checkThreadStart({ provider, model, activeLiveThreads = 0, nowMs = this.now() }) {
    this.assertStateHealthy();
    this.prune(nowMs);
    const role = providerRole(provider);
    if (activeLiveThreads >= this.limits.maxConcurrentThreads) {
      throw new RateLimitError(
        'RATE_LIMIT_CONCURRENT_THREADS',
        `max concurrent active T3 threads (${this.limits.maxConcurrentThreads}) reached`,
        60,
      );
    }
    this.windowCheck(this.state.startsAll, MIN15_MS, this.limits.startPer15m, 'RATE_LIMIT_START_15M', 't3_thread_start (6/15m)', nowMs);
    this.windowCheck(this.state.startsAll, DAY_MS, this.limits.startPer24h, 'RATE_LIMIT_START_24H', 't3_thread_start (30/24h)', nowMs);

    if (role === 'reserve') {
      this.windowCheck(this.state.startsReserve, HOUR_MS, this.limits.reserveStartPer1h, 'RATE_LIMIT_RESERVE_1H', 'reserve seat starts (6/1h)', nowMs);
      this.windowCheck(this.state.startsReserve, DAY_MS, this.limits.reserveStartPer24h, 'RATE_LIMIT_RESERVE_24H', 'reserve seat starts (12/24h)', nowMs);
    }
    if (role === 'api_fallback' || role === 'api') {
      this.windowCheck(this.state.startsApi, DAY_MS, this.limits.apiStartPer24h, 'RATE_LIMIT_API_24H', 'paid API starts (8/24h)', nowMs);
    }
    if (role === 'primary' && /fable/i.test(String(model || ''))) {
      this.windowCheck(this.state.startsPrimaryFable, DAY_MS, this.limits.primaryFableStartPer24h, 'RATE_LIMIT_PRIMARY_FABLE_24H', 'primary seat Fable starts (10/24h)', nowMs);
    }
  }

  recordThreadStart({ provider, model, nowMs = this.now() }) {
    this.prune(nowMs);
    this.state.startsAll.push(nowMs);
    const role = providerRole(provider);
    if (role === 'reserve') this.state.startsReserve.push(nowMs);
    if (role === 'api_fallback' || role === 'api') this.state.startsApi.push(nowMs);
    if (role === 'primary' && /fable/i.test(String(model || ''))) this.state.startsPrimaryFable.push(nowMs);
    this.save();
  }

  threadSendCount(threadId) {
    const raw = this.state.sendsByThread[threadId];
    if (typeof raw === 'number') return raw;
    if (raw && typeof raw === 'object' && typeof raw.count === 'number') return raw.count;
    return 0;
  }

  checkThreadSend({ threadId, nowMs = this.now() }) {
    this.assertStateHealthy();
    this.prune(nowMs);
    const countForThread = this.threadSendCount(threadId);
    if (countForThread >= this.limits.sendPerThread) {
      throw new RateLimitError(
        'RATE_LIMIT_THREAD_SEND_CAP_6',
        `thread ${threadId} reached the ${this.limits.sendPerThread}-send cap; start a successor branch if further revisions are needed`,
        300,
      );
    }
    this.windowCheck(this.state.sendsAll, MIN15_MS, this.limits.sendPer15m, 'RATE_LIMIT_SEND_15M', 't3_thread_send (12/15m)', nowMs);
    this.windowCheck(this.state.sendsAll, DAY_MS, this.limits.sendPer24h, 'RATE_LIMIT_SEND_24H', 't3_thread_send (60/24h)', nowMs);
  }

  recordThreadSend({ threadId, nowMs = this.now() }) {
    this.prune(nowMs);
    this.state.sendsAll.push(nowMs);
    const nextCount = this.threadSendCount(threadId) + 1;
    this.state.sendsByThread[threadId] = { count: nextCount, updatedAt: nowMs };
    this.save();
    return nextCount;
  }

  checkAndRecordPostTracking(nowMs = this.now()) {
    this.prune(nowMs);
    this.windowCheck(this.state.postTracking, MIN15_MS, this.limits.postTrackingPer15m, 'RATE_LIMIT_POST_TRACKING_15M', 'post_tracking (4/15m)', nowMs);
    this.windowCheck(this.state.postTracking, DAY_MS, this.limits.postTrackingPer24h, 'RATE_LIMIT_POST_TRACKING_24H', 'post_tracking (15/24h)', nowMs);
    this.state.postTracking.push(nowMs);
    this.save();
  }

  // Watcher security alerts have a bucket of their own, so Grok's tracking posts can never use it up. The watcher
  // checks for room first and records only a post the board accepted, so failed attempts cost nothing.
  checkAlertPostRoom(nowMs = this.now()) {
    this.prune(nowMs);
    this.windowCheck(this.state.alertPosts, MIN15_MS, this.limits.alertPostPer15m, 'RATE_LIMIT_ALERT_POST_15M', 'alert posts (4/15m)', nowMs);
    this.windowCheck(this.state.alertPosts, DAY_MS, this.limits.alertPostPer24h, 'RATE_LIMIT_ALERT_POST_24H', 'alert posts (24/24h)', nowMs);
  }

  recordAlertPost(nowMs = this.now()) {
    this.prune(nowMs);
    this.state.alertPosts.push(nowMs);
    this.save();
  }

  checkAndRecordAlertPost(nowMs = this.now()) {
    this.checkAlertPostRoom(nowMs);
    this.recordAlertPost(nowMs);
  }

  checkAndRecordJbWrite(nowMs = this.now()) {
    this.prune(nowMs);
    this.windowCheck(this.state.jbWrites, MIN15_MS, this.limits.jbWritePer15m, 'RATE_LIMIT_JB_WRITE_15M', 'jb_job_lifecycle writes (12/15m)', nowMs);
    this.windowCheck(this.state.jbWrites, DAY_MS, this.limits.jbWritePer24h, 'RATE_LIMIT_JB_WRITE_24H', 'jb_job_lifecycle writes (48/24h)', nowMs);
    this.state.jbWrites.push(nowMs);
    this.save();
  }

  checkAndRecordPrWrite(nowMs = this.now()) {
    this.prune(nowMs);
    this.windowCheck(this.state.prWrites, MIN15_MS, this.limits.prWritePer15m, 'RATE_LIMIT_PR_WRITE_15M', 'PR write tools (8/15m)', nowMs);
    this.windowCheck(this.state.prWrites, DAY_MS, this.limits.prWritePer24h, 'RATE_LIMIT_PR_WRITE_24H', 'PR write tools (30/24h)', nowMs);
    this.state.prWrites.push(nowMs);
    this.save();
  }

  snapshot(nowMs = this.now()) {
    this.prune(nowMs);
    const countIn = (arr, ms) => arr.filter((t) => nowMs - t < ms).length;
    return {
      httpLast1m: countIn(this.state.http, MIN_MS),
      readsLast1m: countIn(this.state.reads, MIN_MS),
      startsLast15m: countIn(this.state.startsAll, MIN15_MS),
      startsLast24h: countIn(this.state.startsAll, DAY_MS),
      reserveStartsLast1h: countIn(this.state.startsReserve, HOUR_MS),
      reserveStartsLast24h: countIn(this.state.startsReserve, DAY_MS),
      apiStartsLast24h: countIn(this.state.startsApi, DAY_MS),
      primaryFableStartsLast24h: countIn(this.state.startsPrimaryFable, DAY_MS),
      sendsLast15m: countIn(this.state.sendsAll, MIN15_MS),
      sendsLast24h: countIn(this.state.sendsAll, DAY_MS),
      postTrackingLast15m: countIn(this.state.postTracking, MIN15_MS),
      postTrackingLast24h: countIn(this.state.postTracking, DAY_MS),
      alertPostsLast15m: countIn(this.state.alertPosts, MIN15_MS),
      alertPostsLast24h: countIn(this.state.alertPosts, DAY_MS),
      jbWritesLast15m: countIn(this.state.jbWrites, MIN15_MS),
      prWritesLast15m: countIn(this.state.prWrites, MIN15_MS),
      limits: this.limits,
    };
  }
}
