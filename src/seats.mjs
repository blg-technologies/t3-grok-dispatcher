// Provider-to-seat mapping (config.json "providers"), T3 Code policy.json intersection, a 60s cached usage
// reader (seat readings committed to a git repository), 150-minute staleness checks, and non-overridable 90%
// seat-bar stops.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getProviders, providerEntry, USAGE_FILE_RE, USAGE_REF_RE } from './config.mjs';
import { FenceError, MODEL_SLUG_RE } from './fences.mjs';
import { execGitFile, runGitChecked } from './gitsafe.mjs';
import { GIT_UPLOAD_PACK_ARG } from './shared.mjs';

export const STALE_MINUTES = 150;
export const API_SPEND_STALE_MINUTES = 24 * 60;

export class SeatStopError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.code = code;
    this.details = details;
  }
}

export function readPolicyAllowedDrivers(policyFile) {
  if (!policyFile) return { ok: false, reason: 'T3 Code policy file is not configured', drivers: [] };
  try {
    const raw = fs.readFileSync(policyFile, 'utf8');
    const parsed = JSON.parse(raw);
    const list = parsed?.limits?.providers?.allowedDrivers ?? parsed?.allowedDrivers;
    if (!Array.isArray(list)) return { ok: false, reason: 'allowedDrivers array missing in policy.json', drivers: [] };
    // Never expose opencode, even if listed in policy.json.
    const drivers = list.filter((d) => typeof d === 'string' && d !== 'opencode');
    return { ok: true, drivers };
  } catch (e) {
    return { ok: false, reason: `cannot read T3 Code policy file (${e.code || e.name})`, drivers: [] };
  }
}

export function enabledProviders(policyFile) {
  const pol = readPolicyAllowedDrivers(policyFile);
  if (!pol.ok) return { ok: false, reason: pol.reason, providers: [] };
  const allowedSet = new Set(pol.drivers);
  const providers = Object.values(getProviders())
    .filter((entry) => allowedSet.has(entry.driver))
    .map((entry) => ({
      provider: entry.provider,
      role: entry.role,
      seat: entry.seat,
      driver: entry.driver,
      modelHints: entry.modelHints,
    }));
  return { ok: true, providers };
}

export function parseSeatJson(rawText, nowDate = new Date()) {
  const nowMs = nowDate.getTime();
  if (!rawText || typeof rawText !== 'string') {
    return {
      ok: false,
      unreadable: true,
      stale: true,
      ageMinutes: null,
      readAt: null,
      fiveHour: null,
      weeklyAll: null,
      weeklyFable: null,
      activeWindows: [],
      expiredWindows: [],
      over90: [],
      earliestResetAt: null,
      resetInMinutes: null,
    };
  }
  let data;
  try {
    data = JSON.parse(rawText.replace(/^\uFEFF/, ''));
  } catch {
    return {
      ok: false,
      unreadable: true,
      stale: true,
      ageMinutes: null,
      readAt: null,
      fiveHour: null,
      weeklyAll: null,
      weeklyFable: null,
      activeWindows: [],
      expiredWindows: [],
      over90: [],
      earliestResetAt: null,
      resetInMinutes: null,
    };
  }
  const readMs = data?.time ? Date.parse(data.time) : Number.NaN;
  if (!data || typeof data !== 'object' || data.status !== 'ok' || Number.isNaN(readMs)) {
    return {
      ok: false,
      unreadable: true,
      stale: true,
      ageMinutes: null,
      readAt: data?.time ?? null,
      fiveHour: null,
      weeklyAll: null,
      weeklyFable: null,
      activeWindows: [],
      expiredWindows: [],
      over90: [],
      earliestResetAt: null,
      resetInMinutes: null,
    };
  }
  const exactAgeMin = (nowMs - readMs) / 60000;
  const ageMinutes = Math.round(exactAgeMin * 10) / 10;
  const stale = exactAgeMin > STALE_MINUTES || exactAgeMin < -15;

  const activeWindows = [];
  const expiredWindows = [];
  for (const w of Array.isArray(data.windows) ? data.windows : []) {
    if (!w || typeof w !== 'object') continue;
    const label = String(w.label || '');
    // A figure must be a finite, non-negative JSON number; anything else ("95%", null, -1) counts as missing.
    const pct = typeof w.percentUsed === 'number' && Number.isFinite(w.percentUsed) && w.percentUsed >= 0 ? w.percentUsed : null;
    const resetsAt = typeof w.resetsAt === 'string' ? w.resetsAt : null;
    if (resetsAt) {
      const resetMs = Date.parse(resetsAt);
      if (!Number.isNaN(resetMs) && resetMs <= nowMs) {
        expiredWindows.push({ label, percentUsed: pct, resetsAt });
        continue;
      }
    }
    activeWindows.push({ label, percentUsed: pct, resetsAt });
  }
  // A fresh reading with no numeric window at all (empty, or the scraper lost the figures), or with any active window
  // missing its figure, reads as unreadable: a missing figure could be the one at 90%.
  if (![...activeWindows, ...expiredWindows].some((w) => typeof w.percentUsed === 'number')
    || activeWindows.some((w) => typeof w.percentUsed !== 'number')) {
    return {
      ok: false,
      unreadable: true,
      stale: true,
      ageMinutes,
      readAt: data.time,
      fiveHour: null,
      weeklyAll: null,
      weeklyFable: null,
      activeWindows,
      expiredWindows,
      over90: [],
      earliestResetAt: null,
      resetInMinutes: null,
    };
  }

  const maxMatching = (re) => {
    let found = null;
    for (const w of activeWindows) {
      if (re.test(w.label) && typeof w.percentUsed === 'number') {
        found = found === null ? w.percentUsed : Math.max(found, w.percentUsed);
      }
    }
    return found;
  };

  const fiveHour = maxMatching(/5-hour/i);
  const weeklyAll = maxMatching(/all models/i);
  const weeklyFable = maxMatching(/fable/i);
  const over90 = activeWindows.filter((w) => typeof w.percentUsed === 'number' && w.percentUsed >= 90);

  let earliestResetMs = null;
  let earliestResetAt = null;
  for (const w of over90) {
    if (!w.resetsAt) continue;
    const ms = Date.parse(w.resetsAt);
    if (!Number.isNaN(ms) && (earliestResetMs === null || ms < earliestResetMs)) {
      earliestResetMs = ms;
      earliestResetAt = w.resetsAt;
    }
  }
  const resetInMinutes = earliestResetMs !== null ? Math.max(0, Math.round((earliestResetMs - nowMs) / 60000)) : null;

  return {
    ok: true,
    unreadable: false,
    stale,
    plan: data.plan ?? null,
    readAt: data.time,
    ageMinutes,
    fiveHour,
    weeklyAll,
    weeklyFable,
    activeWindows,
    expiredWindows,
    // A 5-hour or all-models window with a numeric figure must exist (active or expired), and no active one may lack
    // its figure; otherwise the 90% stops would see nothing.
    hasCoreWindows: [...activeWindows, ...expiredWindows]
      .some((w) => /5-hour|all models/i.test(w.label) && typeof w.percentUsed === 'number')
      && !activeWindows.some((w) => /5-hour|all models/i.test(w.label) && typeof w.percentUsed !== 'number'),
    over90,
    earliestResetAt,
    resetInMinutes,
  };
}

const SPEND_RESERVED_KEYS = new Set(['time', 'present', 'ok', 'stale', 'readAt', 'ageMinutes', 'reason']);

export function parseApiSpendJson(rawText, nowDate = new Date()) {
  if (!rawText) return { present: false };
  try {
    const d = JSON.parse(rawText.replace(/^\uFEFF/, ''));
    const readMs = d?.time ? Date.parse(d.time) : Number.NaN;
    if (!d || typeof d !== 'object' || Number.isNaN(readMs)) {
      return { present: true, ok: false, stale: true, reason: 'invalid API spend reading' };
    }
    const ageMinutes = (nowDate.getTime() - readMs) / 60000;
    const stale = ageMinutes > API_SPEND_STALE_MINUTES || ageMinutes < -15;
    // Every top-level numeric field is a month-to-date USD figure (anthropicUsd, xaiUsd, or any provider's spendKey).
    const figures = {};
    for (const [k, v] of Object.entries(d)) {
      if (SPEND_RESERVED_KEYS.has(k)) continue;
      if (typeof v !== 'number') {
        // A spend figure (a "...Usd" key) that is not a JSON number is a broken reading, not a missing one.
        if (/Usd$/.test(k)) return { present: true, ok: false, stale: true, reason: 'non-numeric spend in API spend reading' };
        continue;
      }
      if (!Number.isFinite(v) || v < 0) {
        return { present: true, ok: false, stale: true, reason: 'non-numeric or negative spend in API spend reading' };
      }
      figures[k] = v;
    }
    // Figures must be JSON numbers (a string or an array is not a figure: Number("") would read as $0).
    if (Object.keys(figures).length === 0) {
      return { present: true, ok: false, stale: true, reason: 'no spend figures in API spend reading' };
    }
    return {
      present: true,
      ok: true,
      stale,
      readAt: d.time,
      ageMinutes: Math.round(ageMinutes * 10) / 10,
      ...figures,
    };
  } catch {
    return { present: true, ok: false, stale: true, reason: 'malformed API spend reading' };
  }
}

// A fresh reading with no 5-hour or all-models window (empty, or labels renamed) cannot show a 90% stop: refuse.
function assertCoreWindows(seat, label, usage) {
  if (!seat.hasCoreWindows) {
    throw new SeatStopError('STOP_USAGE_NO_WINDOWS', `${label} seat reading has no 5-hour or all-models window; refusing`, { usage });
  }
}

// Paid API starts (api_fallback and api roles) need a fresh spend reading: none, unreadable or > 24h old refuses them.
function assertFreshApiSpend(usage) {
  if (!usage.apiSpend.present) {
    throw new SeatStopError('STOP_NO_API_SPEND', 'no API spend reading is available; paid API starts are refused', { usage });
  }
  if (!usage.apiSpend.ok || usage.apiSpend.stale) {
    throw new SeatStopError('STOP_STALE_API_SPEND', 'API spend reading is > 24h stale or unreadable', { usage });
  }
}

// Configured UTC windows when other scheduled work uses the reserve seat ([{ days, fromHour, toHour }]).
export function inQuietWindow(date, windows = []) {
  const day = date.getUTCDay();
  const hour = date.getUTCHours();
  for (const w of Array.isArray(windows) ? windows : []) {
    if (!w || typeof w !== 'object') continue;
    const days = Array.isArray(w.days) && w.days.length ? w.days : [0, 1, 2, 3, 4, 5, 6];
    if (!days.includes(day)) continue;
    if (Number.isInteger(w.fromHour) && Number.isInteger(w.toHour) && hour >= w.fromHour && hour <= w.toHour) return true;
  }
  return false;
}

export class SeatManager {
  constructor({
    usageRepoDir = null,
    usage = {},
    spendCaps = {},
    policyFile = null,
    stateDir = null,
    audit = null,
    hasRunningReserveThreadFn = null,
    fetchEveryMs = 60_000,
    execGit = null,
    now = () => new Date(),
  } = {}) {
    this.usageRepoDir = usageRepoDir;
    this.usage = {
      ref: 'origin/main',
      primaryFile: 'usage/primary-seat.json',
      reserveFile: 'usage/reserve-seat.json',
      spendFile: 'usage/api-spend.json',
      reserveQuietWindowsUtc: [],
      ...(usage || {}),
    };
    this.spendCaps = { anthropicUsd: 0, xaiUsd: 0, ...(spendCaps || {}) };
    // A ref or file name that could be read as a git option is dropped, so the reading becomes unreadable (fail closed).
    if (!USAGE_REF_RE.test(String(this.usage.ref || ''))) this.usage.ref = null;
    for (const k of ['primaryFile', 'reserveFile', 'spendFile']) {
      const v = this.usage[k];
      if (v !== null && v !== undefined && (!USAGE_FILE_RE.test(String(v)) || String(v).includes('..'))) this.usage[k] = null;
    }
    this.policyFile = policyFile;
    this.stateDir = stateDir;
    this.audit = audit;
    this.hasRunningReserveThreadFn = hasRunningReserveThreadFn;
    this.fetchEveryMs = fetchEveryMs;
    this.now = now;
    this.lastFetchMs = 0;
    this.checkoutRefused = false;
    this.execGit = execGit || ((args) => {
      if (!this.usageRepoDir) return Promise.reject(new Error('usageRepoDir is not configured'));
      return runGitChecked(execGitFile(), this.usageRepoDir, args, { expectedOrigin: this.usage.originUrl ?? null });
    });
  }

  baselineFile() {
    return path.join(this.stateDir, 'reserve-baseline.json');
  }

  checkReserveBarDelta(reserve, nowDate) {
    if (!reserve.ok || !this.stateDir) return null;
    fs.mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
    const file = this.baselineFile();
    let prev = null;
    try {
      prev = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch { /* first reading */ }

    const weeklyWindow = reserve.activeWindows.find((w) => /all models/i.test(w.label));
    const current = {
      readAt: reserve.readAt,
      fiveHour: reserve.fiveHour,
      weeklyAll: reserve.weeklyAll,
      weeklyFable: reserve.weeklyFable,
      resetsAt: weeklyWindow?.resetsAt || null,
    };
    const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(current, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, file);

    if (!prev || prev.readAt === current.readAt) return null;
    if (prev.resetsAt && current.resetsAt) {
      const prevResetMs = Date.parse(prev.resetsAt);
      const currResetMs = Date.parse(current.resetsAt);
      // Consecutive readings of the same weekly window vary by sub-seconds/seconds; a reset advances resetsAt by days.
      if (!Number.isNaN(prevResetMs) && !Number.isNaN(currResetMs) && Math.abs(currResetMs - prevResetMs) > 10 * 60_000) {
        return null;
      }
    }

    const jumpedFiveHour = typeof current.fiveHour === 'number'
      && current.fiveHour > (typeof prev.fiveHour === 'number' ? prev.fiveHour : 0);
    const jumpedAll = typeof current.weeklyAll === 'number' && typeof prev.weeklyAll === 'number' && current.weeklyAll > prev.weeklyAll;
    const jumpedFable = typeof current.weeklyFable === 'number' && typeof prev.weeklyFable === 'number' && current.weeklyFable > prev.weeklyFable;
    if (!jumpedFiveHour && !jumpedAll && !jumpedFable) return null;

    const prevMs = Date.parse(prev.readAt) || 0;
    const readingDate = new Date(reserve.readAt);
    const summary = this.audit ? this.audit.summarize(nowDate) : { reserveStartsSince: () => 0 };
    const ledgeredReserveStarts = summary.reserveStartsSince(prevMs);
    const hasRunningReserve = typeof this.hasRunningReserveThreadFn === 'function' ? Boolean(this.hasRunningReserveThreadFn()) : false;
    if (ledgeredReserveStarts > 0 || hasRunningReserve || inQuietWindow(readingDate, this.usage.reserveQuietWindowsUtc)) return null;

    const alertMsg = `RESERVE_BAR_MOVED_WITHOUT_LEDGER: reserve seat rose (5h ${prev.fiveHour ?? '?'}%->${current.fiveHour ?? '?'}%, all ${prev.weeklyAll ?? '?'}%->${current.weeklyAll ?? '?'}%, fable ${prev.weeklyFable ?? '?'}%->${current.weeklyFable ?? '?'}%) with 0 ledgered reserve_seat starts`;
    if (this.audit) {
      this.audit.write({
        tool: 't3_seat_usage',
        seat: 'reserve_seat',
        decision: 'alert',
        alert: 'RESERVE_BAR_MOVED_WITHOUT_LEDGER',
        reason: alertMsg,
      });
    }
    return alertMsg;
  }

  async readUsage({ forceFetch = false, nowDate = this.now() } = {}) {
    const nowMs = nowDate.getTime();
    const ref = this.usage.ref;
    let fetchError = null;
    if (ref && (forceFetch || nowMs - this.lastFetchMs >= this.fetchEveryMs)) {
      try {
        const m = /^origin\/([A-Za-z0-9._/-]+)$/.exec(ref);
        await this.execGit(['fetch', '-q', GIT_UPLOAD_PACK_ARG, 'origin', ...(m ? [m[1]] : [])]);
        this.lastFetchMs = nowMs;
        this.checkoutRefused = false;
      } catch (e) {
        // git's own message can quote a remote URL or a host name; only a fixed string leaves this process.
        fetchError = 'usage repository fetch failed';
        // A refused checkout (origin not matching its pin, hook or unsafe config) is not a network blip: its local
        // refs cannot be trusted, so every reading is unreadable until a fetch passes again.
        if (e instanceof FenceError) this.checkoutRefused = true;
      }
    }

    const showFile = async (rel) => {
      if (!rel || !ref || this.checkoutRefused) return null;
      try {
        const { stdout } = await this.execGit(['show', `${ref}:${rel}`]);
        return stdout;
      } catch {
        return null;
      }
    };

    const [primaryRaw, reserveRaw, spendRaw] = await Promise.all([
      showFile(this.usage.primaryFile),
      showFile(this.usage.reserveFile),
      showFile(this.usage.spendFile),
    ]);

    const primary = parseSeatJson(primaryRaw, nowDate);
    const reserve = parseSeatJson(reserveRaw, nowDate);
    const apiSpend = parseApiSpendJson(spendRaw, nowDate);
    const spendTelemetry = apiSpend.present
      ? (apiSpend.ok && !apiSpend.stale ? 'configured' : 'stale_or_invalid')
      : 'unconfigured_warning';

    const reserveDeltaAlert = this.checkReserveBarDelta(reserve, nowDate);
    const auditSummary = this.audit ? this.audit.summarize(nowDate) : {
      startsToday: [],
      quotaHits24h: [],
      unledgeredThreadAlerts: [],
      unauthorizedMergeAlerts: [],
      hasRecentAntigravityQuota: false,
      recentAntigravityQuotaAt: null,
    };

    return {
      at: nowDate.toISOString(),
      fetchError,
      primary: {
        ...primary,
        guidance: primary.stale ? 'Reading > 150m old or unreadable: primary-seat starts are refused until it is fresh.' : null,
      },
      reserve,
      apiSpend,
      spendTelemetry,
      startsToday: auditSummary.startsToday,
      quotaHits24h: auditSummary.quotaHits24h,
      unledgeredThreadAlerts: auditSummary.unledgeredThreadAlerts,
      unauthorizedMergeAlerts: auditSummary.unauthorizedMergeAlerts,
      reserveBarAlert: reserveDeltaAlert,
      hasRecentAntigravityQuota: auditSummary.hasRecentAntigravityQuota,
      recentAntigravityQuotaAt: auditSummary.recentAntigravityQuotaAt,
    };
  }

  validateProviderAndModel(provider, model) {
    const mapped = providerEntry(provider);
    if (!mapped) {
      throw new SeatStopError('UNKNOWN_PROVIDER', `unknown provider "${provider}" (fail-closed)`);
    }
    const pol = enabledProviders(this.policyFile);
    if (!pol.ok) {
      throw new SeatStopError('POLICY_UNREADABLE', pol.reason);
    }
    if (!pol.providers.some((p) => p.provider === provider)) {
      throw new SeatStopError('PROVIDER_DISABLED_BY_POLICY', `provider "${provider}" is disabled in the T3 Code policy file`);
    }
    if (typeof model !== 'string' || !MODEL_SLUG_RE.test(model)) {
      throw new SeatStopError('INVALID_MODEL_SLUG', `model "${model}" must match ^[a-z0-9][a-z0-9._-]{1,63}$`);
    }
    if (mapped.slugPrefix && !model.startsWith(mapped.slugPrefix)) {
      throw new SeatStopError('INVALID_MODEL_SLUG', `provider "${provider}" only accepts "${mapped.slugPrefix}*" model slugs`);
    }
    return mapped;
  }

  // Paid starts need a fresh spend reading and a positive cap; a missing reading or a cap of 0 refuses them.
  checkSpendCap(usage, key, code, label) {
    if (!usage.apiSpend.present) {
      throw new SeatStopError('STOP_NO_API_SPEND', 'no API spend reading is available; paid API starts are refused', { usage });
    }
    if (!usage.apiSpend.ok || usage.apiSpend.stale) {
      throw new SeatStopError('STOP_STALE_API_SPEND', 'API spend reading is > 24h stale or unreadable', { usage });
    }
    if (typeof usage.apiSpend[key] !== 'number') {
      throw new SeatStopError('STOP_STALE_API_SPEND', `API spend reading has no "${key}" figure`, { usage });
    }
    const cap = Number(this.spendCaps[key]);
    const spent = Number(usage.apiSpend[key]);
    if (!Number.isFinite(cap) || !Number.isFinite(spent) || spent >= cap) {
      throw new SeatStopError(code, `${label} spend ($${Number.isFinite(spent) ? spent : '?'}) reached its $${Number.isFinite(cap) ? cap : '?'} stop`, { usage });
    }
  }

  async checkSeatAllowed({ provider, model, nowDate = this.now() }) {
    const mapped = this.validateProviderAndModel(provider, model);
    if (mapped.sunsetIso && nowDate.getTime() >= Date.parse(mapped.sunsetIso)) {
      throw new SeatStopError('STOP_PROVIDER_SUNSET', `provider "${provider}" passed its ${mapped.sunsetIso} sunset date`);
    }

    const usage = await this.readUsage({ nowDate });
    const isFable = /fable/i.test(model);
    const pctSummary = (s) => ({
      fiveHour: s.fiveHour,
      weeklyAll: s.weeklyAll,
      weeklyFable: s.weeklyFable,
      stale: s.stale,
    });

    if (mapped.role === 'primary') {
      if (!usage.primary.ok || usage.primary.stale) {
        throw new SeatStopError('STOP_STALE_USAGE', `Primary seat usage reading is > 150 minutes old or unreadable; refusing ${provider}`, { usage });
      }
      assertCoreWindows(usage.primary, 'Primary', usage);
      // Any non-Fable window at or over 90% stops every model, even one whose label the reader does not know.
      if ((typeof usage.primary.fiveHour === 'number' && usage.primary.fiveHour >= 90)
        || (typeof usage.primary.weeklyAll === 'number' && usage.primary.weeklyAll >= 90)
        || usage.primary.over90.some((w) => !/fable/i.test(w.label))) {
        throw new SeatStopError('STOP_90_PRIMARY', 'Primary seat 5-hour or Weekly all-models window is >= 90%', {
          resetInMinutes: usage.primary.resetInMinutes,
          earliestResetAt: usage.primary.earliestResetAt,
          usage,
        });
      }
      if (isFable && typeof usage.primary.weeklyFable === 'number' && usage.primary.weeklyFable >= 90) {
        throw new SeatStopError('STOP_90_PRIMARY_FABLE', 'Primary seat Weekly Fable window is >= 90%', {
          resetInMinutes: usage.primary.resetInMinutes,
          earliestResetAt: usage.primary.earliestResetAt,
          usage,
        });
      }
    } else if (mapped.role === 'reserve') {
      if (!usage.reserve.ok || usage.reserve.stale) {
        throw new SeatStopError('STOP_STALE_USAGE', `Reserve seat usage reading is > 150 minutes old or unreadable; refusing ${provider}`, { usage });
      }
      assertCoreWindows(usage.reserve, 'Reserve', usage);
      if ((typeof usage.reserve.fiveHour === 'number' && usage.reserve.fiveHour >= 90)
        || (typeof usage.reserve.weeklyAll === 'number' && usage.reserve.weeklyAll >= 90)
        || (isFable && typeof usage.reserve.weeklyFable === 'number' && usage.reserve.weeklyFable >= 90)
        || usage.reserve.over90.some((w) => isFable || !/fable/i.test(w.label))) {
        throw new SeatStopError('STOP_90_RESERVE', 'Reserve seat active window is >= 90% (no override flag exists); needs the owner', {
          resetInMinutes: usage.reserve.resetInMinutes,
          earliestResetAt: usage.reserve.earliestResetAt,
          usage,
        });
      }
    } else if (mapped.role === 'api_fallback') {
      if (!usage.primary.ok || usage.primary.stale) {
        throw new SeatStopError('STOP_STALE_PRIMARY_FOR_API', `Primary seat reading is stale (> 150m) or unreadable; refusing ${provider} paid API fallback`, { usage });
      }
      assertCoreWindows(usage.primary, 'Primary', usage);
      // Same reading of "the primary seat is out" as the primary stop, so the two can never both refuse.
      const primaryBlockedForModel = (typeof usage.primary.fiveHour === 'number' && usage.primary.fiveHour >= 90)
        || (typeof usage.primary.weeklyAll === 'number' && usage.primary.weeklyAll >= 90)
        || usage.primary.over90.some((w) => !/fable/i.test(w.label))
        || (isFable && typeof usage.primary.weeklyFable === 'number' && usage.primary.weeklyFable >= 90);
      if (!primaryBlockedForModel) {
        throw new SeatStopError('STOP_PRIMARY_HAS_ROOM', `Primary seat is < 90%; refusing ${provider} paid API fallback while the subscription has room`, { usage });
      }
      if (!usage.hasRecentAntigravityQuota) {
        throw new SeatStopError('STOP_GEMINI_QUOTA_NOT_RECENT', `antigravity has no QUOTA failure within the last 2 hours; try the matched Gemini subscription before ${provider}`, { usage });
      }
      assertFreshApiSpend(usage);
      this.checkSpendCap(usage, 'anthropicUsd', 'STOP_CAP_ANTHROPIC_API', 'Anthropic API');
    } else if (mapped.role === 'api') {
      assertFreshApiSpend(usage);
      this.checkSpendCap(usage, mapped.spendKey || `${provider}Usd`, `STOP_CAP_${provider.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_API`, `${provider} API`);
    }

    return {
      seat: mapped.seat,
      provider,
      model,
      primaryPctAtStart: pctSummary(usage.primary),
      reservePctAtStart: pctSummary(usage.reserve),
      spendTelemetry: usage.spendTelemetry,
      usage,
    };
  }
}
