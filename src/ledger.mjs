// Durable single-flight build ledger (builds.json, mode 0600), idempotency map,
// in-process spawn mutex, 120s crashed-spawning sweep, and 200-entry wake ring buffer (events.json).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { defaultStateDir } from './config.mjs';
import { checkPlace, ENDED, findThread, scrub, stillRunning, validThreadId } from './shared.mjs';
import { linkedWorktreeProblem } from './worktree.mjs';

const SPAWN_SWEEP_MS = 120_000;
const EVENT_TTL_MS = 24 * 3600 * 1000;
const BUILD_PRUNE_TTL_MS = 14 * 24 * 3600 * 1000;
const MAX_EVENTS = 200;

export class SingleFlightError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.code = code;
    Object.assign(this, details);
  }
}

const TERMINAL_BUILD_STATES = new Set(['ready_for_approver', 'failed_spawn', 'cancelled']);

function writeJsonAtomic0600(file, obj) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(dir, 0o700); } catch { /* ignore */ }
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { mode: 0o600 });
  try { fs.chmodSync(tmp, 0o600); } catch { /* ignore */ }
  fs.renameSync(tmp, file);
}

export class BuildLedger {
  constructor({
    stateDir = defaultStateDir(),
    now = () => new Date(),
  } = {}) {
    this.stateDir = stateDir;
    this.buildsFile = path.join(stateDir, 'builds.json');
    this.eventsFile = path.join(stateDir, 'events.json');
    this.now = now;
    this.queue = Promise.resolve();
  }

  withLock(fn) {
    const next = this.queue.then(fn, fn);
    this.queue = next.catch(() => {});
    return next;
  }

  loadBuilds() {
    try {
      const raw = JSON.parse(fs.readFileSync(this.buildsFile, 'utf8'));
      return {
        seqByDay: raw?.seqByDay && typeof raw.seqByDay === 'object' ? raw.seqByDay : {},
        builds: raw?.builds && typeof raw.builds === 'object' ? raw.builds : {},
        idempotency: raw?.idempotency && typeof raw.idempotency === 'object' ? raw.idempotency : {},
      };
    } catch (e) {
      if (e.code === 'ENOENT') return { seqByDay: {}, builds: {}, idempotency: {} };
      throw e;
    }
  }

  pruneBuildsData(data, nowDate = this.now()) {
    const cutoff = nowDate.getTime() - BUILD_PRUNE_TTL_MS;
    if (data?.builds && typeof data.builds === 'object') {
      for (const [bid, b] of Object.entries(data.builds)) {
        if (!b || typeof b !== 'object') {
          delete data.builds[bid];
          continue;
        }
        const ts = Date.parse(b.updatedAt || b.createdAt || '') || 0;
        const canPrune = TERMINAL_BUILD_STATES.has(b.state) && (!b.prNumber || b.prTerminal === true);
        if (canPrune && ts > 0 && ts < cutoff) {
          delete data.builds[bid];
        }
      }
    }
    if (data?.idempotency && typeof data.idempotency === 'object') {
      for (const [k, rec] of Object.entries(data.idempotency)) {
        const ts = Date.parse(rec?.recordedAt || '') || 0;
        if (ts > 0 && ts < cutoff) {
          delete data.idempotency[k];
        }
      }
    }
    if (data?.seqByDay && typeof data.seqByDay === 'object') {
      for (const day of Object.keys(data.seqByDay)) {
        if (/^\d{8}$/.test(day)) {
          const ts = Date.parse(`${day.slice(0, 4)}-${day.slice(4, 6)}-${day.slice(6, 8)}T00:00:00Z`) || 0;
          if (ts > 0 && ts < cutoff) delete data.seqByDay[day];
        }
      }
    }
  }

  saveBuilds(data) {
    this.pruneBuildsData(data);
    writeJsonAtomic0600(this.buildsFile, data);
  }

  nextBuildId(data, nowDate = this.now()) {
    const day = nowDate.toISOString().slice(0, 10).replaceAll('-', '');
    const nextNum = Number(data.seqByDay[day] || 0) + 1;
    data.seqByDay[day] = nextNum;
    return `b-${day}-${String(nextNum).padStart(2, '0')}`;
  }

  getIdempotent(key) {
    const data = this.loadBuilds();
    return data.idempotency[key] || null;
  }

  recordIdempotent(key, value) {
    const data = this.loadBuilds();
    data.idempotency[key] = { ...value, recordedAt: this.now().toISOString() };
    this.saveBuilds(data);
    return data.idempotency[key];
  }

  // Sweeps orphaned state:"spawning" rows older than 120s with no matching [idem:<key>] title in t3 thread list.
  // If a matching thread IS found in t3 thread list, verifies its provider/model/worktree before adopting and calls onAdopt.
  async sweepOrphanedSpawns({ data, project, listThreads, showThread, onAdopt = null, nowDate = this.now() }) {
    const nowMs = nowDate.getTime();
    let listCache = null;
    const ensureList = async () => {
      if (listCache === null) listCache = await listThreads(project);
      return listCache;
    };

    let changed = false;
    for (const build of Object.values(data.builds)) {
      if (build.project !== project || build.state !== 'spawning') continue;
      const updatedMs = Date.parse(build.updatedAt || build.createdAt || '') || 0;
      const idemTitle = build.spawningTitle || null;
      const idemKey = build.spawningIdempotencyKey || null;
      const expectedProvider = build.spawningProvider || build.provider;
      const expectedModel = build.spawningModel || build.model;
      const expectedSeat = build.spawningSeat || build.seat;
      const adoptedRole = build.spawningRole || build.role;
      const clearSpawningFields = (b) => {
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

      if (idemTitle) {
        const list = await ensureList();
        const found = findThread(list, idemTitle);
        if (found && validThreadId(found.threadId)) {
          const shown = await showThread(found.threadId).catch(() => null);
          const t = shown?.thread || {};
          const actualProvider = t.providerInstanceId ?? t.provider ?? null;
          const actualModel = t.model ?? null;
          let realWt = null;
          try {
            if (t.worktreePath && fs.existsSync(t.worktreePath)) {
              realWt = fs.realpathSync(t.worktreePath);
            }
          } catch {
            realWt = null;
          }
          const realProj = build.projectPath && fs.existsSync(build.projectPath)
            ? fs.realpathSync(build.projectPath)
            : null;
          const agCheck = expectedProvider === 'antigravity' ? checkPlace(shown, expectedModel) : { ok: true };
          const placementOk = Boolean(
            shown
            && agCheck.ok
            && actualProvider === expectedProvider
            && actualModel === expectedModel
            && realWt
            && realProj
            && !linkedWorktreeProblem(realWt, realProj),
          );

          if (!placementOk) {
            const vioReason = `Adopted thread ${found.threadId} failed placement/worktree verification (${scrub(String(actualProvider))}/${scrub(String(actualModel))})`;
            build.state = 'violation';
            build.activeBranchLock = null;
            build.unledgeredAlert = vioReason;
            clearSpawningFields(build);
            build.updatedAt = nowDate.toISOString();
            if (onAdopt) {
              await onAdopt({
                build,
                threadId: found.threadId,
                adoptedRole,
                adoptedProvider: expectedProvider,
                adoptedModel: expectedModel,
                adoptedSeat: expectedSeat,
                violation: true,
                reason: vioReason,
                idemKey,
              });
            }
            changed = true;
            continue;
          }

          build.state = stillRunning(t.status ?? found.status, t.activeRunId) ? 'running' : 'completed';
          build.activeBranchLock = build.branch;
          if (adoptedRole === 'reviewer') {
            if (!build.reviewerThreadIds.includes(found.threadId)) build.reviewerThreadIds.push(found.threadId);
          } else {
            build.workerThreadId = found.threadId;
          }
          build.threads = build.threads || {};
          build.threads[found.threadId] = {
            threadId: found.threadId,
            role: adoptedRole,
            branch: t.branch || build.spawningBranch || build.branch,
            worktreePath: realWt,
            provider: expectedProvider,
            model: expectedModel,
            seat: expectedSeat,
            startHeadSha: adoptedRole === 'reviewer' ? (build.reviewTargetSha || build.startHeadSha || build.baseSha || null) : null,
            idempotencyKey: idemKey,
            status: t.status || found.status || 'running',
            activeRunId: t.activeRunId || null,
            updatedAt: nowDate.toISOString(),
          };
          if (idemKey) {
            data.idempotency[idemKey] = {
              kind: 'start',
              buildId: build.buildId,
              threadId: found.threadId,
              branch: t.branch || build.spawningBranch || build.branch,
              baseSha: build.baseSha,
              headSha: build.headSha || build.baseSha,
              worktreePath: realWt,
              seat: expectedSeat,
              provider: expectedProvider,
              model: expectedModel,
              recordedAt: nowDate.toISOString(),
            };
          }
          clearSpawningFields(build);
          build.updatedAt = nowDate.toISOString();
          if (onAdopt) {
            await onAdopt({
              build,
              threadId: found.threadId,
              adoptedRole,
              adoptedProvider: expectedProvider,
              adoptedModel: expectedModel,
              adoptedSeat: expectedSeat,
              violation: false,
              reason: null,
              idemKey,
            });
          }
          changed = true;
          continue;
        }
      }

      if (nowMs - updatedMs > SPAWN_SWEEP_MS) {
        if (build.spawningCreatedNew === false) {
          build.state = build.spawningPreviousState || 'completed';
          build.activeBranchLock = build.branch;
        } else {
          build.state = 'failed_spawn';
          build.activeBranchLock = null;
        }
        clearSpawningFields(build);
        build.updatedAt = nowDate.toISOString();
        changed = true;
      }
    }
    if (changed) this.saveBuilds(data);
    return listCache;
  }

  // Inspects every non-ended thread in t3 thread list via t3 thread show --messages 0 --json
  // to count live active threads and verify no live thread already owns `branch` or `parentBranch`.
  async inspectLiveThreads({ data, project, branch, parentBranch = null, listThreads, showThread }) {
    const rawList = await listThreads(project);
    const rows = Array.isArray(rawList) ? rawList : Array.isArray(rawList?.threads) ? rawList.threads : [];

    const knownGrokThreadIds = new Set();
    for (const b of Object.values(data.builds)) {
      if (b.workerThreadId) knownGrokThreadIds.add(b.workerThreadId);
      for (const rt of b.reviewerThreadIds || []) knownGrokThreadIds.add(rt);
      for (const tid of Object.keys(b.threads || {})) knownGrokThreadIds.add(tid);
    }

    let activeGrokThreads = 0;
    for (const b of Object.values(data.builds)) {
      if (b.project === project || TERMINAL_BUILD_STATES.has(b.state)) continue; // current project counted from live show below
      const threadEntries = Object.values(b.threads || {});
      if (threadEntries.length > 0) {
        for (const th of threadEntries) {
          if (stillRunning(th.status, th.activeRunId)) {
            activeGrokThreads += 1;
          }
        }
      } else if (b.state === 'spawning') {
        activeGrokThreads += 1;
      }
    }

    for (const row of rows) {
      const tid = row?.threadId ?? row?.id;
      if (!validThreadId(tid)) continue;
      if (typeof row.status === 'string' && ENDED.test(row.status)) continue;

      const shown = await showThread(tid);
      const t = shown?.thread;
      if (!t) continue;
      const running = stillRunning(t.status, t.activeRunId);
      if (!running) continue;

      const isGrokThread = knownGrokThreadIds.has(tid) || /^\[idem:[^\]]+\]/.test(String(t.title ?? row.title ?? ''));
      if (isGrokThread) {
        activeGrokThreads += 1;
      }

      if (t.branch === branch || (parentBranch && t.branch === parentBranch)) {
        throw new SingleFlightError(
          'SINGLE_FLIGHT_BRANCH_LOCKED',
          `live thread ${tid} (status=${t.status || 'unknown'}) already owns branch ${t.branch}`,
          { existingThreadId: tid, branch: t.branch },
        );
      }
    }

    for (const b of Object.values(data.builds)) {
      if (b.project !== project || TERMINAL_BUILD_STATES.has(b.state)) continue;
      if (b.state === 'spawning' && (b.branch === branch || b.activeBranchLock === branch || (parentBranch && b.branch === parentBranch))) {
        throw new SingleFlightError('SINGLE_FLIGHT_SPAWNING', `build ${b.buildId} is currently spawning on ${b.branch}`);
      }
      if (b.state === 'wait_reset' && b.branch === branch) {
        throw new SingleFlightError('SINGLE_FLIGHT_WAIT_RESET', `build ${b.buildId} is waiting for <30m seat reset on ${branch}`);
      }
    }

    return { activeGrokThreads };
  }

  listRows({ activeOnly = true } = {}) {
    const data = this.loadBuilds();
    const all = Object.values(data.builds);
    const filtered = activeOnly ? all.filter((b) => !TERMINAL_BUILD_STATES.has(b.state)) : all;
    filtered.sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
    return filtered.map((b) => this.projectRow(b));
  }

  // The fields of a build row that go back to Grok: no host paths, no per-thread records.
  projectRow(b) {
    return {
      buildId: b.buildId,
      project: b.project,
      branch: b.branch,
      baseSha: b.baseSha ?? null,
      headSha: b.headSha ?? null,
      startHeadSha: b.startHeadSha ?? null,
      reviewedSha: b.reviewedSha ?? null,
      workerThreadId: b.workerThreadId ?? null,
      reviewerThreadIds: b.reviewerThreadIds || [],
      activeBranchLock: b.activeBranchLock ?? null,
      role: b.role,
      seat: b.seat,
      provider: b.provider,
      model: b.model,
      state: b.state,
      prNumber: b.prNumber ?? null,
      prUrl: b.prUrl ?? null,
      jobId: b.jobId ?? null,
      quotaStopped: Boolean(b.quotaStopped),
      unledgeredAlert: b.unledgeredAlert ?? null,
      updatedAt: b.updatedAt,
    };
  }

  countActiveThreads() {
    const data = this.loadBuilds();
    let count = 0;
    for (const b of Object.values(data.builds)) {
      if (TERMINAL_BUILD_STATES.has(b.state)) continue;
      const threadEntries = Object.values(b.threads || {});
      if (b.state === 'spawning') count += 1;
      for (const th of threadEntries) {
        if (stillRunning(th.status, th.activeRunId)) count += 1;
      }
    }
    return count;
  }

  recordIdempotentLocked(key, value) {
    return this.withLock(() => this.recordIdempotent(key, value));
  }

  findThreadRecord(threadId) {
    const data = this.loadBuilds();
    for (const build of Object.values(data.builds)) {
      if (build.threads && build.threads[threadId]) {
        return { build, thread: build.threads[threadId] };
      }
    }
    return null;
  }

  findBuild({ buildId = null, jobId = null, branch = null, project = null, allowProjectOnly = false } = {}) {
    const data = this.loadBuilds();
    if (buildId && data.builds[buildId]) return data.builds[buildId];
    const sortNewest = (arr) => arr.sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
    if (jobId) {
      const byJob = sortNewest(Object.values(data.builds).filter((b) => b.jobId === jobId && !TERMINAL_BUILD_STATES.has(b.state)));
      if (byJob[0]) return byJob[0];
      const anyByJob = sortNewest(Object.values(data.builds).filter((b) => b.jobId === jobId));
      if (anyByJob[0]) return anyByJob[0];
    }
    if (branch) {
      const matches = sortNewest(Object.values(data.builds).filter(
        (b) => (!project || b.project === project) && (b.branch === branch || b.activeBranchLock === branch),
      ));
      return matches[0] || null;
    }
    if (allowProjectOnly && project) {
      const activeByProj = sortNewest(Object.values(data.builds).filter(
        (b) => b.project === project && !TERMINAL_BUILD_STATES.has(b.state),
      ));
      return activeByProj[0] || null;
    }
    return null;
  }

  updateBuild(buildId, mutator) {
    const data = this.loadBuilds();
    const build = data.builds[buildId];
    if (!build) return null;
    mutator(build, data);
    build.updatedAt = this.now().toISOString();
    this.saveBuilds(data);
    return build;
  }

  updateBuildLocked(buildId, mutator) {
    return this.withLock(() => this.updateBuild(buildId, mutator));
  }

  // ---------- events.json (200-entry ring buffer, 24h TTL) ----------

  loadEvents(nowDate = this.now()) {
    const cutoff = nowDate.getTime() - EVENT_TTL_MS;
    try {
      const raw = JSON.parse(fs.readFileSync(this.eventsFile, 'utf8'));
      const list = Array.isArray(raw?.events) ? raw.events : [];
      return list.filter((e) => e && (Date.parse(e.at || '') || 0) >= cutoff).slice(-MAX_EVENTS);
    } catch (e) {
      if (e.code === 'ENOENT') return [];
      throw e;
    }
  }

  recordEvent(evt, nowDate = this.now()) {
    const events = this.loadEvents(nowDate);
    const idx = events.findIndex((e) => e.eventId === evt.eventId);
    const entry = {
      eventId: evt.eventId,
      event: evt.event,
      at: evt.at || nowDate.toISOString(),
      buildId: evt.buildId || 'none',
      threadId: evt.threadId || null,
      latestRunId: evt.latestRunId || null,
      project: evt.project || null,
      branch: evt.branch || null,
      headSha: evt.headSha || null,
      prNumber: evt.prNumber ?? null,
      jobId: evt.jobId || null,
      seat: evt.seat || null,
      readingTime: evt.readingTime || null,
    };
    if (idx >= 0) {
      events[idx] = entry;
    } else {
      events.push(entry);
    }
    const trimmed = events.slice(-MAX_EVENTS);
    writeJsonAtomic0600(this.eventsFile, { events: trimmed });
    return entry;
  }

  lookupEvent({ eventId = null, buildId = null, branch = null } = {}, nowDate = this.now()) {
    const events = this.loadEvents(nowDate);
    if (eventId) return events.find((e) => e.eventId === eventId) || null;
    for (let i = events.length - 1; i >= 0; i--) {
      if (buildId && events[i].buildId === buildId) return events[i];
      if (branch && events[i].branch === branch) return events[i];
    }
    return null;
  }
}
