// Zero-token local state watcher, subagent/provider reconciler, Tailscale peer-tag tripwire,
// and split-cadence wake emitter (notify.mjs -> events.json + /run/t3-grok-relay/relay.sock).
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { sha256Hex } from './audit.mjs';
import { defaultStateDir, providerRole } from './config.mjs';
import { hasReviewerApproveVerdict, isNoGithubAppRepo } from './fences.mjs';
import { classify, ENDED, scrub, stillRunning, t3Env, validThreadId } from './shared.mjs';

const execFileAsync = promisify(execFile);

const THREAD_DEBOUNCE_MS = 60_000;
const STALL_THRESHOLD_MS = 20 * 60_000;
const CI_FAST_WINDOW_MS = 30 * 60_000;
const CI_MAX_WINDOW_MS = 4 * 3600 * 1000;
const CI_FAST_INTERVAL_MS = 180_000;
const CI_SLOW_INTERVAL_MS = 900_000;

export function computeEventId({
  event,
  threadId = '',
  latestRunId = '',
  headSha = '',
  prNumber = '',
  jobId = '',
  seat = '',
  readingTime = '',
}) {
  return sha256Hex([
    event || '',
    threadId || '',
    latestRunId || '',
    headSha || '',
    prNumber ?? '',
    jobId || '',
    seat || '',
    readingTime || '',
  ].join(':'));
}

// Board alert text: NFKC-folded and invisible characters dropped first (so a fullwidth token is folded before the
// scrub sees it), secrets scrubbed, control characters dropped, any remaining non-ASCII character replaced with "?",
// and no "Ready for Approver" lookalike; prefixed with "Needs Owner:".
export function boardAlertText(text, { prefix = true } = {}) {
  const folded = String(text || '').normalize('NFKC').replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '');
  const ascii = scrub(folded)
    .replace(/[\x00-\x1f\x7f-\x9f]+/g, ' ')
    .replace(/[^\x20-\x7e]/g, '?')
    .replace(/ready[\W_]*for[\W_]*approver/gi, 'approver-handoff')
    .trim();
  if (!prefix || ascii.startsWith('Needs Owner:')) return ascii;
  return `Needs Owner: ${ascii}`;
}

export class NotifyWatcher {
  constructor({
    ledger,
    seats,
    audit,
    relay,
    ratelimit = null,
    stateDir = null,
    watermarkIso = null,
    t3Bin = 't3',
    tailscaleBin = 'tailscale',
    botHostPrefix = null,
    botTag = null,
    caller = 'build-manager',
    alertRepo = null,
    mergeApprovers = [],
    readPrFn = null,
    pollPrCiFn = null,
    localWorktreeCheckFn = null,
    watchedProjects = [],
    listWatchedProjectsFn = null,
    execT3 = null,
    execTailscale = null,
    now = () => new Date(),
  }) {
    this.ledger = ledger;
    this.seats = seats;
    this.audit = audit;
    this.relay = relay;
    this.ratelimit = ratelimit;
    this.stateDir = stateDir || ledger?.stateDir || defaultStateDir();
    this.stateFile = path.join(this.stateDir, 'notify-state.json');
    this.t3Bin = t3Bin;
    this.tailscaleBin = tailscaleBin;
    this.botHostPrefix = typeof botHostPrefix === 'string' && botHostPrefix.trim() ? botHostPrefix.trim().toLowerCase() : null;
    this.botTag = typeof botTag === 'string' && botTag.trim() ? botTag.trim() : null;
    this.caller = caller;
    this.alertRepo = alertRepo;
    this.mergeApprovers = Array.isArray(mergeApprovers) ? mergeApprovers.map(String) : [];
    this.readPrFn = readPrFn;
    this.pollPrCiFn = pollPrCiFn;
    this.localWorktreeCheckFn = localWorktreeCheckFn;
    this.watchedProjects = watchedProjects;
    this.listWatchedProjectsFn = listWatchedProjectsFn;
    this.now = now;

    this.execT3 = execT3 || (async (args) => {
      const { stdout } = await execFileAsync(this.t3Bin, args, {
        env: t3Env(),
        timeout: 20_000,
        shell: false,
      });
      return JSON.parse(stdout);
    });

    this.execTailscale = execTailscale || (async () => {
      const { stdout } = await execFileAsync(this.tailscaleBin, ['status', '--json'], {
        env: t3Env(),
        timeout: 15_000,
        shell: false,
      });
      return JSON.parse(stdout);
    });

    this.lockdown = { active: false, reason: null, peer: null, at: null };
    this.lastTailscaleAlertMs = 0;
    this.lastThreadWakeMs = new Map(); // `${threadId}:${event}` -> ms
    this.threadProgress = new Map(); // threadId -> { fingerprint, sinceMs, alerted }
    this.unledgeredAlerted = new Set(); // threadId
    this.postedBoardAlerts = new Set(); // dedupe key for Needs Owner jobboard alerts
    this.pendingAlertJobs = new Map(); // alertKey -> { id, texts } for a tracking post whose result is not on the board yet
    this.alertRateLoggedMs = new Map(); // `${alertKey}|${step}` -> last time a failed alert step was logged
    this.watermarkIso = null;
    this.prPollState = new Map(); // `${buildId}:${headSha}` -> { firstSeenMs, lastPollMs, lastRollup, mergeAlerted }
    this.prevSeatBlocked = { primary_seat: null, reserve_seat: null };
    this.inFlightTicks = new Set();
    this.timers = [];
    this.loadState(watermarkIso);
  }

  loadState(explicitWatermarkIso = null) {
    try {
      const raw = JSON.parse(fs.readFileSync(this.stateFile, 'utf8'));
      this.watermarkIso = explicitWatermarkIso || (typeof raw?.watermarkIso === 'string' ? raw.watermarkIso : this.now().toISOString());
      this.unledgeredAlerted = new Set(Array.isArray(raw?.unledgeredAlerted) ? raw.unledgeredAlerted.map(String) : []);
      this.postedBoardAlerts = new Set(Array.isArray(raw?.postedBoardAlerts) ? raw.postedBoardAlerts.map(String) : []);
      this.pendingAlertJobs = new Map(Object.entries(raw?.pendingAlertJobs && typeof raw.pendingAlertJobs === 'object' ? raw.pendingAlertJobs : {})
        .filter(([, v]) => v && typeof v.id === 'string' && Array.isArray(v.texts)));
      if (explicitWatermarkIso && explicitWatermarkIso !== raw?.watermarkIso) {
        this.saveState();
      }
    } catch (e) {
      if (e.code === 'ENOENT') {
        this.watermarkIso = explicitWatermarkIso || this.now().toISOString();
        this.saveState();
      } else {
        // Corrupt notify-state.json: fail safe with epoch watermark so post-install unledgered runs cannot hide.
        this.watermarkIso = explicitWatermarkIso || new Date(0).toISOString();
      }
    }
  }

  saveState() {
    if (!this.stateDir) return;
    try {
      fs.mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
      try { fs.chmodSync(this.stateDir, 0o700); } catch { /* ignore */ }
      const tmp = `${this.stateFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
      const payload = {
        watermarkIso: this.watermarkIso,
        unledgeredAlerted: [...this.unledgeredAlerted].slice(-500),
        postedBoardAlerts: [...this.postedBoardAlerts].slice(-500),
        pendingAlertJobs: Object.fromEntries([...this.pendingAlertJobs.entries()].slice(-100)),
      };
      fs.writeFileSync(tmp, JSON.stringify(payload, null, 2) + '\n', { mode: 0o600 });
      try { fs.chmodSync(tmp, 0o600); } catch { /* ignore */ }
      fs.renameSync(tmp, this.stateFile);
    } catch { /* best effort */ }
  }

  async runExclusive(name, fn) {
    if (this.inFlightTicks.has(name)) return null;
    this.inFlightTicks.add(name);
    try {
      return await fn();
    } finally {
      this.inFlightTicks.delete(name);
    }
  }

  isLockedDown() {
    return this.lockdown.active;
  }

  getLockdownState() {
    const { msg, ...rest } = this.lockdown;
    return { ...rest };
  }

  // Records a board-alert step that failed: the step, the alert kind and the error code only, never the alert text
  // or the peer/thread name inside the alert key.
  // Throttled to once an hour per alert and step, so a board outage during a latched lockdown cannot flood the log.
  logAlertFailure(alertKey, step, err) {
    const nowMs = this.now().getTime();
    const throttleKey = `${alertKey}|${step}`;
    if (nowMs - (this.alertRateLoggedMs.get(throttleKey) || 0) < 60 * 60_000) return;
    this.alertRateLoggedMs.set(throttleKey, nowMs);
    const kind = String(alertKey).split(':')[0].replace(/[^a-z0-9_-]/gi, '').slice(0, 40) || 'alert';
    const code = String(err?.code || err?.name || 'Error').replace(/[^A-Za-z0-9_]/g, '').slice(0, 60) || 'Error';
    this.audit?.write({
      tool: 'notify.boardAlert',
      decision: 'alert',
      alert: 'BOARD_ALERT_POST_FAILED',
      reason: `${step} failed for a ${kind} alert: ${code}`,
    });
  }

  // Returns true once the alert is on the board (now or earlier), false when it still has to be posted.
  // Best-effort "Needs Owner" job board post so critical security/unledgered alerts reach a person even when Grok
  // is locked out (503) or idle. Posted only when jobboard.alertRepo is configured. Deduped per alertKey (persisted) and gated by its own alert bucket.
  // The text is folded to plain ASCII first (a non-ASCII letter in the first "|" segment is refused by the board
  // guard). A step the relay refuses (say, a denylisted host name) is logged and retried once with fallbackSummary,
  // which names nothing a peer or thread controls; nothing is swallowed silently.
  async postNeedsOwnerBoardAlert({ alertKey, title, summary, repo = null, fallbackSummary = null }) {
    if (!this.relay || !this.alertRepo) return false;
    if (this.postedBoardAlerts.has(alertKey)) return true;
    let pending = this.pendingAlertJobs.get(alertKey) || null;
    if (!pending) {
      try {
        if (this.ratelimit) this.ratelimit.checkAlertPostRoom();
      } catch (e) {
        // Retried on a later tick.
        this.logAlertFailure(alertKey, 'rate limit', e);
        return false;
      }
      const fallback = fallbackSummary || `Needs Owner: t3-grok-dispatcher alert ${alertKey.split(':')[0]} (details in the audit log)`;
      // The fallback attempt uses a fixed title and the configured alert repo too: nothing a peer or thread named.
      const attempts = [
        { text: boardAlertText(summary || title), title: boardAlertText(title || 't3-grok-dispatcher security alert', { prefix: false }), repo: repo || this.alertRepo },
        { text: boardAlertText(fallback), title: `Alert: t3-grok-dispatcher ${alertKey.split(':')[0].replace(/[^a-z0-9_-]/gi, '')}`, repo: this.alertRepo },
      ];
      let posted = null;
      let used = null;
      for (const attempt of attempts) {
        try {
          posted = await this.relay.jbCall('lifecycle', {
            action: 'post_tracking',
            title: attempt.title.slice(0, 115),
            brief: attempt.text.slice(0, 2000),
            repo: attempt.repo,
          });
          used = attempt.text;
          break;
        } catch (e) {
          this.logAlertFailure(alertKey, 'post_tracking', e);
        }
      }
      if (!used) return false;
      if (this.ratelimit) this.ratelimit.recordAlertPost();
      if (!posted?.id) {
        this.postedBoardAlerts.add(alertKey);
        this.saveState();
        return true;
      }
      // Remembered (and persisted) until its failed result is on the board, so a drop after this point is retried
      // on the next tick instead of leaving an open tracking job and a latched "posted".
      // Retry texts: the one the board took, plus the fixed fallback (never a text the relay already refused).
      pending = { id: String(posted.id), texts: [...new Set([used, attempts[1].text])] };
      this.pendingAlertJobs.set(alertKey, pending);
      this.saveState();
    }
    // Where does the tracking job stand? Its result may already be on the board (a lost reply), or someone may have
    // cancelled or taken it; and retries are capped, so a job that can never be finished does not loop forever.
    let status = null;
    try {
      status = await this.relay.jbCall('job_status', { id: pending.id });
    } catch (e) {
      this.logAlertFailure(alertKey, 'job_status', e);
    }
    if (status && (status.status === 'done' || status.status === 'failed')) {
      this.pendingAlertJobs.delete(alertKey);
      this.postedBoardAlerts.add(alertKey);
      this.saveState();
      return true;
    }
    pending.attempts = (pending.attempts || 0) + 1;
    if ((status && (status.status === 'cancelled' || (status.claimedBy && status.claimedBy !== this.caller)))
      || pending.attempts > 30) {
      // Dropped: the next tick posts a fresh tracking job (under the alert bucket).
      this.pendingAlertJobs.delete(alertKey);
      this.saveState();
      this.logAlertFailure(alertKey, 'pending job dropped', { code: status?.status ? `JOB_${String(status.status).toUpperCase()}` : 'TOO_MANY_ATTEMPTS' });
      return false;
    }
    this.saveState();
    try {
      await this.relay.jbCall('lifecycle', { action: 'claim', id: pending.id });
    } catch (e) {
      // Already claimed by an earlier attempt whose reply was lost, or the board is down: post_result decides.
      this.logAlertFailure(alertKey, 'claim', e);
    }
    for (const text of pending.texts) {
      try {
        await this.relay.jbCall('lifecycle', {
          action: 'post_result',
          id: pending.id,
          status: 'failed',
          summary: text.slice(0, 3500),
        });
        this.pendingAlertJobs.delete(alertKey);
        this.postedBoardAlerts.add(alertKey);
        this.saveState();
        return true;
      } catch (e) {
        this.logAlertFailure(alertKey, 'post_result', e);
      }
    }
    return false;
  }

  async emitWake({
    event,
    buildId = 'none',
    threadId = null,
    latestRunId = null,
    project = null,
    branch = null,
    headSha = null,
    prNumber = null,
    jobId = null,
    seat = null,
    readingTime = null,
    bypassDebounce = false,
  }) {
    const nowDate = this.now();
    const nowMs = nowDate.getTime();
    const at = nowDate.toISOString();
    const eventId = computeEventId({
      event,
      threadId,
      latestRunId,
      headSha,
      prNumber,
      jobId,
      seat,
      readingTime,
    });

    this.ledger.recordEvent({
      eventId,
      event,
      at,
      buildId,
      threadId,
      latestRunId,
      project,
      branch,
      headSha,
      prNumber,
      jobId,
      seat,
      readingTime,
    }, nowDate);

    if (threadId && !bypassDebounce) {
      const debounceKey = `${threadId}:${event}`;
      const prevMs = this.lastThreadWakeMs.get(debounceKey) || 0;
      if (nowMs - prevMs < THREAD_DEBOUNCE_MS) {
        return { eventId, debounced: true };
      }
      this.lastThreadWakeMs.set(debounceKey, nowMs);
    }

    let res;
    try {
      res = await this.relay.webhookWake({
        eventId,
        event,
        buildId: buildId || 'none',
        at,
      });
    } catch (e) {
      res = { ok: false, error: scrub(e?.message || 'relay wake failed') };
    }
    return { eventId, debounced: false, relayResult: res };
  }

  // Every 20 s (pure local t3 + local git rev-parse/status, 0 network, 0 op, 0 relay check_text):
  // active builds.json thread transitions, pendingBackgroundTasks[] subagent check,
  // reviewer read-only check, and unledgered top-level thread scan across all allowed projects.
  async tickThreads() {
    const nowDate = this.now();
    const nowMs = nowDate.getTime();
    const data = this.ledger.loadBuilds();
    const ledgeredThreadIds = new Set();
    const dynamicProjects = typeof this.listWatchedProjectsFn === 'function' ? this.listWatchedProjectsFn() : [];
    const projectsToScan = new Set([...this.watchedProjects, ...dynamicProjects]);
    const results = [];

    for (const build of Object.values(data.builds)) {
      if (build.projectPath) projectsToScan.add(build.projectPath);
      for (const tid of Object.keys(build.threads || {})) ledgeredThreadIds.add(tid);
      if (build.workerThreadId) ledgeredThreadIds.add(build.workerThreadId);
      for (const rt of build.reviewerThreadIds || []) ledgeredThreadIds.add(rt);

      if (['ready_for_approver', 'failed_spawn', 'cancelled'].includes(build.state)) continue;

      const activeThreadIds = Object.keys(build.threads || {});
      for (const tid of activeThreadIds) {
        if (!validThreadId(tid)) continue;
        const meta = build.threads[tid];
        let shown;
        try {
          shown = await this.execT3(['thread', 'show', tid, '--messages', '0', '--json']);
        } catch {
          continue;
        }
        const t = shown?.thread;
        if (!t) continue;

        // 1. Subagent child thread sampling (pendingBackgroundTasks[]).
        const bgTasks = Array.isArray(t.pendingBackgroundTasks)
          ? t.pendingBackgroundTasks
          : Array.isArray(shown?.pendingBackgroundTasks) ? shown.pendingBackgroundTasks : [];

        for (const task of bgTasks) {
          const childId = task?.childThreadId || task?.threadId;
          if (!childId || !validThreadId(childId) || ledgeredThreadIds.has(childId)) {
            continue;
          }
          const alertKey = `unledgered:${childId}`;
          const alreadyAudited = this.unledgeredAlerted.has(childId);
          if (alreadyAudited && this.postedBoardAlerts.has(alertKey)) {
            continue;
          }
          let childProvider = 'unknown';
          let childModel = 'unknown';
          try {
            const childShown = await this.execT3(['thread', 'show', childId, '--messages', '0', '--json']);
            childProvider = childShown?.thread?.providerInstanceId || childShown?.thread?.provider || 'unknown';
            childModel = childShown?.thread?.model || 'unknown';
          } catch { /* best effort */ }

          const msg = `Needs Owner: unledgered subagent thread ${childId} spawned by ${tid} on ${childProvider}/${childModel}`;
          if (!alreadyAudited) {
            this.unledgeredAlerted.add(childId);
            this.saveState();
            await this.ledger.updateBuildLocked(build.buildId, (b) => {
              b.unledgeredAlert = msg;
            });
            this.audit.write({
              tool: 'notify.tickThreads',
              project: build.project,
              branch: build.branch,
              threadId: childId,
              provider: childProvider,
              model: childModel,
              decision: 'alert',
              alert: 'UNLEDGERED_THREAD_ALERT',
              reason: msg,
            });
          }
          await this.postNeedsOwnerBoardAlert({
            alertKey,
            title: `Alert: unledgered subagent thread ${childId}`,
            summary: msg,
            repo: build.project || null,
          });
        }

        // 2. Pure-local reviewer read-only mutation check (0 network fetches, 0 relay calls).
        let reviewerMutated = Boolean(meta.violation);
        // A reviewer whose worktree is gone cannot be verified: no violation, but its verdict is not recorded either.
        let reviewerUnverifiable = false;
        if (meta.role === 'reviewer' && this.localWorktreeCheckFn && meta.startHeadSha && meta.worktreePath) {
          try {
            const localGs = await this.localWorktreeCheckFn(meta.worktreePath, build.projectPath);
            if (localGs?.missing) reviewerUnverifiable = true;
            if ((localGs.headSha && localGs.headSha !== meta.startHeadSha) || localGs.dirtyCount > 0) {
              reviewerMutated = true;
              const reason = `reviewer thread ${tid} mutated its worktree (${localGs.headSha} vs ${meta.startHeadSha}, dirty=${localGs.dirtyCount})`;
              await this.ledger.updateBuildLocked(build.buildId, (b) => {
                b.state = 'violation';
                if (b.threads[tid]) b.threads[tid].violation = reason;
              });
              this.audit.write({
                tool: 'notify.tickThreads',
                project: build.project,
                branch: meta.branch,
                role: 'reviewer',
                threadId: tid,
                decision: 'deny',
                alert: 'REVIEWER_MUTATION_VIOLATION',
                reason,
              });
            }
          } catch { /* ignore if worktree not accessible */ }
        }

        // 3. Run status transitions & 20-minute stall check.
        const prevStatus = meta.status;
        const currStatus = t.status || null;
        const currRunId = t.activeRunId || t.latestRunId || null;
        const running = stillRunning(currStatus, t.activeRunId);

        const latestRevId = Array.isArray(build.reviewerThreadIds) && build.reviewerThreadIds.length > 0
          ? build.reviewerThreadIds[build.reviewerThreadIds.length - 1]
          : null;
        const latestRevSha = latestRevId ? build.threads?.[latestRevId]?.startHeadSha : null;
        const isCurrentShaReviewer = meta.role === 'reviewer' && Boolean(latestRevSha && meta.startHeadSha === latestRevSha);
        let reviewerApproved = null;
        if (
          isCurrentShaReviewer
          && !running
          && !reviewerMutated
          && !reviewerUnverifiable
          && (currStatus === 'completed' || currStatus === 'idle')
          && meta.startHeadSha
          && !meta.verdictChecked
        ) {
          const verdictShown = await this.execT3(['thread', 'show', tid, '--messages', '3', '--json']).catch(() => null);
          reviewerApproved = hasReviewerApproveVerdict(verdictShown?.messages);
        }

        await this.ledger.updateBuildLocked(build.buildId, (b) => {
          if (b.threads[tid]) {
            b.threads[tid].status = currStatus;
            b.threads[tid].activeRunId = t.activeRunId || null;
            b.threads[tid].updatedAt = nowDate.toISOString();
            if (reviewerApproved !== null) {
              b.threads[tid].verdictChecked = true;
              b.threads[tid].verdictApproved = reviewerApproved;
            }
          }
          if (isCurrentShaReviewer && latestRevSha) {
            const sameShaReviewers = (b.reviewerThreadIds || [])
              .map((id) => b.threads?.[id])
              .filter((th) => th && th.startHeadSha === latestRevSha);
            const allSameShaApproved = sameShaReviewers.length > 0 && sameShaReviewers.every(
              (th) => !th.violation && th.verdictChecked === true && th.verdictApproved === true,
            );
            b.reviewedSha = allSameShaApproved ? latestRevSha : null;
          }
          if (b.state !== 'wait_reset' && b.state !== 'violation' && b.state !== 'ready_for_approver') {
            const anyThreadRunning = Object.values(b.threads || {}).some((th) => stillRunning(th.status, th.activeRunId));
            if (anyThreadRunning) {
              const anyWaiting = Object.values(b.threads || {}).some((th) => th.status === 'waiting');
              if (b.state !== 'stalled_20m') b.state = anyWaiting ? 'waiting' : 'running';
            } else if (b.workerThreadId === tid) {
              b.state = (currStatus === 'completed' || currStatus === 'idle') ? 'completed' : 'failed';
            }
          }
        });

        if (running && currStatus !== 'waiting') {
          const fp = `${currStatus}:${currRunId || ''}:${t.updatedAt || ''}`;
          const prevProg = this.threadProgress.get(tid);
          if (!prevProg || prevProg.fingerprint !== fp) {
            const wasStalled = Boolean(prevProg?.alerted) || build.state === 'stalled_20m';
            this.threadProgress.set(tid, { fingerprint: fp, sinceMs: nowMs, alerted: false });
            if (wasStalled) {
              await this.ledger.updateBuildLocked(build.buildId, (b) => {
                if (b.state === 'stalled_20m') b.state = 'running';
              });
            }
          } else if (!prevProg.alerted && nowMs - prevProg.sinceMs >= STALL_THRESHOLD_MS) {
            prevProg.alerted = true;
            await this.ledger.updateBuildLocked(build.buildId, (b) => {
              b.state = 'stalled_20m';
            });
            results.push(await this.emitWake({
              event: 'thread.stalled_20m',
              buildId: build.buildId,
              threadId: tid,
              latestRunId: currRunId,
              project: build.project,
              branch: meta.branch || build.branch,
              headSha: build.headSha,
            }));
          }
        } else {
          this.threadProgress.delete(tid);
        }

        if (currStatus && currStatus !== prevStatus) {
          if (currStatus === 'waiting') {
            results.push(await this.emitWake({
              event: 'thread.waiting',
              buildId: build.buildId,
              threadId: tid,
              latestRunId: currRunId,
              project: build.project,
              branch: meta.branch || build.branch,
              headSha: build.headSha,
            }));
          } else if (!running && (currStatus === 'completed' || currStatus === 'idle')) {
            results.push(await this.emitWake({
              event: 'thread.completed',
              buildId: build.buildId,
              threadId: tid,
              latestRunId: currRunId,
              project: build.project,
              branch: meta.branch || build.branch,
              headSha: build.headSha,
            }));
          } else if (!running && ENDED.test(currStatus)) {
            const errText = String(t.error || shown?.error || '');
            const classified = classify({ code: 1, timedOut: false, stdout: JSON.stringify({ status: 'failed', error: errText }), stderr: errText });
            if (classified.kind === 'quota') {
              await this.ledger.updateBuildLocked(build.buildId, (b) => {
                b.quotaStopped = true;
              });
              this.audit.write({
                tool: 'notify.tickThreads',
                project: build.project,
                branch: meta.branch || build.branch,
                threadId: tid,
                seat: meta.seat || build.seat,
                provider: meta.provider || build.provider,
                model: meta.model || build.model,
                decision: 'alert',
                alert: 'QUOTA_HIT',
                reason: `QUOTA: ${scrub(classified.reason)}`,
              });
            }
            results.push(await this.emitWake({
              event: 'thread.failed',
              buildId: build.buildId,
              threadId: tid,
              latestRunId: currRunId,
              project: build.project,
              branch: meta.branch || build.branch,
              headSha: build.headSha,
            }));
          }
        }
      }
    }

    // 4. Unledgered top-level reserve-seat or paid API threads created at/after install watermark.
    const watermarkMs = Date.parse(this.watermarkIso || '') || 0;
    for (const projectPath of projectsToScan) {
      let listRaw;
      try {
        listRaw = await this.execT3(['thread', 'list', '--project', projectPath, '--json']);
      } catch {
        continue;
      }
      const rows = Array.isArray(listRaw) ? listRaw : Array.isArray(listRaw?.threads) ? listRaw.threads : [];
      const projName = path.basename(projectPath) || null;
      for (const row of rows) {
        const tid = row?.threadId ?? row?.id;
        if (!validThreadId(tid) || ledgeredThreadIds.has(tid)) continue;
        const alertKey = `unledgered:${tid}`;
        const alreadyAudited = this.unledgeredAlerted.has(tid);
        if (alreadyAudited && this.postedBoardAlerts.has(alertKey)) continue;
        // Skip historical already-ended threads and threads created prior to the persisted install watermark.
        if (typeof row.status === 'string' && ENDED.test(row.status) && !row.activeRunId) continue;
        if (row.createdAt) {
          const createdMs = Date.parse(row.createdAt);
          if (!Number.isNaN(createdMs) && createdMs < watermarkMs) continue;
        }
        let prov = row.providerInstanceId || row.provider || null;
        let mod = row.model || null;
        if (!prov) {
          try {
            const shown = await this.execT3(['thread', 'show', tid, '--messages', '0', '--json']);
            const st = shown?.thread;
            if (st && typeof st.status === 'string' && ENDED.test(st.status) && !st.activeRunId) continue;
            if (st?.createdAt) {
              const stCreatedMs = Date.parse(st.createdAt);
              if (!Number.isNaN(stCreatedMs) && stCreatedMs < watermarkMs) continue;
            }
            prov = st?.providerInstanceId || st?.provider || null;
            mod = st?.model || null;
          } catch { /* ignore */ }
        }
        const provRole = providerRole(prov);
        if (provRole === 'reserve' || provRole === 'api_fallback' || provRole === 'api') {
          const msg = `Needs Owner: unledgered top-level thread ${tid} running on ${prov}/${mod || 'unknown'}`;
          if (!alreadyAudited) {
            this.unledgeredAlerted.add(tid);
            this.saveState();
            this.audit.write({
              tool: 'notify.tickThreads',
              project: projName,
              threadId: tid,
              provider: prov,
              model: mod,
              decision: 'alert',
              alert: 'UNLEDGERED_THREAD_ALERT',
              reason: msg,
            });
          }
          await this.postNeedsOwnerBoardAlert({
            alertKey,
            title: `Alert: unledgered ${prov} thread ${tid}`,
            summary: msg,
            repo: projName,
          });
        }
      }
    }

    return results;
  }

  // Every 60 s (and immediately at startup): Tailscale status peer-tag tripwire (fails closed on status error).
  async tickTailscale() {
    let status;
    try {
      status = await this.execTailscale();
      if (!status || typeof status !== 'object') {
        throw new Error('tailscale status returned empty or non-object payload');
      }
    } catch (e) {
      const nowMs = this.now().getTime();
      if (!this.lockdown.active) {
        this.lockdown = {
          active: true,
          reason: 'TAILSCALE_STATUS_UNAVAILABLE',
          peer: null,
          at: this.now().toISOString(),
        };
      }
      if (nowMs - this.lastTailscaleAlertMs >= 15 * 60_000) {
        this.lastTailscaleAlertMs = nowMs;
        this.audit?.write({
          tool: 'notify.tickTailscale',
          decision: 'deny',
          alert: 'TAILSCALE_STATUS_FAILED',
          reason: `tailscale status check failed (entering fail-closed 503): ${scrub(e?.message || 'exec failed')}`,
        });
      }
      return { checked: false, lockdown: true, reason: this.lockdown.reason };
    }
    if (!this.botHostPrefix || !this.botTag) {
      // No bot host prefix or tag configured: the tripwire cannot tell bot peers apart, so stay closed.
      this.lockdown = { active: true, reason: 'TRIPWIRE_UNCONFIGURED', peer: null, at: this.now().toISOString() };
      return { checked: false, lockdown: true, reason: this.lockdown.reason };
    }
    const prefix = this.botHostPrefix;
    const peers = Object.values(status?.Peer || {});
    for (const peer of peers) {
      if (!peer || typeof peer !== 'object') continue;
      const host = String(peer.HostName || '').trim();
      const dns = String(peer.DNSName || '').trim();
      const isGrokBotPeer = host.toLowerCase().startsWith(prefix) || dns.toLowerCase().startsWith(prefix);
      if (!isGrokBotPeer) continue;
      const tags = Array.isArray(peer.Tags) ? peer.Tags : [];
      if (!tags.includes(this.botTag)) {
        if (!this.lockdown.active || this.lockdown.reason !== 'UNTAGGED_PEER_LOCKDOWN') {
          const msg = `Needs Owner: ${prefix} peer "${scrub(host || dns || prefix)}" appeared in tailscale status without ${this.botTag}; entering UNTAGGED_PEER_LOCKDOWN (503)`;
          this.lockdown = {
            active: true,
            reason: 'UNTAGGED_PEER_LOCKDOWN',
            peer: scrub(host || dns || prefix),
            at: this.now().toISOString(),
            msg,
          };
          this.audit.write({
            tool: 'notify.tickTailscale',
            decision: 'deny',
            alert: 'SECURITY_TRIPWIRE_UNTAGGED_BOT_PEER',
            reason: msg,
          });
        }
        await this.postLockdownAlert();
        return { checked: true, lockdown: true, peer: this.lockdown.peer };
      }
    }
    // A latched lockdown keeps trying to reach a person until its alert is posted.
    if (this.lockdown.active && this.lockdown.reason === 'UNTAGGED_PEER_LOCKDOWN') {
      await this.postLockdownAlert();
    }
    // Self-heal transient tailscaled status unavailability once peer tags verify clean (UNTAGGED_PEER_LOCKDOWN stays latched).
    if (this.lockdown.active && this.lockdown.reason === 'TAILSCALE_STATUS_UNAVAILABLE') {
      this.lockdown = { active: false, reason: null, peer: null, at: null };
    }
    return { checked: true, lockdown: this.lockdown.active };
  }

  async postLockdownAlert() {
    return this.postNeedsOwnerBoardAlert({
      alertKey: `lockdown:${this.lockdown.peer}`,
      title: 'Alert: untagged bot peer lockdown',
      summary: this.lockdown.msg || 'Needs Owner: untagged bot peer lockdown',
      fallbackSummary: `Needs Owner: a bot peer appeared without ${this.botTag}; t3-grok-dispatcher is in UNTAGGED_PEER_LOCKDOWN (503)`,
    });
  }

  // Every 120 s: Revise jobs from the approver (aimed at this caller) via t3-grok-relay.
  async tickReviseJobs() {
    let list;
    try {
      list = await this.relay.jbCall('list_jobs', { status: 'open', limit: 50 });
    } catch {
      return [];
    }
    const emitted = [];
    for (const job of Array.isArray(list?.jobs) ? list.jobs : []) {
      if (job.target !== this.caller || job.postedBy === this.caller) continue;
      // The relay never claims a job with no repo, so waking Grok for one would only spend a wake slot.
      if (!job.repo) continue;
      const matched = job.repo ? this.ledger.findBuild({ project: job.repo, allowProjectOnly: true }) : null;
      emitted.push(await this.emitWake({
        event: 'job.revise_queued',
        buildId: matched?.buildId || 'none',
        project: job.repo || null,
        branch: matched?.branch || null,
        prNumber: matched?.prNumber || null,
        jobId: job.id,
        bypassDebounce: true,
      }));
    }
    return emitted;
  }

  // Active PR CI poll with backoff (180s for <30m, 900s for 30m..4h, paused >4h unless forceSweep) + merge reconciliation.
  async tickPrCi({ forceSweep = false } = {}) {
    const prPoller = this.pollPrCiFn || this.readPrFn;
    if (!prPoller) return [];
    const nowMs = this.now().getTime();
    const data = this.ledger.loadBuilds();
    const emitted = [];

    for (const build of Object.values(data.builds)) {
      if (!build.prNumber || !build.project || isNoGithubAppRepo(build.project) || build.prTerminal) continue;
      if (!forceSweep && ['failed_spawn', 'cancelled'].includes(build.state)) continue;

      const key = `${build.buildId}:${build.headSha || 'unknown'}`;
      let st = this.prPollState.get(key);
      if (!st) {
        st = { firstSeenMs: nowMs, lastPollMs: 0, lastRollup: null, mergeAlerted: false };
        this.prPollState.set(key, st);
      }

      if (!forceSweep) {
        const elapsed = nowMs - st.firstSeenMs;
        if (elapsed > CI_MAX_WINDOW_MS) continue;
        const interval = elapsed < CI_FAST_WINDOW_MS ? CI_FAST_INTERVAL_MS : CI_SLOW_INTERVAL_MS;
        if (st.lastPollMs > 0 && nowMs - st.lastPollMs < interval) continue;
      }

      st.lastPollMs = nowMs;
      let pr;
      try {
        pr = await prPoller({ repo: build.project, prNumber: build.prNumber });
      } catch {
        continue;
      }
      if (!pr || pr.ok === false) continue;

      // Advance build.headSha if a new commit was pushed to the PR branch so CI backoff resets cleanly.
      if (pr.headSha && pr.headSha !== build.headSha) {
        await this.ledger.updateBuildLocked(build.buildId, (b) => {
          b.headSha = pr.headSha;
        });
        const newKey = `${build.buildId}:${pr.headSha}`;
        if (!this.prPollState.has(newKey)) {
          st = { firstSeenMs: nowMs, lastPollMs: nowMs, lastRollup: null, mergeAlerted: st.mergeAlerted };
          this.prPollState.set(newKey, st);
        }
      }

      // Merge reconciliation: Grok never merges; only a configured merge approver after ready_for_approver is authorized.
      // The alert is retried on later ticks (and the PR kept in the poll) until the board has it.
      let mergeAlertPending = false;
      if ((pr.merged === true || pr.state === 'merged') && !st.mergeAlerted) {
        if (build.state !== 'ready_for_approver' || !this.mergeApprovers.includes(String(pr.mergedBy || ''))) {
          const msg = `Needs Owner: PR ${build.project}#${build.prNumber} merged while build state="${build.state}" by "${pr.mergedBy || 'unknown'}"`;
          if (!st.mergeAudited) {
            st.mergeAudited = true;
            this.audit.write({
              tool: 'notify.tickPrCi',
              project: build.project,
              branch: build.branch,
              decision: 'alert',
              alert: 'UNAUTHORIZED_MERGE_ALERT',
              reason: msg,
            });
          }
          st.mergeAlerted = await this.postNeedsOwnerBoardAlert({
            alertKey: `merge:${build.project}#${build.prNumber}`,
            title: `Alert: unauthorized merge on ${build.project}#${build.prNumber}`,
            summary: msg,
            repo: build.project,
          });
          mergeAlertPending = !st.mergeAlerted;
        }
      }

      if ((pr.merged === true || pr.state === 'merged' || pr.state === 'closed') && !mergeAlertPending) {
        await this.ledger.updateBuildLocked(build.buildId, (b) => {
          b.prTerminal = true;
        });
        continue;
      }

      if (pr.ciRollup && pr.ciRollup !== st.lastRollup) {
        st.lastRollup = pr.ciRollup;
        if (pr.ciRollup === 'green') {
          emitted.push(await this.emitWake({
            event: 'ci.passed',
            buildId: build.buildId,
            project: build.project,
            branch: build.branch,
            headSha: pr.headSha || build.headSha,
            prNumber: build.prNumber,
            bypassDebounce: true,
          }));
        } else if (pr.ciRollup === 'fail') {
          emitted.push(await this.emitWake({
            event: 'ci.failed',
            buildId: build.buildId,
            project: build.project,
            branch: build.branch,
            headSha: pr.headSha || build.headSha,
            prNumber: build.prNumber,
            bypassDebounce: true,
          }));
        }
      }
    }
    return emitted;
  }

  // Every 300 s (only while builds.json has an active or wait_reset build): detects 90% crossings & <30m wait_reset.
  async tickSeats() {
    const activeRows = this.ledger.listRows({ activeOnly: true });
    if (activeRows.length === 0) return [];
    const usage = await this.seats.readUsage({ forceFetch: true, nowDate: this.now() });
    const emitted = [];

    const checkSeat = async (seatName, reading) => {
      if (!reading?.ok || reading.stale) return;
      const isBlocked = reading.over90.length > 0;
      const prev = this.prevSeatBlocked[seatName];
      this.prevSeatBlocked[seatName] = isBlocked;

      // If the primary seat is >= 90% with reset < 30m away and a quota/seat-stopped primary build has ended, mark wait_reset.
      if (isBlocked && seatName === 'primary_seat' && typeof reading.resetInMinutes === 'number' && reading.resetInMinutes < 30) {
        for (const row of activeRows) {
          if (row.seat === 'primary_seat' && row.quotaStopped === true && (row.state === 'failed' || row.state === 'completed') && !row.prNumber) {
            await this.ledger.updateBuildLocked(row.buildId, (b) => {
              b.state = 'wait_reset';
            });
            row.state = 'wait_reset';
          }
        }
      }

      const waitBuild = activeRows.find((b) => b.seat === seatName && b.state === 'wait_reset')
        || activeRows.find((b) => b.seat === seatName)
        || null;

      if (isBlocked && prev === false) {
        emitted.push(await this.emitWake({
          event: 'seat.crossed_90',
          buildId: waitBuild?.buildId || 'none',
          seat: seatName,
          readingTime: reading.readAt,
          bypassDebounce: true,
        }));
      } else if (!isBlocked && (prev === true || (waitBuild && waitBuild.state === 'wait_reset'))) {
        emitted.push(await this.emitWake({
          event: 'seat.crossed_below_90',
          buildId: waitBuild?.buildId || 'none',
          seat: seatName,
          readingTime: reading.readAt,
          bypassDebounce: true,
        }));
      }
    };

    await checkSeat('primary_seat', usage.primary);
    await checkSeat('reserve_seat', usage.reserve);
    return emitted;
  }

  start() {
    this.stop();
    // Run Tailscale peer-tag check immediately on startup so there is zero 60-second exposure window.
    this.runExclusive('tailscale', () => this.tickTailscale()).catch(() => {});
    const every = (ms, name, fn) => {
      const t = setInterval(() => { this.runExclusive(name, fn).catch(() => {}); }, ms);
      if (typeof t.unref === 'function') t.unref();
      this.timers.push(t);
    };
    every(20_000, 'threads', () => this.tickThreads());
    every(60_000, 'tailscale', () => this.tickTailscale());
    every(120_000, 'revise', () => this.tickReviseJobs());
    every(60_000, 'pr_ci', () => this.tickPrCi());
    every(300_000, 'seats', () => this.tickSeats());
    every(4 * 3600_000, 'pr_ci_sweep', () => this.tickPrCi({ forceSweep: true }));
  }

  stop() {
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
  }
}
