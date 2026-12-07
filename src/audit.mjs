// Append-only JSONL audit logger (mode 0600, rotated at 25 MB, retained 90 days),
// 7-day scrubbed prompt archive (mode 0700 dirs, 0600 files), and O(1) persistent
// 48-hour rolling telemetry index (surviving 25 MB log rotation without re-parsing JSONL).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { defaultStateDir, providerEntry } from './config.mjs';
import { scrub } from './shared.mjs';

const MAX_AUDIT_BYTES = 25 * 1024 * 1024;
const AUDIT_RETENTION_MS = 90 * 24 * 3600 * 1000;
const PROMPT_RETENTION_MS = 7 * 24 * 3600 * 1000;
const INDEX_WINDOW_MS = 48 * 3600 * 1000;

export function sha256Hex(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

function cleanField(val, maxLen = 128) {
  if (val === null || val === undefined) return null;
  return scrub(String(val)).slice(0, maxLen);
}

export class AuditLogger {
  constructor({
    auditFile = path.join(defaultStateDir(), 'audit.jsonl'),
    promptsDir = path.join(defaultStateDir(), 'prompts'),
    indexFile = null,
    maxBytes = MAX_AUDIT_BYTES,
    now = () => new Date(),
  } = {}) {
    this.auditFile = auditFile;
    this.promptsDir = promptsDir;
    this.indexFile = indexFile || `${auditFile}.summary.json`;
    this.maxBytes = maxBytes;
    this.now = now;
    this.index = null;
  }

  ensureDirs() {
    const auditDir = path.dirname(this.auditFile);
    if (!fs.existsSync(auditDir)) {
      fs.mkdirSync(auditDir, { recursive: true, mode: 0o700 });
    }
    if (this.promptsDir) {
      fs.mkdirSync(this.promptsDir, { recursive: true, mode: 0o700 });
      try { fs.chmodSync(this.promptsDir, 0o700); } catch { /* ignore */ }
    }
  }

  loadIndex(nowMs = this.now().getTime()) {
    if (this.index) return this.index;
    try {
      const raw = JSON.parse(fs.readFileSync(this.indexFile, 'utf8'));
      this.index = {
        starts: Array.isArray(raw?.starts) ? raw.starts : [],
        quotas: Array.isArray(raw?.quotas) ? raw.quotas : [],
        unledgered: Array.isArray(raw?.unledgered) ? raw.unledgered : [],
        merges: Array.isArray(raw?.merges) ? raw.merges : [],
      };
    } catch {
      // Bootstrap from current auditFile if present, else empty.
      this.index = { starts: [], quotas: [], unledgered: [], merges: [] };
      for (const row of this.readLines()) {
        this.recordIntoIndex(row, nowMs, false);
      }
    }
    this.pruneIndex(nowMs);
    return this.index;
  }

  pruneIndex(nowMs) {
    if (!this.index) return;
    const cutoff = nowMs - INDEX_WINDOW_MS;
    this.index.starts = this.index.starts.filter((x) => x.tsMs >= cutoff);
    this.index.quotas = this.index.quotas.filter((x) => x.tsMs >= cutoff);
    this.index.unledgered = this.index.unledgered.filter((x) => x.tsMs >= cutoff);
    this.index.merges = this.index.merges.filter((x) => x.tsMs >= cutoff);
  }

  saveIndex() {
    if (!this.index) return;
    const tmp = `${this.indexFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.index) + '\n', { mode: 0o600 });
    try { fs.chmodSync(tmp, 0o600); } catch { /* ignore */ }
    fs.renameSync(tmp, this.indexFile);
  }

  recordIntoIndex(record, nowMs, persist = true) {
    const idx = this.loadIndex(nowMs);
    const tsMs = Date.parse(record.ts || '') || nowMs;
    let dirty = false;

    if (record.tool === 't3_thread_start' && record.decision === 'allow' && !record.idempotentReplay) {
      idx.starts.push({ ts: record.ts, tsMs, seat: record.seat || 'unknown', model: record.model || 'unknown' });
      dirty = true;
    }
    if (record.alert === 'QUOTA_HIT') {
      idx.quotas.push({
        ts: record.ts,
        tsMs,
        seat: record.seat || 'unknown',
        provider: record.provider || 'unknown',
        model: record.model || 'unknown',
      });
      dirty = true;
    }
    if (record.alert === 'UNLEDGERED_THREAD_ALERT') {
      idx.unledgered.push({
        ts: record.ts,
        tsMs,
        threadId: record.threadId,
        provider: record.provider,
        model: record.model,
        reason: record.reason,
      });
      dirty = true;
    }
    if (record.alert === 'UNAUTHORIZED_MERGE_ALERT') {
      idx.merges.push({
        ts: record.ts,
        tsMs,
        project: record.project,
        branch: record.branch,
        reason: record.reason,
      });
      dirty = true;
    }
    if (dirty && persist) {
      this.pruneIndex(nowMs);
      this.saveIndex();
    }
  }

  rotateIfNeeded(nowDate) {
    let st;
    try {
      st = fs.statSync(this.auditFile);
    } catch (e) {
      if (e.code === 'ENOENT') return;
      throw e;
    }
    if (st.size < this.maxBytes) return;
    // Ensure index is loaded before rotating so 48h telemetry survives rotation intact.
    this.loadIndex(nowDate.getTime());
    const day = nowDate.toISOString().slice(0, 10);
    const dir = path.dirname(this.auditFile);
    const ext = path.extname(this.auditFile) || '.jsonl';
    const base = path.basename(this.auditFile, ext);
    let idx = 1;
    let rotated = path.join(dir, `${base}-${day}-${idx}${ext}`);
    while (fs.existsSync(rotated)) {
      idx += 1;
      rotated = path.join(dir, `${base}-${day}-${idx}${ext}`);
    }
    fs.renameSync(this.auditFile, rotated);
    try { fs.chmodSync(rotated, 0o600); } catch { /* ignore */ }
    this.pruneOldLogs(nowDate);
  }

  pruneOldLogs(nowDate) {
    const dir = path.dirname(this.auditFile);
    const ext = path.extname(this.auditFile) || '.jsonl';
    const base = path.basename(this.auditFile, ext);
    const cutoff = nowDate.getTime() - AUDIT_RETENTION_MS;
    try {
      for (const name of fs.readdirSync(dir)) {
        if (!name.startsWith(`${base}-`) || !name.endsWith(ext)) continue;
        const full = path.join(dir, name);
        const st = fs.statSync(full);
        if (st.mtimeMs < cutoff) fs.rmSync(full, { force: true });
      }
    } catch { /* best effort */ }
  }

  archivePrompt({ reqId, tool, prompt, nowDate = this.now() }) {
    if (!this.promptsDir || !prompt) return null;
    this.ensureDirs();
    const day = nowDate.toISOString().slice(0, 10);
    const dayDir = path.join(this.promptsDir, day);
    fs.mkdirSync(dayDir, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(dayDir, 0o700); } catch { /* ignore */ }
    const safeTool = String(tool || 'tool').replace(/[^A-Za-z0-9_-]/g, '_');
    const safeReq = String(reqId || crypto.randomUUID()).replace(/[^A-Za-z0-9_-]/g, '_');
    const file = path.join(dayDir, `${safeReq}-${safeTool}.txt`);
    fs.writeFileSync(file, scrub(String(prompt)) + '\n', { mode: 0o600 });
    try { fs.chmodSync(file, 0o600); } catch { /* ignore */ }
    this.pruneOldPrompts(nowDate);
    return file;
  }

  pruneOldPrompts(nowDate) {
    if (!this.promptsDir) return;
    const cutoff = nowDate.getTime() - PROMPT_RETENTION_MS;
    try {
      for (const entry of fs.readdirSync(this.promptsDir, { withFileTypes: true })) {
        if (!entry.isDirectory() || !/^\d{4}-\d{2}-\d{2}$/.test(entry.name)) continue;
        const ts = Date.parse(`${entry.name}T00:00:00Z`);
        if (!Number.isNaN(ts) && ts < cutoff) {
          fs.rmSync(path.join(this.promptsDir, entry.name), { recursive: true, force: true });
        }
      }
    } catch { /* best effort */ }
  }

  write(entry) {
    const nowDate = this.now();
    this.ensureDirs();
    this.rotateIfNeeded(nowDate);
    const record = {
      ts: entry.ts || nowDate.toISOString(),
      reqId: cleanField(entry.reqId || crypto.randomUUID(), 64),
      idempotencyKey: cleanField(entry.idempotencyKey, 100),
      genAiConversationId: cleanField(entry.genAiConversationId, 128),
      genAiToolCallId: cleanField(entry.genAiToolCallId, 128),
      caller: cleanField(entry.caller, 64),
      tailscaleCap: cleanField(entry.tailscaleCap, 64),
      tool: cleanField(entry.tool, 64),
      project: cleanField(entry.project, 100),
      branch: cleanField(entry.branch, 100),
      role: cleanField(entry.role, 32),
      seat: cleanField(entry.seat, 64),
      provider: cleanField(entry.provider, 64),
      model: cleanField(entry.model, 80),
      options: Array.isArray(entry.options) ? entry.options.slice(0, 8).map((o) => cleanField(o, 100)) : null,
      seatReason: cleanField(entry.seatReason, 400),
      primaryPctAtStart: entry.primaryPctAtStart ?? null,
      reservePctAtStart: entry.reservePctAtStart ?? null,
      spendTelemetry: cleanField(entry.spendTelemetry, 64),
      threadId: cleanField(entry.threadId, 210),
      promptSha256: cleanField(entry.promptSha256, 64),
      promptChars: typeof entry.promptChars === 'number' ? entry.promptChars : null,
      decision: cleanField(entry.decision || 'allow', 32),
      reason: cleanField(entry.reason, 500),
      durationMs: typeof entry.durationMs === 'number' ? entry.durationMs : 0,
      ...(entry.idempotentReplay ? { idempotentReplay: true } : {}),
      ...(entry.alert ? { alert: cleanField(entry.alert, 64) } : {}),
    };
    const line = JSON.stringify(record) + '\n';
    fs.appendFileSync(this.auditFile, line, { mode: 0o600 });
    try { fs.chmodSync(this.auditFile, 0o600); } catch { /* ignore */ }
    this.recordIntoIndex(record, nowDate.getTime(), true);
    return record;
  }

  readLines() {
    try {
      const raw = fs.readFileSync(this.auditFile, 'utf8');
      return raw
        .split('\n')
        .filter(Boolean)
        .map((line) => {
          try { return JSON.parse(line); } catch { return null; }
        })
        .filter(Boolean);
    } catch (e) {
      if (e.code === 'ENOENT') return [];
      throw e;
    }
  }

  summarize(nowDate = this.now()) {
    const nowMs = nowDate.getTime();
    const todayPrefix = nowDate.toISOString().slice(0, 10);
    const twoHoursAgo = nowMs - 2 * 3600 * 1000;
    const dayAgo = nowMs - 24 * 3600 * 1000;
    const idx = this.loadIndex(nowMs);

    const startsTodayBySeatModel = {};
    const quotaHitsBySeatModel = {};
    let reserveStartsToday = 0;
    const reserveStartTimestamps = [];
    let recentAntigravityQuotaAt = null;

    for (const s of idx.starts) {
      if (typeof s.ts === 'string' && s.ts.startsWith(todayPrefix)) {
        const key = `${s.seat}:${s.model}`;
        startsTodayBySeatModel[key] = {
          seat: s.seat,
          model: s.model,
          count: (startsTodayBySeatModel[key]?.count || 0) + 1,
        };
        if (s.seat === 'reserve_seat') reserveStartsToday += 1;
      }
      if (s.seat === 'reserve_seat' && s.tsMs > 0) reserveStartTimestamps.push(s.tsMs);
    }

    for (const q of idx.quotas) {
      if (q.tsMs >= dayAgo) {
        const key = `${q.seat}:${q.model}`;
        quotaHitsBySeatModel[key] = {
          seat: q.seat,
          model: q.model,
          count: (quotaHitsBySeatModel[key]?.count || 0) + 1,
          lastAt: q.ts,
        };
      }
      // A quota failure on any provider instance whose T3 Code driver is antigravity (the Gemini subscription).
      if ((q.provider === 'antigravity' || providerEntry(q.provider)?.driver === 'antigravity') && q.tsMs >= twoHoursAgo) {
        if (!recentAntigravityQuotaAt || q.tsMs > Date.parse(recentAntigravityQuotaAt)) {
          recentAntigravityQuotaAt = q.ts;
        }
      }
    }

    return {
      date: todayPrefix,
      startsToday: Object.values(startsTodayBySeatModel),
      reserveStartsToday,
      reserveStartsSince: (sinceMs) => reserveStartTimestamps.filter((t) => t >= sinceMs).length,
      quotaHits24h: Object.values(quotaHitsBySeatModel),
      recentAntigravityQuotaAt,
      hasRecentAntigravityQuota: Boolean(recentAntigravityQuotaAt),
      unledgeredThreadAlerts: idx.unledgered.filter((u) => u.tsMs >= dayAgo).map(({ tsMs, ...rest }) => rest),
      unauthorizedMergeAlerts: idx.merges.filter((m) => m.tsMs >= dayAgo).map(({ tsMs, ...rest }) => rest),
    };
  }
}
