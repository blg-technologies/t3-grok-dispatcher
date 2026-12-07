// Deployment settings for the dispatcher (HTTP MCP server) and the relay. Everything that names a host, a
// repository, an owner, a path or a spending limit lives here, never in code. Copy config.example.json to
// config.json (git-ignored), fill in every <placeholder>, and point T3_DISPATCHER_CONFIG at it.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ISOLATION_MODES, WORKER_NAME_RE } from './isolation.mjs';

export const PLACEHOLDER_RE = /<[^<>]*>/;

// Provider instances as T3 Code names them, each with a role that decides which seat checks apply:
//   primary       subscription seat; stops at 90% of its 5-hour or weekly window (and the Fable window for Fable models)
//   reserve       second subscription seat; stops when its reading is stale or at 90%
//   api_fallback  paid API instance; allowed only while the primary seat is >= 90%, the subscription fallback
//                 (antigravity) hit a quota error in the last 2 hours, and spend is under its cap
//   api           paid API instance with a spend cap only (spendKey names the field in the spend reading)
//   subscription  no usage reading; optional sunsetIso stops it after a date
export const DEFAULT_PROVIDERS = Object.freeze({
  claudeAgent: {
    role: 'primary',
    driver: 'claudeAgent',
    modelHints: ['claude-fable-5-2', 'claude-opus-5-5', 'claude-sonnet-5-5', 'claude-haiku-5-5'],
  },
  antigravity: {
    role: 'subscription',
    driver: 'antigravity',
    slugPrefix: 'gemini-',
    modelHints: ['gemini-4-carbon', 'gemini-4-neon', 'gemini-4-hydrogen'],
  },
  grok: {
    role: 'api',
    driver: 'grok',
    spendKey: 'xaiUsd',
    modelHints: ['grok-4.7', 'grok-4.7-build-fast', 'grok-4.6', 'grok-4.5'],
  },
  codex: {
    role: 'subscription',
    driver: 'codex',
    modelHints: ['gpt-6.2-sol', 'gpt-6.2-astra', 'gpt-6.1-terra'],
  },
});

export const ROLES = Object.freeze(['primary', 'reserve', 'api_fallback', 'api', 'subscription']);

export function seatNameFor(id, entry) {
  switch (entry?.role) {
    case 'primary': return 'primary_seat';
    case 'reserve': return 'reserve_seat';
    case 'api_fallback': return 'api_fallback';
    case 'api': return `${id}_api`;
    default: return `${id}_sub`;
  }
}

let providers = normalizeProviders(DEFAULT_PROVIDERS);

export function normalizeProviders(map) {
  const out = {};
  for (const [id, raw] of Object.entries(map || {})) {
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(id) || !raw || typeof raw !== 'object') {
      throw new Error(`invalid provider entry "${id}"`);
    }
    if (!ROLES.includes(raw.role)) throw new Error(`provider "${id}" has unknown role "${raw.role}"`);
    out[id] = Object.freeze({
      provider: id,
      role: raw.role,
      seat: seatNameFor(id, raw),
      driver: String(raw.driver || id),
      slugPrefix: raw.slugPrefix ? String(raw.slugPrefix) : null,
      spendKey: raw.spendKey ? String(raw.spendKey) : null,
      sunsetIso: raw.sunsetIso ? String(raw.sunsetIso) : null,
      modelHints: Array.isArray(raw.modelHints) ? raw.modelHints.map(String) : [],
    });
  }
  return Object.freeze(out);
}

export function setProviders(map) {
  providers = normalizeProviders(map);
}

export function getProviders() {
  return providers;
}

export function providerEntry(id) {
  return Object.prototype.hasOwnProperty.call(providers, id) ? providers[id] : null;
}

export function providerRole(id) {
  return providerEntry(id)?.role || null;
}

export function defaultStateDir() {
  const base = process.env.XDG_STATE_HOME || path.join(os.homedir(), '.local', 'state');
  return path.join(base, 't3-grok-dispatcher');
}

// Every key the server and relay read. Paths and names default to null (refused at startup) rather than to a guess.
export function defaultConfig() {
  const stateDir = defaultStateDir();
  return {
    // HTTP server (loopback only; a Tailscale Serve door in front of it).
    port: 8788,
    allowedHosts: [],
    tailscaleCap: null,
    tailscaleCapRole: 'build-manager',
    botHostPrefix: null,
    botTag: null,
    tokensFile: '/etc/t3-grok-dispatcher/tokens.json',
    stateDir,
    auditFile: path.join(stateDir, 'audit.jsonl'),
    promptsDir: path.join(stateDir, 'prompts'),
    relaySocketPath: '/run/t3-grok-relay/relay.sock',
    // The account that runs T3 Code and its threads (and optionally a group they run with). At startup the dispatcher
    // refuses to run (exit 78) while that account could read or write the relay socket, the state directory or the
    // tokens file (src/isolation.mjs). "isolation": "sandbox" turns the check off for hosts where every thread runs
    // in a sandbox that cannot see those paths; it logs a warning at every start.
    workerUser: null,
    workerGroup: null,
    isolation: 'account',
    // Expected origin URL per project, exactly as `git config remote.origin.url` prints it. A pinned project's
    // fetch and ls-remote fail on any other URL from the first call; an unpinned one is pinned at its first fetch.
    originPins: {},
    // Tools on this machine.
    t3Bin: 't3',
    tailscaleBin: 'tailscale',
    ghReadBin: null,
    ghPrBin: null,
    // T3 Code and GitHub.
    policyFile: null,
    projectsDir: null,
    githubOwner: null,
    mergeApprovers: [],
    // Seat readings: JSON files committed to a git repository, read from `usage.ref` after a fetch.
    usageRepoDir: null,
    usage: {
      ref: 'origin/main',
      primaryFile: 'usage/primary-seat.json',
      reserveFile: 'usage/reserve-seat.json',
      spendFile: 'usage/api-spend.json',
      // Expected origin URL of the usage checkout (optional; same rules as originPins).
      originUrl: null,
      // UTC windows when the reserve seat is used by other scheduled work, so a bar rise there is not an alert:
      // [{ "days": [0, 1, ...], "fromHour": 12, "toHour": 13 }]
      reserveQuietWindowsUtc: [],
    },
    // Month-to-date USD at which paid API starts stop. 0 refuses every paid start once a spend reading exists.
    spendCaps: { anthropicUsd: 0, xaiUsd: 0 },
    providers: DEFAULT_PROVIDERS,
    // Job board (MCP over HTTP) the relay talks to with its own token.
    jobboard: {
      url: null,
      caller: 'build-manager',
      alertRepo: null,
      models: ['opus', 'sonnet', 'fable', 'gemini-neon', 'gemini-carbon', 'gemini-hydrogen'],
      privateBriefMarkers: [],
    },
    // Fences: what threads, PRs and jobs may never touch (see src/fences.mjs).
    policy: {},
  };
}

function mergeSection(base, over) {
  if (!over || typeof over !== 'object' || Array.isArray(over)) return base;
  return { ...base, ...over };
}

export function mergeConfig(raw = {}) {
  const base = defaultConfig();
  const out = { ...base, ...raw };
  for (const key of ['usage', 'spendCaps', 'jobboard', 'policy']) {
    out[key] = mergeSection(base[key], raw[key]);
  }
  out.providers = raw.providers && typeof raw.providers === 'object' ? raw.providers : base.providers;
  if (raw.stateDir && !raw.auditFile) out.auditFile = path.join(raw.stateDir, 'audit.jsonl');
  if (raw.stateDir && !raw.promptsDir) out.promptsDir = path.join(raw.stateDir, 'prompts');
  return out;
}

export function loadConfig(file = process.env.T3_DISPATCHER_CONFIG || 'config.json') {
  let raw;
  try {
    raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    throw new Error(`cannot read config file ${path.basename(String(file))} (${e.code || e.name})`);
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('config file must hold a JSON object');
  return mergeConfig(raw);
}

const isSet = (v) => typeof v === 'string' && v.trim() !== '' && !PLACEHOLDER_RE.test(v);

// Regex sources may legitimately hold "(?<name>...)", so they are not scanned for placeholders.
const PLACEHOLDER_SCAN_SKIP = new Set(['policy.freeze.refPattern', 'policy.freeze.textPattern']);

function findPlaceholders(value, at = '', out = []) {
  if (PLACEHOLDER_SCAN_SKIP.has(at)) return out;
  if (typeof value === 'string') {
    if (PLACEHOLDER_RE.test(value)) out.push(at || '(root)');
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => findPlaceholders(v, `${at}[${i}]`, out));
  } else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      const key = at ? `${at}.${k}` : k;
      if (PLACEHOLDER_RE.test(k)) out.push(`${key} (key)`);
      findPlaceholders(v, key, out);
    }
  }
  return out;
}

// A ref or path that can never be read as a git option or climb out with "..": every segment starts alphanumeric.
export const USAGE_REF_RE = /^(?!.*\.\.)(?!.*\/[^A-Za-z0-9])(?:origin\/(?=[A-Za-z0-9]))?[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$/;
export const USAGE_FILE_RE = /^(?!.*\.\.)(?!.*\/[^A-Za-z0-9])[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$/;

// The relay sends its Bearer token to this URL: https, or plain http only to loopback or a tailnet (*.ts.net) name,
// whose traffic the tailnet encrypts; never with credentials in the URL.
export function isAllowedJobboardUrl(url) {
  let u;
  try { u = new URL(String(url)); } catch { return false; }
  if (u.username || u.password) return false;
  if (u.protocol === 'https:') return true;
  if (u.protocol !== 'http:') return false;
  const host = u.hostname.toLowerCase();
  return ['127.0.0.1', 'localhost', '[::1]'].includes(host) || /^[a-z0-9-]+\.[a-z0-9-]+\.ts\.net$/.test(host);
}

// A pinned origin URL: printable, no whitespace, never read as an option, no transport helper ("x::..."), and no
// credentials in it. https://, ssh://, git@host:path, file:// and absolute paths are accepted.
export function isAllowedOriginPin(url) {
  if (typeof url !== 'string' || url === '' || url.length > 500) return false;
  if (url !== url.trim() || /[\s\x00-\x1f\x7f]/.test(url) || url.startsWith('-')) return false;
  if (/^[A-Za-z][A-Za-z0-9+.-]*::/.test(url) || PLACEHOLDER_RE.test(url)) return false;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(url)) {
    let u;
    try { u = new URL(url); } catch { return false; }
    if (!['https:', 'ssh:', 'file:'].includes(u.protocol)) return false;
    if (u.password || (u.protocol === 'https:' && u.username)) return false;
    return true;
  }
  if (path.isAbsolute(url)) return true;
  return /^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._/~-]+$/.test(url);
}

// Refuses to start (exit 78) while a required setting is missing, any value or key is still a <placeholder>, or the
// provider map or fence policy does not compile.
const HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,62})(?:\.[a-z0-9](?:[a-z0-9-]{0,62}))*(?::[0-9]{1,5})?$/;
const PATH_KEYS = ['policyFile', 'projectsDir', 'usageRepoDir', 'stateDir', 'auditFile', 'tokensFile', 't3Bin',
  'tailscaleBin', 'ghReadBin', 'ghPrBin', 'relaySocketPath'];
const isAbsPath = (v) => isSet(v) && v === v.trim() && !/[\x00-\x1f\x7f]/.test(v) && path.isAbsolute(v);

// The seat usage checkout must be a readable git checkout: without it every seat and spend stop reads as unknown.
function usageRepoReadable(dir) {
  try {
    if (!fs.statSync(dir).isDirectory() || !fs.existsSync(path.join(dir, '.git'))) return false;
    fs.accessSync(dir, fs.constants.R_OK | fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function assertStartupConfig(cfg, component = 'server', { compilePolicy = null, checkProject = null, checkUsageRepo = true } = {}) {
  const missing = [];
  for (const where of findPlaceholders(cfg)) missing.push(`${where} is a placeholder`);
  // Compile the fence policy first, so the project names checked below (originPins, alertRepo) meet the configured
  // forbidden and frozen names, not an empty policy.
  if (typeof compilePolicy === 'function') {
    try {
      compilePolicy(cfg.policy || {});
    } catch (e) {
      missing.push(`policy (${e.message})`);
    }
  }
  if (component === 'server') {
    for (const key of ['tailscaleCap', 'botHostPrefix', 'botTag', 'githubOwner']) {
      if (!isSet(cfg[key])) missing.push(key);
    }
    for (const key of PATH_KEYS) {
      if (!isAbsPath(cfg[key])) missing.push(`${key} (must be an absolute path)`);
    }
    if (cfg.promptsDir !== null && !isAbsPath(cfg.promptsDir)) missing.push('promptsDir (must be an absolute path or null)');
    if (!Array.isArray(cfg.allowedHosts) || cfg.allowedHosts.length === 0
      || !cfg.allowedHosts.every((h) => isSet(h) && HOST_RE.test(String(h).toLowerCase()))) {
      missing.push('allowedHosts (host or host:port names)');
    }
    if (checkUsageRepo && isAbsPath(cfg.usageRepoDir) && !usageRepoReadable(cfg.usageRepoDir)) {
      missing.push('usageRepoDir (not a readable git checkout)');
    }
    if (isSet(cfg.botTag) && !/^tag:[a-z0-9-]+$/i.test(cfg.botTag)) missing.push('botTag (must look like tag:<name>)');
    if (!Array.isArray(cfg.mergeApprovers)) missing.push('mergeApprovers (must be a list)');
    const u = cfg.usage || {};
    if (!USAGE_REF_RE.test(String(u.ref || ''))) missing.push('usage.ref');
    for (const k of ['primaryFile', 'reserveFile', 'spendFile']) {
      if (u[k] !== null && u[k] !== undefined && (!USAGE_FILE_RE.test(String(u[k])) || String(u[k]).includes('..'))) {
        missing.push(`usage.${k}`);
      }
    }
    try {
      normalizeProviders(cfg.providers);
    } catch (e) {
      missing.push(`providers (${e.message})`);
    }
    const isolation = cfg.isolation ?? 'account';
    if (!ISOLATION_MODES.includes(isolation)) missing.push('isolation (must be "account" or "sandbox")');
    if (isolation !== 'sandbox' && !(typeof cfg.workerUser === 'string' && WORKER_NAME_RE.test(cfg.workerUser))) {
      missing.push('workerUser (the account that runs T3 Code threads)');
    }
    const wg = cfg.workerGroup;
    if (wg !== null && wg !== undefined && !(typeof wg === 'string' && WORKER_NAME_RE.test(wg))) missing.push('workerGroup');
    const pins = cfg.originPins ?? {};
    if (!pins || typeof pins !== 'object' || Array.isArray(pins)) {
      missing.push('originPins (must map project names to origin URLs)');
    } else {
      for (const [name, url] of Object.entries(pins)) {
        let okName = typeof name === 'string' && name !== '' && !PLACEHOLDER_RE.test(name);
        if (okName && typeof checkProject === 'function') {
          try { checkProject(name); } catch { okName = false; }
        }
        if (!okName) missing.push('originPins (a forbidden or invalid project name)');
        else if (!isAllowedOriginPin(url)) missing.push(`originPins.${name} (not an allowed origin URL)`);
      }
    }
    if (u.originUrl !== null && u.originUrl !== undefined && !isAllowedOriginPin(u.originUrl)) missing.push('usage.originUrl');
  }
  if (component === 'relay') {
    if (!isSet(cfg.jobboard?.url)) missing.push('jobboard.url');
    else if (!isAllowedJobboardUrl(cfg.jobboard.url)) missing.push('jobboard.url (must be https://, or http:// to loopback or a tailnet name)');
  }
  if (!isSet(cfg.jobboard?.caller) || !/^[a-z][a-z0-9-]{0,30}$/.test(cfg.jobboard.caller)) missing.push('jobboard.caller');
  // The repo security alerts go to must be one the fences allow, or every alert would be refused at runtime.
  const alertRepo = cfg.jobboard?.alertRepo;
  if (alertRepo !== null && alertRepo !== undefined) {
    if (!isSet(alertRepo)) missing.push('jobboard.alertRepo');
    else if (typeof checkProject === 'function') {
      try {
        checkProject(alertRepo);
      } catch {
        missing.push('jobboard.alertRepo (a forbidden or invalid repository)');
      }
    }
  }
  if (missing.length) {
    const err = new Error(`config is missing, invalid or still has placeholders for: ${missing.join(', ')}`);
    err.exitCode = 78;
    throw err;
  }
  return true;
}
