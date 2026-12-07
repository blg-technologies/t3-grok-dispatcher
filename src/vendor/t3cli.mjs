// Helpers for driving the T3 Code CLI (`t3`) safely: a short environment allow list, thread-id validation, run
// status checks, provider placement checks, output parsing, error classification and redaction.
import { RUN, SECRET_PATTERNS } from './guard.mjs';

// The provider whose placement checkPlace() verifies for Gemini model slugs.
export const PROVIDER = 'antigravity';

// A thread id as T3 Code prints it (like "mcp:abc-123"). Anything else (a leading dash, a space, a path) is refused, so
// it can never be read as a flag or a path by the t3 CLI.
export const THREAD_ID_RE = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,200}$/;
export const validThreadId = (id) => typeof id === 'string' && THREAD_ID_RE.test(id) && !id.includes('..');

// From `t3 thread list --json` (an array, or {threads: [...]}) the newest thread with this exact title. Used when the
// start command printed nothing (a timeout, or the CLI lost its connection), so the thread is still found.
export function findThread(listJson, title) {
  let v = listJson;
  if (typeof v === 'string') { try { v = JSON.parse(v); } catch { return null; } }
  const list = Array.isArray(v) ? v : Array.isArray(v?.threads) ? v.threads : [];
  const hits = list.filter((t) => t && t.title === title && validThreadId(t.threadId ?? t.id));
  if (!hits.length) return null;
  const when = (t) => Date.parse(t.updatedAt || t.createdAt || '') || 0;
  hits.sort((a, b) => when(b) - when(a));
  return { threadId: hits[0].threadId ?? hits[0].id, status: typeof hits[0].status === 'string' ? hits[0].status : null };
}

// What `t3 thread show --json` said about the thread, checked: the provider and model must be the ones asked for.
export function checkPlace(showJson, slug) {
  let v = showJson;
  if (typeof v === 'string') { try { v = JSON.parse(v); } catch { return { ok: false, why: 'thread show printed no JSON' }; } }
  const t = v?.thread;
  if (!t || typeof t !== 'object') return { ok: false, why: 'thread show printed no thread' };
  const str = (x) => (typeof x === 'string' ? x : null);
  const place = { worktreePath: str(t.worktreePath), branch: str(t.branch), status: str(t.status),
    activeRunId: str(t.activeRunId) || (t.activeRunId ? String(t.activeRunId) : null),
    provider: str(t.providerInstanceId ?? t.provider), model: str(t.model) };
  if (place.provider !== PROVIDER) return { ok: false, why: `the thread ran on provider ${scrub(place.provider || 'unknown')}, not ${PROVIDER}`, place };
  if (place.model !== slug) return { ok: false, why: `the thread ran on model ${scrub(place.model || 'unknown')}, not ${slug}`, place };
  return { ok: true, place };
}

// Whether the thread may still change its worktree. Fails closed: only a status for a thread with no run going
// (completed, idle, failed, interrupted, cancelled, rolled_back) with no active run counts as ended. Anything else
// (preparing, queued, starting, running, waiting, null, a status a later T3 Code adds) may be running.
export const ENDED = /^(?:completed|idle|failed|interrupted|cancelled|rolled_back)$/i;
export const stillRunning = (status, activeRunId = null) => Boolean(activeRunId) || !ENDED.test(status || '');

// ---------- what the t3 CLI gets ----------

// Everything else is dropped: API keys, credential paths, tokens and their files, password-manager variables, SSH
// agent sockets. Enough for the CLI to find its home and the running T3 Code service, git and a locale.
const PASS = ['HOME', 'PATH', 'USER', 'LOGNAME', 'SHELL', 'LANG', 'LANGUAGE', 'TERM', 'TZ', 'TMPDIR',
  'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'XDG_STATE_HOME', 'XDG_RUNTIME_DIR',
  'DBUS_SESSION_BUS_ADDRESS', 'SYSTEMROOT', 'WINDIR', 'APPDATA', 'LOCALAPPDATA', 'USERPROFILE', 'COMSPEC', 'PATHEXT'];
const SECRET_NAME = /TOKEN|KEY|SECRET|PASS(WORD|WD)?$|PASSWORD|CREDENTIAL|AUTH|COOKIE|SESSION|OAUTH|^OP_|API/i;

export function t3Env(src = process.env) {
  const extra = (src.T3_DISPATCHER_T3_ENV || '').split(',').map((s) => s.trim()).filter(Boolean);
  const env = {};
  for (const [k, v] of Object.entries(src)) {
    if (v === undefined) continue;
    const known = PASS.includes(k) || k.startsWith('LC_');
    if (!known && !(extra.includes(k) && !SECRET_NAME.test(k))) continue;
    if (looksSensitive(v)) continue;
    env[k] = v;
  }
  env.GIT_TERMINAL_PROMPT = '0';
  env.NO_COLOR = '1';
  return env;
}

// ---------- redaction ----------

// A whole PEM or OpenSSH private key block, header to footer (or to the end of the text when the footer was cut off).
// It runs first: the guard's own pattern matches the header only, which is enough to refuse text but would leave the
// key's body behind when scrubbing.
const PEM_BLOCK = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g;
const SENSITIVE = [
  PEM_BLOCK,
  ...SECRET_PATTERNS.map(([re]) => new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`)),
  // Each starts at the start of a run of path characters (RUN), so a long line with no spaces is scanned once.
  new RegExp(`${RUN}[^\\s'"\`]*(?:oauth[_-]?creds|credentials?|application_default_credentials|tokens?)(?:\\.json|\\.db|\\.sqlite)\\b`, 'gi'),
  new RegExp(`${RUN}[^\\s'"\`]*\\.secrets[/\\\\][^\\s'"\`]*`, 'g'),
  new RegExp(`${RUN}[^\\s'"\`]*\\.gemini[/\\\\](?!GEMINI\\.md(?![\\w./\\\\-]))[^\\s'"\`]*`, 'g'),
  new RegExp(`${RUN}[^\\s'"\`]*\\.t3[/\\\\]userdata[/\\\\]?[^\\s'"\`]*`, 'g'),
  // An SQLite database's first bytes, as git log --text shows a binary file.
  /SQLite format 3\0/g,
];

export function looksSensitive(text) {
  const s = String(text);
  return SENSITIVE.some((re) => { re.lastIndex = 0; return re.test(s); });
}

export function scrub(text) {
  let s = String(text);
  for (const re of SENSITIVE) s = s.replace(re, '[redacted]');
  return s;
}

// ---------- what happened ----------

// The last JSON object the CLI printed (--json prints one; anything before it is ignored).
export function parseRun(stdout) {
  const s = String(stdout || '').trim();
  if (!s) return null;
  const tryParse = (t) => { try { const v = JSON.parse(t); return v && typeof v === 'object' && !Array.isArray(v) ? v : null; } catch { return null; } };
  const whole = tryParse(s);
  if (whole) return whole;
  const lines = s.split('\n');
  for (let i = lines.length - 1; i >= 0; i--) {
    if (!lines[i].trim().startsWith('{')) continue;
    const v = tryParse(lines.slice(i).join('\n'));
    if (v) return v;
  }
  return null;
}

// A bare 401 or 429 is not enough: a stack trace line like "(index.js:429:12)" holds one. It must come as an HTTP
// status ("HTTP 429", "status: 401", "code 429", "error 401", "429 Too Many Requests", "401 Unauthorized").
const HTTP = (n, word) => `(?:\\b(?:HTTP(?:\\/[\\d.]+)?|status(?:[ _]?code)?|code|error)\\s*[:=]?\\s*${n}\\b(?!:\\d)|\\b${n}\\s+${word})`;
const QUOTA = new RegExp(`quota|rate.?limit|resource.?exhausted|usage limit|spend(?:ing)? (?:limit|cap)|(?:quota|usage|request|rate|spend(?:ing)?) limit (?:reached|exceeded)|out of credits|${HTTP(429, 'Too Many Requests')}`, 'i');
const SIGNED_OUT = new RegExp(`not (?:signed|logged) in|sign(?:ed)?[ -]?out|sign in (?:again|to)|log ?in (?:again|required)|login required|unauthenticated|${HTTP(401, 'Unauthorized')}|(?:session|credentials?) (?:has |have )?expired|reauthenticate`, 'i');
const NO_PROJECT = /ThreadProjectNotFound|project[^\n]{0,40}not found|no project|not (?:in|inside) a project/i;
const NO_SERVICE = /ECONNREFUSED|not running|could not (?:reach|connect)|no (?:running )?server|service is not installed/i;
const RESET = /(?:resets?|reset time|try again|available again|retry)\s*(?:at|in|after|on|:)\s*([^\n;,)]{1,60}?)(?:\.\s|\.$|$|\n|;|,|\))/im;

// kind: ok, missing, timeout, quota, signed-out, no-project, no-service, waiting or error. The thread's own words are
// searched only when its run did not complete, so a review that talks about quotas is never taken for a quota error.
export function classify({ code, timedOut, error, errorCode, stdout = '', stderr = '' }) {
  if (errorCode === 'ENOENT' || errorCode === 'EACCES') return { kind: 'missing', reason: 'the T3 Code CLI (t3) was not found or cannot run on this machine' };
  if (error && code === 127) return { kind: 'missing', reason: 'the T3 Code CLI (t3) could not be started' };
  const run = parseRun(stdout);
  if (timedOut) return { kind: 'timeout', reason: 'it was still running at the time cap and was stopped', run };
  if (run && run.status === 'completed' && code === 0) return { kind: 'ok', run };
  // Exit 2 is the CLI's "the run waits for an answer"; that wins over whatever its stderr says.
  if (code === 2 || run?.status === 'waiting') return { kind: 'waiting', reason: 'the thread stopped to ask a question', run };
  const said = [run?.error || '', stderr, run ? '' : String(stdout).slice(-4000)].join('\n');
  const reset = RESET.exec(said)?.[1]?.trim();
  // Scrubbed whole, then cut: a cut first could split a token (or a key block) so its rest no longer looks like one.
  const firstLine = (s, n) => scrub(String(s)).trim().split('\n')[0].slice(0, n);
  const why = run?.error ? ` (${firstLine(run.error, 200)})` : '';
  if (QUOTA.test(said)) return { kind: 'quota', reason: `the provider reports its quota is used up${why}`, reset: reset ? scrub(reset) : null, run };
  if (SIGNED_OUT.test(said)) return { kind: 'signed-out', reason: `the provider is not signed in in T3 Code on this machine${why}`, run };
  // No thread was started (an error object without a thread id counts as none).
  const noThread = !run?.threadId;
  if (noThread && NO_PROJECT.test(said)) return { kind: 'no-project', reason: 'T3 Code has no project for this repo', run };
  if (noThread && NO_SERVICE.test(said)) return { kind: 'no-service', reason: 'the T3 Code service did not answer', run };
  if (run) return { kind: 'error', reason: `the thread's run ended ${scrub(run.status || 'without a status')}${run.error ? `: ${firstLine(run.error, 300)}` : ''}`, run };
  return { kind: 'error', reason: `the t3 CLI exited ${code} without a run result${stderr.trim() ? `: ${firstLine(stderr, 300)}` : ''}`, run };
}
