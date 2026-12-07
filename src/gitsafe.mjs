// Every git command this service runs goes through here. A thread can write the shared repo config (and anything it
// includes), so before and after each git command the config git would read for that checkout is searched for any
// hook.* key; any hit refuses the call (GIT_HOOK_CONFIGURED). The per-event switches in GIT_SAFE_ARGS
// (hook.EVENT.enabled=false, hook.EVENT.parallel=false) cover the window between the two checks, except a repo
// hook.EVENT.command, which git 2.56 lets turn the event switch off; the check after the command catches that one
// and fails the call. Child processes get no GIT_* variables from outside (GIT_CONFIG_COUNT/KEY/VALUE,
// GIT_CONFIG_PARAMETERS and the like could inject config) beyond the pinned worktree ones passed in.
import { execFile, execFileSync } from 'node:child_process';
import { FenceError } from './fences.mjs';
import { GIT_SAFE_ARGS, GIT_SAFE_BASE_ARGS, t3Env } from './shared.mjs';

const KEEP_GIT_VARS = new Set(['GIT_TERMINAL_PROMPT']);

// t3Env's allow list, minus every GIT_* variable except GIT_TERMINAL_PROMPT, plus the pinned extras.
export function gitChildEnv(envSrc = process.env, extra = {}) {
  const env = t3Env(envSrc);
  for (const k of Object.keys(env)) {
    if (/^GIT_/i.test(k) && !KEEP_GIT_VARS.has(k)) delete env[k];
  }
  return { ...env, ...extra };
}

// Lists every hook.* key in the config git reads for this checkout (system, global, repo, worktree, includes).
// Run without the hook switches, which would themselves be listed. Reading config runs nothing.
const HOOK_KEYS_ARGS = ['config', '--includes', '--name-only', '--get-regexp', '^hook\\.'];

// Keys that make git run a program or reach another host, which a thread could add to the repo's own config
// (local or worktree scope) and which the -c switches do not override: filter drivers (git status runs clean
// filters), diff and merge drivers, credential helpers, askpass, URL rewrites, proxies, protocol allow-lists, the
// alternate-refs command (run by fetch through the shell), and submodule settings (a recursive fetch or status would
// run git in a submodule whose own config is never checked here). A checkout with submodules configured is refused.
// Found in local or worktree scope, they refuse the call (GIT_CONFIG_UNSAFE). System and global config are the
// operator's own.
const REPO_DANGER_ARGS = ['config', '--includes', '--show-scope', '--name-only', '--get-regexp',
  '^(filter\\..*\\.(clean|smudge|process|required)|diff\\..*\\.(textconv|command)|merge\\..*\\.driver|credential(\\..*)?\\.[a-z]+|core\\.askpass|url\\..*\\.(insteadof|pushinsteadof)|https?(\\..*)?\\.proxy|remote\\..*\\.(proxy|vcs)|protocol(\\..*)?\\.allow|core\\.alternaterefs(command|prefixes)|fetch\\.recursesubmodules|submodule\\..*)$'];

function dangerHits(stdout) {
  return String(stdout || '').split('\n')
    .map((line) => line.split('\t'))
    .filter(([scope, key]) => key && (scope === 'local' || scope === 'worktree'));
}

function unsafeError(when) {
  return new FenceError('GIT_CONFIG_UNSAFE', `a checkout's own git config defines a filter, driver, credential helper, proxy or URL rewrite (found ${when} a git command); refusing`);
}

// Origin pinning. A checkout whose expected origin URL was pinned in config (originPins, usage.originUrl) refuses any
// other URL from its first fetch or ls-remote. Without a configured pin, the URL a checkout had the first time this
// process fetched from it is pinned (a fallback: it trusts whatever origin was there at that first fetch, and it starts
// over when the process restarts). Either way a thread that repoints origin (to reach another host, or a transport
// helper "x::...") makes the fetch or ls-remote fail (GIT_REMOTE_CHANGED).
const pinnedOrigins = new Map();

function remoteError(why) {
  return new FenceError('GIT_REMOTE_CHANGED', `origin remote ${why}; refusing`);
}

function hookError(when) {
  return new FenceError('GIT_HOOK_CONFIGURED', `a checkout's git config defines hook settings (found ${when} a git command); refusing`);
}

function readError() {
  return new FenceError('GIT_CONFIG_UNREADABLE', 'git config could not be read in a checkout');
}

// run(argv) -> Promise<{ stdout, stderr }> rejecting with { code: <exit code> } on failure.
// expectedOrigin: the origin URL configured for this checkout, or null to fall back to first-use pinning.
export async function runGitChecked(run, dir, args, { expectedOrigin = null } = {}) {
  const check = async (when) => {
    let res;
    try {
      res = await run([...GIT_SAFE_BASE_ARGS, '-C', dir, ...HOOK_KEYS_ARGS]);
    } catch (e) {
      if (e?.code !== 1) throw readError(); // 1: no hook.* key
      res = null;
    }
    if (String(res?.stdout || '').trim()) throw hookError(when);
    let danger;
    try {
      danger = await run([...GIT_SAFE_BASE_ARGS, '-C', dir, ...REPO_DANGER_ARGS]);
    } catch (e) {
      if (e?.code === 1) return; // no such key
      throw readError();
    }
    if (dangerHits(danger?.stdout).length) throw unsafeError(when);
  };
  await check('before');
  if (args[0] === 'fetch' || args[0] === 'ls-remote') {
    // Every value, not just the last: git config --get prints the last url line, but fetch and ls-remote use the
    // first, so a second url line could hide the one git really talks to. Values are taken as git stores them: an
    // empty or blank line counts as a URL (git would try it as a path), and any whitespace refuses.
    let urls = [];
    try {
      const raw = String((await run([...GIT_SAFE_BASE_ARGS, '-C', dir, 'config', '--includes', '--get-all', 'remote.origin.url']))?.stdout || '')
        .replace(/\n$/, '');
      urls = raw === '' ? [] : raw.split('\n');
    } catch {
      throw remoteError('is not configured');
    }
    if (urls.length !== 1) throw remoteError(urls.length ? 'has more than one URL' : 'is not configured');
    const url = urls[0];
    if (!url || /[\s\x00-\x1f\x7f]/.test(url)) throw remoteError('holds whitespace or control characters');
    if (!url || url.startsWith('-') || /^[A-Za-z][A-Za-z0-9+.-]*::/.test(url)) throw remoteError('uses an unsupported transport');
    if (expectedOrigin !== null && expectedOrigin !== undefined) {
      if (url !== expectedOrigin) throw remoteError('does not match the origin pinned in config');
    } else {
      const pinned = pinnedOrigins.get(dir);
      if (pinned === undefined) pinnedOrigins.set(dir, url);
      else if (pinned !== url) throw remoteError('changed since it was first used');
    }
  }
  // A fetch never recurses into submodules: a submodule's own config is not checked here, and a repo
  // submodule.<name>.fetchRecurseSubmodules beats the -c switch, so the switch goes on the command line too.
  const runArgs = args[0] === 'fetch' && !args.includes('--no-recurse-submodules')
    ? ['fetch', '--no-recurse-submodules', ...args.slice(1)]
    : args;
  let out;
  let runErr = null;
  try {
    out = await run([...GIT_SAFE_ARGS, '-C', dir, ...runArgs]);
  } catch (e) {
    runErr = e;
  }
  await check('after'); // a hook key that appeared meanwhile fails the call, whatever git returned
  if (runErr) throw runErr;
  return out;
}

export function runGitCheckedSync(dir, args, { env = gitChildEnv(), timeout = 5000 } = {}) {
  const run = (argv) => execFileSync('git', argv, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout, env });
  const check = (when) => {
    let stdout;
    try {
      stdout = run([...GIT_SAFE_BASE_ARGS, '-C', dir, ...HOOK_KEYS_ARGS]);
    } catch (e) {
      if (e?.status !== 1) throw readError();
      stdout = '';
    }
    if (String(stdout || '').trim()) throw hookError(when);
    let danger;
    try {
      danger = run([...GIT_SAFE_BASE_ARGS, '-C', dir, ...REPO_DANGER_ARGS]);
    } catch (e) {
      if (e?.status === 1) return;
      throw readError();
    }
    if (dangerHits(danger).length) throw unsafeError(when);
  };
  check('before');
  let out;
  let runErr = null;
  try {
    out = run([...GIT_SAFE_ARGS, '-C', dir, ...args]);
  } catch (e) {
    runErr = e;
  }
  check('after');
  if (runErr) throw runErr;
  return out;
}

// A promise-returning runner over child_process.execFile with this module's environment rules.
export function execGitFile({ envSrc = process.env, extraEnv = {}, timeout = 30_000 } = {}) {
  const env = gitChildEnv(envSrc, extraEnv);
  return (argv) => new Promise((resolve, reject) => {
    execFile('git', argv, { env, timeout, maxBuffer: 8 * 1024 * 1024, shell: false }, (error, stdout, stderr) => {
      if (error) {
        error.stdout = stdout;
        error.stderr = stderr;
        reject(error);
        return;
      }
      resolve({ stdout, stderr });
    });
  });
}
