// Shared helpers: bearer tokens, the secret/denylist guard (with Unicode folding), T3 CLI helpers, the git argument
// lockdown, and a small job board MCP client.
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

export {
  verifyBearer,
  hashToken,
  newToken,
  loadTokens,
  MACHINE_RE,
  ROLES,
  RESERVED,
} from './vendor/tokens.mjs';

import { checkText as jbCheckText } from './vendor/guard.mjs';
import {
  looksSensitive as jbLooksSensitive,
  scrub as jbScrub,
} from './vendor/t3cli.mjs';

export { loadDenylist, SECRET_PATTERNS } from './vendor/guard.mjs';

// The vendored guard tests raw text only. Every guard here also tests a folded copy (NFKC, zero-width format
// characters removed), so fullwidth letters or a U+200B inside a token or a denylisted name cannot slip past it.
// Removed before checking: format characters (\p{Cf}) and every other default-ignorable code point (variation
// selectors, U+034F, Hangul fillers and the like), which render as nothing but split a token or a name.
const INVISIBLE_RE = /[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;

export function foldGuardText(text) {
  return String(text).normalize('NFKC').replace(INVISIBLE_RE, '');
}

export function guardProbes(text) {
  const raw = String(text);
  const folded = foldGuardText(raw);
  return folded === raw ? [raw] : [raw, folded];
}

export function checkText(text, denylist = []) {
  if (!text) return null;
  const names = [...new Set((denylist || []).flatMap((n) => [String(n), foldGuardText(n)]))].filter(Boolean);
  for (const probe of guardProbes(text)) {
    const hit = jbCheckText(probe, names);
    if (hit) return hit;
  }
  return null;
}

export function looksSensitive(text) {
  return guardProbes(text).some((probe) => jbLooksSensitive(probe));
}

// Zero-width format characters are removed first, so one inside a token cannot split it past the patterns. A token
// written with fullwidth letters is not rewritten here; checkText (which folds NFKC) withholds it at the relay.
export function scrub(text) {
  return jbScrub(String(text).replace(INVISIBLE_RE, ''));
}

// Prepended to every git command run in a worktree or the usage checkout: a worktree a thread controls must not run
// code in this service through fsmonitor or hooks, or reach out through the ext transport.
// The ssh and proxy commands are pinned too, so a repo config cannot swap in its own for ls-remote and fetch.
// --no-replace-objects: a thread can write refs/replace/* in the shared repo to make one commit read as another
// (hiding post-review changes or fenced paths from rev-parse, diff and merge-base); git here ignores them.
//
// Hooks: core.hooksPath=/dev/null only covers hook files. Since git 2.54, hooks can also be defined in config
// (hook.NAME.command + hook.NAME.event), which a thread can write into the shared repo config, and git runs them
// whatever core.hooksPath says. hook.EVENT.enabled=false turns off every hook for that event, by any name, and the
// command line wins over repo config; older git ignores the key. The list is every hook event git 2.56 documents
// (githooks(5)). The server also refuses to run git in a checkout whose config defines any hook command
// (GIT_HOOK_CONFIGURED), which covers events a later git might add.
export const GIT_HOOK_EVENTS = Object.freeze([
  'applypatch-msg', 'commit-msg', 'fsmonitor-watchman', 'p4-changelist', 'p4-post-changelist',
  'p4-prepare-changelist', 'p4-pre-submit', 'post-applypatch', 'post-checkout', 'post-commit', 'post-index-change',
  'post-merge', 'post-receive', 'post-rewrite', 'post-update', 'pre-applypatch', 'pre-auto-gc', 'pre-commit',
  'pre-merge-commit', 'prepare-commit-msg', 'pre-push', 'pre-rebase', 'pre-receive', 'proc-receive',
  'push-to-checkout', 'reference-transaction', 'sendemail-validate', 'update',
]);

// Everything but the hook switches; used on its own for the hook-key check in src/gitsafe.mjs (which would otherwise
// list its own switches).
export const GIT_SAFE_BASE_ARGS = Object.freeze([
  '--no-replace-objects',
  '-c', 'core.fsmonitor=false',
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'protocol.ext.allow=never',
  '-c', 'core.sshCommand=ssh',
  '-c', 'core.gitProxy=',
  '-c', 'fetch.recurseSubmodules=false',
  '-c', 'submodule.recurse=false',
]);

// hook.EVENT.parallel=false too: a repo hook.EVENT.parallel=true makes git 2.56 treat EVENT as a hook name and drop the
// event switch. (A repo hook.EVENT.command does the same and cannot be overridden here; gitsafe.mjs refuses it.)
export const GIT_SAFE_ARGS = Object.freeze([
  ...GIT_SAFE_BASE_ARGS,
  ...GIT_HOOK_EVENTS.flatMap((event) => ['-c', `hook.${event}.enabled=false`, '-c', `hook.${event}.parallel=false`]),
]);

// remote.origin.uploadpack cannot be overridden with -c (git keeps the first value), so every ls-remote and fetch
// also passes the upload-pack program on its own command line.
export const GIT_UPLOAD_PACK_ARG = '--upload-pack=git-upload-pack';

export {
  t3Env,
  validThreadId,
  THREAD_ID_RE,
  ENDED,
  stillRunning,
  checkPlace,
  parseRun,
  findThread,
  classify,
} from './vendor/t3cli.mjs';

// A bare repository name (no owner, no path, no "..").
export const REPO_RE = /^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

// Default job board model names accepted for tracking jobs and claims (override in config.json).
export const MODELS = ['opus', 'sonnet', 'fable', 'gemini-neon', 'gemini-carbon', 'gemini-hydrogen'];

export class ToolError extends Error {}

// Its POST and DELETE requests refuse redirects, so a
// redirect cannot carry the Bearer token to another URL. (The SDK's GET event stream does not pass requestInit's
// redirect setting on; it can follow a same-origin redirect, which keeps the token on the same host.)
export async function connectJobboard({ url, token, name = 't3-grok-relay' }) {
  if (!token || typeof token !== 'string' || !token.trim()) {
    throw new Error('missing jobboard token');
  }
  const transport = new StreamableHTTPClientTransport(new URL(url), {
    requestInit: { headers: { Authorization: `Bearer ${token.trim()}` }, redirect: 'error' },
  });
  const client = new Client({ name, version: '0.1.0' });
  await client.connect(transport);
  const call = async (tool, args = {}) => {
    const res = await client.callTool({ name: tool, arguments: args });
    const out = (res.content || []).map((c) => c.text || '').join('\n');
    if (res.isError) throw new ToolError(out);
    try { return JSON.parse(out); } catch { return out; }
  };
  return { client, call, close: () => client.close() };
}

