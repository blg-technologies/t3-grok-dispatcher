// Refuses text that looks like it carries a secret or names an entry on the operator's denylist. This is a
// tripwire, not a scanner: it catches the obvious mistakes.
import fs from 'node:fs';

// Token shapes and credential paths. One list: the guard refuses text that matches, and src/vendor/t3cli.mjs scrubs
// the same shapes (plus a few looser file-name shapes of its own) out of what a T3 Code thread or the t3 CLI says.
// Paths: only the sign-in parts of ~/.t3 (userdata, auth) count; ~/.t3/worktrees is where T3 Code keeps work.
const P = `[^\\s'"\`]`; // a character of a path
// The start of a path-like run: the text's start or right after a space or a quote. Every pattern that scans a run
// of path characters starts it here, so a long line with no spaces (base64, a sourcemap) is scanned once, not once
// per character.
export const RUN = `(?<![^\\s'"\`])`;
// Where a dot folder counts as one: at the start of the text, right after a space, a quote, = or :, or a bracket (a
// relative path), or after any path ending in a slash. Not inside a word: "my.secrets/" is not a dot folder.
const B = `(?:(?<![^\\s'"\`=:(\\[])|${RUN}${P}*[/\\\\])`;
// A value given to a password, secret, key or token name. Caught: a quoted value of 8 or more characters, with the
// name quoted or not ({"client_secret": "..."}, password = '...'); an env-style NAME=value with no spaces; and an
// unquoted value after ": " or " = " that mixes letters and digits (api_key: 8f3k...) or is one run of 16 or more
// token characters with no dot. Not caught: ordinary prose and code, where the value is a plain word
// ("token: validation"), a call or a member (readToken(), z.string(), resp.next_page_token), a path, or a
// placeholder ($VAR, <token>, [NAME], **...**, {{...}}).
const V = `[^\\s'"\`();,<>]`; // a character of an unquoted value
const NOT_PLACEHOLDER = `(?![$<{[*%/~.])`;
const END = `(?![^\\s'"\`);,<>])`; // the whole run, and not a call
const KEY_VALUE = new RegExp(
  `(?<![A-Za-z0-9])(?:password|passwd|pwd|secret|(?:api|private|secret)[_-]?key|token)` +
  `(?:['"]?\\s*[:=]\\s*['"]${NOT_PLACEHOLDER}[^\\s'"]{8,}` + // quoted value, JSON or code
  `|=${NOT_PLACEHOLDER}${V}{8,}${END}` + // NAME=value
  `|(?:\\s*:\\s*|\\s+=\\s*|=\\s+)${NOT_PLACEHOLDER}(?:(?=${V}*\\d)(?=${V}*[A-Za-z])${V}{8,}|[\\w+/=-]{16,})${END})`, 'i');
export const SECRET_PATTERNS = [
  [/sk-ant-[A-Za-z0-9_-]{10,}/, 'an Anthropic API key'],
  [/\bsk-[A-Za-z0-9_-]{20,}/, 'an API key'],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}/, 'a GitHub token'],
  [/github_pat_[A-Za-z0-9_]{20,}/, 'a GitHub token'],
  [/\bjb_[a-z0-9-]+_[A-Za-z0-9_-]{20,}/, 'a job board token'],
  [/\btgd_[a-z0-9-]+_[A-Za-z0-9_-]{20,}/, 'a dispatcher token'],
  [/\bAKIA[0-9A-Z]{16}\b/, 'an AWS key'],
  [/\bxox[abpr]-[A-Za-z0-9-]{10,}/, 'a Slack token'],
  [/\bops_[A-Za-z0-9_-]{20,}/, 'a 1Password token'],
  [/AIza[\w-]{30,}/, 'a Google API key'],
  // Dotted too: ya29.c.b0... and ya29.a0...<dot>... are one token.
  [/ya29\.[\w.-]{10,}/, 'a Google OAuth token'],
  [/\b1\/\/[\w-]{20,}/, 'a Google OAuth refresh token'],
  [/\bGOCSPX-[\w-]{10,}/, 'a Google OAuth client secret'],
  [/\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}/, 'a JWT'],
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/, 'a private key'],
  // The name is not after a letter or digit, but may be after "_": access_token, client_secret, X_CSRF_TOKEN. The
  // lookbehind matches no character, so scrubbing keeps the one before the name.
  [KEY_VALUE, 'a password or key value'],
  [/postgres(ql)?:\/\/[^\s:@/]+:[^\s@/]+@/i, 'a database URL with a password'],
  // With or without a leading folder: ~/.secrets/x, an absolute path ending in /.secrets/x and a relative .secrets/x
  // all count, and so does the folder itself. ~/.gemini/GEMINI.md is Gemini's rules file, not a sign-in; a path that
  // goes on past it (GEMINI.md/../x, GEMINI.md.bak) is not that file.
  [new RegExp(`${B}\\.secrets[/\\\\]${P}*`), 'a path into a secrets folder'],
  [new RegExp(`${B}\\.gemini[/\\\\](?!GEMINI\\.md(?![\\w./\\\\-]))${P}*`), 'a path into the Gemini sign-in folder'],
  [new RegExp(`${B}\\.t3[/\\\\](?:userdata|auth)\\b${P}*`), 'a path into T3 Code\'s sign-in data'],
  // Antigravity's folders, and ~/.t3 outside its worktrees: docs/t3/auth-notes.md and .t3/worktrees/.../tokens.mjs pass.
  [new RegExp(`${RUN}(?:${P}*[/\\\\])?(?:\\.?antigravity|\\.t3(?![/\\\\]worktrees[/\\\\]))[/\\\\]${P}*(?:auth|token|cred|oauth|session|secret)${P}*`, 'i'), 'a sign-in file path'],
  [new RegExp(`${RUN}${P}*(?:oauth[_-]?creds|application_default_credentials)\\.json\\b`, 'i'), 'a credential file name'],
];

export function loadDenylist(file) {
  try {
    return fs.readFileSync(file, 'utf8')
      .split(/\r?\n/).map((s) => s.trim()).filter((s) => s && !s.startsWith('#'));
  } catch (e) {
    if (e.code === 'ENOENT') return [];
    throw e;
  }
}

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// Returns null when the text is fine, else a short reason that never repeats the offending text. Tests the text as
// given; src/shared.mjs wraps it with a folded (NFKC, invisible characters removed) second probe.
export function checkText(text, denylist = []) {
  if (!text) return null;
  for (const [re, what] of SECRET_PATTERNS) if (re.test(text)) return `it looks like it contains ${what}`;
  for (const name of denylist) {
    if (new RegExp(`(^|[^A-Za-z0-9])${escapeRe(name)}($|[^A-Za-z0-9])`, 'i').test(text)) {
      return 'it names an entry on the denylist';
    }
  }
  return null;
}
