#!/usr/bin/env node
// Per-caller Bearer token manager for the dispatcher's tokens.json (0440 root:<service-group>).
// Set T3_DISPATCHER_GROUP to the service account's group when running as root.
//   sudo node dispatcher-token.mjs add <caller> [--role worker|poster] [--note "..."] [--tokens-file <path>]
//   sudo node dispatcher-token.mjs rotate <caller> [--role worker|poster] [--note "..."] [--tokens-file <path>]
//   sudo node dispatcher-token.mjs revoke <caller> [--tokens-file <path>]
//   sudo node dispatcher-token.mjs list [--tokens-file <path>]
// Never prints a token to a non-TTY stdout (exit 65).
import { parseArgs } from 'node:util';
import {
  issueGrokToken,
  listGrokTokens,
  revokeGrokToken,
} from '../src/token-admin.mjs';

const die = (msg, code = 64) => {
  console.error(msg);
  process.exit(code);
};

// Strict parsing: an unknown flag, or a flag without a value, stops the command instead of falling back to a default
// (a mistyped --role must never mint a worker token).
let parsed;
try {
  parsed = parseArgs({
    args: process.argv.slice(2),
    allowPositionals: true,
    strict: true,
    options: {
      role: { type: 'string' },
      note: { type: 'string' },
      'tokens-file': { type: 'string' },
    },
  });
} catch (e) {
  die(`dispatcher-token: ${e.message}`);
}
const args = parsed.positionals;
const cmd = args[0];
// Exactly the positionals each command takes: a stray word (say "role poster" without the dashes) is refused, never
// ignored, so it cannot leave --role at its default.
const POSITIONALS = { add: 2, rotate: 2, revoke: 2, list: 1 };
if (POSITIONALS[cmd] !== undefined && args.length !== POSITIONALS[cmd]) {
  die(`dispatcher-token: ${cmd} takes ${POSITIONALS[cmd] === 2 ? 'exactly one caller name' : 'no arguments'}; unexpected "${args.slice(POSITIONALS[cmd]).join(' ')}"`);
}
const opt = (name, fallback = undefined) => {
  const v = parsed.values[name.replace(/^--/, '')];
  return v === undefined ? fallback : v;
};

const tokensFile = opt('--tokens-file', process.env.T3_DISPATCHER_TOKENS || '/etc/t3-grok-dispatcher/tokens.json');

try {
  switch (cmd) {
    case 'add':
    case 'rotate': {
      const caller = args[1];
      if (!caller || caller.startsWith('--')) die(`usage: dispatcher-token.mjs ${cmd} <caller> [--role worker|poster] [--note "..."]`);
      if (!process.stdout.isTTY) {
        die('refusing to print a token to a pipe or file: run dispatcher-token.mjs in an interactive terminal', 65);
      }
      const { token, entry } = issueGrokToken({
        file: tokensFile,
        caller,
        role: opt('--role', 'worker'),
        note: opt('--note', ''),
        replace: cmd === 'rotate',
      });
      console.error(`${cmd === 'add' ? 'added' : 'rotated'} ${caller} (role ${entry.role}, mode 0440) in ${tokensFile}`);
      console.log(`\nToken for ${caller} (shown once; never stored in plaintext):\n\n  ${token}\n`);
      console.log('Paste into Grok Bot Custom Connector Authorization: Bearer <token>, then clear this terminal.\n');
      break;
    }
    case 'revoke': {
      const caller = args[1];
      if (!caller || caller.startsWith('--')) die('usage: dispatcher-token.mjs revoke <caller>');
      revokeGrokToken({ file: tokensFile, caller });
      console.error(`revoked ${caller} in ${tokensFile} (effective on the next request; mode 0440 preserved)`);
      break;
    }
    case 'list': {
      const rows = listGrokTokens(tokensFile);
      if (!rows.length) {
        console.log(`no callers in ${tokensFile}`);
        break;
      }
      for (const r of rows) {
        const state = r.active ? `active since ${r.created}` : `revoked ${r.revoked}`;
        console.log(`${r.caller.padEnd(14)} ${r.role.padEnd(7)} ${state}${r.note ? `  (${r.note})` : ''}`);
      }
      break;
    }
    default:
      die('usage: dispatcher-token.mjs add|rotate|revoke <caller> | list [--tokens-file <path>]');
  }
} catch (e) {
  die(e.message || String(e), e.exitCode || 64);
}
