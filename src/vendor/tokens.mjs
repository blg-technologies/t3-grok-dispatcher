// Per-caller Bearer tokens. The server keeps only a SHA-256 hash of each token, keyed by caller name, so a leaked
// tokens file cannot be replayed, and each caller can be revoked on its own.
//
// tokens.json:
// {
//   "machines": { "<caller>": { "hash": "<sha256 hex>", "role": "worker", "created": "<ISO time>", "note": "" } }
// }
import crypto from 'node:crypto';
import fs from 'node:fs';

export const MACHINE_RE = /^[a-z][a-z0-9-]{0,30}$/;
export const ROLES = ['worker', 'poster'];
export const RESERVED = ['anyone', 'all', 'none', 'inbox'];
export const TOKEN_PREFIX = 'tgd_';

export const hashToken = (token) => crypto.createHash('sha256').update(token, 'utf8').digest('hex');

export function newToken(caller) {
  return `${TOKEN_PREFIX}${caller}_${crypto.randomBytes(32).toString('base64url')}`;
}

export function loadTokens(file) {
  let raw;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return { machines: {} };
    throw e;
  }
  const data = JSON.parse(raw);
  if (!data || typeof data !== 'object' || typeof data.machines !== 'object') throw new Error('bad tokens file');
  return data;
}

// Returns { machine, role } for a valid bearer token, or null. Read fresh on every request, so adding or revoking a
// caller takes effect at once, without a restart.
export function verifyBearer(header, file) {
  if (typeof header !== 'string') return null;
  const m = /^Bearer\s+(\S+)\s*$/i.exec(header);
  if (!m) return null;
  const given = Buffer.from(hashToken(m[1]), 'hex');
  const data = loadTokens(file);
  let found = null;
  for (const [machine, entry] of Object.entries(data.machines)) {
    if (!entry || typeof entry.hash !== 'string' || entry.hash.length !== 64) continue;
    const want = Buffer.from(entry.hash, 'hex');
    // Compare every entry in constant time; do not stop early.
    if (want.length === given.length && crypto.timingSafeEqual(want, given) && !entry.revoked) {
      const role = ROLES.includes(entry.role) ? entry.role : 'poster';
      found = { machine, role };
    }
  }
  return found;
}
