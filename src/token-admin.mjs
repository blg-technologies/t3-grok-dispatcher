// Atomic token writer for the dispatcher's tokens.json (0440 root:<service-group> inside a 0710 directory),
// so the service account can read token hashes but never write them.
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  hashToken,
  loadTokens,
  MACHINE_RE,
  newToken,
  RESERVED,
  ROLES,
} from './shared.mjs';

export function lookupGroupGid(groupName) {
  if (!groupName) return null;
  try {
    const out = execFileSync('getent', ['group', groupName], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    const parts = out.split(':');
    const gid = Number(parts[2]);
    return Number.isInteger(gid) ? gid : null;
  } catch {
    try {
      const lines = fs.readFileSync('/etc/group', 'utf8').split('\n');
      for (const line of lines) {
        const parts = line.split(':');
        if (parts[0] === groupName) {
          const gid = Number(parts[2]);
          return Number.isInteger(gid) ? gid : null;
        }
      }
    } catch { /* non-Linux */ }
    return null;
  }
}

export function saveGrokTokens(file, data, { group = process.env.T3_DISPATCHER_GROUP || null } = {}) {
  const dir = path.dirname(file);
  const isRoot = typeof process.getuid === 'function' && process.getuid() === 0;
  let gid = null;
  if (isRoot) {
    if (group) {
      gid = lookupGroupGid(group);
      if (gid === null) throw new Error(`Unix group "${group}" not found`);
    } else {
      // No group given: keep the group the existing file already has (rotate, revoke), never fall back to root's.
      try { gid = fs.statSync(file).gid; } catch { gid = null; }
      if (gid === null || gid === 0) {
        throw new Error('set T3_DISPATCHER_GROUP to the service account group before writing a new tokens file as root');
      }
    }
  }

  fs.mkdirSync(dir, { recursive: true, mode: 0o710 });
  if (isRoot) {
    fs.chownSync(dir, 0, gid);
    fs.chmodSync(dir, 0o710);
  }

  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o440 });
  if (isRoot && gid !== null) {
    fs.chownSync(tmp, 0, gid);
  }
  // Explicit chmodSync overrides process umask before atomic renameSync so permissions never drop to 0600 or 0400.
  fs.chmodSync(tmp, 0o440);
  fs.renameSync(tmp, file);
}

export function assertCallerName(name) {
  if (!name || typeof name !== 'string' || !MACHINE_RE.test(name)) {
    throw new Error('caller name must match lowercase letters, digits, and hyphens starting with a letter');
  }
  if (RESERVED.includes(name)) {
    throw new Error(`"${name}" is reserved`);
  }
}

export function issueGrokToken({
  file = process.env.T3_DISPATCHER_TOKENS || '/etc/t3-grok-dispatcher/tokens.json',
  caller,
  role = 'worker',
  note = '',
  replace = false,
  group = process.env.T3_DISPATCHER_GROUP || null,
}) {
  assertCallerName(caller);
  if (!ROLES.includes(role)) throw new Error(`role must be one of: ${ROLES.join(', ')}`);
  const data = loadTokens(file);
  const prev = data.machines[caller];
  if (prev && !prev.revoked && !replace) {
    throw new Error(`${caller} already has an active token; use rotate or revoke`);
  }
  const token = newToken(caller);
  const entry = {
    hash: hashToken(token),
    role,
    created: new Date().toISOString(),
    note: note || prev?.note || '',
  };
  data.machines[caller] = entry;
  saveGrokTokens(file, data, { group });
  return { token, entry };
}

export function revokeGrokToken({
  file = process.env.T3_DISPATCHER_TOKENS || '/etc/t3-grok-dispatcher/tokens.json',
  caller,
  group = process.env.T3_DISPATCHER_GROUP || null,
}) {
  assertCallerName(caller);
  const data = loadTokens(file);
  const prev = data.machines[caller];
  if (!prev) {
    const err = new Error(`no token for ${caller}`);
    err.exitCode = 66;
    throw err;
  }
  // A missing role is shown and kept as "poster", the same reading verifyBearer gives it.
  data.machines[caller] = {
    role: ROLES.includes(prev.role) ? prev.role : 'poster',
    revoked: new Date().toISOString(),
    note: prev.note || '',
  };
  saveGrokTokens(file, data, { group });
  return data.machines[caller];
}

export function listGrokTokens(file = process.env.T3_DISPATCHER_TOKENS || '/etc/t3-grok-dispatcher/tokens.json') {
  const data = loadTokens(file);
  return Object.entries(data.machines)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([caller, entry]) => ({
      caller,
      role: ROLES.includes(entry.role) ? entry.role : 'poster',
      active: !entry.revoked,
      created: entry.created || null,
      revoked: entry.revoked || null,
      note: entry.note || '',
    }));
}
