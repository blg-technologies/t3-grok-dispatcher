// Startup check that worker threads cannot reach what the dispatcher trusts: the relay socket (anything that can
// write to it can post job results), the state directory (ledger, counters, audit log), the tokens file, the config
// file, and the programs it runs (t3Bin, ghReadBin, ghPrBin, tailscaleBin: a binary the worker could replace would
// run as the dispatcher).
//
// With "isolation": "account" (the default) the dispatcher refuses to start (exit 78) unless, for the configured
// worker user (and optional worker group):
//   - the worker is neither root nor the dispatcher's own uid;
//   - no checked path, no symlink on the way to it, and no directory above any of them is owned by the worker (an
//     owner can chmod, rename or repoint);
//   - the worker cannot write any directory above a checked path or a symlink on the way (a sticky directory it does
//     not own is allowed), nor create a checked path that does not exist yet;
//   - the worker can neither read nor write the socket, the tokens file or the audit log, cannot write the config
//     file or any of the programs, and has no access at all (read, write or search) to the state and prompts
//     directories;
//   - no POSIX ACL entry grants the worker more (read with getfacl), and no default ACL on those directories gives
//     new files to the worker (named entries, the owning group entry and the other entry all count); a path whose ACL
//     cannot be read (no getfacl, or getfacl fails) is refused if `ls` shows it has one.
// Symlinks are followed one hop at a time, so every link and every directory a path passes through is checked, not
// only the final realpath. The worker counts both with and without workerGroup (an extra group threads may or may
// not run with), so a mode that only the "other" class opens is caught either way. The worker's uid, primary group
// and supplementary groups come from `id`; the worker group's gid from `getent group`.
//
// With "isolation": "sandbox" the check is off: the operator states that T3 Code runs every thread in a sandbox
// that cannot see these paths. A warning is logged at every start.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export const ISOLATION_MODES = Object.freeze(['account', 'sandbox']);
export const WORKER_NAME_RE = /^(?:[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?|[0-9]{1,10})$/;

const R = 4;
const W = 2;
const X = 1;
const S_ISVTX = 0o1000;
const MAX_HOPS = 40;

export class IsolationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'IsolationError';
    this.code = 'WORKER_ISOLATION';
    this.exitCode = 78;
  }
}

const bits = (n) => `${n & R ? 'r' : '-'}${n & W ? 'w' : '-'}${n & X ? 'x' : '-'}`;

// Default lookups on the real system. Tests replace every one of them.
export const systemDeps = Object.freeze({
  lstat: (p) => fs.lstatSync(p),
  readlink: (p) => fs.readlinkSync(p),
  getuid: () => process.getuid(),
  // { uid, gids: number[] } for a user name or numeric uid, or throws.
  lookupUser: (name) => {
    const run = (flag) => execFileSync('id', [flag, '--', name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 5000 }).trim();
    const uid = Number(run('-u'));
    const gids = [run('-g'), ...run('-G').split(/\s+/)].filter(Boolean).map(Number);
    return { uid, gids };
  },
  // gid for a group name or numeric gid, or throws.
  lookupGroup: (name) => {
    const line = execFileSync('getent', ['group', '--', name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 5000 }).trim().split('\n')[0];
    return Number(line.split(':')[2]);
  },
  // true when `ls -ld` marks the path as carrying a POSIX ACL ("+" after the mode bits); throws when it cannot tell.
  hasAcl: (p) => {
    const line = execFileSync('ls', ['-ld', '--', p], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 5000, env: { ...process.env, LC_ALL: 'C' } });
    const mode = line.split(/\s+/)[0] || '';
    if (!/^[-dlcbps][-rwxsStT]{9}/.test(mode)) throw new Error('unexpected ls output');
    return mode[10] === '+';
  },
  // getfacl text for a path; null when getfacl is not installed; throws when the path's ACL cannot be read.
  getfacl: (p) => {
    try {
      return execFileSync('getfacl', ['--numeric', '--absolute-names', '--omit-header', '--no-effective', '--', p], {
        encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 5000,
      });
    } catch (e) {
      if (e.code === 'ENOENT') return null;
      throw e;
    }
  },
});

// Named user and group entries, the mask, and the default entries (named, owning group, other, mask) from getfacl.
export function parseAcl(text) {
  const out = {
    users: new Map(), groups: new Map(), mask: null,
    defUsers: new Map(), defGroups: new Map(), defMask: null, defGroupObj: null, defOther: null,
  };
  for (const raw of String(text || '').split('\n')) {
    const line = raw.split('#')[0].trim();
    if (!line) continue;
    const parts = line.split(':');
    const isDefault = parts[0] === 'default';
    const [tag, qual, perms] = isDefault ? parts.slice(1) : parts;
    if (!perms || !/^[r-][w-][x-]$/.test(perms)) continue;
    const p = (perms[0] === 'r' ? R : 0) | (perms[1] === 'w' ? W : 0) | (perms[2] === 'x' ? X : 0);
    if (tag === 'mask') {
      if (isDefault) out.defMask = p; else out.mask = p;
    } else if (isDefault && tag === 'group' && qual === '') {
      out.defGroupObj = p;
    } else if (isDefault && tag === 'other') {
      out.defOther = p;
    } else if ((tag === 'user' || tag === 'group') && qual !== '' && /^[0-9]+$/.test(qual)) {
      const map = tag === 'user' ? (isDefault ? out.defUsers : out.users) : (isDefault ? out.defGroups : out.groups);
      map.set(Number(qual), p);
    }
  }
  return out;
}

// What the worker may do with one inode from its mode bits (owner class, else group class, else other class), taken
// over each group set the worker may run with.
function modeAccess(st, who) {
  if (st.uid === who.uid) return (st.mode >> 6) & 7;
  let a = 0;
  for (const gids of who.gidSets) a |= gids.has(st.gid) ? (st.mode >> 3) & 7 : st.mode & 7;
  return a;
}

// Named ACL entries are added on top of the mode bits, an over-estimate on purpose: any doubt refuses.
function aclAccess(acl, who) {
  let a = 0;
  if (acl.users.has(who.uid)) a |= acl.users.get(who.uid);
  for (const [gid, p] of acl.groups) if (who.allGids.has(gid)) a |= p;
  return acl.mask === null ? a : a & acl.mask;
}

// What a new file in a directory with this default ACL could give the worker (the dispatcher creates them, so the
// owner entry is never the worker's).
function defaultAclAccess(acl, st, who) {
  let named = 0;
  if (acl.defUsers.has(who.uid)) named |= acl.defUsers.get(who.uid);
  for (const [gid, p] of acl.defGroups) if (who.allGids.has(gid)) named |= p;
  if (acl.defGroupObj !== null && who.allGids.has(st.gid)) named |= acl.defGroupObj;
  if (acl.defMask !== null) named &= acl.defMask;
  return named | (acl.defOther ?? 0);
}

export function resolveWorker(cfg, deps) {
  const name = cfg.workerUser;
  let user;
  try {
    user = deps.lookupUser(String(name));
  } catch {
    throw new IsolationError(`worker user "${name}" could not be looked up`);
  }
  if (!Number.isInteger(user?.uid) || user.uid < 0) throw new IsolationError(`worker user "${name}" could not be looked up`);
  const base = new Set((user.gids || []).filter((g) => Number.isInteger(g) && g >= 0));
  const gidSets = [base];
  if (cfg.workerGroup !== null && cfg.workerGroup !== undefined && cfg.workerGroup !== '') {
    let gid;
    try {
      gid = deps.lookupGroup(String(cfg.workerGroup));
    } catch {
      gid = NaN;
    }
    if (!Number.isInteger(gid) || gid < 0) throw new IsolationError(`worker group "${cfg.workerGroup}" could not be looked up`);
    gidSets.push(new Set([...base, gid]));
  }
  return { name: String(name), uid: user.uid, gidSets, allGids: new Set(gidSets.flatMap((s) => [...s])) };
}

// The paths to check and what the worker must not have on each. auditFile and promptsDir are included because they
// may be configured outside stateDir.
export function isolationTargets(cfg, { configFile = null } = {}) {
  const t = [
    { key: 'relaySocketPath', path: cfg.relaySocketPath, deny: R | W },
    { key: 'stateDir', path: cfg.stateDir, deny: R | W | X, dir: true },
    { key: 'tokensFile', path: cfg.tokensFile, deny: R | W },
  ];
  if (cfg.auditFile) t.push({ key: 'auditFile', path: cfg.auditFile, deny: R | W });
  if (cfg.promptsDir) t.push({ key: 'promptsDir', path: cfg.promptsDir, deny: R | W | X, dir: true });
  if (configFile) t.push({ key: 'configFile', path: configFile, deny: W });
  for (const key of ['t3Bin', 'ghReadBin', 'ghPrBin', 'tailscaleBin']) t.push({ key, path: cfg[key], deny: W });
  return t.filter((x) => typeof x.path === 'string' && path.isAbsolute(x.path));
}

// Returns { mode, problems: string[], warnings: string[] }. Throws IsolationError listing every problem when any.
export function assertWorkerIsolation(cfg, { deps = systemDeps, log = () => {}, configFile = null } = {}) {
  const warnings = [];
  if (cfg.isolation === 'sandbox') {
    const msg = 'isolation is "sandbox": the worker isolation check is off. Every T3 Code thread must run in a sandbox '
      + 'that cannot reach the relay socket, the state directory or the tokens file.';
    log(msg);
    return { mode: 'sandbox', problems: [], warnings: [msg] };
  }
  if (cfg.isolation !== undefined && cfg.isolation !== null && cfg.isolation !== 'account') {
    throw new IsolationError(`isolation must be "account" or "sandbox", not "${cfg.isolation}"`);
  }
  if (typeof cfg.workerUser !== 'string' || !WORKER_NAME_RE.test(cfg.workerUser)) {
    throw new IsolationError('workerUser must name the account that runs T3 Code threads (or set "isolation": "sandbox")');
  }
  const who = resolveWorker(cfg, deps);
  const problems = [];
  if (who.uid === 0) problems.push(`worker user "${who.name}" is root`);
  let selfUid = null;
  try { selfUid = deps.getuid(); } catch { selfUid = null; }
  if (selfUid === null || selfUid === undefined) problems.push('the dispatcher could not read its own uid');
  else if (who.uid === selfUid) problems.push(`worker user "${who.name}" is the dispatcher's own account (uid ${selfUid})`);
  if (problems.length) throw new IsolationError(`worker isolation check failed: ${problems.join('; ')}`);

  // ACL entries for a path. When getfacl is missing or cannot read a path, `ls -ld` still shows whether the path
  // carries an ACL ("+" after the mode); one that does is refused, since nobody can tell what it grants.
  let aclTool = true;
  const aclOf = (p, key) => {
    let text = null;
    if (aclTool) {
      try {
        text = deps.getfacl(p);
        if (text === null) {
          aclTool = false;
          warnings.push('getfacl is not installed: paths that carry a POSIX ACL are refused, since it cannot be read');
        }
      } catch {
        text = null;
      }
    }
    if (text !== null) return parseAcl(text);
    let marked;
    try {
      marked = deps.hasAcl(p);
    } catch {
      problems.push(`${key}: ${p} could not be checked for a POSIX ACL`);
      return null;
    }
    if (marked) problems.push(`${key}: ${p} has a POSIX ACL that could not be read`);
    return null;
  };
  const access = (p, st, key) => {
    const acl = aclOf(p, key);
    return { acl, bits: modeAccess(st, who) | (acl ? aclAccess(acl, who) : 0) };
  };

  const seen = new Set();
  const once = (k) => (seen.has(k) ? false : (seen.add(k), true));
  // A real directory on the way to a checked path, or a directory holding a symlink on the way.
  const checkDir = (dir, st, key) => {
    if (!once(`d:${dir}`)) return;
    if (st.uid === who.uid) {
      problems.push(`${key}: directory ${dir} is owned by the worker`);
      return;
    }
    // In a sticky directory the worker can only rename or remove entries it owns; those are refused too.
    if ((access(dir, st, key).bits & W) && !(st.mode & S_ISVTX)) problems.push(`${key}: the worker can write directory ${dir}`);
  };
  const checkTarget = (p, st, target) => {
    if (!once(`t:${target.key}:${p}`)) return;
    if (st.uid === who.uid) {
      problems.push(`${target.key}: ${p} is owned by the worker`);
      return;
    }
    const { acl, bits: got } = access(p, st, target.key);
    const bad = got & target.deny;
    if (bad) problems.push(`${target.key}: the worker has ${bits(bad)} on ${p}`);
    if (target.dir && acl) {
      const inherited = defaultAclAccess(acl, st, who) & target.deny;
      if (inherited) problems.push(`${target.key}: a default ACL on ${p} gives the worker ${bits(inherited)} on new files`);
    }
  };

  // Walks a path the way the kernel resolves it: from "/", one raw segment at a time, with lstat. Every directory
  // passed is a real one. A symlink puts its target's segments in front of the rest (from "/" when absolute), so each
  // hop is checked in turn, and ".." is applied to the real directory reached so far, after any symlink before it was
  // followed, never folded away in advance.
  const segments = (p) => String(p).split('/').filter((x) => x !== '' && x !== '.');
  const walk = (target) => {
    let cur = '/';
    let st;
    try {
      st = deps.lstat(cur);
    } catch (e) {
      problems.push(`${target.key}: / could not be checked (${e?.code || 'error'})`);
      return;
    }
    checkDir(cur, st, target.key);
    const queue = segments(target.path);
    let hops = 0;
    // The real path reached so far is the target once the queue runs out (it can end on ".." or a symlink).
    const finish = () => {
      try {
        checkTarget(cur, deps.lstat(cur), target);
      } catch (e) {
        problems.push(`${target.key}: ${cur} could not be checked (${e?.code || 'error'})`);
      }
    };
    if (queue.length === 0) {
      finish();
      return;
    }
    while (queue.length) {
      const seg = queue.shift();
      if (seg === '..') {
        cur = path.dirname(cur);
        if (queue.length === 0) finish();
        continue;
      }
      const next = cur === '/' ? `/${seg}` : `${cur}/${seg}`;
      try {
        st = deps.lstat(next);
      } catch (e) {
        if (e?.code !== 'ENOENT') {
          problems.push(`${target.key}: ${next} could not be checked (${e?.code || 'error'})`);
          return;
        }
        // Not there yet: whoever can create it decides what it is, so the directory it would go in must not be
        // writable by the worker at all, sticky or not.
        try {
          const pst = deps.lstat(cur);
          if (pst.uid === who.uid || (access(cur, pst, target.key).bits & W)) {
            problems.push(`${target.key}: ${next} does not exist and the worker could create it in ${cur}`);
          }
        } catch {
          problems.push(`${target.key}: ${cur} could not be checked`);
        }
        return;
      }
      if (st.isSymbolicLink()) {
        if (st.uid === who.uid) problems.push(`${target.key}: symlink ${next} is owned by the worker`);
        hops += 1;
        if (hops > MAX_HOPS) {
          problems.push(`${target.key}: too many symlinks on the way to ${target.path}`);
          return;
        }
        let link;
        try {
          link = String(deps.readlink(next));
        } catch (e) {
          problems.push(`${target.key}: symlink ${next} could not be read (${e?.code || 'error'})`);
          return;
        }
        if (link.startsWith('/')) cur = '/';
        queue.unshift(...segments(link));
        if (queue.length === 0) finish();
        continue;
      }
      if (queue.length === 0) {
        checkTarget(next, st, target);
        return;
      }
      if (!st.isDirectory()) {
        problems.push(`${target.key}: ${next} is not a directory`);
        return;
      }
      checkDir(next, st, target.key);
      cur = next;
    }
  };

  for (const target of isolationTargets(cfg, { configFile })) walk(target);

  for (const w of warnings) log(w);
  if (problems.length) {
    throw new IsolationError(`worker isolation check failed for worker user "${who.name}": ${problems.join('; ')}. `
      + 'Fix the owners and modes (README: "Worker isolation"), or set '
      + '"isolation": "sandbox" only if every thread runs in a sandbox that cannot see these paths.');
  }
  return { mode: 'account', problems, warnings };
}
