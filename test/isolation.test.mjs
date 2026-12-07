// Worker isolation at startup (src/isolation.mjs) and origin pinning from config (src/gitsafe.mjs). The isolation
// cases run against an invented file tree and invented id lookups, so they run the same on every machine.
import './clean-env.mjs';
import { TEST_CONFIG } from './test-config.mjs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { assertStartupConfig, isAllowedOriginPin, mergeConfig } from '../src/config.mjs';
import { runGitChecked } from '../src/gitsafe.mjs';
import { assertWorkerIsolation, IsolationError, parseAcl } from '../src/isolation.mjs';
import { createRelayService } from '../src/relay.mjs';
import { git, initBareAndClone, INVENTED_DENYLIST, makeTempDir } from './fakes.mjs';

const DISPATCHER = 2000;
const WORKER = 3000;
const DGROUP = 2000;
const WGROUP = 3000;
const SHARED = 4000;

// An invented file tree: path -> { uid, gid, mode, type: 'dir' | 'file' | 'socket' | 'link', target? }.
function tree(over = {}) {
  const base = {
    '/': { uid: 0, gid: 0, mode: 0o755, type: 'dir' },
    '/run': { uid: 0, gid: 0, mode: 0o755, type: 'dir' },
    '/run/relay': { uid: 0, gid: 0, mode: 0o755, type: 'dir' },
    '/run/relay/relay.sock': { uid: 0, gid: DGROUP, mode: 0o660, type: 'socket' },
    '/etc': { uid: 0, gid: 0, mode: 0o755, type: 'dir' },
    '/etc/disp': { uid: 0, gid: DGROUP, mode: 0o710, type: 'dir' },
    '/etc/disp/tokens.json': { uid: 0, gid: DGROUP, mode: 0o440, type: 'file' },
    '/srv': { uid: 0, gid: 0, mode: 0o755, type: 'dir' },
    '/srv/disp': { uid: DISPATCHER, gid: DGROUP, mode: 0o750, type: 'dir' },
    '/srv/disp/state': { uid: DISPATCHER, gid: DGROUP, mode: 0o700, type: 'dir' },
    '/srv/disp/state/audit.jsonl': { uid: DISPATCHER, gid: DGROUP, mode: 0o600, type: 'file' },
    '/srv/disp/state/prompts': { uid: DISPATCHER, gid: DGROUP, mode: 0o700, type: 'dir' },
  };
  const t = { ...base, ...over };
  for (const [k, v] of Object.entries(t)) if (v === null) delete t[k];
  return t;
}

function fakeDeps(files, {
  users = { worker: { uid: WORKER, gids: [WGROUP] }, disp: { uid: DISPATCHER, gids: [DGROUP] }, root: { uid: 0, gids: [0] } },
  groups = { shared: SHARED, workers: WGROUP },
  acls = {},
  getfaclMissing = false,
  aclMarked = [],
  selfUid = DISPATCHER,
} = {}) {
  const enoent = (p) => Object.assign(new Error(`ENOENT ${p}`), { code: 'ENOENT' });
  const info = (p) => {
    const e = files[p];
    if (!e) throw enoent(p);
    return {
      uid: e.uid,
      gid: e.gid,
      mode: e.mode | ({ dir: 0o040000, file: 0o100000, socket: 0o140000, link: 0o120000 }[e.type]),
      isSymbolicLink: () => e.type === 'link',
      isDirectory: () => e.type === 'dir',
    };
  };
  return {
    lstat: info,
    readlink: (p) => {
      const e = files[p];
      if (!e) throw enoent(p);
      if (e.type !== 'link') throw Object.assign(new Error('EINVAL'), { code: 'EINVAL' });
      return e.target;
    },
    getuid: () => selfUid,
    lookupUser: (name) => {
      if (!users[name]) throw new Error('no such user');
      return users[name];
    },
    lookupGroup: (name) => {
      if (groups[name] === undefined) throw new Error('no such group');
      return groups[name];
    },
    getfacl: (p) => {
      if (getfaclMissing) return null;
      if (acls[p] === 'unreadable') throw new Error('getfacl failed');
      return acls[p] || 'user::rwx\ngroup::r-x\nother::r-x\n';
    },
    hasAcl: (p) => aclMarked.includes(p),
  };
}

const CFG = Object.freeze({
  workerUser: 'worker',
  relaySocketPath: '/run/relay/relay.sock',
  stateDir: '/srv/disp/state',
  tokensFile: '/etc/disp/tokens.json',
  auditFile: '/srv/disp/state/audit.jsonl',
  promptsDir: '/srv/disp/state/prompts',
});

const refuses = (cfg, deps, re) => assert.throws(
  () => assertWorkerIsolation(cfg, { deps }),
  (e) => e instanceof IsolationError && e.exitCode === 78 && re.test(e.message),
);

test('worker isolation: a separate account with tight owners and modes passes', () => {
  const res = assertWorkerIsolation(CFG, { deps: fakeDeps(tree()) });
  assert.equal(res.mode, 'account');
  assert.deepEqual(res.warnings, []);
});

test('worker isolation: refused (exit 78) when the worker can read or write a guarded path', () => {
  // World-readable tokens file.
  refuses(CFG, fakeDeps(tree({ '/etc/disp/tokens.json': { uid: 0, gid: DGROUP, mode: 0o444, type: 'file' } })), /tokensFile: the worker has r-- on \/etc\/disp\/tokens\.json/);
  // Socket group the worker belongs to (primary group).
  refuses(CFG, fakeDeps(tree({ '/run/relay/relay.sock': { uid: 0, gid: WGROUP, mode: 0o660, type: 'socket' } })), /relaySocketPath: the worker has rw-/);
  // State directory searchable by others: no access at all is allowed there.
  refuses(CFG, fakeDeps(tree({ '/srv/disp/state': { uid: DISPATCHER, gid: DGROUP, mode: 0o701, type: 'dir' } })), /stateDir: the worker has --x/);
  // Audit log writable by others.
  refuses(CFG, fakeDeps(tree({ '/srv/disp/state/audit.jsonl': { uid: DISPATCHER, gid: DGROUP, mode: 0o602, type: 'file' } })), /auditFile: the worker has -w-/);
  // Owned by the worker: it could chmod it, whatever the mode says.
  refuses(CFG, fakeDeps(tree({ '/srv/disp/state': { uid: WORKER, gid: DGROUP, mode: 0o700, type: 'dir' } })), /stateDir: \/srv\/disp\/state is owned by the worker/);
});

test('worker isolation: supplementary groups and the configured worker group count', () => {
  const files = tree({ '/etc/disp/tokens.json': { uid: 0, gid: SHARED, mode: 0o440, type: 'file' } });
  // Not in the shared group: passes.
  assert.equal(assertWorkerIsolation(CFG, { deps: fakeDeps(files) }).mode, 'account');
  // In it as a supplementary group of the worker user.
  refuses(CFG, fakeDeps(files, { users: { worker: { uid: WORKER, gids: [WGROUP, SHARED] } } }), /tokensFile: the worker has r--/);
  // In it through workerGroup.
  refuses({ ...CFG, workerGroup: 'shared' }, fakeDeps(files), /tokensFile: the worker has r--/);
  // workerGroup is an extra group threads may run without: then the "other" class applies, and it counts too.
  const otherOnly = tree({ '/etc/disp/tokens.json': { uid: 0, gid: SHARED, mode: 0o404, type: 'file' } });
  refuses({ ...CFG, workerGroup: 'shared' }, fakeDeps(otherOnly), /tokensFile: the worker has r--/);
  // An unknown worker user or group refuses rather than passing.
  refuses({ ...CFG, workerUser: 'ghost' }, fakeDeps(files), /worker user "ghost" could not be looked up/);
  refuses({ ...CFG, workerGroup: 'ghosts' }, fakeDeps(files), /worker group "ghosts" could not be looked up/);
});

test('worker isolation: parent directories, sticky directories and paths that do not exist yet', () => {
  // A worker-writable parent lets it rename the state directory away and put its own in place.
  refuses(CFG, fakeDeps(tree({ '/srv/disp': { uid: DISPATCHER, gid: WGROUP, mode: 0o770, type: 'dir' } })), /stateDir: the worker can write directory \/srv\/disp/);
  // A parent owned by the worker.
  refuses(CFG, fakeDeps(tree({ '/srv': { uid: WORKER, gid: 0, mode: 0o755, type: 'dir' } })), /directory \/srv is owned by the worker/);
  // A sticky, world-writable parent the worker does not own is fine for entries it does not own.
  const sticky = tree({
    '/tmp': { uid: 0, gid: 0, mode: 0o1777, type: 'dir' },
    '/tmp/disp-state': { uid: DISPATCHER, gid: DGROUP, mode: 0o700, type: 'dir' },
  });
  const cfgSticky = { ...CFG, stateDir: '/tmp/disp-state', auditFile: null, promptsDir: null };
  assert.equal(assertWorkerIsolation(cfgSticky, { deps: fakeDeps(sticky) }).mode, 'account');
  // A path that does not exist yet in a directory the worker can write: it could create it first.
  const missing = tree({ '/tmp': { uid: 0, gid: 0, mode: 0o1777, type: 'dir' }, '/tmp/disp-state': null });
  refuses(cfgSticky, fakeDeps(missing), /stateDir: \/tmp\/disp-state does not exist and the worker could create it in \/tmp/);
  // Not there yet in a safe parent: passes (the dispatcher creates it 0700).
  const safeMissing = tree({ '/srv/disp/state/audit.jsonl': null });
  assert.equal(assertWorkerIsolation(CFG, { deps: fakeDeps(safeMissing) }).mode, 'account');
});

test('worker isolation: symlinks are checked as configured and at their realpath', () => {
  // The tokens file path is a symlink to a world-readable file elsewhere.
  const viaLink = tree({
    '/etc/disp/tokens.json': { uid: 0, gid: 0, mode: 0o777, type: 'link', target: '/srv/shared/tokens.json' },
    '/srv/shared': { uid: 0, gid: 0, mode: 0o755, type: 'dir' },
    '/srv/shared/tokens.json': { uid: 0, gid: 0, mode: 0o644, type: 'file' },
  });
  refuses(CFG, fakeDeps(viaLink), /tokensFile: the worker has r-- on \/srv\/shared\/tokens\.json/);
  // A symlink to a safe target passes.
  const safeLink = tree({
    '/etc/disp/tokens.json': { uid: 0, gid: 0, mode: 0o777, type: 'link', target: '/etc/disp/real-tokens.json' },
    '/etc/disp/real-tokens.json': { uid: 0, gid: DGROUP, mode: 0o440, type: 'file' },
  });
  assert.equal(assertWorkerIsolation(CFG, { deps: fakeDeps(safeLink) }).mode, 'account');
  // A symlinked directory whose real parent the worker can write.
  const linkedDir = tree({
    '/srv/disp/state': { uid: DISPATCHER, gid: DGROUP, mode: 0o777, type: 'link', target: '/data/state' },
    '/data': { uid: 0, gid: WGROUP, mode: 0o775, type: 'dir' },
    '/data/state': { uid: DISPATCHER, gid: DGROUP, mode: 0o700, type: 'dir' },
  });
  refuses({ ...CFG, auditFile: null, promptsDir: null }, fakeDeps(linkedDir), /stateDir: the worker can write directory \/data/);
  // Two hops: a root-owned link to a second link that sits in a directory the worker can write. The realpath is safe,
  // but the worker could repoint the middle link at any time.
  const twoHops = tree({
    '/etc/disp/tokens.json': { uid: 0, gid: 0, mode: 0o777, type: 'link', target: '/var/hop/tokens.json' },
    '/var': { uid: 0, gid: 0, mode: 0o755, type: 'dir' },
    '/var/hop': { uid: 0, gid: WGROUP, mode: 0o775, type: 'dir' },
    '/var/hop/tokens.json': { uid: 0, gid: 0, mode: 0o777, type: 'link', target: '/etc/disp/real-tokens.json' },
    '/etc/disp/real-tokens.json': { uid: 0, gid: DGROUP, mode: 0o440, type: 'file' },
  });
  refuses(CFG, fakeDeps(twoHops), /tokensFile: the worker can write directory \/var\/hop/);
  // A relative link, resolved against its own directory.
  const relative = tree({
    '/etc/disp/tokens.json': { uid: 0, gid: 0, mode: 0o777, type: 'link', target: '../shared/tokens.json' },
    '/etc/shared': { uid: 0, gid: 0, mode: 0o777, type: 'dir' },
    '/etc/shared/tokens.json': { uid: 0, gid: DGROUP, mode: 0o440, type: 'file' },
  });
  refuses(CFG, fakeDeps(relative), /tokensFile: the worker can write directory \/etc\/shared/);
  // A path that does not exist yet behind a symlink: the real directory it would be created in is what counts.
  const missingBehindLink = tree({
    '/srv/disp/state/audit.jsonl': null,
    '/srv/disp/logs': { uid: DISPATCHER, gid: DGROUP, mode: 0o777, type: 'link', target: '/data/logs' },
    '/data': { uid: 0, gid: 0, mode: 0o755, type: 'dir' },
    '/data/logs': { uid: 0, gid: 0, mode: 0o777, type: 'dir' },
  });
  refuses({ ...CFG, auditFile: '/srv/disp/logs/audit.jsonl' }, fakeDeps(missingBehindLink), /auditFile: \/data\/logs\/audit\.jsonl does not exist and the worker could create it in \/data\/logs/);
  // "hop/.." where hop is a symlink: the kernel follows hop first, so ".." lands next to hop's target, not back in
  // /etc/disp. Folding the path in advance would check the wrong directory.
  const dotdot = tree({
    '/etc/disp/hop': { uid: 0, gid: 0, mode: 0o777, type: 'link', target: '/srv/open/sub' },
    '/srv/open': { uid: 0, gid: WGROUP, mode: 0o775, type: 'dir' },
    '/srv/open/sub': { uid: 0, gid: 0, mode: 0o755, type: 'dir' },
    '/srv/open/tokens.json': { uid: 0, gid: DGROUP, mode: 0o440, type: 'file' },
  });
  refuses({ ...CFG, tokensFile: '/etc/disp/hop/../tokens.json' }, fakeDeps(dotdot), /tokensFile: the worker can write directory \/srv\/open/);
  // A symlink loop is refused, not followed forever.
  const loop = tree({
    '/etc/disp/tokens.json': { uid: 0, gid: 0, mode: 0o777, type: 'link', target: '/etc/disp/loop' },
    '/etc/disp/loop': { uid: 0, gid: 0, mode: 0o777, type: 'link', target: '/etc/disp/tokens.json' },
  });
  refuses(CFG, fakeDeps(loop), /too many symlinks/);
  // A symlink owned by the worker in the path.
  const workerLink = tree({ '/etc/disp/tokens.json': { uid: WORKER, gid: WGROUP, mode: 0o777, type: 'link', target: '/etc/disp/real-tokens.json' },
    '/etc/disp/real-tokens.json': { uid: 0, gid: DGROUP, mode: 0o440, type: 'file' } });
  refuses(CFG, fakeDeps(workerLink), /symlink \/etc\/disp\/tokens\.json is owned by the worker/);
});

test('worker isolation: POSIX ACLs are read where getfacl exists, masks apply, and defaults count on directories', () => {
  const named = `user::rw-\nuser:${WORKER}:r--\ngroup::r--\nmask::r--\nother::---\n`;
  refuses(CFG, fakeDeps(tree(), { acls: { '/etc/disp/tokens.json': named } }), /tokensFile: the worker has r--/);
  const masked = `user::rw-\nuser:${WORKER}:rw-\ngroup::---\nmask::---\nother::---\n`;
  assert.equal(assertWorkerIsolation(CFG, { deps: fakeDeps(tree(), { acls: { '/etc/disp/tokens.json': masked } }) }).mode, 'account');
  const groupEntry = `user::rwx\ngroup::r-x\ngroup:${WGROUP}:rwx\nmask::rwx\nother::r-x\n`;
  refuses(CFG, fakeDeps(tree(), { acls: { '/srv/disp': groupEntry } }), /the worker can write directory \/srv\/disp/);
  const defaults = `user::rwx\ngroup::---\nother::---\ndefault:user::rwx\ndefault:user:${WORKER}:rw-\ndefault:group::---\ndefault:mask::rw-\ndefault:other::---\n`;
  refuses(CFG, fakeDeps(tree(), { acls: { '/srv/disp/state': defaults } }), /stateDir: a default ACL on \/srv\/disp\/state gives the worker rw-/);
  // default:other and the default owning-group entry reach the worker too (they are not in the directory's mode).
  const defOther = 'user::rwx\ngroup::---\nother::---\ndefault:user::rwx\ndefault:group::---\ndefault:other::r--\n';
  refuses(CFG, fakeDeps(tree(), { acls: { '/srv/disp/state': defOther } }), /stateDir: a default ACL on \/srv\/disp\/state gives the worker r--/);
  const defGroup = 'user::rwx\ngroup::---\nother::---\ndefault:user::rwx\ndefault:group::rw-\ndefault:mask::rw-\ndefault:other::---\n';
  const stateInWorkers = tree({ '/srv/disp/state': { uid: DISPATCHER, gid: WGROUP, mode: 0o700, type: 'dir' } });
  refuses(CFG, fakeDeps(stateInWorkers, { acls: { '/srv/disp/state': defGroup } }), /a default ACL on \/srv\/disp\/state gives the worker rw-/);
  assert.equal(assertWorkerIsolation(CFG, { deps: fakeDeps(tree(), { acls: { '/srv/disp/state': defGroup } }) }).mode, 'account');
  // Without getfacl the mode check still runs, a warning says so, and any path ls marks as carrying an ACL is refused.
  const warnings = [];
  const res = assertWorkerIsolation(CFG, { deps: fakeDeps(tree(), { getfaclMissing: true }), log: (m) => warnings.push(m) });
  assert.equal(res.mode, 'account');
  assert.match(warnings.join('\n'), /getfacl is not installed/);
  refuses(CFG, fakeDeps(tree(), { getfaclMissing: true, aclMarked: ['/srv/disp'] }), /stateDir: \/srv\/disp has a POSIX ACL that could not be read/);
  // getfacl failing on one path falls back to the same rule.
  refuses(CFG, fakeDeps(tree(), { acls: { '/etc/disp/tokens.json': 'unreadable' }, aclMarked: ['/etc/disp/tokens.json'] }), /tokensFile: \/etc\/disp\/tokens\.json has a POSIX ACL that could not be read/);
  assert.equal(assertWorkerIsolation(CFG, { deps: fakeDeps(tree(), { acls: { '/etc/disp/tokens.json': 'unreadable' } }) }).mode, 'account');
  const acl = parseAcl(defaults);
  assert.equal(acl.defUsers.get(WORKER), 6);
  assert.equal(acl.defMask, 6);
});

test('worker isolation: the config file must not be writable by the worker', () => {
  const files = tree({
    '/etc/disp/config.json': { uid: 0, gid: WGROUP, mode: 0o664, type: 'file' },
  });
  // Without configFile it is not a target.
  assert.equal(assertWorkerIsolation(CFG, { deps: fakeDeps(files) }).mode, 'account');
  assert.throws(() => assertWorkerIsolation(CFG, { deps: fakeDeps(files), configFile: '/etc/disp/config.json' }), /configFile: the worker has -w- on \/etc\/disp\/config\.json/);
  // Readable is fine: it holds no secrets.
  const readable = tree({ '/etc/disp/config.json': { uid: 0, gid: 0, mode: 0o644, type: 'file' } });
  assert.equal(assertWorkerIsolation(CFG, { deps: fakeDeps(readable), configFile: '/etc/disp/config.json' }).mode, 'account');
});

test('worker isolation: the programs the dispatcher runs must not be replaceable by the worker', () => {
  const bins = {
    '/opt': { uid: 0, gid: 0, mode: 0o755, type: 'dir' },
    '/opt/tools': { uid: 0, gid: 0, mode: 0o755, type: 'dir' },
    '/opt/tools/t3': { uid: 0, gid: 0, mode: 0o755, type: 'file' },
    '/opt/tools/gh-read': { uid: 0, gid: 0, mode: 0o755, type: 'file' },
    '/opt/tools/gh-pr': { uid: 0, gid: 0, mode: 0o755, type: 'file' },
    '/opt/tools/tailscale': { uid: 0, gid: 0, mode: 0o755, type: 'file' },
  };
  const cfg = { ...CFG, t3Bin: '/opt/tools/t3', ghReadBin: '/opt/tools/gh-read', ghPrBin: '/opt/tools/gh-pr', tailscaleBin: '/opt/tools/tailscale' };
  assert.equal(assertWorkerIsolation(cfg, { deps: fakeDeps(tree(bins)) }).mode, 'account');
  // Readable and runnable by everyone is fine; writable by the worker is not.
  refuses(cfg, fakeDeps(tree({ ...bins, '/opt/tools/gh-pr': { uid: 0, gid: WGROUP, mode: 0o775, type: 'file' } })), /ghPrBin: the worker has -w- on \/opt\/tools\/gh-pr/);
  // Owned by the worker (it could chmod it), or in a directory the worker can write (it could swap it).
  refuses(cfg, fakeDeps(tree({ ...bins, '/opt/tools/t3': { uid: WORKER, gid: WGROUP, mode: 0o755, type: 'file' } })), /t3Bin: \/opt\/tools\/t3 is owned by the worker/);
  refuses(cfg, fakeDeps(tree({ ...bins, '/opt/tools': { uid: 0, gid: 0, mode: 0o777, type: 'dir' } })), /the worker can write directory \/opt\/tools/);
  // A symlink to a program in the worker's own home: checked at its real place.
  const linked = tree({
    ...bins,
    '/opt/tools/t3': { uid: 0, gid: 0, mode: 0o777, type: 'link', target: '/home/worker/bin/t3' },
    '/home': { uid: 0, gid: 0, mode: 0o755, type: 'dir' },
    '/home/worker': { uid: WORKER, gid: WGROUP, mode: 0o750, type: 'dir' },
    '/home/worker/bin': { uid: WORKER, gid: WGROUP, mode: 0o755, type: 'dir' },
    '/home/worker/bin/t3': { uid: WORKER, gid: WGROUP, mode: 0o755, type: 'file' },
  });
  refuses(cfg, fakeDeps(linked), /t3Bin: directory \/home\/worker is owned by the worker/);
  // A program that is missing where the worker could put it.
  refuses(cfg, fakeDeps(tree({ ...bins, '/opt/tools': { uid: 0, gid: WGROUP, mode: 0o775, type: 'dir' }, '/opt/tools/gh-read': null })), /ghReadBin: \/opt\/tools\/gh-read does not exist and the worker could create it/);
});

test('worker isolation: refused when the worker is root or the dispatcher itself, or not configured', () => {
  refuses({ ...CFG, workerUser: 'root' }, fakeDeps(tree()), /worker user "root" is root/);
  refuses({ ...CFG, workerUser: 'disp' }, fakeDeps(tree()), /is the dispatcher's own account \(uid 2000\)/);
  refuses({ ...CFG, workerUser: undefined }, fakeDeps(tree()), /workerUser must name the account/);
  refuses({ ...CFG, isolation: 'none' }, fakeDeps(tree()), /isolation must be "account" or "sandbox"/);
});

test('worker isolation: "sandbox" skips the check and warns at every start', () => {
  const unsafe = tree({ '/etc/disp/tokens.json': { uid: 0, gid: 0, mode: 0o666, type: 'file' } });
  const cfg = { ...CFG, isolation: 'sandbox', workerUser: 'disp' };
  for (let start = 0; start < 2; start += 1) {
    const warnings = [];
    const res = assertWorkerIsolation(cfg, { deps: fakeDeps(unsafe), log: (m) => warnings.push(m) });
    assert.equal(res.mode, 'sandbox');
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /isolation is "sandbox": the worker isolation check is off/);
  }
  // The same tree without the acknowledgement is refused.
  refuses({ ...CFG }, fakeDeps(unsafe), /tokensFile: the worker has rw-/);
});

test('startup config: workerUser is required unless isolation is "sandbox"; "sandbox" stays out of the example', () => {
  const filled = {
    ...TEST_CONFIG, policyFile: '/x/policy.json', projectsDir: '/x', usageRepoDir: '/x/usage', ghReadBin: '/x/gh-read',
    ghPrBin: '/x/gh-pr', t3Bin: '/x/t3', tailscaleBin: '/x/tailscale', stateDir: '/x/state', tokensFile: '/x/tokens.json',
    relaySocketPath: '/x/relay.sock',
  };
  const opts = { checkUsageRepo: false };
  assert.equal(assertStartupConfig(mergeConfig(filled), 'server', opts), true);
  assert.throws(() => assertStartupConfig(mergeConfig({ ...filled, workerUser: null }), 'server', opts), (e) => e.exitCode === 78 && /workerUser/.test(e.message));
  assert.throws(() => assertStartupConfig(mergeConfig({ ...filled, workerUser: '-x' }), 'server', opts), /workerUser/);
  assert.throws(() => assertStartupConfig(mergeConfig({ ...filled, isolation: 'off' }), 'server', opts), /isolation/);
  assert.throws(() => assertStartupConfig(mergeConfig({ ...filled, workerGroup: 'a b' }), 'server', opts), /workerGroup/);
  assert.equal(assertStartupConfig(mergeConfig({ ...filled, workerUser: null, isolation: 'sandbox' }), 'server', opts), true);
  const example = fs.readFileSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../config.example.json'), 'utf8');
  assert.equal(/sandbox/.test(example), false);
  assert.match(example, /"workerUser"/);
});

test('daemon: exits 78 when the worker is its own account; "sandbox" logs a warning and starts', async (t) => {
  const dir = makeTempDir('isolation-daemon-');
  const relaySock = path.join(dir, 'relay.sock');
  const denylistFile = path.join(dir, 'denylist.txt');
  fs.writeFileSync(denylistFile, `${INVENTED_DENYLIST.join('\n')}\n`, { mode: 0o400 });
  const relay = createRelayService({ denylistFile, caller: 'build-manager', policy: TEST_CONFIG.policy });
  const server = relay.createSocketServer();
  await new Promise((resolve) => server.listen(relaySock, resolve));
  t.after(() => {
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const usageRepo = path.join(dir, 'usage');
  git(dir, ['init', '-q', usageRepo]);
  const tokensFile = path.join(dir, 'tokens.json');
  fs.writeFileSync(tokensFile, '{"machines":{}}', { mode: 0o600 });
  const base = {
    ...TEST_CONFIG,
    port: 20000 + Math.floor(Math.random() * 20000),
    policyFile: path.join(dir, 'policy.json'),
    projectsDir: dir,
    usageRepoDir: usageRepo,
    stateDir: path.join(dir, 'state'),
    tokensFile,
    t3Bin: path.join(dir, 'no-t3'),
    tailscaleBin: path.join(dir, 'no-tailscale'),
    ghReadBin: path.join(dir, 'no-gh-read'),
    ghPrBin: path.join(dir, 'no-gh-pr'),
    relaySocketPath: relaySock,
    jobboard: { caller: 'build-manager' },
  };
  const bin = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../bin/t3-grok-dispatcher.mjs');
  const run = (name, over, { until = null } = {}) => new Promise((resolve) => {
    const cfgFile = path.join(dir, name);
    fs.writeFileSync(cfgFile, JSON.stringify({ ...base, ...over }));
    const child = spawn(process.execPath, [bin], { env: { PATH: process.env.PATH, HOME: dir, T3_DISPATCHER_CONFIG: cfgFile } });
    let stderr = '';
    const timer = setTimeout(() => child.kill('SIGKILL'), 20_000);
    child.stderr.on('data', (d) => {
      stderr += d;
      if (until && until.test(stderr)) child.kill('SIGTERM');
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      resolve({ code, stderr });
    });
  });

  const self = await run('self.json', { workerUser: os.userInfo().username });
  assert.equal(self.code, 78, self.stderr);
  assert.match(self.stderr, /worker isolation check failed: worker user ".+" is the dispatcher's own account/);
  assert.doesNotMatch(self.stderr, /listening on/);

  const sandbox = await run('sandbox.json', { workerUser: null, isolation: 'sandbox' }, { until: /listening on/ });
  assert.match(sandbox.stderr, /warning: isolation is "sandbox"/);
  assert.match(sandbox.stderr, /listening on/);
});

test('origin pinning: a pin set in config refuses any other origin from the first fetch', async (t) => {
  const dir = makeTempDir('origin-pin-');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { barePath, clonePath } = initBareAndClone(dir, 'pinned');
  const { execGitFile } = await import('../src/gitsafe.mjs');
  const run = execGitFile();
  const fetch = (over = {}) => runGitChecked(run, clonePath, ['fetch', '-q', 'origin'], over);

  // A wrong pin fails the very first fetch, before first-use pinning could trust the current URL.
  await assert.rejects(fetch({ expectedOrigin: '/elsewhere/pinned.git' }), (e) => e.code === 'GIT_REMOTE_CHANGED' && /pinned in config/.test(e.message));
  // The right pin passes, and keeps refusing a repointed origin even if it was never fetched before.
  await fetch({ expectedOrigin: barePath });
  const other = path.join(dir, 'remotes', 'other.git');
  git(dir, ['init', '--bare', '-q', other]);
  git(clonePath, ['remote', 'set-url', 'origin', other]);
  await assert.rejects(fetch({ expectedOrigin: barePath }), (e) => e.code === 'GIT_REMOTE_CHANGED');
  await assert.rejects(
    runGitChecked(run, clonePath, ['ls-remote', 'origin'], { expectedOrigin: barePath }),
    (e) => e.code === 'GIT_REMOTE_CHANGED',
  );

  // A second url line: git config --get would print the last one, but fetch uses the first. Refused either way.
  git(clonePath, ['remote', 'set-url', 'origin', barePath]);
  git(clonePath, ['config', '--add', 'remote.origin.url', barePath]);
  await assert.rejects(fetch({ expectedOrigin: barePath }), (e) => e.code === 'GIT_REMOTE_CHANGED' && /more than one URL/.test(e.message));
  git(clonePath, ['config', '--unset-all', 'remote.origin.url']);
  git(clonePath, ['config', '--add', 'remote.origin.url', other]);
  git(clonePath, ['config', '--add', 'remote.origin.url', barePath]);
  await assert.rejects(fetch({ expectedOrigin: barePath }), (e) => e.code === 'GIT_REMOTE_CHANGED');
  await assert.rejects(fetch(), (e) => e.code === 'GIT_REMOTE_CHANGED');

  // A blank first url line (git would fetch from it as a path) cannot hide behind the pinned second one.
  git(clonePath, ['config', '--unset-all', 'remote.origin.url']);
  git(clonePath, ['config', '--add', 'remote.origin.url', ' ']);
  git(clonePath, ['config', '--add', 'remote.origin.url', barePath]);
  await assert.rejects(fetch({ expectedOrigin: barePath }), (e) => e.code === 'GIT_REMOTE_CHANGED');
  git(clonePath, ['config', '--unset-all', 'remote.origin.url']);
  git(clonePath, ['config', '--add', 'remote.origin.url', ` ${barePath}`]);
  await assert.rejects(fetch({ expectedOrigin: ` ${barePath}` }), (e) => e.code === 'GIT_REMOTE_CHANGED' && /whitespace/.test(e.message));
  git(clonePath, ['config', '--unset-all', 'remote.origin.url']);
  git(clonePath, ['config', '--add', 'remote.origin.url', barePath]);
  await fetch({ expectedOrigin: barePath });

  // Settings that would make fetch run a program or recurse into an unchecked submodule config are refused.
  for (const [key, value] of [['core.alternateRefsCommand', 'touch /nonexistent/x'], ['fetch.recurseSubmodules', 'true'], ['submodule.lib.url', '/elsewhere/lib.git']]) {
    git(clonePath, ['config', key, value]);
    await assert.rejects(fetch({ expectedOrigin: barePath }), (e) => e.code === 'GIT_CONFIG_UNSAFE', key);
    git(clonePath, ['config', '--unset-all', key]);
  }
  // And every fetch goes out with --no-recurse-submodules.
  const seen = [];
  const recording = (argv) => { seen.push(argv); return run(argv); };
  await runGitChecked(recording, clonePath, ['fetch', '-q', 'origin'], { expectedOrigin: barePath });
  const fetchArgv = seen.find((argv) => argv.includes('fetch'));
  assert.deepEqual(fetchArgv.slice(fetchArgv.indexOf('fetch'), fetchArgv.indexOf('fetch') + 2), ['fetch', '--no-recurse-submodules']);

  // Without a pin, the first fetch pins (the fallback), and a later change is refused.
  const second = initBareAndClone(path.join(dir, 'b'), 'unpinned');
  await runGitChecked(run, second.clonePath, ['fetch', '-q', 'origin']);
  git(second.clonePath, ['remote', 'set-url', 'origin', other]);
  await assert.rejects(runGitChecked(run, second.clonePath, ['fetch', '-q', 'origin']), (e) => e.code === 'GIT_REMOTE_CHANGED' && /first used/.test(e.message));
});

test('origin pinning: config validation and the server applies a project pin to its checkout', async (t) => {
  for (const ok of ['https://github.com/example-org/infra.git', 'git@github.com:example-org/infra.git', 'ssh://git@github.com/example-org/infra.git', '/srv/git/infra.git', 'file:///srv/git/infra.git']) {
    assert.equal(isAllowedOriginPin(ok), true, ok);
  }
  for (const bad of ['ext::sh -c x', '-uhelp', 'https://user:pw@github.com/x.git', 'https://token@github.com/x.git', 'http://github.com/x.git', ' https://github.com/x.git', '<origin-url>', 'git@host:path with space', '']) {
    assert.equal(isAllowedOriginPin(bad), false, bad);
  }
  const filled = {
    ...TEST_CONFIG, policyFile: '/x/policy.json', projectsDir: '/x', usageRepoDir: '/x/usage', ghReadBin: '/x/gh-read',
    ghPrBin: '/x/gh-pr', t3Bin: '/x/t3', tailscaleBin: '/x/tailscale',
  };
  const { assertAllowedProject } = await import('../src/fences.mjs');
  const opts = { checkUsageRepo: false, checkProject: assertAllowedProject };
  assert.equal(assertStartupConfig(mergeConfig({ ...filled, originPins: { infra: 'https://github.com/example-org/infra.git' } }), 'server', opts), true);
  assert.throws(() => assertStartupConfig(mergeConfig({ ...filled, originPins: { infra: 'ext::x' } }), 'server', opts), /originPins\.infra/);
  assert.throws(() => assertStartupConfig(mergeConfig({ ...filled, originPins: { 'private-notes': 'https://github.com/x/y.git' } }), 'server', opts), /originPins \(a forbidden/);
  assert.throws(() => assertStartupConfig(mergeConfig({ ...filled, originPins: ['x'] }), 'server', opts), /originPins/);
  assert.throws(() => assertStartupConfig(mergeConfig({ ...filled, usage: { ...TEST_CONFIG.usage, originUrl: 'ext::x' } }), 'server', opts), /usage\.originUrl/);
});

test('origin pinning: the server checks a project checkout against its pin on every fetch and ls-remote', async (t) => {
  const { startTestStack } = await import('./stack.mjs');
  const { callMcpTool } = await import('./fakes.mjs');
  const pins = {};
  let remotes = null;
  const stack = await startTestStack({
    serverConfig: ({ remotesDir }) => {
      remotes = remotesDir;
      return { originPins: pins };
    },
  });
  t.after(() => stack.cleanup());
  const clone = path.join(stack.infra.projectsDir, 'web-portal');
  const wt = path.join(stack.dir, 'wt-pin');
  git(clone, ['worktree', 'add', '-q', '-b', 't3/pin-check', wt, 'origin/main']);
  git(wt, ['push', '-q', 'origin', 't3/pin-check']);
  const status = () => callMcpTool({
    port: stack.port,
    token: stack.grokToken,
    tool: 't3_git_status',
    args: { project: 'web-portal', branch: 't3/pin-check' },
  });

  // A ledgered build, so t3_wake_context has a git status to compute.
  const started = await callMcpTool({
    port: stack.port,
    token: stack.grokToken,
    tool: 't3_thread_start',
    args: {
      project: 'web-portal', branch: 't3/pin-wake', baseRef: 'origin/main', role: 'worker', provider: 'antigravity',
      model: 'gemini-4-neon', title: 'Pin wake check', message: 'Check the pin.', idempotencyKey: 'idem-pin-wake',
      seatReason: 'Test origin pin on wake context',
    },
  });
  assert.equal(started.isError, false, JSON.stringify(started.data));

  // A wrong pin: both calls fail with GIT_REMOTE_CHANGED instead of reading the branch as unpushed.
  pins['web-portal'] = path.join(remotes, 'somewhere-else.git');
  const wrong = await status();
  assert.equal(wrong.isError, true, JSON.stringify(wrong.data));
  assert.equal(wrong.data.code, 'GIT_REMOTE_CHANGED');
  const wake = await callMcpTool({ port: stack.port, token: stack.grokToken, tool: 't3_wake_context', args: { branch: 't3/pin-wake' } });
  assert.equal(wake.isError, true, JSON.stringify(wake.data));
  assert.equal(wake.data.code, 'GIT_REMOTE_CHANGED');
  // The right pin: origin is read.
  pins['web-portal'] = git(clone, ['remote', 'get-url', 'origin']);
  const right = await status();
  assert.equal(right.isError, false, JSON.stringify(right.data));
  assert.match(String(right.data.originSha), /^[0-9a-f]{40}$/);
  const wakeOk = await callMcpTool({ port: stack.port, token: stack.grokToken, tool: 't3_wake_context', args: { branch: 't3/pin-wake' } });
  assert.equal(wakeOk.isError, false, JSON.stringify(wakeOk.data));
});

test('origin pinning: a usage checkout that fails its pin gives no seat readings, not stale local ones', async (t) => {
  const { SeatManager } = await import('../src/seats.mjs');
  const { writeUsageCommits } = await import('./fakes.mjs');
  const dir = makeTempDir('usage-pin-');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { barePath, clonePath } = initBareAndClone(dir, 'usage');
  const now = new Date('2026-12-07T15:00:00Z');
  const later = new Date(now.getTime() + 3 * 3600_000).toISOString();
  writeUsageCommits(barePath, dir, {
    primary: { status: 'ok', time: now.toISOString(), windows: [{ label: '5-hour limit', percentUsed: 10, resetsAt: later }, { label: 'Weekly · all models', percentUsed: 10, resetsAt: later }] },
    reserve: null,
    apiSpend: null,
  });
  const read = async (originUrl) => {
    const seats = new SeatManager({ usageRepoDir: clonePath, usage: { ...TEST_CONFIG.usage, originUrl }, stateDir: path.join(dir, 'state'), fetchEveryMs: 0, now: () => now });
    return seats.readUsage({ forceFetch: true, nowDate: now });
  };
  const good = await read(barePath);
  assert.equal(good.primary.ok, true, JSON.stringify(good.primary));
  // The local origin/main still holds a fresh reading, but the pin fails: nothing is read from it.
  const bad = await read(path.join(dir, 'remotes', 'other.git'));
  assert.equal(bad.primary.ok, false);
  assert.equal(bad.fetchError, 'usage repository fetch failed');
});

test('text fences: a branch or base ref naming a forbidden repo is refused even when the relay denylist misses it', async (t) => {
  const { startTestStack } = await import('./stack.mjs');
  const { callMcpTool } = await import('./fakes.mjs');
  const stack = await startTestStack();
  t.after(() => stack.cleanup());
  for (const [branch, baseRef] of [['t3/private-notes-sync', 'origin/main'], ['t3/sync-docs', 'origin/t3/private-notes']]) {
    const res = await callMcpTool({
      port: stack.port,
      token: stack.grokToken,
      tool: 't3_thread_start',
      args: {
        project: 'infra', branch, baseRef, role: 'worker', provider: 'antigravity', model: 'gemini-4-neon',
        title: 'Sync', message: 'Sync the docs.', idempotencyKey: `idem-fence-${branch.length}-${baseRef.length}`,
        seatReason: 'Test branch fence',
      },
    });
    assert.equal(res.isError, true, JSON.stringify(res.data));
    assert.equal(res.data.code, 'FORBIDDEN_PROJECT_FENCE', `${branch} ${baseRef}: ${JSON.stringify(res.data)}`);
  }
});
