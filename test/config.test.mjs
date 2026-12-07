// Config loading, startup refusal on placeholders, fence policy compilation, and fail-closed defaults.
import './clean-env.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { assertStartupConfig, loadConfig, mergeConfig, normalizeProviders } from '../src/config.mjs';
import { assertPromptFences, configureFences, hasProtectedDirPath, repoScope, verifySparseCheckoutRules } from '../src/fences.mjs';
import { NotifyWatcher } from '../src/notify.mjs';
import { verifyTailscaleCapHeader } from '../src/server.mjs';
import { TEST_CONFIG, TEST_POLICY } from './test-config.mjs';
import { makeTempDir } from './fakes.mjs';

const EXAMPLE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../config.example.json');

test('config.example.json loads but is refused at startup until every placeholder is filled', () => {
  const cfg = loadConfig(EXAMPLE);
  assert.throws(() => assertStartupConfig(cfg, 'server'), (e) => e.exitCode === 78 && /allowedHosts/.test(e.message) && /tailscaleCap/.test(e.message));
  assert.throws(() => assertStartupConfig(cfg, 'relay'), (e) => e.exitCode === 78 && /jobboard\.url/.test(e.message));
  // The example's provider map has placeholder ids, so it must be replaced, not used as is.
  assert.throws(() => normalizeProviders(cfg.providers), /invalid provider entry/);
  const filled = {
    ...TEST_CONFIG, policyFile: '/x/policy.json', projectsDir: '/x', usageRepoDir: '/x/usage', ghReadBin: '/x/gh-read', ghPrBin: '/x/gh-pr',
    t3Bin: '/x/t3', tailscaleBin: '/x/tailscale',
  };
  assert.equal(assertStartupConfig(mergeConfig(filled), 'server', { checkUsageRepo: false }), true);
  // The usage checkout must be a readable git checkout, and every path must be absolute.
  assert.throws(() => assertStartupConfig(mergeConfig(filled), 'server'), /usageRepoDir \(not a readable git checkout\)/);
  assert.throws(() => assertStartupConfig(mergeConfig({ ...filled, t3Bin: 't3' }), 'server', { checkUsageRepo: false }), /t3Bin \(must be an absolute path\)/);
});

test('defaults fail closed: no hosts, no capability, no job board url, zero spend caps', () => {
  const cfg = mergeConfig({});
  assert.deepEqual(cfg.allowedHosts, []);
  assert.equal(cfg.tailscaleCap, null);
  assert.equal(cfg.jobboard.url, null);
  assert.deepEqual(cfg.spendCaps, { anthropicUsd: 0, xaiUsd: 0 });
  assert.equal(verifyTailscaleCapHeader(JSON.stringify({ 'x/cap': [{ role: 'build-manager' }] }), null).ok, false);
  assert.equal(verifyTailscaleCapHeader(JSON.stringify({ 'x/cap': [{ role: 'build-manager' }] }), 'x/cap').ok, true);
  assert.equal(verifyTailscaleCapHeader(JSON.stringify({ 'x/cap': [{ role: 'other' }] }), 'x/cap').ok, false);
});

test('notify tripwire stays locked down while the bot host prefix or tag is unset', async () => {
  const dir = makeTempDir('tripwire-');
  try {
    const watcher = new NotifyWatcher({
      ledger: { stateDir: dir },
      seats: null,
      audit: { write: () => {} },
      relay: null,
      stateDir: dir,
      execTailscale: async () => ({ Peer: {} }),
    });
    const res = await watcher.tickTailscale();
    assert.equal(res.lockdown, true);
    assert.equal(watcher.getLockdownState().reason, 'TRIPWIRE_UNCONFIGURED');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('fence policy compiles forbidden repos, protected dirs, ports and production scope from config', () => {
  try {
    configureFences({
      forbiddenProjects: ['secret-repo'],
      productionRepos: ['shop'],
      protectedDirs: { docs: ['hr'] },
      forbiddenPortRanges: [[7000, 7001]],
    });
    assert.throws(() => assertPromptFences('read secret-repo/README'), (e) => e.code === 'FORBIDDEN_PROJECT_FENCE');
    assert.throws(() => assertPromptFences('open docs/hr/x.md'), (e) => e.code === 'PROTECTED_DIR_FENCE');
    assert.throws(() => assertPromptFences('curl http://192.0.2.1:7001/'), (e) => e.code === 'FORBIDDEN_PORT_FENCE');
    assert.doesNotThrow(() => assertPromptFences('talk to HR about it; call port 7002'));
    assert.equal(repoScope('shop'), 'production');
    assert.equal(repoScope('docs'), 'internal');
    assert.equal(hasProtectedDirPath('docs', ['a/b.md', 'hr/x.md']), 'hr/x.md');
    assert.equal(hasProtectedDirPath('other', ['hr/x.md']), null);
    assert.equal(verifySparseCheckoutRules({ project: 'docs', worktreeConfig: 'true', sparseEnabled: 'true', rulesText: '/*\n!/hr/\n' }).ok, true);
    assert.equal(verifySparseCheckoutRules({ project: 'docs', worktreeConfig: 'true', sparseEnabled: 'true', rulesText: '/*\n' }).ok, false);
    // An empty policy leaves only the built-in fences.
    configureFences({});
    assert.doesNotThrow(() => assertPromptFences('read secret-repo/README and docs/hr/x.md on :7001'));
  } finally {
    configureFences(TEST_POLICY);
  }
});

test('guard folds NFKC and zero-width characters, and scrub removes zero-width characters first', async () => {
  const { checkText, scrub } = await import('../src/shared.mjs');
  const token = `ghp_${'A1b2C3d4'.repeat(4)}`;
  const zw = `${token.slice(0, 6)}\u200B${token.slice(6)}`;
  const wide = token.replace(/A/g, '\uFF21');
  assert.ok(checkText(zw, []));
  assert.ok(checkText(wide, []));
  assert.ok(checkText('ping Acme\u200BWidget\u200BCorp today', ['AcmeWidgetCorp']));
  assert.ok(checkText('ping \uFF21cmeWidgetCorp today', ['AcmeWidgetCorp']));
  assert.equal(checkText('plain text', ['AcmeWidgetCorp']), null);
  assert.equal(scrub(`key ${zw} end`).includes('ghp_'), false);
});

test('startup refuses nested placeholders, bad usage refs and invalid fence policy', () => {
  const good = mergeConfig({
    ...TEST_CONFIG, policyFile: '/x/policy.json', projectsDir: '/x', usageRepoDir: '/x/usage', ghReadBin: '/x/r', ghPrBin: '/x/p',
    t3Bin: '/x/t3', tailscaleBin: '/x/tailscale',
  });
  const opts = { checkUsageRepo: false };
  assert.throws(() => assertStartupConfig({ ...good, jobboard: { ...good.jobboard, alertRepo: '<repo>' } }, 'server', opts), /jobboard\.alertRepo is a placeholder/);
  assert.throws(() => assertStartupConfig({ ...good, usage: { ...good.usage, ref: '--upload-pack=x' } }, 'server', opts), /usage\.ref/);
  assert.throws(
    () => assertStartupConfig({ ...good, policy: { protectedDirs: { docs: ['a/b'] } } }, 'server', { compilePolicy: configureFences, checkUsageRepo: false }),
    /policy \(/,
  );
  assert.throws(
    () => assertStartupConfig({ ...good, policy: { freeze: { refPattern: '.*' } } }, 'server', { compilePolicy: configureFences, checkUsageRepo: false }),
    /matches empty text/,
  );
  configureFences(TEST_POLICY);
  assert.throws(() => assertStartupConfig({ ...good, jobboard: { ...good.jobboard, url: 'http://203.0.113.5/mcp' } }, 'relay'), /jobboard\.url/);
  assert.equal(assertStartupConfig({ ...good, jobboard: { ...good.jobboard, url: 'https://board.example.com/mcp' } }, 'relay'), true);
});

test('a usage ref that could be read as a git option makes readings unreadable instead of reaching git', async () => {
  const { SeatManager } = await import('../src/seats.mjs');
  const calls = [];
  const seats = new SeatManager({
    usage: { ref: '-x', primaryFile: '--output=/tmp/x' },
    execGit: async (args) => { calls.push(args); return { stdout: '' }; },
  });
  const usage = await seats.readUsage({ forceFetch: true });
  assert.equal(calls.length, 0);
  assert.equal(usage.primary.ok, false);
});

test('a poster token can call read tools but never write tools', async (t) => {
  const { createGrokMcpServer } = await import('../src/server.mjs');
  const { issueGrokToken } = await import('../src/token-admin.mjs');
  const { callMcpTool } = await import('./fakes.mjs');
  const dir = makeTempDir('poster-');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const tokensFile = path.join(dir, 'tokens.json');
  const { token } = issueGrokToken({ file: tokensFile, caller: 'viewer', role: 'poster' });
  const relay = {
    healthCheck: async () => ({ ok: true, denylistLoaded: true }),
    guardOutboundStrings: async (items) => items,
    assertInboundClean: async () => true,
  };
  const app = createGrokMcpServer({ ...TEST_CONFIG, tokensFile, stateDir: path.join(dir, 'state'), promptsDir: null, relay, commit: null });
  const addr = await app.listen(0, '127.0.0.1');
  t.after(() => app.close());
  const list = await callMcpTool({ port: addr.port, token, tool: 't3_build_list', args: {} });
  assert.equal(list.isError, false);
  const start = await callMcpTool({
    port: addr.port,
    token,
    tool: 'jb_job_lifecycle',
    args: { action: 'cancel', id: 'j-20260101-000000-abcd' },
  });
  assert.equal(start.isError, true);
  assert.equal(start.data.code, 'ROLE_FORBIDDEN');
});

test('freeze paths or text alone turn the freeze on, and policy lists must be real lists', async () => {
  const { freezeConfigured } = await import('../src/fences.mjs');
  try {
    configureFences({ freeze: { paths: ['services/frozen'] } });
    assert.equal(freezeConfigured(), true);
    configureFences({ freeze: { textPattern: 'release-freeze' } });
    assert.equal(freezeConfigured(), true);
    configureFences({});
    assert.equal(freezeConfigured(), false);
    assert.throws(() => configureFences({ forbiddenProjects: 'secret-repo' }), /forbiddenProjects/);
    assert.throws(() => configureFences({ freeze: ['x'] }), /freeze/);
    assert.throws(() => configureFences({ protectedDirs: { docs: ['  '] } }), /protectedDirs/);
  } finally {
    configureFences(TEST_POLICY);
  }
});

test('a worktree whose .git points anywhere but its project\'s .git/worktrees is refused', async () => {
  const { linkedWorktreeProblem } = await import('../src/worktree.mjs');
  const { execFileSync } = await import('node:child_process');
  const dir = makeTempDir('linked-wt-');
  try {
    const proj = path.join(dir, 'proj');
    const run = (cwd, args) => execFileSync('git', args, { cwd, stdio: 'pipe' });
    fs.mkdirSync(proj);
    run(proj, ['init', '-q', '-b', 'main']);
    run(proj, ['-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-q', '--allow-empty', '-m', 'init']);
    const wt = path.join(dir, 'wt');
    run(proj, ['worktree', 'add', '-q', '-b', 't3/x', wt]);
    assert.equal(linkedWorktreeProblem(wt, proj), null);
    assert.match(linkedWorktreeProblem(proj, proj), /inside it/);
    // A fake gitdir inside the worktree, shaped like .git/worktrees/<name>, is not the project's.
    const fake = path.join(wt, '.sub', '.git', 'worktrees', 'x');
    fs.mkdirSync(fake, { recursive: true });
    fs.writeFileSync(path.join(wt, '.git'), `gitdir: ${fake}\n`);
    assert.match(linkedWorktreeProblem(wt, proj), /does not point into the project/);
    fs.rmSync(path.join(wt, '.git'));
    fs.mkdirSync(path.join(wt, '.git'));
    assert.match(linkedWorktreeProblem(wt, proj), /not a linked-worktree file/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a forbidden alert repo, and placeholder relay secret files, are refused at startup', async () => {
  const { assertAllowedProject } = await import('../src/fences.mjs');
  const { createRelayService, RelayStartupError } = await import('../src/relay.mjs');
  const good = mergeConfig({
    ...TEST_CONFIG, policyFile: '/x/policy.json', projectsDir: '/x', usageRepoDir: '/x/usage', ghReadBin: '/x/r', ghPrBin: '/x/p',
    t3Bin: '/x/t3', tailscaleBin: '/x/tailscale',
  });
  const opts = { checkUsageRepo: false, checkProject: assertAllowedProject };
  assert.equal(assertStartupConfig(good, 'server', opts), true);
  assert.throws(
    () => assertStartupConfig({ ...good, jobboard: { ...good.jobboard, alertRepo: 'private-notes' } }, 'server', opts),
    /jobboard\.alertRepo \(a forbidden/,
  );
  const dir = makeTempDir('relay-secrets-');
  try {
    const deny = path.join(dir, 'deny.txt');
    fs.writeFileSync(deny, 'AcmeWidgetCorp\n');
    const wh = path.join(dir, 'webhook.json');
    fs.writeFileSync(wh, JSON.stringify({ url: 'https://...', token: '<token>' }));
    assert.throws(() => createRelayService({ denylistFile: deny, webhookFile: wh, caller: 'build-manager' }),
      (e) => e instanceof RelayStartupError && e.exitCode === 78);
    const tok = path.join(dir, 'jbtoken');
    fs.writeFileSync(tok, '<jobboard-token>\n');
    assert.throws(() => createRelayService({ denylistFile: deny, jbTokenFile: tok, caller: 'build-manager' }),
      (e) => e instanceof RelayStartupError && e.exitCode === 78);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('host paths go back to Grok with the home directory shown as ~', async () => {
  const { displayPath, expandHomePath } = await import('../src/server.mjs');
  assert.equal(displayPath('/srv/home-x/a', '/srv/home-x'), '~/a');
  assert.equal(displayPath('/tmp/a', '/srv/home-x'), '/tmp/a');
  assert.equal(expandHomePath('~/a', '/srv/home-x'), '/srv/home-x/a');
});
