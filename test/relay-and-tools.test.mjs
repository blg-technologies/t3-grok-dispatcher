// Integration tests for t3-grok-relay startup fail-closed (exit 66), webhook wake dedupe/retry/15-per-hour cap,
// scoped job board proxy against an in-memory job board, PR tools (incl. 422 & no-app-repo), notify.mjs reconcilers
// (subagent UNLEDGERED_THREAD_ALERT, Tailscale UNTAGGED_PEER_LOCKDOWN, UNAUTHORIZED_MERGE_ALERT, QUOTA unlock),
// t3_wake_context 1-call bundle, and dispatcher-drain.mjs rollback.
import './clean-env.mjs';
import { relayTestConfig, TEST_CONFIG, withTestConfig } from './test-config.mjs';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { createFakeJobboard } from './fake-jobboard.mjs';
import { drainCallerJobs } from '../bin/dispatcher-drain.mjs';
import { computeEventId, NotifyWatcher as NotifyWatcherRaw } from '../src/notify.mjs';
import { createRelayService as createRelayServiceRaw, loadWebhookConfig } from '../src/relay.mjs';
import { createGrokMcpServer as createGrokMcpServerRaw } from '../src/server.mjs';
import { issueGrokToken } from '../src/token-admin.mjs';
import {
  callMcpTool,
  createFakeGhBinaries,
  createFakeT3Binary,
  git,
  initBareAndClone,
  INVENTED_DENYLIST,
  makeTempDir,
  writeUsageCommits,
} from './fakes.mjs';

const createGrokMcpServer = (cfg) => createGrokMcpServerRaw(withTestConfig(cfg));
const createRelayService = (cfg) => createRelayServiceRaw(relayTestConfig(cfg));
class NotifyWatcher extends NotifyWatcherRaw {
  constructor(opts) {
    super({ botHostPrefix: 'testbot', botTag: 'tag:test-bot', caller: 'build-manager', alertRepo: 'infra', mergeApprovers: ['approver-login'], ...opts });
  }
}

const RELAY_CLI = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../bin/t3-grok-relay.mjs',
);
const MCP_CLI = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../bin/t3-grok-dispatcher.mjs',
);

test('t3-grok-relay and t3-grok-dispatcher exit 66 fail-closed when denylist.txt is missing or empty, and enforce check_text + webhook_wake caps', async (t) => {
  const dir = makeTempDir('relay-failclosed-');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  // Config files for the two daemons (invented values; the relay never reaches the job board here).
  const relayCfgFile = path.join(dir, 'relay-config.json');
  fs.writeFileSync(relayCfgFile, JSON.stringify({
    jobboard: { url: 'http://127.0.0.1:9/mcp', caller: 'build-manager' },
    policy: TEST_CONFIG.policy,
  }));

  // 1. Missing denylist -> exit 66.
  const missingRes = spawnSync(process.execPath, [RELAY_CLI], {
    encoding: 'utf8',
    env: {
      ...process.env,
      T3_DISPATCHER_CONFIG: relayCfgFile,
      GROK_RELAY_DENYLIST_FILE: path.join(dir, 'nonexistent.txt'),
      GROK_RELAY_SOCK: path.join(dir, 'r1.sock'),
    },
  });
  assert.equal(missingRes.status, 66);

  // 2. Empty/comments-only denylist -> exit 66.
  const emptyDeny = path.join(dir, 'empty-denylist.txt');
  fs.writeFileSync(emptyDeny, '# comment only\n   \n');
  const emptyRes = spawnSync(process.execPath, [RELAY_CLI], {
    encoding: 'utf8',
    env: {
      ...process.env,
      T3_DISPATCHER_CONFIG: relayCfgFile,
      GROK_RELAY_DENYLIST_FILE: emptyDeny,
      GROK_RELAY_SOCK: path.join(dir, 'r2.sock'),
    },
  });
  assert.equal(emptyRes.status, 66);

  // 3. t3-grok-dispatcher daemon fails closed at startup if the relay socket is absent: exit 69 (systemd retries it; 66 is
  //    kept for a relay whose denylist is not loaded, which no restart can fix). The startup config check needs a
  //    readable usage checkout, so point usageRepoDir at a temp one.
  const mcpUsage = path.join(dir, 'mcp-usage');
  execFileSync('git', ['init', '-q', mcpUsage]);
  const mcpCfgFile = path.join(dir, 'mcp-config.json');
  fs.writeFileSync(mcpCfgFile, JSON.stringify({
    ...TEST_CONFIG,
    port: 18788,
    policyFile: path.join(dir, 'policy.json'),
    projectsDir: dir,
    usageRepoDir: mcpUsage,
    t3Bin: '/usr/bin/t3',
    tailscaleBin: '/usr/bin/tailscale',
    ghReadBin: path.join(dir, 'gh-read'),
    ghPrBin: path.join(dir, 'gh-pr'),
    stateDir: path.join(dir, 'mcp-state'),
    tokensFile: path.join(dir, 'mcp-tokens.json'),
    relaySocketPath: path.join(dir, 'missing-relay.sock'),
    // A real account other than the test's own, so the worker isolation check passes on this private temp tree.
    workerUser: 'nobody',
  }));
  const mcpNoRelay = spawnSync(process.execPath, [MCP_CLI], {
    encoding: 'utf8',
    env: { ...process.env, T3_DISPATCHER_CONFIG: mcpCfgFile },
  });
  assert.equal(mcpNoRelay.status, 69, mcpNoRelay.stderr);
  assert.match(mcpNoRelay.stderr, /relay health check failed/);

  // 3b. Both daemons refuse to start (exit 78) while config.example.json placeholders are still in place.
  const exampleCfg = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../config.example.json');
  const mcpPlaceholder = spawnSync(process.execPath, [MCP_CLI], {
    encoding: 'utf8',
    env: { ...process.env, T3_DISPATCHER_CONFIG: exampleCfg },
  });
  assert.equal(mcpPlaceholder.status, 78);
  const relayPlaceholder = spawnSync(process.execPath, [RELAY_CLI], {
    encoding: 'utf8',
    env: { ...process.env, T3_DISPATCHER_CONFIG: exampleCfg, GROK_RELAY_SOCK: path.join(dir, 'r3.sock') },
  });
  assert.equal(relayPlaceholder.status, 78);
  const mcpNoConfig = spawnSync(process.execPath, [MCP_CLI], {
    encoding: 'utf8',
    env: { ...process.env, T3_DISPATCHER_CONFIG: path.join(dir, 'absent.json') },
  });
  assert.equal(mcpNoConfig.status, 78);

  // 4. check_text 30/min cap & webhook_wake schema, retry-without-double-counting, and 15/hr cap.
  const denyFile = path.join(dir, 'denylist.txt');
  fs.writeFileSync(denyFile, INVENTED_DENYLIST.join('\n') + '\n');

  const receivedWebhooks = [];
  let nextWebhookStatus = 200;
  let nextWebhookBody = 'ok';
  const webhookServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    receivedWebhooks.push({
      auth: req.headers.authorization,
      body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
    });
    res.writeHead(nextWebhookStatus, { 'content-type': 'text/plain' });
    res.end(nextWebhookBody);
  });
  await new Promise((r) => webhookServer.listen(0, '127.0.0.1', r));
  t.after(() => webhookServer.close());

  const webhookFile = path.join(dir, 'webhook.json');
  fs.writeFileSync(webhookFile, JSON.stringify({
    url: `http://127.0.0.1:${webhookServer.address().port}/wake`,
    token: 'wh_ephemeralRoutineTriggerToken',
  }));

  const relay = createRelayService({
    denylistFile: denyFile,
    webhookFile,
    allowLoopbackHttpWebhook: true,
    checkTextCapPerMin: 5,
    webhookCapPerHour: 3,
  });

  // 5 check_text calls pass; 6th fails closed with RATE_LIMIT_RELAY_CHECK_TEXT.
  for (let i = 0; i < 5; i++) {
    const r = await relay.handleRequest({ action: 'check_text', text: `clean-${i}` });
    assert.equal(r.ok, true);
  }
  const sixth = await relay.handleRequest({ action: 'check_text', text: 'clean-6' });
  assert.equal(sixth.ok, false);
  assert.equal(sixth.kind, 'rate_limit');

  // Extra attacker-influenced field in webhook_wake is rejected!
  const id1 = computeEventId({ event: 'ci.failed', headSha: 'abc' });
  const badEnvelope = await relay.handleRequest({
    action: 'webhook_wake',
    payload: {
      eventId: id1,
      event: 'ci.failed',
      buildId: 'b-20261207-01',
      at: '2026-12-07T18:00:00Z',
      branch: 'attacker-injected-string',
    },
  });
  assert.equal(badEnvelope.ok, false);
  assert.equal(receivedWebhooks.length, 0);

  // First wake fails 502 -> marked retrying; retry with same eventId succeeds 200 and counts as ONE logical wake;
  // third submission of same eventId is deduped (0 extra HTTP calls)!
  nextWebhookStatus = 502;
  const try1 = await relay.handleRequest({
    action: 'webhook_wake',
    payload: { eventId: id1, event: 'ci.failed', buildId: 'b-20261207-01', at: '2026-12-07T18:00:00Z' },
  });
  assert.equal(try1.ok, false);
  assert.equal(try1.status, 'retrying');
  assert.equal(relay.getWakeStats().logicalWakesInWindow, 1);

  nextWebhookStatus = 200;
  const try2 = await relay.handleRequest({
    action: 'webhook_wake',
    payload: { eventId: id1, event: 'ci.failed', buildId: 'b-20261207-01', at: '2026-12-07T18:00:00Z' },
  });
  assert.equal(try2.ok, true);
  assert.equal(try2.status, 'delivered');
  assert.equal(relay.getWakeStats().logicalWakesInWindow, 1);
  assert.deepEqual(Object.keys(receivedWebhooks[1].body).sort(), ['at', 'buildId', 'event', 'eventId']);

  const try3 = await relay.handleRequest({
    action: 'webhook_wake',
    payload: { eventId: id1, event: 'ci.failed', buildId: 'b-20261207-01', at: '2026-12-07T18:00:00Z' },
  });
  assert.equal(try3.ok, true);
  assert.equal(try3.status, 'deduped');
  assert.equal(receivedWebhooks.length, 2);

  // Platform 429 "Automation run rate limit exceeded" is dropped without retry; 4th distinct wake hits 3/hr cap.
  nextWebhookStatus = 429;
  nextWebhookBody = 'Automation run rate limit exceeded';
  const id2 = computeEventId({ event: 'ci.passed', headSha: 'def' });
  const plat429 = await relay.handleRequest({
    action: 'webhook_wake',
    payload: { eventId: id2, event: 'ci.passed', buildId: 'b-20261207-01', at: '2026-12-07T18:01:00Z' },
  });
  assert.equal(plat429.status, 'dropped_platform_rate_limit');

  nextWebhookStatus = 200;
  nextWebhookBody = 'ok';
  const id3 = computeEventId({ event: 'thread.completed', threadId: 't3' });
  const w3 = await relay.handleRequest({
    action: 'webhook_wake',
    payload: { eventId: id3, event: 'thread.completed', buildId: 'b-20261207-01', at: '2026-12-07T18:02:00Z' },
  });
  assert.equal(w3.status, 'delivered');

  const id4 = computeEventId({ event: 'thread.waiting', threadId: 't4' });
  const w4 = await relay.handleRequest({
    action: 'webhook_wake',
    payload: { eventId: id4, event: 'thread.waiting', buildId: 'b-20261207-01', at: '2026-12-07T18:03:00Z' },
  });
  assert.equal(w4.ok, false);
  assert.equal(w4.error, 'RATE_LIMIT_WEBHOOK_15_PER_HOUR');
});

test('scoped jobboard tools, PR open/422/no-app-repo, notify reconcilers (subagent, Tailscale lockdown, merge alert), wake_context, and rollback drain', async (t) => {
  const dir = makeTempDir('grok-e2e-');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  let clock = new Date('2026-12-07T17:00:00Z');

  // 1. Spin up an in-memory fake job board.
  const jbDenyFile = path.join(dir, 'denylist.txt');
  fs.writeFileSync(jbDenyFile, INVENTED_DENYLIST.join('\n') + '\n');
  const callerToken = 'fake-board-token-build-manager';
  const jb = createFakeJobboard({
    tokens: { [callerToken]: 'build-manager' },
    now: () => clock,
  });
  await new Promise((r) => jb.httpServer.listen(0, '127.0.0.1', r));
  t.after(() => jb.httpServer.close());
  const jbUrl = `http://127.0.0.1:${jb.httpServer.address().port}/mcp`;

  // Seed jobs on the board as `poster-a` / `inbox`:
  // - a private job (must NEVER appear in jb_list_jobs or jb_job_status!)
  // - a private-notes job (must NEVER appear!)
  // - a other-worker job (must NOT be claimable or cancellable by build-manager!)
  // - a Approver inbox Revise job aimed at build-manager (must trigger job.revise_queued, be claimable, NOT cancellable!)
  const privJob = await jb.store.post({
    title: 'Private Archive intake summary',
    target: 'poster-a',
    brief: 'Contains AcmeWidgetCorp private details.',
    private: true,
  }, 'poster-a');
  const privateNotesJob = await jb.store.post({
    title: 'Sync notes',
    target: 'build-manager',
    repo: 'private-notes',
    brief: 'Should never be visible to Grok.',
  }, 'poster-a');
  const otherTargetJob = await jb.store.post({
    title: 'T3 job for other-worker checker',
    target: 'other-worker',
    repo: 'infra',
    brief: 'Run checker task directly.',
  }, 'poster-a');
  const approverReviseJob = await jb.store.post({
    title: 'Revise web-portal#88 - fix edge case',
    target: 'build-manager',
    repo: 'web-portal',
    model: 'gemini-carbon',
    brief: 'PR: https://github.com/example-org/web-portal/pull/88\nBranch: t3/portal-fix\nChanges requested by Approver: add null check.',
  }, 'inbox');

  // 2. Spin up webhook sink, t3-grok-relay, and t3-grok-dispatcher.
  const wakes = [];
  const whServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    wakes.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    res.writeHead(200);
    res.end('ok');
  });
  await new Promise((r) => whServer.listen(0, '127.0.0.1', r));
  t.after(() => whServer.close());

  const whFile = path.join(dir, 'webhook.json');
  fs.writeFileSync(whFile, JSON.stringify({ url: `http://127.0.0.1:${whServer.address().port}/wake`, token: 'wh_key' }));
  const jbTokFile = path.join(dir, 'jobboard-token');
  fs.writeFileSync(jbTokFile, callerToken + '\n');

  const relaySock = path.join(dir, 'relay.sock');
  const relaySvc = createRelayService({
    denylistFile: jbDenyFile,
    webhookFile: whFile,
    jbTokenFile: jbTokFile,
    jbUrl,
    allowLoopbackHttpWebhook: true,
    now: () => clock.getTime(),
  });
  const relayServer = relaySvc.createSocketServer();
  await new Promise((r) => relayServer.listen(relaySock, r));
  t.after(() => relayServer.close());

  const infra = initBareAndClone(dir, 'infra');
  const portal = initBareAndClone(dir, 'web-portal');
  initBareAndClone(dir, 'no-app-repo');
  const futureReset = '2026-12-07T23:00:00Z';
  writeUsageCommits(infra.barePath, dir, {
    primary: { status: 'ok', time: clock.toISOString(), plan: 'Primary', windows: [{ label: 'Weekly · all models', percentUsed: 25, resetsAt: futureReset }] },
    reserve: { status: 'ok', time: clock.toISOString(), plan: 'Reserve', windows: [{ label: 'Weekly · all models', percentUsed: 30, resetsAt: futureReset }] },
  });

  const policyFile = path.join(dir, 'policy.json');
  fs.writeFileSync(policyFile, JSON.stringify({ limits: { providers: { allowedDrivers: ['claudeAgent', 'antigravity', 'grok', 'codex'] } } }));
  const mcpTokensFile = path.join(dir, 'mcp-tokens.json');
  const { token: grokToken } = issueGrokToken({ file: mcpTokensFile, caller: 'grok' });

  const fakeT3 = createFakeT3Binary(dir);
  const fakeGh = createFakeGhBinaries(dir);

  let fakeTailscaleStatus = {
    Peer: {
      'nodekey:1': { HostName: 'testbot-prod', DNSName: 'testbot-prod.tailnet.invalid.', Tags: ['tag:test-bot'] },
    },
  };

  const mcpApp = createGrokMcpServer({
    projectsDir: infra.projectsDir,
    usageRepoDir: infra.clonePath,
    policyFile,
    tokensFile: mcpTokensFile,
    stateDir: path.join(dir, 'state'),
    auditFile: path.join(dir, 'audit.jsonl'),
    promptsDir: path.join(dir, 'prompts'),
    t3Bin: fakeT3.binPath,
    ghReadBin: fakeGh.ghReadBin,
    ghPrBin: fakeGh.ghPrBin,
    relaySocketPath: relaySock,
    seatFetchEveryMs: 0,
    execTailscale: async () => fakeTailscaleStatus,
    now: () => clock,
  });
  const addr = await mcpApp.listen(0, '127.0.0.1');
  t.after(() => mcpApp.close());

  // 3. Test jb_list_jobs & jb_job_status isolation: private and private-notes jobs are omitted/refused!
  const listRes = await callMcpTool({ port: addr.port, token: grokToken, tool: 'jb_list_jobs', args: { status: 'open' } });
  assert.equal(listRes.isError, false);
  const listedIds = listRes.data.jobs.map((j) => j.id);
  assert.equal(listedIds.includes(privJob.id), false);
  assert.equal(listedIds.includes(privateNotesJob.id), false);
  assert.equal(listedIds.includes(approverReviseJob.id), true);

  const readPriv = await callMcpTool({ port: addr.port, token: grokToken, tool: 'jb_job_status', args: { id: privJob.id } });
  assert.equal(readPriv.isError, true);

  const readClientNotes = await callMcpTool({ port: addr.port, token: grokToken, tool: 'jb_job_status', args: { id: privateNotesJob.id } });
  assert.equal(readClientNotes.isError, true);

  // Refuses claiming other-worker job, and refuses cancelling inbox-posted Approver Revise job!
  const claimOther = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: { action: 'claim', id: otherTargetJob.id },
  });
  assert.equal(claimOther.isError, true);

  const cancelApproverJob = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: { action: 'cancel', id: approverReviseJob.id, reason: 'try cancel Approver job' },
  });
  assert.equal(cancelApproverJob.isError, true);

  // Post tracking job -> stays open while build runs; verify server-enforced scope=production on web-portal even if caller spoofs scope=internal!
  const tracking = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: {
      action: 'post_tracking',
      title: 'Build portal fix',
      brief: 'Execute portal fix on T3 and run cross-family review.',
      repo: 'web-portal',
      model: 'gemini-carbon',
    },
  });
  assert.equal(tracking.isError, false, JSON.stringify(tracking.data));

  // notify.tickReviseJobs ignores Grok's own open tracking job and wakes ONLY on Approver's Revise job!
  const reviseWakes = await mcpApp.notify.tickReviseJobs();
  assert.equal(reviseWakes.length, 1);
  assert.equal(wakes[wakes.length - 1].event, 'job.revise_queued');

  const wakeCtx = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_wake_context',
    args: { eventId: reviseWakes[0].eventId },
  });
  assert.equal(wakeCtx.isError, false);
  assert.equal(wakeCtx.data.event.event, 'job.revise_queued');
  assert.equal(wakeCtx.data.reviseJob.id, approverReviseJob.id);

  // 4. Full worker -> HANDOFF check -> PR open (422 + 201 + no-app-repo) -> Ready for Approver scope verification!
  const started = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_thread_start',
    args: {
      project: 'web-portal',
      branch: 't3/portal-fix',
      baseRef: 'origin/main',
      role: 'worker',
      provider: 'antigravity',
      model: 'gemini-4-carbon',
      title: 'Fix portal edge case',
      message: 'Implement fix and tests.',
      idempotencyKey: 'idem-portal-start-1',
      seatReason: 'Carbon build',
      jobId: tracking.data.id,
    },
  });
  assert.equal(started.isError, false);

  // Commit HANDOFF.md in worktree and push -> t3_gh_pr_open MUST refuse while HANDOFF.md is present!
  fs.writeFileSync(path.join(started.data.worktreePath, 'HANDOFF.md'), '# wip\n');
  git(started.data.worktreePath, ['add', 'HANDOFF.md']);
  git(started.data.worktreePath, ['-c', 'user.name=w', '-c', 'user.email=w@example.com', 'commit', '-q', '-m', 'wip']);
  git(started.data.worktreePath, ['push', '-q', 'origin', 't3/portal-fix']);

  const prWithHandoff = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_gh_pr_open',
    args: {
      repo: 'web-portal',
      branch: 't3/portal-fix',
      title: 'Fix portal',
      body: 'Draft PR',
      idempotencyKey: 'idem-pr-handoff',
    },
  });
  assert.equal(prWithHandoff.isError, true);
  assert.equal(prWithHandoff.data.code, 'HANDOFF_PRESENT');

  // Remove HANDOFF.md and push final commit.
  git(started.data.worktreePath, ['rm', '-q', 'HANDOFF.md']);
  fs.writeFileSync(path.join(started.data.worktreePath, 'fix.js'), 'export const ok = true;\n');
  git(started.data.worktreePath, ['add', 'fix.js']);
  git(started.data.worktreePath, ['-c', 'user.name=w', '-c', 'user.email=w@example.com', 'commit', '-q', '-m', 'final build']);
  git(started.data.worktreePath, ['push', '-q', 'origin', 't3/portal-fix']);
  const reviewedSha = git(started.data.worktreePath, ['rev-parse', 'HEAD']);

  // Simulate HTTP 422 draft rejection from gh-pr -> structured 422 object returned!
  fakeGh.setPrMode({ mode: '422' });
  const pr422 = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_gh_pr_open',
    args: {
      repo: 'web-portal',
      branch: 't3/portal-fix',
      title: 'Fix portal',
      body: 'Draft PR body',
      idempotencyKey: 'idem-pr-422',
    },
  });
  assert.equal(pr422.isError, false);
  assert.equal(pr422.data.ok, false);
  assert.equal(pr422.data.httpStatus, 422);
  assert.equal(pr422.data.draftRejected, true);
  assert.equal(pr422.data.headSha, reviewedSha);

  // no-app-repo returns reason: "not-installed".
  const noAppRepoStart = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_thread_start',
    args: {
      project: 'no-app-repo',
      branch: 't3/no-app-test',
      baseRef: 'origin/main',
      role: 'worker',
      provider: 'antigravity',
      model: 'gemini-4-neon',
      title: 'No-app repo test',
      message: 'Check branch handoff.',
      idempotencyKey: 'idem-noapp-1',
      seatReason: 'Neon routine',
    },
  });
  assert.equal(noAppRepoStart.isError, false);
  const solePr = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_gh_pr_open',
    args: {
      repo: 'no-app-repo',
      branch: 't3/no-app-test',
      title: 'No-app repo PR',
      body: 'Body',
      idempotencyKey: 'idem-noapp-pr',
    },
  });
  assert.equal(solePr.data.ok, false);
  assert.equal(solePr.data.reason, 'not-installed');

  // Normal draft PR open on web-portal + reviews/** post-review commit + Ready for Approver scope enforcement!
  fakeGh.setPrMode({ mode: 'ok', nextNumber: 121 });
  const prOk = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_gh_pr_open',
    args: {
      repo: 'web-portal',
      branch: 't3/portal-fix',
      title: 'Fix portal',
      body: 'Draft PR body',
      idempotencyKey: 'idem-pr-ok',
    },
  });
  assert.equal(prOk.data.ok, true);
  assert.equal(prOk.data.prNumber, 121);

  // Mark worker completed and record reviewedSha, then add reviews/ file commit on top of reviewedSha.
  fakeT3.mutateThreads((db) => {
    db.threads[started.data.threadId].status = 'completed';
    db.threads[started.data.threadId].activeRunId = null;
    db.threads[noAppRepoStart.data.threadId].status = 'completed';
    db.threads[noAppRepoStart.data.threadId].activeRunId = null;
  });
  // A cross-family read-only reviewer (Claude reviewing a Gemini build) approves reviewedSha.
  fakeT3.setControl({ initialStatus: 'completed', initialReply: 'Verdict: APPROVE\nNo blockers.' });
  const portalReview = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_thread_start',
    args: {
      project: 'web-portal',
      branch: 't3/review-portal-fix-r1',
      baseRef: 'origin/t3/portal-fix',
      role: 'reviewer',
      provider: 'claudeAgent',
      model: 'claude-opus-5-5',
      title: 'Review portal fix',
      message: 'Review the portal fix read-only.',
      idempotencyKey: 'idem-portal-review-1',
      seatReason: 'Cross-family review',
    },
  });
  fakeT3.setControl({});
  assert.equal(portalReview.isError, false, JSON.stringify(portalReview.data));
  assert.equal(portalReview.data.baseSha, reviewedSha);
  fs.mkdirSync(path.join(started.data.worktreePath, 'reviews'), { recursive: true });
  fs.writeFileSync(path.join(started.data.worktreePath, 'reviews', 'portal-fix.md'), 'Verdict: APPROVE\n');
  git(started.data.worktreePath, ['add', 'reviews/portal-fix.md']);
  git(started.data.worktreePath, ['-c', 'user.name=w', '-c', 'user.email=w@example.com', 'commit', '-q', '-m', 'add review note']);
  git(started.data.worktreePath, ['push', '-q', 'origin', 't3/portal-fix']);
  const finalPortalSha = git(started.data.worktreePath, ['rev-parse', 'HEAD']);

  // Seed open PR #121 with green CI checks matching finalPortalSha.
  const portalFixtures = {
    'repos/example-org/web-portal/pulls/121': {
      number: 121,
      html_url: 'https://github.com/example-org/web-portal/pull/121',
      state: 'open',
      merged: false,
      draft: true,
      head: { ref: 't3/portal-fix', sha: finalPortalSha, repo: { full_name: 'example-org/web-portal' } },
      base: { ref: 'main' },
    },
    [`repos/example-org/web-portal/commits/${finalPortalSha}/check-runs`]: {
      check_runs: [{ name: 'tests', status: 'completed', conclusion: 'success' }],
    },
    'repos/example-org/web-portal/pulls/121/reviews': [],
    'repos/example-org/web-portal/issues/121/comments': [],
    // GitHub's own view of reviewed..head: only the reviews/ file (the Ready gate checks this independently).
    [`repos/example-org/web-portal/compare/${reviewedSha}...${finalPortalSha}`]: {
      status: 'ahead',
      files: [{ filename: 'reviews/portal-fix.md' }],
    },
  };
  fakeGh.setFixtures(portalFixtures);

  await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: { action: 'claim', id: tracking.data.id },
  });

  // Cross-repo spoofing test: posting web-portal#121 Ready summary on a infra job MUST fail closed!
  const infraSpoofJob = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: {
      action: 'post_tracking',
      title: 'Infra tracking job',
      brief: 'Attempt cross-repo Ready spoof.',
      repo: 'infra',
    },
  });
  await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: { action: 'claim', id: infraSpoofJob.data.id },
  });
  const crossRepoDenied = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: {
      action: 'post_result',
      id: infraSpoofJob.data.id,
      status: 'done',
      summary: `Ready for Approver: web-portal#121 (t3/portal-fix @ ${finalPortalSha.slice(0, 12)}) | Scope=internal | checks=green`,
    },
  });
  assert.equal(crossRepoDenied.isError, true);

  // Leading-pipe, leading-scope, whitespace/NFKC/homoglyph/markdown Ready bypass vectors MUST fail closed at both server and relay!
  const canonicalSample = 'Ready for Approver: infra#5 (t3/x @ abcdef1) | ok';
  const bypassVectors = [
    '| Ready for Approver: web-portal#999 (t3/never-reviewed @ ffffffffffff) | checks=green',
    'scope=internal Ready for Approver: web-portal#999 (t3/never-reviewed @ ffffffffffff) | checks=green',
    'scope=internal | Ready for Approver: web-portal#999 (t3/never-reviewed @ ffffffffffff) | checks=green',
    canonicalSample.replaceAll(' ', '\t'),
    canonicalSample.replaceAll(' ', '\n'),
    canonicalSample.replaceAll(' ', '\u00A0'),
    canonicalSample.replaceAll(' ', '\u2003'),
    canonicalSample.replaceAll(' ', '\u2011'),
    'Ready\tfor\tApprover: infra#5 (t3/x @ abcdef1) | ok',
    'Ready\nfor\nApprover: infra#5 (t3/x @ abcdef1) | ok',
    'Ready\u00A0for\u00A0Approver: infra#5 (t3/x @ abcdef1) | ok',
    'Ready\u2003for\u2003Approver: infra#5 (t3/x @ abcdef1) | ok',
    'Ready\u2011for\u2011Approver: infra#5 (t3/x @ abcdef1) | ok',
    'Ready for Approver:\tinfra#5 (t3/x @ abcdef1) | ok',
    'Ready for Approver:\ninfra#5 (t3/x @ abcdef1) | ok',
    'Ready for Approver:\u00A0infra#5 (t3/x @ abcdef1) | ok',
    'Ready for Approver:\u2003infra#5 (t3/x @ abcdef1) | ok',
    'Ready for Approver\uFF1A infra#5 (t3/x @ abcdef1) | ok',
    'R\u0435ady for Approver: infra#5 (t3/x @ abcdef1) | ok',
    '| R\u0435ady for Approver: infra#5 (t3/x @ abcdef1) | ok',
    'scope=internal | R\u0435ady for Approver: infra#5 (t3/x @ abcdef1) | ok',
    'ok \uFF5C R\u0435ady for Approver: infra#5 (t3/x @ abcdef1) | ok',
    'Ready *for* Approver:',
    'Ready *for* Approver: infra#5 (t3/x @ abcdef1) | ok',
    'Ready for Approver**:**',
    'Ready for Approver**:** infra#5 (t3/x @ abcdef1) | ok',
  ];
  clock = new Date(clock.getTime() + 61_000);
  for (let idx = 0; idx < bypassVectors.length; idx++) {
    if (idx > 0 && idx % 10 === 0) {
      clock = new Date(clock.getTime() + 61_000);
    }
    const bypassSummary = bypassVectors[idx];
    const mcpBypass = await callMcpTool({
      port: addr.port,
      token: grokToken,
      tool: 'jb_job_lifecycle',
      args: {
        action: 'post_result',
        id: infraSpoofJob.data.id,
        status: 'done',
        summary: bypassSummary,
      },
    });
    assert.equal(mcpBypass.isError, true, `expected MCP rejection for: ${JSON.stringify(bypassSummary)}`);
    assert.ok(
      [
        'READY_EMBEDDED_FORBIDDEN',
        'READY_NON_ASCII_HEADER_FORBIDDEN',
        'READY_MALFORMED_HEADER',
        'READY_INVALID_CONTROL_CHARS',
      ].includes(mcpBypass.data.code),
      `expected READY_* fence code, got ${mcpBypass.data.code} for ${JSON.stringify(bypassSummary)}`,
    );

    const directRelayBypass = await relaySvc.handleRequest({
      action: 'jb_call',
      op: 'lifecycle',
      args: {
        action: 'post_result',
        id: infraSpoofJob.data.id,
        status: 'done',
        summary: bypassSummary,
      },
    });
    assert.equal(directRelayBypass.ok, false, `expected relay rejection for: ${JSON.stringify(bypassSummary)}`);
  }
  clock = new Date(clock.getTime() + 61_000);

  // Fail infraSpoofJob cleanly so rollback drain assertions below stay exact.
  const finishSpoof = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: { action: 'post_result', id: infraSpoofJob.data.id, status: 'failed', summary: 'Cross-repo spoof test finished' },
  });
  assert.equal(finishSpoof.isError, false, JSON.stringify(finishSpoof));

  // Even when optional `repo` and `branch` are OMITTED on post_result, Ready for Approver parses repo/PR/branch/SHA,
  // verifies build + green CI, and case-insensitively replaces Scope=internal with scope=production near the front!
  // GitHub's compare showing a non-reviews/ file after the reviewed SHA refuses Ready, whatever local git says.
  fakeGh.setFixtures({
    ...portalFixtures,
    [`repos/example-org/web-portal/compare/${reviewedSha}...${finalPortalSha}`]: {
      status: 'ahead',
      files: [{ filename: 'reviews/portal-fix.md' }, { filename: 'fix.js' }],
    },
  });
  const githubDiff = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: {
      action: 'post_result',
      id: tracking.data.id,
      status: 'done',
      summary: `Ready for Approver: web-portal#121 (t3/portal-fix @ ${finalPortalSha.slice(0, 12)}) | checks=green`,
    },
  });
  assert.equal(githubDiff.isError, true);
  assert.equal(githubDiff.data.code, 'READY_PRECONDITION_GITHUB_DIFF');
  fakeGh.setFixtures(portalFixtures);

  // An alert the watcher records while the Ready checks run refuses the post (the row is re-read before posting).
  fakeT3.setControl({ showDelayMs: 400 });
  const changedCall = callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: {
      action: 'post_result',
      id: tracking.data.id,
      status: 'done',
      summary: `Ready for Approver: web-portal#121 (t3/portal-fix @ ${finalPortalSha.slice(0, 12)}) | checks=green`,
    },
  });
  await new Promise((r) => setTimeout(r, 100));
  mcpApp.ledger.updateBuild(started.data.buildId, (b) => { b.unledgeredAlert = 'Needs Owner: test alert raised mid-check'; });
  const changed = await changedCall;
  assert.equal(changed.isError, true);
  assert.equal(changed.data.code, 'READY_PRECONDITION_CHANGED');
  mcpApp.ledger.updateBuild(started.data.buildId, (b) => { delete b.unledgeredAlert; });

  // A send issued while the Ready checks run (every t3 call slowed down) waits for them, then finds the build finished.
  const readyCall = callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: {
      action: 'post_result',
      id: tracking.data.id,
      status: 'done',
      summary: `Ready for Approver: web-portal#121 (t3/portal-fix @ ${finalPortalSha.slice(0, 12)}) | Scope=internal | checks=green | ${'n'.repeat(320)}`,
      links: ['https://github.com/example-org/web-portal/pull/121'],
    },
  });
  await new Promise((r) => setTimeout(r, 100));
  const sendDuringReady = callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_thread_send',
    args: { threadId: started.data.threadId, project: 'web-portal', message: 'Racing change.', idempotencyKey: 'idem-send-during-ready' },
  });
  const [postedReady, racedSend] = await Promise.all([readyCall, sendDuringReady]);
  fakeT3.setControl({});
  assert.equal(racedSend.isError, true, JSON.stringify(racedSend.data));
  assert.equal(racedSend.data.code, 'BUILD_FINISHED');
  assert.equal(postedReady.isError, false, JSON.stringify(postedReady.data));
  assert.match(postedReady.data.summary, /\bscope=production\b/);
  assert.equal(/scope=internal/i.test(postedReady.data.summary), false);
  // Verified scope must sit well ahead of a downstream reader's 360-character slice!
  assert.ok(postedReady.data.summary.indexOf('scope=production') < 140);

  // After the Ready handoff the build is finished: no more sends to its worker, and no second Ready post.
  const sendAfterReady = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_thread_send',
    args: { threadId: started.data.threadId, project: 'web-portal', message: 'One more change.', idempotencyKey: 'idem-send-after-ready' },
  });
  assert.equal(sendAfterReady.isError, true);
  assert.equal(sendAfterReady.data.code, 'BUILD_FINISHED');
  const secondReady = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: {
      action: 'post_result',
      id: tracking.data.id,
      status: 'done',
      summary: `Ready for Approver: web-portal#121 (t3/portal-fix @ ${finalPortalSha.slice(0, 12)}) | checks=green`,
    },
  });
  assert.equal(secondReady.isError, true);
  assert.equal(secondReady.data.code, 'READY_ALREADY_POSTED');
  assert.equal(mcpApp.ledger.findBuild({ buildId: started.data.buildId }).state, 'ready_for_approver');

  // t3_gh_pr_read by prNumber also blocks frozen (feat/demo-freeze) PRs!
  fakeGh.setFixtures({
    'repos/example-org/infra/pulls/999': {
      number: 999,
      html_url: 'https://github.com/example-org/infra/pull/999',
      state: 'open',
      merged: false,
      draft: true,
      head: { ref: 'feat/demo-freeze', sha: '1'.repeat(40) },
      base: { ref: 'main' },
    },
  });
  const frozenPrRead = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_gh_pr_read',
    args: { repo: 'infra', prNumber: 999 },
  });
  assert.equal(frozenPrRead.isError, true);
  assert.equal(frozenPrRead.data.code, 'FREEZE_FENCE');

  // 5. notify.mjs reconcilers:
  //    (a) Unauthorized merge by non-approver-login logs UNAUTHORIZED_MERGE_ALERT (using 2-call pollGithubPrCi).
  fakeGh.setFixtures({
    'repos/example-org/web-portal/pulls/121': {
      number: 121,
      html_url: 'https://github.com/example-org/web-portal/pull/121',
      state: 'closed',
      merged: true,
      draft: false,
      head: { sha: finalPortalSha },
      base: { ref: 'main' },
      merged_by: { login: 'rogue-bot' },
    },
    [`repos/example-org/web-portal/commits/${finalPortalSha}/check-runs`]: {
      check_runs: [{ name: 'tests', status: 'completed', conclusion: 'success' }],
    },
    'repos/example-org/web-portal/pulls/121/reviews': [],
    'repos/example-org/web-portal/issues/121/comments': [{ body: 'Handoff: Ready for Approver' }],
  });
  await mcpApp.notify.tickPrCi({ forceSweep: true });

  //    (b) Subagent child in pendingBackgroundTasks[] logs UNLEDGERED_THREAD_ALERT.
  //    (c) Antigravity QUOTA failure logs QUOTA_HIT -> unlocks claudeAgent_api when Primary >= 90%!
  const quotaBuild = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_thread_start',
    args: {
      project: 'infra',
      branch: 't3/quota-probe',
      baseRef: 'origin/main',
      role: 'worker',
      provider: 'antigravity',
      model: 'gemini-4-carbon',
      title: 'Quota probe',
      message: 'Run step.',
      idempotencyKey: 'idem-quota-probe',
      seatReason: 'Carbon probe',
    },
  });
  assert.equal(quotaBuild.isError, false);

  fakeT3.mutateThreads((db) => {
    db.threads['mcp:child-subagent-99'] = {
      threadId: 'mcp:child-subagent-99',
      project: infra.clonePath,
      providerInstanceId: 'claudeAgent_reserve',
      model: 'claude-fable-5-2',
      status: 'running',
      activeRunId: 'run:99',
    };
    db.threads[quotaBuild.data.threadId].pendingBackgroundTasks = [
      { kind: 'subagent', childThreadId: 'mcp:child-subagent-99' },
    ];
    db.threads[quotaBuild.data.threadId].status = 'failed';
    db.threads[quotaBuild.data.threadId].activeRunId = null;
    db.threads[quotaBuild.data.threadId].error = 'RESOURCE_EXHAUSTED: Gemini quota exceeded (HTTP 429 Too Many Requests)';
  });

  await mcpApp.notify.tickThreads();

  const auditLines = fs.readFileSync(path.join(dir, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(auditLines.some((r) => r.alert === 'UNAUTHORIZED_MERGE_ALERT'), true);
  assert.equal(auditLines.some((r) => r.alert === 'UNLEDGERED_THREAD_ALERT' && r.threadId === 'mcp:child-subagent-99'), true);
  assert.equal(auditLines.some((r) => r.alert === 'QUOTA_HIT' && r.provider === 'antigravity'), true);

  // Primary >= 90% AND fresh Antigravity QUOTA logged, but no API spend reading yet: the paid fallback is refused.
  writeUsageCommits(infra.barePath, dir, {
    primary: { status: 'ok', time: clock.toISOString(), plan: 'Primary', windows: [{ label: 'Weekly · all models', percentUsed: 92, resetsAt: futureReset }] },
  });
  const apiNoSpend = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_thread_start',
    args: {
      project: 'infra',
      branch: 't3/api-fallback-nospend',
      baseRef: 'origin/main',
      role: 'worker',
      provider: 'claudeAgent_api',
      model: 'claude-sonnet-5-5',
      title: 'API fallback without a spend reading',
      message: 'Finish scoped step.',
      idempotencyKey: 'idem-api-fallback-nospend',
      seatReason: 'Primary 92% and Gemini hit QUOTA',
    },
  });
  assert.equal(apiNoSpend.isError, true);
  assert.equal(apiNoSpend.data.code, 'STOP_NO_API_SPEND');

  // With a fresh spend reading under the pre-cap as well, the claudeAgent_api fallback IS permitted!
  writeUsageCommits(infra.barePath, dir, {
    apiSpend: { time: clock.toISOString(), anthropicUsd: 12, xaiUsd: 3 },
  });
  const apiAllowed = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 't3_thread_start',
    args: {
      project: 'infra',
      branch: 't3/api-fallback-ok',
      baseRef: 'origin/main',
      role: 'worker',
      provider: 'claudeAgent_api',
      model: 'claude-sonnet-5-5',
      title: 'API fallback after Primary 92% + Gemini quota',
      message: 'Finish scoped step.',
      idempotencyKey: 'idem-api-fallback-ok',
      seatReason: 'Primary 92% and Gemini hit QUOTA',
    },
  });
  assert.equal(apiAllowed.isError, false, JSON.stringify(apiAllowed.data));
  assert.equal(apiAllowed.data.seat, 'api_fallback');

  // 6. Rollback drain proof (dispatcher-drain.mjs):
  //    Advance clock past the 15m post_tracking window (which the earlier tracking + board-alert posts exercised),
  //    then post one open tracking job (postedBy build-manager), claim another, and leave Approver's Revise job open -> drain handles all 3!
  clock = new Date(clock.getTime() + 16 * 60_000);
  const trackOpen = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: { action: 'post_tracking', title: 'Open tracking 1', brief: 'Tracking build 1 on T3.', repo: 'infra' },
  });
  const trackClaimed = await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: { action: 'post_tracking', title: 'Claimed tracking 2', brief: 'Tracking build 2 on T3.', repo: 'infra' },
  });
  await callMcpTool({
    port: addr.port,
    token: grokToken,
    tool: 'jb_job_lifecycle',
    args: { action: 'claim', id: trackClaimed.data.id },
  });

  const drained = await drainCallerJobs({ socketPath: relaySock, log: () => {} });
  assert.deepEqual(drained.cancelledTracking, [trackOpen.data.id]);
  assert.deepEqual(drained.finishedClaimed, [trackClaimed.data.id]);
  assert.deepEqual(drained.drainedRevise, [approverReviseJob.id]);

  // 7. Tailscale untagged testbot peer tripwire -> enters 503 UNTAGGED_PEER_LOCKDOWN!
  fakeTailscaleStatus = {
    Peer: {
      'nodekey:2': { HostName: 'testbot-untagged', DNSName: 'testbot-untagged.tailnet.invalid.', Tags: [] },
    },
  };
  await mcpApp.notify.tickTailscale();

  const lockedCall = await callMcpTool({ port: addr.port, token: grokToken, tool: 't3_whoami' });
  assert.equal(lockedCall.httpStatus, 503);
  const healthzLocked = await fetch(`http://127.0.0.1:${addr.port}/healthz`);
  assert.equal(healthzLocked.status, 503);
});

test('send-and-close EPIPE storm survival, persisted relay stateFile across restart, persisted notify watermark & dedupe, per-event wake debounce, and fail-closed Tailscale status error', async (t) => {
  const dir = makeTempDir('relay-notify-');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  let clock = new Date('2026-12-07T18:00:00Z');
  const denyFile = path.join(dir, 'denylist.txt');
  fs.writeFileSync(denyFile, INVENTED_DENYLIST.join('\n') + '\n');

  // Malformed webhook.json must NEVER echo secret fragments in its error message!
  const badWebhookFile = path.join(dir, 'bad-webhook.json');
  fs.writeFileSync(badWebhookFile, '{"token":"wh_SuperSecretFragmentShouldNotLeak", broken}');
  assert.throws(
    () => loadWebhookConfig(badWebhookFile),
    (err) => err.message === 'malformed webhook config' && !err.message.includes('SuperSecretFragment'),
  );

  // 1. Relay EPIPE storm survival + persisted stateFile across restart.
  const relayStateFile = path.join(dir, 'relay-state.json');
  const sock1 = path.join(dir, 'relay-storm.sock');
  const relay1 = createRelayService({
    denylistFile: denyFile,
    stateFile: relayStateFile,
    checkTextCapPerMin: 60,
    webhookCapPerHour: 2,
    now: () => clock.getTime(),
  });
  const srv1 = relay1.createSocketServer();
  await new Promise((r) => srv1.listen(sock1, r));

  // Fire 40 send-and-destroy socket clients without reading responses -> zero EPIPE crash!
  await Promise.all(
    Array.from({ length: 40 }, (_, i) => new Promise((resolve) => {
      const c = net.createConnection({ path: sock1 }, () => {
        c.write(JSON.stringify({ action: 'check_text', text: `ping-${i}` }) + '\n', () => {
          c.destroy();
          resolve();
        });
      });
      c.on('error', () => resolve());
    })),
  );
  // Wait until the relay has recorded all 40 checks (a fixed 30 ms sleep raced the relay under load).
  for (let waited = 0; waited < 5000; waited += 20) {
    let hits = 0;
    try { hits = JSON.parse(fs.readFileSync(relayStateFile, 'utf8')).checkTextHits.length; } catch { hits = 0; }
    if (hits >= 40) break;
    await new Promise((r) => setTimeout(r, 20));
  }

  // Record 2 logical wakes to saturate webhookCapPerHour=2, then restart createRelayService from relayStateFile!
  const evA = computeEventId({ event: 'ci.passed', headSha: '111' });
  const evB = computeEventId({ event: 'ci.failed', headSha: '222' });
  await relay1.handleRequest({ action: 'webhook_wake', payload: { eventId: evA, event: 'ci.passed', buildId: 'b-20261207-01', at: '2026-12-07T18:00:00Z' } });
  await relay1.handleRequest({ action: 'webhook_wake', payload: { eventId: evB, event: 'ci.failed', buildId: 'b-20261207-01', at: '2026-12-07T18:00:01Z' } });
  await new Promise((r) => srv1.close(r));

  const relay2 = createRelayService({
    denylistFile: denyFile,
    stateFile: relayStateFile,
    checkTextCapPerMin: 45, // 40 hits already recorded in relay-state.json!
    webhookCapPerHour: 2,
    now: () => clock.getTime(),
  });
  assert.equal(relay2.getWakeStats().logicalWakesInWindow, 2);
  const evC = computeEventId({ event: 'thread.waiting', threadId: 't9' });
  const wakeOverCapAfterRestart = await relay2.handleRequest({
    action: 'webhook_wake',
    payload: { eventId: evC, event: 'thread.waiting', buildId: 'b-20261207-01', at: '2026-12-07T18:00:02Z' },
  });
  assert.equal(wakeOverCapAfterRestart.ok, false);
  assert.equal(wakeOverCapAfterRestart.error, 'RATE_LIMIT_WEBHOOK_15_PER_HOUR');

  // Remaining 5 check_text calls pass; 6th hits persisted 45/min cap!
  for (let i = 0; i < 5; i++) {
    const okRes = await relay2.handleRequest({ action: 'check_text', text: `after-${i}` });
    assert.equal(okRes.ok, true);
  }
  const cappedAfterRestart = await relay2.handleRequest({ action: 'check_text', text: 'after-cap' });
  assert.equal(cappedAfterRestart.ok, false);
  assert.equal(cappedAfterRestart.kind, 'rate_limit');

  // 2. NotifyWatcher persisted install watermark ignores historical Reserve/API threads while alerting once on post-watermark ones!
  const sock2 = path.join(dir, 'relay-clean.sock');
  const relayClean = createRelayService({ denylistFile: denyFile, now: () => clock.getTime() });
  const srv2 = relayClean.createSocketServer();
  await new Promise((r) => srv2.listen(sock2, r));
  t.after(() => srv2.close());

  const infra = initBareAndClone(dir, 'infra');
  const fakeT3 = createFakeT3Binary(dir);
  const fakeGh = createFakeGhBinaries(dir);
  const policyFile = path.join(dir, 'policy.json');
  fs.writeFileSync(policyFile, JSON.stringify({ limits: { providers: { allowedDrivers: ['claudeAgent', 'antigravity', 'grok', 'codex'] } } }));
  const tokensFile = path.join(dir, 'tokens.json');
  issueGrokToken({ file: tokensFile, caller: 'grok' });

  // Seed pre-install historical threads (created BEFORE 18:00:00Z watermark) and one post-install unledgered thread (18:05:00Z).
  fakeT3.mutateThreads((db) => {
    db.threads['mcp:old-reserve-1'] = {
      threadId: 'mcp:old-reserve-1',
      project: infra.clonePath,
      title: 'Old manual Reserve session',
      status: 'running',
      createdAt: '2026-12-07T12:00:00Z',
      updatedAt: '2026-12-07T17:59:00Z',
      providerListHint: 'claudeAgent_reserve',
      modelListHint: 'claude-opus-5-5',
    };
    db.threads['mcp:old-api-2'] = {
      threadId: 'mcp:old-api-2',
      project: infra.clonePath,
      title: 'Old completed API thread',
      status: 'completed',
      createdAt: '2026-12-07T18:05:00Z',
      updatedAt: '2026-12-07T18:05:00Z',
      providerListHint: 'claudeAgent_api',
      modelListHint: 'claude-sonnet-5-5',
    };
    db.threads['mcp:new-rogue-reserve'] = {
      threadId: 'mcp:new-rogue-reserve',
      project: infra.clonePath,
      title: 'Post-install unledgered Reserve thread',
      status: 'running',
      createdAt: '2026-12-07T18:05:00Z',
      updatedAt: '2026-12-07T18:05:00Z',
      providerListHint: 'claudeAgent_reserve',
      modelListHint: 'claude-fable-5-2',
    };
  });

  let tsShouldThrow = true;
  const auditFile = path.join(dir, 'audit.jsonl');
  const stateDir = path.join(dir, 'state');
  const mcpApp = createGrokMcpServer({
    projectsDir: infra.projectsDir,
    usageRepoDir: infra.clonePath,
    policyFile,
    tokensFile,
    stateDir,
    watermarkIso: '2026-12-07T18:00:00Z',
    auditFile,
    promptsDir: path.join(dir, 'prompts'),
    t3Bin: fakeT3.binPath,
    ghReadBin: fakeGh.ghReadBin,
    ghPrBin: fakeGh.ghPrBin,
    relaySocketPath: sock2,
    execTailscale: async () => {
      if (tsShouldThrow) throw new Error('tailscaled socket offline');
      return { Peer: {} };
    },
    now: () => clock,
  });

  await mcpApp.notify.tickThreads();
  const rows1 = fs.readFileSync(auditFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const unledgered1 = rows1.filter((r) => r.alert === 'UNLEDGERED_THREAD_ALERT');
  assert.equal(unledgered1.length, 1);
  assert.equal(unledgered1[0].threadId, 'mcp:new-rogue-reserve');

  // Recreate NotifyWatcher from persisted notify-state.json (simulating daemon restart) -> zero duplicate alerts!
  const watcherRestarted = new NotifyWatcher({
    ledger: mcpApp.ledger,
    seats: mcpApp.seats,
    audit: mcpApp.audit,
    relay: mcpApp.relay,
    ratelimit: mcpApp.ratelimit,
    stateDir,
    t3Bin: fakeT3.binPath,
    listWatchedProjectsFn: () => [infra.clonePath],
    now: () => clock,
  });
  await watcherRestarted.tickThreads();
  const rows2 = fs.readFileSync(auditFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(rows2.filter((r) => r.alert === 'UNLEDGERED_THREAD_ALERT').length, 1);

  // Per-event wake debounce: thread.completed right after thread.waiting (<60s) is NOT debounced!
  const wWait = await mcpApp.notify.emitWake({ event: 'thread.waiting', buildId: 'b-20261207-01', threadId: 'mcp:t1', latestRunId: 'r1' });
  const wWaitDup = await mcpApp.notify.emitWake({ event: 'thread.waiting', buildId: 'b-20261207-01', threadId: 'mcp:t1', latestRunId: 'r1' });
  const wDone = await mcpApp.notify.emitWake({ event: 'thread.completed', buildId: 'b-20261207-01', threadId: 'mcp:t1', latestRunId: 'r1' });
  assert.equal(wWait.debounced, false);
  assert.equal(wWaitDup.debounced, true);
  assert.equal(wDone.debounced, false);

  // Tailscale status failure enters fail-closed 503 lockdown + TAILSCALE_STATUS_FAILED alert, and self-heals when status recovers.
  const tsFail = await mcpApp.notify.tickTailscale();
  assert.equal(tsFail.lockdown, true);
  assert.equal(mcpApp.notify.isLockedDown(), true);
  tsShouldThrow = false;
  const tsHealed = await mcpApp.notify.tickTailscale();
  assert.equal(tsHealed.lockdown, false);
  assert.equal(mcpApp.notify.isLockedDown(), false);
});
