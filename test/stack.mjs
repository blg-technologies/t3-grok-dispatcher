// Shared offline test stack: bare git repos, fake t3 / gh binaries, a local relay socket and the MCP server.
import fs from 'node:fs';
import path from 'node:path';

import { createRelayService as createRelayServiceRaw } from '../src/relay.mjs';
import { createGrokMcpServer as createGrokMcpServerRaw } from '../src/server.mjs';
import { relayTestConfig, withTestConfig } from './test-config.mjs';
import { issueGrokToken } from '../src/token-admin.mjs';

import {
  createFakeGhBinaries,
  createFakeT3Binary,
  initBareAndClone,
  INVENTED_DENYLIST,
  makeTempDir,
  writeUsageCommits,
} from './fakes.mjs';

const createGrokMcpServer = (cfg) => createGrokMcpServerRaw(withTestConfig(cfg));
const createRelayService = (cfg) => createRelayServiceRaw(relayTestConfig(cfg));

export async function startTestStack({
  now = () => new Date('2026-12-07T15:00:00Z'),
  limits = {},
  tarpitMinMs = 15,
  tarpitMaxMs = 40,
  primaryUsage = null,
  reserveUsage = null,
  apiSpend = null,
  extraDenylist = [],
  // (paths) -> extra server settings, given { dir, remotesDir } once the repos exist.
  serverConfig = null,
} = {}) {
  const dir = makeTempDir('grok-mcp-stack-');
  const etcDir = path.join(dir, 'etc');
  const stateDir = path.join(dir, 'state');
  const logsDir = path.join(dir, 'logs');
  fs.mkdirSync(etcDir, { recursive: true, mode: 0o710 });
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(logsDir, { recursive: true, mode: 0o700 });

  const policyFile = path.join(etcDir, 'policy.json');
  fs.writeFileSync(policyFile, JSON.stringify({
    schemaVersion: 1,
    limits: {
      providers: {
        allowedDrivers: ['claudeAgent', 'grok', 'opencode', 'antigravity', 'codex'],
      },
    },
  }));

  const denylistFile = path.join(etcDir, 'denylist.txt');
  fs.writeFileSync(denylistFile, [...INVENTED_DENYLIST, ...extraDenylist].join('\n') + '\n', { mode: 0o400 });

  const tokensFile = path.join(etcDir, 'tokens.json');
  const { token: grokToken } = issueGrokToken({ file: tokensFile, caller: 'grok', role: 'worker' });

  const infra = initBareAndClone(dir, 'infra');
  initBareAndClone(dir, 'web-portal');
  initBareAndClone(dir, 'private-notes');

  const nowIso = now().toISOString();
  const futureReset = new Date(now().getTime() + 3 * 3600_000).toISOString();
  writeUsageCommits(infra.barePath, dir, {
    primary: primaryUsage ?? {
      status: 'ok',
      time: nowIso,
      plan: 'Primary',
      windows: [
        { label: '5-hour limit', percentUsed: 18, resetsAt: futureReset },
        { label: 'Weekly · all models', percentUsed: 32, resetsAt: futureReset },
        { label: 'Weekly · Fable', percentUsed: 14, resetsAt: futureReset },
      ],
    },
    reserve: reserveUsage ?? {
      status: 'ok',
      time: nowIso,
      plan: 'Reserve',
      windows: [
        { label: 'Weekly · all models', percentUsed: 41, resetsAt: futureReset },
        { label: 'Weekly · Fable', percentUsed: 19, resetsAt: futureReset },
      ],
    },
    apiSpend,
  });

  const fakeT3 = createFakeT3Binary(dir);
  const fakeGh = createFakeGhBinaries(dir);

  const relaySock = path.join(dir, 'relay.sock');
  const relaySvc = createRelayService({
    denylistFile,
    now: () => now().getTime(),
  });
  const relayServer = relaySvc.createSocketServer();
  await new Promise((resolve) => relayServer.listen(relaySock, resolve));

  const auditFile = path.join(logsDir, 't3-grok-dispatcher-audit.jsonl');
  const promptsDir = path.join(logsDir, 'prompts');

  const mcpApp = createGrokMcpServer({
    projectsDir: infra.projectsDir,
    usageRepoDir: infra.clonePath,
    policyFile,
    tokensFile,
    stateDir,
    auditFile,
    promptsDir,
    t3Bin: fakeT3.binPath,
    ghReadBin: fakeGh.ghReadBin,
    ghPrBin: fakeGh.ghPrBin,
    relaySocketPath: relaySock,
    limits,
    tarpitMinMs,
    tarpitMaxMs,
    seatFetchEveryMs: 0,
    // Populate sensitive env vars in envSrc to prove t3Env() strips them before spawning children!
    envSrc: {
      HOME: process.env.HOME || '/tmp',
      PATH: process.env.PATH,
      OP_SERVICE_ACCOUNT_TOKEN: 'ops_shouldNeverReachChildProcess1234567890',
      GEMINI_API_KEY: 'AIzaSyFakeKeyShouldNeverReachChildProcess123',
      JOBBOARD_TOKEN: 'jb_poster_shouldNeverReachChildProcess123456789012345',
    },
    now,
    ...(serverConfig ? serverConfig({ dir, remotesDir: path.join(dir, 'remotes') }) : {}),
  });

  const addr = await mcpApp.listen(0, '127.0.0.1');

  return {
    dir,
    port: addr.port,
    grokToken,
    tokensFile,
    auditFile,
    promptsDir,
    infra,
    fakeT3,
    fakeGh,
    mcpApp,
    async cleanup() {
      await mcpApp.close();
      await new Promise((resolve) => relayServer.close(() => resolve()));
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}
