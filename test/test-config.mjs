// Settings every test uses: invented names only. Imported right after clean-env.mjs so the fence policy and the
// provider map are installed before any server or relay starts.
import { setProviders } from '../src/config.mjs';
import { configureFences } from '../src/fences.mjs';

export const TEST_POLICY = Object.freeze({
  forbiddenProjects: ['private-notes'],
  productionRepos: ['web-portal', 'web-site', 'guest-app'],
  noGithubAppRepos: ['no-app-repo'],
  protectedDirs: { 'team-docs': ['sealed', 'owner'] },
  freeze: {
    refPattern: 'demo-freeze|freeze[-_]?1',
    textPattern: '(?:feat/demo-freeze|services/demo-freeze|\\bdemo-freeze\\b|\\bfreeze[-_ ]?1\\b)',
    paths: ['services/demo-freeze'],
  },
  forbiddenPortRanges: [[7300, 7329]],
});

const CLAUDE_HINTS = ['claude-fable-5-2', 'claude-opus-5-5', 'claude-sonnet-5-5', 'claude-haiku-5-5'];

export const TEST_PROVIDERS = Object.freeze({
  claudeAgent: { role: 'primary', driver: 'claudeAgent', modelHints: CLAUDE_HINTS },
  antigravity: { role: 'subscription', driver: 'antigravity', slugPrefix: 'gemini-', modelHints: ['gemini-4-carbon', 'gemini-4-neon', 'gemini-4-hydrogen'] },
  claudeAgent_api: { role: 'api_fallback', driver: 'claudeAgent', modelHints: CLAUDE_HINTS },
  claudeAgent_reserve: { role: 'reserve', driver: 'claudeAgent', modelHints: CLAUDE_HINTS },
  grok: { role: 'api', driver: 'grok', spendKey: 'xaiUsd', modelHints: ['grok-4.7', 'grok-4.6'] },
  codex: { role: 'subscription', driver: 'codex', sunsetIso: '2026-12-20T00:00:00Z', modelHints: ['gpt-6.2-sol'] },
});

export const TEST_HOST = 'dispatcher.tailnet.invalid:8443';
export const TEST_CAP = 'example.com/cap/t3-grok-dispatcher';

export const TEST_CONFIG = Object.freeze({
  allowedHosts: [TEST_HOST, 'dispatcher.tailnet.invalid'],
  tailscaleCap: TEST_CAP,
  tailscaleCapRole: 'build-manager',
  botHostPrefix: 'testbot',
  botTag: 'tag:test-bot',
  githubOwner: 'example-org',
  mergeApprovers: ['approver-login'],
  workerUser: 'test-worker',
  jobboard: { caller: 'build-manager', alertRepo: 'infra' },
  usage: {
    ref: 'origin/main',
    primaryFile: 'usage/primary-seat.json',
    reserveFile: 'usage/reserve-seat.json',
    spendFile: 'usage/api-spend.json',
    // Invented schedule: other work uses the reserve seat daily 04:00-05:59 UTC and Wednesdays 22:00-23:59 UTC.
    reserveQuietWindowsUtc: [{ fromHour: 4, toHour: 5 }, { days: [3], fromHour: 22, toHour: 23 }],
  },
  spendCaps: { anthropicUsd: 200, xaiUsd: 75 },
  policy: TEST_POLICY,
  providers: TEST_PROVIDERS,
});

configureFences(TEST_POLICY);
setProviders(TEST_PROVIDERS);

export const withTestConfig = (cfg = {}) => ({
  ...TEST_CONFIG,
  ...cfg,
  jobboard: { ...TEST_CONFIG.jobboard, ...(cfg.jobboard || {}) },
  usage: { ...TEST_CONFIG.usage, ...(cfg.usage || {}) },
});

export const relayTestConfig = (cfg = {}) => ({
  caller: TEST_CONFIG.jobboard.caller,
  policy: TEST_POLICY,
  ...cfg,
});

// Factories with the test settings filled in, for tests that build a server, relay or watcher directly.
export async function testFactories() {
  const { createGrokMcpServer } = await import('../src/server.mjs');
  const { createRelayService } = await import('../src/relay.mjs');
  const { NotifyWatcher } = await import('../src/notify.mjs');
  class TestNotifyWatcher extends NotifyWatcher {
    constructor(opts) {
      super({
        botHostPrefix: TEST_CONFIG.botHostPrefix,
        botTag: TEST_CONFIG.botTag,
        caller: TEST_CONFIG.jobboard.caller,
        alertRepo: TEST_CONFIG.jobboard.alertRepo,
        mergeApprovers: TEST_CONFIG.mergeApprovers,
        ...opts,
      });
    }
  }
  return {
    createGrokMcpServer: (cfg) => createGrokMcpServer(withTestConfig(cfg)),
    createRelayService: (cfg) => createRelayService(relayTestConfig(cfg)),
    NotifyWatcher: TestNotifyWatcher,
  };
}
