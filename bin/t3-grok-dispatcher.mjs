#!/usr/bin/env node
// Daemon entrypoint for t3-grok-dispatcher (binds 127.0.0.1 only, behind a Tailscale Serve door).
// Reads config.json from T3_DISPATCHER_CONFIG (default ./config.json) and refuses to start while a
// required setting is missing or still a <placeholder>.
import fs from 'node:fs';
import path from 'node:path';
import { assertStartupConfig, loadConfig } from '../src/config.mjs';
import { assertAllowedProject, configureFences } from '../src/fences.mjs';
import { assertWorkerIsolation } from '../src/isolation.mjs';
import { assertLoopbackHost, createGrokMcpServer } from '../src/server.mjs';

let cfg;
try {
  cfg = loadConfig();
  assertStartupConfig(cfg, 'server', { compilePolicy: configureFences, checkProject: assertAllowedProject });
} catch (e) {
  console.error(`[t3-grok-dispatcher] fatal: ${e.message}`);
  process.exit(e.exitCode || 78);
}

const host = '127.0.0.1';
const port = Number(cfg.port);

try {
  assertLoopbackHost(host);
} catch (e) {
  console.error(`[t3-grok-dispatcher] fatal: ${e.message}`);
  process.exit(64);
}
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error('[t3-grok-dispatcher] fatal: invalid port in config');
  process.exit(64);
}

// Refuse to run (exit 78) while the account that runs T3 Code threads could reach the relay socket, the state
// directory, the tokens file or this config file (src/isolation.mjs). Checked once before anything here opens, creates
// or changes those paths, and again after the relay answered and the state directory exists, so both are checked as
// they are, not only by their parents. "sandbox" warns once per start.
const configFile = path.resolve(process.env.T3_DISPATCHER_CONFIG || 'config.json');
const isolationCheck = (log) => {
  try {
    assertWorkerIsolation(cfg, { configFile, log });
  } catch (e) {
    console.error(`[t3-grok-dispatcher] fatal: ${e.message}`);
    process.exit(e.exitCode || 78);
  }
};
isolationCheck((msg) => console.error(`[t3-grok-dispatcher] warning: ${msg}`));
try {
  fs.mkdirSync(cfg.stateDir, { recursive: true, mode: 0o700 });
} catch (e) {
  console.error(`[t3-grok-dispatcher] fatal: cannot create stateDir (${e.code || 'error'})`);
  process.exit(78);
}

const app = createGrokMcpServer(cfg);

// Fail closed at startup if t3-grok-relay is down or its denylist is missing/empty. A missing denylist exits 66
// (no restart: a person must fix it); a relay that is down or slow exits 69 so systemd retries.
try {
  await app.relay.healthCheck();
} catch (e) {
  console.error(`[t3-grok-dispatcher] fatal: relay health check failed (${e.message})`);
  process.exit(e?.code === 'RELAY_DENYLIST_NOT_LOADED' ? 66 : 69);
}

isolationCheck(() => {});

// Run the Tailscale peer-tag tripwire before accepting any HTTP traffic.
await app.notify.tickTailscale().catch(() => {});

const addr = await app.listen(port, host);
app.notify.start();
console.error(`[t3-grok-dispatcher] listening on http://${addr.address}:${addr.port}/mcp (relay verified)`);

const shutdown = async () => {
  await app.close();
  process.exit(0);
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
