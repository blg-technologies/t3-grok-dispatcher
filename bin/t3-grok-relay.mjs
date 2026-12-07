#!/usr/bin/env node
// Socket-activated (LISTEN_FDS=1 / fd 3) or standalone Unix-socket credential & webhook relay.
// Exits 66 immediately if the denylist is missing or empty. Reads the job board URL, caller name and
// fence policy from config.json (T3_DISPATCHER_CONFIG); the secret files come from systemd credentials.
import fs from 'node:fs';
import path from 'node:path';
import { assertStartupConfig, loadConfig } from '../src/config.mjs';
import { assertAllowedProject, configureFences } from '../src/fences.mjs';
import { createRelayService, RelayStartupError } from '../src/relay.mjs';

// Under systemd the config arrives as a credential (LoadCredential=config:...), so it can stay 0400 root:root.
const credConfig = process.env.CREDENTIALS_DIRECTORY ? path.join(process.env.CREDENTIALS_DIRECTORY, 'config') : null;
const configFile = process.env.T3_DISPATCHER_CONFIG || (credConfig && fs.existsSync(credConfig) ? credConfig : 'config.json');

let cfg;
try {
  cfg = loadConfig(configFile);
  assertStartupConfig(cfg, 'relay', { compilePolicy: configureFences, checkProject: assertAllowedProject });
} catch (e) {
  console.error(`[t3-grok-relay] fatal: ${e.message}`);
  process.exit(e.exitCode || 78);
}

const credDir = process.env.CREDENTIALS_DIRECTORY || '';
const credPath = (envName, credName, fallback) =>
  process.env[envName] || (credDir ? path.join(credDir, credName) : fallback);

const denylistFile = credPath('GROK_RELAY_DENYLIST_FILE', 'denylist', '/etc/t3-grok-dispatcher/denylist.txt');
const webhookFile = credPath('GROK_RELAY_WEBHOOK_FILE', 'webhook', '/etc/t3-grok-dispatcher/webhook.json');
const jbTokenFile = credPath('GROK_RELAY_JBTOKEN_FILE', 'jbtoken', '/etc/t3-grok-dispatcher/jobboard-token');
const socketPath = process.env.GROK_RELAY_SOCK || cfg.relaySocketPath || '/run/t3-grok-relay/relay.sock';
const stateDir = process.env.STATE_DIRECTORY ? process.env.STATE_DIRECTORY.split(':')[0] : '';
const stateFile = process.env.GROK_RELAY_STATE_FILE || (stateDir ? path.join(stateDir, 'relay-state.json') : null);

// Process-level guards: log error code/name only (never raw message fragments) and keep relay caps intact.
process.on('uncaughtException', (err) => {
  console.error(`[t3-grok-relay] uncaughtException: ${err?.code || err?.name || 'Error'}`);
});
process.on('unhandledRejection', (reason) => {
  console.error(`[t3-grok-relay] unhandledRejection: ${reason?.code || reason?.name || 'Error'}`);
});

let relay;
try {
  relay = createRelayService({
    denylistFile,
    webhookFile,
    jbTokenFile,
    stateFile,
    jbUrl: cfg.jobboard.url,
    caller: cfg.jobboard.caller,
    models: cfg.jobboard.models,
    privateBriefMarkers: cfg.jobboard.privateBriefMarkers,
    policy: cfg.policy,
    allowLoopbackHttpWebhook: process.env.GROK_RELAY_ALLOW_LOOPBACK_HTTP === '1',
    autoRetryWebhooks: true,
    requireCredentials: true,
    log: (msg) => console.error(`[t3-grok-relay] ${msg}`),
  });
} catch (e) {
  if (e instanceof RelayStartupError) {
    console.error(`[t3-grok-relay] fatal: ${e.message}`);
    process.exit(e.exitCode);
  }
  console.error(`[t3-grok-relay] fatal startup error: ${e?.code || e?.message || 'startup failed'}`);
  process.exit(1);
}

const server = relay.createSocketServer();
const listenFds = Number(process.env.LISTEN_FDS || 0);
const listenPid = Number(process.env.LISTEN_PID || process.pid);

if (listenFds >= 1 && listenPid === process.pid) {
  // systemd socket activation: FD 3 (SD_LISTEN_FDS_START) is pre-bound by PID 1.
  server.listen({ fd: 3 }, () => {
    console.error(`[t3-grok-relay] listening on systemd socket fd=3 (denylist entries loaded: ${relay.denylistCount})`);
  });
} else {
  fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o750 });
  try { fs.unlinkSync(socketPath); } catch (e) { if (e.code !== 'ENOENT') throw e; }
  // Bind with a tight umask so the socket is never briefly wider than 0660.
  const prevUmask = process.umask(0o117);
  server.once('error', () => process.umask(prevUmask));
  server.listen(socketPath, () => {
    process.umask(prevUmask);
    try { fs.chmodSync(socketPath, 0o660); } catch { /* ignore */ }
    console.error(`[t3-grok-relay] listening on ${socketPath} (denylist entries loaded: ${relay.denylistCount})`);
  });
}

const shutdown = () => {
  server.close(() => process.exit(0));
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
