#!/usr/bin/env node
// Rollback drain helper (run as the service account after stopping the dispatcher, before stopping the relay):
//   - post_result(failed) on any jobs claimed by the relay's caller name
//   - cancel any open tracking jobs the caller posted
//   - claim + post_result(failed) on any open Revise jobs aimed at the caller (posted by someone else)
//     so zero jobs stay open against a stopped caller.
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../src/config.mjs';
import { RelayClient } from '../src/relay-client.mjs';

const ABORT_SUMMARY = 'Aborted during dispatcher rollback; post the job again';

export async function drainCallerJobs({
  socketPath = process.env.GROK_RELAY_SOCK || '/run/t3-grok-relay/relay.sock',
  caller = 'build-manager',
  log = (msg) => console.log(msg),
} = {}) {
  const relay = new RelayClient({ socketPath });
  const active = await relay.jbCall('list_jobs', { status: 'active', limit: 100 });
  const summary = { finishedClaimed: [], cancelledTracking: [], drainedRevise: [], errors: [] };

  for (const job of Array.isArray(active?.jobs) ? active.jobs : []) {
    try {
      if (job.status === 'claimed' && job.claimedBy === caller) {
        await relay.jbCall('lifecycle', {
          action: 'post_result',
          id: job.id,
          status: 'failed',
          summary: ABORT_SUMMARY,
        });
        summary.finishedClaimed.push(job.id);
        log(`finished claimed job ${job.id} as failed`);
      } else if (job.status === 'open' && job.target === caller) {
        if (job.postedBy === caller) {
          await relay.jbCall('lifecycle', {
            action: 'cancel',
            id: job.id,
            reason: ABORT_SUMMARY,
          });
          summary.cancelledTracking.push(job.id);
          log(`cancelled open tracking job ${job.id}`);
        } else {
          await relay.jbCall('lifecycle', { action: 'claim', id: job.id });
          await relay.jbCall('lifecycle', {
            action: 'post_result',
            id: job.id,
            status: 'failed',
            summary: ABORT_SUMMARY,
          });
          summary.drainedRevise.push(job.id);
          log(`claimed and failed open Revise job ${job.id}`);
        }
      }
    } catch (e) {
      const errMsg = `${job?.id || 'unknown'}: ${e?.message || 'drain failed'}`;
      summary.errors.push(errMsg);
      log(`drain error on ${errMsg}`);
    }
  }
  return summary;
}

// Run as a command even when the path to this file goes through a symlink, is relative or needs URL escaping.
const isMain = (() => {
  try {
    return Boolean(process.argv[1]) && fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(process.argv[1]);
  } catch {
    return false;
  }
})();

if (isMain) {
  let cfg;
  try {
    cfg = loadConfig();
  } catch (e) {
    console.error(`dispatcher-drain failed: ${e.message}`);
    process.exit(78);
  }
  drainCallerJobs({
    caller: cfg.jobboard.caller,
    socketPath: process.env.GROK_RELAY_SOCK || cfg.relaySocketPath,
  })
    .then((res) => {
      const ok = res.errors.length === 0;
      console.log(JSON.stringify({ ok, ...res }));
      if (!ok) process.exit(1);
    })
    .catch((e) => {
      console.error(`dispatcher-drain failed: ${e.message}`);
      process.exit(1);
    });
}
