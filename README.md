# Grok as the build partner for a two-person AI-run MSP

This repo holds the connector code behind the setup described below.

BLG Technologies is a small managed services provider in Chicago. We handle IT, networking, AV and low-voltage work for small businesses, restaurants and nonprofits, with a team of two. To compete with shops ten times our size, we're building an AI office: a set of agents that write code, run tests, watch our clients' systems and do research, while we stay focused on clients.

Grok is the piece that ties it together. It's our partner on everything we build and code: we plan and design with it, and then, as the dispatcher, it runs the work. It starts the agents, watches them, and reacts the moment something changes.

## Why Grok
- Real-time signal. An MSP lives on early warning: vendor outages, security advisories, firmware problems and product changes usually surface on X before they reach a status page or an email. We already run an X-based radar that flags these for us, and Grok is the natural brain for it.
- Event-driven, not polling. Our old setup kept a premium coding seat busy just checking whether builds were done. Grok wakes only when something happens, does one read and one action, and goes back to sleep.
- Context while it works. Grok's live view of X lets it pull in context our other tools can't see, like whether a vendor problem is already spreading, before it decides the next step on a build or a client issue.

A real example from this week: our local voice model kept failing the same tests, and we had been tuning prompts. One X search by Grok turned up a llama.cpp tool-calling fix merged that same night, the model makers' recommended settings (ours were off), and a warning about a tampered model file circulating online. Hours of guesswork became a short checklist. Now every new model we test starts with a Grok search of X for fixes before we touch a prompt.

## The lab
- Workbench PC: runs our coding agents in isolated threads. All heavy building and testing happens here.
- Mac Studio: runs local models for anything that touches client data, which never leaves our building.
- Mac mini: a job board and manager that hands out work and keeps the queue moving.
- NAS: backups, exports and anything client-related, off the cloud.
- Private network: every machine talks over Tailscale. Nothing is exposed to the internet.

## What Grok does in it
Most builds start as a conversation. We work through the plan and design with Grok, and once we agree on it, Grok kicks off the agents, tracks every step, and comes back to us with results or decisions.

We talk to Grok the way we already do, in the Grok app and on X. Behind it, Grok Bot reaches our lab through a custom connector: a locked-down door on the workbench, over Tailscale. It exposes a small set of tools and nothing else:
- start, message and check agent threads
- read and open pull requests
- read seat and quota usage across our AI subscriptions

Grok has no shell, no file access, and no way into client data or the local-model machine. It runs under hard caps: a limit on live threads, and an automatic stop when any seat passes 90% of its quota.

A tiny watcher on the workbench checks for events every 20 seconds at zero token cost. When a build finishes, fails or stalls, CI passes or fails, or a seat runs hot, it wakes Grok. Grok reads what happened and takes the next step: start the fix, kick off a review, open the PR, or flag us.

We run Grok as a small team of bots, each with one job: our X radar bot watches for alerts, and a separate dispatcher bot runs builds. Each is always on through event triggers, so it's ready the moment something happens without burning usage while it waits. As the lab grows, we add a bot for a new job instead of overloading one.

## What we're building with it
- An AI phone assistant for restaurants that answers calls on a local model and hands off to staff. Grok orchestrates its build and test rounds.
- A guest WiFi portal we deploy to client sites.
- Client-facing automations, like a weekly TV listings guide for a hospitality client.
- Vendor and security watch: Grok turns real-time X chatter about the platforms our clients run on into alerts and a short morning summary, so we can call a client before they notice a problem.
- Research on demand: product comparisons, firmware histories and pricing checks for client quotes.

## Results we're measuring
We're starting a one-week trial that tracks premium-seat usage before and after Grok takes over build orchestration, and we'll publish the before-and-after numbers in this repo. Before, routine build-watching alone pushed one seat from 82% to 93% in a single day. The goal is to move all of that onto Grok's event-driven wakes.

## Why it matters beyond us
Most small IT shops can't afford a dev team or a NOC. A setup like this, with Grok as the build partner and dispatcher, a few agents doing the work, and local models guarding client data, is a template any two-person MSP could run.

## Demo

_Coming soon: a 60-second clip of a build failing and Grok starting the fix._

# t3-grok-dispatcher

> **Status: early.** This was built for one lab's setup and has run only there. Expect rough edges and breaking
> changes. Run it at your own risk; it comes with no warranty of any kind.

t3-grok-dispatcher is a small MCP server that lets Grok Bot start, watch and review build threads in T3 Code on one
machine. Grok acts as a build manager: it starts a worker thread on a branch, has a reviewer from a different model
family check it read-only, opens a draft pull request, and reports the build as ready for a person to approve. The
server never merges, pushes, undrafts a pull request or runs a shell, and the credentials it needs live in a separate
relay process it cannot read.

## Contents

- [Architecture](#architecture)
- [How Grok Bot reaches it](#how-grok-bot-reaches-it)
- [Tools](#tools)
- [Safety model](#safety-model)
- [The watcher and wakes](#the-watcher-and-wakes)
- [What the host must provide](#what-the-host-must-provide)
- [Configuration](#configuration)
- [Setup](#setup)
- [Rollback](#rollback)
- [Tests](#tests)
- [Reporting a vulnerability](#reporting-a-vulnerability)
- [License](#license)

## Architecture

```
Grok Bot
   │  MCP over HTTPS, inside your tailnet only
   ▼
Tailscale Serve (:8443) ── adds the Tailscale-App-Capabilities header for peers the ACL grant covers
   │
   ▼
t3-grok-dispatcher (127.0.0.1:8788, its own account)
   │  execFile only: the t3 CLI, git, two GitHub wrapper scripts
   ├──> T3 Code ──> worker and reviewer threads, each in its own git worktree
   │
   └──> Unix socket ──> t3-grok-relay (systemd DynamicUser)
                          holds the name denylist, the job board token, the Grok webhook URL and token
                          ├──> job board (MCP over HTTP): job lifecycle, alerts
                          └──> Grok webhook: wake {eventId, event, buildId, at}
```

Two processes:

1. **`t3-grok-dispatcher`** (`bin/t3-grok-dispatcher.mjs`, `src/server.mjs`). A stateless Streamable HTTP MCP
   server. It binds to `127.0.0.1` only (it refuses `0.0.0.0`, `::` and `localhost`) and runs as its own service
   account. Every tool runs a fixed program with `child_process.execFile` and `shell: false`. It keeps a build
   ledger, an audit log and rate-limit counters in its state directory, and runs a watcher that wakes Grok when a
   thread, a CI run, a job or a seat reading changes.
2. **`t3-grok-relay`** (`bin/t3-grok-relay.mjs`, `src/relay.mjs`). A socket-activated system service under a
   systemd `DynamicUser`, so the dispatcher's account cannot read its files. It answers three requests over a Unix
   socket:
   - `check_text`: does this text hold a secret shape or a denylisted name? (30 checks a minute; over the cap it
     refuses, so callers fail closed.)
   - `jb_call`: a job board proxy scoped to one caller name, with no file tools.
   - `webhook_wake`: posts a four-field wake to Grok's webhook.

A build goes like this: Grok calls `t3_thread_start` for a worker on `t3/<slug>`; the watcher sends a wake when the
thread completes; Grok reads `t3_wake_context`, starts a reviewer from another provider family on
`t3/review-<slug>-r<round>`, and on an approving verdict opens a draft PR with `t3_gh_pr_open`; then it posts a
"Ready for Approver" job result through `jb_job_lifecycle`, which the dispatcher checks before the relay posts it. A
person merges.

## How Grok Bot reaches it

The MCP endpoint is never on the public internet. Grok Bot joins your tailnet as its own tagged device and reaches
one port on one machine. Every name below is a placeholder.

1. **Device approval on.** In the Tailscale admin console, turn on device approval so a new device waits in "Needs
   approval". When Grok Bot's device joins, check that it is waiting before you approve it; if it is not, remove it
   and fix device approval first.
2. **Tag the bot, not a person.** Approve the bot's device with `tag:<bot-tag>` so it carries no user identity, and
   keep key expiry on.
3. **One grant, one port, one capability.** Give the bot's tag TCP access to the dispatcher machine's door port only,
   with an application capability that Tailscale Serve passes on:

   ```jsonc
   "grants": [
     {
       "src": ["tag:<bot-tag>"],
       "dst": ["tag:<dispatcher-tag>"],
       "ip":  ["tcp:8443"],
       "app": { "<your-domain>/cap/t3-grok-dispatcher": [{ "role": "build-manager" }] }
     }
   ]
   ```

   Check that no other rule (`acls`, `grants` or `ssh`) gives `*` or `autogroup:danger-all` a path to the machine,
   and add ACL tests that the bot's tag is denied every other port and machine.
4. **Tailscale Serve, not Funnel.** Expose the loopback server on a separate HTTPS port with capability forwarding:

   ```sh
   sudo tailscale serve --bg --https=8443 --accept-app-caps=<your-domain>/cap/t3-grok-dispatcher http://127.0.0.1:8788
   ```

   Do not turn on Funnel for this port.
5. **Grok Bot's connector.** Add a custom MCP connector in Grok Bot with URL
   `https://<machine>.<tailnet>.ts.net:8443/mcp` and header `Authorization: Bearer <token>` (minted with
   `bin/dispatcher-token.mjs`, below).

Every request passes four checks before a tool runs:

| Check | Fails with |
|---|---|
| `Host` header is in `allowedHosts` | 403 |
| `Tailscale-App-Capabilities` holds `tailscaleCap` with role `tailscaleCapRole` | 403 at once, no counter |
| `Authorization: Bearer` matches an active hashed token in the tokens file (read fresh on each request, constant-time compare) | 401 after a 2 to 10 second tarpit, plus an `AUTH_FAIL_ALERT` audit row; good tokens are never locked out |
| 60 authenticated requests a minute | 429 with `retry-after` |

The tokens file is written `0440 root:<dispatcher-group>`, so the service can read the hashes but not change them.
Each token has a role: `worker` may call every tool; `poster` (and any unknown role) may call the read-only tools only.

## Tools

Fifteen tools. "Read" means the tool changes nothing in a repository, a thread, GitHub or the job board. Some read
tools run `git fetch` to refresh remote-tracking refs, and every call writes an audit row.

| Tool | Effect | What it does |
|---|---|---|
| `t3_whoami` | read | Version, commit, caller, enabled providers (from T3 Code's `policy.json`), allowed and forbidden projects, rate-limit counters, active thread count, relay denylist status. |
| `t3_seat_usage` | read | Primary and reserve seat readings, staleness, 90% status, API spend, today's starts, alerts and quota hits. |
| `t3_wake_context` | read | One call after a wake: the event, the build row, seat usage, git status, the latest thread state, an open Revise job, and the PR rollup. |
| `t3_build_list` | read | Rows from the build ledger (active only by default). |
| `t3_thread_list` | read | `t3 thread list` for one allowed project, filtered and capped at 50, titles guarded. |
| `t3_thread_show` | read | `t3 thread show` with 0 to 10 messages, capped at 32 KB, scrubbed, denylist-guarded, wrapped in `<untrusted_thread_output>`. |
| `t3_git_status` | read | Head, origin head (from `git ls-remote`), ahead/behind, dirty paths, `HANDOFF.md` presence, and paths changed since a reviewed SHA. Never file contents. |
| `t3_gh_pr_read` | read | PR state, draft flag, head SHA, CI rollup, reviews (scrubbed, 500 characters each). |
| `jb_list_jobs` | read | Job board list with private jobs and forbidden-repo jobs removed and text scrubbed. |
| `jb_job_status` | read | One job; refuses private and forbidden-repo jobs. |
| `t3_thread_start` | write | Starts a worker or read-only reviewer thread in a new T3 Code worktree on a `t3/` branch, with a hard-rules header prepended to the prompt. |
| `t3_thread_send` | write | Sends a follow-up to a ledgered worker thread (never a reviewer thread). |
| `t3_gh_pr_open` | write | Opens a **draft** PR into `main` through your `gh-pr` wrapper, after checking the worktree is clean, pushed, and has no `HANDOFF.md`. |
| `t3_gh_pr_comment` | write | Posts a comment through your `gh-pr` wrapper, only on a PR from a `t3/` worker branch of the same repo. |
| `jb_job_lifecycle` | write | `post_tracking`, `claim`, `post_result` or `cancel` on the job board, scoped to the relay's caller name. |

## Safety model

The model in one paragraph: Grok gets a fixed set of narrow tools, each fenced to allowed projects, branches and
providers; anything that leaves the machine passes a secret and denylist guard; every count that could run away has
a persistent cap; any reading the dispatcher cannot trust (stale seat usage, unreadable CI, a corrupt counter file)
refuses instead of guessing; git runs locked down in checkouts the threads control; and a build is reported ready
only after a reviewer from another model family approved the exact head. A person still merges.

### What it will never do

- No shell or arbitrary command tool; no file read or write tool; no job board file tools.
- No merge, no undraft, no push, no branch deletion. Workers push their own branches; a person merges.
- No override for the 90% seat stops; no flag exists.
- No bind to anything but `127.0.0.1`.
- No `--base-dir` or `--output-schema` options passed to T3 Code.
- No git hooks, fsmonitor or replace refs, and no git in a worktree that is not a linked worktree of its own project.
- No private jobs, and no jobs that need connectors (`uses` must be empty).
- No start while the account that runs T3 Code threads could reach the dispatcher's own files or replace a program
  it runs (see [Worker isolation](#worker-isolation)).

### Fences

- **Projects**: real directories directly under `projectsDir` (no symlinks, no path escapes, no `.git` names, never
  T3 Code's scratch project), minus `policy.forbiddenProjects`.
- **Branches**: worker branches `t3/<slug>` (with optional `-r<round>` and seat-handoff suffixes); reviewer branches
  `t3/review-<slug>-r<round>`. Worker base refs: `origin/main`, `origin/t3/<slug>` or a job branch. Reviewer base
  refs: `origin/t3/<slug>` only.
- **GitHub**: repos under `githubOwner` only; repos in `policy.noGithubAppRepos` use a `pr=none` branch handoff.
- **Providers**: only those in `providers` whose driver T3 Code's `policy.json` allows; `opencode` is never offered.
- **Text**: caller text (titles, prompts, PR bodies, branch names and base refs, job text, metadata) is refused when
  it names a forbidden repository, a protected directory (`policy.protectedDirs`), a forbidden port
  (`policy.forbiddenPortRanges`), or, while a freeze is configured, a frozen ref or path (`policy.freeze`). It is
  checked as written and after NFKC normalization with zero-width and other default-ignorable characters removed,
  then goes through the relay's `check_text` (secret shapes and the denylist) before anything runs. A repo with
  protected directories must exclude them by sparse checkout in its main clone, and any worktree that touches them is
  refused.
- **Output**: thread output and GitHub text going back to Grok is scrubbed for secret shapes and checked against the
  denylist; a hit is replaced with `[WITHHELD BY DENYLIST GUARD]` and logged as `GUARD_REDACT`. Error text from child
  processes passes the same guard, fence errors never quote the offending path, job rows carry only listed fields,
  worktree paths show the dispatcher account's home directory as `~`, and build rows carry no host paths.

### Review gate: the ready handoff

Grok reports a finished build with a job result whose summary starts with one of:

```
Ready for Approver: <repo>#<pr> (t3/<slug> @ <sha>) | ...
Ready for Approver: <repo> branch t3/<slug> @ <sha> | pr=none | ...
```

Before posting it, the dispatcher checks that:

- the build is ledgered, bound to that job, and not already reported ready, and no thread is still running;
- at least one reviewer ran, and every reviewer of the latest SHA ran on a different provider driver than the worker,
  ended with `Verdict: APPROVE`, and left its worktree unchanged;
- the worker and reviewers still run on their ledgered providers;
- the branch is clean, pushed, has no `HANDOFF.md`, and its head matches the summary; any commits after the reviewed
  SHA touch only `reviews/`;
- the PR is open, from the build's branch of the same repo into `main`, at the same head, with green or no CI. CI that
  cannot be read counts as unknown and is refused.

The relay then writes the scope segment itself (`scope=internal` or `scope=production`, from
`policy.productionRepos`). Any other summary that contains "Ready for Approver", or a lookalike of it, is refused.

A reviewer verdict counts only from the reviewer's own (assistant) messages. Its last message must hold exactly one
verdict line, `Verdict: APPROVE` or `Verdict: APPROVED` with nothing after it but markdown or punctuation; a second
verdict line, `CHANGES`, `REQUEST CHANGES` or `REJECT` anywhere, or an approval that goes on ("only after ...") fails
it. Anything that reads these summaries downstream should match only the exact ASCII header the relay writes.

Ready posts run one at a time, and `t3_thread_start` and `t3_thread_send` wait in the same queue. After a build is
ready (or cancelled, or failed to spawn), `t3_thread_send` refuses its threads (`BUILD_FINISHED`), and before any send
the live thread must still match the ledger: branch, provider, model and worktree (`THREAD_PLACEMENT_CHANGED`).

### Rate limits

| Limit | Value |
|---|---|
| Authenticated HTTP requests | 60 a minute; body 128 KB; handler timeout 65 s; JSON-RPC batches refused |
| Heavy read tools (`t3_wake_context`, `t3_thread_list`, `t3_thread_show`, `t3_git_status`, `t3_gh_pr_read`) | 30 a minute |
| Live threads at once | 4 |
| Thread starts | 6 per 15 minutes, 30 per 24 hours |
| Reserve seat starts | 6 per hour, 12 per 24 hours |
| Paid API starts | 8 per 24 hours |
| Primary seat Fable starts | 10 per 24 hours |
| Thread sends | 12 per 15 minutes, 60 per 24 hours, 6 per thread |
| PR opens and comments | 8 per 15 minutes, 30 per 24 hours |
| Job board writes | 12 per 15 minutes, 48 per 24 hours; tracking posts 4 per 15 minutes, 15 per 24 hours |
| Relay `check_text` | 30 a minute (fails closed) |
| Relay job text | title 120, brief 20,000, summary 3,800, reason 300 characters; at most 10 links of 500 |
| Relay wakes | 15 logical wakes an hour |
| Watcher alert posts to the job board | 4 per 15 minutes, 24 per 24 hours (charged only when the board accepts a post) |

Counters persist in the state directory (`0600`), so a restart does not reset them. A corrupt counter file makes the
limited tools refuse instead of resetting.

### Fail-closed readings: seat and spend stops

Each provider instance has a role (see `src/config.mjs`). A reading that is missing, stale or unreadable stops starts
on that provider:

| Role | Stops when |
|---|---|
| `primary` | the primary reading is over 150 minutes old or unreadable (`STOP_STALE_USAGE`) or has no 5-hour or all-models window (`STOP_USAGE_NO_WINDOWS`); any non-Fable window is at or over 90% (`STOP_90_PRIMARY`); or, for Fable models, the Fable window is (`STOP_90_PRIMARY_FABLE`) |
| `reserve` | the reserve reading is stale, unreadable or has no core windows; or any window (Fable windows only for Fable models) is at or over 90% (`STOP_90_RESERVE`) |
| `api_fallback` | the primary reading is stale; the primary seat still has room; no Gemini quota error in the last 2 hours; there is no fresh spend reading (`STOP_NO_API_SPEND`); or spend reached `spendCaps.anthropicUsd` |
| `api` | there is no fresh spend reading, or spend reached its cap (`spendKey` names the field) |
| `subscription` | its `sunsetIso` date has passed |

Windows whose `resetsAt` is in the past are ignored. A rise in the reserve seat's bar with no ledgered reserve start,
outside `usage.reserveQuietWindowsUtc`, raises `RESERVE_BAR_MOVED_WITHOUT_LEDGER`.

### Single flight and idempotency

Every write tool except `jb_job_lifecycle` takes an `idempotencyKey`; a repeat returns the first result.
`t3_thread_start` takes a ledger lock, marks the build `spawning` on disk before it runs `t3`, checks live T3 Code
threads for the same branch, and tags the thread title with `[idem:<key>]` so a start that timed out is adopted, not
repeated. A spawn left in `spawning` for 120 seconds is swept. After a start it checks that the thread runs on the
requested provider and model, in its own worktree, not the project's main checkout; otherwise the build is marked
`violation` and no more sends are allowed.

### Git lockdown in worktrees a thread controls

Every thread can write its own worktree and the project's shared object store and config, so every git command the
dispatcher runs goes through `src/gitsafe.mjs`:

- Each call runs with `--no-replace-objects`, `core.fsmonitor=false`, `core.hooksPath=/dev/null`,
  `protocol.ext.allow=never`, `core.sshCommand=ssh`, an empty `core.gitProxy`, `fetch.recurseSubmodules=false`,
  `submodule.recurse=false`, and `hook.EVENT.enabled=false` plus `hook.EVENT.parallel=false` for every hook event git
  documents. `ls-remote` and `fetch` also pass `--upload-pack=git-upload-pack`, and `fetch` passes
  `--no-recurse-submodules`.
- Before and after each command it lists the `hook.*` keys git would read for that checkout (all scopes and includes)
  and fails the call if there are any (`GIT_HOOK_CONFIGURED`); the check, not the switches, is the guarantee.
- It also lists the keys that make git run a program or reach another host and that the `-c` switches do not
  override: filter drivers, diff and merge drivers, credential helpers, `core.askpass`, URL rewrites, proxies,
  protocol allow-lists, `core.alternateRefsCommand` (which fetch runs through the shell), and submodule settings (a
  recursive fetch or status would run git in a submodule whose own config is never checked). Any of them in the
  repo's own (local or worktree) config fails the call (`GIT_CONFIG_UNSAFE`); system and global config are the
  operator's. So a checkout with submodules configured is always refused.
- `fetch` and `ls-remote` read `remote.origin.url` first and refuse transport helpers (`x::...`). See
  [Origin pinning](#origin-pinning).
- Git children get no `GIT_*` variables from outside, so `GIT_CONFIG_COUNT` or `GIT_CONFIG_PARAMETERS` cannot inject
  config.
- Path checks use `git diff --no-renames -z`, so a rename lists its old path too and cannot move a file out of a
  protected or frozen path, or out of reviewed code, unnoticed.

Before git runs in a thread's worktree, `src/worktree.mjs` checks that it is a linked worktree of its own project:
outside the project checkout, `.git` a plain file holding one `gitdir:` line that names a record directly under the
project's `.git/worktrees/`, that record pointing back at the worktree, and its `commondir` being the project's `.git`.
Otherwise the call is refused (`WORKTREE_GITDIR_INVALID`). Git then runs with `GIT_DIR`, `GIT_COMMON_DIR` and
`GIT_WORK_TREE` pinned to the checked values, and the record is checked again after the call. The path fences and
the post-review diff first run `git fsck` and refuse on any error (`GIT_OBJECTS_INVALID`), and a PR-form ready
handoff also needs GitHub's own compare of reviewed..head to show only `reviews/` files.

### Origin pinning

A thread can rewrite `remote.origin.url` in the shared repo config, to reach another host or to make a forged branch
look pushed. Pin each repo's expected origin URL when you install:

```json
"originPins": { "<repo>": "https://github.com/<github-owner>/<repo>.git" },
"usage": { "originUrl": "<usage-repo-origin-url>" }
```

The URL must match `git config remote.origin.url` in that checkout exactly. With a pin set, every `fetch` and
`ls-remote` in that checkout, the first one included, is refused (`GIT_REMOTE_CHANGED`) when the URL differs. A
checkout whose origin has more than one `url` line is always refused, since git fetches from the first while
`git config --get` shows the last, and so is a URL that is empty or holds whitespace. Pins are checked at startup: `https://` without credentials, `ssh://`,
`git@host:path`, `file://` or an absolute path; never a transport helper or a value that starts with `-`.

A refused checkout fails the tool call (`t3_git_status` and `t3_wake_context` included) rather than reading as
unpushed. A usage checkout that is refused gives no seat or spend readings at all until a fetch passes again, so
every start that needs one stops; its old local refs are never read. When the usage checkout is one of the project
clones and `usage.originUrl` is not set, that project's pin applies to it.

For a repo without a pin, the dispatcher falls back to first-use pinning: it records the URL it saw at its first
fetch from that checkout and refuses any change after that. This fallback trusts whatever URL was there at that first
fetch, and it starts over each time the dispatcher restarts, so set pins for every repo you can.

### Worker isolation

The dispatcher trusts three things a worker thread must never reach: the relay socket (anything that can write to it
can post job results, a ready handoff included, without the dispatcher's checks), the state directory (build ledger,
rate-limit counters, audit log) and the tokens file. Its config file and the programs it runs (`t3Bin`, `ghReadBin`,
`ghPrBin`, `tailscaleBin`) must not be writable by threads either: a program the worker could replace would run as
the dispatcher. The prompt rules in the hard-rules header are not a boundary.

Run the dispatcher as its own user (`<dispatcher-user>`, group `<dispatcher-group>`), not as the account that runs
T3 Code and its threads, and set `workerUser` (and `workerGroup`, if threads run with an extra group) to that account.
At every start the dispatcher runs the check in `src/isolation.mjs` twice: before it opens, creates or changes any of
these paths, and again after the relay answers and the state directory exists, before it listens. It refuses to
start (exit 78), with a message naming each problem, when:

- the worker is root or the dispatcher's own uid;
- the worker owns any checked path, any symlink on the way to one, or any directory above either (an owner can
  change the mode or repoint the link);
- the worker can write any directory above a checked path or a symlink on the way (a sticky directory it does not
  own is allowed), or a checked path does not exist yet and the worker could create it;
- the worker can read or write the relay socket, the tokens file or the audit log, can write the config file or any
  of the four programs, or has any access (read, write or search) to the state or prompts directory;
- a POSIX ACL entry gives the worker any of that, or a default ACL on those directories (named entries, the owning
  group entry or the other entry) would give it access to new files.

Symlinks are followed one hop at a time, so every link and every directory a path passes through is checked, not
only the final realpath. The worker counts both with and without `workerGroup`, so a mode that only the "other"
class opens is caught either way. The worker's uid, primary group and supplementary groups come from `id`, the
worker group from `getent group`, and ACLs from `getfacl`. When `getfacl` is not installed (a warning says so at
start) or cannot read a path, a path that `ls -l` marks as carrying an ACL is refused.

So install the `t3` CLI, the two GitHub wrappers and `tailscale` where the worker cannot write them, such as a
root-owned directory, not under the T3 Code account's home. The check does not cover `git` (found on `PATH`) or
the dispatcher's own install directory; keep those root-owned too (see [Setup](#setup)).

If T3 Code runs every thread in a sandbox (a mount namespace or a container) that cannot see `/run/t3-grok-relay`,
the state directory or `/etc/t3-grok-dispatcher`, you can set `"isolation": "sandbox"` instead. That turns the check
off and logs a warning at every start; the dispatcher cannot verify the sandbox for you.

## The watcher and wakes

`src/notify.mjs` runs inside the dispatcher. It spends no model tokens; it wakes Grok only when something changed.

| Every | Check |
|---|---|
| 20 s | Each ledgered thread's status from `t3 thread show` (local only): completed, failed, waiting, or stalled for 20 minutes with no progress. Subagent threads a worker spawned on its own, and top-level reserve or paid API threads nobody ledgered, raise `UNLEDGERED_THREAD_ALERT`. A reviewer whose worktree head moved or got dirty is marked a violation. A quota failure is logged as `QUOTA_HIT`. |
| 60 s (and at startup) | `tailscale status --json`: any peer whose host name starts with `botHostPrefix` but lacks `botTag` latches the server into `503` lockdown (`UNTAGGED_PEER_LOCKDOWN`) until restart. If `tailscale status` fails, the server returns 503 until it works again. With no prefix or tag configured it stays locked down. |
| 60 s | PR CI for builds with a PR: every 3 minutes for the first 30 minutes, every 15 minutes up to 4 hours, then paused (a full sweep runs every 4 hours). A merge by anyone not in `mergeApprovers`, or before the build was marked ready, raises `UNAUTHORIZED_MERGE_ALERT`. |
| 120 s | Open job board jobs aimed at the caller and posted by someone else (Revise requests). |
| 300 s | Seat readings, only while a build is active: crossing 90% either way. |

Each wake goes to the relay, which posts `{ "eventId", "event", "buildId", "at" }` (at most 256 bytes) to Grok's
webhook with a Bearer token. Events: `thread.completed`, `thread.failed`, `thread.waiting`, `thread.stalled_20m`,
`ci.failed`, `ci.passed`, `job.revise_queued`, `seat.crossed_90`, `seat.crossed_below_90`. The event id is a SHA-256
of the event's facts, so a retry reuses its slot; a `429` from the webhook drops the wake without retry. Grok then
calls `t3_wake_context` with the event id. When `jobboard.alertRepo` is set, security alerts are also posted to the
job board as "Needs Owner" jobs, so a person sees them even while Grok is locked out.

## What the host must provide

- **T3 Code** with its `t3` CLI, and its `policy.json` listing allowed drivers.
- **A projects directory** with one git clone per repo Grok may build in.
- **Two GitHub wrapper scripts**, run with `execFile`:
  - `gh-read <api-path>`: a GET against the GitHub REST API; prints the JSON body.
  - `gh-pr open <repo> <branch> <title> <body-file>`: opens a **draft** PR into `main`; prints the PR URL. On an
    error it prints `{"httpStatus":<code>,"message":...,"errors":[...]}` on stderr and exits non-zero.
  - `gh-pr comment <repo> <pr-number> <body-file>`: prints the comment URL.

  Use a GitHub App or token limited to `metadata:read`, `pull_requests:write` and `checks:read` (without
  `checks:read` every PR reads as unknown CI and is never reported ready) on the repos Grok may touch, keep its key
  out of the service account's reach, and have the wrapper itself refuse `main`, `master` and forbidden repos. The
  dispatcher refuses PR titles that start with `-` or `@` or hold control characters, but the wrapper should still
  treat every argument as data, not as an option.
- **Seat readings** committed to a git repository (`usageRepoDir`, read from `usage.ref`). Without a fresh primary
  reading, primary-seat starts are refused; without a fresh spend reading, paid API starts are refused:
  `{ "status": "ok", "time": "<ISO>", "windows": [{ "label": "5-hour", "percentUsed": 41, "resetsAt": "<ISO>" }, { "label": "Weekly · all models", ... }, { "label": "Weekly · Fable", ... }] }`,
  and an API spend reading `{ "time": "<ISO>", "anthropicUsd": 12.5, "xaiUsd": 3 }` if you use paid API providers.
- **A job board** that speaks MCP over HTTP with the tools `list_jobs`, `job_status`, `post_job`, `claim_job`,
  `post_result` and `cancel_job`, job ids like `j-20260101-120000-abcd`, and a token for the relay's caller name.
- **Grok Bot** with a webhook it can be woken on (URL and token), and the Tailscale setup above.

## Configuration

Copy `config.example.json` to `config.json` (git-ignored), replace every `<placeholder>`, and point
`T3_DISPATCHER_CONFIG` at it. Both processes refuse to start (exit 78) while a required setting is missing, any value
or key anywhere in the file is still a `<placeholder>`, or the fence policy does not compile.

| Key | Meaning |
|---|---|
| `allowedHosts` | `Host` header values the server answers, for example `<machine>.<tailnet>.ts.net:8443` |
| `tailscaleCap`, `tailscaleCapRole` | The application capability and role the Serve header must carry |
| `botHostPrefix`, `botTag` | How the tripwire recognizes the bot's device and the tag it must have |
| `projectsDir`, `policyFile`, `t3Bin` | T3 Code projects, its `policy.json`, its CLI |
| `ghReadBin`, `ghPrBin`, `githubOwner`, `mergeApprovers` | GitHub wrappers, the owner of allowed repos, logins allowed to merge |
| `workerUser`, `workerGroup` | The account that runs T3 Code threads, and an optional extra group they run with ([Worker isolation](#worker-isolation)) |
| `originPins` | Expected origin URL per project ([Origin pinning](#origin-pinning)) |
| `usageRepoDir`, `usage`, `spendCaps` | Where seat and spend readings live (`usage.originUrl` pins that checkout's origin), and the month-to-date USD stops (`0` refuses every paid start) |
| `providers` | T3 Code provider instance ids and their roles |
| `jobboard` | Job board URL (`https://`, or `http://` only to loopback or a tailnet `*.ts.net` name, never with credentials in it; POST requests refuse redirects), the relay's caller name, the repo for alert jobs (alerts are posted only when it is set), allowed model names |
| `policy` | Forbidden repos, production repos, repos without the GitHub App, protected directories, an optional freeze, forbidden ports, sensitive paths named in the hard-rules headers |
| `stateDir`, `tokensFile`, `relaySocketPath` | Ledger, audit log and counters; hashed tokens; the relay socket |

The dispatcher also needs every path setting absolute, `allowedHosts` a list of host names, the usage checkout a
readable git checkout, and a valid provider map. The relay needs a safe job board URL and webhook and token files that
hold real values (a missing or empty webhook config or job board token stops it with exit 78); it exits 66 if the
denylist is missing or empty. The dispatcher exits 66 if the relay's denylist is
not loaded, and 69 (so systemd retries) if the relay is down or slow.

The relay reads its own copy of the config holding at least `jobboard` and `policy`. Under systemd it arrives as a
credential, like the secret files, so every file can stay `0400 root:root`:

| File (`0400 root:root`) | Contents |
|---|---|
| `/etc/t3-grok-dispatcher/relay-config.json` | The relay's config (`LoadCredential=config:...`). |
| `/etc/t3-grok-dispatcher/denylist.txt` | One name per line (`#` comments allowed). Must not be empty. |
| `/etc/t3-grok-dispatcher/jobboard-token` | The job board token for the caller name. |
| `/etc/t3-grok-dispatcher/webhook.json` | `{ "url": "https://...", "token": "..." }` for Grok's wake webhook. |

## Setup

Requires Node 22 or newer, git, and Linux with systemd for the deploy units.

1. Create the dispatcher's own account (`<dispatcher-user>`, group `<dispatcher-group>`). Do not add the T3 Code
   account to that group. The dispatcher account needs to run the `t3` CLI against the T3 Code service and read and
   fetch in the project clones (group access plus `safe.directory` entries for those paths in its own git config).
2. Install the code read-only in a root-owned directory (`<install-dir>`) from a pinned commit, then run
   `npm ci --omit=dev` there. The relay runs as a systemd `DynamicUser` with `ProtectHome=yes`, so `<install-dir>`
   must be outside `/home` and `/root` and readable by every user (directories `0755`, files `0644`).
   Put the `t3` CLI, the two GitHub wrappers and `tailscale` in root-owned locations as well.
3. Create `/etc/t3-grok-dispatcher` (`0710 root:<dispatcher-group>`) and the four `0400 root:root` files above. Keep
   `stateDir` owned by the dispatcher account, mode `0700`.
4. Mint Grok's token in an interactive terminal (it refuses to print a token into a pipe or file):

   ```sh
   sudo T3_DISPATCHER_GROUP=<dispatcher-group> node <install-dir>/bin/dispatcher-token.mjs add grok --role worker --note "Grok Bot"
   ```

   `rotate`, `revoke` and `list` work the same way; `rotate` and `revoke` keep the existing file's group when
   `T3_DISPATCHER_GROUP` is not set.
5. Fill in `config.json`, including `workerUser`, an `originPins` entry for every repo, and `usage.originUrl`.
6. Fill in and install the units in `deploy/`: `t3-grok-relay.socket` and `t3-grok-relay.service` as system units,
   `t3-grok-dispatcher.service` as a user unit for the dispatcher's account. Run
   `sudo loginctl enable-linger <dispatcher-user>` so the user unit runs without a login session. Enable the socket,
   then the dispatcher.
   If the worker isolation check fails, the dispatcher exits 78 and the log names each path to fix.
7. Set up Tailscale Serve and the ACL grant as above, approve the bot's device with its tag, and add the connector in
   Grok Bot.
8. Before live builds, check from the bot's side that the endpoint answers `401` without a token and that other ports
   and machines on the tailnet time out; from loopback or a peer the grant does not cover, that a request without the
   capability header gets `403`; from a test thread, that it cannot open the relay socket, the state directory or the
   tokens file; and that a test wake reaches Grok.

## Rollback

```sh
# Stop the endpoint (service account, no sudo), then fail or cancel the caller's open jobs:
systemctl --user disable --now t3-grok-dispatcher.service
T3_DISPATCHER_CONFIG=<config-dir>/config.json node <install-dir>/bin/dispatcher-drain.mjs

# Revoke the token, stop the relay, close the door:
sudo node <install-dir>/bin/dispatcher-token.mjs revoke grok
sudo systemctl disable --now t3-grok-relay.socket t3-grok-relay.service
sudo tailscale serve --https=8443 off
```

Then remove the bot's device and its grant in the Tailscale admin console, and revoke the relay's job board token.

## Tests

```sh
npm ci
npm test
```

The suite runs offline against fakes: a fake `t3` CLI, fake GitHub wrappers, bare git repos in a temp directory, an
in-memory job board, and a local webhook sink. It needs `git` on `PATH`. It covers the bind guard and auth layers,
token file permissions, seat stops and staleness, single flight and crash recovery, the fences, the ready handoff
checks, token roles, the guard's Unicode folding, relay caps and fail-closed startup, the watcher's alerts and
lockdown, the rollback drain, the worker isolation check (against an invented file tree and invented id lookups) and
origin pinning.

One test needs git 2.54 or newer (config-defined hooks); on an older git it is skipped with that reason. Set
`REQUIRE_GIT_CONFIG_HOOKS=1` to make it fail instead. CI (`.github/workflows/test.yml`) runs the suite on Node 24 with
the runner's git, and again with git from the git-core PPA and `REQUIRE_GIT_CONFIG_HOOKS=1`.

## Reporting a vulnerability

See [SECURITY.md](SECURITY.md). Please do not open a public issue for a security problem.

## License

MIT. See [LICENSE](LICENSE).
