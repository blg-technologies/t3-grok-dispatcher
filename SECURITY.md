# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's private vulnerability reporting:

1. Open this repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Describe the problem, the version or commit you tested, and the steps to reproduce it.

Please do not open a public issue, pull request or discussion for a security problem, and do not include real
tokens, host names or other private data in a report. Placeholders are fine.

## What to expect

This is an early project. Reports are read, but there is no promised response time and no bug bounty. When a report
is confirmed, the fix is made in this repository, and you are credited if you want to be.

## Scope

In scope: the code in this repository (the dispatcher, the relay, the token and drain tools) and the example deploy
units and configuration.

Out of scope: T3 Code, Grok Bot, Tailscale, GitHub, the job board you connect it to, and problems that need an
attacker who already controls the dispatcher's account or root on the host.

## Supported versions

Only the latest commit on `main` is supported.
