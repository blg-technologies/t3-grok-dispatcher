// Hermetic test harness builders: temp git repos, fake t3 CLI, fake gh-read / gh-pr binaries,
// invented client denylist (never real client names), and authenticated MCP client caller.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

// Invented fictional company names only (never real client names).
export const INVENTED_DENYLIST = [
  '# Fictional test denylist fixtures',
  'AcmeWidgetCorp',
  'NorthwindFictional',
];

export const VALID_CAP_HEADER = JSON.stringify({
  'example.com/cap/t3-grok-dispatcher': [{ role: 'build-manager' }],
});

export function makeTempDir(prefix = 't3-grok-dispatcher-test-') {
  const dir = fs.mkdtempSync(path.join('/tmp', prefix));
  fs.chmodSync(dir, 0o700);
  return dir;
}

export function git(dir, args) {
  return execFileSync('git', ['-C', dir, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

export function initBareAndClone(baseDir, repoName, { files = { 'README.md': `# ${repoName}\n` }, sparseProtected = false } = {}) {
  const remotesDir = path.join(baseDir, 'remotes');
  const projectsDir = path.join(baseDir, 'projects');
  fs.mkdirSync(remotesDir, { recursive: true });
  fs.mkdirSync(projectsDir, { recursive: true });

  const barePath = path.join(remotesDir, `${repoName}.git`);
  execFileSync('git', ['init', '--bare', '-q', '-b', 'main', barePath], { stdio: 'pipe' });

  const seedPath = path.join(baseDir, `seed-${repoName}`);
  execFileSync('git', ['clone', '-q', barePath, seedPath], { stdio: 'pipe' });
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(seedPath, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  git(seedPath, ['add', '-A']);
  git(seedPath, ['-c', 'user.name=test', '-c', 'user.email=test@example.com', 'commit', '-q', '-m', 'initial']);
  git(seedPath, ['push', '-q', '-u', 'origin', 'main']);
  fs.rmSync(seedPath, { recursive: true, force: true });

  const clonePath = path.join(projectsDir, repoName);
  execFileSync('git', ['clone', '-q', barePath, clonePath], { stdio: 'pipe' });

  if (sparseProtected) {
    git(clonePath, ['sparse-checkout', 'set', '--no-cone', '/*', '!/sealed/', '!/owner/']);
  }

  return { barePath, clonePath, projectsDir };
}

export function writeUsageCommits(bareUsagePath, baseDir, { primary, reserve, apiSpend = null }) {
  const writer = path.join(baseDir, `usage-writer-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`);
  execFileSync('git', ['clone', '-q', bareUsagePath, writer], { stdio: 'pipe' });
  fs.mkdirSync(path.join(writer, 'usage'), { recursive: true });
  if (primary !== undefined) {
    if (primary === null) fs.rmSync(path.join(writer, 'usage', 'primary-seat.json'), { force: true });
    else fs.writeFileSync(path.join(writer, 'usage', 'primary-seat.json'), typeof primary === 'string' ? primary : JSON.stringify(primary));
  }
  if (reserve !== undefined) {
    if (reserve === null) fs.rmSync(path.join(writer, 'usage', 'reserve-seat.json'), { force: true });
    else fs.writeFileSync(path.join(writer, 'usage', 'reserve-seat.json'), typeof reserve === 'string' ? reserve : JSON.stringify(reserve));
  }
  if (apiSpend !== null) {
    fs.writeFileSync(path.join(writer, 'usage', 'api-spend.json'), typeof apiSpend === 'string' ? apiSpend : JSON.stringify(apiSpend));
  }
  git(writer, ['add', '-A']);
  git(writer, ['-c', 'user.name=usage', '-c', 'user.email=usage@example.com', 'commit', '-q', '--allow-empty', '-m', 'usage update']);
  git(writer, ['push', '-q', 'origin', 'main']);
  fs.rmSync(writer, { recursive: true, force: true });
}

// Writes an executable fake `t3` CLI matching t3 v0.1.13 async start/send/show/list shapes.
export function createFakeT3Binary(baseDir) {
  const stateDir = path.join(baseDir, 'fake-t3-state');
  fs.mkdirSync(stateDir, { recursive: true });
  const binPath = path.join(baseDir, 'fake-t3.mjs');

  const script = `#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const stateDir = ${JSON.stringify(stateDir)};
const dbFile = path.join(stateDir, 'threads.json');
const callsFile = path.join(stateDir, 'calls.jsonl');
const ctlFile = path.join(stateDir, 'control.json');

const loadDb = () => (fs.existsSync(dbFile) ? JSON.parse(fs.readFileSync(dbFile, 'utf8')) : { seq: 0, threads: {} });
const saveDb = (d) => fs.writeFileSync(dbFile, JSON.stringify(d, null, 2));
const loadCtl = () => (fs.existsSync(ctlFile) ? JSON.parse(fs.readFileSync(ctlFile, 'utf8')) : {});

const argv = process.argv.slice(2);
const flag = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };
const flagAll = (name) => argv.reduce((acc, v, i) => (v === name ? [...acc, argv[i + 1]] : acc), []);

let stdin = '';
if (argv[argv.length - 1] === '-') {
  stdin = fs.readFileSync(0, 'utf8');
}
fs.appendFileSync(callsFile, JSON.stringify({ argv, stdin, envKeys: Object.keys(process.env).sort() }) + '\\n');
const ctl = loadCtl();

if (argv[0] === 'thread' && argv[1] === 'list') {
  if (ctl.failListAfterStart && fs.existsSync(path.join(stateDir, 'fail-next-list'))) {
    fs.rmSync(path.join(stateDir, 'fail-next-list'), { force: true });
    console.error('simulated listThreads failure');
    process.exit(1);
  }
  const proj = flag('--project');
  const db = loadDb();
  const rows = Object.values(db.threads)
    .filter((t) => !proj || t.project === proj)
    .map(({ threadId, title, status, createdAt, updatedAt, providerListHint, modelListHint }) => ({
      threadId,
      title,
      status,
      createdAt,
      updatedAt,
      ...(providerListHint ? { providerInstanceId: providerListHint, model: modelListHint } : {}),
    }));
  console.log(JSON.stringify(rows));
  process.exit(0);
}

if (argv[0] === 'thread' && argv[1] === 'show') {
  if (ctl.showDelayMs) {
    await new Promise((r) => setTimeout(r, ctl.showDelayMs));
  }
  const id = argv[2];
  const count = Number(flag('--messages') ?? 0);
  const db = loadDb();
  const t = db.threads[id];
  if (!t) {
    console.error('Thread not found');
    process.exit(1);
  }
  const { messages = [], pendingBackgroundTasks = [], error = null, ...thread } = t;
  if (pendingBackgroundTasks.length) thread.pendingBackgroundTasks = pendingBackgroundTasks;
  fs.writeSync(1, JSON.stringify({
    error,
    thread,
    messages: count > 0 ? messages.slice(-count) : [],
  }) + '\\n');
  process.exit(0);
}

if (argv[0] === 'thread' && argv[1] === 'start') {
  if (ctl.startDelayMs) {
    await new Promise((r) => setTimeout(r, ctl.startDelayMs));
  }
  if (ctl.failStart) {
    console.error(ctl.failStart);
    process.exit(1);
  }
  const project = argv[argv.length - 2];
  const branch = flag('--branch');
  const base = flag('--worktree');
  const provider = ctl.overrideShowProvider || flag('--provider');
  const model = ctl.overrideShowModel || flag('--model');
  const title = flag('--title');

  const db = loadDb();
  db.seq += 1;
  const threadId = 'mcp:fake-' + db.seq;
  const runId = 'run:' + db.seq + ':1';
  // worktreeInsideProject: misplace the worktree inside the project checkout (the server must refuse it).
  const wt = ctl.worktreeInsideProject
    ? path.join(project, '.wt-' + branch.replaceAll('/', '-') + '-' + db.seq)
    : path.join(stateDir, 'worktrees', branch.replaceAll('/', '-') + '-' + db.seq);
  fs.mkdirSync(path.dirname(wt), { recursive: true });
  execFileSync('git', ['-C', project, 'worktree', 'add', '-q', '-b', branch, wt, base], { stdio: 'pipe' });

  const nowIso = new Date().toISOString();
  db.threads[threadId] = {
    threadId,
    project,
    title,
    branch,
    worktreePath: wt,
    providerInstanceId: provider,
    model,
    options: flagAll('--option'),
    status: ctl.initialStatus || 'running',
    activeRunId: (ctl.initialStatus && ctl.initialStatus !== 'running' && ctl.initialStatus !== 'waiting') ? null : runId,
    messages: [{ role: 'assistant', text: ctl.initialReply || 'Started build step.' }],
    pendingBackgroundTasks: [],
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  saveDb(db);
  if (ctl.omitStartThreadId) {
    if (ctl.failListAfterStart) {
      fs.writeFileSync(path.join(stateDir, 'fail-next-list'), '1');
    }
    console.log(JSON.stringify({ runId, status: db.threads[threadId].status }));
    process.exit(0);
  }
  console.log(JSON.stringify({ threadId, runId, status: db.threads[threadId].status }));
  process.exit(0);
}

if (argv[0] === 'thread' && argv[1] === 'send') {
  const id = argv[2];
  const db = loadDb();
  const t = db.threads[id];
  if (!t) { console.error('Thread not found'); process.exit(1); }
  const runId = 'run:' + id + ':send-' + Date.now();
  t.status = 'running';
  t.activeRunId = runId;
  t.messages = [...(t.messages || []), { role: 'user', text: stdin }];
  t.updatedAt = new Date().toISOString();
  saveDb(db);
  console.log(JSON.stringify({ threadId: id, runId, status: 'running' }));
  process.exit(0);
}

console.error('unknown fake-t3 command: ' + argv.join(' '));
process.exit(64);
`;
  fs.writeFileSync(binPath, script, { mode: 0o755 });

  return {
    binPath,
    stateDir,
    readCalls() {
      const f = path.join(stateDir, 'calls.jsonl');
      if (!fs.existsSync(f)) return [];
      return fs.readFileSync(f, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
    },
    setControl(obj) {
      fs.writeFileSync(path.join(stateDir, 'control.json'), JSON.stringify(obj));
    },
    mutateThreads(fn) {
      const f = path.join(stateDir, 'threads.json');
      const db = fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : { seq: 0, threads: {} };
      fn(db);
      fs.writeFileSync(f, JSON.stringify(db, null, 2));
    },
  };
}

export function createFakeGhBinaries(baseDir) {
  const stateDir = path.join(baseDir, 'fake-gh-state');
  fs.mkdirSync(stateDir, { recursive: true });
  const fixtureFile = path.join(stateDir, 'fixtures.json');
  const prModeFile = path.join(stateDir, 'pr-mode.json');
  const callsFile = path.join(stateDir, 'gh-calls.jsonl');
  fs.writeFileSync(fixtureFile, '{}');
  fs.writeFileSync(prModeFile, JSON.stringify({ mode: 'ok', nextNumber: 120 }));

  const ghReadBin = path.join(baseDir, 'fake-gh-read.mjs');
  fs.writeFileSync(ghReadBin, `#!/usr/bin/env node
import fs from 'node:fs';
const apiPath = process.argv[2];
fs.appendFileSync(${JSON.stringify(callsFile)}, JSON.stringify({ bin: 'gh-read', apiPath }) + '\\n');
const fx = JSON.parse(fs.readFileSync(${JSON.stringify(fixtureFile)}, 'utf8'));
// Query strings other than PR list filters are ignored when looking up a fixture (check-runs?per_page=100).
const key = apiPath.includes('/pulls?') ? apiPath : apiPath.split('?')[0];
if (!(key in fx)) {
  if (apiPath.includes('/pulls?')) { console.log('[]'); process.exit(0); }
  process.exit(22);
}
console.log(JSON.stringify(fx[key]));
`, { mode: 0o755 });

  const ghPrBin = path.join(baseDir, 'fake-gh-pr.mjs');
  fs.writeFileSync(ghPrBin, `#!/usr/bin/env node
import fs from 'node:fs';
const [cmd, repo, arg3, arg4, arg5] = process.argv.slice(2);
const bodyFile = cmd === 'open' ? arg5 : arg4;
const body = bodyFile && fs.existsSync(bodyFile) ? fs.readFileSync(bodyFile, 'utf8') : '';
fs.appendFileSync(${JSON.stringify(callsFile)}, JSON.stringify({ bin: 'gh-pr', cmd, repo, arg3, arg4, body }) + '\\n');
const ctl = JSON.parse(fs.readFileSync(${JSON.stringify(prModeFile)}, 'utf8'));
if (ctl.mode === '422') {
  process.stderr.write(JSON.stringify({
    httpStatus: 422,
    message: 'Validation Failed',
    errors: [{ message: ctl.message || 'Draft pull requests are not supported on this repository.' }],
  }) + '\\n');
  process.exit(22);
}
if (cmd === 'open') {
  console.log('https://github.com/example-org/' + repo + '/pull/' + (ctl.nextNumber || 120));
  process.exit(0);
}
if (cmd === 'comment') {
  console.log('https://github.com/example-org/' + repo + '/pull/' + arg3 + '#issuecomment-1');
  process.exit(0);
}
process.exit(2);
`, { mode: 0o755 });

  return {
    ghReadBin,
    ghPrBin,
    setFixtures(obj) {
      fs.writeFileSync(fixtureFile, JSON.stringify(obj, null, 2));
    },
    setPrMode(obj) {
      fs.writeFileSync(prModeFile, JSON.stringify(obj));
    },
    readCalls() {
      if (!fs.existsSync(callsFile)) return [];
      return fs.readFileSync(callsFile, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
    },
  };
}

export function rawHttpRequest({ port, method = 'POST', reqPath = '/mcp', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        method,
        path: reqPath,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            text: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    if (body !== null && body !== undefined) req.write(body);
    req.end();
  });
}

export async function callMcpTool({
  port,
  token,
  tool,
  args = {},
  host = 'dispatcher.tailnet.invalid:8443',
  capHeader = VALID_CAP_HEADER,
  meta = null,
}) {
  const headers = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    host,
  };
  if (capHeader !== null) headers['tailscale-app-capabilities'] = capHeader;
  if (token !== null) headers.authorization = `Bearer ${token}`;

  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: {
      name: tool,
      arguments: args,
      ...(meta ? { _meta: meta } : {}),
    },
  });

  const resp = await rawHttpRequest({ port, method: 'POST', reqPath: '/mcp', headers, body });
  let json = null;
  try { json = JSON.parse(resp.text); } catch { json = null; }
  const contentText = json?.result?.content?.[0]?.text ?? null;
  let data = null;
  if (contentText) {
    try { data = JSON.parse(contentText); } catch { data = contentText; }
  }
  return {
    httpStatus: resp.status,
    headers: {
      get: (name) => resp.headers[String(name || '').toLowerCase()] ?? null,
    },
    rpc: json,
    isError: Boolean(json?.result?.isError),
    data,
    rawText: contentText,
  };
}
