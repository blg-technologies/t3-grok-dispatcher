// A small in-memory job board MCP server for tests. It speaks the same tool names the relay calls
// (list_jobs, job_status, post_job, claim_job, post_result, cancel_job) over Streamable HTTP with
// per-caller Bearer tokens, and keeps every job in memory.
import crypto from 'node:crypto';
import http from 'node:http';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';

const pad = (n, w = 2) => String(n).padStart(w, '0');

function newJobId(now) {
  const d = now();
  const stamp = `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}-${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}`;
  return `j-${stamp}-${crypto.randomBytes(2).toString('hex')}`;
}

export function createFakeJobboard({ tokens = {}, now = () => new Date() } = {}) {
  const jobs = new Map();

  const store = {
    async post(fields, by) {
      const job = {
        id: newJobId(now),
        title: String(fields.title || ''),
        brief: String(fields.brief || ''),
        target: String(fields.target || 'anyone'),
        repo: fields.repo ?? null,
        model: fields.model ?? null,
        priority: fields.priority || 'normal',
        minutes: fields.minutes ?? null,
        private: fields.private === true,
        uses: Array.isArray(fields.uses) ? fields.uses : [],
        status: 'open',
        postedBy: by,
        claimedBy: null,
        created: now().toISOString(),
        history: [{ at: now().toISOString(), by, note: 'posted' }],
      };
      jobs.set(job.id, job);
      return { ...job };
    },
    get(id) {
      const job = jobs.get(id);
      if (!job) throw new Error(`no job ${id}`);
      return job;
    },
    list({ status = 'active', target = null, limit = 25 } = {}) {
      const want = (j) => {
        if (status === 'any') return true;
        if (status === 'active') return j.status === 'open' || j.status === 'claimed';
        return j.status === status;
      };
      return [...jobs.values()]
        .filter((j) => want(j) && (!target || j.target === target))
        .slice(0, limit)
        .map((j) => ({ ...j }));
    },
    claim(id, by, models = []) {
      const job = store.get(id);
      if (job.status !== 'open') throw new Error(`job ${id} is ${job.status}`);
      if (job.target !== by && job.target !== 'anyone') throw new Error(`job ${id} is for ${job.target}`);
      if (job.model && models.length && !models.includes(job.model)) throw new Error(`job ${id} needs model ${job.model}`);
      job.status = 'claimed';
      job.claimedBy = by;
      job.history.push({ at: now().toISOString(), by, note: 'claimed' });
      return { ...job };
    },
    finish(id, by, { status, summary, links = [] }) {
      const job = store.get(id);
      if (job.status !== 'claimed' || job.claimedBy !== by) throw new Error(`job ${id} is not claimed by ${by}`);
      job.status = status;
      job.result = { summary, links, at: now().toISOString() };
      job.history.push({ at: now().toISOString(), by, note: status });
      return { ...job };
    },
    cancel(id, by, reason = '') {
      const job = store.get(id);
      if (job.status !== 'open') throw new Error(`job ${id} is ${job.status}`);
      if (job.postedBy !== by) throw new Error(`job ${id} was posted by someone else`);
      job.status = 'cancelled';
      job.history.push({ at: now().toISOString(), by, note: reason ? `cancelled: ${reason}` : 'cancelled' });
      return { ...job };
    },
  };

  const text = (obj) => ({ content: [{ type: 'text', text: JSON.stringify(obj) }] });
  const fail = (e) => ({ isError: true, content: [{ type: 'text', text: e.message || String(e) }] });
  const wrap = (fn) => async (args) => {
    try { return text(await fn(args)); } catch (e) { return fail(e); }
  };

  function buildMcp(caller) {
    const server = new McpServer({ name: 'fake-jobboard', version: '0.0.1' });
    server.registerTool('list_jobs', {
      inputSchema: { status: z.string().optional(), target: z.string().optional(), limit: z.number().int().optional() },
    }, wrap(async (a) => {
      const list = store.list(a);
      return { count: list.length, jobs: list };
    }));
    server.registerTool('job_status', { inputSchema: { id: z.string() } }, wrap(async (a) => ({ ...store.get(a.id) })));
    server.registerTool('post_job', {
      inputSchema: {
        title: z.string(),
        brief: z.string(),
        target: z.string().optional(),
        private: z.boolean().optional(),
        uses: z.array(z.string()).optional(),
        repo: z.string().optional(),
        priority: z.string().optional(),
        model: z.string().optional(),
        minutes: z.number().optional(),
      },
    }, wrap(async (a) => store.post(a, caller)));
    server.registerTool('claim_job', {
      inputSchema: { id: z.string(), has: z.array(z.string()).optional(), models: z.array(z.string()).optional() },
    }, wrap(async (a) => store.claim(a.id, caller, a.models || [])));
    server.registerTool('post_result', {
      inputSchema: { id: z.string(), status: z.enum(['done', 'failed']), summary: z.string(), links: z.array(z.string()).optional() },
    }, wrap(async (a) => store.finish(a.id, caller, a)));
    server.registerTool('cancel_job', {
      inputSchema: { id: z.string(), reason: z.string().optional() },
    }, wrap(async (a) => store.cancel(a.id, caller, a.reason)));
    return server;
  }

  const httpServer = http.createServer(async (req, res) => {
    const m = /^Bearer\s+(\S+)$/i.exec(String(req.headers.authorization || ''));
    const caller = m ? tokens[m[1]] : null;
    if (!caller) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end('{"error":"unauthorized"}');
      return;
    }
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : undefined;
    const mcp = buildMcp(caller);
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on('close', () => { transport.close(); mcp.close(); });
    await mcp.connect(transport);
    await transport.handleRequest(req, res, body);
  });

  return { httpServer, store };
}
