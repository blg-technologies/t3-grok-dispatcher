// Unix socket client used by the dispatcher and notify.mjs to call t3-grok-relay over /run/t3-grok-relay/relay.sock.
// Fails closed whenever the relay is unreachable or refuses a check.
import net from 'node:net';
import { scrub } from './shared.mjs';

// 64 KB check window: covers the full 32 KB MCP return budget plus 32 KB lookahead while staying
// well below relay.sock's 256 KB JSON frame cap even after JSON escaping.
const MAX_CHECK_TEXT_BYTES = 64 * 1024;

function capUtf8Clean(text, maxBytes) {
  const s = String(text ?? '');
  const buf = Buffer.from(s, 'utf8');
  if (buf.length <= maxBytes) return s;
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  return buf.subarray(0, end).toString('utf8');
}

export class RelayError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export class RelayClient {
  constructor({
    socketPath = process.env.GROK_RELAY_SOCK || '/run/t3-grok-relay/relay.sock',
    timeoutMs = 15_000,
  } = {}) {
    this.socketPath = socketPath;
    this.timeoutMs = timeoutMs;
  }

  send(payload) {
    return new Promise((resolve, reject) => {
      const socket = net.createConnection({ path: this.socketPath });
      let buf = '';
      let settled = false;
      const done = (err, val) => {
        if (settled) return;
        settled = true;
        socket.destroy();
        if (err) reject(err);
        else resolve(val);
      };

      socket.setEncoding('utf8');
      socket.setTimeout(this.timeoutMs, () => done(new RelayError('RELAY_TIMEOUT', 't3-grok-relay socket timed out')));
      socket.on('error', (e) => done(new RelayError('RELAY_UNAVAILABLE', `t3-grok-relay unavailable (${e.code || e.message})`)));
      socket.on('connect', () => {
        socket.write(JSON.stringify(payload) + '\n');
      });
      socket.on('data', (chunk) => {
        buf += chunk;
        const nl = buf.indexOf('\n');
        if (nl === -1) return;
        try {
          const parsed = JSON.parse(buf.slice(0, nl));
          done(null, parsed);
        } catch {
          done(new RelayError('RELAY_BAD_JSON', 'invalid JSON from t3-grok-relay'));
        }
      });
      socket.on('end', () => {
        if (!settled) done(new RelayError('RELAY_CLOSED', 't3-grok-relay closed connection without response'));
      });
    });
  }

  async healthCheck() {
    const res = await this.send({ action: 'check_text', text: '', healthProbe: true });
    if (!res?.ok || !res?.denylistLoaded) {
      throw new RelayError('RELAY_DENYLIST_NOT_LOADED', res?.error || 'denylist not loaded in t3-grok-relay');
    }
    return { ok: true, denylistLoaded: true };
  }

  async checkText(text) {
    const res = await this.send({ action: 'check_text', text: String(text || '') });
    if (!res || typeof res.ok !== 'boolean') {
      throw new RelayError('RELAY_CHECK_FAILED', 't3-grok-relay check_text returned invalid response');
    }
    return res;
  }

  async assertInboundClean(text, label = 'input') {
    const s = String(text || '');
    if (Buffer.byteLength(s, 'utf8') > MAX_CHECK_TEXT_BYTES * 2) {
      throw new RelayError('RELAY_PAYLOAD_TOO_LARGE', `${label} exceeds relay check_text size limit`);
    }
    const res = await this.checkText(s);
    if (!res.ok) {
      const code = res.kind === 'denylist'
        ? 'DENYLIST_REFUSED'
        : res.kind === 'secret'
          ? 'SECRET_REFUSED'
          : res.kind === 'rate_limit'
            ? 'RELAY_RATE_LIMIT'
            : 'RELAY_GUARD_REFUSED';
      throw new RelayError(
        code,
        `${label} refused by t3-grok-relay guard (${res.kind || res.error || 'blocked'})`,
      );
    }
    return true;
  }

  // Scrubs inline secrets across the ENTIRE raw text first, caps to 64 KB so >256 KB thread outputs
  // never trip PAYLOAD_TOO_LARGE on relay.sock, and distinguishes actual denylist/secret redactions
  // from relay rate-limit errors.
  async guardOutboundText(rawText, { onRedact = null } = {}) {
    const scrubbed = scrub(String(rawText ?? ''));
    if (!scrubbed) return { text: scrubbed, redacted: false, kind: null };
    const capped = capUtf8Clean(scrubbed, MAX_CHECK_TEXT_BYTES);
    const res = await this.checkText(capped);
    if (!res.ok) {
      if (res.kind === 'denylist' || res.kind === 'secret') {
        if (onRedact) onRedact(res.kind);
        return { text: '[WITHHELD BY DENYLIST GUARD]', redacted: true, kind: res.kind };
      }
      throw new RelayError(
        res.kind === 'rate_limit' ? 'RELAY_RATE_LIMIT' : 'RELAY_CHECK_REFUSED',
        res.error || 't3-grok-relay check_text refused outbound text',
      );
    }
    return { text: capped, redacted: false, kind: null };
  }

  // Batch-first outbound list guard with binary-search (bisection) isolation on denylist hits:
  // consumes 0 calls when empty, 1 call when clean, and O(k * log2 N) calls on hits so a 50-row list
  // never exhausts the relay's 30/min check_text cap.
  async guardOutboundStrings(items, { onRedact = null } = {}) {
    const scrubbedList = items.map((s) => capUtf8Clean(scrub(String(s ?? '')), MAX_CHECK_TEXT_BYTES));
    if (!scrubbedList.some(Boolean)) return scrubbedList;

    const checkSlice = async (slice) => {
      const nonEmpty = slice.filter(Boolean);
      if (nonEmpty.length === 0) return slice;
      const combined = nonEmpty.join('\n');
      if (Buffer.byteLength(combined, 'utf8') <= MAX_CHECK_TEXT_BYTES) {
        const res = await this.checkText(combined);
        if (res.ok) return slice;
        if (res.kind !== 'denylist' && res.kind !== 'secret') {
          throw new RelayError(
            res.kind === 'rate_limit' ? 'RELAY_RATE_LIMIT' : 'RELAY_CHECK_REFUSED',
            res.error || 't3-grok-relay check_text refused outbound batch',
          );
        }
        if (slice.length === 1) {
          if (onRedact) onRedact(res.kind);
          return ['[WITHHELD BY DENYLIST GUARD]'];
        }
      } else if (slice.length === 1) {
        const res = await this.checkText(slice[0]);
        if (res.ok) return slice;
        if (res.kind === 'denylist' || res.kind === 'secret') {
          if (onRedact) onRedact(res.kind);
          return ['[WITHHELD BY DENYLIST GUARD]'];
        }
        throw new RelayError(
          res.kind === 'rate_limit' ? 'RELAY_RATE_LIMIT' : 'RELAY_CHECK_REFUSED',
          res.error || 't3-grok-relay check_text refused outbound item',
        );
      }
      const mid = Math.floor(slice.length / 2);
      const left = await checkSlice(slice.slice(0, mid));
      const right = await checkSlice(slice.slice(mid));
      return [...left, ...right];
    };

    return checkSlice(scrubbedList);
  }

  async jbCall(op, args = {}) {
    const res = await this.send({ action: 'jb_call', op, args });
    if (!res?.ok) {
      throw new RelayError('RELAY_JB_ERROR', res?.error || `jb_call(${op}) failed`);
    }
    return res.data;
  }

  async webhookWake(payload) {
    return this.send({ action: 'webhook_wake', payload });
  }
}
