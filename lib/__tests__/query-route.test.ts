// KAN-447 stage 3: POST /api/query behind QUERY_SERVICE=1, for signed-in
// callers only, forwarding to the query process's Unix socket.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { NextRequest } from 'next/server';
import { POST } from '@/app/api/query/route';
import { QUERY_TIMEOUT_MS, querySocketPath, sendQuery } from '@/lib/query/client';
import { OneTimeCodes } from '@/lib/relay-auth/codes';
import { resetRelayAuthForTests } from '@/lib/relay-auth/state';

const SESSION = 'b'.repeat(64);
const URL = 'http://127.0.0.1:3000/api/query';
const QUERY = { kind: 'coverage', range: { fromMs: 0, toMs: 60000 } };

let dir = '';
let server: net.Server | null = null;
let seen: string[] = [];
let connections = 0;
let closes = 0;

function req(
  body: unknown,
  headers: Record<string, string> = { authorization: `Bearer ${SESSION}` },
  signal?: AbortSignal,
): NextRequest {
  return new NextRequest(URL, {
    method: 'POST',
    signal,
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

/** A fake query process: answers each request line with `answer(request)`. */
async function fake(answer: (request: { requestId: string }) => string | null): Promise<void> {
  fs.mkdirSync(path.join(dir, 'run'), { recursive: true });
  const mine = net.createServer((socket) => {
    connections += 1;
    // Only this test's server counts: an earlier server's sockets can
    // close after the counters are reset.
    socket.on('close', () => {
      if (server === mine) closes += 1;
    });
    let buffer = '';
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      const nl = buffer.indexOf('\n');
      if (nl < 0) return;
      const line = buffer.slice(0, nl);
      seen.push(line);
      const reply = answer(JSON.parse(line));
      if (reply !== null) socket.write(reply + '\n');
    });
    socket.on('error', () => {});
  });
  server = mine;
  await new Promise<void>((resolve) => server!.listen(path.join(dir, 'run', 'query.sock'), resolve));
}

function signIn() {
  vi.stubEnv('RELAY_CALLER_AUTH', '1');
  globalThis.__relayAuth = { status: 'ready', relayToken: 'a'.repeat(64), sessionToken: SESSION, proxySecret: null, codes: new OneTimeCodes() };
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nq-'));
  vi.stubEnv('NETMON_QUERY_ROOT', dir);
  vi.stubEnv('QUERY_SERVICE', '1');
  vi.stubEnv('RELAY_CALLER_AUTH', '');
  resetRelayAuthForTests();
  seen = [];
  connections = 0;
  closes = 0;
});

afterEach(async () => {
  vi.unstubAllEnvs();
  resetRelayAuthForTests();
  if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
  server = null;
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('POST /api/query', () => {
  it('is 404 with QUERY_SERVICE unset', async () => {
    vi.stubEnv('QUERY_SERVICE', '');
    await fake(() => '{}');
    const res = await POST(req({ query: QUERY }));
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: 'query_disabled' });
    expect(connections).toBe(0);
  });

  it('says sign-in required with RELAY_CALLER_AUTH off and never connects', async () => {
    await fake(() => '{}');
    const res = await POST(req({ query: QUERY }, {}));
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ status: 'unavailable', reason: 'sign-in required' });
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(connections).toBe(0);
  });

  it('rejects unauthenticated callers with the guard bodies', async () => {
    signIn();
    await fake(() => '{}');
    const res = await POST(req({ query: QUERY }, {}));
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: 'unauthorized' });
    expect(connections).toBe(0);
  });

  it('rejects a body over 64 KiB', async () => {
    signIn();
    await fake(() => '{}');
    const res = await POST(req(JSON.stringify({ query: QUERY, pad: 'x'.repeat(65 * 1024) })));
    expect(res.status).toBe(413);
    expect((await res.json()).status).toBe('invalid');
    expect(connections).toBe(0);
  });

  it('rejects bad JSON and an unknown kind with 400 and never connects', async () => {
    signIn();
    await fake(() => '{}');
    const bad = await POST(req('{nope'));
    expect(bad.status).toBe(400);
    const unknown = await POST(req({ query: { kind: 'sql', range: QUERY.range } }));
    expect(unknown.status).toBe(400);
    const body = await unknown.json();
    expect(body.status).toBe('invalid');
    expect(body.errors.join(' ')).toContain('kind');
    const extra = await POST(req({ query: QUERY, caller: 'proxy' }));
    expect(extra.status).toBe(400);
    expect(connections).toBe(0);
  });

  it('forwards the caller kind and passes the answer through with no-store', async () => {
    signIn();
    let answer = '';
    await fake((r) => {
      answer = JSON.stringify({ requestId: r.requestId, status: 'complete', coverage: { minutes: 1 } });
      return answer;
    });
    const res = await POST(req({ query: QUERY }));
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(await res.text()).toBe(answer);
    const sent = JSON.parse(seen[0]);
    expect(sent.caller).toBe('session');
    expect(sent.query).toEqual(QUERY);
    expect(sent.requestId).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('maps busy to 503 with Retry-After, invalid to 400 and unavailable to 503', async () => {
    signIn();
    let status = 'busy';
    await fake((r) => JSON.stringify({ requestId: r.requestId, status }));
    const busy = await POST(req({ query: QUERY }));
    expect(busy.status).toBe(503);
    expect(busy.headers.get('retry-after')).toBe('1');
    status = 'invalid';
    expect((await POST(req({ query: QUERY }))).status).toBe(400);
    status = 'unavailable';
    expect((await POST(req({ query: QUERY }))).status).toBe(503);
    status = 'partial';
    expect((await POST(req({ query: QUERY }))).status).toBe(200);
  });

  it('says not installed when the socket is missing', async () => {
    signIn();
    const res = await POST(req({ query: QUERY }));
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ status: 'unavailable', reason: 'query service not installed' });
  });

  it('says not running when nothing listens on the socket', async () => {
    signIn();
    await fake(() => '{}');
    await new Promise<void>((resolve) => server!.close(() => resolve()));
    server = null;
    // A socket file nobody listens on.
    fs.writeFileSync(path.join(dir, 'run', 'query.sock'), '');
    const res = await POST(req({ query: QUERY }));
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ status: 'unavailable', reason: 'not running' });
  });
});

describe('POST /api/query cancellation', () => {
  it('closes the socket when the caller aborts, so the query process cancels the query', async () => {
    signIn();
    await fake(() => null); // never answers
    const abort = new AbortController();
    const pending = POST(req({ query: QUERY }, undefined, abort.signal));
    await vi.waitFor(() => expect(seen.length).toBe(1));
    expect(closes).toBe(0);
    abort.abort();
    // Well before the 6 s timeout.
    await vi.waitFor(() => expect(closes).toBe(1), { timeout: 1000 });
    const res = await pending;
    expect(res.status).toBe(503);
  });
});

describe('sendQuery', () => {
  it('times out as not running, after 6 s by default', async () => {
    expect(QUERY_TIMEOUT_MS).toBe(6000);
    await fake(() => null);
    const result = await sendQuery(querySocketPath(), '{}\n', 100);
    expect(result).toEqual({ ok: false, reason: 'not running' });
  });

  it('refuses an answer over 16 MiB', async () => {
    await fake(() => 'x'.repeat(16 * 1024 * 1024 + 1));
    const result = await sendQuery(querySocketPath(), '{}\n', 5000);
    expect(result).toEqual({ ok: false, reason: 'response too large' });
  });

  it('uses NETMON_QUERY_ROOT', () => {
    expect(querySocketPath()).toBe(path.join(dir, 'run', 'query.sock'));
    expect(querySocketPath({})).toMatch(/(network-monitor|NetworkMonitor)\/run\/query\.sock$/);
  });
});
