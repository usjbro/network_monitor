// KAN-327 stage 3: POST /api/captures/index hands one finalized capture
// file to the query service, behind QUERY_SERVICE=1, for signed-in callers.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { NextRequest } from 'next/server';
import { POST } from '@/app/api/captures/index/route';
import type { AgentClient } from '@/lib/agent-client';
import { INBOX_MODE } from '@/lib/captures/handover';
import { OneTimeCodes } from '@/lib/relay-auth/codes';
import { resetRelayAuthForTests } from '@/lib/relay-auth/state';
import type { CaptureFileFinalized } from '@/lib/types';

const SESSION = 'b'.repeat(64);
const URL = 'http://127.0.0.1:3000/api/captures/index';
const RUN = '0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90';
const ID = `${RUN}-3`;
const BODY = { runId: RUN, segment: 3 };

let dir = '';
let inbox = '';
let server: net.Server | null = null;
let seen: { caller: string; query: unknown }[] = [];
let answer: () => string;
let finalized: Map<string, CaptureFileFinalized>;
const contents = Buffer.from('capture '.repeat(1000));

function req(body: unknown, headers: Record<string, string> = { authorization: `Bearer ${SESSION}` }, signal?: AbortSignal) {
  return new NextRequest(URL, {
    method: 'POST',
    signal,
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

const catalog = (recordings: unknown[] = [], capBytes = 1e9, usedBytes = 0, announced = true) =>
  JSON.stringify({ requestId: 'x', status: 'complete', recordings, capBytes, usedBytes, announced });

async function fakeQueryService(): Promise<void> {
  fs.mkdirSync(path.join(dir, 'run'), { recursive: true });
  server = net.createServer((socket) => {
    let buffer = '';
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      const nl = buffer.indexOf('\n');
      if (nl < 0) return;
      seen.push(JSON.parse(buffer.slice(0, nl)));
      socket.write(answer() + '\n');
    });
    socket.on('error', () => {});
  });
  await new Promise<void>((resolve) => server!.listen(path.join(dir, 'run', 'query.sock'), resolve));
}

function signIn() {
  vi.stubEnv('RELAY_CALLER_AUTH', '1');
  globalThis.__relayAuth = { status: 'ready', relayToken: 'a'.repeat(64), sessionToken: SESSION, proxySecret: null, codes: new OneTimeCodes() };
}

beforeEach(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nqi-'));
  inbox = path.join(dir, 'inbox');
  fs.mkdirSync(inbox);
  fs.chownSync(inbox, process.getuid!(), process.getgid!());
  fs.chmodSync(inbox, INBOX_MODE);
  const src = path.join(dir, 'run1-3.pcapng');
  fs.writeFileSync(src, contents);
  finalized = new Map([
    [
      ID,
      {
        path: src,
        runId: RUN,
        segment: 3,
        bytes: contents.length,
        sha256: createHash('sha256').update(contents).digest('hex'),
        packets: 1,
        backpressureDrops: 0,
        reason: 'stopped',
      },
    ],
  ]);
  globalThis.__agentClient = { finalizedFile: (id: string) => finalized.get(id) } as unknown as AgentClient;
  vi.stubEnv('NETMON_QUERY_ROOT', dir);
  vi.stubEnv('QUERY_SERVICE', '1');
  vi.stubEnv('RELAY_CALLER_AUTH', '');
  resetRelayAuthForTests();
  seen = [];
  answer = () => catalog();
  await fakeQueryService();
});

afterEach(async () => {
  vi.unstubAllEnvs();
  resetRelayAuthForTests();
  globalThis.__agentClient = undefined;
  if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
  server = null;
  fs.rmSync(dir, { recursive: true, force: true });
});

const inboxNames = () => fs.readdirSync(inbox);

describe('POST /api/captures/index', () => {
  it('is 404 with QUERY_SERVICE unset', async () => {
    vi.stubEnv('QUERY_SERVICE', '');
    signIn();
    const res = await POST(req(BODY));
    expect(res.status).toBe(404);
    expect(inboxNames()).toEqual([]);
  });

  it('needs sign-in: RELAY_CALLER_AUTH off is unavailable, a bad token is the guard body', async () => {
    const off = await POST(req(BODY, {}));
    expect(off.status).toBe(503);
    expect(await off.json()).toEqual({ error: 'unavailable', reason: 'sign-in required' });
    signIn();
    const bad = await POST(req(BODY, {}));
    expect(bad.status).toBe(401);
    expect(seen).toEqual([]);
    expect(inboxNames()).toEqual([]);
  });

  it('hands the file over and answers 202 queued', async () => {
    signIn();
    const res = await POST(req(BODY));
    expect(res.status).toBe(202);
    expect(await res.json()).toEqual({ status: 'queued', recordingId: ID });
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(inboxNames()).toEqual([`${ID}.pcapng`]);
    // It asks about this one recording, so none is missed past the list's 256.
    expect(seen).toEqual([{ requestId: expect.any(String), caller: 'session', query: { kind: 'recordings', recordingId: ID } }]);
  });

  it('takes no path and no other field, and checks the name strictly', async () => {
    signIn();
    for (const body of [
      { ...BODY, path: '/etc/passwd' },
      { runId: RUN },
      { runId: `${RUN}/../x`, segment: 3 },
      { runId: RUN, segment: '3' },
      [RUN, 3],
      '{nope',
    ]) {
      const res = await POST(req(body));
      expect(res.status, JSON.stringify(body)).toBe(400);
    }
    const big = await POST(req({ ...BODY, pad: 'x'.repeat(2000) }));
    expect(big.status).toBe(413);
    expect(seen).toEqual([]);
  });

  it('refuses a recording not finalized in this agent session', async () => {
    signIn();
    const res = await POST(req({ runId: RUN, segment: 4 }));
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: 'unknown_recording' });
    globalThis.__agentClient = undefined;
    expect((await POST(req(BODY))).status).toBe(503);
    expect(inboxNames()).toEqual([]);
  });

  it('refuses a recording already in the catalog unless it failed', async () => {
    signIn();
    answer = () => catalog([{ recordingId: ID, state: 'indexed' }]);
    const res = await POST(req(BODY));
    expect(res.status).toBe(409);
    expect(await res.json()).toEqual({ error: 'already_indexed', state: 'indexed' });
    answer = () => catalog([{ recordingId: ID, state: 'failed' }]);
    expect((await POST(req(BODY))).status).toBe(202);
  });

  it("refuses a recording whose finalized event the query service doesn't hold, without copying", async () => {
    signIn();
    answer = () => catalog([{ recordingId: ID, state: 'failed' }], 1e9, 0, false);
    const res = await POST(req(BODY));
    expect(res.status).toBe(409);
    expect(await res.json()).toEqual({ error: 'not_announced' });
    answer = () => catalog([], 1e9, 0, false);
    expect((await POST(req(BODY))).status).toBe(409);
    expect(inboxNames()).toEqual([]);
  });

  it('is unavailable on an answer without the announcement flag', async () => {
    signIn();
    answer = () => JSON.stringify({ requestId: 'x', status: 'complete', recordings: [], capBytes: 1e9, usedBytes: 0 });
    expect((await POST(req(BODY))).status).toBe(503);
    expect(inboxNames()).toEqual([]);
  });

  it('refuses a file that would not fit under the cap, with both numbers', async () => {
    signIn();
    answer = () => catalog([], 10_000, 5_000);
    const res = await POST(req(BODY));
    expect(res.status).toBe(409);
    expect(await res.json()).toEqual({ error: 'would_exceed_cap', neededBytes: contents.length * 2, freeBytes: 5_000 });
    expect(inboxNames()).toEqual([]);
  });

  it('is unavailable when the query service is down or has no catalog', async () => {
    signIn();
    answer = () => JSON.stringify({ requestId: 'x', status: 'unavailable', reason: 'capture catalog off' });
    const off = await POST(req(BODY));
    expect(off.status).toBe(503);
    expect(await off.json()).toEqual({ error: 'unavailable', reason: 'capture catalog off' });
    await new Promise<void>((resolve) => server!.close(() => resolve()));
    server = null;
    const down = await POST(req(BODY));
    expect(down.status).toBe(503);
    expect(inboxNames()).toEqual([]);
  });

  it('reports a source that changed since it was finalized', async () => {
    signIn();
    fs.writeFileSync(finalized.get(ID)!.path, Buffer.alloc(contents.length));
    const res = await POST(req(BODY));
    expect(res.status).toBe(409);
    expect(await res.json()).toEqual({ error: 'source_changed' });
    expect(inboxNames()).toEqual([]);
  });

  it('refuses a second handover of the same recording while the first waits', async () => {
    signIn();
    expect((await POST(req(BODY))).status).toBe(202);
    const again = await POST(req(BODY));
    expect(again.status).toBe(409);
    expect(await again.json()).toEqual({ error: 'already_pending' });
  });
});
