// KAN-327 stage 4: POST /api/captures/remove asks the query service to
// remove one recording, behind QUERY_SERVICE=1, for signed-in callers. It
// sends a command line, the only route that does.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { NextRequest } from 'next/server';
import { POST } from '@/app/api/captures/remove/route';
import { parseRecordingId } from '@/lib/captures/finalized';
import { OneTimeCodes } from '@/lib/relay-auth/codes';
import { resetRelayAuthForTests } from '@/lib/relay-auth/state';

const SESSION = 'b'.repeat(64);
const URL = 'http://127.0.0.1:3000/api/captures/remove';
const RUN = '0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90';
const ID = `${RUN}-3`;

let dir = '';
let server: net.Server | null = null;
let seen: Record<string, unknown>[] = [];
let answer: () => string;

function req(body: unknown, headers: Record<string, string> = { authorization: `Bearer ${SESSION}` }) {
  return new NextRequest(URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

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
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nqr-'));
  vi.stubEnv('NETMON_QUERY_ROOT', dir);
  vi.stubEnv('QUERY_SERVICE', '1');
  vi.stubEnv('RELAY_CALLER_AUTH', '');
  resetRelayAuthForTests();
  seen = [];
  answer = () => JSON.stringify({ requestId: 'x', status: 'accepted', recordingId: ID });
  await fakeQueryService();
});

afterEach(async () => {
  vi.unstubAllEnvs();
  resetRelayAuthForTests();
  if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
  server = null;
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('POST /api/captures/remove', () => {
  it('is 404 with QUERY_SERVICE unset', async () => {
    vi.stubEnv('QUERY_SERVICE', '');
    signIn();
    expect((await POST(req({ recordingId: ID }))).status).toBe(404);
    expect(seen).toEqual([]);
  });

  it('needs sign-in: RELAY_CALLER_AUTH off is unavailable, a bad token is the guard body', async () => {
    const off = await POST(req({ recordingId: ID }, {}));
    expect(off.status).toBe(503);
    expect(await off.json()).toEqual({ error: 'unavailable', reason: 'sign-in required' });
    signIn();
    expect((await POST(req({ recordingId: ID }, {}))).status).toBe(401);
    expect(seen).toEqual([]);
  });

  it('refuses a cross-site request before anything else', async () => {
    signIn();
    const res = await POST(req({ recordingId: ID }, { authorization: `Bearer ${SESSION}`, 'sec-fetch-site': 'cross-site' }));
    expect(res.status).toBe(403);
    expect(seen).toEqual([]);
  });

  it('sends one remove command and answers 202 removing', async () => {
    signIn();
    const res = await POST(req({ recordingId: ID }));
    expect(res.status).toBe(202);
    expect(await res.json()).toEqual({ status: 'removing', recordingId: ID });
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(seen).toEqual([{ requestId: expect.any(String), caller: 'session', command: { kind: 'remove', recordingId: ID } }]);
  });

  it('takes only {recordingId}, checked strictly', async () => {
    signIn();
    for (const body of [
      { recordingId: ID, path: '/etc/passwd' },
      { runId: RUN, segment: 3 },
      { recordingId: `${RUN}-03` },
      { recordingId: `${RUN}-1e3` },
      { recordingId: `${RUN}-4294967296` },
      { recordingId: `${RUN.toUpperCase()}-3` },
      { recordingId: `../${RUN}-3` },
      { recordingId: 3 },
      [ID],
      '{nope',
    ]) {
      expect((await POST(req(body))).status, JSON.stringify(body)).toBe(400);
    }
    expect((await POST(req({ recordingId: ID, pad: 'x'.repeat(2000) }))).status).toBe(413);
    expect(seen).toEqual([]);
  });

  it.each([
    [JSON.stringify({ requestId: 'x', status: 'unavailable', reason: 'not found' }), 404, { error: 'unknown_recording' }],
    [JSON.stringify({ requestId: 'x', status: 'busy' }), 429, { error: 'busy' }],
    [JSON.stringify({ requestId: 'x', status: 'unavailable', reason: 'capture catalog off' }), 503, { error: 'unavailable', reason: 'capture catalog off' }],
    [JSON.stringify({ requestId: 'x', status: 'accepted', recordingId: `${RUN}-4` }), 503, { error: 'unavailable', reason: 'not available' }],
    ['not json', 503, { error: 'unavailable', reason: 'bad answer' }],
  ])('maps the answer %s to %i', async (line, status, body) => {
    signIn();
    answer = () => line;
    const res = await POST(req({ recordingId: ID }));
    expect(res.status).toBe(status);
    expect(await res.json()).toEqual(body);
  });

  it('is unavailable when the query service is not running', async () => {
    signIn();
    await new Promise<void>((resolve) => server!.close(() => resolve()));
    server = null;
    const res = await POST(req({ recordingId: ID }));
    expect(res.status).toBe(503);
  });
});

describe('parseRecordingId', () => {
  it('takes exactly the query process rules', () => {
    expect(parseRecordingId(ID)).toBe(ID);
    expect(parseRecordingId(`${RUN}-0`)).toBe(`${RUN}-0`);
    expect(parseRecordingId(`${RUN}-4294967295`)).toBe(`${RUN}-4294967295`);
    for (const bad of [`${RUN}-`, `${RUN}-+1`, `${RUN}- 1`, `${RUN}3`, `${RUN}-4294967296`, `${RUN}-01`, null, 3]) {
      expect(parseRecordingId(bad), String(bad)).toBeNull();
    }
  });
});
