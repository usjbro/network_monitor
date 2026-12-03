// KAN-105 Task 2 (spec D3): POST /api/session/bootstrap and /api/session/exchange.
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { NextRequest } from 'next/server';
import { POST as bootstrap } from '@/app/api/session/bootstrap/route';
import { POST as exchange } from '@/app/api/session/exchange/route';
import { getRelayAuth, resetRelayAuthForTests } from '../relay-auth/state';

let dir = '';

function ready() {
  const auth = getRelayAuth();
  if (auth.status !== 'ready') throw new Error(`expected ready, got ${auth.status}`);
  return auth;
}

function bootstrapRequest(token?: string) {
  return new NextRequest('http://127.0.0.1:3000/api/session/bootstrap', {
    method: 'POST',
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
}

function exchangeRequest(body: string, headers: Record<string, string> = {}) {
  return new NextRequest('http://127.0.0.1:3000/api/session/exchange', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'same-origin', ...headers },
    body,
  });
}

async function issueCode(): Promise<string> {
  const response = await bootstrap(bootstrapRequest(ready().relayToken));
  expect(response.status).toBe(200);
  return ((await response.json()) as { code: string }).code;
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'session-routes-'));
  fs.chmodSync(dir, 0o700);
  vi.stubEnv('RELAY_CALLER_AUTH', '1');
  vi.stubEnv('RELAY_TOKEN_FILE', path.join(dir, 'relay-token'));
  vi.stubEnv('RELAY_PROXY_SECRET_FILE', path.join(dir, 'relay-proxy-secret'));
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  resetRelayAuthForTests();
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  resetRelayAuthForTests();
  fs.rmSync(dir, { recursive: true, force: true });
});

test('bootstrap with the relay token returns a code, uncached', async () => {
  const response = await bootstrap(bootstrapRequest(ready().relayToken));
  expect(response.status).toBe(200);
  expect(response.headers.get('cache-control')).toBe('no-store');
  expect((await response.json()) as { code: string }).toEqual({ code: expect.stringMatching(/^[0-9a-f]{64}$/) });
});

test('bootstrap refuses the session token and no token', async () => {
  expect((await bootstrap(bootstrapRequest(ready().sessionToken))).status).toBe(401);
  expect((await bootstrap(bootstrapRequest())).status).toBe(401);
});

test('a code exchanges once for the session token', async () => {
  const code = await issueCode();
  const first = await exchange(exchangeRequest(JSON.stringify({ code })));
  expect(first.status).toBe(200);
  expect(first.headers.get('cache-control')).toBe('no-store');
  expect(await first.json()).toEqual({ token: ready().sessionToken });
  const second = await exchange(exchangeRequest(JSON.stringify({ code })));
  expect(second.status).toBe(401);
  expect(await second.json()).toEqual({ error: 'code_invalid' });
});

test.each(['', 'not json', '{}', '{"code":42}', JSON.stringify({ code: 'f'.repeat(64) })])('exchange refuses %j', async (body) => {
  await issueCode();
  const response = await exchange(exchangeRequest(body));
  expect(response.status).toBe(401);
  expect(await response.json()).toEqual({ error: 'code_invalid' });
});

test('a client that goes away mid-body gets 400, not a crash', async () => {
  await issueCode();
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('{"code":"'));
      controller.error(new Error('client went away'));
    },
  });
  const request = new NextRequest('http://127.0.0.1:3000/api/session/exchange', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'same-origin' },
    body,
    duplex: 'half',
  } as ConstructorParameters<typeof NextRequest>[1]);
  const response = await exchange(request);
  expect(response.status).toBe(400);
  expect(await response.json()).toEqual({ error: 'invalid_request' });
});

test('a cross-site exchange is refused, even with the flag off', async () => {
  vi.stubEnv('RELAY_CALLER_AUTH', '');
  resetRelayAuthForTests();
  expect((await exchange(exchangeRequest('{}', { 'Sec-Fetch-Site': 'cross-site' }))).status).toBe(403);
});

test('a cross-site exchange is refused', async () => {
  const code = await issueCode();
  expect((await exchange(exchangeRequest(JSON.stringify({ code }), { 'Sec-Fetch-Site': 'cross-site' }))).status).toBe(403);
});

test('an exchange body over 256 bytes is refused, and the code still works', async () => {
  const code = await issueCode();
  const oversized = JSON.stringify({ code, pad: 'x'.repeat(256) });
  expect((await exchange(exchangeRequest(oversized))).status).toBe(413);
  expect((await exchange(exchangeRequest(JSON.stringify({ code })))).status).toBe(200);
});

test('with the flag off both routes answer 404', async () => {
  vi.stubEnv('RELAY_CALLER_AUTH', '');
  resetRelayAuthForTests();
  for (const response of [await bootstrap(bootstrapRequest()), await exchange(exchangeRequest('{}'))]) {
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({ error: 'not_enabled' });
  }
});
