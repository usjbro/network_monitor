// KAN-105 Task 2 (spec D3): POST /api/session/bootstrap and /api/session/exchange.
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { NextRequest } from 'next/server';
import { POST as bootstrap } from '@/app/api/session/bootstrap/route';
import { POST as exchange } from '@/app/api/session/exchange/route';
import { POST as prove } from '@/app/api/session/prove/route';
import { relayProof } from '../relay-auth/secrets';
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

function proveRequest(body: string, headers: Record<string, string> = {}) {
  return new NextRequest('http://127.0.0.1:3127/api/session/prove', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body,
  });
}

test('prove answers with the HMAC bound to the listening address, not the Host header', async () => {
  const nonce = 'a'.repeat(64);
  const response = await prove(proveRequest(JSON.stringify({ nonce }), { Host: '127.0.0.1:3000' }));
  expect(response.status).toBe(200);
  expect(response.headers.get('cache-control')).toBe('no-store');
  const { proof } = (await response.json()) as { proof: string };
  expect(proof).toBe(relayProof(ready().relayToken, nonce, '127.0.0.1:3127'));
  expect(proof).not.toBe(relayProof(ready().relayToken, nonce, '127.0.0.1:3000'));
});

test.each(['', '{}', '{"nonce":42}', JSON.stringify({ nonce: 'A'.repeat(64) }), JSON.stringify({ nonce: 'a'.repeat(63) })])(
  'prove refuses %j',
  async (body) => {
    ready();
    expect((await prove(proveRequest(body))).status).toBe(400);
  },
);

test('prove is cross-site checked, bounded, and 404 with the flag off', async () => {
  ready();
  expect((await prove(proveRequest(JSON.stringify({ nonce: 'a'.repeat(64) }), { 'Sec-Fetch-Site': 'cross-site' }))).status).toBe(403);
  expect((await prove(proveRequest(JSON.stringify({ nonce: 'a'.repeat(64), pad: 'x'.repeat(256) })))).status).toBe(413);
  vi.stubEnv('RELAY_CALLER_AUTH', '');
  resetRelayAuthForTests();
  expect((await prove(proveRequest(JSON.stringify({ nonce: 'a'.repeat(64) })))).status).toBe(404);
});

test('with the flag off both routes answer 404', async () => {
  vi.stubEnv('RELAY_CALLER_AUTH', '');
  resetRelayAuthForTests();
  for (const response of [await bootstrap(bootstrapRequest()), await exchange(exchangeRequest('{}'))]) {
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({ error: 'not_enabled' });
  }
});
