// KAN-105 Task 3: the command-line clients' relay token reader.
import { afterEach, expect, test } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { expectedProof, proveRelay, readRelayToken, relayTarget, resolveRelayTokenPath } from '../relay-token.js';

const dirs: string[] = [];
const TOKEN = 'a'.repeat(64);

function fixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-token-'));
  dirs.push(dir);
  fs.chmodSync(dir, 0o700);
  const file = path.join(dir, 'relay-token');
  fs.writeFileSync(file, TOKEN + '\n', { mode: 0o600 });
  return { dir, file };
}

afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

test('reads the token without its newline', () => {
  expect(readRelayToken(fixture().file)).toEqual({ ok: true, token: TOKEN });
});

test('a missing file is "missing"', () => {
  const { file } = fixture();
  fs.unlinkSync(file);
  expect(readRelayToken(file)).toEqual({ ok: false, reason: 'missing' });
});

test.each(['relative', 'mode', 'parent-mode', 'symlink', 'hard-link', 'uppercase', 'extra', 'short', 'directory'])(
  'refuses an unsafe file: %s',
  (kind) => {
    const { dir, file } = fixture();
    let target = file;
    switch (kind) {
      case 'relative': target = 'relay-token'; break;
      case 'mode': fs.chmodSync(file, 0o644); break;
      case 'parent-mode': fs.chmodSync(dir, 0o755); break;
      case 'symlink': fs.renameSync(file, file + '.real'); fs.symlinkSync(file + '.real', file); break;
      case 'hard-link': fs.linkSync(file, file + '.link'); break;
      case 'uppercase': fs.writeFileSync(file, 'A'.repeat(64) + '\n'); break;
      case 'extra': fs.appendFileSync(file, '\n'); break;
      case 'short': fs.writeFileSync(file, 'a'); break;
      case 'directory': fs.unlinkSync(file); fs.mkdirSync(file); break;
    }
    expect(readRelayToken(target)).toEqual({ ok: false, reason: 'unsafe' });
  },
);

test('the token may go only to http://127.0.0.1; localhost is pinned there', () => {
  expect(relayTarget('http://127.0.0.1:3000')).toEqual({ base: 'http://127.0.0.1:3000', mayCarryToken: true });
  expect(relayTarget('http://localhost:3000/')).toEqual({ base: 'http://127.0.0.1:3000', mayCarryToken: true });
  for (const url of ['http://[::1]:3000', 'http://127.0.0.2:3000', 'http://192.168.1.20:3000', 'https://127.0.0.1:3000', 'not a url']) {
    expect(relayTarget(url).mayCarryToken, url).toBe(false);
  }
});

function proofServer(answer: (nonce: string) => Response) {
  const calls: string[] = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    calls.push(url);
    return answer(JSON.parse(String(init.body)).nonce);
  }) as unknown as typeof fetch;
  return { calls, fetchImpl };
}
const ok = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

test('proveRelay accepts the HMAC for the address dialled', async () => {
  const s = proofServer((nonce) => ok({ proof: expectedProof(TOKEN, nonce, '127.0.0.1:3100') }));
  expect(await proveRelay('http://127.0.0.1:3100', TOKEN, { fetchImpl: s.fetchImpl })).toBe('proven');
  expect(s.calls).toEqual(['http://127.0.0.1:3100/api/session/prove']);
});

test('proveRelay refuses a proof forwarded from the relay on another port', async () => {
  // A server on 3000 relays the challenge to the real relay on 3100.
  const s = proofServer((nonce) => ok({ proof: expectedProof(TOKEN, nonce, '127.0.0.1:3100') }));
  expect(await proveRelay('http://127.0.0.1:3000', TOKEN, { fetchImpl: s.fetchImpl })).toBe('failed');
});

test.each([
  ['a wrong token', (nonce: string) => ok({ proof: expectedProof('f'.repeat(64), nonce, '127.0.0.1:3000') })],
  ['a malformed proof', () => ok({ proof: 'nope' })],
  ['no proof', () => ok({})],
  ['HTTP 500', () => ok({}, 500)],
])('proveRelay fails on %s', async (_name, answer) => {
  const s = proofServer(answer as (nonce: string) => Response);
  expect(await proveRelay('http://127.0.0.1:3000', TOKEN, { fetchImpl: s.fetchImpl })).toBe('failed');
});

test('proveRelay reports a relay without the flag, and an unreachable one', async () => {
  expect(await proveRelay('http://127.0.0.1:3000', TOKEN, { fetchImpl: proofServer(() => ok({}, 404)).fetchImpl })).toBe('not-enabled');
  const down = (async () => { throw new TypeError('fetch failed'); }) as unknown as typeof fetch;
  expect(await proveRelay('http://127.0.0.1:3000', TOKEN, { fetchImpl: down })).toBe('unreachable');
});

test('the default path is under HOME unless RELAY_TOKEN_FILE is set', () => {
  expect(resolveRelayTokenPath({ HOME: '/home/u' } as unknown as NodeJS.ProcessEnv)).toBe('/home/u/.network-monitor/relay-token');
  expect(resolveRelayTokenPath({ HOME: '/home/u', RELAY_TOKEN_FILE: '/x/t' } as unknown as NodeJS.ProcessEnv)).toBe('/x/t');
  expect(resolveRelayTokenPath({} as unknown as NodeJS.ProcessEnv)).toBe('');
});
