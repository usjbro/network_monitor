// KAN-105 Task 3: `npm run open` (bin/open-ui.js).
import { afterEach, beforeEach, expect, test } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openUi } from '../open-ui.js';

const TOKEN = 'a'.repeat(64);
const CODE = 'c'.repeat(64);
let dir = '';
let tokenFile = '';

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'open-ui-'));
  fs.chmodSync(dir, 0o700);
  tokenFile = path.join(dir, 'relay-token');
  fs.writeFileSync(tokenFile, TOKEN + '\n', { mode: 0o600 });
});

afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

function run(response: () => Promise<Response> | Response, relayUrl = 'http://127.0.0.1:3000') {
  const opened: string[] = [];
  const lines: string[] = [];
  const requests: { url: string; init: RequestInit }[] = [];
  const result = openUi({
    relayUrl,
    tokenFile,
    opener: async (url: string) => {
      opened.push(url);
    },
    fetchImpl: (async (url: string, init: RequestInit) => {
      requests.push({ url, init });
      return response();
    }) as unknown as typeof fetch,
    out: (line: string) => {
      lines.push(line);
      return true;
    },
    err: (line: string) => {
      lines.push(line);
      return true;
    },
  });
  return { result, opened, lines, requests };
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

test('asks for a code with the relay token and opens the UI with it in the fragment', async () => {
  const r = run(() => json({ code: CODE }));
  expect(await r.result).toBe(0);
  expect(r.requests).toHaveLength(1);
  expect(r.requests[0].url).toBe('http://127.0.0.1:3000/api/session/bootstrap');
  expect(r.requests[0].init.method).toBe('POST');
  expect((r.requests[0].init.headers as Record<string, string>).Authorization).toBe(`Bearer ${TOKEN}`);
  expect(r.opened).toEqual([`http://127.0.0.1:3000/#auth=${CODE}`]);
  expect(r.lines).toEqual(['Opened the Network Monitor UI.']);
});

test('a trailing slash on the relay URL is fine', async () => {
  const r = run(() => json({ code: CODE }), 'http://127.0.0.1:3000/');
  expect(await r.result).toBe(0);
  expect(r.opened).toEqual([`http://127.0.0.1:3000/#auth=${CODE}`]);
});

test.each([
  ['404 (flag off)', () => json({ error: 'not_enabled' }, 404), 'not running with RELAY_CALLER_AUTH=1'],
  ['401 (wrong token)', () => json({ error: 'unauthorized' }, 401), 'rejected the token'],
  ['500', () => json({}, 500), 'HTTP 500'],
  ['a malformed code', () => json({ code: 'nope' }), 'unexpected reply'],
  ['unreachable', () => { throw new TypeError('fetch failed'); }, 'could not reach'],
] as const)('fails on %s without opening anything', async (_name, response, message) => {
  const r = run(response as () => Response);
  expect(await r.result).toBe(1);
  expect(r.opened).toEqual([]);
  expect(r.lines.join('\n')).toContain(message);
});

test('localhost is pinned to 127.0.0.1', async () => {
  const r = run(() => json({ code: CODE }), 'http://localhost:3000');
  expect(await r.result).toBe(0);
  expect(r.requests[0].url).toBe('http://127.0.0.1:3000/api/session/bootstrap');
  expect(r.opened).toEqual([`http://127.0.0.1:3000/#auth=${CODE}`]);
});

test.each(['http://192.168.1.20:3000', 'http://[::1]:3000', 'https://127.0.0.1:3000'])(
  'refuses to send the token to %s',
  async (url) => {
    const r = run(() => json({ code: CODE }), url);
    expect(await r.result).toBe(1);
    expect(r.requests).toHaveLength(0);
    expect(r.lines.join('\n')).toContain('only sent to the relay');
  },
);

test('a browser that fails to start is a failure, not success', async () => {
  const lines: string[] = [];
  const code = await openUi({
    relayUrl: 'http://127.0.0.1:3000',
    tokenFile,
    opener: () => Promise.reject(new Error('spawn xdg-open ENOENT')),
    fetchImpl: (async () => json({ code: CODE })) as unknown as typeof fetch,
    out: (line: string) => { lines.push(line); return true; },
    err: (line: string) => { lines.push(line); return true; },
  });
  expect(code).toBe(1);
  expect(lines.join('\n')).toContain('could not start a browser');
  expect(lines.join('\n')).not.toContain('Opened');
});

test('a missing token file says so and makes no request', async () => {
  fs.unlinkSync(tokenFile);
  const r = run(() => json({ code: CODE }));
  expect(await r.result).toBe(1);
  expect(r.requests).toHaveLength(0);
  expect(r.lines.join('\n')).toContain('no relay token file');
});

test('an unsafe token file is refused', async () => {
  fs.chmodSync(tokenFile, 0o644);
  const r = run(() => json({ code: CODE }));
  expect(await r.result).toBe(1);
  expect(r.requests).toHaveLength(0);
  expect(r.lines.join('\n')).toContain('missing or unsafe');
});

test('never prints the token or the code', async () => {
  for (const response of [() => json({ code: CODE }), () => json({}, 401), () => json({}, 404)]) {
    const r = run(response);
    await r.result;
    expect(r.lines.join('\n')).not.toContain(TOKEN);
    expect(r.lines.join('\n')).not.toContain(CODE);
  }
});
