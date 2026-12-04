// KAN-105 Task 3: `npm run open` (bin/open-ui.js).
import { afterEach, beforeEach, expect, test } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openUi } from '../open-ui.js';
import { expectedProof } from '../relay-token.js';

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

type Prove = 'valid' | 'wrong' | 404;

function run(response: () => Promise<Response> | Response, relayUrl = 'http://127.0.0.1:3000', proveAs: Prove = 'valid') {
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
      if (url.endsWith('/api/session/prove')) {
        if (proveAs === 404) return json({ error: 'not_enabled' }, 404);
        const nonce = JSON.parse(String(init.body)).nonce;
        const port = new URL(url).port || '80';
        return json({ proof: expectedProof(proveAs === 'valid' ? TOKEN : 'f'.repeat(64), nonce, `127.0.0.1:${port}`) });
      }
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

test('a server that cannot prove it is the relay never gets the token', async () => {
  const r = run(() => json({ code: CODE }), 'http://127.0.0.1:3000', 'wrong');
  expect(await r.result).toBe(1);
  expect(r.requests).toHaveLength(0);
  expect(r.opened).toEqual([]);
  expect(r.lines.join('\n')).toContain('did not prove it is the relay');
});

test('a relay that stops needing the token between prove and bootstrap (404) is reported', async () => {
  const r = run(() => json({ error: 'not_enabled' }, 404));
  expect(await r.result).toBe(1);
  expect(r.opened).toEqual([]);
  expect(r.lines.join('\n')).toContain('not running with RELAY_CALLER_AUTH=1');
});

test('a relay without the flag is reported at the proof step', async () => {
  const r = run(() => json({ code: CODE }), 'http://127.0.0.1:3000', 404);
  expect(await r.result).toBe(1);
  expect(r.requests).toHaveLength(0);
  expect(r.lines.join('\n')).toContain('not running with RELAY_CALLER_AUTH=1');
});

test('a trailing slash on the relay URL is fine', async () => {
  const r = run(() => json({ code: CODE }), 'http://127.0.0.1:3000/');
  expect(await r.result).toBe(0);
  expect(r.opened).toEqual([`http://127.0.0.1:3000/#auth=${CODE}`]);
});

test.each([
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
    fetchImpl: (async (url: string, init: RequestInit) =>
      url.endsWith('/prove')
        ? json({ proof: expectedProof(TOKEN, JSON.parse(String(init.body)).nonce, '127.0.0.1:3000') })
        : json({ code: CODE })) as unknown as typeof fetch,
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

// Codex review on #394: an opener that starts but fails is a failure.
import { EventEmitter } from 'node:events';
import { defaultOpener } from '../open-ui.js';

function fakeSpawn(behaviour: (child: EventEmitter) => void) {
  const calls: { command: string; args: string[] }[] = [];
  const spawnImpl = (command: string, args: string[]) => {
    calls.push({ command, args });
    const child = Object.assign(new EventEmitter(), { unref() {} });
    queueMicrotask(() => behaviour(child));
    return child;
  };
  return { calls, spawnImpl };
}

test('the default opener succeeds when open/xdg-open exits 0, with the URL as one argument', async () => {
  const s = fakeSpawn((child) => child.emit('exit', 0));
  await expect(defaultOpener('http://127.0.0.1:3000/#auth=x', 'linux', s.spawnImpl as never)).resolves.toBeUndefined();
  expect(s.calls).toEqual([{ command: 'xdg-open', args: ['http://127.0.0.1:3000/#auth=x'] }]);
});

test('the default opener fails when xdg-open exits non-zero (no browser or display)', async () => {
  const s = fakeSpawn((child) => child.emit('exit', 3));
  await expect(defaultOpener('u', 'linux', s.spawnImpl as never)).rejects.toThrow('xdg-open exited with 3');
});

test('the default opener fails when the tool is missing', async () => {
  const s = fakeSpawn((child) => child.emit('error', new Error('spawn xdg-open ENOENT')));
  await expect(defaultOpener('u', 'linux', s.spawnImpl as never)).rejects.toThrow('ENOENT');
});

test('an opener ended by a signal (a closed foreground browser) is not a failure', async () => {
  const s = fakeSpawn((child) => child.emit('exit', null, 'SIGTERM'));
  await expect(defaultOpener('u', 'linux', s.spawnImpl as never)).resolves.toBeUndefined();
});

test('macOS uses open', async () => {
  const s = fakeSpawn((child) => child.emit('exit', 0));
  await defaultOpener('u', 'darwin', s.spawnImpl as never);
  expect(s.calls[0].command).toBe('open');
});
