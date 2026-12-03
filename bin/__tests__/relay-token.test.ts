// KAN-105 Task 3: the command-line clients' relay token reader.
import { afterEach, expect, test } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { readRelayToken, relayTarget, resolveRelayTokenPath } from '../relay-token.js';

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

test('the default path is under HOME unless RELAY_TOKEN_FILE is set', () => {
  expect(resolveRelayTokenPath({ HOME: '/home/u' } as unknown as NodeJS.ProcessEnv)).toBe('/home/u/.network-monitor/relay-token');
  expect(resolveRelayTokenPath({ HOME: '/home/u', RELAY_TOKEN_FILE: '/x/t' } as unknown as NodeJS.ProcessEnv)).toBe('/x/t');
  expect(resolveRelayTokenPath({} as unknown as NodeJS.ProcessEnv)).toBe('');
});
