// KAN-105 Task 1: the relay token file writer (spec D1).
import { afterEach, expect, test } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { readAgentToken } from '../agent-auth';
import { writeRelayToken } from '../relay-auth/token-file';

const dirs: string[] = [];
const TOKEN = 'b'.repeat(64);

function privateDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-auth-'));
  dirs.push(dir);
  fs.chmodSync(dir, 0o700);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

test('writes a 0600 file in a 0700 parent that readAgentToken accepts', () => {
  const file = path.join(privateDir(), 'relay-token');
  writeRelayToken(file, TOKEN);
  expect(fs.statSync(file).mode & 0o7777).toBe(0o600);
  expect(readAgentToken(file)).toBe(TOKEN);
});

test('creates a missing parent as 0700', () => {
  const parent = path.join(privateDir(), 'nm');
  const file = path.join(parent, 'relay-token');
  writeRelayToken(file, TOKEN);
  expect(fs.statSync(parent).mode & 0o7777).toBe(0o700);
  expect(readAgentToken(file)).toBe(TOKEN);
});

test('replaces an existing token', () => {
  const file = path.join(privateDir(), 'relay-token');
  writeRelayToken(file, 'c'.repeat(64));
  writeRelayToken(file, TOKEN);
  expect(readAgentToken(file)).toBe(TOKEN);
});

test('refuses a parent that is not 0700, without naming the path or token', () => {
  const dir = privateDir();
  fs.chmodSync(dir, 0o755);
  const file = path.join(dir, 'relay-token');
  let message = '';
  try {
    writeRelayToken(file, TOKEN);
  } catch (err) {
    message = (err as Error).message;
  }
  expect(message).toBe('unsafe or unavailable relay credential');
  expect(fs.existsSync(file)).toBe(false);
});

test('replaces a symlink at the token path instead of writing through it', () => {
  const dir = privateDir();
  const target = path.join(dir, 'elsewhere');
  fs.writeFileSync(target, 'untouched', { mode: 0o600 });
  const file = path.join(dir, 'relay-token');
  fs.symlinkSync(target, file);
  writeRelayToken(file, TOKEN);
  expect(fs.readFileSync(target, 'utf8')).toBe('untouched');
  expect(fs.lstatSync(file).isSymbolicLink()).toBe(false);
  expect(readAgentToken(file)).toBe(TOKEN);
});

test('leaves no temporary file behind', () => {
  const dir = privateDir();
  writeRelayToken(path.join(dir, 'relay-token'), TOKEN);
  expect(fs.readdirSync(dir)).toEqual(['relay-token']);
});

test('rejects a token that is not 64 lowercase hex characters', () => {
  const file = path.join(privateDir(), 'relay-token');
  expect(() => writeRelayToken(file, 'B'.repeat(64))).toThrow('unsafe or unavailable relay credential');
  expect(() => writeRelayToken(file, 'b'.repeat(63))).toThrow('unsafe or unavailable relay credential');
});
