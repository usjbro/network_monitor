// KAN-105 Task 1: the relay caller guard (spec D2, D5, D6, D8).
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { checkRelayCaller, rejectUnlessRelayCaller, type HeaderReader } from '../relay-auth/guard';
import { getRelayAuth, resetRelayAuthForTests } from '../relay-auth/state';
import { isRelayCallerAuthEnabled } from '../relay-auth/flag';

const dirs: string[] = [];
const PROXY = 'd'.repeat(64);
let dir = '';
let tokenFile = '';
let proxyFile = '';

function headers(values: Record<string, string>): HeaderReader {
  const lower = new Map(Object.entries(values).map(([k, v]) => [k.toLowerCase(), v]));
  return { get: (name) => lower.get(name.toLowerCase()) ?? null };
}

function enable(withProxySecret = false) {
  vi.stubEnv('RELAY_CALLER_AUTH', '1');
  if (withProxySecret) fs.writeFileSync(proxyFile, PROXY + '\n', { mode: 0o600 });
}

function ready() {
  const auth = getRelayAuth();
  if (auth.status !== 'ready') throw new Error(`expected ready, got ${auth.status}`);
  return auth;
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-guard-'));
  dirs.push(dir);
  fs.chmodSync(dir, 0o700);
  tokenFile = path.join(dir, 'relay-token');
  proxyFile = path.join(dir, 'relay-proxy-secret');
  vi.stubEnv('RELAY_TOKEN_FILE', tokenFile);
  vi.stubEnv('RELAY_PROXY_SECRET_FILE', proxyFile);
  vi.stubEnv('RELAY_CALLER_AUTH', '');
  resetRelayAuthForTests();
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  resetRelayAuthForTests();
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

test('only exactly "1" enables the flag', () => {
  for (const value of ['', '0', 'true', '1 ', 'yes']) expect(isRelayCallerAuthEnabled({ RELAY_CALLER_AUTH: value })).toBe(false);
  expect(isRelayCallerAuthEnabled({})).toBe(false);
  expect(isRelayCallerAuthEnabled({ RELAY_CALLER_AUTH: '1' })).toBe(true);
});

test('flag off: everything passes and no file is written', () => {
  expect(checkRelayCaller(headers({}))).toEqual({ ok: true, via: 'disabled' });
  expect(checkRelayCaller(headers({ 'X-Mtls-Verified': 'true' }))).toEqual({ ok: true, via: 'disabled' });
  expect(getRelayAuth()).toEqual({ status: 'disabled' });
  expect(fs.existsSync(tokenFile)).toBe(false);
});

test('flag on: writes the relay token file and accepts it', () => {
  enable();
  const auth = ready();
  expect(fs.readFileSync(tokenFile, 'utf8')).toBe(auth.relayToken + '\n');
  expect(auth.sessionToken).toMatch(/^[0-9a-f]{64}$/);
  expect(auth.sessionToken).not.toBe(auth.relayToken);
  expect(checkRelayCaller(headers({ Authorization: `Bearer ${auth.relayToken}` }))).toEqual({ ok: true, via: 'relay-token' });
});

test('the session token is accepted, but not where only the relay token may be', () => {
  enable();
  const auth = ready();
  const h = headers({ Authorization: `Bearer ${auth.sessionToken}` });
  expect(checkRelayCaller(h)).toEqual({ ok: true, via: 'session' });
  expect(checkRelayCaller(h, { relayTokenOnly: true })).toEqual({ ok: false, status: 401 });
  expect(checkRelayCaller(headers({ Authorization: `Bearer ${auth.relayToken}` }), { relayTokenOnly: true })).toEqual({ ok: true, via: 'relay-token' });
});

test('state is created once', () => {
  enable();
  expect(getRelayAuth()).toBe(getRelayAuth());
});

test.each([
  ['missing', {}],
  ['empty', { Authorization: '' }],
  ['wrong token', { Authorization: `Bearer ${'e'.repeat(64)}` }],
  ['63 characters', { Authorization: `Bearer ${'e'.repeat(63)}` }],
  ['Basic scheme', { Authorization: `Basic ${'e'.repeat(64)}` }],
  ['no scheme', { Authorization: 'e'.repeat(64) }],
])('rejects a bad credential: %s', (_name, values) => {
  enable();
  ready();
  expect(checkRelayCaller(headers(values))).toEqual({ ok: false, status: 401 });
});

test('the scheme is case-insensitive and may be followed by several spaces; the token must match exactly', () => {
  enable();
  const auth = ready();
  expect(checkRelayCaller(headers({ Authorization: `bearer  ${auth.relayToken}` }))).toEqual({ ok: true, via: 'relay-token' });
  expect(checkRelayCaller(headers({ Authorization: `Bearer ${auth.relayToken.toUpperCase()}` }))).toEqual({ ok: false, status: 401 });
  // Only a plain HeaderReader can carry a trailing newline: Headers and real
  // requests strip surrounding whitespace (plan Review Focus 5).
  expect(checkRelayCaller(headers({ Authorization: `Bearer ${auth.relayToken}\n` }))).toEqual({ ok: false, status: 401 });
});

test('a valid bearer with a forged X-Mtls-Verified is rejected (Review Focus 3)', () => {
  enable();
  const auth = ready();
  expect(checkRelayCaller(headers({ Authorization: `Bearer ${auth.relayToken}`, 'X-Mtls-Verified': 'true' }))).toEqual({ ok: false, status: 401 });
});

test('the proxy secret authenticates Caddy-forwarded requests', () => {
  enable(true);
  const auth = ready();
  expect(auth.proxySecret).toBe(PROXY);
  expect(checkRelayCaller(headers({ 'X-Relay-Proxy-Auth': PROXY, 'X-Mtls-Verified': 'true' }))).toEqual({ ok: true, via: 'proxy' });
  expect(checkRelayCaller(headers({ 'X-Relay-Proxy-Auth': 'f'.repeat(64), 'X-Mtls-Verified': 'true' }))).toEqual({ ok: false, status: 401 });
  expect(checkRelayCaller(headers({ 'X-Relay-Proxy-Auth': PROXY }), { relayTokenOnly: true })).toEqual({ ok: false, status: 401 });
});

test('a missing proxy-secret file still gives ready, and proxied requests get 401', () => {
  enable();
  const warned: unknown[][] = [];
  vi.spyOn(console, 'warn').mockImplementation((...args) => { warned.push(args); });
  const auth = ready();
  expect(JSON.stringify(warned)).toContain(proxyFile);
  expect(JSON.stringify(warned)).not.toMatch(/[0-9a-f]{64}/);
  expect(auth.proxySecret).toBeNull();
  expect(checkRelayCaller(headers({ Authorization: `Bearer ${auth.relayToken}` }))).toEqual({ ok: true, via: 'relay-token' });
  expect(checkRelayCaller(headers({ 'X-Relay-Proxy-Auth': PROXY, 'X-Mtls-Verified': 'true' }))).toEqual({ ok: false, status: 401 });
});

test('a proxy header that only matches after folding to latin1 is rejected', () => {
  enable(true);
  ready();
  // U+0164 encodes to byte 0x64 ('d') in latin1; PROXY is 64 'd's.
  expect(checkRelayCaller(headers({ 'X-Relay-Proxy-Auth': '\u0164'.repeat(64) }))).toEqual({ ok: false, status: 401 });
  expect(checkRelayCaller(headers({ 'X-Relay-Proxy-Auth': PROXY.toUpperCase() }))).toEqual({ ok: false, status: 401 });
});

test('with no RELAY_TOKEN_FILE and no HOME, the log says so', () => {
  vi.stubEnv('RELAY_CALLER_AUTH', '1');
  vi.stubEnv('RELAY_TOKEN_FILE', undefined);
  vi.stubEnv('HOME', '');
  const logged: unknown[][] = [];
  vi.spyOn(console, 'error').mockImplementation((...args) => { logged.push(args); });
  expect(getRelayAuth()).toEqual({ status: 'failed' });
  expect(JSON.stringify(logged)).toContain('RELAY_TOKEN_FILE is unset and HOME is unavailable');
});

test('a relative RELAY_TOKEN_FILE fails closed with a clear log', () => {
  vi.stubEnv('RELAY_CALLER_AUTH', '1');
  vi.stubEnv('RELAY_TOKEN_FILE', 'relay-token');
  const logged: unknown[][] = [];
  vi.spyOn(console, 'error').mockImplementation((...args) => { logged.push(args); });
  expect(getRelayAuth()).toEqual({ status: 'failed' });
  expect(JSON.stringify(logged)).toContain('RELAY_TOKEN_FILE must be an absolute path');
});

test('an unsafe proxy-secret file fails closed', () => {
  enable();
  fs.writeFileSync(proxyFile, PROXY + '\n', { mode: 0o644 });
  vi.spyOn(console, 'error').mockImplementation(() => {});
  expect(getRelayAuth()).toEqual({ status: 'failed' });
  expect(checkRelayCaller(headers({}))).toEqual({ ok: false, status: 503 });
});

test('an unsafe token directory gives 503 and never logs a token (Review Focus 4)', () => {
  enable();
  fs.chmodSync(dir, 0o755);
  const logged: unknown[][] = [];
  vi.spyOn(console, 'error').mockImplementation((...args) => { logged.push(args); });
  vi.spyOn(console, 'warn').mockImplementation((...args) => { logged.push(args); });
  vi.spyOn(console, 'log').mockImplementation((...args) => { logged.push(args); });
  expect(getRelayAuth()).toEqual({ status: 'failed' });
  expect(checkRelayCaller(headers({ Authorization: `Bearer ${'a'.repeat(64)}` }))).toEqual({ ok: false, status: 503 });
  expect(logged.length).toBeGreaterThan(0);
  expect(JSON.stringify(logged)).toContain(tokenFile);
  expect(JSON.stringify(logged)).not.toMatch(/[0-9a-f]{64}/);
});

test('rejectUnlessRelayCaller answers 401 with WWW-Authenticate, 503, or null', async () => {
  enable();
  const auth = ready();
  const denied = rejectUnlessRelayCaller(new Request('http://127.0.0.1:3000/api/control', { method: 'POST' }));
  expect(denied?.status).toBe(401);
  expect(denied?.headers.get('www-authenticate')).toBe('Bearer');
  expect(await denied?.json()).toEqual({ error: 'unauthorized' });
  expect(rejectUnlessRelayCaller(new Request('http://127.0.0.1:3000/api/control', { headers: { Authorization: `Bearer ${auth.relayToken}` } }))).toBeNull();

  resetRelayAuthForTests();
  fs.chmodSync(dir, 0o755);
  vi.spyOn(console, 'error').mockImplementation(() => {});
  const unavailable = rejectUnlessRelayCaller(new Request('http://127.0.0.1:3000/api/stream'));
  expect(unavailable?.status).toBe(503);
  expect(await unavailable?.json()).toEqual({ error: 'relay_auth_unavailable' });
});
