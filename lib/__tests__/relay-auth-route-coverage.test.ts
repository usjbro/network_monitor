// KAN-105 Task 2 (spec D2, D6): every relay API handler refuses a caller with
// no credentials, before it reads a body, touches the agent client or opens a
// stream. The handlers are found by walking app/api and pages/api, so a new
// route that skips the guard fails here.
import { afterAll, afterEach, beforeEach, expect, test, vi } from 'vitest';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { NextRequest } from 'next/server';
import { resetRelayAuthForTests } from '../relay-auth/state';

const ROOT = path.resolve(__dirname, '..', '..');
// Routes that can't require a credential: exchange hands one out, and prove
// is how a client checks the relay before trusting it with one (spec D10).
const UNGUARDED = new Set(['app/api/session/exchange/route.ts', 'app/api/session/prove/route.ts']);
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'] as const;

function walk(dir: string, match: (name: string) => boolean): string[] {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return walk(full, match);
    return match(entry.name) ? [full] : [];
  });
}

const appRoutes = walk(path.join(ROOT, 'app', 'api'), (n) => /^route\.(ts|tsx|js|mjs)$/.test(n))
  .map((f) => path.relative(ROOT, f))
  .filter((f) => !UNGUARDED.has(f));
const pagesRoutes = walk(path.join(ROOT, 'pages', 'api'), (n) => /\.(ts|tsx|js|mjs)$/.test(n)).map((f) => path.relative(ROOT, f));

let dir = '';
let agentTouched = false;
const savedAgent = globalThis.__agentClient;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-routes-'));
  fs.chmodSync(dir, 0o700);
  vi.stubEnv('RELAY_CALLER_AUTH', '1');
  vi.stubEnv('RELAY_TOKEN_FILE', path.join(dir, 'relay-token'));
  vi.stubEnv('RELAY_PROXY_SECRET_FILE', path.join(dir, 'relay-proxy-secret'));
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  resetRelayAuthForTests();
  agentTouched = false;
  // Any use of the shared agent client, including creating it, is visible.
  globalThis.__agentClient = new Proxy({} as NonNullable<typeof globalThis.__agentClient>, {
    get() {
      agentTouched = true;
      throw new Error('agent client used before the caller was authenticated');
    },
  });
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  resetRelayAuthForTests();
  fs.rmSync(dir, { recursive: true, force: true });
});

afterAll(() => {
  globalThis.__agentClient = savedAgent;
});

test('the walk finds the routes this test is meant to cover', () => {
  expect(appRoutes).toEqual(
    expect.arrayContaining([
      'app/api/stream/route.ts',
      'app/api/control/route.ts',
      'app/api/install/route.ts',
      'app/api/session/bootstrap/route.ts',
    ]),
  );
  expect(pagesRoutes).toEqual(expect.arrayContaining(['pages/api/follow-stream.ts', 'pages/api/tcp-samples.ts']));
});

test.each(appRoutes)('%s refuses an unauthenticated caller before any work', async (file) => {
  const mod = (await import(path.join(ROOT, file))) as Record<string, unknown>;
  const handlers = METHODS.filter((m) => typeof mod[m] === 'function');
  expect(handlers.length).toBeGreaterThan(0);
  for (const method of handlers) {
    const request = new NextRequest('http://127.0.0.1:3000/' + file, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: method === 'GET' || method === 'HEAD' ? undefined : '{"type":"pause"}',
    });
    // Reading the body at all fails the test.
    const read = vi.fn(() => {
      throw new Error('body read before the caller was authenticated');
    });
    Object.assign(request, { json: read, text: read, arrayBuffer: read, formData: read });
    const response = (await (mod[method] as (r: NextRequest) => Promise<Response>)(request)) as Response;
    expect(response.status, `${method} ${file}`).toBe(401);
    expect(response.headers.get('www-authenticate')).toBe('Bearer');
    expect(response.headers.get('content-type')).not.toContain('text/event-stream');
    expect(await response.json()).toEqual({ error: 'unauthorized' });
    expect(read).not.toHaveBeenCalled();
  }
  expect(agentTouched).toBe(false);
});

test.each(pagesRoutes)('%s refuses an unauthenticated caller before any work', async (file) => {
  const mod = (await import(path.join(ROOT, file))) as { default: (req: http.IncomingMessage, res: http.ServerResponse) => unknown };
  for (const method of ['GET', 'POST']) {
    // The request exposes only what the guard needs; touching anything else
    // (reading the body, the socket, listeners) counts as work.
    const touched: PropertyKey[] = [];
    const fields: Record<string, unknown> = {
      method,
      url: '/' + file,
      headers: { host: '127.0.0.1:3000', 'content-type': 'application/json' },
    };
    const req = new Proxy({} as http.IncomingMessage, {
      get(_target, prop) {
        if (typeof prop === 'string' && prop in fields) return fields[prop];
        touched.push(prop);
        return undefined;
      },
    });
    const sent: { status?: number; headers: Record<string, string>; body?: string } = { headers: {} };
    const res = {
      set statusCode(value: number) {
        sent.status = value;
      },
      setHeader(name: string, value: string) {
        sent.headers[name.toLowerCase()] = value;
      },
      end(body?: string) {
        sent.body = body;
      },
    } as unknown as http.ServerResponse;
    await mod.default(req, res);
    expect(sent.status, `${method} ${file}`).toBe(401);
    expect(sent.headers['www-authenticate']).toBe('Bearer');
    expect(JSON.parse(sent.body ?? '')).toEqual({ error: 'unauthorized' });
    expect(touched, `${method} ${file}`).toEqual([]);
  }
  expect(agentTouched).toBe(false);
});
