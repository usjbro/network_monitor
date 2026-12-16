// KAN-402: /api/control's scan controls. The relay refuses them unless
// RELAY_CALLER_AUTH=1, attaches who asked, and trusts X-Mtls-Subject only
// on a request that proved it came through Caddy (the proxy secret).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { NextRequest } from 'next/server';
import { POST } from '@/app/api/control/route';
import { OneTimeCodes } from '@/lib/relay-auth/codes';
import { resetRelayAuthForTests } from '@/lib/relay-auth/state';
import { fakeAgentClient } from './helpers/route-harness';

const RELAY = 'a'.repeat(64);
const SESSION = 'b'.repeat(64);
const PROXY = 'c'.repeat(64);
const URL = 'http://127.0.0.1:3000/api/control';

const START = {
  type: 'start_scan',
  method: 'tcp_connect',
  scope: 'home lan',
  targets: ['192.168.1.0/28', 'printer.lab'],
  portSet: 'top100',
  profile: 'normal',
  ticket: 'CHG-1',
  clientRef: 'ui-1',
};

function request(body: unknown, headers: Record<string, string>): NextRequest {
  return {
    url: URL,
    headers: new Headers({ 'sec-fetch-site': 'same-origin', ...headers }),
    json: async () => body,
  } as unknown as NextRequest;
}

const session = { authorization: `Bearer ${SESSION}` };
const proxied = (subject?: string): Record<string, string> => ({
  'x-mtls-verified': 'true',
  'x-relay-proxy-auth': PROXY,
  ...(subject !== undefined && { 'x-mtls-subject': subject }),
});

function enableCallerAuth() {
  vi.stubEnv('RELAY_CALLER_AUTH', '1');
  globalThis.__relayAuth = {
    status: 'ready',
    relayToken: RELAY,
    sessionToken: SESSION,
    proxySecret: PROXY,
    codes: new OneTimeCodes(),
  };
}

describe('scan controls through /api/control', () => {
  const agent = fakeAgentClient();

  beforeEach(() => {
    resetRelayAuthForTests();
    enableCallerAuth();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    resetRelayAuthForTests();
  });

  it('refuses scan controls with 403 when RELAY_CALLER_AUTH is off', async () => {
    vi.stubEnv('RELAY_CALLER_AUTH', '');
    resetRelayAuthForTests();
    for (const body of [
      START,
      { type: 'cancel_scan', id: 'sj-1-0' },
      { type: 'reload_scan_policy' },
      { type: 'list_scan_jobs' },
      { type: 'get_scan_job', id: 'sj-1-0' },
    ]) {
      const res = await POST(request(body, {}));
      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({ error: 'scanning requires RELAY_CALLER_AUTH=1' });
    }
    expect(agent.sendControl).not.toHaveBeenCalled();
  });

  it('start_scan via session forwards requestedBy {via:"session"} and no subject', async () => {
    const res = await POST(request(START, session));
    expect(res.status).toBe(200);
    expect(agent.sendControl).toHaveBeenCalledWith({ ...START, requestedBy: { via: 'session' } });
  });

  it('start_scan via the relay token forwards via relay-token', async () => {
    await POST(request(START, { authorization: `Bearer ${RELAY}` }));
    expect(agent.sendControl.mock.calls[0][0].requestedBy).toEqual({ via: 'relay-token' });
  });

  it("a direct caller's X-Mtls-Subject is ignored", async () => {
    const res = await POST(request(START, { ...session, 'x-mtls-subject': 'CN=forged' }));
    expect(res.status).toBe(200);
    expect(agent.sendControl.mock.calls[0][0].requestedBy).toEqual({ via: 'session' });
  });

  it('a proxied caller forwards the certificate subject', async () => {
    await POST(request(START, proxied('CN=ops-laptop,O=Example')));
    expect(agent.sendControl.mock.calls[0][0].requestedBy).toEqual({
      via: 'proxy',
      subject: 'CN=ops-laptop,O=Example',
    });
  });

  it('a proxied caller without a subject forwards via proxy alone', async () => {
    await POST(request(START, proxied()));
    expect(agent.sendControl.mock.calls[0][0].requestedBy).toEqual({ via: 'proxy' });
  });

  it('an oversized or control-character subject from the proxy is refused 400', async () => {
    for (const subject of ['C'.repeat(513), 'CN=a\tb']) {
      const res = await POST(request(START, proxied(subject)));
      expect(res.status).toBe(400);
    }
    expect(agent.sendControl).not.toHaveBeenCalled();
  });

  it('a caller-supplied requestedBy in the body is replaced', async () => {
    await POST(request({ ...START, requestedBy: { via: 'proxy', subject: 'CN=admin' } }, session));
    expect(agent.sendControl.mock.calls[0][0].requestedBy).toEqual({ via: 'session' });
  });

  it('forwards only validated fields', async () => {
    await POST(request({ ...START, extra: 'dropped', targets: ['192.168.1.7'] }, session));
    const sent = agent.sendControl.mock.calls[0][0];
    expect(sent).not.toHaveProperty('extra');
    expect(Object.keys(sent).sort()).toEqual(
      ['clientRef', 'method', 'portSet', 'profile', 'requestedBy', 'scope', 'targets', 'ticket', 'type'].sort(),
    );
  });

  it('an empty clientRef is still a valid opaque value', async () => {
    const res = await POST(request({ ...START, clientRef: '' }, session));
    expect(res.status).toBe(200);
    expect(agent.sendControl.mock.calls[0][0].clientRef).toBe('');
  });

  it('cancel_scan and reload_scan_policy are forwarded rebuilt', async () => {
    await POST(request({ type: 'cancel_scan', id: 'sj-1765700000000-0', extra: 1 }, session));
    await POST(request({ type: 'reload_scan_policy', extra: 1 }, session));
    expect(agent.sendControl.mock.calls).toEqual([
      [{ type: 'cancel_scan', id: 'sj-1765700000000-0' }],
      [{ type: 'reload_scan_policy' }],
    ]);
  });

  it.each([
    ['an unknown method', { ...START, method: 'syn_flood' }],
    ['an empty scope', { ...START, scope: '' }],
    ['a scope over 64 bytes', { ...START, scope: 's'.repeat(65) }],
    ['a scope with a control character', { ...START, scope: 'lab\n' }],
    ['targets that are not an array', { ...START, targets: '192.168.1.7' }],
    ['more than 256 targets', { ...START, targets: Array(257).fill('192.168.1.7') }],
    ['an empty target', { ...START, targets: [''] }],
    ['a target over 255 bytes', { ...START, targets: ['t'.repeat(256)] }],
    ['a non-string port set', { ...START, portSet: 7 }],
    ['a ticket over 128 bytes', { ...START, ticket: 'T'.repeat(129) }],
    ['a non-ASCII ticket', { ...START, ticket: 'CHG–1' }],
    ['a clientRef over 64 bytes', { ...START, clientRef: 'x'.repeat(65) }],
    ['a clientRef with a control character', { ...START, clientRef: 'ui\u001b[2J' }],
    ['a malformed job id', { type: 'cancel_scan', id: 'ms-1-0' }],
    ['a malformed get_scan_job id', { type: 'get_scan_job', id: 'sj-1' }],
    ['a get_scan_job without an id', { type: 'get_scan_job' }],
    ['a negative list since', { type: 'list_scan_jobs', since: -1 }],
    ['a fractional list limit', { type: 'list_scan_jobs', limit: 1.5 }],
    ['a list limit past u32', { type: 'list_scan_jobs', limit: 2 ** 32 }],
  ])('refuses %s with 400 and forwards nothing', async (_label, body) => {
    const res = await POST(request(body, session));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'invalid scan control' });
    expect(agent.sendControl).not.toHaveBeenCalled();
  });

  it('forwards list_scan_jobs rebuilt, without requestedBy or extra fields', async () => {
    const res = await POST(
      request({ type: 'list_scan_jobs', since: 1765700000000, limit: 50, extra: 'x' }, session),
    );
    expect(res.status).toBe(200);
    expect(agent.sendControl).toHaveBeenCalledWith({ type: 'list_scan_jobs', since: 1765700000000, limit: 50 });
    agent.sendControl.mockClear();
    await POST(request({ type: 'list_scan_jobs' }, session));
    expect(agent.sendControl).toHaveBeenCalledWith({ type: 'list_scan_jobs' });
  });

  it('forwards get_scan_job rebuilt, without requestedBy', async () => {
    const res = await POST(request({ type: 'get_scan_job', id: 'sj-1765700000000-0', extra: 1 }, proxied('CN=x')));
    expect(res.status).toBe(200);
    expect(agent.sendControl).toHaveBeenCalledWith({ type: 'get_scan_job', id: 'sj-1765700000000-0' });
  });

  it('answers 503 when the agent is not connected', async () => {
    global.__agentClient = undefined;
    const res = await POST(request(START, session));
    expect(res.status).toBe(503);
  });
});
