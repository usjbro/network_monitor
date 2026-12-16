// KAN-414: /api/control's security finding controls. Refused unless
// RELAY_CALLER_AUTH=1; ack and resolve carry who asked, as the relay saw it.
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
const ID = 'sf-1765700000000-0';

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

describe('security finding controls through /api/control', () => {
  const agent = fakeAgentClient();

  beforeEach(() => {
    resetRelayAuthForTests();
    enableCallerAuth();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    resetRelayAuthForTests();
  });

  it('refuses every security control with 403 when RELAY_CALLER_AUTH is off', async () => {
    vi.stubEnv('RELAY_CALLER_AUTH', '');
    resetRelayAuthForTests();
    for (const body of [
      { type: 'ack_security_finding', id: ID },
      { type: 'resolve_security_finding', id: ID },
      { type: 'list_security_findings' },
      { type: 'get_security_finding', id: ID },
    ]) {
      const res = await POST(request(body, {}));
      expect(res.status).toBe(403);
    }
    expect(agent.sendControl).not.toHaveBeenCalled();
  });

  it('ack via session forwards requestedBy {via:"session"}, replacing any sent', async () => {
    const res = await POST(
      request({ type: 'ack_security_finding', id: ID, requestedBy: { via: 'proxy', subject: 'CN=forged' } }, session),
    );
    expect(res.status).toBe(200);
    expect(agent.sendControl).toHaveBeenCalledWith({ type: 'ack_security_finding', id: ID, requestedBy: { via: 'session' } });
  });

  it('resolve through the front door carries the certificate subject', async () => {
    const res = await POST(request({ type: 'resolve_security_finding', id: ID }, proxied('CN=ops')));
    expect(res.status).toBe(200);
    expect(agent.sendControl).toHaveBeenCalledWith({
      type: 'resolve_security_finding',
      id: ID,
      requestedBy: { via: 'proxy', subject: 'CN=ops' },
    });
  });

  it('forwards list and get rebuilt, without requestedBy or extra fields', async () => {
    await POST(request({ type: 'list_security_findings', since: 1765700000000, limit: 50, state: 'open', extra: 1 }, session));
    expect(agent.sendControl).toHaveBeenCalledWith({ type: 'list_security_findings', since: 1765700000000, limit: 50, state: 'open' });
    agent.sendControl.mockClear();
    await POST(request({ type: 'get_security_finding', id: ID, extra: 1 }, session));
    expect(agent.sendControl).toHaveBeenCalledWith({ type: 'get_security_finding', id: ID });
  });

  it.each([
    ['a malformed id', { type: 'ack_security_finding', id: 'sj-1-0' }],
    ['no id', { type: 'resolve_security_finding' }],
    ['a malformed get id', { type: 'get_security_finding', id: 'sf-1' }],
    ['a negative since', { type: 'list_security_findings', since: -1 }],
    ['a fractional limit', { type: 'list_security_findings', limit: 1.5 }],
    ['an unknown state', { type: 'list_security_findings', state: 'closed' }],
  ])('refuses %s with 400 and forwards nothing', async (_label, body) => {
    const res = await POST(request(body, session));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'invalid security control' });
    expect(agent.sendControl).not.toHaveBeenCalled();
  });
});
