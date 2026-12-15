import { afterEach, beforeEach, vi } from 'vitest';
import type { NextRequest } from 'next/server';
import type { AgentClient } from '@/lib/agent-client';

/**
 * A minimal stand-in for NextRequest: the routes read `.json()`, `.headers`
 * and `.url`. `Sec-Fetch-Site: same-origin` stands in for the app's own page,
 * so cases exercise the route's validation, not the cross-site policy
 * (lib/__tests__/same-origin.test.ts covers that).
 */
export function sameOriginRequest(url: string, body: unknown): NextRequest {
  return {
    url,
    headers: new Headers({ 'sec-fetch-site': 'same-origin' }),
    json: async () => body,
  } as unknown as NextRequest;
}

/**
 * Installs a fake relay client for each test in the enclosing describe block
 * and removes it afterwards. Read `.sendControl` inside a test, not at
 * collection time: each test gets a fresh mock.
 */
export function fakeAgentClient(): { readonly sendControl: ReturnType<typeof vi.fn> } {
  const harness = { sendControl: vi.fn() };
  beforeEach(() => {
    harness.sendControl = vi.fn();
    global.__agentClient = { sendControl: harness.sendControl } as unknown as AgentClient;
  });
  afterEach(() => {
    global.__agentClient = undefined;
  });
  return harness;
}
