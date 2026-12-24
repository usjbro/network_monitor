// KAN-105 (spec D2, D5, D6): the check every relay API route runs first,
// before it reads a body, touches the agent client or opens a stream.
import type { IncomingMessage, ServerResponse } from 'node:http';
import { sameSecret } from './secrets';
import { getRelayAuth } from './state';

export type HeaderReader = { get(name: string): string | null };

export type CallerResult =
  | { ok: true; via: 'disabled' | 'relay-token' | 'session' | 'proxy' }
  | { ok: false; status: 401 | 503 };

export interface CallerOptions {
  /** Accept only the relay token: no session token, no proxy secret. */
  relayTokenOnly?: boolean;
}

// The whole header value. `$` without the m flag matches only at the very
// end, so a trailing newline doesn't match.
const BEARER = /^bearer +([0-9a-f]{64})$/i;
const SECRET = /^[0-9a-f]{64}$/;

export function checkRelayCaller(headers: HeaderReader, options: CallerOptions = {}): CallerResult {
  const auth = getRelayAuth();
  if (auth.status === 'disabled') return { ok: true, via: 'disabled' };
  if (auth.status === 'failed') return { ok: false, status: 503 };

  // Either header claims the request came through Caddy. Only the proxy
  // secret proves it, and a bearer alongside doesn't excuse a forged claim:
  // downstream checks trust X-Mtls-Verified (lib/mtls-gate.ts).
  const proxyAuth = headers.get('x-relay-proxy-auth');
  if (proxyAuth !== null || headers.get('x-mtls-verified') !== null) {
    if (!options.relayTokenOnly && auth.proxySecret !== null && proxyAuth !== null && SECRET.test(proxyAuth) && sameSecret(proxyAuth, auth.proxySecret)) {
      return { ok: true, via: 'proxy' };
    }
    return { ok: false, status: 401 };
  }

  const token = BEARER.exec(headers.get('authorization') ?? '')?.[1];
  if (token === undefined) return { ok: false, status: 401 };
  if (sameSecret(token, auth.relayToken)) return { ok: true, via: 'relay-token' };
  if (!options.relayTokenOnly && sameSecret(token, auth.sessionToken)) return { ok: true, via: 'session' };
  return { ok: false, status: 401 };
}

const REJECTIONS = {
  401: { body: JSON.stringify({ error: 'unauthorized' }), headers: { 'WWW-Authenticate': 'Bearer' } },
  503: { body: JSON.stringify({ error: 'relay_auth_unavailable' }), headers: {} },
} as const;

/** The 401 or 503 response for a refused caller, for handlers that need the caller kind. */
export function relayCallerRejection(status: 401 | 503): Response {
  const rejection = REJECTIONS[status];
  return new Response(rejection.body, {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...rejection.headers },
  });
}

/** For App Router handlers: a response to return as-is, or null to proceed. */
export function rejectUnlessRelayCaller(request: Request, options?: CallerOptions): Response | null {
  const result = checkRelayCaller(request.headers, options);
  return result.ok ? null : relayCallerRejection(result.status);
}

/** For Pages API handlers: true when it has written the rejection. */
export function rejectUnlessRelayCallerNode(req: IncomingMessage, res: ServerResponse, options?: CallerOptions): boolean {
  const headers: HeaderReader = {
    get(name) {
      const value = req.headers[name.toLowerCase()];
      // A repeated header can't be a single valid credential.
      return Array.isArray(value) ? value.join(', ') : (value ?? null);
    },
  };
  const result = checkRelayCaller(headers, options);
  if (result.ok) return false;
  const rejection = REJECTIONS[result.status];
  res.statusCode = result.status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  for (const [name, value] of Object.entries(rejection.headers)) res.setHeader(name, value);
  res.end(rejection.body);
  return true;
}
