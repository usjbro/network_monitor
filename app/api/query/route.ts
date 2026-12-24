// KAN-447 stage 3: read-only history queries for signed-in callers, behind
// QUERY_SERVICE=1. The checks run in the repo's order, before the body is
// read: caller (KAN-105), cross-site (JAM-151), the flag, then sign-in
// required (the route never serves with RELAY_CALLER_AUTH off).
import { randomUUID } from 'node:crypto';
import type { NextRequest } from 'next/server';
import { checkRelayCaller, relayCallerRejection } from '@/lib/relay-auth/guard';
import { rejectIfCrossSite } from '@/lib/same-origin';
import { queryServiceEnabled } from '@/lib/query/flag';
import { validateQuery } from '@/lib/query/validate';
import { querySocketPath, sendQuery } from '@/lib/query/client';

const MAX_BODY_BYTES = 64 * 1024;

function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extra },
  });
}

const unavailable = (reason: string) => json(503, { status: 'unavailable', reason });

async function readBody(request: NextRequest): Promise<{ ok: true; text: string } | { ok: false }> {
  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) return { ok: false };
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (request.body) {
    const reader = request.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BODY_BYTES) {
        await reader.cancel().catch(() => {});
        return { ok: false };
      }
      chunks.push(value);
    }
  }
  return { ok: true, text: Buffer.concat(chunks).toString('utf8') };
}

/** The HTTP status for a query process answer (plan decision 5). */
function httpStatus(answer: string): { status: number; extra: Record<string, string> } {
  let status: unknown;
  try {
    status = (JSON.parse(answer) as { status?: unknown }).status;
  } catch {
    status = undefined;
  }
  switch (status) {
    case 'complete':
    case 'partial':
      return { status: 200, extra: {} };
    case 'invalid':
      return { status: 400, extra: {} };
    case 'busy':
      return { status: 503, extra: { 'Retry-After': '1' } };
    default:
      return { status: 503, extra: {} };
  }
}

export async function POST(request: NextRequest): Promise<Response> {
  const caller = checkRelayCaller(request.headers);
  if (!caller.ok) return relayCallerRejection(caller.status);
  const crossSite = rejectIfCrossSite(request);
  if (crossSite) return crossSite;
  if (!queryServiceEnabled()) return json(404, { error: 'query_disabled' });
  // 72 hours of history mustn't be readable by any local process.
  if (caller.via === 'disabled') return unavailable('sign-in required');

  const body = await readBody(request);
  if (!body.ok) return json(413, { status: 'invalid', errors: ['body: over 64 KiB'] });
  let parsed: unknown;
  try {
    parsed = JSON.parse(body.text);
  } catch {
    return json(400, { status: 'invalid', errors: ['body: not JSON'] });
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return json(400, { status: 'invalid', errors: ['body: needs {query}'] });
  }
  const extra = Object.keys(parsed).filter((k) => k !== 'query');
  if (extra.length > 0) return json(400, { status: 'invalid', errors: ['body: only query is allowed'] });
  const valid = validateQuery((parsed as { query?: unknown }).query);
  if (!valid.ok) return json(400, { status: 'invalid', errors: valid.errors });

  const line = JSON.stringify({ requestId: randomUUID(), caller: caller.via, query: valid.query }) + '\n';
  const result = await sendQuery(querySocketPath(), line, undefined, request.signal);
  if (!result.ok) return unavailable(result.reason);
  const { status, extra: headers } = httpStatus(result.body);
  return new Response(result.body, {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });
}
