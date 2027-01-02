// KAN-327 stage 4: asks the query service to remove one recording's index
// and its copies, behind QUERY_SERVICE=1, for signed-in callers only. The
// operator's original file is never touched. The checks run in the repo's
// order, before the body is read: caller (KAN-105), cross-site (JAM-151),
// the flag, then sign-in.
//
// This is the only route that sends a command line to the query service;
// /api/query forwards read-only queries and never a command.
import { randomUUID } from 'node:crypto';
import type { NextRequest } from 'next/server';
import { checkRelayCaller, relayCallerRejection } from '@/lib/relay-auth/guard';
import { rejectIfCrossSite } from '@/lib/same-origin';
import { queryServiceEnabled } from '@/lib/query/flag';
import { querySocketPath, sendQuery } from '@/lib/query/client';
import { readLimitedBody } from '@/lib/query/body';
import { parseRecordingId } from '@/lib/captures/finalized';

const MAX_BODY_BYTES = 1024;

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

function parseBody(text: string): string | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
  if (Object.keys(parsed).some((k) => k !== 'recordingId')) return null;
  return parseRecordingId((parsed as { recordingId?: unknown }).recordingId);
}

export async function POST(request: NextRequest): Promise<Response> {
  const caller = checkRelayCaller(request.headers);
  if (!caller.ok) return relayCallerRejection(caller.status);
  const crossSite = rejectIfCrossSite(request);
  if (crossSite) return crossSite;
  if (!queryServiceEnabled()) return json(404, { error: 'query_disabled' });
  if (caller.via === 'disabled') return json(503, { error: 'unavailable', reason: 'sign-in required' });

  const body = await readLimitedBody(request, MAX_BODY_BYTES);
  if (!body.ok) return json(413, { error: 'invalid', reason: 'body over 1 KiB' });
  const id = parseBody(body.text);
  if (!id) return json(400, { error: 'invalid', reason: 'needs {recordingId} naming a recording' });

  const command = { kind: 'remove', recordingId: id };
  const line = JSON.stringify({ requestId: randomUUID(), caller: caller.via, command }) + '\n';
  const result = await sendQuery(querySocketPath(), line, undefined, request.signal);
  if (!result.ok) return json(503, { error: 'unavailable', reason: result.reason });
  let answer: { status?: unknown; reason?: unknown; recordingId?: unknown };
  try {
    answer = JSON.parse(result.body);
  } catch {
    return json(503, { error: 'unavailable', reason: 'bad answer' });
  }
  if (answer.status === 'accepted' && answer.recordingId === id) return json(202, { status: 'removing', recordingId: id });
  if (answer.status === 'busy') return json(429, { error: 'busy' });
  if (answer.status === 'unavailable' && answer.reason === 'not found') return json(404, { error: 'unknown_recording' });
  const reason = typeof answer.reason === 'string' ? answer.reason.slice(0, 200) : 'not available';
  return json(503, { error: 'unavailable', reason });
}
