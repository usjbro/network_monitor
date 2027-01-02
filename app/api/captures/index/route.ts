// KAN-327 stage 3: hands one finalized capture file over to the query
// service for indexing, behind QUERY_SERVICE=1, for signed-in callers
// only. The checks run in the repo's order, before the body is read:
// caller (KAN-105), cross-site (JAM-151), the flag, then sign-in.
//
// The body names a recording by runId and segment, never by path: the
// path, size and hash come only from the capture_file_finalized event the
// relay saw on its own agent connection in this agent session.
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import type { NextRequest } from 'next/server';
import type { AgentClient } from '@/lib/agent-client';
import { checkRelayCaller, relayCallerRejection } from '@/lib/relay-auth/guard';
import { rejectIfCrossSite } from '@/lib/same-origin';
import { queryServiceEnabled } from '@/lib/query/flag';
import { queryRoot, querySocketPath, sendQuery } from '@/lib/query/client';
import { readLimitedBody } from '@/lib/query/body';
import { recordingId } from '@/lib/captures/finalized';
import { handOver, type HandoverError } from '@/lib/captures/handover';

declare global {
  var __agentClient: AgentClient | undefined;
}

const MAX_BODY_BYTES = 1024;

// One handover at a time per relay: each copies up to a whole file.
let busy = false;

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

const HANDOVER_STATUS: Record<HandoverError, number> = {
  inbox_unusable: 503,
  too_many_pending: 429,
  already_pending: 409,
  source_unusable: 409,
  source_changed: 409,
  cancelled: 499,
  copy_failed: 503,
};

type Catalog = {
  /** This recording's row, if the catalog has one. */
  recordings: { recordingId: string; state: string }[];
  capBytes: number;
  usedBytes: number;
  /** Whether the query service still holds this recording's finalized event. */
  announced: boolean;
};

/** This recording's catalog state and the cap, from the query service. */
async function catalog(caller: string, id: string, signal: AbortSignal): Promise<Catalog | { reason: string }> {
  const query = { kind: 'recordings', recordingId: id };
  const line = JSON.stringify({ requestId: randomUUID(), caller, query }) + '\n';
  const result = await sendQuery(querySocketPath(), line, undefined, signal);
  if (!result.ok) return { reason: result.reason };
  let answer: Partial<Catalog> & { status?: unknown; reason?: unknown };
  try {
    answer = JSON.parse(result.body);
  } catch {
    return { reason: 'bad answer' };
  }
  if (answer.status !== 'complete') return { reason: typeof answer.reason === 'string' ? answer.reason : 'not available' };
  if (
    !Array.isArray(answer.recordings) ||
    typeof answer.capBytes !== 'number' ||
    typeof answer.usedBytes !== 'number' ||
    typeof answer.announced !== 'boolean'
  ) {
    return { reason: 'bad answer' };
  }
  return answer as Catalog;
}

function parseBody(text: string): string | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
  if (Object.keys(parsed).some((k) => k !== 'runId' && k !== 'segment')) return null;
  const { runId, segment } = parsed as { runId?: unknown; segment?: unknown };
  return recordingId(runId, segment);
}

export async function POST(request: NextRequest): Promise<Response> {
  const caller = checkRelayCaller(request.headers);
  if (!caller.ok) return relayCallerRejection(caller.status);
  const crossSite = rejectIfCrossSite(request);
  if (crossSite) return crossSite;
  if (!queryServiceEnabled()) return json(404, { error: 'query_disabled' });
  // Handing a recording over exposes its headers to the query service's
  // history: never for an unauthenticated local process.
  if (caller.via === 'disabled') return json(503, { error: 'unavailable', reason: 'sign-in required' });

  const body = await readLimitedBody(request, MAX_BODY_BYTES);
  if (!body.ok) return json(413, { error: 'invalid', reason: 'body over 1 KiB' });
  const id = parseBody(body.text);
  if (!id) return json(400, { error: 'invalid', reason: 'needs {runId, segment} naming a recording' });

  const agent = globalThis.__agentClient;
  if (!agent) return json(503, { error: 'unavailable', reason: 'agent not connected' });
  const file = agent.finalizedFile(id);
  if (!file) return json(404, { error: 'unknown_recording' });

  if (busy) return json(429, { error: 'busy' });
  busy = true;
  try {
    const known = await catalog(caller.via, id, request.signal);
    if ('reason' in known) return json(503, { error: 'unavailable', reason: known.reason });
    const row = known.recordings.find((r) => r.recordingId === id);
    if (row && row.state !== 'failed') return json(409, { error: 'already_indexed', state: row.state });
    // The query service imports a copy only against its own finalized event
    // (and drops a failed name's copy once that's gone): without it the
    // copy would be made only to be deleted.
    if (!known.announced) return json(409, { error: 'not_announced' });
    // The query service takes a private copy before the inbox copy goes,
    // so for a moment the file counts twice under the cap.
    const neededBytes = file.bytes * 2;
    const freeBytes = Math.max(0, known.capBytes - known.usedBytes);
    if (neededBytes > freeBytes) return json(409, { error: 'would_exceed_cap', neededBytes, freeBytes });

    const result = await handOver({
      inboxDir: path.join(queryRoot(), 'inbox'),
      recordingId: id,
      source: { path: file.path, bytes: file.bytes, sha256: file.sha256 },
      signal: request.signal,
    });
    if (!result.ok) return json(HANDOVER_STATUS[result.error], { error: result.error });
    return json(202, { status: 'queued', recordingId: id });
  } finally {
    busy = false;
  }
}
