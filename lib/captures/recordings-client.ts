// KAN-327 stage 3: the browser side of the Recordings panel. Two relay
// calls: the catalog (POST /api/query {kind: recordings}) and a handover
// (POST /api/captures/index {runId, segment}). Neither takes a path.
import { relayFetch } from '@/lib/relay-session';

export interface RecordingRow {
  recordingId: string;
  runId: string;
  segment: number;
  state: string;
  reason: string | null;
  bytes: number;
  framesTotal: number | null;
  framesIndexed: number;
  firstMs: number | null;
  lastMs: number | null;
  importedAtMs: number;
  expiresAtMs: number;
}

export type Catalog =
  /** QUERY_SERVICE is off: the panel hides. */
  | { status: 'off' }
  | { status: 'loading' }
  | { status: 'unavailable'; reason: string }
  | { status: 'ready'; recordings: RecordingRow[]; capBytes: number; usedBytes: number };

const text = (v: unknown, fallback: string) => (typeof v === 'string' && v.length > 0 ? v.slice(0, 200) : fallback);

export async function fetchCatalog(signal?: AbortSignal): Promise<Catalog> {
  let response: Response;
  try {
    response = await relayFetch('/api/query', {
      method: 'POST',
      signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: { kind: 'recordings' } }),
    });
  } catch (e) {
    if ((e as Error)?.name === 'AbortError') throw e;
    return { status: 'unavailable', reason: 'relay not reachable' };
  }
  if (response.status === 404) return { status: 'off' };
  let body: Record<string, unknown>;
  try {
    body = (await response.json()) as Record<string, unknown>;
  } catch {
    return { status: 'unavailable', reason: `relay answered ${response.status}` };
  }
  if (response.status === 401) return { status: 'unavailable', reason: 'sign-in required' };
  if (body.status !== 'complete') return { status: 'unavailable', reason: text(body.reason, `relay answered ${response.status}`) };
  if (!Array.isArray(body.recordings) || typeof body.capBytes !== 'number' || typeof body.usedBytes !== 'number') {
    return { status: 'unavailable', reason: 'unexpected answer' };
  }
  return { status: 'ready', recordings: body.recordings as RecordingRow[], capBytes: body.capBytes, usedBytes: body.usedBytes };
}

export type IndexResult = { ok: true } | { ok: false; message: string };

const MiB = 1024 * 1024;
const mib = (n: unknown) => (typeof n === 'number' ? `${Math.ceil(n / MiB)} MiB` : '?');

/** What the operator reads for each refusal. */
export function indexErrorMessage(body: Record<string, unknown>, status: number): string {
  switch (body.error) {
    case 'unknown_recording':
      return 'not finalized in this agent session';
    case 'already_indexed':
      return `already in the catalog (${text(body.state, 'indexed')})`;
    case 'not_announced':
      return "the query service hasn't received this recording's finalized event (it may still be on its way, or it has expired)";
    case 'already_pending':
      return 'already waiting to be indexed';
    case 'too_many_pending':
      return 'four recordings are already waiting; try again shortly';
    case 'would_exceed_cap':
      return `would exceed the cap: needs ${mib(body.neededBytes)}, ${mib(body.freeBytes)} free`;
    case 'source_changed':
      return 'the file changed since the agent closed it';
    case 'source_unusable':
      return "the file isn't a regular file you own";
    case 'inbox_unusable':
      return "the query service's inbox isn't set up (run its installer)";
    case 'busy':
      return 'another recording is being handed over';
    case 'unavailable':
      return text(body.reason, 'query service unavailable');
    case 'query_disabled':
      return 'the query service is off (QUERY_SERVICE)';
    default:
      return `failed (${status})`;
  }
}

export async function indexRecording(runId: string, segment: number): Promise<IndexResult> {
  let response: Response;
  try {
    response = await relayFetch('/api/captures/index', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ runId, segment }),
    });
  } catch {
    return { ok: false, message: 'relay not reachable' };
  }
  if (response.status === 202) return { ok: true };
  let body: Record<string, unknown> = {};
  try {
    body = (await response.json()) as Record<string, unknown>;
  } catch {
    // The status alone says what it can.
  }
  return { ok: false, message: response.status === 401 ? 'sign-in required' : indexErrorMessage(body, response.status) };
}

/** What the operator reads for each refusal of a removal (KAN-327 stage 4). */
export function removeErrorMessage(body: Record<string, unknown>, status: number): string {
  switch (body.error) {
    case 'unknown_recording':
      return 'already removed';
    case 'busy':
      return 'too many removals waiting; try again shortly';
    case 'unavailable':
      return text(body.reason, 'query service unavailable');
    case 'query_disabled':
      return 'the query service is off (QUERY_SERVICE)';
    default:
      return `failed (${status})`;
  }
}

/** Removes a recording's index and its copies; the original file stays. */
export async function removeRecording(recordingId: string): Promise<IndexResult> {
  let response: Response;
  try {
    response = await relayFetch('/api/captures/remove', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ recordingId }),
    });
  } catch {
    return { ok: false, message: 'relay not reachable' };
  }
  if (response.status === 202) return { ok: true };
  let body: Record<string, unknown> = {};
  try {
    body = (await response.json()) as Record<string, unknown>;
  } catch {
    // The status alone says what it can.
  }
  return { ok: false, message: response.status === 401 ? 'sign-in required' : removeErrorMessage(body, response.status) };
}
