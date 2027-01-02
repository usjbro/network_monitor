// KAN-447 stage 3: the closed query set, checked on the relay before
// anything reaches the query process. The same rules as
// capture-agent/query-service/src/query/request.rs; both suites run
// capture-agent/query-service/tests/fixtures/query-requests.json.

export const MAX_SPAN_MS = 7 * 24 * 3_600_000;
export const BUCKETS_MS = [60_000, 300_000, 900_000, 3_600_000] as const;
export const MAX_TOP = 100;
const MAX_BUCKETS = 10_000;
const MAX_SAFE = 2 ** 53;
const KEY = /^[A-Za-z0-9 ._:/[\]%|-]{1,300}$/;
const CODES = ['retransmission', 'connection-reset', 'malformed-frame', 'unanswered-request'];
const SEVERITIES = ['error', 'warning', 'note', 'chat'];
const ALL_SOURCES = ['endpoint', 'conversation', 'protocol', 'serviceTime', 'captureHealth'];
const ROLLUP_SOURCES = ['endpoint', 'conversation'];
const KEYS: Record<string, string[]> = {
  series: ['kind', 'source', 'key', 'top', 'range', 'bucketMs'],
  top: ['kind', 'source', 'metric', 'range', 'limit'],
  findings: ['kind', 'range', 'code', 'severity', 'cursor'],
  coverage: ['kind', 'range'],
  // KAN-327: the capture catalog and the shared cap; no range.
  recordings: ['kind', 'recordingId'],
};

type Obj = Record<string, unknown>;

export type Validation = { ok: true; query: Obj } | { ok: false; errors: string[] };

const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const isMs = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= MAX_SAFE;
const isCount = (v: unknown, max: number) => typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= max;
const isKey = (v: unknown) => typeof v === 'string' && KEY.test(v);
const RECORDING_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-(0|[1-9][0-9]{0,9})$/;
const isRecordingId = (v: unknown) =>
  typeof v === 'string' && RECORDING_ID.test(v) && Number(v.slice(37)) <= 0xffff_ffff;

export function validateQuery(query: unknown): Validation {
  const errors: string[] = [];
  if (!isObj(query)) return { ok: false, errors: ['query: not an object'] };
  const kind = query.kind;
  if (typeof kind !== 'string' || !Object.hasOwn(KEYS, kind)) {
    return { ok: false, errors: ['query.kind: one of series, top, findings, coverage, recordings'] };
  }
  for (const key of Object.keys(query)) {
    if (!KEYS[kind].includes(key)) errors.push(`query.${/^[A-Za-z0-9]{1,32}$/.test(key) ? key : '(key)'}: unknown`);
  }
  if (kind === 'recordings') {
    if ('recordingId' in query && !isRecordingId(query.recordingId)) {
      errors.push('query.recordingId: <runId>-<segment>, a lowercase UUID and a whole number');
    }
    return errors.length === 0 ? { ok: true, query } : { ok: false, errors };
  }

  let span: number | null = null;
  const range = query.range;
  if (!isObj(range)) {
    errors.push('query.range: needs {fromMs, toMs}');
  } else {
    for (const key of Object.keys(range)) {
      if (key !== 'fromMs' && key !== 'toMs') errors.push('query.range.(key): unknown');
    }
    const fromOk = isMs(range.fromMs);
    const toOk = isMs(range.toMs);
    if (!fromOk) errors.push('query.range.fromMs: a whole number of ms, 0 to 2^53');
    if (!toOk) errors.push('query.range.toMs: a whole number of ms, 0 to 2^53');
    if (fromOk && toOk) {
      const from = range.fromMs as number;
      const to = range.toMs as number;
      if (from >= to) errors.push('query.range: fromMs must be before toMs');
      else if (to - from > MAX_SPAN_MS) errors.push('query.range: at most 7 days');
      else span = to - from;
    }
  }

  if (kind === 'series') {
    const source = query.source;
    if (typeof source !== 'string' || !ALL_SOURCES.includes(source)) {
      errors.push('query.source: endpoint, conversation, protocol, serviceTime or captureHealth');
    } else if (source === 'captureHealth') {
      if ('key' in query || 'top' in query) errors.push('query: captureHealth takes neither key nor top');
    } else if ('key' in query && 'top' in query) {
      errors.push('query: key or top, not both');
    } else if ('key' in query) {
      if (!isKey(query.key)) errors.push('query.key: 1-300 bytes of letters, digits, space and . _ : / [ ] % | -');
    } else if ('top' in query) {
      if (!isCount(query.top, MAX_TOP)) errors.push(`query.top: 1 to ${MAX_TOP}`);
    } else {
      errors.push('query: needs key or top');
    }
    const bucket = query.bucketMs;
    if (typeof bucket !== 'number' || !(BUCKETS_MS as readonly number[]).includes(bucket)) {
      errors.push('query.bucketMs: one of 60000, 300000, 900000, 3600000');
    } else if (span !== null && Math.ceil(span / bucket) > MAX_BUCKETS) {
      errors.push('query.bucketMs: more than 10000 buckets in the range');
    }
  } else if (kind === 'top') {
    if (typeof query.source !== 'string' || !ROLLUP_SOURCES.includes(query.source)) errors.push('query.source: endpoint or conversation');
    if (query.metric !== 'bytes' && query.metric !== 'packets') errors.push('query.metric: bytes or packets');
    if (!isCount(query.limit, MAX_TOP)) errors.push(`query.limit: 1 to ${MAX_TOP}`);
  } else if (kind === 'findings') {
    if ('code' in query && !(typeof query.code === 'string' && CODES.includes(query.code))) errors.push(`query.code: one of ${CODES.join(', ')}`);
    if ('severity' in query && !(typeof query.severity === 'string' && SEVERITIES.includes(query.severity))) {
      errors.push(`query.severity: one of ${SEVERITIES.join(', ')}`);
    }
    if ('cursor' in query) {
      const cursor = query.cursor;
      if (!isObj(cursor)) {
        errors.push('query.cursor: not an object');
      } else {
        for (const key of Object.keys(cursor)) {
          if (!['tsMs', 'agentStartMs', 'id'].includes(key)) errors.push('query.cursor.(key): unknown');
        }
        if (!isMs(cursor.tsMs)) errors.push('query.cursor.tsMs: a whole number of ms, 0 to 2^53');
        if (!isMs(cursor.agentStartMs)) errors.push('query.cursor.agentStartMs: a whole number of ms, 0 to 2^53');
        if (!isKey(cursor.id)) errors.push('query.cursor.id: 1-300 bytes of letters, digits, space and . _ : / [ ] % | -');
      }
    }
  }
  return errors.length === 0 ? { ok: true, query } : { ok: false, errors };
}
