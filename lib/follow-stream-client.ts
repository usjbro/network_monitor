import { followCleartextEnd, mapStreamData } from './agent-mapping';
import { FOLLOW_LIMITS } from './types';
import type {
  FollowAccumulation, FollowDirectionAccumulation, FollowDirectionPage, FollowGap,
  FollowMask, FollowRequest, FollowResponse, FollowTurn,
} from './types';

const MAX_DIRECTION_METADATA = 1_024;
// Count full data, turn and metadata pages separately, with room for two
// terminal probes and a complete refetch after a replacement or truncation.
const MAX_PAGES = 2 * (
  2 * (
    Math.ceil(FOLLOW_LIMITS.directionBytes / FOLLOW_LIMITS.pageBytes) +
    Math.ceil(MAX_DIRECTION_METADATA / FOLLOW_LIMITS.pageGaps) +
    Math.ceil(MAX_DIRECTION_METADATA / FOLLOW_LIMITS.pageRanges) + 2
  ) +
  Math.ceil(FOLLOW_LIMITS.flowTurns / FOLLOW_LIMITS.pageTurns) + 2
);

const DIRECTIONS = ['clientToServer', 'serverToClient'] as const;
const MASK_STRENGTH = { credential: 1, uncertain: 2, unknown: 3 } as const;

export class FollowStreamHttpError extends Error {
  constructor(readonly reason: 'busy' | 'relay_port_mismatch' | 'unavailable') {
    super('Follow Stream request failed');
  }
}

interface FollowSession {
  load(request: FollowRequest, signal: AbortSignal): Promise<FollowAccumulation>;
  reset(): void;
}

function invalidPage(): never {
  throw new Error('Invalid Follow Stream page');
}

async function httpError(response: Response): Promise<FollowStreamHttpError> {
  if (response.status === 429) return new FollowStreamHttpError('busy');
  if (response.status === 503) {
    const body: { error?: unknown } | null = await response.json().catch(() => null);
    if (body?.error === 'busy' || body?.error === 'relay_port_mismatch') return new FollowStreamHttpError(body.error);
  }
  return new FollowStreamHttpError('unavailable');
}

function mergeGaps(previous: FollowGap[], page: FollowGap[]): FollowGap[] {
  if (page.length === 0) return previous;

  const gaps = new Map(previous.map((gap) => [gap.at, gap]));
  for (const gap of page) {
    const existing = gaps.get(gap.at);
    if (gap.missing === 0 || (existing && (existing.missing !== gap.missing || existing.reason !== gap.reason))) {
      invalidPage();
    }
    gaps.set(gap.at, gap);
  }
  if (gaps.size > MAX_DIRECTION_METADATA) invalidPage();
  return [...gaps.values()].sort((a, b) => a.at - b.at);
}

function mergeMasks(previous: FollowMask[], page: FollowMask[]): FollowMask[] {
  if (page.length === 0) return previous;

  const merged = previous.slice();
  const edges = [...new Set(page.flatMap((mask) => [mask.start, mask.start + mask.len]))].sort((a, b) => a - b);
  for (let i = 0; i + 1 < edges.length; i++) {
    const start = edges[i];
    const end = edges[i + 1];
    let covering: FollowMask | undefined;
    for (const mask of page) {
      if (mask.start <= start && start < mask.start + mask.len &&
        (!covering || MASK_STRENGTH[mask.reason] > MASK_STRENGTH[covering.reason])) {
        covering = mask;
      }
    }
    if (!covering) continue;
    const reason = covering.reason;
    const last = merged.at(-1);
    if (last && last.start + last.len === start && last.reason === reason) {
      merged[merged.length - 1] = { ...last, len: end - last.start };
    } else {
      merged.push({ start, len: end - start, reason });
    }
  }
  if (merged.length > MAX_DIRECTION_METADATA) invalidPage();
  return merged;
}

function appendDirection(
  page: FollowDirectionPage,
  requestedOffset: number,
  previous: FollowDirectionAccumulation | undefined,
): FollowDirectionAccumulation {
  const { offset, dataBase64, nextOffset, ...metadata } = page;
  if (offset !== requestedOffset || offset !== (previous?.bytes.length ?? 0)) invalidPage();
  const binary = atob(dataBase64);
  if (binary.length !== nextOffset - offset || binary.length > FOLLOW_LIMITS.pageBytes ||
    (binary.length > 0 && nextOffset > Math.min(followCleartextEnd(page), page.storedBytes))) {
    invalidPage();
  }

  const ranges = metadata.redactedRanges;
  for (const { start, len } of ranges) {
    for (let i = start; i < start + len; i++) {
      if (binary.charCodeAt(i - offset) !== 0x2a) invalidPage();
    }
  }
  const gaps = mergeGaps(previous?.gaps ?? [], metadata.gaps);
  const redactedRanges = mergeMasks(previous?.redactedRanges ?? [], ranges);
  let bytes = previous?.bytes ?? new Uint8Array(0);
  if (binary.length > 0) {
    const next = new Uint8Array(nextOffset);
    next.set(bytes);
    for (let i = 0; i < binary.length; i++) next[offset + i] = binary.charCodeAt(i);
    bytes = next;
  }
  return { ...metadata, nextOffset, bytes, gaps, redactedRanges };
}

function emptyDirection(page: FollowDirectionPage): FollowDirectionAccumulation {
  return {
    classification: page.classification, tlsFrom: null, nextOffset: 0, storedBytes: 0,
    seenBytes: 0, stoppedReason: null, conflictingOverlapBytes: 0,
    bytes: new Uint8Array(0), gaps: [], redactedRanges: [],
  };
}

function terminalState(page: FollowResponse): FollowAccumulation {
  return {
    ...page,
    directions: {
      clientToServer: emptyDirection(page.directions.clientToServer),
      serverToClient: emptyDirection(page.directions.serverToClient),
    },
    turnsFrom: 0, turns: [], lastTurn: null, turnsNext: null,
  };
}

function checkTurn(turn: FollowTurn, page: FollowResponse): void {
  const direction = turn.dir === 'c2s' ? page.directions.clientToServer
    : turn.dir === 's2c' ? page.directions.serverToClient : undefined;
  if (turn.len === 0 || (direction && turn.start + turn.len > direction.storedBytes)) invalidPage();
}

function sameTurn(left: FollowTurn, right: FollowTurn): boolean {
  return left.dir === right.dir && left.start === right.start && left.firstSeenMs === right.firstSeenMs;
}

function appendTurns(page: FollowResponse, previous: FollowAccumulation | undefined): FollowTurn[] {
  const { turnsFrom, turnsNext, lastTurn } = page;
  const turns = previous?.turns.slice() ?? [];
  const end = turnsFrom + page.turns.length;
  const count = (lastTurn?.index ?? -1) + 1;
  if (turnsFrom > turns.length || end > count ||
    (turnsNext === null ? end !== count : turnsNext <= turnsFrom || end >= count)) {
    invalidPage();
  }
  const lastHeldIndex = previous?.lastTurn?.index;
  for (const [i, incoming] of page.turns.entries()) {
    const index = turnsFrom + i;
    const held = turns[index];
    checkTurn(incoming, page);
    if (held && (!sameTurn(held, incoming) || incoming.len < held.len ||
      (held.len !== incoming.len && index !== lastHeldIndex))) invalidPage();
    turns[index] = incoming;
  }
  if (lastTurn) {
    checkTurn(lastTurn, page);
    const { index, ...latest } = lastTurn;
    const held = turns[index];
    if (held) {
      if (!sameTurn(held, latest) || latest.len < held.len ||
        (index >= turnsFrom && index < end && latest.len !== held.len)) invalidPage();
      turns[index] = latest;
    }
  }
  return turns;
}

function checkCoverage(view: FollowAccumulation) {
  const covered = { c2s: 0, s2c: 0 };
  let known = true;
  for (const turn of view.turns) {
    if (turn.dir === 'unknown') {
      known = false;
      continue;
    }
    const end = covered[turn.dir];
    if (turn.start < end || (known && turn.start !== end)) invalidPage();
    covered[turn.dir] = turn.start + turn.len;
  }
  if (known && view.turnsNext === null &&
    (covered.c2s < view.directions.clientToServer.bytes.length ||
      covered.s2c < view.directions.serverToClient.bytes.length)) invalidPage();
}

function seed(connectionId: string, generation?: string): FollowRequest {
  return { connectionId, ...(generation ? { generation } : {}), c2s: { offset: 0 }, s2c: { offset: 0 }, turnsFrom: 0 };
}

function queryFor(previous: FollowAccumulation): FollowRequest {
  return {
    connectionId: previous.connectionId,
    generation: previous.generation ?? undefined,
    c2s: { offset: previous.directions.clientToServer.nextOffset },
    s2c: { offset: previous.directions.serverToClient.nextOffset },
    turnsFrom: previous.turnsNext ?? previous.turns.length,
  };
}

function mustRefetch(page: FollowResponse, previous: FollowAccumulation): boolean {
  if ((page.lastTurn?.index ?? -1) < (previous.lastTurn?.index ?? -1)) return true;
  return DIRECTIONS.some((dir) => {
    const incoming = page.directions[dir];
    const saved = previous.directions[dir];
    return incoming.storedBytes < saved.storedBytes ||
      (incoming.classification === 'tls' && followCleartextEnd(incoming) < saved.bytes.length) ||
      (saved.classification === 'unknown' && incoming.classification !== 'unknown' && saved.bytes.length > 0);
  });
}

export function createFollowStreamSession(fetcher: typeof fetch): FollowSession {
  let saved: FollowAccumulation | undefined;
  let loading = false;
  let epoch = 0;

  return {
    reset() {
      epoch++;
      saved = undefined;
    },

    async load(request, signal) {
      if (loading) throw new Error('Follow Stream is already loading');
      if (request.c2s.offset !== 0 || request.s2c.offset !== 0 || (request.turnsFrom ?? 0) !== 0) invalidPage();

      const currentEpoch = epoch;
      const checkActive = () => {
        if (signal.aborted || currentEpoch !== epoch) throw new DOMException('Follow Stream request aborted', 'AbortError');
      };

      loading = true;
      try {
        checkActive();
        if (saved?.connectionId !== request.connectionId) saved = undefined;
        let current = saved;
        let query = current ? queryFor(current) : seed(request.connectionId, request.generation);
        let restarted = false;
        let refetched = false;
        let rewindThrough: number | undefined;
        for (let n = 0; n < MAX_PAGES; n++) {
          const response = await fetcher('/api/follow-stream', {
            method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(query), signal,
          });
          checkActive();
          if (!response.ok) throw await httpError(response);
          const page = mapStreamData(await response.json());
          checkActive();
          if (page.connectionId !== query.connectionId || page.turnsFrom !== query.turnsFrom) invalidPage();

          if (!page.enabled || page.busy || page.unavailable || !page.found) {
            if (!page.busy) saved = undefined;
            return { ...terminalState(page), stale: restarted || page.stale };
          }
          if (!page.generation) invalidPage();
          if (page.stale) {
            saved = undefined;
            if (restarted) invalidPage();
            restarted = true;
            current = undefined;
            rewindThrough = undefined;
            query = seed(request.connectionId);
            continue;
          }
          if ((query.generation !== undefined && page.generation !== query.generation) ||
            (current && page.clientIsLocal !== current.clientIsLocal) ||
            page.directions.clientToServer.offset !== query.c2s.offset ||
            page.directions.serverToClient.offset !== query.s2c.offset) invalidPage();

          if (current && mustRefetch(page, current)) {
            saved = undefined;
            if (refetched) invalidPage();
            refetched = true;
            current = undefined;
            rewindThrough = undefined;
            query = seed(request.connectionId, page.generation);
            continue;
          }

          const last = current?.lastTurn;
          if (last && query.turnsFrom > last.index && (page.lastTurn?.index ?? -1) > last.index &&
            // A newer tail makes the previously final turn immutable, but
            // that old turn might have grown before the new turn began.
            rewindThrough === undefined) {
            rewindThrough = last.index;
            query = { ...query, turnsFrom: last.index };
            continue;
          }

          current = {
            ...page,
            directions: {
              clientToServer: appendDirection(page.directions.clientToServer, query.c2s.offset, current?.directions.clientToServer),
              serverToClient: appendDirection(page.directions.serverToClient, query.s2c.offset, current?.directions.serverToClient),
            },
            turns: appendTurns(page, current),
          };
          checkCoverage(current);
          rewindThrough = undefined;
          // A direction can end while the other half is open. Its final gap
          // arrives on the empty page after the last bytes, so follow every
          // advancing page and stop when both offsets and the turn index stall.
          const bytesAdvanced = DIRECTIONS.some((dir) => {
            const { offset, nextOffset } = page.directions[dir];
            return nextOffset > offset;
          });
          if (page.turnsNext === null && !bytesAdvanced) {
            saved = current;
            return { ...current, stale: restarted };
          }
          query = queryFor(current);
        }
        if (!current) invalidPage();
        // Live traffic can keep growing during pagination. The user can
        // resume from the bounded pages already retrieved in this action.
        saved = current;
        return { ...current, stale: restarted };
      } finally {
        loading = false;
      }
    },
  };
}
