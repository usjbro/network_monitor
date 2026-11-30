import type { FollowDirectionPage, FollowRequest, FollowResponse, FollowTurn } from '@/lib/types';

export const FOLLOW_GENERATION = '00000000feedbeef:1';
export const NEXT_FOLLOW_GENERATION = '00000000abcd1234:2';
export const FOLLOW_CONNECTION = 'Tcp-192.0.2.10:50000-198.51.100.3:80';

export function followRequest(connectionId = FOLLOW_CONNECTION): FollowRequest {
  return { connectionId, c2s: { offset: 0 }, s2c: { offset: 0 }, turnsFrom: 0 };
}

export function followPage(
  content: string | Uint8Array = '',
  offset = 0,
  fields: Partial<FollowDirectionPage> = {},
): FollowDirectionPage {
  const bytes = typeof content === 'string' ? new TextEncoder().encode(content) : content;
  const nextOffset = offset + bytes.length;
  return {
    classification: 'cleartext', tlsFrom: null, offset, nextOffset, storedBytes: nextOffset,
    seenBytes: nextOffset, stoppedReason: null, gaps: [], conflictingOverlapBytes: 0,
    redactedRanges: [], dataBase64: Buffer.from(bytes).toString('base64'), ...fields,
  };
}

export function followReply(
  request = followRequest(),
  fields: Partial<FollowResponse> = {},
): FollowResponse {
  return {
    type: 'stream_data', requestId: '00000000000000000000000000000001', connectionId: request.connectionId,
    enabled: true, found: true, stale: false, generation: FOLLOW_GENERATION,
    flowStartCaptured: true, closed: false, clientIsLocal: true,
    directions: {
      clientToServer: followPage('', request.c2s.offset),
      serverToClient: followPage('', request.s2c.offset),
    },
    turnsFrom: request.turnsFrom ?? 0, turnsNext: null, turns: [], lastTurn: null,
    ...fields,
  };
}

export function followTurn(dir: FollowTurn['dir'], start: number, len: number, firstSeenMs = 10): FollowTurn {
  return { dir, start, len, firstSeenMs };
}

export function followTurns(request: FollowRequest, turns: FollowTurn[]) {
  const from = request.turnsFrom ?? 0;
  const end = Math.min(from + 256, turns.length);
  const index = turns.length - 1;
  return {
    turns: turns.slice(from, end),
    turnsNext: end < turns.length ? end : null,
    lastTurn: index >= 0 ? { ...turns[index], index } : null,
  };
}

export function unavailableFollowReply(request: FollowRequest, fields: Partial<FollowResponse> = {}) {
  return followReply(request, {
    found: false,
    generation: null,
    flowStartCaptured: false,
    clientIsLocal: null,
    directions: {
      clientToServer: followPage('', 0, { classification: 'pending' }),
      serverToClient: followPage('', 0, { classification: 'pending' }),
    },
    ...fields,
  });
}
