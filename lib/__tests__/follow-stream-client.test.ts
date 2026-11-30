import { describe, expect, it, vi } from 'vitest';
import { createFollowStreamSession } from '@/lib/follow-stream-client';
import type { FollowRequest, FollowResponse, FollowTurn } from '@/lib/types';
import {
  FOLLOW_CONNECTION, FOLLOW_GENERATION, NEXT_FOLLOW_GENERATION, followPage, followReply,
  followRequest, followTurn, followTurns, unavailableFollowReply,
} from './helpers/follow-stream-fixtures';

const decoder = new TextDecoder();
const signal = () => new AbortController().signal;

function setup(reply: (request: FollowRequest, index: number) => FollowResponse | Promise<FollowResponse>) {
  const calls: FollowRequest[] = [];
  let inFlight = 0;
  let highestConcurrency = 0;
  const fetcher = vi.fn<typeof fetch>(async (url, options) => {
    expect(url).toBe('/api/follow-stream');
    expect(options).toMatchObject({
      method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json' },
    });
    const request = JSON.parse(String(options?.body)) as FollowRequest;
    const index = calls.push(request) - 1;
    highestConcurrency = Math.max(highestConcurrency, ++inFlight);
    try {
      return Response.json(await reply(request, index));
    } finally {
      inFlight--;
    }
  });
  return { session: createFollowStreamSession(fetcher), calls, concurrency: () => highestConcurrency };
}

describe('Follow Stream session', () => {
  it('retrieves over 256 turns and 128 gaps per direction without conflating their page cursors', async () => {
    const turns = Array.from({ length: 516 }, (_, i) => followTurn(i % 2 ? 's2c' : 'c2s', i >> 1, 1, i));
    const { session, calls, concurrency } = setup((request) => {
      const page = (offset: number, width: number, reason: 'missing' | 'snaplen_likely') => {
        const end = Math.min(offset + width, 258);
        return followPage('x'.repeat(end - offset), offset, {
          storedBytes: 258,
          gaps: Array.from({ length: end - offset }, (_, i) => ({ at: offset + i, missing: 3, reason })),
        });
      };
      return followReply(request, {
        directions: { clientToServer: page(request.c2s.offset, 128, 'missing'), serverToClient: page(request.s2c.offset, 90, 'snaplen_likely') },
        ...followTurns(request, turns),
      });
    });

    const result = await session.load(followRequest(), signal());
    expect(calls.slice(0, 3).map((r) => [r.c2s.offset, r.s2c.offset, r.turnsFrom])).toEqual([
      [0, 0, 0], [128, 90, 256], [256, 180, 512],
    ]);
    expect(result.turns).toEqual(turns);
    expect(result.directions.clientToServer.gaps).toHaveLength(258);
    expect(result.directions.serverToClient.gaps).toHaveLength(258);
    expect(result.directions.clientToServer.gaps[257]).toEqual({ at: 257, missing: 3, reason: 'missing' });
    expect(result.directions.serverToClient.gaps[257]).toEqual({ at: 257, missing: 3, reason: 'snaplen_likely' });
    expect(result.directions.clientToServer.bytes).toHaveLength(258);
    expect(result.directions.serverToClient.bytes).toHaveLength(258);
    expect(concurrency()).toBe(1);
  });

  it('stops at a withheld classifying or unchanged cleartext head', async () => {
    const { session, calls } = setup((request, index) => followReply(request, {
      directions: {
        clientToServer: followPage('', 0, { classification: index === 0 ? 'pending' : 'cleartext', storedBytes: 10 }),
        serverToClient: followPage(),
      },
      ...followTurns(request, [followTurn('c2s', 0, 10)]),
    }));

    const pending = await session.load(followRequest(), signal());
    expect(pending.directions.clientToServer.classification).toBe('pending');
    expect(calls).toHaveLength(1);
    const clear = await session.load(followRequest(), signal());
    expect(clear.directions.clientToServer.classification).toBe('cleartext');
    expect(calls).toHaveLength(2);
  });

  it('unifies clipped and overlapping mask intersections across page boundaries', async () => {
    const { session } = setup((request) => {
      const offset = request.c2s.offset;
      const clientToServer = offset === 0
        ? followPage('a***', 0, { storedBytes: 7, redactedRanges: [
          { start: 1, len: 2, reason: 'credential' }, { start: 2, len: 2, reason: 'credential' },
        ] })
        : offset === 4
          ? followPage('**z', 4, { redactedRanges: [{ start: 4, len: 2, reason: 'credential' }] })
          : followPage('', 7);
      return followReply(request, {
        directions: { clientToServer, serverToClient: followPage() },
        ...followTurns(request, [followTurn('c2s', 0, 7)]),
      });
    });
    const result = await session.load(followRequest(), signal());
    expect(decoder.decode(result.directions.clientToServer.bytes)).toBe('a*****z');
    expect(result.directions.clientToServer.redactedRanges).toEqual([{ start: 1, len: 5, reason: 'credential' }]);
  });

  it.each([true, false])('retains an end gap exactly once when whole-flow closed is %s', async (closed) => {
    const { session, calls } = setup((request) => followReply(request, {
      closed,
      directions: {
        clientToServer: request.c2s.offset === 0
          ? followPage('ok')
          : followPage('', 2, { gaps: [{ at: 2, missing: 19, reason: 'missing' }] }),
        serverToClient: followPage(),
      },
      ...followTurns(request, [followTurn('c2s', 0, 2)]),
    }));

    const initial = await session.load(followRequest(), signal());
    expect(calls.map((request) => request.c2s.offset)).toEqual([0, 2]);
    expect(initial.directions.clientToServer.gaps).toEqual([{ at: 2, missing: 19, reason: 'missing' }]);
    const repeated = await session.load(followRequest(), signal());
    expect(calls.map((request) => request.c2s.offset)).toEqual([0, 2, 2]);
    expect(decoder.decode(repeated.directions.clientToServer.bytes)).toBe('ok');
    expect(repeated.directions.clientToServer.gaps).toEqual([{ at: 2, missing: 19, reason: 'missing' }]);
  });

  it('rejects another load while its first HTTP request is in flight', async () => {
    let finish!: () => void;
    const pending = new Promise<void>((resolve) => { finish = resolve; });
    const { session, calls, concurrency } = setup(async (request) => {
      await pending;
      return followReply(request);
    });
    const first = session.load(followRequest(), signal());
    await expect(session.load(followRequest(), signal())).rejects.toThrow();
    expect(calls).toHaveLength(1);
    finish();
    await first;
    expect(concurrency()).toBe(1);
  });

  it.each([
    ['another connection', (page: FollowResponse) => { page.connectionId = 'some-other-flow'; }],
    ['wrong offset', (page: FollowResponse) => { page.directions.clientToServer.offset = 1; page.directions.clientToServer.nextOffset = 1; }],
    ['incorrect decoded length', (page: FollowResponse) => { page.directions.clientToServer.dataBase64 = 'eA=='; }],
    ['decreasing next offset', (page: FollowResponse) => { page.directions.clientToServer.nextOffset = -1; }],
    ['over-cap next offset', (page: FollowResponse) => { page.directions.clientToServer.nextOffset = 262145; }],
    ['wrong turn offset', (page: FollowResponse) => { page.turnsFrom = 1; }],
    ['nonprogressing turn cursor', (page: FollowResponse) => { page.turnsNext = 0; }],
    ['out-of-range last turn index', (page: FollowResponse) => { page.lastTurn = { ...followTurn('c2s', 0, 1), index: 4096 }; }],
    ['missing last turn', (page: FollowResponse) => { page.turns = [followTurn('c2s', 0, 1)]; }],
    ['missing generation', (page: FollowResponse) => { page.generation = null; }],
    ['a supposedly masked byte that is not masked', (page: FollowResponse) => {
      page.directions.clientToServer = followPage('s', 0, { redactedRanges: [{ start: 0, len: 1, reason: 'uncertain' }] });
      Object.assign(page, followTurns(followRequest(), [followTurn('c2s', 0, 1)]));
    }],
  ] as const)('rejects %s before accepting any page', async (_name, change) => {
    const { session } = setup((request) => {
      const page = followReply(request);
      change(page);
      return page;
    });
    await expect(session.load(followRequest(), signal())).rejects.toThrow();
  });

  it('does not mix pages when eviction leaves the tuple no longer retained', async () => {
    const { session, calls } = setup((request, index) => index === 0
      ? followReply(request, {
        directions: { clientToServer: followPage('old', 0, { storedBytes: 21 }), serverToClient: followPage() },
        ...followTurns(request, [followTurn('c2s', 0, 21)]),
      })
      : unavailableFollowReply(request));
    const result = await session.load(followRequest(), signal());
    expect(calls[1]?.generation).toBe(FOLLOW_GENERATION);
    expect(result.found).toBe(false);
    expect(result.directions.clientToServer.bytes).toHaveLength(0);
    expect(result.turns).toEqual([]);
  });

  it.each(['tuple replacement', 'interface reset'])('requests from zero after %s, clearing both directions and all old metadata', async (_change) => {
    const { session, calls } = setup((request, index) => {
      if (index === 0) return followReply(request, {
        directions: {
          clientToServer: followPage('*ld', 0, {
            storedBytes: 4,
            redactedRanges: [{ start: 0, len: 1, reason: 'uncertain' }],
            gaps: [{ at: 1, missing: 2, reason: 'missing' }],
          }),
          serverToClient: followPage('former'),
        },
        ...followTurns(request, [followTurn('c2s', 0, 4), followTurn('s2c', 0, 6)]),
      });
      if (index === 1) return unavailableFollowReply(request, { found: true, stale: true, generation: NEXT_FOLLOW_GENERATION });
      return followReply(request, {
        generation: NEXT_FOLLOW_GENERATION,
        clientIsLocal: false,
        directions: { clientToServer: followPage('new'.slice(request.c2s.offset), request.c2s.offset), serverToClient: followPage() },
        ...followTurns(request, [followTurn('c2s', 0, 3)]),
      });
    });

    const result = await session.load(followRequest(), signal());
    expect(calls[1]).toMatchObject({ generation: FOLLOW_GENERATION, c2s: { offset: 3 }, s2c: { offset: 6 }, turnsFrom: 2 });
    expect(calls[2]).toEqual(followRequest());
    expect(result).toMatchObject({ stale: true, generation: NEXT_FOLLOW_GENERATION, clientIsLocal: false });
    expect(decoder.decode(result.directions.clientToServer.bytes)).toBe('new');
    expect(result.directions.clientToServer.redactedRanges).toEqual([]);
    expect(result.directions.clientToServer.gaps).toEqual([]);
    expect(result.directions.serverToClient.bytes).toHaveLength(0);
    expect(result.turns).toEqual([followTurn('c2s', 0, 3)]);
  });

  it.each(['generation', 'clientIsLocal'] as const)('rejects a quiet %s change inside an existing accumulation', async (field) => {
    const { session } = setup((request, index) => followReply(request, {
      directions: { clientToServer: followPage('', request.c2s.offset, { storedBytes: 5 }), serverToClient: followPage() },
      ...followTurns(request, [followTurn('c2s', 0, 5)]),
      ...(index === 0 ? {} : field === 'generation' ? { generation: NEXT_FOLLOW_GENERATION } : { clientIsLocal: false }),
    }));
    await session.load(followRequest(), signal());
    await expect(session.load(followRequest(), signal())).rejects.toThrow();
  });

  it('keeps unknown classification and turn direction available to the renderer', async () => {
    const { session } = setup((request) => followReply(request, {
      directions: { clientToServer: followPage('', request.c2s.offset, { classification: 'unknown', storedBytes: 5 }), serverToClient: followPage() },
      ...followTurns(request, [followTurn('unknown', 0, 5)]),
    }));
    const reply = await session.load(followRequest(), signal());
    expect(reply.directions.clientToServer.classification).toBe('unknown');
    expect(reply.turns).toEqual([followTurn('unknown', 0, 5)]);
  });

  it('refetches bytes received under an unknown classification before exposing a known cleartext prefix', async () => {
    let known = false;
    const { session, calls } = setup((request) => {
      const offset = request.c2s.offset;
      const value = known ? 'new' : 'old';
      return followReply(request, {
        directions: {
          clientToServer: followPage(value.slice(offset), offset, { classification: known ? 'cleartext' : 'unknown' }),
          serverToClient: followPage(),
        },
        ...followTurns(request, [followTurn('c2s', 0, 3)]),
      });
    });

    await session.load(followRequest(), signal());
    const before = calls.length;
    known = true;
    const result = await session.load(followRequest(), signal());
    expect(calls.slice(before).map((request) => request.c2s.offset)).toEqual([3, 0, 3]);
    expect(decoder.decode(result.directions.clientToServer.bytes)).toBe('new');
  });

  it.each([
    { turn: followTurn('c2s', 1, 2), defect: 'omits byte zero' },
    { turn: followTurn('c2s', 0, 2), defect: 'omits the last fetched byte' },
  ])('rejects completed turn coverage when it $defect', async ({ turn }) => {
    const { session } = setup((request) => followReply(request, {
      directions: { clientToServer: followPage('abc'), serverToClient: followPage() },
      ...followTurns(request, [turn]),
    }));
    await expect(session.load(followRequest(), signal())).rejects.toThrow();
  });

  it('replaces lastTurn when its length grows outside the requested turn page', async () => {
    let turns = [followTurn('c2s', 0, 2, 30)];
    let body = 'hi';
    const { session, calls } = setup((request) => followReply(request, {
      directions: { clientToServer: followPage(body.slice(request.c2s.offset), request.c2s.offset), serverToClient: followPage() },
      ...followTurns(request, turns),
    }));
    await session.load(followRequest(), signal());
    const before = calls.length;
    turns = [followTurn('c2s', 0, 5, 30)];
    body = 'hiabc';
    const result = await session.load(followRequest(), signal());
    expect(calls[before]?.turnsFrom).toBe(1);
    expect(result.turns).toEqual([{ dir: 'c2s', start: 0, len: 5, firstSeenMs: 30 }]);
    expect(decoder.decode(result.directions.clientToServer.bytes)).toBe('hiabc');
  });

  it('resumes from the previous last held index when an extended turn is superseded', async () => {
    let turns: FollowTurn[] = [followTurn('c2s', 0, 2, 30)];
    let request = 'hi';
    let response = '';
    const { session, calls } = setup((query) => followReply(query, {
      directions: {
        clientToServer: followPage(request.slice(query.c2s.offset), query.c2s.offset),
        serverToClient: followPage(response.slice(query.s2c.offset), query.s2c.offset),
      },
      ...followTurns(query, turns),
    }));
    await session.load(followRequest(), signal());
    const before = calls.length;
    request = 'hiabc';
    response = 'xyz';
    turns = [followTurn('c2s', 0, 5, 30), followTurn('s2c', 0, 3, 55)];
    const result = await session.load(followRequest(), signal());
    expect(calls.slice(before, before + 2).map((query) => query.turnsFrom)).toEqual([1, 0]);
    expect(result.turns).toEqual([
      { dir: 'c2s', start: 0, len: 5, firstSeenMs: 30 },
      { dir: 's2c', start: 0, len: 3, firstSeenMs: 55 },
    ]);
    expect(decoder.decode(result.directions.clientToServer.bytes)).toBe('hiabc');
    expect(decoder.decode(result.directions.serverToClient.bytes)).toBe('xyz');
  });

  it('does not let an aborted, reset request establish state when the transport resolves late', async () => {
    let finish!: () => void;
    const pending = new Promise<void>((resolve) => { finish = resolve; });
    const { session, calls } = setup(async (request, index) => {
      if (index === 0) await pending;
      return followReply(request);
    });
    const controller = new AbortController();
    const old = session.load(followRequest(), controller.signal);
    controller.abort();
    session.reset();
    finish();
    await expect(old).rejects.toMatchObject({ name: 'AbortError' });
    const result = await session.load(followRequest('another-flow'), signal());
    expect(calls[1]).toEqual(followRequest('another-flow'));
    expect(result.connectionId).toBe('another-flow');
    expect(result.connectionId).not.toBe(FOLLOW_CONNECTION);
  });

  it('refetches both prefixes from zero if TLS classification trims an emitted tail', async () => {
    let tls = false;
    const { session, calls } = setup((request) => {
      const contents = tls ? 'pre' : 'premore';
      const offset = request.c2s.offset;
      return followReply(request, {
        directions: {
          clientToServer: followPage(contents.slice(offset), offset, {
            classification: tls ? 'tls' : 'cleartext', tlsFrom: tls ? 3 : null, storedBytes: contents.length,
          }),
          serverToClient: followPage('ack'.slice(request.s2c.offset), request.s2c.offset),
        },
        ...followTurns(request, [followTurn('c2s', 0, contents.length), followTurn('s2c', 0, 3)]),
      });
    });
    await session.load(followRequest(), signal());

    const before = calls.length;
    tls = true;
    const result = await session.load(followRequest(), signal());
    expect(calls.slice(before)).toEqual([
      { ...followRequest(), generation: FOLLOW_GENERATION, c2s: { offset: 7 }, s2c: { offset: 3 }, turnsFrom: 2 },
      { ...followRequest(), generation: FOLLOW_GENERATION },
      { ...followRequest(), generation: FOLLOW_GENERATION, c2s: { offset: 3 }, s2c: { offset: 3 }, turnsFrom: 2 },
    ]);
    expect(decoder.decode(result.directions.clientToServer.bytes)).toBe('pre');
    expect(decoder.decode(result.directions.serverToClient.bytes)).toBe('ack');
    expect(result.turns).toEqual([followTurn('c2s', 0, 3), followTurn('s2c', 0, 3)]);
  });
});
