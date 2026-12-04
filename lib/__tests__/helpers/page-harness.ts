// Shared harness for tests that render the whole page (app/page.tsx) and
// drive it through a fake SSE feed and a fake fetch: KAN-129's TCP graphs,
// KAN-130's flow ladder and (KAN-281) the page-*.test.tsx stream tests.
import { act, cleanup } from '@testing-library/react';
import { afterEach, beforeEach, vi } from 'vitest';
import { TICK_STATE_EVENT_TYPES } from '../../agent-mapping';
import { setEventStreamFactoryForTests, type EventStreamHandlers } from '../../sse-reader';

/**
 * The page's live feed in tests. KAN-105 moved the page from EventSource to
 * lib/sse-reader's fetch-based reader; the harness installs a factory that
 * hands each feed one of these, so tests still deliver events synchronously
 * through `onmessage` with an EventSource-shaped `{ data }`.
 */
export class FakeEventSource {
  static instances: FakeEventSource[] = [];
  onmessage: ((event: MessageEvent) => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  constructor(public url: string, public handlers?: EventStreamHandlers) {
    FakeEventSource.instances.push(this);
    if (handlers) this.onmessage = (event) => handlers.onMessage(event.data as string);
  }
  close(): void {
    this.closed = true;
  }
}

/**
 * Installs the fake feed (with an empty `instances` list) and a matchMedia
 * stub: jsdom has no matchMedia, and InstallModal (part of the page) reads it
 * on mount. Returns a function that puts both back.
 */
function installEventSource(): () => void {
  FakeEventSource.instances = [];
  const originalMatchMedia = window.matchMedia;
  setEventStreamFactoryForTests((url, handlers) => new FakeEventSource(url, handlers));
  window.matchMedia = vi.fn().mockImplementation((query: string) => ({
    matches: false, media: query, onchange: null, addListener: vi.fn(), removeListener: vi.fn(),
    addEventListener: vi.fn(), removeEventListener: vi.fn(), dispatchEvent: vi.fn(),
  }));
  return () => {
    setEventStreamFactoryForTests(null);
    window.matchMedia = originalMatchMedia;
  };
}

/**
 * Registers a beforeEach that installs the fake EventSource and matchMedia
 * stub, and an afterEach that unmounts the page and restores EventSource.
 * Call it at the top of a describe block, or at file level.
 */
export function setupPageEventSource(): void {
  let restore: () => void = () => {};
  beforeEach(() => { restore = installEventSource(); });
  afterEach(() => {
    cleanup();
    restore();
  });
}

/** Delivers one SSE event to the page. */
export function emit(data: unknown): void {
  act(() => FakeEventSource.instances[0].onmessage!({ data: JSON.stringify(data) } as MessageEvent));
}

export const TCP = {
  id: 'Tcp-192.168.1.10:51000-93.184.216.34:443', protocol: 'HTTPS/TLS', appLayerProtocol: 'HTTPS/TLS', transportProtocol: 'TCP',
  osiStack: 'x', localAddr: '192.168.1.10', localPort: 51000, remoteAddr: '93.184.216.34', remotePort: 443,
  processName: 'Safari', pid: 1234, rxSpeed: 0, txSpeed: 0, rxBytesTotal: 0, txBytesTotal: 0,
  latencyMs: 12, packetLoss: 0, status: 'ESTABLISHED', encryption: 'TLS', sparkline: [],
};

let nextTick = 1_000_000;

/**
 * KAN-314: the agent sends state events (capture_stats, agent_status, the
 * rollups, ...) only inside a framed tick, and the page applies only whole
 * ticks. Wraps `events` in one tick of their own, as the agent would; stream
 * events need no wrapping and go through `emit`. A test that sends
 * connections uses `emitTick`, since each tick replaces the whole list.
 */
export function emitState(source: MessageTarget | undefined, ...events: unknown[]): void {
  const target = source ?? FakeEventSource.instances[0];
  const tick = nextTick++;
  const send = (data: unknown) => target.onmessage!({ data: JSON.stringify(data) } as MessageEvent);
  act(() => {
    send({ type: 'tick_begin', tick, interfaceEpoch: 0, agentTimeMs: 0 });
    for (const event of events) send(event);
    send({ type: 'tick_end', tick });
  });
}

type MessageTarget = { onmessage: ((event: MessageEvent) => void) | null };

/**
 * KAN-314: a view of `source` that delivers each message as the agent
 * would: unchanged, except that a state event comes wrapped in a tick of its
 * own. For tests that call `onmessage` directly.
 */
export function asAgent(source: MessageTarget): { onmessage: (event: MessageEvent) => void } {
  return {
    onmessage: (event: MessageEvent) => {
      const type = (JSON.parse(event.data as string) as { type?: unknown }).type;
      if (typeof type !== 'string' || !TICK_STATE_EVENT_TYPES.has(type)) {
        source.onmessage!(event);
        return;
      }
      const tick = nextTick++;
      source.onmessage!({ data: JSON.stringify({ type: 'tick_begin', tick, interfaceEpoch: 0, agentTimeMs: 0 }) } as MessageEvent);
      source.onmessage!(event);
      source.onmessage!({ data: JSON.stringify({ type: 'tick_end', tick }) } as MessageEvent);
    },
  };
}

/**
 * Delivers one event as the agent would: a state event inside a tick of its
 * own (`emitState`), anything else on its own (`emit`).
 */
export function deliver(event: { type: string }, source?: MessageTarget): void {
  const target = asAgent(source ?? FakeEventSource.instances[0]);
  act(() => target.onmessage({ data: JSON.stringify(event) } as MessageEvent));
}

/**
 * KAN-314: delivers one whole tick, its connections as `connections_snapshot`
 * parts of at most `partRows` rows, then `extra` state events.
 */
export function emitTick(
  tick: number,
  connections: unknown[],
  { interfaceEpoch = 0, partRows = 1000, extra = [] }: { interfaceEpoch?: number; partRows?: number; extra?: unknown[] } = {},
): void {
  emit({ type: 'tick_begin', tick, interfaceEpoch, agentTimeMs: 0 });
  const parts = Math.max(1, Math.ceil(connections.length / partRows));
  for (let part = 1; part <= parts; part++) {
    emit({ type: 'connections_snapshot', tick, part, parts, connections: connections.slice((part - 1) * partRows, part * partRows) });
  }
  for (const event of extra) emit(event);
  emit({ type: 'tick_end', tick });
}

/** KAN-314: one whole tick listing exactly `connections`, in this order. */
export function emitConnections(connections: unknown[]): void {
  emitTick(nextTick++, connections);
}

export const T0 = 1_794_120_000_000_000;

/** A `tcp_samples` reply of `count` outbound 10-byte ACK segments from `fromIndex`, 1 ms apart. */
export function tcpSamplesReply(fromIndex: number, count: number) {
  const n = Array.from({ length: count }, (_, i) => fromIndex + i);
  return {
    type: 'tcp_samples', connectionId: TCP.id, found: true, stale: false, generation: '00000000feedbeef:1', handshakeSeen: true,
    windowScale: null, seqBase: { outbound: 0, inbound: 0 }, relativeTo: 'isn', firstIndex: 0, nextIndex: fromIndex + count, more: false, droppedOlder: 0,
    samples: {
      tUs: n.map((i) => (i === fromIndex ? T0 + i * 1000 : 1000)), seq: n.map((i) => i * 10), ack: n.map(() => 0), win: n.map(() => 100),
      len: n.map(() => 10), flags: n.map(() => 16), mark: n.map(() => 1), rttUs: n.map(() => 0),
    },
  };
}

export interface SamplesRequest { connectionId: string; generation?: string; fromIndex: number }
type FakeResponse = { ok: boolean; status: number; json: () => Promise<unknown> };

/**
 * Installs the fake EventSource, a fetch that hands `/api/tcp-samples`
 * bodies to `onSamples` (recording each in `calls`), and a matchMedia stub.
 * Call `restore` after each test.
 */
export function installPageEnv(onSamples: (body: SamplesRequest) => FakeResponse) {
  const calls: SamplesRequest[] = [];
  const restoreEventSource = installEventSource();
  const originalFetch = global.fetch;
  global.fetch = vi.fn(async (url: string, init?: RequestInit) => {
    if (url === '/api/tcp-samples') {
      const body = JSON.parse(String(init?.body)) as SamplesRequest;
      calls.push(body);
      return onSamples(body);
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  }) as unknown as typeof fetch;
  return {
    calls,
    restore() {
      restoreEventSource();
      global.fetch = originalFetch;
    },
  };
}

/** A 200 response with `body`. */
export function ok(body: unknown): FakeResponse {
  return { ok: true, status: 200, json: async () => body };
}
