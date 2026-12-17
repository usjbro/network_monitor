// KAN-314 Task 8: what one SSE tab holds and sends. A tab keeps the newest
// complete tick and at most 1,024 stream events, finishes a tick it has
// started, and reports its own losses plus the agent's since it opened.
import { describe, expect, it } from 'vitest';
import { MAX_TAB_STREAM_EVENTS, TabDelivery } from '../tab-delivery';
import { CompleteTick } from '../tick-assembler';

const tick = (n: number, parts = 1): CompleteTick => ({
  tick: n,
  interfaceEpoch: 0,
  agentTimeMs: 0,
  events: Array.from({ length: parts }, (_, i) => ({ type: 'connections_snapshot', tick: n, part: i + 1, parts, connections: [] })),
});
const packet = (n: number) => ({ type: 'packet', n });

// The clock moves a second per read, so the once-a-second status limit
// doesn't hide a status a test expects; the limit has its own test.
function tab(baseline?: { stateTicksSkipped: number; streamEventsDropped: number; securityFindingsDropped?: number }, clock = { now: 1_000, step: 1_000 }) {
  const sent: Array<{ type: string; [k: string]: unknown }> = [];
  let first = true;
  const now = () => {
    if (first) { first = false; return clock.now; }
    return (clock.now += clock.step);
  };
  const delivery = new TabDelivery((event: unknown) => sent.push(event as { type: string }), { agentBaseline: baseline, now });
  return { sent, delivery };
}
const types = (sent: Array<{ type: string }>) => sent.map((e) => e.type);
const statuses = (sent: Array<{ type: string }>) => sent.filter((e) => e.type === 'delivery_status');

describe('TabDelivery', () => {
  it('holds one tick and 1,024 stream events for a tab that never reads, and counts the rest', () => {
    expect(MAX_TAB_STREAM_EVENTS).toBe(1024);
    const { sent, delivery } = tab();
    for (let n = 1; n <= 50; n++) delivery.offerTick(tick(n));
    for (let n = 0; n < 5_000; n++) delivery.offerStream(packet(n));
    expect(sent).toEqual([]);
    delivery.pump(Infinity);
    expect(statuses(sent)).toEqual([{ type: 'delivery_status', stateTicksSkipped: 49, streamEventsDropped: 3_976, sinceMs: 1_000 }]);
    const packets = sent.filter((e) => e.type === 'packet');
    expect(packets).toHaveLength(1_024);
    expect(packets[0]).toEqual(packet(3_976));
    expect(sent.filter((e) => e.type === 'tick_begin')).toEqual([{ type: 'tick_begin', tick: 50, interfaceEpoch: 0, agentTimeMs: 0 }]);
  });

  it('finishes a tick it has started, then sends only the newest', () => {
    const { sent, delivery } = tab();
    delivery.offerTick(tick(1, 6));
    delivery.pump(5); // tick_begin and four parts
    expect(types(sent)).toEqual(['tick_begin', 'connections_snapshot', 'connections_snapshot', 'connections_snapshot', 'connections_snapshot']);
    delivery.offerTick(tick(2));
    delivery.offerTick(tick(3));
    delivery.pump(Infinity);
    expect(sent.filter((e) => e.type === 'tick_begin' || e.type === 'tick_end').map((e) => `${e.type}:${e.tick}`))
      .toEqual(['tick_begin:1', 'tick_end:1', 'tick_begin:3', 'tick_end:3']);
    expect(sent.filter((e) => e.type === 'connections_snapshot' && e.tick === 1)).toHaveLength(6);
    expect(statuses(sent)).toEqual([expect.objectContaining({ stateTicksSkipped: 1, streamEventsDropped: 0 })]);
  });

  it('sends ticks under a constant stream, at most 64 stream events between two tick events', () => {
    const { sent, delivery } = tab();
    delivery.offerTick(tick(1, 3));
    for (let round = 0; round < 40; round++) {
      for (let n = 0; n < 20; n++) delivery.offerStream(packet(n));
      delivery.pump(10);
    }
    const tickEvents = sent.map((e, i) => (e.type === 'packet' ? -1 : i)).filter((i) => i >= 0);
    expect(types(sent).filter((t) => t !== 'packet')).toEqual(['tick_begin', 'connections_snapshot', 'connections_snapshot', 'connections_snapshot', 'tick_end']);
    expect(tickEvents[0]).toBeLessThanOrEqual(64);
    for (let i = 1; i < tickEvents.length; i++) expect(tickEvents[i] - tickEvents[i - 1] - 1).toBeLessThanOrEqual(64);
  });

  it('drops a held tick from before an agent disconnect, but finishes one it has started', () => {
    const { sent, delivery } = tab();
    delivery.offerTick(tick(1, 2));
    delivery.pump(2);
    delivery.offerTick(tick(2));
    delivery.agentDisconnected();
    delivery.offerStream({ type: 'connection_status', connected: false });
    delivery.pump(Infinity);
    expect(sent.map((e) => `${e.type}:${e.tick ?? ''}`)).toEqual(['tick_begin:1', 'connections_snapshot:1', 'connections_snapshot:1', 'tick_end:1', 'connection_status:']);
  });

  it('never drops a connection_status for a backlog of stream events', () => {
    const { sent, delivery } = tab();
    delivery.offerStream({ type: 'connection_status', connected: false });
    for (let n = 0; n < 2_000; n++) delivery.offerStream(packet(n));
    delivery.pump(Infinity);
    expect(sent.filter((e) => e.type === 'connection_status')).toEqual([{ type: 'connection_status', connected: false }]);
    expect(sent.filter((e) => e.type === 'packet')).toHaveLength(1_023);
  });

  it('reports only the agent losses since the tab opened, and never goes down across a reconnect', () => {
    const { sent, delivery } = tab({ stateTicksSkipped: 2, streamEventsDropped: 1_840 });
    delivery.offerTick(tick(1));
    delivery.pump(Infinity);
    expect(statuses(sent)).toEqual([]);
    delivery.agentStatus({ stateTicksSkipped: 2, streamEventsDropped: 1_850 });
    delivery.pump(Infinity);
    expect(statuses(sent)).toEqual([{ type: 'delivery_status', stateTicksSkipped: 0, streamEventsDropped: 10, sinceMs: 1_000 }]);
    // The relay reconnects; the new agent connection counts from 0.
    delivery.agentDisconnected();
    delivery.agentStatus({ stateTicksSkipped: 1, streamEventsDropped: 3 });
    delivery.pump(Infinity);
    expect(statuses(sent).at(-1)).toEqual({ type: 'delivery_status', stateTicksSkipped: 1, streamEventsDropped: 13, sinceMs: 1_000 });
    expect(statuses(sent)).toHaveLength(2);
  });

  it('sends a status to a reading tab only when something was lost', () => {
    const { sent, delivery } = tab();
    for (let n = 1; n <= 5; n++) {
      delivery.offerTick(tick(n));
      delivery.offerStream(packet(n));
      delivery.pump(Infinity);
    }
    expect(statuses(sent)).toEqual([]);
    for (let n = 0; n < MAX_TAB_STREAM_EVENTS + 1; n++) delivery.offerStream(packet(n));
    delivery.pump(Infinity);
    expect(statuses(sent)).toEqual([expect.objectContaining({ stateTicksSkipped: 0, streamEventsDropped: 1 })]);
  });

  it('keeps each tab’s counts its own', () => {
    const slow = tab();
    const fast = tab();
    for (let n = 1; n <= 10; n++) {
      for (const t of [slow, fast]) t.delivery.offerTick(tick(n));
      fast.delivery.pump(Infinity);
    }
    slow.delivery.pump(Infinity);
    expect(statuses(fast.sent)).toEqual([]);
    expect(statuses(slow.sent)).toEqual([expect.objectContaining({ stateTicksSkipped: 9 })]);
  });

  it('sends a disconnect before any tick from the new agent connection', () => {
    const { sent, delivery } = tab();
    for (let n = 0; n < 200; n++) delivery.offerStream(packet(n));
    delivery.agentDisconnected();
    delivery.offerStream({ type: 'connection_status', connected: false });
    delivery.offerStream({ type: 'connection_status', connected: true });
    delivery.offerTick(tick(1));
    delivery.pump(Infinity);
    const order = types(sent);
    expect(order.lastIndexOf('connection_status')).toBeLessThan(order.indexOf('tick_begin'));
  });

  it('holds a result for a row until the tick that lists the row has been sent', () => {
    const { sent, delivery } = tab();
    delivery.offerTick(tick(1));
    delivery.offerAfterTick({ type: 'connection_enrichment', connectionId: 'a' });
    delivery.pump(Infinity);
    expect(types(sent)).toEqual(['tick_begin', 'connections_snapshot', 'tick_end', 'connection_enrichment']);
  });

  it('holds a result while a tick is still being assembled, until that tick has been sent', () => {
    const { sent, delivery } = tab();
    delivery.offerAfterTick({ type: 'connection_enrichment', connectionId: 'a' }, { tickOpen: true });
    delivery.pump(Infinity);
    expect(sent).toEqual([]);
    delivery.offerTick(tick(1));
    delivery.pump(Infinity);
    expect(types(sent)).toEqual(['tick_begin', 'connections_snapshot', 'tick_end', 'connection_enrichment']);
  });

  it('sends a result at once when no tick is waiting or being assembled', () => {
    const { sent, delivery } = tab();
    delivery.offerAfterTick({ type: 'connection_enrichment', connectionId: 'a' });
    delivery.pump(Infinity);
    expect(types(sent)).toEqual(['connection_enrichment']);
  });

  it('sends its delivery_status at most once a second', () => {
    const clock = { now: 1_000, step: 0 };
    const { sent, delivery } = tab(undefined, clock);
    for (let n = 0; n < MAX_TAB_STREAM_EVENTS; n++) delivery.offerStream(packet(n));
    for (let n = 0; n < 50; n++) {
      delivery.offerStream(packet(n));
      delivery.pump(1);
    }
    expect(statuses(sent)).toHaveLength(1);
    clock.now += 1_000;
    delivery.offerStream(packet(0));
    delivery.pump(1);
    expect(statuses(sent)).toHaveLength(2);
  });

  it('counts no drop when every queued event is a connection_status', () => {
    const { sent, delivery } = tab();
    for (let n = 0; n < MAX_TAB_STREAM_EVENTS + 3; n++) delivery.offerStream({ type: 'connection_status', connected: n % 2 === 0 });
    delivery.pump(Infinity);
    expect(statuses(sent)).toEqual([]);
  });

  it('keeps its queue array bounded for a tab that keeps up but never quite empties it', () => {
    const { delivery } = tab();
    delivery.offerStream(packet(0));
    for (let n = 0; n < 10_000; n++) {
      delivery.offerStream(packet(n));
      delivery.pump(1);
    }
    expect((delivery as unknown as { stream: { items: unknown[] } }).stream.items.length).toBeLessThanOrEqual(2 * MAX_TAB_STREAM_EVENTS);
  });

  it('keeps no reference to a dropped event', () => {
    const { delivery } = tab();
    for (let n = 0; n < MAX_TAB_STREAM_EVENTS + 10; n++) delivery.offerStream(packet(n));
    const held = (delivery as unknown as { stream: { items: unknown[] } }).stream.items.filter((e) => e !== undefined);
    expect(held).toHaveLength(MAX_TAB_STREAM_EVENTS);
  });

  // Writing tick_end can emit a cached result at once, which offers and
  // pumps again before the outer send has returned.
  it('sends a result offered from inside its own tick_end write after that tick, and nothing undefined', () => {
    const sent: Array<{ type: string }> = [];
    const delivery: TabDelivery = new TabDelivery((event: unknown) => {
      sent.push(event as { type: string });
      if ((event as { type: string }).type === 'tick_end') {
        delivery.offerAfterTick({ type: 'connection_enrichment', connectionId: 'a' });
        delivery.pump(1);
      }
    });
    for (let n = 0; n < 70; n++) delivery.offerStream(packet(n));
    delivery.offerTick(tick(1));
    delivery.pump(Infinity);
    expect(sent.some((e) => e === undefined)).toBe(false);
    const order = sent.map((e) => e.type);
    expect(order.indexOf('connection_enrichment')).toBeGreaterThan(order.indexOf('tick_end'));
    delivery.pump(Infinity);
    expect(sent.some((e) => e === undefined)).toBe(false);
  });

  it('never drops a capture_config or io_series_status, and keeps only the newest of each', () => {
    const { sent, delivery } = tab();
    delivery.offerStream({ type: 'io_series_status', revision: 1 });
    delivery.offerStream({ type: 'capture_config', config: { snaplen: 1 } });
    for (let n = 0; n < 2_000; n++) delivery.offerStream(packet(n));
    delivery.offerStream({ type: 'io_series_status', revision: 2 });
    delivery.pump(Infinity);
    expect(sent.filter((e) => e.type === 'io_series_status')).toEqual([{ type: 'io_series_status', revision: 2 }]);
    expect(sent.filter((e) => e.type === 'capture_config')).toEqual([{ type: 'capture_config', config: { snaplen: 1 } }]);
  });

  it('carries the agent securityFindingsDropped since the tab opened, only once the agent sends it', () => {
    const { sent, delivery } = tab({ stateTicksSkipped: 0, streamEventsDropped: 0, securityFindingsDropped: 5 });
    delivery.agentStatus({ stateTicksSkipped: 0, streamEventsDropped: 0, securityFindingsDropped: 8 });
    delivery.pump(Infinity);
    expect(statuses(sent)).toEqual([
      { type: 'delivery_status', stateTicksSkipped: 0, streamEventsDropped: 0, securityFindingsDropped: 3, sinceMs: 1_000 },
    ]);
    // Across a reconnect the count never goes down.
    delivery.agentDisconnected();
    delivery.agentStatus({ stateTicksSkipped: 0, streamEventsDropped: 0, securityFindingsDropped: 1 });
    delivery.pump(Infinity);
    expect(statuses(sent).at(-1)).toEqual({
      type: 'delivery_status',
      stateTicksSkipped: 0,
      streamEventsDropped: 0,
      securityFindingsDropped: 4,
      sinceMs: 1_000,
    });
  });

  it('sends a status when only securityFindingsDropped changed', () => {
    const { sent, delivery } = tab();
    delivery.agentStatus({ stateTicksSkipped: 0, streamEventsDropped: 0, securityFindingsDropped: 2 });
    delivery.pump(Infinity);
    expect(statuses(sent)).toHaveLength(1);
    expect((statuses(sent)[0] as { securityFindingsDropped?: number }).securityFindingsDropped).toBe(2);
  });
});
