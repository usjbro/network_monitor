// KAN-314 Task 8: the real /api/stream construction delivers per tab. A tab
// that doesn't read stays bounded, a tick reaches it only whole, and its
// delivery_status counts only its own losses and the agent's since it opened.
import { EventEmitter } from 'node:events';
import { describe, expect, it } from 'vitest';
import { buildStreamResponse, StreamAgentClient, StreamEnrichmentClient, StreamGeoIpClient } from '@/lib/stream-response';

class FakeAgent extends EventEmitter implements StreamAgentClient {
  deliveryStatus: unknown = undefined;
  isConnected() { return true; }
  latestDeliveryStatus() { return this.deliveryStatus; }
}

function open(agent: FakeAgent) {
  const enrichment = Object.assign(new EventEmitter(), { getMode: () => 'off' as const, notifyObservedConnections() {} });
  const geoip = Object.assign(new EventEmitter(), { getMode: () => 'off' as const, lookup() {} });
  return buildStreamResponse({
    agent,
    enrichment: enrichment as unknown as StreamEnrichmentClient,
    geoip: geoip as unknown as StreamGeoIpClient,
  }).body!.getReader();
}

type Event = { type: string; [k: string]: unknown };
async function read(reader: ReadableStreamDefaultReader<Uint8Array>, count: number): Promise<Event[]> {
  const events: Event[] = [];
  while (events.length < count) {
    const { value } = await reader.read();
    for (const line of new TextDecoder().decode(value).split('\n')) {
      if (line.startsWith('data: ')) events.push(JSON.parse(line.slice(6)));
    }
  }
  return events;
}

const emitTick = (agent: FakeAgent, tick: number, end = true) => {
  agent.emit('event', { type: 'tick_begin', tick, interfaceEpoch: 0, agentTimeMs: 0 });
  agent.emit('event', { type: 'capture_stats', tick });
  if (end) agent.emit('event', { type: 'tick_end', tick });
};

describe('per-tab delivery in the relay', () => {
  it('keeps a tab that never reads to the newest tick and 1,024 stream events, and says what it lost', async () => {
    const agent = new FakeAgent();
    const reader = open(agent);
    for (let t = 1; t <= 50; t++) emitTick(agent, t);
    for (let n = 0; n < 5_000; n++) agent.emit('event', { type: 'packet', n });
    const events = await read(reader, 1 + 1 + 3 + 1_024);
    expect(events[0]).toEqual({ type: 'connection_status', connected: true });
    expect(events.filter((e) => e.type === 'delivery_status')).toEqual([
      { type: 'delivery_status', stateTicksSkipped: 49, streamEventsDropped: 3_976, sinceMs: expect.any(Number) },
    ]);
    expect(events.filter((e) => e.type === 'capture_stats')).toEqual([{ type: 'capture_stats', tick: 50 }]);
    expect(events.filter((e) => e.type === 'packet')[0]).toEqual({ type: 'packet', n: 3_976 });
    await reader.cancel();
  });

  it('never sends a tick that has no tick_end, even across an agent disconnect', async () => {
    const agent = new FakeAgent();
    const reader = open(agent);
    await read(reader, 1);
    emitTick(agent, 1, false);
    agent.emit('status', { connected: false });
    agent.emit('status', { connected: true });
    agent.emit('event', { type: 'tick_end', tick: 1 });
    emitTick(agent, 1);
    const events = await read(reader, 5);
    expect(events.map((e) => e.type)).toEqual(['connection_status', 'connection_status', 'tick_begin', 'capture_stats', 'tick_end']);
    await reader.cancel();
  });

  it('counts only the agent losses after a tab opened, and never forwards the agent’s own status', async () => {
    const agent = new FakeAgent();
    agent.deliveryStatus = { type: 'delivery_status', stateTicksSkipped: 0, streamEventsDropped: 1_840, sinceMs: 1 };
    const reader = open(agent);
    await read(reader, 1);
    agent.emit('event', { type: 'delivery_status', stateTicksSkipped: 0, streamEventsDropped: 1_840, sinceMs: 1 });
    agent.emit('event', { type: 'finding', id: 'f' });
    expect(await read(reader, 1)).toEqual([{ type: 'finding', id: 'f' }]);
    agent.emit('event', { type: 'delivery_status', stateTicksSkipped: 1, streamEventsDropped: 1_850, sinceMs: 1 });
    expect(await read(reader, 1)).toEqual([{ type: 'delivery_status', stateTicksSkipped: 1, streamEventsDropped: 10, sinceMs: expect.any(Number) }]);
    await reader.cancel();
  });

  it('a slow tab costs another tab nothing', async () => {
    const agent = new FakeAgent();
    const slow = open(agent);
    const fast = open(agent);
    await read(fast, 1);
    for (let t = 1; t <= 10; t++) {
      emitTick(agent, t);
      const events = await read(fast, 3);
      expect(events.map((e) => e.type)).toEqual(['tick_begin', 'capture_stats', 'tick_end']);
    }
    const slowEvents = await read(slow, 1 + 1 + 3);
    expect(slowEvents.find((e) => e.type === 'delivery_status')).toMatchObject({ stateTicksSkipped: 9 });
    await Promise.all([slow.cancel(), fast.cancel()]);
  });

  it('a slower tab gets a cached ownership result only after the tick that lists its row', async () => {
    const agent = new FakeAgent();
    // A cache hit: the result comes back inside notifyObservedConnections.
    const enrichment = Object.assign(new EventEmitter(), {
      getMode: () => 'background' as const,
      notifyObservedConnections(conns: Array<{ id: string; remoteAddr: string }>) {
        for (const c of conns) enrichment.emit('result', { type: 'connection_enrichment', connectionId: c.id, remoteAddr: c.remoteAddr });
      },
    });
    const geoip = Object.assign(new EventEmitter(), { getMode: () => 'off' as const, lookup() {} });
    const tab = () => buildStreamResponse({
      agent,
      enrichment: enrichment as unknown as StreamEnrichmentClient,
      geoip: geoip as unknown as StreamGeoIpClient,
    }).body!.getReader();
    const fast = tab();
    const slow = tab();
    await read(fast, 1);
    agent.emit('event', { type: 'tick_begin', tick: 1, interfaceEpoch: 0, agentTimeMs: 0 });
    agent.emit('event', { type: 'connections_snapshot', tick: 1, part: 1, parts: 1, connections: [{ id: 'a', remoteAddr: '93.184.216.34' }] });
    agent.emit('event', { type: 'tick_end', tick: 1 });
    expect((await read(fast, 4)).map((e) => e.type)).toEqual(['tick_begin', 'connections_snapshot', 'tick_end', 'connection_enrichment']);
    expect((await read(slow, 5)).map((e) => e.type)).toEqual(['connection_status', 'tick_begin', 'connections_snapshot', 'tick_end', 'connection_enrichment']);
    await Promise.all([fast.cancel(), slow.cancel()]);
  });

  // The page drops a closed flow from the next tick to begin and the one
  // after; a tab holding one tick while assembling another must not let the
  // close overtake both.
  it('sends a connection_closed after the ticks a lagging tab holds and is assembling', async () => {
    const agent = new FakeAgent();
    const reader = open(agent);
    emitTick(agent, 1);
    agent.emit('event', { type: 'tick_begin', tick: 2, interfaceEpoch: 0, agentTimeMs: 0 });
    agent.emit('event', { type: 'connection_closed', id: 'a' });
    agent.emit('event', { type: 'tick_end', tick: 2 });
    // connection_status, delivery_status (tick 1 skipped), tick 2's two events, the close.
    const events = await read(reader, 1 + 1 + 2 + 1);
    const order = events.map((e) => `${e.type}:${e.tick ?? ''}`);
    expect(order.indexOf('connection_closed:')).toBeGreaterThan(order.lastIndexOf('tick_end:2'));
    await reader.cancel();
  });
});
