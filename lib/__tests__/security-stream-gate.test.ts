// KAN-414: the relay forwards security_* events to a tab only when it runs
// with RELAY_CALLER_AUTH=1 itself, whatever the agent was started with.
import { EventEmitter } from 'node:events';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { buildStreamResponse, StreamAgentClient, StreamEnrichmentClient, StreamGeoIpClient } from '@/lib/stream-response';

class FakeAgent extends EventEmitter implements StreamAgentClient {
  isConnected() { return true; }
  latestDeliveryStatus() { return undefined; }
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

const SECURITY = [
  { type: 'security_finding', finding: {} },
  { type: 'security_finding_list', findings: [] },
  { type: 'security_finding_detail', finding: {} },
  { type: 'security_error', request: 'ack_security_finding', reason: 'not_found', detail: 'x' },
];

describe('security events through /api/stream', () => {
  afterEach(() => vi.unstubAllEnvs());

  it('drops every security_* event when the relay has no RELAY_CALLER_AUTH=1', async () => {
    vi.stubEnv('RELAY_CALLER_AUTH', '');
    const agent = new FakeAgent();
    const reader = open(agent);
    for (const event of SECURITY) agent.emit('event', event);
    agent.emit('event', { type: 'packet', n: 1 });
    const events = await read(reader, 2);
    expect(events.map((e) => e.type)).toEqual(['connection_status', 'packet']);
    await reader.cancel();
  });

  it('forwards them when the relay has RELAY_CALLER_AUTH=1', async () => {
    vi.stubEnv('RELAY_CALLER_AUTH', '1');
    const agent = new FakeAgent();
    const reader = open(agent);
    for (const event of SECURITY) agent.emit('event', event);
    const events = await read(reader, 1 + SECURITY.length);
    expect(events.map((e) => e.type)).toEqual(['connection_status', ...SECURITY.map((e) => e.type)]);
    await reader.cancel();
  });
});
