// KAN-314: the agent no longer repeats capture_config every tick; it sends it
// on change and on connect. The relay keeps the latest one and gives it to a
// tab that opens later, as it does for io_series_status.
import { EventEmitter } from 'node:events';
import { describe, expect, it, vi } from 'vitest';
import {
  buildStreamResponse,
  type StreamAgentClient,
  type StreamEnrichmentClient,
  type StreamGeoIpClient,
} from '../stream-response';

const config = { type: 'capture_config', config: { filter: 'tcp port 443', snaplen: 65535 } };

class FakeAgentClient extends EventEmitter implements StreamAgentClient {
  connected = true;
  captureConfig: unknown = undefined;
  isConnected(): boolean {
    return this.connected;
  }
  latestCaptureConfig(): unknown {
    return this.captureConfig;
  }
}
class FakeEnrichmentClient extends EventEmitter implements StreamEnrichmentClient {
  getMode(): 'off' | 'on-demand' | 'background' {
    return 'off';
  }
  notifyObservedConnections(): void {}
}
class FakeGeoIpClient extends EventEmitter implements StreamGeoIpClient {
  getMode(): 'off' | 'on' {
    return 'off';
  }
  lookup = vi.fn();
}

async function readEvents(reader: ReadableStreamDefaultReader<Uint8Array>, count: number) {
  const events: Array<Record<string, unknown>> = [];
  let buffered = '';
  while (events.length < count) {
    const { value } = await reader.read();
    buffered += new TextDecoder().decode(value);
    const parts = buffered.split('\n\n');
    buffered = parts.pop()!;
    for (const part of parts) events.push(JSON.parse(part.replace(/^data: /, '')));
  }
  return events;
}

function subscribe(agent: FakeAgentClient) {
  return buildStreamResponse({ agent, enrichment: new FakeEnrichmentClient(), geoip: new FakeGeoIpClient() }).body!.getReader();
}

describe('relay replays the cached capture_config to a new tab', () => {
  it('sends connection_status, then the cached config, before any live event', async () => {
    const agent = new FakeAgentClient();
    agent.captureConfig = config;
    const reader = subscribe(agent);
    const [first, second] = await readEvents(reader, 2);
    expect(first).toEqual({ type: 'connection_status', connected: true });
    expect(second).toEqual(config);
    await reader.cancel();
  });

  it('sends nothing extra with no cached config or a disconnected agent', async () => {
    for (const [connected, cached] of [[true, undefined], [false, config]] as const) {
      const agent = new FakeAgentClient();
      agent.connected = connected;
      agent.captureConfig = cached;
      const reader = subscribe(agent);
      expect((await readEvents(reader, 1))[0]).toEqual({ type: 'connection_status', connected });
      agent.emit('event', { type: 'capture_stats', stats: {} });
      expect((await readEvents(reader, 1))[0].type).toBe('capture_stats');
      await reader.cancel();
    }
  });
});
