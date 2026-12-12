// The relay keeps a quiet feed alive. While the agent is down it sends no
// events, and the front door's HTTP/3 connection closes after about 30 s of
// silence; a comment line every 15 s keeps it open (the page ignores
// comments, lib/sse-reader.ts).
import { EventEmitter } from 'node:events';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { buildStreamResponse, KEEPALIVE_INTERVAL_MS, StreamAgentClient, StreamEnrichmentClient, StreamGeoIpClient } from '@/lib/stream-response';

class DownAgent extends EventEmitter implements StreamAgentClient {
  isConnected() { return false; }
}

function open() {
  const enrichment = Object.assign(new EventEmitter(), { getMode: () => 'off' as const, notifyObservedConnections() {} });
  const geoip = Object.assign(new EventEmitter(), { getMode: () => 'off' as const, lookup() {} });
  return buildStreamResponse({
    agent: new DownAgent(),
    enrichment: enrichment as unknown as StreamEnrichmentClient,
    geoip: geoip as unknown as StreamGeoIpClient,
  }).body!.getReader();
}

const text = (value: Uint8Array | undefined) => new TextDecoder().decode(value);

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

it('sends a comment line well inside a 30 s idle timeout', () => {
  expect(KEEPALIVE_INTERVAL_MS).toBeLessThanOrEqual(15_000);
});

it('sends a keepalive comment while the agent is silent', async () => {
  const reader = open();
  expect(text((await reader.read()).value)).toContain('"connected":false');
  const next = reader.read();
  await vi.advanceTimersByTimeAsync(KEEPALIVE_INTERVAL_MS);
  expect(text((await next).value)).toBe(': keepalive\n\n');
  await reader.cancel();
});

it('stops the keepalive timer when the tab goes away', async () => {
  const reader = open();
  await reader.read();
  await reader.cancel();
  expect(vi.getTimerCount()).toBe(0);
});

it('leaves no keepalive timer behind when opening the stream fails', () => {
  class BrokenAgent extends EventEmitter implements StreamAgentClient {
    isConnected(): boolean { throw new Error('agent client broke'); }
  }
  const enrichment = Object.assign(new EventEmitter(), { getMode: () => 'off' as const, notifyObservedConnections() {} });
  const geoip = Object.assign(new EventEmitter(), { getMode: () => 'off' as const, lookup() {} });
  // ReadableStream runs start() inside its constructor, so the failure
  // surfaces from buildStreamResponse itself.
  expect(() => buildStreamResponse({
    agent: new BrokenAgent(),
    enrichment: enrichment as unknown as StreamEnrichmentClient,
    geoip: geoip as unknown as StreamGeoIpClient,
  })).toThrow('agent client broke');
  expect(vi.getTimerCount()).toBe(0);
});
