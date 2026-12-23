// @vitest-environment jsdom
// KAN-422 stage 2: ownership enrichment moved out of the page into the data
// layer. Same rules as before: a lookup with no result is unavailable after
// 25 s; a lookup the server refused is unavailable at once (KAN-290); after
// `enrich clear`, results are ignored until enrichment is on again (KAN-323).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DataLayer } from '@/lib/datalayer/store';
import { setEventStreamFactoryForTests } from '@/lib/sse-reader';
import { TCP } from './helpers/page-harness';

let layer: DataLayer;
let fetchMock: ReturnType<typeof vi.fn>;
const ok = (body: unknown = { ok: true }) => ({ ok: true, status: 200, json: async () => body });
const fail = (status: number, body: unknown = {}) => ({ ok: false, status, json: async () => body });
const flush = async () => {
  for (let i = 0; i < 5; i++) await Promise.resolve();
};
const result = (connectionId: string, remoteAddr = '93.184.216.34') => ({
  type: 'connection_enrichment', connectionId, remoteAddr, remoteHostname: 'example.net',
  enrichment: { org: 'Example Org', source: 'rdap', fetchedAt: '2026-09-28T00:00:00.000Z' },
});

beforeEach(() => {
  fetchMock = vi.fn().mockResolvedValue(ok());
  vi.stubGlobal('fetch', fetchMock);
  layer = new DataLayer();
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('EnrichmentController', () => {
  it('a lookup with no result is unavailable at 25,000 ms, not before', async () => {
    vi.useFakeTimers();
    layer.enrichment.requestLookup('c1', '93.184.216.34');
    await flush();
    expect(layer.slice('lookingUpIds').get().has('c1')).toBe(true);
    vi.advanceTimersByTime(24_999);
    expect(layer.slice('unavailableIds').get().has('c1')).toBe(false);
    vi.advanceTimersByTime(1);
    expect(layer.slice('unavailableIds').get().has('c1')).toBe(true);
    expect(layer.slice('lookingUpIds').get().has('c1')).toBe(false);
  });

  it('a result clears looking-up and unavailable', async () => {
    layer.enrichment.requestLookup('c1', '93.184.216.34');
    await flush();
    layer.emit(result('c1'));
    expect(layer.slice('lookingUpIds').get().has('c1')).toBe(false);
    expect(layer.slice('unavailableIds').get().has('c1')).toBe(false);
  });

  it('a lookup the server refuses is unavailable at once and says so', async () => {
    fetchMock.mockResolvedValue(fail(503));
    layer.enrichment.requestLookup('c1', '93.184.216.34');
    await flush();
    expect(layer.slice('unavailableIds').get().has('c1')).toBe(true);
    expect(layer.slice('controlError').get()).toBe('Ownership lookup request failed (HTTP 503).');
  });

  it("an older lookup's timer does not end a newer lookup for the same connection", async () => {
    vi.useFakeTimers();
    layer.enrichment.requestLookup('c1', '93.184.216.34');
    vi.advanceTimersByTime(20_000);
    layer.enrichment.requestLookup('c1', '93.184.216.34');
    vi.advanceTimersByTime(10_000); // the first lookup's 25 s has passed
    expect(layer.slice('unavailableIds').get().has('c1')).toBe(false);
    expect(layer.slice('lookingUpIds').get().has('c1')).toBe(true);
  });

  it('after clear a result is ignored; after enable it applies', async () => {
    let onMessage: (raw: string) => void = () => {};
    setEventStreamFactoryForTests((_url, handlers) => { onMessage = handlers.onMessage; return { close() {} }; });
    layer.start();
    await flush();
    const row = { ...TCP, id: 'c1' };
    onMessage(JSON.stringify({ type: 'tick_begin', tick: 1, interfaceEpoch: 0, agentTimeMs: 0 }));
    onMessage(JSON.stringify({ type: 'connections_snapshot', tick: 1, part: 1, parts: 1, connections: [row] }));
    onMessage(JSON.stringify({ type: 'tick_end', tick: 1 }));
    await layer.enrichment.control('clear');
    expect(layer.slice('enrichmentMode').get()).toBe('off');
    onMessage(JSON.stringify(result('c1')));
    expect(layer.slice('connections').get()[0]).not.toHaveProperty('remoteHostname', 'example.net');
    await layer.enrichment.control('enable');
    expect(layer.slice('enrichmentMode').get()).toBe('on-demand');
    onMessage(JSON.stringify(result('c1')));
    expect(layer.slice('connections').get()[0]).toHaveProperty('remoteHostname', 'example.net');
    layer.stop();
    setEventStreamFactoryForTests(null);
  });

  it('a clear that timed out on the server still resets and says it is waiting for the disk', async () => {
    layer.slice('enrichmentMode').set('background');
    fetchMock.mockResolvedValue(fail(500, { error: 'clear timed out' }));
    await layer.enrichment.control('clear');
    expect(layer.slice('enrichmentMode').get()).toBe('off');
    expect(layer.slice('controlError').get()).toMatch(/^Enrichment clear is waiting for the disk/);
  });

  it('enable shows the disclosure text the server returns', async () => {
    fetchMock.mockResolvedValue(ok({ disclosureText: 'Lookups go to RDAP.' }));
    await layer.enrichment.control('enable');
    expect(layer.slice('disclosureText').get()).toBe('Lookups go to RDAP.');
    layer.enrichment.dismissDisclosure();
    expect(layer.slice('disclosureText').get()).toBeNull();
  });
});
