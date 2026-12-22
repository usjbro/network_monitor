// @vitest-environment jsdom
// KAN-422 stage 2: traceroute moved out of the page into the data layer.
// Same rules: a start empties that connection's hops and marks it in
// flight; a start the server refused (KAN-290) puts back the last trace and
// its owner, unless hops have arrived since.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setEventStreamFactoryForTests } from '@/lib/sse-reader';
import { DataLayer } from '@/lib/datalayer/store';

const TARGET = '93.184.216.34';
let layer: DataLayer;
let onMessage: (raw: string) => void;
let fetchMock: ReturnType<typeof vi.fn>;
let resolveStart: (res: unknown) => void;
const flush = async () => {
  for (let i = 0; i < 5; i++) await Promise.resolve();
};
const hop = (n: number) => JSON.stringify({ type: 'traceroute_hop', hop: { targetIp: TARGET, hopNumber: n, hopIp: `10.0.0.${n}`, rttMs: 1 } });

beforeEach(async () => {
  fetchMock = vi.fn().mockImplementation(() => new Promise((r) => { resolveStart = r; }));
  vi.stubGlobal('fetch', fetchMock);
  setEventStreamFactoryForTests((_url, handlers) => { onMessage = handlers.onMessage; return { close() {} }; });
  layer = new DataLayer();
  layer.start();
  await flush();
});
afterEach(() => {
  layer.stop();
  setEventStreamFactoryForTests(null);
  vi.unstubAllGlobals();
});

describe('TracerouteController', () => {
  it('start empties the hops and marks the trace in flight; hops go to the connection that started it', async () => {
    layer.slice('traceroute').set({ c1: [{ hopNumber: 1 } as never] });
    layer.traceroute.start('c1', TARGET);
    expect(layer.slice('traceroute').get().c1).toEqual([]);
    expect(layer.slice('traceInFlight').get().c1).toBe(true);
    resolveStart({ ok: true, status: 200, json: async () => ({}) });
    await flush();
    onMessage(hop(1));
    expect(layer.slice('traceroute').get().c1).toHaveLength(1);
  });

  it('a refused start with no hops yet puts back the previous trace and owner', async () => {
    layer.traceroute.start('c1', TARGET);
    resolveStart({ ok: true, status: 200, json: async () => ({}) });
    await flush();
    onMessage(hop(1));
    layer.traceroute.start('c2', TARGET);
    resolveStart({ ok: false, status: 500, json: async () => ({}) });
    await flush();
    expect(layer.slice('controlError').get()).toBe('Traceroute request failed (HTTP 500).');
    expect(layer.slice('traceInFlight').get().c2).toBe(false);
    expect(layer.slice('traceroute').get().c2).toBeUndefined();
    onMessage(hop(2)); // a late hop goes back to c1, the previous owner
    expect(layer.slice('traceroute').get().c1).toHaveLength(2);
  });

  it('a refused start after a hop arrived keeps the hop', async () => {
    layer.slice('traceroute').set({ c1: [{ hopNumber: 9 } as never] });
    layer.traceroute.start('c1', TARGET);
    onMessage(hop(1));
    resolveStart({ ok: false, status: 500, json: async () => ({}) });
    await flush();
    expect(layer.slice('traceroute').get().c1).toEqual([expect.objectContaining({ hopNumber: 1 })]);
  });
});
