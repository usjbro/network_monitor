// @vitest-environment jsdom
// KAN-422 stage 3: the IO graph drill (JAM-18 Task 4) and the ladder frame
// focus (KAN-130 P7), moved out of the page into a hook the page calls.
// The open functions read the layer at click time.
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext } from '@/lib/datalayer/hooks';
import { usePacketNav } from '@/lib/datalayer/use-packet-nav';
import { createHistory, ingestBuckets, ingestStatus } from '@/lib/io-graph';
import type { CompiledDisplayFilter } from '@/lib/display-filter';
import type { IoSeriesStatus, PacketFrame } from '@/lib/types';

const T0 = 1_794_120_000_000;
const NO_LOSS = { kernelDropped: 0, ifDropped: 0, unparseable: 0, evaluationSkipped: 0 };
const packet = (id: string): PacketFrame => ({
  id, timestamp: '12:00:00', relativeTimeMs: 0, layer: 4, protocol: 'TCP',
  src: '10.0.0.1', dst: '10.0.0.2', length: 60, summary: id,
  hexDump: 'aa bb', headerHexDump: 'aa', fields: [],
});

let layer: DataLayer;
const wrapper = ({ children }: { children: ReactNode }) => <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;

function seedIo(filter: string) {
  const status: IoSeriesStatus = { revision: 1, epoch: 'aaaabbbb', replayWaiting: false, series: [{ id: 's1', filter, ok: true }] };
  const history = createHistory();
  ingestStatus(history, status);
  ingestBuckets(history, {
    revision: 1, epoch: 'aaaabbbb', bucketMs: 100, coveredFromMs: T0, coveredToMs: T0 + 1000, notObserved: [], loss: NO_LOSS,
    series: [{ id: 's1', late: 0, lateBuckets: [], buckets: [[T0, 40, 4000]] }],
  });
  layer.slice('ioStatus').set(status);
  layer.slice('io').set({ history, version: history.version });
  return history;
}

beforeEach(() => {
  layer = new DataLayer();
});

describe('usePacketNav: openFrame', () => {
  it('refuses a frame that has left the packet buffer', () => {
    const { result } = renderHook(() => usePacketNav(), { wrapper });
    let answer: string | null = null;
    act(() => { answer = result.current.openFrame('gone'); });
    expect(answer).toBe('This frame has left the packet view.');
    expect(result.current.focusPacketId).toBeUndefined();
  });

  it('refuses a frame the shared display filter hides', () => {
    layer.slice('packets').set([packet('p1')]);
    const rejectAll: CompiledDisplayFilter = () => false;
    const { result } = renderHook(() => usePacketNav(), { wrapper });
    let answer: string | null = null;
    act(() => { answer = result.current.openFrame('p1', rejectAll); });
    expect(answer).toBe('That frame is hidden by the display filter.');
    expect(result.current.focusPacketId).toBeUndefined();
  });

  it('clears an open drill and focuses the frame; clearFocus unsets it', () => {
    seedIo('tcp');
    layer.slice('packets').set([packet('p1')]);
    const { result } = renderHook(() => usePacketNav(), { wrapper });
    act(() => { result.current.openDrill('s1', 1000, T0); });
    expect(result.current.drill).not.toBeNull();
    let answer: string | null = 'unset';
    act(() => { answer = result.current.openFrame('p1'); });
    expect(answer).toBeNull();
    expect(result.current.drill).toBeNull();
    expect(result.current.focusPacketId).toBe('p1');
    act(() => result.current.clearFocus());
    expect(result.current.focusPacketId).toBeUndefined();
  });
});

describe('usePacketNav: openDrill', () => {
  it('a series filter the browser cannot compile shows its error and no predicate', () => {
    seedIo('tcp.port ==');
    const { result } = renderHook(() => usePacketNav(), { wrapper });
    let opened = false;
    act(() => { opened = result.current.openDrill('s1', 1000, T0); });
    expect(opened).toBe(true);
    expect(result.current.drill?.header.filter).toBe('tcp.port ==');
    expect(result.current.drill?.header.filterError).toMatch(/at position \d+$/);
    expect(result.current.drill?.predicate).toBeUndefined();
  });

  it('a series the history does not hold opens nothing', () => {
    seedIo('tcp');
    const { result } = renderHook(() => usePacketNav(), { wrapper });
    let opened = true;
    act(() => { opened = result.current.openDrill('nope', 1000, T0); });
    expect(opened).toBe(false);
    expect(result.current.drill).toBeNull();
  });

  it('keeps the counts from the click after more buckets arrive; clearDrill closes it', () => {
    const history = seedIo('tcp');
    const { result } = renderHook(() => usePacketNav(), { wrapper });
    act(() => { result.current.openDrill('s1', 1000, T0); });
    expect(result.current.drill?.header.info.onTime).toBe(40);
    expect(result.current.drill?.timeRange).toEqual({ fromMs: T0, toMs: T0 + 1000 });
    act(() => {
      ingestBuckets(history, {
        revision: 1, epoch: 'aaaabbbb', bucketMs: 100, coveredFromMs: T0 + 1000, coveredToMs: T0 + 1000, notObserved: [], loss: NO_LOSS,
        series: [{ id: 's1', late: 0, lateBuckets: [], buckets: [[T0 + 500, 9, 900]] }],
      });
      layer.slice('io').set({ history, version: history.version });
    });
    expect(result.current.drill?.header.info.onTime).toBe(40);
    act(() => result.current.clearDrill());
    expect(result.current.drill).toBeNull();
  });

  it('its functions keep their identity across renders', () => {
    const { result, rerender } = renderHook(() => usePacketNav(), { wrapper });
    const first = result.current;
    rerender();
    expect(result.current.openDrill).toBe(first.openDrill);
    expect(result.current.openFrame).toBe(first.openFrame);
    expect(result.current.clearDrill).toBe(first.clearDrill);
    expect(result.current.clearFocus).toBe(first.clearFocus);
  });
});
