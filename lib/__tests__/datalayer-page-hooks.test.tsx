// @vitest-environment jsdom
// KAN-422 stage 6: small hooks that leave the page: the display filter,
// the stale timer (KAN-314), Reset's buffer clear, and the packets slice
// kept alive by usePacketNav (opening a frame reads it at click time).
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext, STALE_AFTER_MS, useStaleTimer } from '@/lib/datalayer/hooks';
import { usePacketNav } from '@/lib/datalayer/use-packet-nav';
import { useDisplayFilter } from '@/lib/use-display-filter';
import type { PacketFrame } from '@/lib/types';

let layer: DataLayer;
const wrapper = ({ children }: { children: ReactNode }) => <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;

beforeEach(() => {
  layer = new DataLayer({ graceMs: 100 });
});
afterEach(() => vi.useRealTimers());

describe('useDisplayFilter', () => {
  it('reports a bad expression, applies a good one, and clears both', () => {
    const { result } = renderHook(() => useDisplayFilter());
    act(() => result.current.applyDisplayFilter('tcp.port =='));
    expect(result.current.displayFilterError).toMatch(/^Display filter error:/);
    expect(result.current.displayFilter).toBeNull();
    act(() => result.current.applyDisplayFilter('tcp.port == 443'));
    expect(result.current.displayFilter?.expression).toBe('tcp.port == 443');
    expect(result.current.displayFilterError).toBeNull();
    act(() => result.current.applyDisplayFilter('tcp.port =='));
    act(() => result.current.clearDisplayFilter());
    expect(result.current.displayFilter).toBeNull();
    expect(result.current.displayFilterError).toBeNull();
  });
});

describe('clearLiveBuffers', () => {
  it('empties connections, packets, decrypted content and findings, and nothing else', () => {
    layer.slice('connections').set([{ id: 'c1' } as never]);
    layer.slice('packets').set([{ id: 'p1' } as never]);
    layer.slice('decryptedSegments').set([{ connectionId: 'c1', direction: 'client_to_server', text: 'x', redacted: false }]);
    layer.slice('findings').set([{ id: 'f1', timestamp: '1', severity: 'note', code: 'connection-reset', summary: 'x' }]);
    layer.slice('controlError').set('kept');
    layer.clearLiveBuffers();
    expect(layer.slice('connections').get()).toEqual([]);
    expect(layer.slice('packets').get()).toEqual([]);
    expect(layer.slice('decryptedSegments').get()).toEqual([]);
    expect(layer.slice('findings').get()).toEqual([]);
    expect(layer.slice('controlError').get()).toBe('kept');
  });
});

describe('usePacketNav', () => {
  it('keeps the packets slice alive while it is mounted', () => {
    vi.useFakeTimers();
    const { unmount } = renderHook(() => usePacketNav(), { wrapper });
    const frames = [{ id: 'p1' }] as unknown as PacketFrame[];
    layer.slice('packets').set(frames);
    // A reader that comes and goes must not take the slice with it.
    layer.retain('packets')();
    act(() => vi.advanceTimersByTime(1000));
    expect(layer.slice('packets').get()).toBe(frames);
    unmount();
    act(() => vi.advanceTimersByTime(1000));
    expect(layer.slice('packets').get()).toEqual([]);
  });
});

describe('useStaleTimer', () => {
  it('marks the tables stale once no complete tick has come for STALE_AFTER_MS', () => {
    vi.useFakeTimers();
    renderHook(() => useStaleTimer(), { wrapper });
    act(() => layer.slice('lastCompleteTickAt').set(Date.now()));
    act(() => vi.advanceTimersByTime(STALE_AFTER_MS));
    expect(layer.slice('stale').get()).toBe(false);
    act(() => vi.advanceTimersByTime(1));
    expect(layer.slice('stale').get()).toBe(true);
  });
});
