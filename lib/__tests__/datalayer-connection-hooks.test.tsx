// @vitest-environment jsdom
// KAN-422 stage 2: the Connections tab's TCP graph panel and Follow Stream
// state, moved out of the page into hooks the page calls.
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext } from '@/lib/datalayer/hooks';
import { useTcpGraphs } from '@/lib/datalayer/use-tcp-graphs';
import { useFollowStream } from '@/lib/datalayer/use-follow-stream';
import { TCP } from './helpers/page-harness';

let layer: DataLayer;
let fetchMock: ReturnType<typeof vi.fn>;
const wrapper = ({ children }: { children: ReactNode }) => <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;
const samplesCalls = () => fetchMock.mock.calls.filter(([url]) => String(url).includes('/api/tcp-samples')).length;

beforeEach(() => {
  layer = new DataLayer();
  fetchMock = vi.fn().mockReturnValue(new Promise(() => {}));
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

describe('useTcpGraphs', () => {
  it('open gives an empty state for that flow; opening it again keeps the state and changes the tab', () => {
    const { result } = renderHook(() => useTcpGraphs(false), { wrapper });
    act(() => result.current.open('c1'));
    expect(result.current.openFor).toBe('c1');
    expect(result.current.state).toMatchObject({ connectionId: 'c1' });
    const first = result.current.state;
    act(() => result.current.open('c1', 'ladder'));
    expect(result.current.state).toBe(first);
    expect(result.current.tab).toBe('ladder');
    act(() => result.current.close());
    expect(result.current.openFor).toBeNull();
  });

  it('polls only while live', () => {
    const { result, rerender } = renderHook(({ live }) => useTcpGraphs(live), { wrapper, initialProps: { live: false } });
    act(() => result.current.open('c1'));
    expect(samplesCalls()).toBe(0);
    rerender({ live: true });
    expect(samplesCalls()).toBe(1);
  });
});

describe('useFollowStream', () => {
  it('interface_changed closes the open stream', () => {
    const { result } = renderHook(() => useFollowStream(), { wrapper });
    act(() => result.current.follow(TCP as never));
    expect(result.current.connection?.id).toBe(TCP.id);
    act(() => layer.emit({ type: 'interface_changed', interfaceEpoch: 2 }));
    expect(result.current.connection).toBeNull();
  });

  it('a selection change to another row closes it; to the same row keeps it', () => {
    const { result } = renderHook(() => useFollowStream(), { wrapper });
    act(() => result.current.follow(TCP as never));
    act(() => result.current.closeOnSelectionChange(TCP.id));
    expect(result.current.connection?.id).toBe(TCP.id);
    act(() => result.current.closeOnSelectionChange('other'));
    expect(result.current.connection).toBeNull();
  });
});
