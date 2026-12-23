// @vitest-environment jsdom
// KAN-422 stage 6: the page's control senders, moved into useControl
// unchanged (KAN-290 per-control errors and sequence numbers), and the
// IO graph's set_io_series sender.
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext } from '@/lib/datalayer/hooks';
import { sendIoSeries, useControl } from '@/lib/datalayer/use-control';

let layer: DataLayer;
const wrapper = ({ children }: { children: ReactNode }) => <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;
const control = () => renderHook(() => useControl(), { wrapper }).result.current;

beforeEach(() => {
  layer = new DataLayer();
});
afterEach(() => vi.unstubAllGlobals());

describe('useControl', () => {
  it('a refused request names its control in the error banner', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(null, { status: 502 })));
    const c = control();
    await act(() => c.postControl('Capture filter', { type: 'set_capture_filter', filter: 'tcp' }));
    expect(layer.slice('controlError').get()).toBe('Capture filter request failed (HTTP 502).');
  });

  it('a slower earlier request of the same control does not report over a later one', async () => {
    const replies: ((r: Response) => void)[] = [];
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>((resolve) => replies.push(resolve))));
    const c = control();
    const first = c.postControl('Capture filter', { type: 'set_capture_filter', filter: 'a' });
    const second = c.postControl('Capture filter', { type: 'set_capture_filter', filter: 'b' });
    await act(async () => {
      replies[1](new Response(null, { status: 200 }));
      await second;
      replies[0](new Response(null, { status: 502 }));
      await first;
    });
    expect(layer.slice('controlError').get()).toBeNull();
  });

  it('a new capture file start clears the previous rejection', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(null, { status: 200 })));
    layer.slice('captureFileError').set('not writable');
    const c = control();
    act(() => c.sendStartCaptureFile('/tmp/a.pcapng'));
    expect(layer.slice('captureFileError').get()).toBeNull();
  });

  it('pause resolves false and says so when the request fails', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('offline'); }));
    const c = control();
    let ok: boolean | undefined;
    await act(async () => { ok = await c.sendPauseResume('pause'); });
    expect(ok).toBe(false);
    expect(layer.slice('controlError').get()).toBe('Capture control request failed.');
  });

  it('the header and the command bar share one guard against out-of-order replies', async () => {
    const replies: ((r: Response) => void)[] = [];
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>((resolve) => replies.push(resolve))));
    const header = control();
    const commandBar = control();
    expect(commandBar).toBe(header);
    const first = header.postControl('Interface switch', { type: 'set_interface', name: 'en0' });
    const second = commandBar.postControl('Interface switch', { type: 'set_interface', name: 'en1' });
    await act(async () => {
      replies[1](new Response(null, { status: 200 }));
      await second;
      replies[0](new Response(null, { status: 502 }));
      await first;
    });
    expect(layer.slice('controlError').get()).toBeNull();
  });

  it('returns the same senders on every render', () => {
    const { result, rerender } = renderHook(() => useControl(), { wrapper });
    const before = result.current;
    rerender();
    expect(result.current).toBe(before);
  });
});

describe('sendIoSeries', () => {
  it('posts to /api/control and resolves false when the request fails', async () => {
    const message = { type: 'set_io_series' as const, baseEpoch: 'e1', baseRevision: 0, requestId: 'r1', series: [] };
    const ok = vi.fn(async () => new Response(null, { status: 200 }));
    vi.stubGlobal('fetch', ok);
    await expect(sendIoSeries(message)).resolves.toBe(true);
    expect(ok).toHaveBeenCalledWith('/api/control', expect.objectContaining({ method: 'POST', body: JSON.stringify(message) }));
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('offline'); }));
    await expect(sendIoSeries(message)).resolves.toBe(false);
  });
});
