// @vitest-environment jsdom
// KAN-422 stage 6: the command bar handler, moved out of the page: parse,
// then run through useControl, the layer and the page's UI callbacks.
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext } from '@/lib/datalayer/hooks';
import { useCommands, type CommandUi } from '@/lib/datalayer/use-commands';

let layer: DataLayer;
let ui: { [K in keyof CommandUi]: ReturnType<typeof vi.fn> };
let fetchMock: ReturnType<typeof vi.fn>;
const wrapper = ({ children }: { children: ReactNode }) => <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;
const run = (cmd: string) => {
  const { result } = renderHook(() => useCommands(ui as unknown as CommandUi), { wrapper });
  act(() => result.current(cmd));
};
const posted = () => fetchMock.mock.calls.map(([, init]) => JSON.parse((init as RequestInit).body as string));

beforeEach(() => {
  layer = new DataLayer();
  ui = {
    setActiveTab: vi.fn(), selectLayer: vi.fn(), setTheme: vi.fn(), openInstall: vi.fn(),
    reset: vi.fn(), applyDisplayFilter: vi.fn(), clearDisplayFilter: vi.fn(),
  };
  fetchMock = vi.fn(async () => new Response(null, { status: 200 }));
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

describe('useCommands', () => {
  it('layer 4 selects the layer and opens the inspector', () => {
    run('layer 4');
    expect(ui.selectLayer).toHaveBeenCalledWith(4);
    expect(ui.setActiveTab).toHaveBeenCalledWith('layer');
  });

  it('filter sends the expression in its original case', () => {
    run('filter host Example.com');
    expect(posted()).toEqual([{ type: 'set_capture_filter', filter: 'host Example.com' }]);
  });

  it('buffer above the ceiling is clamped and says so', () => {
    run('buffer packets 20000');
    expect(layer.slice('controlError').get()).toBe('buffer packets: limited to 10,000.');
  });

  it('reset goes to the page; pause posts without touching the page', () => {
    run('reset');
    expect(ui.reset).toHaveBeenCalledTimes(1);
    run('pause');
    expect(posted()).toEqual([{ type: 'pause' }]);
  });

  it('display hands the expression to the display filter, and display clear clears it', () => {
    run('display ip.addr == 10.0.0.1');
    expect(ui.applyDisplayFilter).toHaveBeenCalledWith('ip.addr == 10.0.0.1');
    run('display clear');
    expect(ui.clearDisplayFilter).toHaveBeenCalledTimes(1);
  });

  it('capture start sends the wire spelling totalSize', () => {
    run('capture /Users/Me/Run1.pcapng autostop totalsize 5');
    expect(posted()).toEqual([{ type: 'start_capture_file', path: '/Users/Me/Run1.pcapng', autostop: { mode: 'totalSize', threshold: 5 } }]);
  });

  it('an unknown command does nothing', () => {
    run('frobnicate');
    expect(fetchMock).not.toHaveBeenCalled();
    expect(Object.values(ui).every((f) => f.mock.calls.length === 0)).toBe(true);
  });
});
