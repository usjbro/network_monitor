// @vitest-environment jsdom
// KAN-422 stage 4: the Hosts tab reads its rollups, stale marker and
// enrichment from the layer; EndpointsView keeps its props.
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { THEMES } from '@/lib/osi-engine';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext } from '@/lib/datalayer/hooks';
import { HostsTab } from '@/components/HostsTab';
import type { Endpoint, RollupState } from '@/lib/types';

const HOST = '93.184.216.34';
const none = { rxBytes: 0, txBytes: 0, rxPackets: 0, txPackets: 0 };
const ready = <T,>(rows: T[]): RollupState<T> => ({
  status: 'ready',
  rows,
  bounds: { cap: 50_000, topN: 200, tracked: rows.length, evictions: 0, unkeyed: 0, sinceMs: 0, horizonMs: null, totals: none, evicted: none },
});
const endpoint = (host: string): Endpoint => ({
  host, rxBytesTotal: 100, txBytesTotal: 50, rxPacketsTotal: 2, txPacketsTotal: 1, rxSpeed: 10, txSpeed: 5,
  flowCount: 1, firstSeenMs: 0, lastSeenMs: 1000, processName: 'Safari', pid: 1234, historyComplete: true,
});

let layer: DataLayer;
const Wrap = ({ children }: { children: ReactNode }) => <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;
const show = () => render(<Wrap><HostsTab theme={THEMES.sophisticated} /></Wrap>);

beforeEach(() => {
  layer = new DataLayer();
  vi.stubGlobal('fetch', vi.fn().mockReturnValue(new Promise(() => {})));
});
afterEach(() => vi.unstubAllGlobals());

describe('HostsTab', () => {
  it('shows one row per host from the endpoints slice', () => {
    layer.slice('endpoints').set(ready([endpoint(HOST), endpoint('10.0.0.9')]));
    layer.slice('conversations').set(ready([]));
    show();
    expect(screen.getByRole('table').querySelectorAll('tbody tr')).toHaveLength(2);
  });

  it('a lookup is keyed by the host and shows as looking up', () => {
    layer.slice('endpoints').set(ready([endpoint(HOST)]));
    layer.slice('conversations').set(ready([]));
    layer.slice('enrichmentMode').set('on-demand');
    show();
    fireEvent.click(screen.getByText(HOST));
    fireEvent.click(screen.getByText('Not yet looked up — click to look up'));
    expect(layer.slice('lookingUpIds').get().has(HOST)).toBe(true);
    expect(screen.getByText('Looking up…')).toBeInTheDocument();
  });

  it('shows the loading state while a new interface loads', () => {
    layer.slice('endpoints').set(ready([]));
    layer.slice('conversations').set(ready([]));
    layer.slice('interfaceLoading').set(true);
    show();
    expect(screen.getByText('Loading the new interface…')).toBeInTheDocument();
  });
});
