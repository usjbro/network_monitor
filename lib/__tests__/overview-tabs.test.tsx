// @vitest-environment jsdom
// KAN-422 stage 5: the Dashboard, Layer inspector, IO graph and Findings
// tabs read their data from the layer; the page owns the active tab and
// the selected layer.
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { THEMES } from '@/lib/osi-engine';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext } from '@/lib/datalayer/hooks';
import { DashboardTab } from '@/components/DashboardTab';
import { LayerTab } from '@/components/LayerTab';
import { IoTab, sendIoSeries } from '@/components/IoTab';
import { FindingsTab } from '@/components/FindingsTab';

let layer: DataLayer;
const Wrap = ({ children }: { children: ReactNode }) => <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;
const theme = THEMES.sophisticated;

beforeEach(() => {
  layer = new DataLayer();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('DashboardTab', () => {
  it('waits for bandwidth data, then shows the measured rates from the layer', () => {
    render(<Wrap><DashboardTab theme={theme} onSelectLayer={() => {}} /></Wrap>);
    expect(screen.getByText(/waiting for bandwidth data/i)).toBeInTheDocument();
    act(() => {
      layer.slice('stats').set({
        hostname: 'osi-gw-01', interfaceName: 'en0', ipAddress: '192.168.1.104',
        rxTotalMbps: 4.68, txTotalMbps: 3.7, rxPpsTotal: 480, txPpsTotal: 220, totalPacketsCaptured: 184200,
      });
      layer.slice('historyRx').set([10]);
      layer.slice('historyTx').set([2.5]);
    });
    expect(screen.getByText('RX: 10 Mbps')).toBeInTheDocument();
    expect(screen.queryByText(/waiting for bandwidth data/i)).not.toBeInTheDocument();
  });

  it('choosing a layer card passes its number to the page', () => {
    const onSelectLayer = vi.fn();
    render(<Wrap><DashboardTab theme={theme} onSelectLayer={onSelectLayer} /></Wrap>);
    fireEvent.click(screen.getByRole('button', { name: 'Layer 4: Transport' }));
    expect(onSelectLayer).toHaveBeenCalledWith(4);
  });
});

describe('LayerTab', () => {
  it('shows the layer the page selected', () => {
    render(<Wrap><LayerTab theme={theme} selectedLayerNum={4} onBack={() => {}} onSelectLayer={() => {}} /></Wrap>);
    expect(screen.getByText('Transport Layer (Layer 4)')).toBeInTheDocument();
  });
});

describe('IoTab', () => {
  it('shows the empty state before the first series status', () => {
    render(<Wrap><IoTab theme={theme} onDrill={() => {}} /></Wrap>);
    expect(screen.getByTestId('io-empty')).toHaveTextContent('No IO graph series configured');
  });

  it('sendIoSeries posts to /api/control and resolves false when the request fails', async () => {
    const message = { type: 'set_io_series' as const, baseEpoch: 'e1', baseRevision: 0, requestId: 'r1', series: [] };
    const ok = vi.fn(async () => new Response(null, { status: 200 }));
    vi.stubGlobal('fetch', ok);
    await expect(sendIoSeries(message)).resolves.toBe(true);
    expect(ok).toHaveBeenCalledWith('/api/control', expect.objectContaining({ method: 'POST', body: JSON.stringify(message) }));
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('offline'); }));
    await expect(sendIoSeries(message)).resolves.toBe(false);
  });
});

describe('FindingsTab', () => {
  it('shows the findings in the layer and passes a frame link to the page', () => {
    const onNavigate = vi.fn();
    render(<Wrap><FindingsTab theme={theme} onNavigate={onNavigate} /></Wrap>);
    expect(screen.getByText(/no findings/i)).toBeInTheDocument();
    act(() => {
      layer.slice('findings').set([
        { id: 'finding-1', timestamp: '1000', severity: 'warning', code: 'retransmission', summary: 'retransmitted segment', frameId: 'pkt-1' },
      ]);
    });
    fireEvent.click(screen.getByRole('button', { name: /retransmitted segment/ }));
    expect(onNavigate).toHaveBeenCalledWith({ kind: 'frame', id: 'pkt-1' });
  });
});
