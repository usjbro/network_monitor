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
