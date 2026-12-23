// @vitest-environment jsdom
// KAN-422 stage 6: the tab bar (live counts from the layer), the header
// (system stats and interface controls) and the enrichment disclosure,
// moved out of the page.
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { THEMES } from '@/lib/osi-engine';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext } from '@/lib/datalayer/hooks';
import { TabBar } from '@/components/TabBar';
import { AppHeader } from '@/components/AppHeader';
import { EnrichmentDisclosure } from '@/components/EnrichmentDisclosure';
import type { PacketFrame } from '@/lib/types';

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

describe('TabBar', () => {
  it('counts packets live, shows – before the first host rollup, and reports a choice', () => {
    const onSelect = vi.fn();
    render(<Wrap><TabBar theme={theme} activeTab="dashboard" selectedLayerNum={7} onSelect={onSelect} /></Wrap>);
    expect(screen.getByText('F4: LIVE PCAP (0)')).toBeInTheDocument();
    expect(screen.getByText('F7: HOSTS (–)')).toBeInTheDocument();
    expect(screen.getByText('F2: LAYER 7 INSPECTOR')).toBeInTheDocument();
    act(() => layer.slice('packets').set([{ id: 'p1' }, { id: 'p2' }] as unknown as PacketFrame[]));
    expect(screen.getByText('F4: LIVE PCAP (2)')).toBeInTheDocument();
    fireEvent.click(screen.getByText('F6: FINDINGS (0)'));
    expect(onSelect).toHaveBeenCalledWith('findings');
  });
});

describe('AppHeader', () => {
  it('shows the hostname from the system stats in the layer', () => {
    layer.slice('stats').set({
      hostname: 'osi-gw-01', interfaceName: 'en0', ipAddress: '192.168.1.104',
      rxTotalMbps: 1, txTotalMbps: 1, rxPpsTotal: 1, txPpsTotal: 1, totalPacketsCaptured: 1,
    });
    render(
      <Wrap>
        <AppHeader theme={theme} onSelectTheme={() => {}} isPaused={false} onTogglePause={() => {}} onReset={() => {}} crtEnabled={false} onToggleCrt={() => {}} onOpenInstall={() => {}} />
      </Wrap>,
    );
    expect(screen.getByText('osi-gw-01')).toBeInTheDocument();
  });
});

describe('EnrichmentDisclosure', () => {
  it('appears when enrichment is turned on and goes when dismissed', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ disclosureText: 'Lookups send addresses to RDAP servers.' }), { status: 200 })));
    render(<Wrap><EnrichmentDisclosure /></Wrap>);
    expect(screen.queryByRole('button', { name: 'Dismiss disclosure' })).not.toBeInTheDocument();
    await act(() => layer.enrichment.control('enable'));
    expect(screen.getByText('Lookups send addresses to RDAP servers.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss disclosure' }));
    expect(screen.queryByRole('button', { name: 'Dismiss disclosure' })).not.toBeInTheDocument();
  });
});
