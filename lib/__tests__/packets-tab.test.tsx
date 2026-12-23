// @vitest-environment jsdom
// KAN-422 stage 3: the Packets tab reads its own data from the layer;
// PacketStreamView keeps its props. An IO drill from the page's
// usePacketNav replaces the shared display filter there.
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { THEMES } from '@/lib/osi-engine';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext } from '@/lib/datalayer/hooks';
import { PacketsTab } from '@/components/PacketsTab';
import type { PacketDrill, PacketNav } from '@/lib/datalayer/use-packet-nav';
import type { CompiledDisplayFilter } from '@/lib/display-filter';
import type { PacketFrame } from '@/lib/types';

const T0 = 1_794_120_000_000;
const packet = (id: string, atMs: number): PacketFrame => ({
  id, timestamp: String(atMs), relativeTimeMs: 0, layer: 4, protocol: 'TCP',
  src: '10.0.0.1', dst: '10.0.0.2', length: 60, summary: `summary-${id}`,
  hexDump: 'aa bb', headerHexDump: 'aa', fields: [],
});
const nav = (drill: PacketDrill | null = null): PacketNav => ({
  drill, focusPacketId: undefined,
  openDrill: vi.fn(), openFrame: vi.fn(), clearDrill: vi.fn(), clearFocus: vi.fn(),
});

let layer: DataLayer;
const Wrap = ({ children }: { children: ReactNode }) => <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;
const show = (n: PacketNav, displayFilter: { expression: string; predicate: CompiledDisplayFilter } | null = null) =>
  render(<Wrap><PacketsTab theme={THEMES.sophisticated} displayFilter={displayFilter} nav={n} /></Wrap>);

beforeEach(() => {
  layer = new DataLayer();
});

describe('PacketsTab', () => {
  it('shows the packets slice; the clear control empties it', () => {
    layer.slice('packets').set([packet('p1', T0)]);
    show(nav());
    expect(screen.getAllByText('summary-p1').length).toBeGreaterThan(0);
    fireEvent.click(screen.getByTitle('Clear Stream Buffer'));
    expect(layer.slice('packets').get()).toEqual([]);
  });

  it('shows the packet buffer limit from the layer', () => {
    layer.slice('captureStats').set({ received: 10 } as never);
    layer.setBufferLimit('packets', 50);
    show(nav());
    expect(screen.getByText(/this tab keeps 50/)).toBeTruthy();
  });

  it("a drill's series filter replaces the shared display filter", () => {
    layer.slice('packets').set([packet('keep', T0 + 10), packet('drop', T0 + 20)]);
    const drill: PacketDrill = {
      timeRange: { fromMs: T0, toMs: T0 + 1000 },
      header: {
        info: { seriesId: 's1', interval: 1000, fromMs: T0, toMs: T0 + 1000, onTime: 1, late: 0, unplacedLate: 0, lossy: false, state: 'value', notObservedMs: 0, notObservedReason: undefined } as never,
        filter: 'frame.id == keep',
        timeZone: 'UTC',
      },
      predicate: (r) => r.kind === 'packet' && r.packet.id === 'keep',
    };
    const rejectAll: CompiledDisplayFilter = () => false;
    show(nav(drill), { expression: 'none', predicate: rejectAll });
    expect(screen.getAllByText('summary-keep').length).toBeGreaterThan(0);
    expect(screen.queryAllByText('summary-drop')).toHaveLength(0);
  });
});
