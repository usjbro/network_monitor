// @vitest-environment jsdom
// KAN-422 stage 4: the Topology tab reads layer stats, the protocol
// hierarchy and service times from the layer; the page owns which layer
// the inspector shows.
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { THEMES } from '@/lib/osi-engine';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext } from '@/lib/datalayer/hooks';
import { TopologyTab } from '@/components/TopologyTab';

let layer: DataLayer;
const Wrap = ({ children }: { children: ReactNode }) => <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;

beforeEach(() => {
  layer = new DataLayer();
});

describe('TopologyTab', () => {
  it('says the hierarchy is not yet measured before the first update', () => {
    render(<Wrap><TopologyTab theme={THEMES.sophisticated} onSelectLayer={() => {}} /></Wrap>);
    expect(screen.getAllByText('not yet measured').length).toBeGreaterThan(0);
  });

  it('shows the service times snapshot from the layer', () => {
    layer.slice('serviceTimes').set([
      { protocol: 'DNS', answered: 42, unanswered: 2, untracked: 0, minUs: 310, maxUs: 2_400_000, sampleCount: 42, medianUs: 11_200, p95Us: 95_000 },
    ]);
    render(<Wrap><TopologyTab theme={THEMES.sophisticated} onSelectLayer={() => {}} /></Wrap>);
    expect(screen.getByRole('row', { name: /DNS/ })).toBeInTheDocument();
  });

  it("choosing a layer passes its number to the page", () => {
    const onSelectLayer = vi.fn();
    render(<Wrap><TopologyTab theme={THEMES.sophisticated} onSelectLayer={onSelectLayer} /></Wrap>);
    fireEvent.click(screen.getByText('Layer 4: Transport'));
    expect(onSelectLayer).toHaveBeenCalledWith(4);
  });
});
