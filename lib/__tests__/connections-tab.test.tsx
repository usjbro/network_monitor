// @vitest-environment jsdom
// KAN-422 stage 2: the Connections tab reads its own data from the layer;
// the views under it keep their props.
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { THEMES } from '@/lib/osi-engine';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext } from '@/lib/datalayer/hooks';
import { ConnectionsTab } from '@/components/ConnectionsTab';
import type { TcpGraphs } from '@/lib/datalayer/use-tcp-graphs';
import type { FollowStream } from '@/lib/datalayer/use-follow-stream';
import { TCP } from './helpers/page-harness';

let layer: DataLayer;
const tcpGraphs = { openFor: null, state: null, error: null, tab: 'graphs', setTab: vi.fn(), open: vi.fn(), close: vi.fn() } as unknown as TcpGraphs;
const follow = { connection: null, follow: vi.fn(), close: vi.fn(), closeOnSelectionChange: vi.fn() } as unknown as FollowStream;
const Wrap = ({ children }: { children: ReactNode }) => <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;
const show = () =>
  render(
    <Wrap>
      <ConnectionsTab theme={THEMES.sophisticated} displayFilter={null} tcpGraphs={tcpGraphs} follow={follow} onOpenFrame={() => null} />
    </Wrap>,
  );

beforeEach(() => {
  layer = new DataLayer();
  vi.stubGlobal('fetch', vi.fn().mockReturnValue(new Promise(() => {})));
});
afterEach(() => vi.unstubAllGlobals());

describe('ConnectionsTab', () => {
  it('shows the connection rows from the connections slice', () => {
    layer.slice('connections').set([TCP as never]);
    show();
    expect(screen.getAllByText(/93\.184\.216\.34/).length).toBeGreaterThan(0);
  });

  it('shows the loading state while a new interface loads', () => {
    layer.slice('interfaceLoading').set(true);
    show();
    expect(screen.getByText('Loading the new interface…')).toBeInTheDocument();
  });

  it('shows no Follow Stream panel when none is open', () => {
    show();
    expect(screen.queryByTestId('follow-stream')).toBeNull();
  });
});
