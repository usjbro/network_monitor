// @vitest-environment jsdom
// KAN-422 stage 5: the capture status banners read their slices from the
// layer. Same text and rules as when they lived in the page: disconnected
// wins over a stale replay mode (JAM-133), decrypting counts connections
// (Tier B), and each error banner is dismissed on its own (issues #68, #69).
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext } from '@/lib/datalayer/hooks';
import { StatusBanners } from '@/components/StatusBanners';

let layer: DataLayer;
const Wrap = ({ children }: { children: ReactNode }) => <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;
const replay = { interface: 'file', capturing: true, mode: 'replay' as const, replaySource: 'trace.pcap', directionAttributionUnavailable: false };

beforeEach(() => {
  layer = new DataLayer();
});
afterEach(cleanup);

describe('StatusBanners', () => {
  it('shows not connected, then the replay banner once connected in replay mode', () => {
    render(<Wrap><StatusBanners /></Wrap>);
    expect(screen.getByText(/capture agent not connected/)).toBeInTheDocument();
    act(() => {
      layer.slice('agentMode').set(replay);
      layer.slice('agentConnected').set(true);
    });
    expect(screen.queryByText(/capture agent not connected/)).not.toBeInTheDocument();
    expect(screen.getByText(/replaying/)).toBeInTheDocument();
    expect(screen.getByText('trace.pcap')).toBeInTheDocument();
  });

  it('a disconnect while replaying shows only the not-connected banner', () => {
    layer.slice('agentMode').set(replay);
    render(<Wrap><StatusBanners /></Wrap>);
    expect(screen.getByText(/capture agent not connected/)).toBeInTheDocument();
    expect(screen.queryByText(/replaying/)).not.toBeInTheDocument();
  });

  it('counts decrypting connections, not segments', () => {
    layer.slice('decryptedSegments').set([
      { connectionId: 'c1', direction: 'client_to_server', text: 'a', redacted: false },
      { connectionId: 'c1', direction: 'server_to_client', text: 'b', redacted: false },
    ]);
    render(<Wrap><StatusBanners /></Wrap>);
    expect(screen.getByText(/Decrypting traffic for: 1 connection\(s\)/)).toBeInTheDocument();
  });

  it('dismissing one error banner leaves the others', () => {
    layer.slice('captureConfigError').set('bad filter');
    layer.slice('controlError').set('Capture control request failed (HTTP 502).');
    render(<Wrap><StatusBanners /></Wrap>);
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss capture config error' }));
    expect(screen.queryByText(/capture config rejected/)).not.toBeInTheDocument();
    expect(layer.slice('captureConfigError').get()).toBeNull();
    expect(screen.getByText('Capture control request failed (HTTP 502).')).toBeInTheDocument();
  });
});
