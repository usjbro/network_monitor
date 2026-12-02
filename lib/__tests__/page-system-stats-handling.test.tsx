// @vitest-environment jsdom
//
// Regression coverage for issue #64: SystemStats used to be a fabricated
// placeholder rendered as if live, with no wire event ever populating it.
// This exercises app/page.tsx's actual onmessage handler against a
// realistic system_stats wire event end to end, confirming it parses
// without error and the real hostname reaches the rendered header.
import { describe, expect, it, vi } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { act, render, screen } from '@testing-library/react';
import TerminalApp from '@/app/page';
import { asAgent, FakeEventSource, setupPageEventSource } from './helpers/page-harness';

function sendStats(source: ReturnType<typeof asAgent>, rxTotalMbps: number, txTotalMbps: number) {
  source.onmessage({ data: JSON.stringify({
    type: 'system_stats',
    stats: {
      hostname: 'capture-host', interfaceName: 'en0', ipAddress: '192.168.1.104',
      rxTotalMbps, txTotalMbps, rxPpsTotal: 10, txPpsTotal: 5, totalPacketsCaptured: 100,
    },
  }) } as MessageEvent);
}

describe('TerminalApp system_stats stream handling', () => {
  setupPageEventSource();

  it('renders both consecutive system_stats ticks as RX/TX bandwidth bars', () => {
    const { container } = render(<TerminalApp />);
    const source = asAgent(FakeEventSource.instances[0]);
    // Same render batch catches stale state updates that would lose the first tick.
    act(() => { sendStats(source, 10, 5); sendStats(source, 20, 2); });
    const rxBars = container.getElementsByClassName('bg-emerald-500/80');
    const txBars = container.getElementsByClassName('bg-sky-500/80');
    expect(rxBars).toHaveLength(2);
    expect(txBars).toHaveLength(2);
    expect(rxBars[0]).toHaveStyle({ height: '50%' });
    expect(rxBars[1]).toHaveStyle({ height: '100%' });
    expect(txBars[0]).toHaveStyle({ height: '25%' });
    expect(txBars[1]).toHaveStyle({ height: '10%' });
    expect(screen.getByText('RX: 10 Mbps')).toBeInTheDocument();
    expect(screen.getByText('RX: 20 Mbps')).toBeInTheDocument();
    expect(screen.getByText('TX: 5 Mbps')).toBeInTheDocument();
    expect(screen.getByText('TX: 2 Mbps')).toBeInTheDocument();
  });

  it('clears bandwidth history on interface_changed and starts with the next tick', () => {
    const { container } = render(<TerminalApp />);
    const source = asAgent(FakeEventSource.instances[0]);
    act(() => { sendStats(source, 10, 5); });
    expect(container.getElementsByClassName('bg-emerald-500/80')).toHaveLength(1);
    act(() => {
      source.onmessage({ data: JSON.stringify({
        type: 'interface_changed', interface: { name: 'lo0', ipAddress: '127.0.0.1' },
      }) } as MessageEvent);
    });
    expect(container.getElementsByClassName('bg-emerald-500/80')).toHaveLength(0);
    expect(container.getElementsByClassName('bg-sky-500/80')).toHaveLength(0);
    expect(screen.getByText(/waiting for bandwidth data/i)).toBeInTheDocument();
    act(() => { sendStats(source, 3, 1); });
    expect(container.getElementsByClassName('bg-emerald-500/80')).toHaveLength(1);
    expect(container.getElementsByClassName('bg-sky-500/80')).toHaveLength(1);
    expect(screen.getByText('RX: 3 Mbps')).toBeInTheDocument();
    expect(screen.queryByText('RX: 10 Mbps')).not.toBeInTheDocument();
  });

  it('shows a placeholder, not a fabricated hostname, before any system_stats event arrives', () => {
    render(<TerminalApp />);
    expect(screen.queryByText('osi-gw-01')).not.toBeInTheDocument();
  });

  it('renders the real hostname once a system_stats event arrives', () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    render(<TerminalApp />);
    const source = asAgent(FakeEventSource.instances[0]);
    expect(source).toBeDefined();
    expect(source.onmessage).not.toBeNull();

    act(() => {
      source.onmessage({
        data: JSON.stringify({
          type: 'system_stats',
          stats: {
            hostname: 'osi-gw-01',
            interfaceName: 'en0',
            ipAddress: '192.168.1.104',
            rxTotalMbps: 4.68,
            txTotalMbps: 3.7,
            rxPpsTotal: 480,
            txPpsTotal: 220,
            totalPacketsCaptured: 184200,
          },
        }),
      } as MessageEvent);
    });

    expect(screen.getByText('osi-gw-01')).toBeInTheDocument();
    expect(errorSpy).not.toHaveBeenCalledWith(
      'capture-agent: failed to process stream event',
      expect.anything(),
      expect.anything()
    );
    errorSpy.mockRestore();
  });
});
