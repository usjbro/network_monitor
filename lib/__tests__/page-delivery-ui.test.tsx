// @vitest-environment jsdom
// KAN-314 Task 9: what a tab shows about delivery. A stale marker when no
// complete tick has arrived for over 5 s, the tab's own loss banner, loading
// tables after an interface switch, and gaps in the bandwidth history.
import React from 'react';
import '@testing-library/jest-dom/vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import TerminalApp from '@/app/page';
import { emit, emitTick, setupPageEventSource, TCP } from './helpers/page-harness';

setupPageEventSource();
beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); });

const row = (i: number) => ({ ...TCP, id: `Tcp-192.168.1.10:${20000 + i}-93.184.216.34:443`, localPort: 20000 + i, processName: `proc-${i}` });
const stats = (rx: number) => ({
  type: 'system_stats',
  stats: { hostname: 'h', interfaceName: 'en0', ipAddress: '192.168.1.10', rxTotalMbps: rx, txTotalMbps: 1, rxPpsTotal: 1, txPpsTotal: 1, totalPacketsCaptured: 1 },
});
// The shape page-rollup-handling.test.tsx uses.
const none = { rxBytes: 0, txBytes: 0, rxPackets: 0, txPackets: 0 };
const endpointRollup = (host: string) => ({
  type: 'endpoint_rollup',
  endpoints: [{
    host, historyComplete: true, rxBytesTotal: 100, txBytesTotal: 50, rxPacketsTotal: 2, txPacketsTotal: 1,
    rxSpeed: 10, txSpeed: 5, flowCount: 1, firstSeenMs: 0, lastSeenMs: 1000, processName: 'Safari', pid: 1234,
  }],
  bounds: { cap: 50_000, topN: 200, tracked: 1, evictions: 0, unkeyed: 0, sinceMs: 0, horizonMs: null, totals: none, evicted: none },
});
const advance = (ms: number) => act(() => { vi.advanceTimersByTime(ms); });
const tab = (name: RegExp | string) => fireEvent.click(typeof name === 'string' ? screen.getByTestId(name) : screen.getByText(name));

describe('the stale marker', () => {
  it('shows on Connections, Hosts and Dashboard after 5 s without a complete tick, and clears on the next', () => {
    render(<TerminalApp />);
    emitTick(1, [row(1)]);
    advance(5_000);
    expect(screen.queryByText(/not updating/)).not.toBeInTheDocument();
    advance(1);
    expect(screen.getByText(/not updating — last update 5 s ago/)).toBeInTheDocument();
    tab('tab-connections');
    expect(screen.getByText(/not updating/)).toBeInTheDocument();
    tab(/F7: HOSTS/);
    expect(screen.getByText(/not updating/)).toBeInTheDocument();
    emitTick(2, [row(1)]);
    expect(screen.queryByText(/not updating/)).not.toBeInTheDocument();
  });

  it('fades the Dashboard too while it is stale', () => {
    render(<TerminalApp />);
    emitTick(1, [row(1)]);
    expect(screen.getByTestId('dashboard-body')).not.toHaveClass('opacity-50');
    advance(5_001);
    expect(screen.getByTestId('dashboard-body')).toHaveClass('opacity-50');
    advance(2_000);
    expect(screen.getByText(/last update 7 s ago/)).toBeInTheDocument();
  });

  it('does not show for a tab that gets a complete tick every 4 s, skipping some', () => {
    render(<TerminalApp />);
    for (const t of [1, 5, 9, 13]) {
      emitTick(t, [row(1)]);
      advance(4_000);
    }
    expect(screen.queryByText(/not updating/)).not.toBeInTheDocument();
  });
});

describe('an interface switch', () => {
  it('shows Connections and Hosts loading until a tick from the new interface', () => {
    render(<TerminalApp />);
    tab('tab-connections');
    emitTick(1, [row(1)], { extra: [endpointRollup('93.184.216.34')] });
    expect(screen.getByText('proc-1')).toBeInTheDocument();
    emit({ type: 'interface_changed', interface: { name: 'en1', ipAddress: '10.0.0.5' }, interfaceEpoch: 1 });
    expect(screen.queryByText('proc-1')).not.toBeInTheDocument();
    expect(screen.getByText(/loading the new interface/i)).toBeInTheDocument();
    emitTick(2, [row(2)], { interfaceEpoch: 0 });
    expect(screen.queryByText('proc-2')).not.toBeInTheDocument();
    tab(/F7: HOSTS/);
    expect(screen.getByText(/loading the new interface/i)).toBeInTheDocument();
    emitTick(3, [row(3)], { interfaceEpoch: 1, extra: [endpointRollup('198.51.100.9')] });
    expect(screen.queryByText(/loading the new interface/i)).not.toBeInTheDocument();
    expect(screen.getByText('198.51.100.9')).toBeInTheDocument();
    tab('tab-connections');
    expect(screen.getByText('proc-3')).toBeInTheDocument();
  });

  // interface_changed is a stream event: it can arrive after a tick from
  // the new interface has already been applied.
  it('keeps the new interface rows when its interface_changed arrives after them', () => {
    render(<TerminalApp />);
    tab('tab-connections');
    emitTick(1, [row(1)]);
    emitTick(2, [row(2)], { interfaceEpoch: 1 });
    emit({ type: 'interface_changed', interface: { name: 'en1', ipAddress: '10.0.0.5' }, interfaceEpoch: 1 });
    expect(screen.getByText('proc-2')).toBeInTheDocument();
    expect(screen.queryByText(/loading the new interface/i)).not.toBeInTheDocument();
  });
});

describe('the delivery banner', () => {
  it('names what this tab lost, and clears 10 s after the last increase', () => {
    render(<TerminalApp />);
    emit({ type: 'delivery_status', stateTicksSkipped: 3, streamEventsDropped: 0, sinceMs: 1 });
    expect(screen.getByText(/3 updates skipped; the tables show the newest complete tick/)).toBeInTheDocument();
    advance(6_000);
    emit({ type: 'delivery_status', stateTicksSkipped: 3, streamEventsDropped: 40, sinceMs: 1 });
    expect(screen.getByText(/live packets\/findings dropped/)).toBeInTheDocument();
    advance(9_999);
    expect(screen.getByText(/live packets\/findings dropped/)).toBeInTheDocument();
    advance(1);
    expect(screen.queryByText(/updates skipped|packets\/findings dropped/)).not.toBeInTheDocument();
    // An unchanged status is not new loss.
    emit({ type: 'delivery_status', stateTicksSkipped: 3, streamEventsDropped: 40, sinceMs: 1 });
    expect(screen.queryByText(/updates skipped|packets\/findings dropped/)).not.toBeInTheDocument();
  });

  it('counts only the loss since the banner last cleared', () => {
    render(<TerminalApp />);
    emit({ type: 'delivery_status', stateTicksSkipped: 300, streamEventsDropped: 0, sinceMs: 1 });
    advance(10_000);
    emit({ type: 'delivery_status', stateTicksSkipped: 301, streamEventsDropped: 0, sinceMs: 1 });
    expect(screen.getByText(/this tab fell behind — 1 updates skipped/)).toBeInTheDocument();
  });

  // A reconnected stream is a new tab in the relay, counting from 0 again.
  it('shows new loss after the stream reconnects with lower counts', () => {
    render(<TerminalApp />);
    emit({ type: 'delivery_status', stateTicksSkipped: 50, streamEventsDropped: 0, sinceMs: 1 });
    advance(10_000);
    emit({ type: 'delivery_status', stateTicksSkipped: 2, streamEventsDropped: 0, sinceMs: 2 });
    expect(screen.getByText(/this tab fell behind — 2 updates skipped/)).toBeInTheDocument();
  });
});

describe('the bandwidth history', () => {
  const gaps = () => screen.queryAllByTestId('bandwidth-gap').length;
  const bars = (container: HTMLElement) => container.getElementsByClassName('bg-emerald-500/80').length;

  it('shows one gap per skipped tick', () => {
    const { container } = render(<TerminalApp />);
    emitTick(5, [], { extra: [stats(10)] });
    emitTick(8, [], { extra: [stats(20)] });
    expect(gaps()).toBe(2);
    expect(bars(container)).toBe(2);
  });

  it('adds no gap when a restarted agent counts ticks from 1 again', () => {
    const { container } = render(<TerminalApp />);
    tab('tab-connections');
    emitTick(40, [row(1)], { interfaceEpoch: 1, extra: [stats(10)] });
    emit({ type: 'connection_status', connected: false });
    emit({ type: 'connection_status', connected: true });
    emitTick(1, [row(2)], { interfaceEpoch: 0, extra: [stats(20)] });
    expect(screen.getByText('proc-2')).toBeInTheDocument();
    tab('tab-dashboard');
    expect(gaps()).toBe(0);
    expect(bars(container)).toBe(2);
  });
});
