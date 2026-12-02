// @vitest-environment jsdom
// KAN-314 Task 7: the page applies a tick only when it is complete, and the
// connection list becomes that tick's snapshot.
import React from 'react';
import '@testing-library/jest-dom/vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import TerminalApp from '@/app/page';
import { emit, emitTick, setupPageEventSource, TCP } from './helpers/page-harness';

setupPageEventSource();

const row = (i: number, extra: Record<string, unknown> = {}) => ({
  ...TCP,
  id: `Tcp-192.168.1.10:${20000 + i}-93.184.216.34:443`,
  localPort: 20000 + i,
  processName: `proc-${i}`,
  ...extra,
});

const open = () => {
  render(<TerminalApp />);
  fireEvent.click(screen.getByTestId('tab-connections'));
};

describe('the page applies whole ticks', () => {
  it('leaves the list unchanged when a tick is cut short by the next tick_begin', () => {
    open();
    emitTick(1, [row(1)]);
    emit({ type: 'tick_begin', tick: 2, interfaceEpoch: 0, agentTimeMs: 0 });
    emit({ type: 'connections_snapshot', tick: 2, part: 1, parts: 2, connections: [row(2)] });
    emit({ type: 'tick_begin', tick: 3, interfaceEpoch: 0, agentTimeMs: 0 });
    expect(screen.getByText('proc-1')).toBeInTheDocument();
    expect(screen.queryByText('proc-2')).not.toBeInTheDocument();
  });

  it('applies a tick only at its tick_end, then replaces the list with every part', () => {
    open();
    emit({ type: 'tick_begin', tick: 1, interfaceEpoch: 0, agentTimeMs: 0 });
    emit({ type: 'connections_snapshot', tick: 1, part: 1, parts: 2, connections: [row(1)] });
    emit({ type: 'connections_snapshot', tick: 1, part: 2, parts: 2, connections: [row(2)] });
    expect(screen.queryByText('proc-1')).not.toBeInTheDocument();
    emit({ type: 'tick_end', tick: 1 });
    expect(screen.getByText('proc-1')).toBeInTheDocument();
    expect(screen.getByText('proc-2')).toBeInTheDocument();
  });

  it('drops a connection the next complete tick no longer lists', () => {
    open();
    emitTick(1, [row(1), row(2)]);
    emitTick(2, [row(2)]);
    expect(screen.queryByText('proc-1')).not.toBeInTheDocument();
    expect(screen.getByText('proc-2')).toBeInTheDocument();
  });

  it('empties the list on an empty snapshot', () => {
    open();
    emitTick(1, [row(1)]);
    expect(screen.getByText('proc-1')).toBeInTheDocument();
    emitTick(2, []);
    expect(screen.queryByText('proc-1')).not.toBeInTheDocument();
  });

  // The enrichment result and its looked-up name arrive once; the next
  // tick's rows (which carry neither) must not wipe them.
  it('keeps an enriched connection\u2019s looked-up name across ticks', () => {
    open();
    emitTick(1, [row(1)]);
    emit({
      type: 'connection_enrichment', connectionId: row(1).id, remoteAddr: TCP.remoteAddr, remoteHostname: 'edge.example.net',
      enrichment: { org: 'EXAMPLE-ORG', source: 'rdap', fetchedAt: '2026-12-02T00:00:00.000Z' },
    });
    expect(screen.getByText('edge.example.net')).toBeInTheDocument();
    emitTick(2, [row(1)]);
    expect(screen.getByText('edge.example.net')).toBeInTheDocument();
  });

  it('shows at most the buffer limit, and says how many are live', () => {
    open();
    const rows = Array.from({ length: 250 }, (_, i) => row(i));
    emitTick(1, rows);
    expect(screen.getByText(/showing 200 of 250 live/)).toBeInTheDocument();
    expect(screen.queryByText('proc-249')).not.toBeInTheDocument();
    // The 50 not shown are still live: raising the limit shows them.
    const input = screen.getByPlaceholderText(/Type CLI command/i);
    fireEvent.change(input, { target: { value: 'buffer connections 300' } });
    fireEvent.submit(input.closest('form')!);
    expect(screen.getByText('proc-249')).toBeInTheDocument();
  });

  // The agent's flow table has no order; the list must not reshuffle each
  // second. A flow already listed keeps its place, and a new one goes first.
  it('keeps listed rows in place and puts a new flow first', () => {
    open();
    emitTick(1, [row(1), row(2), row(3)]);
    emitTick(2, [row(3), row(4), row(1), row(2)]);
    expect(screen.getAllByText(/^proc-\d+/).map((el) => el.textContent?.match(/proc-\d+/)?.[0])).toEqual(['proc-4', 'proc-1', 'proc-2', 'proc-3']);
  });

  it('keeps a selected connection selected when it falls past the display limit', () => {
    open();
    emitTick(1, Array.from({ length: 200 }, (_, i) => row(i)));
    fireEvent.click(screen.getByText(/^proc-199\b/).closest('tr')!);
    emitTick(2, [row(500), ...Array.from({ length: 200 }, (_, i) => row(i))]);
    expect(screen.getByText(/FOR SOCKET \[proc-199:/)).toBeInTheDocument();
  });

  it('still applies the rest of a tick when one state event in it is malformed', () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {});
    open();
    emitTick(1, [row(1)], { extra: [{ type: 'system_stats', stats: { hostname: 'broken' } }] });
    expect(screen.getByText('proc-1')).toBeInTheDocument();
    errors.mockRestore();
  });

  it('applies nothing from a tick whose snapshot is missing a part', () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {});
    open();
    emit({ type: 'tick_begin', tick: 1, interfaceEpoch: 0, agentTimeMs: 0 });
    emit({ type: 'connections_snapshot', tick: 1, part: 1, parts: 2, connections: [row(1)] });
    emit({ type: 'system_stats', stats: { hostname: 'half-tick-host', interfaceName: 'en0', ipAddress: '192.168.1.10', rxTotalMbps: 1, txTotalMbps: 1, rxPpsTotal: 1, txPpsTotal: 1, totalPacketsCaptured: 1 } });
    emit({ type: 'tick_end', tick: 1 });
    expect(screen.queryByText('half-tick-host')).not.toBeInTheDocument();
    expect(screen.queryByText('proc-1')).not.toBeInTheDocument();
    errors.mockRestore();
  });

  it('says once, loudly, that an agent still sends connection_update', () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {});
    open();
    emit({ type: 'connection_update', connection: row(1) });
    emit({ type: 'connection_update', connection: row(2) });
    expect(errors.mock.calls.filter(([message]) => String(message).includes('connection_update'))).toHaveLength(1);
    errors.mockRestore();
  });

  it('still removes a closed connection at once', () => {
    open();
    emitTick(1, [row(1)]);
    expect(screen.getByText('proc-1')).toBeInTheDocument();
    emit({ type: 'connection_closed', id: row(1).id });
    expect(screen.queryByText('proc-1')).not.toBeInTheDocument();
  });
});
