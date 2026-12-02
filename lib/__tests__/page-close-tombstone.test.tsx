// @vitest-environment jsdom
// KAN-314: the agent writes stream events (connection_closed,
// interface_changed) before the rest of a tick a slow client is still
// receiving. A closed row must not come back from an older tick, and a tick
// built from the previous interface must not be shown as the new one's.
import React from 'react';
import '@testing-library/jest-dom/vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import TerminalApp from '@/app/page';
import { emit, emitTick, setupPageEventSource, TCP } from './helpers/page-harness';

setupPageEventSource();

const open = () => {
  render(<TerminalApp />);
  fireEvent.click(screen.getByTestId('tab-connections'));
};

const switched = { type: 'interface_changed', interface: { name: 'en1', ipAddress: '10.0.0.5' }, interfaceEpoch: 1 };

describe('a closed connection stays closed', () => {
  it('ignores the flow in the tick after the close, and shows it from the one after', () => {
    open();
    emitTick(1, [TCP]);
    expect(screen.getByText('Safari')).toBeInTheDocument();

    emit({ type: 'connection_closed', id: TCP.id });
    expect(screen.queryByText('Safari')).not.toBeInTheDocument();

    // A tick built before the close, delivered after it.
    emitTick(2, [TCP]);
    expect(screen.queryByText('Safari')).not.toBeInTheDocument();

    // Built after the close: the same 5-tuple is a new, live flow.
    emitTick(3, [TCP]);
    expect(screen.getByText('Safari')).toBeInTheDocument();
  });

  it('also ignores the flow in an older tick still in progress at the close', () => {
    open();
    emit({ type: 'tick_begin', tick: 1, interfaceEpoch: 0, agentTimeMs: 0 });
    emit({ type: 'connections_snapshot', tick: 1, part: 1, parts: 1, connections: [TCP] });
    emit({ type: 'connection_closed', id: TCP.id });
    emit({ type: 'tick_end', tick: 1 });
    expect(screen.queryByText('Safari')).not.toBeInTheDocument();
  });

  it('forgets tombstones when the agent disconnects', () => {
    open();
    emit({ type: 'connection_closed', id: TCP.id });
    emit({ type: 'connection_status', connected: false });
    emit({ type: 'connection_status', connected: true });
    emitTick(1, [TCP]);
    expect(screen.getByText('Safari')).toBeInTheDocument();
  });
});

describe('a tick from before an interface switch is ignored', () => {
  it('drops the whole tick but still applies stream events inside it', () => {
    open();
    emitTick(1, [{ ...TCP, id: 'other', processName: 'Mail' }]);
    emit(switched);
    emit({ type: 'tick_begin', tick: 7, interfaceEpoch: 0, agentTimeMs: 0 });
    emit({ type: 'connections_snapshot', tick: 7, part: 1, parts: 1, connections: [TCP] });
    emit({ type: 'connection_closed', id: 'other' });
    emit({ type: 'tick_end', tick: 7 });
    expect(screen.queryByText('Safari')).not.toBeInTheDocument();
    expect(screen.queryByText('Mail')).not.toBeInTheDocument();

    emitTick(8, [TCP], { interfaceEpoch: 1 });
    expect(screen.getByText('Safari')).toBeInTheDocument();
  });

  it('drops the rest of a tick that was in progress when the switch arrived', () => {
    open();
    emit({ type: 'tick_begin', tick: 7, interfaceEpoch: 0, agentTimeMs: 0 });
    emit(switched);
    emit({ type: 'connections_snapshot', tick: 7, part: 1, parts: 1, connections: [TCP] });
    emit({ type: 'tick_end', tick: 7 });
    expect(screen.queryByText('Safari')).not.toBeInTheDocument();
  });

  it('accepts epoch 0 again from an agent that restarted', () => {
    open();
    emit(switched);
    emit({ type: 'connection_status', connected: false });
    emit({ type: 'connection_status', connected: true });
    emitTick(1, [TCP]);
    expect(screen.getByText('Safari')).toBeInTheDocument();
  });
});
