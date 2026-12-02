// @vitest-environment jsdom
// KAN-314: the agent writes stream events (connection_closed) before the
// rest of a tick a slow client is still receiving, so a close can arrive
// before an older tick that still lists the flow. The row must not come back.
import React from 'react';
import '@testing-library/jest-dom/vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import TerminalApp from '@/app/page';
import { emit, setupPageEventSource, TCP } from './helpers/page-harness';

setupPageEventSource();

const tick = (n: number, ...connections: Array<typeof TCP>) => {
  emit({ type: 'tick_begin', tick: n, interfaceEpoch: 0, agentTimeMs: 0 });
  for (const connection of connections) emit({ type: 'connection_update', connection });
  emit({ type: 'tick_end', tick: n });
};

describe('a closed connection stays closed', () => {
  it('ignores a closed flow in an older tick, and shows it again once a tick omits it', () => {
    render(<TerminalApp />);
    fireEvent.click(screen.getByTestId('tab-connections'));
    tick(1, TCP);
    expect(screen.getByText('Safari')).toBeInTheDocument();

    emit({ type: 'connection_closed', id: TCP.id });
    expect(screen.queryByText('Safari')).not.toBeInTheDocument();

    // A tick built before the close, delivered after it.
    tick(2, TCP);
    expect(screen.queryByText('Safari')).not.toBeInTheDocument();

    // The next tick no longer lists it; a later flow reusing the 5-tuple id shows.
    tick(3);
    tick(4, TCP);
    expect(screen.getByText('Safari')).toBeInTheDocument();
  });

  it('also ignores a closed flow in an update outside any tick', () => {
    render(<TerminalApp />);
    fireEvent.click(screen.getByTestId('tab-connections'));
    emit({ type: 'connection_update', connection: TCP });
    emit({ type: 'connection_closed', id: TCP.id });
    emit({ type: 'connection_update', connection: TCP });
    expect(screen.queryByText('Safari')).not.toBeInTheDocument();
  });
});
