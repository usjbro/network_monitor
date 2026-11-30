// @vitest-environment jsdom
import React, { StrictMode } from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { FollowStreamView } from '@/components/FollowStreamView';
import { ConnectionsView } from '@/components/ConnectionsView';
import TerminalApp from '@/app/page';
import { emit, installPageEnv, ok } from './helpers/page-harness';
import { THEMES } from '@/lib/osi-engine';
import type { FollowRequest, FollowResponse, NetworkConnection } from '@/lib/types';
import {
  FOLLOW_CONNECTION, NEXT_FOLLOW_GENERATION, followPage, followReply,
  followTurn, followTurns, unavailableFollowReply,
} from './helpers/follow-stream-fixtures';

const connection: NetworkConnection = {
  id: FOLLOW_CONNECTION, protocol: 'HTTP', appLayerProtocol: 'HTTP', transportProtocol: 'TCP',
  osiStack: 'TCP', localAddr: '192.0.2.10', localPort: 50000, remoteAddr: '198.51.100.3',
  remotePort: 80, processName: 'test', pid: 0, rxSpeed: 0, txSpeed: 0, rxBytesTotal: 0,
  txBytesTotal: 0, packetLoss: 0, status: 'ESTABLISHED', encryption: '', sparkline: [],
};

function mockFetch(work: (request: FollowRequest, index: number) => FollowResponse | Response | Promise<FollowResponse | Response>) {
  const calls: FollowRequest[] = [];
  const fetcher = vi.fn<typeof fetch>(async (_url, options) => {
    const request = JSON.parse(String(options?.body)) as FollowRequest;
    const result = await work(request, calls.push(request) - 1);
    return result instanceof Response ? result : Response.json(result);
  });
  vi.stubGlobal('fetch', fetcher);
  return { calls, fetcher };
}

function content(request: FollowRequest, body: string, fields: Partial<FollowResponse> = {}) {
  const size = new TextEncoder().encode(body).length;
  return followReply(request, {
    directions: { clientToServer: followPage(body.slice(request.c2s.offset), request.c2s.offset), serverToClient: followPage() },
    ...followTurns(request, [followTurn('c2s', 0, size)]),
    ...fields,
  });
}

function showView(selected = connection) {
  return render(<FollowStreamView connection={selected} onClose={() => {}} />);
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('Follow Stream view', () => {
  it('offers Follow Stream only for a selected TCP row and opens it on click', () => {
    const open = vi.fn();
    const { fetcher } = mockFetch((request) => followReply(request));
    const view = render(<ConnectionsView connections={[connection]} theme={THEMES.sophisticated} onFollowStream={open} />);
    const button = screen.getByRole('button', { name: 'Follow Stream' });
    fireEvent.mouseOver(button);
    expect(open).not.toHaveBeenCalled();
    expect(fetcher).not.toHaveBeenCalled();
    fireEvent.click(button);
    expect(open).toHaveBeenCalledWith(connection);

    view.rerender(<ConnectionsView connections={[{ ...connection, transportProtocol: 'UDP' }]} theme={THEMES.sophisticated} onFollowStream={open} />);
    expect(screen.queryByRole('button', { name: 'Follow Stream' })).not.toBeInTheDocument();
  });

  it.each(['select', 'filter', 'remove'].flatMap(change => [
    { change, loaded: false }, { change, loaded: true },
  ]))('closes the followed socket for $change with loaded=$loaded', async ({ change, loaded }) => {
    const other = { ...connection, id: 'second-socket', processName: 'second process' };
    const env = installPageEnv(() => ok({}));
    const otherFetch = global.fetch;
    const calls: FollowRequest[] = [];
    let signal: AbortSignal | null | undefined;
    let release!: () => void;
    const pending = new Promise<void>(resolve => { release = resolve; });
    global.fetch = async (url, init) => {
      if (url !== '/api/follow-stream') return otherFetch(url, init);
      const request: FollowRequest = JSON.parse(String(init?.body));
      calls.push(request);
      if (!loaded && request.connectionId === connection.id) {
        signal = init?.signal;
        await pending;
      }
      return Response.json(content(request, request.connectionId === connection.id ? 'first payload' : 'second payload'));
    };
    try {
      render(<TerminalApp />);
      emit({ type: 'connection_update', connection: other });
      emit({ type: 'connection_update', connection });
      fireEvent.click(screen.getByTestId('tab-connections'));
      const follow = () => fireEvent.click(screen.getByRole('button', { name: /^Follow Stream$/i }));
      follow();
      if (!loaded) {
        await waitFor(() => expect(signal).toBeTruthy());
      } else {
        await screen.findByText('first payload');
        fireEvent.click(screen.getByRole('button', { name: 'Save' }));
        expect(screen.getByRole('button', { name: 'Download' })).toBeEnabled();
      }
      if (change === 'select') {
        fireEvent.click(screen.getByText(other.processName));
      } else if (change === 'filter') {
        fireEvent.change(screen.getByPlaceholderText(/filter sockets/i), { target: { value: other.processName } });
      } else {
        emit({ type: 'connection_closed', id: connection.id });
      }
      if (!loaded) expect(signal?.aborted).toBe(true);
      await act(async () => { release(); });
      expect(screen.queryByTestId('follow-stream')).toBeNull();
      expect(screen.queryByText('first payload')).toBeNull();
      expect(screen.queryByRole('button', { name: 'Download' })).toBeNull();
      expect(calls.every(request => request.connectionId === connection.id)).toBe(true);
      follow();
      expect(await screen.findByText('second payload')).toBeInTheDocument();
    } finally {
      release();
      env.restore();
    }
  });

  it('pages on explicit open and loads anew only when asked', async () => {
    const { calls } = mockFetch((request) => content(request, 'abc'));
    render(<StrictMode><FollowStreamView connection={connection} onClose={() => {}} /></StrictMode>);
    await screen.findByText('complete so far');
    expect(calls.map((request) => request.c2s.offset)).toEqual([0, 3]);
    fireEvent.click(screen.getByRole('button', { name: 'Hex' }));
    expect(await screen.findByText(/61 62 63/)).toBeInTheDocument();
    expect(calls).toHaveLength(2);
    fireEvent.click(screen.getByRole('button', { name: 'Text' }));
    expect(await screen.findByText('abc')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
    await waitFor(() => expect(calls).toHaveLength(3));
    expect(calls[2].c2s.offset).toBe(3);
  });

  it.each([
    ['outbound SYN', true, 'Client 192.0.2.10:50000', 'Server 198.51.100.3:80'],
    ['inbound SYN+ACK', true, 'Client 192.0.2.10:50000', 'Server 198.51.100.3:80'],
    ['inbound SYN', false, 'Client 198.51.100.3:80', 'Server 192.0.2.10:50000'],
    ['outbound SYN+ACK', false, 'Client 198.51.100.3:80', 'Server 192.0.2.10:50000'],
    ['midstream', null, 'Local 192.0.2.10:50000', 'Remote 198.51.100.3:80'],
  ] as const)('labels %s from the agent role and selected addresses', async (_name, role, first, second) => {
    mockFetch((request) => content(request, 'abc', { clientIsLocal: role }));
    showView();
    const region = await screen.findByTestId('follow-stream');
    await within(region).findByText('abc');
    expect(within(region).getAllByText(first).length).toBeGreaterThan(0);
    expect(within(region).getAllByText(second).length).toBeGreaterThan(0);
    if (role === null) {
      expect(screen.queryByText(/^Client /)).not.toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled();
    }
  });

  it.each([
    ['missing gap', { gaps: [{ at: 1, missing: 4, reason: 'missing' }] }, 'gaps: frames missing'],
    ['snaplen gap', { gaps: [{ at: 1, missing: 4, reason: 'snaplen_likely' }] }, 'gaps: snap length likely too small'],
    ['unknown gap', { gaps: [{ at: 1, missing: 4, reason: 'unknown' }] }, 'gaps: unknown reason'],
    ['store cap', { stoppedReason: 'store_cap' }, 'store cap'],
    ['gap limit', { stoppedReason: 'gap_limit' }, 'gap limit'],
    ['turn limit', { stoppedReason: 'turn_limit' }, 'turn limit'],
    ['redaction limit', { stoppedReason: 'redaction_limit' }, 'redaction limit'],
    ['unknown stop', { stoppedReason: 'unknown' }, 'unknown stop reason'],
    ['pending', { classification: 'pending' }, 'classifying…'],
    ['initial TLS', { classification: 'tls' }, 'encrypted (TLS)'],
    ['upgraded TLS', { classification: 'tls', tlsFrom: 2 }, 'switched to TLS'],
    ['unknown classification', { classification: 'unknown' }, 'unknown classification'],
  ] as const)('renders %s as a status', async (_name, metadata, label) => {
    mockFetch((request) => {
      const classification = 'classification' in metadata ? metadata.classification : 'cleartext';
      const body = classification === 'cleartext' || 'tlsFrom' in metadata ? 'ok' : '';
      const offset = request.c2s.offset;
      const fields = 'gaps' in metadata ? { gaps: offset === 0 ? [...metadata.gaps] : [] } : metadata;
      return followReply(request, {
        directions: { clientToServer: followPage(body.slice(offset), offset, fields), serverToClient: followPage() },
        ...followTurns(request, body ? [followTurn('c2s', 0, 2)] : []),
      });
    });
    showView();
    expect(await screen.findByText(label)).toBeInTheDocument();
    if ('stoppedReason' in metadata) expect(screen.getByText('head only')).toBeInTheDocument();
    if ('tlsFrom' in metadata) expect(screen.getByText(/switched to TLS at byte 2/)).toBeInTheDocument();
    if (label.includes('TLS')) {
      expect(screen.getByText('bin/osi-inspect.js')).toBeInTheDocument();
      expect(screen.getByText(/decrypted content in Live PCAP/i)).toBeInTheDocument();
    }
  });

  it('shows when the flow start was missed', async () => {
    mockFetch((request) => content(request, 'abc', { flowStartCaptured: false, clientIsLocal: null }));
    showView();
    expect(await screen.findByText('flow start not captured')).toBeInTheDocument();
  });

  it('gives the opt-in setting when disabled and keeps save disabled', async () => {
    mockFetch((request) => unavailableFollowReply(request, { enabled: false }));
    showView();
    expect(await screen.findByText('not enabled')).toBeInTheDocument();
    expect(screen.getByText('FOLLOW_STREAM=1')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  });

  it('reports eviction without showing stale content', async () => {
    let evicted = false;
    mockFetch((request) => evicted ? unavailableFollowReply(request) : content(request, 'abc'));
    showView();
    await screen.findByText('abc');
    evicted = true;
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
    expect(await screen.findByText('no longer retained')).toBeInTheDocument();
    expect(screen.queryByText('abc')).not.toBeInTheDocument();
  });

  it.each([429, 503])('waits for an explicit retry after HTTP %s', async (status) => {
    const { calls } = mockFetch((request, index) => index === 0
      ? Response.json({ error: 'busy' }, { status })
      : content(request, 'abc'));
    showView();
    expect(await screen.findByText('busy, try again')).toBeInTheDocument();
    expect(calls).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
    expect(await screen.findByText('abc')).toBeInTheDocument();
  });

  it('shows a fixed relay port mismatch message without treating it as busy', async () => {
    mockFetch(() => Response.json({ error: 'relay_port_mismatch', message: '<img id=mismatch>' }, { status: 503 }));
    showView();
    expect(await screen.findByText('relay port mismatch')).toBeInTheDocument();
    expect(screen.queryByText('busy, try again')).not.toBeInTheDocument();
    expect(screen.queryByText(/img id/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  });

  it('cancels the old request on selection change and excludes late content', async () => {
    let release!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    const { fetcher } = mockFetch(async (request, index) => {
      if (index === 0) await pending;
      return content(request, index === 0 ? 'old request' : 'new request');
    });
    const view = showView();
    await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(1));
    const oldSignal = fetcher.mock.calls[0][1]?.signal;
    view.rerender(<FollowStreamView connection={{ ...connection, id: 'selected-other' }} onClose={() => {}} />);
    expect(oldSignal?.aborted).toBe(true);
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    expect(await screen.findByText('new request')).toBeInTheDocument();
    await act(async () => { release(); });
    expect(screen.queryByText('old request')).not.toBeInTheDocument();
  });

  it('keeps save disabled during replacement and displays only the restarted flow', async () => {
    let replaced = false;
    let release!: () => void;
    const restarted = new Promise<void>((resolve) => { release = resolve; });
    const { calls } = mockFetch(async (request) => {
      if (!replaced) return content(request, 'old flow');
      if (request.generation && request.generation !== NEXT_FOLLOW_GENERATION) {
        return unavailableFollowReply(request, { found: true, stale: true, generation: NEXT_FOLLOW_GENERATION });
      }
      await restarted;
      return content(request, 'new flow', { generation: NEXT_FOLLOW_GENERATION });
    });
    showView();
    await screen.findByText('old flow');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    replaced = true;
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
    await waitFor(() => expect(calls).toHaveLength(4));
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Download' })).not.toBeInTheDocument();
    expect(screen.queryByText('old flow')).not.toBeInTheDocument();
    await act(async () => { release(); });
    expect(await screen.findByText('restarted: flow was replaced')).toBeInTheDocument();
    expect(screen.getByText('new flow')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled();
  });

  it.each(['unknown direction', 'unknown classification'] as const)('keeps %s visible and disables raw save', async (unknown) => {
    mockFetch((request) => {
      const response = content(request, 'abc', {
        ...followTurns(request, [followTurn(unknown === 'unknown direction' ? 'unknown' : 'c2s', 0, 3)]),
      });
      if (unknown === 'unknown classification') {
        response.directions.serverToClient.classification = 'unknown';
      }
      return response;
    });
    showView();
    expect(await screen.findByText(unknown)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  });

  it('renders hostile text literally and saves only the chosen masked bytes with a gap warning', async () => {
    const hostile = '<img id=follow-hostile>';
    mockFetch((request) => {
      const body = hostile + '**x';
      const c2sOffset = request.c2s.offset;
      const s2cOffset = request.s2c.offset;
      return content(request, body, {
        directions: {
          clientToServer: followPage(body.slice(c2sOffset), c2sOffset, c2sOffset === 0 ? {
            gaps: [{ at: hostile.length, missing: 4, reason: 'missing' }],
            redactedRanges: [
              { start: hostile.length, len: 1, reason: 'credential' },
              { start: hostile.length + 1, len: 1, reason: 'uncertain' },
            ],
          } : {}),
          serverToClient: followPage('ack'.slice(s2cOffset), s2cOffset),
        },
        ...followTurns(request, [followTurn('c2s', 0, body.length), followTurn('s2c', 0, 3)]),
      });
    });
    const NativeURL = globalThis.URL;
    const createObjectURL = vi.fn(() => 'blob:test');
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', class extends NativeURL {
      static createObjectURL = createObjectURL;
      static revokeObjectURL = revokeObjectURL;
    });
    const filenames: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      filenames.push(this.download);
    });
    showView({ ...connection, remoteAddr: '/tmp/capture-filename.bin' });
    const text = await screen.findByText(hostile);
    expect(text).toHaveStyle({ overflowWrap: 'anywhere' });
    expect(document.querySelector('#follow-hostile')).toBeNull();
    expect(screen.getByTitle(/credential/i)).toBeInTheDocument();
    expect(screen.getByTitle(/uncertain/i)).toBeInTheDocument();
    const limitation = 'content is shown as captured; only credential header lines are masked';
    expect(screen.getByText(limitation)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Hex' }));
    expect(screen.getByText(limitation)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(screen.getByText(/gaps or partial data/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Download' }));
    const pick = screen.getByLabelText('Direction');
    fireEvent.change(pick, { target: { value: 's2c' } });
    fireEvent.click(screen.getByRole('button', { name: 'Download' }));

    expect(filenames).toEqual(['stream-1.bin', 'stream-2.bin']);
    const blobs = (createObjectURL.mock.calls as unknown as [Blob][]).map(([blob]) => blob);
    expect(blobs.map(({ type }) => type)).toEqual(['application/octet-stream', 'application/octet-stream']);
    const buffers = await Promise.all(blobs.map(async (blob) => await blob.arrayBuffer()));
    expect(buffers.map((body) => new TextDecoder().decode(body))).toEqual([hostile + '**x', 'ack']);
    await waitFor(() => expect(revokeObjectURL).toHaveBeenCalledTimes(2));
  });

  it('keeps Follow source free of HTML insertion and decrypted-store imports', () => {
    for (const name of ['components/FollowStreamView.tsx', 'lib/follow-stream-client.ts', 'lib/stream-render.ts']) {
      const content = readFileSync(path.resolve(name), 'utf8');
      expect(content).not.toMatch(/dangerouslySetInnerHTML|from\s+['"][^'"]*decrypt/i);
    }
  });
});
