// @vitest-environment jsdom
// KAN-327 stages 3 and 4: the Recordings panel in the Packets tab.
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { THEMES } from '@/lib/osi-engine';
import { DataLayer } from '@/lib/datalayer/store';
import { DataLayerContext } from '@/lib/datalayer/hooks';
import { RecordingsPanel, describeRow, expiresIn } from '@/components/RecordingsPanel';
import { indexErrorMessage, removeErrorMessage, type RecordingRow } from '@/lib/captures/recordings-client';
import type { CaptureFileFinalized } from '@/lib/types';

const RUN = '0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90';
const file = (segment: number): CaptureFileFinalized => ({
  path: `/Users/me/captures/run1-${segment}.pcapng`,
  runId: RUN,
  segment,
  bytes: 3 * 1024 * 1024,
  sha256: 'ab'.repeat(32),
  packets: 1200,
  backpressureDrops: 0,
  reason: 'rotated',
});
const row = (segment: number, state: string, extra: Partial<RecordingRow> = {}): RecordingRow => ({
  recordingId: `${RUN}-${segment}`,
  runId: RUN,
  segment,
  state,
  reason: null,
  bytes: 1000,
  framesTotal: 10,
  framesIndexed: 4,
  firstMs: 1767225600000,
  lastMs: 1767225660000,
  importedAtMs: 1767225700000,
  expiresAtMs: 1767484900000,
  ...extra,
});

let layer: DataLayer;
let fetchMock: ReturnType<typeof vi.fn>;
const reply = (status: number, body: unknown) => Promise.resolve(new Response(JSON.stringify(body), { status }));
const catalog = (recordings: RecordingRow[] = []) => reply(200, { status: 'complete', recordings, capBytes: 100 * 1024 * 1024, usedBytes: 5 * 1024 * 1024 });
const Wrap = ({ children }: { children: ReactNode }) => <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;
const show = () =>
  render(
    <Wrap>
      <RecordingsPanel theme={THEMES.sophisticated} />
    </Wrap>,
  );
const calls = (url: string) => fetchMock.mock.calls.filter(([u]) => u === url);

beforeEach(() => {
  layer = new DataLayer();
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('RecordingsPanel', () => {
  it('hides itself and stops asking when QUERY_SERVICE is off', async () => {
    fetchMock.mockImplementation(() => reply(404, { error: 'query_disabled' }));
    const { container } = show();
    await waitFor(() => expect(calls('/api/query')).toHaveLength(1));
    await waitFor(() => expect(container.querySelector('[data-testid="recordings-panel"]')).toBeNull());
  });

  it('asks for the recordings kind and shows the cap', async () => {
    fetchMock.mockImplementation(() => catalog([row(1, 'indexed')]));
    show();
    expect(await screen.findByText(/5\.0 MiB of 100\.0 MiB used/)).toBeTruthy();
    const [, init] = calls('/api/query')[0];
    expect(JSON.parse(init.body)).toEqual({ query: { kind: 'recordings' } });
    expect(screen.getAllByTestId('catalog-row')).toHaveLength(1);
  });

  it('indexes a finalized file by runId and segment only, then shows it queued', async () => {
    fetchMock.mockImplementation((url: string) => (url === '/api/captures/index' ? reply(202, { status: 'queued' }) : catalog()));
    act(() => layer.slice('finalizedFiles').set([file(3)]));
    show();
    fireEvent.click(await screen.findByRole('button', { name: 'Index' }));
    expect(await screen.findByText('queued')).toBeTruthy();
    const [, init] = calls('/api/captures/index')[0];
    expect(JSON.parse(init.body)).toEqual({ runId: RUN, segment: 3 });
    expect(screen.queryByRole('button', { name: 'Index' })).toBeNull();
  });

  it('shows a refusal next to the file, with the numbers', async () => {
    fetchMock.mockImplementation((url: string) =>
      url === '/api/captures/index' ? reply(409, { error: 'would_exceed_cap', neededBytes: 180 * 1024 * 1024, freeBytes: 95 * 1024 * 1024 }) : catalog(),
    );
    act(() => layer.slice('finalizedFiles').set([file(3)]));
    show();
    fireEvent.click(await screen.findByRole('button', { name: 'Index' }));
    expect((await screen.findByRole('alert')).textContent).toBe('would exceed the cap: needs 180 MiB, 95 MiB free');
  });

  it("shows each file's catalog state and offers Index again only after a failure", async () => {
    fetchMock.mockImplementation(() => catalog([row(1, 'importing'), row(2, 'failed', { reason: 'source_mismatch' })]));
    act(() => layer.slice('finalizedFiles').set([file(1), file(2)]));
    show();
    expect(await screen.findAllByText('importing 4 of 10 frames')).toHaveLength(2);
    expect(screen.getAllByText('failed: source_mismatch')).toHaveLength(2);
    expect(screen.getAllByRole('button', { name: 'Index' })).toHaveLength(1);
  });

  it('offers Index again when the handover it queued ends failed', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let rows: RecordingRow[] = [row(3, 'failed', { reason: 'source_mismatch', importedAtMs: 100 })];
    fetchMock.mockImplementation((url: string) => (url === '/api/captures/index' ? reply(202, { status: 'queued' }) : catalog(rows)));
    act(() => layer.slice('finalizedFiles').set([file(3)]));
    show();
    fireEvent.click(await screen.findByRole('button', { name: 'Index' }));
    // The old failed row is still the catalog's: this page waits for the
    // service's answer to its own handover.
    expect(await screen.findByText('queued')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Index' })).toBeNull();
    rows = [row(3, 'failed', { reason: 'source_mismatch', importedAtMs: 200 })];
    await act(() => vi.advanceTimersByTimeAsync(5000));
    expect(await screen.findByRole('button', { name: 'Index' })).toBeTruthy();
    expect(screen.getAllByText('failed: source_mismatch').length).toBeGreaterThan(0);
  });

  it('waits for a slow catalog answer instead of cutting it off', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let signal: AbortSignal | undefined;
    let answer!: (r: Response) => void;
    fetchMock.mockImplementationOnce((_url: string, init: RequestInit) => {
      signal = init.signal ?? undefined;
      return new Promise<Response>((resolve) => (answer = resolve));
    });
    fetchMock.mockImplementation(() => catalog());
    show();
    await waitFor(() => expect(calls('/api/query')).toHaveLength(1));
    await act(() => vi.advanceTimersByTimeAsync(5500));
    expect(signal?.aborted).toBe(false);
    expect(calls('/api/query')).toHaveLength(1);
    await act(async () => answer(new Response(JSON.stringify({ status: 'complete', recordings: [], capBytes: 1, usedBytes: 0 }))));
    expect(await screen.findByText(/used/)).toBeTruthy();
    await act(() => vi.advanceTimersByTimeAsync(5000));
    await waitFor(() => expect(calls('/api/query')).toHaveLength(2));
  });

  it('polls the catalog every 5 s', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    fetchMock.mockImplementation(() => catalog());
    show();
    await waitFor(() => expect(calls('/api/query')).toHaveLength(1));
    await act(() => vi.advanceTimersByTimeAsync(5000));
    await waitFor(() => expect(calls('/api/query')).toHaveLength(2));
  });

  it('says why the catalog is unavailable', async () => {
    fetchMock.mockImplementation(() => reply(503, { status: 'unavailable', reason: 'capture catalog off' }));
    show();
    expect((await screen.findByRole('status')).textContent).toContain('capture catalog off');
  });
});

describe('RecordingsPanel Remove (stage 4)', () => {
  it('asks first, then removes by recordingId only', async () => {
    fetchMock.mockImplementation((url: string) => (url === '/api/captures/remove' ? reply(202, { status: 'removing' }) : catalog([row(1, 'indexed')])));
    show();
    fireEvent.click(await screen.findByRole('button', { name: 'Remove' }));
    expect(screen.getByText(/The original file stays/)).toBeTruthy();
    expect(calls('/api/captures/remove')).toHaveLength(0);
    fireEvent.click(screen.getByRole('button', { name: 'Yes, remove' }));
    await waitFor(() => expect(calls('/api/captures/remove')).toHaveLength(1));
    const [, init] = calls('/api/captures/remove')[0];
    expect(JSON.parse(init.body)).toEqual({ recordingId: `${RUN}-1` });
    // Accepted: the catalog is asked again at once.
    await waitFor(() => expect(calls('/api/query').length).toBeGreaterThan(1));
  });

  it('Keep backs out without asking the relay', async () => {
    fetchMock.mockImplementation(() => catalog([row(1, 'indexed')]));
    show();
    fireEvent.click(await screen.findByRole('button', { name: 'Remove' }));
    fireEvent.click(screen.getByRole('button', { name: 'Keep' }));
    expect(screen.getByRole('button', { name: 'Remove' })).toBeTruthy();
    expect(calls('/api/captures/remove')).toHaveLength(0);
  });

  it('shows a refusal next to the row', async () => {
    fetchMock.mockImplementation((url: string) => (url === '/api/captures/remove' ? reply(429, { error: 'busy' }) : catalog([row(1, 'indexed')])));
    show();
    fireEvent.click(await screen.findByRole('button', { name: 'Remove' }));
    fireEvent.click(screen.getByRole('button', { name: 'Yes, remove' }));
    expect((await screen.findByRole('alert')).textContent).toBe('too many removals waiting; try again shortly');
  });

  it('shows a removal in progress without a Remove control, and the expiry as time left', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(1_000_000);
    fetchMock.mockImplementation(() =>
      catalog([row(1, 'deleting'), row(2, 'indexed', { expiresAtMs: 1_000_000 + (2 * 60 + 10) * 60_000 })]),
    );
    show();
    expect(await screen.findByText('removing')).toBeTruthy();
    expect(screen.getAllByRole('button', { name: 'Remove' })).toHaveLength(1);
    expect(screen.getByText('in 2 h 10 m')).toBeTruthy();
  });
});

describe('describeRow and indexErrorMessage', () => {
  it('reads removal states, expiry and removal refusals plainly', () => {
    expect(describeRow(row(1, 'deleting'))).toBe('removing');
    expect(describeRow(row(1, 'deleting', { reason: 'copy_not_removed' }))).toBe("removing: a copy couldn't be deleted, retrying");
    expect(expiresIn(10 * 60_000, 0)).toBe('in 10 m');
    expect(expiresIn(60 * 60_000 + 1, 0)).toBe('in 1 h 1 m');
    expect(expiresIn(5, 10)).toBe('due');
    expect(removeErrorMessage({ error: 'unknown_recording' }, 404)).toBe('already removed');
    expect(removeErrorMessage({ error: 'unavailable', reason: 'capture catalog off' }, 503)).toBe('capture catalog off');
    expect(removeErrorMessage({}, 500)).toBe('failed (500)');
  });

  it('reads states and refusals plainly', () => {
    expect(describeRow(row(1, 'indexed'))).toBe('indexed (4 frames)');
    expect(describeRow(row(1, 'paused', { reason: 'cap' }))).toBe('paused: cap');
    expect(describeRow(row(1, 'partial', { reason: 'frame_limit' }))).toBe('partial: frame_limit');
    expect(indexErrorMessage({ error: 'source_changed' }, 409)).toBe('the file changed since the agent closed it');
    expect(indexErrorMessage({ error: 'unavailable', reason: 'not running' }, 503)).toBe('not running');
    expect(indexErrorMessage({}, 500)).toBe('failed (500)');
  });
});
