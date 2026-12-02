// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import TerminalApp from '@/app/page';
import { emit, setupPageEventSource } from './helpers/page-harness';

async function runCommand(command: string): Promise<void> {
  await act(async () => {
    const input = screen.getByPlaceholderText(/Type CLI command/i);
    fireEvent.change(input, { target: { value: command } });
    fireEvent.submit(input.closest('form')!);
  });
}

function showConnection(): void {
  emit({
    type: 'connection_update',
    connection: {
      id: 'conn-1', protocol: 'HTTPS/TLS', appLayerProtocol: 'HTTPS/TLS', transportProtocol: 'TCP',
      osiStack: 'x', localAddr: '192.168.1.10', localPort: 51000, remoteAddr: '93.184.216.34', remotePort: 443,
      processName: 'Safari', pid: 1234, rxSpeed: 0, txSpeed: 0, rxBytesTotal: 0, txBytesTotal: 0,
      latencyMs: 0, packetLoss: 0, status: 'ESTABLISHED', encryption: 'TLS', sparkline: [],
    },
  });
}

const disclosure = 'Ownership queries send addresses to third parties.';
const success = () => ({ ok: true, json: async () => ({ disclosureText: disclosure }) });
const commands = [
  ['pause', '/api/control', { type: 'pause' }, 'Capture control request failed.'],
  ['resume', '/api/control', { type: 'resume' }, 'Capture control request failed.'],
  ['enrich on', '/api/enrichment/control', { action: 'enable' }, 'Enrichment control request failed.'],
  ['enrich off', '/api/enrichment/control', { action: 'disable' }, 'Enrichment control request failed.'],
  ['enrich background on', '/api/enrichment/control', { action: 'enable_background' }, 'Enrichment control request failed.'],
  ['enrich background off', '/api/enrichment/control', { action: 'disable_background' }, 'Enrichment control request failed.'],
  ['enrich clear', '/api/enrichment/control', { action: 'clear' }, 'Enrichment control request failed.'],
  ['geoip enable', '/api/geoip/control', { action: 'enable' }, 'GeoIP control request failed.'],
  ['geoip disable', '/api/geoip/control', { action: 'disable' }, 'GeoIP control request failed.'],
  ['geoip clear', '/api/geoip/control', { action: 'clear' }, 'GeoIP control request failed.'],
  // KAN-290: these six used to fire and forget.
  ['filter port 53', '/api/control', { type: 'set_capture_filter', filter: 'port 53' }, 'Capture filter request failed.'],
  ['snaplen 128', '/api/control', { type: 'set_snaplen', bytes: 128 }, 'Snaplen request failed.'],
  ['capture /tmp/run.pcapng', '/api/control', { type: 'start_capture_file', path: '/tmp/run.pcapng' }, 'Capture file start request failed.'],
  ['capture stop', '/api/control', { type: 'stop_capture_file' }, 'Capture file stop request failed.'],
  ['iface list', '/api/control', { type: 'list_interfaces' }, 'Interface list request failed.'],
  ['iface en0', '/api/control', { type: 'set_interface', name: 'en0' }, 'Interface switch request failed.'],
] as const;


beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn().mockImplementation(async () => success()));
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

// After this file's own hooks, so its teardown runs after the page unmounts.
setupPageEventSource();

describe.each(['rejected', 'non-OK'] as const)('%s control requests', (failure) => {
  it.each(commands)('reports and dismisses %s failure, allowing retry', async (command, endpoint, body, message) => {
    const fetchMock = vi.mocked(fetch);
    if (failure === 'rejected') fetchMock.mockRejectedValueOnce(new Error('PRIVATE_EXCEPTION_DETAIL'));
    else fetchMock.mockResolvedValueOnce({
      ok: false, status: 503,
      json: async () => ({ disclosureText: 'PRIVATE_RESPONSE_BODY' }),
    } as Response);
    render(<TerminalApp />);

    await runCommand(command);

    const expectedMessage = failure === 'non-OK' ? message.replace('.', ' (HTTP 503).') : message;
    expect(screen.getByText(expectedMessage)).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/PRIVATE_EXCEPTION_DETAIL|PRIVATE_RESPONSE_BODY/);
    expect(fetchMock).toHaveBeenCalledWith(endpoint, expect.objectContaining({ body: JSON.stringify(body) }));
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss control error' }));
    expect(screen.queryByText(expectedMessage)).not.toBeInTheDocument();
    await runCommand(command);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(screen.queryByText(expectedMessage)).not.toBeInTheDocument();
  });
});

it.each(['rejected', 'non-OK'] as const)('reports a %s header pause request', async (failure) => {
  if (failure === 'rejected') vi.mocked(fetch).mockRejectedValueOnce(new Error('PRIVATE_EXCEPTION_DETAIL'));
  else vi.mocked(fetch).mockResolvedValueOnce({ ok: false, status: 403 } as Response);
  render(<TerminalApp />);
  await act(async () => fireEvent.click(screen.getByTitle('Pause/Resume Realtime Monitor')));
  expect(screen.getByText(failure === 'non-OK' ? 'Capture control request failed (HTTP 403).' : 'Capture control request failed.')).toBeInTheDocument();
  expect(document.body).not.toHaveTextContent('PRIVATE_EXCEPTION_DETAIL');
});

it.each(commands)('clears the old failure when retrying %s', async (command, _endpoint, _body, message) => {
  vi.mocked(fetch).mockRejectedValueOnce(new Error('request failed'));
  render(<TerminalApp />);
  await runCommand(command);
  expect(screen.getByText(message)).toBeInTheDocument();
  let finishRetry!: (response: Response) => void;
  vi.mocked(fetch).mockReturnValueOnce(new Promise<Response>((resolve) => { finishRetry = resolve; }));
  await runCommand(command);
  expect(screen.queryByRole('button', { name: 'Dismiss control error' })).not.toBeInTheDocument();
  await act(async () => { finishRetry(success() as Response); });
  expect(screen.queryByRole('button', { name: 'Dismiss control error' })).not.toBeInTheDocument();
});

it.each(['rejected', 'non-OK'] as const)('preserves the header pause state after %s pause and resume requests', async (failure) => {
  const failNext = () => {
    if (failure === 'rejected') vi.mocked(fetch).mockRejectedValueOnce(new Error('request failed'));
    else vi.mocked(fetch).mockResolvedValueOnce({ ok: false, status: 503 } as Response);
  };
  render(<TerminalApp />);
  const button = screen.getByTitle('Pause/Resume Realtime Monitor');
  failNext();
  await act(async () => { fireEvent.click(button); });
  expect(button).toHaveTextContent('PAUSE');
  await act(async () => { fireEvent.click(button); });
  expect(button).toHaveTextContent('RESUMED');
  failNext();
  await act(async () => { fireEvent.click(button); });
  expect(button).toHaveTextContent('RESUMED');
  await act(async () => { fireEvent.click(button); });
  expect(button).toHaveTextContent('PAUSE');
  expect(vi.mocked(fetch).mock.calls.map(([, init]) => JSON.parse(init!.body as string))).toEqual([
    { type: 'pause' }, { type: 'pause' }, { type: 'resume' }, { type: 'resume' },
  ]);
});

it.each(['success', 'rejected', 'non-OK'] as const)('serializes header toggles until a pending request settles with %s', async (outcome) => {
  let finishPending!: (response: Response) => void;
  let rejectPending!: (reason: Error) => void;
  vi.mocked(fetch).mockReturnValueOnce(new Promise<Response>((resolve, reject) => {
    finishPending = resolve;
    rejectPending = reject;
  }));
  render(<TerminalApp />);
  const button = screen.getByTitle('Pause/Resume Realtime Monitor');
  fireEvent.click(button);
  fireEvent.click(button);
  fireEvent.click(button);
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(button).toHaveTextContent('PAUSE');
  await act(async () => {
    if (outcome === 'rejected') rejectPending(new Error('request failed'));
    else finishPending(outcome === 'success' ? success() as Response : { ok: false, status: 503 } as Response);
  });
  expect(button).toHaveTextContent(outcome === 'success' ? 'RESUMED' : 'PAUSE');
  await act(async () => { fireEvent.click(button); });
  expect(vi.mocked(fetch).mock.calls.map(([, init]) => JSON.parse(init!.body as string))).toEqual([
    { type: 'pause' }, { type: outcome === 'success' ? 'resume' : 'pause' },
  ]);
  expect(button).toHaveTextContent(outcome === 'success' ? 'PAUSE' : 'RESUMED');
});

it('keeps enrichment disabled when enabling fails', async () => {
  vi.mocked(fetch).mockResolvedValueOnce({ ok: false, json: async () => ({ disclosureText: 'PRIVATE_RESPONSE_BODY' }) } as Response);
  render(<TerminalApp />);
  showConnection();
  await runCommand('conn');
  await runCommand('enrich on');
  expect(screen.getByText(/Enrichment disabled/)).toBeInTheDocument();
  expect(document.body).not.toHaveTextContent('PRIVATE_RESPONSE_BODY');
});

// The server turns lookups off before it wipes, so a clear it reports as
// failed still leaves enrichment off and drops pending lookups (KAN-317).
it('shows enrichment off and drops a pending lookup when the server fails to clear', async () => {
  vi.useFakeTimers();
  render(<TerminalApp />);
  showConnection();
  await runCommand('conn');
  await runCommand('enrich on');
  fireEvent.click(screen.getByRole('button', { name: /Not yet looked up/ }));
  expect(screen.getByText('Looking up…')).toBeInTheDocument();
  vi.mocked(fetch).mockResolvedValueOnce({ ok: false, status: 500, json: async () => ({ error: 'clear failed' }) } as Response);
  await runCommand('enrich clear');
  expect(screen.getByText('Enrichment control request failed (HTTP 500).')).toBeInTheDocument();
  expect(screen.getByText(/Enrichment disabled/)).toBeInTheDocument();
  expect(screen.queryByText('Looking up…')).not.toBeInTheDocument();
  await act(async () => { await vi.advanceTimersByTimeAsync(25_000); });
  expect(screen.queryByText(/Unavailable — no ownership data/)).not.toBeInTheDocument();
});

// A clear held up by a stalled write has also turned lookups off (KAN-319).
it('shows enrichment off and says the clear is still waiting when the server times it out', async () => {
  vi.useFakeTimers();
  render(<TerminalApp />);
  showConnection();
  await runCommand('conn');
  await runCommand('enrich on');
  fireEvent.click(screen.getByRole('button', { name: /Not yet looked up/ }));
  vi.mocked(fetch).mockResolvedValueOnce({ ok: false, status: 500, json: async () => ({ error: 'clear timed out' }) } as Response);
  await runCommand('enrich clear');
  expect(screen.getByText('Enrichment clear is waiting for the disk. Lookups are off; run enrich clear again later to confirm it finished.')).toBeInTheDocument();
  expect(screen.getByText(/Enrichment disabled/)).toBeInTheDocument();
  expect(screen.queryByText('Looking up…')).not.toBeInTheDocument();
});

// Any other failure may never have reached clear() (a proxy error, a
// rejected origin), so the server's mode is unknown and the UI keeps its own.
it.each([
  ['a proxy error', { ok: false, status: 502, json: async () => { throw new Error('not JSON'); } }],
  ['a rejected origin', { ok: false, status: 403, json: async () => ({ error: 'cross-site request rejected' }) }],
  ['another 500', { ok: false, status: 500, json: async () => ({}) }],
])('keeps enrichment mode and the pending lookup when clear fails with %s', async (_name, response) => {
  vi.useFakeTimers();
  render(<TerminalApp />);
  showConnection();
  await runCommand('conn');
  await runCommand('enrich on');
  fireEvent.click(screen.getByRole('button', { name: /Not yet looked up/ }));
  vi.mocked(fetch).mockResolvedValueOnce(response as unknown as Response);
  await runCommand('enrich clear');
  expect(screen.getByText('Looking up…')).toBeInTheDocument();
  expect(screen.queryByText(/Enrichment disabled/)).not.toBeInTheDocument();
});

// A request that never reached the server changed nothing there.
it('keeps enrichment mode, pending lookup and its timer when the clear request is not delivered', async () => {
  vi.useFakeTimers();
  render(<TerminalApp />);
  showConnection();
  await runCommand('conn');
  await runCommand('enrich on');
  fireEvent.click(screen.getByRole('button', { name: /Not yet looked up/ }));
  vi.mocked(fetch).mockRejectedValueOnce(new Error('request failed'));
  await runCommand('enrich clear');
  expect(screen.getByText('Looking up…')).toBeInTheDocument();
  await act(async () => { await vi.advanceTimersByTimeAsync(25_000); });
  expect(screen.getByText(/Unavailable — no ownership data/)).toBeInTheDocument();
});

it('handles an enrichment response JSON rejection without changing mode', async () => {
  vi.mocked(fetch).mockResolvedValueOnce({ ok: true, json: async () => { throw new Error('PRIVATE_JSON_DETAIL'); } } as unknown as Response);
  render(<TerminalApp />);
  showConnection();
  await runCommand('conn');
  await runCommand('enrich on');
  expect(screen.getByText('Enrichment control request failed.')).toBeInTheDocument();
  expect(screen.getByText(/Enrichment disabled/)).toBeInTheDocument();
  expect(document.body).not.toHaveTextContent('PRIVATE_JSON_DETAIL');
});

// KAN-290: a trace that never started must not leave the button disabled.
it.each(['rejected', 'non-OK'] as const)('re-enables Trace Route and reports a %s traceroute start', async (failure) => {
  if (failure === 'rejected') vi.mocked(fetch).mockRejectedValueOnce(new Error('PRIVATE_EXCEPTION_DETAIL'));
  else vi.mocked(fetch).mockResolvedValueOnce({ ok: false, status: 503 } as Response);
  render(<TerminalApp />);
  showConnection();
  fireEvent.click(screen.getByTestId('tab-connections'));
  const trace = screen.getByRole('button', { name: /Trace Route/ });
  await act(async () => { fireEvent.click(trace); });
  expect(fetch).toHaveBeenCalledWith('/api/traceroute/start', expect.objectContaining({
    body: JSON.stringify({ connectionId: 'conn-1', remoteAddr: '93.184.216.34' }),
  }));
  expect(screen.getByText(failure === 'non-OK' ? 'Traceroute request failed (HTTP 503).' : 'Traceroute request failed.')).toBeInTheDocument();
  expect(document.body).not.toHaveTextContent('PRIVATE_EXCEPTION_DETAIL');
  expect(trace).not.toBeDisabled();
});

it('keeps Trace Route disabled while a started trace runs', async () => {
  render(<TerminalApp />);
  showConnection();
  fireEvent.click(screen.getByTestId('tab-connections'));
  const trace = screen.getByRole('button', { name: /Trace Route/ });
  await act(async () => { fireEvent.click(trace); });
  expect(trace).toBeDisabled();
  expect(screen.queryByRole('button', { name: 'Dismiss control error' })).not.toBeInTheDocument();
});

// KAN-290: a lookup the server never accepted is unavailable now, not after
// the 25 s timeout.
it.each(['rejected', 'non-OK'] as const)('marks a %s ownership lookup unavailable at once', async (failure) => {
  vi.useFakeTimers();
  render(<TerminalApp />);
  showConnection();
  await runCommand('conn');
  await runCommand('enrich on');
  if (failure === 'rejected') vi.mocked(fetch).mockRejectedValueOnce(new Error('PRIVATE_EXCEPTION_DETAIL'));
  else vi.mocked(fetch).mockResolvedValueOnce({ ok: false, status: 503 } as Response);
  await act(async () => { fireEvent.click(screen.getByRole('button', { name: /Not yet looked up/ })); });
  expect(fetch).toHaveBeenLastCalledWith('/api/enrichment/lookup', expect.anything());
  expect(screen.getByText(/Unavailable — no ownership data/)).toBeInTheDocument();
  expect(screen.queryByText('Looking up…')).not.toBeInTheDocument();
  // The row alone would read as "no ownership data exists"; the banner says
  // the request itself failed.
  expect(screen.getByText(failure === 'non-OK' ? 'Ownership lookup request failed (HTTP 503).' : 'Ownership lookup request failed.')).toBeInTheDocument();
  expect(document.body).not.toHaveTextContent('PRIVATE_EXCEPTION_DETAIL');
});

// Review of #367: opening the interface picker or starting a trace must not
// wipe an unrelated failure before the user has read it.
it.each([
  ['the interface list', async () => { await runCommand('iface list'); }],
  ['a trace', async () => {
    fireEvent.click(screen.getByTestId('tab-connections'));
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: /Trace Route/ })); });
  }],
])('keeps an unrelated failure on screen while requesting %s', async (_name, other) => {
  render(<TerminalApp />);
  showConnection();
  vi.mocked(fetch).mockResolvedValueOnce({ ok: false, status: 400 } as Response);
  await runCommand('filter port 53');
  expect(screen.getByText('Capture filter request failed (HTTP 400).')).toBeInTheDocument();
  await other();
  expect(screen.getByText('Capture filter request failed (HTTP 400).')).toBeInTheDocument();
});

it.each(['pause', 'geoip enable', 'enrich on'])('keeps an unrelated failure on screen across %s', async (command) => {
  render(<TerminalApp />);
  showConnection();
  vi.mocked(fetch).mockResolvedValueOnce({ ok: false, status: 400 } as Response);
  await runCommand('filter port 53');
  vi.mocked(fetch).mockResolvedValue(success() as Response);
  await runCommand(command);
  expect(screen.getByText('Capture filter request failed (HTTP 400).')).toBeInTheDocument();
});

it('does not let a slow earlier failure overwrite a later request of the same control', async () => {
  render(<TerminalApp />);
  let failFirst!: (r: Response) => void;
  vi.mocked(fetch)
    .mockImplementationOnce(() => new Promise<Response>((resolve) => { failFirst = resolve; }))
    .mockResolvedValueOnce(success() as Response);
  await runCommand('filter port 53');
  await runCommand('filter port 80');
  await act(async () => { failFirst({ ok: false, status: 503 } as Response); });
  expect(screen.queryByText(/Capture filter request failed/)).not.toBeInTheDocument();
});

it('keeps the last trace when a retry fails to start', async () => {
  render(<TerminalApp />);
  showConnection();
  fireEvent.click(screen.getByTestId('tab-connections'));
  const trace = screen.getByRole('button', { name: /Trace Route/ });
  await act(async () => { fireEvent.click(trace); });
  for (const hop of [
    { targetIp: '93.184.216.34', hopNumber: 1, hopIp: '10.9.8.7', rttMs: 1.5 },
    { targetIp: '93.184.216.34', hopNumber: 2, hopIp: '93.184.216.34', rttMs: 9.5 },
  ]) emit({ type: 'traceroute_hop', hop });
  expect(screen.getByText('10.9.8.7')).toBeInTheDocument();
  vi.mocked(fetch).mockResolvedValueOnce({ ok: false, status: 503 } as Response);
  await act(async () => { fireEvent.click(trace); });
  expect(screen.getByText('Traceroute request failed (HTTP 503).')).toBeInTheDocument();
  expect(screen.getByText('10.9.8.7')).toBeInTheDocument();
});

it('keeps an accepted ownership lookup pending until its result or timeout', async () => {
  vi.useFakeTimers();
  render(<TerminalApp />);
  showConnection();
  await runCommand('conn');
  await runCommand('enrich on');
  await act(async () => { fireEvent.click(screen.getByRole('button', { name: /Not yet looked up/ })); });
  expect(screen.getByText('Looking up…')).toBeInTheDocument();
  await act(async () => { await vi.advanceTimersByTimeAsync(25_000); });
  expect(screen.getByText(/Unavailable — no ownership data/)).toBeInTheDocument();
});

it.each(['enrich on', 'enrich background on'])('reshows disclosure on every successful %s', async (command) => {
  render(<TerminalApp />);
  await runCommand(command);
  expect(screen.getByText(disclosure)).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Dismiss disclosure' }));
  await runCommand(command);
  expect(screen.getByText(disclosure)).toBeInTheDocument();
});

// KAN-323: a clear the server ran (or failed partway) removes every
// ownership result and PTR name already on screen; a result that arrives
// after enrichment is turned on again still shows.
const enrichmentResult = (org: string, remoteHostname: string) => ({
  type: 'connection_enrichment', connectionId: 'conn-1', remoteAddr: '93.184.216.34', remoteHostname,
  enrichment: { org, source: 'rdap', fetchedAt: '2026-12-01T00:00:00.000Z' },
});

it.each([
  ['succeeds', () => success() as Response],
  ['fails on the server', () => ({ ok: false, status: 500, json: async () => ({ error: 'clear failed' }) }) as Response],
  ['times out on the server', () => ({ ok: false, status: 500, json: async () => ({ error: 'clear timed out' }) }) as Response],
])('removes ownership results from the connection when the clear %s', async (_outcome, response) => {
  render(<TerminalApp />);
  showConnection();
  await runCommand('conn');
  await runCommand('enrich on');
  act(() => emit(enrichmentResult('Before Clear Org', 'before.example.net')));
  expect(screen.getByText('Before Clear Org')).toBeInTheDocument();
  expect(screen.getAllByText('before.example.net').length).toBeGreaterThan(0);

  vi.mocked(fetch).mockResolvedValueOnce(response());
  await runCommand('enrich clear');
  // A result already on its way when the clear ran arrives afterwards.
  act(() => emit(enrichmentResult('In Flight Org', 'in-flight.example.net')));
  await runCommand('enrich on');
  expect(screen.queryByText('Before Clear Org')).not.toBeInTheDocument();
  expect(screen.queryByText('In Flight Org')).not.toBeInTheDocument();
  expect(screen.queryByText('in-flight.example.net')).not.toBeInTheDocument();
  expect(screen.queryByText('before.example.net')).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: /Not yet looked up/ })).toBeInTheDocument();

  act(() => emit(enrichmentResult('After Clear Org', 'after.example.net')));
  expect(screen.getByText('After Clear Org')).toBeInTheDocument();
});
