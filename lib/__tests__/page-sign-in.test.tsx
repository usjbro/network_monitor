// @vitest-environment jsdom
// KAN-105 Task 4: the page's side of sign-in (spec D3).
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { act, render, screen, waitFor } from '@testing-library/react';
import TerminalApp from '@/app/page';
import { FakeEventSource, setupPageEventSource } from './helpers/page-harness';
import { resetSignInForTests, STORAGE_KEY } from '@/lib/relay-session';

setupPageEventSource();

const CODE = 'c'.repeat(64);
const TOKEN = 'a'.repeat(64);
let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  resetSignInForTests();
  localStorage.clear();
  window.history.replaceState(null, '', '/');
  fetchMock = vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 200 }));
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => vi.unstubAllGlobals());

it('a 401 from the feed shows the sign-in notice once and opens no second feed (Review Focus 1)', () => {
  render(<TerminalApp />);
  expect(FakeEventSource.instances).toHaveLength(1);
  expect(screen.queryByText(/Not signed in/)).toBeNull();
  act(() => FakeEventSource.instances[0].handlers!.onUnauthorized());
  expect(screen.getAllByText(/Not signed in/)).toHaveLength(1);
  expect(screen.getByText('npm run open')).toBeTruthy();
  expect(FakeEventSource.instances).toHaveLength(1);
});

it('a malformed sign-in link is stripped and reported, and the feed still opens (Review Focus 2)', async () => {
  window.history.replaceState(null, '', '/#auth=nope');
  render(<TerminalApp />);
  expect(window.location.hash).toBe('');
  await waitFor(() => expect(screen.getByText(/expired or was already used/)).toBeTruthy());
  expect(FakeEventSource.instances).toHaveLength(1);
});

it('a sign-in link is exchanged, and only then does the feed open', async () => {
  let answer!: (r: Response) => void;
  fetchMock.mockImplementationOnce(() => new Promise<Response>((resolve) => { answer = resolve; }));
  window.history.replaceState(null, '', '/#auth=' + CODE);
  render(<TerminalApp />);
  expect(window.location.hash).toBe('');
  expect(fetchMock.mock.calls[0][0]).toBe('/api/session/exchange');
  expect(FakeEventSource.instances).toHaveLength(0);
  await act(async () => answer(new Response(JSON.stringify({ token: TOKEN }), { status: 200 })));
  await waitFor(() => expect(FakeEventSource.instances).toHaveLength(1));
  expect(localStorage.getItem(STORAGE_KEY)).toBe(TOKEN);
  expect(screen.queryByText(/Not signed in|expired/)).toBeNull();
});

it('a used link shows the notice and the feed still opens (it will 401 if the relay needs a token)', async () => {
  fetchMock.mockResolvedValueOnce(new Response('{"error":"code_invalid"}', { status: 401 }));
  window.history.replaceState(null, '', '/#auth=' + CODE);
  render(<TerminalApp />);
  await waitFor(() => expect(screen.getByText(/expired or was already used/)).toBeTruthy());
  expect(FakeEventSource.instances).toHaveLength(1);
});

// Found by the flag-on browser suite (e2e/relay-auth.spec.ts): the feed's
// 401 arrives just after the exchange's and must not replace the notice that
// says why the browser isn't signed in.
for (const [exchange, notice] of [
  [new Response('{"error":"code_invalid"}', { status: 401 }), /expired or was already used/],
  [new Response('{"error":"relay_auth_unavailable"}', { status: 503 }), /Could not complete the sign-in/],
] as const) {
  it(`a later 401 keeps the ${exchange.status} sign-in notice rather than "Not signed in"`, async () => {
    fetchMock.mockResolvedValueOnce(exchange);
    window.history.replaceState(null, '', '/#auth=' + CODE);
    render(<TerminalApp />);
    await waitFor(() => expect(FakeEventSource.instances).toHaveLength(1));
    act(() => FakeEventSource.instances[0].handlers!.onUnauthorized());
    fetchMock.mockResolvedValueOnce(new Response('{}', { status: 401 }));
    const { relayFetch } = await import('@/lib/relay-session');
    await act(async () => { await relayFetch('/api/control', { method: 'POST', body: '{}' }); });
    expect(screen.getByText(notice)).toBeTruthy();
    expect(screen.queryByText(/Not signed in/)).toBeNull();
  });
}

it('an old link opened in a browser that already holds a session shows no notice', async () => {
  localStorage.setItem(STORAGE_KEY, TOKEN);
  fetchMock.mockResolvedValueOnce(new Response('{"error":"code_invalid"}', { status: 401 }));
  window.history.replaceState(null, '', '/#auth=' + CODE);
  render(<TerminalApp />);
  await waitFor(() => expect(FakeEventSource.instances).toHaveLength(1));
  expect(screen.queryByText(/expired or was already used/)).toBeNull();
  expect(localStorage.getItem(STORAGE_KEY)).toBe(TOKEN);
  // That session can still lapse (a relay restart), and then says so.
  act(() => FakeEventSource.instances[0].handlers!.onUnauthorized());
  expect(screen.getByText(/Not signed in/)).toBeTruthy();
});

it('without the flag (exchange 404) the link is quietly ignored', async () => {
  fetchMock.mockResolvedValueOnce(new Response('{"error":"not_enabled"}', { status: 404 }));
  window.history.replaceState(null, '', '/#auth=' + CODE);
  render(<TerminalApp />);
  await waitFor(() => expect(FakeEventSource.instances).toHaveLength(1));
  expect(screen.queryByText(/Not signed in|expired/)).toBeNull();
});

it('a 401 on an API call (not the feed) also shows the notice', async () => {
  localStorage.setItem(STORAGE_KEY, TOKEN);
  render(<TerminalApp />);
  fetchMock.mockResolvedValueOnce(new Response('{}', { status: 401 }));
  const { relayFetch } = await import('@/lib/relay-session');
  await act(async () => { await relayFetch('/api/control', { method: 'POST', body: '{}' }); });
  expect(screen.getByText(/Not signed in/)).toBeTruthy();
  expect(localStorage.getItem(STORAGE_KEY)).toBeNull();
});

it('in React Strict Mode (dev), the feed still waits for the sign-in exchange', async () => {
  const { StrictMode } = await import('react');
  let answer!: (r: Response) => void;
  fetchMock.mockImplementationOnce(() => new Promise<Response>((resolve) => { answer = resolve; }));
  window.history.replaceState(null, '', '/#auth=' + CODE);
  render(<StrictMode><TerminalApp /></StrictMode>);
  expect(FakeEventSource.instances.filter((s) => !s.closed)).toHaveLength(0);
  await act(async () => answer(new Response(JSON.stringify({ token: TOKEN }), { status: 200 })));
  await waitFor(() => expect(FakeEventSource.instances.filter((s) => !s.closed)).toHaveLength(1));
  expect(fetchMock.mock.calls.filter((c) => c[0] === '/api/session/exchange')).toHaveLength(1);
  expect(localStorage.getItem(STORAGE_KEY)).toBe(TOKEN);
});

it('a relay that cannot complete the sign-in says so, rather than blaming the link', async () => {
  fetchMock.mockResolvedValueOnce(new Response('{"error":"relay_auth_unavailable"}', { status: 503 }));
  window.history.replaceState(null, '', '/#auth=' + CODE);
  render(<TerminalApp />);
  await waitFor(() => expect(screen.getByText(/Could not complete the sign-in/)).toBeTruthy());
  expect(screen.queryByText(/expired or was already used/)).toBeNull();
});

