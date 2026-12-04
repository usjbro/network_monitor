// @vitest-environment jsdom
// KAN-105 Task 4: the browser side of sign-in (spec D3).
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { beginSignIn, exchangeSignInCode, initialSignInState, onSignInStateChange, relayFetch, resetSignInForTests, STORAGE_KEY, takeSignInCode } from '../relay-session';

const CODE = 'c'.repeat(64);
const TOKEN = 't'.repeat(0) + 'a'.repeat(64);

let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  resetSignInForTests();
  localStorage.clear();
  window.history.replaceState(null, '', '/');
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => vi.unstubAllGlobals());

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

test('takeSignInCode strips the fragment before anything else and returns the code', () => {
  window.history.replaceState(null, '', '/?x=1#auth=' + CODE);
  expect(takeSignInCode(window)).toEqual({ code: CODE });
  expect(window.location.hash).toBe('');
  expect(window.location.search).toBe('?x=1');
  expect(fetchMock).not.toHaveBeenCalled();
});

test('no fragment: nothing to do; another fragment is left alone', () => {
  expect(takeSignInCode(window)).toBeNull();
  window.history.replaceState(null, '', '/#packets');
  expect(takeSignInCode(window)).toBeNull();
  expect(window.location.hash).toBe('#packets');
});

test('a malformed code is stripped and reported invalid (Review Focus 2)', () => {
  window.history.replaceState(null, '', '/#auth=nope');
  expect(takeSignInCode(window)).toEqual({ invalid: true });
  expect(window.location.hash).toBe('');
});

test('exchange: 200 stores the token and is signed-in', async () => {
  fetchMock.mockResolvedValue(json({ token: TOKEN }));
  expect(await exchangeSignInCode(CODE)).toBe('signed-in');
  expect(localStorage.getItem(STORAGE_KEY)).toBe(TOKEN);
  const [url, init] = fetchMock.mock.calls[0];
  expect(url).toBe('/api/session/exchange');
  expect(init.method).toBe('POST');
  expect(JSON.parse(init.body)).toEqual({ code: CODE });
});

test.each([
  [401, 'link-invalid'],
  [404, 'not-required'],
] as const)('exchange: %i is %s and stores nothing', async (status, state) => {
  fetchMock.mockResolvedValue(json({}, status));
  expect(await exchangeSignInCode(CODE)).toBe(state);
  expect(localStorage.getItem(STORAGE_KEY)).toBeNull();
});

test('exchange: a relay or network failure is sign-in-failed, not an expired link', async () => {
  for (const answer of [() => Promise.resolve(json({ error: 'relay_auth_unavailable' }, 503)), () => Promise.resolve(json({}, 500)), () => Promise.reject(new TypeError('fetch failed')), () => Promise.resolve(json({ token: 'short' }))]) {
    fetchMock.mockImplementationOnce(answer);
    expect(await exchangeSignInCode(CODE)).toBe('sign-in-failed');
  }
  expect(localStorage.getItem(STORAGE_KEY)).toBeNull();
});

test('initial state: signed-in with a stored token, unknown without', () => {
  expect(initialSignInState()).toBe('unknown');
  localStorage.setItem(STORAGE_KEY, TOKEN);
  expect(initialSignInState()).toBe('signed-in');
});

test('relayFetch adds the bearer token when one is stored', async () => {
  localStorage.setItem(STORAGE_KEY, TOKEN);
  fetchMock.mockResolvedValue(json({ ok: true }));
  await relayFetch('/api/control', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  const init = fetchMock.mock.calls[0][1] as RequestInit;
  const headers = new Headers(init.headers);
  expect(headers.get('authorization')).toBe(`Bearer ${TOKEN}`);
  expect(headers.get('content-type')).toBe('application/json');
});

test('relayFetch keeps a Request object\'s own headers', async () => {
  localStorage.setItem(STORAGE_KEY, TOKEN);
  fetchMock.mockResolvedValue(json({ ok: true }));
  await relayFetch(new Request('http://127.0.0.1/api/control', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }));
  const headers = new Headers((fetchMock.mock.calls[0][1] as RequestInit).headers);
  expect(headers.get('content-type')).toBe('application/json');
  expect(headers.get('authorization')).toBe(`Bearer ${TOKEN}`);
});

test('relayFetch passes its arguments through untouched when no token is stored', async () => {
  fetchMock.mockResolvedValue(json({ ok: true }));
  const init = { method: 'POST', body: '{}' };
  await relayFetch('/api/control', init);
  expect(fetchMock).toHaveBeenCalledWith('/api/control', init);
});

test('a 401 clears the stored token and reports signed-out', async () => {
  localStorage.setItem(STORAGE_KEY, TOKEN);
  const states: string[] = [];
  const off = onSignInStateChange((s) => states.push(s));
  fetchMock.mockResolvedValue(json({}, 401));
  const response = await relayFetch('/api/control');
  expect(response.status).toBe(401);
  expect(localStorage.getItem(STORAGE_KEY)).toBeNull();
  expect(states).toEqual(['signed-out']);
  off();
});

test('a late 401 for an old token leaves a newer token another tab stored', async () => {
  localStorage.setItem(STORAGE_KEY, TOKEN);
  let answer!: (r: Response) => void;
  fetchMock
    .mockReturnValueOnce(new Promise<Response>((resolve) => { answer = resolve; }))
    .mockResolvedValueOnce(json({ ok: true })); // the retry with the newer token
  const pending = relayFetch('/api/control');
  localStorage.setItem(STORAGE_KEY, 'b'.repeat(64)); // another tab signed in meanwhile
  answer(json({}, 401));
  expect((await pending).status).toBe(200);
  expect(localStorage.getItem(STORAGE_KEY)).toBe('b'.repeat(64));
});

test('a late 401 for an old token retries once with the newer token another tab stored, without signing out', async () => {
  localStorage.setItem(STORAGE_KEY, TOKEN);
  const states: string[] = [];
  const off = onSignInStateChange((s) => states.push(s));
  const NEW = 'b'.repeat(64);
  fetchMock
    .mockImplementationOnce(async () => {
      localStorage.setItem(STORAGE_KEY, NEW); // another tab signed in meanwhile
      return json({}, 401);
    })
    .mockResolvedValueOnce(json({ ok: true }));
  const response = await relayFetch('/api/control', { method: 'POST', body: '{}' });
  expect(response.status).toBe(200);
  expect(fetchMock).toHaveBeenCalledTimes(2);
  expect(new Headers((fetchMock.mock.calls[1][1] as RequestInit).headers).get('authorization')).toBe(`Bearer ${NEW}`);
  expect(states).toEqual([]);
  off();
});

test('beginSignIn: the same in-flight exchange is returned to a second caller (React Strict Mode re-runs effects)', async () => {
  let answer!: (r: Response) => void;
  fetchMock.mockImplementationOnce(() => new Promise<Response>((resolve) => { answer = resolve; }));
  window.history.replaceState(null, '', '/#auth=' + CODE);
  const first = beginSignIn(window);
  const second = beginSignIn(window);
  expect(first).not.toBeNull();
  expect(second).toBe(first);
  expect(fetchMock).toHaveBeenCalledTimes(1);
  answer(json({ token: TOKEN }));
  expect(await second).toBe('signed-in');
});

test('beginSignIn: null with no fragment and nothing pending; link-invalid for a malformed code', async () => {
  expect(beginSignIn(window)).toBeNull();
  window.history.replaceState(null, '', '/#auth=nope');
  expect(await beginSignIn(window)).toBe('link-invalid');
  expect(fetchMock).not.toHaveBeenCalled();
});

