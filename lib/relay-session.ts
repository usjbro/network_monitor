// KAN-105 (spec D3): the browser side of relay caller authentication.
//
// `npm run open` opens the UI with `#auth=<one-time code>`. The page strips
// that fragment before any network call, trades the code for the relay's
// browser session token at /api/session/exchange, and keeps the token in
// localStorage: scoped to this origin, port included, so a server on another
// loopback port never sees it (a cookie would go to every port). Every API
// call sends it as `Authorization: Bearer`. With RELAY_CALLER_AUTH off there
// is no token and every call goes out exactly as before.

export const STORAGE_KEY = 'network-monitor.relay-session';

/**
 * - `unknown`: no token stored, and nothing has said one is needed.
 * - `signed-in`: a token is stored.
 * - `signed-out`: the relay answered 401; run `npm run open`.
 * - `link-invalid`: a sign-in link was used, expired or malformed.
 * - `sign-in-failed`: the relay or the network failed during the exchange.
 * - `not-required`: the relay runs without RELAY_CALLER_AUTH.
 */
export type SignInState = 'unknown' | 'signed-in' | 'signed-out' | 'link-invalid' | 'sign-in-failed' | 'not-required';

const HEX64 = /^[0-9a-f]{64}$/;
const listeners = new Set<(state: SignInState) => void>();

function storedToken(): string | null {
  try {
    return window.localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

function emit(state: SignInState): void {
  for (const listener of listeners) listener(state);
}

/**
 * The state after `reported`. A later 401 (`signed-out`) keeps a notice that
 * already says why this browser isn't signed in: a bad link or a failed
 * exchange is followed by the feed's own 401. Those notices appear only when
 * no session was stored (beginSignIn), so nothing later can sign it in.
 */
export function nextSignInState(current: SignInState, reported: SignInState): SignInState {
  return reported === 'signed-out' && (current === 'link-invalid' || current === 'sign-in-failed') ? current : reported;
}

/** Subscribe to sign-in changes caused by API answers; returns the unsubscribe. */
export function onSignInStateChange(listener: (state: SignInState) => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function initialSignInState(): SignInState {
  return storedToken() ? 'signed-in' : 'unknown';
}

/**
 * Reads a sign-in code from `#auth=<code>` and removes the fragment from the
 * address bar at once, before any request. Null when there is no such
 * fragment; `{ invalid: true }` when it isn't a well-formed code.
 */
export function takeSignInCode(win: Window = window): { code: string } | { invalid: true } | null {
  const hash = win.location.hash;
  if (!hash.startsWith('#auth=')) return null;
  win.history.replaceState(win.history.state, '', win.location.pathname + win.location.search);
  const code = hash.slice('#auth='.length);
  return HEX64.test(code) ? { code } : { invalid: true };
}

// The sign-in in progress (or finished) for this page load. Module-level so
// that a second run of the page's effect, which React Strict Mode does in
// development, waits for the same exchange instead of finding the fragment
// already gone and opening the feed without a token (Codex on #396).
let pendingSignIn: Promise<SignInState> | null = null;

/**
 * Starts the sign-in from `#auth=<code>` if there is one, or returns the one
 * already started. Null when this page load has no sign-in to wait for.
 */
export function beginSignIn(win: Window = window): Promise<SignInState> | null {
  const taken = takeSignInCode(win);
  if (taken !== null) {
    const attempt = 'invalid' in taken ? Promise.resolve<SignInState>('link-invalid') : exchangeSignInCode(taken.code);
    // A bad or failed link leaves a session this browser already holds in
    // place: it stays signed in, with no notice. So the link notices only
    // appear when there is no session, and a later 401 can't contradict them.
    pendingSignIn = attempt.then((state) =>
      (state === 'link-invalid' || state === 'sign-in-failed') && storedToken() ? 'signed-in' : state);
  }
  return pendingSignIn;
}

export function resetSignInForTests(): void {
  pendingSignIn = null;
}

/** Trades a one-time code for the session token and stores it. */
export async function exchangeSignInCode(code: string): Promise<SignInState> {
  let response: Response;
  try {
    response = await fetch('/api/session/exchange', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code }),
      cache: 'no-store',
    });
  } catch {
    return 'sign-in-failed';
  }
  if (response.status === 404) return 'not-required';
  if (response.status === 401) return 'link-invalid';
  if (!response.ok) return 'sign-in-failed';
  let token: unknown;
  try {
    token = ((await response.json()) as { token?: unknown }).token;
  } catch {
    token = undefined;
  }
  if (typeof token !== 'string' || !HEX64.test(token)) return 'sign-in-failed';
  try {
    window.localStorage.setItem(STORAGE_KEY, token);
  } catch {
    return 'sign-in-failed';
  }
  return 'signed-in';
}

/**
 * fetch() for the relay's own API. Adds the stored session token; with none
 * stored, calls fetch with exactly the arguments given. On a 401 it forgets
 * the token it sent, unless another tab has since stored a different one,
 * and reports `signed-out`.
 */
function fetchWithToken(input: RequestInfo | URL, init: RequestInit | undefined, token: string): Promise<Response> {
  // A Request's own headers, then any given in init, then the token.
  const headers = new Headers(input instanceof Request ? input.headers : undefined);
  new Headers(init?.headers).forEach((value, name) => headers.set(name, value));
  headers.set('Authorization', `Bearer ${token}`);
  return fetch(input, { ...init, headers });
}

function forget(): void {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Nothing stored that we can remove; still signed out.
  }
}

export async function relayFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const token = storedToken();
  if (!token) {
    const response = await (init === undefined ? fetch(input) : fetch(input, init));
    if (response.status !== 401) return response;
    const newer = storedToken();
    if (newer) {
      const retried = await fetchWithToken(input, init, newer);
      if (retried.status !== 401) return retried;
    }
    emit('signed-out');
    return response;
  }
  const response = await fetchWithToken(input, init, token);
  if (response.status === 401) {
    // Another tab may have signed in while this request was in flight: try
    // once more with its token rather than signing this tab out.
    const newer = storedToken();
    if (newer && newer !== token) {
      const retried = await fetchWithToken(input, init, newer);
      if (retried.status !== 401) return retried;
      if (storedToken() === newer) forget();
      emit('signed-out');
      return retried;
    }
    if (storedToken() === token) forget();
    emit('signed-out');
  }
  return response;
}
