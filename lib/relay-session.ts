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
 * - `not-required`: the relay runs without RELAY_CALLER_AUTH.
 */
export type SignInState = 'unknown' | 'signed-in' | 'signed-out' | 'link-invalid' | 'not-required';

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
    return 'link-invalid';
  }
  if (response.status === 404) return 'not-required';
  if (!response.ok) return 'link-invalid';
  let token: unknown;
  try {
    token = ((await response.json()) as { token?: unknown }).token;
  } catch {
    token = undefined;
  }
  if (typeof token !== 'string' || !HEX64.test(token)) return 'link-invalid';
  try {
    window.localStorage.setItem(STORAGE_KEY, token);
  } catch {
    return 'link-invalid';
  }
  return 'signed-in';
}

/**
 * fetch() for the relay's own API. Adds the stored session token; with none
 * stored, calls fetch with exactly the arguments given. On a 401 it forgets
 * the token it sent, unless another tab has since stored a different one,
 * and reports `signed-out`.
 */
export async function relayFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const token = storedToken();
  if (!token) {
    const response = await (init === undefined ? fetch(input) : fetch(input, init));
    if (response.status === 401) emit('signed-out');
    return response;
  }
  const headers = new Headers(init?.headers);
  headers.set('Authorization', `Bearer ${token}`);
  const response = await fetch(input, { ...init, headers });
  if (response.status === 401) {
    if (storedToken() === token) {
      try {
        window.localStorage.removeItem(STORAGE_KEY);
      } catch {
        // Nothing stored that we can remove; still signed out.
      }
    }
    emit('signed-out');
  }
  return response;
}
