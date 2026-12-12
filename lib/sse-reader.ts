// KAN-105 (spec D3): the live feed over fetch() instead of EventSource,
// which can't send the session token as a header. Behaves like EventSource
// for what the page relies on: `onMessage` gets exactly what
// `EventSource.onmessage` got as `event.data` (only unnamed or "message"
// events), it reconnects after a network error or a clean end, and it stops
// on any other answer. A 401 is reported separately so the page can ask the
// operator to sign in instead of retrying.
import { relayFetch } from './relay-session';

// The relay forwards agent lines of up to 16 MiB (lib/agent-client.ts
// MAX_EVENT_LINE_BYTES) as single data: lines, so the cap matches it, plus
// room for the "data: " prefix.
export const MAX_BUFFERED_BYTES = 16 * 1024 * 1024 + 64;
const DEFAULT_RECONNECT_MS = 3000;
/**
 * The relay sends at least a keepalive comment every 15 s
 * (lib/stream-response.ts KEEPALIVE_INTERVAL_MS), so a feed silent this long
 * is dead even if its read never fails, as seen in WKWebView after an HTTP/3
 * idle timeout. It is dropped and reopened.
 */
export const FEED_IDLE_TIMEOUT_MS = 45_000;

export interface EventStreamHandlers {
  onMessage(data: string): void;
  onUnauthorized(): void;
  onFailed(status: number): void;
}

export interface EventStreamOptions {
  fetchImpl?: (input: string, init?: RequestInit) => Promise<Response>;
  reconnectMs?: number;
}

export interface EventStream {
  close(): void;
}

type Factory = (url: string, handlers: EventStreamHandlers, options?: EventStreamOptions) => EventStream;

function openFetchEventStream(url: string, handlers: EventStreamHandlers, options: EventStreamOptions = {}): EventStream {
  const fetchImpl = options.fetchImpl ?? relayFetch;
  const reconnectMs = options.reconnectMs ?? DEFAULT_RECONNECT_MS;
  let closed = false;
  let controller: AbortController | null = null;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const reconnect = () => {
    if (closed) return;
    timer = setTimeout(() => {
      timer = null;
      void connect();
    }, reconnectMs);
  };

  async function connect(): Promise<void> {
    if (closed) return;
    controller = new AbortController();
    const { signal } = controller;
    let response: Response;
    try {
      response = await fetchImpl(url, { headers: { Accept: 'text/event-stream' }, cache: 'no-store', signal });
    } catch {
      if (!signal.aborted) reconnect();
      return;
    }
    if (closed) return;
    if (response.status === 401) {
      closed = true;
      handlers.onUnauthorized();
      return;
    }
    const contentType = response.headers.get('content-type') ?? '';
    if (response.status !== 200 || !contentType.startsWith('text/event-stream') || !response.body) {
      closed = true;
      handlers.onFailed(response.status);
      return;
    }
    const idled = await read(response.body);
    if (closed) return;
    if (idled || !signal.aborted) reconnect();
  }

  /**
   * Parses the body per the HTML SSE rules until it ends, fails, overflows
   * or goes silent for FEED_IDLE_TIMEOUT_MS. True when it went silent.
   */
  async function read(body: ReadableStream<Uint8Array>): Promise<boolean> {
    const reader = body.getReader();
    let idled = false;
    let idleTimer: ReturnType<typeof setTimeout> | null = null;
    const armIdleTimer = () => {
      if (idleTimer !== null) clearTimeout(idleTimer);
      idleTimer = setTimeout(() => {
        idled = true;
        controller?.abort();
        reader.cancel().catch(() => {});
      }, FEED_IDLE_TIMEOUT_MS);
    };
    armIdleTimer();
    const decoder = new TextDecoder();
    let pending = '';
    let scanned = 0;
    let data: string[] = [];
    let eventName = '';
    const dispatch = () => {
      if (data.length > 0 && (eventName === '' || eventName === 'message') && !closed) handlers.onMessage(data.join('\n'));
      data = [];
      eventName = '';
    };
    const line = (text: string) => {
      if (text === '') return dispatch();
      if (text.startsWith(':')) return;
      const colon = text.indexOf(':');
      const field = colon === -1 ? text : text.slice(0, colon);
      let value = colon === -1 ? '' : text.slice(colon + 1);
      if (value.startsWith(' ')) value = value.slice(1);
      if (field === 'data') data.push(value);
      else if (field === 'event') eventName = value;
      // id and retry are not used by this page.
    };
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done || closed || idled) break;
        armIdleTimer();
        pending += decoder.decode(value, { stream: true });
        let start = 0;
        // Resume where the last chunk's scan stopped, so a long line costs
        // time in proportion to its length, not its square.
        for (let i = scanned; i < pending.length; i++) {
          const ch = pending[i];
          if (ch !== '\n' && ch !== '\r') continue;
          // A CR at the end of a chunk may be the first half of CRLF.
          if (ch === '\r' && i === pending.length - 1) break;
          line(pending.slice(start, i));
          if (ch === '\r' && pending[i + 1] === '\n') i++;
          start = i + 1;
        }
        pending = pending.slice(start);
        // A trailing CR was left unscanned for a possible CRLF.
        scanned = pending.endsWith('\r') ? pending.length - 1 : pending.length;
        if (pending.length > MAX_BUFFERED_BYTES) {
          // A line this long is not a feed event; start over on a new connection.
          console.error(`live feed: dropped a line longer than ${MAX_BUFFERED_BYTES} bytes; reconnecting`);
          pending = '';
          data = [];
          break;
        }
      }
    } catch {
      // The connection failed mid-body; the caller reconnects.
    } finally {
      if (idleTimer !== null) clearTimeout(idleTimer);
      reader.cancel().catch(() => {});
    }
    return idled;
  }

  void connect();
  return {
    close() {
      closed = true;
      if (timer !== null) clearTimeout(timer);
      timer = null;
      controller?.abort();
    },
  };
}

let factory: Factory = openFetchEventStream;

/** Opens the feed at `url`. See the file comment for how it behaves. */
export function openEventStream(url: string, handlers: EventStreamHandlers, options?: EventStreamOptions): EventStream {
  return factory(url, handlers, options);
}

/**
 * For the page tests' harness (lib/__tests__/helpers/page-harness.ts), which
 * drives the page through a fake feed it delivers synchronously. Pass null
 * to restore the real reader.
 */
export function setEventStreamFactoryForTests(next: Factory | null): void {
  factory = next ?? openFetchEventStream;
}
