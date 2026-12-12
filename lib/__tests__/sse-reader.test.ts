// KAN-105 Task 4: the fetch-based SSE reader that replaces EventSource, so
// the page can send its session token as a header (spec D3).
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { FEED_IDLE_TIMEOUT_MS, MAX_BUFFERED_BYTES, openEventStream } from '../sse-reader';

const encoder = new TextEncoder();

/** A response whose body the test feeds chunk by chunk. */
function streamingResponse(status = 200, contentType = 'text/event-stream') {
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  const body = new ReadableStream<Uint8Array>({ start(c) { controller = c; } });
  return {
    response: new Response(body, { status, headers: { 'Content-Type': contentType } }),
    push: (text: string) => controller.enqueue(encoder.encode(text)),
    end: () => controller.close(),
    fail: () => controller.error(new Error('network')),
  };
}

function harness(responses: Array<() => Response | Promise<Response>>) {
  const messages: string[] = [];
  const failed: number[] = [];
  let unauthorized = 0;
  const calls: { url: string; init?: RequestInit }[] = [];
  const fetchImpl = vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, init });
    const next = responses.shift();
    if (!next) return new Promise<Response>(() => {});
    return next();
  }) as unknown as typeof fetch;
  const stream = openEventStream(
    '/api/stream',
    { onMessage: (d) => messages.push(d), onUnauthorized: () => unauthorized++, onFailed: (s) => failed.push(s) },
    { fetchImpl, reconnectMs: 3000 },
  );
  return { stream, messages, failed, calls, unauthorized: () => unauthorized };
}

const flush = () => vi.advanceTimersByTimeAsync(0);

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

test('a message split across chunks arrives once, whole', async () => {
  const s = streamingResponse();
  const h = harness([() => s.response]);
  await flush();
  s.push('data: {"type":"a",');
  await flush();
  expect(h.messages).toEqual([]);
  s.push('"n":1}\n\ndata: {"type":"b"}\n\n');
  await flush();
  expect(h.messages).toEqual(['{"type":"a","n":1}', '{"type":"b"}']);
  h.stream.close();
});

test('multi-line data is joined with newlines; comments, CRLF and other fields are handled', async () => {
  const s = streamingResponse();
  const h = harness([() => s.response]);
  await flush();
  s.push(': keep-alive\r\nid: 7\r\ndata: one\r\ndata: two\r\n\r\n');
  await flush();
  expect(h.messages).toEqual(['one\ntwo']);
  h.stream.close();
});

test('a CRLF split across chunks is one line break, not two', async () => {
  const s = streamingResponse();
  const h = harness([() => s.response]);
  await flush();
  s.push('data: a\r');
  await flush();
  s.push('\n\r\n');
  await flush();
  expect(h.messages).toEqual(['a']);
  h.stream.close();
});

test('named events other than "message" are skipped, as EventSource.onmessage does', async () => {
  const s = streamingResponse();
  const h = harness([() => s.response]);
  await flush();
  s.push('event: other\ndata: x\n\nevent: message\ndata: y\n\ndata: z\n\n');
  await flush();
  expect(h.messages).toEqual(['y', 'z']);
  h.stream.close();
});

test('asks for an event stream and never caches it', async () => {
  const s = streamingResponse();
  const h = harness([() => s.response]);
  await flush();
  expect(h.calls[0].url).toBe('/api/stream');
  expect(new Headers(h.calls[0].init?.headers).get('accept')).toBe('text/event-stream');
  expect(h.calls[0].init?.cache).toBe('no-store');
  h.stream.close();
});

test('a clean end reconnects after reconnectMs', async () => {
  const first = streamingResponse();
  const second = streamingResponse();
  const h = harness([() => first.response, () => second.response]);
  await flush();
  first.end();
  await flush();
  expect(h.calls).toHaveLength(1);
  await vi.advanceTimersByTimeAsync(2999);
  expect(h.calls).toHaveLength(1);
  await vi.advanceTimersByTimeAsync(1);
  expect(h.calls).toHaveLength(2);
  second.push('data: again\n\n');
  await flush();
  expect(h.messages).toEqual(['again']);
  h.stream.close();
});

test('a network error, before or during the body, reconnects', async () => {
  const during = streamingResponse();
  const h = harness([() => Promise.reject(new TypeError('fetch failed')), () => during.response, () => streamingResponse().response]);
  await flush();
  await vi.advanceTimersByTimeAsync(3000);
  expect(h.calls).toHaveLength(2);
  during.fail();
  await flush();
  await vi.advanceTimersByTimeAsync(3000);
  expect(h.calls).toHaveLength(3);
  h.stream.close();
});

test('a 401 calls onUnauthorized once and never refetches (Review Focus 1)', async () => {
  const h = harness([() => new Response('{}', { status: 401 })]);
  await flush();
  await vi.advanceTimersByTimeAsync(60_000);
  expect(h.unauthorized()).toBe(1);
  expect(h.calls).toHaveLength(1);
});

test.each([
  ['403', () => new Response('', { status: 403 }), 403],
  ['503', () => new Response('', { status: 503 }), 503],
  ['200 text/html', () => new Response('<html>', { status: 200, headers: { 'Content-Type': 'text/html' } }), 200],
])('a %s calls onFailed once and never refetches, as EventSource stops', async (_name, response, status) => {
  const h = harness([response as () => Response]);
  await flush();
  await vi.advanceTimersByTimeAsync(60_000);
  expect(h.failed).toEqual([status]);
  expect(h.calls).toHaveLength(1);
});

test('close() during a pending reconnect prevents the refetch', async () => {
  const first = streamingResponse();
  const h = harness([() => first.response, () => streamingResponse().response]);
  await flush();
  first.end();
  await flush();
  h.stream.close();
  await vi.advanceTimersByTimeAsync(10_000);
  expect(h.calls).toHaveLength(1);
});

test('close() aborts the open request', async () => {
  const s = streamingResponse();
  const h = harness([() => s.response]);
  await flush();
  const signal = h.calls[0].init?.signal as AbortSignal;
  expect(signal.aborted).toBe(false);
  h.stream.close();
  expect(signal.aborted).toBe(true);
});

test('the buffer limit is at least the relay\'s own 16 MiB event-line limit', () => {
  expect(MAX_BUFFERED_BYTES).toBeGreaterThanOrEqual(16 * 1024 * 1024);
});

test('a line longer than the buffer limit drops it, says so, and reconnects', async () => {
  const errors = vi.spyOn(console, 'error').mockImplementation(() => {});
  const s = streamingResponse();
  const h = harness([() => s.response, () => streamingResponse().response]);
  await flush();
  s.push('data: ' + 'x'.repeat(MAX_BUFFERED_BYTES + 1));
  await flush();
  expect(h.messages).toEqual([]);
  expect(errors).toHaveBeenCalledWith(expect.stringContaining('longer than'));
  await vi.advanceTimersByTimeAsync(3000);
  expect(h.calls).toHaveLength(2);
  h.stream.close();
  errors.mockRestore();
});

test('a feed that goes silent past the idle limit is dropped and reopened', async () => {
  // The relay sends a keepalive comment every 15 s, so silence this long
  // means the connection is dead even if the read never fails (seen in
  // WKWebView after an HTTP/3 idle timeout).
  const first = streamingResponse();
  const second = streamingResponse();
  const h = harness([() => first.response, () => second.response]);
  await flush();
  first.push('data: {"type":"a"}\n\n');
  await flush();
  expect(h.calls).toHaveLength(1);
  await vi.advanceTimersByTimeAsync(FEED_IDLE_TIMEOUT_MS + 3000);
  expect(h.calls).toHaveLength(2);
  expect(h.calls[0].init?.signal?.aborted).toBe(true);
  second.push('data: {"type":"b"}\n\n');
  await flush();
  expect(h.messages).toEqual(['{"type":"a"}', '{"type":"b"}']);
  h.stream.close();
});

test('keepalive comments keep a quiet feed open', async () => {
  const s = streamingResponse();
  const h = harness([() => s.response]);
  await flush();
  for (let i = 0; i < 10; i++) {
    s.push(': keepalive\n\n');
    await vi.advanceTimersByTimeAsync(15_000);
  }
  expect(h.calls).toHaveLength(1);
  expect(h.messages).toEqual([]);
  h.stream.close();
});

test('the idle limit leaves room for keepalives every 15 s', () => {
  expect(FEED_IDLE_TIMEOUT_MS).toBeGreaterThanOrEqual(2 * 15_000);
});

test('a request that never gets an answer is abandoned and retried', async () => {
  // A reconnect over a connection the front door already closed can hang
  // before any response; even a fetch that ignores its abort signal must
  // not freeze the feed.
  const second = streamingResponse();
  const calls: RequestInit[] = [];
  const fetchImpl = vi.fn(async (_url: string, init?: RequestInit) => {
    calls.push(init ?? {});
    if (calls.length === 1) return new Promise<Response>(() => {});
    return second.response;
  }) as unknown as typeof fetch;
  const messages: string[] = [];
  const stream = openEventStream(
    '/api/stream',
    { onMessage: (d) => messages.push(d), onUnauthorized: () => {}, onFailed: () => {} },
    { fetchImpl, reconnectMs: 3000 },
  );
  await vi.advanceTimersByTimeAsync(FEED_IDLE_TIMEOUT_MS + 3000);
  expect(calls).toHaveLength(2);
  expect(calls[0].signal?.aborted).toBe(true);
  second.push('data: {"type":"b"}\n\n');
  await flush();
  expect(messages).toEqual(['{"type":"b"}']);
  stream.close();
});
