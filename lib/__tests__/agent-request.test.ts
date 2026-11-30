// KAN-129 Task 2 (spec D5, plan P3/P4): the relay's shared request/response
// core. A request gets a random requestId, the agent's correlated reply
// resolves only that request and never reaches 'event' listeners, and every
// pending request settles exactly once.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import net from 'node:net';
import { join } from 'node:path';
import { AgentClient } from '../agent-client';
import { AgentRequestError, REQUEST_TIMEOUT_MS, registerReplyType, replyTypeFor } from '../agent-request';
import { createAuthFixture } from './fixtures/agent-auth';

const TEST_REPLY = 'test_reply';
const MAX_LINE = 1024;
const followPage = JSON.parse(readFileSync(join(__dirname, 'fixtures/stream-data-samples.jsonl'), 'utf8').split('\n')[0]);

registerReplyType({
  type: TEST_REPLY,
  maxLineBytes: MAX_LINE,
  validate(json) {
    const reply = json as { ok?: unknown };
    if (reply.ok !== true) throw new Error('not ok');
    return { ok: true, echo: (json as { echo?: unknown }).echo };
  },
});

let auth: ReturnType<typeof createAuthFixture>;
let server: net.Server | undefined;
let client: AgentClient | undefined;
const peers: net.Socket[] = [];

beforeEach(() => {
  auth = createAuthFixture();
});
afterEach(() => {
  client?.stop();
  client = undefined;
  for (const peer of peers.splice(0)) peer.destroy();
  server?.close();
  server = undefined;
  auth.close();
});

const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** A fake agent that records every control line after authentication. */
async function connect() {
  const lines: Record<string, unknown>[] = [];
  let peer!: net.Socket;
  const accepted = new Promise<void>((resolve) => {
    server = auth.createServer((socket) => {
      peer = socket;
      peers.push(socket);
      // Each test write is its own segment: no Nagle/delayed-ACK coalescing delay.
      socket.setNoDelay(true);
      let buffer = '';
      socket.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        let end: number;
        while ((end = buffer.indexOf('\n')) >= 0) {
          lines.push(JSON.parse(buffer.slice(0, end)));
          buffer = buffer.slice(end + 1);
        }
      });
      resolve();
    });
  });
  await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
  client = new AgentClient('127.0.0.1', (server!.address() as net.AddressInfo).port, auth.file);
  const events: unknown[] = [];
  client.on('event', (event) => events.push(event));
  const ready = new Promise((resolve) => client!.once('status', resolve));
  client.start();
  await accepted;
  await ready;
  const nextLine = async () => {
    const start = lines.length;
    for (let i = 0; i < 100 && lines.length === start; i++) await delay(5);
    return lines[lines.length - 1];
  };
  return { client: client!, peer, lines, events, nextLine };
}

function request(c: AgentClient, extra: Record<string, unknown> = {}, opts: { signal?: AbortSignal; timeoutMs?: number } = {}) {
  return c.request<{ ok: boolean; echo?: unknown }>(
    { type: 'test_request', ...extra },
    { replyType: TEST_REPLY, signal: opts.signal ?? new AbortController().signal, timeoutMs: opts.timeoutMs ?? 2000 },
  );
}

async function rejection(promise: Promise<unknown>): Promise<AgentRequestError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(AgentRequestError);
    return error as AgentRequestError;
  }
  throw new Error('expected a rejection');
}

describe('AgentClient.request correlation', () => {
  it('writes one line carrying a fresh 128-bit requestId and resolves with the matching reply only', async () => {
    const { client, peer, events, nextLine } = await connect();
    const pending = request(client, { connectionId: 'c1' });
    const sent = await nextLine();
    expect(sent).toMatchObject({ type: 'test_request', connectionId: 'c1' });
    expect(sent.requestId).toMatch(/^[0-9a-f]{32}$/);

    peer.write(JSON.stringify({ type: TEST_REPLY, requestId: sent.requestId, ok: true, echo: 7 }) + '\n');
    peer.write('{"type":"agent_status","capturing":true}\n');
    await expect(pending).resolves.toEqual({ ok: true, echo: 7 });
    await delay(10);
    expect(events).toEqual([{ type: 'agent_status', capturing: true }]);
    expect(client.pendingRequestCount()).toBe(0);
  });

  it('a requestId supplied by the caller is replaced, never trusted', async () => {
    const { client, nextLine } = await connect();
    void request(client, { requestId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }).catch(() => {});
    expect((await nextLine()).requestId).not.toBe('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
  });

  it('routes concurrent replies to their own requests in any order', async () => {
    const { client, peer, nextLine } = await connect();
    const a = request(client, { n: 1 });
    const idA = (await nextLine()).requestId;
    const b = request(client, { n: 2 });
    const idB = (await nextLine()).requestId;
    expect(idA).not.toBe(idB);
    peer.write(JSON.stringify({ type: TEST_REPLY, requestId: idB, ok: true, echo: 'b' }) + '\n');
    peer.write(JSON.stringify({ type: TEST_REPLY, requestId: idA, ok: true, echo: 'a' }) + '\n');
    await expect(a).resolves.toEqual({ ok: true, echo: 'a' });
    await expect(b).resolves.toEqual({ ok: true, echo: 'b' });
  });

  it('drops and counts unknown, late, malformed and mismatched replies without emitting them', async () => {
    const { client, peer, events, nextLine } = await connect();
    const timedOut = request(client, {}, { timeoutMs: 30 });
    const lateId = (await nextLine()).requestId;
    expect((await rejection(timedOut)).status).toBe(504);

    const live = request(client);
    const liveId = (await nextLine()).requestId as string;
    for (const line of [
      { type: TEST_REPLY, requestId: '0'.repeat(32), ok: true }, // unknown (forged)
      { type: TEST_REPLY, requestId: lateId, ok: true }, // late
      { type: TEST_REPLY, ok: true }, // malformed: no requestId
      { type: TEST_REPLY, requestId: liveId.toUpperCase(), ok: true }, // malformed: not lowercase hex
      { type: 'tcp_samples', requestId: liveId, connectionId: 'x', found: false }, // mismatched type
    ]) {
      peer.write(JSON.stringify(line) + '\n');
    }
    await delay(30);
    expect(client.droppedReplies()).toMatchObject({ unknown: 1, late: 1, malformed: 2, mismatched: 1 });
    expect(events).toEqual([]);
    expect(client.pendingRequestCount()).toBe(1);

    // The live request is still answerable after all of that.
    peer.write(JSON.stringify({ type: TEST_REPLY, requestId: liveId, ok: true }) + '\n');
    await expect(live).resolves.toEqual({ ok: true, echo: undefined });
  });

  it('a reply that fails validation fails its request with 502 and is counted', async () => {
    const { client, peer, nextLine } = await connect();
    const pending = request(client);
    const id = (await nextLine()).requestId;
    peer.write(JSON.stringify({ type: TEST_REPLY, requestId: id, ok: false }) + '\n');
    expect((await rejection(pending)).status).toBe(502);
    expect(client.droppedReplies().invalid).toBe(1);
    expect(client.pendingRequestCount()).toBe(0);
  });
});

describe('AgentClient.request settles exactly once', () => {
  it('times out with 504 and forgets the request', async () => {
    const { client } = await connect();
    const started = Date.now();
    expect((await rejection(request(client, {}, { timeoutMs: 40 }))).status).toBe(504);
    expect(Date.now() - started).toBeGreaterThanOrEqual(35);
    expect(client.pendingRequestCount()).toBe(0);
  });

  it('defaults to the spec’s 5 s correlation timeout', () => {
    expect(REQUEST_TIMEOUT_MS).toBe(5000);
  });

  it('an abort rejects with 499, clears the timer and ignores a later reply', async () => {
    const { client, peer, events, nextLine } = await connect();
    const controller = new AbortController();
    const pending = request(client, {}, { signal: controller.signal });
    const id = (await nextLine()).requestId;
    controller.abort();
    expect((await rejection(pending)).status).toBe(499);
    expect(client.pendingRequestCount()).toBe(0);
    peer.write(JSON.stringify({ type: TEST_REPLY, requestId: id, ok: true }) + '\n');
    await delay(20);
    expect(client.droppedReplies().late).toBe(1);
    expect(events).toEqual([]);
  });

  it('an already-aborted signal writes nothing', async () => {
    const { client, lines } = await connect();
    const controller = new AbortController();
    controller.abort();
    expect((await rejection(request(client, {}, { signal: controller.signal }))).status).toBe(499);
    await delay(20);
    expect(lines).toEqual([]);
  });

  it('a disconnect fails every pending request with 503', async () => {
    const { client, peer, nextLine } = await connect();
    const a = request(client);
    await nextLine();
    const b = request(client);
    await nextLine();
    peer.destroy();
    expect((await rejection(a)).status).toBe(503);
    expect((await rejection(b)).status).toBe(503);
    expect(client.pendingRequestCount()).toBe(0);
  });

  it('stop() fails pending requests with 503', async () => {
    const { client, nextLine } = await connect();
    const pending = request(client);
    await nextLine();
    client.stop();
    expect((await rejection(pending)).status).toBe(503);
  });

  it('a request while not authenticated fails with 503 without writing', async () => {
    const c = new AgentClient('127.0.0.1', 1, auth.file);
    expect((await rejection(request(c))).status).toBe(503);
  });

  it('a socket write backlog over 64 KiB fails with 503 without writing', async () => {
    const { client, lines } = await connect();
    const socket = (client as unknown as { socket: net.Socket }).socket;
    Object.defineProperty(socket, 'writableLength', { value: 64 * 1024 + 1, configurable: true });
    expect((await rejection(request(client))).status).toBe(503);
    Object.defineProperty(socket, 'writableLength', { value: 64 * 1024, configurable: true });
    const atLimit = request(client, {}, { timeoutMs: 20 });
    expect((await rejection(atLimit)).status).toBe(504);
    expect(lines).toHaveLength(1);
  });

  it('an unregistered reply type is refused before anything is written', async () => {
    const { client, lines } = await connect();
    await expect(
      client.request({ type: 'x' }, { replyType: 'never_registered', signal: new AbortController().signal }),
    ).rejects.toThrow();
    expect(lines).toEqual([]);
  });
});

describe('byte-bounded framing for registered reply types', () => {
  it('a reply line over its byte ceiling fails its request with 502, measured in UTF-8 bytes', async () => {
    const { client, peer, events, nextLine } = await connect();
    const pending = request(client);
    const id = (await nextLine()).requestId as string;
    const head = JSON.stringify({ type: TEST_REPLY, requestId: id, ok: true, echo: '' }).length;
    // Under the ceiling in UTF-16 code units, over it in bytes ('é' is 2 bytes).
    const echo = 'é'.repeat(MAX_LINE - head - 10);
    const line = JSON.stringify({ type: TEST_REPLY, requestId: id, ok: true, echo });
    expect(line.length).toBeLessThan(MAX_LINE);
    expect(Buffer.byteLength(line + '\n')).toBeGreaterThan(MAX_LINE);
    peer.write(line + '\n');
    peer.write('{"type":"agent_status"}\n');
    expect((await rejection(pending)).status).toBe(502);
    await delay(10);
    expect(client.droppedReplies().oversized).toBe(1);
    expect(events).toEqual([{ type: 'agent_status' }]);
  });

  it('a reply exactly at the ceiling, newline included, is accepted', async () => {
    const { client, peer, nextLine } = await connect();
    const pending = request(client);
    const id = (await nextLine()).requestId as string;
    const head = JSON.stringify({ type: TEST_REPLY, requestId: id, ok: true, echo: '' }).length;
    const line = JSON.stringify({ type: TEST_REPLY, requestId: id, ok: true, echo: 'x'.repeat(MAX_LINE - head - 1) });
    expect(Buffer.byteLength(line + '\n')).toBe(MAX_LINE);
    peer.write(line + '\n');
    await expect(pending).resolves.toMatchObject({ ok: true });
  });

  it('an oversized reply arriving in pieces is failed and discarded before its newline, not retained', async () => {
    const { client, peer, events, nextLine } = await connect();
    const pending = request(client);
    const failed = rejection(pending);
    const id = (await nextLine()).requestId as string;
    peer.write(JSON.stringify({ type: TEST_REPLY, requestId: id, ok: true }).slice(0, -1) + ',"echo":"');
    for (let i = 0; i < 8; i++) {
      peer.write('y'.repeat(MAX_LINE));
      await delay(5);
    }
    expect((await failed).status).toBe(502);
    expect((client as unknown as { buffer: string }).buffer.length).toBeLessThanOrEqual(MAX_LINE);
    peer.write('yyy"}\n{"type":"agent_status"}\n');
    await delay(20);
    expect(events).toEqual([{ type: 'agent_status' }]);
    expect(client.droppedReplies().oversized).toBe(1);
  });

  it('ordinary event lines are not capped', async () => {
    const { peer, events } = await connect();
    const big = { type: 'agent_status', pad: 'z'.repeat(MAX_LINE * 64) };
    peer.write(JSON.stringify(big) + '\n');
    await delay(30);
    expect(events).toEqual([big]);
  });
});

describe('reply type registry', () => {
  it('is shared through globalThis so separately bundled copies of the module agree', () => {
    expect(replyTypeFor(TEST_REPLY)?.maxLineBytes).toBe(MAX_LINE);
    expect(globalThis.__agentReplyTypes?.get(TEST_REPLY)).toBeDefined();
  });

  it('tcp_samples is registered by the agent client itself, with a 256 KiB ceiling', () => {
    expect(replyTypeFor('tcp_samples')?.maxLineBytes).toBe(256 * 1024);
  });
});

describe('Follow Stream correlated transport', () => {
  const query = { connectionId: 'c', c2s: { offset: 0 }, s2c: { offset: 0 } };
  const opts = () => ({ signal: new AbortController().signal, relayPort: 3101 });

  it('accepts one write under real socket backpressure and rejects until drain without resending', async () => {
    const { getDefaultHighWaterMark, setDefaultHighWaterMark } = await import('node:stream');
    const previous = getDefaultHighWaterMark(false);
    setDefaultHighWaterMark(false, 64);
    let connection: Awaited<ReturnType<typeof connect>>;
    try { connection = await connect(); }
    finally { setDefaultHighWaterMark(false, previous); }
    const { client, lines } = connection;
    const socket = (client as unknown as { socket: net.Socket }).socket;
    socket.cork();
    const initial = new AbortController();
    const pending = client.requestStream(query, { ...opts(), signal: initial.signal });
    const failed = rejection(pending);
    expect(socket.writableNeedDrain).toBe(true);
    expect(client.pendingRequestCount()).toBe(1);
    expect((await rejection(client.requestStream(query, opts()))).status).toBe(503);
    initial.abort();
    expect((await failed).status).toBe(499);
    expect((await rejection(client.requestStream(query, opts()))).status).toBe(503);
    const drain = new Promise(resolve => socket.once('drain', resolve));
    socket.uncork();
    await drain;
    const next = client.requestStream(query, opts());
    const settled = rejection(next);
    await vi.waitFor(() => expect(lines).toHaveLength(2));
    expect(lines[0]).toMatchObject({ ...query, type: 'get_stream', relayPort: 3101, requestId: expect.stringMatching(/^[a-f0-9]{32}$/) });
    expect(lines[1].requestId).not.toBe(lines[0].requestId);
    client.stop();
    expect((await settled).status).toBe(503);
  });

  it('drops private replies including forged, malformed, late and oversized lines and resumes on the next event', async () => {
    const { client, peer, events, nextLine } = await connect();
    const pending = rejection(client.requestStream(query, opts()));
    const id = (await nextLine()).requestId;
    const invalid = { type: 'stream_data', requestId: id, connectionId: 'c' };
    peer.write(JSON.stringify({ ...invalid, requestId: '0'.repeat(32) }) + '\n');
    peer.write(JSON.stringify({ ...invalid, requestId: null }) + '\n');
    peer.write(JSON.stringify(invalid) + '\n');
    expect((await pending).status).toBe(502);
    peer.write(JSON.stringify(invalid) + '\n');
    const huge = rejection(client.requestStream(query, opts()));
    const nextId = (await nextLine()).requestId;
    peer.write('{"type":"stream_data","requestId":"' + nextId + '","pad":"');
    peer.write(Buffer.alloc(192 * 1024, 97));
    expect((await huge).status).toBe(502);
    peer.write('"}\n{"type":"agent_status"}\n');
    await vi.waitFor(() => expect(events).toEqual([{ type: 'agent_status' }]));
    expect(client.droppedReplies()).toMatchObject({ unknown: 1, malformed: 1, invalid: 1, late: 1, oversized: 1 });
  });

  const uncorrelatableHeads: [string, (id: string) => string][] = [
    ['no ID in the head', () => '{"type":"stream_data","pad":"'],
    ['a nested ID', id => `{"type":"stream_data","meta":[{"requestId":"${id}"}],"pad":"`],
    ['a reordered mismatched type', id => `{ "requestId" : "${id}", "type" : "tcp_samples", "pad" : "`],
    ['no type in the head', id => `{"requestId":"${id}","pad":"`],
    ['duplicate top-level IDs', id => `{"type":"stream_data","requestId":"${id}","requestI\\u0064":"${'0'.repeat(32)}","pad":"`],
  ];
  it.each(uncorrelatableHeads)('drains oversized replies with %s while both Follow requests remain answerable', async (_, head) => {
    const { client, peer, events, nextLine } = await connect();
    const a = client.requestStream(query, opts()).catch(error => error.status);
    const idA = (await nextLine()).requestId as string;
    const b = client.requestStream({ ...query, connectionId: 'second' }, opts()).catch(error => error.status);
    const idB = (await nextLine()).requestId;
    peer.write(head(idA) + 'p'.repeat(256 * 1024) + '"}\n');
    peer.write(JSON.stringify({ ...followPage, requestId: idB, connectionId: 'second' }) + '\n');
    peer.write(JSON.stringify({ ...followPage, requestId: idA, connectionId: 'c' }) + '\n');

    expect(await b).toMatchObject({ requestId: idB, connectionId: 'second' });
    expect(await a).toMatchObject({ requestId: idA, connectionId: 'c' });
    expect(client.droppedReplies().oversized).toBe(1);
    expect(events).toEqual([]);
  });

  it('fails only the matching Follow request for a reordered oversized reply', async () => {
    const { client, peer, events, nextLine } = await connect();
    const a = rejection(client.requestStream(query, opts()));
    const idA = (await nextLine()).requestId;
    const b = client.requestStream({ ...query, connectionId: 'second' }, opts()).catch(error => error.status);
    const idB = (await nextLine()).requestId;
    peer.write(`{ "requestId" : "${idA}", "type" : "stream_data", "pad" : "`);
    peer.write('p'.repeat(192 * 1024));

    expect((await a).status).toBe(502);
    expect(client.pendingRequestCount()).toBe(1);
    peer.write('"}\n' + JSON.stringify({ ...followPage, requestId: idB, connectionId: 'second' }) + '\n');
    expect(await b).toMatchObject({ requestId: idB, connectionId: 'second' });
    expect(client.droppedReplies().oversized).toBe(1);
    expect(events).toEqual([]);
  });
});

// Inject byte chunks at the same boundary as the authenticated socket data
// callback. This makes exact byte limits and the JSON decoder observable.
describe('ambiguous agent envelopes', () => {
  function receiver() {
    const client = new AgentClient('127.0.0.1', 1);
    const internal = client as unknown as {
      readLines(bytes: Buffer, active: () => boolean): void;
      requests: { add(id: string, type: string, ms: number, signal: AbortSignal): Promise<unknown> };
    };
    const event = vi.fn();
    client.on('event', event);
    const id = 'a'.repeat(32);
    const pending = () => internal.requests.add(id, 'stream_data', 5000, new AbortController().signal).catch(error => error.status);
    const feed = (line: string) => internal.readLines(Buffer.from(line), () => true);
    return { client, event, id, pending, feed };
  }

  it('rejects duplicate top-level tags in either order, including escaped keys and a private middle tag', () => {
    const { event, feed } = receiver();
    for (const line of [
      '{"type":"stream_data","private":"masked-page","type":"agent_status"}',
      '{"type":"agent_status","type":"stream_data","type":"agent_status"}',
      '{"type":"stream_data","t\\u0079pe":"agent_status"}',
      '{ "marker":1,"type":"stream_data","type":"agent_status"}',
      // An escaped quote then a bracket inside a value must not hide the second tag.
      '{"note":"\\"[","type":"stream_data","type":"agent_status"}',
    ]) feed(line + '\n');
    const legitimate = { type: 'agent_status', nested: [{ type: 'sample', text: 'a "type" marker' }] };
    feed(JSON.stringify(legitimate) + '\n');
    expect(event.mock.calls).toEqual([[legitimate]]);
  });

  it('rejects an oversized ordinary-prefix/private-suffix envelope before JSON decoding', async () => {
    const { client, event, id, pending, feed } = receiver();
    const parse = vi.spyOn(JSON, 'parse');
    try {
      const result = pending();
      feed('{"type":"agent_status","requestId":"' + id + '","pad":"' + 'x'.repeat(192 * 1024) + '","type":"stream_data"}\n');
      expect(parse.mock.calls.some(([raw]) => raw.length >= 192 * 1024)).toBe(false);
      expect(client.pendingRequestCount()).toBe(1);
      feed(JSON.stringify({ ...followPage, requestId: id }) + '\n');
      expect(await result).toMatchObject({ type: 'stream_data', requestId: id });
      expect(event).not.toHaveBeenCalled();
    } finally { parse.mockRestore(); client.stop(); }
  });

  it('preserves an ordinary 16 MiB event including LF and drains an ordinary one byte over', () => {
    const { event, feed } = receiver();
    const head = '{"type":"agent_status","pad":"';
    const end = '"}\n';
    const pad = 'p'.repeat(16 * 1024 * 1024 - head.length - end.length);
    feed(head + pad + end);
    expect(event).toHaveBeenCalledTimes(1);
    expect(event.mock.calls[0][0].pad.length).toBe(pad.length);
    feed(head + pad + 'x' + end + '{"type":"agent_status"}\n');
    expect(event).toHaveBeenCalledTimes(2);
    expect(event.mock.calls[1]).toEqual([{ type: 'agent_status' }]);
  });
});
