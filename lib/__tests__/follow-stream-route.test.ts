import http from 'node:http';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { middleware } from '@/middleware';
import { POST as control } from '@/app/api/control/route';
import { isDecryptedPayloadAllowed } from '../decrypted-payload-gate';
import { isStreamContentAllowed } from '../stream-content-gate';
import { FollowAdmission } from '../follow-stream-admission';
import { buildFollowStreamResponse } from '../follow-stream-response';
import { followPage, unavailableFollowReply } from './helpers/follow-stream-fixtures';
import type { FollowDirectionPage, FollowRequest, FollowResponse } from '../types';

const page: FollowResponse = JSON.parse(readFileSync(join(__dirname, 'fixtures/stream-data-samples.jsonl'), 'utf8').split('\n')[0]);
const query: FollowRequest = { connectionId: 'c', c2s: { offset: 0 }, s2c: { offset: 0 } };
const respond = async (input: FollowRequest, _options: { signal: AbortSignal; relayPort: number }) =>
  ({ ...page, connectionId: input.connectionId });
const agent = { requestStream: vi.fn(respond) };
let server: http.Server;
let admission: FollowAdmission;
let port: number;
let prepare: ((req: http.IncomingMessage, res: http.ServerResponse) => void) | undefined;
const clients: http.ClientRequest[] = [];

beforeEach(async () => {
  admission = new FollowAdmission();
  agent.requestStream.mockReset().mockImplementation(respond);
  prepare = undefined;
  server = http.createServer((req, res) => {
    prepare?.(req, res);
    void buildFollowStreamResponse(req, res, { agent, admission });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  port = (server.address() as AddressInfo).port;
});
afterEach(async () => {
  for (const client of clients.splice(0)) client.destroy();
  server.closeAllConnections();
  await new Promise<void>(resolve => server.close(() => resolve()));
});

function send(body = JSON.stringify(query), headers: http.OutgoingHttpHeaders = {}, method = 'POST') {
  return new Promise<{ status: number; body: string; headers: http.IncomingHttpHeaders }>((resolve, reject) => {
    const client = http.request({ hostname: '127.0.0.1', port, path: '/api/follow-stream', method,
      headers: { 'Content-Type': 'application/json', ...headers } }, res => {
      const chunks: Buffer[] = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode!, body: Buffer.concat(chunks).toString(), headers: res.headers }));
      res.on('error', reject);
    });
    client.on('error', reject);
    client.end(body);
  });
}

it('applies the same transport predicate as decrypted payload and inherits the Host middleware', () => {
  for (const value of [undefined, 'true', 'false', '', 'TRUE']) {
    const request = new NextRequest('http://localhost/api/follow-stream', {
      headers: value === undefined ? { host: 'localhost' } : { host: 'localhost', 'x-mtls-verified': value },
    });
    expect(isStreamContentAllowed(request)).toBe(value === undefined || value === 'true');
    expect(isStreamContentAllowed(request)).toBe(isDecryptedPayloadAllowed(request));
    expect(middleware(request).status).toBe(200);
  }
  expect(middleware(new NextRequest('http://localhost/api/follow-stream', { headers: { host: 'foreign.example' } })).status).toBe(421);
});

it('uses the same NextRequest origin as /api/control on the loopback listener', async () => {
  for (const host of ['localhost', '127.0.0.1']) {
    for (const verified of [false, true]) {
      const scheme = verified ? 'https' : 'http';
      for (const origin of [undefined, scheme + '://' + host + ':' + port, 'https://localhost:8443', 'http://invalid.test']) {
        const headers: Record<string, string> = { host: host + ':' + port, 'content-type': 'application/json' };
        if (verified) Object.assign(headers, { 'x-mtls-verified': 'true', 'x-forwarded-proto': 'https' });
        if (origin) headers.origin = origin;
        const reference = await control(new NextRequest(scheme + '://127.0.0.1:' + port + '/api/control', {
          method: 'POST', headers, body: '{"type":"unused_for_parity"}',
        }));
        expect((await send(undefined, headers)).status).toBe(reference.status === 403 ? 403 : 200);
      }
    }
  }
  expect((await send(undefined, { origin: 'https://localhost:' + port, 'x-forwarded-proto': 'https' })).status).toBe(403);
});

it('checks method, origin and content access before reading JSON or contacting the agent', async () => {
  for (const [headers, method, status] of [
    [{ 'sec-fetch-site': 'cross-site' }, 'PUT', 405],
    [{ 'sec-fetch-site': 'cross-site' }, 'POST', 403],
    [{ 'sec-fetch-site': 'same-site' }, 'POST', 403],
    [{ 'x-mtls-verified': 'false' }, 'POST', 403],
    [{ host: 'localhost:123/ignored' }, 'POST', 403],
    [{ 'content-type': 'text/plain' }, 'POST', 400],
  ] as [http.OutgoingHttpHeaders, string, number][]) {
    const reply = await send('!'.repeat(4096), headers, method);
    expect(reply.status).toBe(status);
    expect(reply.headers['cache-control']).toBe('no-store');
    expect(Buffer.byteLength(reply.body)).toBeLessThanOrEqual(256);
  }
  // Node rejects an array-valued Host in http.request before sending it.
  // Model the raw duplicate field as received, before the route guard runs.
  prepare = req => { req.rawHeaders.push('Host', 'localhost'); };
  expect((await send('!'.repeat(4096))).status).toBe(403);
  expect(agent.requestStream).not.toHaveBeenCalled();
});

it('bounds streamed and declared bytes, allows the exact limit, and forwards only validated fields and the socket port', async () => {
  const body = JSON.stringify({ ...query, relayPort: 1, requestId: 'forged' });
  expect((await send(body.padEnd(2048))).status).toBe(200);
  expect(agent.requestStream).toHaveBeenCalledExactlyOnceWith(query, { signal: expect.any(AbortSignal), relayPort: port });
  for (const headers of [{}, { 'transfer-encoding': 'chunked' }]) {
    expect((await send(body.padEnd(2049), headers)).status).toBe(413);
  }
  expect(agent.requestStream).toHaveBeenCalledTimes(1);
});

it('rejects malformed JSON and queries outside their byte, integer or generation bounds', async () => {
  expect((await send('{')).status).toBe(400);
  for (const patch of [
    { connectionId: '' }, { connectionId: 'a'.repeat(129) }, { connectionId: '€'.repeat(43) },
    { c2s: {} }, { c2s: { offset: -1 } }, { s2c: { offset: 262145 } }, { turnsFrom: 4097 },
    { turnsFrom: 0.2 }, { turnsFrom: 2 ** 53 }, { generation: '00000000feedbeef:01' },
    { generation: '00000000feedbeef:18446744073709551616' },
  ]) expect((await send(JSON.stringify({ ...query, ...patch }))).status).toBe(400);
  expect(agent.requestStream).not.toHaveBeenCalled();
  agent.requestStream.mockImplementationOnce(async input => unavailableFollowReply(input));
  expect((await send(JSON.stringify({ ...query, connectionId: 'a'.repeat(128), turnsFrom: 4096,
    c2s: { offset: 262144 }, generation: '00000000feedbeef:18446744073709551615' }))).status).toBe(200);
});

it('checks the actual port after body validation and before admission', async () => {
  prepare = req => { Object.defineProperty(req.socket, 'localPort', { value: undefined }); };
  expect((await send('{}')).status).toBe(400);
  expect((await send()).status).toBe(503);
  expect(agent.requestStream).not.toHaveBeenCalled();
  expect(admission.inFlight()).toBe(0);
});

it('rejects overload before forwarding and keeps one slot per connection', async () => {
  let release!: () => void;
  const barrier = new Promise<void>(r => { release = r; });
  agent.requestStream.mockImplementation(async (input, options) => { await barrier; return respond(input, options); });
  // KAN-359: count each reply as it lands, and free the four slots only
  // once the other sixteen have been turned away. A request that reached
  // admission after release() would be admitted, not rejected.
  let rejected = 0;
  const inFlight = Array.from({ length: 20 }, (_, i) =>
    send(JSON.stringify({ ...query, connectionId: String(i) })).then(reply => {
      if (reply.status === 429) rejected += 1;
      return reply;
    }));
  await vi.waitFor(() => expect(agent.requestStream).toHaveBeenCalledTimes(4));
  expect(admission.reservedBytes()).toBe(786432);
  expect((await send(JSON.stringify(agent.requestStream.mock.calls[0][0]))).status).toBe(429);
  await vi.waitFor(() => expect(rejected).toBe(16));
  release();
  const replies = await Promise.all(inFlight);
  expect(replies.filter(r => r.status === 429)).toHaveLength(16);
  expect(admission.reservedBytes()).toBe(0);
});

it('uses fixed errors for busy, unavailable, mismatched and failed replies', async () => {
  for (const [patch, status] of [[{ busy: true }, 503], [{ unavailable: 'relay_port_mismatch' }, 503],
    [{ connectionId: 'secret' }, 502]] as const) {
    agent.requestStream.mockResolvedValueOnce({ ...unavailableFollowReply(query), ...patch });
    const result = await send();
    expect(result.status).toBe(status);
    expect(result.body).not.toMatch(/secret|base64|requestId/i);
    expect(Buffer.byteLength(result.body)).toBeLessThanOrEqual(256);
  }
  agent.requestStream.mockRejectedValueOnce(new Error('secret'));
  expect((await send()).body).not.toContain('secret');
});

it.each([
  ['disabled', { enabled: false }], ['missing', { found: false }],
  ['stale', { stale: true }], ['busy', { busy: true }],
  ['unavailable', { unavailable: 'relay_port_mismatch' }],
] as const)('rejects content attached to a %s status at the HTTP boundary', async (_name, status) => {
  const reply = unavailableFollowReply(query, status);
  reply.directions.serverToClient = followPage('private fixture');
  agent.requestStream.mockResolvedValueOnce(reply);
  expect(await send()).toMatchObject({ status: 502, body: '{"error":"invalid_agent_reply"}' });
});

it.each([
  ['pending', { classification: 'pending' }],
  ['initial TLS', { classification: 'tls', tlsFrom: null }],
  ['zero TLS boundary', { classification: 'tls', tlsFrom: 0 }],
  ['crossing an upgrade', { classification: 'tls', tlsFrom: 2 }],
  ['past the stored head', { storedBytes: 2 }],
  ['unmasked claimed bytes', { redactedRanges: [{ start: 2, len: 2, reason: 'credential' }] }],
] satisfies [string, Partial<FollowDirectionPage>][])('rejects a page with %s before HTTP serialization', async (_name, fields) => {
  agent.requestStream.mockResolvedValueOnce({
    ...page, connectionId: query.connectionId,
    directions: { clientToServer: followPage(), serverToClient: followPage('private fixture', 0, fields) },
  });
  expect(await send()).toMatchObject({ status: 502, body: '{"error":"invalid_agent_reply"}' });
});

it.each([
  { generation: '000000000000beef:2' }, { turnsFrom: 2 }, { c2s: { offset: 2 } }, { s2c: { offset: 2 } },
])('rejects content for a different requested generation or cursor (%j)', async mismatch => {
  expect(await send(JSON.stringify({ ...query, ...mismatch }))).toMatchObject({ status: 502, body: '{"error":"invalid_agent_reply"}' });
});

it('rejects turn metadata on a content-free reply', async () => {
  agent.requestStream.mockResolvedValueOnce(unavailableFollowReply(query, { lastTurn: page.lastTurn }));
  expect(await send()).toMatchObject({ status: 502, body: '{"error":"invalid_agent_reply"}' });
});

it('accepts the empty status envelopes and the stale generation on a nonzero continuation', async () => {
  const continuation = { ...query, c2s: { offset: 4 }, turnsFrom: 3, generation: '000000000000beef:2' };
  for (const fields of [{ enabled: false }, {}, { stale: true, found: true, generation: page.generation }]) {
    const reply = unavailableFollowReply(continuation, fields);
    agent.requestStream.mockResolvedValueOnce(reply);
    const response = await send(JSON.stringify(continuation));
    expect(response.status).toBe(200);
    expect(JSON.parse(response.body)).toEqual(reply);
  }
});

it('accepts a masked prefix ending at the TLS upgrade and a mapped unknown enum', async () => {
  const offset = 2;
  const prefix = followPage('a***', offset, {
    classification: 'tls', tlsFrom: 6, redactedRanges: [{ start: 3, len: 3, reason: 'unknown' }],
  });
  const reply = { ...page, connectionId: query.connectionId,
    directions: { clientToServer: followPage('visible', 0, { classification: 'unknown' }), serverToClient: prefix } };
  agent.requestStream.mockResolvedValueOnce(reply);
  const response = await send(JSON.stringify({ ...query, s2c: { offset } }));
  expect(response.status).toBe(200);
  expect(JSON.parse(response.body).directions).toEqual(reply.directions);
});

it('holds four fast replies through real HTTP backpressure until finish, cancellation or the deadline', async () => {
  const transports: http.ServerResponse[] = [];
  prepare = (req, res) => {
    if (req.headers['x-test-hold'] !== 'yes') return;
    transports.push(res);
    // Keep the real socket corked so the OS cannot absorb the whole response.
    req.socket.cork();
  };
  agent.requestStream.mockImplementation(async (input, options) => {
    const reply = await respond(input, options);
    const direction = followPage(new Uint8Array(32768));
    return { ...reply, directions: { clientToServer: direction, serverToClient: direction } };
  });
  for (let i = 0; i < 4; i++) {
    const client = http.request({ host: '127.0.0.1', port, method: 'POST',
      headers: { 'content-type': 'application/json', 'x-test-hold': 'yes' } });
    client.on('error', () => {});
    client.on('response', res => res.pause());
    clients.push(client);
    client.end(JSON.stringify({ ...query, connectionId: String(i) }));
  }
  await vi.waitFor(() => expect(transports.filter(r => r.writableNeedDrain)).toHaveLength(4));
  expect(admission.reservedBytes()).toBe(786432);
  expect((await send()).status).toBe(429);
  const finished = once(transports[0], 'finish');
  transports[0].socket!.uncork();
  await finished;
  expect((await send()).status).toBe(200);
  clients[1].destroy();
  await vi.waitFor(() => expect(admission.inFlight()).toBe(2));
  await vi.waitFor(() => expect(admission.inFlight()).toBe(0), { timeout: 12000, interval: 100 });
  expect(transports[2].destroyed).toBe(true);
  expect(transports[2].writableFinished).toBe(false);
}, 15000);
