import { IncomingMessage, ServerResponse } from 'node:http';
import type { Socket } from 'node:net';
import { Duplex } from 'node:stream';
import { expect, it } from 'vitest';
import { buildFollowStreamResponse } from '../follow-stream-response';
import { FollowAdmission } from '../follow-stream-admission';
import type { FollowDirectionPage, FollowRequest, FollowResponse } from '../types';
import { followPage, followReply, unavailableFollowReply } from './helpers/follow-stream-fixtures';

const query: FollowRequest = { connectionId: 'c', c2s: { offset: 0 }, s2c: { offset: 0 } };

// Exercise Node's actual HTTP serializer without requiring a listening socket.
// The separate route suite covers real network admission/backpressure behavior.
async function serialized(reply: FollowResponse, input = query) {
  const chunks: Buffer[] = [];
  const socket = new Duplex({
    read() {},
    write(chunk, _encoding, done) { chunks.push(Buffer.from(chunk)); done(); },
  });
  Object.defineProperty(socket, 'localPort', { value: 3000 });
  const request = new IncomingMessage(socket as Socket);
  request.method = 'POST';
  request.complete = true;
  request.rawHeaders = ['Host', '127.0.0.1:3000', 'Content-Type', 'application/json'];
  request.push(Buffer.from(JSON.stringify(input)));
  request.push(null);
  const response = new ServerResponse(request);
  response.assignSocket(socket as Socket);
  try {
    await buildFollowStreamResponse(request, response, {
      agent: { requestStream: async () => reply }, admission: new FollowAdmission(),
    });
    return { status: response.statusCode, wire: Buffer.concat(chunks).toString('utf8') };
  } finally { socket.destroy(); }
}

it.each([
  { enabled: false }, { found: false }, { stale: true }, { busy: true }, { unavailable: 'relay_port_mismatch' },
] satisfies Partial<FollowResponse>[])('serializes only the fixed 502 for content on a terminal envelope: %j', async status => {
  const reply = unavailableFollowReply(query, status);
  reply.directions.clientToServer = followPage('private fixture');
  const result = await serialized(reply);
  expect(result.status).toBe(502);
  expect(result.wire.split('\r\n\r\n')[1]).toBe('{"error":"invalid_agent_reply"}');
});

it.each([
  { classification: 'pending' }, { classification: 'tls' }, { classification: 'tls', tlsFrom: 2 },
  { redactedRanges: [{ start: 1, len: 2, reason: 'credential' }] },
] satisfies Partial<FollowDirectionPage>[])('rejects contradictory direction bytes before HTTP serialization: %j', async fields => {
  const reply = followReply(query, { directions: {
    clientToServer: followPage('private fixture', 0, fields), serverToClient: followPage(),
  } });
  const result = await serialized(reply);
  expect(result.status).toBe(502);
  expect(result.wire.split('\r\n\r\n')[1]).toBe('{"error":"invalid_agent_reply"}');
});

it('serializes a safe masked upgrade prefix and a valid unknown classification', async () => {
  const reply = followReply(query, { directions: {
    clientToServer: followPage('a**', 0, { classification: 'tls', tlsFrom: 3,
      redactedRanges: [{ start: 1, len: 2, reason: 'unknown' }] }),
    serverToClient: followPage('visible', 0, { classification: 'unknown' }),
  } });
  const result = await serialized(reply);
  expect(result.status).toBe(200);
  expect(JSON.parse(result.wire.split('\r\n\r\n')[1])).toEqual(reply);
});
