import type { IncomingMessage, ServerResponse } from 'node:http';
import { NextRequest } from 'next/server';
import { getAgentClient } from './agent-client-singleton';
import { followCleartextEnd } from './agent-mapping';
import { AgentRequestError } from './agent-request';
import { getFollowAdmission, type FollowAdmission } from './follow-stream-admission';
import { rejectIfCrossSite } from './same-origin';
import { isStreamContentAllowed } from './stream-content-gate';
import { FOLLOW_LIMITS, type FollowDirectionPage, type FollowRequest, type FollowResponse } from './types';
import { rejectUnlessRelayCallerNode } from './relay-auth/guard';

export interface FollowRouteDeps {
  agent?: { requestStream(input: FollowRequest, options: { signal: AbortSignal; relayPort: number }): Promise<FollowResponse> };
  admission?: FollowAdmission;
}

const MAX_BODY_BYTES = 2048;
const WRITE_DEADLINE_MS = 10_000;
const ERRORS = {
  400: 'invalid_request', 403: 'forbidden', 405: 'method_not_allowed', 413: 'request_too_large',
  429: 'busy', 502: 'invalid_agent_reply', 503: 'agent_unavailable', 504: 'agent_timeout',
} as const;
type ErrorStatus = keyof typeof ERRORS;

function sendError(res: ServerResponse, status: ErrorStatus, code: string = ERRORS[status]): void {
  if (res.destroyed || res.headersSent) return;
  if (status === 405) res.setHeader('Allow', 'POST');
  if (status === 413) res.setHeader('Connection', 'close');
  res.statusCode = status;
  res.end(JSON.stringify({ error: code }));
}

function guardedRequest(req: IncomingMessage): NextRequest | null {
  const headers = new Headers();
  try {
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      headers.append(req.rawHeaders[i], req.rawHeaders[i + 1]);
    }
    const host = headers.get('host');
    // Headers.append makes duplicate Host fields comma-separated, including
    // duplicates that IncomingMessage.headers.host would silently discard.
    if (!host || !/^(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::[0-9]+)?$/i.test(host)) return null;
    new URL('http://' + host); // NOSONAR: parses the Host header only, to reject invalid IPv6 or out-of-range ports; nothing is fetched
    // next start/dev both bind to 127.0.0.1. Next's App Router initURL uses
    // that configured listener host/port. Only Caddy sets the verified marker
    // on the supported proxy path; direct access uses the socket protocol.
    const encrypted = (req.socket as { encrypted?: boolean }).encrypted;
    const https = encrypted || (headers.get('x-mtls-verified') === 'true' && headers.get('x-forwarded-proto') === 'https');
    const port = req.socket.localPort;
    const authority = Number.isInteger(port) && port! > 0 && port! <= 65535 ? '127.0.0.1:' + port : '127.0.0.1';
    return new NextRequest((https ? 'https://' : 'http://') + authority + '/api/follow-stream', { method: 'POST', headers });
  } catch {
    return null;
  }
}

/** Count streamed bytes before copying any part of a chunk into the body. */
async function readBody(req: IncomingMessage): Promise<string | null> {
  if (Number(req.headers['content-length']) > MAX_BODY_BYTES) return null;
  const body = Buffer.allocUnsafe(MAX_BODY_BYTES);
  let length = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    if (!Buffer.isBuffer(chunk) || chunk.length > MAX_BODY_BYTES - length) return null;
    chunk.copy(body, length);
    length += chunk.length;
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(body.subarray(0, length));
}

function bounded(value: unknown, max: number): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= max;
}

function parseQuery(body: string): FollowRequest | null {
  const w = JSON.parse(body);
  if (!w || typeof w.connectionId !== 'string' || !w.connectionId.length ||
      Buffer.byteLength(w.connectionId) > FOLLOW_LIMITS.connectionIdBytes) return null;
  if (!bounded(w.c2s?.offset, FOLLOW_LIMITS.directionBytes) || !bounded(w.s2c?.offset, FOLLOW_LIMITS.directionBytes)) return null;
  if (w.turnsFrom !== undefined && !bounded(w.turnsFrom, FOLLOW_LIMITS.flowTurns)) return null;
  if (w.generation !== undefined) {
    if (typeof w.generation !== 'string' || !/^[a-f0-9]{16}:(?:0|[1-9][0-9]{0,19})$/.test(w.generation) ||
        BigInt(w.generation.slice(17)) > BigInt('18446744073709551615')) return null;
  }
  return {
    connectionId: w.connectionId, c2s: { offset: w.c2s.offset }, s2c: { offset: w.s2c.offset },
    ...(w.generation !== undefined && { generation: w.generation }),
    ...(w.turnsFrom !== undefined && { turnsFrom: w.turnsFrom }),
  };
}

function isEmptyStatusPage(page: FollowDirectionPage): boolean {
  return page.classification === 'pending' && page.tlsFrom === null &&
    page.offset === 0 && page.nextOffset === 0 && page.dataBase64 === '' &&
    page.storedBytes === 0 && page.seenBytes === 0 && page.conflictingOverlapBytes === 0 &&
    page.stoppedReason === null && page.gaps.length === 0 && page.redactedRanges.length === 0;
}

function validStatusReply(reply: FollowResponse, query: FollowRequest): boolean {
  if (!isEmptyStatusPage(reply.directions.clientToServer) || !isEmptyStatusPage(reply.directions.serverToClient) ||
      reply.turns.length || reply.lastTurn !== null || reply.turnsNext !== null ||
      reply.flowStartCaptured || reply.closed || reply.clientIsLocal !== null) return false;
  if (reply.stale) {
    return reply.enabled && reply.found && !reply.busy && !reply.unavailable &&
      reply.generation !== null && query.generation !== undefined && reply.generation !== query.generation;
  }
  if (reply.busy || reply.unavailable) {
    if (!reply.enabled || (reply.busy && reply.unavailable)) return false;
  }
  return !reply.found && reply.generation === null;
}

function validContentPage(page: FollowDirectionPage, requestedOffset: number): boolean {
  if (page.offset !== requestedOffset) return false;
  // An empty probe may legitimately start beyond the current emission horizon.
  if (page.dataBase64 && page.nextOffset > Math.min(page.storedBytes, followCleartextEnd(page))) return false;
  if (page.redactedRanges.length === 0) return true;

  // The mapper bounded and clipped all ranges and the encoded page. Check
  // their union so even repeated or overlapping ranges inspect each byte once.
  const bytes = Buffer.from(page.dataBase64, 'base64');
  try {
    const ranges = [...page.redactedRanges].sort((a, b) => a.start - b.start);
    let checkedUntil = page.offset;
    for (const { start, len } of ranges) {
      const end = start + len;
      for (let i = Math.max(start, checkedUntil); i < end; i++) {
        if (bytes[i - page.offset] !== 0x2a) return false;
      }
      checkedUntil = Math.max(checkedUntil, end);
    }
    return true;
  } finally {
    bytes.fill(0);
  }
}

function replyMatchesRequest(reply: FollowResponse, query: FollowRequest): boolean {
  if (reply.connectionId !== query.connectionId || reply.turnsFrom !== (query.turnsFrom ?? 0)) return false;
  if (!reply.enabled || !reply.found || reply.stale || reply.busy || reply.unavailable) return validStatusReply(reply, query);
  return reply.generation !== null && (query.generation === undefined || query.generation === reply.generation) &&
    validContentPage(reply.directions.clientToServer, query.c2s.offset) &&
    validContentPage(reply.directions.serverToClient, query.s2c.offset);
}

function writeReply(res: ServerResponse, reply: FollowResponse, query: FollowRequest, end: () => void): void {
  if (!replyMatchesRequest(reply, query)) return sendError(res, 502);
  if (reply.busy) return sendError(res, 503, 'busy');
  if (reply.unavailable) return sendError(res, 503, reply.unavailable === 'relay_port_mismatch' ? 'relay_port_mismatch' : 'agent_unavailable');
  // Only the already-validated and bounded fields are serialized. Hand the
  // one serialized body to Node and retain no copy in a drain callback.
  const payload = JSON.stringify(reply);
  const length = Buffer.byteLength(payload);
  if (length > FOLLOW_LIMITS.lineBytes) return sendError(res, 502);
  res.setHeader('Content-Length', length);
  if (res.write(payload)) end();
  else res.once('drain', end);
}

export async function buildFollowStreamResponse(req: IncomingMessage, res: ServerResponse, deps: FollowRouteDeps = {}): Promise<void> {
  // KAN-105: caller authentication first, before any body, agent or stream.
  if (rejectUnlessRelayCallerNode(req, res)) return;
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  if (req.method !== 'POST') return sendError(res, 405);
  const request = guardedRequest(req);
  if (!request || rejectIfCrossSite(request) || !isStreamContentAllowed(request)) return sendError(res, 403);
  if (request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json') return sendError(res, 400);
  let query: FollowRequest | null;
  try {
    const body = await readBody(req);
    if (body === null) return sendError(res, 413);
    query = parseQuery(body);
  } catch {
    return sendError(res, 400);
  }
  if (!query) return sendError(res, 400);
  const relayPort = req.socket.localPort;
  if (!bounded(relayPort, 65535) || relayPort === 0) return sendError(res, 503);
  if (res.destroyed || req.aborted) return;
  const lease = (deps.admission ?? getFollowAdmission()).tryAcquire(query.connectionId);
  if (!lease) return sendError(res, 429);

  const controller = new AbortController();
  let deadline: NodeJS.Timeout | undefined;
  const end = () => { res.end(); };
  const finished = new Promise<void>(resolve => {
    const finalize = () => {
      req.off('aborted', finalize);
      res.off('finish', finalize);
      res.off('close', finalize);
      res.off('error', finalize);
      res.off('drain', end);
      clearTimeout(deadline);
      controller.abort();
      lease.release();
      resolve();
    };
    req.once('aborted', finalize);
    res.once('finish', finalize);
    res.once('close', finalize);
    res.once('error', finalize);
  });
  const startDeadline = () => {
    deadline = setTimeout(() => res.destroy(), WRITE_DEADLINE_MS);
  };
  try {
    const reply = await (deps.agent ?? getAgentClient()).requestStream(query, { signal: controller.signal, relayPort });
    if (!controller.signal.aborted) {
      startDeadline();
      writeReply(res, reply, query, end);
    }
  } catch (error) {
    if (!controller.signal.aborted) {
      if (!deadline) startDeadline();
      if (res.headersSent) res.destroy();
      else if (AgentRequestError.is(error) && error.status !== 499) sendError(res, error.status);
      else sendError(res, 502);
    }
  }
  await finished;
}
