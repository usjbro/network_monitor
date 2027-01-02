import { EventEmitter } from 'node:events';
import net from 'node:net';
import { readAgentToken, resolveAgentTokenPath } from './agent-auth';
import { isAgentAuthenticatedMessage, mapStreamData } from './agent-mapping';
import {
  AgentRequestError,
  MAX_AGENT_WRITE_BACKLOG,
  PendingRequests,
  REPLY_HEAD_BYTES,
  REQUEST_TIMEOUT_MS,
  newRequestId,
  replyTypeFor,
  registerReplyType,
  type DropReason,
} from './agent-request';
import './tcp-samples-reply';
import { FinalizedFiles } from './captures/finalized';
import { FOLLOW_LIMITS, type AgentAuthenticateMessage, type CaptureFileFinalized, type FollowRequest, type FollowResponse, type MeasurementControl, type ScanControl, type SecurityControl } from './types';

const RECONNECT_DELAY_MS = 2000;

// Includes LF. The largest checked-in ordinary wire fixture is 4,156
// bytes. Allow larger packet and aggregate events an independent budget.
export const MAX_EVENT_LINE_BYTES = 16 * 1024 * 1024;
registerReplyType({ type: 'stream_data', maxLineBytes: FOLLOW_LIMITS.lineBytes, validate: mapStreamData });

const COMPACT_TYPE = /^\{"type":"([a-z0-9_]+)"/;

/** JSON.parse keeps the last duplicate key. Check the discriminator on raw
 * bytes first, including JSON-escaped keys. Nested type fields are ordinary
 * data. The common compact envelope needs only two native buffer searches. */
function hasDuplicateType(bytes: Buffer, compactType: string | undefined): boolean {
  if (compactType && bytes.indexOf('"type"', 2) < 0 && !bytes.includes(92)) return false;
  let depth = 0;
  let seen = false;
  let i = 0;
  while (i < bytes.length) {
    const byte = bytes[i];
    i++;
    if (byte === 123 || byte === 91) { depth++; continue; }
    if (byte === 125 || byte === 93) { depth--; continue; }
    if (byte !== 34) continue;
    const start = i;
    const end = jsonStringEnd(bytes, start);
    i = end + 1;
    // Four letters, each at most six bytes as a JSON Unicode escape.
    if (depth !== 1 || end - start < 4 || end - start > 24) continue;
    let next = end + 1;
    while ([9, 10, 13, 32].includes(bytes[next])) next++;
    if (bytes[next] !== 58) continue;
    const key = bytes.toString('latin1', start, end).replace(/\\u([\da-fA-F]{4})/g,
      (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
    if (key !== 'type') continue;
    if (seen) return true;
    seen = true;
  }
  return false;
}

/** Index of the quote that closes a JSON string whose body starts at
 * `start`, skipping escapes; past the end when the string is unterminated. */
function jsonStringEnd(bytes: Buffer, start: number): number {
  let i = start;
  while (i < bytes.length && bytes[i] !== 34) i += bytes[i] === 92 ? 2 : 1;
  return i;
}

export class AgentClient extends EventEmitter {
  private host: string;
  private port: number;
  private socket: net.Socket | null = null;
  private buffer = Buffer.alloc(0);
  private used = 0;
  private lineType: string | undefined;
  private waitingForDrain = false;
  private stopped = false;
  private reconnectTimer: NodeJS.Timeout | null = null;

  private authenticated = false;
  private authTimer: NodeJS.Timeout | null = null;
  private lastDiagnostic: 'credential' | 'handshake' | null = null;
  // JAM-18: the latest io_series_status from the agent on the current
  // connection, so a browser tab that subscribes later still learns the
  // shared IO graph series set (the agent only sends it on change and on
  // connect). One message; cleared on disconnect, so it is never stale.
  private ioSeriesStatus: unknown = undefined;
  // KAN-314: likewise the latest capture_config. The agent sends it on change
  // and on connect, no longer every tick.
  private captureConfig: unknown = undefined;
  // KAN-314: and the latest delivery_status (this relay's own losses at the
  // agent, cumulative on the connection), so a tab that opens later counts
  // only the losses after it opened.
  private deliveryStatus: unknown = undefined;
  // KAN-402: and the latest scan_policy_status, which the agent sends only
  // on connect and after a reload.
  private scanPolicyStatus: unknown = undefined;
  // KAN-327 stage 3: this agent session's finalized capture files, for the
  // handover route. Cleared on every new authentication.
  private finalized = new FinalizedFiles();
  // KAN-129: requests awaiting a correlated reply (lib/agent-request.ts).
  private requests = new PendingRequests();
  // Set while dropping the rest of an over-ceiling reply line.
  private discardingLine = false;

  constructor(host: string, port: number, private tokenPath?: string) {
    super();
    this.host = host;
    this.port = port;
  }

  start(): void {
    this.stopped = false;
    this.connect();
  }

  private diagnostic(reason: 'credential' | 'handshake'): void {
    if (this.lastDiagnostic === reason) return;
    this.lastDiagnostic = reason;
    console.warn(`capture-agent: ${reason === 'credential' ? 'credential unavailable or unsafe' : 'authentication failed or timed out'}`);
  }

  private scheduleReconnect(): void {
    if (this.stopped || this.reconnectTimer) return;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, RECONNECT_DELAY_MS);
  }

  private connect(): void {
    if (this.stopped || this.socket) return;
    let token: string;
    try { token = readAgentToken(this.tokenPath ?? resolveAgentTokenPath()); }
    catch {
      this.diagnostic('credential');
      this.emit('status', { connected: false });
      this.scheduleReconnect();
      return;
    }
    const socket = net.createConnection({ host: this.host, port: this.port });
    this.socket = socket;
    let handled = false;
    let ackBuffer = Buffer.alloc(0);
    const active = () => !this.stopped && this.socket === socket && !handled;
    const disconnect = () => {
      if (!active()) return;
      handled = true;
      if (!this.authenticated) this.diagnostic('handshake');
      this.authenticated = false;
      this.ioSeriesStatus = undefined;
      this.captureConfig = undefined;
      this.deliveryStatus = undefined;
      this.scanPolicyStatus = undefined;
      this.resetLine();
      this.waitingForDrain = false;
      this.discardingLine = false;
      this.requests.failAll(503, 'agent disconnected');
      ackBuffer.fill(0);
      if (this.authTimer) clearTimeout(this.authTimer);
      this.authTimer = null;
      this.socket = null;
      socket.destroy();
      this.emit('status', { connected: false });
      this.scheduleReconnect();
    };
    socket.once('connect', () => {
      if (!active()) return;
      const message: AgentAuthenticateMessage = { type: 'authenticate', token };
      socket.write(JSON.stringify(message) + '\n');
      token = '';
      this.authTimer = setTimeout(disconnect, 5000);
    });
    socket.on('data', (chunk: Buffer) => {
      if (!active()) return;
      if (!this.authenticated) {
        const newline = chunk.indexOf(10);
        const count = newline < 0 ? chunk.length : newline + 1;
        if (ackBuffer.length + count > 256) { disconnect(); return; }
        ackBuffer = Buffer.concat([ackBuffer, chunk.subarray(0, count)]);
        if (newline < 0) return;
        let ack: unknown;
        try { ack = JSON.parse(ackBuffer.toString('utf8')); }
        catch { disconnect(); return; }
        if (!isAgentAuthenticatedMessage(ack)) { disconnect(); return; }
        ackBuffer.fill(0);
        ackBuffer = Buffer.alloc(0);
        this.authenticated = true;
        if (this.authTimer) clearTimeout(this.authTimer);
        this.authTimer = null;
        this.lastDiagnostic = null;
        // A new authentication is a new agent session: nothing from before it may answer.
        this.requests.failAll(503, 'agent re-authenticated');
        this.finalized.clear();
        this.emit('status', { connected: true });
        if (!active()) return;
        chunk = chunk.subarray(newline + 1);
      }
      this.readLines(chunk, active);
    });
    socket.on('drain', () => {
      if (active()) this.waitingForDrain = false;
    });
    socket.on('error', disconnect);
    socket.on('close', disconnect);
  }

  private resetLine(): void {
    this.buffer = Buffer.alloc(0);
    this.used = 0;
    this.lineType = undefined;
  }

  private head(part: Buffer): string {
    const prefix = this.buffer.subarray(0, Math.min(this.used, REPLY_HEAD_BYTES));
    const rest = part.subarray(0, REPLY_HEAD_BYTES - prefix.length);
    return prefix.toString('latin1') + rest.toString('latin1');
  }

  /** The agent emits a compact type-first envelope. Unknown layout gets the
   * private reply ceiling until parsed. No partial UTF-8 string is retained. */
  private readLines(chunk: Buffer, active: () => boolean): void {
    let start = 0;
    while (start < chunk.length && active()) {
      const newline = chunk.indexOf(10, start);
      const part = chunk.subarray(start, newline < 0 ? chunk.length : newline);
      start = newline < 0 ? chunk.length : newline + 1;
      if (this.discardingLine) {
        this.discardingLine = newline < 0;
        continue;
      }

      if (!this.lineType && this.used < REPLY_HEAD_BYTES) {
        this.lineType = COMPACT_TYPE.exec(this.head(part))?.[1];
      }
      const replyType = replyTypeFor(this.lineType);
      const limit = replyType?.maxLineBytes ?? (this.lineType ? MAX_EVENT_LINE_BYTES : FOLLOW_LIMITS.lineBytes);
      const length = this.used + part.length;
      if (length >= limit) {
        this.requests.discardLine('oversized', this.head(part));
        this.resetLine();
        this.discardingLine = newline < 0;
        continue;
      }

      if (newline >= 0 && !this.used) {
        const type = this.lineType;
        this.resetLine();
        this.handleLine(part, type);
        continue;
      }
      if (length > this.buffer.length) {
        const capacity = Math.min(limit - 1, Math.max(256, length, this.buffer.length * 2));
        const grown = Buffer.allocUnsafe(capacity);
        this.buffer.copy(grown, 0, 0, this.used);
        this.buffer = grown;
      }
      part.copy(this.buffer, this.used);
      this.used = length;
      if (newline >= 0) {
        const line = this.buffer.subarray(0, this.used);
        const type = this.lineType;
        this.resetLine();
        this.handleLine(line, type);
      }
    }
  }

  private handleLine(bytes: Buffer, framedType: string | undefined): void {
    if (hasDuplicateType(bytes, framedType)) {
      this.requests.discardLine('invalid');
      return;
    }
    let event: unknown;
    try {
      event = JSON.parse(bytes.toString('utf8'));
    } catch {
      this.requests.discardLine('invalid', bytes.subarray(0, REPLY_HEAD_BYTES).toString('latin1'));
      return;
    }
    const type = (event as { type?: unknown } | null)?.type;
    if (framedType && framedType !== type) return;
    if (type === 'authenticate' || type === 'authenticated') return;
    const replyType = replyTypeFor(type);
    if (replyType) {
      if (bytes.length >= replyType.maxLineBytes) {
        this.requests.discardLine('oversized', bytes.subarray(0, REPLY_HEAD_BYTES).toString('latin1'));
        return;
      }
      this.requests.deliver(event as Record<string, unknown>, replyType);
      return;
    }
    if (type === 'io_series_status') this.ioSeriesStatus = event;
    if (type === 'capture_config') this.captureConfig = event;
    if (type === 'delivery_status') this.deliveryStatus = event;
    if (type === 'scan_policy_status') this.scanPolicyStatus = event;
    if (type === 'capture_file_finalized') this.finalized.record(event);
    this.emit('event', event);
  }

  /**
   * KAN-129 (spec D5): sends `message` with a fresh 128-bit `requestId` and
   * resolves with the agent's correlated reply of type `replyType`, after
   * that type's `validate`. Rejects with `AgentRequestError`: 499 on abort,
   * 502 for an oversized or invalid reply, 503 when the agent is not
   * connected, disconnects, re-authenticates or has more than 64 KiB of
   * unsent control bytes, and 504 after `timeoutMs` (default 5 s).
   */
  request<T>(
    message: Record<string, unknown>,
    opts: { replyType: string; signal: AbortSignal; timeoutMs?: number },
  ): Promise<T> {
    const replyType = replyTypeFor(opts.replyType);
    if (!replyType) return Promise.reject(new Error(`unregistered reply type ${opts.replyType}`));
    if (opts.signal.aborted) return Promise.reject(new AgentRequestError(499, 'request aborted'));
    const socket = this.socket;
    if (!this.authenticated || !socket) return Promise.reject(new AgentRequestError(503, 'agent not connected'));
    if (this.waitingForDrain || socket.writableNeedDrain || socket.writableLength > MAX_AGENT_WRITE_BACKLOG || this.requests.size() >= 8) {
      return Promise.reject(new AgentRequestError(503, 'agent connection backlogged'));
    }
    const requestId = newRequestId();
    const reply = this.requests.add(requestId, replyType.type, opts.timeoutMs ?? REQUEST_TIMEOUT_MS, opts.signal);
    try {
      if (!socket.write(JSON.stringify({ ...message, requestId }) + '\n')) this.waitingForDrain = true;
    } catch {
      this.requests.fail(requestId, new AgentRequestError(503, 'agent write failed'));
    }
    return reply as Promise<T>;
  }

  requestStream(input: FollowRequest, options: { signal: AbortSignal; relayPort: number }): Promise<FollowResponse> {
    return this.request({ ...input, type: 'get_stream', relayPort: options.relayPort }, {
      replyType: 'stream_data', signal: options.signal,
    });
  }

  pendingRequestCount(): number {
    return this.requests.size();
  }

  droppedReplies(): Readonly<Record<DropReason, number>> {
    return this.requests.dropped();
  }

  sendControl(
    message:
      | { type: 'pause' | 'resume' }
      | { type: 'register_decrypt_eligible'; pid: number; keylogPath: string }
      | { type: 'unregister_decrypt_eligible'; pid: number }
      | { type: 'trace_route'; targetIp: string }
      | { type: 'set_capture_filter'; filter: string }
      | { type: 'set_snaplen'; bytes: number }
      | { type: 'list_interfaces' }
      | { type: 'set_interface'; name: string }
      | {
          type: 'set_io_series';
          baseEpoch: string;
          baseRevision: number;
          requestId: string;
          series: { id: string; filter: string }[];
        }
      | MeasurementControl
      | ScanControl
      | SecurityControl
  ): void {
    if (this.authenticated) this.socket?.write(JSON.stringify(message) + '\n');
  }

  latestIoSeriesStatus(): unknown {
    return this.authenticated ? this.ioSeriesStatus : undefined;
  }

  latestCaptureConfig(): unknown {
    return this.authenticated ? this.captureConfig : undefined;
  }

  latestDeliveryStatus(): unknown {
    return this.authenticated ? this.deliveryStatus : undefined;
  }

  latestScanPolicyStatus(): unknown {
    return this.authenticated ? this.scanPolicyStatus : undefined;
  }

  /** A capture file finalized in this agent session, by recording name. */
  finalizedFile(recordingId: string): CaptureFileFinalized | undefined {
    return this.authenticated ? this.finalized.get(recordingId) : undefined;
  }

  isConnected(): boolean {
    return this.authenticated && this.socket !== null;
  }

  stop(): void {
    this.stopped = true;
    this.ioSeriesStatus = undefined;
    this.captureConfig = undefined;
    this.scanPolicyStatus = undefined;
    this.finalized.clear();
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    if (this.authTimer) clearTimeout(this.authTimer);
    this.authTimer = null;
    this.authenticated = false;
    this.resetLine();
    this.waitingForDrain = false;
    this.discardingLine = false;
    this.requests.failAll(503, 'agent client stopped');
    this.socket?.destroy();
    this.socket = null;
  }
}
