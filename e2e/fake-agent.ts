import net from 'node:net';
import { readAgentToken } from '../lib/agent-auth';
import { TICK_STATE_EVENT_TYPES } from '../lib/agent-mapping';
import { ensureE2EAgentCredential } from './agent-auth-fixture';

// The E2E smoke test's "capture agent" double. Unlike the vitest-level fake
// agents in lib/__tests__ (each spun up fresh per test against an ephemeral
// port, since they construct their own AgentClient directly), this one must
// bind to the real, hardcoded 127.0.0.1:9990 that lib/stream-response.ts's
// getAgentClient() singleton connects to in the real production code path —
// there is no dependency-injection point at the Next.js server-process
// level the way lib/stream-response.ts's StreamRouteDeps offers for unit
// tests. It intentionally speaks the same newline-delimited-JSON wire
// protocol documented in docs/wire-protocol.md, nothing more.
export class FakeAgentDouble {
  private server: net.Server | null = null;
  private sockets = new Set<net.Socket>();
  private buffers = new WeakMap<net.Socket, string>();
  private controlMessages: unknown[] = [];
  private authenticated = new Set<net.Socket>();
  private tick = 0;
  /** Observable transport evidence for cross-bundle singleton tests. */
  get authenticatedConnectionCount(): number { return this.authenticated.size; }
  // Answers request/response controls (e.g. get_tcp_samples) on the socket
  // that asked; a null return sends nothing.
  responder: ((msg: Record<string, unknown>) => Record<string, unknown> | null) | null = null;

  async start(): Promise<void> {
    const token = readAgentToken(ensureE2EAgentCredential());
    this.server = net.createServer((socket) => {
      this.sockets.add(socket);
      this.buffers.set(socket, '');
      socket.on('data', (chunk) => {
        const buffered = (this.buffers.get(socket) ?? '') + chunk.toString('utf8');
        const lines = buffered.split('\n');
        const partial = lines.pop() ?? '';
        this.buffers.set(socket, partial);
        if (!this.authenticated.has(socket) && Buffer.byteLength(lines[0] ?? partial) + (lines.length ? 1 : 0) > 256) { socket.destroy(); return; }
        for (const line of lines) {
          if (!this.authenticated.has(socket)) {
            try {
              const message = JSON.parse(line);
              if (message.type !== 'authenticate' || message.token !== token || Object.keys(message).length !== 2) { socket.destroy(); return; }
            } catch { socket.destroy(); return; }
            this.authenticated.add(socket);
            socket.write('{"type":"authenticated"}\n');
            continue;
          }
          if (line.trim().length === 0) continue;
          try {
            const message = JSON.parse(line);
            this.controlMessages.push(message);
            const reply = this.responder?.(message);
            if (reply) socket.write(JSON.stringify(reply) + '\n');
          } catch {
            // Not this double's problem — a malformed control message is
            // exactly what the relay itself should be tolerant of.
          }
        }
      });
      const remove = () => { this.sockets.delete(socket); this.authenticated.delete(socket); };
      socket.on('close', remove);
      socket.on('error', remove);
    });
    await new Promise<void>((resolve, reject) => {
      this.server!.once('error', reject);
      this.server!.listen(9990, '127.0.0.1', resolve);
    });
  }

  async stop(): Promise<void> {
    for (const socket of this.sockets) socket.destroy();
    await new Promise<void>((resolve) => this.server?.close(() => resolve()));
  }

  // Broadcasts a wire event to every connected client — in practice just
  // the one AgentClient singleton the Next.js server process under test
  // holds, but broadcasting (rather than tracking "the" socket) keeps this
  // double correct across a reconnect mid-run.
  // KAN-314: like the real agent, a state event (capture_stats, the
  // rollups, ...) goes out only inside a framed tick, here one of its own;
  // a stream event goes out alone.
  send(event: Record<string, unknown>): void {
    if (typeof event.type === 'string' && TICK_STATE_EVENT_TYPES.has(event.type)) {
      this.sendTick([event]);
      return;
    }
    this.write([event]);
  }

  /** KAN-314: one tick whose connection list is exactly `connections`. */
  sendConnections(connections: Array<Record<string, unknown>>): void {
    this.sendTick([{ type: 'connections_snapshot', tick: this.tick + 1, part: 1, parts: 1, connections }]);
  }

  private sendTick(events: Array<Record<string, unknown>>): void {
    const tick = ++this.tick;
    this.write([{ type: 'tick_begin', tick, interfaceEpoch: 0, agentTimeMs: Date.now() }, ...events, { type: 'tick_end', tick }]);
  }

  private write(events: Array<Record<string, unknown>>): void {
    const text = events.map((event) => JSON.stringify(event) + '\n').join('');
    for (const socket of this.authenticated) socket.write(text);
  }

  hasReceivedControlMessage(predicate: (msg: unknown) => boolean): boolean {
    return this.controlMessages.some(predicate);
  }

  async waitForControlMessage(
    predicate: (msg: unknown) => boolean,
    timeoutMs = 10_000
  ): Promise<unknown> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const found = this.controlMessages.find(predicate);
      if (found !== undefined) return found;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw new Error(`no control message matched within ${timeoutMs}ms`);
  }
}
