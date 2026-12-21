// lib/stream-response.ts
//
// The actual SSE-stream construction backing app/api/stream/route.ts's
// GET(), factored into its own module (rather than living directly in
// route.ts) so tests can import buildStreamResponse with injected fakes.
// It can't live in route.ts as an additional export: Next.js's generated
// route-handler type validator (`.next/types/validator.ts`, checked by
// `next build`'s typecheck step) requires every value exported from a
// `route.ts` file to be either a recognized HTTP-verb handler or one of a
// fixed set of route config keys — any other value export (this function
// included) fails that check. Keeping it in a plain lib/ module sidesteps
// that constraint entirely, since Next only applies the check to files
// matching the app/**/route.ts convention.
import { AgentClient } from './agent-client';
import { getAgentClient } from './agent-client-singleton';
import { replyTypeFor } from './agent-request';
import { EnrichmentClient, EnrichmentMode } from './enrichment';
import { GeoIpClient } from './geoip';
import { buildGeoHopEvent } from './geoip-mapping';
import { isProvenanceEnabled } from './model';
import { isDecryptedPayloadAllowed } from './decrypted-payload-gate';
import { isRelayCallerAuthEnabled } from './relay-auth/flag';
import { mapTracerouteHopEvent } from './agent-mapping';
import { DeliveryCounts, TabDelivery } from './tab-delivery';
import { TickAssembler } from './tick-assembler';
import { join } from 'node:path';

declare global {
  var __agentClient: AgentClient | undefined;
  var __enrichmentClient: EnrichmentClient | undefined;
  var __geoIpClient: GeoIpClient | undefined;
}

// Minimal structural interfaces for what buildStreamResponse actually calls
// on each client — narrower than the concrete AgentClient/EnrichmentClient/
// GeoIpClient classes so tests can inject a small fake (a bare EventEmitter
// plus these methods) without needing to construct/mock a real singleton (a
// real AgentClient opens a TCP socket in its constructor's start() path; a
// real EnrichmentClient/GeoIpClient touches disk). All three concrete
// classes satisfy these structurally, so production callers pass no deps
// and get the real thing via getAgentClient()/getEnrichmentClient()/
// getGeoIpClient() below.
export interface StreamAgentClient {
  on(event: 'event', listener: (event: unknown) => void): unknown;
  on(event: 'status', listener: (status: { connected: boolean }) => void): unknown;
  off(event: 'event', listener: (event: unknown) => void): unknown;
  off(event: 'status', listener: (status: { connected: boolean }) => void): unknown;
  isConnected(): boolean;
  // JAM-18: the latest io_series_status on the current agent connection, if
  // any. Optional so test doubles that predate it need not implement it.
  latestIoSeriesStatus?(): unknown;
  // KAN-314: the latest capture_config on the current agent connection.
  latestCaptureConfig?(): unknown;
  // KAN-314: the latest delivery_status on the current agent connection.
  latestDeliveryStatus?(): unknown;
  // KAN-402: the latest scan_policy_status on the current agent connection.
  latestScanPolicyStatus?(): unknown;
}

export interface StreamEnrichmentClient {
  on(event: 'result', listener: (event: unknown) => void): unknown;
  off(event: 'result', listener: (event: unknown) => void): unknown;
  getMode(): EnrichmentMode;
  notifyObservedConnections(conns: Array<{ id: string; remoteAddr: string }>): void;
}

export interface StreamGeoIpClient {
  on(event: 'result', listener: (result: { ip: string; location: unknown; retrievedAtMs?: number; provider?: string }) => void): unknown;
  off(event: 'result', listener: (result: { ip: string; location: unknown; retrievedAtMs?: number; provider?: string }) => void): unknown;
  getMode(): 'off' | 'on';
  lookup(ip: string): Promise<void> | void;
}

// Exported so app/api/enrichment/control/route.ts and
// app/api/enrichment/lookup/route.ts share the exact same singleton
// instead of each re-deriving it from the bare global — mirrors how
// global.__agentClient is already shared across stream/control today, just
// made explicit.
export function getEnrichmentClient(): EnrichmentClient {
  if (!global.__enrichmentClient) {
    global.__enrichmentClient = new EnrichmentClient({ dataDir: join(process.cwd(), '.data', 'enrichment') });
    void global.__enrichmentClient.startPruning();
  }
  return global.__enrichmentClient;
}

// Same rationale as getEnrichmentClient above — shared with
// app/api/geoip/control/route.ts.
export function getGeoIpClient(): GeoIpClient {
  if (!global.__geoIpClient) {
    global.__geoIpClient = new GeoIpClient();
  }
  return global.__geoIpClient;
}

export interface StreamRouteDeps {
  agent?: StreamAgentClient;
  enrichment?: StreamEnrichmentClient;
  geoip?: StreamGeoIpClient;
  // The incoming request, used only to gate `decrypted_payload` events
  // (Tier B — see lib/decrypted-payload-gate.ts). Optional so existing
  // tests that don't exercise decrypted_payload don't need to construct
  // one — absent request behaves like direct loopback access (permissive),
  // matching isDecryptedPayloadAllowed's own no-header default.
  request?: Request;
}

// The agent's cumulative counts from a delivery_status, or undefined.
function deliveryCounts(event: unknown): DeliveryCounts | undefined {
  const { stateTicksSkipped, streamEventsDropped, securityFindingsDropped } = (event ?? {}) as Record<string, unknown>;
  const count = (n: unknown) => Number.isSafeInteger(n) && (n as number) >= 0;
  if (!count(stateTicksSkipped) || !count(streamEventsDropped)) return undefined;
  // KAN-414: present only with the agent's SECURITY_FINDINGS=1.
  const security = count(securityFindingsDropped) ? { securityFindingsDropped: securityFindingsDropped as number } : {};
  return { stateTicksSkipped: stateTicksSkipped as number, streamEventsDropped: streamEventsDropped as number, ...security };
}

/**
 * How often an otherwise quiet feed gets a comment line. While the agent is
 * down the relay has nothing to send, and an idle HTTP/3 connection through
 * the front door closes after about 30 s; the page ignores comments
 * (lib/sse-reader.ts) and treats a much longer silence as a dead feed.
 */
export const KEEPALIVE_INTERVAL_MS = 15_000;

export function buildStreamResponse(deps: StreamRouteDeps = {}): Response {
  const client = deps.agent ?? getAgentClient();
  const enrichmentClient = deps.enrichment ?? getEnrichmentClient();
  const geoIpClient = deps.geoip ?? getGeoIpClient();
  const decryptedPayloadAllowed = deps.request ? isDecryptedPayloadAllowed(deps.request) : true;
  const encoder = new TextEncoder();

  // Hoisted so `cancel()` can remove the exact same listener references
  // `start()` registered. Without this, every browser connect/disconnect
  // (including the reconnects this app's "agent not connected" banner
  // relies on) leaks listeners on the shared AgentClient/EnrichmentClient/
  // GeoIpClient singletons — they're shared across every browser talking to
  // this server, not per-request, so this isn't a theoretical leak.
  let onEvent: ((event: unknown) => void) | null = null;
  let onStatus: ((status: { connected: boolean }) => void) | null = null;
  let onResult: ((event: unknown) => void) | null = null;
  let onTracerouteHop: ((event: unknown) => void) | null = null;
  let onGeoResult: ((result: { ip: string; location: unknown }) => void) | null = null;

  // KAN-314: everything for this tab goes through its TabDelivery, which
  // sends only while the stream has room (desiredSize > 0) and otherwise
  // holds the newest tick and MAX_TAB_STREAM_EVENTS stream events, counting
  // what it skips and drops. Set in start(), pumped from pull().
  let pump: () => void = () => {};
  let keepalive: ReturnType<typeof setInterval> | null = null;

  const stream = new ReadableStream({
    start(controller) {
      // KAN-314: the rows of the tick being written, queued for background
      // enrichment at its tick_end (see write below).
      let observed: Array<{ id: string; remoteAddr: string }> = [];
      const write = (event: unknown) => {
        const type = (event as { type?: unknown } | null)?.type;
        // controller.enqueue() throws if the stream has already closed/errored
        // (e.g. the browser tab navigated away between the emit and this
        // callback running). These callbacks run synchronously inside
        // AgentClient's EventEmitter.emit(), so an uncaught throw here would
        // both surface as an unhandled exception from an I/O callback AND stop
        // emit() from notifying any other listener (other browser tabs) for
        // this same event. There's nothing meaningful to do but ignore it.
        try {
          controller.enqueue(encoder.encode(`data: ${JSON.stringify(event)}\n\n`));
        } catch {
          // stream already closed/closing — ignore
        }

        // When background enrichment is on, feed every observed connection
        // into it so it gets queued for lookup without the browser having to
        // ask per-connection. EnrichmentClient.notifyObservedConnections
        // already no-ops outside background mode and already filters
        // private/reserved IPs internally, so this call site doesn't need
        // its own guard beyond the mode check. KAN-314: connections arrive
        // as connections_snapshot parts, and the page adds them only at
        // tick_end. A cached result is emitted at once, so the rows are
        // queued only after this tab has been written that tick_end:
        // earlier, the result would reach the page before its row and be
        // lost. A tick this tab skips queues nothing; a newer one follows.
        if (type === 'tick_begin') observed = [];
        if (type === 'connections_snapshot' && enrichmentClient.getMode() === 'background') {
          const rows = (event as { connections?: unknown }).connections;
          for (const row of Array.isArray(rows) ? rows : []) {
            const { id, remoteAddr } = (row ?? {}) as { id?: unknown; remoteAddr?: unknown };
            if (typeof id === 'string' && typeof remoteAddr === 'string' && id && remoteAddr) observed.push({ id, remoteAddr });
          }
        }
        if (type === 'tick_end') {
          const complete = observed;
          observed = [];
          if (complete.length > 0 && enrichmentClient.getMode() === 'background') enrichmentClient.notifyObservedConnections(complete);
        }
      };
      const delivery = new TabDelivery(write, {
        agentBaseline: deliveryCounts(client.latestDeliveryStatus?.()),
        provenance: isProvenanceEnabled(),
      });
      pump = () => {
        const room = controller.desiredSize;
        if (room !== null && room > 0) delivery.pump(room);
      };
      const offer = (event: unknown) => {
        delivery.offerStream(event);
        pump();
      };
      // The relay applies the agent's tick framing per tab; a tick without
      // its tick_end never reaches the tab.
      const ticks = new TickAssembler();

      onEvent = (event: unknown) => {
        // KAN-129: a correlated reply belongs to the request that asked for
        // it. AgentClient never emits one; this is the defensive second
        // line, so a reply can never reach another tab's feed.
        const type = (event as { type?: unknown } | null)?.type;
        if (type === 'stream_data' || replyTypeFor(type)) return;
        if (type === 'decrypted_payload' && !decryptedPayloadAllowed) {
          return; // refused per transport gating — spec Components §5
        }
        // KAN-414: security findings reach a tab only when this relay
        // authenticates its callers, as their controls require.
        if (typeof type === 'string' && type.startsWith('security_') && !isRelayCallerAuthEnabled()) {
          return;
        }
        // The agent's count is the relay's connection's, not this tab's:
        // the tab reports its own, with the agent's increase since it opened.
        if (type === 'delivery_status') {
          const counts = deliveryCounts(event);
          if (counts) delivery.agentStatus(counts);
          pump();
          return;
        }
        let pushed: ReturnType<TickAssembler['push']>;
        try {
          pushed = ticks.push(event as { type: string });
        } catch {
          return; // a malformed tick_begin; the tick it started is dropped
        }
        // A close was written before ticks this tab still holds or is
        // assembling; the page expects at most one older tick after it.
        if (type === 'connection_closed') delivery.offerAfterTick(pushed.stream, { tickOpen: ticks.isOpen });
        else if (pushed.stream !== undefined) delivery.offerStream(pushed.stream);
        if (pushed.tick) delivery.offerTick(pushed.tick);
        pump();
      };
      onStatus = (status: { connected: boolean }) => {
        // A restarted agent numbers ticks and counts losses from 0 again.
        if (!status.connected) {
          ticks.reset();
          delivery.agentDisconnected();
        }
        offer({ type: 'connection_status', ...status });
      };
      onResult = (event: unknown) => {
        // A background lookup's cached result is emitted when the fastest
        // tab is written a tick, so this tab may not have that tick's row
        // yet: it waits for the tick held or being assembled now.
        if ((event as { type?: unknown } | null)?.type === 'connection_enrichment') {
          delivery.offerAfterTick(event, { tickOpen: ticks.isOpen });
          pump();
          return;
        }
        offer(event);
      };

      // Tracks the (targetIp, hopNumber) that produced each hopIp we've seen
      // on this stream, so that when GeoIpClient's bare `'result'` event
      // comes back (keyed only by ip) we can reattach the trace-correlation
      // fields `geo_hop_update` needs. Scoped to this one SSE connection —
      // not persisted, not shared across browser tabs — since it only needs
      // to outlive the traceroute that populated it.
      const hopContextByIp = new Map<string, { targetIp: string; hopNumber: number }>();

      // NOTE: `onEvent` above already forwards every agent event verbatim,
      // traceroute_hop included, so this listener does NOT re-enqueue it —
      // doing so would double-send the same hop to the browser. This
      // listener's only job is the geoIP side effect: remembering which
      // (targetIp, hopNumber) produced a given hopIp, and kicking off a
      // lookup for it when geoIP is enabled.
      onTracerouteHop = (event: unknown) => {
        if ((event as { type?: string }).type !== 'traceroute_hop') return;
        // mapTracerouteHopEvent owns the wire event's envelope/`hop`-field
        // unwrap (see lib/agent-mapping.ts) — a malformed event here isn't
        // this listener's problem to diagnose, just skip it; `onEvent`
        // above still forwards the raw event to the browser regardless.
        let hop;
        try {
          hop = mapTracerouteHopEvent(event);
        } catch {
          return;
        }
        if (hop.hopIp) {
          hopContextByIp.set(hop.hopIp, { targetIp: hop.targetIp, hopNumber: hop.hopNumber });
          if (geoIpClient.getMode() === 'on') {
            // Provider failures normally emit a null result; contain unexpected
            // lookup rejections here so they cannot escape this SSE side effect.
            void Promise.resolve(geoIpClient.lookup(hop.hopIp)).catch(() => {
              console.error('GeoIP lookup failed.');
            });
          }
        }
      };
      onGeoResult = (result: { ip: string; location: unknown; retrievedAtMs?: number; provider?: string }) => {
        const context = hopContextByIp.get(result.ip);
        if (!context) return; // a result for a hop this stream never reported — nothing to correlate it to
        // KAN-215: labelled whenever PROVENANCE=1. A result without a
        // retrieval time (a client that predates it) counts as just looked up.
        const now = Date.now();
        const provenance = isProvenanceEnabled()
          ? { nowMs: now, retrievedAtMs: result.retrievedAtMs ?? now, provider: result.provider ?? 'unknown' }
          : undefined;
        offer(buildGeoHopEvent(result.ip, context.hopNumber, context.targetIp, result.location as any, provenance));
      };

      client.on('event', onEvent);
      client.on('status', onStatus);
      client.on('event', onTracerouteHop);
      enrichmentClient.on('result', onResult);
      geoIpClient.on('result', onGeoResult);

      // Replay current connection status immediately so a fresh client
      // doesn't wait for the next status change to know the agent's state.
      onStatus({ connected: client.isConnected() });
      // JAM-18: then the agent client's cached IO graph series set, before
      // any live event, so a tab opened on an already-connected relay still
      // learns it (AgentClient keeps one message, cleared on disconnect).
      // KAN-314: and the cached capture_config, which no tick carries.
      // KAN-402: and the cached scan_policy_status (sent on connect only).
      const connected = client.isConnected();
      for (const cached of [client.latestIoSeriesStatus?.(), client.latestCaptureConfig?.(), client.latestScanPolicyStatus?.()]) {
        if (connected && cached !== undefined) offer(cached);
      }

      // Last, so a start() that throws above leaves no timer behind
      // (cancel() never runs for a stream that failed to start).
      keepalive = setInterval(() => {
        // A full stream already has data waiting to go out; and enqueue
        // throws once the stream has closed, which is nothing to act on.
        // A fresh chunk each time: no two streams share one buffer.
        try {
          const room = controller.desiredSize;
          if (room !== null && room > 0) controller.enqueue(encoder.encode(': keepalive\n\n'));
        } catch {
          // stream already closed/closing
        }
      }, KEEPALIVE_INTERVAL_MS);
    },
    pull() {
      pump();
    },
    cancel() {
      if (keepalive) clearInterval(keepalive);
      keepalive = null;
      if (onEvent) client.off('event', onEvent);
      if (onStatus) client.off('status', onStatus);
      if (onResult) enrichmentClient.off('result', onResult);
      if (onTracerouteHop) client.off('event', onTracerouteHop);
      if (onGeoResult) geoIpClient.off('result', onGeoResult);
    },
  });

  return new Response(stream, {
    headers: {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    },
  });
}
