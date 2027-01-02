// KAN-422: the per-tab live feed, moved out of app/page.tsx's feed effect.
// It opens /api/stream once (after KAN-105's sign-in), assembles KAN-314
// ticks and writes each event's effect into the data layer's slices, with
// the same parsing, validation and delivery rules the page had. The page's
// own state that an event touches (an open Follow Stream, enrichment lookup
// timers) is updated by the page's listeners (DataLayer.on), which run after
// the slices.
import { appendBandwidthSample } from '@/lib/bandwidth-history';
import {
  mapAgentStatusEvent,
  mapCaptureConfigErrorEvent,
  mapCaptureConfigEvent,
  mapCaptureFileFinalizedEvent,
  mapCaptureFileStatusEvent,
  mapCaptureStatsEvent,
  mapConnectionClosedEvent,
  mapConnectionsSnapshotEvent,
  mapConversationRollupEvent,
  mapEndpointRollupEvent,
  mapFindingEvent,
  mapInterfaceErrorEvent,
  mapInterfaceListEvent,
  mapPacketEvent,
  mapProtocolHierarchyEvent,
  mapServiceTimeUpdateEvent,
  mapSystemStatsEvent,
  mapMeasurementErrorEvent,
  mapMeasurementStateEvent,
  mapTracerouteHopEvent,
  mapIoBucketsEvent,
  mapIoSeriesStatusEvent,
  mapInterfaceChangedEpoch,
  mapDeliveryStatusEvent,
  type DeliveryLoss,
} from '@/lib/agent-mapping';
import { mapDecryptedPayloadEvent } from '@/lib/decrypted-mapping';
import { applyEnrichmentEvent, readEnrichmentProvenance, replaceConnections } from '@/lib/enrichment-mapping';
import { ClosedTombstones } from '@/lib/closed-tombstones';
import { CompleteTick, TickAssembler } from '@/lib/tick-assembler';
import { replaceHostRows, withEnrichment } from '@/lib/rollup-state';
import { endedTraceTarget, isTraceComplete, mergeGeoHopUpdate, mergeTracerouteHop } from '@/lib/traceroute-state';
import { ingestBuckets, ingestStatus, timed } from '@/lib/io-graph';
import { openEventStream } from '@/lib/sse-reader';
import { beginSignIn, nextSignInState } from '@/lib/relay-session';
import type { Conversation, Endpoint, OSILayerNumber, RollupState } from '@/lib/types';
import type { DataLayer, SliceKey, SliceValues } from './store';

// KAN-327: the Recordings panel lists at most this many finalized files.
export const MAX_FINALIZED_FILES = 64;

// A rising delivery_status count keeps its banner up this long (KAN-314).
export const DELIVERY_BANNER_CLEAR_MS = 10_000;

function setter<K extends SliceKey>(layer: DataLayer, key: K) {
  return (next: SliceValues[K] | ((prev: SliceValues[K]) => SliceValues[K])) => layer.slice(key).set(next);
}

/** Opens the feed; returns the function that closes it. */
export function startFeed(layer: DataLayer): () => void {
  const setAgentConnected = setter(layer, 'agentConnected');
  const setAgentMode = setter(layer, 'agentMode');
  const setAvailableInterfaces = setter(layer, 'availableInterfaces');
  const setCaptureConfig = setter(layer, 'captureConfig');
  const setCaptureConfigError = setter(layer, 'captureConfigError');
  const setCaptureFileError = setter(layer, 'captureFileError');
  const setCaptureFileStatus = setter(layer, 'captureFileStatus');
  const setFinalizedFiles = setter(layer, 'finalizedFiles');
  const setCaptureStats = setter(layer, 'captureStats');
  const setConnections = setter(layer, 'connections');
  const setConversations = setter(layer, 'conversations');
  const setDecryptedSegments = setter(layer, 'decryptedSegments');
  const setDeliveryLoss = setter(layer, 'deliveryLoss');
  const setEndpoints = setter(layer, 'endpoints');
  const setFindings = setter(layer, 'findings');
  const setHistoryRx = setter(layer, 'historyRx');
  const setHistoryTx = setter(layer, 'historyTx');
  const setInterfaceError = setter(layer, 'interfaceError');
  const setInterfaceLoading = setter(layer, 'interfaceLoading');
  const setIo = setter(layer, 'io');
  const setIoStatus = setter(layer, 'ioStatus');
  const setLastCompleteTickAt = setter(layer, 'lastCompleteTickAt');
  const setLiveLayers = setter(layer, 'liveLayers');
  const setPackets = setter(layer, 'packets');
  const setProtocolHierarchy = setter(layer, 'protocolHierarchy');
  const setServiceTimes = setter(layer, 'serviceTimes');
  const setSignInState = setter(layer, 'signInState');
  const setStale = setter(layer, 'stale');
  const setStats = setter(layer, 'stats');
  const setTraceInFlight = setter(layer, 'traceInFlight');
  const setTraceroute = setter(layer, 'traceroute');
  const closedTombstones = { current: new ClosedTombstones() };
  const interfaceEpoch = { current: 0 };
  const lastTick: { current: number | null } = { current: null };
  const endpointRows = { get current() { return layer.endpointRows; }, set current(rows: Endpoint[]) { layer.endpointRows = rows; } };
  const conversationRows = { get current() { return layer.conversationRows; }, set current(rows: Conversation[]) { layer.conversationRows = rows; } };
  const rollupEnrichment = { current: layer.rollupEnrichment };
  const targetIpToConnectionId = { current: layer.traceroute.targets };
  const enrichmentCleared = { get current() { return layer.enrichment.cleared; } };
  const packetBufferLimitRef = { get current() { return layer.slice('bufferLimits').get().packets; } };
  const decryptedBufferLimitRef = { get current() { return layer.slice('bufferLimits').get().decrypted; } };
  // Read each time: an evicted io slice starts a fresh history.
  const ioHistory = () => layer.slice('io').get().history;

  // KAN-105: over fetch, not EventSource, so it can carry the session token.
  let source: { close(): void } | null = null;
  let disposed = false;
  // JAM-18 (spec D8): IO graph events only mutate the history; the view
  // re-renders at most once per animation frame, however many io_buckets
  // and io_series_status events arrive in it.
  let ioFrame: number | null = null;
  const scheduleIoRender = () => {
    if (ioFrame !== null) return;
    ioFrame = requestAnimationFrame(() => {
      ioFrame = null;
      setIo((prev) => ({ history: prev.history, version: prev.history.version }));
    });
  };

  // KAN-131: replace one table. Only that table's state changes; the other
  // table's hosts are passed along so their enrichment is kept.
  const trackCurrentHosts = () =>
    rollupEnrichment.current.setCurrentHosts(
      endpointRows.current.map((e) => e.host),
      conversationRows.current.map((c) => c.remoteAddr),
    );
  const showEndpoints = (next: RollupState<Endpoint>) => {
    endpointRows.current = next.status === 'ready' ? next.rows : [];
    trackCurrentHosts();
    setEndpoints(next.status === 'ready' ? { ...next, rows: withEnrichment(next.rows, rollupEnrichment.current) } : next);
  };
  const showConversations = (next: RollupState<Conversation>) => {
    conversationRows.current = next.status === 'ready' ? next.rows : [];
    trackCurrentHosts();
    setConversations(
      next.status === 'ready' ? { ...next, rows: withEnrichment(next.rows, rollupEnrichment.current) } : next,
    );
  };

  // One event's effect on the page. A tick's state events reach it only
  // once the whole tick has arrived (applyTick below); stream events reach
  // it at once.
  // An agent built before KAN-314 sends connection_update, which this page
  // no longer reads; the connection list would stay empty without a word.
  let warnedOldAgent = false;
  // Ticks this tab skipped before the one being applied (applyTick).
  let ticksSkipped = 0;
  let lastDeliveryLoss: DeliveryLoss | null = null;
  // The counts when the banner last cleared; it shows the loss since.
  let deliveryLossBase: DeliveryLoss = { stateTicksSkipped: 0, streamEventsDropped: 0, sinceMs: 0 };
  // The interfaceEpoch of the last tick applied; null after a reconnect.
  let lastAppliedEpoch: number | null = null;
  let deliveryLossTimer: ReturnType<typeof setTimeout> | undefined;
  const applyEventToSlices = (data: ReturnType<typeof JSON.parse>) => {
    if (data.type === 'connection_update' && !warnedOldAgent) {
      warnedOldAgent = true;
      console.error('capture-agent: this agent sends connection_update, which this UI no longer reads; rebuild capture-agent from this checkout');
    }
    if (data.type === 'delivery_status') {
      // Shown only while a count keeps rising; it clears
      // DELIVERY_BANNER_CLEAR_MS after the last increase, and names the
      // loss since it last cleared. A new sinceMs is a new connection
      // (the feed reconnected), whose counts start at 0 again.
      const next = mapDeliveryStatusEvent(data);
      const zero = { stateTicksSkipped: 0, streamEventsDropped: 0, sinceMs: next.sinceMs };
      if (lastDeliveryLoss?.sinceMs !== next.sinceMs) {
        lastDeliveryLoss = zero;
        deliveryLossBase = zero;
      }
      const rose = next.stateTicksSkipped > lastDeliveryLoss.stateTicksSkipped || next.streamEventsDropped > lastDeliveryLoss.streamEventsDropped;
      lastDeliveryLoss = next;
      if (rose) {
        const base = deliveryLossBase;
        setDeliveryLoss({
          stateTicksSkipped: next.stateTicksSkipped - base.stateTicksSkipped,
          streamEventsDropped: next.streamEventsDropped - base.streamEventsDropped,
          sinceMs: next.sinceMs,
        });
        clearTimeout(deliveryLossTimer);
        deliveryLossTimer = setTimeout(() => {
          deliveryLossBase = lastDeliveryLoss ?? zero;
          setDeliveryLoss(null);
        }, DELIVERY_BANNER_CLEAR_MS);
      }
    }
    if (data.type === 'connection_closed') {
      const id = mapConnectionClosedEvent(data);
      closedTombstones.current.close(id);
      setConnections((prev) => prev.filter((c) => c.id !== id));
    }
    if (data.type === 'packet') {
      const packet = mapPacketEvent(data.packet);
      setPackets((prev) => [packet, ...prev.slice(0, packetBufferLimitRef.current - 1)]);
    }
    if (data.type === 'finding') {
      const finding = mapFindingEvent(data);
      setFindings((prev) => [finding, ...prev.slice(0, packetBufferLimitRef.current - 1)]);
    }
    if (data.type === 'decrypted_payload') {
      const segment = mapDecryptedPayloadEvent(data);
      setDecryptedSegments((prev) => [segment, ...prev.slice(0, decryptedBufferLimitRef.current - 1)]);
    }
    if (data.type === 'layer_update') {
      setLiveLayers((prev) => {
        const next = { ...prev };
        for (const layer of data.layers) {
          next[layer.layer as OSILayerNumber] = layer;
        }
        return next;
      });
    }
    if (data.type === 'protocol_hierarchy_update') {
      setProtocolHierarchy(mapProtocolHierarchyEvent(data));
    }
    // KAN-131: a rollup that cannot be read must not leave older rows on
    // screen as if current, so each has its own catch.
    if (data.type === 'endpoint_rollup') {
      try {
        showEndpoints({ status: 'ready', ...mapEndpointRollupEvent(data) });
      } catch (err) {
        console.error('capture-agent: unreadable endpoint_rollup', err);
        showEndpoints({ status: 'unreadable' });
      }
    }
    if (data.type === 'conversation_rollup') {
      try {
        showConversations({ status: 'ready', ...mapConversationRollupEvent(data) });
      } catch (err) {
        console.error('capture-agent: unreadable conversation_rollup', err);
        showConversations({ status: 'unreadable' });
      }
    }
    // Sent only by an agent older than this page; never rendered.
    if (data.type === 'endpoint_update') showEndpoints({ status: 'agent-too-old' });
    if (data.type === 'conversation_update') showConversations({ status: 'agent-too-old' });
    if (data.type === 'service_time_update') {
      setServiceTimes(mapServiceTimeUpdateEvent(data));
    }
    if (data.type === 'capture_stats') {
      setCaptureStats(mapCaptureStatsEvent(data));
    }
    if (data.type === 'system_stats') {
      const nextStats = mapSystemStatsEvent(data);
      setStats(nextStats);
      // One gap per tick this tab skipped since the last one it applied.
      const skipped = ticksSkipped;
      setHistoryRx((history) => appendBandwidthSample(history, nextStats.rxTotalMbps, skipped));
      setHistoryTx((history) => appendBandwidthSample(history, nextStats.txTotalMbps, skipped));
    }
    if (data.type === 'agent_status') {
      setAgentMode(mapAgentStatusEvent(data));
    }
    if (data.type === 'capture_file_status') {
      setCaptureFileStatus(mapCaptureFileStatusEvent(data));
    }
    if (data.type === 'capture_file_error' && typeof data.message === 'string') {
      setCaptureFileError(data.message);
    }
    if (data.type === 'capture_file_finalized') {
      const file = mapCaptureFileFinalizedEvent(data);
      setFinalizedFiles((files) =>
        [file, ...files.filter((f) => f.runId !== file.runId || f.segment !== file.segment)].slice(0, MAX_FINALIZED_FILES),
      );
    }
    if (data.type === 'capture_config') {
      // KAN-314: sent on change, and re-sent on (re)connect and after
      // a drop, so a tab always sees current values (issue #68's
      // "always visible" requirement). Never auto-clears
      // captureConfigError below: a re-send of the same unchanged
      // config isn't evidence the earlier rejection was resolved. The
      // error banner is dismissed explicitly instead (see its button).
      setCaptureConfig(mapCaptureConfigEvent(data));
    }
    if (data.type === 'capture_config_error') {
      setCaptureConfigError(mapCaptureConfigErrorEvent(data));
    }
    if (data.type === 'interface_list') {
      setAvailableInterfaces(mapInterfaceListEvent(data));
    }
    if (data.type === 'interface_changed') {
      // A tick still arriving, or already waiting, from before the
      // switch is dropped when it completes (applyTick).
      interfaceEpoch.current = Math.max(interfaceEpoch.current, mapInterfaceChangedEpoch(data));
      // KAN-314: the old interface's rows go now; Connections and Hosts
      // show loading until a tick from the new interface (applyTick).
      const switchedTo = mapInterfaceChangedEpoch(data);
      // A tick from this interface was already applied: the event came
      // late (it is a stream event), and those rows are the new ones.
      if (switchedTo > 0 && lastAppliedEpoch !== null && lastAppliedEpoch >= switchedTo) return;
      lastTick.current = null;
      setInterfaceLoading(true);
      setConnections([]);
      showEndpoints({ status: 'waiting' });
      showConversations({ status: 'waiting' });
      // system_stats (above) is the enduring source of truth for the
      // active interfaceName/ipAddress. Clear the previous interface's
      // bandwidth samples and any rejected-switch banner immediately.
      setHistoryRx([]);
      setHistoryTx([]);
      setInterfaceError(null);
    }
    if (data.type === 'interface_error') {
      setInterfaceError(mapInterfaceErrorEvent(data));
    }
    if (data.type === 'connection_enrichment' && !enrichmentCleared.current) {
      setConnections((prev) => applyEnrichmentEvent(prev, data));
      // JAM-14: on-demand lookups use the host as connectionId, while
      // background lookups use a real connection id. Both carry the
      // shared remoteAddr field, so merge rollup metadata by that host.
      // Cache hits repeat a result for every connections_snapshot tick, so
      // an unchanged one leaves both tables alone.
      const host = data.remoteAddr;
      const changed = rollupEnrichment.current.record({
        remoteAddr: host,
        remoteHostname: data.remoteHostname,
        // KAN-215: the same read as the connection rows get.
        enrichment: data.enrichment && readEnrichmentProvenance(data.enrichment),
      });
      const received = endpointRows.current;
      if (changed && received.some((e) => e.host === host)) {
        setEndpoints((prev) =>
          prev.status === 'ready'
            ? { ...prev, rows: replaceHostRows(prev.rows, received, host, rollupEnrichment.current) }
            : prev,
        );
      }
      const receivedPairs = conversationRows.current;
      if (changed && receivedPairs.some((c) => c.remoteAddr === host)) {
        setConversations((prev) =>
          prev.status === 'ready'
            ? { ...prev, rows: replaceHostRows(prev.rows, receivedPairs, host, rollupEnrichment.current) }
            : prev,
        );
      }
    }
    if (data.type === 'traceroute_hop') {
      const hop = mapTracerouteHopEvent(data);
      const connectionId = targetIpToConnectionId.current.get(hop.targetIp);
      if (connectionId) {
        setTraceroute((prev) => mergeTracerouteHop(prev, connectionId, hop));
        if (isTraceComplete(hop, hop.targetIp)) {
          setTraceInFlight((prev) => ({ ...prev, [connectionId]: false }));
        }
      }
    }
    // KAN-226 (MEASUREMENTS=1): a trace can end without a final hop.
    if (data.type === 'measurement_state' || data.type === 'measurement_error') {
      const target = endedTraceTarget(
        data.type === 'measurement_state' ? mapMeasurementStateEvent(data) : mapMeasurementErrorEvent(data)
      );
      const connectionId = target === undefined ? undefined : targetIpToConnectionId.current.get(target);
      if (connectionId) {
        setTraceInFlight((prev) => ({ ...prev, [connectionId]: false }));
      }
    }
    if (data.type === 'io_series_status') {
      const status = mapIoSeriesStatusEvent(data);
      ingestStatus(ioHistory(), status);
      setIoStatus(status);
      scheduleIoRender();
      return;
    }
    if (data.type === 'io_buckets') {
      const buckets = mapIoBucketsEvent(data);
      timed('io-graph-ingest', () => ingestBuckets(ioHistory(), buckets));
      scheduleIoRender();
      return;
    }
    if (data.type === 'geo_hop_update') {
      const connectionId = targetIpToConnectionId.current.get(data.targetIp);
      if (connectionId) {
        setTraceroute((prev) => mergeGeoHopUpdate(prev, connectionId, data.hopNumber, data.location ?? undefined));
      }
    }
  };

  // KAN-422: the page's own listeners (layer.on) run after the slices
  // have taken the event.
  const applyEvent = (data: ReturnType<typeof JSON.parse>) => {
    applyEventToSlices(data);
    layer.emit(data);
  };

  // KAN-314: the agent frames each tick's state events; a tick is applied
  // whole, as one React batch, or not at all (lib/tick-assembler.ts).
  const ticks = new TickAssembler();
  const applyTick = (tick: CompleteTick) => {
    // Built before the last interface switch: the old interface's data.
    if (tick.interfaceEpoch < interfaceEpoch.current) return;
    const events = tick.events as Array<{ type: string }>;
    // Every part is mapped before anything is applied, so a malformed one
    // costs the whole tick rather than leaving part of a list on screen.
    // A snapshot missing a part drops the whole tick, before any of it
    // is applied.
    const parts = events.filter((e) => e.type === 'connections_snapshot').map(mapConnectionsSnapshotEvent);
    const whole = parts.length === 0 || (parts.length === parts[0].parts && parts.every((p, i) => p.part === i + 1 && p.parts === parts[0].parts && p.tick === tick.tick));
    if (!whole) {
      console.error('capture-agent: dropped a tick with an incomplete connections snapshot', tick.tick);
      return;
    }
    ticksSkipped = lastTick.current !== null && tick.tick > lastTick.current + 1 ? tick.tick - lastTick.current - 1 : 0;
    lastTick.current = tick.tick;
    lastAppliedEpoch = tick.interfaceEpoch;
    setLastCompleteTickAt(Date.now());
    setStale(false);
    setInterfaceLoading(false);
    // One malformed event costs only itself, as it did before ticks.
    for (const event of events) {
      if (event.type === 'connections_snapshot') continue;
      try {
        applyEvent(event);
      } catch (err) {
        console.error('capture-agent: failed to process stream event', err, event);
      }
    }
    ticksSkipped = 0;
    if (parts.length === 0) return;
    // A close may have arrived before this tick; a flow it names stays
    // closed for the ticks that can predate it (lib/closed-tombstones.ts).
    const rows = parts.flatMap((p) => p.connections).filter((c) => !closedTombstones.current.blocks(c.id));
    setConnections((prev) => replaceConnections(prev, rows));
  };

  const handleMessage = (raw: string) => {
    // A single malformed/unexpected event (e.g. an agent binary built
    // before this UI, sending a payload missing a field the mappers now
    // require) must not take down the whole feed handler — without this
    // guard, one throw here would stop all later events from being
    // processed, since the reader keeps calling the same handler.
    try {
      const data = JSON.parse(raw);
      if (data.type === 'connection_status') {
        setAgentConnected(data.connected);
        if (!data.connected) {
          // A restarted agent counts ticks and epochs from 0 again.
          ticks.reset();
          closedTombstones.current.clear();
          interfaceEpoch.current = 0;
          lastTick.current = null;
          lastAppliedEpoch = null;
        }
        return;
      }
      const { stream, tick } = ticks.push(data);
      // After push, which throws on a malformed tick_begin: only a real
      // tick_begin ages the close tombstones.
      if (data.type === 'tick_begin') closedTombstones.current.tickBegun();
      if (stream !== undefined) applyEvent(stream);
      if (tick) applyTick(tick);
    } catch (err) {
      console.error('capture-agent: failed to process stream event', err, raw);
    }
  };

  const open = () => {
    if (disposed) return;
    source = openEventStream('/api/stream', {
      onMessage: handleMessage,
      onUnauthorized: () => setSignInState((current) => nextSignInState(current, 'signed-out')),
      onFailed: (status) => console.error(`capture-agent: the live feed answered HTTP ${status}; reload the page to try again`),
    });
  };
  // KAN-105: a sign-in link (#auth=<code>) is traded for the session token
  // before the feed opens; the fragment is gone from the address bar first.
  // beginSignIn hands a second run of this effect (React Strict Mode) the
  // same exchange, so the feed never opens ahead of it.
  const signIn = beginSignIn(window);
  if (signIn === null) {
    open();
  } else {
    void signIn.then((state) => {
      if (disposed) return;
      setSignInState(state);
      open();
    });
  }

  return () => {
    disposed = true;
    source?.close();
    clearTimeout(deliveryLossTimer);
    if (ioFrame !== null) cancelAnimationFrame(ioFrame);
  };
}
