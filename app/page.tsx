'use client';

import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import {
  Activity,
  BarChart2,
  Globe,
  Layers,
  Network,
  Radio,
  ShieldAlert,
  Users,
} from 'lucide-react';
import {
  AgentStatus,
  CaptureConfig,
  CaptureFileStatus,
  CaptureStats,
  Conversation,
  DecryptedPayloadSegment,
  Endpoint,
  Finding,
  OSILayerInfo,
  NetworkConnection,
  NetworkInterface,
  PacketFrame,
  ProtocolNode,
  RollupState,
  ServiceTimeSummary,
  SystemStats,
  TerminalTheme,
  ThemeConfig,
  OSILayerNumber,
  TracerouteHop,
  IoSeriesStatus,
} from '@/lib/types';
import { THEMES } from '@/lib/osi-engine';
import { appendBandwidthSample } from '@/lib/bandwidth-history';
import {
  mapAgentStatusEvent,
  mapCaptureConfigErrorEvent,
  mapCaptureConfigEvent,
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
  mergeLayerStats,
  mapIoBucketsEvent,
  mapIoSeriesStatusEvent,
  mapInterfaceChangedEpoch,
  mapDeliveryStatusEvent,
  type DeliveryLoss,
} from '@/lib/agent-mapping';
import { mapDecryptedPayloadEvent } from '@/lib/decrypted-mapping';
import { applyEnrichmentEvent, readEnrichmentProvenance, replaceConnections, withoutEnrichment } from '@/lib/enrichment-mapping';
import { ClosedTombstones } from '@/lib/closed-tombstones';
import { CompleteTick, TickAssembler } from '@/lib/tick-assembler';
import { EnrichmentMap, replaceHostRows, withEnrichment } from '@/lib/rollup-state';
import { endedTraceTarget, isTraceComplete, mergeGeoHopUpdate, mergeTracerouteHop } from '@/lib/traceroute-state';
import { HeaderBar } from '@/components/HeaderBar';
import { DashboardView } from '@/components/DashboardView';
import { LayerDetailView } from '@/components/LayerDetailView';
import { ConnectionsView } from '@/components/ConnectionsView';
import { FollowStreamView } from '@/components/FollowStreamView';
import { PacketStreamView, type DrillHeader } from '@/components/PacketStreamView';
import { FindingsPanel, type FindingNavigateTarget } from '@/components/FindingsPanel';
import { ProtocolMatrixView } from '@/components/ProtocolMatrixView';
import { ServiceTimeView } from '@/components/ServiceTimeView';
import { EndpointsView } from '@/components/EndpointsView';
import { InstallModal } from '@/components/InstallModal';
import { SignInNotice } from '@/components/SignInNotice';
import { openEventStream } from '@/lib/sse-reader';
import {
  beginSignIn,
  initialSignInState,
  nextSignInState,
  onSignInStateChange,
  relayFetch,
  STORAGE_KEY as RELAY_SESSION_KEY,
  type SignInState,
} from '@/lib/relay-session';
import { CommandLineBar } from '@/components/CommandLineBar';
import { compileDisplayFilter, type CompiledDisplayFilter } from '@/lib/display-filter';
import { IoGraphView, timed, type SetIoSeriesMessage } from '@/components/IoGraphView';
import { createHistory, drillDown, ingestBuckets, ingestStatus, type IoInterval } from '@/lib/io-graph';
import { TcpGraphsView, type PanelTab } from '@/components/TcpGraphsView';
import { FlowLadderView } from '@/components/FlowLadderView';
import { emptyState as emptyTcpGraphState, type TcpGraphState } from '@/lib/tcp-graphs';
import { TcpSamplesPoller, fetchTcpSamples } from '@/lib/tcp-samples-poll';

// KAN-314: a tab with no complete tick for longer than this is stale; a
// rising delivery_status count keeps its banner up this long.
const STALE_AFTER_MS = 5_000;
const DELIVERY_BANNER_CLEAR_MS = 10_000;

export default function TerminalApp() {
  // Application State
  const [activeTab, setTab] = useState<'dashboard' | 'layer' | 'connections' | 'hosts' | 'packets' | 'topology' | 'findings' | 'io'>('dashboard');
  const [followConnection, setFollowConnection] = useState<NetworkConnection | null>(null);
  const closeFollowOnSelectionChange = useCallback((id: string | undefined) => {
    setFollowConnection(current => current?.id === id ? current : null);
  }, []);
  const setActiveTab = useCallback((tab: typeof activeTab) => {
    if (tab !== 'connections') setFollowConnection(null);
    setTab(tab);
  }, []);
  // JAM-18 IO graph: the shared series set (latest io_series_status) and the
  // bucket history. The history is one stable object (fixed-capacity typed
  // arrays mutated in place by the stream handler); ioVersion re-renders.
  const [ioStatus, setIoStatus] = useState<IoSeriesStatus | null>(null);
  const [ioHistory] = useState(createHistory);
  const [ioVersion, setIoVersion] = useState(0);
  // JAM-18 Task 4: an IO graph interval opened in the Packets view. While
  // set, it replaces the shared display filter there with the series' own
  // filter (the shared filter itself is left as it was).
  const [ioDrill, setIoDrill] = useState<{
    timeRange: { fromMs: number; toMs: number };
    header: DrillHeader;
    predicate?: CompiledDisplayFilter;
  } | null>(null);
  const [selectedLayerNum, setSelectedLayerNum] = useState<OSILayerNumber>(7);
  const [selectedTheme, setSelectedTheme] = useState<TerminalTheme>('sophisticated');
  const [isPaused, setIsPaused] = useState(false);
  const pausePending = useRef(false);
  const [crtEnabled, setCrtEnabled] = useState(false);
  const [isInstallOpen, setIsInstallOpen] = useState(false);
  const [agentConnected, setAgentConnected] = useState(false);
  // Live/replay mode (epic #55/JAM-133) — null until the agent's first
  // agent_status tick arrives, same "no placeholder" discipline as
  // stats/captureConfig below. Orthogonal to agentConnected: that answers
  // "is the TCP socket to the agent up at all," this answers "what mode is
  // the agent in" — see the three-state banner derivation below.
  const [agentMode, setAgentMode] = useState<AgentStatus | null>(null);
  // Capture-to-file status (epic #55/JAM-132/GitHub #70, ring rotation
  // JAM-5/GitHub #72) — null until the agent's first capture_file_status
  // tick arrives.
  const [captureFileStatus, setCaptureFileStatus] = useState<CaptureFileStatus | null>(null);
  const [liveLayers, setLiveLayers] = useState<Record<OSILayerNumber, Partial<OSILayerInfo>>>({} as never);
  const layers = useMemo(() => mergeLayerStats(liveLayers), [liveLayers]);
  // JAM-13: measured protocol hierarchy. null until the agent's first
  // protocol_hierarchy_update tick arrives — ProtocolMatrixView shows an
  // honest "not yet measured" state for that gap, never a fabricated one.
  const [protocolHierarchy, setProtocolHierarchy] = useState<ProtocolNode | null>(null);
  // JAM-14/KAN-131: per-host/per-pair traffic rollups, aggregated in the agent
  // so totals survive flow eviction — see docs/wire-protocol.md's
  // endpoint_rollup/conversation_rollup events. Each tick's event carries a
  // bounded part of the agent's table and replaces the previous one wholesale.
  const [endpoints, setEndpoints] = useState<RollupState<Endpoint>>({ status: 'waiting' });
  const [conversations, setConversations] = useState<RollupState<Conversation>>({ status: 'waiting' });
  // The rows as received, before enrichment, so a later result can be applied
  // to them; empty unless that table is ready.
  const endpointRows = useRef<Endpoint[]>([]);
  const conversationRows = useRef<Conversation[]>([]);
  const rollupEnrichment = useRef(new EnrichmentMap());
  // JAM-15: per-protocol service response time, replaced wholesale each
  // tick. null until the first service_time_update arrives.
  const [serviceTimes, setServiceTimes] = useState<ServiceTimeSummary[] | null>(null);
  // Capture health (issue #61) — null until the agent's first capture_stats
  // tick arrives, distinct from "zero drops so far" (a real, healthy state).
  const [captureStats, setCaptureStats] = useState<CaptureStats | null>(null);
  const captureDegraded =
    captureStats !== null &&
    (captureStats.dropped > 0 ||
      captureStats.ifDropped > 0 ||
      captureStats.relayLaggedEvents > 0 ||
      captureStats.unparseableFrames > 0);

  // System Stats State (issue #64) — null until the agent's first
  // system_stats tick arrives; every field is then a real measurement, not
  // a placeholder. HeaderBar/DashboardView render an explicit "—" for
  // anything not yet received.
  const [stats, setStats] = useState<SystemStats | null>(null);

  // Capture-time controls (issue #68) — null until the first capture_config
  // arrives, same "no placeholder" discipline as `stats` above.
  // `captureConfigError` is a one-off signal (an invalid filter/snaplen) —
  // dismissed explicitly (see its banner's button), not auto-cleared by the
  // next capture_config, since a re-send of the same still-unchanged config
  // isn't evidence the rejection was resolved.
  const [captureConfig, setCaptureConfig] = useState<CaptureConfig | null>(null);
  const [captureConfigError, setCaptureConfigError] = useState<string | null>(null);
  const [displayFilter, setDisplayFilter] = useState<{ expression: string; predicate: CompiledDisplayFilter } | null>(null);
  const [displayFilterError, setDisplayFilterError] = useState<string | null>(null);

  // Interface selection (issue #69) — `availableInterfaces` starts empty
  // and is populated on-demand by an explicit `iface list` (or opening the
  // header's picker), not fetched automatically on load, matching this
  // app's existing "opt-in trigger" pattern for enrichment/geoip.
  // `interfaceError` is a one-off rejection signal, same dismiss-don't-
  // auto-clear discipline as `captureConfigError` above.
  const [availableInterfaces, setAvailableInterfaces] = useState<NetworkInterface[]>([]);
  const [interfaceError, setInterfaceError] = useState<string | null>(null);
  // A rejected capture-to-file request is an explicit one-off agent signal;
  // keep it visible until the user dismisses it.
  const [captureFileError, setCaptureFileError] = useState<string | null>(null);
  const [controlError, setControlError] = useState<string | null>(null);
  // KAN-105: whether this browser is signed in to a relay that requires it.
  const [signInState, setSignInState] = useState<SignInState>('unknown');
  // For the storage listener, which must not reload from inside a state updater.
  const signInStateRef = useRef<SignInState>('unknown');
  useEffect(() => {
    signInStateRef.current = signInState;
  }, [signInState]);

  // Connections & Packets State (populated from the live capture stream)
  const [connections, setConnections] = useState<NetworkConnection[]>([]);
  const [packets, setPackets] = useState<PacketFrame[]>([]);
  // Expert Info (JAM-12) — capped the same way `packets` is, reusing
  // packetBufferLimitRef rather than introducing a second buffer-limit
  // command verb for one more stream.
  const [findings, setFindings] = useState<Finding[]>([]);
  const [historyRx, setHistoryRx] = useState<(number | null)[]>([]);
  const [historyTx, setHistoryTx] = useState<(number | null)[]>([]);
  // KAN-314: when this tab last got a complete tick (browser clock), and
  // how long ago that was once it is over STALE_AFTER_MS; null while live.
  const [lastCompleteTickAt, setLastCompleteTickAt] = useState<number | null>(null);
  const [stale, setStale] = useState(false);
  const staleSince = stale ? lastCompleteTickAt : null;
  // After interface_changed, until a tick from the new interface arrives.
  const [interfaceLoading, setInterfaceLoading] = useState(false);
  // This tab's own losses (delivery_status), shown while they keep rising.
  const [deliveryLoss, setDeliveryLoss] = useState<DeliveryLoss | null>(null);
  // Tier B (opt-in decrypted TLS content) — same 100-entry cap discipline
  // as `packets` above, so one busy decrypt-eligible connection can't grow
  // this buffer without bound for the life of the browser tab.
  const [decryptedSegments, setDecryptedSegments] = useState<DecryptedPayloadSegment[]>([]);

  // How many recent items this browser tab keeps, per view (JAM-6/GitHub
  // #73's `buffer packets|connections|decrypted <n>` command-bar verbs).
  // Purely client-side: changing one re-caps what the SSE handler below
  // retains going forward, and never sends anything to the agent — the
  // agent's own flow-table ceiling is `MAX_FLOWS`, a separate, server-side
  // knob. Defaults are the literals these buffers were hard-capped at
  // before this became adjustable.
  const [packetBufferLimit, setPacketBufferLimit] = useState(100);
  const [connectionBufferLimit, setConnectionBufferLimit] = useState(200);
  const [decryptedBufferLimit, setDecryptedBufferLimit] = useState(100);

  // The SSE effect below has an empty dependency array (deliberately — it
  // must open exactly one feed for the life of the component), so
  // its message handler's closure captures whatever these values were on the
  // first render and would never see a later `buffer ...` command. Reading
  // them through refs instead is what actually makes the command take
  // effect; the state copies above exist for rendering (the horizon text)
  // and are the single writer of these refs, kept in sync below.
  const packetBufferLimitRef = useRef(packetBufferLimit);
  // KAN-314: no complete tick for over STALE_AFTER_MS marks the tables
  // stale; StaleMarker counts the seconds itself, so the page re-renders
  // once when it goes stale, not every second.
  useEffect(() => {
    if (lastCompleteTickAt === null) return;
    const timeout = setTimeout(() => setStale(true), STALE_AFTER_MS + 1);
    return () => clearTimeout(timeout);
  }, [lastCompleteTickAt]);
  // KAN-314: closed flows an older tick must not bring back, and the
  // highest interface epoch seen. Both restart with the agent connection.
  const closedTombstones = useRef(new ClosedTombstones());
  const interfaceEpoch = useRef(0);
  // The last complete tick applied; null after a switch or a reconnect, so
  // a counter that restarts never reads as skipped ticks.
  const lastTick = useRef<number | null>(null);
  const decryptedBufferLimitRef = useRef(decryptedBufferLimit);
  useEffect(() => {
    packetBufferLimitRef.current = packetBufferLimit;
    decryptedBufferLimitRef.current = decryptedBufferLimit;
  }, [packetBufferLimit, decryptedBufferLimit]);

  // Ownership enrichment state (spec Components §7's five-state Ownership
  // display, and §1's opt-in disclosure). `enrichmentMode` mirrors the
  // server-side EnrichmentClient's mode (kept in sync via the
  // /api/enrichment/control responses below, not read back from the
  // server); `disclosureText` drives a dismissible banner shown on every
  // enable per spec §1 ("re-shown on every enable").
  const [enrichmentMode, setEnrichmentMode] = useState<'off' | 'on-demand' | 'background'>('off');
  // KAN-323: set by a clear, until enrichment is turned on again here. A
  // result already on its way when the clear ran would otherwise reappear.
  const enrichmentCleared = useRef(false);
  const [disclosureText, setDisclosureText] = useState<string | null>(null);
  const [lookingUpIds, setLookingUpIds] = useState<Set<string>>(new Set());
  const [unavailableIds, setUnavailableIds] = useState<Set<string>>(new Set());
  // Per-connectionId lookup timers, keyed outside React state since they're
  // an implementation detail (not rendered) and need synchronous
  // set/clear access from both requestLookup and the SSE handler below.
  const controlSeq = useRef(new Map<string, number>());
  const lookupTimers = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());

  // Traceroute state (on-demand only — see handleTraceRoute below, the sole
  // trigger). Keyed by connectionId, matching ConnectionsView's props.
  const [traceroute, setTraceroute] = useState<Record<string, TracerouteHop[]>>({});
  const [traceInFlight, setTraceInFlight] = useState<Record<string, boolean>>({});
  // The traceroute_hop/geo_hop_update wire events only carry targetIp, not
  // connectionId — this ref remembers which connection asked for a trace
  // against a given target IP so the SSE handler below can route hops back
  // to the right connection. Populated in handleTraceRoute, read-only from
  // the SSE effect. A ref (not state) because it's write-once-per-trace
  // bookkeeping that should never itself trigger a re-render.
  const targetIpToConnectionId = useRef<Map<string, string>>(new Map());

  // KAN-129: the TCP graphs panel for one flow, polled from
  // /api/tcp-samples while it is open and the capture is live.
  const [tcpGraphsFor, setTcpGraphsFor] = useState<string | null>(null);
  const [tcpGraphState, setTcpGraphState] = useState<TcpGraphState | null>(null);
  const [tcpGraphError, setTcpGraphError] = useState<number | null>(null);
  const tcpPoller = useRef<TcpSamplesPoller | null>(null);
  // Polled only while it is on screen: the panel lives in the Sockets tab.
  const tcpGraphsLive = agentConnected && !isPaused && activeTab === 'connections';
  // KAN-130 plan P8: the panel's tab; both tabs read the one poller's state.
  const [tcpPanelTab, setTcpPanelTab] = useState<PanelTab>('graphs');
  // KAN-130 plan P7: a frame the Packets view is asked to select.
  const [focusPacketId, setFocusPacketId] = useState<string | undefined>(undefined);
  const clearFocusPacket = useCallback(() => setFocusPacketId(undefined), []);
  const openTcpGraphs = (connectionId: string, tab: PanelTab = 'graphs') => {
    setTcpPanelTab(tab);
    // Already open: its poller holds the samples, so keep what is shown.
    if (connectionId === tcpGraphsFor) return;
    setTcpGraphsFor(connectionId);
    setTcpGraphState(emptyTcpGraphState(connectionId));
    setTcpGraphError(null);
  };
  // KAN-130 spec D4 / plan P7: a linked ladder arrow opens its frame in the
  // Packets view. The lookup is repeated here, at click time.
  const openLadderFrame = (packetId: string): string | null => {
    const target = packets.find((p) => p.id === packetId);
    if (!target) return 'This frame has left the packet view.';
    if (displayFilter?.predicate && !displayFilter.predicate({ kind: 'packet', packet: target })) {
      return 'That frame is hidden by the display filter.';
    }
    setIoDrill(null);
    setFocusPacketId(packetId);
    setActiveTab('packets');
    return null;
  };
  useEffect(() => {
    if (tcpGraphsFor === null) return;
    const poller = new TcpSamplesPoller(tcpGraphsFor, fetchTcpSamples, { onState: setTcpGraphState, onError: setTcpGraphError });
    tcpPoller.current = poller;
    return () => {
      poller.stop();
      tcpPoller.current = null;
    };
  }, [tcpGraphsFor]);
  useEffect(() => {
    const poller = tcpPoller.current;
    if (!poller) return;
    if (tcpGraphsLive) poller.start();
    else poller.stop();
  }, [tcpGraphsFor, tcpGraphsLive]);

  // KAN-105: sign-in state. A 401 from any API call reports signed-out; a
  // token stored by another tab (npm run open) reloads a signed-out page so
  // it picks the session up.
  useEffect(() => {
    const off = onSignInStateChange((reported) => setSignInState((current) => nextSignInState(current, reported)));
    const onStorage = (event: StorageEvent) => {
      const current = signInStateRef.current;
      if (event.key === RELAY_SESSION_KEY && event.newValue && (current === 'signed-out' || current === 'link-invalid' || current === 'sign-in-failed')) {
        window.location.reload();
      }
    };
    window.addEventListener('storage', onStorage);
    return () => {
      off();
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  // Live Capture Stream — replaces the old simulation loop
  useEffect(() => {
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
        setIoVersion(ioHistory.version);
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
    const applyEvent = (data: ReturnType<typeof JSON.parse>) => {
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
        setFollowConnection(null);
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
        // A result arrived for this connectionId — it's no longer "in
        // flight," and if it had previously timed out into "unavailable"
        // (e.g. a slow background-mode lookup that finished late), a real
        // result should supersede that state rather than leave it stuck.
        const timer = lookupTimers.current.get(data.connectionId);
        if (timer) {
          clearTimeout(timer);
          lookupTimers.current.delete(data.connectionId);
        }
        setLookingUpIds((prev) => {
          if (!prev.has(data.connectionId)) return prev;
          const next = new Set(prev);
          next.delete(data.connectionId);
          return next;
        });
        setUnavailableIds((prev) => {
          if (!prev.has(data.connectionId)) return prev;
          const next = new Set(prev);
          next.delete(data.connectionId);
          return next;
        });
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
        ingestStatus(ioHistory, status);
        setIoStatus(status);
        scheduleIoRender();
        return;
      }
      if (data.type === 'io_buckets') {
        const buckets = mapIoBucketsEvent(data);
        timed('io-graph-ingest', () => ingestBuckets(ioHistory, buckets));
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
  }, [ioHistory]); // ioHistory is one stable object; the stream is opened once

  // JAM-18 Task 4: open one series' interval in the Packets view, with the
  // agent's counts for it captured now (the header compares them with the
  // packets buffered, which it recounts on every render).
  const openIoDrill = (seriesId: string, interval: IoInterval, startMs: number) => {
    const info = drillDown(ioHistory, seriesId, interval, startMs);
    if (!info) return;
    const filter = ioStatus?.series.find((s) => s.id === seriesId)?.filter ?? '';
    let predicate: CompiledDisplayFilter | undefined;
    let filterError: string | undefined;
    if (filter.trim()) {
      const compiled = compileDisplayFilter(filter);
      if (compiled.ok) predicate = compiled.predicate;
      else filterError = `${compiled.error.message} at position ${compiled.error.position}`;
    }
    setIoDrill({ timeRange: { fromMs: info.fromMs, toMs: info.toMs }, header: { info, filter, filterError }, predicate });
    setActiveTab('packets');
  };

  // JAM-18: replaces the agent's shared IO graph series set. The route
  // validates and forwards; the agent's answer arrives as io_series_status.
  const sendIoSeries = async (message: SetIoSeriesMessage): Promise<boolean> => {
    try {
      const res = await relayFetch('/api/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(message),
      });
      return res.ok;
    } catch {
      return false;
    }
  };

  // KAN-290: a new request clears only its own earlier failure, so opening
  // the interface picker or starting a trace doesn't wipe an unrelated
  // error before it has been read.
  const clearControlErrorStartingWith = (prefix: string) => {
    setControlError((prev) => (prev?.startsWith(prefix) ? null : prev));
  };
  const clearOwnControlError = (label: string) => clearControlErrorStartingWith(`${label} request failed`);

  // Sends a pause/resume control message to the capture agent via the relay.
  const sendControl = async (type: 'pause' | 'resume') => {
    clearOwnControlError('Capture control');
    try {
      const res = await relayFetch('/api/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type }),
      });
      if (!res.ok) {
        setControlError(`Capture control request failed (HTTP ${res.status}).`);
        return false;
      }
      return true;
    } catch {
      setControlError('Capture control request failed.');
      return false;
    }
  };

  // Toggles ownership enrichment mode via /api/enrichment/control (Task 9's
  // route, backed by Task 8's EnrichmentClient). Re-shows the disclosure
  // banner on every enable (on-demand or background), per spec §1.
  // Wipe any in-flight/unavailable bookkeeping along with the server-side
  // cache+log clear — a stale "Looking up…" or "Unavailable" badge left over
  // from before the clear would be misleading once enrichment is off and the
  // cache is gone.
  // KAN-323: results already on screen go too, and results arriving before
  // enrichment is turned on again are ignored.
  const resetAfterClear = () => {
    enrichmentCleared.current = true;
    setEnrichmentMode('off');
    for (const timer of lookupTimers.current.values()) clearTimeout(timer);
    lookupTimers.current.clear();
    setLookingUpIds(new Set());
    setUnavailableIds(new Set());
    rollupEnrichment.current.clear();
    setConnections(withoutEnrichment);
    setEndpoints((prev) =>
      prev.status === 'ready' ? { ...prev, rows: withEnrichment(endpointRows.current, rollupEnrichment.current) } : prev,
    );
    setConversations((prev) =>
      prev.status === 'ready' ? { ...prev, rows: withEnrichment(conversationRows.current, rollupEnrichment.current) } : prev,
    );
  };

  const enrichmentControl = async (action: string) => {
    // Every enrichment message, including the "waiting for the disk" one,
    // starts with "Enrichment ".
    clearControlErrorStartingWith('Enrichment ');
    try {
      const res = await relayFetch('/api/enrichment/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action }),
      });
      if (!res.ok) {
        setControlError(`Enrichment control request failed (HTTP ${res.status}).`);
        // The server turns lookups off before it wipes, so a clear it
        // reports as failed or timed out has still turned them off (KAN-317,
        // KAN-319). Any other failure may not have reached it, so the mode
        // is left as it was.
        if (action === 'clear' && res.status === 500) {
          const failure = await res.json().catch(() => null);
          if (failure?.error === 'clear failed' || failure?.error === 'clear timed out') resetAfterClear();
          if (failure?.error === 'clear timed out') {
            setControlError('Enrichment clear is waiting for the disk. Lookups are off; run enrich clear again later to confirm it finished.');
          }
        }
        return;
      }
      const body = await res.json();
      if (body.disclosureText) setDisclosureText(body.disclosureText); // re-shown on every enable, per spec §1
      if (action === 'enable' || action === 'enable_background') enrichmentCleared.current = false;
      if (action === 'enable') setEnrichmentMode('on-demand');
      if (action === 'enable_background') setEnrichmentMode('background');
      if (action === 'disable') setEnrichmentMode('off');
      if (action === 'disable_background') setEnrichmentMode('on-demand');
      if (action === 'clear') resetAfterClear();
    } catch {
      setControlError('Enrichment control request failed.');
    }
  };

  // How long to wait for a connection_enrichment event before treating a
  // lookup as "Unavailable" rather than leaving it on "Looking up…"
  // forever. Generous on purpose: RequestQueue can hold a lookup for up to
  // ~10s of jittered spacing (lib/enrichment/request-queue.ts) before even
  // dispatching it, on top of RdapClient's own 10s request timeout
  // (lib/enrichment/rdap-client.ts) — 25s covers both with margin.
  const LOOKUP_TIMEOUT_MS = 25_000;

  const requestLookup = (connectionId: string, remoteAddr: string) => {
    setLookingUpIds((prev) => new Set(prev).add(connectionId));
    setUnavailableIds((prev) => {
      if (!prev.has(connectionId)) return prev;
      const next = new Set(prev);
      next.delete(connectionId);
      return next;
    });

    const existing = lookupTimers.current.get(connectionId);
    if (existing) clearTimeout(existing);
    // Ends this lookup as "Unavailable", unless a newer lookup for the same
    // connection has replaced it.
    const isCurrent = () => lookupTimers.current.get(connectionId) === timer;
    const markUnavailable = () => {
      if (!isCurrent()) return;
      clearTimeout(timer);
      lookupTimers.current.delete(connectionId);
      setLookingUpIds((prev) => {
        if (!prev.has(connectionId)) return prev;
        const next = new Set(prev);
        next.delete(connectionId);
        return next;
      });
      setUnavailableIds((prev) => new Set(prev).add(connectionId));
    };
    const timer = setTimeout(markUnavailable, LOOKUP_TIMEOUT_MS);
    lookupTimers.current.set(connectionId, timer);

    // KAN-290: a lookup the server never accepted can't produce a result,
    // so it's unavailable now rather than after LOOKUP_TIMEOUT_MS, and the
    // banner says the request failed rather than that no data exists.
    clearOwnControlError('Ownership lookup');
    void (async () => {
      try {
        const res = await relayFetch('/api/enrichment/lookup', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ connectionId, remoteAddr }),
        });
        if (res.ok || !isCurrent()) return;
        setControlError(`Ownership lookup request failed (HTTP ${res.status}).`);
      } catch {
        if (!isCurrent()) return;
        setControlError('Ownership lookup request failed.');
      }
      markUnavailable();
    })();
  };

  // JAM-14: ownership lookup for an Endpoints-table row. Reuses
  // requestLookup wholesale rather than a parallel implementation — there's
  // no dedicated host-keyed wire event, so the host string itself stands in
  // for connectionId (EnrichmentClient's cache is keyed by remoteAddr
  // regardless, same as it already is for multiple per-flow lookups against
  // one host today). The connection_enrichment handler applies the result to
  // all matching endpoint/conversation rows by the event's remoteAddr.
  const requestEndpointLookup = (host: string) => requestLookup(host, host);

  // Traceroute is on-demand only — this is the sole trigger for a trace
  // anywhere in the app (see the design spec's Explicitly out of scope
  // section and the implementation plan's Global Constraints).
  const handleTraceRoute = (connectionId: string, remoteAddr: string) => {
    let previousHops: TracerouteHop[] | undefined;
    const previousOwner = targetIpToConnectionId.current.get(remoteAddr);
    targetIpToConnectionId.current.set(remoteAddr, connectionId);
    setTraceroute((prev) => {
      previousHops = prev[connectionId];
      return { ...prev, [connectionId]: [] };
    });
    setTraceInFlight((prev) => ({ ...prev, [connectionId]: true }));
    clearOwnControlError('Traceroute');
    // KAN-290: a trace that never started sends no hops and no completion,
    // so the button is re-enabled, the last trace is put back and the
    // failure shown here.
    void (async () => {
      try {
        const res = await relayFetch('/api/traceroute/start', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ connectionId, remoteAddr }),
        });
        if (res.ok) return;
        setControlError(`Traceroute request failed (HTTP ${res.status}).`);
      } catch {
        setControlError('Traceroute request failed.');
      }
      // Hand late hops for this target back to whichever trace owned it.
      if (targetIpToConnectionId.current.get(remoteAddr) === connectionId) {
        if (previousOwner) targetIpToConnectionId.current.set(remoteAddr, previousOwner);
        else targetIpToConnectionId.current.delete(remoteAddr);
      }
      setTraceroute((prev) => {
        // Restore only while nothing has been merged since the reset.
        if (prev[connectionId]?.length) return prev;
        const next = { ...prev };
        if (previousHops) next[connectionId] = previousHops;
        else delete next[connectionId];
        return next;
      });
      setTraceInFlight((prev) => ({ ...prev, [connectionId]: false }));
    })();
  };

  // GeoIP mode is opt-in and runtime-only (never persisted) — see
  // lib/geoip.ts and docs/geoip-protocol.md.
  const sendGeoIpControl = async (action: 'enable' | 'disable' | 'clear') => {
    clearOwnControlError('GeoIP control');
    try {
      const res = await relayFetch('/api/geoip/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action }),
      });
      if (!res.ok) setControlError(`GeoIP control request failed (HTTP ${res.status}).`);
    } catch {
      setControlError('GeoIP control request failed.');
    }
  };

  // KAN-290: posts one agent control message and shows a request that failed
  // or was refused in the control-error banner, naming the control (and
  // clearing only that control's earlier failure). The
  // agent still validates the message itself and reports its own rejections
  // as events (`capture_file_error`, ...); this covers only the request.
  const postControl = async (label: string, message: Record<string, unknown>) => {
    clearOwnControlError(label);
    // A slower earlier request of the same control must not report over a
    // later one.
    const seq = (controlSeq.current.get(label) ?? 0) + 1;
    controlSeq.current.set(label, seq);
    const isLatest = () => controlSeq.current.get(label) === seq;
    try {
      const res = await relayFetch('/api/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(message),
      });
      if (!res.ok && isLatest()) setControlError(`${label} request failed (HTTP ${res.status}).`);
    } catch {
      if (isLatest()) setControlError(`${label} request failed.`);
    }
  };

  // Capture-time controls (issue #68) — routed through the same
  // /api/control endpoint as pause/resume, since both are just control
  // messages forwarded to the agent's existing control channel.
  const sendCaptureFilter = (filter: string) => {
    void postControl('Capture filter', { type: 'set_capture_filter', filter });
  };
  const sendSnaplen = (bytes: number) => {
    void postControl('Snaplen', { type: 'set_snaplen', bytes });
  };

  // Capture-to-file (epic #55/JAM-132/GitHub #70, ring rotation JAM-5/
  // GitHub #72) — the same /api/control POST route as pause/filter/snaplen
  // above; no dedicated route. The agent is the authoritative validator and
  // reports a rejection via `capture_file_error`, so nothing here tries to
  // second-guess whether a path is writable.
  const sendStartCaptureFile = (
    path: string,
    ring?: { mode: string; threshold: number },
    autostop?: { mode: string; threshold: number },
  ) => {
    // A new explicit attempt supersedes the previous rejection. If this
    // attempt is also rejected, the agent will send a fresh error event.
    setCaptureFileError(null);
    void postControl('Capture file start', { type: 'start_capture_file', path, ring, autostop });
  };
  const sendStopCaptureFile = () => {
    void postControl('Capture file stop', { type: 'stop_capture_file' });
  };

  // Parses the `ring`/`autostop` option pairs out of a `capture <path> ...`
  // command's token list. Returns `undefined` when the keyword is absent
  // (the common case — a plain, non-rotating capture) and `null` when it's
  // present but malformed, which the caller treats as "don't send anything"
  // rather than silently starting a capture with the option dropped.
  const parseCaptureOption = (
    tokens: string[],
    keyword: string,
    allowedModes: string[],
  ): { mode: string; threshold: number } | undefined | null => {
    const idx = tokens.indexOf(keyword);
    if (idx === -1) return undefined;
    const mode = tokens[idx + 1];
    const threshold = Number(tokens[idx + 2]);
    if (!mode || !allowedModes.includes(mode)) return null;
    if (!Number.isInteger(threshold) || threshold <= 0) return null;
    return { mode, threshold };
  };

  // Interface selection (issue #69). Listing is on-demand only (the header
  // picker requests it when opened; `iface list` does the same from the
  // command bar) — never fetched automatically, matching this app's
  // existing opt-in-trigger pattern for enrichment/geoip.
  const sendListInterfaces = () => {
    void postControl('Interface list', { type: 'list_interfaces' });
  };
  const sendSetInterface = (name: string) => {
    void postControl('Interface switch', { type: 'set_interface', name });
  };

  // These async control handlers report their own failures in the banner.
  // Command Line Handler
  const handleExecuteCommand = (cmdStr: string) => {
    const parts = cmdStr.toLowerCase().split(' ');
    const mainCmd = parts[0];
    const arg1 = parts[1];

    if (mainCmd === 'dash' || mainCmd === 'dashboard') {
      setActiveTab('dashboard');
    } else if (mainCmd === 'layer' && arg1) {
      const num = Number.parseInt(arg1, 10) as OSILayerNumber;
      if (num >= 1 && num <= 7) {
        setSelectedLayerNum(num);
        setActiveTab('layer');
      }
    } else if (mainCmd === 'conn' || mainCmd === 'sockets' || mainCmd === 'connections') {
      setActiveTab('connections');
    } else if (mainCmd === 'pcap' || mainCmd === 'packets') {
      setActiveTab('packets');
    } else if (mainCmd === 'matrix' || mainCmd === 'topology') {
      setActiveTab('topology');
    } else if (mainCmd === 'io' || mainCmd === 'iograph') {
      setActiveTab('io');
    } else if (mainCmd === 'theme' && arg1) {
      if (THEMES[arg1 as TerminalTheme]) {
        setSelectedTheme(arg1 as TerminalTheme);
      }
    } else if (mainCmd === 'pause') {
      void sendControl('pause');
    } else if (mainCmd === 'resume') {
      void sendControl('resume');
    } else if (mainCmd === 'reset') {
      setConnections([]);
      setPackets([]);
      setDecryptedSegments([]);
      setFollowConnection(null);
      setFindings([]);
    } else if (mainCmd === 'geoip' && arg1 === 'enable') {
      void sendGeoIpControl('enable');
    } else if (mainCmd === 'geoip' && arg1 === 'disable') {
      void sendGeoIpControl('disable');
    } else if (mainCmd === 'geoip' && arg1 === 'clear') {
      void sendGeoIpControl('clear');
    } else if (['install', 'macos', 'brew', 'curl', 'sw_vers'].includes(mainCmd)) {
      setIsInstallOpen(true);
    } else if (mainCmd === 'enrich' && arg1 === 'on') {
      void enrichmentControl('enable');
    } else if (mainCmd === 'enrich' && arg1 === 'off') {
      void enrichmentControl('disable');
    } else if (mainCmd === 'enrich' && arg1 === 'background' && parts[2] === 'on') {
      // `parts` comes from cmdStr.toLowerCase().split(' ') above, so this
      // three-token form is reachable — a two-token-only mainCmd/arg1 check
      // would silently drop the "on"/"off" token here.
      void enrichmentControl('enable_background');
    } else if (mainCmd === 'enrich' && arg1 === 'background' && parts[2] === 'off') {
      void enrichmentControl('disable_background');
    } else if (mainCmd === 'enrich' && arg1 === 'clear') {
      void enrichmentControl('clear');
    } else if (mainCmd === 'display') {
      const expression = cmdStr.includes(' ') ? cmdStr.slice(cmdStr.indexOf(' ') + 1).trim() : '';
      if (expression.toLowerCase() === 'clear') {
        setDisplayFilter(null);
        setDisplayFilterError(null);
      } else {
        const result = compileDisplayFilter(expression);
        if (result.ok) {
          setDisplayFilter({ expression, predicate: result.predicate });
          setDisplayFilterError(null);
        } else {
          setDisplayFilterError(`Display filter error: ${result.error.message} at token "${result.error.token}" (character ${result.error.position + 1}).`);
        }
      }
    } else if (mainCmd === 'filter' && arg1 === 'clear') {
      sendCaptureFilter('');
    } else if (mainCmd === 'filter' && arg1) {
      // The BPF expression's case matters (e.g. a hostname in `host
      // Example.com`), so this is sliced off the ORIGINAL cmdStr, not the
      // lowercased `parts` used for command routing above.
      const filterExpr = cmdStr.slice(cmdStr.indexOf(' ') + 1).trim();
      if (filterExpr) sendCaptureFilter(filterExpr);
    } else if (mainCmd === 'snaplen' && arg1 === 'full') {
      sendSnaplen(65535);
    } else if (mainCmd === 'snaplen' && arg1) {
      const bytes = Number.parseInt(arg1, 10);
      if (Number.isInteger(bytes) && bytes > 0) sendSnaplen(bytes);
    } else if (mainCmd === 'iface' && arg1 === 'list') {
      sendListInterfaces();
    } else if (mainCmd === 'iface' && arg1) {
      // Interface names (en0, lo0, utun8, ...) are conventionally already
      // lowercase, so the pre-lowercased `arg1` is fine here — unlike a
      // free-text filter expression, there's no case-sensitive content to
      // preserve.
      sendSetInterface(arg1);
    } else if (mainCmd === 'capture' && arg1 === 'stop') {
      sendStopCaptureFile();
    } else if (mainCmd === 'capture' && arg1) {
      // `capture /Users/Me/Captures/Run1.pcapng ring size 104857600 autostop duration 3600`
      //
      // A filesystem path is case-sensitive on any volume that isn't
      // case-insensitive, so the path is sliced off the ORIGINAL cmdStr,
      // not the lowercased `parts` used for routing — the same precedent
      // `filter <expr>` sets above, and the single thing most likely to
      // regress here (see lib/__tests__/page-command-bar-capture.test.tsx).
      const rest = cmdStr.slice(cmdStr.indexOf(' ') + 1).trim();
      const tokens = rest.split(/\s+/);
      const path = tokens[0];
      // The option KEYWORDS and mode names are matched case-insensitively
      // (they're command syntax, not data) while the path above keeps its
      // case. Lowercasing only the tokens used for option lookup is what
      // keeps those two requirements from fighting.
      const optionTokens = tokens.map((t) => t.toLowerCase());
      const ring = parseCaptureOption(optionTokens, 'ring', ['size', 'duration', 'count']);
      const autostop = parseCaptureOption(optionTokens, 'autostop', ['duration', 'totalsize']);
      // A malformed option is refused locally rather than sent with the
      // option silently dropped — starting an un-rotated, un-autostopped
      // capture when the operator asked for both is the worse failure.
      if (path && ring !== null && autostop !== null) {
        sendStartCaptureFile(
          path,
          ring,
          // The wire contract spells this mode "totalSize" (camelCase);
          // the command bar accepts it in any case, so it's normalized
          // back here rather than at the parse site.
          autostop && autostop.mode === 'totalsize' ? { ...autostop, mode: 'totalSize' } : autostop,
        );
      }
    } else if (mainCmd === 'buffer' && arg1 && parts[2]) {
      // Purely client-side: re-caps what this tab keeps, no agent
      // round-trip. A non-positive or unparseable count is ignored rather
      // than clamped, matching `snaplen <n>`'s own validation posture.
      const n = Number.parseInt(parts[2], 10);
      if (Number.isInteger(n) && n > 0) {
        // Each branch also truncates what's already held. Without this, a
        // LOWERED limit would only take effect on the next event of that
        // kind — so `buffer packets 10` on an idle capture would leave 100
        // packets on screen indefinitely, which reads as the command
        // having been ignored. Raising a limit needs no equivalent (the
        // dropped items are gone), it just lets the buffer grow again.
        if (arg1 === 'packets') {
          setPacketBufferLimit(n);
          setPackets((prev) => prev.slice(0, n));
        } else if (arg1 === 'connections') {
          // KAN-314: a display limit only; every live row stays.
          setConnectionBufferLimit(n);
        } else if (arg1 === 'decrypted') {
          setDecryptedBufferLimit(n);
          setDecryptedSegments((prev) => prev.slice(0, n));
        }
      }
    }
  };

  const themeConfig = THEMES[selectedTheme];
  const activeLayer = layers.find((l) => l.layer === selectedLayerNum) || layers[0];

  // Persistent, always-visible indicator that Tier B (opt-in decrypted TLS
  // content) is active for at least one connection — never ambient/silent,
  // per the spec's "decrypting must always be visible" requirement. Derived
  // straight from having seen any decrypted_payload events for a still-open
  // connection, rather than a dedicated wire signal (see docs/wire-protocol.md
  // and the plan's Self-Review Notes for why: threading the wrapped
  // command string through to the browser is flagged there as a follow-up,
  // not built in this pass — this connection-count banner is the interim
  // stand-in that still satisfies "never silent").
  const decryptingConnectionIds = new Set(decryptedSegments.map((s) => s.connectionId));
  const isDecrypting = decryptingConnectionIds.size > 0;

  // Three-state mode banner (epic #55/JAM-133's UI honesty requirement: "the
  // UI must say 'replaying <file>' rather than implying live capture").
  // Order matters: disconnected (no TCP socket at all) always wins over
  // whatever mode was last known, since a disconnected agent's last-known
  // mode is stale information. 'live' renders no banner, matching the
  // pre-existing "no banner when connected" behavior exactly.
  const bannerState: 'disconnected' | 'live' | 'replaying' = !agentConnected
    ? 'disconnected'
    : agentMode?.mode === 'replay'
      ? 'replaying'
      : 'live';

  return (
    <div className={`min-h-screen ${themeConfig.bg} ${themeConfig.text} font-mono flex flex-col justify-between overflow-x-hidden relative select-none transition-colors duration-300`}>
      <SignInNotice state={signInState} />

      {bannerState === 'disconnected' && (
        <div className="w-full bg-red-900/40 border-b border-red-700 text-red-200 text-sm px-4 py-2">
          capture agent not connected — run <code>./capture-agent</code> in <code>capture-agent/</code> (see capture-agent/README.md)
        </div>
      )}

      {bannerState === 'replaying' && (
        <div className="w-full bg-sky-900/40 border-b border-sky-700 text-sky-200 text-sm px-4 py-2">
          replaying <code>{agentMode?.replaySource ?? 'unknown file'}</code> — not a live capture
          {agentMode?.directionAttributionUnavailable &&
            ' — direction (rx/tx) could not be determined for this file and is shown positionally, not authoritatively'}
        </div>
      )}

      {/* Capture-side loss (issue #61): kernel/driver drops or a lagging
          relay both mean data never reached this UI at all — distinct from,
          and a precondition for trusting, any connection's own loss %
          below. Shown whenever any of the three counters is nonzero;
          persistent (not dismissible) since it stays true until the
          underlying cause does. */}
      {captureDegraded && captureStats && (
        <div className="w-full bg-red-900/40 border-b border-red-700 text-red-200 text-sm px-4 py-2">
          capture degraded — {captureStats.dropped + captureStats.ifDropped} frame(s) dropped by the kernel/driver
          {captureStats.relayLaggedEvents > 0 && `, ${captureStats.relayLaggedEvents} event(s) dropped for a lagging client`}
          {captureStats.unparseableFrames > 0 && `, ${captureStats.unparseableFrames} frame(s) could not be parsed (non-IP traffic excluded)`}
          {' '}— per-connection loss figures below may under-report
        </div>
      )}

      {/* KAN-314: this tab fell behind the agent (its own delivery_status).
          The agent's capture loss is the banner above. */}
      {deliveryLoss && (
        <div role="status" className="w-full bg-amber-900/40 border-b border-amber-700 text-amber-200 text-sm px-4 py-2">
          {`this tab fell behind — ${[
            deliveryLoss.stateTicksSkipped > 0 && `${deliveryLoss.stateTicksSkipped} updates skipped; the tables show the newest complete tick`,
            deliveryLoss.streamEventsDropped > 0 && `${deliveryLoss.streamEventsDropped} live packets/findings dropped`,
          ].filter(Boolean).join('; ')}`}
        </div>
      )}

      {isDecrypting && (
        <div className="w-full bg-amber-900/40 border-b border-amber-700 text-amber-200 text-sm px-4 py-2">
          Decrypting traffic for: {decryptingConnectionIds.size} connection(s) — Tier B opt-in content visible in LIVE PCAP
        </div>
      )}

      {/* A rejected `filter`/`snaplen` command bar action (issue #68) —
          dismissible rather than auto-cleared, since a later capture_config
          re-send carries the same (unchanged, still rejected) config and
          isn't itself evidence the operator has fixed it. */}
      {captureConfigError && (
        <div className="w-full bg-red-900/40 border-b border-red-700 text-red-200 text-sm px-4 py-2 flex items-start justify-between gap-3">
          <span>capture config rejected — {captureConfigError}</span>
          <button
            onClick={() => setCaptureConfigError(null)}
            className="shrink-0 text-red-200 hover:text-white font-bold"
            aria-label="Dismiss capture config error"
          >
            [CLOSE]
          </button>
        </div>
      )}

      {/* A rejected `iface <name>` switch (issue #69) — dismissible, same
          reasoning as the capture-config error above. Cleared automatically
          on a successful switch (interface_changed), unlike that one,
          since interface_changed only ever fires on success — real
          evidence the rejection was resolved. */}
      {interfaceError && (
        <div className="w-full bg-red-900/40 border-b border-red-700 text-red-200 text-sm px-4 py-2 flex items-start justify-between gap-3">
          <span>interface switch rejected — {interfaceError}</span>
          <button
            onClick={() => setInterfaceError(null)}
            className="shrink-0 text-red-200 hover:text-white font-bold"
            aria-label="Dismiss interface error"
          >
            [CLOSE]
          </button>
        </div>
      )}

      {captureFileError && (
        <div className="w-full bg-red-900/40 border-b border-red-700 text-red-200 text-sm px-4 py-2 flex items-start justify-between gap-3">
          <span>capture file rejected — {captureFileError}</span>
          <button
            onClick={() => setCaptureFileError(null)}
            className="shrink-0 text-red-200 hover:text-white font-bold"
            aria-label="Dismiss capture file error"
          >
            [CLOSE]
          </button>
        </div>
      )}

      {controlError && (
        <div className="w-full bg-red-900/40 border-b border-red-700 text-red-200 text-sm px-4 py-2 flex items-start justify-between gap-3">
          <span>{controlError}</span>
          <button
            onClick={() => setControlError(null)}
            className="shrink-0 text-red-200 hover:text-white font-bold"
            aria-label="Dismiss control error"
          >
            [CLOSE]
          </button>
        </div>
      )}

      {/* Ownership enrichment disclosure — re-shown on every "enrich on" /
          "enrich background on", per spec §1. Simple dismissible banner,
          consistent with the "agent not connected" banner's styling above,
          not a full modal. */}
      {disclosureText && (
        <div className="w-full bg-amber-900/40 border-b border-amber-700 text-amber-100 text-sm px-4 py-2 flex items-start justify-between gap-3">
          <span>{disclosureText}</span>
          <button
            onClick={() => setDisclosureText(null)}
            className="shrink-0 text-amber-200 hover:text-white font-bold"
            aria-label="Dismiss disclosure"
          >
            [CLOSE]
          </button>
        </div>
      )}

      {/* CRT Scanline Overlay Effect */}
      {crtEnabled && <div className="pointer-events-none fixed inset-0 z-50 crt-scanlines opacity-40"></div>}

      <div className="flex-1 flex flex-col">
        {/* Header Navigation Bar */}
        <HeaderBar
          stats={stats}
          captureConfig={captureConfig}
          captureFileStatus={captureFileStatus}
          availableInterfaces={availableInterfaces}
          onListInterfaces={sendListInterfaces}
          onSelectInterface={sendSetInterface}
          theme={themeConfig}
          onSelectTheme={setSelectedTheme}
          isPaused={isPaused}
          onTogglePause={async () => {
            if (pausePending.current) return;
            pausePending.current = true;
            try {
              const next = !isPaused;
              if (await sendControl(next ? 'pause' : 'resume')) setIsPaused(next);
            } finally {
              pausePending.current = false;
            }
          }}
          onReset={() => {
            setConnections([]);
            setPackets([]);
            setDecryptedSegments([]);
            setFollowConnection(null);
            setFindings([]);
          }}
          crtEnabled={crtEnabled}
          onToggleCrt={() => setCrtEnabled(!crtEnabled)}
          onOpenInstall={() => setIsInstallOpen(true)}
        />

        {/* View Navigation Tabs Bar (F1-F6) */}
        <nav className={`bg-slate-950 border-b ${themeConfig.border} px-3 py-1.5 flex items-center space-x-1 overflow-x-auto text-xs`}>
          <button
            onClick={() => setActiveTab('dashboard')}
            data-testid="tab-dashboard"
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
              activeTab === 'dashboard'
                ? themeConfig.highlight
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <BarChart2 className="h-3.5 w-3.5" />
            <span>F1: DASHBOARD</span>
          </button>

          <button
            onClick={() => setActiveTab('layer')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
              activeTab === 'layer'
                ? themeConfig.highlight
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Layers className="h-3.5 w-3.5" />
            <span>F2: LAYER {selectedLayerNum} INSPECTOR</span>
          </button>

          <button
            onClick={() => setActiveTab('connections')}
            data-testid="tab-connections"
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
              activeTab === 'connections'
                ? themeConfig.highlight
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Network className="h-3.5 w-3.5" />
            <span>F3: SOCKETS ({connections.length})</span>
          </button>

          <button
            onClick={() => setActiveTab('hosts')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
              activeTab === 'hosts'
                ? themeConfig.highlight
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Users className="h-3.5 w-3.5" />
            <span>F7: HOSTS ({endpoints.status === 'ready' ? endpoints.bounds.tracked.toLocaleString('en-US') : '–'})</span>
          </button>

          <button
            onClick={() => setActiveTab('packets')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
              activeTab === 'packets'
                ? themeConfig.highlight
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Radio className="h-3.5 w-3.5" />
            <span>F4: LIVE PCAP ({packets.length})</span>
          </button>

          <button
            onClick={() => setActiveTab('topology')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
              activeTab === 'topology'
                ? themeConfig.highlight
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <Globe className="h-3.5 w-3.5" />
            <span>F5: TOPOLOGY</span>
          </button>

          <button
            onClick={() => setActiveTab('findings')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
              activeTab === 'findings'
                ? themeConfig.highlight
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            <span>F6: FINDINGS ({findings.length})</span>
          </button>

          <button
            onClick={() => setActiveTab('io')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
              activeTab === 'io'
                ? themeConfig.highlight
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
            }`}
            data-testid="tab-io"
          >
            <Activity className="h-3.5 w-3.5" />
            <span>F8: IO GRAPH</span>
          </button>

        </nav>

        {/* Active View Container */}
        <main className="flex-1 max-w-7xl w-full mx-auto">
          {activeTab === 'dashboard' && (
            <DashboardView
              layers={layers}
              stats={stats}
              theme={themeConfig}
              onSelectLayer={(num) => {
                setSelectedLayerNum(num);
                setActiveTab('layer');
              }}
              historyRx={historyRx}
              historyTx={historyTx}
              staleSince={staleSince}
            />
          )}

          {activeTab === 'layer' && (
            <LayerDetailView
              layer={activeLayer}
              theme={themeConfig}
              onBack={() => setActiveTab('dashboard')}
              onSelectLayer={(num) => setSelectedLayerNum(num)}
            />
          )}

          {activeTab === 'connections' && followConnection && (
            <FollowStreamView connection={followConnection} onClose={() => setFollowConnection(null)} />
          )}

          {activeTab === 'connections' && (
            <ConnectionsView
              connections={connections}
              staleSince={staleSince}
              loading={interfaceLoading}
              theme={themeConfig}
              enrichmentMode={enrichmentMode}
              onRequestLookup={requestLookup}
              lookingUpIds={lookingUpIds}
              unavailableIds={unavailableIds}
              traceroute={traceroute}
              traceInFlight={traceInFlight}
              onTraceRoute={handleTraceRoute}
              onOpenTcpGraphs={(id) => openTcpGraphs(id, 'graphs')}
              onOpenLadder={(id) => openTcpGraphs(id, 'ladder')}
              onFollowStream={setFollowConnection}
              onSelectionChange={closeFollowOnSelectionChange}
              captureDegraded={captureDegraded}
              totalObserved={captureStats?.totalConnectionsObserved}
              capacityEvictions={captureStats?.capacityEvictions}
              observedNameEvictions={captureStats?.observedNameEvictions}
              bufferLimit={connectionBufferLimit}
              displayFilter={displayFilter?.predicate}
              displayFilterExpression={displayFilter?.expression}
              findings={findings}
            />
          )}

          {activeTab === 'connections' && tcpGraphsFor !== null && tcpGraphState && (
            <TcpGraphsView
              key={tcpGraphsFor}
              state={tcpGraphState}
              error={tcpGraphError}
              theme={themeConfig}
              latencyMs={connections.find((c) => c.id === tcpGraphsFor)?.latencyMs}
              onClose={() => setTcpGraphsFor(null)}
              tab={tcpPanelTab}
              onTab={setTcpPanelTab}
              ladder={
                <FlowLadderView
                  state={tcpGraphState}
                  connection={connections.find((c) => c.id === tcpGraphsFor)}
                  packets={packets}
                  bufferLimit={packetBufferLimit}
                  theme={themeConfig}
                  onOpenFrame={openLadderFrame}
                />
              }
            />
          )}

          {activeTab === 'hosts' && (
            <EndpointsView
              endpoints={endpoints}
              staleSince={staleSince}
              loading={interfaceLoading}
              conversations={conversations}
              theme={themeConfig}
              enrichmentMode={enrichmentMode}
              onRequestLookup={requestEndpointLookup}
              lookingUpIds={lookingUpIds}
              unavailableIds={unavailableIds}
            />
          )}

          {activeTab === 'packets' && (
            <PacketStreamView
              packets={packets}
              theme={themeConfig}
              onClearPackets={() => setPackets([])}
              decryptedSegments={decryptedSegments}
              totalObserved={captureStats?.received}
              bufferLimit={packetBufferLimit}
              displayFilter={ioDrill ? ioDrill.predicate : displayFilter?.predicate}
              displayFilterExpression={ioDrill ? ioDrill.header.filter : displayFilter?.expression}
              findings={findings}
              timeRange={ioDrill?.timeRange}
              drillHeader={ioDrill?.header}
              onClearDrill={() => setIoDrill(null)}
              focusPacketId={focusPacketId}
              onFocusHandled={clearFocusPacket}
            />
          )}

          {activeTab === 'topology' && (
            <div className="space-y-3">
              <ProtocolMatrixView
                layers={layers}
                theme={themeConfig}
                hierarchy={protocolHierarchy}
                onSelectLayer={(num) => {
                  setSelectedLayerNum(num);
                  setActiveTab('layer');
                }}
              />
              <div className="px-3 pb-3">
                <ServiceTimeView summaries={serviceTimes} theme={themeConfig} />
              </div>
            </div>
          )}

          {activeTab === 'io' && (
            <IoGraphView
              history={ioHistory}
              version={ioVersion}
              status={ioStatus}
              connected={agentConnected}
              theme={themeConfig}
              onSend={sendIoSeries}
              onDrill={openIoDrill}
            />
          )}

          {activeTab === 'findings' && (
            <FindingsPanel
              findings={findings}
              theme={themeConfig}
              onNavigate={(target: FindingNavigateTarget) => {
                setActiveTab(target.kind === 'frame' ? 'packets' : 'connections');
              }}
            />
          )}
        </main>
      </div>

      {/* macOS Terminal & App Installer Modal */}
      <InstallModal
        isOpen={isInstallOpen}
        onClose={() => setIsInstallOpen(false)}
        theme={themeConfig}
        // Whether the relay requires sign-in, as far as this page has seen:
        // any state but unknown/not-required means it does. A stored token
        // counts too (read when the dialog opens, not during the server render).
        relayTokenRequired={
          isInstallOpen &&
          (['signed-in', 'signed-out', 'link-invalid', 'sign-in-failed'].includes(signInState) ||
            (signInState === 'unknown' && initialSignInState() === 'signed-in'))
        }
      />

      {/* Interactive Bottom CLI Command Bar */}
      <CommandLineBar theme={themeConfig} onExecuteCommand={handleExecuteCommand} displayFilterError={displayFilterError} />
    </div>
  );
}
