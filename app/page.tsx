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
  NetworkConnection,
  TerminalTheme,
  ThemeConfig,
  OSILayerNumber,
  TracerouteHop,
} from '@/lib/types';
import { THEMES } from '@/lib/osi-engine';
import { mergeLayerStats } from '@/lib/agent-mapping';
import { withoutEnrichment } from '@/lib/enrichment-mapping';
import { withEnrichment } from '@/lib/rollup-state';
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
import { DataLayerProvider } from '@/lib/datalayer/provider';
import { useDataLayer, useSlice } from '@/lib/datalayer/hooks';
import {
  initialSignInState,
  nextSignInState,
  onSignInStateChange,
  relayFetch,
  STORAGE_KEY as RELAY_SESSION_KEY,
  type SignInState,
} from '@/lib/relay-session';
import { CommandLineBar } from '@/components/CommandLineBar';
import { compileDisplayFilter, type CompiledDisplayFilter } from '@/lib/display-filter';
import { IoGraphView, type SetIoSeriesMessage } from '@/components/IoGraphView';
import { drillDown, type IoInterval } from '@/lib/io-graph';
import { TcpGraphsView, type PanelTab } from '@/components/TcpGraphsView';
import { FlowLadderView } from '@/components/FlowLadderView';
import { emptyState as emptyTcpGraphState, type TcpGraphState } from '@/lib/tcp-graphs';
import { TcpSamplesPoller, fetchTcpSamples } from '@/lib/tcp-samples-poll';

// KAN-314: a tab with no complete tick for longer than this is stale.
const STALE_AFTER_MS = 5_000;

export default function TerminalApp() {
  return (
    <DataLayerProvider retainAll>
      <TerminalAppInner />
    </DataLayerProvider>
  );
}

function TerminalAppInner() {
  const layer = useDataLayer();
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
  // arrays mutated in place by the feed); its version re-renders.
  const ioStatus = useSlice('ioStatus');
  const { history: ioHistory, version: ioVersion } = useSlice('io');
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
  const agentConnected = useSlice('agentConnected');
  // Live/replay mode (epic #55/JAM-133) — null until the agent's first
  // agent_status tick arrives, same "no placeholder" discipline as
  // stats/captureConfig below. Orthogonal to agentConnected: that answers
  // "is the TCP socket to the agent up at all," this answers "what mode is
  // the agent in" — see the three-state banner derivation below.
  const agentMode = useSlice('agentMode');
  // Capture-to-file status (epic #55/JAM-132/GitHub #70, ring rotation
  // JAM-5/GitHub #72) — null until the agent's first capture_file_status
  // tick arrives.
  const captureFileStatus = useSlice('captureFileStatus');
  const liveLayers = useSlice('liveLayers');
  const layers = useMemo(() => mergeLayerStats(liveLayers), [liveLayers]);
  // JAM-13: measured protocol hierarchy. null until the agent's first
  // protocol_hierarchy_update tick arrives — ProtocolMatrixView shows an
  // honest "not yet measured" state for that gap, never a fabricated one.
  const protocolHierarchy = useSlice('protocolHierarchy');
  // JAM-14/KAN-131: per-host/per-pair traffic rollups, aggregated in the agent
  // so totals survive flow eviction — see docs/wire-protocol.md's
  // endpoint_rollup/conversation_rollup events. Each tick's event carries a
  // bounded part of the agent's table and replaces the previous one wholesale.
  const endpoints = useSlice('endpoints');
  const setEndpoints = layer.slice('endpoints').set;
  const conversations = useSlice('conversations');
  const setConversations = layer.slice('conversations').set;
  // The rows as received, before enrichment, so a later result can be applied
  // to them; empty unless that table is ready.
  // JAM-15: per-protocol service response time, replaced wholesale each
  // tick. null until the first service_time_update arrives.
  const serviceTimes = useSlice('serviceTimes');
  // Capture health (issue #61) — null until the agent's first capture_stats
  // tick arrives, distinct from "zero drops so far" (a real, healthy state).
  const captureStats = useSlice('captureStats');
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
  const stats = useSlice('stats');

  // Capture-time controls (issue #68) — null until the first capture_config
  // arrives, same "no placeholder" discipline as `stats` above.
  // `captureConfigError` is a one-off signal (an invalid filter/snaplen) —
  // dismissed explicitly (see its banner's button), not auto-cleared by the
  // next capture_config, since a re-send of the same still-unchanged config
  // isn't evidence the rejection was resolved.
  const captureConfig = useSlice('captureConfig');
  const captureConfigError = useSlice('captureConfigError');
  const setCaptureConfigError = layer.slice('captureConfigError').set;
  const [displayFilter, setDisplayFilter] = useState<{ expression: string; predicate: CompiledDisplayFilter } | null>(null);
  const [displayFilterError, setDisplayFilterError] = useState<string | null>(null);

  // Interface selection (issue #69) — `availableInterfaces` starts empty
  // and is populated on-demand by an explicit `iface list` (or opening the
  // header's picker), not fetched automatically on load, matching this
  // app's existing "opt-in trigger" pattern for enrichment/geoip.
  // `interfaceError` is a one-off rejection signal, same dismiss-don't-
  // auto-clear discipline as `captureConfigError` above.
  const availableInterfaces = useSlice('availableInterfaces');
  const interfaceError = useSlice('interfaceError');
  const setInterfaceError = layer.slice('interfaceError').set;
  // A rejected capture-to-file request is an explicit one-off agent signal;
  // keep it visible until the user dismisses it.
  const captureFileError = useSlice('captureFileError');
  const setCaptureFileError = layer.slice('captureFileError').set;
  const [controlError, setControlError] = useState<string | null>(null);
  // KAN-105: whether this browser is signed in to a relay that requires it.
  const signInState = useSlice('signInState');
  const setSignInState = layer.slice('signInState').set;
  // For the storage listener, which must not reload from inside a state updater.
  const signInStateRef = useRef<SignInState>('unknown');
  useEffect(() => {
    signInStateRef.current = signInState;
  }, [signInState]);

  // Live data and capture status: slices of the data layer (KAN-422),
  // written by its feed (lib/datalayer/feed.ts).
  const connections = useSlice('connections');
  const setConnections = layer.slice('connections').set;
  const packets = useSlice('packets');
  const setPackets = layer.slice('packets').set;
  // Expert Info (JAM-12) — capped by the packets buffer limit.
  const findings = useSlice('findings');
  const setFindings = layer.slice('findings').set;
  const historyRx = useSlice('historyRx');
  const historyTx = useSlice('historyTx');
  // KAN-314: when this tab last got a complete tick (browser clock), and
  // how long ago that was once it is over STALE_AFTER_MS; null while live.
  const lastCompleteTickAt = useSlice('lastCompleteTickAt');
  const stale = useSlice('stale');
  const setStale = layer.slice('stale').set;
  const staleSince = stale ? lastCompleteTickAt : null;
  // After interface_changed, until a tick from the new interface arrives.
  const interfaceLoading = useSlice('interfaceLoading');
  // This tab's own losses (delivery_status), shown while they keep rising.
  const deliveryLoss = useSlice('deliveryLoss');
  // Tier B (opt-in decrypted TLS content) — same 100-entry cap discipline
  // as `packets` above, so one busy decrypt-eligible connection can't grow
  // this buffer without bound for the life of the browser tab.
  const decryptedSegments = useSlice('decryptedSegments');
  const setDecryptedSegments = layer.slice('decryptedSegments').set;

  // How many recent items this browser tab keeps, per view (JAM-6/GitHub
  // #73's `buffer packets|connections|decrypted <n>` command-bar verbs).
  // Purely client-side, held by the data layer (KAN-422, at most
  // BUFFER_CEILING), and never sent to the agent — the agent's own
  // flow-table ceiling is `MAX_FLOWS`, a separate, server-side knob.
  const { packets: packetBufferLimit, connections: connectionBufferLimit } = useSlice('bufferLimits');

  // KAN-314: no complete tick for over STALE_AFTER_MS marks the tables
  // stale; StaleMarker counts the seconds itself, so the page re-renders
  // once when it goes stale, not every second.
  useEffect(() => {
    if (lastCompleteTickAt === null) return;
    const timeout = setTimeout(() => setStale(true), STALE_AFTER_MS + 1);
    return () => clearTimeout(timeout);
  }, [lastCompleteTickAt, setStale]);

  // Ownership enrichment state (spec Components §7's five-state Ownership
  // display, and §1's opt-in disclosure). `enrichmentMode` mirrors the
  // server-side EnrichmentClient's mode (kept in sync via the
  // /api/enrichment/control responses below, not read back from the
  // server); `disclosureText` drives a dismissible banner shown on every
  // enable per spec §1 ("re-shown on every enable").
  const [enrichmentMode, setEnrichmentMode] = useState<'off' | 'on-demand' | 'background'>('off');
  // KAN-323: set by a clear, until enrichment is turned on again here. A
  // result already on its way when the clear ran would otherwise reappear.
  const [disclosureText, setDisclosureText] = useState<string | null>(null);
  const [lookingUpIds, setLookingUpIds] = useState<Set<string>>(new Set());
  const [unavailableIds, setUnavailableIds] = useState<Set<string>>(new Set());
  // Per-connectionId lookup timers, keyed outside React state since they're
  // an implementation detail (not rendered) and need synchronous
  // set/clear access from both requestLookup and the enrichment listener.
  const controlSeq = useRef(new Map<string, number>());
  const lookupTimers = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());

  // Traceroute state (on-demand only — see handleTraceRoute below, the sole
  // trigger). Keyed by connectionId, matching ConnectionsView's props.
  const traceroute = useSlice('traceroute');
  const setTraceroute = layer.slice('traceroute').set;
  const traceInFlight = useSlice('traceInFlight');
  const setTraceInFlight = layer.slice('traceInFlight').set;
  // The traceroute_hop/geo_hop_update wire events only carry targetIp, not
  // connectionId: layer.traceTargets remembers which connection asked for a
  // trace against a given target IP, so the feed can route hops back to the
  // right connection. Written in handleTraceRoute.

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
  }, [setSignInState]);

  // KAN-422: the live feed is the data layer's (lib/datalayer/feed.ts). The
  // page's own state that an event touches is updated here, after the
  // layer's slices have taken the event.
  useEffect(() => {
    const offInterface = layer.on('interface_changed', () => setFollowConnection(null));
    const offEnrichment = layer.on('connection_enrichment', (data) => {
      if (layer.enrichmentCleared) return;
      const connectionId = data.connectionId as string;
      // A result arrived for this connectionId — it's no longer "in
      // flight," and if it had previously timed out into "unavailable"
      // (e.g. a slow background-mode lookup that finished late), a real
      // result should supersede that state rather than leave it stuck.
      const timer = lookupTimers.current.get(connectionId);
      if (timer) {
        clearTimeout(timer);
        lookupTimers.current.delete(connectionId);
      }
      setLookingUpIds((prev) => {
        if (!prev.has(connectionId)) return prev;
        const next = new Set(prev);
        next.delete(connectionId);
        return next;
      });
      setUnavailableIds((prev) => {
        if (!prev.has(connectionId)) return prev;
        const next = new Set(prev);
        next.delete(connectionId);
        return next;
      });
    });
    return () => {
      offInterface();
      offEnrichment();
    };
  }, [layer]);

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
    layer.setEnrichmentCleared(true);
    setEnrichmentMode('off');
    for (const timer of lookupTimers.current.values()) clearTimeout(timer);
    lookupTimers.current.clear();
    setLookingUpIds(new Set());
    setUnavailableIds(new Set());
    layer.rollupEnrichment.clear();
    setConnections(withoutEnrichment);
    setEndpoints((prev) =>
      prev.status === 'ready' ? { ...prev, rows: withEnrichment(layer.endpointRows, layer.rollupEnrichment) } : prev,
    );
    setConversations((prev) =>
      prev.status === 'ready' ? { ...prev, rows: withEnrichment(layer.conversationRows, layer.rollupEnrichment) } : prev,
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
      if (action === 'enable' || action === 'enable_background') layer.setEnrichmentCleared(false);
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
    const previousOwner = layer.traceTargets.get(remoteAddr);
    layer.traceTargets.set(remoteAddr, connectionId);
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
      if (layer.traceTargets.get(remoteAddr) === connectionId) {
        if (previousOwner) layer.traceTargets.set(remoteAddr, previousOwner);
        else layer.traceTargets.delete(remoteAddr);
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
        // The layer truncates what is already held at once (packets and
        // decrypted; connections is a display limit only, KAN-314) and
        // never keeps more than BUFFER_CEILING (KAN-422).
        if (arg1 === 'packets' || arg1 === 'connections' || arg1 === 'decrypted') {
          const { applied, clamped } = layer.setBufferLimit(arg1, n);
          if (clamped) setControlError(`buffer ${arg1}: limited to ${applied.toLocaleString('en-US')}.`);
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
