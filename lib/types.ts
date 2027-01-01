import { EVIDENCE_KINDS } from './model';
import type { EvidenceRef, FieldProvenance, Subject } from './model';

export type OSILayerNumber = 1 | 2 | 3 | 4 | 5 | 6 | 7;

// The main page's tabs (app/page.tsx).
export type AppTab = 'dashboard' | 'layer' | 'connections' | 'hosts' | 'packets' | 'topology' | 'findings' | 'io';

export interface OSILayerInfo {
  layer: OSILayerNumber;
  name: string;
  shortName: string;
  pdu: string;
  protocols: string[];
  color: string;
  badgeBg: string;
  badgeText: string;
  rxSpeed: number; // Bytes / sec
  txSpeed: number; // Bytes / sec
  rxPacketsPerSec: number;
  txPacketsPerSec: number;
  totalBytes: number;
  errorRate: number; // Percentage 0 - 100
  activeSockets: number;
  sparkline: number[];
  details: {
    primaryMetric: string;
    primaryValue: string;
    secondaryMetric: string;
    secondaryValue: string;
    tertiaryMetric: string;
    tertiaryValue: string;
    healthStatus: 'OPTIMAL' | 'WARNING' | 'CRITICAL';
    keyMetrics: Record<string, string | number>;
  };
}

export interface NetworkConnection {
  id: string;
  /** KAN-215, `PROVENANCE=1`: one entry per field (lib/model.ts). */
  fieldProvenance?: FieldProvenance;
  protocol: string;
  appLayerProtocol: string;
  transportProtocol: 'TCP' | 'UDP' | 'SCTP' | 'ICMP' | 'RAW';
  osiStack: string; // e.g., "L7:HTTP/3 -> L6:TLS1.3 -> L5:QUIC -> L4:UDP -> L3:IPv6 -> L2:Eth -> L1:Fiber"
  localAddr: string;
  localPort: number;
  remoteAddr: string;
  remotePort: number;
  remoteHostname?: string;
  processName: string;
  pid: number;
  rxSpeed: number; // B/s
  txSpeed: number; // B/s
  rxBytesTotal: number;
  txBytesTotal: number;
  // Absent when the agent measured no RTT (UDP, or a TCP handshake it didn't
  // observe) — never a fabricated 0 (JAM-156).
  latencyMs?: number;
  packetLoss: number; // %
  status: 'ESTABLISHED' | 'SYN_SENT' | 'LISTEN' | 'TIME_WAIT' | 'CLOSE_WAIT';
  encryption: string;
  sparkline: number[];
  ja3Fingerprint?: string;
  ja3Label?: string;
  // Populated only when the user has opted into ownership enrichment
  // (docs/superpowers/specs/2026-08-28-ownership-enrichment-design.md).
  // `undefined` unambiguously means "never looked up" — a single presence
  // check gates whether the Ownership section shows anything but its
  // disabled/not-yet-looked-up state.
  enrichment?: {
    org?: string;
    asn?: string;    // best-effort RIR registry data, NOT BGP-observed routing data — see spec Scope
    asnOrg?: string;
    country?: string;
    registrant?: string; // extended tier only (domain registrant)
    source: 'rdap' | 'whois' | 'cache';
    fetchedAt: string;
    /** KAN-215, `PROVENANCE=1`: per-field provenance, read from the wire. */
    fieldProvenance?: FieldProvenance;
  };
}

// One entry from the agent's per-packet field registry
// (capture-agent/src/fields.rs, docs/wire-protocol.md's `packet` event
// section). A `group` entry (type: 'group') carries no `value` — only a
// byte range spanning its children. `region` says which of the two
// hex-dump panes `offset`/`len` is relative to.
export interface WireField {
  path: string;
  label: string;
  group?: string;
  // 'str' matches Rust's lowercase serialization of FieldType::Str.
  type: 'group' | 'bool' | 'uint' | 'str' | 'addr' | 'bytes';
  // A 'uint' above 2^53 - 1 arrives as a decimal string (http.content_length).
  value?: boolean | number | string;
  region: 'header' | 'payload';
  offset: number;
  len: number;
  // KAN-215, PROVENANCE=1: this row's labels.
  fieldProvenance?: FieldProvenance;
}

export interface PacketFrame {
  id: string;
  timestamp: string;
  relativeTimeMs: number;
  layer: OSILayerNumber;
  protocol: string;
  src: string;
  dst: string;
  length: number;
  summary: string;
  hexDump: string;
  // Header-region bytes (Ethernet/IP/transport) — a separate pane from
  // hexDump above, which covers only the L4 payload. No cap: every
  // currently-decoded field lives in a fixed header portion.
  headerHexDump: string;
  // Flat per-packet field list; components/FieldTree.ts groups entries
  // into a tree by each field's `group`.
  fields: WireField[];
  // KAN-215, PROVENANCE=1.
  fieldProvenance?: FieldProvenance;
}

// Tier B (opt-in, per-process decrypted TLS content via `osi-inspect` /
// SSLKEYLOGFILE) — one entry per decrypted HTTP/2 header block or DATA
// frame body. Kept as a separate type (not folded into PacketFrame) since
// it comes from a distinct, separately-gated wire event
// (`decrypted_payload`, see docs/wire-protocol.md) with different
// trust/sensitivity characteristics than ordinary packet metadata.
export interface DecryptedPayloadSegment {
  connectionId: string;
  direction: DecryptionDirection;
  streamId?: number;
  text: string;
  redacted: boolean;
}

export type DecryptionDirection = 'client_to_server' | 'server_to_client';

export interface DecryptionStatus {
  connectionId: string;
  direction: DecryptionDirection;
  status: 'unavailable' | 'desynchronized';
  // Keep this open to future protocol reasons; the event is metadata and
  // consumers must not throw when a newer agent adds a reason.
  reason: string;
}

// A single traceroute hop, as reported by capture-agent's `traceroute_hop`
// wire event (docs/wire-protocol.md) and, once resolved, enriched by the
// relay's `geo_hop_update` SSE event (docs/geoip-protocol.md). `hopIp`/
// `rttMs` are both absent — not an error state — when that hop got no
// reply within its retry budget. `location` starts undefined and is filled
// in later, separately, only if geoIP is enabled.
export interface TracerouteHop {
  targetIp: string;
  hopNumber: number;
  hopIp?: string;
  rttMs?: number;
  location?: { city?: string; country?: string };
  // KAN-226: the traceroute session this hop came from; only when the agent
  // runs with MEASUREMENTS=1.
  sessionId?: string;
  /** KAN-215, `PROVENANCE=1`: per-field provenance (lib/model.ts). */
  fieldProvenance?: FieldProvenance;
}

// Capture health, from the agent's `capture_stats` wire event
// (docs/wire-protocol.md), sent once per tick alongside layer_update.
// `dropped`/`ifDropped` are kernel/driver-side losses (packets that never
// reached the agent process at all); `relayLaggedEvents` is this relay's
// own outbound backlog to a slow SSE client; `unparseableFrames` is frames
// the agent did receive but couldn't decode (malformed/truncated input or
// decoder limits); successfully framed non-IP Ethernet traffic is excluded.
// All three are independent of, and a
// precondition for trusting, any connection's retransmit-derived
// `packetLoss` figure — see issue #61. `totalConnectionsObserved`/
// `capacityEvictions`/`idleEvictions` are the "showing N of M" horizon
// counters (JAM-6/GitHub #73): `totalConnectionsObserved` is the "N" half
// (every distinct flow this session has ever seen, never inflated by a
// repeat packet on an already-tracked flow); `capacityEvictions` (flows
// dropped for exceeding the table's capacity ceiling, not for going idle)
// and `idleEvictions` (ordinary connection turnover) are two independent
// health signals a nonzero-and-growing `capacityEvictions` distinguishes
// from normal churn.
export interface CaptureStats {
  received: number;
  dropped: number;
  ifDropped: number;
  relayLaggedEvents: number;
  unparseableFrames: number;
  totalConnectionsObserved: number;
  capacityEvictions: number;
  idleEvictions: number;
  // Observed DNS names dropped because the agent's name table was full
  // (not expired); nonzero means `Endpoint.observedName` may be missing.
  // Optional, unlike the counters above: an older agent does not send it, and
  // undefined means unknown, not zero.
  observedNameEvictions?: number;
  // JAM-18: the replay is waiting for a first IO-graph series set
  // (REPLAY_WAIT_FOR_IO_SERIES=1). Absent means not waiting.
  replayWaiting?: boolean;
  // KAN-129: TCP sample rings held, their reserved capacity in bytes (not
  // their fill), and rings taken from the least recently active flow.
  // Undefined from an older agent: unknown, not zero.
  tcpSampleRings?: number;
  tcpSampleRingBytes?: number;
  tcpSampleRingsRecycled?: number;
  // KAN-215, PROVENANCE=1.
  fieldProvenance?: FieldProvenance;
}

// KAN-129 TCP stream graphs (docs/wire-protocol.md "tcp_samples"): one page
// of a flow's sample ring, header metadata only.
// TCP header flag bits, at their on-the-wire positions.
export const TCP_SAMPLE_FLAG = { FIN: 1, SYN: 2, RST: 4, PSH: 8, ACK: 16 } as const;
// Agent-computed marks. Bits not listed here are kept in `mark` as sent.
export const TCP_SAMPLE_MARK = { OUTBOUND: 1, RETRANSMIT: 2, WIN_SCALED: 4, ZERO_WINDOW: 8, RTT: 16 } as const;

export interface TcpSample {
  // Frame timestamp, µs since the epoch (capture time live, recorded time in replay).
  tUs: number;
  // Relative to the sender's `seqBase`.
  seq: number;
  // Relative to the receiver's `seqBase`; 0 without the ACK flag.
  ack: number;
  // Scaled when `mark` has WIN_SCALED, else raw.
  win: number;
  len: number;
  flags: number;
  mark: number;
  // Valid when `mark` has RTT.
  rttUs: number;
  outbound: boolean;
}

// `isn`: both bases are the captured SYNs' ISNs. `firstSeen`: the handshake
// was not captured, so sequence is relative to the first seen segment.
export type TcpSamplesRelativeTo = 'isn' | 'firstSeen' | 'unknown';

// KAN-215, PROVENANCE=1: `fieldProvenance` covers the reply's own fields;
// the agent's column map for `samples` (one map for every sample) is
// `samplesFieldProvenance`, and `head` carries its columns' map. All absent
// with the flag off.
export type TcpSamplesPage =
  | { found: false; connectionId: string; fieldProvenance?: FieldProvenance }
  | { found: true; stale: true; connectionId: string; generation: string; fieldProvenance?: FieldProvenance }
  | {
      found: true;
      stale: false;
      connectionId: string;
      generation: string;
      handshakeSeen: boolean;
      // null: scaling not negotiated in a captured handshake; windows are raw.
      windowScale: { local: number; remote: number; fieldProvenance?: FieldProvenance } | null;
      seqBase: { outbound: number; inbound: number; fieldProvenance?: FieldProvenance };
      relativeTo: TcpSamplesRelativeTo;
      firstIndex: number;
      // Index to ask for next.
      nextIndex: number;
      // The ring already holds samples at or after `nextIndex`.
      more: boolean;
      // Samples before `firstIndex` the request asked for but the ring overwrote.
      droppedOlder: number;
      samples: TcpSample[];
      // KAN-130: the ring's pinned first samples that `samples` no longer
      // covers (sent only when the request asked for them); null otherwise.
      head: { firstIndex: number; samples: TcpSample[]; fieldProvenance?: FieldProvenance } | null;
      // Labels on samples in `head` or `samples`, in index order. [] from an
      // agent that predates KAN-130.
      labels: TcpSampleLabel[];
      samplesFieldProvenance?: FieldProvenance;
      fieldProvenance?: FieldProvenance;
    };

// KAN-130: a short, display-safe description of one sampled segment.
// `kind` is one of TCP_SAMPLE_LABEL_KINDS, or a newer kind shown as unknown.
export interface TcpSampleLabel {
  index: number;
  kind: string;
  text: string;
}

export const TCP_SAMPLE_LABEL_KINDS = ['tls_client_hello', 'tls_server_hello', 'http_request', 'http_response'] as const;
// The agent pins a ring's first samples (capture-agent/src/tcp_samples.rs HEAD_SAMPLES).
export const TCP_HEAD_SAMPLES = 16;
export const TCP_LABEL_TEXT_MAX = 64;

// KAN-110 Follow Stream (docs/wire-protocol.md "stream_data"): one page of
// a retained TCP conversation. Limits mirror capture-agent/src/follow.rs and
// follow_response.rs; follow-stream-mapping.test.ts checks they agree.
export const FOLLOW_LIMITS = {
  lineBytes: 192 * 1024,
  directionBytes: 256 * 1024,
  pageBytes: 32 * 1024,
  pageGaps: 128,
  pageRanges: 128,
  pageTurns: 256,
  flowTurns: 4_096,
  connectionIdBytes: 128,
} as const;

export type FollowDirection = 'c2s' | 's2c' | 'unknown';
export type FollowClassification = 'pending' | 'cleartext' | 'tls' | 'unknown';
export type FollowStopReason = 'store_cap' | 'gap_limit' | 'turn_limit' | 'redaction_limit' | 'unknown';

export interface FollowRequest {
  connectionId: string;
  generation?: string;
  c2s: { offset: number };
  s2c: { offset: number };
  turnsFrom?: number;
}

export interface FollowGap { at: number; missing: number; reason: 'missing' | 'snaplen_likely' | 'unknown' }
export interface FollowMask { start: number; len: number; reason: 'credential' | 'uncertain' | 'unknown' }
export interface FollowTurn { dir: FollowDirection; start: number; len: number; firstSeenMs: number }

export interface FollowDirectionPage {
  classification: FollowClassification;
  tlsFrom: number | null;
  offset: number;
  nextOffset: number;
  storedBytes: number;
  // Observed TCP payload bytes, retransmissions included. Saturates at
  // Number.MAX_SAFE_INTEGER; show it as "≥" there, not as exact.
  seenBytes: number;
  stoppedReason: FollowStopReason | null;
  gaps: FollowGap[];
  conflictingOverlapBytes: number;
  redactedRanges: FollowMask[];
  // Exactly nextOffset − offset bytes, credentials already masked.
  dataBase64: string;
}

export interface FollowResponse {
  type: 'stream_data';
  requestId: string;
  connectionId: string;
  enabled: boolean;
  found: boolean;
  stale: boolean;
  generation: string | null;
  flowStartCaptured: boolean;
  closed: boolean;
  // null: capture started midstream, so endpoints are local/remote, not client/server.
  clientIsLocal: boolean | null;
  directions: { clientToServer: FollowDirectionPage; serverToClient: FollowDirectionPage };
  turnsFrom: number;
  turnsNext: number | null;
  lastTurn: (FollowTurn & { index: number }) | null;
  turns: FollowTurn[];
  busy?: boolean;
  unavailable?: 'relay_port_mismatch' | 'unknown';
}

// Browser-only accumulation of one Follow Stream generation. Each buffer starts
// at stored offset zero and holds exactly nextOffset masked bytes so far.
export interface FollowDirectionAccumulation extends Omit<FollowDirectionPage, 'offset' | 'dataBase64'> {
  bytes: Uint8Array;
}

export interface FollowAccumulation extends Omit<FollowResponse, 'directions'> {
  directions: { clientToServer: FollowDirectionAccumulation; serverToClient: FollowDirectionAccumulation };
}

// IO graph (JAM-18, docs/wire-protocol.md "io_series_status"/"io_buckets").
// One shared series set per agent; edits are compare-and-swap on
// (epoch, revision), both assigned by the agent.
export interface IoSeriesError {
  message: string;
  token: string;
  position: number;
}

// Task 5 (spec D10): a series may also aggregate a uint field. The agent
// sends count/sum/min/max whatever `fn` is; `fn` is what the chart plots.
export type IoAggregateFn = 'sum' | 'min' | 'max' | 'avg';
export interface IoAggregate {
  fn: IoAggregateFn;
  field: string;
}

export interface IoSeriesEntry {
  id: string;
  filter: string;
  ok: boolean;
  error?: IoSeriesError;
  aggregate?: IoAggregate;
}

export interface IoSeriesStatus {
  revision: number;
  epoch: string;
  replayWaiting: boolean;
  // Echoed from the set_io_series this status answers, if any.
  requestId?: string;
  // Why that set_io_series was refused ('conflict', 'too_many_series', ...);
  // `series` is then the unchanged current set.
  rejected?: string;
  series: IoSeriesEntry[];
}

// [startMs, packets, bytes] for one 100 ms bucket. Bytes are on-wire lengths.
export type IoPlainBucket = [number, number, number];
// An aggregate series' bucket adds [count, sum, min, max] over the matched
// frames that had the field; min/max are null when count is 0. A sum above
// 2^53 - 1 arrives as a decimal string and is held as the nearest double.
export type IoAggregateBucket = [number, number, number, number, number, number | null, number | null];
export type IoBucket = IoPlainBucket | IoAggregateBucket;

export type IoNotObservedReason = 'interface_switch' | 'replay_error' | 'backlog' | 'unknown';

export interface IoNotObserved {
  fromMs: number;
  toMs: number;
  reason: IoNotObservedReason;
  // KAN-215, PROVENANCE=1: per-field provenance; absent with the flag off.
  fieldProvenance?: FieldProvenance;
}

export interface IoSeriesBuckets {
  id: string;
  // Late frames not attributed to a bucket (beyond the per-message bound).
  late: number;
  // Late frames attributed to their original bucket.
  lateBuckets: IoPlainBucket[];
  buckets: IoBucket[];
  // KAN-215, PROVENANCE=1: per-field provenance; absent with the flag off.
  fieldProvenance?: FieldProvenance;
}

export interface IoBuckets {
  revision: number;
  epoch: string;
  bucketMs: number;
  // Every bucket in [coveredFromMs, coveredToMs) that is neither listed nor
  // inside a notObserved range is a true zero; time outside is unknown.
  coveredFromMs: number;
  coveredToMs: number;
  notObserved: IoNotObserved[];
  loss: {
    kernelDropped: number;
    ifDropped: number;
    unparseable: number;
    evaluationSkipped: number;
    fieldProvenance?: FieldProvenance;
  };
  series: IoSeriesBuckets[];
  // KAN-215, PROVENANCE=1: per-field provenance; absent with the flag off.
  fieldProvenance?: FieldProvenance;
}

// Measured protocol hierarchy (JAM-13), from the agent's
// `protocol_hierarchy_update` wire event (docs/wire-protocol.md). Cumulative
// since capture start, not derived from currently-live flows — a node's
// `bytes`/`packets` always equal the sum of its own `children`'s, so a
// percentage at any level is just `child.bytes / parent.bytes`.
// `children` is `[]` at a leaf, never omitted. An "Unknown" child under a
// transport-protocol node is real, unidentified traffic — not to be dropped
// or rounded away.
export interface ProtocolNode {
  name: string;
  bytes: number;
  packets: number;
  children: ProtocolNode[];
  // KAN-215, PROVENANCE=1: per-field provenance; absent with the flag off.
  fieldProvenance?: FieldProvenance;
}

// Expert Info (JAM-12): an annotated observation from the agent, never a
// verdict — see docs/superpowers/specs/2026-09-26-expert-info-findings-design.md.
// `frameId`/`flowId` are each independently optional: a `malformed-frame`
// finding has neither, since no `PacketFrame` (and therefore no flow) was
// ever produced for a frame that failed to decode.
export interface Finding {
  id: string;
  timestamp: string;
  severity: 'error' | 'warning' | 'note' | 'chat';
  code: 'retransmission' | 'connection-reset' | 'malformed-frame' | 'unanswered-request';
  summary: string;
  frameId?: string;
  flowId?: string;
  // KAN-215, PROVENANCE=1.
  fieldProvenance?: FieldProvenance;
}

// Service response time for one protocol (JAM-15), from the agent's
// `service_time_update` wire event (docs/wire-protocol.md). `answered`,
// `unanswered`, `untracked`, `minUs` and `maxUs` cover the whole capture;
// `medianUs`/`p95Us` are nearest-rank percentiles over the most recent
// `sampleCount` answered requests only. Timing values are absent, never
// zero, until a response has been matched.
export interface ServiceTimeSummary {
  protocol: string;
  answered: number;
  unanswered: number;
  untracked: number;
  minUs?: number;
  maxUs?: number;
  sampleCount: number;
  medianUs?: number;
  p95Us?: number;
  // KAN-215, PROVENANCE=1: per-field provenance; absent with the flag off.
  fieldProvenance?: FieldProvenance;
}

// Whether this agent process is capturing live traffic or replaying a
// previously-captured file — fixed for the life of the process (spec:
// live/replay is a startup-only choice, never runtime-switchable).
export type AgentMode = 'live' | 'replay';

// From the agent's `agent_status` wire event (docs/wire-protocol.md), sent
// once per tick alongside capture_stats/system_stats — revived by epic #55
// (JAM-125) to carry the live/replay mode indicator file-replay needs;
// previously defined but never sent. Consumers hold this as
// `AgentStatus | null`, matching `SystemStats`/`CaptureConfig`'s own
// "null until the first tick" discipline.
export interface AgentStatus {
  interface: string;
  capturing: boolean;
  mode: AgentMode;
  replaySource?: string;
  directionAttributionUnavailable: boolean;
}

// From the agent's `capture_file_status` wire event (docs/wire-protocol.md)
// — capture-to-file (epic #55/JAM-132/GitHub #70, ring rotation JAM-5/
// GitHub #72). Sent once per tick; `path`/`bytesWritten` keep reporting the
// last-active file's values even after `writing` goes back to `false`, so
// a client sees the run's actual end state rather than the fields just
// disappearing. `ringFile`/`ringTotal`/`autostopReason` are only present
// while a ring-mode capture is active/finished respectively — see the
// wire doc's field notes for exactly when each is absent vs. present.
export interface CaptureFileStatus {
  writing: boolean;
  path?: string;
  bytesWritten: number;
  ringFile?: number;
  ringTotal?: number;
  autostopReason?: string;
  backpressureDrops: number;
}

// KAN-327: from the agent's `capture_file_finalized` stream event
// (docs/wire-protocol.md). Sent once for each capture file, or ring segment,
// the agent closed cleanly. `bytes` and `sha256` cover the whole file on
// disk. Timestamps are nanoseconds since the Unix epoch, kept exact as
// bigint; absent when the file holds no packets.
export type CaptureFileFinalizedReason = 'stopped' | 'rotated' | 'autostop' | 'lowDisk';

export interface CaptureFileFinalized {
  path: string;
  runId: string;
  /** 0 for a plain recording; the ring file number (from 1) otherwise. */
  segment: number;
  bytes: number;
  sha256: string;
  packets: number;
  firstTsNs?: bigint;
  lastTsNs?: bigint;
  backpressureDrops: number;
  reason: CaptureFileFinalizedReason;
}

export type TerminalTheme = 'sophisticated' | 'macos_pro' | 'macos_homebrew' | 'iterm_snazzy' | 'matrix' | 'dracula' | 'amber' | 'cyberpunk' | 'catppuccin' | 'nord';

export interface ThemeConfig {
  id: TerminalTheme;
  name: string;
  bg: string;
  text: string;
  border: string;
  accent: string;
  secondaryAccent: string;
  highlight: string;
  cardBg: string;
  promptUser: string;
  promptHost: string;
  promptPath: string;
}

// From the agent's `system_stats` wire event (docs/wire-protocol.md), sent
// once per tick alongside layer_update/capture_stats. Every field here is a
// real measurement — issue #64 removed the placeholder shape this used to
// be (interfaceSpeedMbps, duplexMode, macAddress, cpuUsagePct, memUsagePct,
// uptimeSeconds) rather than wiring those up or faking them; none of them
// are measurable from this agent today. Consumers hold this as
// `SystemStats | null` — `null` until the first tick arrives, distinct
// from a genuine zero once at least one tick has been received.
export interface SystemStats {
  hostname: string;
  interfaceName: string;
  ipAddress: string;
  rxTotalMbps: number;
  txTotalMbps: number;
  rxPpsTotal: number;
  txPpsTotal: number;
  totalPacketsCaptured: number;
}

// The capture-time controls currently in effect, from the agent's
// `capture_config` wire event (docs/wire-protocol.md), sent on change, on
// connect and after a drop (KAN-314) — issue #68. `filter: null` means no
// BPF filter is active (every frame is captured); `snaplen` is the number
// of bytes retained per frame before the kernel truncates the rest.
// Consumers hold this as `CaptureConfig | null` — `null` until the first
// tick arrives, matching the same "no placeholder" discipline as
// `SystemStats`/`CaptureStats` above.
export interface CaptureConfig {
  filter: string | null;
  snaplen: number;
  // KAN-215, PROVENANCE=1.
  fieldProvenance?: FieldProvenance;
}

// One capturable network interface, from the agent's `interface_list` wire
// event (docs/wire-protocol.md) — issue #69. Only interfaces with at least
// one assigned address are ever included: an addressless one can't be
// attributed as local/remote by FlowTable and would silently capture
// nothing if selected, so it's never offered as a choice at all.
export interface NetworkInterface {
  name: string;
  addresses: string[];
}

// Per-remote-host traffic rollup (JAM-14), from the agent's
// `endpoint_rollup` wire event (docs/wire-protocol.md). Cumulative since the
// host was last added to the agent's bounded table (KAN-131) — not derived
// from `connections` client-side, so totals survive a flow closing/evicting
// and the 200-row connection cap (app/page.tsx). `enrichment` is populated the same way
// `NetworkConnection.enrichment` is: opt-in, looked up once per host here
// rather than once per flow.
export interface Endpoint {
  host: string;
  // False: may have earlier history that the agent evicted.
  historyComplete: boolean;
  // PTR name comes from relay-side connection_enrichment, not the agent rollup wire event.
  remoteHostname?: string;
  // JAM-21: the name an answered DNS response gave this address, observed
  // passively by the agent. Not a reverse lookup. It is whatever the queried
  // server said: any process able to send a query, or anyone who owns a zone,
  // can choose it, so it stays separate from remoteHostname.
  observedName?: string;
  rxBytesTotal: number;
  txBytesTotal: number;
  rxPacketsTotal: number;
  txPacketsTotal: number;
  rxSpeed: number;
  txSpeed: number;
  flowCount: number;
  firstSeenMs: number;
  lastSeenMs: number;
  processName: string;
  pid: number;
  ja3Label?: string;
  enrichment?: NetworkConnection['enrichment'];
  // KAN-215, PROVENANCE=1: per-field provenance; absent with the flag off.
  fieldProvenance?: FieldProvenance;
}

// Per-(local,remote)-pair traffic rollup (JAM-14), from the agent's
// `conversation_rollup` wire event. Same cumulative-since-insertion
// contract as `Endpoint` above; distinct from it in that a local host
// isn't collapsed away — two local addresses talking to the same remote
// host are two separate conversations but one combined endpoint.
export interface Conversation {
  localAddr: string;
  remoteAddr: string;
  historyComplete: boolean;
  // Shared with the endpoint row for this remote host after opt-in enrichment.
  remoteHostname?: string;
  rxBytesTotal: number;
  txBytesTotal: number;
  rxPacketsTotal: number;
  txPacketsTotal: number;
  rxSpeed: number;
  txSpeed: number;
  flowCount: number;
  firstSeenMs: number;
  lastSeenMs: number;
  durationMs: number;
  processName: string;
  pid: number;
  ja3Label?: string;
  enrichment?: NetworkConnection['enrichment'];
  // KAN-215, PROVENANCE=1: per-field provenance; absent with the flag off.
  fieldProvenance?: FieldProvenance;
}

export interface RollupTraffic {
  rxBytes: number;
  txBytes: number;
  rxPackets: number;
  txPackets: number;
  // KAN-215, PROVENANCE=1: per-field provenance; absent with the flag off.
  fieldProvenance?: FieldProvenance;
}

// What one rollup event leaves out (KAN-131, design D4). Counters are since
// the agent started or last reset, and saturate.
export interface RollupBounds {
  cap: number;
  topN: number;
  tracked: number; // keys held now, of which `rows` is a subset
  evictions: number; // events, not distinct keys
  unkeyed: number; // packets with an unparseable address, in no row or total
  sinceMs: number | null;
  horizonMs: number | null; // latest lastSeenMs among evicted keys
  totals: RollupTraffic;
  evicted: RollupTraffic;
  // KAN-215, PROVENANCE=1: per-field provenance; absent with the flag off.
  fieldProvenance?: FieldProvenance;
}

// `rows` keep the order sent: array position is the last ranking tie-break.
export interface RollupUpdate<T> {
  rows: T[];
  bounds: RollupBounds;
}

export type RollupState<T> =
  | { status: 'waiting' }
  | { status: 'ready'; rows: T[]; bounds: RollupBounds }
  | { status: 'agent-too-old' }
  | { status: 'unreadable' };

/** Socket handshake only; never forwarded to browser consumers. */
export interface AgentAuthenticateMessage { type: 'authenticate'; token: string }
export interface AgentAuthenticatedMessage { type: 'authenticated' }
/** KAN-447: the agent's ack to a read-only feed connection (the query
 * process). The relay never uses the feed credential and must not accept this
 * as its own ack (`isAgentAuthenticatedMessage`). */
export interface AgentFeedAuthenticatedMessage { type: 'authenticated'; role: 'feed'; agentStartMs: number }

// KAN-226: active measurement sessions (docs/wire-protocol.md "Measurement
// events"). Sent only when the agent runs with MEASUREMENTS=1.
export const MEASUREMENT_STATES = ['queued', 'running', 'completed', 'partial', 'cancelled', 'timed_out', 'failed'] as const;
export type MeasurementState = (typeof MEASUREMENT_STATES)[number];

export const MEASUREMENT_FAILURE_REASONS = ['unsupported', 'invalid_config', 'local_error', 'remote_error'] as const;
export interface MeasurementFailure {
  reason: (typeof MEASUREMENT_FAILURE_REASONS)[number];
  detail: string;
  /** KAN-215, `PROVENANCE=1`: per-field provenance (lib/model.ts). */
  fieldProvenance?: FieldProvenance;
}

/** One raw sample; `value` is kind-specific. */
export interface MeasurementSample {
  seq: number;
  atMs: number;
  value: unknown;
  /** KAN-215, `PROVENANCE=1`: per-field provenance (lib/model.ts). */
  fieldProvenance?: FieldProvenance;
}

export interface MeasurementStateUpdate {
  id: string;
  kind: string;
  state: MeasurementState;
  failure?: MeasurementFailure;
  clientRef?: string;
  /** KAN-215, `PROVENANCE=1`: per-field provenance (lib/model.ts). */
  fieldProvenance?: FieldProvenance;
}

export interface MeasurementSession {
  id: string;
  kind: string;
  kindVersion: number;
  target: { requested: string; resolved: string | null; fieldProvenance?: FieldProvenance };
  addressFamily: 'ipv4' | 'ipv6' | null;
  /** The egress interface name, or `os_routed`. */
  interface: string;
  captureInterface: { name: string; epoch: number; fieldProvenance?: FieldProvenance } | null;
  params: { requested: unknown; effective: unknown };
  queuedAtMs: number;
  startedAtMs: number | null;
  deadlineAtMs: number | null;
  endedAtMs: number | null;
  state: MeasurementState;
  failure?: MeasurementFailure;
  samples: MeasurementSample[];
  samplesDropped: number;
  summary: unknown;
  provenance: {
    agentStartMs: number;
    agentVersion: string;
    requestedBy?: string;
    correlation: {
      sessionId: string;
      targetResolved: string | null;
      interfaceEpoch: number | null;
      startedAtMs: number | null;
      endedAtMs: number | null;
    };
  };
  /** KAN-215, `PROVENANCE=1`: per-field provenance (lib/model.ts). */
  fieldProvenance?: FieldProvenance;
}

export interface MeasurementListEntry {
  id: string;
  kind: string;
  state: MeasurementState;
  failure?: MeasurementFailure;
  queuedAtMs: number;
  startedAtMs: number | null;
  endedAtMs: number | null;
  summary: unknown;
}

export interface MeasurementStoreStats {
  sessions: number;
  estBytes: number;
  evictedExpired: number;
  evictedCap: number;
}

export const MEASUREMENT_ERROR_REASONS = ['measurement_disabled', 'not_found', 'rate_limited', 'invalid'] as const;
export interface MeasurementError {
  request: string;
  reason: (typeof MEASUREMENT_ERROR_REASONS)[number];
  detail: string;
  clientRef?: string;
}

// KAN-402: active scanning (docs/wire-protocol.md "Scan events"). Sent only
// when the agent runs with ACTIVE_SCAN=1. Job states reuse the measurement
// states.
export interface ScanRule {
  rule: string;
  detail: string;
}

export interface ScanRates {
  globalPps: number;
  perHostPps: number;
  maxConcurrent: number;
}

/** `reason` only when unavailable; the policy summary only when available. */
export type ScanPolicyStatus =
  | {
      state: 'available';
      scopes: string[];
      portSets: string[];
      profiles: string[];
      maxAddressesPerJob: number;
      rates: ScanRates;
      requireTicket: boolean;
      /** The methods this agent build can run. */
      methods: string[];
    }
  | { state: 'unavailable'; reason: ScanRule };

export const SCAN_METHODS = ['discovery', 'liveness', 'tcp_connect', 'udp'] as const;
export type ScanMethod = (typeof SCAN_METHODS)[number];

export const SCAN_FAILURE_REASONS = ['method_unavailable', 'local_error'] as const;
export interface ScanFailure {
  reason: (typeof SCAN_FAILURE_REASONS)[number];
  detail: string;
  /** KAN-215: present only with PROVENANCE=1. */
  fieldProvenance?: FieldProvenance;
}

export interface ScanJob {
  id: string;
  method: string;
  state: MeasurementState;
  scope: string;
  /** The request's targets as sent. */
  requested: string[];
  /** Addresses after authorization. */
  effectiveCount: number;
  portSet: string;
  profile: string;
  ticket?: string;
  clientRef?: string;
  failure?: ScanFailure;
  /** KAN-403: epoch ms when queued. */
  queuedAtMs: number;
  /** KAN-403: epoch ms when it ended; absent while it runs. */
  endedAtMs?: number;
  /** KAN-215: present only with PROVENANCE=1. */
  fieldProvenance?: FieldProvenance;
}

export const SCAN_ERROR_REASONS = [
  'scan_disabled',
  'caller_auth_required',
  'policy_unavailable',
  'rejected',
  'audit_unavailable',
  'not_found',
  'rate_limited',
  'invalid',
  'store_full',
] as const;
export interface ScanError {
  request: string;
  reason: (typeof SCAN_ERROR_REASONS)[number];
  rule?: string;
  detail: string;
  clientRef?: string;
}

export const SCAN_PORT_STATES = ['open', 'closed', 'filtered', 'unknown'] as const;
export interface ScanPort {
  port: number;
  transport: 'tcp' | 'udp';
  state: (typeof SCAN_PORT_STATES)[number];
  evidence: string;
  /** KAN-215: present only with PROVENANCE=1. */
  fieldProvenance?: FieldProvenance;
}

export interface ScanResult {
  jobId: string;
  host: string;
  ports: ScanPort[];
  at: number;
  /** KAN-215: present only with PROVENANCE=1. */
  fieldProvenance?: FieldProvenance;
}

/** KAN-403: `list_scan_jobs`'s reply, newest first. */
export interface ScanJobList {
  jobs: ScanJob[];
}

/** KAN-403: `get_scan_job`'s reply; at most 1,000 results. */
export interface ScanJobDetail {
  job: ScanJob;
  results: ScanResult[];
  resultsTruncated: boolean;
}

export const SCAN_CHANGE_KINDS = [
  'device_new',
  'device_missing',
  'port_opened',
  'port_closed',
  'service_changed',
  'mac_changed_for_ip',
  'scan_coverage_dropped',
] as const;
export interface ScanChange {
  kind: (typeof SCAN_CHANGE_KINDS)[number];
  jobId: string;
  host: string;
  port?: number;
  before?: string;
  after?: string;
  at: number;
  /** KAN-215: present only with PROVENANCE=1. */
  fieldProvenance?: FieldProvenance;
}

export const SCAN_BACKOFF_ACTIONS = ['halved', 'paused', 'resumed'] as const;
export interface ScanBackoff {
  jobId: string;
  action: (typeof SCAN_BACKOFF_ACTIONS)[number];
  reason: string;
  at: number;
}

/** KAN-402: who asked, as the relay saw it. */
export interface ScanRequestedBy {
  via: 'session' | 'relay-token' | 'proxy';
  subject?: string;
}

/** KAN-402: scan controls the relay forwards to the agent. */
export type ScanControl =
  | {
      type: 'start_scan';
      method: ScanMethod;
      scope: string;
      targets: string[];
      portSet: string;
      profile?: string;
      ticket?: string;
      clientRef?: string;
      requestedBy: ScanRequestedBy;
    }
  | { type: 'cancel_scan'; id: string }
  | { type: 'reload_scan_policy' }
  | { type: 'list_scan_jobs'; since?: number; limit?: number }
  | { type: 'get_scan_job'; id: string };

// KAN-414: security findings (docs/wire-protocol.md "Security findings").
// Sent only with the agent's SECURITY_FINDINGS=1.
export const SECURITY_GRADES = [
  'observed_weakness',
  'potential_vulnerability',
  'suspicious_activity',
  'suspected_exploitation',
  'evidence_of_compromise',
  'unknown',
] as const;
export type SecurityGrade = (typeof SECURITY_GRADES)[number];
export const SECURITY_CONFIDENCE_LEVELS = ['low', 'medium', 'high'] as const;
export const SECURITY_VISIBILITY_GAPS = [
  'encrypted_payload',
  'capture_drops',
  'partial_scan',
  'no_baseline',
  'single_source',
  'log_source_missing',
] as const;
export const SECURITY_EVIDENCE_KINDS = EVIDENCE_KINDS;
export const SECURITY_FINDING_STATES = ['open', 'acknowledged', 'resolved', 'expired'] as const;
export type SecurityFindingState = (typeof SECURITY_FINDING_STATES)[number];

// KAN-210: moved to the shared model (lib/model.ts); kept under these names.
export type SecuritySubject = Subject;
export type SecurityEvidence = EvidenceRef;

export interface SecurityFinding {
  id: string;
  schemaVersion: number;
  grade: SecurityGrade;
  code: string;
  detector: { id: string; version: string };
  subjects: SecuritySubject[];
  evidence: SecurityEvidence[];
  confidence: {
    level: (typeof SECURITY_CONFIDENCE_LEVELS)[number];
    reason: string;
    fieldProvenance?: FieldProvenance;
  };
  visibilityGaps: (typeof SECURITY_VISIBILITY_GAPS)[number][];
  summary: string;
  firstSeen: number;
  lastSeen: number;
  occurrences: number;
  state: SecurityFindingState;
  stateChangedAt?: number;
  stateChangedBy?: ScanRequestedBy & { fieldProvenance?: FieldProvenance };
  /** KAN-215: present only with PROVENANCE=1. */
  fieldProvenance?: FieldProvenance;
}

export const SECURITY_ERROR_REASONS = [
  'findings_disabled',
  'caller_auth_required',
  'not_found',
  'invalid',
  'rate_limited',
  'store_unavailable',
] as const;
export interface SecurityError {
  request: string;
  reason: (typeof SECURITY_ERROR_REASONS)[number];
  detail: string;
}

/** KAN-414: security controls the relay forwards to the agent. */
export type SecurityControl =
  | { type: 'ack_security_finding'; id: string; requestedBy: ScanRequestedBy }
  | { type: 'resolve_security_finding'; id: string; requestedBy: ScanRequestedBy }
  | { type: 'list_security_findings'; since?: number; limit?: number; state?: SecurityFindingState }
  | { type: 'get_security_finding'; id: string };

/** KAN-226: measurement controls the relay forwards to the agent. */
export type MeasurementControl =
  | {
      type: 'start_measurement';
      kind: string;
      target: string;
      params?: Record<string, unknown>;
      deadlineMs?: number;
      clientRef?: string;
    }
  | { type: 'cancel_measurement' | 'get_measurement'; id: string }
  | { type: 'list_measurements'; since?: number; limit?: number };
