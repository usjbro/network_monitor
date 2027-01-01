use crate::flow::{AppProtocolBasis, ConversationSnapshot, EndpointSnapshot, FlowKey, FlowTable};
use crate::measurement::store::StoreStats;
use crate::measurement::{Failure, Sample, Session, SessionId, State};
use crate::model::FieldProvenance;
use crate::rollup::{Bounds, Traffic};
use crate::tcp_samples::{
    flag, mark, relative_seq, LabelKind, RingView, TcpSample, TcpSampleStore,
};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionJson {
    pub id: String,
    pub protocol: String,
    pub app_layer_protocol: String,
    pub transport_protocol: String,
    pub osi_stack: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub process_name: String,
    pub pid: u32,
    pub rx_speed: f64,
    pub tx_speed: f64,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    // Absent when no RTT was measured (UDP, or a TCP handshake that wasn't
    // observed) — never a fabricated 0 (JAM-156).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    pub packet_loss: f64,
    pub status: String,
    pub encryption: String,
    pub sparkline: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja3_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja3_label: Option<String>,
    /// KAN-215, `PROVENANCE=1`: one entry per field. Absent with the flag
    /// off, so the row is byte-identical to before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

/// KAN-215: `connections_snapshot` fields that name things rather than
/// report evidence, so they carry no provenance entry.
pub const CONNECTIONS_STRUCTURAL: &[&str] = &["type", "tick", "part", "parts", "id"];

impl ConnectionJson {
    /// Attaches the row's provenance when `on` (spec phase 1 label table).
    pub fn with_provenance(
        mut self,
        on: bool,
        basis: AppProtocolBasis,
        loss_segments: u64,
    ) -> Self {
        if on {
            self.field_provenance = Some(connection_provenance(&self, basis, loss_segments));
        }
        self
    }
}

/// The per-field provenance of one connection row
/// (`docs/data-model.md` "Provenance").
pub fn connection_provenance(
    c: &ConnectionJson,
    basis: AppProtocolBasis,
    loss_segments: u64,
) -> FieldProvenance {
    use crate::model::{Label, ProvenanceEntry as E, Reason};
    let observed = || E::new(Label::Observed, "capture");
    let mut m = FieldProvenance::new();
    for f in [
        "localAddr",
        "localPort",
        "remoteAddr",
        "remotePort",
        "transportProtocol",
        "rxBytesTotal",
        "txBytesTotal",
    ] {
        m.insert(f, observed());
    }
    let app = match basis {
        AppProtocolBasis::Decoded => observed(),
        AppProtocolBasis::Port => E::new(Label::Inferred, "capture")
            .method("port_map/1")
            .reason(Reason::Heuristic),
        AppProtocolBasis::None => E::unknown(),
    };
    m.insert("protocol", app.clone());
    m.insert("appLayerProtocol", app);
    m.insert(
        "osiStack",
        E::calculated(
            "osi_stack/1",
            &[("transportProtocol", &m["transportProtocol"])],
        ),
    );
    m.insert(
        "rxSpeed",
        E::calculated("rate/1", &[("rxBytesTotal", &m["rxBytesTotal"])]),
    );
    m.insert(
        "txSpeed",
        E::calculated("rate/1", &[("txBytesTotal", &m["txBytesTotal"])]),
    );
    let process = if c.process_name == "unknown" || c.pid == 0 {
        E::unknown()
    } else {
        E::new(Label::Inferred, "process_lookup")
    };
    m.insert("processName", process.clone());
    m.insert("pid", process);
    if c.latency_ms.is_some() {
        m.insert("latencyMs", E::calculated("handshake_rtt/1", &[]));
    }
    m.insert(
        "packetLoss",
        if loss_segments == 0 {
            E::unknown()
        } else {
            E::new(Label::Estimated, "capture").method("retrans_ratio/1")
        },
    );
    m.insert("status", E::calculated("tcp_state/1", &[]));
    m.insert(
        "encryption",
        if c.encryption == "TLS" {
            observed()
        } else {
            // No TLS seen is not proof of no encryption.
            E::new(Label::Inferred, "capture").reason(Reason::Heuristic)
        },
    );
    // The agent never fills the sparkline.
    m.insert("sparkline", E::unknown());
    if c.ja3_fingerprint.is_some() {
        m.insert("ja3Fingerprint", E::calculated("ja3/1", &[]));
    }
    if c.ja3_label.is_some() {
        m.insert(
            "ja3Label",
            E::new(Label::Inferred, "capture").method("ja3_labels/1"),
        );
    }
    m
}

/// One remote host's cumulative traffic rollup (JAM-14) — see
/// `flow::EndpointSnapshot`. Sent every tick as the union of the top N by
/// each ranking (KAN-131), not the whole table: a client replaces its rows
/// on every event rather than diffing.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointJson {
    pub host: String,
    /// False means the host may have earlier history that was evicted.
    pub history_complete: bool,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_packets_total: u64,
    pub tx_packets_total: u64,
    pub rx_speed: f64,
    pub tx_speed: f64,
    pub flow_count: u64,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub process_name: String,
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja3_label: Option<String>,
    /// JAM-21: the name an answered DNS response gave this host, when one is
    /// still live. Separate from any reverse-lookup hostname.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_name: Option<String>,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

/// One (local, remote) pair's cumulative traffic rollup (JAM-14) — see
/// `flow::ConversationSnapshot`. Same per-tick contract as `EndpointJson`
/// above.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationJson {
    pub local_addr: String,
    pub remote_addr: String,
    pub history_complete: bool,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_packets_total: u64,
    pub tx_packets_total: u64,
    pub rx_speed: f64,
    pub tx_speed: f64,
    pub flow_count: u64,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub duration_ms: u64,
    pub process_name: String,
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja3_label: Option<String>,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

impl EndpointJson {
    /// The one conversion from a snapshot row to its wire shape; process
    /// attribution is decided by the caller, outside the flow lock.
    pub fn from_snapshot(
        snapshot: EndpointSnapshot,
        process_name: String,
        pid: u32,
    ) -> EndpointJson {
        EndpointJson {
            host: snapshot.host,
            history_complete: snapshot.history_complete,
            rx_bytes_total: snapshot.rx_bytes_total,
            tx_bytes_total: snapshot.tx_bytes_total,
            rx_packets_total: snapshot.rx_packets_total,
            tx_packets_total: snapshot.tx_packets_total,
            rx_speed: snapshot.rx_speed,
            tx_speed: snapshot.tx_speed,
            flow_count: snapshot.flow_count,
            first_seen_ms: snapshot.first_seen_ms,
            last_seen_ms: snapshot.last_seen_ms,
            process_name,
            pid,
            ja3_label: snapshot.ja3_label.map(|s| s.to_string()),
            observed_name: snapshot.observed_name,
            field_provenance: None,
        }
    }
}

impl ConversationJson {
    /// See `EndpointJson::from_snapshot`.
    pub fn from_snapshot(
        snapshot: ConversationSnapshot,
        process_name: String,
        pid: u32,
    ) -> ConversationJson {
        ConversationJson {
            local_addr: snapshot.local_addr,
            remote_addr: snapshot.remote_addr,
            history_complete: snapshot.history_complete,
            rx_bytes_total: snapshot.rx_bytes_total,
            tx_bytes_total: snapshot.tx_bytes_total,
            rx_packets_total: snapshot.rx_packets_total,
            tx_packets_total: snapshot.tx_packets_total,
            rx_speed: snapshot.rx_speed,
            tx_speed: snapshot.tx_speed,
            flow_count: snapshot.flow_count,
            first_seen_ms: snapshot.first_seen_ms,
            last_seen_ms: snapshot.last_seen_ms,
            duration_ms: snapshot.duration_ms,
            process_name,
            pid,
            ja3_label: snapshot.ja3_label.map(|s| s.to_string()),
            field_provenance: None,
        }
    }
}

/// Counters of one `bounds` object; see `BoundsJson`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficJson {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

impl From<Traffic> for TrafficJson {
    fn from(t: Traffic) -> Self {
        TrafficJson {
            rx_bytes: t.rx_bytes,
            tx_bytes: t.tx_bytes,
            rx_packets: t.rx_packets,
            tx_packets: t.tx_packets,
            field_provenance: None,
        }
    }
}

/// The `bounds` object on `endpoint_rollup` and `conversation_rollup`
/// (KAN-131, docs/superpowers/specs/2026-11-23-rollup-bounds-design.md D4).
/// `since_ms` and `horizon_ms` are `null` until there is something to say.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundsJson {
    pub cap: u64,
    pub top_n: u64,
    pub tracked: u64,
    pub evictions: u64,
    pub unkeyed: u64,
    pub since_ms: Option<u64>,
    pub horizon_ms: Option<u64>,
    pub totals: TrafficJson,
    pub evicted: TrafficJson,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

impl From<Bounds> for BoundsJson {
    fn from(b: Bounds) -> Self {
        BoundsJson {
            cap: b.cap as u64,
            top_n: b.top_n as u64,
            tracked: b.tracked as u64,
            evictions: b.evictions,
            unkeyed: b.unkeyed,
            since_ms: b.since_ms,
            horizon_ms: b.horizon_ms,
            totals: b.totals.into(),
            evicted: b.evicted.into(),
            field_provenance: None,
        }
    }
}

/// KAN-215: rollup fields that are the agent's own configured bounds or
/// the event's name, so they carry no provenance entry.
pub const ROLLUP_STRUCTURAL: &[&str] = &["type", "cap", "topN"];

/// The fields `endpoint_rollup` and `conversation_rollup` rows share.
struct RollupRow<'a> {
    history_complete: bool,
    process_name: &'a str,
    pid: u32,
    ja3_label: bool,
}

fn rollup_row_provenance(r: RollupRow<'_>) -> FieldProvenance {
    use crate::model::{Label, ProvenanceEntry as E, Reason};
    // Evicted history means the totals may be missing earlier flows.
    let partial = |e: E| {
        if r.history_complete {
            e
        } else {
            e.reason(Reason::PartialFlow)
        }
    };
    let mut m = FieldProvenance::new();
    for f in [
        "rxBytesTotal",
        "txBytesTotal",
        "rxPacketsTotal",
        "txPacketsTotal",
    ] {
        m.insert(f, partial(E::calculated("sum/1", &[])));
    }
    m.insert("flowCount", partial(E::calculated("count/1", &[])));
    m.insert(
        "rxSpeed",
        E::calculated("rate/1", &[("rxBytesTotal", &m["rxBytesTotal"])]),
    );
    m.insert(
        "txSpeed",
        E::calculated("rate/1", &[("txBytesTotal", &m["txBytesTotal"])]),
    );
    m.insert("historyComplete", E::new(Label::Observed, "agent"));
    m.insert("firstSeenMs", partial(E::new(Label::Observed, "capture")));
    m.insert("lastSeenMs", E::new(Label::Observed, "capture"));
    let process = if r.process_name == "unknown" || r.pid == 0 {
        E::unknown()
    } else {
        E::new(Label::Inferred, "process_lookup")
    };
    m.insert("processName", process.clone());
    m.insert("pid", process);
    if r.ja3_label {
        m.insert(
            "ja3Label",
            E::new(Label::Inferred, "capture").method("ja3_labels/1"),
        );
    }
    m
}

/// The per-field provenance of one `endpoint_rollup` row.
pub fn endpoint_provenance(e: &EndpointJson) -> FieldProvenance {
    use crate::model::{Label, ProvenanceEntry as E};
    let mut m = rollup_row_provenance(RollupRow {
        history_complete: e.history_complete,
        process_name: &e.process_name,
        pid: e.pid,
        ja3_label: e.ja3_label.is_some(),
    });
    m.insert("host", E::new(Label::Observed, "capture"));
    if e.observed_name.is_some() {
        // An address can have many names; this is one DNS answer's.
        m.insert(
            "observedName",
            E::new(Label::Inferred, "capture").method("dns_answer/1"),
        );
    }
    m
}

/// The per-field provenance of one `conversation_rollup` row.
pub fn conversation_provenance(c: &ConversationJson) -> FieldProvenance {
    use crate::model::{Label, ProvenanceEntry as E};
    let mut m = rollup_row_provenance(RollupRow {
        history_complete: c.history_complete,
        process_name: &c.process_name,
        pid: c.pid,
        ja3_label: c.ja3_label.is_some(),
    });
    m.insert("localAddr", E::new(Label::Observed, "capture"));
    m.insert("remoteAddr", E::new(Label::Observed, "capture"));
    m.insert(
        "durationMs",
        E::calculated(
            "duration/1",
            &[
                ("firstSeenMs", &m["firstSeenMs"]),
                ("lastSeenMs", &m["lastSeenMs"]),
            ],
        ),
    );
    m
}

/// The per-field provenance of a `bounds` object's own counters.
pub fn bounds_provenance(b: &BoundsJson) -> FieldProvenance {
    use crate::model::{Label, ProvenanceEntry as E};
    let agent = |present: bool| {
        if present {
            E::new(Label::Observed, "agent")
        } else {
            E::unknown()
        }
    };
    let mut m = FieldProvenance::new();
    for f in ["tracked", "evictions", "unkeyed"] {
        m.insert(f, agent(true));
    }
    m.insert("sinceMs", agent(b.since_ms.is_some()));
    m.insert("horizonMs", agent(b.horizon_ms.is_some()));
    m
}

/// The per-field provenance of `bounds.totals` and `bounds.evicted`.
pub fn traffic_provenance() -> FieldProvenance {
    use crate::model::ProvenanceEntry as E;
    ["rxBytes", "txBytes", "rxPackets", "txPackets"]
        .into_iter()
        .map(|f| (f, E::calculated("sum/1", &[])))
        .collect()
}

impl EndpointJson {
    /// Attaches the row's provenance when `on`.
    pub fn with_provenance(mut self, on: bool) -> Self {
        if on {
            self.field_provenance = Some(endpoint_provenance(&self));
        }
        self
    }
}

impl ConversationJson {
    /// Attaches the row's provenance when `on`.
    pub fn with_provenance(mut self, on: bool) -> Self {
        if on {
            self.field_provenance = Some(conversation_provenance(&self));
        }
        self
    }
}

impl BoundsJson {
    /// Attaches provenance to the bounds and their two counter objects
    /// when `on`.
    pub fn with_provenance(mut self, on: bool) -> Self {
        if on {
            self.field_provenance = Some(bounds_provenance(&self));
            self.totals.field_provenance = Some(traffic_provenance());
            self.evicted.field_provenance = Some(traffic_provenance());
        }
        self
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LayerStatsJson {
    pub layer: u8,
    pub rx_speed: f64,
    pub tx_speed: f64,
    pub rx_packets_per_sec: f64,
    pub tx_packets_per_sec: f64,
    pub total_bytes: u64,
    pub error_rate: f64,
    pub active_sockets: u32,
    pub sparkline: Vec<u32>,
}

/// One node of the measured protocol hierarchy (JAM-13) — see
/// `flow::ProtocolNode`. `children` is empty (not omitted) at a leaf, same
/// convention as `sparkline: []` elsewhere in this file.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolNodeJson {
    pub name: String,
    pub bytes: u64,
    pub packets: u64,
    pub children: Vec<ProtocolNodeJson>,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

/// KAN-215: `protocol_hierarchy_update` has no structural field but its name.
pub const HIERARCHY_STRUCTURAL: &[&str] = &["type"];

/// The tree's app layer: root 0, Ethernet 1, IP 2, transport 3.
const APP_LAYER_DEPTH: u8 = 4;

/// Labels `node` and its subtree; the root is `depth` 0. App-layer names
/// mix decoded and port-guessed protocols, so they get the weaker label.
pub fn label_protocol_tree(node: &mut ProtocolNodeJson, depth: u8) {
    use crate::model::{Label, ProvenanceEntry as E, Reason};
    let mut m = FieldProvenance::new();
    m.insert(
        "name",
        if depth == APP_LAYER_DEPTH {
            E::new(Label::Inferred, "capture")
                .method("app_protocol/1")
                .reason(Reason::Heuristic)
        } else {
            E::new(Label::Observed, "capture")
        },
    );
    m.insert("bytes", E::calculated("sum/1", &[]));
    m.insert("packets", E::calculated("sum/1", &[]));
    if node.children.is_empty() {
        // No deeper layer was seen.
        m.insert("children", E::new(Label::Observed, "capture"));
    }
    node.field_provenance = Some(m);
    for child in &mut node.children {
        label_protocol_tree(child, depth.saturating_add(1));
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketJson {
    pub id: String,
    pub timestamp: String,
    pub relative_time_ms: u64,
    pub layer: u8,
    pub protocol: String,
    pub src: String,
    pub dst: String,
    pub length: u32,
    pub summary: String,
    pub hex_dump: String,
    pub header_hex_dump: String,
    pub fields: Vec<crate::fields::Field>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

/// A packet's own identifier and the field registry's naming keys carry no
/// entry (KAN-215 phase 3).
pub const PACKET_STRUCTURAL: &[&str] = &["type", "id", "path", "label", "group", "region"];

/// KAN-215: labels a packet and every row of its field registry.
pub fn label_packet(p: &mut PacketJson) {
    use crate::model::{Label, ProvenanceEntry as E};
    let observed = || E::new(Label::Observed, "capture");
    let mut m = FieldProvenance::new();
    for f in [
        "timestamp",
        "protocol",
        "src",
        "dst",
        "length",
        "hexDump",
        "headerHexDump",
    ] {
        m.insert(f, observed());
    }
    m.insert("relativeTimeMs", agent_observed());
    m.insert("layer", E::calculated("osi_layer/1", &[]));
    let obs = observed();
    m.insert(
        "summary",
        E::calculated(
            "summary/1",
            &[("protocol", &obs), ("src", &obs), ("dst", &obs)],
        ),
    );
    if p.fields.is_empty() {
        m.insert("fields", observed());
    }
    for f in &mut p.fields {
        f.field_provenance = Some(field_row_provenance(f));
    }
    p.field_provenance = Some(m);
}

/// One field-registry row: its value by path, and its byte range, which is
/// `unknown` when the row has none in this frame (`len == 0`: a derived
/// field or a reassembled DNS message).
fn field_row_provenance(f: &crate::fields::Field) -> FieldProvenance {
    use crate::model::{Label, ProvenanceEntry as E};
    let mut m = FieldProvenance::new();
    if f.value.is_some() {
        let value = match f.path.as_str() {
            "dns.time_us" | "http.time_us" => E::calculated("service_time/1", &[]),
            "dns.response_to" | "http.response_to" | "dns.response.duplicate" => {
                E::new(Label::Inferred, "capture").method("transaction_match/1")
            }
            "tls.ja3" => E::calculated("ja3/1", &[]),
            "tls.ja3_label" => E::new(Label::Inferred, "capture").method("ja3_labels/1"),
            _ => E::new(Label::Observed, "capture"),
        };
        m.insert("value", value);
    }
    let range = || {
        if f.len == 0 {
            E::unknown()
        } else {
            E::new(Label::Observed, "capture")
        }
    };
    m.insert("offset", range());
    m.insert("len", range());
    m
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedPayloadJson {
    pub connection_id: String,
    pub direction: DecryptionDirection,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_id: Option<u32>,
    pub redacted: bool,
    pub data_base64: String,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DecryptionDirection {
    ClientToServer,
    ServerToClient,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DecryptionAvailability {
    Unavailable,
    Desynchronized,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DecryptionReason {
    NoKey,
    UnsupportedCipher,
    HandshakeNotObserved,
    EvictedBudget,
    EarlyDataUnresolved,
    TcpGap,
    CaptureTruncated,
    OverlapConflict,
    RecordInvalid,
    RecordOverflow,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DecryptionStatusJson {
    pub connection_id: String,
    pub direction: DecryptionDirection,
    pub status: DecryptionAvailability,
    pub reason: DecryptionReason,
}

/// Expert Info (JAM-12) severity — advisory display metadata only, not a
/// verdict. Mirrors Wireshark's own Expert Info severity vocabulary (the
/// baseline design document this feature follows cites it directly).
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Note,
    Chat,
}

/// A small, closed, stable set — like a field registry `path`, a code is
/// additive-only once shipped (see docs/wire-protocol.md's finding section).
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FindingCode {
    Retransmission,
    ConnectionReset,
    MalformedFrame,
    /// JAM-15: a DNS query or HTTP/1.x request with no response within its
    /// protocol's timeout (`transaction.rs`).
    UnansweredRequest,
}

/// JAM-15: one protocol's service response time summary, from
/// `transaction::ServiceTimeStats`. `answered`, `unanswered`, `untracked`,
/// `minUs` and `maxUs` cover the whole capture; `medianUs`/`p95Us` are
/// nearest-rank percentiles over the most recent `sampleCount` answered
/// requests only. The timing fields are absent, not zero, until the first
/// response is matched.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceTimeSummaryJson {
    pub protocol: &'static str,
    pub answered: u64,
    pub unanswered: u64,
    pub untracked: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_us: Option<u64>,
    pub sample_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub median_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_us: Option<u64>,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

/// KAN-215: `service_time_update` has no structural field but its name.
pub const SERVICE_TIME_STRUCTURAL: &[&str] = &["type"];

/// The per-field provenance of one service-time row. A timing field is
/// labelled only when present. `minUs`/`maxUs` cover the whole capture;
/// the percentiles cover the last `sampleCount` answers only. No minimum
/// sample count is defined for service time, so no `insufficient_samples`.
pub fn service_time_provenance(s: &ServiceTimeSummaryJson) -> FieldProvenance {
    use crate::model::{Label, ProvenanceEntry as E};
    let mut m = FieldProvenance::new();
    m.insert("protocol", E::new(Label::Observed, "capture"));
    for f in ["answered", "unanswered", "untracked", "sampleCount"] {
        m.insert(f, E::calculated("count/1", &[]));
    }
    if s.min_us.is_some() {
        m.insert("minUs", E::calculated("min/1", &[]));
    }
    if s.max_us.is_some() {
        m.insert("maxUs", E::calculated("max/1", &[]));
    }
    let samples = m["sampleCount"].clone();
    if s.median_us.is_some() {
        m.insert(
            "medianUs",
            E::calculated("median/1", &[("sampleCount", &samples)]),
        );
    }
    if s.p95_us.is_some() {
        m.insert(
            "p95Us",
            E::calculated("p95/1", &[("sampleCount", &samples)]),
        );
    }
    m
}

impl ServiceTimeSummaryJson {
    /// Attaches the row's provenance when `on`.
    pub fn with_provenance(mut self, on: bool) -> Self {
        if on {
            self.field_provenance = Some(service_time_provenance(&self));
        }
        self
    }
}

/// See docs/superpowers/specs/2026-09-26-expert-info-findings-design.md.
/// `frame_id`/`flow_id` are independently optional — a `malformed-frame`
/// finding has neither (no `ParsedPacket`, and therefore no flow, was ever
/// produced for a frame that failed to decode).
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FindingJson {
    pub id: String,
    pub timestamp: String,
    pub severity: Severity,
    pub code: FindingCode,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

/// A finding's own id and its references carry no entry.
pub const FINDING_STRUCTURAL: &[&str] = &["type", "id", "frameId", "flowId"];

/// `capture_stats`, `delivery_status` and `capture_config` hold only data
/// fields under their envelope.
pub const COVERAGE_STRUCTURAL: &[&str] = &["type"];

impl FindingJson {
    /// KAN-215: labels the finding when `on`. Its timestamp is the
    /// triggering frame's capture time.
    pub fn with_provenance(self, on: bool) -> Self {
        self.with_provenance_at_expiry(on, true)
    }

    /// KAN-215: an `unanswered-request` is stamped when it expires: with a
    /// later packet's capture time (`capture_clock`), or with the agent's
    /// own clock on an idle tick.
    pub fn with_provenance_at_expiry(mut self, on: bool, capture_clock: bool) -> Self {
        if on {
            self.field_provenance = Some(finding_provenance(&self, capture_clock));
        }
        self
    }
}

/// A code from a heuristic (`retransmission`, `unanswered-request`) is
/// `inferred`; severity and summary follow from the code.
fn finding_provenance(f: &FindingJson, capture_clock: bool) -> FieldProvenance {
    use crate::model::{Label, ProvenanceEntry as E};
    let code = match f.code {
        FindingCode::ConnectionReset | FindingCode::MalformedFrame => {
            E::new(Label::Observed, "capture")
        }
        FindingCode::Retransmission => E::new(Label::Inferred, "capture").method("tcp_analysis/1"),
        FindingCode::UnansweredRequest => {
            E::new(Label::Inferred, "capture").method("transaction_match/1")
        }
    };
    let timestamp = if capture_clock {
        E::new(Label::Observed, "capture")
    } else {
        agent_observed()
    };
    let mut m = FieldProvenance::new();
    m.insert("severity", E::calculated("severity/1", &[("code", &code)]));
    m.insert(
        "summary",
        E::calculated("finding_summary/1", &[("code", &code)]),
    );
    m.insert("code", code);
    m.insert("timestamp", timestamp);
    m
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentEvent {
    ConnectionClosed {
        id: String,
    },
    // Boxed because packet dumps and field lists can grow, and every
    // variant pays the largest one's size. Also what keeps
    // `clippy::large_enum_variant` (`-D warnings` in CI) satisfied.
    Packet {
        packet: Box<PacketJson>,
    },
    LayerUpdate {
        layers: Vec<LayerStatsJson>,
    },
    AgentStatus {
        status: AgentStatusJson,
    },
    DecryptedPayload {
        payload: Box<DecryptedPayloadJson>,
    },
    DecryptionStatus {
        status: Box<DecryptionStatusJson>,
    },
    TracerouteHop {
        hop: Box<TracerouteHopJson>,
    },
    CaptureStats {
        stats: CaptureStatsJson,
    },
    SystemStats {
        stats: SystemStatsJson,
    },
    CaptureConfig {
        config: CaptureConfigJson,
    },
    CaptureConfigError {
        message: String,
    },
    InterfaceList {
        interfaces: Vec<InterfaceJson>,
    },
    /// KAN-314: `interface_epoch` is the switch count that produced this
    /// interface; ticks from an older epoch are stale (see `TickBegin`).
    #[serde(rename_all = "camelCase")]
    InterfaceChanged {
        interface: InterfaceChangedJson,
        interface_epoch: u64,
    },
    InterfaceError {
        message: String,
    },
    CaptureFileStatus {
        status: CaptureFileStatusJson,
    },
    /// Sent once, immediately, when a `start_capture_file` control message
    /// is rejected — an unsafe/empty path, ring/autostop options not yet
    /// supported, or a capture already active. Same flat, one-off shape as
    /// `capture_config_error`/`interface_error` (issues #68/#69) — a
    /// dedicated event per control-message domain rather than reusing one
    /// generic error type across them, matching this file's existing
    /// convention.
    CaptureFileError {
        message: String,
    },
    /// KAN-327: a capture file (or one ring segment) was closed, flushed and
    /// renamed to its final name. Sent once per file, never for a file whose
    /// close failed. A stream event, on the feed allowlist.
    CaptureFileFinalized {
        #[serde(flatten)]
        file: CaptureFileFinalizedJson,
    },
    IoSeriesStatus {
        #[serde(flatten)]
        status: Box<IoSeriesStatusJson>,
    },
    IoBuckets {
        #[serde(flatten)]
        buckets: Box<IoBucketsJson>,
    },
    /// Expert Info (JAM-12) — an annotated observation, never a verdict. See
    /// docs/superpowers/specs/2026-09-26-expert-info-findings-design.md.
    Finding {
        finding: Box<FindingJson>,
    },
    /// Measured protocol hierarchy (JAM-13) — cumulative since capture
    /// start, not a snapshot of currently-live flows. Boxed for the same
    /// `clippy::large_enum_variant` reason as `Packet`
    /// above; the tree itself can grow arbitrarily wide as new protocols
    /// are observed.
    ProtocolHierarchyUpdate {
        hierarchy: Box<ProtocolNodeJson>,
    },
    /// Per-remote-host traffic rollups (JAM-14) — cumulative since the entry was
    /// inserted or the last reset, surviving flow eviction; see
    /// `flow::EndpointSnapshot`. KAN-131: a bounded subset of the table plus
    /// its `bounds`.
    EndpointRollup {
        endpoints: Vec<EndpointJson>,
        bounds: BoundsJson,
    },
    /// Per-(local,remote)-pair traffic rollups (JAM-14) — see
    /// `flow::ConversationSnapshot`.
    ConversationRollup {
        conversations: Vec<ConversationJson>,
        bounds: BoundsJson,
    },
    /// Service response time per protocol (JAM-15), sent every tick — see
    /// `ServiceTimeSummaryJson`.
    ServiceTimeUpdate {
        summaries: Vec<ServiceTimeSummaryJson>,
    },
    /// KAN-129: the reply to one `get_tcp_samples`. Written only to the
    /// requesting connection, never broadcast (plan A5). Flattened so `type`
    /// is the first key and `requestId` the second, which the relay's
    /// framing relies on.
    TcpSamples {
        #[serde(flatten)]
        reply: Box<TcpSamplesJson>,
    },
    /// KAN-314: opens one tick's state events. A client applies the tick
    /// only once the matching `TickEnd` arrives, and ignores a tick whose
    /// `interface_epoch` is older than the last `InterfaceChanged`.
    #[serde(rename_all = "camelCase")]
    TickBegin {
        tick: u64,
        interface_epoch: u64,
        agent_time_ms: u64,
    },
    /// KAN-314: closes the tick `TickBegin` opened.
    TickEnd {
        tick: u64,
    },
    /// KAN-314: one part of the tick's whole connection list, which replaces
    /// the client's list once every part of a complete tick has arrived. A
    /// state event, between `tick_begin` and `tick_end`.
    ConnectionsSnapshot {
        tick: u64,
        part: u32,
        parts: u32,
        connections: Vec<ConnectionJson>,
    },
    /// KAN-314: this client's own delivery losses, cumulative since
    /// `since_ms` (the start of its connection). Never broadcast.
    #[serde(rename_all = "camelCase")]
    DeliveryStatus {
        state_ticks_skipped: u64,
        stream_events_dropped: u64,
        /// KAN-414: security findings this connection missed (rate limit,
        /// full store or memory cap). Only with `SECURITY_FINDINGS=1`.
        #[serde(skip_serializing_if = "Option::is_none")]
        security_findings_dropped: Option<u64>,
        since_ms: u64,
        /// KAN-215: only with `PROVENANCE=1`.
        #[serde(skip_serializing_if = "Option::is_none")]
        field_provenance: Option<FieldProvenance>,
    },
    /// KAN-226: sent to every client on each session transition.
    #[serde(rename_all = "camelCase")]
    MeasurementState {
        id: SessionId,
        kind: &'static str,
        state: State,
        #[serde(skip_serializing_if = "Option::is_none")]
        failure: Option<Failure>,
        #[serde(skip_serializing_if = "Option::is_none")]
        client_ref: Option<String>,
    },
    /// KAN-226: one raw sample, sent to every client as measured.
    MeasurementSample {
        id: SessionId,
        sample: Sample,
    },
    /// KAN-226: sent to every client once, when a run produces a summary.
    MeasurementSummary {
        id: SessionId,
        summary: serde_json::Value,
    },
    /// KAN-226: the reply to `get_measurement`, to the requester only.
    /// Boxed for `clippy::large_enum_variant`.
    #[serde(rename_all = "camelCase")]
    MeasurementSession {
        session: Box<Session>,
        samples_truncated: bool,
    },
    /// KAN-226: the reply to `list_measurements`, to the requester only.
    #[serde(rename_all = "camelCase")]
    MeasurementList {
        sessions: Vec<MeasurementListEntryJson>,
        store_stats: StoreStats,
    },
    /// KAN-226: one refused measurement control, to the requester only.
    /// Flattened so the shape is `{type, request, reason, detail, clientRef?}`.
    MeasurementError {
        #[serde(flatten)]
        error: MeasurementErrorJson,
    },
    /// KAN-402, `ACTIVE_SCAN=1`: whether scanning is available and under
    /// which limits. To every client at start and on reload; to each new
    /// connection on connect.
    ScanPolicyStatus(ScanPolicyStatusJson),
    /// KAN-402: a scan job's transition, to every client.
    ScanJob(ScanJobJson),
    /// KAN-402: one refused scan control, to the requester only.
    ScanError(ScanErrorJson),
    /// KAN-402 contract; produced from KAN-406. One host's port results.
    ScanResult(ScanResultJson),
    /// KAN-402 contract; produced from KAN-410.
    ScanChange(ScanChangeJson),
    /// KAN-402 contract; produced from KAN-408.
    ScanBackoff(ScanBackoffJson),
    /// KAN-403: the reply to `list_scan_jobs`, to the requester only.
    ScanJobList(ScanJobListJson),
    /// KAN-403: the reply to `get_scan_job`, to the requester only.
    ScanJobDetail(ScanJobDetailJson),
    /// KAN-414, `SECURITY_FINDINGS=1`: a new or changed security finding,
    /// to every client.
    SecurityFinding {
        finding: crate::security::model::FindingJson,
    },
    /// KAN-414: the reply to `list_security_findings`, to the requester.
    SecurityFindingList {
        findings: Vec<crate::security::model::FindingJson>,
    },
    /// KAN-414: the reply to `get_security_finding` (and to a lifecycle
    /// control that changed nothing), to the requester.
    SecurityFindingDetail {
        finding: crate::security::model::FindingJson,
    },
    /// KAN-414: one refused security control, to the requester.
    SecurityError(SecurityErrorJson),
}

/// Why a security control was refused (KAN-414). A closed set.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SecurityErrorReason {
    FindingsDisabled,
    CallerAuthRequired,
    NotFound,
    Invalid,
    RateLimited,
    StoreUnavailable,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct SecurityErrorJson {
    pub request: String,
    pub reason: SecurityErrorReason,
    pub detail: String,
}

/// KAN-402: the fields of a `start_scan` control.
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct StartScanJson {
    pub method: String,
    pub scope: String,
    pub targets: Vec<String>,
    #[serde(rename = "portSet")]
    pub port_set: String,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(rename = "clientRef", default)]
    pub client_ref: Option<String>,
    #[serde(rename = "requestedBy", default)]
    pub requested_by: Option<RequestedByJson>,
}

/// KAN-402: who asked for a scan, as the relay saw it. `via` is
/// `session`, `relay-token` or `proxy`; `subject` (the mTLS client
/// certificate subject) only with `proxy`. Left as strings so a bad value
/// reaches the scan handler and gets an `invalid` reply rather than being
/// dropped as undecodable.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct RequestedByJson {
    pub via: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanAvailability {
    Available,
    Unavailable,
}

/// A rule that blocked something, with what about it.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct ScanRuleJson {
    pub rule: String,
    pub detail: String,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanRatesJson {
    pub global_pps: u32,
    pub per_host_pps: u32,
    pub max_concurrent: u32,
}

/// `reason` only when unavailable; the policy summary only when available.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanPolicyStatusJson {
    pub state: ScanAvailability,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<ScanRuleJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_sets: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profiles: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_addresses_per_job: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rates: Option<ScanRatesJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_ticket: Option<bool>,
    /// The methods this build can run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
}

impl ScanPolicyStatusJson {
    pub fn unavailable(reason: ScanRuleJson) -> ScanPolicyStatusJson {
        ScanPolicyStatusJson {
            state: ScanAvailability::Unavailable,
            reason: Some(reason),
            scopes: None,
            port_sets: None,
            profiles: None,
            max_addresses_per_job: None,
            rates: None,
            require_ticket: None,
            methods: None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanFailureReason {
    MethodUnavailable,
    LocalError,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ScanFailureJson {
    pub reason: ScanFailureReason,
    pub detail: String,
    /// KAN-215: set only on a sent copy (`labelled`), never stored or read.
    #[serde(
        rename = "fieldProvenance",
        default,
        skip_deserializing,
        skip_serializing_if = "Option::is_none"
    )]
    pub field_provenance: Option<crate::model::FieldProvenance>,
}

/// `requested` is the request's targets as sent; `effectiveCount` the
/// address count after authorization. `failure` only when `failed`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScanJobJson {
    pub id: String,
    pub method: String,
    pub state: State,
    pub scope: String,
    pub requested: Vec<String>,
    pub effective_count: u64,
    pub port_set: String,
    pub profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<ScanFailureJson>,
    /// KAN-403: epoch ms when the job was queued.
    pub queued_at_ms: u64,
    /// KAN-403: epoch ms when it ended; absent while it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_ms: Option<u64>,
    /// KAN-215: set only on a sent copy (`labelled`), never stored or read.
    #[serde(
        rename = "fieldProvenance",
        default,
        skip_deserializing,
        skip_serializing_if = "Option::is_none"
    )]
    pub field_provenance: Option<crate::model::FieldProvenance>,
}

/// KAN-403: `list_scan_jobs`'s reply.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct ScanJobListJson {
    pub jobs: Vec<ScanJobJson>,
}

/// KAN-403: `get_scan_job`'s reply. At most 1,000 results;
/// `resultsTruncated` when the store held more.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScanJobDetailJson {
    pub job: ScanJobJson,
    pub results: Vec<ScanResultJson>,
    pub results_truncated: bool,
}

/// Why a scan control was refused (KAN-402). A closed set.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanErrorReason {
    ScanDisabled,
    CallerAuthRequired,
    PolicyUnavailable,
    Rejected,
    AuditUnavailable,
    NotFound,
    RateLimited,
    Invalid,
    /// KAN-403: the store can't promise room for the job's record.
    StoreFull,
}

/// `rule` for `rejected` and `policy_unavailable`; `clientRef` echoes a
/// `start_scan`.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanErrorJson {
    pub request: String,
    pub reason: ScanErrorReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ref: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanTransport {
    Tcp,
    Udp,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanPortState {
    Open,
    Closed,
    Filtered,
    Unknown,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ScanPortJson {
    pub port: u16,
    pub transport: ScanTransport,
    pub state: ScanPortState,
    /// What the state rests on, e.g. `connected`, `refused`, `no_reply`.
    pub evidence: String,
    /// KAN-215: set only on a sent copy (`labelled`), never stored or read.
    #[serde(
        rename = "fieldProvenance",
        default,
        skip_deserializing,
        skip_serializing_if = "Option::is_none"
    )]
    pub field_provenance: Option<crate::model::FieldProvenance>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScanResultJson {
    pub job_id: String,
    pub host: String,
    pub ports: Vec<ScanPortJson>,
    /// Epoch ms.
    pub at: u64,
    /// KAN-215: set only on a sent copy (`labelled`), never stored or read.
    #[serde(
        rename = "fieldProvenance",
        default,
        skip_deserializing,
        skip_serializing_if = "Option::is_none"
    )]
    pub field_provenance: Option<crate::model::FieldProvenance>,
}

/// Spec §4's change events.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanChangeKind {
    DeviceNew,
    DeviceMissing,
    PortOpened,
    PortClosed,
    ServiceChanged,
    MacChangedForIp,
    ScanCoverageDropped,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScanChangeJson {
    pub kind: ScanChangeKind,
    pub job_id: String,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    pub at: u64,
    /// KAN-215: set only on a sent copy (`labelled`).
    #[serde(rename = "fieldProvenance", skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<crate::model::FieldProvenance>,
}

/// KAN-215 phase 4: never labelled. `jobId` is a reference, like `flowId`;
/// `requested` and `clientRef` are request echoes, structural everywhere.
pub const SCAN_STRUCTURAL: &[&str] = &["type", "id", "jobId", "requested", "clientRef"];

fn scan_measured() -> crate::model::ProvenanceEntry {
    crate::model::ProvenanceEntry::new(crate::model::Label::Measured, "scan")
}

impl ScanJobJson {
    /// KAN-215: a copy labelled for sending; the stored job stays bare.
    pub fn labelled(&self) -> ScanJobJson {
        use crate::model::ProvenanceEntry as E;
        let mut job = self.clone();
        let requested = agent_observed();
        let scope = agent_observed();
        let mut m = FieldProvenance::new();
        m.insert(
            "effectiveCount",
            E::calculated(
                "scan_scope/1",
                &[("requested", &requested), ("scope", &scope)],
            ),
        );
        m.insert("scope", scope);
        for k in ["method", "portSet", "profile", "state", "queuedAtMs"] {
            m.insert(k, agent_observed());
        }
        if job.ticket.is_some() {
            m.insert("ticket", agent_observed());
        }
        if job.ended_at_ms.is_some() {
            m.insert("endedAtMs", agent_observed());
        }
        if let Some(f) = job.failure.as_mut() {
            let mut fm = FieldProvenance::new();
            fm.insert("reason", agent_observed());
            fm.insert("detail", agent_observed());
            f.field_provenance = Some(fm);
        }
        job.field_provenance = Some(m);
        job
    }
}

impl ScanResultJson {
    /// KAN-215: a copy labelled for sending, each port included; the
    /// stored result stays bare.
    pub fn labelled(&self) -> ScanResultJson {
        use crate::model::{Label, ProvenanceEntry as E};
        let mut r = self.clone();
        let mut m = FieldProvenance::new();
        m.insert("host", agent_observed());
        m.insert("at", agent_observed());
        if r.ports.is_empty() {
            m.insert("ports", agent_observed());
        }
        for p in &mut r.ports {
            let mut pm = FieldProvenance::new();
            pm.insert("port", agent_observed());
            pm.insert("transport", agent_observed());
            pm.insert("evidence", scan_measured());
            pm.insert(
                "state",
                E::new(Label::Inferred, "scan").method("port_state/1"),
            );
            p.field_provenance = Some(pm);
        }
        r.field_provenance = Some(m);
        r
    }
}

impl ScanChangeJson {
    /// KAN-215: a copy labelled for sending (KAN-410 sends these).
    pub fn labelled(&self) -> ScanChangeJson {
        use crate::model::{Label, ProvenanceEntry as E};
        let mut c = self.clone();
        let mut m = FieldProvenance::new();
        m.insert(
            "kind",
            E::new(Label::Inferred, "scan").method("scan_diff/1"),
        );
        m.insert("host", agent_observed());
        m.insert("at", agent_observed());
        if c.port.is_some() {
            m.insert("port", agent_observed());
        }
        if c.before.is_some() {
            m.insert("before", scan_measured());
        }
        if c.after.is_some() {
            m.insert("after", scan_measured());
        }
        c.field_provenance = Some(m);
        c
    }
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanBackoffAction {
    Halved,
    Paused,
    Resumed,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanBackoffJson {
    pub job_id: String,
    pub action: ScanBackoffAction,
    pub reason: String,
    pub at: u64,
}

/// Why a measurement control was refused (KAN-226). A closed set.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementErrorReason {
    MeasurementDisabled,
    NotFound,
    RateLimited,
    Invalid,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MeasurementErrorJson {
    /// The refused control's `type`, e.g. `start_measurement`.
    pub request: String,
    pub reason: MeasurementErrorReason,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ref: Option<String>,
}

/// One `list_measurements` entry: a session without its samples, params or
/// provenance.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MeasurementListEntryJson {
    pub id: SessionId,
    pub kind: &'static str,
    pub state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<Failure>,
    pub queued_at_ms: u64,
    pub started_at_ms: Option<u64>,
    pub ended_at_ms: Option<u64>,
    pub summary: Option<serde_json::Value>,
}

impl From<&Session> for MeasurementListEntryJson {
    fn from(s: &Session) -> Self {
        MeasurementListEntryJson {
            id: s.id.clone(),
            kind: s.kind,
            state: s.state,
            failure: s.failure.clone(),
            queued_at_ms: s.queued_at_ms,
            started_at_ms: s.started_at_ms,
            ended_at_ms: s.ended_at_ms,
            summary: s.summary.clone(),
        }
    }
}

/// One capturable network interface, as reported in response to a
/// `list_interfaces` control message (issue #69). Only interfaces
/// `is_capturable` accepts (i.e. have at least one assigned address) are
/// ever included — an addressless interface can't be attributed as
/// local/remote and would silently capture nothing if selected, so it's
/// never offered as a choice in the first place.
#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceJson {
    pub name: String,
    pub addresses: Vec<String>,
}

/// Sent once, immediately, on a successful `set_interface` (issue #69) —
/// an ack for UI responsiveness (e.g. closing the picker) rather than
/// waiting for the next `system_stats` tick, which also carries the same
/// `interfaceName`/`ipAddress` values every tick thereafter as the
/// enduring source of truth.
#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceChangedJson {
    pub name: String,
    pub ip_address: String,
}

/// Sent every tick alongside `capture_stats`/`system_stats`/`capture_config`
/// — the live/replay mode indicator JAM-133 needs, resolving this event's
/// previous "defined but never sent" state (see `docs/wire-protocol.md`
/// history). `mode`/`replay_source` come from `resolve_packet_source`,
/// fixed for the life of the process; `direction_attribution_unavailable`
/// is true only when `local_addrs` was empty at startup (replay with no
/// `REPLAY_LOCAL_ADDRS` and no IDB address option) — see
/// `FlowTable::key_for`'s canonical-endpoint-ordering fallback in
/// `flow.rs`.
#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatusJson {
    pub interface: String,
    pub capturing: bool,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay_source: Option<String>,
    pub direction_attribution_unavailable: bool,
}

/// Sent every tick alongside `capture_stats`/`capture_config`, same
/// "always-current snapshot" pattern used throughout this wire protocol.
/// `path`/`bytesWritten` keep reporting the most recently active capture
/// file's last known values even after `writing` goes back to `false`, so a
/// client sees the run's actual end state rather than the field just
/// disappearing — they're only reset by the next successful
/// `start_capture_file`. `ringFile`/`ringTotal`/`autostopReason` fields a
/// later ring-buffer rotation task (epic #55) will add are deliberately not
/// present yet — this task only implements a single, non-rotating capture
/// file.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CaptureFileStatusJson {
    pub writing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub bytes_written: u64,
    /// Present only while `ring` was configured on the `start_capture_file`
    /// request that's currently active — a plain, non-rotating capture
    /// never has a ring file number at all (JAM-5/GitHub #72).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ring_file: Option<u32>,
    /// Reserved for a future fixed-size ring (wraps after N files); every
    /// ring mode this task implements (size/duration/count) rotates
    /// indefinitely rather than wrapping, so this is always absent for now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ring_total: Option<u32>,
    /// Present only on the one tick a run just stopped itself —
    /// `"duration"`/`"totalSize"` (an autostop condition fired) or
    /// `"lowDisk"` (the disk-space guard fired). Absent while still
    /// actively writing, and absent again on an operator-requested
    /// `stop_capture_file` (that's not an *auto*-stop).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autostop_reason: Option<String>,
    /// Cumulative count of packets the writer's bounded queue couldn't
    /// accept because the writer thread was falling behind (e.g. a slow
    /// disk) — never silently dropped from the operator's view even though
    /// the frame itself is gone. Distinct from `capture_stats`' existing
    /// `dropped`/`unparseableFrames` counters, which are about the kernel
    /// and the parser respectively, not this writer.
    pub backpressure_drops: u64,
}

/// KAN-327: the body of `capture_file_finalized`. `bytes` and `sha256`
/// cover the whole file as it sits on disk, so a copy can be verified
/// without trusting whoever made it.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CaptureFileFinalizedJson {
    pub path: String,
    /// One UUID per `start_capture_file` run, shared by its segments.
    pub run_id: String,
    /// `0` for a plain recording; the ring file number (from 1) otherwise.
    pub segment: u32,
    pub bytes: u64,
    /// Lowercase hex.
    pub sha256: String,
    pub packets: u64,
    /// Nanoseconds since the Unix epoch, as a decimal string so JSON
    /// numbers can't lose precision. Absent when the file has no packets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_ts_ns: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_ts_ns: Option<String>,
    /// Packets the writer's queue refused while this file was open.
    pub backpressure_drops: u64,
    /// `stopped`, `rotated`, `autostop` or `lowDisk`.
    pub reason: String,
}

/// The capture-time controls currently in effect — a BPF capture filter
/// (narrows what's captured at the source, cheapest possible volume
/// control) and the capture snap length (truncates each frame past this
/// many bytes, keeping headers while discarding payload). Sent once per
/// tick alongside `capture_stats`/`system_stats`, so a client that just
/// (re)connected always has the current values, not only a client that
/// happened to be connected at the moment a `set_capture_filter`/
/// `set_snaplen` control message was applied. See issue #68.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CaptureConfigJson {
    /// `None` when no filter is active (the default) — every frame the
    /// interface hands the kernel is captured.
    pub filter: Option<String>,
    /// Bytes of each frame actually retained; anything beyond this is
    /// truncated by the kernel before this process ever sees it. `65535`
    /// (the agent's startup default) is effectively "full frame" for any
    /// real interface's MTU.
    pub snaplen: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

impl CaptureConfigJson {
    /// KAN-215: the agent's own settings, `observed`/`agent`. A `null`
    /// filter means "no filter", a real value.
    pub fn with_provenance(mut self, on: bool) -> Self {
        if on {
            self.field_provenance = Some(
                ["filter", "snaplen"]
                    .into_iter()
                    .map(|f| (f, agent_observed()))
                    .collect(),
            );
        }
        self
    }
}

/// KAN-215: this connection's own delivery losses, counted by the agent.
pub fn delivery_status_provenance(security_findings_dropped: bool) -> FieldProvenance {
    let mut m: FieldProvenance = ["stateTicksSkipped", "streamEventsDropped", "sinceMs"]
        .into_iter()
        .map(|f| (f, agent_observed()))
        .collect();
    if security_findings_dropped {
        m.insert("securityFindingsDropped", agent_observed());
    }
    m
}

/// libpcap fills `ps_ifdrop` only on Linux. Elsewhere (BPF on macOS and
/// the BSDs, Npcap on Windows) `ifDropped` is always a placeholder 0.
pub const IF_DROPPED_REPORTED: bool = cfg!(target_os = "linux");

/// KAN-215: labels `capture_stats`. `os_counters_known` is false before the
/// first `pcap::Stat` poll and throughout a file replay, when `received`,
/// `dropped` and `ifDropped` are placeholder zeros. `if_dropped_reported`
/// is false where the OS never reports `ifDropped` (`IF_DROPPED_REPORTED`).
pub fn label_capture_stats(
    s: &mut CaptureStatsJson,
    os_counters_known: bool,
    if_dropped_reported: bool,
) {
    use crate::model::{Label, ProvenanceEntry as E};
    let mut m = FieldProvenance::new();
    for f in ["received", "dropped", "ifDropped"] {
        let known = os_counters_known && (f != "ifDropped" || if_dropped_reported);
        let e = if known {
            E::new(Label::Observed, "os")
        } else {
            E::unknown()
        };
        m.insert(f, e);
    }
    m.insert("unparseableFrames", E::new(Label::Observed, "capture"));
    for f in [
        "relayLaggedEvents",
        "totalConnectionsObserved",
        "capacityEvictions",
        "idleEvictions",
        "observedNameEvictions",
        "tcpSampleRings",
        "tcpSampleRingBytes",
        "tcpSampleRingsRecycled",
    ] {
        m.insert(f, agent_observed());
    }
    if s.replay_waiting {
        m.insert("replayWaiting", agent_observed());
    }
    s.field_provenance = Some(m);
}

/// Capture health, sent once per tick (~1s) alongside `layer_update`. Three
/// independent loss sources, all real and all distinct from the
/// retransmit-derived `packetLoss` reported per connection in
/// `ConnectionJson`: `dropped`/`ifDropped` come from the kernel/driver
/// (packets that never reached this process at all — see
/// `pcap::Capture::stats()`), `relayLaggedEvents` counts *this process's
/// own* broadcast channel falling behind a slow SSE client (see
/// `main.rs`'s `RecvError::Lagged` handling), and `unparseableFrames`
/// counts frames this process *did* receive but couldn't decode at all
/// (see issue #63). A connection's retransmit-based loss percentage is
/// only trustworthy when all of these read zero — a capture with any
/// non-zero has silently missed data upstream of wherever that percentage
/// gets computed. See issue #61 and docs/wire-protocol.md.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureStatsJson {
    /// Total packets received by the capture handle since it opened, per
    /// the OS packet-filter driver's own count (`pcap::Stat::received`).
    pub received: u32,
    /// Packets dropped because the kernel/driver's capture buffer filled
    /// up before this process could read them (`pcap::Stat::dropped`).
    pub dropped: u32,
    /// Packets dropped by the network interface driver itself, upstream of
    /// the capture buffer (`pcap::Stat::if_dropped`) — `0` on platforms
    /// that don't report this separately from `dropped`.
    pub if_dropped: u32,
    /// Cumulative count of discrete `Packet`/`decrypted_payload` wire
    /// events this process has silently skipped delivering to a lagging
    /// SSE client, across the agent's lifetime (not per-tick). Unrelated to
    /// `dropped`/`if_dropped` above — this is the relay's own outbound
    /// backlog, not a capture-side loss.
    pub relay_lagged_events: u64,
    /// Cumulative count of frames this process received from the capture
    /// handle but couldn't decode (malformed/truncated input or decoder limits).
    /// Successfully framed non-IP Ethernet traffic is excluded. Unrelated
    /// to `dropped`/`if_dropped` (which never even reached this process)
    /// and to `relay_lagged_events` (a purely relay-side backlog) — see
    /// issue #63.
    pub unparseable_frames: u64,
    /// Cumulative count of distinct flows this `FlowTable` has ever
    /// observed — the "N" half of an honest "showing N of M" horizon
    /// (JAM-6/GitHub #73). A repeat packet on an already-tracked flow never
    /// inflates this; see `FlowTable::observe`.
    pub total_connections_observed: u64,
    /// Cumulative count of flows evicted because the table exceeded its
    /// capacity ceiling, not because they went idle — see
    /// `FlowTable::EvictedFlows`. A nonzero, growing value here means this
    /// session is dropping still-active flows under memory pressure, a
    /// materially different health signal from `idle_evictions` below.
    pub capacity_evictions: u64,
    /// Cumulative count of flows evicted for going idle past their
    /// status-appropriate threshold — ordinary connection turnover, not a
    /// capacity concern.
    pub idle_evictions: u64,
    /// Cumulative count of observed DNS names dropped because the name
    /// table was full (`MAX_OBSERVED_DNS_NAMES`), not because they expired.
    /// Nonzero and growing means `observedName` may be missing for hosts
    /// whose DNS answer was seen earlier.
    pub observed_name_evictions: u64,
    /// JAM-18: the replay reader is waiting for a first IO-graph series
    /// set (`REPLAY_WAIT_FOR_IO_SERIES=1`). Omitted when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub replay_waiting: bool,
    /// KAN-129 (spec D1): the TCP sample rings' cost.
    #[serde(flatten)]
    pub tcp_sample_cost: TcpSampleCostJson,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

/// `tcpSampleRings` (live rings), `tcpSampleRingBytes` (their reserved
/// capacity, not their fill) and `tcpSampleRingsRecycled` (cumulative
/// rings taken from the least recently active flow).
#[derive(Serialize, Debug, Clone, Copy, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TcpSampleCostJson {
    pub tcp_sample_rings: u64,
    pub tcp_sample_ring_bytes: u64,
    pub tcp_sample_rings_recycled: u64,
}

impl TcpSampleCostJson {
    pub fn of(store: &TcpSampleStore) -> Self {
        TcpSampleCostJson {
            tcp_sample_rings: store.rings() as u64,
            tcp_sample_ring_bytes: store.reserved_bytes() as u64,
            tcp_sample_rings_recycled: store.recycled(),
        }
    }
}

/// Host/interface identity and aggregate throughput, sent once per tick
/// (~1s) alongside `layer_update`/`capture_stats`. Replaces the placeholder
/// values `SystemStats` used to be seeded with client-side (issue #64) —
/// every field here is a real measurement, never a fabricated number.
/// Deliberately narrower than the old placeholder shape: host CPU/memory/
/// uptime and interface speed/duplex are not included at all rather than
/// faked, since none of them are measurable from this agent today (see the
/// issue for why they were dropped instead of wired up).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemStatsJson {
    /// This machine's hostname, from `gethostname(2)`. Empty string if the
    /// lookup failed for any reason (never fabricated).
    pub hostname: String,
    /// The interface this agent is actually capturing on — the same value
    /// `detect_interface()` resolved at startup, not user-editable.
    pub interface_name: String,
    /// The first address assigned to the capture interface, if any. Empty
    /// string if the interface has no assigned address (shouldn't happen in
    /// practice — `is_capturable` rejects such an interface at startup —
    /// but reported honestly rather than assumed).
    pub ip_address: String,
    /// Aggregate inbound/outbound throughput across the whole interface,
    /// computed from a byte counter delta between ticks — not a sum over
    /// currently-live flows, which would move when a flow evicts even
    /// though no throughput actually changed.
    pub rx_total_mbps: f64,
    pub tx_total_mbps: f64,
    pub rx_pps_total: f64,
    pub tx_pps_total: f64,
    /// Total packets received by the capture handle since it opened — the
    /// same `pcap::Stat::received` count `capture_stats` reports, repeated
    /// here so this event is self-contained. Cumulative, not a per-tick
    /// delta.
    pub total_packets_captured: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TracerouteHopJson {
    pub target_ip: String,
    pub hop_number: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hop_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    /// KAN-226: the traceroute session this hop belongs to, only when the
    /// agent runs with `MEASUREMENTS=1`. Additive; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// KAN-215, `PROVENANCE=1`: present only when a field is labelled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

#[derive(Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    Pause,
    Resume,
    RegisterDecryptEligible {
        pid: u32,
        #[serde(rename = "keylogPath")]
        keylog_path: String,
    },
    UnregisterDecryptEligible {
        pid: u32,
    },
    TraceRoute {
        #[serde(rename = "targetIp")]
        target_ip: String,
    },
    /// An empty `filter` means "clear the active filter" (compiles to an
    /// unconditional-match BPF program, equivalent to no filter at all) —
    /// there is no separate clear variant, matching how the command bar's
    /// `filter clear` and `SetCaptureFilter` are meant to be one and the
    /// same request. See issue #68.
    SetCaptureFilter {
        filter: String,
    },
    SetSnaplen {
        bytes: u32,
    },
    /// Issue #69. No payload — the response is an `InterfaceList` event
    /// carrying every currently-capturable interface.
    ListInterfaces,
    SetInterface {
        name: String,
    },
    /// Starts writing the live capture to `path` as a pcapng file —
    /// operator-triggered only, never automatic (epic #55, JAM-132/GitHub
    /// #70). `ring`/`autostop` are accepted on the wire now (so a client
    /// built against the eventual full contract doesn't need a later
    /// breaking change) but always rejected with `capture_file_error` until
    /// the ring-buffer rotation task lands — this task implements a single,
    /// non-rotating capture file only.
    StartCaptureFile {
        path: String,
        #[serde(default)]
        ring: Option<RingConfigJson>,
        #[serde(default)]
        autostop: Option<AutostopConfigJson>,
    },
    StopCaptureFile,
    /// JAM-18 IO graph: replace the agent's single shared series set.
    /// Compare-and-swap on the epoch and revision the sender last saw
    /// (`io_series_status`); a mismatch is refused as `conflict`, never
    /// silently overwritten. An empty `series` list turns counting off.
    SetIoSeries {
        #[serde(rename = "baseEpoch")]
        base_epoch: String,
        #[serde(rename = "baseRevision")]
        base_revision: u32,
        #[serde(rename = "requestId")]
        request_id: String,
        series: Vec<IoSeriesDefJson>,
    },
    /// KAN-129: one page of a flow's TCP sample ring, answered inline to
    /// this connection only. Decoding enforces plan A3's input limits; a
    /// message outside them fails to decode and is ignored like an unknown
    /// control type.
    GetTcpSamples(TcpSamplesRequest),
    /// KAN-110 Task 3b: one page of a Follow Stream entry, answered only to
    /// the requesting connection (`follow_response`). Sent only by the
    /// relay's own Follow Stream route, never `/api/control`.
    GetStream(StreamRequest),
    /// KAN-226: starts one active measurement session. Behind
    /// `MEASUREMENTS=1`; refused with `measurement_error` otherwise. An
    /// unknown `kind` or a `clientRef` over 64 bytes gets an `invalid` reply
    /// from the dispatcher, and a bad target fails the session; a field of
    /// the wrong JSON type fails to decode and is ignored like any other
    /// undecodable control. A missing `params` is an empty object.
    StartMeasurement {
        kind: String,
        target: String,
        #[serde(default = "empty_object")]
        params: serde_json::Value,
        #[serde(rename = "deadlineMs", default)]
        deadline_ms: Option<u64>,
        #[serde(rename = "clientRef", default)]
        client_ref: Option<String>,
    },
    /// KAN-226: cancels a queued or running session. A finished one is left
    /// alone and its current state is sent back.
    CancelMeasurement {
        id: String,
    },
    /// KAN-226: newest first, without samples. `limit` is clamped to 100.
    ListMeasurements {
        #[serde(default)]
        since: Option<u64>,
        #[serde(default)]
        limit: Option<u32>,
    },
    /// KAN-226: one whole session, samples included.
    GetMeasurement {
        id: String,
    },
    /// KAN-402, `ACTIVE_SCAN=1`: asks for a scan job. The agent checks
    /// everything against its policy file; the relay only forwards. Boxed
    /// for `clippy::large_enum_variant`.
    StartScan(Box<StartScanJson>),
    /// KAN-402: cancels a queued or running scan job.
    CancelScan {
        id: String,
    },
    /// KAN-402: rereads the policy file. The relay can't change policy.
    ReloadScanPolicy,
    /// KAN-403: scan jobs queued at or after `since`, newest first.
    /// `limit` defaults to and is clamped to 100.
    ListScanJobs {
        #[serde(default)]
        since: Option<u64>,
        #[serde(default)]
        limit: Option<u32>,
    },
    /// KAN-403: one scan job and its stored results.
    GetScanJob {
        id: String,
    },
    /// KAN-414: an open finding becomes `acknowledged`. `requestedBy`
    /// comes from the relay.
    AckSecurityFinding {
        id: String,
        #[serde(rename = "requestedBy", default)]
        requested_by: Option<RequestedByJson>,
    },
    /// KAN-414: an open or acknowledged finding becomes `resolved`.
    ResolveSecurityFinding {
        id: String,
        #[serde(rename = "requestedBy", default)]
        requested_by: Option<RequestedByJson>,
    },
    /// KAN-414: findings seen at or after `since`, newest first; `limit`
    /// defaults to and is clamped to 100; `state` filters by one state.
    ListSecurityFindings {
        #[serde(default)]
        since: Option<u64>,
        #[serde(default)]
        limit: Option<u32>,
        #[serde(default)]
        state: Option<crate::security::model::FindingState>,
    },
    /// KAN-414: one finding.
    GetSecurityFinding {
        id: String,
    },
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IoSeriesDefJson {
    pub id: String,
    pub filter: String,
    /// Optional numeric-field aggregate (JAM-18 Task 5, spec D10).
    #[serde(default)]
    pub aggregate: Option<IoAggregateJson>,
}

/// `{"fn": "sum"|"min"|"max"|"avg", "field": "<uint path>"}`. The agent
/// computes count, sum, min and max for every aggregate series whatever
/// `fn` is; `fn` is the shared choice of what the chart plots.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IoAggregateJson {
    #[serde(rename = "fn")]
    pub func: String,
    pub field: String,
}

/// `io_series_status` (JAM-18): the agent's current series set, sent on
/// every `set_io_series` and on every relay (re)connection. Each entry
/// carries its filter source so any tab can rebuild the shared editor.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IoSeriesStatusJson {
    pub revision: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub epoch: String,
    pub replay_waiting: bool,
    /// Why a `set_io_series` was refused (`conflict`, `too_many_series`,
    /// ...); the series list is then the unchanged current set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejected: Option<String>,
    pub series: Vec<IoSeriesEntryJson>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct IoSeriesEntryJson {
    pub id: String,
    pub filter: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<IoSeriesErrorJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aggregate: Option<IoAggregateJson>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct IoSeriesErrorJson {
    pub message: String,
    pub token: String,
    /// UTF-16 code-unit offset, as in the browser's filter errors.
    pub position: usize,
}

/// One 100 ms bucket: `[startMs, packets, bytes]`.
pub type IoBucket = [u64; 3];

/// A numeric-field aggregate over the matched frames that had the field
/// (spec D10). `count` is how many did; `min`/`max` are `None` when none did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoAggregate {
    pub count: u64,
    pub sum: u128,
    pub min: Option<u64>,
    pub max: Option<u64>,
}

impl IoAggregate {
    pub fn add(&mut self, value: u64) {
        self.count += 1;
        self.sum += u128::from(value);
        self.min = Some(self.min.map_or(value, |m| m.min(value)));
        self.max = Some(self.max.map_or(value, |m| m.max(value)));
    }
}

/// A bucket on the wire: `[startMs, packets, bytes]` for a plain series,
/// `[startMs, packets, bytes, count, sum, min, max]` for an aggregate one.
/// `sum` is a JSON number up to 2^53 - 1 and a decimal string above it
/// (like a uint field value); `min`/`max` are `null` when `count` is 0.
#[derive(Debug, Clone, PartialEq)]
pub enum IoBucketJson {
    Plain(IoBucket),
    Aggregate(IoBucket, IoAggregate),
}

const MAX_EXACT_JSON_UINT: u128 = (1 << 53) - 1;

impl Serialize for IoBucketJson {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        match self {
            IoBucketJson::Plain(b) => b.serialize(serializer),
            IoBucketJson::Aggregate(b, a) => {
                let mut seq = serializer.serialize_seq(Some(7))?;
                for n in b {
                    seq.serialize_element(n)?;
                }
                seq.serialize_element(&a.count)?;
                if a.sum <= MAX_EXACT_JSON_UINT {
                    seq.serialize_element(&(a.sum as u64))?;
                } else {
                    seq.serialize_element(&a.sum.to_string())?;
                }
                seq.serialize_element(&a.min)?;
                seq.serialize_element(&a.max)?;
                seq.end()
            }
        }
    }
}

/// `io_buckets` (JAM-18): closed 100 ms buckets for every series over
/// `[coveredFromMs, coveredToMs)`. Buckets not listed and not inside a
/// `notObserved` range are true zeros; time outside the covered range is
/// unknown, never zero.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IoBucketsJson {
    pub revision: u32,
    pub epoch: String,
    pub bucket_ms: u64,
    pub covered_from_ms: u64,
    pub covered_to_ms: u64,
    pub not_observed: Vec<IoNotObservedJson>,
    pub loss: IoLossJson,
    pub series: Vec<IoSeriesBucketsJson>,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IoNotObservedJson {
    pub from_ms: u64,
    pub to_ms: u64,
    pub reason: &'static str,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IoLossJson {
    pub kernel_dropped: u64,
    pub if_dropped: u64,
    pub unparseable: u64,
    pub evaluation_skipped: u64,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IoSeriesBucketsJson {
    pub id: String,
    /// Late frames not attributed to a bucket (beyond the per-message
    /// `lateBuckets` bound).
    pub late: u64,
    /// Late frames attributed to their original bucket.
    pub late_buckets: Vec<IoBucket>,
    /// 7-tuples for an aggregate series, 3-tuples otherwise. Late frames
    /// carry no aggregate: their field values are not in any bucket's
    /// aggregate, as their counts are not in any on-time count.
    pub buckets: Vec<IoBucketJson>,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

/// KAN-215: `io_buckets` fields that are series bookkeeping or names.
pub const IO_BUCKETS_STRUCTURAL: &[&str] = &["type", "revision", "epoch", "bucketMs", "id"];

fn agent_observed() -> crate::model::ProvenanceEntry {
    crate::model::ProvenanceEntry::new(crate::model::Label::Observed, "agent")
}

/// The top-level map of one `io_buckets` line. A non-empty `notObserved`
/// or `series` is a container whose rows carry their own maps.
pub fn io_buckets_provenance(b: &IoBucketsJson) -> FieldProvenance {
    let mut m = FieldProvenance::new();
    m.insert("coveredFromMs", agent_observed());
    m.insert("coveredToMs", agent_observed());
    if b.not_observed.is_empty() {
        m.insert("notObserved", agent_observed());
    }
    if b.series.is_empty() {
        m.insert("series", agent_observed());
    }
    m
}

/// The map of `io_buckets.loss`: OS drop counters, the agent's own counts.
pub fn io_loss_provenance() -> FieldProvenance {
    use crate::model::{Label, ProvenanceEntry as E};
    let mut m = FieldProvenance::new();
    m.insert("kernelDropped", E::new(Label::Observed, "os"));
    m.insert("ifDropped", E::new(Label::Observed, "os"));
    m.insert("unparseable", E::new(Label::Observed, "capture"));
    m.insert("evaluationSkipped", agent_observed());
    m
}

/// The map of one `notObserved` row.
pub fn io_gap_provenance() -> FieldProvenance {
    ["fromMs", "toMs", "reason"]
        .into_iter()
        .map(|f| (f, agent_observed()))
        .collect()
}

/// The map of one series row. `drops`: this line reports capture drops,
/// so its bucket counts may be short.
pub fn io_series_provenance(drops: bool) -> FieldProvenance {
    use crate::model::{ProvenanceEntry as E, Reason};
    let bucket = || {
        let e = E::calculated("bucket/1", &[]);
        if drops {
            e.reason(Reason::CaptureDrops)
        } else {
            e
        }
    };
    let mut m = FieldProvenance::new();
    m.insert("late", agent_observed());
    m.insert("buckets", bucket());
    m.insert("lateBuckets", bucket());
    m
}

/// Labels one `io_buckets` line. `drops`: the batch this line belongs to
/// reported capture drops. The counts travel on the batch's first line
/// only, but they cover the whole batch, so every line's buckets carry
/// `capture_drops` (the weaker label when the basis is unclear).
pub fn label_io_buckets(b: &mut IoBucketsJson, drops: bool) {
    b.field_provenance = Some(io_buckets_provenance(b));
    b.loss.field_provenance = Some(io_loss_provenance());
    for gap in &mut b.not_observed {
        gap.field_provenance = Some(io_gap_provenance());
    }
    for series in &mut b.series {
        series.field_provenance = Some(io_series_provenance(drops));
    }
}

#[derive(Deserialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RingConfigJson {
    pub mode: String,
    pub threshold: u64,
}

#[derive(Deserialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AutostopConfigJson {
    pub mode: String,
    pub threshold: u64,
}

/// KAN-129 plan A1: at most this many samples per `tcp_samples` reply. At
/// 79 bytes per sample with every column at its maximum, 3 072 samples fit
/// the line ceiling below for every possible value.
pub const TCP_SAMPLES_MAX_PER_REPLY: usize = 3072;
/// The relay's ceiling for one `tcp_samples` line, LF included.
pub const TCP_SAMPLES_MAX_LINE_BYTES: usize = 256 * 1024;
/// The relay allows 128 UTF-16 units, at most 384 bytes of UTF-8.
pub const TCP_SAMPLES_MAX_CONNECTION_ID_BYTES: usize = 384;

/// `get_tcp_samples`, validated (plan A3): `requestId` is exactly 32
/// lowercase hex characters and `connectionId` 1 to 384 bytes.
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(try_from = "RawTcpSamplesRequest")]
pub struct TcpSamplesRequest {
    pub request_id: String,
    pub connection_id: String,
    /// Compared with the ring's rendered generation as a string, so any
    /// value that is not exactly what this agent renders reads as stale.
    pub generation: Option<String>,
    pub from_index: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTcpSamplesRequest {
    request_id: String,
    connection_id: String,
    #[serde(default)]
    generation: Option<String>,
    #[serde(default)]
    from_index: Option<u64>,
}

impl TryFrom<RawTcpSamplesRequest> for TcpSamplesRequest {
    type Error = &'static str;

    fn try_from(raw: RawTcpSamplesRequest) -> Result<Self, Self::Error> {
        let id = raw.request_id.as_bytes();
        if id.len() != 32 || !id.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err("requestId must be 32 lowercase hex characters");
        }
        if raw.connection_id.is_empty()
            || raw.connection_id.len() > TCP_SAMPLES_MAX_CONNECTION_ID_BYTES
        {
            return Err("connectionId must be 1 to 384 bytes");
        }
        Ok(TcpSamplesRequest {
            request_id: raw.request_id,
            connection_id: raw.connection_id,
            generation: raw.generation,
            from_index: raw.from_index.unwrap_or(0),
        })
    }
}

/// `get_stream` limits (spec D4): the relay enforces the same ones.
pub const STREAM_MAX_CONNECTION_ID_BYTES: usize = 128;
/// `"<16 hex>:<u64>"`: 16 + 1 + 20.
pub const STREAM_MAX_GENERATION_CHARS: usize = 37;

/// `get_stream`, validated. A request ID, connection ID, generation,
/// offset or `turnsFrom` outside its limit fails to decode, so the request
/// is ignored and gets no reply. `relayPort` alone decodes tolerantly
/// (plan P2): missing or not a port reads as `None`, which the handler
/// answers with a correlated, content-free `relay_port_mismatch`.
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(try_from = "RawStreamRequest")]
pub struct StreamRequest {
    pub request_id: String,
    pub connection_id: String,
    /// `(epoch, counter)`; `None` on a first request.
    pub generation: Option<(u64, u64)>,
    pub c2s_offset: u32,
    pub s2c_offset: u32,
    pub turns_from: u32,
    pub relay_port: Option<u16>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawStreamRequest {
    request_id: String,
    connection_id: String,
    #[serde(default)]
    generation: Option<String>,
    c2s: RawStreamOffset,
    s2c: RawStreamOffset,
    #[serde(default)]
    turns_from: Option<u64>,
    #[serde(default)]
    relay_port: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct RawStreamOffset {
    offset: u64,
}

impl TryFrom<RawStreamRequest> for StreamRequest {
    type Error = &'static str;

    fn try_from(raw: RawStreamRequest) -> Result<Self, Self::Error> {
        let id = raw.request_id.as_bytes();
        if id.len() != 32 || !id.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err("requestId must be 32 lowercase hex characters");
        }
        // Bytes, as the relay counts them, so both sides agree on any input.
        if raw.connection_id.is_empty() || raw.connection_id.len() > STREAM_MAX_CONNECTION_ID_BYTES
        {
            return Err("connectionId must be 1 to 128 bytes");
        }
        let generation = match raw.generation {
            None => None,
            Some(g) => Some(parse_generation(&g).ok_or("generation is not canonical")?),
        };
        let offset = |o: RawStreamOffset| {
            u32::try_from(o.offset)
                .ok()
                .filter(|&o| o <= crate::follow::MAX_DIRECTION_BYTES)
                .ok_or("offset is outside 0..=262144")
        };
        let turns_from = u32::try_from(raw.turns_from.unwrap_or(0))
            .ok()
            .filter(|&t| t as usize <= crate::follow::MAX_TURNS_PER_FLOW)
            .ok_or("turnsFrom is outside 0..=4096")?;
        let relay_port = raw
            .relay_port
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p != 0);
        Ok(StreamRequest {
            request_id: raw.request_id,
            connection_id: raw.connection_id,
            generation,
            c2s_offset: offset(raw.c2s)?,
            s2c_offset: offset(raw.s2c)?,
            turns_from,
            relay_port,
        })
    }
}

/// The inverse of `render_generation`, for its exact output only: 16
/// lowercase hex digits, a colon, a decimal counter without leading zeros.
pub fn parse_generation(text: &str) -> Option<(u64, u64)> {
    if text.len() > STREAM_MAX_GENERATION_CHARS {
        return None;
    }
    let (epoch, counter) = text.split_once(':')?;
    if epoch.len() != 16
        || !epoch
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    if counter.is_empty()
        || !counter.bytes().all(|b| b.is_ascii_digit())
        || (counter.len() > 1 && counter.starts_with('0'))
    {
        return None;
    }
    Some((u64::from_str_radix(epoch, 16).ok()?, counter.parse().ok()?))
}

/// `stream_data` (spec D4), written only through `follow_response`'s
/// bounded writer. Deliberately has no `Debug`: it borrows page bytes.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamDataJson<'a> {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub request_id: &'a str,
    pub connection_id: &'a str,
    pub enabled: bool,
    pub found: bool,
    pub stale: bool,
    pub generation: Option<String>,
    pub flow_start_captured: bool,
    pub closed: bool,
    pub client_is_local: Option<bool>,
    pub directions: StreamDirectionsJson<'a>,
    pub turns_from: u32,
    pub turns_next: Option<u32>,
    pub last_turn: Option<StreamLastTurnJson>,
    pub turns: Vec<StreamTurnJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub busy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamDirectionsJson<'a> {
    pub client_to_server: StreamPageJson<'a>,
    pub server_to_client: StreamPageJson<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamPageJson<'a> {
    pub classification: &'static str,
    pub tls_from: Option<u32>,
    pub offset: u32,
    pub next_offset: u32,
    pub stored_bytes: u32,
    pub seen_bytes: u64,
    pub stopped_reason: Option<&'static str>,
    pub gaps: Vec<StreamGapJson>,
    pub conflicting_overlap_bytes: u64,
    pub redacted_ranges: Vec<StreamMaskJson>,
    pub data_base64: &'a str,
}

impl StreamPageJson<'_> {
    /// No entry, or one that must not be shown: no bytes, no metadata.
    pub fn empty() -> Self {
        StreamPageJson {
            classification: "pending",
            tls_from: None,
            offset: 0,
            next_offset: 0,
            stored_bytes: 0,
            seen_bytes: 0,
            stopped_reason: None,
            gaps: Vec::new(),
            conflicting_overlap_bytes: 0,
            redacted_ranges: Vec::new(),
            data_base64: "",
        }
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct StreamGapJson {
    pub at: u32,
    pub missing: u32,
    pub reason: &'static str,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct StreamMaskJson {
    pub start: u32,
    pub len: u32,
    pub reason: &'static str,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StreamTurnJson {
    pub dir: &'static str,
    pub start: u32,
    pub len: u32,
    pub first_seen_ms: u64,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StreamLastTurnJson {
    pub index: u32,
    #[serde(flatten)]
    pub turn: StreamTurnJson,
}

/// A ring generation as the wire carries it: 16 lowercase hex digits of the
/// epoch, a colon, the decimal counter.
pub fn render_generation((epoch, counter): (u64, u64)) -> String {
    format!("{epoch:016x}:{counter}")
}

/// `tcp_samples`. `found: false` and `stale: true` carry no page.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TcpSamplesJson {
    pub request_id: String,
    pub connection_id: String,
    pub found: bool,
    pub stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub page: Option<TcpSamplesPageJson>,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TcpSamplesPageJson {
    pub handshake_seen: bool,
    /// `null` when scaling was not negotiated in a captured handshake.
    pub window_scale: Option<WindowScaleJson>,
    pub seq_base: SeqBaseJson,
    /// `"isn"` when both bases are ISNs, else `"firstSeen"`.
    pub relative_to: &'static str,
    pub first_index: u64,
    /// The first returned index plus the number returned (plan A1); not
    /// the ring's write index.
    pub next_index: u64,
    pub more: bool,
    pub dropped_older: u64,
    pub samples: TcpSampleColumnsJson,
    /// KAN-130 plan P2: pinned head samples the ring no longer holds in its
    /// rolling buffer. Absent when there are none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head: Option<TcpHeadJson>,
    /// `[index, kind, text]` for every labelled sample in `head` or
    /// `samples`, in index order. Always present on a page.
    pub labels: Vec<(u64, &'static str, String)>,
}

/// The head block: the same columnar layout as `samples`, from `firstIndex`.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TcpHeadJson {
    pub first_index: u64,
    #[serde(flatten)]
    pub columns: TcpSampleColumnsJson,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct WindowScaleJson {
    pub local: u8,
    pub remote: u8,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SeqBaseJson {
    pub outbound: u32,
    pub inbound: u32,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

/// Columnar samples. `tUs[0]` is absolute µs since the epoch, capped at
/// 2^53 − 1; the rest are signed deltas from the previous (capped) value.
/// `seq` is relative to the sender's `seqBase`, `ack` to the receiver's,
/// and `ack` is 0 on a segment without the ACK flag.
#[derive(Serialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct TcpSampleColumnsJson {
    pub t_us: Vec<i64>,
    pub seq: Vec<u32>,
    pub ack: Vec<u32>,
    pub win: Vec<u32>,
    pub len: Vec<u16>,
    pub flags: Vec<u8>,
    pub mark: Vec<u8>,
    pub rtt_us: Vec<u32>,
    /// KAN-215, `PROVENANCE=1`: one entry per field; absent with the flag off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_provenance: Option<FieldProvenance>,
}

/// KAN-215: `tcp_samples` fields that are request echoes or paging.
pub const TCP_SAMPLES_STRUCTURAL: &[&str] = &[
    "type",
    "requestId",
    "connectionId",
    "generation",
    "firstIndex",
    "nextIndex",
    "more",
    "droppedOlder",
];

/// The map of a sample column block (`samples`, and `head`'s columns).
fn tcp_columns_provenance() -> FieldProvenance {
    use crate::model::{Label, ProvenanceEntry as E};
    let mut m = FieldProvenance::new();
    for f in ["tUs", "win", "len", "flags"] {
        m.insert(f, E::new(Label::Observed, "capture"));
    }
    m.insert("seq", E::calculated("relative_seq/1", &[]));
    m.insert("ack", E::calculated("relative_seq/1", &[]));
    m.insert(
        "mark",
        E::new(Label::Inferred, "capture").method("tcp_analysis/1"),
    );
    m.insert("rttUs", E::calculated("ack_rtt/1", &[]));
    m
}

/// Labels a `tcp_samples` reply. The top-level map also covers the
/// flattened page's fields; `head` has no map of its own (its columns'
/// map lands in it). A `found: false` or `stale: true` reply labels only
/// `found` and `stale`.
pub fn label_tcp_samples(r: &mut TcpSamplesJson) {
    use crate::model::{Label, ProvenanceEntry as E};
    let mut m = FieldProvenance::new();
    m.insert("found", agent_observed());
    m.insert("stale", agent_observed());
    if let Some(page) = &mut r.page {
        let observed = || E::new(Label::Observed, "capture");
        m.insert("handshakeSeen", observed());
        match &mut page.window_scale {
            Some(ws) => {
                ws.field_provenance = Some([("local", observed()), ("remote", observed())].into());
            }
            None => {
                m.insert("windowScale", E::unknown());
            }
        }
        m.insert(
            "relativeTo",
            E::calculated("seq_base/1", &[("handshakeSeen", &m["handshakeSeen"])]),
        );
        m.insert(
            "labels",
            E::new(Label::Inferred, "capture").method("tcp_analysis/1"),
        );
        page.seq_base.field_provenance =
            Some([("outbound", observed()), ("inbound", observed())].into());
        page.samples.field_provenance = Some(tcp_columns_provenance());
        if let Some(head) = &mut page.head {
            head.columns.field_provenance = Some(tcp_columns_provenance());
        }
    }
    r.field_provenance = Some(m);
}

/// Builds the reply from the ring copy taken under the flow lock (plan P2).
pub fn tcp_samples_reply(request: &TcpSamplesRequest, view: Option<RingView>) -> TcpSamplesJson {
    let mut reply = TcpSamplesJson {
        request_id: request.request_id.clone(),
        connection_id: request.connection_id.clone(),
        found: false,
        stale: false,
        generation: None,
        page: None,
        field_provenance: None,
    };
    let Some(view) = view else { return reply };
    let generation = render_generation(view.generation);
    reply.found = true;
    reply.stale = request
        .generation
        .as_ref()
        .is_some_and(|asked| *asked != generation);
    reply.generation = Some(generation);
    if reply.stale {
        return reply;
    }

    let (out_base, in_base) = view.seq_base;
    let columns = sample_columns(&view.samples, view.seq_base);
    let head = (!view.head.is_empty()).then(|| TcpHeadJson {
        first_index: view.head_start_index,
        columns: sample_columns(&view.head, view.seq_base),
    });
    let labels = view
        .labels
        .iter()
        .map(|l| (l.index, label_kind_name(l.kind), l.text().to_string()))
        .collect();
    let next_index = view.start_index + view.samples.len() as u64;
    reply.page = Some(TcpSamplesPageJson {
        handshake_seen: view.handshake_seen,
        window_scale: view.window_scale.map(|(local, remote)| WindowScaleJson {
            local,
            remote,
            field_provenance: None,
        }),
        seq_base: SeqBaseJson {
            outbound: out_base,
            inbound: in_base,
            field_provenance: None,
        },
        relative_to: if view.relative_to_isn {
            "isn"
        } else {
            "firstSeen"
        },
        first_index: view.first_index,
        next_index,
        more: next_index < view.next_index,
        dropped_older: view.first_index.saturating_sub(request.from_index),
        samples: columns,
        head,
        labels,
    });
    reply
}

/// The wire name of a label kind (KAN-130).
pub fn label_kind_name(kind: LabelKind) -> &'static str {
    match kind {
        LabelKind::TlsClientHello => "tls_client_hello",
        LabelKind::TlsServerHello => "tls_server_hello",
        LabelKind::HttpRequest => "http_request",
        LabelKind::HttpResponse => "http_response",
    }
}

/// Columnar, delta-encoded samples (see `TcpSampleColumnsJson`).
fn sample_columns(samples: &[TcpSample], (out_base, in_base): (u32, u32)) -> TcpSampleColumnsJson {
    let mut columns = TcpSampleColumnsJson::default();
    let mut previous: Option<i64> = None;
    for s in samples {
        // Capped at 2^53 − 1, so every delta of two capped values fits i64.
        let t = s.t_us.min(MAX_EXACT_JSON_UINT as u64) as i64;
        columns.t_us.push(previous.map_or(t, |p| t - p));
        previous = Some(t);
        let (own, other) = if s.mark & mark::OUTBOUND != 0 {
            (out_base, in_base)
        } else {
            (in_base, out_base)
        };
        columns.seq.push(relative_seq(s.seq, own));
        columns.ack.push(if s.flags & flag::ACK != 0 {
            relative_seq(s.ack, other)
        } else {
            0
        });
        columns.win.push(s.win);
        columns.len.push(s.len);
        columns.flags.push(s.flags);
        columns.mark.push(s.mark);
        columns.rtt_us.push(s.rtt_us);
    }
    columns
}

/// The encoded line, or `None` when it would exceed `max_line_bytes` (a
/// bug by plan A1; the caller writes nothing and the relay times out).
pub fn encode_tcp_samples_reply(reply: TcpSamplesJson, max_line_bytes: usize) -> Option<String> {
    let line = encode_event(&AgentEvent::TcpSamples {
        reply: Box::new(reply),
    });
    if line.len() > max_line_bytes {
        eprintln!("capture-agent: tcp_samples reply of {} bytes exceeds the {max_line_bytes}-byte ceiling; not sent", line.len());
        return None;
    }
    Some(line)
}

/// The whole handler: copy at most one page under the lock, release it,
/// then build and measure the line (plan P2).
pub fn answer_tcp_samples(
    flow_table: &Mutex<FlowTable>,
    request: &TcpSamplesRequest,
    max_line_bytes: usize,
    provenance: bool,
) -> Option<String> {
    let view = FlowKey::from_connection_id(&request.connection_id).and_then(|key| {
        flow_table.lock().unwrap().tcp_sample_view(
            &key,
            request.from_index,
            TCP_SAMPLES_MAX_PER_REPLY,
        )
    });
    let mut reply = tcp_samples_reply(request, view);
    if provenance {
        label_tcp_samples(&mut reply);
    }
    encode_tcp_samples_reply(reply, max_line_bytes)
}

/// KAN-314: the most connections one `connections_snapshot` part holds.
pub const CONNECTIONS_SNAPSHOT_PART_ROWS: usize = 1_000;

/// One tick's connection list as `connections_snapshot` lines of at most
/// `CONNECTIONS_SNAPSHOT_PART_ROWS` rows each, numbered from 1. An empty list
/// is still one part, with no connections.
pub fn connections_snapshot_lines(tick: u64, connections: Vec<ConnectionJson>) -> Vec<String> {
    let parts = connections
        .len()
        .div_ceil(CONNECTIONS_SNAPSHOT_PART_ROWS)
        .max(1);
    let mut rows = connections.into_iter();
    (1..=parts)
        .map(|part| {
            encode_event(&AgentEvent::ConnectionsSnapshot {
                tick,
                part: part as u32,
                parts: parts as u32,
                connections: rows.by_ref().take(CONNECTIONS_SNAPSHOT_PART_ROWS).collect(),
            })
        })
        .collect()
}

fn empty_object() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

pub fn encode_event(event: &AgentEvent) -> String {
    let mut line = serde_json::to_string(event).expect("AgentEvent serialization cannot fail");
    line.push('\n');
    line
}

pub fn decode_control(line: &str) -> Option<ControlMessage> {
    serde_json::from_str(line.trim()).ok()
}

/// What the control-channel read loop should do with one line.
#[derive(Debug)]
pub enum ControlLine {
    /// A control message to act on.
    Message(ControlMessage),
    /// A blank line, or a JSON object this agent doesn't understand
    /// (unknown `type`, missing/mistyped field) — skip it, keep the
    /// connection.
    Ignored,
    /// Not a JSON object at all — the peer isn't speaking this protocol.
    /// The caller must close the connection (JAM-175).
    NotJson,
}

/// Classifies one control-channel line. Anything that isn't a JSON object
/// is `NotJson`: the relay only ever writes `JSON.stringify(message)`, so a
/// non-object line means a foreign protocol — above all a browser's
/// cross-protocol `fetch` POST to 127.0.0.1:9990, whose HTTP request line
/// arrives first and whose JSON body lines would otherwise each run as a
/// control message once the headers were skipped.
pub fn classify_control_line(line: &str) -> ControlLine {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return ControlLine::Ignored;
    }
    match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(value @ serde_json::Value::Object(_)) => match ControlMessage::deserialize(value) {
            Ok(message) => ControlLine::Message(message),
            Err(_) => ControlLine::Ignored,
        },
        _ => ControlLine::NotJson,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    /// Shared fixture for `ConnectionJson` tests: fills every field with the
    /// same baseline values `encodes_a_snapshot_row_as_camel_case`
    /// has historically used, so individual tests only need to override the
    /// field(s) under test via struct-update syntax (`..fixture_connection_json()`).
    fn fixture_connection_json() -> ConnectionJson {
        ConnectionJson {
            id: "tcp-192.168.1.10:51000-93.184.216.34:443".to_string(),
            protocol: "TCP".to_string(),
            app_layer_protocol: "HTTPS/TLS".to_string(),
            transport_protocol: "TCP".to_string(),
            osi_stack: "L4:TCP -> L3:IPv4".to_string(),
            local_addr: "192.168.1.10".to_string(),
            local_port: 51000,
            remote_addr: "93.184.216.34".to_string(),
            remote_port: 443,
            process_name: "Safari".to_string(),
            pid: 1234,
            rx_speed: 1024.0,
            tx_speed: 512.0,
            rx_bytes_total: 4096,
            tx_bytes_total: 2048,
            latency_ms: Some(20.0),
            packet_loss: 0.0,
            status: "ESTABLISHED".to_string(),
            encryption: "TLS".to_string(),
            sparkline: vec![1, 2, 3],
            ja3_fingerprint: None,
            ja3_label: None,
            field_provenance: None,
        }
    }

    fn provenance_rows() -> Vec<ConnectionJson> {
        use crate::flow::AppProtocolBasis;
        let tls = ConnectionJson {
            id: "Tcp-192.168.1.10:51000-93.184.216.34:443".into(),
            protocol: "HTTPS/TLS".into(),
            app_layer_protocol: "HTTPS/TLS".into(),
            osi_stack: "L4:Tcp -> L3:IP".into(),
            sparkline: vec![],
            ja3_fingerprint: Some("771,4865-4866,0-23,29,0".into()),
            ja3_label: Some("Safari".into()),
            ..fixture_connection_json()
        };
        let guessed = ConnectionJson {
            id: "Tcp-192.168.1.10:51001-198.51.100.7:80".into(),
            protocol: "HTTP".into(),
            app_layer_protocol: "HTTP".into(),
            osi_stack: "L4:Tcp -> L3:IP".into(),
            local_port: 51001,
            remote_addr: "198.51.100.7".into(),
            remote_port: 80,
            process_name: "unknown".into(),
            pid: 0,
            rx_speed: 0.0,
            tx_speed: 10.0,
            rx_bytes_total: 0,
            tx_bytes_total: 120,
            latency_ms: None,
            packet_loss: 25.0,
            status: "SYN_SENT".into(),
            encryption: "None".into(),
            sparkline: vec![],
            ..fixture_connection_json()
        };
        let udp = ConnectionJson {
            id: "Udp-192.168.1.10:53000-192.0.2.53:5353".into(),
            protocol: "Unknown".into(),
            app_layer_protocol: "Unknown".into(),
            transport_protocol: "UDP".into(),
            osi_stack: "L4:Udp -> L3:IP".into(),
            local_port: 53000,
            remote_addr: "192.0.2.53".into(),
            remote_port: 5353,
            process_name: "mDNSResponder".into(),
            pid: 88,
            rx_speed: 0.0,
            tx_speed: 0.0,
            rx_bytes_total: 300,
            tx_bytes_total: 200,
            latency_ms: None,
            encryption: "None".into(),
            sparkline: vec![],
            ..fixture_connection_json()
        };
        [
            (tls, AppProtocolBasis::Decoded, 10),
            (guessed, AppProtocolBasis::Port, 4),
            (udp, AppProtocolBasis::None, 0),
        ]
        .into_iter()
        .map(|(c, basis, segments)| c.with_provenance(true, basis, segments))
        .collect()
    }

    #[test]
    fn connections_provenance_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/provenance/connections_snapshot.json"
        ))
        .unwrap();
        let lines = connections_snapshot_lines(1, provenance_rows());
        let got: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(got, fixture);
        assert!(crate::model::provenance::uncovered(&fixture, CONNECTIONS_STRUCTURAL).is_empty());
    }

    #[test]
    fn connections_flag_off_unchanged() {
        use crate::flow::AppProtocolBasis;
        let plain = serde_json::to_string(&fixture_connection_json()).unwrap();
        let off = fixture_connection_json().with_provenance(false, AppProtocolBasis::Decoded, 1);
        assert_eq!(serde_json::to_string(&off).unwrap(), plain);
        assert!(!plain.contains("fieldProvenance"));
    }

    fn incomplete_endpoint() -> crate::flow::EndpointSnapshot {
        crate::flow::EndpointSnapshot {
            host: "10.0.0.5".to_string(),
            rx_bytes_total: 700,
            tx_bytes_total: 300,
            rx_packets_total: 7,
            tx_packets_total: 3,
            rx_speed: 0.0,
            tx_speed: 0.0,
            flow_count: 1,
            first_seen_ms: 20,
            last_seen_ms: 900,
            ja3_label: None,
            history_complete: false,
            observed_name: None,
        }
    }

    fn endpoint_rollup_event(on: bool) -> AgentEvent {
        AgentEvent::EndpointRollup {
            endpoints: vec![
                EndpointJson::from_snapshot(
                    sample_endpoint(Some("matches Chrome 12x"), Some("example.com".to_string())),
                    "Safari".to_string(),
                    1234,
                )
                .with_provenance(on),
                EndpointJson::from_snapshot(incomplete_endpoint(), "unknown".to_string(), 0)
                    .with_provenance(on),
            ],
            bounds: BoundsJson::from(sample_bounds(None, Some(41_200))).with_provenance(on),
        }
    }

    fn conversation(
        remote: &str,
        complete: bool,
        process: &str,
        pid: u32,
        on: bool,
    ) -> ConversationJson {
        let snapshot = if complete {
            crate::flow::ConversationSnapshot {
                local_addr: "192.168.1.10".to_string(),
                remote_addr: remote.to_string(),
                rx_bytes_total: 4096,
                tx_bytes_total: 2048,
                rx_packets_total: 12,
                tx_packets_total: 8,
                rx_speed: 1024.0,
                tx_speed: 512.0,
                flow_count: 2,
                first_seen_ms: 10,
                last_seen_ms: 310,
                duration_ms: 300,
                ja3_label: Some("matches Chrome 12x"),
                history_complete: true,
            }
        } else {
            crate::flow::ConversationSnapshot {
                local_addr: "192.168.1.10".to_string(),
                remote_addr: remote.to_string(),
                rx_bytes_total: 700,
                tx_bytes_total: 300,
                rx_packets_total: 7,
                tx_packets_total: 3,
                rx_speed: 0.0,
                tx_speed: 0.0,
                flow_count: 1,
                first_seen_ms: 20,
                last_seen_ms: 900,
                duration_ms: 880,
                ja3_label: None,
                history_complete: false,
            }
        };
        ConversationJson::from_snapshot(snapshot, process.to_string(), pid).with_provenance(on)
    }

    fn conversation_rollup_event(on: bool) -> AgentEvent {
        AgentEvent::ConversationRollup {
            conversations: vec![
                conversation("93.184.216.34", true, "Safari", 1234, on),
                conversation("10.0.0.5", false, "unknown", 0, on),
            ],
            bounds: BoundsJson::from(sample_bounds(Some(1200), None)).with_provenance(on),
        }
    }

    fn encoded(event: &AgentEvent) -> Value {
        serde_json::from_str(encode_event(event).trim_end()).unwrap()
    }

    /// Flag on equals the fixture, flag off equals it without its maps,
    /// and every field is labelled.
    fn check_fixture(fixture: &str, on: &AgentEvent, off: &AgentEvent, structural: &[&str]) {
        let fixture: Value = serde_json::from_str(fixture).unwrap();
        assert_eq!(encoded(on), fixture);
        assert_eq!(encoded(off), crate::model::provenance::stripped(&fixture));
        assert!(!encode_event(off).contains("fieldProvenance"));
        let gaps = crate::model::provenance::uncovered(&fixture, structural);
        assert!(gaps.is_empty(), "{gaps:?}");
    }

    #[test]
    fn endpoint_rollup_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/endpoint_rollup.json"),
            &endpoint_rollup_event(true),
            &endpoint_rollup_event(false),
            ROLLUP_STRUCTURAL,
        );
    }

    #[test]
    fn conversation_rollup_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/conversation_rollup.json"),
            &conversation_rollup_event(true),
            &conversation_rollup_event(false),
            ROLLUP_STRUCTURAL,
        );
    }

    #[test]
    fn evicted_history_marks_rollup_totals_partial() {
        let event = encoded(&endpoint_rollup_event(true));
        let map = &event["endpoints"][1]["fieldProvenance"];
        for f in ["rxBytesTotal", "flowCount", "firstSeenMs", "rxSpeed"] {
            assert_eq!(map[f]["reasons"], json!(["partial_flow"]), "{f}");
            assert_eq!(map[f]["confidence"], "medium", "{f}");
        }
        let event = encoded(&conversation_rollup_event(true));
        let map = &event["conversations"][1]["fieldProvenance"];
        assert_eq!(map["durationMs"]["reasons"], json!(["partial_flow"]));
    }

    fn node(
        name: &str,
        bytes: u64,
        packets: u64,
        children: Vec<ProtocolNodeJson>,
    ) -> ProtocolNodeJson {
        ProtocolNodeJson {
            name: name.to_string(),
            bytes,
            packets,
            children,
            field_provenance: None,
        }
    }

    fn hierarchy_event(on: bool) -> AgentEvent {
        let tcp = node("TCP", 100, 1, vec![node("HTTPS/TLS", 100, 1, vec![])]);
        let icmp = node("ICMP", 40, 1, vec![]);
        let ip = node("IP", 140, 2, vec![tcp, icmp]);
        let mut root = node("Capture", 140, 2, vec![node("Ethernet", 140, 2, vec![ip])]);
        if on {
            label_protocol_tree(&mut root, 0);
        }
        AgentEvent::ProtocolHierarchyUpdate {
            hierarchy: Box::new(root),
        }
    }

    fn service_time_event(on: bool) -> AgentEvent {
        let label = |s: ServiceTimeSummaryJson| s.with_provenance(on);
        AgentEvent::ServiceTimeUpdate {
            summaries: vec![
                label(ServiceTimeSummaryJson {
                    protocol: "DNS",
                    answered: 2,
                    unanswered: 1,
                    untracked: 0,
                    min_us: Some(800),
                    max_us: Some(12_000),
                    sample_count: 2,
                    median_us: Some(800),
                    p95_us: Some(12_000),
                    field_provenance: None,
                }),
                label(ServiceTimeSummaryJson {
                    protocol: "HTTP",
                    answered: 0,
                    unanswered: 0,
                    untracked: 0,
                    min_us: None,
                    max_us: None,
                    sample_count: 0,
                    median_us: None,
                    p95_us: None,
                    field_provenance: None,
                }),
            ],
        }
    }

    #[test]
    fn protocol_hierarchy_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/protocol_hierarchy_update.json"),
            &hierarchy_event(true),
            &hierarchy_event(false),
            HIERARCHY_STRUCTURAL,
        );
    }

    #[test]
    fn service_time_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/service_time_update.json"),
            &service_time_event(true),
            &service_time_event(false),
            SERVICE_TIME_STRUCTURAL,
        );
    }

    #[test]
    fn app_layer_name_is_heuristic() {
        let event = encoded(&hierarchy_event(true));
        let tcp = &event["hierarchy"]["children"][0]["children"][0]["children"][0];
        assert_eq!(tcp["fieldProvenance"]["name"], "observed");
        let app = &tcp["children"][0]["fieldProvenance"]["name"];
        assert_eq!(app["label"], "inferred");
        assert_eq!(app["confidence"], "low");
        assert_eq!(app["reasons"], json!(["heuristic"]));
    }

    #[test]
    fn leaf_children_get_an_entry() {
        fn leaves(v: &Value, out: &mut usize) {
            let children = v["children"].as_array().unwrap();
            if children.is_empty() {
                assert_eq!(v["fieldProvenance"]["children"], "observed", "{v}");
                *out += 1;
            }
            for c in children {
                leaves(c, out);
            }
        }
        let mut n = 0;
        leaves(&encoded(&hierarchy_event(true))["hierarchy"], &mut n);
        assert_eq!(n, 2);
    }

    #[test]
    fn omits_latency_ms_when_not_measured() {
        // JAM-156: unmeasured latency is absent on the wire, not 0.
        let measured = serde_json::to_string(&ConnectionJson {
            latency_ms: Some(20.0),
            ..fixture_connection_json()
        })
        .unwrap();
        assert!(measured.contains("\"latencyMs\":20.0"), "{measured}");
        let unmeasured = serde_json::to_string(&ConnectionJson {
            latency_ms: None,
            ..fixture_connection_json()
        })
        .unwrap();
        assert!(!unmeasured.contains("latencyMs"), "{unmeasured}");
    }

    #[test]
    fn encodes_a_snapshot_row_as_camel_case() {
        let lines = connections_snapshot_lines(1, vec![fixture_connection_json()]);
        let line = &lines[0];
        assert!(line.ends_with('\n'));
        assert!(line.contains("\"appLayerProtocol\":\"HTTPS/TLS\""));
        assert!(line.contains("\"processName\":\"Safari\""));
        assert!(line.starts_with("{\"type\":\"connections_snapshot\""));
    }

    #[test]
    fn connection_json_serializes_ja3_fields_as_camel_case_when_present() {
        let json = ConnectionJson {
            ja3_fingerprint: Some("deadbeefdeadbeefdeadbeefdeadbeef".to_string()),
            ja3_label: Some("matches Chrome 12x".to_string()),
            ..fixture_connection_json()
        };
        let s = serde_json::to_string(&json).unwrap();
        assert!(s.contains("\"ja3Fingerprint\":\"deadbeefdeadbeefdeadbeefdeadbeef\""));
        assert!(s.contains("\"ja3Label\":\"matches Chrome 12x\""));
    }

    #[test]
    fn connection_json_omits_ja3_fields_entirely_when_absent() {
        let json = ConnectionJson {
            ja3_fingerprint: None,
            ja3_label: None,
            ..fixture_connection_json()
        };
        let s = serde_json::to_string(&json).unwrap();
        assert!(!s.contains("ja3Fingerprint"));
        assert!(!s.contains("ja3Label"));
    }

    #[test]
    fn encodes_connection_closed_event() {
        let event = AgentEvent::ConnectionClosed {
            id: "Tcp-192.168.1.10:51000-93.184.216.34:443".to_string(),
        };
        let line = encode_event(&event);
        assert!(line.ends_with('\n'));
        assert!(line.contains("\"type\":\"connection_closed\""));
        assert!(line.contains("\"id\":\"Tcp-192.168.1.10:51000-93.184.216.34:443\""));
    }

    #[test]
    fn encodes_finding_with_both_frame_and_flow_id() {
        let event = AgentEvent::Finding {
            finding: Box::new(FindingJson {
                id: "finding-1000-1".to_string(),
                timestamp: "1000".to_string(),
                severity: Severity::Warning,
                code: FindingCode::Retransmission,
                summary: "retransmitted segment".to_string(),
                frame_id: Some("pkt-1000-1".to_string()),
                flow_id: Some("Tcp-192.168.1.10:51000-93.184.216.34:443".to_string()),
                field_provenance: None,
            }),
        };
        let line = encode_event(&event);
        assert!(line.ends_with('\n'));
        assert!(line.contains("\"type\":\"finding\""));
        assert!(line.contains("\"severity\":\"warning\""));
        assert!(line.contains("\"code\":\"retransmission\""));
        assert!(line.contains("\"frameId\":\"pkt-1000-1\""));
        assert!(line.contains("\"flowId\":\"Tcp-192.168.1.10:51000-93.184.216.34:443\""));
    }

    #[test]
    fn finding_json_serializes_every_severity_and_code_as_the_spec_s_exact_strings() {
        let severities = [
            (Severity::Error, "error"),
            (Severity::Warning, "warning"),
            (Severity::Note, "note"),
            (Severity::Chat, "chat"),
        ];
        for (severity, expected) in severities {
            let s = serde_json::to_string(&severity).unwrap();
            assert_eq!(s, format!("\"{expected}\""));
        }
        let codes = [
            (FindingCode::Retransmission, "retransmission"),
            (FindingCode::ConnectionReset, "connection-reset"),
            (FindingCode::MalformedFrame, "malformed-frame"),
            (FindingCode::UnansweredRequest, "unanswered-request"),
        ];
        for (code, expected) in codes {
            let s = serde_json::to_string(&code).unwrap();
            assert_eq!(s, format!("\"{expected}\""));
        }
    }

    #[test]
    fn finding_json_omits_frame_and_flow_id_entirely_when_absent() {
        let json = FindingJson {
            id: "finding-2000-2".to_string(),
            timestamp: "2000".to_string(),
            severity: Severity::Warning,
            code: FindingCode::MalformedFrame,
            summary: "58-byte frame did not decode as Ethernet framing".to_string(),
            frame_id: None,
            flow_id: None,
            field_provenance: None,
        };
        let s = serde_json::to_string(&json).unwrap();
        assert!(!s.contains("frameId"));
        assert!(!s.contains("flowId"));
    }

    #[test]
    fn decodes_pause_and_resume() {
        assert!(matches!(
            decode_control("{\"type\":\"pause\"}"),
            Some(ControlMessage::Pause)
        ));
        assert!(matches!(
            decode_control("{\"type\":\"resume\"}"),
            Some(ControlMessage::Resume)
        ));
        assert!(decode_control("not json").is_none());
    }

    #[test]
    fn classify_control_line_rejects_http_request_framing() {
        // JAM-175: a browser POST to 127.0.0.1:9990 arrives as an HTTP
        // request line and headers before its JSON body lines. Every one of
        // those must classify as `NotJson` so main.rs closes the connection
        // before the body is ever read.
        let cases = [
            "POST / HTTP/1.1",
            "GET / HTTP/1.1\r",
            "Host: 127.0.0.1:9990",
            "Content-Type: text/plain;charset=UTF-8",
            "not json",
            "\"a json string\"",
            "42",
            "[]",
            "{\"type\":\"pause\"", // truncated object
        ];
        for case in cases {
            assert!(
                matches!(classify_control_line(case), ControlLine::NotJson),
                "expected NotJson for {case:?}"
            );
        }
    }

    #[test]
    fn classify_control_line_accepts_relay_ndjson() {
        assert!(matches!(
            classify_control_line("{\"type\":\"pause\"}"),
            ControlLine::Message(ControlMessage::Pause)
        ));
        assert!(matches!(
            classify_control_line("{\"type\":\"set_snaplen\",\"bytes\":96}\r"),
            ControlLine::Message(ControlMessage::SetSnaplen { bytes: 96 })
        ));
        // A well-formed JSON object this agent doesn't understand (unknown
        // type, missing field) is a version-skew/validation problem, not a
        // foreign protocol: ignored, connection kept, exactly as before.
        for case in [
            r#"{"type":"nonexistent"}"#,
            r#"{"type":"register_decrypt_eligible","pid":4242}"#,
            "{}",
        ] {
            assert!(
                matches!(classify_control_line(case), ControlLine::Ignored),
                "expected Ignored for {case:?}"
            );
        }
        // Blank lines never start an HTTP request, so tolerating them costs
        // nothing.
        assert!(matches!(classify_control_line(""), ControlLine::Ignored));
        assert!(matches!(
            classify_control_line("  \r"),
            ControlLine::Ignored
        ));
    }

    #[test]
    fn decode_control_rejects_malformed_shapes_without_panicking() {
        // main.rs's read loop ignores a well-formed JSON object that fails
        // to decode (classify_control_line's `Ignored`) and keeps the
        // connection — this test is what actually proves that's safe: a
        // malformed-but-non-empty control line must decode to `None`, never
        // panic.
        let cases = [
            r#"{"type":"nonexistent"}"#,
            // register_decrypt_eligible missing its required keylogPath.
            r#"{"type":"register_decrypt_eligible","pid":4242}"#,
            // pid is a string, not the required u32.
            r#"{"type":"register_decrypt_eligible","pid":"not-a-number","keylogPath":"/tmp/x.keylog"}"#,
            // bytes is a string, not the required u32.
            r#"{"type":"set_snaplen","bytes":"not-a-number"}"#,
            r#"{}"#,
            r#"[]"#,
        ];
        for case in cases {
            assert!(
                decode_control(case).is_none(),
                "expected None for malformed input: {case}"
            );
        }
    }

    #[test]
    fn decodes_set_capture_filter_and_set_snaplen() {
        let msg = decode_control("{\"type\":\"set_capture_filter\",\"filter\":\"tcp port 443\"}");
        match msg {
            Some(ControlMessage::SetCaptureFilter { filter }) => assert_eq!(filter, "tcp port 443"),
            other => panic!("expected SetCaptureFilter, got {other:?}"),
        }

        // An empty filter is the "clear" request — no separate variant.
        let msg = decode_control("{\"type\":\"set_capture_filter\",\"filter\":\"\"}");
        match msg {
            Some(ControlMessage::SetCaptureFilter { filter }) => assert_eq!(filter, ""),
            other => panic!("expected SetCaptureFilter, got {other:?}"),
        }

        let msg = decode_control("{\"type\":\"set_snaplen\",\"bytes\":96}");
        match msg {
            Some(ControlMessage::SetSnaplen { bytes }) => assert_eq!(bytes, 96),
            other => panic!("expected SetSnaplen, got {other:?}"),
        }
    }

    #[test]
    fn encodes_capture_config_with_and_without_an_active_filter() {
        let with_filter = AgentEvent::CaptureConfig {
            config: CaptureConfigJson {
                filter: Some("tcp port 443".to_string()),
                snaplen: 96,
                field_provenance: None,
            },
        };
        let line = encode_event(&with_filter);
        assert!(line.contains("\"type\":\"capture_config\""));
        assert!(line.contains("\"filter\":\"tcp port 443\""));
        assert!(line.contains("\"snaplen\":96"));

        let without_filter = AgentEvent::CaptureConfig {
            config: CaptureConfigJson {
                filter: None,
                snaplen: 65535,
                field_provenance: None,
            },
        };
        let line = encode_event(&without_filter);
        assert!(
            line.contains("\"filter\":null"),
            "no active filter must be explicit null, not omitted"
        );
    }

    #[test]
    fn encodes_agent_status_with_mode_and_direction_flag() {
        let event = AgentEvent::AgentStatus {
            status: AgentStatusJson {
                interface: "lo".into(),
                capturing: true,
                mode: "replay".into(),
                replay_source: Some("/tmp/test.pcapng".into()),
                direction_attribution_unavailable: true,
            },
        };
        let line = encode_event(&event);
        assert!(line.contains("\"type\":\"agent_status\""));
        assert!(line.contains("\"mode\":\"replay\""));
        assert!(line.contains("\"replaySource\":\"/tmp/test.pcapng\""));
        assert!(line.contains("\"directionAttributionUnavailable\":true"));
    }

    #[test]
    fn agent_status_omits_replay_source_in_live_mode() {
        let event = AgentEvent::AgentStatus {
            status: AgentStatusJson {
                interface: "en0".into(),
                capturing: true,
                mode: "live".into(),
                replay_source: None,
                direction_attribution_unavailable: false,
            },
        };
        let line = encode_event(&event);
        assert!(line.contains("\"mode\":\"live\""));
        assert!(
            !line.contains("replaySource"),
            "replay_source must be omitted, not null, when mode is live"
        );
    }

    #[test]
    fn encodes_capture_config_error_with_type_tag() {
        let event = AgentEvent::CaptureConfigError {
            message: "invalid capture filter: syntax error".to_string(),
        };
        let line = encode_event(&event);
        assert!(line.contains("\"type\":\"capture_config_error\""));
        assert!(line.contains("\"message\":\"invalid capture filter: syntax error\""));
    }

    #[test]
    fn decodes_list_interfaces_and_set_interface() {
        assert!(matches!(
            decode_control("{\"type\":\"list_interfaces\"}"),
            Some(ControlMessage::ListInterfaces)
        ));

        let msg = decode_control("{\"type\":\"set_interface\",\"name\":\"en1\"}");
        match msg {
            Some(ControlMessage::SetInterface { name }) => assert_eq!(name, "en1"),
            other => panic!("expected SetInterface, got {other:?}"),
        }
    }

    #[test]
    fn encodes_interface_list_with_addresses_per_interface() {
        let event = AgentEvent::InterfaceList {
            interfaces: vec![
                InterfaceJson {
                    name: "en0".to_string(),
                    addresses: vec!["192.168.1.10".to_string()],
                },
                InterfaceJson {
                    name: "en1".to_string(),
                    addresses: vec!["10.0.0.5".to_string(), "fe80::1".to_string()],
                },
            ],
        };
        let line = encode_event(&event);
        assert!(line.contains("\"type\":\"interface_list\""));
        assert!(line.contains("\"name\":\"en0\""));
        assert!(line.contains("\"addresses\":[\"192.168.1.10\"]"));
        assert!(line.contains("\"addresses\":[\"10.0.0.5\",\"fe80::1\"]"));
    }

    #[test]
    fn encodes_interface_list_as_an_empty_array_when_nothing_is_capturable() {
        let event = AgentEvent::InterfaceList { interfaces: vec![] };
        let line = encode_event(&event);
        assert!(line.contains("\"interfaces\":[]"));
    }

    #[test]
    fn encodes_interface_changed_with_camel_case_ip_address() {
        let event = AgentEvent::InterfaceChanged {
            interface: InterfaceChangedJson {
                name: "en1".to_string(),
                ip_address: "10.0.0.5".to_string(),
            },
            interface_epoch: 1,
        };
        let line = encode_event(&event);
        assert!(line.contains("\"type\":\"interface_changed\""));
        assert!(line.contains("\"name\":\"en1\""));
        assert!(line.contains("\"ipAddress\":\"10.0.0.5\""));
        assert!(line.contains("\"interfaceEpoch\":1"));
    }

    // KAN-314: tick framing and per-client loss counts, exact shapes.
    #[test]
    fn encodes_tick_framing_and_delivery_status() {
        assert_eq!(
            encode_event(&AgentEvent::TickBegin {
                tick: 7,
                interface_epoch: 2,
                agent_time_ms: 1_790_400_000_000,
            }),
            "{\"type\":\"tick_begin\",\"tick\":7,\"interfaceEpoch\":2,\"agentTimeMs\":1790400000000}\n"
        );
        assert_eq!(
            encode_event(&AgentEvent::TickEnd { tick: 7 }),
            "{\"type\":\"tick_end\",\"tick\":7}\n"
        );
        assert_eq!(
            encode_event(&AgentEvent::DeliveryStatus {
                state_ticks_skipped: 3,
                stream_events_dropped: 1840,
                security_findings_dropped: None,
                since_ms: 1_790_400_000_000,
                field_provenance: None,
            }),
            "{\"type\":\"delivery_status\",\"stateTicksSkipped\":3,\"streamEventsDropped\":1840,\"sinceMs\":1790400000000}\n"
        );
    }

    fn snapshot_parts(rows: usize) -> Vec<serde_json::Value> {
        let connections = (0..rows)
            .map(|i| ConnectionJson {
                id: format!("c{i}"),
                ..fixture_connection_json()
            })
            .collect();
        connections_snapshot_lines(9, connections)
            .iter()
            .map(|line| {
                assert!(line.ends_with('\n'));
                serde_json::from_str(line).unwrap()
            })
            .collect()
    }

    // KAN-314 Task 5: parts of at most 1,000 rows; an empty tick still sends
    // one part, so a client can tell "no connections" from "no snapshot".
    #[test]
    fn an_empty_snapshot_is_one_part_with_no_connections() {
        assert_eq!(
            connections_snapshot_lines(9, Vec::new()),
            vec!["{\"type\":\"connections_snapshot\",\"tick\":9,\"part\":1,\"parts\":1,\"connections\":[]}\n".to_string()]
        );
    }

    #[test]
    fn a_snapshot_is_split_into_parts_of_at_most_1000_rows() {
        for (rows, sizes) in [
            (1, vec![1]),
            (1_000, vec![1_000]),
            (1_001, vec![1_000, 1]),
            (10_000, vec![1_000; 10]),
        ] {
            let parts = snapshot_parts(rows);
            let got: Vec<usize> = parts
                .iter()
                .map(|p| p["connections"].as_array().unwrap().len())
                .collect();
            assert_eq!(got, sizes, "{rows} rows");
            for (i, part) in parts.iter().enumerate() {
                assert_eq!(part["type"], "connections_snapshot");
                assert_eq!(part["tick"], 9);
                assert_eq!(part["part"], i + 1);
                assert_eq!(part["parts"], sizes.len());
            }
            // Every row once, in order.
            let ids: Vec<String> = parts
                .iter()
                .flat_map(|p| p["connections"].as_array().unwrap().clone())
                .map(|c| c["id"].as_str().unwrap().to_string())
                .collect();
            assert_eq!(ids, (0..rows).map(|i| format!("c{i}")).collect::<Vec<_>>());
        }
    }

    // The widest row the agent can build: mapped IPv6 addresses, u16-max
    // ports, MAX_PROCESS_NAME_BYTES control bytes (six bytes each once
    // escaped, KAN-313), u64/f64 maxima, and generous stand-ins for the
    // protocol labels and the JA3 fields. A full part stays far under the
    // relay's 4 MiB budget for one line.
    #[test]
    fn a_full_part_of_worst_case_rows_is_under_4_mib() {
        const MAPPED_V6: &str = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";
        let row = || ConnectionJson {
            id: format!("Tcp-{MAPPED_V6}:65535-{MAPPED_V6}:65535"),
            protocol: "P".repeat(32),
            app_layer_protocol: "P".repeat(32),
            transport_protocol: "UDP".to_string(),
            osi_stack: "L4:Udp -> L3:IP".to_string(),
            local_addr: MAPPED_V6.to_string(),
            local_port: u16::MAX,
            remote_addr: MAPPED_V6.to_string(),
            remote_port: u16::MAX,
            process_name: "\u{1}".repeat(crate::process_lookup::MAX_PROCESS_NAME_BYTES),
            pid: u32::MAX,
            rx_speed: f64::MAX,
            tx_speed: f64::MAX,
            rx_bytes_total: u64::MAX,
            tx_bytes_total: u64::MAX,
            latency_ms: Some(f64::MAX),
            packet_loss: f64::MAX,
            status: "S".repeat(16),
            encryption: "E".repeat(16),
            sparkline: Vec::new(),
            ja3_fingerprint: Some("f".repeat(32)),
            ja3_label: Some("L".repeat(64)),
            field_provenance: None,
        };
        let lines = connections_snapshot_lines(
            u64::MAX,
            (0..CONNECTIONS_SNAPSHOT_PART_ROWS).map(|_| row()).collect(),
        );
        assert_eq!(lines.len(), 1);
        assert!(lines[0].len() < 4 * 1024 * 1024, "{} bytes", lines[0].len());
    }

    #[test]
    fn encodes_interface_error_with_type_tag() {
        let event = AgentEvent::InterfaceError {
            message: "no such interface: en9".to_string(),
        };
        let line = encode_event(&event);
        assert!(line.contains("\"type\":\"interface_error\""));
        assert!(line.contains("\"message\":\"no such interface: en9\""));
    }

    #[test]
    fn decodes_start_capture_file_with_ring_and_autostop() {
        let json = r#"{"type":"start_capture_file","path":"/Users/me/captures/run1.pcapng","ring":{"mode":"size","threshold":104857600},"autostop":{"mode":"duration","threshold":3600}}"#;
        match decode_control(json) {
            Some(ControlMessage::StartCaptureFile {
                path,
                ring,
                autostop,
            }) => {
                assert_eq!(path, "/Users/me/captures/run1.pcapng");
                assert_eq!(
                    ring,
                    Some(RingConfigJson {
                        mode: "size".into(),
                        threshold: 104_857_600
                    })
                );
                assert_eq!(
                    autostop,
                    Some(AutostopConfigJson {
                        mode: "duration".into(),
                        threshold: 3600
                    })
                );
            }
            other => panic!("expected StartCaptureFile, got {other:?}"),
        }
    }

    #[test]
    fn decodes_start_capture_file_with_no_ring_or_autostop() {
        let json = r#"{"type":"start_capture_file","path":"/tmp/one-shot.pcapng"}"#;
        match decode_control(json) {
            Some(ControlMessage::StartCaptureFile {
                path,
                ring,
                autostop,
            }) => {
                assert_eq!(path, "/tmp/one-shot.pcapng");
                assert!(ring.is_none());
                assert!(autostop.is_none());
            }
            other => panic!("expected StartCaptureFile, got {other:?}"),
        }
    }

    #[test]
    fn decodes_stop_capture_file() {
        assert!(matches!(
            decode_control(r#"{"type":"stop_capture_file"}"#),
            Some(ControlMessage::StopCaptureFile)
        ));
    }

    #[test]
    fn encodes_capture_file_status_omitting_absent_fields() {
        let event = AgentEvent::CaptureFileStatus {
            status: CaptureFileStatusJson {
                writing: false,
                path: None,
                bytes_written: 0,
                ring_file: None,
                ring_total: None,
                autostop_reason: None,
                backpressure_drops: 0,
            },
        };
        let line = encode_event(&event);
        assert!(line.contains("\"type\":\"capture_file_status\""));
        assert!(line.contains("\"writing\":false"));
        assert!(
            !line.contains("\"path\""),
            "absent Option fields must be omitted, not null"
        );
        assert!(!line.contains("\"ringFile\""));
        assert!(!line.contains("\"ringTotal\""));
        assert!(!line.contains("\"autostopReason\""));
    }

    #[test]
    fn encodes_capture_file_status_including_present_fields() {
        let event = AgentEvent::CaptureFileStatus {
            status: CaptureFileStatusJson {
                writing: true,
                path: Some("/tmp/capture-0002.pcapng".to_string()),
                bytes_written: 4096,
                ring_file: Some(2),
                ring_total: None,
                autostop_reason: None,
                backpressure_drops: 2,
            },
        };
        let line = encode_event(&event);
        assert!(line.contains("\"path\":\"/tmp/capture-0002.pcapng\""));
        assert!(line.contains("\"bytesWritten\":4096"));
        assert!(line.contains("\"ringFile\":2"));
        assert!(line.contains("\"backpressureDrops\":2"));
    }

    #[test]
    fn encodes_capture_file_status_autostop_reason_when_a_run_just_stopped() {
        let event = AgentEvent::CaptureFileStatus {
            status: CaptureFileStatusJson {
                writing: false,
                path: Some("/tmp/capture.pcapng".to_string()),
                bytes_written: 8192,
                ring_file: None,
                ring_total: None,
                autostop_reason: Some("lowDisk".to_string()),
                backpressure_drops: 0,
            },
        };
        let line = encode_event(&event);
        assert!(line.contains("\"autostopReason\":\"lowDisk\""));
        assert!(line.contains("\"writing\":false"));
    }

    #[test]
    fn encodes_capture_file_finalized_flat_with_exact_fields() {
        // KAN-327: the shape the relay and the query service both read.
        let event = AgentEvent::CaptureFileFinalized {
            file: CaptureFileFinalizedJson {
                path: "/Users/me/captures/run1-0003.pcapng".to_string(),
                run_id: "0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90".to_string(),
                segment: 3,
                bytes: 104_857_600,
                sha256: "ab".repeat(32),
                packets: 812_345,
                first_ts_ns: Some("1800000000123456789".to_string()),
                last_ts_ns: Some("1800000060123456789".to_string()),
                backpressure_drops: 2,
                reason: "rotated".to_string(),
            },
        };
        let line = encode_event(&event);
        let expected = format!(
            concat!(
                "{{\"type\":\"capture_file_finalized\",",
                "\"path\":\"/Users/me/captures/run1-0003.pcapng\",",
                "\"runId\":\"0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90\",",
                "\"segment\":3,\"bytes\":104857600,\"sha256\":\"{}\",",
                "\"packets\":812345,",
                "\"firstTsNs\":\"1800000000123456789\",",
                "\"lastTsNs\":\"1800000060123456789\",",
                "\"backpressureDrops\":2,\"reason\":\"rotated\"}}\n"
            ),
            "ab".repeat(32)
        );
        assert_eq!(line, expected);
    }

    #[test]
    fn capture_file_finalized_omits_timestamps_for_an_empty_file() {
        let event = AgentEvent::CaptureFileFinalized {
            file: CaptureFileFinalizedJson {
                path: "/tmp/x.pcapng".to_string(),
                run_id: "r".to_string(),
                segment: 0,
                bytes: 200,
                sha256: "00".repeat(32),
                packets: 0,
                first_ts_ns: None,
                last_ts_ns: None,
                backpressure_drops: 0,
                reason: "stopped".to_string(),
            },
        };
        let line = encode_event(&event);
        assert!(!line.contains("TsNs"), "{line}");
    }

    #[test]
    fn encodes_capture_file_error_with_type_tag() {
        let event = AgentEvent::CaptureFileError {
            message: "refused: already active".to_string(),
        };
        let line = encode_event(&event);
        assert!(line.contains("\"type\":\"capture_file_error\""));
        assert!(line.contains("\"message\":\"refused: already active\""));
    }

    #[test]
    fn decrypted_payload_json_serializes_expected_camel_case_fields() {
        let json = DecryptedPayloadJson {
            connection_id: "Tcp-1.2.3.4:1-5.6.7.8:443".to_string(),
            direction: DecryptionDirection::ClientToServer,
            stream_id: Some(3),
            redacted: false,
            data_base64: "aGVsbG8=".to_string(),
        };
        let s = serde_json::to_string(&json).unwrap();
        assert!(s.contains("\"connectionId\""));
        assert!(s.contains("\"streamId\":3"));
        assert!(s.contains("\"redacted\":false"));
        assert!(s.contains("\"dataBase64\""));
    }

    #[test]
    fn encodes_decrypted_payload_event_with_type_tag() {
        let event = AgentEvent::DecryptedPayload {
            payload: Box::new(DecryptedPayloadJson {
                connection_id: "Tcp-1.2.3.4:1-5.6.7.8:443".to_string(),
                direction: DecryptionDirection::ServerToClient,
                stream_id: None,
                redacted: true,
                data_base64: "".to_string(),
            }),
        };
        let line = encode_event(&event);
        assert!(line.contains("\"type\":\"decrypted_payload\""));
        assert!(
            !line.contains("\"streamId\""),
            "streamId should be omitted when None"
        );
    }

    #[test]
    fn serializes_directional_decryption_status_as_bounded_metadata() {
        let event = AgentEvent::DecryptionStatus {
            status: Box::new(DecryptionStatusJson {
                connection_id: "Tcp-127.0.0.1:443-127.0.0.2:50000".to_string(),
                direction: DecryptionDirection::ServerToClient,
                status: DecryptionAvailability::Desynchronized,
                reason: DecryptionReason::TcpGap,
            }),
        };
        let value: serde_json::Value = serde_json::from_str(&encode_event(&event)).unwrap();
        assert_eq!(value["type"], "decryption_status");
        assert_eq!(
            value["status"]["connectionId"],
            "Tcp-127.0.0.1:443-127.0.0.2:50000"
        );
        assert_eq!(value["status"]["direction"], "server_to_client");
        assert_eq!(value["status"]["status"], "desynchronized");
        assert_eq!(value["status"]["reason"], "tcp_gap");
    }

    #[test]
    fn decodes_register_and_unregister_decrypt_eligible_control_messages() {
        let msg = decode_control("{\"type\":\"register_decrypt_eligible\",\"pid\":4242,\"keylogPath\":\"/tmp/x.keylog\"}");
        match msg {
            Some(ControlMessage::RegisterDecryptEligible { pid, keylog_path }) => {
                assert_eq!(pid, 4242);
                assert_eq!(keylog_path, "/tmp/x.keylog");
            }
            other => panic!("expected RegisterDecryptEligible, got {other:?}"),
        }

        let msg = decode_control("{\"type\":\"unregister_decrypt_eligible\",\"pid\":4242}");
        match msg {
            Some(ControlMessage::UnregisterDecryptEligible { pid }) => assert_eq!(pid, 4242),
            other => panic!("expected UnregisterDecryptEligible, got {other:?}"),
        }
    }

    #[test]
    fn control_message_deserializes_trace_route_with_target_ip() {
        let msg: ControlMessage =
            serde_json::from_str(r#"{"type":"trace_route","targetIp":"93.184.216.34"}"#).unwrap();
        match msg {
            ControlMessage::TraceRoute { target_ip } => assert_eq!(target_ip, "93.184.216.34"),
            _ => panic!("expected TraceRoute variant"),
        }
    }

    #[test]
    fn traceroute_hop_json_serializes_camel_case_with_optional_fields_omitted_when_none() {
        let event = AgentEvent::TracerouteHop {
            hop: Box::new(TracerouteHopJson {
                target_ip: "93.184.216.34".to_string(),
                hop_number: 4,
                hop_ip: None,
                rtt_ms: None,
                session_id: None,
                field_provenance: None,
            }),
        };
        let s = serde_json::to_string(&event).unwrap();
        assert!(s.contains("\"type\":\"traceroute_hop\""));
        assert!(s.contains("\"targetIp\":\"93.184.216.34\""));
        assert!(s.contains("\"hopNumber\":4"));
        assert!(!s.contains("hopIp"));
        assert!(!s.contains("rttMs"));
    }

    #[test]
    fn traceroute_hop_json_includes_hop_ip_and_rtt_when_present() {
        let event = AgentEvent::TracerouteHop {
            hop: Box::new(TracerouteHopJson {
                target_ip: "93.184.216.34".to_string(),
                hop_number: 4,
                hop_ip: Some("12.122.1.1".to_string()),
                rtt_ms: Some(18.4),
                session_id: None,
                field_provenance: None,
            }),
        };
        let s = serde_json::to_string(&event).unwrap();
        assert!(s.contains("\"hopIp\":\"12.122.1.1\""));
        assert!(s.contains("\"rttMs\":18.4"));
    }

    #[test]
    fn packet_event_serializes_field_registry_and_header_dump_without_legacy_breakdown() {
        let event = AgentEvent::Packet {
            packet: Box::new(PacketJson {
                id: "pkt-1".into(),
                timestamp: "1000".into(),
                relative_time_ms: 1,
                layer: 4,
                protocol: "TCP".into(),
                src: "192.168.1.10:51000".into(),
                dst: "93.184.216.34:80".into(),
                length: 60,
                summary: "TCP packet".into(),
                hex_dump: "00 01".into(),
                header_hex_dump: "aa bb cc".into(),
                fields: vec![crate::fields::Field::leaf(
                    "tcp.src_port",
                    "Source Port",
                    "tcp",
                    crate::fields::FieldType::Uint,
                    crate::fields::FieldValue::Uint(51000),
                    crate::fields::ByteRegion::Header,
                    34,
                    2,
                )],
                field_provenance: None,
            }),
        };

        let encoded: serde_json::Value = serde_json::from_str(&encode_event(&event)).unwrap();
        let packet = &encoded["packet"];
        assert_eq!(packet["headerHexDump"], "aa bb cc");
        assert_eq!(packet["fields"][0]["path"], "tcp.src_port");
        assert_eq!(packet["fields"][0]["region"], "header");
        assert_eq!(packet["relativeTimeMs"], 1);
        assert!(packet.get("headerBreakdown").is_none());
    }

    #[test]
    fn encodes_capture_stats_as_one_json_line_camel_case() {
        let event = AgentEvent::CaptureStats {
            stats: CaptureStatsJson {
                received: 1000,
                dropped: 3,
                if_dropped: 1,
                relay_lagged_events: 42,
                unparseable_frames: 5,
                total_connections_observed: 17,
                capacity_evictions: 2,
                idle_evictions: 6,
                observed_name_evictions: 4,
                replay_waiting: false,
                tcp_sample_cost: TcpSampleCostJson {
                    tcp_sample_rings: 3,
                    tcp_sample_ring_bytes: 405_000,
                    tcp_sample_rings_recycled: 11,
                },
                field_provenance: None,
            },
        };
        let line = encode_event(&event);
        assert!(
            line.contains(
                "\"tcpSampleRings\":3,\"tcpSampleRingBytes\":405000,\"tcpSampleRingsRecycled\":11"
            ),
            "{line}"
        );
        assert!(line.ends_with('\n'));
        assert!(line.contains("\"type\":\"capture_stats\""));
        assert!(line.contains("\"received\":1000"));
        assert!(line.contains("\"dropped\":3"));
        assert!(line.contains("\"ifDropped\":1"));
        assert!(line.contains("\"relayLaggedEvents\":42"));
        assert!(line.contains("\"unparseableFrames\":5"));
        assert!(line.contains("\"totalConnectionsObserved\":17"));
        assert!(line.contains("\"capacityEvictions\":2"));
        assert!(line.contains("\"idleEvictions\":6"));
        assert!(line.contains("\"observedNameEvictions\":4"));
    }

    #[test]
    fn encodes_system_stats_as_one_json_line_camel_case() {
        let event = AgentEvent::SystemStats {
            stats: SystemStatsJson {
                hostname: "osi-gw-01".to_string(),
                interface_name: "en0".to_string(),
                ip_address: "192.168.1.104".to_string(),
                rx_total_mbps: 12.5,
                tx_total_mbps: 3.25,
                rx_pps_total: 480.0,
                tx_pps_total: 220.0,
                total_packets_captured: 184200,
            },
        };
        let line = encode_event(&event);
        assert!(line.ends_with('\n'));
        assert!(line.contains("\"type\":\"system_stats\""));
        assert!(line.contains("\"hostname\":\"osi-gw-01\""));
        assert!(line.contains("\"interfaceName\":\"en0\""));
        assert!(line.contains("\"ipAddress\":\"192.168.1.104\""));
        assert!(line.contains("\"rxTotalMbps\":12.5"));
        assert!(line.contains("\"txTotalMbps\":3.25"));
        assert!(line.contains("\"rxPpsTotal\":480.0"));
        assert!(line.contains("\"txPpsTotal\":220.0"));
        assert!(line.contains("\"totalPacketsCaptured\":184200"));
    }

    fn sample_bounds(since_ms: Option<u64>, horizon_ms: Option<u64>) -> crate::rollup::Bounds {
        use crate::rollup::Traffic;
        crate::rollup::Bounds {
            cap: 50_000,
            top_n: 200,
            tracked: 50_000,
            evictions: 812,
            unkeyed: 0,
            since_ms,
            horizon_ms,
            totals: Traffic {
                rx_bytes: 9,
                tx_bytes: 9,
                rx_packets: 9,
                tx_packets: 9,
            },
            evicted: Traffic {
                rx_bytes: 1,
                tx_bytes: 1,
                rx_packets: 1,
                tx_packets: 1,
            },
        }
    }

    fn sample_endpoint(
        ja3_label: Option<&'static str>,
        observed_name: Option<String>,
    ) -> crate::flow::EndpointSnapshot {
        crate::flow::EndpointSnapshot {
            host: "93.184.216.34".to_string(),
            rx_bytes_total: 4096,
            tx_bytes_total: 2048,
            rx_packets_total: 12,
            tx_packets_total: 8,
            rx_speed: 1024.0,
            tx_speed: 512.0,
            flow_count: 3,
            first_seen_ms: 10,
            last_seen_ms: 5000,
            ja3_label,
            history_complete: true,
            observed_name,
        }
    }

    #[test]
    fn encodes_endpoint_rollup_exactly() {
        let event = AgentEvent::EndpointRollup {
            endpoints: vec![EndpointJson::from_snapshot(
                sample_endpoint(Some("matches Chrome 12x"), Some("example.com".to_string())),
                "Safari".to_string(),
                1234,
            )],
            bounds: sample_bounds(Some(1200), None).into(),
        };
        let parsed: Value = serde_json::from_str(encode_event(&event).trim_end()).unwrap();
        assert_eq!(
            parsed,
            json!({
                "type": "endpoint_rollup",
                "endpoints": [{
                    "host": "93.184.216.34",
                    "historyComplete": true,
                    "rxBytesTotal": 4096,
                    "txBytesTotal": 2048,
                    "rxPacketsTotal": 12,
                    "txPacketsTotal": 8,
                    "rxSpeed": 1024.0,
                    "txSpeed": 512.0,
                    "flowCount": 3,
                    "firstSeenMs": 10,
                    "lastSeenMs": 5000,
                    "processName": "Safari",
                    "pid": 1234,
                    "ja3Label": "matches Chrome 12x",
                    "observedName": "example.com"
                }],
                "bounds": {
                    "cap": 50000, "topN": 200,
                    "tracked": 50000, "evictions": 812, "unkeyed": 0,
                    "sinceMs": 1200, "horizonMs": null,
                    "totals": { "rxBytes": 9, "txBytes": 9, "rxPackets": 9, "txPackets": 9 },
                    "evicted": { "rxBytes": 1, "txBytes": 1, "rxPackets": 1, "txPackets": 1 }
                }
            })
        );
    }

    #[test]
    fn endpoint_rollup_omits_absent_labels_and_carries_null_bounds() {
        let event = AgentEvent::EndpointRollup {
            endpoints: vec![EndpointJson::from_snapshot(
                sample_endpoint(None, None),
                "Safari".to_string(),
                1234,
            )],
            bounds: sample_bounds(None, Some(41_200)).into(),
        };
        let line = encode_event(&event);
        assert!(!line.contains("ja3Label"), "{line}");
        assert!(!line.contains("observedName"), "{line}");
        let parsed: Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(parsed["bounds"]["sinceMs"], Value::Null);
        assert_eq!(parsed["bounds"]["horizonMs"], json!(41_200));
    }

    #[test]
    fn encodes_conversation_rollup_exactly() {
        let snapshot = crate::flow::ConversationSnapshot {
            local_addr: "192.168.1.10".to_string(),
            remote_addr: "93.184.216.34".to_string(),
            rx_bytes_total: u64::MAX,
            tx_bytes_total: 2048,
            rx_packets_total: 12,
            tx_packets_total: 8,
            rx_speed: 1024.0,
            tx_speed: 512.0,
            flow_count: 2,
            first_seen_ms: 10,
            last_seen_ms: 310,
            duration_ms: 300,
            ja3_label: Some("matches Chrome 12x"),
            history_complete: false,
        };
        let event = AgentEvent::ConversationRollup {
            conversations: vec![ConversationJson::from_snapshot(
                snapshot,
                "unknown".to_string(),
                0,
            )],
            bounds: sample_bounds(Some(1200), None).into(),
        };
        let line = encode_event(&event);
        // Counters above 2^53 are emitted as written, not rounded.
        assert!(
            line.contains("\"rxBytesTotal\":18446744073709551615"),
            "{line}"
        );
        let parsed: Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(parsed["type"], "conversation_rollup");
        assert_eq!(
            parsed["conversations"],
            json!([{
                "localAddr": "192.168.1.10",
                "remoteAddr": "93.184.216.34",
                "historyComplete": false,
                "rxBytesTotal": 18446744073709551615u64,
                "txBytesTotal": 2048,
                "rxPacketsTotal": 12,
                "txPacketsTotal": 8,
                "rxSpeed": 1024.0,
                "txSpeed": 512.0,
                "flowCount": 2,
                "firstSeenMs": 10,
                "lastSeenMs": 310,
                "durationMs": 300,
                "processName": "unknown",
                "pid": 0,
                "ja3Label": "matches Chrome 12x"
            }])
        );
        assert_eq!(
            parsed["bounds"],
            json!({
                "cap": 50000, "topN": 200,
                "tracked": 50000, "evictions": 812, "unkeyed": 0,
                "sinceMs": 1200, "horizonMs": null,
                "totals":  { "rxBytes": 9, "txBytes": 9, "rxPackets": 9, "txPackets": 9 },
                "evicted": { "rxBytes": 1, "txBytes": 1, "rxPackets": 1, "txPackets": 1 }
            })
        );
        assert_eq!(parsed.as_object().unwrap().len(), 3);
    }

    #[test]
    fn encodes_service_time_update_with_timing_fields_only_once_measured() {
        let line = encode_event(&AgentEvent::ServiceTimeUpdate {
            summaries: vec![
                ServiceTimeSummaryJson {
                    protocol: "DNS",
                    answered: 2,
                    unanswered: 1,
                    untracked: 0,
                    min_us: Some(800),
                    max_us: Some(12_000),
                    sample_count: 2,
                    median_us: Some(800),
                    p95_us: Some(12_000),
                    field_provenance: None,
                },
                ServiceTimeSummaryJson {
                    protocol: "HTTP",
                    answered: 0,
                    unanswered: 0,
                    untracked: 0,
                    min_us: None,
                    max_us: None,
                    sample_count: 0,
                    median_us: None,
                    p95_us: None,
                    field_provenance: None,
                },
            ],
        });
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "type": "service_time_update",
                "summaries": [
                    {"protocol": "DNS", "answered": 2, "unanswered": 1, "untracked": 0, "minUs": 800,
                     "maxUs": 12000, "sampleCount": 2, "medianUs": 800, "p95Us": 12000},
                    {"protocol": "HTTP", "answered": 0, "unanswered": 0, "untracked": 0, "sampleCount": 0}
                ]
            })
        );
    }

    fn packet_row(
        path: &str,
        label: &str,
        group: Option<&str>,
        value: Option<crate::fields::FieldValue>,
        region: crate::fields::ByteRegion,
        offset: u32,
        len: u32,
    ) -> crate::fields::Field {
        use crate::fields::{Field, FieldType, FieldValue};
        let field_type = match &value {
            None => FieldType::Group,
            Some(FieldValue::Uint(_)) => FieldType::Uint,
            Some(_) if path.ends_with(".src") => FieldType::Addr,
            Some(_) => FieldType::Str,
        };
        let mut f = match value {
            None => Field::group(path, label, group, region, offset, len),
            Some(v) => Field::leaf(
                path,
                label,
                group.unwrap(),
                field_type,
                v,
                region,
                offset,
                len,
            ),
        };
        f.field_type = field_type;
        f
    }

    fn packet_event(on: bool, fields: Vec<crate::fields::Field>) -> AgentEvent {
        let mut packet = PacketJson {
            id: "pkt-1765700000123-2".into(),
            timestamp: "1765700000123".into(),
            relative_time_ms: 2243,
            layer: 7,
            protocol: "UDP".into(),
            src: "192.168.1.1:53".into(),
            dst: "192.168.1.10:51000".into(),
            length: 90,
            summary: "Udp 192.168.1.1 -> 192.168.1.10".into(),
            hex_dump: "12 34 81 80".into(),
            header_hex_dump: "06 07 08 09 0a 0b".into(),
            fields,
            field_provenance: None,
        };
        if on {
            label_packet(&mut packet);
        }
        AgentEvent::Packet {
            packet: Box::new(packet),
        }
    }

    fn dns_response_rows() -> Vec<crate::fields::Field> {
        use crate::fields::{ByteRegion::*, FieldValue::*};
        vec![
            packet_row("eth", "Ethernet II", None, None, Header, 0, 14),
            packet_row(
                "eth.src",
                "Source MAC",
                Some("eth"),
                Some(Str("00:01:02:03:04:05".into())),
                Header,
                6,
                6,
            ),
            packet_row(
                "dns.qry.name",
                "Query Name",
                Some("dns"),
                Some(Str("example.com".into())),
                Payload,
                12,
                13,
            ),
            packet_row(
                "dns.time_us",
                "Service Time (us)",
                Some("dns"),
                Some(Uint(800)),
                Payload,
                0,
                0,
            ),
            packet_row(
                "dns.response_to",
                "Response To",
                Some("dns"),
                Some(Str("pkt-1765700000122-1".into())),
                Payload,
                0,
                0,
            ),
        ]
    }

    #[test]
    fn packet_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/packet.json"),
            &packet_event(true, dns_response_rows()),
            &packet_event(false, dns_response_rows()),
            PACKET_STRUCTURAL,
        );
    }

    #[test]
    fn packet_zero_range_rows_are_unknown() {
        let v = encoded(&packet_event(true, dns_response_rows()));
        let unknown = json!({"label": "unknown", "confidence": "unknown"});
        let time = &v["packet"]["fields"][3]["fieldProvenance"];
        assert_eq!(time["offset"], unknown);
        assert_eq!(time["len"], unknown);
        assert_eq!(time["value"]["label"], "calculated");
        assert_eq!(time["value"]["method"], "service_time/1");
        let link = &v["packet"]["fields"][4]["fieldProvenance"]["value"];
        assert_eq!(link["label"], "inferred");
        assert_eq!(link["confidence"], "medium");
        assert_eq!(link["method"], "transaction_match/1");
    }

    #[test]
    fn packet_ja3_is_calculated_and_its_label_inferred() {
        use crate::fields::{ByteRegion::Payload, FieldValue::Str};
        let rows = vec![
            packet_row(
                "tls.ja3",
                "JA3",
                Some("tls"),
                Some(Str("abc".into())),
                Payload,
                0,
                40,
            ),
            packet_row(
                "tls.ja3_label",
                "JA3 Label",
                Some("tls"),
                Some(Str("curl".into())),
                Payload,
                0,
                40,
            ),
        ];
        let v = encoded(&packet_event(true, rows));
        let ja3 = &v["packet"]["fields"][0]["fieldProvenance"]["value"];
        assert_eq!(
            *ja3,
            json!({"label": "calculated", "confidence": "high", "method": "ja3/1"})
        );
        let label = &v["packet"]["fields"][1]["fieldProvenance"]["value"];
        assert_eq!(label["label"], "inferred");
        assert_eq!(label["method"], "ja3_labels/1");
    }

    #[test]
    fn packet_with_no_fields_labels_the_empty_array() {
        let v = encoded(&packet_event(true, Vec::new()));
        assert_eq!(v["packet"]["fieldProvenance"]["fields"], "observed");
        let gaps = crate::model::provenance::uncovered(&v, PACKET_STRUCTURAL);
        assert!(gaps.is_empty(), "{gaps:?}");
    }

    #[test]
    fn packet_group_row_has_no_value_entry() {
        let v = encoded(&packet_event(true, dns_response_rows()));
        assert_eq!(
            v["packet"]["fields"][0]["fieldProvenance"],
            json!({"offset": "observed", "len": "observed"})
        );
    }

    /// KAN-215 phase 3: what labelling costs a `packet` (spec "Costs").
    /// Run with `cargo test --locked packet_provenance_size_report --
    /// --ignored --nocapture`; the table goes to James before merge.
    #[test]
    #[ignore]
    fn packet_provenance_size_report() {
        use crate::fields::{build_packet_fields, transaction_fields};
        use crate::l7::{build_client_hello, dns_test_support::response, sniff_l7};
        use crate::parse::{LinkType, ParsedPacket, TcpFlags, TransportProtocol};
        use crate::transaction::{TxnEvent, TxnProtocol};

        let hex = |b: &[u8]| {
            b.iter()
                .map(|x| format!("{x:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let parsed = |protocol, sport, dport, flags: Option<TcpFlags>, payload: Vec<u8>| {
            let transport = if protocol == TransportProtocol::Udp {
                8
            } else {
                20
            };
            ParsedPacket {
                src_mac: "00:01:02:03:04:05".into(),
                dst_mac: "06:07:08:09:0a:0b".into(),
                src_ip: "192.168.1.10".into(),
                dst_ip: "93.184.216.34".into(),
                protocol,
                src_port: Some(sport),
                dst_port: Some(dport),
                tcp_flags: flags,
                seq: flags.map(|_| 1000),
                ttl: 64,
                total_len: (14 + 20 + transport + payload.len()) as u16,
                header_bytes: vec![0; 14 + 20 + transport],
                payload,
                ip_header_len: 20,
                transport_header_len: transport as u32,
                ip_version: 4,
                ip_checksum: Some(0xbeef),
                vlan_tag: None,
                ip_declared_payload_len: 0,
                ip_fragment: None,
            }
        };
        let answered = |protocol| TxnEvent::Answered {
            protocol,
            service_time_us: 800,
            request_frame_id: Some("pkt-1765700000122-1".into()),
        };
        let tcp = |ack: bool| {
            Some(TcpFlags {
                syn: !ack,
                ack,
                window_size: 65535,
                ..TcpFlags::default()
            })
        };
        let answers: Vec<(u16, u32, Vec<u8>)> =
            (0..16).map(|i| (1, 300, vec![93, 184, 216, i])).collect();
        let http = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 1234\r\n\r\n".to_vec();
        let cases = [
            (
                "TCP SYN",
                parsed(TransportProtocol::Tcp, 51000, 443, tcp(false), vec![]),
                TxnEvent::None,
                443,
            ),
            (
                "DNS response, 16 answers",
                parsed(
                    TransportProtocol::Udp,
                    53,
                    51000,
                    None,
                    response(0x42, "example.com", 1, 0, &answers),
                ),
                answered(TxnProtocol::Dns),
                53,
            ),
            (
                "HTTP response",
                parsed(TransportProtocol::Tcp, 80, 51000, tcp(true), http),
                answered(TxnProtocol::Http),
                80,
            ),
            (
                "TLS ClientHello",
                parsed(
                    TransportProtocol::Tcp,
                    51000,
                    443,
                    tcp(true),
                    build_client_hello("www.example.com"),
                ),
                TxnEvent::None,
                443,
            ),
        ];
        let mut largest = 0;
        println!("| packet | fields | off (bytes) | on (bytes) | on/off |");
        println!("|---|---|---|---|---|");
        for (name, p, txn, port) in cases {
            let l7 = sniff_l7(&p.payload, Some(port));
            let mut fields = build_packet_fields(&p, &l7, LinkType::Ethernet, false);
            fields.extend(transaction_fields(&txn));
            let packet = |on| {
                let mut json = PacketJson {
                    id: "pkt-1765700000123-2".into(),
                    timestamp: "1765700000123".into(),
                    relative_time_ms: 2243,
                    layer: 7,
                    protocol: format!("{:?}", p.protocol).to_uppercase(),
                    src: format!("{}:{}", p.src_ip, p.src_port.unwrap()),
                    dst: format!("{}:{}", p.dst_ip, p.dst_port.unwrap()),
                    length: p.total_len as u32,
                    summary: format!("{:?} {} -> {}", p.protocol, p.src_ip, p.dst_ip),
                    hex_dump: hex(&p.payload[..p.payload.len().min(64)]),
                    header_hex_dump: hex(&p.header_bytes),
                    fields: fields.clone(),
                    field_provenance: None,
                };
                if on {
                    label_packet(&mut json);
                }
                encode_event(&AgentEvent::Packet {
                    packet: Box::new(json),
                })
                .len()
            };
            let (off, on) = (packet(false), packet(true));
            assert!(on < 16 * 1024 * 1024, "{name}: {on} bytes");
            largest = largest.max(on);
            println!(
                "| {name} | {} | {off} | {on} | {:.2} |",
                fields.len(),
                on as f64 / off as f64
            );
        }
        println!(
            "largest flag-on packet {largest} B: {} KB/s at 100 packets/s; a full 1,024-event queue {} KiB",
            largest * 100 / 1000,
            largest * 1024 / 1024
        );
    }

    fn finding_json(code: FindingCode) -> FindingJson {
        FindingJson {
            id: "finding-1765700000123-1".into(),
            timestamp: "1765700000123".into(),
            severity: Severity::Warning,
            code,
            summary: "retransmitted segment".into(),
            frame_id: Some("pkt-1765700000123-2".into()),
            flow_id: None,
            field_provenance: None,
        }
    }

    fn finding_event(on: bool, code: FindingCode) -> AgentEvent {
        AgentEvent::Finding {
            finding: Box::new(finding_json(code).with_provenance(on)),
        }
    }

    fn replay_stats() -> CaptureStatsJson {
        CaptureStatsJson {
            received: 0,
            dropped: 0,
            if_dropped: 0,
            relay_lagged_events: 0,
            unparseable_frames: 1,
            total_connections_observed: 812,
            capacity_evictions: 0,
            idle_evictions: 47,
            observed_name_evictions: 0,
            replay_waiting: true,
            tcp_sample_cost: TcpSampleCostJson {
                tcp_sample_rings: 12,
                tcp_sample_ring_bytes: 1_648_608,
                tcp_sample_rings_recycled: 0,
            },
            field_provenance: None,
        }
    }

    fn capture_stats_event(on: bool, os_counters_known: bool) -> AgentEvent {
        let mut stats = replay_stats();
        if on {
            label_capture_stats(&mut stats, os_counters_known, true);
        }
        AgentEvent::CaptureStats { stats }
    }

    fn delivery_status_event(on: bool, security: Option<u64>) -> AgentEvent {
        AgentEvent::DeliveryStatus {
            state_ticks_skipped: 3,
            stream_events_dropped: 1840,
            security_findings_dropped: security,
            since_ms: 1_765_700_000_000,
            field_provenance: on.then(|| delivery_status_provenance(security.is_some())),
        }
    }

    fn capture_config_event(on: bool) -> AgentEvent {
        AgentEvent::CaptureConfig {
            config: CaptureConfigJson {
                filter: None,
                snaplen: 65535,
                field_provenance: None,
            }
            .with_provenance(on),
        }
    }

    #[test]
    fn finding_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/finding.json"),
            &finding_event(true, FindingCode::Retransmission),
            &finding_event(false, FindingCode::Retransmission),
            FINDING_STRUCTURAL,
        );
    }

    #[test]
    fn capture_stats_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/capture_stats.json"),
            &capture_stats_event(true, false),
            &capture_stats_event(false, false),
            COVERAGE_STRUCTURAL,
        );
    }

    #[test]
    fn delivery_status_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/delivery_status.json"),
            &delivery_status_event(true, Some(2)),
            &delivery_status_event(false, Some(2)),
            COVERAGE_STRUCTURAL,
        );
    }

    #[test]
    fn capture_config_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/capture_config.json"),
            &capture_config_event(true),
            &capture_config_event(false),
            COVERAGE_STRUCTURAL,
        );
    }

    #[test]
    fn finding_codes_from_heuristics_are_inferred() {
        for code in [FindingCode::Retransmission, FindingCode::UnansweredRequest] {
            let v = encoded(&finding_event(true, code));
            let m = &v["finding"]["fieldProvenance"];
            assert_eq!(m["code"]["label"], "inferred", "{code:?}");
            assert_eq!(m["code"]["confidence"], "medium", "{code:?}");
        }
        for code in [FindingCode::ConnectionReset, FindingCode::MalformedFrame] {
            let v = encoded(&finding_event(true, code));
            assert_eq!(
                v["finding"]["fieldProvenance"]["code"], "observed",
                "{code:?}"
            );
            assert_eq!(
                v["finding"]["fieldProvenance"]["severity"]["confidence"],
                "high"
            );
        }
        let at_expiry = |capture_clock| {
            let f = finding_json(FindingCode::UnansweredRequest)
                .with_provenance_at_expiry(true, capture_clock);
            encoded(&AgentEvent::Finding {
                finding: Box::new(f),
            })
        };
        // /code-review: expiry on a later packet stamps that packet's capture
        // time; only the idle path uses the agent's clock.
        assert_eq!(
            at_expiry(true)["finding"]["fieldProvenance"]["timestamp"],
            "observed"
        );
        assert_eq!(
            at_expiry(false)["finding"]["fieldProvenance"]["timestamp"],
            json!({"label": "observed", "confidence": "high", "source": "agent"})
        );
        let v = encoded(&finding_event(true, FindingCode::UnansweredRequest));
        assert_eq!(
            v["finding"]["fieldProvenance"]["code"]["method"],
            "transaction_match/1"
        );
    }

    #[test]
    fn capture_stats_unpolled_os_counters_are_unknown() {
        let unknown = json!({"label": "unknown", "confidence": "unknown"});
        let os = json!({"label": "observed", "confidence": "high", "source": "os"});
        let unpolled = encoded(&capture_stats_event(true, false));
        let polled = encoded(&capture_stats_event(true, true));
        for f in ["received", "dropped", "ifDropped"] {
            assert_eq!(unpolled["stats"]["fieldProvenance"][f], unknown, "{f}");
            assert_eq!(polled["stats"]["fieldProvenance"][f], os, "{f}");
        }
        assert_eq!(
            unpolled["stats"]["fieldProvenance"]["unparseableFrames"],
            "observed"
        );
    }

    // Final review: libpcap fills ps_ifdrop only on Linux; elsewhere the
    // polled 0 is a placeholder, not a count.
    #[test]
    fn if_dropped_is_unknown_where_the_os_never_reports_it() {
        let mut stats = replay_stats();
        label_capture_stats(&mut stats, true, false);
        let v = encoded(&AgentEvent::CaptureStats { stats });
        let m = &v["stats"]["fieldProvenance"];
        assert_eq!(
            m["ifDropped"],
            json!({"label": "unknown", "confidence": "unknown"})
        );
        assert_eq!(m["received"]["source"], "os");
        assert_eq!(m["dropped"]["source"], "os");
        assert_eq!(IF_DROPPED_REPORTED, cfg!(target_os = "linux"));
    }

    #[test]
    fn delivery_status_without_security_count_has_no_entry_for_it() {
        let v = encoded(&delivery_status_event(true, None));
        assert!(v.get("securityFindingsDropped").is_none());
        assert!(v["fieldProvenance"]
            .get("securityFindingsDropped")
            .is_none());
        let gaps = crate::model::provenance::uncovered(&v, COVERAGE_STRUCTURAL);
        assert!(gaps.is_empty(), "{gaps:?}");
    }

    // KAN-215 phase 4: security findings.
    fn open_security_finding() -> crate::security::model::FindingJson {
        let v: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/security-wire/security_finding.open.json"
        ))
        .unwrap();
        serde_json::from_value(v["finding"].clone()).unwrap()
    }

    fn acknowledged_security_finding(labelled: bool) -> AgentEvent {
        use crate::security::model::{ChangedBy, FindingState};
        let mut f = open_security_finding();
        f.state = FindingState::Acknowledged;
        f.state_changed_at = Some(1_765_700_040_000);
        f.state_changed_by = Some(ChangedBy {
            via: "session".into(),
            subject: Some("ops".into()),
            field_provenance: None,
        });
        AgentEvent::SecurityFinding {
            finding: if labelled { f.labelled() } else { f },
        }
    }

    #[test]
    fn security_finding_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/security_finding.json"),
            &acknowledged_security_finding(true),
            &acknowledged_security_finding(false),
            crate::security::model::FINDING_STRUCTURAL,
        );
    }

    #[test]
    // Final review: the detector writes the summary (findings.rs copies
    // `draft.summary`); the agent derives nothing from `code`.
    fn security_finding_summary_is_the_detectors_text() {
        let v = encoded(&acknowledged_security_finding(true));
        assert_eq!(
            v["finding"]["fieldProvenance"]["summary"],
            json!({"label": "inferred", "confidence": "medium", "source": "detector"})
        );
        assert_eq!(
            v["finding"]["confidence"]["fieldProvenance"]["level"],
            json!({"label": "inferred", "confidence": "medium", "source": "detector"})
        );
    }

    #[test]
    fn an_open_finding_has_no_state_changed_entries() {
        let v = encoded(&AgentEvent::SecurityFinding {
            finding: open_security_finding().labelled(),
        });
        let m = &v["finding"]["fieldProvenance"];
        assert!(m.get("stateChangedAt").is_none(), "{m}");
        assert!(m.get("stateChangedBy").is_none(), "{m}");
        assert!(crate::model::provenance::uncovered(
            &v,
            crate::security::model::FINDING_STRUCTURAL
        )
        .is_empty());
    }

    // KAN-215 phase 4: scan events.
    fn scan_job(labelled: bool) -> AgentEvent {
        let job = ScanJobJson {
            id: "sj-1765700000000-0".into(),
            method: "tcp_connect".into(),
            state: State::Failed,
            scope: "lab".into(),
            requested: vec!["192.0.2.0/28".into()],
            effective_count: 16,
            port_set: "top100".into(),
            profile: "normal".into(),
            ticket: Some("CHG-1".into()),
            client_ref: Some("ui-1".into()),
            failure: Some(ScanFailureJson {
                reason: ScanFailureReason::MethodUnavailable,
                detail: "this build has no tcp_connect probes".into(),
                field_provenance: None,
            }),
            queued_at_ms: 1_765_700_000_500,
            ended_at_ms: Some(1_765_700_000_501),
            field_provenance: None,
        };
        AgentEvent::ScanJob(if labelled { job.labelled() } else { job })
    }

    fn scan_port(
        port: u16,
        transport: ScanTransport,
        state: ScanPortState,
        evidence: &str,
    ) -> ScanPortJson {
        ScanPortJson {
            port,
            transport,
            state,
            evidence: evidence.into(),
            field_provenance: None,
        }
    }

    fn scan_result_json(ports: Vec<ScanPortJson>) -> ScanResultJson {
        ScanResultJson {
            job_id: "sj-1765700000000-0".into(),
            host: "192.0.2.7".into(),
            ports,
            at: 1_765_700_001_000,
            field_provenance: None,
        }
    }

    fn scan_result(labelled: bool) -> AgentEvent {
        let r = scan_result_json(vec![
            scan_port(22, ScanTransport::Tcp, ScanPortState::Open, "connected"),
            scan_port(53, ScanTransport::Udp, ScanPortState::Unknown, "no_reply"),
        ]);
        AgentEvent::ScanResult(if labelled { r.labelled() } else { r })
    }

    fn scan_change(labelled: bool) -> AgentEvent {
        let c = ScanChangeJson {
            kind: ScanChangeKind::PortOpened,
            job_id: "sj-1765700000000-0".into(),
            host: "192.0.2.7".into(),
            port: Some(22),
            before: Some("closed".into()),
            after: Some("open".into()),
            at: 1_765_700_001_000,
            field_provenance: None,
        };
        AgentEvent::ScanChange(if labelled { c.labelled() } else { c })
    }

    #[test]
    fn scan_job_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/scan_job.json"),
            &scan_job(true),
            &scan_job(false),
            SCAN_STRUCTURAL,
        );
    }

    #[test]
    fn scan_result_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/scan_result.json"),
            &scan_result(true),
            &scan_result(false),
            SCAN_STRUCTURAL,
        );
    }

    #[test]
    fn scan_change_fixture() {
        check_fixture(
            include_str!("../tests/fixtures/provenance/scan_change.json"),
            &scan_change(true),
            &scan_change(false),
            SCAN_STRUCTURAL,
        );
    }

    #[test]
    fn scan_result_with_no_ports_labels_the_empty_array() {
        let v = encoded(&AgentEvent::ScanResult(scan_result_json(vec![]).labelled()));
        assert_eq!(
            v["fieldProvenance"]["ports"],
            json!({"label": "observed", "confidence": "high", "source": "agent"})
        );
    }

    // `requested` and `clientRef` are request echoes, structural on every
    // event (docs/data-model.md).
    #[test]
    fn scan_job_request_echoes_are_structural() {
        let v = encoded(&scan_job(true));
        assert!(v["fieldProvenance"].get("requested").is_none());
        assert!(v["fieldProvenance"].get("clientRef").is_none());
        assert!(SCAN_STRUCTURAL.contains(&"requested") && SCAN_STRUCTURAL.contains(&"clientRef"));
    }

    #[test]
    fn scan_job_effective_count_is_calculated_from_the_request() {
        let v = encoded(&scan_job(true));
        assert_eq!(
            v["fieldProvenance"]["effectiveCount"],
            json!({"label": "calculated", "confidence": "high", "method": "scan_scope/1", "from": ["requested", "scope"]})
        );
    }
}

/// First-line handshake, separate from normal controls. Never log this message.
#[derive(serde::Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum AuthenticateMessage {
    #[serde(rename = "authenticate")]
    Authenticate { token: String },
    /// KAN-448: a feed client's opening line: 32 random bytes as 64
    /// lowercase hex characters.
    #[serde(rename = "feed_hello")]
    FeedHello { nonce: String },
}
/// KAN-448: the agent's answer to `feed_hello`: its own nonce and its proof
/// that it holds the feed token.
#[derive(serde::Serialize)]
#[serde(tag = "type")]
pub enum FeedChallengeMessage {
    #[serde(rename = "feed_challenge")]
    FeedChallenge { nonce: String, proof: String },
}
/// KAN-448: the feed client's proof, its second and last handshake line.
#[derive(serde::Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum FeedProofMessage {
    #[serde(rename = "feed_proof")]
    FeedProof { proof: String },
}
#[derive(serde::Serialize)]
#[serde(tag = "type")]
pub enum AuthenticatedMessage {
    #[serde(rename = "authenticated")]
    Authenticated,
}
/// KAN-447: the read-only feed connection's acknowledgement.
#[derive(serde::Serialize)]
#[serde(tag = "type")]
pub enum FeedAuthenticatedMessage {
    #[serde(rename = "authenticated", rename_all = "camelCase")]
    Authenticated { role: FeedRole, agent_start_ms: u64 },
}
#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedRole {
    Feed,
}

/// KAN-129 Task 3: `get_tcp_samples` decoding limits (plan A3) and the
/// `tcp_samples` reply's encoding and size bound (plan A1).
#[cfg(test)]
mod tcp_samples_tests {
    use super::*;
    use crate::tcp_samples::{SampleLabel, HEAD_SAMPLES, LABEL_TEXT_BYTES, MAX_LABELS_PER_RING};
    use serde_json::{json, Value};

    const RID: &str = "0123456789abcdef0123456789abcdef";
    const CID: &str = "Tcp-192.168.1.10:51000-93.184.216.34:443";

    fn decode(value: Value) -> Option<TcpSamplesRequest> {
        match classify_control_line(&value.to_string()) {
            ControlLine::Message(ControlMessage::GetTcpSamples(request)) => Some(request),
            ControlLine::Message(other) => panic!("decoded as {other:?}"),
            ControlLine::Ignored => None,
            ControlLine::NotJson => panic!("not json"),
        }
    }

    fn request(extra: Value) -> Value {
        let mut message =
            json!({ "type": "get_tcp_samples", "requestId": RID, "connectionId": CID });
        message
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        message
    }

    #[test]
    fn decodes_a_minimal_request_with_defaults() {
        assert_eq!(
            decode(request(json!({}))),
            Some(TcpSamplesRequest {
                request_id: RID.into(),
                connection_id: CID.into(),
                generation: None,
                from_index: 0,
            })
        );
        let full = decode(request(
            json!({ "generation": "00000000feedbeef:7", "fromIndex": 9, "extra": 1 }),
        ))
        .unwrap();
        assert_eq!(
            (full.generation.as_deref(), full.from_index),
            (Some("00000000feedbeef:7"), 9)
        );
    }

    #[test]
    fn request_id_must_be_exactly_32_lowercase_hex() {
        assert!(
            decode(request(json!({ "requestId": &RID[..31] }))).is_none(),
            "31"
        );
        assert!(decode(request(json!({ "requestId": RID }))).is_some(), "32");
        assert!(
            decode(request(json!({ "requestId": format!("{RID}0") }))).is_none(),
            "33"
        );
        assert!(
            decode(request(json!({ "requestId": RID.to_uppercase() }))).is_none(),
            "upper"
        );
        assert!(
            decode(request(json!({ "requestId": format!("{}g", &RID[..31]) }))).is_none(),
            "non-hex"
        );
        assert!(
            decode(request(json!({ "requestId": 5 }))).is_none(),
            "number"
        );
    }

    #[test]
    fn connection_id_must_be_1_to_384_bytes() {
        assert!(
            decode(request(json!({ "connectionId": "" }))).is_none(),
            "empty"
        );
        assert!(
            decode(request(json!({ "connectionId": "x" }))).is_some(),
            "1"
        );
        // Multi-byte UTF-8: 128 three-byte characters are 384 bytes.
        assert!(
            decode(request(json!({ "connectionId": "€".repeat(128) }))).is_some(),
            "384"
        );
        assert!(
            decode(request(
                json!({ "connectionId": format!("{}x", "€".repeat(128)) })
            ))
            .is_none(),
            "385"
        );
        assert!(
            decode(request(json!({ "connectionId": "x".repeat(384) }))).is_some(),
            "384 ascii"
        );
        assert!(
            decode(request(json!({ "connectionId": "x".repeat(385) }))).is_none(),
            "385 ascii"
        );
    }

    #[test]
    fn a_malformed_generation_still_decodes_so_it_can_be_answered_stale() {
        for generation in [
            format!("{:016x}:{}", 1, u64::MAX),
            format!("{:016x}:18446744073709551616", 1),
            "nothex".into(),
            "".into(),
        ] {
            let decoded = decode(request(json!({ "generation": generation }))).expect("decodes");
            assert_eq!(decoded.generation.as_deref(), Some(generation.as_str()));
        }
        assert!(
            decode(request(json!({ "fromIndex": -1 }))).is_none(),
            "negative fromIndex"
        );
        assert!(
            decode(request(json!({ "fromIndex": 1.5 }))).is_none(),
            "fractional fromIndex"
        );
    }

    fn sample(t_us: u64, outbound: bool, seq: u32, ack: u32) -> TcpSample {
        let mut s = TcpSample::default();
        s.t_us = t_us;
        s.seq = seq;
        s.ack = ack;
        s.flags = flag::ACK;
        s.mark = if outbound { mark::OUTBOUND } else { 0 };
        s
    }

    fn ring_view(first_index: u64, next_index: u64, samples: Vec<TcpSample>) -> RingView {
        RingView {
            generation: (0xfeed_beef, 3),
            first_index,
            start_index: first_index,
            next_index,
            handshake_seen: true,
            window_scale: Some((7, 8)),
            seq_base: (1000, 5000),
            relative_to_isn: true,
            samples,
            head_start_index: 0,
            head: Vec::new(),
            labels: Vec::new(),
        }
    }

    fn req(generation: Option<&str>, from_index: u64) -> TcpSamplesRequest {
        TcpSamplesRequest {
            request_id: RID.into(),
            connection_id: CID.into(),
            generation: generation.map(Into::into),
            from_index,
        }
    }

    /// Inverse of the encoding, for round-trip checks: absolute
    /// timestamps and raw sequence numbers back from the JSON.
    fn decode_samples(reply: &Value) -> Vec<TcpSample> {
        decode_columns(reply, &reply["samples"])
    }

    fn decode_columns(reply: &Value, s: &Value) -> Vec<TcpSample> {
        let col = |name: &str| -> Vec<i128> {
            s[name]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| {
                    v.as_i64()
                        .map(i128::from)
                        .or(v.as_u64().map(i128::from))
                        .unwrap()
                })
                .collect()
        };
        let (out_base, in_base) = (
            reply["seqBase"]["outbound"].as_u64().unwrap() as u32,
            reply["seqBase"]["inbound"].as_u64().unwrap() as u32,
        );
        let (t, seq, ack, win, len, flags, marks, rtt) = (
            col("tUs"),
            col("seq"),
            col("ack"),
            col("win"),
            col("len"),
            col("flags"),
            col("mark"),
            col("rttUs"),
        );
        let mut at: i128 = 0;
        (0..t.len())
            .map(|i| {
                at = if i == 0 { t[0] } else { at + t[i] };
                let mut out = TcpSample::default();
                out.t_us = at as u64;
                out.mark = marks[i] as u8;
                out.flags = flags[i] as u8;
                let outbound = out.mark & mark::OUTBOUND != 0;
                let (own, other) = if outbound {
                    (out_base, in_base)
                } else {
                    (in_base, out_base)
                };
                out.seq = (seq[i] as u32).wrapping_add(own);
                out.ack = if out.flags & flag::ACK != 0 {
                    (ack[i] as u32).wrapping_add(other)
                } else {
                    0
                };
                out.win = win[i] as u32;
                out.len = len[i] as u16;
                out.rtt_us = rtt[i] as u32;
                out
            })
            .collect()
    }

    fn encode(reply: TcpSamplesJson) -> String {
        encode_tcp_samples_reply(reply, TCP_SAMPLES_MAX_LINE_BYTES).expect("fits")
    }

    #[test]
    fn type_is_the_first_key_and_request_id_the_second() {
        for view in [
            None,
            Some(ring_view(0, 1, vec![sample(5, true, 1000, 5000)])),
        ] {
            let line = encode(tcp_samples_reply(&req(None, 0), view));
            assert!(
                line.starts_with(&format!(
                    "{{\"type\":\"tcp_samples\",\"requestId\":\"{RID}\","
                )),
                "{line}"
            );
            assert!(line.ends_with('\n') && !line[..line.len() - 1].contains('\n'));
        }
    }

    #[test]
    fn found_reply_carries_the_page_and_spec_fields() {
        let view = ring_view(
            10,
            13,
            vec![
                sample(1_000_000, true, 1000, 5000),
                sample(1_000_100, false, 5001, 1449),
                sample(1_000_050, true, 1449, 5002),
            ],
        );
        let reply: Value = serde_json::from_str(&encode(tcp_samples_reply(
            &req(Some("00000000feedbeef:3"), 10),
            Some(view),
        )))
        .unwrap();
        assert_eq!(reply["found"], true);
        assert_eq!(reply["stale"], false);
        assert_eq!(reply["connectionId"], CID);
        assert_eq!(reply["generation"], "00000000feedbeef:3");
        assert_eq!(reply["handshakeSeen"], true);
        assert_eq!(reply["windowScale"], json!({ "local": 7, "remote": 8 }));
        assert_eq!(
            reply["seqBase"],
            json!({ "outbound": 1000, "inbound": 5000 })
        );
        assert_eq!(reply["relativeTo"], "isn");
        assert_eq!(
            (reply["firstIndex"].as_u64(), reply["nextIndex"].as_u64()),
            (Some(10), Some(13))
        );
        assert_eq!(
            (reply["more"].as_bool(), reply["droppedOlder"].as_u64()),
            (Some(false), Some(0))
        );
        assert_eq!(
            reply["samples"]["tUs"],
            json!([1_000_000, 100, -50]),
            "signed deltas"
        );
        assert_eq!(reply["samples"]["seq"], json!([0, 1, 449]));
        assert_eq!(reply["samples"]["ack"], json!([0, 449, 2]));
        assert!(reply.get("handshakeRttUs").is_none() && reply.get("busy").is_none());
    }

    #[test]
    fn raw_windows_and_a_midstream_join_are_explicit() {
        let mut view = ring_view(0, 0, vec![]);
        view.window_scale = None;
        view.relative_to_isn = false;
        let reply: Value =
            serde_json::from_str(&encode(tcp_samples_reply(&req(None, 0), Some(view)))).unwrap();
        assert_eq!(reply["windowScale"], Value::Null);
        assert_eq!(reply["relativeTo"], "firstSeen");
    }

    #[test]
    fn absent_cases_carry_no_samples() {
        let not_found: Value =
            serde_json::from_str(&encode(tcp_samples_reply(&req(None, 0), None))).unwrap();
        assert_eq!(
            not_found,
            json!({ "type": "tcp_samples", "requestId": RID, "connectionId": CID, "found": false, "stale": false })
        );

        for generation in [
            "00000000feedbeef:4",
            "00000000FEEDBEEF:3",
            "feedbeef:3",
            "00000000feedbeef:03",
            "x",
        ] {
            let stale: Value = serde_json::from_str(&encode(tcp_samples_reply(
                &req(Some(generation), 0),
                Some(ring_view(0, 1, vec![sample(1, true, 1000, 0)])),
            )))
            .unwrap();
            assert_eq!(
                stale,
                json!({ "type": "tcp_samples", "requestId": RID, "connectionId": CID, "found": true, "stale": true, "generation": "00000000feedbeef:3" }),
                "{generation}"
            );
        }
    }

    #[test]
    fn connection_id_is_echoed_byte_for_byte() {
        let odd = "Tcp-\u{2028}\"\\<x>\u{0}€";
        let mut request = req(None, 0);
        request.connection_id = odd.into();
        let reply: Value =
            serde_json::from_str(&encode(tcp_samples_reply(&request, None))).unwrap();
        assert_eq!(reply["connectionId"].as_str(), Some(odd));
    }

    #[test]
    fn paging_fields_follow_plan_a1() {
        // fromIndex before firstIndex: overwritten history is counted.
        let reply: Value = serde_json::from_str(&encode(tcp_samples_reply(
            &req(None, 4),
            Some(ring_view(10, 20, vec![sample(1, true, 1000, 0); 3])),
        )))
        .unwrap();
        assert_eq!(
            (
                reply["nextIndex"].as_u64(),
                reply["more"].as_bool(),
                reply["droppedOlder"].as_u64()
            ),
            (Some(13), Some(true), Some(6))
        );
        // fromIndex past the write index: empty, not more, nextIndex = write index.
        let mut past = ring_view(10, 20, vec![]);
        past.start_index = 20;
        let reply: Value =
            serde_json::from_str(&encode(tcp_samples_reply(&req(None, 99), Some(past)))).unwrap();
        assert_eq!(
            (
                reply["nextIndex"].as_u64(),
                reply["more"].as_bool(),
                reply["droppedOlder"].as_u64()
            ),
            (Some(20), Some(false), Some(0))
        );
        assert_eq!(reply["samples"]["tUs"], json!([]));
    }

    /// Plan A1's bound: a full page with every column at its maximum,
    /// `mark` at 255, alternating huge signed deltas and a timestamp above
    /// 2^53 − 1 stays within the line ceiling and decodes back.
    #[test]
    fn a_full_page_at_every_maximum_fits_and_round_trips() {
        let cap = (1u64 << 53) - 1;
        let samples: Vec<TcpSample> = (0..TCP_SAMPLES_MAX_PER_REPLY)
            .map(|i| {
                let mut s = TcpSample::default();
                s.t_us = match i % 3 {
                    0 => 0,
                    1 => u64::MAX,
                    _ => cap - 1,
                };
                s.mark = 255;
                s.flags = 255;
                s.seq = 999; // outbound base 1000: relative u32::MAX
                s.ack = 4999; // inbound base 5000: relative u32::MAX
                s.win = u32::MAX;
                s.len = u16::MAX;
                s.rtt_us = u32::MAX;
                s
            })
            .collect();
        let mut view = ring_view(u64::MAX - 10_000, u64::MAX - 1, samples.clone());
        view.generation = (u64::MAX, u64::MAX);
        let mut request = req(
            Some(&render_generation((u64::MAX, u64::MAX))),
            u64::MAX - 10_000,
        );
        request.connection_id = "\u{0}".repeat(TCP_SAMPLES_MAX_CONNECTION_ID_BYTES);
        let line = encode_tcp_samples_reply(
            tcp_samples_reply(&request, Some(view)),
            TCP_SAMPLES_MAX_LINE_BYTES,
        )
        .expect("a full page at every maximum fits the ceiling");
        assert!(
            line.len() <= TCP_SAMPLES_MAX_LINE_BYTES,
            "{} bytes",
            line.len()
        );

        let reply: Value = serde_json::from_str(&line).unwrap();
        let expected: Vec<TcpSample> = samples
            .iter()
            .map(|s| {
                let mut s = *s;
                s.t_us = s.t_us.min(cap);
                s
            })
            .collect();
        assert_eq!(decode_samples(&reply), expected);
        for v in reply["samples"]["tUs"].as_array().unwrap() {
            assert!(v.as_i64().is_some_and(|n| n.unsigned_abs() <= cap), "{v}");
        }
    }

    #[test]
    fn a_line_over_the_ceiling_is_not_returned() {
        let view = ring_view(0, 2, vec![sample(1, true, 1000, 0); 2]);
        let line = encode(tcp_samples_reply(&req(None, 0), Some(view.clone())));
        assert_eq!(
            encode_tcp_samples_reply(
                tcp_samples_reply(&req(None, 0), Some(view.clone())),
                line.len()
            ),
            Some(line.clone())
        );
        assert_eq!(
            encode_tcp_samples_reply(tcp_samples_reply(&req(None, 0), Some(view)), line.len() - 1),
            None
        );
    }

    // ---- KAN-130 Task 2: head and labels ----

    fn label(index: u64, kind: LabelKind, text: &str) -> SampleLabel {
        SampleLabel::new(index, kind, text)
    }

    #[test]
    fn a_page_without_a_head_has_no_head_key_and_an_empty_label_list() {
        let view = ring_view(0, 2, vec![sample(1, true, 1000, 0); 2]);
        let reply: Value =
            serde_json::from_str(&encode(tcp_samples_reply(&req(None, 0), Some(view)))).unwrap();
        assert!(reply.get("head").is_none(), "{reply}");
        assert_eq!(reply["labels"], json!([]));
    }

    #[test]
    fn the_head_is_encoded_like_samples_from_its_first_index() {
        let mut view = ring_view(5000, 9000, vec![sample(900, true, 1500, 5100)]);
        view.start_index = 5000;
        view.head_start_index = 2;
        view.head = vec![
            sample(100, true, 1001, 5001),
            sample(130, false, 5001, 1002),
        ];
        let reply: Value = serde_json::from_str(&encode(tcp_samples_reply(
            &req(None, 2),
            Some(view.clone()),
        )))
        .unwrap();
        assert_eq!(reply["head"]["firstIndex"], json!(2));
        assert_eq!(reply["head"]["tUs"], json!([100, 30]));
        assert_eq!(
            reply["head"]["seq"],
            json!([1, 1]),
            "relative to each sender's base"
        );
        assert_eq!(decode_columns(&reply, &reply["head"]), view.head);
        assert_eq!(decode_samples(&reply), view.samples, "samples unchanged");
    }

    #[test]
    fn labels_are_index_kind_text_triples_in_order() {
        let mut view = ring_view(0, 6, vec![sample(1, true, 1000, 0); 6]);
        view.labels = vec![
            label(
                1,
                LabelKind::TlsClientHello,
                "ClientHello (SNI: example.com)",
            ),
            label(2, LabelKind::TlsServerHello, "ServerHello"),
            label(4, LabelKind::HttpRequest, "HTTP GET /x"),
            label(5, LabelKind::HttpResponse, "HTTP 200 OK"),
        ];
        let reply: Value =
            serde_json::from_str(&encode(tcp_samples_reply(&req(None, 0), Some(view)))).unwrap();
        assert_eq!(
            reply["labels"],
            json!([
                [1, "tls_client_hello", "ClientHello (SNI: example.com)"],
                [2, "tls_server_hello", "ServerHello"],
                [4, "http_request", "HTTP GET /x"],
                [5, "http_response", "HTTP 200 OK"],
            ])
        );
    }

    #[test]
    fn a_stale_or_missing_ring_carries_no_head_or_labels() {
        let reply: Value =
            serde_json::from_str(&encode(tcp_samples_reply(&req(None, 0), None))).unwrap();
        assert!(reply.get("labels").is_none() && reply.get("head").is_none());
        let view = ring_view(0, 1, vec![sample(1, true, 1000, 0)]);
        let stale: Value =
            serde_json::from_str(&encode(tcp_samples_reply(&req(Some("0:0"), 0), Some(view))))
                .unwrap();
        assert!(stale.get("labels").is_none() && stale.get("head").is_none());
    }

    /// KAN-130 plan Task 2's bound: plan A1's maximal page, plus a maximal
    /// head and 32 labels at 20-digit indices whose text needs escaping in
    /// every byte, still fits the line ceiling.
    /// Plan A1's maximal page plus a maximal head and 32 labels at 20-digit
    /// indices whose text needs escaping in every byte.
    fn maximal_reply() -> TcpSamplesJson {
        let cap = (1u64 << 53) - 1;
        let maxed = |i: usize| {
            let mut s = TcpSample::default();
            s.t_us = match i % 3 {
                0 => 0,
                1 => u64::MAX,
                _ => cap - 1,
            };
            s.mark = 255;
            s.flags = 255;
            s.seq = 999;
            s.ack = 4999;
            s.win = u32::MAX;
            s.len = u16::MAX;
            s.rtt_us = u32::MAX;
            s
        };
        let mut view = ring_view(
            u64::MAX - 10_000,
            u64::MAX - 1,
            (0..TCP_SAMPLES_MAX_PER_REPLY).map(maxed).collect(),
        );
        view.generation = (u64::MAX, u64::MAX);
        view.head_start_index = u64::MAX;
        view.head = (0..HEAD_SAMPLES).map(maxed).collect();
        let text = "\\".repeat(LABEL_TEXT_BYTES);
        view.labels = (0..MAX_LABELS_PER_RING as u64)
            .map(|i| label(u64::MAX - i, LabelKind::TlsClientHello, &text))
            .collect();
        assert!(view
            .labels
            .iter()
            .all(|l| l.text().len() == LABEL_TEXT_BYTES));
        let mut request = req(
            Some(&render_generation((u64::MAX, u64::MAX))),
            u64::MAX - 10_000,
        );
        request.connection_id = "\u{0}".repeat(TCP_SAMPLES_MAX_CONNECTION_ID_BYTES);
        tcp_samples_reply(&request, Some(view))
    }

    #[test]
    fn a_full_page_with_a_maximal_head_and_labels_fits() {
        let line = encode_tcp_samples_reply(maximal_reply(), TCP_SAMPLES_MAX_LINE_BYTES)
            .expect("a maximal page, head and label set fits the ceiling");
        assert!(line.len() <= TCP_SAMPLES_MAX_LINE_BYTES);
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            reply["labels"].as_array().unwrap().len(),
            MAX_LABELS_PER_RING
        );
        assert_eq!(reply["head"]["tUs"].as_array().unwrap().len(), HEAD_SAMPLES);
    }

    // ---- KAN-215: fieldProvenance ----

    fn provenance_reply(on: bool) -> TcpSamplesJson {
        let mut view = ring_view(
            10,
            12,
            vec![
                sample(1_000_000, true, 1000, 5000),
                sample(1_000_100, false, 5001, 1449),
            ],
        );
        view.window_scale = None;
        view.head_start_index = 0;
        view.head = vec![sample(900_000, true, 999, 4999)];
        view.labels = vec![
            label(10, LabelKind::TlsClientHello, "example.com"),
            label(11, LabelKind::TlsServerHello, "TLS 1.3"),
        ];
        let mut reply = tcp_samples_reply(&req(None, 10), Some(view));
        if on {
            label_tcp_samples(&mut reply);
        }
        reply
    }

    fn line_value(reply: TcpSamplesJson) -> Value {
        serde_json::from_str(&encode(reply)).unwrap()
    }

    #[test]
    fn tcp_samples_fixture() {
        use crate::model::provenance::{stripped, uncovered};
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/provenance/tcp_samples.json"
        ))
        .unwrap();
        assert_eq!(line_value(provenance_reply(true)), fixture);
        let off = encode(provenance_reply(false));
        assert!(!off.contains("fieldProvenance"));
        assert_eq!(
            serde_json::from_str::<Value>(&off).unwrap(),
            stripped(&fixture)
        );
        let gaps = uncovered(&fixture, TCP_SAMPLES_STRUCTURAL);
        assert!(gaps.is_empty(), "{gaps:?}");
    }

    /// Review focus 2: the worst-case page with every map keeps the relay's
    /// framing and fits the ceiling.
    #[test]
    fn tcp_samples_with_provenance_keeps_type_and_request_id_first_and_fits() {
        let mut reply = maximal_reply();
        reply.page.as_mut().unwrap().window_scale = None;
        label_tcp_samples(&mut reply);
        let line = encode_tcp_samples_reply(reply, TCP_SAMPLES_MAX_LINE_BYTES)
            .expect("a maximal labelled page fits the ceiling");
        assert!(line.starts_with("{\"type\":\"tcp_samples\",\"requestId\":"));
        assert!(
            line.len() <= TCP_SAMPLES_MAX_LINE_BYTES,
            "{} bytes",
            line.len()
        );
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            v["fieldProvenance"]["windowScale"],
            json!({"label": "unknown", "confidence": "unknown"})
        );
        assert!(line.trim_end().ends_with('}'));
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert!(keys.contains(&&"fieldProvenance".to_string()));
    }

    #[test]
    fn tcp_samples_not_found_labels_found_and_stale_only() {
        let agent = json!({"label": "observed", "confidence": "high", "source": "agent"});
        let mut missing = tcp_samples_reply(&req(None, 0), None);
        label_tcp_samples(&mut missing);
        let view = ring_view(0, 1, vec![sample(1, true, 1000, 0)]);
        let mut stale = tcp_samples_reply(&req(Some("0:0"), 0), Some(view));
        label_tcp_samples(&mut stale);
        for reply in [missing, stale] {
            let v = line_value(reply);
            assert_eq!(
                v["fieldProvenance"],
                json!({"found": agent, "stale": agent})
            );
            let gaps = crate::model::provenance::uncovered(&v, TCP_SAMPLES_STRUCTURAL);
            assert!(gaps.is_empty(), "{gaps:?}");
        }
    }
}

#[cfg(test)]
mod stream_tests {
    use super::*;
    use serde_json::json;

    // KAN-110 Task 3b: get_stream / stream_data.

    const SID: &str = "0123456789abcdef0123456789abcdef";

    fn get_stream(extra: serde_json::Value) -> serde_json::Value {
        let mut m = json!({
            "type": "get_stream", "requestId": SID, "connectionId": "Tcp-10.0.0.1:40000-93.184.216.34:80",
            "c2s": { "offset": 0 }, "s2c": { "offset": 0 }, "relayPort": 3000,
        });
        for (k, v) in extra.as_object().unwrap() {
            m[k] = v.clone();
        }
        m
    }

    fn stream_request(m: &serde_json::Value) -> Option<StreamRequest> {
        match classify_control_line(&m.to_string()) {
            ControlLine::Message(ControlMessage::GetStream(r)) => Some(r),
            _ => None,
        }
    }

    #[test]
    fn get_stream_decodes_every_field() {
        let r = stream_request(&get_stream(json!({
            "generation": "4be1a07c9d22f310:17", "c2s": { "offset": 412 }, "s2c": { "offset": 262144 }, "turnsFrom": 4096,
        })))
        .expect("decodes");
        assert_eq!(
            r,
            StreamRequest {
                request_id: SID.into(),
                connection_id: "Tcp-10.0.0.1:40000-93.184.216.34:80".into(),
                generation: Some((0x4be1_a07c_9d22_f310, 17)),
                c2s_offset: 412,
                s2c_offset: 262_144,
                turns_from: 4096,
                relay_port: Some(3000),
            }
        );
        let first = stream_request(&get_stream(json!({ "generation": null }))).unwrap();
        assert_eq!((first.generation, first.turns_from), (None, 0));
    }

    #[test]
    fn get_stream_reads_a_bad_relay_port_as_none_rather_than_ignoring_the_request() {
        for port in [
            json!(null),
            json!("3000"),
            json!(-1),
            json!(0),
            json!(65536),
            json!(3000.5),
            json!([3000]),
        ] {
            let r = stream_request(&get_stream(json!({ "relayPort": port })))
                .unwrap_or_else(|| panic!("{port} dropped"));
            assert_eq!(r.relay_port, None, "{port}");
        }
        let mut missing = get_stream(json!({}));
        missing.as_object_mut().unwrap().remove("relayPort");
        assert_eq!(stream_request(&missing).unwrap().relay_port, None);
        assert_eq!(
            stream_request(&get_stream(json!({ "relayPort": 65535 })))
                .unwrap()
                .relay_port,
            Some(65535)
        );
    }

    #[test]
    fn get_stream_outside_its_limits_is_ignored() {
        let long = format!("Tcp-{}", "1".repeat(STREAM_MAX_CONNECTION_ID_BYTES - 3));
        assert!(stream_request(&get_stream(
            json!({ "connectionId": long[..STREAM_MAX_CONNECTION_ID_BYTES].to_string() })
        ))
        .is_some());
        for bad in [
            json!({ "requestId": "0123456789ABCDEF0123456789abcdef" }),
            json!({ "requestId": "0123" }),
            json!({ "connectionId": "" }),
            json!({ "connectionId": long }),
            // 43 three-byte characters: 129 bytes, though 43 characters.
            json!({ "connectionId": "€".repeat(43) }),
            json!({ "c2s": { "offset": 262_145 } }),
            json!({ "s2c": { "offset": -1 } }),
            json!({ "c2s": {} }),
            json!({ "turnsFrom": 4097 }),
            json!({ "generation": "4BE1A07C9D22F310:17" }),
            json!({ "generation": "4be1a07c9d22f31:17" }),
            json!({ "generation": "4be1a07c9d22f310:017" }),
            json!({ "generation": "4be1a07c9d22f310:+1" }),
            json!({ "generation": "4be1a07c9d22f310:18446744073709551616" }),
            json!({ "generation": "4be1a07c9d22f310" }),
            json!({ "generation": 17 }),
        ] {
            assert!(
                stream_request(&get_stream(bad.clone())).is_none(),
                "{bad} decoded"
            );
        }
    }

    #[test]
    fn a_generation_parses_back_from_exactly_what_render_generation_wrote() {
        for g in [(0, 0), (0x4be1_a07c_9d22_f310, 17), (u64::MAX, u64::MAX)] {
            let text = render_generation(g);
            assert!(text.len() <= STREAM_MAX_GENERATION_CHARS);
            assert_eq!(parse_generation(&text), Some(g));
        }
    }

    #[test]
    fn stream_data_serializes_camel_case_with_its_type_tag() {
        let data = StreamDataJson {
            kind: "stream_data",
            request_id: SID,
            connection_id: "c",
            enabled: true,
            found: true,
            stale: false,
            generation: Some(render_generation((1, 2))),
            flow_start_captured: true,
            closed: false,
            client_is_local: Some(true),
            directions: StreamDirectionsJson {
                client_to_server: StreamPageJson {
                    gaps: vec![StreamGapJson {
                        at: 9,
                        missing: 4,
                        reason: "snaplen_likely",
                    }],
                    redacted_ranges: vec![StreamMaskJson {
                        start: 1,
                        len: 2,
                        reason: "credential",
                    }],
                    data_base64: "QUI=",
                    stopped_reason: Some("store_cap"),
                    ..StreamPageJson::empty()
                },
                server_to_client: StreamPageJson::empty(),
            },
            turns_from: 0,
            turns_next: None,
            last_turn: Some(StreamLastTurnJson {
                index: 0,
                turn: StreamTurnJson {
                    dir: "c2s",
                    start: 0,
                    len: 2,
                    first_seen_ms: 5,
                },
            }),
            turns: vec![StreamTurnJson {
                dir: "c2s",
                start: 0,
                len: 2,
                first_seen_ms: 5,
            }],
            busy: None,
            unavailable: None,
        };
        let v: serde_json::Value = serde_json::to_value(&data).unwrap();
        assert_eq!(v["type"], "stream_data");
        assert_eq!(v["requestId"], SID);
        assert_eq!(v["clientIsLocal"], true);
        assert_eq!(
            v["lastTurn"],
            json!({ "index": 0, "dir": "c2s", "start": 0, "len": 2, "firstSeenMs": 5 })
        );
        let c2s = &v["directions"]["clientToServer"];
        assert_eq!(c2s["dataBase64"], "QUI=");
        assert_eq!(c2s["stoppedReason"], "store_cap");
        assert_eq!(
            c2s["gaps"],
            json!([{ "at": 9, "missing": 4, "reason": "snaplen_likely" }])
        );
        assert_eq!(
            c2s["redactedRanges"],
            json!([{ "start": 1, "len": 2, "reason": "credential" }])
        );
        for k in [
            "nextOffset",
            "storedBytes",
            "seenBytes",
            "conflictingOverlapBytes",
            "tlsFrom",
        ] {
            assert!(c2s.get(k).is_some(), "{k}");
        }
        assert!(v.get("busy").is_none() && v.get("unavailable").is_none());
    }
}

#[cfg(test)]
mod measurement_tests {
    use super::*;
    use serde_json::{json, Value};

    // KAN-226 Task 5: measurement controls and events. Each JSON example
    // here is the one in docs/wire-protocol.md.

    #[test]
    fn measurement_controls_parse_from_their_documented_examples() {
        match decode_control(
            r#"{"type":"start_measurement","kind":"traceroute","target":"192.0.2.7","params":{},"deadlineMs":20000,"clientRef":"ui-1"}"#,
        ) {
            Some(ControlMessage::StartMeasurement {
                kind,
                target,
                params,
                deadline_ms,
                client_ref,
            }) => {
                assert_eq!(kind, "traceroute");
                assert_eq!(target, "192.0.2.7");
                assert_eq!(params, json!({}));
                assert_eq!(deadline_ms, Some(20_000));
                assert_eq!(client_ref.as_deref(), Some("ui-1"));
            }
            other => panic!("{other:?}"),
        }
        // params, deadlineMs and clientRef are optional.
        match decode_control(
            r#"{"type":"start_measurement","kind":"traceroute","target":"192.0.2.7"}"#,
        ) {
            Some(ControlMessage::StartMeasurement {
                params,
                deadline_ms: None,
                client_ref: None,
                ..
            }) => assert_eq!(params, json!({}), "a missing params is an empty object"),
            other => panic!("{other:?}"),
        }
        match decode_control(r#"{"type":"cancel_measurement","id":"ms-1765700000000-0"}"#) {
            Some(ControlMessage::CancelMeasurement { id }) => assert_eq!(id, "ms-1765700000000-0"),
            other => panic!("{other:?}"),
        }
        match decode_control(r#"{"type":"list_measurements","since":1765700000000,"limit":50}"#) {
            Some(ControlMessage::ListMeasurements { since, limit }) => {
                assert_eq!(since, Some(1_765_700_000_000));
                assert_eq!(limit, Some(50));
            }
            other => panic!("{other:?}"),
        }
        match decode_control(r#"{"type":"list_measurements"}"#) {
            Some(ControlMessage::ListMeasurements {
                since: None,
                limit: None,
            }) => {}
            other => panic!("{other:?}"),
        }
        match decode_control(r#"{"type":"get_measurement","id":"ms-1765700000000-0"}"#) {
            Some(ControlMessage::GetMeasurement { id }) => assert_eq!(id, "ms-1765700000000-0"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn measurement_events_serialize_to_their_documented_examples() {
        use crate::measurement::{Failure, FailureReason, Sample, SessionId, State};
        let id = || SessionId("ms-1765700000000-0".into());
        let line = |e: AgentEvent| serde_json::from_str::<Value>(&encode_event(&e)).unwrap();

        assert_eq!(
            line(AgentEvent::MeasurementState {
                id: id(),
                kind: "traceroute",
                state: State::Running,
                failure: None,
                client_ref: Some("ui-1".into()),
            }),
            json!({"type":"measurement_state","id":"ms-1765700000000-0","kind":"traceroute","state":"running","clientRef":"ui-1"})
        );
        assert_eq!(
            line(AgentEvent::MeasurementState {
                id: id(),
                kind: "traceroute",
                state: State::Failed,
                failure: Some(Failure::new(FailureReason::LocalError, "queue full")),
                client_ref: None,
            }),
            json!({"type":"measurement_state","id":"ms-1765700000000-0","kind":"traceroute","state":"failed","failure":{"reason":"local_error","detail":"queue full"}})
        );
        assert_eq!(
            line(AgentEvent::MeasurementSample {
                id: id(),
                sample: Sample {
                    seq: 0,
                    at_ms: 1_765_700_000_120,
                    value: json!({"hop":1,"attempt":1,"address":"192.0.2.1","rttUs":812}),
                },
            }),
            json!({"type":"measurement_sample","id":"ms-1765700000000-0","sample":{"seq":0,"atMs":1765700000120u64,"value":{"hop":1,"attempt":1,"address":"192.0.2.1","rttUs":812}}})
        );
        assert_eq!(
            line(AgentEvent::MeasurementSummary {
                id: id(),
                summary: json!({"reachedTarget":true,"hops":3}),
            }),
            json!({"type":"measurement_summary","id":"ms-1765700000000-0","summary":{"reachedTarget":true,"hops":3}})
        );
        assert_eq!(
            line(AgentEvent::MeasurementError {
                error: MeasurementErrorJson {
                    request: "start_measurement".into(),
                    reason: MeasurementErrorReason::RateLimited,
                    detail: "more than 8 starts in one second".into(),
                    client_ref: Some("ui-1".into()),
                },
            }),
            json!({"type":"measurement_error","request":"start_measurement","reason":"rate_limited","detail":"more than 8 starts in one second","clientRef":"ui-1"})
        );
        for (reason, text) in [
            (
                MeasurementErrorReason::MeasurementDisabled,
                "measurement_disabled",
            ),
            (MeasurementErrorReason::NotFound, "not_found"),
            (MeasurementErrorReason::Invalid, "invalid"),
        ] {
            assert_eq!(serde_json::to_value(reason).unwrap(), json!(text));
        }
    }

    #[test]
    fn measurement_session_and_list_carry_samples_truncated_and_store_stats() {
        use crate::measurement::store::StoreStats;
        use crate::measurement::{Provenance, Session, State};
        let mut s = Session::new(
            "traceroute",
            1,
            "192.0.2.7",
            json!({}),
            1_765_700_000_000,
            Provenance::new(1_765_699_000_000, None),
        );
        s.id = crate::measurement::SessionId("ms-1765700000000-0".into());
        s.transition(
            State::Failed,
            Some(crate::measurement::Failure::new(
                crate::measurement::FailureReason::InvalidConfig,
                "hostnames are not accepted",
            )),
            1_765_700_000_001,
        )
        .unwrap();
        let v = serde_json::to_value(AgentEvent::MeasurementSession {
            session: Box::new(s.clone()),
            samples_truncated: false,
        })
        .unwrap();
        assert_eq!(v["type"], "measurement_session");
        assert_eq!(v["samplesTruncated"], false);
        assert_eq!(v["session"]["id"], "ms-1765700000000-0");
        assert!(v["session"]["samples"].is_array());
        // The key set docs/wire-protocol.md shows for `measurement_session`,
        // plus `failure`, which a failed session carries.
        let mut keys: Vec<&str> = v["session"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "addressFamily",
                "captureInterface",
                "deadlineAtMs",
                "endedAtMs",
                "failure",
                "id",
                "interface",
                "kind",
                "kindVersion",
                "params",
                "provenance",
                "queuedAtMs",
                "samples",
                "samplesDropped",
                "startedAtMs",
                "state",
                "summary",
                "target"
            ]
        );
        assert_eq!(v["session"]["interface"], "os_routed");

        let v = serde_json::to_value(AgentEvent::MeasurementList {
            sessions: vec![MeasurementListEntryJson::from(&s)],
            store_stats: StoreStats {
                sessions: 1,
                est_bytes: 900,
                evicted_expired: 0,
                evicted_cap: 2,
            },
        })
        .unwrap();
        assert_eq!(
            v,
            json!({"type":"measurement_list","sessions":[{
                "id":"ms-1765700000000-0","kind":"traceroute","state":"failed",
                "failure":{"reason":"invalid_config","detail":"hostnames are not accepted"},
                "queuedAtMs":1765700000000u64,"startedAtMs":null,"endedAtMs":1765700000001u64,
                "summary":null
            }],"storeStats":{"sessions":1,"estBytes":900,"evictedExpired":0,"evictedCap":2}})
        );
    }
}

/// KAN-402: the scan wire contract against the fixtures the TypeScript
/// mapper tests read too (`capture-agent/tests/fixtures/scan-wire/`).
#[cfg(test)]
mod scan_wire_tests {
    use super::*;
    use serde_json::Value;

    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!("../tests/fixtures/scan-wire/", $name))
        };
    }

    fn control(text: &str) -> ControlMessage {
        serde_json::from_str(text).unwrap()
    }

    fn assert_encodes(event: AgentEvent, text: &str) {
        let expected: Value = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_value(&event).unwrap(), expected);
    }

    fn rates() -> ScanRatesJson {
        ScanRatesJson {
            global_pps: 100,
            per_host_pps: 5,
            max_concurrent: 64,
        }
    }

    #[test]
    fn scan_controls_decode_from_fixtures() {
        match control(fixture!("start_scan.json")) {
            ControlMessage::StartScan(start) => {
                let StartScanJson {
                    method,
                    scope,
                    targets,
                    port_set,
                    profile,
                    ticket,
                    client_ref,
                    requested_by,
                } = *start;
                assert_eq!(method, "tcp_connect");
                assert_eq!(scope, "lab");
                assert_eq!(targets, ["192.0.2.0/28", "printer.lab"]);
                assert_eq!(port_set, "top100");
                assert_eq!(profile.as_deref(), Some("normal"));
                assert_eq!(ticket.as_deref(), Some("CHG-1"));
                assert_eq!(client_ref.as_deref(), Some("ui-1"));
                assert_eq!(
                    requested_by,
                    Some(RequestedByJson {
                        via: "proxy".into(),
                        subject: Some("CN=ops-laptop,O=Example".into()),
                    })
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            control(fixture!("cancel_scan.json")),
            ControlMessage::CancelScan { id } if id == "sj-1765700000000-0"
        ));
        assert!(matches!(
            control(fixture!("reload_scan_policy.json")),
            ControlMessage::ReloadScanPolicy
        ));
        assert!(matches!(
            control(fixture!("list_scan_jobs.json")),
            ControlMessage::ListScanJobs {
                since: Some(1_765_700_000_000),
                limit: Some(50)
            }
        ));
        assert!(matches!(
            control(r#"{"type":"list_scan_jobs"}"#),
            ControlMessage::ListScanJobs {
                since: None,
                limit: None
            }
        ));
        assert!(matches!(
            control(fixture!("get_scan_job.json")),
            ControlMessage::GetScanJob { id } if id == "sj-1765700000000-0"
        ));
    }

    #[test]
    fn start_scan_optional_fields_default_to_none() {
        match control(
            r#"{"type":"start_scan","method":"discovery","scope":"lab","targets":[],"portSet":"top100"}"#,
        ) {
            ControlMessage::StartScan(start) => {
                assert!(start.profile.is_none() && start.ticket.is_none());
                assert!(start.client_ref.is_none() && start.requested_by.is_none());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn start_scan_with_wrong_field_type_is_undecodable() {
        for bad in [
            r#"{"type":"start_scan","method":"discovery","scope":"lab","targets":"192.0.2.1","portSet":"top100"}"#,
            r#"{"type":"start_scan","method":7,"scope":"lab","targets":[],"portSet":"top100"}"#,
            r#"{"type":"start_scan","method":"discovery","scope":"lab","targets":[],"portSet":"top100","requestedBy":"me"}"#,
        ] {
            assert!(
                serde_json::from_str::<ControlMessage>(bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn requested_by_proxy_without_subject_decodes_and_session_with_subject_is_left_for_dispatch_to_refuse(
    ) {
        for text in [
            r#"{"type":"start_scan","method":"discovery","scope":"lab","targets":[],"portSet":"top100","requestedBy":{"via":"proxy"}}"#,
            r#"{"type":"start_scan","method":"discovery","scope":"lab","targets":[],"portSet":"top100","requestedBy":{"via":"session","subject":"CN=x"}}"#,
            r#"{"type":"start_scan","method":"discovery","scope":"lab","targets":[],"portSet":"top100","requestedBy":{"via":"nobody"}}"#,
        ] {
            assert!(
                matches!(control(text), ControlMessage::StartScan(s) if s.requested_by.is_some()),
                "{text}"
            );
        }
    }

    #[test]
    fn scan_events_encode_to_fixtures() {
        assert_encodes(
            AgentEvent::ScanPolicyStatus(ScanPolicyStatusJson {
                state: ScanAvailability::Available,
                reason: None,
                scopes: Some(vec!["lab".into()]),
                port_sets: Some(vec!["top100".into(), "web".into()]),
                profiles: Some(vec!["fragile".into(), "normal".into()]),
                max_addresses_per_job: Some(1024),
                rates: Some(rates()),
                require_ticket: Some(false),
                methods: Some(vec![]),
            }),
            fixture!("scan_policy_status.available.json"),
        );
        assert_encodes(
            AgentEvent::ScanPolicyStatus(ScanPolicyStatusJson::unavailable(ScanRuleJson {
                rule: "policy.file".into(),
                detail: "/home/op/.network-monitor/scan-policy.json not found".into(),
            })),
            fixture!("scan_policy_status.unavailable.json"),
        );
        let job = ScanJobJson {
            id: "sj-1765700000000-0".into(),
            method: "tcp_connect".into(),
            state: State::Failed,
            scope: "lab".into(),
            requested: vec!["192.0.2.0/28".into()],
            effective_count: 16,
            port_set: "top100".into(),
            profile: "normal".into(),
            ticket: Some("CHG-1".into()),
            client_ref: Some("ui-1".into()),
            failure: Some(ScanFailureJson {
                reason: ScanFailureReason::MethodUnavailable,
                detail: "this build has no tcp_connect probes".into(),
                field_provenance: None,
            }),
            queued_at_ms: 1_765_700_000_500,
            ended_at_ms: Some(1_765_700_000_501),
            field_provenance: None,
        };
        assert_encodes(
            AgentEvent::ScanJob(job.clone()),
            fixture!("scan_job.failed.json"),
        );
        let queued = ScanJobJson {
            id: "sj-1765700000000-1".into(),
            method: "discovery".into(),
            state: State::Queued,
            scope: "lab".into(),
            requested: vec!["192.0.2.7".into()],
            effective_count: 1,
            port_set: "top100".into(),
            profile: "normal".into(),
            ticket: None,
            client_ref: None,
            failure: None,
            queued_at_ms: 1_765_700_000_600,
            ended_at_ms: None,
            field_provenance: None,
        };
        assert_encodes(
            AgentEvent::ScanJob(queued.clone()),
            fixture!("scan_job.queued.json"),
        );
        assert_encodes(
            AgentEvent::ScanJobList(ScanJobListJson {
                jobs: vec![queued, job.clone()],
            }),
            fixture!("scan_job_list.json"),
        );
        assert_encodes(
            AgentEvent::ScanError(ScanErrorJson {
                request: "start_scan".into(),
                reason: ScanErrorReason::StoreFull,
                rule: Some("store.full".into()),
                detail: "the store log has reached its 67108864-byte limit".into(),
                client_ref: Some("ui-1".into()),
            }),
            fixture!("scan_error.store_full.json"),
        );
        assert_encodes(
            AgentEvent::ScanError(ScanErrorJson {
                request: "start_scan".into(),
                reason: ScanErrorReason::Rejected,
                rule: Some("allow_public".into()),
                detail: "203.0.113.9 is public and allow_public is false".into(),
                client_ref: Some("ui-1".into()),
            }),
            fixture!("scan_error.rejected.json"),
        );
        assert_encodes(
            AgentEvent::ScanError(ScanErrorJson {
                request: "cancel_scan".into(),
                reason: ScanErrorReason::NotFound,
                rule: None,
                detail: "no scan job sj-1765700000000-9".into(),
                client_ref: None,
            }),
            fixture!("scan_error.not_found.json"),
        );
        let result = ScanResultJson {
            job_id: "sj-1765700000000-0".into(),
            host: "192.0.2.7".into(),
            ports: vec![
                ScanPortJson {
                    port: 22,
                    transport: ScanTransport::Tcp,
                    state: ScanPortState::Open,
                    evidence: "connected".into(),
                    field_provenance: None,
                },
                ScanPortJson {
                    port: 53,
                    transport: ScanTransport::Udp,
                    state: ScanPortState::Unknown,
                    evidence: "no_reply".into(),
                    field_provenance: None,
                },
            ],
            at: 1_765_700_001_000,
            field_provenance: None,
        };
        assert_encodes(
            AgentEvent::ScanResult(result.clone()),
            fixture!("scan_result.json"),
        );
        assert_encodes(
            AgentEvent::ScanJobDetail(ScanJobDetailJson {
                job,
                results: vec![result],
                results_truncated: false,
            }),
            fixture!("scan_job_detail.json"),
        );
        assert_encodes(
            AgentEvent::ScanChange(ScanChangeJson {
                kind: ScanChangeKind::PortOpened,
                job_id: "sj-1765700000000-0".into(),
                host: "192.0.2.7".into(),
                port: Some(22),
                before: Some("closed".into()),
                after: Some("open".into()),
                at: 1_765_700_001_000,
                field_provenance: None,
            }),
            fixture!("scan_change.json"),
        );
        assert_encodes(
            AgentEvent::ScanBackoff(ScanBackoffJson {
                job_id: "sj-1765700000000-0".into(),
                action: ScanBackoffAction::Halved,
                reason: "capture drops rose during the job".into(),
                at: 1_765_700_001_000,
            }),
            fixture!("scan_backoff.json"),
        );
    }
}

#[cfg(test)]
mod security_wire_tests {
    use super::*;
    use crate::security::model::{FindingJson, FindingState};
    use serde_json::Value;

    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!("../tests/fixtures/security-wire/", $name))
        };
    }

    fn control(text: &str) -> ControlMessage {
        serde_json::from_str(text).unwrap()
    }

    fn assert_encodes(event: AgentEvent, text: &str) {
        let expected: Value = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_value(&event).unwrap(), expected);
    }

    fn finding_of(text: &str) -> FindingJson {
        let v: Value = serde_json::from_str(text).unwrap();
        serde_json::from_value(v["finding"].clone()).unwrap()
    }

    #[test]
    fn security_controls_decode_from_fixtures() {
        match control(fixture!("ack_security_finding.json")) {
            ControlMessage::AckSecurityFinding { id, requested_by } => {
                assert_eq!(id, "sf-1765700000000-0");
                assert_eq!(requested_by.unwrap().via, "session");
            }
            other => panic!("{other:?}"),
        }
        match control(fixture!("resolve_security_finding.json")) {
            ControlMessage::ResolveSecurityFinding { id, requested_by } => {
                assert_eq!(id, "sf-1765700000000-1");
                assert_eq!(requested_by.unwrap().subject.as_deref(), Some("CN=ops"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            control(fixture!("list_security_findings.json")),
            ControlMessage::ListSecurityFindings {
                since: Some(1_765_700_000_000),
                limit: Some(50),
                state: Some(FindingState::Open)
            }
        ));
        assert!(matches!(
            control(r#"{"type":"list_security_findings"}"#),
            ControlMessage::ListSecurityFindings {
                since: None,
                limit: None,
                state: None
            }
        ));
        assert!(matches!(
            control(fixture!("get_security_finding.json")),
            ControlMessage::GetSecurityFinding { id } if id == "sf-1765700000000-0"
        ));
        assert!(matches!(
            control(r#"{"type":"ack_security_finding","id":"sf-1-0"}"#),
            ControlMessage::AckSecurityFinding {
                requested_by: None,
                ..
            }
        ));
    }

    #[test]
    fn security_events_encode_to_fixtures() {
        let open = finding_of(fixture!("security_finding.open.json"));
        let resolved = finding_of(fixture!("security_finding.resolved.json"));
        assert_eq!(resolved.state, FindingState::Resolved);
        assert_encodes(
            AgentEvent::SecurityFinding {
                finding: open.clone(),
            },
            fixture!("security_finding.open.json"),
        );
        assert_encodes(
            AgentEvent::SecurityFinding {
                finding: resolved.clone(),
            },
            fixture!("security_finding.resolved.json"),
        );
        assert_encodes(
            AgentEvent::SecurityFindingList {
                findings: vec![resolved, open.clone()],
            },
            fixture!("security_finding_list.json"),
        );
        assert_encodes(
            AgentEvent::SecurityFindingDetail { finding: open },
            fixture!("security_finding_detail.json"),
        );
        assert_encodes(
            AgentEvent::SecurityError(SecurityErrorJson {
                request: "ack_security_finding".into(),
                reason: SecurityErrorReason::NotFound,
                detail: "no security finding sf-1765700000000-9".into(),
            }),
            fixture!("security_error.not_found.json"),
        );
        assert_encodes(
            AgentEvent::DeliveryStatus {
                state_ticks_skipped: 3,
                stream_events_dropped: 1840,
                security_findings_dropped: Some(12),
                since_ms: 1_790_400_000_000,
                field_provenance: None,
            },
            fixture!("delivery_status.with_security.json"),
        );
    }
}
