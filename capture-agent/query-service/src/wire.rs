//! Read types for the 13 events the agent's feed carries (KAN-447 stage 1).
//!
//! Each type holds only the fields history stores (the stage 2 plan,
//! "What gets stored, field by field"). Fields the agent sends that aren't
//! listed here, such as observed names, process names, PIDs, JA3 labels and
//! the replay path, are ignored on parse and never kept. The agent's real
//! encoder output is checked against these types by
//! `capture-agent/tests/query_contract.rs`.

use serde::Deserialize;
use serde_json::Value;

/// The same names as `capture_agent::feed::FEED_EVENT_TYPES`.
pub const EVENT_TYPES: [&str; 13] = [
    "tick_begin",
    "tick_end",
    "agent_status",
    "capture_stats",
    "delivery_status",
    "interface_changed",
    "endpoint_rollup",
    "conversation_rollup",
    "protocol_hierarchy_update",
    "service_time_update",
    "finding",
    "capture_config",
    "capture_file_finalized",
];

/// A protocol tree deeper than this, or with more nodes, is refused.
pub const MAX_HIERARCHY_DEPTH: usize = 32;
pub const MAX_HIERARCHY_NODES: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FeedEvent {
    #[serde(rename_all = "camelCase")]
    TickBegin {
        tick: u64,
        interface_epoch: u64,
        agent_time_ms: u64,
    },
    TickEnd {
        tick: u64,
    },
    AgentStatus {
        status: AgentStatus,
    },
    CaptureStats {
        stats: CaptureStats,
    },
    #[serde(rename_all = "camelCase")]
    DeliveryStatus {
        state_ticks_skipped: u64,
        stream_events_dropped: u64,
        since_ms: u64,
    },
    #[serde(rename_all = "camelCase")]
    InterfaceChanged {
        interface: InterfaceName,
        interface_epoch: u64,
    },
    EndpointRollup {
        endpoints: Vec<Endpoint>,
        bounds: Bounds,
    },
    ConversationRollup {
        conversations: Vec<Conversation>,
        bounds: Bounds,
    },
    ProtocolHierarchyUpdate {
        hierarchy: ProtocolNode,
    },
    ServiceTimeUpdate {
        summaries: Vec<ServiceTime>,
    },
    Finding {
        finding: Finding,
    },
    CaptureConfig {
        config: CaptureConfig,
    },
    /// KAN-327: a capture file the agent closed. The feed has already
    /// removed its path; stage 2 matches inbox copies by run and segment.
    CaptureFileFinalized(FinalizedFile),
}

/// The body of `capture_file_finalized`, as the feed delivers it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalizedFile {
    pub run_id: String,
    pub segment: u32,
    pub bytes: u64,
    /// 64 lowercase hex digits; anything else is refused on parse.
    #[serde(deserialize_with = "sha256_hex")]
    pub sha256: String,
    pub packets: u64,
    #[serde(default, deserialize_with = "decimal_ns")]
    pub first_ts_ns: Option<u64>,
    #[serde(default, deserialize_with = "decimal_ns")]
    pub last_ts_ns: Option<u64>,
    pub backpressure_drops: u64,
    pub reason: String,
}

fn sha256_hex<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let s = String::deserialize(d)?;
    if s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(s)
    } else {
        Err(serde::de::Error::custom(
            "sha256 must be 64 lowercase hex digits",
        ))
    }
}

/// A nanosecond timestamp sent as a decimal string (JSON numbers can't
/// hold every u64 exactly).
fn decimal_ns<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let s = String::deserialize(d)?;
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(serde::de::Error::custom(
            "timestamp must be a decimal string",
        ));
    }
    s.parse().map(Some).map_err(serde::de::Error::custom)
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatus {
    pub interface: String,
    pub capturing: bool,
    pub mode: String,
    pub direction_attribution_unavailable: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureStats {
    pub received: u64,
    pub dropped: u64,
    pub if_dropped: u64,
    pub relay_lagged_events: u64,
    pub unparseable_frames: u64,
    pub total_connections_observed: u64,
    pub capacity_evictions: u64,
    pub idle_evictions: u64,
    pub observed_name_evictions: u64,
    #[serde(default)]
    pub field_provenance: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct InterfaceName {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Endpoint {
    pub host: String,
    pub history_complete: bool,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_packets_total: u64,
    pub tx_packets_total: u64,
    pub flow_count: u64,
    pub first_seen_ms: u64,
    #[serde(default)]
    pub field_provenance: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Conversation {
    pub local_addr: String,
    pub remote_addr: String,
    pub history_complete: bool,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_packets_total: u64,
    pub tx_packets_total: u64,
    pub flow_count: u64,
    pub first_seen_ms: u64,
    #[serde(default)]
    pub field_provenance: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Traffic {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Bounds {
    pub cap: u64,
    pub top_n: u64,
    pub tracked: u64,
    pub evictions: u64,
    pub unkeyed: u64,
    pub totals: Traffic,
    pub evicted: Traffic,
    #[serde(default)]
    pub field_provenance: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolNode {
    pub name: String,
    pub bytes: u64,
    pub packets: u64,
    pub children: Vec<ProtocolNode>,
    #[serde(default)]
    pub field_provenance: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceTime {
    pub protocol: String,
    pub answered: u64,
    pub unanswered: u64,
    pub untracked: u64,
    #[serde(default)]
    pub min_us: Option<u64>,
    #[serde(default)]
    pub max_us: Option<u64>,
    pub sample_count: u64,
    #[serde(default)]
    pub median_us: Option<u64>,
    #[serde(default)]
    pub p95_us: Option<u64>,
    #[serde(default)]
    pub field_provenance: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub timestamp: String,
    pub severity: String,
    pub code: String,
    #[serde(default)]
    pub frame_id: Option<String>,
    #[serde(default)]
    pub flow_id: Option<String>,
    #[serde(default)]
    pub field_provenance: Option<Value>,
}

impl Finding {
    /// The capture time: the agent sends epoch milliseconds as a decimal.
    pub fn capture_ms(&self) -> Option<u64> {
        if self.timestamp.is_empty() || !self.timestamp.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        self.timestamp.parse().ok()
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureConfig {
    #[serde(default)]
    pub filter: Option<String>,
    pub snaplen: u64,
}

#[derive(Debug)]
pub enum ParseError {
    Json(serde_json::Error),
    HierarchyTooLarge,
    /// A well-formed line whose `type` this build doesn't read: an agent
    /// newer than this query service (KAN-327). Skipped, not fatal.
    UnknownType,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // serde_json's message names the problem and position, not the
            // line's contents.
            ParseError::Json(e) => write!(f, "malformed feed line: {e}"),
            ParseError::HierarchyTooLarge => write!(f, "protocol hierarchy too large"),
            ParseError::UnknownType => write!(f, "feed event type not read by this build"),
        }
    }
}

impl std::error::Error for ParseError {}

pub fn parse_line(line: &str) -> Result<FeedEvent, ParseError> {
    let event: FeedEvent = serde_json::from_str(line).map_err(|e| {
        // Only on failure: is this a type we don't read, or a broken line?
        #[derive(Deserialize)]
        struct Tag {
            #[serde(rename = "type")]
            kind: String,
        }
        match serde_json::from_str::<Tag>(line) {
            Ok(tag) if !EVENT_TYPES.contains(&tag.kind.as_str()) => ParseError::UnknownType,
            _ => ParseError::Json(e),
        }
    })?;
    if let FeedEvent::ProtocolHierarchyUpdate { hierarchy } = &event {
        let mut nodes = 0;
        if !within_bounds(hierarchy, 1, &mut nodes) {
            return Err(ParseError::HierarchyTooLarge);
        }
    }
    Ok(event)
}

fn within_bounds(node: &ProtocolNode, depth: usize, nodes: &mut usize) -> bool {
    *nodes += 1;
    if depth > MAX_HIERARCHY_DEPTH || *nodes > MAX_HIERARCHY_NODES {
        return false;
    }
    node.children
        .iter()
        .all(|child| within_bounds(child, depth + 1, nodes))
}
