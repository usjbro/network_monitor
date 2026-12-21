use crate::dns_names::{ObservedDnsNames, DEFAULT_MAX_OBSERVED_DNS_NAMES};
use crate::l7::{DnsAnswer, L7Info};
use crate::parse::{ParsedPacket, TransportProtocol};
use crate::rollup::{
    Bounds, RollupTable, DEFAULT_MAX_CONVERSATIONS, DEFAULT_MAX_ENDPOINTS, DEFAULT_ROLLUP_TOP_N,
};
use crate::tcp_samples::{
    flag, label_for, RingHandle, RingView, SegmentObservation, TcpSampleStore,
};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

#[derive(Debug, Clone, Hash, Eq, PartialEq)]
pub struct FlowKey {
    pub protocol: TransportProtocol,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
}

impl FlowKey {
    /// The single canonical id format for this flow, shared by
    /// `ConnectionJson.id` and the `ConnectionClosed` event's `id` so the two
    /// can never diverge.
    pub fn connection_id(&self) -> String {
        format!(
            "{:?}-{}:{}-{}:{}",
            self.protocol, self.local_addr, self.local_port, self.remote_addr, self.remote_port
        )
    }

    /// KAN-129 plan A3: the TCP flow a `connection_id()` names, or `None`.
    /// Only the exact canonical spelling is accepted: the parsed key must
    /// render back to `id` byte for byte, which rejects leading zeros,
    /// signs, uncompressed IPv6 and every other alias of the same flow.
    pub fn from_connection_id(id: &str) -> Option<FlowKey> {
        fn endpoint(half: &str) -> Option<(String, u16)> {
            let (addr, port) = half.rsplit_once(':')?;
            Some((
                addr.parse::<std::net::IpAddr>().ok()?.to_string(),
                port.parse().ok()?,
            ))
        }
        let (local, remote) = id.strip_prefix("Tcp-")?.split_once('-')?;
        let (local_addr, local_port) = endpoint(local)?;
        let (remote_addr, remote_port) = endpoint(remote)?;
        let key = FlowKey {
            protocol: TransportProtocol::Tcp,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
        };
        (key.connection_id() == id).then_some(key)
    }
}

/// KAN-215: how a flow's application protocol was named, for its
/// provenance label: decoded from payload, guessed from the port, or not
/// named at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppProtocolBasis {
    Decoded,
    Port,
    #[default]
    None,
}

struct FlowState {
    app_layer_protocol: String,
    app_protocol_basis: AppProtocolBasis,
    encryption: String,
    established: bool,
    fin_seen: bool,
    rst_seen: bool,
    syn_sent_at_ms: Option<u64>,
    rtt_ms: Option<f64>,
    rx_bytes_total: u64,
    tx_bytes_total: u64,
    rx_bytes_this_tick: u64,
    tx_bytes_this_tick: u64,
    max_seq_seen: HashMap<bool /* local_is_sender */, u32>,
    retransmits: u64,
    segments: u64,
    last_seen_ms: u64,
    ja3_fingerprint: Option<String>,
    ja3_label: Option<&'static str>,
    client_random: Option<Vec<u8>>,
    client_is_outbound: Option<bool>,
    syn_sequences: HashMap<bool /* local_is_sender */, u32>,
    // Cached once at flow creation (see `observe()`'s `or_insert_with_key`)
    // rather than recomputed from FlowKey on every packet — it's a pure
    // function of a key that never changes for this flow's lifetime, and
    // observe() runs on every single packet.
    connection_id: String,
    /// KAN-129: this flow's claim on a TCP sample ring. `None` until its
    /// first TCP segment; stale once a more recent flow took the ring.
    tcp_ring: Option<RingHandle>,
    /// The id of the endpoint-table entry this flow last counted itself in;
    /// 0 means not counted yet. A recreated flow starts at 0 and counts again.
    endpoint_entry_id: u64,
    /// The same for the conversation table.
    conversation_entry_id: u64,
}

impl Default for FlowState {
    fn default() -> Self {
        FlowState {
            app_layer_protocol: "Unknown".to_string(),
            app_protocol_basis: AppProtocolBasis::None,
            encryption: "None".to_string(),
            established: false,
            fin_seen: false,
            rst_seen: false,
            syn_sent_at_ms: None,
            rtt_ms: None,
            rx_bytes_total: 0,
            tx_bytes_total: 0,
            rx_bytes_this_tick: 0,
            tx_bytes_this_tick: 0,
            max_seq_seen: HashMap::new(),
            retransmits: 0,
            segments: 0,
            last_seen_ms: 0,
            ja3_fingerprint: None,
            ja3_label: None,
            client_random: None,
            client_is_outbound: None,
            syn_sequences: HashMap::new(),
            // Always overwritten by `or_insert_with_key` at real
            // construction time — never actually read as empty.
            connection_id: String::new(),
            tcp_ring: None,
            endpoint_entry_id: 0,
            conversation_entry_id: 0,
        }
    }
}

/// The TCP header flags a sample keeps, at their on-the-wire bit positions.
fn tcp_flags_byte(flags: &crate::parse::TcpFlags) -> u8 {
    let mut byte = 0;
    for (set, bit) in [
        (flags.fin, flag::FIN),
        (flags.syn, flag::SYN),
        (flags.rst, flag::RST),
        (flags.psh, flag::PSH),
        (flags.ack, flag::ACK),
    ] {
        if set {
            byte |= bit;
        }
    }
    byte
}

/// A fresh random epoch per table: a new agent process is a new history, so
/// a generation from a previous run can never match (spec D1).
pub fn random_epoch() -> u64 {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("system random source");
    u64::from_be_bytes(bytes)
}

pub struct FlowSnapshot {
    pub key: FlowKey,
    pub app_layer_protocol: String,
    /// KAN-215: how `app_layer_protocol` was named.
    pub app_protocol_basis: AppProtocolBasis,
    /// KAN-215: payload-carrying segments behind `packet_loss`; 0 means the
    /// loss figure has no basis.
    pub loss_segments: u64,
    pub status: String,
    pub encryption: String,
    pub rx_speed: f64,
    pub tx_speed: f64,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub latency_ms: Option<f64>,
    pub packet_loss: f64,
    pub ja3_fingerprint: Option<String>,
    pub ja3_label: Option<&'static str>,
    /// JAM-14: which of a host's/pair's several concurrently-live flows is
    /// "freshest" for attaching process/JA3 attribution to its endpoint or
    /// conversation rollup — a rollup's own totals have no per-flow
    /// timestamp of their own (they're cumulative sums), so the caller
    /// (main.rs) picks the live flow with the largest `last_seen_ms` per
    /// host/pair.
    pub last_seen_ms: u64,
    // Server-side-only lookup key for Tier B decrypt eligibility — never
    // serialized onto any wire event (see l7::L7Info::TlsClientHello's
    // client_random field doc comment).
    pub client_random: Option<Vec<u8>>,
}

/// Default ceiling on the number of tracked flows. Bounds memory under a SYN
/// flood / port scan / spoofed-UDP burst, which would otherwise allocate one
/// `FlowState` (four `String`s + a `HashMap`) per distinct (local, remote)
/// pair and hold each for up to 30 minutes regardless of attacker intent.
pub const DEFAULT_MAX_FLOWS: usize = 10_000;

pub struct FlowTable {
    local_addrs: Vec<String>,
    flows: HashMap<FlowKey, FlowState>,
    last_snapshot_ms: u64,
    max_flows: usize,
    /// Cumulative count of distinct flows ever observed (a repeat packet on
    /// an already-tracked flow doesn't count again) — never reset, unlike
    /// `flows.len()` which only reflects what's currently in the table.
    total_flows_observed: u64,
    /// Cumulative count of flows evicted because the table exceeded
    /// `max_flows`, distinct from `idle_evictions` below (see
    /// `EvictedFlows`).
    capacity_evictions: u64,
    /// Cumulative count of flows evicted for going idle past their
    /// status-appropriate threshold, distinct from `capacity_evictions`.
    idle_evictions: u64,
    /// JAM-13: measured protocol hierarchy, rooted here rather than derived
    /// from `flows` at snapshot time — a per-flow rollup would forget a
    /// closed/evicted flow's contribution the moment it left `flows`, which
    /// is exactly the "hierarchy that forgets closed flows is misleading"
    /// trap the task calls out. Every packet `observe()`s is added here
    /// once, permanently; nothing ever subtracts from it. Not reset by
    /// `reset()` either, matching `total_flows_observed`'s cumulative-
    /// since-capture-start contract.
    protocol_tree: ProtocolNode,
    /// JAM-14: per-remote-host traffic rollup, keyed by the parsed
    /// `FlowKey::remote_addr` — bounded and evicting least recently seen
    /// first (KAN-131); see `RollupTable`/`EndpointSnapshot`.
    endpoint_rollups: RollupTable<IpAddr>,
    /// JAM-14: per-(local,remote)-pair traffic rollup — bounded like
    /// `endpoint_rollups`; see `RollupTable`/`ConversationSnapshot`.
    conversation_rollups: RollupTable<(IpAddr, IpAddr)>,
    last_endpoint_snapshot_ms: u64,
    last_conversation_snapshot_ms: u64,
    /// JAM-21: names seen in answered DNS responses. Lives here because the
    /// periodic emitter already holds this table's lock when it builds
    /// `EndpointSnapshot`, so reading a name needs no second lock. Cleared
    /// by `reset()`: the addresses belonged to the interface just left.
    observed_names: ObservedDnsNames,
    /// KAN-129: TCP sample rings. Each flow's `RingHandle` lives in its
    /// `FlowState`; this owns the rings themselves (plan P1).
    tcp_samples: TcpSampleStore,
    /// KAN-314: how many interface switches (`reset`s) this table has seen.
    /// Kept here so it changes, and the tick reads it, under the same lock
    /// as the flows it describes.
    interface_epoch: u64,
}

/// `evict_stale`'s result, split by eviction reason so a caller (the
/// periodic emitter's `capture_stats` reporting) can tell an operator-facing
/// "this connection just closed" apart from "the table is under memory
/// pressure and dropped a still-idle-but-not-stale flow to make room" — two
/// very different health signals that a single flat `Vec<FlowKey>` couldn't
/// distinguish. Both kinds still get an identical `connection_closed` wire
/// event; only the counting is reason-aware.
#[derive(Default)]
pub struct EvictedFlows {
    pub idle: Vec<FlowKey>,
    pub capacity: Vec<FlowKey>,
}

impl EvictedFlows {
    pub fn len(&self) -> usize {
        self.idle.len() + self.capacity.len()
    }

    pub fn is_empty(&self) -> bool {
        self.idle.is_empty() && self.capacity.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &FlowKey> {
        self.idle.iter().chain(self.capacity.iter())
    }
}

/// A node in the measured protocol hierarchy (JAM-13): cumulative bytes and
/// packets for one layer's label, nested under its parent so the tree
/// reflects real traversal — eth -> ip -> tcp/udp/icmp -> app-protocol —
/// rather than the flat leaf-protocol tally the task's spec explicitly
/// warns against. A node's `bytes`/`packets` always equal the sum of its
/// own children's, by construction (`add` increments every node on the
/// path, never just the leaf), which is what "percentages sum correctly at
/// each level" reduces to.
#[derive(Debug, Clone, Default)]
pub struct ProtocolNode {
    pub bytes: u64,
    pub packets: u64,
    // BTreeMap (not HashMap) so read-back order is always sorted by name —
    // a plain HashMap's iteration order isn't guaranteed stable across
    // process restarts, which would make the wire's protocol_hierarchy
    // payload nondeterministic for otherwise byte-identical traffic.
    children: BTreeMap<String, ProtocolNode>,
}

impl ProtocolNode {
    fn add(&mut self, path: &[&str], bytes: u64) {
        self.bytes += bytes;
        self.packets += 1;
        if let Some((head, rest)) = path.split_first() {
            self.children
                .entry((*head).to_string())
                .or_default()
                .add(rest, bytes);
        }
    }

    pub fn children(&self) -> impl Iterator<Item = (&str, &ProtocolNode)> {
        self.children.iter().map(|(k, v)| (k.as_str(), v))
    }
}

/// Sizes of the two rollup tables and of each snapshot (KAN-131).
#[derive(Debug, Clone, Copy)]
pub struct RollupConfig {
    pub max_endpoints: usize,
    pub max_conversations: usize,
    pub top_n: usize,
}

impl Default for RollupConfig {
    fn default() -> Self {
        RollupConfig {
            max_endpoints: DEFAULT_MAX_ENDPOINTS,
            max_conversations: DEFAULT_MAX_CONVERSATIONS,
            top_n: DEFAULT_ROLLUP_TOP_N,
        }
    }
}

/// One remote host's cumulative traffic rollup (JAM-14) — see `RollupTable`.
pub struct EndpointSnapshot {
    pub host: String,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_packets_total: u64,
    pub tx_packets_total: u64,
    pub rx_speed: f64,
    pub tx_speed: f64,
    pub flow_count: u64,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub ja3_label: Option<&'static str>,
    /// False once an eviction happened before this entry was inserted; the
    /// insertion's own eviction does not count.
    pub history_complete: bool,
    /// JAM-21: the name an answered DNS response gave this address, when one
    /// is still live. Not a reverse lookup.
    pub observed_name: Option<String>,
}

/// One (local, remote) pair's cumulative traffic rollup (JAM-14) — see
/// `RollupTable`. Distinct from `EndpointSnapshot` in that it does not
/// collapse across multiple local addresses: two local hosts talking to the
/// same remote host are two separate conversations but one combined
/// endpoint.
pub struct ConversationSnapshot {
    pub local_addr: String,
    pub remote_addr: String,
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
    pub ja3_label: Option<&'static str>,
    /// False once an eviction happened before this entry was inserted; the
    /// insertion's own eviction does not count.
    pub history_complete: bool,
}

fn well_known_protocol(port: u16) -> Option<&'static str> {
    match port {
        20 => Some("FTP-DATA"),
        21 => Some("FTP"),
        25 => Some("SMTP"),
        80 => Some("HTTP"),
        443 => Some("HTTPS/TLS"),
        53 => Some("DNS"),
        22 => Some("SSH"),
        67 | 68 => Some("DHCP"),
        110 => Some("POP3"),
        123 => Some("NTP"),
        143 => Some("IMAP"),
        445 => Some("SMB"),
        993 => Some("IMAPS"),
        995 => Some("POP3S"),
        1433 => Some("Microsoft SQL Server"),
        3306 => Some("MySQL"),
        3389 => Some("RDP"),
        5353 => Some("mDNS"),
        5432 => Some("PostgreSQL"),
        _ => None,
    }
}

/// Derives the display status for a flow. Shared by `snapshot()` and
/// `evict_stale()` so the two can never drift on what counts as
/// "TIME_WAIT"/"CLOSE_WAIT" vs. still-active.
fn status_for(state: &FlowState, protocol: TransportProtocol) -> &'static str {
    if state.fin_seen || state.rst_seen {
        "TIME_WAIT"
    } else if state.established {
        "ESTABLISHED"
    } else if state.syn_sent_at_ms.is_some() {
        "SYN_SENT"
    } else if protocol != TransportProtocol::Tcp {
        // Non-TCP flows (UDP, ICMP) are connectionless — there is no
        // TCP-style closing state to report for them. An observed
        // non-TCP flow is simply active.
        "ESTABLISHED"
    } else {
        "CLOSE_WAIT"
    }
}

fn idle_threshold_ms(state: &FlowState, protocol: TransportProtocol) -> u64 {
    match status_for(state, protocol) {
        "TIME_WAIT" | "CLOSE_WAIT" => 120_000,
        "SYN_SENT" => 30_000,
        _ if protocol != TransportProtocol::Tcp => 60_000,
        _ => 1_800_000,
    }
}

/// `observe()`'s result: the packet's attributed direction (the single
/// source of truth so callers, e.g. the capture loop's aggregate throughput
/// counters, don't need their own separate src/dst-vs-local_addrs check that
/// could drift out of sync with this one), plus JAM-12 Expert Info signals
/// and the close id when this packet replaces an expired flow with the same
/// key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserveResult {
    /// `true` = outbound/local-to-remote, `false` = inbound.
    pub is_outbound: bool,
    /// This specific packet is a retransmission (the same per-direction,
    /// payload-only detection `observe()` already performed).
    pub is_retransmit: bool,
    /// This specific packet is the one that transitioned the flow into
    /// `rst_seen` — `false` for every RST-flagged packet after the first on
    /// an already-reset flow.
    pub rst_transitioned: bool,
    /// This packet's flow's `FlowKey::connection_id()`, present only when
    /// `rst_transitioned` is true — handed back so a `connection-reset`
    /// finding can be built without the caller needing its own copy of the
    /// key-derivation logic. `None` otherwise: cloning this on every packet
    /// regardless of whether it's used would cost every packet on every
    /// flow to save one clone on the rare RST-transition packet.
    pub connection_id: Option<String>,
    /// Connection id for a stale flow with this tuple that was closed before
    /// this packet created a fresh flow.
    pub closed_connection_id: Option<String>,
    /// That closed flow's key (KAN-110), so a per-flow store keyed by
    /// `key_for` drops it without parsing the id back.
    pub closed_key: Option<FlowKey>,
}

impl FlowTable {
    pub fn new(local_addrs: Vec<String>) -> Self {
        Self::new_with_capacity(local_addrs, DEFAULT_MAX_FLOWS)
    }

    /// Same as `new`, but with an explicit flow-count ceiling instead of
    /// `DEFAULT_MAX_FLOWS` — lets tests exercise capacity eviction without
    /// creating thousands of flows.
    pub fn new_with_capacity(local_addrs: Vec<String>, max_flows: usize) -> Self {
        FlowTable {
            local_addrs,
            flows: HashMap::new(),
            last_snapshot_ms: 0,
            max_flows,
            total_flows_observed: 0,
            capacity_evictions: 0,
            idle_evictions: 0,
            protocol_tree: ProtocolNode::default(),
            endpoint_rollups: RollupTable::new(DEFAULT_MAX_ENDPOINTS, DEFAULT_ROLLUP_TOP_N),
            conversation_rollups: RollupTable::new(DEFAULT_MAX_CONVERSATIONS, DEFAULT_ROLLUP_TOP_N),
            last_endpoint_snapshot_ms: 0,
            last_conversation_snapshot_ms: 0,
            observed_names: ObservedDnsNames::new(DEFAULT_MAX_OBSERVED_DNS_NAMES),
            tcp_samples: TcpSampleStore::new(random_epoch()),
            interface_epoch: 0,
        }
    }

    /// KAN-129: one captured frame, with its own capture timestamp in
    /// microseconds for the TCP sample ring. The capture loop's single entry
    /// point; `observe`, `observe_replay` and the reassembled variants keep
    /// their behaviour and derive the sample time from `now_ms`.
    pub fn observe_frame(
        &mut self,
        physical: &ParsedPacket,
        reassembled: Option<&ParsedPacket>,
        l7: &L7Info,
        now_ms: u64,
        frame_us: u64,
        replay: bool,
    ) -> Option<ObserveResult> {
        match reassembled {
            Some(reassembled) => self.observe_reassembled_inner(
                physical,
                reassembled,
                l7,
                now_ms,
                Some(frame_us),
                replay,
            ),
            None => self.observe_inner(physical, l7, now_ms, Some(frame_us), true, replay),
        }
    }

    /// KAN-129: a copy of part of this flow's TCP sample ring (plan P2: the
    /// caller encodes it after releasing the lock). `None` when the flow is
    /// not tracked or has no ring.
    pub fn tcp_sample_view(&self, key: &FlowKey, from_index: u64, max: usize) -> Option<RingView> {
        let handle = self.flows.get(key)?.tcp_ring?;
        self.tcp_samples.view(handle, from_index, max)
    }

    /// Ring counts and cost, for `capture_stats`.
    pub fn tcp_sample_store(&self) -> &TcpSampleStore {
        &self.tcp_samples
    }

    /// Replaces the observed-name table with one of `capacity` entries
    /// (`MAX_OBSERVED_DNS_NAMES`, resolved at startup).
    pub fn with_observed_name_capacity(mut self, capacity: usize) -> Self {
        self.observed_names = ObservedDnsNames::new(capacity);
        self
    }

    /// Replaces the rollup tables with ones sized by `config` (`MAX_ENDPOINTS`,
    /// `MAX_CONVERSATIONS`, `ROLLUP_TOP_N`, resolved at startup).
    pub fn with_rollup_config(mut self, config: RollupConfig) -> Self {
        self.endpoint_rollups = RollupTable::new(config.max_endpoints, config.top_n);
        self.conversation_rollups = RollupTable::new(config.max_conversations, config.top_n);
        self
    }

    /// Records the addresses an answered DNS response gave `query_name`.
    /// `now_ms` is the same clock `endpoint_snapshot` is called with.
    pub fn learn_dns_response(&mut self, query_name: &str, answers: &[DnsAnswer], now_ms: u64) {
        self.observed_names
            .learn_response(query_name, answers, now_ms);
    }

    /// The measured protocol hierarchy accumulated since capture start —
    /// see `ProtocolNode`. Never reflects only currently-live flows.
    pub fn protocol_hierarchy(&self) -> &ProtocolNode {
        &self.protocol_tree
    }

    fn is_local(&self, addr: &str) -> bool {
        self.local_addrs.iter().any(|a| a == addr)
    }

    /// True exactly when `key_for`'s canonical-endpoint-ordering fallback is
    /// in effect for every packet this table observes right now — i.e.
    /// `local_addrs` is currently empty. Live, not a startup snapshot: a
    /// runtime `set_interface` switch (issue #69) calls `reset`, which can
    /// change this from either state to the other, so callers (the
    /// `agent_status` emitter) must re-read this each tick rather than
    /// caching the value computed at process start.
    pub fn direction_attribution_unavailable(&self) -> bool {
        self.local_addrs.is_empty()
    }

    /// KAN-314: see the `interface_epoch` field.
    pub fn interface_epoch(&self) -> u64 {
        self.interface_epoch
    }

    /// `key_for` always orders (local, remote) so both packet directions of
    /// one connection map to the same FlowKey.
    ///
    /// Public (JAM-16) so `reassembly.rs` can key TCP segment reassembly on
    /// exactly this flow identity and direction rather than deriving its own.
    /// A second copy of this logic could drift from the table's, which would
    /// mean reassembly and the flow it annotates disagreeing about which
    /// connection — or which direction — a segment belongs to.
    pub fn key_for(&self, packet: &ParsedPacket) -> Option<(FlowKey, bool /* is_outbound */)> {
        let (src_port, dst_port) = (packet.src_port?, packet.dst_port?);
        if self.is_local(&packet.src_ip) && self.is_local(&packet.dst_ip) {
            // Both endpoints belong to this host. Packet-position attribution
            // would split the reverse direction into another flow. Use the
            // same stable endpoint order as address-less replay; SYN evidence
            // independently determines client/server roles in stream consumers.
            let outbound = (&packet.src_ip, src_port) <= (&packet.dst_ip, dst_port);
            let (local_addr, local_port, remote_addr, remote_port) = if outbound {
                (&packet.src_ip, src_port, &packet.dst_ip, dst_port)
            } else {
                (&packet.dst_ip, dst_port, &packet.src_ip, src_port)
            };
            Some((
                FlowKey {
                    protocol: packet.protocol,
                    local_addr: local_addr.clone(),
                    local_port,
                    remote_addr: remote_addr.clone(),
                    remote_port,
                },
                outbound,
            ))
        } else if self.is_local(&packet.src_ip) {
            Some((
                FlowKey {
                    protocol: packet.protocol,
                    local_addr: packet.src_ip.clone(),
                    local_port: src_port,
                    remote_addr: packet.dst_ip.clone(),
                    remote_port: dst_port,
                },
                true,
            ))
        } else if self.is_local(&packet.dst_ip) {
            Some((
                FlowKey {
                    protocol: packet.protocol,
                    local_addr: packet.dst_ip.clone(),
                    local_port: dst_port,
                    remote_addr: packet.src_ip.clone(),
                    remote_port: src_port,
                },
                false,
            ))
        } else if self.local_addrs.is_empty() {
            // No known local address at all (replay with no REPLAY_LOCAL_ADDRS
            // and no IDB address option — see resolve_packet_source in
            // main.rs) — rather than silently dropping this packet from the
            // flow table entirely, fall back to a canonical ordering of the
            // two endpoints (compare (ip, port) pairs) and treat the
            // lexicographically-smaller one as "local" for FlowKey
            // construction. This is explicitly NOT a claim that endpoint
            // actually was the local side — every consumer of this flow's
            // direction is told so via
            // agent_status.directionAttributionUnavailable, sent once per
            // replay session, not silently per-flow. Canonicalizing by
            // endpoint identity (rather than by this packet's own src/dst
            // position) is what makes both directions of one connection map
            // to the same FlowKey, as this function's doc comment requires —
            // a positional convention would instead split a request and its
            // reply into two separate one-directional flows.
            let src_is_canonical_local = (&packet.src_ip, src_port) <= (&packet.dst_ip, dst_port);
            if src_is_canonical_local {
                Some((
                    FlowKey {
                        protocol: packet.protocol,
                        local_addr: packet.src_ip.clone(),
                        local_port: src_port,
                        remote_addr: packet.dst_ip.clone(),
                        remote_port: dst_port,
                    },
                    true,
                ))
            } else {
                Some((
                    FlowKey {
                        protocol: packet.protocol,
                        local_addr: packet.dst_ip.clone(),
                        local_port: dst_port,
                        remote_addr: packet.src_ip.clone(),
                        remote_port: src_port,
                    },
                    false,
                ))
            }
        } else {
            // local_addrs is non-empty but matched neither side — e.g. a
            // capture containing third-party-to-third-party traffic captured
            // in promiscuous mode. Unchanged existing behavior: this packet
            // isn't part of any flow this table tracks.
            None
        }
    }

    /// Returns `None` when the packet matched no tracked flow (see
    /// `ObserveResult` for the `Some` case).
    pub fn observe(
        &mut self,
        packet: &ParsedPacket,
        l7: &L7Info,
        now_ms: u64,
    ) -> Option<ObserveResult> {
        self.observe_inner(packet, l7, now_ms, None, true, false)
    }

    /// Replay variant: expire the matching stale tuple before updating it,
    /// since a fast replay may process several idle periods between emitter
    /// ticks. Live capture retains the existing periodic-only semantics.
    pub fn observe_replay(
        &mut self,
        packet: &ParsedPacket,
        l7: &L7Info,
        now_ms: u64,
    ) -> Option<ObserveResult> {
        self.observe_inner(packet, l7, now_ms, None, true, true)
    }

    /// Counts the completing fragment as a physical frame, then attributes
    /// the completed datagram once using its reconstructed transport identity.
    /// Earlier fragments have already been counted by `observe`; suppressing
    /// hierarchy accounting for the reconstructed packet keeps physical byte
    /// and packet totals from counting those bytes a second time.
    pub fn observe_reassembled(
        &mut self,
        physical_fragment: &ParsedPacket,
        reassembled: &ParsedPacket,
        l7: &L7Info,
        now_ms: u64,
    ) -> Option<ObserveResult> {
        self.observe_reassembled_inner(physical_fragment, reassembled, l7, now_ms, None, false)
    }

    /// Replay variant of `observe_reassembled`; stale flow state is expired
    /// before the reconstructed datagram updates the tuple.
    pub fn observe_reassembled_replay(
        &mut self,
        physical_fragment: &ParsedPacket,
        reassembled: &ParsedPacket,
        l7: &L7Info,
        now_ms: u64,
    ) -> Option<ObserveResult> {
        self.observe_reassembled_inner(physical_fragment, reassembled, l7, now_ms, None, true)
    }

    fn observe_reassembled_inner(
        &mut self,
        physical_fragment: &ParsedPacket,
        reassembled: &ParsedPacket,
        l7: &L7Info,
        now_ms: u64,
        frame_us: Option<u64>,
        replay: bool,
    ) -> Option<ObserveResult> {
        if physical_fragment.ip_fragment.is_none() {
            return self.observe_inner(physical_fragment, l7, now_ms, frame_us, true, replay);
        }
        let physical = self.observe_inner(
            physical_fragment,
            &L7Info::None,
            now_ms,
            frame_us,
            true,
            replay,
        );
        let mut result = self.observe_inner(reassembled, l7, now_ms, frame_us, false, replay)?;
        // A first fragment arriving last carries ports, so it may be the
        // packet that expired a stale reused tuple: keep that closure.
        if let Some(physical) = physical.filter(|_| result.closed_key.is_none()) {
            result.closed_connection_id = physical.closed_connection_id;
            result.closed_key = physical.closed_key;
        }
        Some(result)
    }

    /// Expire only the flow addressed by this packet before updating it. The
    /// periodic sweep can lag a fast replay, so a reused tuple must not revive
    /// its stale counters and L7 state. This is O(1) rather than scanning the
    /// full flow table on every packet.
    fn evict_idle_flow_key(&mut self, key: &FlowKey, now_ms: u64) -> Option<String> {
        let stale = self.flows.get(key).is_some_and(|state| {
            now_ms.saturating_sub(state.last_seen_ms) > idle_threshold_ms(state, key.protocol)
        });
        if !stale {
            return None;
        }
        let removed = self.flows.remove(key)?;
        self.idle_evictions += 1;
        if let Some(handle) = removed.tcp_ring {
            self.tcp_samples.release(handle);
        }
        Some(removed.connection_id)
    }

    fn observe_inner(
        &mut self,
        packet: &ParsedPacket,
        l7: &L7Info,
        now_ms: u64,
        frame_us: Option<u64>,
        account_protocol_hierarchy: bool,
        expire_idle_on_arrival: bool,
    ) -> Option<ObserveResult> {
        let transport_label = match packet.protocol {
            TransportProtocol::Tcp => "TCP",
            TransportProtocol::Udp => "UDP",
            TransportProtocol::Icmp => "ICMP",
            TransportProtocol::Other => "Other",
        };
        // JAM-13: ICMP and "Other"-transport packets carry no port pair, so
        // `key_for` below always returns `None` for them and the rest of
        // this function's per-flow accounting never runs — that's existing,
        // unchanged behavior (ICMP/Other have no flow concept here). They
        // still traversed Ethernet/IP, though, so fold them into the
        // hierarchy right here, before that early return would otherwise
        // make them vanish from it entirely. No app-layer child: neither
        // has an app-layer concept in this model.
        if account_protocol_hierarchy
            && !matches!(
                packet.protocol,
                TransportProtocol::Tcp | TransportProtocol::Udp
            )
        {
            self.protocol_tree.add(
                &["Ethernet", "IP", transport_label],
                packet.total_len as u64,
            );
        }

        let (key, is_outbound) = self.key_for(packet)?;
        let closed_connection_id = if expire_idle_on_arrival {
            self.evict_idle_flow_key(&key, now_ms)
        } else {
            None
        };
        let closed_key = closed_connection_id.as_ref().map(|_| key.clone());
        let remote_port = key.remote_port;
        // Parsed before `key` is consumed by `self.flows.entry(key)` below —
        // JAM-14's endpoint/conversation rollups are keyed independently of
        // the flow table itself. An address that does not parse is counted
        // by the table and recorded in no row.
        let local_ip = key.local_addr.parse::<IpAddr>().ok();
        let remote_ip = key.remote_addr.parse::<IpAddr>().ok();
        let is_new = matches!(self.flows.entry(key.clone()), Entry::Vacant(_));
        if is_new {
            self.total_flows_observed += 1;
        }
        // `or_insert_with_key` (not `or_default`) so `connection_id` — a
        // pure function of a key that never changes for this flow's
        // lifetime — is computed once, only for a genuinely new flow, not
        // recomputed from scratch on every one of its packets.
        let state = self.flows.entry(key).or_insert_with_key(|k| FlowState {
            connection_id: k.connection_id(),
            ..Default::default()
        });
        state.last_seen_ms = now_ms;

        // Each table counts this flow once per entry id; the ids live in the
        // flow, so a returning key after eviction counts only live flows.
        let bytes = packet.total_len as u64;
        match remote_ip {
            Some(remote) => {
                state.endpoint_entry_id = self.endpoint_rollups.record(
                    remote,
                    is_outbound,
                    bytes,
                    now_ms,
                    state.endpoint_entry_id,
                );
            }
            None => self.endpoint_rollups.record_unkeyed(now_ms),
        }
        let conversation_key = local_ip.zip(remote_ip);
        match conversation_key {
            Some(pair) => {
                state.conversation_entry_id = self.conversation_rollups.record(
                    pair,
                    is_outbound,
                    bytes,
                    now_ms,
                    state.conversation_entry_id,
                );
            }
            None => self.conversation_rollups.record_unkeyed(now_ms),
        }

        if packet.tcp_flags.is_some_and(|flags| flags.syn) {
            if let Some(sequence) = packet.seq {
                state.syn_sequences.entry(is_outbound).or_insert(sequence);
            }
        }

        if is_outbound {
            state.tx_bytes_total += packet.total_len as u64;
            state.tx_bytes_this_tick += packet.total_len as u64;
        } else {
            state.rx_bytes_total += packet.total_len as u64;
            state.rx_bytes_this_tick += packet.total_len as u64;
        }

        match l7 {
            L7Info::Http { .. } | L7Info::HttpResponse { .. } => {
                state.app_layer_protocol = "HTTP".to_string();
                state.app_protocol_basis = AppProtocolBasis::Decoded;
            }
            L7Info::Dns { .. } | L7Info::DnsResponse { .. } => {
                state.app_layer_protocol = "DNS".to_string();
                state.app_protocol_basis = AppProtocolBasis::Decoded;
            }
            L7Info::TlsClientHello {
                ja3,
                ja3_label,
                client_random,
                ..
            } => {
                state.app_layer_protocol = "HTTPS/TLS".to_string();
                state.app_protocol_basis = AppProtocolBasis::Decoded;
                state.encryption = "TLS".to_string();
                // First ClientHello wins: a flow has exactly one handshake,
                // so once a JA3 fingerprint is recorded, later packets on
                // the same flow (which report L7Info::None) must not
                // overwrite it.
                if state.ja3_fingerprint.is_none() {
                    state.ja3_fingerprint = ja3.clone();
                    state.ja3_label = *ja3_label;
                    state.client_random = client_random.clone();
                    state.client_is_outbound = Some(is_outbound);
                }
                // JAM-14: unlike FlowState's own first-ClientHello-wins rule
                // above, the host/pair rollup always takes the freshest
                // label — a host with many short-lived TLS flows should show
                // its current fingerprint.
                if let Some(label) = *ja3_label {
                    if let Some(remote) = remote_ip {
                        self.endpoint_rollups.set_ja3_label(&remote, label);
                    }
                    if let Some(pair) = conversation_key {
                        self.conversation_rollups.set_ja3_label(&pair, label);
                    }
                }
            }
            L7Info::None => {
                if state.app_layer_protocol == "Unknown" {
                    if let Some(name) = well_known_protocol(remote_port) {
                        state.app_layer_protocol = name.to_string();
                        state.app_protocol_basis = AppProtocolBasis::Port;
                    }
                }
            }
        }

        // JAM-13: fold this packet into the measured protocol hierarchy,
        // using the same app_layer_protocol classification the match above
        // just settled on — no separate inference logic to drift out of
        // sync with it. Reaching here means `key_for` succeeded, which only
        // happens for Tcp/Udp (ICMP/Other were already folded and returned
        // above), so an app-layer child is always meaningful here.
        if account_protocol_hierarchy {
            self.protocol_tree.add(
                &[
                    "Ethernet",
                    "IP",
                    transport_label,
                    state.app_layer_protocol.as_str(),
                ],
                packet.total_len as u64,
            );
        }

        let mut is_retransmit = false;
        let mut rst_transitioned = false;
        let mut connection_id_for_reset: Option<String> = None;
        if let Some(flags) = packet.tcp_flags {
            if flags.syn && !flags.ack {
                state.syn_sent_at_ms = Some(now_ms);
            }
            if flags.syn && flags.ack && !is_outbound {
                if let Some(sent_at) = state.syn_sent_at_ms {
                    state.rtt_ms = Some((now_ms.saturating_sub(sent_at)) as f64);
                }
            }
            if flags.ack {
                state.established = true;
            }
            if flags.fin {
                state.fin_seen = true;
            }
            if flags.rst {
                // JAM-12's connection-reset finding fires once per flow, on
                // the transition into rst_seen — not on every subsequent
                // RST-flagged packet on an already-reset flow (e.g. a
                // retransmitted RST).
                rst_transitioned = !state.rst_seen;
                if rst_transitioned {
                    connection_id_for_reset = Some(state.connection_id.clone());
                }
                state.established = false;
                state.rst_seen = true;
            }

            // Only segments that carry payload participate in retransmit
            // detection. A pure ACK (no payload) legitimately reuses the
            // previous sequence number constantly in healthy TCP flows
            // (delayed ACKs, window updates, ACKing a large inbound
            // response) — counting those as retransmits would flag nearly
            // every ordinary connection as lossy.
            if let Some(seq) = packet.seq {
                if !packet.payload.is_empty() {
                    state.segments += 1;
                    // Per-direction: the first data segment ever seen in a
                    // direction has nothing to compare against, so it is never
                    // a retransmit. Using the flow's combined segment count
                    // here (instead of a per-direction one) would flag the
                    // first segment of the *second* direction as a
                    // false-positive retransmit as soon as any segment had
                    // already been seen in the other direction — this must
                    // stay scoped per-direction.
                    // Wraparound-safe "not newer than" comparison (the same
                    // technique as the Linux kernel's tcp_seq before()/
                    // after() macros): treating the difference as a signed
                    // 32-bit value correctly handles a TCP sequence number
                    // wrapping past u32::MAX on a long-lived, high-
                    // throughput flow, where a plain `seq <= max_seen`
                    // would misclassify the first legitimate post-wrap
                    // segment — and every one after it, since max_seq_seen
                    // would then never advance again — as retransmissions.
                    is_retransmit = match state.max_seq_seen.get(&is_outbound) {
                        Some(&max_seen) => (seq.wrapping_sub(max_seen) as i32) <= 0,
                        None => false,
                    };
                    if is_retransmit {
                        state.retransmits += 1;
                    } else {
                        state.max_seq_seen.insert(is_outbound, seq);
                    }
                }
            }

            // KAN-129: one sample per TCP segment, carrying the same
            // `is_retransmit` this call returns. An IP fragment is skipped:
            // its reassembled datagram is the segment, and is observed (and
            // sampled) once on its own.
            if let (Some(seq), true) = (packet.seq, packet.ip_fragment.is_none()) {
                self.tcp_samples.record_labelled(
                    &mut state.tcp_ring,
                    SegmentObservation {
                        t_us: frame_us.unwrap_or_else(|| now_ms.saturating_mul(1000)),
                        outbound: is_outbound,
                        seq,
                        ack: flags.ack_number,
                        raw_win: flags.window_size,
                        len: u16::try_from(packet.payload.len()).unwrap_or(u16::MAX),
                        flags: tcp_flags_byte(&flags),
                        retransmit: is_retransmit,
                        wscale_option: flags.window_scale,
                    },
                    // KAN-130: the segment's label, from the decode the
                    // capture loop already did.
                    label_for(l7, &packet.payload),
                );
            }
        }

        Some(ObserveResult {
            is_outbound,
            is_retransmit,
            rst_transitioned,
            connection_id: connection_id_for_reset,
            closed_connection_id,
            closed_key,
        })
    }

    /// Looks up the given flow's observed ClientHello `client_random`, if
    /// any — used by the capture loop (Tier B) to find this flow's logged
    /// session secret without needing a full `snapshot()`. Returns `None`
    /// for a flow that hasn't been `observe()`d yet, or one whose
    /// ClientHello (if any) hasn't been seen yet.
    pub fn client_random_for(&self, key: &FlowKey) -> Option<Vec<u8>> {
        self.flows.get(key)?.client_random.clone()
    }

    /// Direction of the endpoint that sent the first observed ClientHello.
    /// `true` means the local endpoint initiated the TLS handshake.
    pub fn client_is_outbound_for(&self, key: &FlowKey) -> Option<bool> {
        self.flows.get(key)?.client_is_outbound
    }

    /// Original sequence number from the first observed SYN in a local
    /// direction. Tier B uses this even if PID attribution arrives after the
    /// SYN, so an opted-in flow can still anchor its stream at byte zero.
    pub fn tcp_syn_sequence_for(&self, key: &FlowKey, local_is_sender: bool) -> Option<u32> {
        self.flows
            .get(key)?
            .syn_sequences
            .get(&local_is_sender)
            .copied()
    }

    pub fn snapshot(&mut self, now_ms: u64) -> Vec<FlowSnapshot> {
        let elapsed_s = ((now_ms.saturating_sub(self.last_snapshot_ms)).max(1)) as f64 / 1000.0;
        self.last_snapshot_ms = now_ms;

        let mut result = Vec::with_capacity(self.flows.len());
        for (key, state) in self.flows.iter_mut() {
            let status = status_for(state, key.protocol);

            let packet_loss = if state.segments > 0 {
                (state.retransmits as f64 / state.segments as f64) * 100.0
            } else {
                0.0
            };

            result.push(FlowSnapshot {
                key: key.clone(),
                app_layer_protocol: state.app_layer_protocol.clone(),
                app_protocol_basis: state.app_protocol_basis,
                loss_segments: state.segments,
                status: status.to_string(),
                encryption: state.encryption.clone(),
                rx_speed: state.rx_bytes_this_tick as f64 / elapsed_s,
                tx_speed: state.tx_bytes_this_tick as f64 / elapsed_s,
                rx_bytes_total: state.rx_bytes_total,
                tx_bytes_total: state.tx_bytes_total,
                latency_ms: state.rtt_ms,
                packet_loss: packet_loss.min(100.0),
                ja3_fingerprint: state.ja3_fingerprint.clone(),
                ja3_label: state.ja3_label,
                client_random: state.client_random.clone(),
                last_seen_ms: state.last_seen_ms,
            });

            state.rx_bytes_this_tick = 0;
            state.tx_bytes_this_tick = 0;
        }
        result
    }

    /// Removes flows that have gone idle past a status-appropriate threshold
    /// and returns the keys of everything evicted, so the caller can emit an
    /// explicit close event per removed flow. Also enforces `max_flows` by
    /// evicting the least-recently-seen flows once the table is over
    /// capacity, so an unbounded burst of distinct flows (SYN flood, port
    /// scan, spoofed UDP, or just many short-lived DNS queries) is bounded by
    /// entry count as well as by time.
    pub fn evict_stale(&mut self, now_ms: u64) -> EvictedFlows {
        let mut idle = Vec::new();
        let tcp_samples = &mut self.tcp_samples;
        self.flows.retain(|key, state| {
            let idle_ms = now_ms.saturating_sub(state.last_seen_ms);
            let stale = idle_ms > idle_threshold_ms(state, key.protocol);
            if stale {
                idle.push(key.clone());
                if let Some(handle) = state.tcp_ring {
                    tcp_samples.release(handle);
                }
            }
            !stale
        });
        self.idle_evictions += idle.len() as u64;

        let mut capacity = Vec::new();
        if self.flows.len() > self.max_flows {
            let excess = self.flows.len() - self.max_flows;
            let mut by_age: Vec<(FlowKey, u64)> = self
                .flows
                .iter()
                .map(|(key, state)| (key.clone(), state.last_seen_ms))
                .collect();
            by_age.sort_by_key(|(_, last_seen_ms)| *last_seen_ms);
            for (key, _) in by_age.into_iter().take(excess) {
                if let Some(handle) = self.flows.remove(&key).and_then(|state| state.tcp_ring) {
                    self.tcp_samples.release(handle);
                }
                capacity.push(key);
            }
        }
        self.capacity_evictions += capacity.len() as u64;

        EvictedFlows { idle, capacity }
    }

    pub fn total_flows_observed(&self) -> u64 {
        self.total_flows_observed
    }

    /// Cumulative observed-name table evictions (capacity pressure, not
    /// expiry); survives `reset`, like the other counters.
    pub fn observed_name_evictions(&self) -> u64 {
        self.observed_names.evictions()
    }

    pub fn capacity_evictions(&self) -> u64 {
        self.capacity_evictions
    }

    pub fn idle_evictions(&self) -> u64 {
        self.idle_evictions
    }

    /// Per-remote-host traffic rollup (JAM-14), cumulative since capture
    /// start for every host still tracked — a host's total survives all of
    /// its flows closing, but not its own eviction from the bounded table
    /// (KAN-131). Drains each rollup's `_this_tick` counters, same
    /// tick-elapsed contract as `snapshot()`.
    pub fn endpoint_snapshot(&mut self, now_ms: u64) -> (Vec<EndpointSnapshot>, Bounds) {
        let elapsed_s =
            ((now_ms.saturating_sub(self.last_endpoint_snapshot_ms)).max(1)) as f64 / 1000.0;
        self.last_endpoint_snapshot_ms = now_ms;

        let rows = self.endpoint_rollups.snapshot(elapsed_s);
        let result = rows
            .into_iter()
            .map(|row| {
                let host = row.key.to_string();
                EndpointSnapshot {
                    rx_bytes_total: row.total.rx_bytes,
                    tx_bytes_total: row.total.tx_bytes,
                    rx_packets_total: row.total.rx_packets,
                    tx_packets_total: row.total.tx_packets,
                    rx_speed: row.rx_speed,
                    tx_speed: row.tx_speed,
                    flow_count: row.flow_count,
                    first_seen_ms: row.first_seen_ms,
                    last_seen_ms: row.last_seen_ms,
                    ja3_label: row.ja3_label,
                    history_complete: row.history_complete,
                    observed_name: self
                        .observed_names
                        .lookup(&host, now_ms)
                        .map(str::to_string),
                    host,
                }
            })
            .collect();
        (result, self.endpoint_rollups.bounds())
    }

    /// Per-(local,remote)-pair traffic rollup (JAM-14) — see
    /// `endpoint_snapshot`'s doc comment for the bounding/tick-draining
    /// contract, identical here.
    pub fn conversation_snapshot(&mut self, now_ms: u64) -> (Vec<ConversationSnapshot>, Bounds) {
        let elapsed_s =
            ((now_ms.saturating_sub(self.last_conversation_snapshot_ms)).max(1)) as f64 / 1000.0;
        self.last_conversation_snapshot_ms = now_ms;

        let rows = self.conversation_rollups.snapshot(elapsed_s);
        let result = rows
            .into_iter()
            .map(|row| ConversationSnapshot {
                local_addr: row.key.0.to_string(),
                remote_addr: row.key.1.to_string(),
                rx_bytes_total: row.total.rx_bytes,
                tx_bytes_total: row.total.tx_bytes,
                rx_packets_total: row.total.rx_packets,
                tx_packets_total: row.total.tx_packets,
                rx_speed: row.rx_speed,
                tx_speed: row.tx_speed,
                flow_count: row.flow_count,
                first_seen_ms: row.first_seen_ms,
                last_seen_ms: row.last_seen_ms,
                duration_ms: row.last_seen_ms.saturating_sub(row.first_seen_ms),
                ja3_label: row.ja3_label,
                history_complete: row.history_complete,
            })
            .collect();
        (result, self.conversation_rollups.bounds())
    }

    /// Discards every tracked flow and replaces the local-address list used
    /// to decide packet direction — for a runtime interface switch (issue
    /// #69), not idle eviction. Every existing flow belonged to the
    /// interface that just stopped being captured; leaving it in the table
    /// with a now-wrong `local_addrs` frame of reference is exactly the
    /// silent-direction-flip bug that issue calls out as the error-prone
    /// part of switching interfaces. Returns the keys of everything
    /// discarded, so the caller can emit an explicit close event per
    /// removed flow — same contract as `evict_stale`.
    pub fn reset(&mut self, local_addrs: Vec<String>) -> Vec<FlowKey> {
        self.local_addrs = local_addrs;
        self.interface_epoch += 1;
        self.observed_names.clear();
        self.tcp_samples.clear();
        self.endpoint_rollups.clear();
        self.conversation_rollups.clear();
        self.flows.drain().map(|(key, _)| key).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l7::L7Info;
    use crate::parse::{ParsedPacket, TcpFlags, TransportProtocol};

    fn tcp_packet(local_is_src: bool, flags: TcpFlags, len: u16) -> ParsedPacket {
        tcp_packet_with_payload(local_is_src, flags, len, vec![])
    }

    fn tcp_packet_with_payload(
        local_is_src: bool,
        flags: TcpFlags,
        len: u16,
        payload: Vec<u8>,
    ) -> ParsedPacket {
        let (src_ip, dst_ip, src_port, dst_port) = if local_is_src {
            (
                "192.168.1.10".to_string(),
                "93.184.216.34".to_string(),
                51000u16,
                443u16,
            )
        } else {
            (
                "93.184.216.34".to_string(),
                "192.168.1.10".to_string(),
                443u16,
                51000u16,
            )
        };
        ParsedPacket {
            src_mac: "aa:aa:aa:aa:aa:aa".into(),
            dst_mac: "bb:bb:bb:bb:bb:bb".into(),
            src_ip,
            dst_ip,
            protocol: TransportProtocol::Tcp,
            src_port: Some(src_port),
            dst_port: Some(dst_port),
            tcp_flags: Some(flags),
            seq: Some(1000),
            ttl: 64,
            total_len: len,
            payload,
            header_bytes: vec![],
            ip_header_len: 20,
            transport_header_len: 20,
            ip_version: 4,
            ip_checksum: Some(0),
            vlan_tag: None,
            ip_declared_payload_len: 0,
            ip_fragment: None,
        }
    }

    #[test]
    fn derives_syn_sent_then_established() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);

        let syn = tcp_packet(
            true,
            TcpFlags {
                syn: true,
                ack: false,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        table.observe(&syn, &L7Info::None, 0);
        let snap = table.snapshot(0);
        assert_eq!(snap[0].status, "SYN_SENT");

        let synack = tcp_packet(
            false,
            TcpFlags {
                syn: true,
                ack: true,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        table.observe(&synack, &L7Info::None, 20);
        let ack = tcp_packet(
            true,
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        table.observe(&ack, &L7Info::None, 25);

        let snap = table.snapshot(25);
        assert_eq!(snap[0].status, "ESTABLISHED");
        let rtt = snap[0]
            .latency_ms
            .expect("handshake was observed, so RTT must be measured");
        assert!((rtt - 20.0).abs() < 0.01, "expected ~20ms RTT, got {}", rtt);
    }

    #[test]
    fn latency_is_absent_when_the_handshake_was_not_observed() {
        // JAM-156: a flow first seen mid-connection (no SYN/SYN-ACK, e.g. it
        // predates the agent starting) has no RTT measurement. That must be
        // reported as absent, never as a fabricated 0 ms.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let ack = tcp_packet(
            true,
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        table.observe(&ack, &L7Info::None, 0);
        let snap = table.snapshot(10);
        assert_eq!(snap[0].latency_ms, None);
    }

    #[test]
    fn merges_both_directions_into_one_flow_when_local_addrs_is_empty() {
        // Regression test: key_for's empty-local_addrs fallback must
        // canonicalize by endpoint identity, not packet-positional src/dst —
        // otherwise a request and its reply (swapped src/dst) hash to two
        // different FlowKeys instead of merging into one flow.
        let mut table = FlowTable::new(vec![]);
        let request = tcp_packet(true, TcpFlags::default(), 100);
        let response = tcp_packet(false, TcpFlags::default(), 250);
        table.observe(&request, &L7Info::None, 0);
        table.observe(&response, &L7Info::None, 1);

        let snap = table.snapshot(1000);
        assert_eq!(
            snap.len(),
            1,
            "expected request+response to merge into one flow, got {}",
            snap.len()
        );
        assert_eq!(snap[0].tx_bytes_total + snap[0].rx_bytes_total, 350);
        assert!(
            snap[0].tx_bytes_total > 0 && snap[0].rx_bytes_total > 0,
            "expected both directions to have nonzero bytes, got tx={} rx={}",
            snap[0].tx_bytes_total,
            snap[0].rx_bytes_total
        );
    }

    #[test]
    fn both_local_endpoints_share_one_flow_and_opposite_directions() {
        for (a, b) in [
            ("127.0.0.1", "127.0.0.1"),
            ("::1", "::1"),
            ("192.168.1.10", "192.168.1.11"),
        ] {
            let mut table = FlowTable::new(vec![a.into(), b.into()]);
            let mut request = tcp_packet(true, TcpFlags::default(), 100);
            request.src_ip = a.into();
            request.dst_ip = b.into();
            let mut response = tcp_packet(false, TcpFlags::default(), 250);
            response.src_ip = b.into();
            response.dst_ip = a.into();
            let (forward, direction) = table.key_for(&request).unwrap();
            let (reverse, reverse_direction) = table.key_for(&response).unwrap();
            assert_eq!(forward, reverse, "both local endpoints must share identity");
            assert_ne!(direction, reverse_direction);
            table.observe(&request, &L7Info::None, 0);
            table.observe(&response, &L7Info::None, 1);
            let snapshots = table.snapshot(1000);
            assert_eq!(snapshots.len(), 1);
            assert_eq!(
                snapshots[0].tx_bytes_total + snapshots[0].rx_bytes_total,
                350
            );
            assert!(snapshots[0].tx_bytes_total > 0 && snapshots[0].rx_bytes_total > 0);
        }
    }

    #[test]
    fn accumulates_byte_totals_by_direction() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let out = tcp_packet(true, TcpFlags::default(), 100);
        let inb = tcp_packet(false, TcpFlags::default(), 250);
        table.observe(&out, &L7Info::None, 0);
        table.observe(&inb, &L7Info::None, 0);

        let snap = table.snapshot(1000);
        assert_eq!(snap[0].tx_bytes_total, 100);
        assert_eq!(snap[0].rx_bytes_total, 250);
    }

    #[test]
    fn first_segment_in_each_direction_is_never_a_false_retransmit() {
        // Regression test: the first inbound segment of a flow must not be
        // flagged as a retransmit just because outbound segments were already
        // observed — retransmission detection is scoped per-direction.
        // Retransmit detection only considers segments with payload (pure
        // ACKs are exempt), so these packets carry a non-empty payload —
        // otherwise none of them would count as a "segment" at all and this
        // test wouldn't exercise the retransmit path.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let out1 = tcp_packet_with_payload(true, TcpFlags::default(), 60, vec![1, 2, 3]);
        let out2 = tcp_packet_with_payload(true, TcpFlags::default(), 60, vec![1, 2, 3]);
        let inb1 = tcp_packet_with_payload(false, TcpFlags::default(), 60, vec![4, 5, 6]);
        table.observe(&out1, &L7Info::None, 0);
        table.observe(&out2, &L7Info::None, 1);
        table.observe(&inb1, &L7Info::None, 2);

        let snap = table.snapshot(1000);
        // All three share seq=1000 in this fixture (tcp_packet always sets seq
        // 1000), so the *outbound* direction legitimately sees a repeat
        // (out2 after out1) — but the inbound direction's first-ever segment
        // must not count as a second retransmit on top of that.
        assert_eq!(snap[0].packet_loss, (1.0 / 3.0) * 100.0);
    }

    #[test]
    fn pure_acks_are_never_counted_as_retransmits() {
        // Regression test for the "misfires on every plain ACK" finding:
        // zero-payload segments reusing the previous sequence number (which
        // is how real ACKs behave) must not inflate packet_loss at all.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let syn = tcp_packet(
            true,
            TcpFlags {
                syn: true,
                ack: false,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        let data = tcp_packet_with_payload(true, TcpFlags::default(), 100, vec![1, 2, 3]);
        let ack1 = tcp_packet(
            false,
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        let ack2 = tcp_packet(
            false,
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        table.observe(&syn, &L7Info::None, 0);
        table.observe(&data, &L7Info::None, 1);
        table.observe(&ack1, &L7Info::None, 2);
        table.observe(&ack2, &L7Info::None, 3);

        let snap = table.snapshot(1000);
        assert_eq!(snap[0].packet_loss, 0.0);
    }

    #[test]
    fn observe_reports_is_retransmit_only_on_the_repeated_segment() {
        // JAM-12: the retransmission finding needs a per-packet signal, not
        // just the aggregate packet_loss percentage snapshot() already
        // reports — same underlying detection, exposed per observe() call.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let out1 = tcp_packet_with_payload(true, TcpFlags::default(), 60, vec![1, 2, 3]);
        let out2 = tcp_packet_with_payload(true, TcpFlags::default(), 60, vec![1, 2, 3]);

        let first = table.observe(&out1, &L7Info::None, 0).unwrap();
        assert!(
            !first.is_retransmit,
            "the first segment in a direction is never a retransmit"
        );

        let second = table.observe(&out2, &L7Info::None, 1).unwrap();
        assert!(
            second.is_retransmit,
            "a repeated sequence number on the same direction is a retransmit"
        );
    }

    #[test]
    fn a_wrapped_sequence_number_is_not_misclassified_as_a_retransmit() {
        // A long-lived, high-throughput flow's sequence number wraps past
        // u32::MAX; the first legitimate post-wrap segment has a numerically
        // smaller seq than the last pre-wrap one, but is not a retransmit.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let pre_wrap = ParsedPacket {
            seq: Some(u32::MAX - 10),
            ..tcp_packet_with_payload(true, TcpFlags::default(), 60, vec![1, 2, 3])
        };
        let post_wrap = ParsedPacket {
            seq: Some(50),
            ..tcp_packet_with_payload(true, TcpFlags::default(), 60, vec![4, 5, 6])
        };

        table.observe(&pre_wrap, &L7Info::None, 0).unwrap();
        let result = table.observe(&post_wrap, &L7Info::None, 1).unwrap();
        assert!(
            !result.is_retransmit,
            "a post-wrap segment must not be flagged just because its numeric seq is smaller"
        );
    }

    #[test]
    fn a_genuine_retransmit_is_still_detected_near_the_wraparound_boundary() {
        // The wraparound-safe comparison must not become permissive near
        // the boundary — a real retransmit (same seq observed twice) right
        // before the wrap is still a retransmit.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let near_wrap = ParsedPacket {
            seq: Some(u32::MAX - 10),
            ..tcp_packet_with_payload(true, TcpFlags::default(), 60, vec![1, 2, 3])
        };
        let repeat = ParsedPacket {
            seq: Some(u32::MAX - 10),
            ..tcp_packet_with_payload(true, TcpFlags::default(), 60, vec![1, 2, 3])
        };

        table.observe(&near_wrap, &L7Info::None, 0).unwrap();
        let result = table.observe(&repeat, &L7Info::None, 1).unwrap();
        assert!(
            result.is_retransmit,
            "an exact seq repeat near the wraparound boundary is still a retransmit"
        );
    }

    #[test]
    fn observe_reports_rst_transitioned_only_on_the_first_rst_for_a_flow() {
        // JAM-12: the connection-reset finding must fire once per flow
        // lifetime, not once per RST-flagged packet (a flow can see more
        // than one RST, e.g. a retransmitted RST).
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let syn = tcp_packet(
            true,
            TcpFlags {
                syn: true,
                ack: false,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        let rst1 = tcp_packet(
            true,
            TcpFlags {
                syn: false,
                ack: false,
                fin: false,
                rst: true,
                ..Default::default()
            },
            60,
        );
        let rst2 = tcp_packet(
            true,
            TcpFlags {
                syn: false,
                ack: false,
                fin: false,
                rst: true,
                ..Default::default()
            },
            60,
        );

        let syn_result = table.observe(&syn, &L7Info::None, 0).unwrap();
        assert!(!syn_result.rst_transitioned);
        assert_eq!(
            syn_result.connection_id, None,
            "connection_id is only populated on the transitioning packet"
        );

        let first_rst = table.observe(&rst1, &L7Info::None, 5).unwrap();
        assert!(
            first_rst.rst_transitioned,
            "the first RST on this flow must transition"
        );
        assert_eq!(
            first_rst.connection_id.as_deref(),
            Some("Tcp-192.168.1.10:51000-93.184.216.34:443")
        );

        let second_rst = table.observe(&rst2, &L7Info::None, 10).unwrap();
        assert!(
            !second_rst.rst_transitioned,
            "an already-reset flow must not transition again"
        );
        assert_eq!(
            second_rst.connection_id, None,
            "no transition on this packet, so no connection_id either"
        );
    }

    /// Builds a bare TCP packet like `tcp_packet`, but lets the caller choose
    /// the remote port so distinct-flow tests can produce two separate
    /// `FlowKey`s instead of colliding on the fixture's hardcoded remote.
    fn tcp_packet_to(local_is_src: bool, flags: TcpFlags, remote_port: u16) -> ParsedPacket {
        let (src_ip, dst_ip, src_port, dst_port) = if local_is_src {
            (
                "192.168.1.10".to_string(),
                "93.184.216.34".to_string(),
                51000u16,
                remote_port,
            )
        } else {
            (
                "93.184.216.34".to_string(),
                "192.168.1.10".to_string(),
                remote_port,
                51000u16,
            )
        };
        ParsedPacket {
            src_mac: "aa:aa:aa:aa:aa:aa".into(),
            dst_mac: "bb:bb:bb:bb:bb:bb".into(),
            src_ip,
            dst_ip,
            protocol: TransportProtocol::Tcp,
            src_port: Some(src_port),
            dst_port: Some(dst_port),
            tcp_flags: Some(flags),
            seq: Some(1000),
            ttl: 64,
            total_len: 60,
            payload: vec![],
            header_bytes: vec![],
            ip_header_len: 20,
            transport_header_len: 20,
            ip_version: 4,
            ip_checksum: Some(0),
            vlan_tag: None,
            ip_declared_payload_len: 0,
            ip_fragment: None,
        }
    }

    #[test]
    fn evicts_time_wait_flow_after_two_minutes_idle() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let fin = tcp_packet(
            true,
            TcpFlags {
                syn: false,
                ack: false,
                fin: true,
                rst: false,
                ..Default::default()
            },
            60,
        );
        table.observe(&fin, &L7Info::None, 0);

        // idle = 120_001ms > the 120_000ms TIME_WAIT/CLOSE_WAIT threshold.
        let evicted = table.evict_stale(120_001);
        assert_eq!(evicted.len(), 1);
        assert_eq!(table.snapshot(120_001).len(), 0);
    }

    #[test]
    fn does_not_evict_time_wait_flow_before_threshold() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let fin = tcp_packet(
            true,
            TcpFlags {
                syn: false,
                ack: false,
                fin: true,
                rst: false,
                ..Default::default()
            },
            60,
        );
        table.observe(&fin, &L7Info::None, 0);

        // idle = exactly 120_000ms, not yet past the threshold.
        let evicted = table.evict_stale(120_000);
        assert!(evicted.is_empty());
        assert_eq!(table.snapshot(120_000).len(), 1);
    }

    #[test]
    fn evicts_established_flow_past_ceiling_even_though_status_is_active() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let syn = tcp_packet(
            true,
            TcpFlags {
                syn: true,
                ack: false,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        let ack = tcp_packet(
            true,
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        table.observe(&syn, &L7Info::None, 0);
        table.observe(&ack, &L7Info::None, 5);

        // idle = 1_800_001ms > the 1_800_000ms ceiling — ESTABLISHED isn't
        // exempt from the ceiling just because it's not a closing status.
        let evicted = table.evict_stale(5 + 1_800_001);
        assert_eq!(evicted.len(), 1);
        assert_eq!(table.snapshot(5 + 1_800_001).len(), 0);
    }

    #[test]
    fn does_not_evict_established_flow_under_ceiling() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let syn = tcp_packet(
            true,
            TcpFlags {
                syn: true,
                ack: false,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        let ack = tcp_packet(
            true,
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        table.observe(&syn, &L7Info::None, 0);
        table.observe(&ack, &L7Info::None, 5);

        // idle = 1_800_000ms, exactly at the ceiling — not yet past it. An
        // idle-but-alive long-lived connection (e.g. an idle SSH session)
        // must survive under the ceiling.
        let evicted = table.evict_stale(5 + 1_800_000);
        assert!(evicted.is_empty());
        assert_eq!(table.snapshot(5 + 1_800_000).len(), 1);
    }

    #[test]
    fn evict_stale_leaves_other_flows_in_table() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);

        // Stale flow: FIN'd long ago on remote port 443.
        let fin = tcp_packet_to(
            true,
            TcpFlags {
                syn: false,
                ack: false,
                fin: true,
                rst: false,
                ..Default::default()
            },
            443,
        );
        table.observe(&fin, &L7Info::None, 0);

        // Fresh flow: established just now on a different remote port.
        let syn = tcp_packet_to(
            true,
            TcpFlags {
                syn: true,
                ack: false,
                fin: false,
                rst: false,
                ..Default::default()
            },
            8443,
        );
        let ack = tcp_packet_to(
            true,
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                ..Default::default()
            },
            8443,
        );
        table.observe(&syn, &L7Info::None, 130_000);
        table.observe(&ack, &L7Info::None, 130_005);

        let now = 130_005 + 1; // stale flow idle ~130_006ms (> 120_000ms), fresh flow idle ~1ms
        let evicted = table.evict_stale(now);
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted.idle[0].remote_port, 443);

        let remaining = table.snapshot(now);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].key.remote_port, 8443);
    }

    #[test]
    fn reset_discards_every_flow_and_returns_their_keys() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let syn_a = tcp_packet_to(
            true,
            TcpFlags {
                syn: true,
                ..Default::default()
            },
            443,
        );
        let syn_b = tcp_packet_to(
            true,
            TcpFlags {
                syn: true,
                ..Default::default()
            },
            8443,
        );
        table.observe(&syn_a, &L7Info::None, 0);
        table.observe(&syn_b, &L7Info::None, 0);
        assert_eq!(table.snapshot(0).len(), 2);

        let closed = table.reset(vec!["10.0.0.5".to_string()]);

        assert_eq!(closed.len(), 2);
        let closed_ports: std::collections::HashSet<u16> =
            closed.iter().map(|k| k.remote_port).collect();
        assert_eq!(closed_ports, [443, 8443].into_iter().collect());
        assert!(
            table.snapshot(0).is_empty(),
            "reset must leave no flows behind"
        );
    }

    // KAN-314: the interface epoch lives in the table, so it changes and
    // is read under the same lock as the flows it describes.
    #[test]
    fn each_reset_raises_the_interface_epoch() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        assert_eq!(table.interface_epoch(), 0);
        table.reset(vec!["10.0.0.5".to_string()]);
        assert_eq!(table.interface_epoch(), 1);
        table.reset(vec![]);
        assert_eq!(table.interface_epoch(), 2);
    }

    #[test]
    fn direction_attribution_unavailable_reflects_a_runtime_reset() {
        // Regression test: a caller (the agent_status emitter) must be able
        // to read this live rather than caching it from startup — a runtime
        // `set_interface` switch (issue #69) to a properly-addressed
        // interface must clear this immediately, and a switch to an
        // addressless one must set it, not leave either state frozen.
        let mut table = FlowTable::new(vec![]); // starts with no known local address
        assert!(table.direction_attribution_unavailable());

        table.reset(vec!["10.0.0.5".to_string()]);
        assert!(
            !table.direction_attribution_unavailable(),
            "switching to an addressed interface must clear this immediately"
        );

        table.reset(vec![]);
        assert!(
            table.direction_attribution_unavailable(),
            "switching to an addressless interface must set this immediately"
        );
    }

    #[test]
    fn reset_replaces_local_addrs_so_direction_is_correct_for_the_new_interface() {
        // Regression test for issue #69's called-out risk: a stale
        // local_addrs after switching interfaces would make every packet's
        // direction wrong. Old local address (192.168.1.10) must no longer
        // count as local after reset; the new one (10.0.0.5) must.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        table.reset(vec!["10.0.0.5".to_string()]);

        // A packet whose source is the NEW local address, observed after
        // reset, must be attributed as outbound (i.e. actually recognized
        // as local) — snapshot's local_addr field on the resulting flow
        // confirms which side FlowTable decided was "this machine".
        let outbound = ParsedPacket {
            src_mac: "aa:aa:aa:aa:aa:aa".into(),
            dst_mac: "bb:bb:bb:bb:bb:bb".into(),
            src_ip: "10.0.0.5".to_string(),
            dst_ip: "93.184.216.34".to_string(),
            protocol: TransportProtocol::Tcp,
            src_port: Some(51000),
            dst_port: Some(443),
            tcp_flags: Some(TcpFlags {
                syn: true,
                ack: false,
                fin: false,
                rst: false,
                ..Default::default()
            }),
            seq: Some(1000),
            ttl: 64,
            total_len: 60,
            payload: vec![],
            header_bytes: vec![],
            ip_header_len: 20,
            transport_header_len: 20,
            ip_version: 4,
            ip_checksum: Some(0),
            vlan_tag: None,
            ip_declared_payload_len: 0,
            ip_fragment: None,
        };
        table.observe(&outbound, &L7Info::None, 0);
        let snap = table.snapshot(0);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].key.local_addr, "10.0.0.5");
    }

    #[test]
    fn rst_after_established_is_treated_as_closing_not_syn_sent() {
        // Regression test for the "RST-closed flows evade the 2-minute path"
        // finding: after SYN -> SYN/ACK -> ACK -> RST, the flow must report a
        // closing status (not fall through to "SYN_SENT" just because
        // syn_sent_at_ms is still set) and must be eligible for the same
        // 120s idle eviction as a FIN-closed flow.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let syn = tcp_packet(
            true,
            TcpFlags {
                syn: true,
                ack: false,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        let synack = tcp_packet(
            false,
            TcpFlags {
                syn: true,
                ack: true,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        let ack = tcp_packet(
            true,
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        let rst = tcp_packet(
            true,
            TcpFlags {
                syn: false,
                ack: false,
                fin: false,
                rst: true,
                ..Default::default()
            },
            60,
        );
        table.observe(&syn, &L7Info::None, 0);
        table.observe(&synack, &L7Info::None, 5);
        table.observe(&ack, &L7Info::None, 10);
        table.observe(&rst, &L7Info::None, 15);

        let snap = table.snapshot(15);
        assert_eq!(snap[0].status, "TIME_WAIT");

        // idle = 120_001ms > the 120_000ms TIME_WAIT/CLOSE_WAIT threshold —
        // an RST-closed flow must not wait for the 30-minute ceiling.
        let evicted = table.evict_stale(15 + 120_001);
        assert_eq!(evicted.len(), 1);
    }

    #[test]
    fn evicts_syn_sent_flow_after_thirty_seconds_idle() {
        // Regression test: a connection attempt that never completes (SYN
        // out, nothing back) must not sit for the full 30-minute ceiling.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let syn = tcp_packet(
            true,
            TcpFlags {
                syn: true,
                ack: false,
                fin: false,
                rst: false,
                ..Default::default()
            },
            60,
        );
        table.observe(&syn, &L7Info::None, 0);

        assert!(
            table.evict_stale(30_000).is_empty(),
            "not yet past the 30s SYN_SENT threshold"
        );
        let evicted = table.evict_stale(30_001);
        assert_eq!(evicted.len(), 1);
    }

    #[test]
    fn evicts_udp_flow_after_sixty_seconds_idle() {
        // Regression test: UDP flows always report "ESTABLISHED" (no closing
        // handshake exists), so without a dedicated idle timeout they'd sit
        // for the full 30-minute ceiling — turning ordinary DNS traffic into
        // an unbounded-growth vector.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let udp_packet = ParsedPacket {
            src_mac: "aa:aa:aa:aa:aa:aa".into(),
            dst_mac: "bb:bb:bb:bb:bb:bb".into(),
            src_ip: "192.168.1.10".to_string(),
            dst_ip: "8.8.8.8".to_string(),
            protocol: TransportProtocol::Udp,
            src_port: Some(60123),
            dst_port: Some(53),
            tcp_flags: None,
            seq: None,
            ttl: 64,
            total_len: 40,
            payload: vec![],
            header_bytes: vec![],
            ip_header_len: 20,
            transport_header_len: 8,
            ip_version: 4,
            ip_checksum: Some(0),
            vlan_tag: None,
            ip_declared_payload_len: 0,
            ip_fragment: None,
        };
        table.observe(&udp_packet, &L7Info::None, 0);

        assert!(
            table.evict_stale(60_000).is_empty(),
            "not yet past the 60s UDP idle threshold"
        );
        let evicted = table.evict_stale(60_001);
        assert_eq!(evicted.len(), 1);
    }

    #[test]
    fn enforces_max_flow_capacity_by_evicting_oldest() {
        // Regression test for the "no size cap" finding: once the table is
        // over `max_flows`, the least-recently-seen flows are evicted to
        // bring it back under the cap, independent of any idle timeout.
        let mut table = FlowTable::new_with_capacity(vec!["192.168.1.10".to_string()], 2);

        let a = tcp_packet_to(true, TcpFlags::default(), 1);
        let b = tcp_packet_to(true, TcpFlags::default(), 2);
        let c = tcp_packet_to(true, TcpFlags::default(), 3);
        table.observe(&a, &L7Info::None, 0);
        table.observe(&b, &L7Info::None, 10);
        table.observe(&c, &L7Info::None, 20);

        // All three flows are fresh (idle=0..20ms), so nothing is stale by
        // time alone — only the capacity cap should trigger an eviction.
        let evicted = table.evict_stale(20);
        assert_eq!(evicted.len(), 1);
        assert_eq!(
            evicted.capacity[0].remote_port, 1,
            "oldest (least-recently-seen) flow should be evicted first"
        );

        let remaining = table.snapshot(20);
        assert_eq!(remaining.len(), 2);
        let remaining_ports: Vec<u16> = remaining.iter().map(|s| s.key.remote_port).collect();
        assert!(remaining_ports.contains(&2));
        assert!(remaining_ports.contains(&3));
    }

    #[test]
    fn observe_records_ja3_from_a_tls_client_hello_and_keeps_it_across_later_non_tls_packets() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        // `tcp_packet` (the existing fixture-building helper in this test
        // module) always targets remote 93.184.216.34:443.
        let packet = tcp_packet(true, TcpFlags::default(), 60);
        let l7 = L7Info::TlsClientHello {
            sni: "example.com".to_string(),
            ja3: Some("abc123".to_string() + &"0".repeat(26)), // 32-char hex-like JA3 hash
            ja3_label: Some("matches Chrome 12x"),
            client_random: Some(vec![0xab; 32]),
            sni_offset: 0,
            sni_len: 0,
        };
        table.observe(&packet, &l7, 0);
        table.observe(&packet, &L7Info::None, 100); // a later, non-ClientHello packet on the same flow

        let snaps = table.snapshot(200);
        let snap = snaps
            .iter()
            .find(|s| s.key.remote_addr == "93.184.216.34")
            .expect("flow present");
        assert!(snap.ja3_fingerprint.is_some());
        assert_eq!(snap.ja3_label, Some("matches Chrome 12x"));
        assert_eq!(snap.client_random, Some(vec![0xab; 32]));
    }

    #[test]
    fn client_random_for_returns_none_until_a_client_hello_is_observed() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let packet = tcp_packet(true, TcpFlags::default(), 60);
        let key = FlowKey {
            protocol: TransportProtocol::Tcp,
            local_addr: "192.168.1.10".to_string(),
            local_port: 51000,
            remote_addr: "93.184.216.34".to_string(),
            remote_port: 443,
        };
        assert!(table.client_random_for(&key).is_none());

        table.observe(&packet, &L7Info::None, 0);
        assert!(
            table.client_random_for(&key).is_none(),
            "no ClientHello observed yet"
        );

        let l7 = L7Info::TlsClientHello {
            sni: "example.com".to_string(),
            ja3: Some("x".to_string()),
            ja3_label: None,
            client_random: Some(vec![0x42; 32]),
            sni_offset: 0,
            sni_len: 0,
        };
        table.observe(&packet, &l7, 1);
        assert_eq!(table.client_random_for(&key), Some(vec![0x42; 32]));
        assert_eq!(table.client_is_outbound_for(&key), Some(true));
    }

    #[test]
    fn retains_each_direction_initial_syn_sequence_for_late_tls_attribution() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let outbound_syn = ParsedPacket {
            seq: Some(u32::MAX),
            ..tcp_packet(
                true,
                TcpFlags {
                    syn: true,
                    ..Default::default()
                },
                60,
            )
        };
        let inbound_syn_ack = ParsedPacket {
            seq: Some(700),
            ..tcp_packet(
                false,
                TcpFlags {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                60,
            )
        };
        table.observe(&outbound_syn, &L7Info::None, 1);
        table.observe(&inbound_syn_ack, &L7Info::None, 2);
        let (key, _) = table.key_for(&outbound_syn).unwrap();
        assert_eq!(table.tcp_syn_sequence_for(&key, true), Some(u32::MAX));
        assert_eq!(table.tcp_syn_sequence_for(&key, false), Some(700));
    }

    #[test]
    fn udp_flows_report_established_not_a_tcp_closing_state() {
        // Regression test: a flow with no tcp_flags (UDP, e.g. DNS) must not
        // default to "CLOSE_WAIT" — that names a TCP state it never entered.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let udp_packet = ParsedPacket {
            src_mac: "aa:aa:aa:aa:aa:aa".into(),
            dst_mac: "bb:bb:bb:bb:bb:bb".into(),
            src_ip: "192.168.1.10".to_string(),
            dst_ip: "8.8.8.8".to_string(),
            protocol: TransportProtocol::Udp,
            src_port: Some(60123),
            dst_port: Some(53),
            tcp_flags: None,
            seq: None,
            ttl: 64,
            total_len: 40,
            payload: vec![],
            header_bytes: vec![],
            ip_header_len: 20,
            transport_header_len: 8,
            ip_version: 4,
            ip_checksum: Some(0),
            vlan_tag: None,
            ip_declared_payload_len: 0,
            ip_fragment: None,
        };
        table.observe(&udp_packet, &L7Info::None, 0);

        let snap = table.snapshot(1000);
        assert_eq!(snap[0].status, "ESTABLISHED");
    }

    fn packet_between(src_ip: &str, dst_ip: &str) -> ParsedPacket {
        ParsedPacket {
            src_mac: "aa:aa:aa:aa:aa:aa".into(),
            dst_mac: "bb:bb:bb:bb:bb:bb".into(),
            src_ip: src_ip.to_string(),
            dst_ip: dst_ip.to_string(),
            protocol: TransportProtocol::Tcp,
            src_port: Some(51000),
            dst_port: Some(443),
            tcp_flags: Some(TcpFlags::default()),
            seq: Some(1000),
            ttl: 64,
            total_len: 60,
            payload: vec![],
            header_bytes: vec![],
            ip_header_len: 20,
            transport_header_len: 20,
            ip_version: 4,
            ip_checksum: Some(0),
            vlan_tag: None,
            ip_declared_payload_len: 0,
            ip_fragment: None,
        }
    }

    #[test]
    fn with_no_local_addrs_a_packet_still_produces_a_flow_using_canonical_endpoint_ordering() {
        let mut table = FlowTable::new(vec![]); // empty — the replay-with-no-hint case
        let packet = packet_between("203.0.113.5", "198.51.100.9");
        table.observe(&packet, &L7Info::None, 0);

        let flows = table.snapshot(0);
        assert_eq!(
            flows.len(),
            1,
            "an empty local_addrs list must not silently drop every packet"
        );
        // Canonical ordering compares (ip, port) pairs and picks the
        // lexicographically-smaller endpoint as "local" — regardless of
        // which side happens to be this packet's src — so that a reply
        // packet (with src/dst swapped) still maps to the same FlowKey. See
        // merges_both_directions_into_one_flow_when_local_addrs_is_empty.
        assert_eq!(
            flows[0].key.local_addr, "198.51.100.9",
            "canonical ordering picks the lexicographically-smaller endpoint as local"
        );
    }

    #[test]
    fn with_local_addrs_set_but_not_matching_either_side_the_packet_is_still_dropped() {
        let mut table = FlowTable::new(vec!["10.0.0.1".to_string()]); // non-empty, but doesn't match this packet
        let packet = packet_between("203.0.113.5", "198.51.100.9");
        table.observe(&packet, &L7Info::None, 0);

        assert_eq!(
            table.snapshot(0).len(),
            0,
            "a non-empty, non-matching local_addrs list keeps its existing drop behavior — only the EMPTY case gets the new fallback"
        );
    }

    #[test]
    fn total_flows_observed_counts_distinct_flows_not_packets() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let packet = tcp_packet(true, TcpFlags::default(), 60);
        table.observe(&packet, &L7Info::None, 0);
        table.observe(&packet, &L7Info::None, 100); // same flow, second packet
        table.observe(&packet, &L7Info::None, 200); // same flow, third packet
        assert_eq!(
            table.total_flows_observed(),
            1,
            "repeated packets on the same flow must not inflate the observed count"
        );
    }

    #[test]
    fn capacity_and_idle_evictions_are_counted_separately() {
        let mut table = FlowTable::new_with_capacity(vec!["10.0.0.1".to_string()], 1);
        let a = ParsedPacket {
            src_mac: "aa:aa:aa:aa:aa:aa".into(),
            dst_mac: "bb:bb:bb:bb:bb:bb".into(),
            src_ip: "10.0.0.1".to_string(),
            dst_ip: "93.184.216.34".to_string(),
            protocol: TransportProtocol::Tcp,
            src_port: Some(51000),
            dst_port: Some(443),
            tcp_flags: Some(TcpFlags::default()),
            seq: Some(1000),
            ttl: 64,
            total_len: 60,
            payload: vec![],
            header_bytes: vec![],
            ip_header_len: 20,
            transport_header_len: 20,
            ip_version: 4,
            ip_checksum: Some(0),
            vlan_tag: None,
            ip_declared_payload_len: 0,
            ip_fragment: None,
        };
        let b = ParsedPacket {
            dst_port: Some(444),
            ..a.clone()
        }; // distinct key from a
        table.observe(&a, &L7Info::None, 0);
        table.observe(&b, &L7Info::None, 0); // exceeds capacity 1 — evicts a

        let evicted = table.evict_stale(0);
        assert_eq!(evicted.capacity.len(), 1);
        assert_eq!(evicted.idle.len(), 0);
        assert_eq!(table.capacity_evictions(), 1);
        assert_eq!(table.idle_evictions(), 0);
    }

    fn udp_packet_to(local_is_src: bool, remote_port: u16, len: u16) -> ParsedPacket {
        let (src_ip, dst_ip, src_port, dst_port) = if local_is_src {
            (
                "192.168.1.10".to_string(),
                "93.184.216.34".to_string(),
                51000u16,
                remote_port,
            )
        } else {
            (
                "93.184.216.34".to_string(),
                "192.168.1.10".to_string(),
                remote_port,
                51000u16,
            )
        };
        ParsedPacket {
            src_mac: "aa:aa:aa:aa:aa:aa".into(),
            dst_mac: "bb:bb:bb:bb:bb:bb".into(),
            src_ip,
            dst_ip,
            protocol: TransportProtocol::Udp,
            src_port: Some(src_port),
            dst_port: Some(dst_port),
            tcp_flags: None,
            seq: None,
            ttl: 64,
            total_len: len,
            payload: vec![],
            header_bytes: vec![],
            ip_header_len: 20,
            transport_header_len: 8,
            ip_version: 4,
            ip_checksum: Some(0),
            vlan_tag: None,
            ip_declared_payload_len: 0,
            ip_fragment: None,
        }
    }

    // JAM-13: measured protocol hierarchy. `protocol_hierarchy()` must nest
    // eth -> ip -> transport -> app-protocol so percentages at every level
    // are derived from real counters, not the static per-layer illustration
    // `ProtocolMatrixView` used to render.

    #[test]
    fn protocol_hierarchy_nests_a_single_packet_by_layer() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let http = tcp_packet_with_payload(
            true,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
            100,
            b"GET / HTTP/1.1".to_vec(),
        );
        table.observe(
            &http,
            &L7Info::Http {
                method: "GET".to_string(),
                path: "/".to_string(),
            },
            0,
        );

        let root = table.protocol_hierarchy();
        assert_eq!(root.bytes, 100);
        assert_eq!(root.packets, 1);

        let eth = root
            .children()
            .find(|(name, _)| *name == "Ethernet")
            .map(|(_, n)| n)
            .expect("Ethernet node");
        assert_eq!(eth.bytes, 100);

        let ip = eth
            .children()
            .find(|(name, _)| *name == "IP")
            .map(|(_, n)| n)
            .expect("IP node");
        assert_eq!(ip.bytes, 100);

        let tcp = ip
            .children()
            .find(|(name, _)| *name == "TCP")
            .map(|(_, n)| n)
            .expect("TCP node");
        assert_eq!(tcp.bytes, 100);
        assert_eq!(tcp.packets, 1);

        let http_node = tcp
            .children()
            .find(|(name, _)| *name == "HTTP")
            .map(|(_, n)| n)
            .expect("HTTP node");
        assert_eq!(http_node.bytes, 100);
        assert_eq!(http_node.packets, 1);
    }

    #[test]
    fn protocol_hierarchy_separates_transport_protocols_under_ip() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let tcp_pkt = tcp_packet_to(
            true,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
            443,
        );
        let tcp_pkt = ParsedPacket {
            total_len: 60,
            ..tcp_pkt
        };
        let udp_pkt = udp_packet_to(true, 53, 40);

        table.observe(&tcp_pkt, &L7Info::None, 0);
        table.observe(
            &udp_pkt,
            &L7Info::Dns {
                query_name: "example.com".to_string(),
                id: 1,
                qtype: 1,
            },
            0,
        );

        let root = table.protocol_hierarchy();
        let ip = root
            .children()
            .find(|(name, _)| *name == "Ethernet")
            .map(|(_, n)| n)
            .unwrap()
            .children()
            .find(|(name, _)| *name == "IP")
            .map(|(_, n)| n)
            .unwrap();

        let tcp = ip
            .children()
            .find(|(name, _)| *name == "TCP")
            .map(|(_, n)| n)
            .expect("TCP node");
        let udp = ip
            .children()
            .find(|(name, _)| *name == "UDP")
            .map(|(_, n)| n)
            .expect("UDP node");
        assert_eq!(tcp.bytes, 60);
        assert_eq!(udp.bytes, 40);
        // Children must sum exactly to the parent — this is what "percentages
        // sum correctly at each level" reduces to as an invariant on the tree.
        assert_eq!(ip.bytes, tcp.bytes + udp.bytes);

        let dns = udp
            .children()
            .find(|(name, _)| *name == "DNS")
            .map(|(_, n)| n)
            .expect("DNS node");
        assert_eq!(dns.bytes, 40);
    }

    #[test]
    fn app_protocol_basis_says_how_the_protocol_was_named() {
        // KAN-215: a port guess is `Port`, a decoded payload is `Decoded`
        // (and wins over an earlier guess), nothing at all is `None`.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let ack = TcpFlags {
            ack: true,
            ..Default::default()
        };
        table.observe(&tcp_packet_to(true, ack, 80), &L7Info::None, 0);
        table.observe(&tcp_packet_to(true, ack, 9999), &L7Info::None, 0);
        let basis = |table: &mut FlowTable, port: u16| {
            table
                .snapshot(1_000)
                .into_iter()
                .find(|s| s.key.remote_port == port)
                .map(|s| (s.app_protocol_basis, s.loss_segments))
                .unwrap()
        };
        assert_eq!(basis(&mut table, 80).0, AppProtocolBasis::Port);
        assert_eq!(basis(&mut table, 9999), (AppProtocolBasis::None, 0));
        table.observe(
            &tcp_packet_to(true, ack, 80),
            &L7Info::Http {
                method: "GET".into(),
                path: "/".into(),
            },
            0,
        );
        assert_eq!(basis(&mut table, 80).0, AppProtocolBasis::Decoded);
    }

    #[test]
    fn protocol_hierarchy_has_a_visible_undecoded_bucket() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        // Port 9999 matches no well_known_protocol guess and carries no
        // recognized L7Info, so it must still show up somewhere in the
        // tree — never silently rounded away.
        let unidentified = tcp_packet_to(
            true,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
            9999,
        );
        table.observe(&unidentified, &L7Info::None, 0);

        let root = table.protocol_hierarchy();
        let tcp = root
            .children()
            .find(|(name, _)| *name == "Ethernet")
            .map(|(_, n)| n)
            .unwrap()
            .children()
            .find(|(name, _)| *name == "IP")
            .map(|(_, n)| n)
            .unwrap()
            .children()
            .find(|(name, _)| *name == "TCP")
            .map(|(_, n)| n)
            .unwrap();

        let undecoded = tcp
            .children()
            .find(|(name, _)| *name == "Unknown")
            .map(|(_, n)| n);
        assert!(
            undecoded.is_some(),
            "unidentified traffic must have its own visible bucket, not be dropped"
        );
        assert_eq!(undecoded.unwrap().bytes, 60);
    }

    #[test]
    fn protocol_hierarchy_survives_flow_eviction() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let syn = tcp_packet(
            true,
            TcpFlags {
                syn: true,
                ..Default::default()
            },
            60,
        );
        table.observe(&syn, &L7Info::None, 0);
        assert_eq!(table.protocol_hierarchy().bytes, 60);

        // Evict every flow in the table (past the SYN_SENT idle ceiling).
        let evicted = table.evict_stale(30_001);
        assert_eq!(evicted.len(), 1);
        assert!(
            table.snapshot(30_001).is_empty(),
            "flow must actually be gone from the live table"
        );

        // The cumulative hierarchy must not have forgotten the traffic that
        // already happened — this is the main correctness trap the task
        // calls out (flow.rs's eviction, not the hierarchy itself).
        assert_eq!(table.protocol_hierarchy().bytes, 60);
    }

    fn icmp_packet(len: u16) -> ParsedPacket {
        ParsedPacket {
            src_mac: "aa:aa:aa:aa:aa:aa".into(),
            dst_mac: "bb:bb:bb:bb:bb:bb".into(),
            src_ip: "192.168.1.10".into(),
            dst_ip: "93.184.216.34".into(),
            protocol: TransportProtocol::Icmp,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            seq: None,
            ttl: 64,
            total_len: len,
            payload: vec![],
            header_bytes: vec![],
            ip_header_len: 20,
            transport_header_len: 8,
            ip_version: 4,
            ip_checksum: Some(0),
            vlan_tag: None,
            ip_declared_payload_len: 0,
            ip_fragment: None,
        }
    }

    #[test]
    fn protocol_hierarchy_counts_icmp_traffic_even_though_it_has_no_flow() {
        // ICMP has no ports, so key_for() (and therefore the rest of
        // observe()'s per-flow accounting) never applies to it — but the
        // packet still traversed Ethernet/IP and must not silently vanish
        // from the measured hierarchy just because it has no FlowKey.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let ping = icmp_packet(60);
        assert!(
            table.observe(&ping, &L7Info::None, 0).is_none(),
            "ICMP still has no FlowKey/ObserveResult — unchanged existing behavior"
        );

        let root = table.protocol_hierarchy();
        assert_eq!(
            root.bytes, 60,
            "ICMP traffic must still count toward the capture total"
        );
        let icmp = root
            .children()
            .find(|(name, _)| *name == "Ethernet")
            .map(|(_, n)| n)
            .unwrap()
            .children()
            .find(|(name, _)| *name == "IP")
            .map(|(_, n)| n)
            .unwrap()
            .children()
            .find(|(name, _)| *name == "ICMP")
            .map(|(_, n)| n);
        assert!(
            icmp.is_some(),
            "ICMP must have its own visible node under IP, not be dropped"
        );
        assert_eq!(icmp.unwrap().bytes, 60);
        assert!(
            icmp.unwrap().children().next().is_none(),
            "ICMP has no app-layer concept — no spurious child"
        );
    }

    #[test]
    fn protocol_hierarchy_children_are_ordered_deterministically() {
        // Insertion order here (UDP, then TCP, then ICMP) is deliberately
        // not alphabetical — this must not affect the read-back order. A
        // plain HashMap's iteration order isn't guaranteed to stay fixed
        // across process restarts (a different random hash seed can
        // reorder the same keys), which would make the wire's
        // protocol_hierarchy_update payload nondeterministic for otherwise
        // byte-identical traffic across two agent runs.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        table.observe(&udp_packet_to(true, 53, 10), &L7Info::None, 0);
        table.observe(
            &tcp_packet_to(
                true,
                TcpFlags {
                    ack: true,
                    ..Default::default()
                },
                443,
            ),
            &L7Info::None,
            0,
        );
        table.observe(&icmp_packet(10), &L7Info::None, 0);

        let ip = table
            .protocol_hierarchy()
            .children()
            .find(|(name, _)| *name == "Ethernet")
            .map(|(_, n)| n)
            .unwrap()
            .children()
            .find(|(name, _)| *name == "IP")
            .map(|(_, n)| n)
            .unwrap();
        let names: Vec<&str> = ip.children().map(|(name, _)| name).collect();
        assert_eq!(
            names,
            vec!["ICMP", "TCP", "UDP"],
            "children must always read back in a fixed order"
        );
    }

    // JAM-14: per-host (endpoint) and per-(local,remote)-pair (conversation)
    // rollups, aggregated in the agent so totals survive flow eviction (but
    // not a rollup entry's own LRU eviction, KAN-131).

    #[test]
    fn fifty_short_lived_flows_to_one_host_collapse_into_one_endpoint_row() {
        // Acceptance criterion: "A host that opened 50 short-lived
        // connections appears as one endpoint row with correct totals."
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        for port in 1..=50u16 {
            let out = tcp_packet_to(true, TcpFlags::default(), port);
            table.observe(&out, &L7Info::None, 0);
        }
        let (endpoints, _) = table.endpoint_snapshot(1000);
        assert_eq!(
            endpoints.len(),
            1,
            "50 flows to the same remote host must collapse into one endpoint row"
        );
        assert_eq!(endpoints[0].host, "93.184.216.34");
        assert_eq!(endpoints[0].flow_count, 50);
        assert_eq!(endpoints[0].tx_bytes_total, 50 * 60);
        assert_eq!(endpoints[0].tx_packets_total, 50);
    }

    #[test]
    fn endpoint_totals_survive_eviction_of_every_contributing_flow() {
        // Acceptance criterion: "Totals include evicted and closed flows."
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let fin = tcp_packet(
            true,
            TcpFlags {
                syn: false,
                ack: false,
                fin: true,
                rst: false,
                ..Default::default()
            },
            100,
        );
        table.observe(&fin, &L7Info::None, 0);

        // idle = 120_001ms > the TIME_WAIT/CLOSE_WAIT threshold -- evicts the
        // only flow that ever contributed to this endpoint.
        let evicted = table.evict_stale(120_001);
        assert_eq!(evicted.len(), 1);
        assert!(
            table.snapshot(120_001).is_empty(),
            "the underlying flow is gone"
        );

        let (endpoints, _) = table.endpoint_snapshot(120_001);
        assert_eq!(
            endpoints.len(),
            1,
            "the endpoint rollup must survive its only flow's eviction"
        );
        assert_eq!(endpoints[0].tx_bytes_total, 100);
        assert_eq!(endpoints[0].flow_count, 1);
    }

    #[test]
    fn endpoint_rollup_tracks_byte_and_packet_totals_by_direction() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let out = tcp_packet(true, TcpFlags::default(), 100);
        let inb = tcp_packet(false, TcpFlags::default(), 250);
        table.observe(&out, &L7Info::None, 0);
        table.observe(&inb, &L7Info::None, 0);

        let (endpoints, _) = table.endpoint_snapshot(1000);
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].tx_bytes_total, 100);
        assert_eq!(endpoints[0].rx_bytes_total, 250);
        assert_eq!(endpoints[0].tx_packets_total, 1);
        assert_eq!(endpoints[0].rx_packets_total, 1);
    }

    #[test]
    fn endpoint_rollup_records_first_and_last_seen_across_multiple_flows() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        table.observe(
            &tcp_packet_to(true, TcpFlags::default(), 1),
            &L7Info::None,
            10,
        );
        table.observe(
            &tcp_packet_to(true, TcpFlags::default(), 2),
            &L7Info::None,
            500,
        );

        let (endpoints, _) = table.endpoint_snapshot(1000);
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].first_seen_ms, 10);
        assert_eq!(endpoints[0].last_seen_ms, 500);
    }

    #[test]
    fn endpoint_rollup_first_seen_is_correct_even_when_the_first_packet_is_at_time_zero() {
        // Regression guard: a naive "first_seen == 0 means uninitialized"
        // sentinel would keep resetting first_seen on every later packet
        // when the very first packet legitimately arrives at now_ms == 0.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        table.observe(&tcp_packet(true, TcpFlags::default(), 60), &L7Info::None, 0);
        table.observe(
            &tcp_packet(true, TcpFlags::default(), 60),
            &L7Info::None,
            200,
        );

        let (endpoints, _) = table.endpoint_snapshot(1000);
        assert_eq!(endpoints[0].first_seen_ms, 0);
        assert_eq!(endpoints[0].last_seen_ms, 200);
    }

    #[test]
    fn endpoint_rollup_computes_current_rate_from_this_tick_bytes_only() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        table.observe(
            &tcp_packet(true, TcpFlags::default(), 100),
            &L7Info::None,
            0,
        );
        let (first, _) = table.endpoint_snapshot(1000); // 1000ms elapsed
        assert_eq!(first[0].tx_speed, 100.0 / 1.0);

        // No new packets this tick -- rate must fall back to 0, not keep
        // reporting the previous tick's speed forever (same tick-draining
        // contract as FlowTable::snapshot's rx/tx_speed).
        let (second, _) = table.endpoint_snapshot(2000);
        assert_eq!(second[0].tx_speed, 0.0);
    }

    #[test]
    fn distinct_remote_hosts_get_distinct_endpoint_rows() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        table.observe(
            &tcp_packet_to(true, TcpFlags::default(), 1),
            &L7Info::None,
            0,
        );
        let other = ParsedPacket {
            src_mac: "aa:aa:aa:aa:aa:aa".into(),
            dst_mac: "bb:bb:bb:bb:bb:bb".into(),
            src_ip: "192.168.1.10".to_string(),
            dst_ip: "8.8.8.8".to_string(),
            protocol: TransportProtocol::Tcp,
            src_port: Some(51000),
            dst_port: Some(1),
            tcp_flags: Some(TcpFlags::default()),
            seq: Some(1000),
            ttl: 64,
            total_len: 60,
            payload: vec![],
            header_bytes: vec![],
            ip_header_len: 20,
            transport_header_len: 20,
            ip_version: 4,
            ip_checksum: Some(0),
            vlan_tag: None,
            ip_declared_payload_len: 0,
            ip_fragment: None,
        };
        table.observe(&other, &L7Info::None, 0);

        let (endpoints, _) = table.endpoint_snapshot(1000);
        assert_eq!(endpoints.len(), 2);
        let hosts: std::collections::HashSet<&str> =
            endpoints.iter().map(|e| e.host.as_str()).collect();
        assert_eq!(hosts, ["93.184.216.34", "8.8.8.8"].into_iter().collect());
    }

    #[test]
    fn conversation_rollup_is_keyed_by_local_and_remote_pair() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        table.observe(
            &tcp_packet_to(true, TcpFlags::default(), 1),
            &L7Info::None,
            0,
        );
        table.observe(
            &tcp_packet_to(true, TcpFlags::default(), 2),
            &L7Info::None,
            0,
        );

        let (conversations, _) = table.conversation_snapshot(1000);
        assert_eq!(
            conversations.len(),
            1,
            "both flows share the same (local, remote) pair despite different remote ports"
        );
        assert_eq!(conversations[0].local_addr, "192.168.1.10");
        assert_eq!(conversations[0].remote_addr, "93.184.216.34");
        assert_eq!(conversations[0].flow_count, 2);
    }

    #[test]
    fn conversation_rollup_reports_duration_from_first_to_last_seen() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        table.observe(
            &tcp_packet(true, TcpFlags::default(), 60),
            &L7Info::None,
            10,
        );
        table.observe(
            &tcp_packet(true, TcpFlags::default(), 60),
            &L7Info::None,
            310,
        );

        let (conversations, _) = table.conversation_snapshot(1000);
        assert_eq!(conversations[0].duration_ms, 300);
    }

    #[test]
    fn endpoint_rollup_records_the_most_recently_observed_ja3_label_for_the_host() {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let packet = tcp_packet(true, TcpFlags::default(), 60);
        let hello = L7Info::TlsClientHello {
            sni: "example.com".to_string(),
            ja3: Some("abc".to_string()),
            ja3_label: Some("matches Chrome 12x"),
            client_random: None,
            sni_offset: 0,
            sni_len: 0,
        };
        table.observe(&packet, &hello, 0);

        let (endpoints, _) = table.endpoint_snapshot(1000);
        assert_eq!(endpoints[0].ja3_label, Some("matches Chrome 12x"));
    }

    // KAN-131: the bounded rollup tables, flow counts by entry id, reset.

    const LOCAL_IP: &str = "192.168.1.10";

    fn rollup_table(
        local: Vec<String>,
        max_endpoints: usize,
        max_conversations: usize,
    ) -> FlowTable {
        FlowTable::new(local).with_rollup_config(RollupConfig {
            max_endpoints,
            max_conversations,
            top_n: 10,
        })
    }

    fn flow_packet(src_ip: &str, dst_ip: &str, src_port: u16, dst_port: u16) -> ParsedPacket {
        let mut packet = packet_between(src_ip, dst_ip);
        packet.src_port = Some(src_port);
        packet.dst_port = Some(dst_port);
        packet
    }

    /// An outbound packet from the local host's `local_port` to `remote`.
    fn out_to(remote: &str, local_port: u16) -> ParsedPacket {
        flow_packet(LOCAL_IP, remote, local_port, 443)
    }

    fn host_flow_count(table: &mut FlowTable, host: &str) -> (u64, bool) {
        let (rows, _) = table.endpoint_snapshot(1000);
        let row = rows.iter().find(|r| r.host == host).expect("host row");
        (row.flow_count, row.history_complete)
    }

    #[test]
    fn a_returning_host_on_a_live_flow_counts_that_flow() {
        let mut table = rollup_table(vec![LOCAL_IP.to_string()], 1, 1);
        table.observe(&out_to("10.0.0.1", 51000), &L7Info::None, 1);
        table.observe(&out_to("10.0.0.2", 51001), &L7Info::None, 2);
        table.observe(&out_to("10.0.0.1", 51000), &L7Info::None, 3);
        // A second packet on the same live flow must not count it again.
        table.observe(&out_to("10.0.0.1", 51000), &L7Info::None, 4);

        let (rows, _) = table.conversation_snapshot(1000);
        assert_eq!((rows[0].flow_count, rows[0].history_complete), (1, false));
        assert_eq!(host_flow_count(&mut table, "10.0.0.1"), (1, false));
    }

    #[test]
    fn two_live_flows_to_a_returning_host_count_two() {
        let mut table = rollup_table(vec![LOCAL_IP.to_string()], 1, 10);
        table.observe(&out_to("10.0.0.1", 51000), &L7Info::None, 1);
        table.observe(&out_to("10.0.0.1", 51001), &L7Info::None, 2);
        table.observe(&out_to("10.0.0.2", 51002), &L7Info::None, 3);
        table.observe(&out_to("10.0.0.1", 51000), &L7Info::None, 4);
        table.observe(&out_to("10.0.0.1", 51001), &L7Info::None, 5);
        table.observe(&out_to("10.0.0.1", 51000), &L7Info::None, 6);

        assert_eq!(host_flow_count(&mut table, "10.0.0.1"), (2, false));
    }

    #[test]
    fn the_same_holds_with_no_local_address() {
        // With no local address the lower (ip, port) pair is "local".
        let mut table = rollup_table(vec![], 1, 1);
        let to = |remote: &str| flow_packet("1.1.1.1", remote, 5000, 443);
        table.observe(&to("2.2.2.2"), &L7Info::None, 1);
        table.observe(&to("2.2.2.2"), &L7Info::None, 2);
        table.observe(&to("3.3.3.3"), &L7Info::None, 3);
        table.observe(&to("2.2.2.2"), &L7Info::None, 4);
        table.observe(&to("2.2.2.2"), &L7Info::None, 5);

        assert_eq!(host_flow_count(&mut table, "2.2.2.2"), (1, false));
        let (rows, _) = table.conversation_snapshot(1000);
        assert_eq!((rows[0].flow_count, rows[0].history_complete), (1, false));
    }

    #[test]
    fn rollups_survive_idle_and_capacity_flow_eviction() {
        let mut table = FlowTable::new_with_capacity(vec![LOCAL_IP.to_string()], 1);
        table.observe(&out_to("10.0.0.1", 51000), &L7Info::None, 1);
        table.observe(&out_to("10.0.0.2", 51001), &L7Info::None, 2);
        table.evict_stale(3);
        assert_eq!(table.capacity_evictions(), 1);
        let (rows, bounds) = table.endpoint_snapshot(10);
        assert_eq!((rows.len(), bounds.totals.tx_packets), (2, 2));

        table.evict_stale(10_000_000);
        assert_eq!(table.idle_evictions(), 1);
        assert!(table.snapshot(10_000_000).is_empty());
        let (rows, bounds) = table.endpoint_snapshot(10_000_001);
        assert_eq!((rows.len(), bounds.totals.tx_packets), (2, 2));
        let (rows, bounds) = table.conversation_snapshot(10_000_001);
        assert_eq!((rows.len(), bounds.totals.tx_packets), (2, 2));
    }

    #[test]
    fn the_tables_evict_independently() {
        let mut table = rollup_table(vec![LOCAL_IP.to_string()], 2, 10);
        for (i, remote) in ["10.0.0.1", "10.0.0.2", "10.0.0.3"].iter().enumerate() {
            table.observe(&out_to(remote, 51000 + i as u16), &L7Info::None, i as u64);
        }
        assert_eq!(table.endpoint_snapshot(1000).1.evictions, 1);
        assert_eq!(table.conversation_snapshot(1000).1.evictions, 0);
    }

    #[test]
    fn an_unparsable_address_is_counted_and_not_recorded() {
        let mut table = rollup_table(vec![LOCAL_IP.to_string()], 10, 10);
        table.observe(&out_to("not-an-ip", 51000), &L7Info::None, 1);
        assert_eq!(
            table.snapshot(1).len(),
            1,
            "the flow itself is still tracked"
        );
        let (rows, bounds) = table.endpoint_snapshot(1000);
        assert_eq!(
            (rows.len(), bounds.unkeyed, bounds.totals.tx_packets),
            (0, 1, 0)
        );
        let (rows, bounds) = table.conversation_snapshot(1000);
        assert_eq!(
            (rows.len(), bounds.unkeyed, bounds.totals.tx_packets),
            (0, 1, 0)
        );

        let mut table = rollup_table(vec!["not-an-ip".to_string()], 10, 10);
        table.observe(
            &flow_packet("not-an-ip", "10.0.0.1", 51000, 443),
            &L7Info::None,
            1,
        );
        assert_eq!(
            table.snapshot(1).len(),
            1,
            "the flow itself is still tracked"
        );
        let (rows, bounds) = table.endpoint_snapshot(1000);
        assert_eq!((rows.len(), bounds.unkeyed), (1, 0));
        let (rows, bounds) = table.conversation_snapshot(1000);
        assert_eq!((rows.len(), bounds.unkeyed), (0, 1));
    }

    #[test]
    fn ipv4_and_ipv6_render_as_before() {
        let mut table = rollup_table(vec![LOCAL_IP.to_string()], 10, 10);
        let hosts = ["93.184.216.34", "2001:db8::1", "::ffff:1.2.3.4"];
        for (i, remote) in hosts.iter().enumerate() {
            table.observe(&out_to(remote, 51000 + i as u16), &L7Info::None, 1);
        }
        let (endpoints, _) = table.endpoint_snapshot(1000);
        let (conversations, _) = table.conversation_snapshot(1000);
        for remote in hosts {
            assert!(endpoints.iter().any(|e| e.host == remote), "{remote}");
            assert!(
                conversations
                    .iter()
                    .any(|c| c.remote_addr == remote && c.local_addr == LOCAL_IP),
                "{remote}"
            );
        }
    }

    #[test]
    fn reset_clears_rollups_and_bounds() {
        let mut table = rollup_table(vec![LOCAL_IP.to_string()], 1, 1);
        table.observe(&out_to("10.0.0.1", 51000), &L7Info::None, 1);
        table.observe(&out_to("10.0.0.2", 51001), &L7Info::None, 2);
        table.observe(&out_to("not-an-ip", 51002), &L7Info::None, 3);
        let hierarchy_before = (
            table.protocol_hierarchy().bytes,
            table.protocol_hierarchy().packets,
        );
        let (_, bounds) = table.endpoint_snapshot(5000);
        assert!(bounds.evictions > 0 && bounds.unkeyed > 0 && bounds.evicted.tx_packets > 0);
        table.conversation_snapshot(5000);

        table.reset(vec![LOCAL_IP.to_string()]);

        let (endpoints, endpoint_bounds) = table.endpoint_snapshot(5000);
        let (conversations, conversation_bounds) = table.conversation_snapshot(5000);
        assert!(endpoints.is_empty() && conversations.is_empty());
        for bounds in [endpoint_bounds, conversation_bounds] {
            assert_eq!(
                (bounds.tracked, bounds.evictions, bounds.unkeyed),
                (0, 0, 0)
            );
            assert_eq!(bounds.totals, Default::default());
            assert_eq!(bounds.evicted, Default::default());
            assert_eq!((bounds.since_ms, bounds.horizon_ms), (None, None));
        }
        assert_eq!(
            (
                table.protocol_hierarchy().bytes,
                table.protocol_hierarchy().packets
            ),
            hierarchy_before,
            "reset leaves the protocol hierarchy alone"
        );

        // The next packet sets since_ms and a flow after reset counts.
        table.observe(&out_to("10.0.0.1", 51000), &L7Info::None, 5200);
        let (rows, bounds) = table.endpoint_snapshot(6000);
        assert_eq!(bounds.since_ms, Some(5200));
        assert_eq!(rows[0].flow_count, 1);
        let (rows, bounds) = table.conversation_snapshot(6000);
        assert_eq!(bounds.since_ms, Some(5200));
        assert_eq!(rows[0].flow_count, 1);
    }

    #[test]
    fn reset_keeps_the_snapshot_clocks() {
        // D6: the last-snapshot timestamps survive reset, so the first
        // snapshot after it measures 6000 - 5000 ms, not 6000 ms.
        let mut table = rollup_table(vec![LOCAL_IP.to_string()], 10, 10);
        table.endpoint_snapshot(5000);
        table.conversation_snapshot(5000);
        table.reset(vec![LOCAL_IP.to_string()]);
        let mut packet = out_to("10.0.0.1", 51000);
        packet.total_len = 1000;
        table.observe(&packet, &L7Info::None, 5200);
        assert_eq!(table.endpoint_snapshot(6000).0[0].tx_speed, 1000.0);
        assert_eq!(table.conversation_snapshot(6000).0[0].tx_speed, 1000.0);
    }

    #[test]
    fn a_ja3_label_reaches_both_tables_at_cap_one() {
        let hello = |label: &'static str| L7Info::TlsClientHello {
            sni: "example.com".to_string(),
            ja3: Some("abc".to_string()),
            ja3_label: Some(label),
            client_random: None,
            sni_offset: 0,
            sni_len: 0,
        };
        let mut table = rollup_table(vec![LOCAL_IP.to_string()], 1, 1);
        table.observe(&out_to("10.0.0.1", 51000), &hello("label one"), 1);
        assert_eq!(
            table.endpoint_snapshot(10).0[0].ja3_label,
            Some("label one")
        );
        assert_eq!(
            table.conversation_snapshot(10).0[0].ja3_label,
            Some("label one")
        );

        table.observe(&out_to("10.0.0.2", 51001), &hello("label two"), 2);
        assert_eq!(
            table.endpoint_snapshot(20).0[0].ja3_label,
            Some("label two")
        );
        assert_eq!(
            table.conversation_snapshot(20).0[0].ja3_label,
            Some("label two")
        );
    }

    fn dns_answer(name: &str, ip: &str) -> DnsAnswer {
        DnsAnswer {
            name: name.into(),
            rtype: 1,
            ttl: 300,
            data: ip.into(),
            data_truncated: false,
        }
    }

    fn table_with_remote_93_184_216_34() -> FlowTable {
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        table.observe(&tcp_packet(true, TcpFlags::default(), 60), &L7Info::None, 0);
        table
    }

    #[test]
    fn endpoint_snapshot_carries_a_live_observed_name() {
        let mut table = table_with_remote_93_184_216_34();
        table.learn_dns_response(
            "example.com",
            &[dns_answer("example.com", "93.184.216.34")],
            0,
        );
        let (endpoints, _) = table.endpoint_snapshot(1000);
        assert_eq!(endpoints[0].observed_name.as_deref(), Some("example.com"));
    }

    #[test]
    fn endpoint_snapshot_omits_an_expired_name() {
        let mut table = table_with_remote_93_184_216_34();
        table.learn_dns_response(
            "example.com",
            &[dns_answer("example.com", "93.184.216.34")],
            0,
        );
        let (endpoints, _) = table.endpoint_snapshot(crate::dns_names::MIN_NAME_RETENTION_MS);
        assert_eq!(endpoints[0].observed_name, None);
    }

    #[test]
    fn reset_clears_observed_names() {
        let mut table = table_with_remote_93_184_216_34();
        table.learn_dns_response(
            "example.com",
            &[dns_answer("example.com", "93.184.216.34")],
            0,
        );
        assert_eq!(
            table.endpoint_snapshot(500).0[0].observed_name.as_deref(),
            Some("example.com")
        );
        table.reset(vec!["192.168.1.10".to_string()]);
        table.observe(&tcp_packet(true, TcpFlags::default(), 60), &L7Info::None, 1);
        let (endpoints, _) = table.endpoint_snapshot(1000);
        assert_eq!(endpoints[0].observed_name, None);
    }

    #[test]
    fn observed_name_evictions_are_readable_and_survive_reset() {
        let mut table =
            FlowTable::new(vec!["192.168.1.10".to_string()]).with_observed_name_capacity(1);
        assert_eq!(table.observed_name_evictions(), 0);
        table.learn_dns_response("a.com", &[dns_answer("a.com", "1.1.1.1")], 0);
        table.learn_dns_response("b.com", &[dns_answer("b.com", "2.2.2.2")], 1);
        assert_eq!(table.observed_name_evictions(), 1);
        table.reset(vec!["192.168.1.10".to_string()]);
        assert_eq!(table.observed_name_evictions(), 1);
    }

    #[test]
    fn icmp_and_other_transport_traffic_never_creates_endpoint_or_conversation_rows() {
        // ICMP/Other have no port pair and no flow concept in this model
        // (see key_for) -- Endpoints/Conversations are flow-scoped, same as
        // ConnectionsView, so they must not appear here either.
        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        table.observe(&icmp_packet(60), &L7Info::None, 0);

        assert!(table.endpoint_snapshot(1000).0.is_empty());
        assert!(table.conversation_snapshot(1000).0.is_empty());
    }

    #[test]
    fn common_service_ports_are_named_without_network_lookups() {
        for (port, expected) in [
            (20, "FTP-DATA"),
            (21, "FTP"),
            (22, "SSH"),
            (25, "SMTP"),
            (53, "DNS"),
            (67, "DHCP"),
            (80, "HTTP"),
            (110, "POP3"),
            (123, "NTP"),
            (143, "IMAP"),
            (443, "HTTPS/TLS"),
            (445, "SMB"),
            (993, "IMAPS"),
            (995, "POP3S"),
            (3306, "MySQL"),
        ] {
            assert_eq!(well_known_protocol(port), Some(expected), "port {port}");
        }
        assert_eq!(well_known_protocol(49152), None);
    }
}

/// KAN-129 (spec D1/D2, plan P1): `FlowTable` owns the TCP sample rings, so
/// a ring lives exactly as long as its flow.
#[cfg(test)]
mod tcp_sample_tests {
    use super::*;
    use crate::parse::TcpFlags;
    use crate::tcp_samples::{flag, mark, RingView, SAMPLES_PER_RING};

    const LOCAL: &str = "192.168.1.10";
    const REMOTE: &str = "93.184.216.34";

    fn key(local_port: u16) -> FlowKey {
        FlowKey {
            protocol: TransportProtocol::Tcp,
            local_addr: LOCAL.into(),
            local_port,
            remote_addr: REMOTE.into(),
            remote_port: 443,
        }
    }

    fn segment(
        local_port: u16,
        outbound: bool,
        seq: u32,
        flags: TcpFlags,
        payload: &[u8],
    ) -> ParsedPacket {
        let (src_ip, dst_ip, src_port, dst_port) = if outbound {
            (LOCAL, REMOTE, local_port, 443)
        } else {
            (REMOTE, LOCAL, 443, local_port)
        };
        ParsedPacket {
            src_mac: "aa:aa:aa:aa:aa:aa".into(),
            dst_mac: "bb:bb:bb:bb:bb:bb".into(),
            src_ip: src_ip.into(),
            dst_ip: dst_ip.into(),
            protocol: TransportProtocol::Tcp,
            src_port: Some(src_port),
            dst_port: Some(dst_port),
            tcp_flags: Some(flags),
            seq: Some(seq),
            ttl: 64,
            total_len: 54 + payload.len() as u16,
            payload: payload.to_vec(),
            header_bytes: vec![],
            ip_header_len: 20,
            transport_header_len: 20,
            ip_version: 4,
            ip_checksum: Some(0),
            vlan_tag: None,
            ip_declared_payload_len: 20 + payload.len() as u32,
            ip_fragment: None,
        }
    }

    fn ack_flags(ack_number: u32, window_size: u16) -> TcpFlags {
        TcpFlags {
            ack: true,
            ack_number,
            window_size,
            ..Default::default()
        }
    }

    fn table() -> FlowTable {
        FlowTable::new(vec![LOCAL.to_string()])
    }

    fn view(table: &FlowTable, local_port: u16) -> Option<RingView> {
        table.tcp_sample_view(&key(local_port), 0, SAMPLES_PER_RING)
    }

    #[test]
    fn observe_records_one_sample_per_tcp_segment_with_its_retransmit_flag() {
        let mut table = table();
        let segments = [
            segment(51000, true, 1000, ack_flags(1, 500), b"abc"),
            segment(51000, true, 1000, ack_flags(1, 500), b"abc"), // retransmission
            segment(51000, false, 1, ack_flags(1003, 700), b""),
            segment(
                51000,
                true,
                1003,
                TcpFlags {
                    psh: true,
                    ..ack_flags(1, 500)
                },
                b"de",
            ),
        ];
        let mut retransmits = Vec::new();
        for (i, packet) in segments.iter().enumerate() {
            let result = table.observe(packet, &L7Info::None, 10 + i as u64).unwrap();
            retransmits.push(result.is_retransmit);
        }
        assert_eq!(retransmits, vec![false, true, false, false]);

        let samples = view(&table, 51000).expect("a ring").samples;
        assert_eq!(
            samples.len(),
            segments.len(),
            "exactly one sample per segment"
        );
        let marked: Vec<bool> = samples
            .iter()
            .map(|s| s.mark & mark::RETRANSMIT != 0)
            .collect();
        assert_eq!(
            marked, retransmits,
            "the same is_retransmit observe returned"
        );
        let s = samples[3];
        assert_eq!((s.seq, s.ack, s.win, s.len), (1003, 1, 500, 2));
        assert_eq!(s.flags, flag::ACK | flag::PSH);
        assert_eq!(s.mark & mark::OUTBOUND, mark::OUTBOUND);
        assert_eq!(samples[2].mark & mark::OUTBOUND, 0);
        assert_eq!(
            s.t_us, 13_000,
            "observe without a frame time uses now_ms in microseconds"
        );
    }

    #[test]
    fn observe_frame_records_the_frames_own_microsecond_timestamp() {
        let mut table = table();
        let data = segment(51000, true, 1000, ack_flags(1, 500), b"abc");
        let ack = segment(51000, false, 1, ack_flags(1003, 700), b"");
        table
            .observe_frame(&data, None, &L7Info::None, 5, 5_000_123, false)
            .unwrap();
        let result = table
            .observe_frame(&ack, None, &L7Info::None, 5, 5_000_456, true)
            .unwrap();
        assert!(!result.is_outbound);
        let samples = view(&table, 51000).unwrap().samples;
        assert_eq!(
            samples.iter().map(|s| s.t_us).collect::<Vec<_>>(),
            vec![5_000_123, 5_000_456]
        );
        assert_eq!(
            (samples[1].mark & mark::RTT, samples[1].rtt_us),
            (mark::RTT, 333)
        );
    }

    #[test]
    fn observe_frame_matches_the_existing_observe_paths() {
        // Same flow bookkeeping as observe / observe_replay, plus the sample.
        let packet = segment(51000, true, 1000, ack_flags(1, 500), b"abc");
        for replay in [false, true] {
            let mut a = table();
            let mut b = table();
            let via_frame = a.observe_frame(&packet, None, &L7Info::None, 7, 7_000, replay);
            let via_old = if replay {
                b.observe_replay(&packet, &L7Info::None, 7)
            } else {
                b.observe(&packet, &L7Info::None, 7)
            };
            assert_eq!(via_frame, via_old);
            assert_eq!(a.snapshot(8).len(), b.snapshot(8).len());
            assert_eq!(
                view(&a, 51000).unwrap().samples,
                view(&b, 51000).unwrap().samples
            );
        }
    }

    #[test]
    fn the_handshake_window_scale_reaches_the_ring() {
        let mut table = table();
        let syn = segment(
            51000,
            true,
            999,
            TcpFlags {
                syn: true,
                window_size: 64_240,
                window_scale: Some(7),
                ..Default::default()
            },
            b"",
        );
        let syn_ack = segment(
            51000,
            false,
            4_999,
            TcpFlags {
                syn: true,
                ack: true,
                ack_number: 1000,
                window_size: 65_535,
                window_scale: Some(8),
                ..Default::default()
            },
            b"",
        );
        let ack = segment(51000, true, 1000, ack_flags(5_000, 502), b"");
        for (i, p) in [syn, syn_ack, ack].iter().enumerate() {
            table.observe(p, &L7Info::None, i as u64).unwrap();
        }
        let view = view(&table, 51000).unwrap();
        assert!(view.handshake_seen && view.relative_to_isn);
        assert_eq!(view.window_scale, Some((7, 8)));
        assert_eq!(view.seq_base, (999, 4_999));
        assert_eq!(view.samples[2].win, 502 << 7);
    }

    #[test]
    fn tls_and_http_segments_are_labelled_at_their_sample_index() {
        use crate::tcp_samples::LabelKind;
        let mut table = table();
        let hello = L7Info::TlsClientHello {
            sni: "example.com".into(),
            ja3: None,
            ja3_label: None,
            client_random: None,
            sni_offset: 0,
            sni_len: 11,
        };
        let server_hello: &[u8] = &[22, 3, 3, 0, 0x7a, 2, 0, 0, 0x76, 3, 3];
        let request = L7Info::Http {
            method: "GET".into(),
            path: "/x?secret=1".into(),
        };
        let segments = [
            (
                segment(51000, true, 1000, ack_flags(1, 500), b"\x16\x03\x01hello"),
                hello,
            ),
            (
                segment(51000, false, 5000, ack_flags(1, 500), server_hello),
                L7Info::None,
            ),
            (
                segment(51000, true, 1100, ack_flags(1, 500), b"plain"),
                L7Info::None,
            ),
            (
                segment(51000, true, 1200, ack_flags(1, 500), b"GET /x?secret=1"),
                request,
            ),
        ];
        for (i, (p, l7)) in segments.iter().enumerate() {
            table.observe(p, l7, i as u64).unwrap();
        }
        let view = view(&table, 51000).unwrap();
        let labels: Vec<_> = view
            .labels
            .iter()
            .map(|l| (l.index, l.kind, l.text().to_string()))
            .collect();
        assert_eq!(
            labels,
            vec![
                (
                    0,
                    LabelKind::TlsClientHello,
                    "ClientHello (SNI: example.com)".to_string()
                ),
                (1, LabelKind::TlsServerHello, "ServerHello".to_string()),
                (3, LabelKind::HttpRequest, "HTTP GET /x".to_string()),
            ]
        );
    }

    #[test]
    fn udp_flows_get_no_ring() {
        let mut table = table();
        let mut udp = segment(51000, true, 0, TcpFlags::default(), b"dns?");
        udp.protocol = TransportProtocol::Udp;
        udp.tcp_flags = None;
        udp.seq = None;
        assert!(table.observe(&udp, &L7Info::None, 1).is_some());
        assert_eq!(table.tcp_sample_store().rings(), 0);
    }

    #[test]
    fn an_ip_fragment_records_no_sample_of_its_own() {
        let mut table = table();
        let mut fragment = segment(51000, true, 1000, ack_flags(1, 500), b"abc");
        fragment.ip_fragment = Some(crate::parse::Ipv4Fragment {
            identification: 1,
            offset_bytes: 0,
            more_fragments: true,
            protocol: 6,
            header: vec![],
            payload: vec![],
        });
        table.observe(&fragment, &L7Info::None, 1);
        assert_eq!(table.tcp_sample_store().rings(), 0);
    }

    #[test]
    fn evict_stale_releases_the_rings_of_the_flows_it_returns() {
        let mut table = table();
        table.observe(
            &segment(51000, true, 1, ack_flags(1, 1), b"a"),
            &L7Info::None,
            0,
        );
        table.observe(
            &segment(51001, true, 1, ack_flags(1, 1), b"a"),
            &L7Info::None,
            1_799_000,
        );
        assert_eq!(table.tcp_sample_store().rings(), 2);
        let evicted = table.evict_stale(1_800_500);
        assert_eq!(evicted.idle, vec![key(51000)]);
        assert_eq!(table.tcp_sample_store().rings(), 1);
        assert!(view(&table, 51000).is_none());
        assert!(view(&table, 51001).is_some());
    }

    #[test]
    fn capacity_eviction_releases_rings_too() {
        let mut table = FlowTable::new_with_capacity(vec![LOCAL.to_string()], 1);
        table.observe(
            &segment(51000, true, 1, ack_flags(1, 1), b"a"),
            &L7Info::None,
            1,
        );
        table.observe(
            &segment(51001, true, 1, ack_flags(1, 1), b"a"),
            &L7Info::None,
            2,
        );
        let evicted = table.evict_stale(3);
        assert_eq!(evicted.capacity, vec![key(51000)]);
        assert_eq!(table.tcp_sample_store().rings(), 1);
        assert!(view(&table, 51001).is_some());
    }

    #[test]
    fn a_reused_tuple_gets_a_new_generation() {
        let mut table = table();
        let packet = segment(51000, true, 1, ack_flags(1, 1), b"a");
        table.observe_replay(&packet, &L7Info::None, 0).unwrap();
        let first = view(&table, 51000).unwrap().generation;
        // Idle past the TCP threshold: observe_replay expires the old flow
        // on arrival and starts a new one with the same tuple.
        let result = table
            .observe_replay(&packet, &L7Info::None, 1_900_000)
            .unwrap();
        assert!(result.closed_connection_id.is_some());
        let second = view(&table, 51000).unwrap();
        assert_ne!(second.generation, first);
        assert_eq!(second.generation.0, first.0, "same epoch");
        assert_eq!(second.samples.len(), 1, "the new flow's ring starts empty");
        assert_eq!(
            table.tcp_sample_store().rings(),
            1,
            "the old ring was released, not leaked"
        );
    }

    #[test]
    fn a_closed_tuple_reports_its_key_as_well_as_its_id() {
        let mut table = table();
        let packet = segment(51000, true, 1, ack_flags(1, 1), b"a");
        table.observe_replay(&packet, &L7Info::None, 0).unwrap();
        let result = table
            .observe_replay(&packet, &L7Info::None, 1_900_000)
            .unwrap();
        assert_eq!(result.closed_key, Some(key(51000)));
        assert_eq!(
            result.closed_connection_id,
            Some(key(51000).connection_id())
        );
        let open = table
            .observe_replay(&packet, &L7Info::None, 1_900_001)
            .unwrap();
        assert_eq!((open.closed_key, open.closed_connection_id), (None, None));
    }

    /// KAN-110: when the first fragment arrives last it completes the
    /// datagram, and it is the packet that expires a stale reused tuple.
    #[test]
    fn a_first_fragment_completing_a_datagram_reports_the_tuple_it_closed() {
        let mut table = table();
        let packet = segment(51000, true, 1, ack_flags(1, 1), b"a");
        table.observe_replay(&packet, &L7Info::None, 0).unwrap();
        let mut first_fragment = packet.clone();
        first_fragment.ip_fragment = Some(crate::parse::Ipv4Fragment {
            identification: 7,
            offset_bytes: 0,
            more_fragments: true,
            protocol: 6,
            header: vec![],
            payload: vec![],
        });
        let result = table
            .observe_reassembled_replay(&first_fragment, &packet, &L7Info::None, 1_900_000)
            .unwrap();
        assert_eq!(result.closed_key, Some(key(51000)));
        assert_eq!(
            result.closed_connection_id,
            Some(key(51000).connection_id())
        );
    }

    #[test]
    fn reset_clears_every_ring() {
        let mut table = table();
        table.observe(
            &segment(51000, true, 1, ack_flags(1, 1), b"a"),
            &L7Info::None,
            1,
        );
        table.observe(
            &segment(51001, true, 1, ack_flags(1, 1), b"a"),
            &L7Info::None,
            1,
        );
        table.reset(vec![LOCAL.to_string()]);
        assert_eq!(
            (
                table.tcp_sample_store().rings(),
                table.tcp_sample_store().reserved_bytes()
            ),
            (0, 0)
        );
        assert!(view(&table, 51000).is_none());
    }

    #[test]
    fn every_flow_table_draws_its_own_random_epoch() {
        assert_ne!(
            table().tcp_sample_store().epoch(),
            table().tcp_sample_store().epoch()
        );
    }

    // ---- Task 3: the `get_tcp_samples` handler (`wire::answer_tcp_samples`) ----

    use crate::wire::{
        self, TcpSamplesRequest, TCP_SAMPLES_MAX_LINE_BYTES, TCP_SAMPLES_MAX_PER_REPLY,
    };
    use serde_json::Value;
    use std::sync::Mutex;

    const RID: &str = "0123456789abcdef0123456789abcdef";

    /// A table holding one flow on `local_port` with `n` outbound segments.
    fn table_with(local_port: u16, n: usize) -> Mutex<FlowTable> {
        let mut table = table();
        for i in 0..n {
            let packet = segment(local_port, true, 1000 + i as u32, ack_flags(1, 500), b"x");
            table
                .observe(&packet, &L7Info::None, 10 + i as u64)
                .unwrap();
        }
        Mutex::new(table)
    }

    fn ask(
        table: &Mutex<FlowTable>,
        connection_id: &str,
        generation: Option<String>,
        from_index: u64,
    ) -> Value {
        let request = TcpSamplesRequest {
            request_id: RID.into(),
            connection_id: connection_id.into(),
            generation,
            from_index,
        };
        let line = wire::answer_tcp_samples(table, &request, TCP_SAMPLES_MAX_LINE_BYTES, false)
            .expect("a reply line");
        serde_json::from_str(&line).unwrap()
    }

    fn id(local_port: u16) -> String {
        key(local_port).connection_id()
    }

    fn generation_of(table: &Mutex<FlowTable>, local_port: u16) -> String {
        wire::render_generation(view(&table.lock().unwrap(), local_port).unwrap().generation)
    }

    fn page(reply: &Value) -> (u64, u64, bool, u64, usize) {
        (
            reply["firstIndex"].as_u64().unwrap(),
            reply["nextIndex"].as_u64().unwrap(),
            reply["more"].as_bool().unwrap(),
            reply["droppedOlder"].as_u64().unwrap(),
            reply["samples"]["tUs"].as_array().unwrap().len(),
        )
    }

    #[test]
    fn handler_answers_found_false_for_unknown_or_unparseable_ids() {
        let table = table_with(51000, 3);
        for unknown in [
            id(52000),
            "Udp-192.168.1.10:5353-224.0.0.251:5353".into(),
            "not a flow \u{1}€".into(),
            "Tcp-192.168.1.10:51000-93.184.216.34:0443".into(),
        ] {
            let reply = ask(&table, &unknown, None, 0);
            assert_eq!(reply["found"], false, "{unknown}");
            assert_eq!(
                reply["connectionId"].as_str(),
                Some(unknown.as_str()),
                "echoed byte for byte"
            );
            assert!(reply.get("samples").is_none());
        }
        assert_eq!(ask(&table, &id(51000), None, 0)["found"], true);
    }

    #[test]
    fn handler_answers_stale_for_a_mismatched_or_malformed_generation() {
        let table = table_with(51000, 3);
        let current = generation_of(&table, 51000);
        let (epoch, counter) = current.split_once(':').unwrap();
        for asked in [
            format!("{epoch}:{}", counter.parse::<u64>().unwrap() + 1),
            format!("{epoch}:{}", u64::MAX),
            format!("{epoch}:18446744073709551616"),
            format!("{}:{counter}", epoch.to_uppercase()),
            "garbage".into(),
        ] {
            let reply = ask(&table, &id(51000), Some(asked.clone()), 0);
            assert_eq!(
                (reply["found"].as_bool(), reply["stale"].as_bool()),
                (Some(true), Some(true)),
                "{asked}"
            );
            assert_eq!(reply["generation"].as_str(), Some(current.as_str()));
            assert!(reply.get("samples").is_none());
        }
        assert_eq!(ask(&table, &id(51000), Some(current), 0)["stale"], false);
    }

    #[test]
    fn handler_from_index_at_or_past_the_write_index_returns_nothing() {
        let table = table_with(51000, 5);
        assert_eq!(page(&ask(&table, &id(51000), None, 5)), (0, 5, false, 0, 0));
        assert_eq!(
            page(&ask(&table, &id(51000), None, 900)),
            (0, 5, false, 0, 0),
            "nextIndex is the write index"
        );
    }

    #[test]
    fn handler_pages_at_most_3072_samples() {
        assert_eq!(TCP_SAMPLES_MAX_PER_REPLY, 3072);
        let exact = table_with(51000, 3072);
        assert_eq!(
            page(&ask(&exact, &id(51000), None, 0)),
            (0, 3072, false, 0, 3072)
        );
        let over = table_with(51000, 3073);
        assert_eq!(
            page(&ask(&over, &id(51000), None, 0)),
            (0, 3072, true, 0, 3072)
        );
        assert_eq!(
            page(&ask(&over, &id(51000), None, 3072)),
            (0, 3073, false, 0, 1)
        );
        assert_eq!(
            page(&ask(&over, &id(51000), None, 100)),
            (0, 3073, false, 0, 2973)
        );
    }

    #[test]
    fn handler_counts_overwritten_history_and_reads_a_full_ring_in_two_pages() {
        let n = SAMPLES_PER_RING + 1000;
        let table = table_with(51000, n);
        let first = (n - SAMPLES_PER_RING) as u64;
        let one = ask(&table, &id(51000), None, 0);
        assert_eq!(page(&one), (first, first + 3072, true, first, 3072));
        let two = ask(&table, &id(51000), None, one["nextIndex"].as_u64().unwrap());
        assert_eq!(
            page(&two),
            (first, n as u64, false, 0, SAMPLES_PER_RING - 3072)
        );

        let seq = |r: &Value| -> Vec<u64> {
            r["samples"]["seq"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_u64().unwrap())
                .collect()
        };
        let joined: Vec<u64> = seq(&one).into_iter().chain(seq(&two)).collect();
        let ring = view(&table.lock().unwrap(), 51000).unwrap();
        let base = ring.seq_base.0;
        let expected: Vec<u64> = ring
            .samples
            .iter()
            .map(|s| u64::from(s.seq.wrapping_sub(base)))
            .collect();
        assert_eq!(joined, expected, "two pages equal the ring");
    }

    #[test]
    fn capture_stats_cost_reports_live_rings_by_reserved_capacity() {
        use crate::tcp_samples::{MAX_RINGS, RING_RESERVED_BYTES};
        let mut table = table();
        assert_eq!(
            wire::TcpSampleCostJson::of(table.tcp_sample_store()),
            wire::TcpSampleCostJson::default()
        );
        for port in 0..(MAX_RINGS as u16 + 2) {
            table
                .observe(
                    &segment(40000 + port, true, 1, ack_flags(1, 500), b"x"),
                    &L7Info::None,
                    10 + u64::from(port),
                )
                .unwrap();
        }
        let cost = wire::TcpSampleCostJson::of(table.tcp_sample_store());
        assert_eq!(
            cost,
            wire::TcpSampleCostJson {
                tcp_sample_rings: MAX_RINGS as u64,
                tcp_sample_ring_bytes: (MAX_RINGS * RING_RESERVED_BYTES) as u64,
                tcp_sample_rings_recycled: 2,
            }
        );
    }

    #[test]
    fn handler_writes_nothing_over_a_lower_ceiling() {
        let table = table_with(51000, 10);
        let request = TcpSamplesRequest {
            request_id: RID.into(),
            connection_id: id(51000),
            generation: None,
            from_index: 0,
        };
        let line =
            wire::answer_tcp_samples(&table, &request, TCP_SAMPLES_MAX_LINE_BYTES, false).unwrap();
        assert_eq!(
            wire::answer_tcp_samples(&table, &request, line.len(), false),
            Some(line.clone())
        );
        assert_eq!(
            wire::answer_tcp_samples(&table, &request, line.len() - 1, false),
            None
        );
    }
}

/// KAN-129 plan A3: `FlowKey::from_connection_id` accepts exactly the ids
/// `connection_id()` produces for TCP flows.
#[cfg(test)]
mod from_connection_id_tests {
    use super::*;

    fn tcp(local_addr: &str, local_port: u16, remote_addr: &str, remote_port: u16) -> FlowKey {
        FlowKey {
            protocol: TransportProtocol::Tcp,
            local_addr: local_addr.into(),
            local_port,
            remote_addr: remote_addr.into(),
            remote_port,
        }
    }

    #[test]
    fn ipv4_round_trips() {
        let key = tcp("192.168.1.10", 51000, "93.184.216.34", 443);
        assert_eq!(
            key.connection_id(),
            "Tcp-192.168.1.10:51000-93.184.216.34:443"
        );
        assert_eq!(FlowKey::from_connection_id(&key.connection_id()), Some(key));
    }

    #[test]
    fn ipv6_round_trips_on_the_last_colon_of_each_half() {
        let key = tcp("fe80::1", 0, "2001:db8::ff00:42:8329", 65535);
        assert_eq!(FlowKey::from_connection_id(&key.connection_id()), Some(key));
        let mapped = tcp("::ffff:192.0.2.1", 80, "::", 1);
        assert_eq!(
            FlowKey::from_connection_id(&mapped.connection_id()),
            Some(mapped)
        );
    }

    #[test]
    fn non_tcp_ids_are_rejected() {
        for id in [
            "Udp-192.168.1.10:5353-224.0.0.251:5353",
            "Icmp-192.168.1.10:0-8.8.8.8:0",
            "tcp-192.168.1.10:51000-93.184.216.34:443",
            "TCP-192.168.1.10:51000-93.184.216.34:443",
            "192.168.1.10:51000-93.184.216.34:443",
        ] {
            assert_eq!(FlowKey::from_connection_id(id), None, "{id}");
        }
    }

    #[test]
    fn malformed_ids_are_rejected() {
        for id in [
            "",
            "Tcp-",
            "Tcp-192.168.1.10-93.184.216.34:443",
            "Tcp-192.168.1.10:-93.184.216.34:443",
            "Tcp-192.168.1.10:abc-93.184.216.34:443",
            "Tcp-192.168.1.10:51000-93.184.216.34",
            "Tcp-192.168.1.10:51000-93.184.216.34:65536",
            "Tcp-192.168.1.10:51000-93.184.216.34:443-1.2.3.4:5",
            "Tcp-192.168.1.10:51000--93.184.216.34:443",
            "Tcp-192.168.1.10:51000-93.184.216.34:443 ",
            "Tcp-host.example:51000-93.184.216.34:443",
            "Tcp-[fe80::1]:51000-93.184.216.34:443",
        ] {
            assert_eq!(FlowKey::from_connection_id(id), None, "{id:?}");
        }
    }

    #[test]
    fn non_canonical_spellings_of_a_real_flow_are_rejected() {
        for id in [
            "Tcp-192.168.1.10:51000-93.184.216.34:0443",
            "Tcp-192.168.1.10:51000-93.184.216.34:+443",
            "Tcp-192.168.001.010:51000-93.184.216.34:443",
            "Tcp-fe80:0:0:0:0:0:0:1:51000-93.184.216.34:443",
            "Tcp-FE80::1:51000-93.184.216.34:443",
        ] {
            assert_eq!(FlowKey::from_connection_id(id), None, "{id:?}");
        }
    }

    #[test]
    fn a_128_character_id_is_handled() {
        let key = tcp(
            "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff",
            65535,
            "2001:db8:1111:2222:3333:4444:5555:6666",
            65535,
        );
        let id = key.connection_id();
        let padded = format!("{id}{}", "0".repeat(128 - id.len()));
        assert_eq!(padded.len(), 128);
        assert_eq!(FlowKey::from_connection_id(&padded), None);
        assert_eq!(FlowKey::from_connection_id(&id), Some(key));
    }

    /// Property: every TCP key whose addresses are std-formatted round-trips.
    /// A fixed-seed xorshift stands in for a property-testing crate, so no
    /// dependency is added and failures reproduce.
    #[test]
    fn every_std_formatted_tcp_key_round_trips() {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let addr = |next: &mut dyn FnMut() -> u64| -> String {
            let a = next();
            if a.is_multiple_of(2) {
                std::net::Ipv4Addr::from((a >> 32) as u32).to_string()
            } else {
                // Zero out random groups so `::` compression is exercised.
                let mut groups = [0u16; 8];
                let mask = next();
                for (i, g) in groups.iter_mut().enumerate() {
                    if mask >> i & 1 == 1 {
                        *g = (next() >> 16) as u16;
                    }
                }
                std::net::Ipv6Addr::from(groups).to_string()
            }
        };
        for _ in 0..10_000 {
            let local = addr(&mut next);
            let remote = addr(&mut next);
            let key = tcp(&local, next() as u16, &remote, next() as u16);
            let id = key.connection_id();
            assert_eq!(FlowKey::from_connection_id(&id), Some(key), "{id}");
        }
    }
}
