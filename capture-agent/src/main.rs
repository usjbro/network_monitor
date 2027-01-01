use base64::Engine;
use capture_agent::{
    control_auth::{self, Admission, AgentToken, CredentialPath, PublishedCredential},
    fields,
    flow::{self, FlowKey, FlowTable},
    follow, follow_response, host_stats,
    http2::{FrameOutcome, Http2Reassembler},
    keylog::{KeyLogWatcher, SessionSecret},
    l7, parse, pcapng, process_lookup,
    rate_limit::PacketEventLimiter,
    reassembly::{ReassemblyStatus, ReplayClock, StreamReassembler},
    ring,
    ring_buffer::DecryptedRingBuffer,
    tls_decrypt::{self, DecryptOutcome},
    tls_handshake::{HandshakeEvent, TlsHandshakeParser},
    tls_stream::{first_data_sequence, TlsDirectionStream, TlsStreamError},
    transaction::{ServiceTimeStats, TransactionTracker, TxnEvent, TxnProtocol, Unanswered},
    wire,
};
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
mod feed_connection;

const MAX_TLS_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_TLS_ACTIVE_DIRECTIONS: usize = 1024;
const MAX_TLS_DIRECTIONS_PER_PID: usize = 64;
const MAX_TLS_KEY_WAIT_BYTES: usize = 64 * 1024;
const TLS_KEY_WAIT_MS: u64 = 2_000;
const TLS_GAP_HOLD_MS: u64 = 2_000;
const MAX_EARLY_DATA_RECORDS: u8 = 32;
const MAX_EARLY_DATA_BYTES: usize = 256 * 1024;

/// State is independent for each TCP direction. The TLS record sequence is
/// advanced only after an authenticated record, and the HTTP/2 decoder gets
/// a contiguous plaintext offset rather than the packet's TCP sequence.
struct DecryptDirectionState {
    stream: Option<TlsDirectionStream>,
    handshake_secret: Option<SessionSecret>,
    handshake_sequence: u64,
    handshake_parser: TlsHandshakeParser,
    handshake_epoch_started: bool,
    handshake_epoch_complete: bool,
    cipher_suite: Option<u16>,
    early_data_advertised: bool,
    early_data_records: u8,
    early_data_bytes: usize,
    app_secret: Option<SessionSecret>,
    app_sequence: u64,
    plaintext_sequence: u64,
    http2: Http2Reassembler,
    key_wait_records: VecDeque<Vec<u8>>,
    key_wait_bytes: usize,
    key_wait_since_ms: Option<u64>,
    gap_since_ms: Option<u64>,
    last_activity_ms: u64,
    terminal: Option<(wire::DecryptionAvailability, wire::DecryptionReason)>,
    terminal_status_emitted: bool,
    clean_closed: bool,
}

fn feed_plaintext_to_http2(
    direction_state: &mut DecryptDirectionState,
    bytes: &mut zeroize::Zeroizing<Vec<u8>>,
) -> Vec<FrameOutcome> {
    let plaintext_len = bytes.len() as u64;
    let outcomes = direction_state
        .http2
        .feed(direction_state.plaintext_sequence, bytes);
    zeroize::Zeroize::zeroize(bytes);
    direction_state.plaintext_sequence = direction_state
        .plaintext_sequence
        .saturating_add(plaintext_len);
    outcomes
}

fn format_decrypted_headers(headers: &[(String, String)]) -> zeroize::Zeroizing<String> {
    let mut text = zeroize::Zeroizing::new(String::new());
    for (index, (name, value)) in headers.iter().enumerate() {
        if index > 0 {
            text.push('\n');
        }
        write!(&mut *text, "{name}: {value}").expect("formatting into a String should not fail");
    }
    text
}

impl DecryptDirectionState {
    fn new() -> Self {
        Self {
            stream: None,
            handshake_secret: None,
            handshake_sequence: 0,
            handshake_parser: TlsHandshakeParser::new(),
            handshake_epoch_started: false,
            handshake_epoch_complete: false,
            cipher_suite: None,
            early_data_advertised: false,
            early_data_records: 0,
            early_data_bytes: 0,
            app_secret: None,
            app_sequence: 0,
            plaintext_sequence: 0,
            http2: Http2Reassembler::new(),
            key_wait_records: VecDeque::new(),
            key_wait_bytes: 0,
            key_wait_since_ms: None,
            gap_since_ms: None,
            last_activity_ms: 0,
            terminal: None,
            terminal_status_emitted: false,
            clean_closed: false,
        }
    }

    fn held_bytes(&self) -> usize {
        self.stream
            .as_ref()
            .map_or(0, TlsDirectionStream::bytes_held)
            .saturating_add(
                self.key_wait_records
                    .iter()
                    .map(Vec::capacity)
                    .sum::<usize>(),
            )
            .saturating_add(self.handshake_parser.bytes_held())
            .saturating_add(self.http2.bytes_held())
    }
}

struct DecryptConnectionState {
    pid: u32,
    client_random: Option<Vec<u8>>,
    client_is_outbound: Option<bool>,
    outbound: DecryptDirectionState,
    inbound: DecryptDirectionState,
    ring: DecryptedRingBuffer,
}

impl DecryptConnectionState {
    fn new(pid: u32) -> Self {
        Self {
            pid,
            client_random: None,
            client_is_outbound: None,
            outbound: DecryptDirectionState::new(),
            inbound: DecryptDirectionState::new(),
            ring: DecryptedRingBuffer::new(DECRYPT_RING_CAP_BYTES),
        }
    }

    fn held_bytes(&self) -> usize {
        self.outbound
            .held_bytes()
            .saturating_add(self.inbound.held_bytes())
            .saturating_add(self.ring.bytes_held())
    }
}

/// Per-connection decrypt state is removed together with its FlowTable entry.
type DecryptState = HashMap<String, DecryptConnectionState>;

fn active_tls_directions(state: &DecryptState, pid: Option<u32>) -> usize {
    state
        .values()
        .filter(|connection| pid.is_none_or(|pid| connection.pid == pid))
        .map(|connection| {
            usize::from(connection.outbound.stream.is_some())
                + usize::from(connection.inbound.stream.is_some())
        })
        .sum()
}

fn mark_tls_direction_evicted(
    state: &mut DecryptState,
    connection_id: &str,
    outbound: bool,
    tx: &broadcast::Sender<String>,
) {
    let Some(connection) = state.get_mut(connection_id) else {
        return;
    };
    let direction_state = if outbound {
        &mut connection.outbound
    } else {
        &mut connection.inbound
    };
    let direction = connection.client_is_outbound.map(|client_is_outbound| {
        if outbound == client_is_outbound {
            wire::DecryptionDirection::ClientToServer
        } else {
            wire::DecryptionDirection::ServerToClient
        }
    });
    terminate_decryption_direction(
        connection_id,
        direction,
        direction_state,
        wire::DecryptionAvailability::Unavailable,
        wire::DecryptionReason::EvictedBudget,
        tx,
    );
    connection.ring.clear();
}

fn emit_pending_decryption_status(
    connection_id: &str,
    direction: Option<wire::DecryptionDirection>,
    direction_state: &mut DecryptDirectionState,
    tx: &broadcast::Sender<String>,
) {
    if direction_state.terminal_status_emitted {
        return;
    }
    if let (Some(direction), Some((status, reason))) = (direction, direction_state.terminal) {
        emit_decryption_status(connection_id, direction, status, reason, tx);
        direction_state.terminal_status_emitted = true;
    }
}

fn terminate_decryption_direction(
    connection_id: &str,
    direction: Option<wire::DecryptionDirection>,
    direction_state: &mut DecryptDirectionState,
    status: wire::DecryptionAvailability,
    reason: wire::DecryptionReason,
    tx: &broadcast::Sender<String>,
) {
    if direction_state.terminal.is_none() {
        direction_state.terminal = Some((status, reason));
        direction_state.stream = None;
        direction_state.handshake_secret = None;
        direction_state.app_secret = None;
        direction_state.handshake_sequence = 0;
        direction_state.app_sequence = 0;
        direction_state.key_wait_records.clear();
        direction_state.key_wait_bytes = 0;
        direction_state.key_wait_since_ms = None;
        direction_state.gap_since_ms = None;
        direction_state.handshake_parser = TlsHandshakeParser::new();
        direction_state.http2 = Http2Reassembler::new();
    }
    emit_pending_decryption_status(connection_id, direction, direction_state, tx);
}

fn count_early_data_trial(
    direction_state: &mut DecryptDirectionState,
    record_bytes: usize,
) -> bool {
    direction_state.early_data_records = direction_state.early_data_records.saturating_add(1);
    direction_state.early_data_bytes = direction_state
        .early_data_bytes
        .saturating_add(record_bytes);
    direction_state.early_data_records <= MAX_EARLY_DATA_RECORDS
        && direction_state.early_data_bytes <= MAX_EARLY_DATA_BYTES
}

fn key_wait_expired(direction_state: &DecryptDirectionState, capture_now_ms: u64) -> bool {
    direction_state
        .key_wait_since_ms
        .is_some_and(|since| capture_now_ms.saturating_sub(since) >= TLS_KEY_WAIT_MS)
}

fn expire_tls_direction_timers(
    connection_id: &str,
    direction: Option<wire::DecryptionDirection>,
    direction_state: &mut DecryptDirectionState,
    capture_now_ms: u64,
    tx: &broadcast::Sender<String>,
) {
    if direction_state.terminal.is_some() {
        return;
    }
    if key_wait_expired(direction_state, capture_now_ms) {
        terminate_decryption_direction(
            connection_id,
            direction,
            direction_state,
            wire::DecryptionAvailability::Unavailable,
            wire::DecryptionReason::NoKey,
            tx,
        );
    } else if direction_state
        .gap_since_ms
        .is_some_and(|since| capture_now_ms.saturating_sub(since) >= TLS_GAP_HOLD_MS)
    {
        terminate_decryption_direction(
            connection_id,
            direction,
            direction_state,
            wire::DecryptionAvailability::Desynchronized,
            wire::DecryptionReason::TcpGap,
            tx,
        );
    }
}

fn expire_tls_state_timers(
    state: &mut DecryptState,
    capture_now_ms: u64,
    tx: &broadcast::Sender<String>,
) {
    for (connection_id, connection) in state {
        let client_is_outbound = connection.client_is_outbound;
        for (outbound, direction_state) in [
            (true, &mut connection.outbound),
            (false, &mut connection.inbound),
        ] {
            let direction = client_is_outbound.map(|client_outbound| {
                if outbound == client_outbound {
                    wire::DecryptionDirection::ClientToServer
                } else {
                    wire::DecryptionDirection::ServerToClient
                }
            });
            expire_tls_direction_timers(
                connection_id,
                direction,
                direction_state,
                capture_now_ms,
                tx,
            );
        }
    }
}

fn apply_plaintext_handshake_events(
    direction_state: &mut DecryptDirectionState,
    events: &[HandshakeEvent],
) -> Option<u16> {
    let mut negotiated_suite = None;
    for event in events {
        match *event {
            HandshakeEvent::ClientHello { early_data } => {
                direction_state.early_data_advertised |= early_data;
            }
            HandshakeEvent::ServerHello {
                cipher_suite,
                tls13,
                ..
            } => {
                let suite = if tls13 { cipher_suite } else { 0 };
                negotiated_suite = Some(suite);
                direction_state.cipher_suite = Some(suite);
            }
            // Finished is encrypted in TLS 1.3. A cleartext handshake record
            // must never move a direction into the application-key epoch.
            HandshakeEvent::Finished | HandshakeEvent::KeyUpdate { .. } | HandshakeEvent::Other => {
            }
        }
    }
    negotiated_suite
}

fn mark_tls_capture_truncated(
    connection_id: &str,
    direction: Option<wire::DecryptionDirection>,
    direction_state: &mut DecryptDirectionState,
    was_truncated: bool,
    tx: &broadcast::Sender<String>,
) -> bool {
    if was_truncated {
        terminate_decryption_direction(
            connection_id,
            direction,
            direction_state,
            wire::DecryptionAvailability::Desynchronized,
            wire::DecryptionReason::CaptureTruncated,
            tx,
        );
    }
    was_truncated
}

/// Enforce active-stream limits before creating another directional stream.
/// The per-PID LRU is isolated; the global LRU is used only for the aggregate
/// ceiling and never evicts a different PID to satisfy a per-PID limit.
fn make_tls_direction_room(
    state: &mut DecryptState,
    pid: u32,
    current_id: &str,
    tx: &broadcast::Sender<String>,
) {
    for scoped_pid in [Some(pid), None] {
        let limit = if scoped_pid.is_some() {
            MAX_TLS_DIRECTIONS_PER_PID
        } else {
            MAX_TLS_ACTIVE_DIRECTIONS
        };
        while active_tls_directions(state, scoped_pid) >= limit {
            let victim = state
                .iter()
                .filter(|(id, connection)| {
                    id.as_str() != current_id
                        && scoped_pid.is_none_or(|target| connection.pid == target)
                })
                .flat_map(|(id, connection)| {
                    [
                        (
                            id.clone(),
                            true,
                            connection.pid,
                            connection.outbound.stream.is_some(),
                            connection.outbound.last_activity_ms,
                        ),
                        (
                            id.clone(),
                            false,
                            connection.pid,
                            connection.inbound.stream.is_some(),
                            connection.inbound.last_activity_ms,
                        ),
                    ]
                })
                .filter(|(_, _, _, active, _)| *active)
                .min_by_key(|(_, _, _, _, last)| *last);
            let Some((id, outbound, _, _, _)) = victim else {
                break;
            };
            mark_tls_direction_evicted(state, &id, outbound, tx);
        }
    }
}

fn enforce_tls_buffer_budget(state: &mut DecryptState, tx: &broadcast::Sender<String>) {
    while state
        .values()
        .map(DecryptConnectionState::held_bytes)
        .sum::<usize>()
        > MAX_TLS_BUFFER_BYTES
    {
        let victim = state
            .iter()
            .flat_map(|(id, connection)| {
                [
                    (
                        id.clone(),
                        true,
                        connection.outbound.stream.is_some(),
                        connection.outbound.last_activity_ms,
                    ),
                    (
                        id.clone(),
                        false,
                        connection.inbound.stream.is_some(),
                        connection.inbound.last_activity_ms,
                    ),
                ]
            })
            .filter(|(_, _, active, _)| *active)
            .min_by_key(|(_, _, _, last)| *last);
        if let Some((id, outbound, _, _)) = victim {
            mark_tls_direction_evicted(state, &id, outbound, tx);
            continue;
        }
        let ring_victim = state
            .iter()
            .filter(|(_, connection)| connection.ring.bytes_held() > 0)
            .min_by_key(|(_, connection)| {
                connection
                    .outbound
                    .last_activity_ms
                    .max(connection.inbound.last_activity_ms)
            })
            .map(|(id, _)| id.clone());
        let Some(id) = ring_victim else { break };
        if let Some(connection) = state.get_mut(&id) {
            connection.ring.clear();
        }
    }
}

fn remove_decrypt_connection(
    decrypt_state: &Mutex<DecryptState>,
    keylog_watcher: &Mutex<KeyLogWatcher>,
    connection_id: &str,
) {
    let identity = decrypt_state
        .lock()
        .unwrap()
        .remove(connection_id)
        .and_then(|connection| {
            connection
                .client_random
                .map(|random| (connection.pid, random))
        });
    if let Some((pid, client_random)) = identity {
        keylog_watcher
            .lock()
            .unwrap()
            .remove_flow_secrets(pid, &client_random);
    }
}

/// Per-connection ring buffer cap. Matches the spirit of the existing
/// packet-stream cap discipline (issue #27: bounded per connection, never
/// unbounded) — 256KiB is generous for the handful of headers/small bodies
/// this view is meant to show, without letting one busy decrypt-eligible
/// connection grow without bound for the lifetime of the agent process.
const DECRYPT_RING_CAP_BYTES: usize = 256 * 1024;

/// Returns the deepest OSI layer this packet was actually decoded through.
/// Live capture only exposes L3, L4, and L7 packet classifications today.
fn packet_osi_layer(protocol: parse::TransportProtocol, l7_info: &l7::L7Info) -> u8 {
    // Reassembled L7 can describe bytes from other frames; only promote the
    // physical packet event to layer 7 when this frame has a parsed L4 header.
    if matches!(
        protocol,
        parse::TransportProtocol::Tcp | parse::TransportProtocol::Udp
    ) && !matches!(l7_info, l7::L7Info::None)
    {
        7
    } else if matches!(
        protocol,
        parse::TransportProtocol::Tcp | parse::TransportProtocol::Udp
    ) {
        4
    } else {
        3
    }
}

struct PacketEventMetadata {
    id: String,
    epoch_ms: u64,
    relative_time_ms: u64,
}

fn build_packet_json(
    metadata: PacketEventMetadata,
    parsed: &parse::ParsedPacket,
    l7_info: &l7::L7Info,
    link_type: parse::LinkType,
    l7_from_reassembly: bool,
    txn_event: &TxnEvent,
    provenance: bool,
) -> wire::PacketJson {
    let mut packet_fields =
        fields::build_packet_fields(parsed, l7_info, link_type, l7_from_reassembly);
    packet_fields.extend(fields::transaction_fields(txn_event));

    let mut packet = wire::PacketJson {
        id: metadata.id,
        timestamp: metadata.epoch_ms.to_string(),
        relative_time_ms: metadata.relative_time_ms,
        layer: packet_osi_layer(parsed.protocol, l7_info),
        protocol: format!("{:?}", parsed.protocol).to_uppercase(),
        src: format!("{}:{}", parsed.src_ip, parsed.src_port.unwrap_or(0)),
        dst: format!("{}:{}", parsed.dst_ip, parsed.dst_port.unwrap_or(0)),
        length: parsed.total_len as u32,
        summary: format!(
            "{:?} {} -> {}",
            parsed.protocol, parsed.src_ip, parsed.dst_ip
        ),
        hex_dump: parsed
            .payload
            .iter()
            .take(64)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" "),
        // Header options and extensions can be variable length, so keep all
        // parsed header bytes available for highlighting.
        header_hex_dump: parsed
            .header_bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" "),
        fields: packet_fields,
        field_provenance: None,
    };
    if provenance {
        wire::label_packet(&mut packet);
    }
    packet
}

/// Returns this packet's local-side port (the process-attribution key used
/// by `process_map`), using the same local-address check `FlowTable`
/// applies internally — duplicated here (rather than locking `FlowTable`
/// just to ask) because this runs in the hot per-packet capture path and
/// `local_addrs` is already available in this scope for free.
fn local_port_of(parsed: &parse::ParsedPacket, local_addrs: &[String]) -> Option<u16> {
    if local_addrs.iter().any(|a| a == &parsed.src_ip) {
        parsed.src_port
    } else if local_addrs.iter().any(|a| a == &parsed.dst_ip) {
        parsed.dst_port
    } else {
        None
    }
}

/// Builds the same canonical `FlowKey` `FlowTable::observe` would have used
/// for this packet, so the capture loop can ask `FlowTable::client_random_for`
/// about this exact flow without exposing `FlowTable`'s internal key
/// construction.
fn build_flow_key(parsed: &parse::ParsedPacket, local_addrs: &[String]) -> Option<FlowKey> {
    if local_addrs.iter().any(|a| a == &parsed.src_ip) {
        Some(FlowKey {
            protocol: parsed.protocol,
            local_addr: parsed.src_ip.clone(),
            local_port: parsed.src_port?,
            remote_addr: parsed.dst_ip.clone(),
            remote_port: parsed.dst_port?,
        })
    } else if local_addrs.iter().any(|a| a == &parsed.dst_ip) {
        Some(FlowKey {
            protocol: parsed.protocol,
            local_addr: parsed.dst_ip.clone(),
            local_port: parsed.dst_port?,
            remote_addr: parsed.src_ip.clone(),
            remote_port: parsed.src_port?,
        })
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_decrypted(
    connection_id: &str,
    direction: wire::DecryptionDirection,
    stream_id: Option<u32>,
    redacted: bool,
    data: &[u8],
    limiter: &Mutex<PacketEventLimiter>,
    now_ms: u64,
    tx: &broadcast::Sender<String>,
) {
    // Same discrete-event rate cap as the existing packet_event_limiter
    // (100/sec) — stats/redaction/decryption already happened above this
    // call regardless; this only gates how often a *browser-visible* event
    // goes out.
    if !limiter.lock().unwrap().allow(now_ms) {
        return;
    }
    let event = wire::AgentEvent::DecryptedPayload {
        payload: Box::new(wire::DecryptedPayloadJson {
            connection_id: connection_id.to_string(),
            direction,
            stream_id,
            redacted,
            data_base64: base64::engine::general_purpose::STANDARD.encode(data),
        }),
    };
    let _ = tx.send(wire::encode_event(&event));
}

fn emit_decryption_status(
    connection_id: &str,
    direction: wire::DecryptionDirection,
    status: wire::DecryptionAvailability,
    reason: wire::DecryptionReason,
    tx: &broadcast::Sender<String>,
) {
    let event = wire::AgentEvent::DecryptionStatus {
        status: Box::new(wire::DecryptionStatusJson {
            connection_id: connection_id.to_string(),
            direction,
            status,
            reason,
        }),
    };
    let _ = tx.send(wire::encode_event(&event));
}

/// Feed one eligible TCP packet into the per-flow, per-direction TLS stream.
/// TCP ordering and TLS record framing happen before AEAD; each direction
/// owns its secret, sequence counter, and HTTP/2/HPACK decoder.
#[allow(clippy::too_many_arguments)]
fn try_decrypt_and_emit(
    parsed: &parse::ParsedPacket,
    capture_truncated: bool,
    event_now_ms: u64,
    capture_now_ms: u64,
    local_addrs: &[String],
    process_map: &Mutex<HashMap<u16, process_lookup::ProcessInfo>>,
    flow_table: &Mutex<FlowTable>,
    keylog_watcher: &Mutex<KeyLogWatcher>,
    decrypt_state: &Mutex<DecryptState>,
    decrypt_event_limiter: &Mutex<PacketEventLimiter>,
    tx: &broadcast::Sender<String>,
) {
    if parsed.protocol != parse::TransportProtocol::Tcp {
        return;
    }
    let Some(local_port) = local_port_of(parsed, local_addrs) else {
        return;
    };
    let Some(pid) = process_map.lock().unwrap().get(&local_port).map(|p| p.pid) else {
        return;
    };
    let Some(flow_key) = build_flow_key(parsed, local_addrs) else {
        return;
    };
    let connection_id = flow_key.connection_id();
    let Some(seq) = parsed.seq else { return };
    let flags = parsed.tcp_flags.unwrap_or_default();
    let outbound = local_addrs.iter().any(|address| address == &parsed.src_ip);
    let (client_random, client_is_outbound, outbound_syn_seq, inbound_syn_seq) = {
        let flow_table = flow_table.lock().unwrap();
        let client_random = flow_table.client_random_for(&flow_key);
        let client_is_outbound = flow_table.client_is_outbound_for(&flow_key);
        let outbound_syn_seq = flow_table.tcp_syn_sequence_for(&flow_key, true);
        let inbound_syn_seq = flow_table.tcp_syn_sequence_for(&flow_key, false);
        (
            client_random,
            client_is_outbound,
            outbound_syn_seq,
            inbound_syn_seq,
        )
    };

    let mut watcher = keylog_watcher.lock().unwrap();
    watcher.poll();
    if !watcher.is_eligible(pid) {
        return;
    }
    let (candidate_secret, candidate_handshake_secret) =
        match (client_random.as_deref(), client_is_outbound) {
            (Some(random), Some(client_is_outbound)) => {
                watcher.mark_flow_seen(pid, random);
                let label = capture_agent::keylog::secret_label_for_direction(
                    client_is_outbound,
                    outbound,
                    false,
                );
                let handshake_label = capture_agent::keylog::secret_label_for_direction(
                    client_is_outbound,
                    outbound,
                    true,
                );
                (
                    watcher.take_secret(pid, random, label),
                    watcher.take_secret(pid, random, handshake_label),
                )
            }
            _ => (None, None),
        };

    let mut state = decrypt_state.lock().unwrap();
    let needs_stream_slot = state.get(&connection_id).is_none_or(|connection| {
        (outbound_syn_seq.is_some() && connection.outbound.stream.is_none())
            || (inbound_syn_seq.is_some() && connection.inbound.stream.is_none())
    });
    if needs_stream_slot && (outbound_syn_seq.is_some() || inbound_syn_seq.is_some()) {
        make_tls_direction_room(&mut state, pid, &connection_id, tx);
    }
    let connection = state
        .entry(connection_id.clone())
        .or_insert_with(|| DecryptConnectionState::new(pid));
    if connection.pid != pid {
        return;
    }
    if connection.client_random.is_none() {
        connection.client_random = client_random.clone();
    }
    if connection.client_is_outbound.is_none() {
        connection.client_is_outbound = client_is_outbound;
    }
    let mut negotiated_suite = connection
        .outbound
        .cipher_suite
        .or(connection.inbound.cipher_suite);
    let direction_name = connection.client_is_outbound.map(|client_outbound| {
        if outbound == client_outbound {
            wire::DecryptionDirection::ClientToServer
        } else {
            wire::DecryptionDirection::ServerToClient
        }
    });
    if connection.outbound.stream.is_none() {
        if let Some(syn_seq) = outbound_syn_seq {
            connection.outbound.stream =
                Some(TlsDirectionStream::new(first_data_sequence(syn_seq, true)));
        }
    }
    if connection.inbound.stream.is_none() {
        if let Some(syn_seq) = inbound_syn_seq {
            connection.inbound.stream =
                Some(TlsDirectionStream::new(first_data_sequence(syn_seq, true)));
        }
    }
    let direction_state = if outbound {
        &mut connection.outbound
    } else {
        &mut connection.inbound
    };
    direction_state.last_activity_ms = capture_now_ms;
    emit_pending_decryption_status(&connection_id, direction_name, direction_state, tx);
    if mark_tls_capture_truncated(
        &connection_id,
        direction_name,
        direction_state,
        capture_truncated,
        tx,
    ) {
        return;
    }
    expire_tls_direction_timers(
        &connection_id,
        direction_name,
        direction_state,
        capture_now_ms,
        tx,
    );
    if direction_state.terminal.is_some() {
        return;
    }
    if let Some(secret) = candidate_secret {
        if direction_state.app_secret.is_none() {
            direction_state.app_secret = Some(secret);
        }
    }
    if let Some(secret) = candidate_handshake_secret {
        if direction_state.handshake_secret.is_none() {
            direction_state.handshake_secret = Some(secret);
        }
    }

    let Some(stream) = direction_state.stream.as_mut() else {
        if !parsed.payload.is_empty() && direction_state.terminal.is_none() {
            terminate_decryption_direction(
                &connection_id,
                direction_name,
                direction_state,
                wire::DecryptionAvailability::Unavailable,
                wire::DecryptionReason::HandshakeNotObserved,
                tx,
            );
        }
        return;
    };
    if direction_state.terminal.is_some() || direction_state.clean_closed {
        return;
    }
    let data_seq = first_data_sequence(seq, flags.syn);
    let framed = match stream.feed_segment(data_seq, &parsed.payload) {
        Ok(records) => records,
        Err(error) => {
            let reason = match error {
                TlsStreamError::ConflictingOverlap => wire::DecryptionReason::OverlapConflict,
                TlsStreamError::RecordTooLarge => wire::DecryptionReason::RecordOverflow,
                TlsStreamError::ReorderWindowExceeded => wire::DecryptionReason::TcpGap,
            };
            terminate_decryption_direction(
                &connection_id,
                direction_name,
                direction_state,
                wire::DecryptionAvailability::Desynchronized,
                reason,
                tx,
            );
            return;
        }
    };
    let has_gap = stream.has_pending_gap();
    if has_gap {
        let since = *direction_state.gap_since_ms.get_or_insert(capture_now_ms);
        if capture_now_ms.saturating_sub(since) >= TLS_GAP_HOLD_MS {
            terminate_decryption_direction(
                &connection_id,
                direction_name,
                direction_state,
                wire::DecryptionAvailability::Desynchronized,
                wire::DecryptionReason::TcpGap,
                tx,
            );
            return;
        }
    } else {
        direction_state.gap_since_ms = None;
    }

    let mut records = direction_state
        .key_wait_records
        .drain(..)
        .collect::<Vec<_>>();
    direction_state.key_wait_bytes = 0;
    records.extend(framed);
    process_tls_records(
        &connection_id,
        outbound,
        client_is_outbound,
        direction_name,
        &mut negotiated_suite,
        direction_state,
        &mut connection.ring,
        records,
        event_now_ms,
        capture_now_ms,
        decrypt_event_limiter,
        tx,
    );
    enforce_tls_buffer_budget(&mut state, tx);
}

#[allow(clippy::too_many_arguments)]
fn process_tls_records(
    connection_id: &str,
    outbound: bool,
    client_is_outbound: Option<bool>,
    direction_name: Option<wire::DecryptionDirection>,
    negotiated_suite: &mut Option<u16>,
    direction_state: &mut DecryptDirectionState,
    ring: &mut DecryptedRingBuffer,
    records: Vec<Vec<u8>>,
    event_now_ms: u64,
    capture_now_ms: u64,
    decrypt_event_limiter: &Mutex<PacketEventLimiter>,
    tx: &broadcast::Sender<String>,
) {
    let mut deferred = VecDeque::new();
    for record in records {
        match record.first().copied() {
            Some(0x14) => continue, // plaintext compatibility ChangeCipherSpec
            Some(0x16) if record.len() >= 5 => {
                let events = match direction_state.handshake_parser.feed(&record[5..]) {
                    Ok(events) => events,
                    Err(_) => {
                        terminate_decryption_direction(
                            connection_id,
                            direction_name,
                            direction_state,
                            wire::DecryptionAvailability::Desynchronized,
                            wire::DecryptionReason::RecordInvalid,
                            tx,
                        );
                        break;
                    }
                };
                if let Some(suite) = apply_plaintext_handshake_events(direction_state, &events) {
                    *negotiated_suite = Some(suite);
                }
                continue;
            }
            Some(0x17) if record.len() >= 5 => {}
            _ => {
                terminate_decryption_direction(
                    connection_id,
                    direction_name,
                    direction_state,
                    wire::DecryptionAvailability::Desynchronized,
                    wire::DecryptionReason::RecordInvalid,
                    tx,
                );
                break;
            }
        }

        if let Some(suite) = *negotiated_suite {
            if suite != 0x1301 {
                terminate_decryption_direction(
                    connection_id,
                    direction_name,
                    direction_state,
                    wire::DecryptionAvailability::Unavailable,
                    wire::DecryptionReason::UnsupportedCipher,
                    tx,
                );
                break;
            }
        } else {
            defer_tls_record(
                direction_state,
                &mut deferred,
                record,
                capture_now_ms,
                connection_id,
                direction_name,
                tx,
            );
            if direction_state.terminal.is_some() {
                break;
            }
            continue;
        }

        let (secret, sequence, handshake_epoch) = if direction_state.handshake_epoch_complete {
            (
                direction_state.app_secret.as_ref(),
                direction_state.app_sequence,
                false,
            )
        } else {
            (
                direction_state.handshake_secret.as_ref(),
                direction_state.handshake_sequence,
                true,
            )
        };
        let Some(secret) = secret else {
            defer_tls_record(
                direction_state,
                &mut deferred,
                record,
                capture_now_ms,
                connection_id,
                direction_name,
                tx,
            );
            if direction_state.terminal.is_some() {
                break;
            }
            continue;
        };
        match tls_decrypt::decrypt_record(&record, secret, sequence) {
            DecryptOutcome::Undecryptable { .. }
                if handshake_epoch
                    && !direction_state.handshake_epoch_started
                    && client_is_outbound == Some(outbound)
                    && direction_state.early_data_advertised =>
            {
                if !count_early_data_trial(direction_state, record.len()) {
                    terminate_decryption_direction(
                        connection_id,
                        direction_name,
                        direction_state,
                        wire::DecryptionAvailability::Unavailable,
                        wire::DecryptionReason::EarlyDataUnresolved,
                        tx,
                    );
                    break;
                }
                continue; // one bounded trial; failure does not advance the sequence
            }
            DecryptOutcome::Undecryptable { .. } => {
                terminate_decryption_direction(
                    connection_id,
                    direction_name,
                    direction_state,
                    wire::DecryptionAvailability::Desynchronized,
                    wire::DecryptionReason::RecordInvalid,
                    tx,
                );
                break;
            }
            DecryptOutcome::Plaintext {
                content_type: 21, ..
            } => {
                direction_state.clean_closed = true;
                direction_state.app_secret = None;
                direction_state.handshake_secret = None;
                direction_state.key_wait_records.clear();
                direction_state.key_wait_bytes = 0;
                break;
            }
            DecryptOutcome::Plaintext {
                content_type: 22,
                bytes,
            } => {
                if handshake_epoch {
                    direction_state.handshake_epoch_started = true;
                    direction_state.handshake_sequence =
                        direction_state.handshake_sequence.saturating_add(1);
                } else {
                    direction_state.app_sequence = direction_state.app_sequence.saturating_add(1);
                }
                direction_state.key_wait_since_ms = None;
                match direction_state.handshake_parser.feed(&bytes) {
                    Ok(events) => {
                        for event in events {
                            match event {
                                HandshakeEvent::Finished if handshake_epoch => {
                                    direction_state.handshake_epoch_complete = true;
                                    direction_state.handshake_secret = None;
                                    direction_state.handshake_sequence = 0;
                                }
                                HandshakeEvent::KeyUpdate { .. } if !handshake_epoch => {
                                    let Some(app_secret) = direction_state.app_secret.as_mut()
                                    else {
                                        continue;
                                    };
                                    let Some(next) = tls_decrypt::next_traffic_secret(app_secret)
                                    else {
                                        continue;
                                    };
                                    app_secret.secret = next;
                                    let generation = app_secret
                                        .label
                                        .rsplit('_')
                                        .next()
                                        .and_then(|n| n.parse::<u64>().ok())
                                        .unwrap_or(0)
                                        .saturating_add(1);
                                    app_secret.label = format!(
                                        "{}_TRAFFIC_SECRET_{generation}",
                                        if client_is_outbound == Some(outbound) {
                                            "CLIENT"
                                        } else {
                                            "SERVER"
                                        }
                                    );
                                    direction_state.app_sequence = 0;
                                }
                                _ => {}
                            }
                        }
                    }
                    Err(_) => {
                        terminate_decryption_direction(
                            connection_id,
                            direction_name,
                            direction_state,
                            wire::DecryptionAvailability::Desynchronized,
                            wire::DecryptionReason::RecordInvalid,
                            tx,
                        );
                        break;
                    }
                }
            }
            DecryptOutcome::Plaintext {
                content_type: 23,
                bytes: _,
            } if handshake_epoch => {
                // A successful bounded trial starts the client's handshake
                // sequence; early application plaintext itself is discarded.
                direction_state.handshake_epoch_started = true;
                direction_state.handshake_sequence =
                    direction_state.handshake_sequence.saturating_add(1);
                direction_state.key_wait_since_ms = None;
            }
            DecryptOutcome::Plaintext {
                content_type: 23,
                mut bytes,
            } => {
                direction_state.app_sequence = direction_state.app_sequence.saturating_add(1);
                direction_state.key_wait_since_ms = None;
                let outcomes = feed_plaintext_to_http2(direction_state, &mut bytes);
                let Some(payload_direction) = direction_name else {
                    terminate_decryption_direction(
                        connection_id,
                        direction_name,
                        direction_state,
                        wire::DecryptionAvailability::Unavailable,
                        wire::DecryptionReason::HandshakeNotObserved,
                        tx,
                    );
                    continue;
                };
                for outcome in outcomes {
                    let FrameOutcome::Frame {
                        stream_id,
                        mut headers,
                        mut body,
                    } = outcome
                    else {
                        continue;
                    };
                    if !headers.is_empty() {
                        let mut text = format_decrypted_headers(&headers);
                        ring.push_for_direction(payload_direction, text.as_bytes().to_vec());
                        emit_decrypted(
                            connection_id,
                            payload_direction,
                            Some(stream_id),
                            false,
                            text.as_bytes(),
                            decrypt_event_limiter,
                            event_now_ms,
                            tx,
                        );
                        zeroize::Zeroize::zeroize(&mut *text);
                        for (name, value) in &mut headers {
                            zeroize::Zeroize::zeroize(name);
                            zeroize::Zeroize::zeroize(value);
                        }
                    }
                    if !body.is_empty() {
                        ring.push_for_direction(payload_direction, body.clone());
                        emit_decrypted(
                            connection_id,
                            payload_direction,
                            Some(stream_id),
                            false,
                            &body,
                            decrypt_event_limiter,
                            event_now_ms,
                            tx,
                        );
                    }
                    zeroize::Zeroize::zeroize(&mut body);
                }
            }
            DecryptOutcome::Plaintext { .. } => {
                if handshake_epoch {
                    direction_state.handshake_sequence =
                        direction_state.handshake_sequence.saturating_add(1);
                } else {
                    direction_state.app_sequence = direction_state.app_sequence.saturating_add(1);
                }
                direction_state.key_wait_since_ms = None;
            }
        }
    }
    if direction_state.terminal.is_none() {
        direction_state.key_wait_records = deferred;
    }
}

fn replay_pending_tls_keys(
    state: &mut DecryptState,
    watcher: &mut KeyLogWatcher,
    event_now_ms: u64,
    capture_now_ms: u64,
    decrypt_event_limiter: &Mutex<PacketEventLimiter>,
    tx: &broadcast::Sender<String>,
) {
    for (connection_id, connection) in state.iter_mut() {
        let (Some(client_random), Some(client_is_outbound)) = (
            connection.client_random.as_deref(),
            connection.client_is_outbound,
        ) else {
            continue;
        };
        if !watcher.is_eligible(connection.pid) {
            continue;
        }
        watcher.mark_flow_seen(connection.pid, client_random);
        let mut negotiated_suite = connection
            .outbound
            .cipher_suite
            .or(connection.inbound.cipher_suite);
        for outbound in [true, false] {
            let direction = if outbound == client_is_outbound {
                wire::DecryptionDirection::ClientToServer
            } else {
                wire::DecryptionDirection::ServerToClient
            };
            let direction_state = if outbound {
                &mut connection.outbound
            } else {
                &mut connection.inbound
            };
            if direction_state.terminal.is_some() || direction_state.clean_closed {
                continue;
            }
            let app_label = capture_agent::keylog::secret_label_for_direction(
                client_is_outbound,
                outbound,
                false,
            );
            let handshake_label = capture_agent::keylog::secret_label_for_direction(
                client_is_outbound,
                outbound,
                true,
            );
            if direction_state.app_secret.is_none() {
                direction_state.app_secret =
                    watcher.take_secret(connection.pid, client_random, app_label);
            }
            if !direction_state.handshake_epoch_complete
                && direction_state.handshake_secret.is_none()
            {
                direction_state.handshake_secret =
                    watcher.take_secret(connection.pid, client_random, handshake_label);
            }
            if direction_state.key_wait_records.is_empty()
                || (direction_state.app_secret.is_none()
                    && direction_state.handshake_secret.is_none())
            {
                continue;
            }

            direction_state.last_activity_ms = capture_now_ms;
            let mut records = direction_state
                .key_wait_records
                .drain(..)
                .collect::<Vec<_>>();
            direction_state.key_wait_bytes = 0;
            process_tls_records(
                connection_id,
                outbound,
                Some(client_is_outbound),
                Some(direction),
                &mut negotiated_suite,
                direction_state,
                &mut connection.ring,
                std::mem::take(&mut records),
                event_now_ms,
                capture_now_ms,
                decrypt_event_limiter,
                tx,
            );
        }
    }
}

fn defer_tls_record(
    direction_state: &mut DecryptDirectionState,
    deferred: &mut VecDeque<Vec<u8>>,
    record: Vec<u8>,
    capture_now_ms: u64,
    connection_id: &str,
    direction: Option<wire::DecryptionDirection>,
    tx: &broadcast::Sender<String>,
) {
    if direction_state.key_wait_since_ms.is_none() {
        direction_state.key_wait_since_ms = Some(capture_now_ms);
    }
    if direction_state.key_wait_bytes.saturating_add(record.len()) > MAX_TLS_KEY_WAIT_BYTES {
        terminate_decryption_direction(
            connection_id,
            direction,
            direction_state,
            wire::DecryptionAvailability::Unavailable,
            wire::DecryptionReason::NoKey,
            tx,
        );
        return;
    }
    direction_state.key_wait_bytes += record.len();
    deferred.push_back(record);
}

/// The interface name carrying the OS's default route (e.g. "en0"), read via
/// `route -n get default` and parsed from its "interface: <name>" line.
/// `pcap::Device::lookup()` alone is not reliable for this: on macOS it can
/// return a virtual/link-local interface (e.g. AWDL's "ap1") that is up but
/// carries near-zero real traffic, rather than the interface actually
/// carrying the user's internet traffic.
fn default_route_interface_name() -> Option<String> {
    let output = std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .find_map(|line| line.trim().strip_prefix("interface: "))
        .map(|name| name.to_string())
}

fn find_device_by_name<'a>(devices: &'a [pcap::Device], name: &str) -> Option<&'a pcap::Device> {
    devices.iter().find(|d| d.name == name)
}

/// A device with no assigned addresses can still be *found* by name, but
/// FlowTable::is_local (flow.rs) — which decides whether an observed
/// packet's src/dst IP counts as "this machine" — checks membership in
/// exactly this addresses list. An addressless device therefore silently
/// captures nothing: every packet's key_for() returns None and observe()
/// no-ops, with no error at all. Rejecting it here, loudly, at startup
/// turns that into an immediate, diagnosable failure instead of a repeat
/// of the exact "starts cleanly, captures zero packets forever" bug this
/// whole override exists to let users escape.
fn is_capturable(device: &pcap::Device) -> bool {
    !device.addresses.is_empty()
}

/// Treats an empty or whitespace-only `CAPTURE_INTERFACE` value the same as
/// unset (falls through to auto-detection) rather than as an explicit,
/// confusing "" override — e.g. a templated launch script or CI config
/// that defines the variable but leaves it blank shouldn't produce
/// `CAPTURE_INTERFACE= does not match any capture-capable interface`.
fn is_meaningful_override(raw: &str) -> bool {
    !raw.trim().is_empty()
}

/// `CAPTURE_INTERFACE`, when set to a non-empty value, always wins over
/// auto-detection — this is the escape hatch for exactly the case
/// auto-detection can't handle: the OS's default route pointing at an
/// interface (e.g. a VPN's `utun*` tunnel) that `route -n get default`
/// correctly reports but that pcap can't actually capture real traffic on.
/// An override naming an interface that doesn't exist or isn't capturable
/// fails loudly rather than silently falling back to auto-detection — a
/// silent fallback would defeat the entire point of setting the override
/// in the first place (see docs/troubleshooting.md's "Wrong interface
/// detected"). A value that fails to decode as UTF-8 is treated the same
/// way, not silently ignored — `std::env::var`'s `Result` alone would
/// quietly treat that case as "unset."
/// The flow table's capacity ceiling, overridable via `MAX_FLOWS` (JAM-6/
/// GitHub #73). The default (`flow::DEFAULT_MAX_FLOWS`) bounds memory under
/// a SYN flood / port scan / spoofed-UDP burst; an operator watching a
/// genuinely busy link needs to raise it, and one on a memory-constrained
/// box needs to lower it, without a rebuild.
///
/// Reads the env var and delegates to `parse_max_flows` — the split exists
/// so the parsing rules are testable without mutating process-global
/// environment state from a test, which Rust's default parallel test
/// harness makes racy (two tests touching the same var interleave, and a
/// `#[should_panic]` test leaves its value set for whatever runs next).
/// No other test in this repo mutates the environment either.
fn resolve_max_flows() -> usize {
    parse_max_flows(std::env::var("MAX_FLOWS").ok())
}

/// Pure half of `resolve_max_flows`. Fails loud on a value that's set but
/// unusable, matching `detect_interface`'s `CAPTURE_INTERFACE` posture
/// exactly: silently falling back to the default would defeat the point of
/// setting the override. An unset — or empty/whitespace-only, which
/// `resolve_packet_source` already treats as unset for `REPLAY_FILE` —
/// value takes the default. Zero is rejected rather than accepted as a
/// parse success: a zero-capacity flow table evicts every flow the instant
/// it's inserted, which looks like a total capture failure, not a setting.
fn parse_max_flows(raw: Option<String>) -> usize {
    parse_positive_env("MAX_FLOWS", raw, flow::DEFAULT_MAX_FLOWS)
}

/// A positive integer from the environment variable `name`, or `default` when
/// `raw` is unset or blank. Anything else panics, for the reasons above.
fn parse_positive_env(name: &str, raw: Option<String>, default: usize) -> usize {
    let Some(raw) = raw.filter(|s| !s.trim().is_empty()) else {
        return default;
    };
    match raw.trim().parse::<usize>() {
        Ok(n) if n > 0 => n,
        _ => panic!("{name}={raw} is not a valid positive integer"),
    }
}

/// `parse_positive_env` with an upper bound: a value above `max` panics
/// naming the variable and the maximum.
fn parse_bounded_env(name: &str, raw: Option<String>, default: usize, max: usize) -> usize {
    let n = parse_positive_env(name, raw, default);
    if n > max {
        panic!("{name}={n} is above the maximum of {max}");
    }
    n
}

/// Startup-only sizes of the endpoint and conversation rollup tables and of
/// each snapshot (KAN-131); same parsing rules as `MAX_FLOWS`.
fn resolve_rollup_config() -> flow::RollupConfig {
    flow::RollupConfig {
        max_endpoints: parse_max_endpoints(std::env::var("MAX_ENDPOINTS").ok()),
        max_conversations: parse_max_conversations(std::env::var("MAX_CONVERSATIONS").ok()),
        top_n: parse_rollup_top_n(std::env::var("ROLLUP_TOP_N").ok()),
    }
}

fn parse_max_endpoints(raw: Option<String>) -> usize {
    parse_bounded_env(
        "MAX_ENDPOINTS",
        raw,
        capture_agent::rollup::DEFAULT_MAX_ENDPOINTS,
        capture_agent::rollup::MAX_ROLLUP_CAP,
    )
}

fn parse_max_conversations(raw: Option<String>) -> usize {
    parse_bounded_env(
        "MAX_CONVERSATIONS",
        raw,
        capture_agent::rollup::DEFAULT_MAX_CONVERSATIONS,
        capture_agent::rollup::MAX_ROLLUP_CAP,
    )
}

fn parse_rollup_top_n(raw: Option<String>) -> usize {
    parse_bounded_env(
        "ROLLUP_TOP_N",
        raw,
        capture_agent::rollup::DEFAULT_ROLLUP_TOP_N,
        capture_agent::rollup::MAX_ROLLUP_TOP_N,
    )
}

/// Startup-only capacity of the observed DNS name table (JAM-21). Same
/// parsing rules as `MAX_FLOWS`, for the same reasons.
fn resolve_max_observed_dns_names() -> usize {
    parse_max_observed_dns_names(std::env::var("MAX_OBSERVED_DNS_NAMES").ok())
}

fn parse_max_observed_dns_names(raw: Option<String>) -> usize {
    parse_positive_env(
        "MAX_OBSERVED_DNS_NAMES",
        raw,
        capture_agent::dns_names::DEFAULT_MAX_OBSERVED_DNS_NAMES,
    )
}

/// The only responses that feed the observed name table: a UDP/53 response
/// the tracker matched to its query (`Answered`) with rcode 0. An unmatched
/// or duplicate response could be injected without a query behind it, and DNS
/// over TCP is never `Answered`, so neither teaches a name.
fn learnable_dns_response<'a>(
    l7: &'a l7::L7Info,
    event: &TxnEvent,
) -> Option<(&'a str, &'a [l7::DnsAnswer])> {
    match (l7, event) {
        (
            l7::L7Info::DnsResponse {
                query_name,
                rcode: 0,
                answers,
                ..
            },
            TxnEvent::Answered {
                protocol: TxnProtocol::Dns,
                ..
            },
        ) => Some((query_name, answers)),
        _ => None,
    }
}

fn detect_interface() -> pcap::Device {
    if let Some(raw) = std::env::var_os("CAPTURE_INTERFACE") {
        let name = raw.into_string().unwrap_or_else(|invalid| {
            panic!("CAPTURE_INTERFACE is set but not valid UTF-8: {invalid:?}")
        });
        if is_meaningful_override(&name) {
            let devices = pcap::Device::list().unwrap_or_else(|e| {
                panic!("CAPTURE_INTERFACE={name} set, but failed to list capture devices: {e}")
            });
            let available: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
            let device = find_device_by_name(&devices, &name).unwrap_or_else(|| {
                panic!(
                    "CAPTURE_INTERFACE={name} does not match any capture-capable interface. Available: {}",
                    available.join(", ")
                )
            });
            if !is_capturable(device) {
                panic!(
                    "CAPTURE_INTERFACE={name} matches an interface with no assigned address, so \
                     captured packets can't be attributed as local/remote and nothing will be \
                     recorded. Interfaces with an address: {}",
                    devices
                        .iter()
                        .filter(|d| is_capturable(d))
                        .map(|d| d.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            return device.clone();
        }
    }

    if let Some(name) = default_route_interface_name() {
        if let Ok(devices) = pcap::Device::list() {
            if let Some(device) = devices.into_iter().find(|d| d.name == name) {
                return device;
            }
        }
    }

    // Fall back to pcap's own default-device heuristic if the OS route
    // lookup fails or doesn't match any capturable device (e.g. non-macOS).
    match pcap::Device::lookup() {
        Ok(Some(device)) => device,
        Ok(None) => panic!("no capture-capable network interface found"),
        Err(e) => panic!("failed to look up default capture device: {e}"),
    }
}

fn local_addrs_for(device: &pcap::Device) -> Vec<String> {
    device
        .addresses
        .iter()
        .map(|a| a.addr.to_string())
        .collect()
}

/// Maps an opened capture handle's reported datalink type
/// (`pcap::Capture::get_datalink()`) to the `parse::LinkType` this agent's
/// parser knows how to decode, or `None` if it's a link type
/// `parse::parse_packet` can't handle at all. Pure and non-panicking on
/// purpose: `resolve_link_type` below is the panicking startup wrapper
/// around this, but issue #69's runtime interface switch also needs this
/// same mapping *without* panicking — a user picking an interface with an
/// unsupported link type from the picker must get a rejected request, not
/// a crashed agent.
fn datalink_to_link_type(datalink: pcap::Linktype) -> Option<parse::LinkType> {
    match datalink {
        pcap::Linktype::ETHERNET => Some(parse::LinkType::Ethernet),
        pcap::Linktype::NULL | pcap::Linktype::LOOP => Some(parse::LinkType::NullLoopback),
        pcap::Linktype::RAW => Some(parse::LinkType::Raw),
        // File LINKTYPE_RAW (101) and platform-native DLT_RAW differ.
        native if native.get_name().as_deref() == Ok("RAW") => Some(parse::LinkType::Raw),
        _ => None,
    }
}

/// Panicking startup wrapper around `datalink_to_link_type`. A link type
/// `parse::parse_packet` can't handle means it would reject every single
/// captured frame, and the agent would otherwise start up looking healthy
/// (interface found, listening on 9990) while silently showing an idle
/// network forever — the exact bug class issue #63 exists to close. Failing
/// here, loudly, naming the interface and its link type, matches the
/// `CAPTURE_INTERFACE` precedent from #51 (docs/troubleshooting.md). Only
/// ever called at startup — issue #69's runtime interface switch calls
/// `datalink_to_link_type` directly instead, since panicking there would
/// crash the whole agent over a user's interface choice.
fn resolve_link_type(datalink: pcap::Linktype, interface_name: &str) -> parse::LinkType {
    datalink_to_link_type(datalink).unwrap_or_else(|| {
        let name = datalink
            .get_name()
            .unwrap_or_else(|_| format!("{datalink:?}"));
        panic!(
            "capture-agent: interface {interface_name} uses link type {name} (dlt={}), \
             which this agent doesn't know how to parse. Supported: Ethernet, loopback \
             (DLT_NULL/DLT_LOOP), and raw IP (DLT_RAW). Refusing to start rather than \
             silently showing an idle network.",
            datalink.0
        )
    })
}

/// The `malformed-frame` finding's summary (JAM-12) — observational only,
/// per "annotate, never conclude": states what was observed (a frame of
/// this size didn't decode under the active link type), never why.
fn malformed_frame_summary(link_type: parse::LinkType, frame_len: usize) -> String {
    format!("{frame_len}-byte frame did not decode as {link_type:?} framing")
}

/// One packet source, abstracting over live capture, a replayed pcapng
/// file (this agent's own writer output, or any modern tool's), and a
/// replayed classic-pcap file (legacy Wireshark/tcpdump captures) — see
/// docs/superpowers/specs/2026-09-19-capture-files-design.md Components §2
/// for why these three variants, and why the capture loop below never
/// needs to know which one is active: `parse::parse_packet` and everything
/// downstream of it sees the captured data, timestamp and original length
/// `next_frame` yields.
enum PacketSource {
    Live(pcap::Capture<pcap::Active>),
    ReplayPcapng(pcapng::Reader<std::fs::File>),
    ReplayClassic(pcap::Capture<pcap::Offline>),
}

/// One frame read from a `PacketSource`. `Timeout` is live mode's existing
/// read-timeout case (already relied on today to poll `capture_config_rx`/
/// `pause` between packets on a quiet interface); `Eof` covers both a
/// replay file being fully consumed and a live device erroring out for any
/// other reason. ReplayError preserves file read failures separately from EOF.
enum SourceFrame {
    Bytes {
        data: Vec<u8>,
        timestamp: std::time::SystemTime,
        original_len: u32,
        link_type: Option<parse::LinkType>,
    },
    Timeout,
    Eof,
    ReplayError(String),
}

/// How long a live read waits for a packet before returning `Timeout`, so
/// the capture loop can apply queued control changes on a quiet capture.
const LIVE_READ_WAIT_MS: libc::c_int = 1000;

/// Waits up to `timeout_ms` for `fd` to become readable. An error or a
/// signal counts as a wake-up: the caller just reads again.
fn wait_readable(fd: std::os::fd::RawFd, timeout_ms: libc::c_int) {
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pollfd` is one valid, initialised entry that outlives the call.
    unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
}

impl PacketSource {
    fn next_frame(&mut self) -> SourceFrame {
        match self {
            // Live handles are non-blocking. On Linux, libpcap's read timeout
            // does not expire while no packet arrives, so a blocking read left
            // queued filter, snap length and interface changes waiting for
            // traffic that might never match. Wait on the descriptor instead.
            PacketSource::Live(cap) => {
                let mut read = cap.next_packet();
                if matches!(read, Err(pcap::Error::TimeoutExpired)) {
                    wait_readable(cap.as_raw_fd(), LIVE_READ_WAIT_MS);
                    read = cap.next_packet();
                }
                match read {
                    Ok(packet) => SourceFrame::Bytes {
                        data: packet.data.to_vec(),
                        original_len: packet.header.len,
                        link_type: None,
                        timestamp: std::time::SystemTime::now(), // live mode's existing behavior — unchanged
                    },
                    Err(pcap::Error::TimeoutExpired) => SourceFrame::Timeout,
                    Err(_) => SourceFrame::Eof, // a live device closing is treated the same as replay EOF — both mean "no more frames"
                }
            }
            PacketSource::ReplayPcapng(reader) => match reader.next_packet() {
                Ok(Some(packet)) => SourceFrame::Bytes {
                    data: packet.data,
                    timestamp: packet.timestamp,
                    original_len: packet.original_len,
                    link_type: Some(packet.link_type),
                },
                Ok(None) => SourceFrame::Eof,
                Err(error) => SourceFrame::ReplayError(error.to_string()),
            },
            PacketSource::ReplayClassic(cap) => match cap.next_packet() {
                Ok(packet) => SourceFrame::Bytes {
                    data: packet.data.to_vec(),
                    original_len: packet.header.len,
                    link_type: None,
                    timestamp: std::time::UNIX_EPOCH
                        + std::time::Duration::new(
                            packet.header.ts.tv_sec as u64,
                            (packet.header.ts.tv_usec as u32) * 1000,
                        ),
                },
                Err(pcap::Error::NoMorePackets) => SourceFrame::Eof,
                Err(error) => SourceFrame::ReplayError(error.to_string()),
            },
        }
    }
}

/// Capture metadata proves bytes were lost, independently of live snaplen
/// configuration and whether the retained bytes still form a valid packet.
fn note_capture_truncation(
    captured_len: usize,
    original_len: u32,
    now_ms: u64,
    reassembly: &mut StreamReassembler,
) -> bool {
    if (captured_len as u64) < u64::from(original_len) {
        reassembly.note_frame_cut_at_snaplen(now_ms);
        true
    } else {
        false
    }
}

/// Pure parser behind `replay_local_addrs`, split out so it has a direct
/// unit test that doesn't mutate a real process env var — this file has no
/// precedent for that (`detect_interface`'s own `CAPTURE_INTERFACE`-reading
/// logic is likewise tested only through its pure `is_meaningful_override`
/// helper), and `cargo test`'s parallel runner makes mutating shared
/// process-global state from multiple tests a real flakiness risk.
fn parse_replay_local_addrs(raw: Option<&str>) -> Vec<String> {
    raw.map(|v| {
        v.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

/// `REPLAY_LOCAL_ADDRS`, comma-separated — spec Components §2's resolution
/// for "`FlowTable::new`'s `local_addrs` cannot come from this machine's
/// interfaces when replaying someone else's capture." Empty (never
/// guessed) if unset; Task 8 covers the resulting "unknown direction"
/// degradation this produces.
fn replay_local_addrs() -> Vec<String> {
    parse_replay_local_addrs(std::env::var("REPLAY_LOCAL_ADDRS").ok().as_deref())
}

/// `REPLAY_SPEED` — `fast` (default, and the only meaningful value in live
/// mode, where it's simply never read) replays every frame back-to-back as
/// quickly as the pipeline can process them; `realtime` sleeps between
/// frames to reproduce the file's own inter-packet timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplaySpeed {
    Fast,
    Realtime,
}

/// Pure parser behind `replay_speed` — same env-var-free-test rationale as
/// `parse_replay_local_addrs` above.
fn parse_replay_speed(raw: Option<&str>) -> ReplaySpeed {
    match raw {
        Some("realtime") => ReplaySpeed::Realtime,
        _ => ReplaySpeed::Fast,
    }
}

fn replay_speed() -> ReplaySpeed {
    parse_replay_speed(std::env::var("REPLAY_SPEED").ok().as_deref())
}

/// Microseconds since the Unix epoch for a capture timestamp. A timestamp
/// before the epoch (a corrupt capture file) reads as zero.
/// Values beyond the tracker's `u64` microsecond range saturate; that edge can
/// make every pending transaction overdue and remains a JAM-190 timer-safety
/// concern rather than a second clamp in this event timestamp path.
fn system_time_us(timestamp: std::time::SystemTime) -> u64 {
    timestamp
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// JAM-15: one `unanswered-request` finding per timed-out request, through
/// the same `finding_event_limiter` as every other finding so a burst can't
/// flood the broadcast channel. A finding the limiter drops is still counted
/// in `service_time_update`'s `unanswered` total.
#[allow(clippy::too_many_arguments)]
fn emit_unanswered_findings(
    expired: Vec<Unanswered>,
    now_ms: u64,
    expiration_time_us: u64,
    finding_event_limiter: &mut PacketEventLimiter,
    finding_seq_counter: &AtomicU64,
    tx: &broadcast::Sender<String>,
    provenance_on: bool,
    // KAN-215: `expiration_time_us` is a packet's capture time (true) or
    // the agent's own clock on an idle tick (false).
    capture_clock: bool,
) {
    for unanswered in expired {
        if !finding_event_limiter.allow(now_ms) {
            continue;
        }
        // An unanswered request has no triggering packet of its own. Stamp
        // it with the capture/live time at which expire() found it overdue.
        let finding_epoch_ms = expiration_time_us / 1000;
        let finding_seq = finding_seq_counter.fetch_add(1, Ordering::Relaxed);
        let _ = tx.send(wire::encode_event(&wire::AgentEvent::Finding {
            finding: Box::new(
                wire::FindingJson {
                    id: format!("finding-{finding_epoch_ms}-{finding_seq}"),
                    timestamp: finding_epoch_ms.to_string(),
                    severity: wire::Severity::Warning,
                    code: wire::FindingCode::UnansweredRequest,
                    summary: unanswered.summary(),
                    frame_id: unanswered.request_frame_id,
                    flow_id: Some(unanswered.flow_id),
                    field_provenance: None,
                }
                .with_provenance_at_expiry(provenance_on, capture_clock),
            ),
        }));
    }
}

/// JAM-182: the clock stream reassembly runs on for one frame. Replay uses
/// the file's own recorded time (see `ReplayClock`); live capture keeps the
/// agent's clock, which already is the traffic's own time.
fn reassembly_now_ms(
    replaying: bool,
    replay_clock: &mut ReplayClock,
    frame_timestamp: std::time::SystemTime,
    agent_now_ms: u64,
) -> u64 {
    if replaying {
        replay_clock.now_ms(frame_timestamp)
    } else {
        agent_now_ms
    }
}

/// The replay flow table shares reassembly's traffic-time clock. Packet
/// emission/rate limiting and UI `relative_time_ms` intentionally keep using
/// agent elapsed time so a fast replay remains throttled and keeps the
/// existing packet-event timeline semantics.
fn flow_aging_now_ms(replaying: bool, replay_now_ms: u64, agent_now_ms: u64) -> u64 {
    if replaying {
        replay_now_ms
    } else {
        agent_now_ms
    }
}

/// Updates the observed flow and publishes its replay timestamp under the
/// same lock used by the periodic emitter. This keeps snapshot counters and
/// their elapsed-time denominator on a consistent replay frame boundary.
fn with_flow_observation<T>(
    flow_table: &Mutex<FlowTable>,
    replay_flow_clock: &AtomicU64,
    replaying: bool,
    now_ms: u64,
    observe: impl FnOnce(&mut FlowTable) -> T,
) -> T {
    let mut table = flow_table.lock().unwrap();
    let result = observe(&mut table);
    if replaying {
        replay_flow_clock.store(now_ms, Ordering::Relaxed);
    }
    result
}

/// Everything `resolve_packet_source` resolves once at startup and never
/// re-resolves — this repo's own explicit design decision (spec Components
/// §2) to avoid doubling the state space of the capture loop with a
/// live<->replay runtime-switching mechanism nothing in the acceptance
/// criteria actually asks for.
struct ResolvedPacketSource {
    source: PacketSource,
    interface_name: String,
    local_addrs: Vec<String>,
    link_type: parse::LinkType,
    /// `"live"` or `"replay"` — Task 9 revives this onto the `agent_status`
    /// wire event; for now it's used locally to gate the runtime
    /// capture-reconfiguration control messages (Live-only) and realtime
    /// replay pacing.
    mode: &'static str,
    replay_source: Option<String>,
    /// The `pcap::Device` behind `source`, kept around so a later
    /// `set_interface`/`set_capture_filter`/`set_snaplen` control message
    /// can reopen it — mirrors the existing live-mode `device_for_reopen`
    /// local this replaces. Always `Some` exactly when `source` is
    /// `PacketSource::Live`, `None` otherwise: those control messages
    /// aren't available in replay mode (Components §2: "existing
    /// runtime-reconfiguration code path completely unaware replay mode
    /// exists at all").
    device_for_reopen: Option<pcap::Device>,
}

/// pcapng's Section Header Block type, as it appears literally on disk —
/// the same four bytes regardless of the file's internal byte-order marker
/// (0x0A0D0D0A's byte representation is identical little- or big-endian),
/// which is exactly why real pcapng readers use it to detect the format
/// before even knowing which endianness the rest of the file uses.
const PCAPNG_MAGIC: [u8; 4] = [0x0A, 0x0D, 0x0D, 0x0A];

/// Peeks the first four bytes of `path` to check whether it's shaped like a
/// pcapng file, without needing a full parse. Used only to decide whether a
/// file that already failed this agent's own pcapng reader should be
/// refused outright rather than handed to libpcap's own competing pcapng
/// parser (see the caller's comment). Any I/O failure here (can't open,
/// too short) is treated as "not pcapng-shaped" — the caller's subsequent
/// `pcap::Capture::from_file` attempt will surface the real error.
fn looks_like_pcapng(path: &str) -> bool {
    let mut magic = [0u8; 4];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .map(|()| magic == PCAPNG_MAGIC)
        .unwrap_or(false)
}

/// Mirrors `detect_interface()`'s existing fail-loud posture exactly: an
/// unparseable or self-contradictory startup configuration panics with a
/// specific message naming what's wrong, never silently falls back.
fn resolve_packet_source() -> ResolvedPacketSource {
    let replay_file = std::env::var("REPLAY_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let capture_interface_set = std::env::var_os("CAPTURE_INTERFACE")
        .map(|v| !v.to_string_lossy().trim().is_empty())
        .unwrap_or(false);

    if let Some(path) = replay_file {
        if capture_interface_set {
            panic!("both CAPTURE_INTERFACE and REPLAY_FILE are set — these are mutually exclusive; unset one");
        }

        let file = std::fs::File::open(&path)
            .unwrap_or_else(|e| panic!("REPLAY_FILE={path} could not be opened: {e}"));

        // Try pcapng first (this agent's own writer always produces it, and
        // it's the richer format — a real interface name/link type from the
        // file's own Interface Description block); fall back to classic
        // pcap via libpcap's own file-open support, per spec Components
        // §2's two-path design. `pcap::Capture::from_file` opens the path
        // itself rather than reusing `file`, so there's no conflict with
        // `file` having already been partially read by the failed pcapng
        // attempt below.
        return match pcapng::Reader::new(file) {
            Ok((reader, interface)) => {
                let interface_name = interface.interface_name.unwrap_or_else(|| {
                    "unknown (replayed pcapng, no if_name recorded)".to_string()
                });
                ResolvedPacketSource {
                    source: PacketSource::ReplayPcapng(reader),
                    interface_name,
                    local_addrs: replay_local_addrs(),
                    link_type: interface.link_type,
                    mode: "replay",
                    replay_source: Some(path),
                    device_for_reopen: None,
                }
            }
            Err(reader_error) => {
                // Security-review finding: libpcap (>=1.10) auto-detects
                // and natively parses pcapng too, not just classic pcap —
                // so without this check, a file that merely *fails* our
                // own strict, fuzzed pcapng reader (malformed in some way
                // it doesn't tolerate) would fall through to libpcap's own
                // C-based pcapng parser, which has real CVE history on
                // malformed capture files (e.g. CVE-2019-15161) and has no
                // fuzz coverage in this repo. Refusing any file whose first
                // four bytes are the pcapng Section Header Block's block
                // type (a fixed byte sequence regardless of the file's
                // internal byte-order, since it's the same four bytes
                // whichever way you encode 0x0A0D0D0A) keeps every
                // pcapng-shaped file on our own audited/fuzzed path only —
                // it either parses there or is rejected outright, never
                // handed to a second, unfuzzed pcapng parser as a fallback.
                if looks_like_pcapng(&path) {
                    panic!(
                        "REPLAY_FILE={path} looks like a pcapng file (starts with the pcapng \
                         Section Header Block signature) but failed to parse with this agent's \
                         own reader — refusing to fall back to libpcap's own pcapng parser for a \
                         file already known to be malformed or unsupported: {reader_error}"
                    );
                }
                let cap = pcap::Capture::from_file(&path).unwrap_or_else(|e| {
                    panic!("REPLAY_FILE={path} is neither valid pcapng nor classic pcap: {e}")
                });
                let link_type = resolve_link_type(cap.get_datalink(), &path);
                ResolvedPacketSource {
                    source: PacketSource::ReplayClassic(cap),
                    interface_name: "unknown (replayed classic pcap)".to_string(),
                    local_addrs: replay_local_addrs(),
                    link_type,
                    mode: "replay",
                    replay_source: Some(path),
                    device_for_reopen: None,
                }
            }
        };
    }

    // Existing live-mode startup path, moved here verbatim from main() —
    // unchanged by this task other than being wrapped in this match arm.
    let device = detect_interface();
    let interface_name = device.name.clone();
    let local_addrs = local_addrs_for(&device);
    println!("capture-agent: using interface {interface_name}");
    // Kept around for the life of the process so a later `snaplen <bytes>`
    // control message (issue #68) can reopen the same device — `device`
    // itself is consumed by `Capture::from_device` immediately below.
    let device_for_reopen = device.clone();
    let cap = pcap::Capture::from_device(device)
        .and_then(|c| {
            c.promisc(true)
                .snaplen(DEFAULT_SNAPLEN)
                .timeout(1000)
                // Without this, macOS BPF only flushes its buffer to
                // userspace once it's full, which on a normal-traffic
                // interface can mean no packets are delivered for a very
                // long time. Immediate mode delivers each packet as soon as
                // it arrives instead.
                .immediate_mode(true)
                .open()
                .and_then(pcap::Capture::setnonblock)
        })
        .unwrap_or_else(|e| {
            panic!("capture-agent: failed to open capture device {interface_name}: {e}")
        });
    let datalink = cap.get_datalink();
    let link_type = resolve_link_type(datalink, &interface_name);
    println!("capture-agent: link type {datalink:?} on {interface_name}");

    ResolvedPacketSource {
        source: PacketSource::Live(cap),
        interface_name,
        local_addrs,
        link_type,
        mode: "live",
        replay_source: None,
        device_for_reopen: Some(device_for_reopen),
    }
}

/// Maximum accepted length for a browser-supplied BPF filter expression, in
/// bytes — rejected before it ever reaches libpcap's compiler. Generous for
/// any real filter (see http://biot.com/capstats/bpf.html) while bounding
/// this new attacker-reachable input to the privileged capture process, per
/// issue #68's security considerations.
const MAX_CAPTURE_FILTER_LEN: usize = 1024;

/// Snap length the agent opens its capture handle with at startup — large
/// enough to hold any real interface's full MTU, so nothing is truncated
/// until an operator explicitly narrows it. `snaplen <bytes>` (issue #68)
/// can shrink this at runtime; `snaplen full` restores exactly this value.
const DEFAULT_SNAPLEN: i32 = 65535;

/// Maximum accepted length for a browser-supplied interface name, in bytes
/// — same "bound new attacker-reachable input before it touches anything"
/// discipline as `MAX_CAPTURE_FILTER_LEN` (issue #68). Real interface names
/// (`en0`, `lo0`, `utun8`, ...) are a handful of bytes; this is generous
/// while still rejecting an obviously-bogus request outright.
const MAX_INTERFACE_NAME_LEN: usize = 256;

/// A capture-time control change requested over the wire (issues #68 and
/// #69), queued from the async control-message-handling task into the
/// capture thread via an `std::sync::mpsc` channel — the open
/// `pcap::Capture` handle only ever lives on the capture thread (same
/// reason `capture_stats` polling has to happen there, see
/// `build_capture_stats_json`'s doc comment), so applying any of these has
/// to happen there too, not in the async task that received the control
/// message. `SetFilter`/`SetSnaplen` are applied by
/// `apply_capture_config_request`; `SwitchInterface` needs a wider set of
/// shared state (link type, local addresses, the flow table) and gets its
/// own `apply_interface_switch_request`.
enum CaptureConfigRequest {
    SetFilter(String),
    SetSnaplen(u32),
    SwitchInterface(String),
}

/// A command queued to the dedicated pcapng-writer thread (epic #55,
/// JAM-132/GitHub #70) — `Packet`/`Stats` come from the hot capture-loop
/// thread via a bounded channel (so a slow disk backs up this queue rather
/// than ever blocking packet processing), while `Start`/`Stop` come from
/// the async control-message task. Routing all four through one channel,
/// rather than a separate signal for start/stop, means they're naturally
/// serialized with in-flight packet writes — no risk of a `Stop` racing a
/// `Packet` that was queued just before it.
enum WriterCommand {
    Start {
        path: PathBuf,
        ring: Option<wire::RingConfigJson>,
        autostop: Option<wire::AutostopConfigJson>,
        idb: pcapng::InterfaceDescriptionBlock,
        hostname: String,
        agent_version: String,
    },
    Stop,
    Packet {
        timestamp: std::time::SystemTime,
        direction: pcapng::Direction,
        data: Vec<u8>,
    },
    Stats {
        received: u32,
        dropped: u32,
    },
}

/// Bounded at 4096 — generous relative to this agent's existing 100/sec
/// discrete `packet` wire-event rate limit (every captured frame reaches
/// this queue, not just the ones that pass that limiter), sized so a brief
/// disk hiccup doesn't immediately start dropping, while still bounding
/// memory if the disk stalls for longer than that.
const WRITER_QUEUE_CAPACITY: usize = 4096;

/// Validates and resolves an operator-supplied capture-file path (epic #55,
/// JAM-132/GitHub #70) before ever opening it: refuses a path that resolves
/// inside `cwd` (this agent's own working directory — source, `.data/`,
/// and other small ephemeral metadata, never multi-gigabyte capture
/// artifacts an operator explicitly asked to keep) or that names a `.data/`
/// component anywhere, per the design spec's Components §1. Pure and
/// unit-testable: takes `cwd` as a parameter rather than calling
/// `std::env::current_dir()` itself.
/// KAN-287: the writer thread's only way to set `writer_active`. It never
/// leaves the flag true while a Stop is pending, so the capture thread
/// can't refill the queue ahead of that Stop. Storing first and then
/// re-checking (both SeqCst, as in [`request_writer_stop`]) means a Stop
/// that lands between the two still wins.
fn set_writer_active(writer_active: &AtomicBool, stop_pending: &AtomicBool, value: bool) {
    writer_active.store(value, Ordering::SeqCst);
    if value && stop_pending.load(Ordering::SeqCst) {
        writer_active.store(false, Ordering::SeqCst);
    }
}

/// KAN-287: marks a Stop pending and the writer inactive. Returns true
/// only for the request that must send the Stop; a repeat while one is
/// pending returns false, so at most one Stop waits for queue room.
/// KAN-327: broadcasts a finalized file, if any, with the backpressure
/// drops counted since the previous file opened; `drops_at_open` then moves
/// on, because after a rotation the next file is already open.
fn send_finalized(
    tx: &broadcast::Sender<String>,
    finalized: Option<ring::Finalized>,
    drops_at_open: &mut u64,
    counter: &AtomicU64,
) {
    let Some(finalized) = finalized else {
        return;
    };
    let now = counter.load(Ordering::Relaxed);
    let drops = now.saturating_sub(*drops_at_open);
    *drops_at_open = now;
    let _ = tx.send(wire::encode_event(&finalized_event(&finalized, drops)));
}

/// KAN-327: the wire form of a finalized capture file.
fn finalized_event(finalized: &ring::Finalized, backpressure_drops: u64) -> wire::AgentEvent {
    wire::AgentEvent::CaptureFileFinalized {
        file: wire::CaptureFileFinalizedJson {
            path: finalized.path.display().to_string(),
            run_id: finalized.run_id.clone(),
            segment: finalized.segment,
            bytes: finalized.summary.file_bytes,
            sha256: hex::encode(finalized.summary.sha256),
            packets: finalized.summary.packets,
            first_ts_ns: finalized.summary.first_ts_ns.map(|ns| ns.to_string()),
            last_ts_ns: finalized.summary.last_ts_ns.map(|ns| ns.to_string()),
            backpressure_drops,
            reason: finalized.reason.to_string(),
        },
    }
}

fn request_writer_stop(writer_active: &AtomicBool, stop_pending: &AtomicBool) -> bool {
    let first = stop_pending
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok();
    writer_active.store(false, Ordering::SeqCst);
    first
}

fn validate_capture_file_path(path: &str, cwd: &Path) -> Result<PathBuf, String> {
    if path.trim().is_empty() {
        return Err("capture file path must not be empty".to_string());
    }
    if path.contains(".data/") || path.contains(".data\\") {
        return Err(format!(
            "capture file path rejected: {path} must not be inside .data/"
        ));
    }
    let candidate = Path::new(path);
    // JAM-181: a `..` component can walk back into cwd from a path whose
    // text doesn't start with it, so refuse `..` outright rather than
    // trying to reason about where it lands.
    if candidate
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "capture file path rejected: {path} must not contain '..' components"
        ));
    }
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    };
    // ...and a symlinked directory can do the same. Compare with symlinks
    // resolved on both sides: the deepest part of the target path that
    // already exists, and cwd itself.
    let real_cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    if resolved.starts_with(cwd) || canonicalize_existing_prefix(&resolved).starts_with(&real_cwd) {
        return Err(format!(
            "capture file path rejected: {path} resolves inside this agent's working directory ({}) — choose a location outside it",
            cwd.display()
        ));
    }
    Ok(resolved)
}

/// `path` with symlinks resolved in its deepest ancestor that already
/// exists. The file itself (and maybe some parent directories) doesn't
/// exist yet, so `std::fs::canonicalize` can't be applied to the whole
/// path. Falls back to `path` unchanged if nothing along it can be
/// resolved.
fn canonicalize_existing_prefix(path: &Path) -> PathBuf {
    let mut existing = path;
    let mut rest = Vec::new();
    loop {
        if let Ok(real) = std::fs::canonicalize(existing) {
            return rest.iter().rev().fold(real, |acc, part| acc.join(part));
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                existing = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// Validates a `start_capture_file` request's `ring` option before it ever
/// reaches `ring.rs` — an unknown mode or a zero threshold is rejected
/// outright rather than silently never rotating.
fn validate_ring_config(ring: &wire::RingConfigJson) -> Result<(), String> {
    match ring.mode.as_str() {
        "size" | "duration" | "count" => {}
        other => {
            return Err(format!(
                "unknown ring mode {other:?} — expected \"size\", \"duration\", or \"count\""
            ))
        }
    }
    if ring.threshold == 0 {
        return Err("ring threshold must be greater than zero".to_string());
    }
    Ok(())
}

/// Same discipline as `validate_ring_config`, for the `autostop` option.
fn validate_autostop_config(autostop: &wire::AutostopConfigJson) -> Result<(), String> {
    match autostop.mode.as_str() {
        "duration" | "totalSize" => {}
        other => {
            return Err(format!(
                "unknown autostop mode {other:?} — expected \"duration\" or \"totalSize\""
            ))
        }
    }
    if autostop.threshold == 0 {
        return Err("autostop threshold must be greater than zero".to_string());
    }
    Ok(())
}

/// Validates a browser-supplied BPF filter expression's length before it
/// ever reaches libpcap's compiler — pure and unit-testable, unlike the
/// actual `cap.filter()` call below, which needs a live capture handle.
fn validate_capture_filter_len(filter: &str) -> Result<(), String> {
    if filter.len() > MAX_CAPTURE_FILTER_LEN {
        Err(format!(
            "capture filter rejected: {} bytes exceeds the {MAX_CAPTURE_FILTER_LEN}-byte limit",
            filter.len()
        ))
    } else {
        Ok(())
    }
}

/// Validates and converts a browser-supplied snap length into the `i32`
/// libpcap's `Capture::snaplen()` builder expects — pure and
/// unit-testable. `0` is rejected (not a meaningful capture request);
/// anything not representable as a positive `i32` is rejected outright
/// rather than silently truncated or wrapped.
fn validate_snaplen(bytes: u32) -> Result<i32, String> {
    let snaplen =
        i32::try_from(bytes).map_err(|_| format!("snap length {bytes} is out of range"))?;
    if snaplen <= 0 {
        return Err("snap length must be greater than zero".to_string());
    }
    Ok(snaplen)
}

/// Applies one queued `CaptureConfigRequest` against the live capture
/// handle, updating `state` and emitting a `CaptureConfig`/
/// `CaptureConfigError` wire event to reflect the outcome. A filter change
/// is applied live (`Capture::filter` compiles and installs a new BPF
/// program on the already-open handle); a snap length change has no live
/// equivalent in libpcap, so it closes and reopens the handle entirely —
/// `*cap` is replaced in place, and the capture loop's very next
/// `next_packet()` call transparently picks up the new handle. Any
/// currently-active filter is reapplied to a reopened handle, since filter
/// state doesn't survive a reopen — and if that reapply itself fails, the
/// whole snap length change is rejected rather than silently installing a
/// broader, unfiltered handle in its place: a snap length change must
/// never widen what gets captured as a side effect.
///
/// On failure (an invalid filter, a length that fails validation, a reopen
/// error, or a post-reopen filter-reapply failure), `state` and `*cap` are
/// left exactly as they were — the previous capture configuration keeps
/// running uninterrupted — per issue #68's acceptance criteria that a
/// rejected change must never leave the agent in a half-applied state.
/// Returns true when the live pcap handle was replaced (a successful snap
/// length reopen), which restarts its drop counters (JAM-18 IO graph loss).
fn apply_capture_config_request(
    request: CaptureConfigRequest,
    cap: &mut pcap::Capture<pcap::Active>,
    device: &pcap::Device,
    state: &Mutex<wire::CaptureConfigJson>,
    tx: &broadcast::Sender<String>,
) -> bool {
    match request {
        CaptureConfigRequest::SetFilter(filter) => {
            if let Err(message) = validate_capture_filter_len(&filter) {
                let _ = tx.send(wire::encode_event(&wire::AgentEvent::CaptureConfigError {
                    message,
                }));
                return false;
            }
            match cap.filter(&filter, true) {
                Ok(()) => {
                    let mut s = state.lock().unwrap();
                    s.filter = if filter.is_empty() {
                        None
                    } else {
                        Some(filter)
                    };
                    let snapshot = s.clone();
                    drop(s);
                    let _ = tx.send(wire::encode_event(&wire::AgentEvent::CaptureConfig {
                        config: snapshot,
                    }));
                }
                Err(e) => {
                    let _ = tx.send(wire::encode_event(&wire::AgentEvent::CaptureConfigError {
                        message: format!("invalid capture filter: {e}"),
                    }));
                }
            }
            false
        }
        CaptureConfigRequest::SetSnaplen(bytes) => {
            let snaplen = match validate_snaplen(bytes) {
                Ok(snaplen) => snaplen,
                Err(message) => {
                    let _ = tx.send(wire::encode_event(&wire::AgentEvent::CaptureConfigError {
                        message,
                    }));
                    return false;
                }
            };
            let reopened = pcap::Capture::from_device(device.clone()).and_then(|c| {
                c.promisc(true)
                    .snaplen(snaplen)
                    .timeout(1000)
                    .immediate_mode(true)
                    .open()
                    .and_then(pcap::Capture::setnonblock)
            });
            let mut new_cap = match reopened {
                Ok(new_cap) => new_cap,
                Err(e) => {
                    let _ = tx.send(wire::encode_event(&wire::AgentEvent::CaptureConfigError {
                        message: format!("failed to apply snap length {bytes}: {e}"),
                    }));
                    return false;
                }
            };
            let existing_filter = state.lock().unwrap().filter.clone();
            if let Some(ref expr) = existing_filter {
                // This expression already compiled successfully once (or it
                // couldn't have become the active filter), so a failure
                // here would mean the reopened handle rejects it for some
                // other reason. Reject the whole snap length change rather
                // than silently install a broader, unfiltered `new_cap` in
                // its place — a snap length change must never widen what
                // gets captured as a side effect. `new_cap` is dropped here
                // (closing that handle); `*cap` is never touched, so the
                // previous snap length AND filter both keep running exactly
                // as before.
                if let Err(e) = new_cap.filter(expr, true) {
                    let _ = tx.send(wire::encode_event(&wire::AgentEvent::CaptureConfigError {
                        message: format!(
                            "snap length {bytes} rejected: the active capture filter could not be reapplied after reopening ({e}) — keeping the previous configuration"
                        ),
                    }));
                    return false;
                }
            }
            *cap = new_cap;
            let mut s = state.lock().unwrap();
            s.snaplen = bytes;
            let snapshot = s.clone();
            drop(s);
            println!(
                "capture-agent: snap length changed to {bytes} bytes (capture briefly reopened)"
            );
            let _ = tx.send(wire::encode_event(&wire::AgentEvent::CaptureConfig {
                config: snapshot,
            }));
            true
        }
        CaptureConfigRequest::SwitchInterface(_) => {
            unreachable!(
                "the capture thread's drain loop dispatches SwitchInterface to \
                 apply_interface_switch_request directly, never to this function"
            )
        }
    }
}

/// Validates a browser-supplied interface name's length before it's ever
/// looked up against `pcap::Device::list()` — pure and unit-testable, same
/// discipline as `validate_capture_filter_len`.
fn validate_interface_name_len(name: &str) -> Result<(), String> {
    if name.len() > MAX_INTERFACE_NAME_LEN {
        Err(format!(
            "interface name rejected: {} bytes exceeds the {MAX_INTERFACE_NAME_LEN}-byte limit",
            name.len()
        ))
    } else {
        Ok(())
    }
}

/// Applies a `SetInterface` request (issue #69) — switches which physical
/// interface the agent captures on, without restarting the process. Unlike
/// `apply_capture_config_request` (issue #68), this touches nearly every
/// piece of per-interface state the capture thread and periodic emitter
/// share: the open capture handle, the device used for any future
/// snaplen-triggered reopen, the resolved link type (a different interface
/// can have a different link type entirely — e.g. switching from `en0`
/// (Ethernet) to `lo0` (loopback)), the local-address list `FlowTable` uses
/// to decide packet direction, and the identity `system_stats` reports.
///
/// A rejected switch — an oversized name, no such interface, an
/// addressless (uncapturable) interface, a device-list/open failure, or an
/// unsupported link type — leaves every one of those exactly as it was,
/// same "never a half-applied state" discipline as #68; `new_cap` (if one
/// was even opened) is simply dropped, closing it, while `*cap` keeps
/// running untouched. On success, the existing flow table is entirely
/// reset (every previously-tracked flow belonged to the interface that
/// just stopped being captured — an old flow lingering with a
/// now-wrong local-address frame of reference is exactly the
/// direction-flips-silently bug this issue calls out as "the one
/// genuinely error-prone part of the change"), stream reassembly drops
/// everything it buffered for the old interface (JAM-183), and the active capture
/// filter/snap length reset to their defaults, since a filter tuned for
/// one interface may not even be meaningful on another.
/// Resets the flow table (and Follow Stream store) for an interface switch
/// and records the new interface name and address, returning the closed
/// connection ids and the new interface epoch.
///
/// KAN-314: `reset` raises the interface epoch, read under the same lock.
/// KAN-226: the name is written while the flow table is still locked, so
/// `capture_interface_snapshot`, which takes the locks in the same order
/// (flow table, then interface), never pairs the new epoch with the old
/// name.
fn reset_flows_for_switch(
    flow_table: &Mutex<FlowTable>,
    follow_store: Option<&Mutex<follow::FollowStore>>,
    current_interface: &Mutex<(String, String)>,
    name: &str,
    ip_address: &str,
    new_local_addrs: Vec<String>,
) -> (Vec<String>, u64) {
    let mut ft = flow_table.lock().unwrap();
    // KAN-110: retained bytes are keyed by the old interface's flows
    // too; emptied under the same lock, so no tick sees one without the
    // other.
    if let Some(store) = follow_store {
        store.lock().unwrap().reset();
    }
    let closed = ft
        .reset(new_local_addrs)
        .into_iter()
        .map(|k| k.connection_id())
        .collect();
    *current_interface.lock().unwrap() = (name.to_string(), ip_address.to_string());
    (closed, ft.interface_epoch())
}

/// The capture interface name and its epoch, read as one consistent pair
/// (see `reset_flows_for_switch` for the lock order).
fn capture_interface_snapshot(
    flow_table: &Mutex<FlowTable>,
    current_interface: &Mutex<(String, String)>,
) -> (String, u64) {
    let ft = flow_table.lock().unwrap();
    let name = current_interface.lock().unwrap().0.clone();
    (name, ft.interface_epoch())
}

#[allow(clippy::too_many_arguments)]
fn apply_interface_switch_request(
    name: &str,
    cap: &mut pcap::Capture<pcap::Active>,
    device_for_reopen: &mut pcap::Device,
    link_type: &mut parse::LinkType,
    local_addrs: &mut Vec<String>,
    current_interface: &Mutex<(String, String)>,
    current_link_type: &Mutex<parse::LinkType>,
    capture_config_state: &Mutex<wire::CaptureConfigJson>,
    flow_table: &Mutex<FlowTable>,
    follow_store: Option<&Mutex<follow::FollowStore>>,
    reassembly: &mut StreamReassembler,
    transactions: &mut TransactionTracker,
    tx: &broadcast::Sender<String>,
) -> bool {
    if let Err(message) = validate_interface_name_len(name) {
        let _ = tx.send(wire::encode_event(&wire::AgentEvent::InterfaceError {
            message,
        }));
        return false;
    }
    let devices = match pcap::Device::list() {
        Ok(d) => d,
        Err(e) => {
            let _ = tx.send(wire::encode_event(&wire::AgentEvent::InterfaceError {
                message: format!("failed to list capture devices: {e}"),
            }));
            return false;
        }
    };
    let Some(device) = find_device_by_name(&devices, name) else {
        let _ = tx.send(wire::encode_event(&wire::AgentEvent::InterfaceError {
            message: format!("no such interface: {name}"),
        }));
        return false;
    };
    if !is_capturable(device) {
        let _ = tx.send(wire::encode_event(&wire::AgentEvent::InterfaceError {
            message: format!(
                "{name} has no assigned address, so captured packets can't be attributed as \
                 local/remote and nothing would be recorded"
            ),
        }));
        return false;
    }

    let reopened = pcap::Capture::from_device(device.clone()).and_then(|c| {
        c.promisc(true)
            .snaplen(DEFAULT_SNAPLEN)
            .timeout(1000)
            .immediate_mode(true)
            .open()
            .and_then(pcap::Capture::setnonblock)
    });
    let new_cap = match reopened {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(wire::encode_event(&wire::AgentEvent::InterfaceError {
                message: format!("failed to open {name}: {e}"),
            }));
            return false;
        }
    };
    let Some(new_link_type) = datalink_to_link_type(new_cap.get_datalink()) else {
        let datalink = new_cap.get_datalink();
        let dl_name = datalink
            .get_name()
            .unwrap_or_else(|_| format!("{datalink:?}"));
        let _ = tx.send(wire::encode_event(&wire::AgentEvent::InterfaceError {
            message: format!(
                "{name} uses link type {dl_name}, which this agent doesn't know how to parse"
            ),
        }));
        return false; // new_cap drops here, closing it — *cap is never touched
    };

    let new_local_addrs = local_addrs_for(device);
    let new_ip_address = new_local_addrs.first().cloned().unwrap_or_default();
    let new_device = device.clone();

    // Every previously-tracked flow belonged to the interface that just
    // stopped being captured — reset rather than let them linger with a
    // now-wrong local-address frame of reference (see this fn's doc
    // comment).
    let (closed_ids, interface_epoch) = reset_flows_for_switch(
        flow_table,
        follow_store,
        current_interface,
        name,
        &new_ip_address,
        new_local_addrs.clone(),
    );
    for id in closed_ids {
        let _ = tx.send(wire::encode_event(&wire::AgentEvent::ConnectionClosed {
            id,
        }));
    }
    // JAM-183: stream reassembly is keyed on the same addresses and ports.
    // Bytes buffered from the old interface must not combine with traffic on
    // the new one (two interfaces can share an address, or capture
    // overlapping traffic), so it starts fresh too.
    reassembly.reset();
    // JAM-15: a request sent on the old interface can't be answered on the
    // new one, so it must not later be reported as unanswered.
    transactions.reset();

    *cap = new_cap;
    *device_for_reopen = new_device;
    *link_type = new_link_type;
    *local_addrs = new_local_addrs;
    *current_link_type.lock().unwrap() = new_link_type;
    // A filter/snaplen tuned for the previous interface may not even be
    // meaningful on this one — reset to defaults rather than carry it
    // forward silently.
    reset_capture_config_for_switch(capture_config_state, tx);

    println!("capture-agent: switched capture interface to {name}");
    let _ = tx.send(wire::encode_event(&wire::AgentEvent::InterfaceChanged {
        interface: wire::InterfaceChangedJson {
            name: name.to_string(),
            ip_address: new_ip_address,
        },
        interface_epoch,
    }));
    true
}

/// Resets the filter and snap length after an interface switch, and tells
/// every client (KAN-314: no tick carries `capture_config` any more).
fn reset_capture_config_for_switch(
    capture_config_state: &Mutex<wire::CaptureConfigJson>,
    tx: &broadcast::Sender<String>,
) {
    // In place, so the labels set once at startup (KAN-215) are kept.
    let config = {
        let mut s = capture_config_state.lock().unwrap();
        s.filter = None;
        s.snaplen = DEFAULT_SNAPLEN as u32;
        s.clone()
    };
    let _ = tx.send(wire::encode_event(&wire::AgentEvent::CaptureConfig {
        config,
    }));
}

/// Builds the `capture_stats` wire event from the latest kernel-side
/// `pcap::Stat` snapshot (or `None` if the capture thread hasn't polled one
/// yet), the cumulative relay-lag counter, and the cumulative count of
/// frames the capture thread received but couldn't parse at all (issue
/// #63) — a third, independent loss source distinct from both `dropped`
/// (kernel/driver never delivered the frame to this process) and
/// `relay_lagged_events` (this process's own outbound backlog to a slow
/// client). Kept as a small pure function, separate from the
/// periodic-emitter loop that calls it, so the mapping from these inputs to
/// the wire shape is unit-testable without a real capture handle or a
/// running tokio runtime — see issue #61.
/// Converts a `flow::ProtocolNode` into its wire shape, recursively —
/// `flow.rs` stays wire-agnostic (same layering as `FlowSnapshot` ->
/// `ConnectionJson` above), so this conversion lives here rather than on
/// `ProtocolNode` itself. `name` labels the node being converted; the root
/// itself is labeled "Capture" since it represents the whole tick's traffic,
/// not any one layer.
fn protocol_node_to_json(name: &str, node: &flow::ProtocolNode) -> wire::ProtocolNodeJson {
    wire::ProtocolNodeJson {
        name: name.to_string(),
        bytes: node.bytes,
        packets: node.packets,
        children: node
            .children()
            .map(|(child_name, child)| protocol_node_to_json(child_name, child))
            .collect(),
        field_provenance: None,
    }
}

fn build_capture_stats_json(
    stat: Option<pcap::Stat>,
    relay_lagged_events: u64,
    unparseable_frames: u64,
    total_connections_observed: u64,
    capacity_evictions: u64,
    idle_evictions: u64,
    observed_name_evictions: u64,
) -> wire::CaptureStatsJson {
    let (received, dropped, if_dropped) = match stat {
        Some(s) => (s.received, s.dropped, s.if_dropped),
        None => (0, 0, 0),
    };
    wire::CaptureStatsJson {
        received,
        dropped,
        if_dropped,
        relay_lagged_events,
        unparseable_frames,
        total_connections_observed,
        capacity_evictions,
        idle_evictions,
        observed_name_evictions,
        replay_waiting: false,
        tcp_sample_cost: wire::TcpSampleCostJson::default(),
        field_provenance: None,
    }
}

/// Builds the `system_stats` wire event from this tick's inputs: identity
/// values that never change after startup (hostname/interface/address),
/// this tick's byte/packet deltas (already computed by the caller as
/// `this_tick - previous_tick` over the byte/packet counters the capture
/// loop maintains), and the same cumulative `received` count
/// `capture_stats` reports. A small pure function for the same reason as
/// `build_capture_stats_json`: unit-testable without a running capture loop
/// or tokio runtime — see issue #64.
#[allow(clippy::too_many_arguments)]
fn build_system_stats_json(
    hostname: &str,
    interface_name: &str,
    ip_address: &str,
    rx_bytes_delta: u64,
    tx_bytes_delta: u64,
    rx_packets_delta: u64,
    tx_packets_delta: u64,
    tick_seconds: f64,
    total_packets_captured: u32,
) -> wire::SystemStatsJson {
    // Bits/sec / 1_000_000 = Mbps. tick_seconds is always the emitter's
    // fixed 1s interval in production; taken as a parameter (rather than
    // hard-coded) so a test can assert the arithmetic independent of that
    // constant, and so a paused/delayed tick (a longer-than-1s gap) still
    // reports an honest rate instead of quietly assuming exactly 1s elapsed.
    let mbps = |bytes_delta: u64| -> f64 {
        if tick_seconds <= 0.0 {
            return 0.0;
        }
        (bytes_delta as f64 * 8.0) / tick_seconds / 1_000_000.0
    };
    let pps = |packets_delta: u64| -> f64 {
        if tick_seconds <= 0.0 {
            return 0.0;
        }
        packets_delta as f64 / tick_seconds
    };
    wire::SystemStatsJson {
        hostname: hostname.to_string(),
        interface_name: interface_name.to_string(),
        ip_address: ip_address.to_string(),
        rx_total_mbps: mbps(rx_bytes_delta),
        tx_total_mbps: mbps(tx_bytes_delta),
        rx_pps_total: pps(rx_packets_delta),
        tx_pps_total: pps(tx_packets_delta),
        total_packets_captured,
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    if let Err(e) = capture_agent::core_limits::disable_core_dumps() {
        eprintln!("capture-agent: WARNING failed to disable core dumps: {e}");
    }

    // Resolved once, here, and never again — see `ResolvedPacketSource`'s
    // own doc comment for why replay mode is never runtime-switchable.
    // Opened synchronously, before anything else starts (including the TCP
    // listener below), rather than inside the capture thread: this is a
    // startup precondition, and every failure mode inside it (device won't
    // open, opens with a link type this agent can't parse — issue #63, or a
    // REPLAY_FILE that's neither valid pcapng nor classic pcap) needs to
    // fail the whole process loudly and immediately, not leave a dead
    // capture thread behind a process that otherwise looks healthy.
    let ResolvedPacketSource {
        source: packet_source,
        interface_name,
        local_addrs,
        link_type,
        mode,
        replay_source,
        device_for_reopen,
    } = resolve_packet_source();
    // JAM-18: the IO-graph replay start barrier. Read once at startup, like
    // REPLAY_FILE itself; a bad value fails startup loudly.
    let replay_wait_for_io_series = capture_agent::io_series::parse_replay_wait(
        std::env::var("REPLAY_WAIT_FOR_IO_SERIES").ok().as_deref(),
        mode == "replay",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    // KAN-110 Task 2 (JAM-17): Follow Stream is a startup opt-in; only then
    // are RELAY_PORT and FRONT_DOOR_PORT (KAN-294) read, and a bad value
    // fails opted-in startup loudly. The ports are excluded from live capture for the life of the process,
    // across `set_interface` switches; replay never excludes anything.
    let follow_ports = capture_agent::follow_config::resolve_follow_ports(
        std::env::var("FOLLOW_STREAM").ok().as_deref(),
        std::env::var("RELAY_PORT").ok().as_deref(),
        std::env::var("FRONT_DOOR_PORT").ok().as_deref(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    // KAN-105 spec D9: RELAY_CALLER_AUTH=1 also excludes those ports, since
    // relay credentials cross them in plaintext HTTP. The Follow Stream store
    // and its relay-port check stay tied to FOLLOW_STREAM alone.
    let excluded_ports = capture_agent::follow_config::resolve_excluded_ports(
        std::env::var("FOLLOW_STREAM").ok().as_deref(),
        std::env::var("RELAY_CALLER_AUTH").ok().as_deref(),
        std::env::var("RELAY_PORT").ok().as_deref(),
        std::env::var("FRONT_DOOR_PORT").ok().as_deref(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    if let Some(ports) = excluded_ports {
        println!(
            "capture-agent: live capture excludes relay port {} and front door port {}",
            ports.relay, ports.front_door
        );
    }
    // KAN-110 Task 3c: allocated only when opted in. Capture feeds it, the
    // emitter ticks it and drops what FlowTable evicts, and a successful
    // interface switch empties it.
    let follow_store: Option<Arc<Mutex<follow::FollowStore>>> =
        follow_ports.map(|_| Arc::new(Mutex::new(follow::FollowStore::new(flow::random_epoch()))));
    println!(
        "capture-agent: mode={mode} interface={interface_name}{}",
        replay_source
            .as_deref()
            .map(|s| format!(" replay_source={s}"))
            .unwrap_or_default()
    );

    // Hostname is read once at startup and never changes for the life of
    // this process — the OS hostname isn't re-read at runtime.
    // `interface_name`/`ip_address`, by contrast, CAN change at runtime as
    // of issue #69 (a `set_interface` control message) — the initial
    // values computed here just seed `current_interface` below.
    let hostname = host_stats::hostname();
    let ip_address = local_addrs.first().cloned().unwrap_or_default();

    // Wall-clock monotonic elapsed-time clock: both the capture thread and the periodic emitter need
    // `now_ms` to mean "milliseconds since agent start" on the SAME clock —
    // creating a fresh Instant and immediately reading its own elapsed time
    // (`Instant::now().elapsed()`) always returns ~0, not time-since-start.
    let start = Instant::now();
    // The capture thread advances this with replay capture time; the periodic
    // emitter reads it when aging/snapshotting replay flows. In live mode the
    // emitter continues to use agent elapsed time so quiet captures still age.
    let replay_flow_clock = Arc::new(AtomicU64::new(0));
    let paused = Arc::new(AtomicBool::new(false));
    // Cloned before the move into FlowTable::new below — the capture thread
    // (Tier B decrypt-eligibility lookups) and FlowTable both need their own
    // copy of the local-address list.
    let local_addrs_for_capture = local_addrs.clone();
    // `MAX_FLOWS` (JAM-6/GitHub #73) overrides the table's capacity ceiling;
    // resolved here rather than inside `FlowTable::new` so the env-var
    // policy stays with the other startup-override reads in this file.
    let flow_table = Arc::new(Mutex::new(
        FlowTable::new_with_capacity(local_addrs, resolve_max_flows())
            .with_observed_name_capacity(resolve_max_observed_dns_names())
            .with_rollup_config(resolve_rollup_config()),
    ));
    // JAM-15: written by the capture thread's `TransactionTracker`, read by
    // the periodic emitter for `service_time_update`.
    let service_time_stats = Arc::new(Mutex::new(ServiceTimeStats::default()));
    // Replay mode: `process_lookup::refresh()` walks *this* machine's live
    // socket table, which is meaningless for a replayed capture — the
    // processes that owned those flows may never have run on this machine
    // at all, or have long since exited. Never populating `process_map`
    // means every connection reports `processName: "unknown"`/`pid: 0` via
    // the existing no-match fallback, rather than mis-attributing to
    // whatever unrelated process happens to hold a matching local port
    // today (spec Components §2).
    let process_map = Arc::new(Mutex::new(if mode == "live" {
        process_lookup::refresh()
    } else {
        HashMap::new()
    }));
    // Tier B (opt-in decrypted TLS content) state — all in-memory only,
    // never persisted across a restart (spec: "opt-in never persists").
    let keylog_watcher = Arc::new(Mutex::new(KeyLogWatcher::new()));
    let decrypt_state: Arc<Mutex<DecryptState>> = Arc::new(Mutex::new(HashMap::new()));
    let decrypt_event_limiter = Arc::new(Mutex::new(PacketEventLimiter::new(100, 1000)));
    // Monotonic counter appended to packet IDs. epoch_ms/now_ms are both
    // millisecond-resolution clocks, so two packets captured within the same
    // millisecond would otherwise get identical IDs — and the TS side uses
    // pkt.id as a React list key, so a collision causes a rendering bug.
    let packet_seq = Arc::new(AtomicU64::new(0));
    // Same collision-avoidance role as packet_seq, for finding.id (JAM-12).
    let finding_seq_counter = Arc::new(AtomicU64::new(0));
    // Latest kernel-side capture stats (issue #61) — written by the capture
    // thread roughly once a second (see below), read by the periodic
    // emitter. `None` until the capture thread's first successful poll.
    let capture_stats: Arc<Mutex<Option<pcap::Stat>>> = Arc::new(Mutex::new(None));
    // Cumulative count of discrete events this process has ever silently
    // dropped for a lagging SSE client (RecvError::Lagged, below) — a
    // relay-side loss source distinct from capture_stats above. Summed
    // across all connected clients over the agent's lifetime, not reset
    // per-tick, so a lag that already happened is never un-reported once
    // the client catches up.
    let relay_lagged_events = Arc::new(AtomicU64::new(0));
    // Cumulative count of frames the capture thread received but couldn't
    // decode because of malformed/truncated input or decoder limits. Successfully
    // framed non-IP Ethernet traffic is intentionally excluded, distinct
    // from both `capture_stats.dropped` (the kernel/driver never delivered
    // the frame to this process at all) and `relay_lagged_events` above
    // (this process's own outbound backlog). Before this counter existed,
    // an unparseable frame vanished with zero signal anywhere — see issue
    // #63.
    let unparseable_frames = Arc::new(AtomicU64::new(0));
    // Aggregate interface throughput (issue #64), updated per-packet in the
    // capture loop. Cumulative counters, never reset — the periodic emitter
    // computes a per-tick delta from them, rather than summing live flows'
    // own totals the way the old layer_update aggregation does, because a
    // flow leaving the table (eviction) would otherwise look like a drop in
    // throughput even though nothing about the wire changed.
    let total_rx_bytes = Arc::new(AtomicU64::new(0));
    let total_tx_bytes = Arc::new(AtomicU64::new(0));
    let total_rx_packets = Arc::new(AtomicU64::new(0));
    let total_tx_packets = Arc::new(AtomicU64::new(0));
    // Active capture filter/snap length (issue #68) — written by the
    // capture thread whenever a `set_capture_filter`/`set_snaplen` control
    // message is successfully applied, read every tick by the periodic
    // emitter so a client that only just (re)connected sees the current
    // values immediately, not only a client that was connected at the
    // moment the change happened.
    let capture_config_state = Arc::new(Mutex::new(wire::CaptureConfigJson {
        filter: None,
        snaplen: DEFAULT_SNAPLEN as u32,
        field_provenance: None,
    }));
    // The open `pcap::Capture` handle only ever lives on the capture
    // thread, so a capture-config change requested from the async
    // control-message task below has to be queued across this channel
    // rather than applied directly — see `CaptureConfigRequest`'s doc
    // comment.
    let (capture_config_tx, capture_config_rx) = mpsc::channel::<CaptureConfigRequest>();
    // Current interface identity (issue #69) — (name, ip_address). Written
    // by the capture thread on a successful `set_interface`, read every
    // tick by the periodic emitter so `system_stats.interfaceName`/
    // `ipAddress` reflect a switch immediately rather than only after a
    // restart. Deliberately NOT behind the same lock as the hot per-packet
    // hostname/local_addrs path (see the capture thread's own `local_addrs`/
    // `link_type`/`device_for_reopen` locals below) — only the periodic
    // emitter (once/sec) and a switch (rare, user-initiated) ever touch
    // this, so a small dedicated Mutex costs nothing on the capture loop.
    let current_interface = Arc::new(Mutex::new((interface_name.clone(), ip_address.clone())));
    // Mirrors `link_type` (a capture-thread-local, updated on a successful
    // `set_interface`) for the async control-message task, which needs the
    // *current* link type to build a `start_capture_file` request's
    // Interface Description Block but never touches the live `pcap::Capture`
    // handle itself. Same "small dedicated Mutex, rarely written, cheap to
    // read" shape as `current_interface` just above.
    let current_link_type = Arc::new(Mutex::new(link_type));

    // KAN-215: per-field provenance on data events, only with `PROVENANCE=1`.
    let provenance_on = capture_agent::model::provenance::enabled_from_env();
    // KAN-215: labelled once; every capture_config send clones this state,
    // and changes edit its values in place.
    {
        let mut config = capture_config_state.lock().unwrap();
        *config = config.clone().with_provenance(provenance_on);
    }
    let (tx, _rx) = broadcast::channel::<String>(1024);
    // KAN-226: the measurement framework, only with `MEASUREMENTS=1`. One
    // runner and store for the process; its events go to every client
    // through `tx`, like `traceroute_hop`.
    let measurements: Option<Arc<capture_agent::measurement::dispatch::Dispatcher>> =
        if capture_agent::measurement::config::measurements_enabled(
            std::env::var("MEASUREMENTS").ok().as_deref(),
        ) {
            let (events_tx, events_rx) = broadcast::channel(1024);
            // Each session records the capture interface and its epoch
            // at creation, for correlation only (probes are OS-routed).
            let capture_interface = current_interface.clone();
            let capture_flows = flow_table.clone();
            let runner = capture_agent::measurement::runner::Runner::new(
                Arc::new(Mutex::new(
                    capture_agent::measurement::store::Store::default_limits(),
                )),
                events_tx,
                wall_clock_ms(),
            )
            .with_capture_interface(move || {
                Some(capture_interface_snapshot(
                    &capture_flows,
                    &capture_interface,
                ))
            });
            let dispatcher = capture_agent::measurement::dispatch::Dispatcher::new(runner)
                .with_kind(capture_agent::traceroute::TracerouteKind::new())
                .with_provenance(provenance_on);
            tokio::spawn(capture_agent::measurement::dispatch::forward_labelled(
                events_rx,
                tx.clone(),
                dispatcher.labels(),
            ));
            Some(Arc::new(dispatcher))
        } else {
            None
        };
    // KAN-402: active scanning, only with `ACTIVE_SCAN=1`. The policy file
    // is the authority; the agent also requires its own RELAY_CALLER_AUTH=1.
    // Scan job and policy events go to every client through `tx`.
    let scanning: Option<capture_agent::scan::ScanContext> =
        if capture_agent::scan::config::active_scan_enabled(
            std::env::var("ACTIVE_SCAN").ok().as_deref(),
        ) {
            use capture_agent::scan::{audit, dispatch, policy_state, store};
            let policy = policy_state::PolicyState::load(
                capture_agent::scan_policy::load::policy_path(),
                capture_agent::scan::config::caller_auth_enabled(
                    std::env::var("RELAY_CALLER_AUTH").ok().as_deref(),
                ),
            );
            let retention_days = match policy.current() {
                policy_state::PolicyStatusView::Available { policy, .. } => policy.retention_days(),
                policy_state::PolicyStatusView::Unavailable(_) => {
                    capture_agent::scan_policy::ceilings::RETENTION_DAYS
                }
            };
            match policy.current() {
                policy_state::PolicyStatusView::Available { .. } => {
                    println!("Active scanning: policy loaded (ACTIVE_SCAN=1)")
                }
                policy_state::PolicyStatusView::Unavailable(r) => {
                    eprintln!("capture-agent: active scanning unavailable: {r}")
                }
            }
            let audit = audit::default_dir()
                .and_then(|dir| audit::AuditLog::open(&dir, retention_days, wall_clock_ms()));
            if let Err(e) = &audit {
                eprintln!("capture-agent: scan audit log unavailable, no scan will start: {e}");
            }
            // KAN-403: the scan store, next to the audit log and under the
            // same checks. Without it no scan starts either.
            let store = audit::default_dir()
                .and_then(|dir| store::ScanStore::open(&dir, retention_days, wall_clock_ms()));
            if let Err(e) = &store {
                eprintln!("capture-agent: scan store unavailable, no scan will start: {e}");
            }
            Some(capture_agent::scan::ScanContext {
                scanner: Arc::new(
                    dispatch::Scanner::new(policy, audit, store, wall_clock_ms(), tx.clone())
                        .with_provenance(provenance_on),
                ),
                resolver: Arc::new(capture_agent::scan_policy::authorize::SystemResolver),
            })
        } else {
            None
        };
    if let Some(ctx) = &scanning {
        let scanner = ctx.scanner.clone();
        spawn_prune(
            Arc::new(move |now| scanner.prune(now)),
            PRUNE_PERIOD,
            wall_clock_ms,
        );
    }
    // KAN-414: security findings, only with `SECURITY_FINDINGS=1`. Nothing
    // produces findings yet (security spec 2 adds detectors); the controls
    // and the store are live. Findings go to every client through `tx`.
    let security: Option<Arc<capture_agent::security::dispatch::SecurityFindings>> =
        if capture_agent::security::config::findings_enabled(
            std::env::var("SECURITY_FINDINGS").ok().as_deref(),
        ) {
            use capture_agent::security::{dispatch, store};
            let store = store::default_dir()
                .and_then(|dir| store::FindingStore::open(&dir, wall_clock_ms()));
            match &store {
                Ok(_) => println!("Security findings: on (SECURITY_FINDINGS=1)"),
                Err(e) => eprintln!(
                    "capture-agent: security findings store unavailable, findings are kept in memory only: {e}"
                ),
            }
            let caller_auth = capture_agent::scan::config::caller_auth_enabled(
                std::env::var("RELAY_CALLER_AUTH").ok().as_deref(),
            );
            if !caller_auth {
                eprintln!(
                    "capture-agent: security findings are recorded but not sent, and their controls are refused, without RELAY_CALLER_AUTH=1"
                );
            }
            let findings = Arc::new(
                dispatch::SecurityFindings::new(
                    store,
                    caller_auth,
                    wall_clock_ms(),
                    tx.clone(),
                    wall_clock_ms(),
                )
                .with_provenance(provenance_on),
            );
            let prune = findings.clone();
            spawn_prune(
                Arc::new(move |now| prune.prune(now)),
                PRUNE_PERIOD,
                wall_clock_ms,
            );
            Some(findings)
        } else {
            None
        };
    // KAN-314: each tick's framed state lines, latest value only; see
    // `TickState`.
    let state_tx: TickSlot = watch::Sender::new(None);

    // JAM-18 IO graph (spec docs/superpowers/specs/2026-11-10-io-graph-design.md):
    // one shared series set, replaced by compare-and-swap from the control
    // task; the capture thread counts into closed 100 ms buckets and hands
    // them to the 1 s emitter through a bounded channel. Off (no series) by
    // default, costing one atomic load per frame.
    let io_shared = Arc::new(capture_agent::io_series::IoSeriesShared::with_random_epoch());
    let io_loss = Arc::new(capture_agent::io_series::IoLossShared::default());
    // Kernel/interface drop totals for the whole process, across pcap handle
    // replacements (interface switch, snap length reopen), each of which
    // restarts the handle's own counters. io_buckets loss deltas use these.
    let io_kernel_drops_total = Arc::new(AtomicU64::new(0));
    let io_if_drops_total = Arc::new(AtomicU64::new(0));
    let (io_piece_tx, io_piece_rx) = std::sync::mpsc::sync_channel::<capture_agent::io_series::Piece>(
        capture_agent::io_series::PIECE_CHANNEL_CAPACITY,
    );

    // Capture-to-file (epic #55, JAM-132/JAM-5/GitHub #70/#72) shared
    // state: never on by default. `writer_active` is the hot capture
    // loop's single cheap check per packet; `writer_path`/
    // `writer_bytes_written`/`writer_ring_file`/`writer_autostop_reason`
    // feed the per-tick `capture_file_status` event; `writer_backpressure_drops`
    // is written by the capture loop (a full queue) and never reset. The
    // `ring::RingState` (which itself owns the only `pcapng::Writer` this
    // process ever opens) lives only inside the dedicated writer thread
    // below — nothing else ever touches an open file handle.
    let writer_active = Arc::new(AtomicBool::new(false));
    let writer_stop_pending = Arc::new(AtomicBool::new(false));
    let writer_bytes_written = Arc::new(AtomicU64::new(0));
    let writer_backpressure_drops = Arc::new(AtomicU64::new(0));
    let writer_path: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let writer_ring_file: Arc<Mutex<Option<u32>>> = Arc::new(Mutex::new(None));
    let writer_autostop_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let (writer_tx, writer_rx) = mpsc::sync_channel::<WriterCommand>(WRITER_QUEUE_CAPACITY);

    // Dedicated OS thread owning the only active capture-to-file run this
    // process ever has open — a slow disk therefore only ever backs up
    // this thread's own queue, never the hot capture loop (which only ever
    // does a bounded `try_send`, above). `current` is a plain local, not
    // behind a Mutex: this is the only thread that ever reads or writes it.
    // Rotation/autostop/disk-guard policy (JAM-5/GitHub #72) all live in
    // `ring.rs`, called from here rather than reimplemented inline.
    {
        let tx = tx.clone();
        let writer_active = writer_active.clone();
        let writer_stop_pending = writer_stop_pending.clone();
        let writer_bytes_written = writer_bytes_written.clone();
        let writer_path = writer_path.clone();
        let writer_ring_file = writer_ring_file.clone();
        let writer_autostop_reason = writer_autostop_reason.clone();
        let writer_backpressure_drops = writer_backpressure_drops.clone();
        std::thread::spawn(move || {
            let mut current: Option<ring::RingState> = None;
            // KAN-327: the backpressure counter when the current file
            // opened, so each finalized file reports only its own drops.
            let mut drops_at_open = 0u64;
            let apply_status =
                |status: &wire::CaptureFileStatusJson,
                 writer_active: &AtomicBool,
                 writer_path: &Mutex<Option<String>>,
                 writer_bytes_written: &AtomicU64,
                 writer_ring_file: &Mutex<Option<u32>>,
                 writer_autostop_reason: &Mutex<Option<String>>| {
                    set_writer_active(writer_active, &writer_stop_pending, status.writing);
                    *writer_path.lock().unwrap() = status.path.clone();
                    writer_bytes_written.store(status.bytes_written, Ordering::Relaxed);
                    *writer_ring_file.lock().unwrap() = status.ring_file;
                    *writer_autostop_reason.lock().unwrap() = status.autostop_reason.clone();
                };
            while let Ok(cmd) = writer_rx.recv() {
                match cmd {
                    WriterCommand::Start {
                        path,
                        ring: ring_config,
                        autostop,
                        idb,
                        hostname,
                        agent_version,
                    } => {
                        match ring::start(
                            &mut current,
                            &path,
                            ring_config,
                            autostop,
                            &idb,
                            &hostname,
                            &agent_version,
                            ring::real_free_space_bytes,
                        ) {
                            Ok(()) => {
                                drops_at_open = writer_backpressure_drops.load(Ordering::Relaxed);
                                *writer_autostop_reason.lock().unwrap() = None;
                                *writer_ring_file.lock().unwrap() = None;
                                *writer_path.lock().unwrap() = Some(path.display().to_string());
                                writer_bytes_written.store(0, Ordering::Relaxed);
                                set_writer_active(&writer_active, &writer_stop_pending, true);
                            }
                            Err(message) => {
                                let _ = tx.send(wire::encode_event(
                                    &wire::AgentEvent::CaptureFileError { message },
                                ));
                            }
                        }
                    }
                    WriterCommand::Stop => {
                        writer_active.store(false, Ordering::Relaxed);
                        *writer_autostop_reason.lock().unwrap() = None; // operator-requested, not an *auto*-stop
                        send_finalized(
                            &tx,
                            ring::stop(&mut current),
                            &mut drops_at_open,
                            &writer_backpressure_drops,
                        );
                        writer_stop_pending.store(false, Ordering::SeqCst);
                    }
                    WriterCommand::Packet {
                        timestamp,
                        direction,
                        data,
                    } => {
                        if let Some(ring_state) = current.as_mut() {
                            // I/O errors here surface via the next tick's
                            // capture_file_status simply reporting a stalled
                            // bytesWritten, not panicked on — matching this
                            // writer thread's own "never take the process
                            // down over a disk problem" posture.
                            if ring_state.write_packet(timestamp, direction, &data).is_ok() {
                                writer_bytes_written
                                    .store(ring_state.bytes_written(), Ordering::Relaxed);
                            }
                        }
                    }
                    WriterCommand::Stats { received, dropped } => {
                        let tick = ring::on_tick(
                            &mut current,
                            received as u64,
                            dropped as u64,
                            ring::real_free_space_bytes,
                        );
                        // KAN-327: a new segment is open even if the old one
                        // wasn't reported, so its drops start counting now.
                        // (When it was reported, send_finalized moves the
                        // baseline itself, from the same counter read.)
                        if tick.rotated && tick.finalized.is_none() {
                            drops_at_open = writer_backpressure_drops.load(Ordering::Relaxed);
                        }
                        send_finalized(
                            &tx,
                            tick.finalized,
                            &mut drops_at_open,
                            &writer_backpressure_drops,
                        );
                        if let Some(status) = tick.status {
                            apply_status(
                                &status,
                                &writer_active,
                                &writer_path,
                                &writer_bytes_written,
                                &writer_ring_file,
                                &writer_autostop_reason,
                            );
                        }
                    }
                }
            }
        });
    }

    // Background: refresh the process-attribution map every 3s. Live mode
    // only — in replay mode `process_map` stays permanently empty (see
    // where it's constructed above), so refreshing it would just be wasted
    // work re-populating a map nothing ever reads.
    if mode == "live" {
        let process_map = process_map.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(3));
            let fresh = process_lookup::refresh();
            *process_map.lock().unwrap() = fresh;
        });
    }

    // Blocking capture loop on a dedicated OS thread. `cap`/`link_type` were
    // already resolved synchronously in main(), above — opening the device
    // and reading its link type are startup preconditions, not something
    // that can fail silently mid-thread (see issue #63).
    {
        let flow_table = flow_table.clone();
        let replay_flow_clock = replay_flow_clock.clone();
        let paused = paused.clone();
        let tx = tx.clone();
        let packet_seq = packet_seq.clone();
        let finding_seq_counter = finding_seq_counter.clone();
        let local_addrs = local_addrs_for_capture;
        let process_map = process_map.clone();
        let keylog_watcher = keylog_watcher.clone();
        let decrypt_state = decrypt_state.clone();
        let decrypt_event_limiter = decrypt_event_limiter.clone();
        let capture_stats = capture_stats.clone();
        let unparseable_frames = unparseable_frames.clone();
        let total_rx_bytes = total_rx_bytes.clone();
        let total_tx_bytes = total_tx_bytes.clone();
        let total_rx_packets = total_rx_packets.clone();
        let total_tx_packets = total_tx_packets.clone();
        let capture_config_state = capture_config_state.clone();
        let device_for_reopen = device_for_reopen.clone();
        let current_interface = current_interface.clone();
        let current_link_type = current_link_type.clone();
        let writer_tx = writer_tx.clone();
        let writer_active = writer_active.clone();
        let writer_backpressure_drops = writer_backpressure_drops.clone();
        let service_time_stats = service_time_stats.clone();
        let io_shared = io_shared.clone();
        let io_loss = io_loss.clone();
        let io_kernel_drops_total = io_kernel_drops_total.clone();
        let io_if_drops_total = io_if_drops_total.clone();
        let follow_store = follow_store.clone();
        std::thread::spawn(move || {
            let mut packet_source = packet_source;
            // Mutable locals, not Arc<Mutex<_>>: only this thread ever
            // reads or writes them, and this is the hot per-packet path —
            // `local_addrs` in particular is checked on every captured
            // packet (see the direction checks below), so a lock here
            // would mean contending for it thousands of times a second.
            // They only change on a successful `set_interface` (issue
            // #69, Live mode only), applied in the drain loop below, on
            // this same thread.
            let mut local_addrs = local_addrs;
            let mut link_type = link_type;
            let mut device_for_reopen = device_for_reopen;
            // Caps discrete Packet events to the browser at 100/sec — the UI
            // only keeps the last 100 anyway (app/page.tsx's
            // `prev.slice(0, 100)`), so anything above that is pure waste.
            // Connection/layer aggregates below are unaffected: `observe()`
            // runs on every packet regardless of this limiter.
            let mut packet_event_limiter = PacketEventLimiter::new(100, 1000);
            // JAM-12: caps discrete Finding events the same way, but with
            // its own budget/state — sharing packet_event_limiter would
            // make a burst of findings (e.g. malformed frames) steal slots
            // from legitimate packet events instead of just being throttled
            // on its own terms. 20/sec is plenty to notice something's
            // wrong without a burst of malformed frames (a corrupt replay
            // file, a misbehaving driver) flooding the broadcast channel
            // and displacing other events for a slow consumer.
            let mut finding_event_limiter = PacketEventLimiter::new(20, 1000);
            // The live pcap handle (when `packet_source` is `Live`) only
            // ever lives on this thread, so polling pcap_stats() has to
            // happen here rather than from the periodic emitter task — see
            // build_capture_stats_json's doc comment for why this is split
            // into a separate pure function. Meaningless for a replay, so
            // simply never polled in that mode — `capture_stats` stays
            // `None` for the life of a replay process, reporting absent
            // rather than a fabricated value.
            // Wall-clock monotonic interval for polling the live libpcap stats once per second.
            let mut last_stats_poll = Instant::now();
            // JAM-16 stream reassembly. Lives on this thread only: it holds
            // per-flow and per-fragment-group buffers that nothing else
            // touches, so it needs no lock, and its own eviction is driven
            // from here (see `StreamReassembler::maybe_evict` for why it
            // isn't folded into `FlowTable::evict_stale`, which runs on the
            // periodic emitter task instead).
            let mut reassembly = StreamReassembler::new();
            // JAM-15 request/response matching. Same ownership reasoning as
            // `reassembly` above: per-flow state only this thread touches.
            let mut transactions = TransactionTracker::new(service_time_stats);
            // Latched so a narrowed snap length is reported once to stderr
            // rather than per frame. Reassembly cannot recover bytes pcap
            // already cut off, and silently producing partial L7 would be
            // exactly the confidently-wrong output this task exists to avoid.
            let mut snaplen_truncation_warned = false;
            // Realtime replay pacing (spec Components §2) — both are no-ops
            // in Live mode: `replay_speed()` is only ever read when
            // `mode == "replay"`, below.
            let replay_speed = replay_speed();
            let mut previous_frame_timestamp: Option<std::time::SystemTime> = None;
            let mut replay_clock = ReplayClock::default();
            // JAM-18: the IO-graph accumulator exists only while the shared
            // set has something to count. Replay blocks on a full piece
            // channel (backpressure, nothing lost); live reports `backlog`.
            let io_replaying = mode == "replay";
            let mut io_acc: Option<capture_agent::io_series::Accumulator> = None;
            // JAM-18 loss deltas: drop totals across handle replacements.
            let mut io_drops = capture_agent::io_series::DropTotals::default();
            let mut io_generation = u64::MAX;
            let mut io_send = |piece: capture_agent::io_series::Piece| {
                if io_replaying {
                    let _ = io_piece_tx.send(piece);
                } else if let Err(std::sync::mpsc::TrySendError::Full(piece)) =
                    io_piece_tx.try_send(piece)
                {
                    io_loss.record_backlog(&piece);
                }
            };
            if io_replaying && replay_wait_for_io_series {
                println!("capture-agent: replay waiting for an IO-graph series set (REPLAY_WAIT_FOR_IO_SERIES=1)");
                io_shared.wait_for_first_countable_set();
                println!("capture-agent: IO-graph series set received; starting replay");
            }
            loop {
                // Non-blocking: applies at most whatever has queued up since
                // the last iteration. `next_frame()`'s 1s live-mode timeout
                // below (and every real packet arrival) guarantees this runs
                // frequently, so a `filter`/`snaplen` command bar action
                // takes effect within about a second, not indefinitely
                // delayed behind a quiet capture (issue #68).
                while let Ok(request) = capture_config_rx.try_recv() {
                    match (&mut packet_source, device_for_reopen.as_mut()) {
                        (PacketSource::Live(cap), Some(device_for_reopen)) => match request {
                            CaptureConfigRequest::SwitchInterface(name) => {
                                let io_switch_from_ms =
                                    system_time_us(std::time::SystemTime::now()) / 1000;
                                let replaced = apply_interface_switch_request(
                                    &name,
                                    cap,
                                    device_for_reopen,
                                    &mut link_type,
                                    &mut local_addrs,
                                    &current_interface,
                                    &current_link_type,
                                    &capture_config_state,
                                    &flow_table,
                                    follow_store.as_deref(),
                                    &mut reassembly,
                                    &mut transactions,
                                    &tx,
                                );
                                if replaced {
                                    io_drops.handle_replaced();
                                    if let Some(acc) = io_acc.as_mut() {
                                        let to_ms =
                                            system_time_us(std::time::SystemTime::now()) / 1000;
                                        acc.mark_not_observed(
                                            io_switch_from_ms,
                                            to_ms,
                                            "interface_switch",
                                        );
                                    }
                                }
                            }
                            other => {
                                let replaced = apply_capture_config_request(
                                    other,
                                    cap,
                                    device_for_reopen,
                                    &capture_config_state,
                                    &tx,
                                );
                                if replaced {
                                    io_drops.handle_replaced();
                                }
                            }
                        },
                        // Replay mode: these control messages have no live
                        // device to act on (spec Components §2 — "existing
                        // runtime-reconfiguration code path completely
                        // unaware replay mode exists at all"). Reported,
                        // not silently dropped, matching this codebase's
                        // existing posture for every other rejected request.
                        _ => {
                            let event = match request {
                                CaptureConfigRequest::SwitchInterface(_) => wire::AgentEvent::InterfaceError {
                                    message: "interface switching is not available during file replay".to_string(),
                                },
                                _ => wire::AgentEvent::CaptureConfigError {
                                    message: "capture filter/snap length changes are not available during file replay".to_string(),
                                },
                            };
                            let _ = tx.send(wire::encode_event(&event));
                        }
                    }
                }
                if paused.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
                if let PacketSource::Live(cap) = &mut packet_source {
                    if last_stats_poll.elapsed() >= Duration::from_secs(1) {
                        // Restart the live stats poll's wall-clock interval.
                        last_stats_poll = Instant::now();
                        match cap.stats() {
                            Ok(stat) => {
                                *capture_stats.lock().unwrap() = Some(stat);
                                let (kernel, iface) = io_drops.poll(stat.dropped, stat.if_dropped);
                                io_kernel_drops_total.store(kernel, Ordering::Relaxed);
                                io_if_drops_total.store(iface, Ordering::Relaxed);
                                if writer_active.load(Ordering::Relaxed) {
                                    let _ = writer_tx.try_send(WriterCommand::Stats {
                                        received: stat.received,
                                        dropped: stat.dropped,
                                    });
                                }
                            }
                            Err(e) => eprintln!("capture-agent: failed to read capture stats: {e}"),
                        }
                    }
                }
                match packet_source.next_frame() {
                    SourceFrame::Bytes {
                        data,
                        timestamp,
                        original_len,
                        link_type: frame_link_type,
                    } => {
                        let link_type = frame_link_type.unwrap_or(link_type);
                        // Packet observations retain the frame's raw capture
                        // time in replay; JAM-190 separately governs how
                        // timer clocks handle outlier timestamps.
                        let capture_epoch_ms = system_time_us(timestamp) / 1000;
                        if mode == "replay" {
                            if let (ReplaySpeed::Realtime, Some(prev_ts)) =
                                (replay_speed, previous_frame_timestamp)
                            {
                                if let Ok(delta) = timestamp.duration_since(prev_ts) {
                                    std::thread::sleep(delta.min(Duration::from_secs(5)));
                                }
                            }
                            previous_frame_timestamp = Some(timestamp);
                        }
                        let now_ms = start.elapsed().as_millis() as u64;
                        // JAM-182: reassembly runs on the traffic's own time
                        // (see `ReplayClock`). Everything else here keeps the
                        // agent clock it already used.
                        let reassembly_now_ms = reassembly_now_ms(
                            mode == "replay",
                            &mut replay_clock,
                            timestamp,
                            now_ms,
                        );
                        let flow_now_ms =
                            flow_aging_now_ms(mode == "replay", reassembly_now_ms, now_ms);
                        // JAM-174: libpcap and EPBs both retain the length
                        // before capture. Check before parsing: a cut frame
                        // can still contain a complete, decodable IP packet.
                        let capture_truncated = note_capture_truncation(
                            data.len(),
                            original_len,
                            reassembly_now_ms,
                            &mut reassembly,
                        );
                        if capture_truncated && !snaplen_truncation_warned {
                            snaplen_truncation_warned = true;
                            eprintln!(
                                "capture-agent: frames are being cut short at capture ({} captured bytes, {original_len} original bytes); \
                                 reassembled application-layer data may be incomplete ({})",
                                data.len(), ReassemblyStatus::IncompleteTruncatedAtCapture.label()
                            );
                        }
                        let parsed_result = parse::parse_packet_result(&data, link_type);
                        // Non-IP Ethernet traffic is intentionally outside flow
                        // analysis; successful framing is not a capture failure.
                        if matches!(parsed_result, Err(parse::ParseFailure::UnsupportedNonIp)) {
                            continue;
                        }
                        let note_follow_cut = |parsed: Option<&parse::ParsedPacket>| {
                            if let (true, Some(store)) = (
                                capture_truncated && cut_reaches_follow(parsed),
                                &follow_store,
                            ) {
                                store
                                    .lock()
                                    .unwrap()
                                    .note_frame_cut_at_snaplen(reassembly_now_ms);
                            }
                        };
                        let Ok(parsed) = parsed_result else {
                            note_follow_cut(None);
                            unparseable_frames.fetch_add(1, Ordering::Relaxed);
                            // JAM-12 Expert Info: malformed-frame. Neither
                            // frameId nor flowId — a malformed parse result
                            // means no ParsedPacket, and therefore no
                            // packet event or flow, was ever produced for
                            // this frame. Unsupported non-IP frames were
                            // excluded above; the summary still reports the
                            // link type and length, not a decoder stage.
                            // Gated by its own finding_event_limiter (not shared with
                            // packet_event_limiter) so a burst of malformed
                            // frames can't flood the broadcast channel.
                            if finding_event_limiter.allow(now_ms) {
                                let finding_epoch_ms = capture_epoch_ms;
                                let finding_seq =
                                    finding_seq_counter.fetch_add(1, Ordering::Relaxed);
                                let _ = tx.send(wire::encode_event(&wire::AgentEvent::Finding {
                                    finding: Box::new(
                                        wire::FindingJson {
                                            id: format!("finding-{finding_epoch_ms}-{finding_seq}"),
                                            timestamp: finding_epoch_ms.to_string(),
                                            severity: wire::Severity::Warning,
                                            code: wire::FindingCode::MalformedFrame,
                                            summary: malformed_frame_summary(link_type, data.len()),
                                            frame_id: None,
                                            flow_id: None,
                                            field_provenance: None,
                                        }
                                        .with_provenance(provenance_on),
                                    ),
                                }));
                            }
                            continue;
                        };
                        // Authentication is plaintext on this private loopback channel.
                        // Exclude before reassembly, flow/payload events and raw recording.
                        if exclude_live_control_capture(&parsed, mode == "live", excluded_ports) {
                            continue;
                        }
                        note_follow_cut(Some(&parsed));
                        // JAM-16: sniff through reassembly, so a request line
                        // or ClientHello split across TCP segments resolves
                        // instead of silently disappearing, and an IPv4
                        // fragment gets an application layer at all. The flow
                        // identity comes from `FlowTable::key_for` — the same
                        // function `observe` below uses — rather than a second
                        // derivation that could drift from it. For the common
                        // single-segment case this is the existing per-packet
                        // `sniff_l7` with nothing buffered.
                        let flow_ident = flow_table.lock().unwrap().key_for(&parsed);
                        let sniff_outcome = reassembly.sniff_with_flow_resolver(
                            &parsed,
                            flow_ident.as_ref().map(|(key, outbound)| (key, *outbound)),
                            reassembly_now_ms,
                            |reassembled| flow_table.lock().unwrap().key_for(reassembled),
                        );
                        let flow_packet =
                            sniff_outcome.reassembled_packet.as_ref().unwrap_or(&parsed);
                        let l7_info = sniff_outcome.info;
                        reassembly.maybe_evict(reassembly_now_ms);
                        // A completed IP-fragment group has both physical and
                        // logical accounting: record this captured fragment
                        // once in the protocol hierarchy, then attribute the
                        // reconstructed datagram to its transport flow without
                        // counting its bytes as another physical frame.
                        // `parsed` remains the packet-event/capture-file data.
                        // JAM-15 / KAN-129: the frame's own capture
                        // timestamp, so transaction service times and TCP
                        // sample rings are the traffic's, identical at any
                        // replay speed, not whenever this thread got to it.
                        let capture_ts_us = system_time_us(timestamp);
                        let (observe_result, txn_flow) = with_flow_observation(
                            &flow_table,
                            &replay_flow_clock,
                            mode == "replay",
                            flow_now_ms,
                            |table| {
                                let reassembled = sniff_outcome.reassembled_packet.as_ref();
                                let observed = table.observe_frame(
                                    &parsed,
                                    reassembled,
                                    &l7_info,
                                    flow_now_ms,
                                    capture_ts_us,
                                    mode == "replay",
                                );
                                let txn_flow = match reassembled {
                                    Some(reassembled) => table.key_for(reassembled),
                                    None => flow_ident.clone(),
                                };
                                if let Some(store) = &follow_store {
                                    feed_follow_store(
                                        store,
                                        observed
                                            .as_ref()
                                            .and_then(|result| result.closed_key.as_ref()),
                                        txn_flow.as_ref(),
                                        flow_packet,
                                        reassembly_now_ms,
                                    );
                                }
                                (observed, txn_flow)
                            },
                        );
                        if let Some(id) = observe_result
                            .as_ref()
                            .and_then(|result| result.closed_connection_id.as_ref())
                        {
                            remove_decrypt_connection(&decrypt_state, &keylog_watcher, id);
                            let _ =
                                tx.send(wire::encode_event(&wire::AgentEvent::ConnectionClosed {
                                    id: id.clone(),
                                }));
                        }

                        let txn_event = transactions.observe_frame(
                            txn_flow.as_ref().map(|(key, outbound)| (key, *outbound)),
                            &l7_info,
                            capture_ts_us,
                            observe_result.as_ref().is_some_and(|r| r.is_retransmit),
                        );
                        if let Some((query_name, answers)) =
                            learnable_dns_response(&l7_info, &txn_event)
                        {
                            flow_table.lock().unwrap().learn_dns_response(
                                query_name,
                                answers,
                                flow_now_ms,
                            );
                        }
                        emit_unanswered_findings(
                            transactions.expire(capture_ts_us),
                            now_ms,
                            capture_ts_us,
                            &mut finding_event_limiter,
                            &finding_seq_counter,
                            &tx,
                            provenance_on,
                            true,
                        );

                        // Aggregate throughput counters (issue #64) — driven
                        // by the same direction FlowTable::observe just
                        // attributed this packet, rather than a separate
                        // src/dst-vs-local_addrs check of our own that could
                        // drift out of sync with it. A packet matching no
                        // tracked flow (e.g. broadcast/multicast traffic
                        // captured in promiscuous mode) counts toward
                        // neither total, same as before.
                        let len = flow_packet.total_len as u64;
                        let direction = match observe_result.as_ref().map(|r| r.is_outbound) {
                            Some(true) => {
                                total_tx_bytes.fetch_add(len, Ordering::Relaxed);
                                total_tx_packets.fetch_add(1, Ordering::Relaxed);
                                pcapng::Direction::Outbound
                            }
                            Some(false) => {
                                total_rx_bytes.fetch_add(len, Ordering::Relaxed);
                                total_rx_packets.fetch_add(1, Ordering::Relaxed);
                                pcapng::Direction::Inbound
                            }
                            None => pcapng::Direction::Unknown,
                        };

                        // JAM-12 Expert Info: connection-reset. Not gated by
                        // packet_event_limiter below — a flow's
                        // snapshot row has its own independent
                        // tick-based cadence, unrelated to per-packet
                        // event limiting, so this finding is emitted
                        // immediately rather than deferred to the
                        // rate-limited packet-event section.
                        if let Some(result) = &observe_result {
                            if result.rst_transitioned {
                                let finding_epoch_ms = capture_epoch_ms;
                                let finding_seq =
                                    finding_seq_counter.fetch_add(1, Ordering::Relaxed);
                                let _ = tx.send(wire::encode_event(&wire::AgentEvent::Finding {
                                    finding: Box::new(
                                        wire::FindingJson {
                                            id: format!("finding-{finding_epoch_ms}-{finding_seq}"),
                                            timestamp: finding_epoch_ms.to_string(),
                                            severity: wire::Severity::Note,
                                            code: wire::FindingCode::ConnectionReset,
                                            summary: "connection reset".to_string(),
                                            frame_id: None,
                                            flow_id: result.connection_id.clone(),
                                            field_provenance: None,
                                        }
                                        .with_provenance(provenance_on),
                                    ),
                                }));
                            }
                        }

                        // Capture-to-file (epic #55, JAM-132/GitHub #70):
                        // never on by default, and a cheap atomic check when
                        // it's off (the overwhelming majority of the time) —
                        // only touches the writer's channel when a capture is
                        // actually active. A full queue means the writer
                        // thread can't keep up (e.g. a slow disk); counted,
                        // never silently dropped, and never blocks this hot
                        // path (`try_send`, not `send`). `data` is moved
                        // (not cloned) here — nothing downstream needs the
                        // raw frame bytes again after this point.
                        if writer_active.load(Ordering::Relaxed) {
                            let cmd = WriterCommand::Packet {
                                timestamp,
                                direction,
                                data,
                            };
                            if writer_tx.try_send(cmd).is_err() {
                                writer_backpressure_drops.fetch_add(1, Ordering::Relaxed);
                            }
                        }

                        // Tier B: best-effort, entirely opt-in — a no-op for
                        // the overwhelming majority of packets (see
                        // try_decrypt_and_emit's own doc comment for the
                        // early-return conditions).
                        try_decrypt_and_emit(
                            &parsed,
                            capture_truncated,
                            now_ms,
                            flow_now_ms,
                            &local_addrs,
                            &process_map,
                            &flow_table,
                            &keylog_watcher,
                            &decrypt_state,
                            &decrypt_event_limiter,
                            &tx,
                        );

                        // JAM-18 IO graph: count this frame for every series
                        // here, before the packet-event limiter, so counts are
                        // complete rather than sampled. The field tree is the
                        // browser's (build_packet_json's) and is only built
                        // while a series set is active.
                        capture_agent::io_series::sync_accumulator(
                            &io_shared,
                            &mut io_acc,
                            &mut io_generation,
                            &mut io_send,
                        );
                        if let Some(acc) = io_acc.as_mut() {
                            acc.observe_with(
                                system_time_us(timestamp),
                                original_len,
                                parsed.total_len as u32,
                                || {
                                    let mut tree = fields::build_packet_fields(
                                        &parsed,
                                        &l7_info,
                                        link_type,
                                        sniff_outcome.status.is_some(),
                                    );
                                    tree.extend(fields::transaction_fields(&txn_event));
                                    tree
                                },
                            );
                            // Closing clock: the newest frame time seen, in
                            // replay and live alike (live idle time is
                            // advanced on read timeouts, below).
                            let clock_ms = acc.high_water_ms();
                            if let Some(piece) = acc.advance(clock_ms) {
                                io_send(piece);
                            }
                        }

                        if !packet_event_limiter.allow(now_ms) {
                            continue; // stats already recorded; just skip the discrete event
                        }

                        // Emit a Packet event for the packet stream view. hex_dump is
                        // capped to the first 64 bytes of payload — plenty for display,
                        // avoids sending huge lines for large payloads.
                        let epoch_ms = capture_epoch_ms;
                        let seq = packet_seq.fetch_add(1, Ordering::Relaxed);
                        let frame_id = format!("pkt-{epoch_ms}-{seq}");
                        // JAM-15: only now does the request have an id the UI
                        // will actually receive, so only now can its response
                        // (and an unanswered finding) point back at it.
                        if let TxnEvent::Request(request) = &txn_event {
                            transactions.attach_frame_id(request, frame_id.clone());
                        }
                        let packet_json = build_packet_json(
                            PacketEventMetadata {
                                id: frame_id.clone(),
                                epoch_ms,
                                relative_time_ms: now_ms,
                            },
                            &parsed,
                            &l7_info,
                            link_type,
                            sniff_outcome.status.is_some(),
                            &txn_event,
                            provenance_on,
                        );
                        let _ = tx.send(wire::encode_event(&wire::AgentEvent::Packet {
                            packet: Box::new(packet_json),
                        }));

                        // JAM-12 Expert Info: retransmission. Only emitted
                        // here, after the packet_event_limiter gate and
                        // frame_id generation above, so this finding's
                        // frameId always corresponds to a packet event the
                        // UI actually received — a rate-limited-out
                        // retransmission produces no finding, the same as
                        // it already produces no packet event.
                        if observe_result.as_ref().is_some_and(|r| r.is_retransmit) {
                            let finding_seq = finding_seq_counter.fetch_add(1, Ordering::Relaxed);
                            let _ = tx.send(wire::encode_event(&wire::AgentEvent::Finding {
                                finding: Box::new(
                                    wire::FindingJson {
                                        id: format!("finding-{epoch_ms}-{finding_seq}"),
                                        timestamp: epoch_ms.to_string(),
                                        severity: wire::Severity::Warning,
                                        code: wire::FindingCode::Retransmission,
                                        summary: "retransmitted segment".to_string(),
                                        frame_id: Some(frame_id),
                                        flow_id: None,
                                        field_provenance: None,
                                    }
                                    .with_provenance(provenance_on),
                                ),
                            }));
                        }
                    }
                    SourceFrame::Timeout => {
                        // A quiet live capture still has to time requests
                        // out. Live capture timestamps are wall-clock, so the
                        // wall clock continues the same timeline. (Replay
                        // never times out: it reads until EOF.)
                        if mode != "replay" {
                            let now_ms = start.elapsed().as_millis() as u64;
                            // Live idle expiry uses wall time, the same
                            // timeline as live packet timestamps.
                            let now_us = system_time_us(std::time::SystemTime::now());
                            // JAM-18: a quiet link still closes its buckets
                            // and keeps publishing covered zero-traffic time.
                            capture_agent::io_series::sync_accumulator(
                                &io_shared,
                                &mut io_acc,
                                &mut io_generation,
                                &mut io_send,
                            );
                            if let Some(piece) =
                                io_acc.as_mut().and_then(|acc| acc.advance(now_us / 1000))
                            {
                                io_send(piece);
                            }
                            emit_unanswered_findings(
                                transactions.expire(now_us),
                                now_ms,
                                now_us,
                                &mut finding_event_limiter,
                                &finding_seq_counter,
                                &tx,
                                provenance_on,
                                false,
                            );
                        }
                        continue;
                    }
                    SourceFrame::ReplayError(error) => {
                        if let Some(store) = &follow_store {
                            store.lock().unwrap().finish_replay(Instant::now());
                        }
                        eprintln!("capture-agent: replay failed: {error}");
                        // JAM-18: report everything counted so far, then mark
                        // the rest of the file as not observed.
                        if let Some(acc) = io_acc.as_mut() {
                            let at = acc.high_water_ms();
                            acc.mark_not_observed(at, at, "replay_error");
                            if let Some(piece) = acc.finalize() {
                                io_send(piece);
                            }
                        }
                        break;
                    }
                    SourceFrame::Eof => {
                        if mode == "replay" {
                            if let Some(store) = &follow_store {
                                store.lock().unwrap().finish_replay(Instant::now());
                            }
                        }
                        // Replay fully consumed, or a live device errored
                        // out for good (spec Components §2: both mean "no
                        // more frames coming"). Ends this thread cleanly —
                        // the rest of the agent (relay, control channel,
                        // periodic emitter) keeps running on whatever state
                        // it already has.
                        // JAM-18: close every open IO-graph bucket so the
                        // tail of a replay (or a capture shorter than the
                        // grace period) is never lost.
                        if let Some(piece) = io_acc.as_mut().and_then(|acc| acc.finalize()) {
                            io_send(piece);
                        }
                        println!(
                            "capture-agent: {} finished — no more frames",
                            if mode == "replay" {
                                "replay"
                            } else {
                                "capture"
                            }
                        );
                        break;
                    }
                }
            }
        });
    }

    // Periodic emitter: every 1s, snapshot the flow table and publish one
    // framed tick, its connections as connections_snapshot parts (KAN-314).
    {
        let flow_table = flow_table.clone();
        let replay_flow_clock = replay_flow_clock.clone();
        let replaying = mode == "replay";
        let service_time_stats = service_time_stats.clone();
        let process_map = process_map.clone();
        let decrypt_state = decrypt_state.clone();
        let keylog_watcher = keylog_watcher.clone();
        let tx = tx.clone();
        let state_tx = state_tx.clone();
        let capture_stats = capture_stats.clone();
        let relay_lagged_events = relay_lagged_events.clone();
        let unparseable_frames = unparseable_frames.clone();
        let total_rx_bytes = total_rx_bytes.clone();
        let total_tx_bytes = total_tx_bytes.clone();
        let total_rx_packets = total_rx_packets.clone();
        let total_tx_packets = total_tx_packets.clone();
        let hostname = hostname.clone();
        let current_interface = current_interface.clone();
        let writer_active = writer_active.clone();
        let writer_bytes_written = writer_bytes_written.clone();
        let writer_path = writer_path.clone();
        let writer_ring_file = writer_ring_file.clone();
        let writer_autostop_reason = writer_autostop_reason.clone();
        let writer_backpressure_drops = writer_backpressure_drops.clone();
        let paused = paused.clone();
        let io_shared = io_shared.clone();
        let io_loss = io_loss.clone();
        let io_kernel_drops_total = io_kernel_drops_total.clone();
        let io_if_drops_total = io_if_drops_total.clone();
        let follow_store = follow_store.clone();
        tokio::spawn(async move {
            let io_piece_rx = io_piece_rx;
            // JAM-18: pieces left over from a tick that hit the line cap,
            // and the loss counters already reported.
            let mut io_carry: Vec<capture_agent::io_series::Piece> = Vec::new();
            let mut io_reported = (0u64, 0u64, 0u64);
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            // Previous tick's cumulative counter readings, so each tick can
            // report this-tick-only deltas (see build_system_stats_json's
            // doc comment for why a delta rather than a live-flow sum).
            // Starts at 0, so the very first tick's rate is measured from
            // agent start, not from some earlier baseline.
            let mut prev_rx_bytes = 0u64;
            let mut prev_tx_bytes = 0u64;
            let mut prev_rx_packets = 0u64;
            let mut prev_tx_packets = 0u64;
            // Wall-clock monotonic baseline for throughput rate denominators.
            let mut prev_tick_at = Instant::now();
            // KAN-314: numbers each published tick, from 1.
            let mut tick = 0u64;
            loop {
                interval.tick().await;
                // KAN-314: this tick's state events, published together at
                // the end; see `TickState`. Numbered first, because the
                // connections snapshot carries the number too.
                tick += 1;
                let mut state: Vec<String> = Vec::new();
                let agent_now_ms = start.elapsed().as_millis() as u64;
                // Evict first so a flow that goes stale this tick emits only
                // a ConnectionClosed event, and is not in this tick's
                // connections snapshot.
                let (
                    evicted,
                    snapshots,
                    (endpoint_snapshots, endpoint_bounds),
                    (conversation_snapshots, conversation_bounds),
                    total_flows_observed,
                    capacity_evictions,
                    idle_evictions,
                    observed_name_evictions,
                    direction_attribution_unavailable,
                    protocol_hierarchy,
                    tcp_sample_cost,
                    interface_epoch,
                ) = {
                    let mut ft = flow_table.lock().unwrap();
                    // Read under the same lock that protects replay-clock
                    // publication and packet-counter updates.
                    let now_ms = flow_aging_now_ms(
                        replaying,
                        replay_flow_clock.load(Ordering::Relaxed),
                        agent_now_ms,
                    );
                    let evicted = ft.evict_stale(now_ms);
                    // KAN-110: still ticked while paused, so live idle
                    // expiry continues. Replay capture time freezes at EOF,
                    // but Follow payload retention has its own wall-time cap.
                    if let Some(store) = &follow_store {
                        tick_follow_store(store, &evicted, now_ms);
                    }
                    let snapshots = ft.snapshot(now_ms);
                    // JAM-14: per-host/per-pair rollups, cumulative since
                    // capture start -- same "gather under the lock, convert
                    // to wire JSON after release" pattern as protocol_tree
                    // below.
                    // KAN-131: each snapshot's bounds come from the same
                    // lock hold as its rows.
                    let endpoint_snapshots = ft.endpoint_snapshot(now_ms);
                    let conversation_snapshots = ft.conversation_snapshot(now_ms);
                    (
                        evicted,
                        snapshots,
                        endpoint_snapshots,
                        conversation_snapshots,
                        ft.total_flows_observed(),
                        ft.capacity_evictions(),
                        ft.idle_evictions(),
                        ft.observed_name_evictions(),
                        // Live, not a startup snapshot — a runtime
                        // `set_interface` switch (issue #69) can change
                        // whether local_addrs is empty, so this must be
                        // re-read from FlowTable every tick, same as
                        // `interface` below re-reads `current_interface`
                        // instead of the frozen startup value.
                        ft.direction_attribution_unavailable(),
                        // JAM-13: cloned while still holding the lock, same
                        // as `snapshots` above — cheap (a handful of nodes)
                        // and lets the JSON conversion happen after release.
                        ft.protocol_hierarchy().clone(),
                        wire::TcpSampleCostJson::of(ft.tcp_sample_store()),
                        // KAN-314: the epoch of the interface these flows
                        // came from, read with them.
                        ft.interface_epoch(),
                    )
                };
                let processes = process_map.lock().unwrap();

                // JAM-14: process attribution for endpoint/conversation
                // rollups isn't itself tracked in FlowTable (process_map is
                // main.rs-only, keyed by local port) -- so, per host/pair,
                // pick whichever of this tick's currently-live flows was
                // last active (largest last_seen_ms) and use its process
                // lookup. A host/pair with zero currently-live flows (every
                // contributing flow evicted, only the cumulative rollup
                // survives) has no attribution available this tick and
                // falls back to "unknown"/0, same as an unrecognized local
                // port already does for ConnectionJson below.
                let mut endpoint_attribution: HashMap<String, (String, u32, u64)> = HashMap::new();
                let mut conversation_attribution: HashMap<(String, String), (String, u32, u64)> =
                    HashMap::new();
                for snap in &snapshots {
                    let proc_info = processes.get(&snap.key.local_port);
                    let name = proc_info
                        .map(|p| p.name.clone())
                        .unwrap_or_else(|| "unknown".to_string());
                    let pid = proc_info.map(|p| p.pid).unwrap_or(0);
                    let last_seen = snap.last_seen_ms;
                    endpoint_attribution
                        .entry(snap.key.remote_addr.clone())
                        .and_modify(|existing| {
                            if last_seen > existing.2 {
                                *existing = (name.clone(), pid, last_seen);
                            }
                        })
                        .or_insert_with(|| (name.clone(), pid, last_seen));
                    conversation_attribution
                        .entry((snap.key.local_addr.clone(), snap.key.remote_addr.clone()))
                        .and_modify(|existing| {
                            if last_seen > existing.2 {
                                *existing = (name.clone(), pid, last_seen);
                            }
                        })
                        .or_insert_with(|| (name, pid, last_seen));
                }
                let endpoints: Vec<wire::EndpointJson> = endpoint_snapshots
                    .into_iter()
                    .map(|endpoint| {
                        let (process_name, pid, _) = endpoint_attribution
                            .get(&endpoint.host)
                            .cloned()
                            .unwrap_or_else(|| ("unknown".to_string(), 0, 0));
                        wire::EndpointJson::from_snapshot(endpoint, process_name, pid)
                            .with_provenance(provenance_on)
                    })
                    .collect();
                // Sent last in the tick, below.
                let endpoint_rollup = wire::encode_event(&wire::AgentEvent::EndpointRollup {
                    endpoints,
                    bounds: wire::BoundsJson::from(endpoint_bounds).with_provenance(provenance_on),
                });
                let summaries = service_time_stats
                    .lock()
                    .unwrap()
                    .snapshot()
                    .into_iter()
                    .map(|s| s.with_provenance(provenance_on))
                    .collect();
                state.push(wire::encode_event(&wire::AgentEvent::ServiceTimeUpdate {
                    summaries,
                }));

                let conversations: Vec<wire::ConversationJson> = conversation_snapshots
                    .into_iter()
                    .map(|conversation| {
                        let (process_name, pid, _) = conversation_attribution
                            .get(&(
                                conversation.local_addr.clone(),
                                conversation.remote_addr.clone(),
                            ))
                            .cloned()
                            .unwrap_or_else(|| ("unknown".to_string(), 0, 0));
                        wire::ConversationJson::from_snapshot(conversation, process_name, pid)
                            .with_provenance(provenance_on)
                    })
                    .collect();
                let conversation_rollup =
                    wire::encode_event(&wire::AgentEvent::ConversationRollup {
                        conversations,
                        bounds: wire::BoundsJson::from(conversation_bounds)
                            .with_provenance(provenance_on),
                    });

                // Per-layer aggregates for the layer_update event, accumulated
                // alongside the per-connection events below. This agent only
                // independently observes IP (L3) and TCP/UDP (L4) traffic, plus
                // L7 for flows with a recognized application protocol — L1/L2/L5/L6
                // aren't separately measurable from captured packets, so those
                // layers report zero activity rather than a fabricated number.
                let mut l3_l4_rx = 0.0_f64;
                let mut l3_l4_tx = 0.0_f64;
                let mut l3_l4_bytes = 0u64;
                let mut l3_l4_active = 0u32;
                let mut l7_rx = 0.0_f64;
                let mut l7_tx = 0.0_f64;
                let mut l7_bytes = 0u64;
                let mut l7_active = 0u32;
                let mut loss_sum = 0.0_f64;
                let mut loss_count = 0u32;

                let mut connections = Vec::with_capacity(snapshots.len());
                for snap in snapshots {
                    l3_l4_rx += snap.rx_speed;
                    l3_l4_tx += snap.tx_speed;
                    l3_l4_bytes += snap.rx_bytes_total + snap.tx_bytes_total;
                    if snap.status == "ESTABLISHED" {
                        l3_l4_active += 1;
                    }
                    if snap.app_layer_protocol != "Unknown" {
                        l7_rx += snap.rx_speed;
                        l7_tx += snap.tx_speed;
                        l7_bytes += snap.rx_bytes_total + snap.tx_bytes_total;
                        l7_active += 1;
                    }
                    loss_sum += snap.packet_loss;
                    loss_count += 1;

                    let proc_info = processes.get(&snap.key.local_port);
                    let connection = wire::ConnectionJson {
                        id: snap.key.connection_id(),
                        protocol: snap.app_layer_protocol.clone(),
                        app_layer_protocol: snap.app_layer_protocol,
                        transport_protocol: format!("{:?}", snap.key.protocol).to_uppercase(),
                        osi_stack: format!("L4:{:?} -> L3:IP", snap.key.protocol),
                        local_addr: snap.key.local_addr,
                        local_port: snap.key.local_port,
                        remote_addr: snap.key.remote_addr,
                        remote_port: snap.key.remote_port,
                        process_name: proc_info
                            .map(|p| p.name.clone())
                            .unwrap_or_else(|| "unknown".to_string()),
                        pid: proc_info.map(|p| p.pid).unwrap_or(0),
                        rx_speed: snap.rx_speed,
                        tx_speed: snap.tx_speed,
                        rx_bytes_total: snap.rx_bytes_total,
                        tx_bytes_total: snap.tx_bytes_total,
                        latency_ms: snap.latency_ms,
                        packet_loss: snap.packet_loss,
                        status: snap.status,
                        encryption: snap.encryption,
                        sparkline: vec![],
                        ja3_fingerprint: snap.ja3_fingerprint.clone(),
                        ja3_label: snap.ja3_label.map(|s| s.to_string()),
                        field_provenance: None,
                    }
                    .with_provenance(
                        provenance_on,
                        snap.app_protocol_basis,
                        snap.loss_segments,
                    );
                    connections.push(connection);
                }
                // KAN-314: the whole list, in parts, instead of one
                // connection_update per flow.
                state.extend(wire::connections_snapshot_lines(tick, connections));

                for key in evicted.iter() {
                    let connection_id = key.connection_id();
                    remove_decrypt_connection(&decrypt_state, &keylog_watcher, &connection_id);
                    let _ = tx.send(wire::encode_event(&wire::AgentEvent::ConnectionClosed {
                        id: connection_id,
                    }));
                }

                let tls_now_ms = flow_aging_now_ms(
                    replaying,
                    replay_flow_clock.load(Ordering::Relaxed),
                    agent_now_ms,
                );
                let mut keylog_watcher = keylog_watcher.lock().unwrap();
                keylog_watcher.poll();
                let mut decrypt_state = decrypt_state.lock().unwrap();
                replay_pending_tls_keys(
                    &mut decrypt_state,
                    &mut keylog_watcher,
                    agent_now_ms,
                    tls_now_ms,
                    &decrypt_event_limiter,
                    &tx,
                );
                expire_tls_state_timers(&mut decrypt_state, tls_now_ms, &tx);
                enforce_tls_buffer_budget(&mut decrypt_state, &tx);

                let avg_loss = if loss_count > 0 {
                    loss_sum / loss_count as f64
                } else {
                    0.0
                };
                let layers = vec![
                    wire::LayerStatsJson {
                        layer: 3,
                        rx_speed: l3_l4_rx,
                        tx_speed: l3_l4_tx,
                        rx_packets_per_sec: 0.0,
                        tx_packets_per_sec: 0.0,
                        total_bytes: l3_l4_bytes,
                        error_rate: avg_loss,
                        active_sockets: l3_l4_active,
                        sparkline: vec![],
                    },
                    wire::LayerStatsJson {
                        layer: 4,
                        rx_speed: l3_l4_rx,
                        tx_speed: l3_l4_tx,
                        rx_packets_per_sec: 0.0,
                        tx_packets_per_sec: 0.0,
                        total_bytes: l3_l4_bytes,
                        error_rate: avg_loss,
                        active_sockets: l3_l4_active,
                        sparkline: vec![],
                    },
                    wire::LayerStatsJson {
                        layer: 7,
                        rx_speed: l7_rx,
                        tx_speed: l7_tx,
                        rx_packets_per_sec: 0.0,
                        tx_packets_per_sec: 0.0,
                        total_bytes: l7_bytes,
                        error_rate: avg_loss,
                        active_sockets: l7_active,
                        sparkline: vec![],
                    },
                ];
                state.push(wire::encode_event(&wire::AgentEvent::LayerUpdate {
                    layers,
                }));

                // JAM-13: measured protocol hierarchy, cumulative since
                // capture start — see flow::ProtocolNode's doc comment for
                // why this is never derived from `snapshots` above.
                let mut hierarchy_json = protocol_node_to_json("Capture", &protocol_hierarchy);
                if provenance_on {
                    wire::label_protocol_tree(&mut hierarchy_json, 0);
                }
                state.push(wire::encode_event(
                    &wire::AgentEvent::ProtocolHierarchyUpdate {
                        hierarchy: Box::new(hierarchy_json),
                    },
                ));

                let stat = *capture_stats.lock().unwrap();
                let lagged = relay_lagged_events.load(Ordering::Relaxed);
                let unparseable = unparseable_frames.load(Ordering::Relaxed);
                let mut stats_json = build_capture_stats_json(
                    stat,
                    lagged,
                    unparseable,
                    total_flows_observed,
                    capacity_evictions,
                    idle_evictions,
                    observed_name_evictions,
                );
                stats_json.replay_waiting = io_shared.replay_waiting();
                stats_json.tcp_sample_cost = tcp_sample_cost;
                if provenance_on {
                    wire::label_capture_stats(
                        &mut stats_json,
                        stat.is_some(),
                        wire::IF_DROPPED_REPORTED,
                    );
                }
                state.push(wire::encode_event(&wire::AgentEvent::CaptureStats {
                    stats: stats_json,
                }));

                // JAM-18: closed IO-graph buckets since the last tick, as
                // bounded io_buckets lines. Loss deltas ride on the first
                // line; they are only consumed when a line is sent, so no
                // loss is ever reported against nothing.
                let mut io_pieces = std::mem::take(&mut io_carry);
                while io_pieces.len() < capture_agent::io_series::PIECE_CHANNEL_CAPACITY {
                    match io_piece_rx.try_recv() {
                        Ok(piece) => io_pieces.push(piece),
                        Err(_) => break,
                    }
                }
                if !io_pieces.is_empty() {
                    // Process-wide totals, not the current handle's own
                    // counters, which restart on every handle replacement.
                    let kernel = io_kernel_drops_total.load(Ordering::Relaxed);
                    let iface = io_if_drops_total.load(Ordering::Relaxed);
                    let loss = wire::IoLossJson {
                        kernel_dropped: kernel.saturating_sub(io_reported.0),
                        if_dropped: iface.saturating_sub(io_reported.1),
                        unparseable: unparseable.saturating_sub(io_reported.2),
                        evaluation_skipped: io_loss.evaluation_skipped.swap(0, Ordering::Relaxed),
                        field_provenance: None,
                    };
                    io_reported = (kernel, iface, unparseable);
                    let (lines, rest) = capture_agent::io_series::build_lines(
                        io_shared.epoch(),
                        io_pieces,
                        loss,
                        io_loss.take_backlog(),
                        provenance_on,
                    );
                    io_carry = rest;
                    for line in lines {
                        let _ = tx.send(line);
                    }
                }

                // System/throughput stats (issue #64) — reuses `stat.received`
                // above as this event's total_packets_captured rather than a
                // separate counter, and this tick's actual elapsed wall time
                // (not assumed to be exactly 1s) as the rate denominator, so
                // a delayed tick still reports an honest, not inflated, rate.
                let tick_elapsed = prev_tick_at.elapsed().as_secs_f64();
                // Advance the wall-clock baseline for the next rate sample.
                prev_tick_at = Instant::now();
                let rx_bytes_now = total_rx_bytes.load(Ordering::Relaxed);
                let tx_bytes_now = total_tx_bytes.load(Ordering::Relaxed);
                let rx_packets_now = total_rx_packets.load(Ordering::Relaxed);
                let tx_packets_now = total_tx_packets.load(Ordering::Relaxed);
                let total_packets_captured = stat.map(|s| s.received).unwrap_or(0);
                let (current_name, current_ip) = current_interface.lock().unwrap().clone();
                let system_stats_json = build_system_stats_json(
                    &hostname,
                    &current_name,
                    &current_ip,
                    rx_bytes_now.saturating_sub(prev_rx_bytes),
                    tx_bytes_now.saturating_sub(prev_tx_bytes),
                    rx_packets_now.saturating_sub(prev_rx_packets),
                    tx_packets_now.saturating_sub(prev_tx_packets),
                    tick_elapsed,
                    total_packets_captured,
                );
                prev_rx_bytes = rx_bytes_now;
                prev_tx_bytes = tx_bytes_now;
                prev_rx_packets = rx_packets_now;
                prev_tx_packets = tx_packets_now;
                state.push(wire::encode_event(&wire::AgentEvent::SystemStats {
                    stats: system_stats_json,
                }));

                // KAN-314: capture_config (issue #68) is no longer sent per
                // tick. A tick built before a filter change but written
                // after it would put the old filter back, so it's sent on
                // change, and by `serve_connection` on connect and after
                // lag.

                // Capture-to-file status (epic #55, JAM-132/GitHub #70) —
                // same "sent every tick, always current" pattern as
                // capture_stats/capture_config above, so a client that just
                // (re)connected sees the current state immediately.
                let capture_file_status = wire::CaptureFileStatusJson {
                    writing: writer_active.load(Ordering::Relaxed),
                    path: writer_path.lock().unwrap().clone(),
                    bytes_written: writer_bytes_written.load(Ordering::Relaxed),
                    ring_file: *writer_ring_file.lock().unwrap(),
                    ring_total: None,
                    autostop_reason: writer_autostop_reason.lock().unwrap().clone(),
                    backpressure_drops: writer_backpressure_drops.load(Ordering::Relaxed),
                };
                state.push(wire::encode_event(&wire::AgentEvent::CaptureFileStatus {
                    status: capture_file_status,
                }));

                // Agent mode/direction-attribution status (issue #73/
                // JAM-133) — same "sent every tick, always current" pattern
                // as capture_stats/capture_config/capture_file_status
                // above. `interface` reuses `current_name` (just computed
                // for system_stats) rather than the frozen startup value,
                // so a runtime interface switch (issue #69) is reflected
                // here too, not only in system_stats.
                let agent_status = wire::AgentStatusJson {
                    interface: current_name.clone(),
                    capturing: !paused.load(Ordering::Relaxed),
                    mode: mode.to_string(),
                    replay_source: replay_source.clone(),
                    direction_attribution_unavailable,
                };
                state.push(wire::encode_event(&wire::AgentEvent::AgentStatus {
                    status: agent_status,
                }));

                // KAN-131: the rollups go last, as before. Released first, so
                // publishing holds no lock longer.
                drop(decrypt_state);
                drop(keylog_watcher);
                drop(processes);
                state.push(endpoint_rollup);
                state.push(conversation_rollup);
                // KAN-314: one framed tick, replacing any a slow client
                // hasn't started yet.
                state_tx.send_replace(Some(Arc::new(frame_tick(
                    tick,
                    interface_epoch,
                    wall_clock_ms(),
                    state,
                ))));
            }
        });
    }

    let listener = TcpListener::bind("127.0.0.1:9990").await?;
    let credential_location = std::env::var_os("AGENT_TOKEN_FILE")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .map(|home| PathBuf::from(home).join(".network-monitor/agent-control-token"))
        });
    let credential_error = |e: std::io::Error| {
        std::io::Error::new(e.kind(), format!(
        "agent credential publication failed at {}: check ownership, permissions and symlinks",
        credential_location.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "unresolved HOME/AGENT_TOKEN_FILE".into())
    ))
    };
    let credential_path = CredentialPath::from_env().map_err(credential_error)?;
    let credential = Arc::new(
        PublishedCredential::publish(&credential_path, AgentToken::generate()?)
            .map_err(credential_error)?,
    );
    let admission = Arc::new(Admission::new());
    // KAN-447: the read-only feed credential, behind AGENT_FEED_CREDENTIAL=1.
    let agent_start_ms = wall_clock_ms();
    let feed_credential = publish_feed_credential();
    println!("capture-agent: listening on 127.0.0.1:9990");

    loop {
        let (socket, _addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                eprintln!("capture-agent: accept error (continuing): {e}");
                continue;
            }
        };
        let pending = match admission.try_pending() {
            Ok(permit) => permit,
            Err(_) => continue,
        };
        let admission = admission.clone();
        let credential = credential.clone();
        let feed_credential = feed_credential.clone();
        let paused = paused.clone();
        let keylog_watcher = keylog_watcher.clone();
        let decrypt_state = decrypt_state.clone();
        let trace_tx = tx.clone();
        let state_tx = state_tx.clone();
        let relay_lagged_events = relay_lagged_events.clone();
        let capture_config_tx = capture_config_tx.clone();
        let writer_tx = writer_tx.clone();
        let writer_active = writer_active.clone();
        let writer_stop_pending = writer_stop_pending.clone();
        let capture_config_state = capture_config_state.clone();
        let current_interface = current_interface.clone();
        let current_link_type = current_link_type.clone();
        let hostname = hostname.clone();
        let io_shared = io_shared.clone();
        let flow_table = flow_table.clone();
        let follow_store = follow_store.clone();
        let measurements = measurements.clone();
        let scanning = scanning.clone();
        let security = security.clone();
        tokio::spawn(async move {
            let auth_deadline = tokio::time::Instant::now() + control_auth::AUTH_TIMEOUT;
            let (read_half, mut write_half) = socket.into_split();
            let mut reader = BufReader::new(read_half);
            let role = match control_auth::verify_peer(
                &mut reader,
                credential.token(),
                feed_credential.as_deref().map(PublishedCredential::token),
            )
            .await
            {
                Ok(role) => role,
                Err(_) => return,
            };
            if let control_auth::AuthRole::FeedHello(client_nonce) = role {
                // verify_peer answers FeedHello only when there is a feed credential.
                let Some(feed) = feed_credential.as_deref() else {
                    return;
                };
                if control_auth::complete_feed(
                    &mut reader,
                    &mut write_half,
                    feed.token(),
                    &client_nonce,
                    auth_deadline,
                )
                .await
                .is_err()
                {
                    return;
                }
                let Ok(_authenticated) = admission.try_authenticated() else {
                    return;
                };
                let Ok(_feed) = admission.try_feed() else {
                    return;
                };
                if control_auth::write_feed_ack(&mut write_half, agent_start_ms)
                    .await
                    .is_err()
                {
                    return;
                }
                drop(pending);
                let shared = feed_connection::FeedShared {
                    state_tx,
                    trace_tx,
                    relay_lagged_events,
                    capture_config_state,
                    provenance: provenance_on,
                };
                feed_connection::serve_feed(reader, write_half, &shared).await;
                return;
            }
            let _authenticated = match admission.try_authenticated() {
                Ok(permit) => permit,
                Err(_) => return,
            };
            if control_auth::write_ack(&mut write_half).await.is_err() {
                return;
            }
            drop(pending);
            let shared = ConnectionShared {
                paused,
                keylog_watcher,
                decrypt_state,
                trace_tx,
                state_tx,
                relay_lagged_events,
                capture_config_tx,
                writer_tx,
                writer_active,
                writer_stop_pending,
                capture_config_state,
                current_interface,
                current_link_type,
                hostname,
                io_shared,
                flow_table,
                follow_store,
                relay_port: follow_ports.map(|ports| ports.relay),
                measurements,
                scanning,
                security,
                provenance: provenance_on,
                #[cfg(test)]
                observe_stream_wipe: None,
            };
            serve_connection(reader, write_half, &shared).await;
        });
    }
}

/// KAN-447: publishes the feed credential when `AGENT_FEED_CREDENTIAL=1`. Any
/// failure is one stderr line (path and reason, never the token) and the agent
/// runs on without it: the feed never stops capture.
fn publish_feed_credential() -> Option<Arc<PublishedCredential>> {
    if std::env::var("AGENT_FEED_CREDENTIAL").as_deref() != Ok("1") {
        return None;
    }
    let root = std::env::var_os("NETMON_QUERY_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(control_auth::DEFAULT_QUERY_ROOT));
    let shown = root.join("feed").join("agent-feed-token");
    let group = std::env::var("NETMON_QUERY_GROUP").unwrap_or_else(|_| "netmon-query".into());
    let published = control_auth::feed_credential_path_in(&root).and_then(|path| {
        let gid = control_auth::group_gid(&group)?;
        PublishedCredential::publish_with(
            &path,
            AgentToken::generate()?,
            &control_auth::CredentialPolicy::feed(gid),
        )
    });
    match published {
        Ok(credential) => Some(Arc::new(credential)),
        Err(e) => {
            eprintln!(
                "capture-agent: feed credential unavailable at {}: {:?}; continuing without it",
                shown.display(),
                e.kind()
            );
            None
        }
    }
}

/// KAN-314: one tick's state events, framed by `tick_begin`/`tick_end`,
/// encoded once and shared by every client. Each is a whole replaceable
/// snapshot (spec §1), so a slow client may skip ticks but never gets part
/// of one.
pub(crate) struct TickState {
    pub tick: u64,
    pub lines: Vec<String>,
}

/// KAN-314: the latest published tick. A client still writing an older tick
/// holds it by `Arc`, so the agent keeps at most two per client.
type TickSlot = watch::Sender<Option<Arc<TickState>>>;

/// KAN-314: at most this many stream lines go out between two state lines,
/// so a constant stream (packets, findings) can't hold a tick back.
const MAX_STREAM_LINES_BETWEEN_STATE_LINES: usize = 64;

/// KAN-314: a client's `delivery_status` goes out at most this often, and
/// only when a count changed.
const DELIVERY_STATUS_INTERVAL: Duration = Duration::from_secs(1);

fn frame_tick(
    tick: u64,
    interface_epoch: u64,
    agent_time_ms: u64,
    state_lines: Vec<String>,
) -> TickState {
    let mut lines = Vec::with_capacity(state_lines.len() + 2);
    lines.push(wire::encode_event(&wire::AgentEvent::TickBegin {
        tick,
        interface_epoch,
        agent_time_ms,
    }));
    lines.extend(state_lines);
    lines.push(wire::encode_event(&wire::AgentEvent::TickEnd { tick }));
    TickState { tick, lines }
}

/// KAN-403/414: an hourly prune: the scan store and audit log (with the
/// retention of the policy in force at each run), or the security findings
/// store. The first tick is skipped: opening each store already pruned.
/// Each run goes to the blocking pool, since it rewrites files.
fn spawn_prune(
    prune: Arc<dyn Fn(u64) + Send + Sync>,
    period: Duration,
    now_ms: impl Fn() -> u64 + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            interval.tick().await;
            let prune = prune.clone();
            let now = now_ms();
            if let Err(e) = tokio::task::spawn_blocking(move || prune(now)).await {
                eprintln!("capture-agent: prune task failed: {e}");
            }
        }
    })
}

/// How often the scan and security stores are pruned (KAN-403, KAN-414).
const PRUNE_PERIOD: Duration = Duration::from_secs(3600);

fn wall_clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// What one relay connection's task shares with the rest of the agent.
struct ConnectionShared {
    paused: Arc<AtomicBool>,
    keylog_watcher: Arc<Mutex<KeyLogWatcher>>,
    decrypt_state: Arc<Mutex<DecryptState>>,
    trace_tx: broadcast::Sender<String>,
    /// KAN-314: the latest tick's state lines, written in the gaps between
    /// stream events.
    state_tx: TickSlot,
    relay_lagged_events: Arc<AtomicU64>,
    capture_config_tx: mpsc::Sender<CaptureConfigRequest>,
    writer_tx: mpsc::SyncSender<WriterCommand>,
    writer_active: Arc<AtomicBool>,
    /// KAN-287: a Stop has been requested and the writer hasn't processed it yet.
    writer_stop_pending: Arc<AtomicBool>,
    capture_config_state: Arc<Mutex<wire::CaptureConfigJson>>,
    current_interface: Arc<Mutex<(String, String)>>,
    current_link_type: Arc<Mutex<parse::LinkType>>,
    hostname: String,
    io_shared: Arc<capture_agent::io_series::IoSeriesShared>,
    flow_table: Arc<Mutex<FlowTable>>,
    /// KAN-110: `None` unless the agent started with `FOLLOW_STREAM=1`.
    follow_store: Option<Arc<Mutex<follow::FollowStore>>>,
    /// The relay port live capture excludes (plan P2's comparison).
    relay_port: Option<u16>,
    /// KAN-226: `None` unless the agent started with `MEASUREMENTS=1`.
    measurements: Option<Arc<capture_agent::measurement::dispatch::Dispatcher>>,
    /// KAN-402: `None` unless the agent started with `ACTIVE_SCAN=1`.
    scanning: Option<capture_agent::scan::ScanContext>,
    /// KAN-414: `None` unless the agent started with `SECURITY_FINDINGS=1`.
    security: Option<Arc<capture_agent::security::dispatch::SecurityFindings>>,
    /// KAN-215: `PROVENANCE=1`, read once at startup.
    provenance: bool,
    #[cfg(test)]
    observe_stream_wipe: Option<Box<StreamWipeObserver>>,
}

#[cfg(test)]
type StreamWipeObserver = dyn Fn(&[u8]) + Send + Sync;

/// Wipes a connection's reusable reply buffer when a reply goes out of scope,
/// including if the connection task is cancelled during a pending write.
struct StreamReply<'a> {
    bytes: &'a mut zeroize::Zeroizing<Vec<u8>>,
    #[cfg(test)]
    observe_wipe: Option<&'a StreamWipeObserver>,
}

impl Drop for StreamReply<'_> {
    fn drop(&mut self) {
        follow_response::release_output(self.bytes, |_bytes| {
            #[cfg(test)]
            if let Some(observe) = self.observe_wipe {
                observe(_bytes);
            }
        });
    }
}

/// KAN-314: writes the current capture filter and snap length (issue #68) to
/// one client, on connect and after it lagged.
async fn write_capture_config<W>(
    write_half: &mut W,
    capture_config_state: &Mutex<wire::CaptureConfigJson>,
) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let config = capture_config_state.lock().unwrap().clone();
    let line = wire::encode_event(&wire::AgentEvent::CaptureConfig { config });
    write_half.write_all(line.as_bytes()).await
}

/// KAN-314: makes `state` the tick being written, counting any ticks
/// between it and the last one written as skipped.
fn adopt_tick(
    state: Arc<TickState>,
    last_written_tick: u64,
    ticks_skipped: &mut u64,
) -> Option<(Arc<TickState>, usize)> {
    if last_written_tick > 0 {
        *ticks_skipped += state.tick.saturating_sub(last_written_tick + 1);
    }
    Some((state, 0))
}

/// One authenticated relay connection: the IO-series bootstrap, then
/// control lines in and broadcast events out until either side closes.
/// Generic over its reader and writer so tests can drive it through
/// `tokio::io::duplex` (KAN-129 plan A2).
async fn serve_connection<R, W>(reader: R, mut write_half: W, shared: &ConnectionShared)
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let ConnectionShared {
        paused,
        keylog_watcher,
        decrypt_state,
        trace_tx,
        state_tx,
        relay_lagged_events,
        capture_config_tx,
        writer_tx,
        writer_active,
        writer_stop_pending,
        capture_config_state,
        current_interface,
        current_link_type,
        hostname,
        io_shared,
        flow_table,
        follow_store,
        relay_port,
        measurements,
        scanning,
        security,
        provenance,
        #[cfg(test)]
        observe_stream_wipe,
    } = shared;
    let mut rx = trace_tx.subscribe();
    // KAN-314: the newest tick is picked up whenever no tick is being
    // written; `state_rx.changed()` fires only for ticks published after
    // the one already seen here.
    let mut state_rx = state_tx.subscribe();
    let mut current: Option<(Arc<TickState>, usize)> =
        state_rx.borrow_and_update().clone().map(|state| (state, 0));
    let mut last_written_tick = 0u64;
    let mut stream_since_state = 0usize;
    // This client's own losses, cumulative since it connected.
    let since_ms = wall_clock_ms();
    let mut ticks_skipped = 0u64;
    let mut stream_dropped = 0u64;
    // KAN-414: findings missed since this connection opened (the agent's
    // counter minus its value now), only with SECURITY_FINDINGS=1.
    let security_base = security.as_ref().map(|s| s.dropped());
    let security_dropped = || {
        security
            .as_ref()
            .zip(security_base)
            .map(|(s, base)| s.dropped().saturating_sub(base))
    };
    let mut reported = (0u64, 0u64, security_dropped());
    let mut status_timer = tokio::time::interval(DELIVERY_STATUS_INTERVAL);
    status_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // JAM-18: tell this (re)connected relay the current IO-graph
    // series set directly, rather than broadcasting it to everyone.
    let bootstrap = wire::encode_event(&wire::AgentEvent::IoSeriesStatus {
        status: Box::new(io_shared.status()),
    });
    if write_half.write_all(bootstrap.as_bytes()).await.is_err() {
        return;
    }
    // KAN-314: the capture filter and snap length, which no tick carries.
    if write_capture_config(&mut write_half, capture_config_state)
        .await
        .is_err()
    {
        return;
    }
    // KAN-110 Task 3a: lines are capped before the buffer grows.
    let mut reader = capture_agent::control_line::ControlLines::new(reader);
    // KAN-110 Task 3c-2: one zeroizing 192 KiB reply buffer, allocated on
    // this connection's first get_stream and zeroized when it drops.
    let mut stream_output: Option<zeroize::Zeroizing<Vec<u8>>> = None;
    // KAN-226: this connection's start budget (8 per second).
    let mut measurement_starts = capture_agent::measurement::dispatch::StartLimiter::new();
    // KAN-414: this connection's security control budget (8 per second),
    // shared with the blocking task that runs each control.
    let security_limiter = Arc::new(std::sync::Mutex::new(
        capture_agent::measurement::dispatch::StartLimiter::new(),
    ));
    // KAN-402: with ACTIVE_SCAN=1, this connection's scan policy status, and
    // a worker that runs its scan controls off this loop (a hostname target
    // blocks on DNS). Replies come back through `scan_replies`.
    let (scan_reply_tx, mut scan_replies) =
        tokio::sync::mpsc::channel(capture_agent::scan::worker::QUEUE);
    let scan_queue = match scanning {
        Some(ctx) => {
            let status = wire::encode_event(&ctx.scanner.status_event());
            if write_half.write_all(status.as_bytes()).await.is_err() {
                return;
            }
            Some(capture_agent::scan::worker::spawn(
                ctx.clone(),
                scan_reply_tx,
                wall_clock_ms,
            ))
        }
        None => {
            drop(scan_reply_tx);
            None
        }
    };

    loop {
        // KAN-314: a waiting tick is picked up here, not only when the
        // select finds nothing else to do: a constant stream would
        // otherwise keep it from ever starting.
        if current.is_none() && state_rx.has_changed().unwrap_or(false) {
            if let Some(state) = state_rx.borrow_and_update().clone() {
                current = adopt_tick(state, last_written_tick, &mut ticks_skipped);
            }
        }
        // KAN-314: every write happens in a branch body, never as a select
        // future, so a line is always written whole: a body runs to
        // completion. The select only picks which line goes next.
        tokio::select! {
            biased;
            line = reader.next_line() => {
                match line {
                    Ok(capture_agent::control_line::ControlRead::TooLong) => {
                        eprintln!(
                            "capture-agent: closing control connection: line over {} bytes",
                            capture_agent::control_line::MAX_CONTROL_LINE_BYTES
                        );
                        break;
                    }
                    Ok(capture_agent::control_line::ControlRead::NotUtf8) => {
                        eprintln!("capture-agent: closing control connection: line is not UTF-8");
                        break;
                    }
                    Ok(capture_agent::control_line::ControlRead::Line(text)) => {
                        let message = match wire::classify_control_line(&text) {
                            wire::ControlLine::Message(message) => Some(message),
                            wire::ControlLine::Ignored => None,
                            wire::ControlLine::NotJson => {
                                // Not this protocol — most likely a
                                // browser's cross-protocol POST
                                // (JAM-175). Close before reading
                                // its body, whose JSON lines would
                                // otherwise each run as a control.
                                eprintln!("capture-agent: closing control connection: non-JSON line received");
                                break;
                            }
                        };
                        match message {
                            Some(wire::ControlMessage::Pause) => paused.store(true, Ordering::Relaxed),
                            Some(wire::ControlMessage::Resume) => paused.store(false, Ordering::Relaxed),
                            Some(wire::ControlMessage::RegisterDecryptEligible { pid, keylog_path }) => {
                                keylog_watcher.lock().unwrap().register_eligible_pid(pid, PathBuf::from(keylog_path));
                            }
                            Some(wire::ControlMessage::UnregisterDecryptEligible { pid }) => {
                                keylog_watcher.lock().unwrap().unregister_pid(pid);
                                decrypt_state.lock().unwrap().retain(|_, connection| connection.pid != pid);
                            }
                            Some(wire::ControlMessage::TraceRoute { target_ip }) if measurements.is_some() => {
                                // KAN-226, `MEASUREMENTS=1`: the trace is a
                                // traceroute session (validation, queue,
                                // limits); its `traceroute_hop` events carry
                                // `sessionId` and come from its samples. A
                                // refused trace reports `measurement_state`
                                // to every client; only a rate-limit refusal
                                // is a reply to this connection.
                                let started = capture_agent::measurement::trace_route::start(
                                    measurements.as_deref().expect("checked by the guard"),
                                    &mut measurement_starts,
                                    target_ip,
                                    std::time::Instant::now(),
                                    trace_tx.clone(),
                                );
                                if let Err(reply) = started {
                                    if write_half.write_all(wire::encode_event(&reply).as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(wire::ControlMessage::TraceRoute { target_ip }) => {
                                // Traceroute is on-demand only (never
                                // automatic) and bounded (hop
                                // ceiling/timeouts enforced inside
                                // traceroute::run_traceroute) — spawn
                                // it on its own task so a trace (up
                                // to 45s) never blocks this
                                // connection's control-message read
                                // loop or its event forwarding.
                                let tx = trace_tx.clone();
                                tokio::spawn(async move {
                                    let result = capture_agent::traceroute::run_traceroute(&target_ip, |hop| {
                                        let _ = tx.send(capture_agent::measurement::trace_route::traceroute_hop_line(
                                            &target_ip,
                                            hop,
                                            None,
                                            capture_agent::model::provenance::enabled_from_env(),
                                        ));
                                    })
                                    .await;
                                    if let Err(e) = result {
                                        eprintln!("capture-agent: traceroute to {target_ip} failed: {e}");
                                    }
                                });
                            }
                            Some(wire::ControlMessage::SetCaptureFilter { filter }) => {
                                // Actually applying this needs the
                                // live `pcap::Capture` handle, which
                                // only ever lives on the capture
                                // thread — queue it there rather
                                // than touch `cap` from this async
                                // task (see CaptureConfigRequest).
                                let _ = capture_config_tx.send(CaptureConfigRequest::SetFilter(filter));
                            }
                            Some(wire::ControlMessage::SetIoSeries { base_epoch, base_revision, request_id, series }) => {
                                // JAM-18: validated, compiled and
                                // compare-and-swapped under one lock;
                                // every relay sees the outcome.
                                let status = io_shared.apply(&base_epoch, base_revision, &request_id, &series);
                                let _ = trace_tx.send(wire::encode_event(&wire::AgentEvent::IoSeriesStatus {
                                    status: Box::new(status),
                                }));
                            }
                            Some(wire::ControlMessage::SetSnaplen { bytes }) => {
                                let _ = capture_config_tx.send(CaptureConfigRequest::SetSnaplen(bytes));
                            }
                            Some(wire::ControlMessage::ListInterfaces) => {
                                // Doesn't touch the open capture
                                // handle at all — just enumerates
                                // devices, so this runs directly
                                // here rather than round-tripping
                                // through the capture thread.
                                let interfaces = pcap::Device::list()
                                    .map(|devices| {
                                        devices
                                            .iter()
                                            .filter(|d| is_capturable(d))
                                            .map(|d| wire::InterfaceJson {
                                                name: d.name.clone(),
                                                addresses: local_addrs_for(d),
                                            })
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                let _ = trace_tx.send(wire::encode_event(&wire::AgentEvent::InterfaceList { interfaces }));
                            }
                            Some(wire::ControlMessage::SetInterface { name }) => {
                                // Reopening the capture handle and
                                // reassigning FlowTable's local_addrs
                                // (issue #69) both need to happen on
                                // the capture thread, same reason as
                                // SetCaptureFilter/SetSnaplen above.
                                let _ = capture_config_tx.send(CaptureConfigRequest::SwitchInterface(name));
                            }
                            Some(wire::ControlMessage::StartCaptureFile { path, ring, autostop }) => {
                                let config_error = ring
                                    .as_ref()
                                    .and_then(|r| validate_ring_config(r).err())
                                    .or_else(|| autostop.as_ref().and_then(|a| validate_autostop_config(a).err()));
                                if let Some(message) = config_error {
                                    let _ = trace_tx.send(wire::encode_event(&wire::AgentEvent::CaptureFileError { message }));
                                } else if writer_active.load(Ordering::Relaxed) {
                                    let _ = trace_tx.send(wire::encode_event(&wire::AgentEvent::CaptureFileError {
                                        message: "a capture file is already active — stop it first".to_string(),
                                    }));
                                } else if writer_stop_pending.load(Ordering::SeqCst) {
                                    // KAN-287: a Start can't overtake a Stop still
                                    // waiting for room in the writer's queue.
                                    let _ = trace_tx.send(wire::encode_event(&wire::AgentEvent::CaptureFileError {
                                        message: "the previous capture file is still closing; try again".to_string(),
                                    }));
                                } else {
                                    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                                    match validate_capture_file_path(&path, &cwd) {
                                        Ok(resolved) => {
                                            let idb = pcapng::InterfaceDescriptionBlock {
                                                interface_name: current_interface.lock().unwrap().0.clone(),
                                                link_type: *current_link_type.lock().unwrap(),
                                                snaplen: capture_config_state.lock().unwrap().snaplen,
                                            };
                                            // KAN-287: never a blocking send on this
                                            // tokio worker; a full queue is answered.
                                            let start = writer_tx.try_send(WriterCommand::Start {
                                                path: resolved,
                                                ring,
                                                autostop,
                                                idb,
                                                hostname: hostname.clone(),
                                                agent_version: env!("CARGO_PKG_VERSION").to_string(),
                                            });
                                            let refused = match start {
                                                Ok(()) => None,
                                                Err(mpsc::TrySendError::Full(_)) => Some("the capture-file writer is busy; try again"),
                                                Err(mpsc::TrySendError::Disconnected(_)) => Some("the capture-file writer has stopped"),
                                            };
                                            if let Some(message) = refused {
                                                let _ = trace_tx.send(wire::encode_event(&wire::AgentEvent::CaptureFileError {
                                                    message: message.to_string(),
                                                }));
                                            }
                                        }
                                        Err(message) => {
                                            let _ = trace_tx.send(wire::encode_event(&wire::AgentEvent::CaptureFileError { message }));
                                        }
                                    }
                                }
                            }
                            Some(wire::ControlMessage::StopCaptureFile) => {
                                // Idempotent, matching pause/resume's
                                // existing tolerance for a redundant
                                // call — the writer thread's Stop
                                // handler already no-ops when there's
                                // no writer open.
                                //
                                // KAN-287: the capture thread stops queueing
                                // packets at once, so it can't starve the
                                // Stop of queue room; the Stop itself waits
                                // for room on a blocking-pool thread, never on
                                // this tokio worker, and is never dropped.
                                // Packets queued before it are still written.
                                // Until the writer has processed it, a Start
                                // is refused (above), so ordering holds. A
                                // repeat while one is in flight sends nothing.
                                if request_writer_stop(writer_active, writer_stop_pending) {
                                    let stop_tx = writer_tx.clone();
                                    let stop_pending = writer_stop_pending.clone();
                                    tokio::task::spawn_blocking(move || {
                                        if stop_tx.send(WriterCommand::Stop).is_err() {
                                            stop_pending.store(false, Ordering::SeqCst);
                                        }
                                    });
                                }
                            }
                            Some(wire::ControlMessage::GetTcpSamples(request)) => {
                                // KAN-129 plan A2/A5: answered inline on this task and
                                // written only to this connection, never broadcast. The
                                // next control line is read only after this write
                                // returns, so a connection holds at most one unflushed
                                // reply.
                                if let Some(reply) = wire::answer_tcp_samples(flow_table, &request, wire::TCP_SAMPLES_MAX_LINE_BYTES, capture_agent::model::provenance::enabled_from_env()) {
                                    if write_half.write_all(reply.as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(wire::ControlMessage::GetStream(request)) => {
                                // KAN-110 Task 3c-2: answered inline on this task and
                                // written only to this connection, never broadcast or
                                // rate-limited. As with tcp_samples, the next control
                                // line is read only after this write returns, so a
                                // connection holds at most one unflushed reply, 192 KiB
                                // at most: inside the plan's 512 KiB / four-reply
                                // budget, so no reply ever has to be refused as busy.
                                // The store is locked only while encoding.
                                let reply = StreamReply {
                                    bytes: stream_output.get_or_insert_with(follow_response::new_output),
                                    #[cfg(test)]
                                    observe_wipe: observe_stream_wipe.as_deref(),
                                };
                                let encoded = {
                                    let mut store = follow_store.as_ref().map(|store| store.lock().unwrap());
                                    if let Some(store) = store.as_deref_mut() {
                                        store.expire_replay(Instant::now());
                                    }
                                    follow_response::encode_stream_data(store.as_deref(), &request, *relay_port, reply.bytes)
                                };
                                // The variant names a bug class only; no content.
                                if let Err(error) = encoded {
                                    eprintln!("capture-agent: stream_data reply not sent: {error:?}");
                                    continue;
                                }
                                if write_half.write_all(reply.bytes).await.is_err() {
                                    break;
                                }
                            }
                            Some(
                                message @ (wire::ControlMessage::StartMeasurement { .. }
                                | wire::ControlMessage::CancelMeasurement { .. }
                                | wire::ControlMessage::ListMeasurements { .. }
                                | wire::ControlMessage::GetMeasurement { .. }),
                            ) => {
                                // KAN-226: answered inline to this connection
                                // only, as get_tcp_samples; state changes reach
                                // every client through `trace_tx`.
                                let reply = capture_agent::measurement::dispatch::handle(
                                    measurements.as_deref(),
                                    &mut measurement_starts,
                                    message,
                                    std::time::Instant::now(),
                                );
                                if let Some(reply) = reply {
                                    let line = capture_agent::measurement::dispatch::encode_reply(
                                        measurements.as_deref(),
                                        &reply,
                                    );
                                    if write_half.write_all(line.as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(
                                message @ (wire::ControlMessage::StartScan(_)
                                | wire::ControlMessage::CancelScan { .. }
                                | wire::ControlMessage::ReloadScanPolicy
                                | wire::ControlMessage::ListScanJobs { .. }
                                | wire::ControlMessage::GetScanJob { .. }),
                            ) => {
                                // KAN-402/403: queued for this connection's scan
                                // worker; refused at once when ACTIVE_SCAN is
                                // off or the queue is full.
                                let refusal = match &scan_queue {
                                    None => capture_agent::scan::dispatch::handle_disabled(&message),
                                    Some(lanes) => lanes.queue(message),
                                };
                                if let Some(reply) = refusal {
                                    if write_half.write_all(wire::encode_event(&reply).as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(
                                message @ (wire::ControlMessage::AckSecurityFinding { .. }
                                | wire::ControlMessage::ResolveSecurityFinding { .. }
                                | wire::ControlMessage::ListSecurityFindings { .. }
                                | wire::ControlMessage::GetSecurityFinding { .. }),
                            ) => {
                                // KAN-414: refused at once when
                                // SECURITY_FINDINGS is off; otherwise run on the
                                // blocking pool, since ack and resolve write the
                                // store.
                                let reply = match security {
                                    None => capture_agent::security::dispatch::handle_disabled(&message),
                                    Some(sec) => {
                                        let sec = sec.clone();
                                        let limiter = security_limiter.clone();
                                        tokio::task::spawn_blocking(move || {
                                            let mut limiter =
                                                limiter.lock().unwrap_or_else(|e| e.into_inner());
                                            sec.handle(
                                                &mut limiter,
                                                message,
                                                std::time::Instant::now(),
                                                wall_clock_ms(),
                                            )
                                        })
                                        .await
                                        .ok()
                                        .flatten()
                                    }
                                };
                                if let Some(reply) = reply {
                                    if write_half.write_all(wire::encode_event(&reply).as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            None => {}
                        }
                    }
                    _ => break,
                }
            }
            Some(reply) = scan_replies.recv() => {
                // KAN-402: a scan worker's reply, to this connection only.
                if write_half.write_all(wire::encode_event(&reply).as_bytes()).await.is_err() {
                    break;
                }
            }
            _ = status_timer.tick() => {
                let now_reported = (ticks_skipped, stream_dropped, security_dropped());
                if now_reported != reported {
                    reported = now_reported;
                    stream_since_state += 1;
                    let status = wire::encode_event(&wire::AgentEvent::DeliveryStatus {
                        state_ticks_skipped: ticks_skipped,
                        stream_events_dropped: stream_dropped,
                        security_findings_dropped: reported.2,
                        since_ms,
                        field_provenance: provenance
                            .then(|| wire::delivery_status_provenance(reported.2.is_some())),
                    });
                    if write_half.write_all(status.as_bytes()).await.is_err() {
                        break;
                    }
                }
            }
            // Stream events first, but at most
            // MAX_STREAM_LINES_BETWEEN_STATE_LINES between two state lines.
            event = rx.recv(), if current.is_none() || stream_since_state < MAX_STREAM_LINES_BETWEEN_STATE_LINES => {
                match event {
                    Ok(line) => {
                        stream_since_state += 1;
                        if write_half.write_all(line.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        eprintln!("capture-agent: client lagged, dropped {skipped} events");
                        relay_lagged_events.fetch_add(skipped, Ordering::Relaxed);
                        stream_dropped += skipped;
                        stream_since_state += 1;
                        // A lost capture_config change is sent again here.
                        if write_capture_config(&mut write_half, capture_config_state).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = std::future::ready(()), if current.is_some() => {
                let (state, index) = current.as_mut().expect("guarded by current.is_some()");
                stream_since_state = 0;
                if write_half.write_all(state.lines[*index].as_bytes()).await.is_err() {
                    break;
                }
                *index += 1;
                if *index == state.lines.len() {
                    last_written_tick = state.tick;
                    current = None;
                }
            }
            changed = state_rx.changed(), if current.is_none() => {
                if changed.is_err() {
                    break;
                }
                if let Some(state) = state_rx.borrow_and_update().clone() {
                    current = adopt_tick(state, last_written_tick, &mut ticks_skipped);
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/fixtures/replay_capture.rs"]
mod replay_capture;
#[cfg(test)]
#[path = "../tests/fixtures/third_party_capture.rs"]
mod third_party_capture;

#[cfg(test)]
mod tests {
    use super::{
        build_capture_stats_json, build_packet_json, build_system_stats_json,
        datalink_to_link_type, emit_unanswered_findings, find_device_by_name, flow_aging_now_ms,
        is_capturable, is_meaningful_override, learnable_dns_response, looks_like_pcapng,
        malformed_frame_summary, note_capture_truncation, packet_osi_layer,
        parse_max_conversations, parse_max_endpoints, parse_max_flows,
        parse_max_observed_dns_names, parse_replay_local_addrs, parse_replay_speed,
        parse_rollup_top_n, protocol_node_to_json, reassembly_now_ms, resolve_link_type,
        validate_capture_file_path, validate_capture_filter_len, validate_interface_name_len,
        validate_snaplen, with_flow_observation, ReplayClock, ReplaySpeed, MAX_CAPTURE_FILTER_LEN,
        MAX_INTERFACE_NAME_LEN,
    };

    // KAN-287: the writer-side half of the pending-Stop rule.
    mod writer_stop_flags {
        use super::super::{request_writer_stop, set_writer_active};
        use std::sync::atomic::{AtomicBool, Ordering};

        #[test]
        fn the_writer_cannot_set_active_while_a_stop_is_pending() {
            let (active, pending) = (AtomicBool::new(false), AtomicBool::new(true));
            set_writer_active(&active, &pending, true);
            assert!(!active.load(Ordering::SeqCst));
        }

        #[test]
        fn the_writer_sets_active_when_no_stop_is_pending() {
            let (active, pending) = (AtomicBool::new(false), AtomicBool::new(false));
            set_writer_active(&active, &pending, true);
            assert!(active.load(Ordering::SeqCst));
            set_writer_active(&active, &pending, false);
            assert!(!active.load(Ordering::SeqCst));
        }

        #[test]
        fn only_the_first_stop_request_sends_until_the_writer_clears_it() {
            let (active, pending) = (AtomicBool::new(true), AtomicBool::new(false));
            assert!(request_writer_stop(&active, &pending));
            assert!(!active.load(Ordering::SeqCst));
            assert!(!request_writer_stop(&active, &pending));
            // The writer processes the Stop and clears the flag.
            pending.store(false, Ordering::SeqCst);
            assert!(request_writer_stop(&active, &pending));
        }
    }

    use capture_agent::flow::FlowTable;
    use capture_agent::l7::{DnsAnswer, L7Info};
    use capture_agent::parse::{parse_packet, LinkType, TransportProtocol};
    use capture_agent::rate_limit::PacketEventLimiter;
    use capture_agent::reassembly::StreamReassembler;
    use capture_agent::transaction::{TxnEvent, TxnProtocol, Unanswered};
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;
    use tokio::sync::broadcast;

    #[test]
    fn unanswered_finding_timestamp_uses_the_expiry_capture_time() {
        let (tx, mut rx) = broadcast::channel::<String>(1);
        let mut limiter = PacketEventLimiter::new(20, 1000);
        let seq = AtomicU64::new(0);
        emit_unanswered_findings(
            vec![Unanswered {
                protocol: TxnProtocol::Dns,
                flow_id: "flow-test".to_string(),
                request_frame_id: Some("pkt-request".to_string()),
                description: "example.test A".to_string(),
            }],
            42,
            1_700_000_123_456_789,
            &mut limiter,
            &seq,
            &tx,
            false,
            true,
        );

        let event: serde_json::Value = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
        assert_eq!(event["finding"]["timestamp"], "1700000123456");
        assert_eq!(event["finding"]["frameId"], "pkt-request");
    }

    #[test]
    fn mixed_sections_replay_with_each_packets_link_type_and_timestamp() {
        use super::{PacketSource, SourceFrame};
        let file = super::third_party_capture::mixed_sections("source");
        let (reader, _) =
            capture_agent::pcapng::Reader::new(std::fs::File::open(&file.0).unwrap()).unwrap();
        let mut source = PacketSource::ReplayPcapng(reader);
        for (index, expected_link) in [LinkType::Ethernet, LinkType::Raw, LinkType::NullLoopback]
            .into_iter()
            .enumerate()
        {
            let SourceFrame::Bytes {
                data,
                timestamp,
                original_len,
                link_type,
            } = source.next_frame()
            else {
                panic!("missing packet {index}");
            };
            assert_eq!(link_type, Some(expected_link));
            assert_eq!(
                timestamp.duration_since(std::time::UNIX_EPOCH).unwrap(),
                std::time::Duration::from_secs(index as u64 + 1)
            );
            assert_eq!(data.len(), original_len as usize);
            let parsed = capture_agent::parse::parse_packet(&data, link_type.unwrap()).unwrap();
            assert_eq!(parsed.src_ip, format!("192.0.2.{}", index + 1));
        }
        assert!(matches!(source.next_frame(), SourceFrame::Eof));
    }

    #[test]
    fn classic_raw_file_uses_native_datalink_and_decodes() {
        use super::{PacketSource, SourceFrame};
        let file = super::third_party_capture::raw_classic("source-raw");
        let cap = pcap::Capture::from_file(&file.0).unwrap();
        let link = resolve_link_type(cap.get_datalink(), "raw fixture");
        let mut source = PacketSource::ReplayClassic(cap);
        let SourceFrame::Bytes { data, .. } = source.next_frame() else {
            panic!("missing raw frame");
        };
        assert_eq!(
            capture_agent::parse::parse_packet(&data, link)
                .unwrap()
                .src_ip,
            "192.0.2.4"
        );
        assert!(matches!(source.next_frame(), SourceFrame::Eof));
    }

    #[test]
    fn malformed_replay_is_not_clean_eof() {
        use super::{PacketSource, SourceFrame};
        let file = super::replay_capture::fixture("pcapng", "malformed-tail", &[0x41; 96], 96);
        let mut bytes = std::fs::read(&file.0).unwrap();
        bytes.extend([6, 0, 0]); // partial next block header
        std::fs::write(&file.0, bytes).unwrap();
        let (reader, _) =
            capture_agent::pcapng::Reader::new(std::fs::File::open(&file.0).unwrap()).unwrap();
        let mut source = PacketSource::ReplayPcapng(reader);
        assert!(matches!(source.next_frame(), SourceFrame::Bytes { .. }));
        assert!(matches!(source.next_frame(), SourceFrame::Bytes { .. }));
        let SourceFrame::ReplayError(error) = source.next_frame() else {
            panic!("a malformed tail must surface an error");
        };
        assert!(error.contains("truncated pcapng block header"), "{error}");
    }

    #[test]
    fn both_replay_sources_preserve_lengths_and_signal_capture_truncation() {
        use super::{PacketSource, SourceFrame};
        use capture_agent::reassembly::StreamReassembler;
        for format in ["pcapng", "pcap"] {
            let file = super::replay_capture::fixture(format, "source-lengths", &[0x41; 96], 128);
            let mut source = if format == "pcapng" {
                let (reader, interface) =
                    capture_agent::pcapng::Reader::new(std::fs::File::open(&file.0).unwrap())
                        .unwrap();
                assert_eq!(interface.snaplen, 96);
                PacketSource::ReplayPcapng(reader)
            } else {
                PacketSource::ReplayClassic(pcap::Capture::from_file(&file.0).unwrap())
            };
            let mut reassembly = StreamReassembler::new();
            for _ in 0..2 {
                let SourceFrame::Bytes {
                    data, original_len, ..
                } = source.next_frame()
                else {
                    panic!("{format} did not yield the fixture frame");
                };
                assert_eq!(data, vec![0x41; 96]);
                assert_eq!(original_len, 128);
                assert!(note_capture_truncation(
                    data.len(),
                    original_len,
                    0,
                    &mut reassembly
                ));
            }
            assert_eq!(
                reassembly.frames_cut_at_snaplen(),
                2,
                "{format}: count each cut even after the warning latch"
            );
            assert!(matches!(source.next_frame(), SourceFrame::Eof));
        }
    }

    #[test]
    fn capture_length_metadata_reattributes_a_tcp_gap_without_snaplen_guessing() {
        use capture_agent::reassembly::{ReassemblyStatus, StreamReassembler};
        // These pairs cover a true cut, a complete packet exactly at the
        // default snaplen, and inconsistent metadata (not proof of a cut).
        for (captured, original, expected_cuts, expected_status) in [
            (96, 128, 1, ReassemblyStatus::IncompleteTruncatedAtCapture),
            (65535, 65535, 0, ReassemblyStatus::IncompleteMissingFrames),
            (96, 64, 0, ReassemblyStatus::IncompleteMissingFrames),
            (0, 128, 1, ReassemblyStatus::IncompleteTruncatedAtCapture),
        ] {
            let mut reassembly = StreamReassembler::new();
            assert_eq!(
                note_capture_truncation(captured, original, 0, &mut reassembly),
                expected_cuts != 0
            );
            assert_eq!(reassembly.frames_cut_at_snaplen(), expected_cuts);
            let mut raw = Vec::new();
            etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64)
                .tcp(51000, 80, 100, 65535)
                .write(&mut raw, b"GET ")
                .unwrap();
            let first = capture_agent::parse::parse_packet(&raw, LinkType::Raw).unwrap();
            let key = super::build_flow_key(&first, &["192.0.2.1".to_string()]).unwrap();
            reassembly.sniff(&first, Some((&key, true)), 0);
            raw.clear();
            etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64)
                .tcp(51000, 80, 400, 65535)
                .write(&mut raw, b"HTTP/1.1\r\n")
                .unwrap();
            let far = capture_agent::parse::parse_packet(&raw, LinkType::Raw).unwrap();
            assert_eq!(
                reassembly.sniff(&far, Some((&key, true)), 1).status,
                Some(expected_status)
            );
        }
    }

    fn fake_device(name: &str) -> pcap::Device {
        pcap::Device {
            name: name.to_string(),
            desc: None,
            addresses: vec![],
            flags: pcap::DeviceFlags::empty(),
        }
    }

    #[test]
    fn packet_osi_layer_reports_transport_only_and_network_only_packets() {
        assert_eq!(packet_osi_layer(TransportProtocol::Tcp, &L7Info::None), 4);
        assert_eq!(packet_osi_layer(TransportProtocol::Udp, &L7Info::None), 4);
        assert_eq!(packet_osi_layer(TransportProtocol::Icmp, &L7Info::None), 3);
        assert_eq!(packet_osi_layer(TransportProtocol::Other, &L7Info::None), 3);
    }

    #[test]
    fn packet_osi_layer_reports_application_layer_for_recognized_protocols() {
        assert_eq!(
            packet_osi_layer(
                TransportProtocol::Tcp,
                &L7Info::Http {
                    method: "GET".into(),
                    path: "/".into()
                }
            ),
            7
        );
        assert_eq!(
            packet_osi_layer(
                TransportProtocol::Tcp,
                &L7Info::HttpResponse {
                    status: "200".into(),
                    reason: None,
                    content_type: None,
                    content_length: None,
                }
            ),
            7
        );
        assert_eq!(
            packet_osi_layer(
                TransportProtocol::Udp,
                &L7Info::Dns {
                    query_name: "example.com".into(),
                    id: 1,
                    qtype: 1
                }
            ),
            7
        );
        assert_eq!(
            packet_osi_layer(
                TransportProtocol::Tcp,
                &L7Info::TlsClientHello {
                    sni: "example.com".into(),
                    ja3: None,
                    ja3_label: None,
                    client_random: None,
                    sni_offset: 0,
                    sni_len: 11,
                },
            ),
            7
        );
    }

    fn fragment_ethernet_ipv4(template: &[u8], payload: &[u8], offset: u16, more: bool) -> Vec<u8> {
        let mut fragment = template[..34].to_vec();
        fragment[16..18].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        let fragment_offset = offset | if more { 0x2000 } else { 0 };
        fragment[20..22].copy_from_slice(&fragment_offset.to_be_bytes());
        fragment[24..26].fill(0);
        let ip_header = etherparse::Ipv4HeaderSlice::from_slice(&fragment[14..34])
            .unwrap()
            .to_header();
        fragment[24..26].copy_from_slice(&ip_header.calc_header_checksum().to_be_bytes());
        fragment.extend_from_slice(payload);
        fragment
    }

    #[test]
    fn fragment_completing_packet_event_uses_its_physical_network_layer() {
        let mut dns = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // standard query
            0x00, 0x01, // one question
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // no answer/authority/additional records
        ];
        dns.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00,
            0x01, // A
            0x00, 0x01, // IN
        ]);
        let mut datagram = Vec::new();
        etherparse::PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
            .ipv4([192, 0, 2, 1], [198, 51, 100, 53], 64)
            .udp(53000, 53)
            .write(&mut datagram, &dns)
            .unwrap();
        let ip_payload = &datagram[34..];
        let (first_payload, last_payload) = ip_payload.split_at(16);
        let first = fragment_ethernet_ipv4(&datagram, first_payload, 0, true);
        let last = fragment_ethernet_ipv4(&datagram, last_payload, 2, false);
        let first = parse_packet(&first, LinkType::Ethernet).expect("first fragment parses");
        let completing = parse_packet(&last, LinkType::Ethernet).expect("last fragment parses");

        assert_eq!(completing.protocol, TransportProtocol::Other);
        assert_eq!(completing.src_port, None);
        assert_eq!(completing.dst_port, None);

        let mut reassembly = StreamReassembler::new();
        let first_outcome = reassembly.sniff(&first, None, 0);
        assert!(matches!(first_outcome.info, L7Info::None));
        let completed = reassembly.sniff(&completing, None, 1);
        assert!(matches!(
            completed.info,
            L7Info::Dns { ref query_name, .. } if query_name == "example.com"
        ));
        assert!(completed.reassembled_packet.is_some());

        let packet = build_packet_json(
            super::PacketEventMetadata {
                id: "pkt-fragment-completing".to_string(),
                epoch_ms: 1_700_000_000_000,
                relative_time_ms: 1,
            },
            &completing,
            &completed.info,
            LinkType::Ethernet,
            completed.status.is_some(),
            &TxnEvent::None,
            false,
        );
        assert_eq!(packet.layer, 3);
        assert_eq!(packet.protocol, "OTHER");
        assert_eq!(packet.src, "192.0.2.1:0");
        assert_eq!(packet.dst, "198.51.100.53:0");
        assert!(
            packet
                .fields
                .iter()
                .all(|field| !field.path.starts_with("dns.")),
            "reassembled DNS fields must not be attached to the physical fragment event"
        );
    }

    #[test]
    fn find_device_by_name_returns_the_matching_device() {
        let devices = vec![fake_device("lo0"), fake_device("en0"), fake_device("utun8")];
        let found = find_device_by_name(&devices, "en0");
        assert_eq!(found.map(|d| d.name.as_str()), Some("en0"));
    }

    #[test]
    fn find_device_by_name_returns_none_for_an_unknown_name() {
        let devices = vec![fake_device("lo0"), fake_device("en0")];
        assert!(find_device_by_name(&devices, "en99").is_none());
    }

    #[test]
    fn find_device_by_name_returns_none_for_an_empty_list() {
        let devices: Vec<pcap::Device> = vec![];
        assert!(find_device_by_name(&devices, "en0").is_none());
    }

    fn fake_device_with_addr(name: &str) -> pcap::Device {
        pcap::Device {
            name: name.to_string(),
            desc: None,
            addresses: vec![pcap::Address {
                addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 100)),
                netmask: None,
                broadcast_addr: None,
                dst_addr: None,
            }],
            flags: pcap::DeviceFlags::empty(),
        }
    }

    #[test]
    fn device_has_addresses_is_true_for_a_device_with_an_assigned_address() {
        assert!(is_capturable(&fake_device_with_addr("en0")));
    }

    #[test]
    fn device_has_addresses_is_false_for_an_addressless_device() {
        // A name-matching but addressless interface (e.g. a VPN adapter
        // that exists but isn't connected, or an unused bridge) would
        // otherwise be accepted by CAPTURE_INTERFACE and then silently
        // capture nothing: FlowTable::is_local (flow.rs) checks membership
        // in exactly this addresses list, so every packet's key_for()
        // would return None and observe() would no-op forever, with no
        // error — reproducing the exact bug this override exists to fix.
        assert!(!is_capturable(&fake_device("utun9")));
    }

    #[test]
    fn resolve_link_type_maps_ethernet() {
        assert_eq!(
            resolve_link_type(pcap::Linktype::ETHERNET, "en0"),
            LinkType::Ethernet
        );
    }

    #[test]
    fn resolve_link_type_maps_null_and_loop_to_null_loopback() {
        assert_eq!(
            resolve_link_type(pcap::Linktype::NULL, "lo0"),
            LinkType::NullLoopback
        );
        assert_eq!(
            resolve_link_type(pcap::Linktype::LOOP, "lo0"),
            LinkType::NullLoopback
        );
    }

    #[test]
    fn datalink_to_link_type_uses_libpcap_raw_dlt_identity() {
        // LINKTYPE_RAW in a file is 101, but libpcap exposes native DLT_RAW.
        let native = pcap::Linktype::from_name("RAW").unwrap();
        assert_eq!(datalink_to_link_type(native), Some(LinkType::Raw));
    }

    #[test]
    fn resolve_link_type_maps_raw() {
        assert_eq!(
            resolve_link_type(pcap::Linktype::RAW, "tun0"),
            LinkType::Raw
        );
    }

    #[test]
    #[should_panic(expected = "utun8")]
    fn resolve_link_type_panics_loudly_naming_the_interface_for_an_unsupported_link_type() {
        // Never silently drop every frame from a link type this parser
        // can't decode (see issue #63) — fail at startup instead, naming
        // the interface so the failure is immediately diagnosable.
        resolve_link_type(pcap::Linktype(113), "utun8"); // DLT_LINUX_SLL
    }

    #[test]
    fn malformed_frame_summary_names_the_link_type_and_byte_length_only() {
        // JAM-12 "annotate, never conclude": states what was observed, not
        // a guess about why parsing failed.
        let summary = malformed_frame_summary(LinkType::Ethernet, 58);
        assert_eq!(summary, "58-byte frame did not decode as Ethernet framing");
        assert!(!summary.to_lowercase().contains("attack"));
        assert!(!summary.to_lowercase().contains("malicious"));
        assert!(!summary.to_lowercase().contains("suspicious"));
    }

    #[test]
    fn malformed_frame_summary_reflects_each_link_type() {
        assert!(malformed_frame_summary(LinkType::NullLoopback, 4).contains("NullLoopback"));
        assert!(malformed_frame_summary(LinkType::Raw, 20).contains("Raw"));
    }

    #[test]
    fn datalink_to_link_type_maps_the_three_supported_datalinks() {
        assert_eq!(
            datalink_to_link_type(pcap::Linktype::ETHERNET),
            Some(LinkType::Ethernet)
        );
        assert_eq!(
            datalink_to_link_type(pcap::Linktype::NULL),
            Some(LinkType::NullLoopback)
        );
        assert_eq!(
            datalink_to_link_type(pcap::Linktype::LOOP),
            Some(LinkType::NullLoopback)
        );
        assert_eq!(
            datalink_to_link_type(pcap::Linktype::RAW),
            Some(LinkType::Raw)
        );
    }

    #[test]
    fn datalink_to_link_type_returns_none_rather_than_panicking_for_an_unsupported_datalink() {
        // Unlike resolve_link_type (startup, fails loudly), this is called
        // from the runtime interface-switch path (issue #69) where a user
        // picking an interface with an unsupported link type must get a
        // rejected request, not a crashed agent.
        assert_eq!(datalink_to_link_type(pcap::Linktype(113)), None); // DLT_LINUX_SLL
    }

    #[test]
    fn validate_capture_filter_len_accepts_a_normal_expression() {
        assert!(validate_capture_filter_len("tcp port 443").is_ok());
        assert!(
            validate_capture_filter_len("").is_ok(),
            "empty (clear) must always be accepted"
        );
    }

    #[test]
    fn validate_capture_filter_len_rejects_an_oversized_expression() {
        let oversized = "a".repeat(MAX_CAPTURE_FILTER_LEN + 1);
        let err = validate_capture_filter_len(&oversized).expect_err("should reject");
        assert!(err.contains(&(MAX_CAPTURE_FILTER_LEN + 1).to_string()));
    }

    #[test]
    fn validate_capture_filter_len_accepts_exactly_at_the_limit() {
        let exact = "a".repeat(MAX_CAPTURE_FILTER_LEN);
        assert!(validate_capture_filter_len(&exact).is_ok());
    }

    #[test]
    fn validate_interface_name_len_accepts_a_normal_name() {
        assert!(validate_interface_name_len("en0").is_ok());
    }

    #[test]
    fn validate_interface_name_len_rejects_an_oversized_name() {
        let oversized = "a".repeat(MAX_INTERFACE_NAME_LEN + 1);
        assert!(validate_interface_name_len(&oversized).is_err());
    }

    #[test]
    fn validate_interface_name_len_accepts_exactly_at_the_limit() {
        let exact = "a".repeat(MAX_INTERFACE_NAME_LEN);
        assert!(validate_interface_name_len(&exact).is_ok());
    }

    #[test]
    fn validate_snaplen_accepts_a_normal_value() {
        assert_eq!(validate_snaplen(96), Ok(96));
        assert_eq!(validate_snaplen(65535), Ok(65535));
    }

    #[test]
    fn validate_snaplen_rejects_zero() {
        assert!(validate_snaplen(0).is_err());
    }

    #[test]
    fn validate_snaplen_rejects_a_value_too_large_for_i32() {
        // pcap's snaplen() builder takes an i32 — a u32 past i32::MAX must
        // be rejected outright, not silently truncated or wrapped negative.
        assert!(validate_snaplen(u32::MAX).is_err());
    }

    #[test]
    fn is_meaningful_override_rejects_empty_and_whitespace_only_values() {
        assert!(!is_meaningful_override(""));
        assert!(!is_meaningful_override("   "));
        assert!(is_meaningful_override("en0"));
        assert!(is_meaningful_override("  en0  "));
    }

    #[test]
    fn parse_replay_local_addrs_splits_on_commas_and_trims_whitespace() {
        let addrs = parse_replay_local_addrs(Some("192.168.1.10, 10.0.0.5,"));
        assert_eq!(
            addrs,
            vec!["192.168.1.10".to_string(), "10.0.0.5".to_string()]
        );
    }

    #[test]
    fn parse_replay_local_addrs_is_empty_when_absent() {
        assert!(parse_replay_local_addrs(None).is_empty());
    }

    #[test]
    fn parse_replay_local_addrs_is_empty_for_an_empty_string() {
        assert!(parse_replay_local_addrs(Some("")).is_empty());
    }

    #[test]
    fn looks_like_pcapng_recognizes_a_real_pcapng_files_magic_bytes() {
        let path = std::env::temp_dir().join(format!(
            "looks-like-pcapng-test-real-{}.pcapng",
            std::process::id()
        ));
        // The literal bytes a real Section Header Block starts with,
        // regardless of the rest of the file — this test only needs the
        // magic, not a fully valid file.
        std::fs::write(&path, [0x0A, 0x0D, 0x0D, 0x0A, 0, 0, 0, 0]).unwrap();
        assert!(looks_like_pcapng(path.to_str().unwrap()));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn looks_like_pcapng_rejects_classic_pcap_magic() {
        let path = std::env::temp_dir().join(format!(
            "looks-like-pcapng-test-classic-{}.pcap",
            std::process::id()
        ));
        std::fs::write(&path, [0xD4, 0xC3, 0xB2, 0xA1, 0, 0, 0, 0]).unwrap();
        assert!(!looks_like_pcapng(path.to_str().unwrap()));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn looks_like_pcapng_is_false_for_a_nonexistent_path() {
        assert!(!looks_like_pcapng(
            "/nonexistent/path/that/does/not/exist.pcapng"
        ));
    }

    #[test]
    fn looks_like_pcapng_is_false_for_a_file_shorter_than_the_magic() {
        let path = std::env::temp_dir().join(format!(
            "looks-like-pcapng-test-short-{}.bin",
            std::process::id()
        ));
        std::fs::write(&path, [0x0A, 0x0D]).unwrap();
        assert!(!looks_like_pcapng(path.to_str().unwrap()));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn parse_replay_speed_recognizes_realtime_and_defaults_to_fast() {
        assert_eq!(parse_replay_speed(Some("realtime")), ReplaySpeed::Realtime);
        assert_eq!(parse_replay_speed(Some("fast")), ReplaySpeed::Fast);
        assert_eq!(parse_replay_speed(Some("bogus")), ReplaySpeed::Fast);
        assert_eq!(parse_replay_speed(None), ReplaySpeed::Fast);
    }

    /// Proves the Lagged branch is reachable and recoverable: a slow
    /// receiver that falls behind a broadcast channel's capacity gets
    /// `Err(RecvError::Lagged(_))` on its next `recv()`, not a fatal error —
    /// and a subsequent `recv()` succeeds normally afterward. Drives the
    /// broadcast channel directly rather than extracting the relay loop, so
    /// this needs no sockets/pcap.
    #[tokio::test]
    async fn lagged_receiver_recovers_instead_of_erroring_fatally() {
        let (tx, mut rx) = broadcast::channel::<String>(2);

        for i in 0..5 {
            let _ = tx.send(format!("event-{i}"));
        }

        match rx.recv().await {
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                assert!(skipped > 0, "expected a nonzero skipped count");
            }
            other => panic!("expected Lagged, got {other:?}"),
        }

        // The channel should be usable again after Lagged, not stuck.
        let next = rx.recv().await;
        assert!(
            next.is_ok(),
            "recv after Lagged should succeed, got {next:?}"
        );
    }

    #[test]
    fn build_capture_stats_json_carries_stat_fields_and_lag_counter_through() {
        let stat = pcap::Stat {
            received: 500,
            dropped: 7,
            if_dropped: 2,
        };
        let json = build_capture_stats_json(Some(stat), 15, 4, 42, 3, 1, 9);
        assert_eq!(json.received, 500);
        assert_eq!(json.dropped, 7);
        assert_eq!(json.if_dropped, 2);
        assert_eq!(json.relay_lagged_events, 15);
        assert_eq!(json.unparseable_frames, 4);
        assert_eq!(json.total_connections_observed, 42);
        assert_eq!(json.capacity_evictions, 3);
        assert_eq!(json.idle_evictions, 1);
        assert_eq!(json.observed_name_evictions, 9);
    }

    #[test]
    fn build_capture_stats_json_reports_zero_capture_counts_before_first_poll() {
        // The capture thread hasn't successfully called cap.stats() yet
        // (e.g. right at agent startup) — this must report honest zeros,
        // not panic and not fabricate a nonzero drop count.
        let json = build_capture_stats_json(None, 0, 0, 0, 0, 0, 0);
        assert_eq!(json.received, 0);
        assert_eq!(json.dropped, 0);
        assert_eq!(json.if_dropped, 0);
        assert_eq!(json.relay_lagged_events, 0);
        assert_eq!(json.unparseable_frames, 0);
        assert_eq!(json.total_connections_observed, 0);
        assert_eq!(json.capacity_evictions, 0);
        assert_eq!(json.idle_evictions, 0);
        assert_eq!(json.observed_name_evictions, 0);
    }

    #[test]
    fn protocol_node_to_json_converts_the_full_tree_recursively() {
        use capture_agent::parse::{ParsedPacket, TransportProtocol};

        let mut table = FlowTable::new(vec!["192.168.1.10".to_string()]);
        let packet = ParsedPacket {
            src_mac: "aa:aa:aa:aa:aa:aa".into(),
            dst_mac: "bb:bb:bb:bb:bb:bb".into(),
            src_ip: "192.168.1.10".into(),
            dst_ip: "93.184.216.34".into(),
            protocol: TransportProtocol::Udp,
            src_port: Some(51000),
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
        table.observe(
            &packet,
            &L7Info::Dns {
                query_name: "example.com".to_string(),
                id: 1,
                qtype: 1,
            },
            0,
        );

        let json = protocol_node_to_json("Capture", table.protocol_hierarchy());
        assert_eq!(json.name, "Capture");
        assert_eq!(json.bytes, 40);
        assert_eq!(json.packets, 1);

        let eth = json
            .children
            .iter()
            .find(|c| c.name == "Ethernet")
            .expect("Ethernet child");
        let ip = eth
            .children
            .iter()
            .find(|c| c.name == "IP")
            .expect("IP child");
        let udp = ip
            .children
            .iter()
            .find(|c| c.name == "UDP")
            .expect("UDP child");
        let dns = udp
            .children
            .iter()
            .find(|c| c.name == "DNS")
            .expect("DNS child");
        assert_eq!(dns.bytes, 40);
        assert_eq!(dns.packets, 1);
        assert!(
            dns.children.is_empty(),
            "a leaf's children must be an empty array, not omitted"
        );
    }

    #[test]
    fn build_capture_stats_json_carries_unparseable_frames_independent_of_other_counters() {
        // A capture with zero kernel drops and zero relay lag can still
        // have nonzero unparseable frames (e.g. a link type this parser
        // only partially understands) — the three counters are independent
        // signals, not one derived from another (see issue #63).
        let stat = pcap::Stat {
            received: 100,
            dropped: 0,
            if_dropped: 0,
        };
        let json = build_capture_stats_json(Some(stat), 0, 9, 0, 0, 0, 0);
        assert_eq!(json.dropped, 0);
        assert_eq!(json.relay_lagged_events, 0);
        assert_eq!(json.unparseable_frames, 9);
    }

    #[test]
    fn build_system_stats_json_computes_mbps_and_pps_over_a_one_second_tick() {
        // 1,250,000 bytes/sec = 10 Mbps exactly (bytes * 8 / 1_000_000).
        let json = build_system_stats_json(
            "osi-gw-01",
            "en0",
            "192.168.1.104",
            1_250_000,
            125_000,
            500,
            50,
            1.0,
            184_200,
        );
        assert_eq!(json.hostname, "osi-gw-01");
        assert_eq!(json.interface_name, "en0");
        assert_eq!(json.ip_address, "192.168.1.104");
        assert!(
            (json.rx_total_mbps - 10.0).abs() < 1e-9,
            "got {}",
            json.rx_total_mbps
        );
        assert!(
            (json.tx_total_mbps - 1.0).abs() < 1e-9,
            "got {}",
            json.tx_total_mbps
        );
        assert!((json.rx_pps_total - 500.0).abs() < 1e-9);
        assert!((json.tx_pps_total - 50.0).abs() < 1e-9);
        assert_eq!(json.total_packets_captured, 184_200);
    }

    #[test]
    fn build_system_stats_json_halves_the_rate_over_a_two_second_tick() {
        // Same byte delta as the 1s case above, but spread over 2 elapsed
        // seconds — the rate must come out half as large, proving this
        // divides by actual elapsed time rather than assuming a fixed 1s
        // tick (a delayed tick must not report an inflated rate).
        let json = build_system_stats_json("h", "en0", "10.0.0.1", 1_250_000, 0, 0, 0, 2.0, 0);
        assert!(
            (json.rx_total_mbps - 5.0).abs() < 1e-9,
            "got {}",
            json.rx_total_mbps
        );
    }

    #[test]
    fn build_system_stats_json_reports_zero_rate_rather_than_dividing_by_zero() {
        let json = build_system_stats_json("h", "en0", "10.0.0.1", 1_000, 1_000, 10, 10, 0.0, 0);
        assert_eq!(json.rx_total_mbps, 0.0);
        assert_eq!(json.tx_total_mbps, 0.0);
        assert_eq!(json.rx_pps_total, 0.0);
        assert_eq!(json.tx_pps_total, 0.0);
    }

    #[test]
    fn validate_capture_file_path_rejects_an_empty_path() {
        assert!(validate_capture_file_path(
            "",
            Path::new("/home/user/network_monitor/capture-agent")
        )
        .is_err());
    }

    #[test]
    fn validate_capture_file_path_rejects_a_relative_path_resolving_inside_cwd() {
        let cwd = Path::new("/home/user/network_monitor/capture-agent");
        let err = validate_capture_file_path("captures/run1.pcapng", cwd).unwrap_err();
        assert!(err.contains("working directory"), "got: {err}");
    }

    #[test]
    fn validate_capture_file_path_rejects_an_absolute_path_inside_cwd() {
        let cwd = Path::new("/home/user/network_monitor/capture-agent");
        assert!(validate_capture_file_path(
            "/home/user/network_monitor/capture-agent/run1.pcapng",
            cwd
        )
        .is_err());
    }

    #[test]
    fn validate_capture_file_path_rejects_any_dot_data_component() {
        let cwd = Path::new("/home/user/network_monitor/capture-agent");
        let err = validate_capture_file_path("/home/user/network_monitor/.data/run1.pcapng", cwd)
            .unwrap_err();
        assert!(err.contains(".data/"), "got: {err}");
    }

    #[test]
    fn validate_capture_file_path_accepts_an_absolute_path_outside_cwd() {
        let cwd = Path::new("/home/user/network_monitor/capture-agent");
        let resolved = validate_capture_file_path("/Users/me/captures/run1.pcapng", cwd).unwrap();
        assert_eq!(resolved, Path::new("/Users/me/captures/run1.pcapng"));
    }

    #[test]
    fn validate_capture_file_path_rejects_a_dot_dot_relative_path_even_when_semantically_outside_cwd(
    ) {
        // This resolves to cwd.join("../captures/run1.pcapng") — lexically
        // (not semantically) still prefixed by cwd's own components, since
        // this function never canonicalizes (the target file doesn't exist
        // yet, so canonicalize can't work anyway). Erring toward rejecting a
        // path this function can't be sure about is the safe default for a
        // security boundary, matching every other validator in this file
        // (e.g. an oversized filter is rejected outright, never "probably
        // fine").
        let cwd = Path::new("/home/user/network_monitor/capture-agent");
        assert!(validate_capture_file_path("../captures/run1.pcapng", cwd).is_err());
    }

    #[test]
    fn validate_capture_file_path_rejects_an_absolute_dot_dot_path_that_lands_inside_cwd() {
        // JAM-181: textually this doesn't start with cwd, but `..` walks
        // straight back into it.
        let cwd = Path::new("/home/user/network_monitor/capture-agent");
        let err = validate_capture_file_path(
            "/tmp/../home/user/network_monitor/capture-agent/run1.pcapng",
            cwd,
        )
        .unwrap_err();
        assert!(err.contains(".."), "got: {err}");
    }

    #[test]
    fn validate_capture_file_path_rejects_a_symlinked_parent_that_points_into_cwd() {
        // JAM-181: a directory outside cwd that is really a symlink into it.
        let root = std::env::temp_dir().join(format!("jam181-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cwd = root.join("agent-cwd");
        std::fs::create_dir_all(&cwd).unwrap();
        let link = root.join("outside-link");
        std::os::unix::fs::symlink(&cwd, &link).unwrap();

        let candidate = link.join("run1.pcapng");
        let result = validate_capture_file_path(candidate.to_str().unwrap(), &cwd);
        std::fs::remove_dir_all(&root).ok();
        let err = result.unwrap_err();
        assert!(err.contains("working directory"), "got: {err}");
    }

    #[test]
    fn validate_capture_file_path_still_accepts_a_real_directory_outside_cwd() {
        let root = std::env::temp_dir().join(format!("jam181-real-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cwd = root.join("agent-cwd");
        let captures = root.join("captures");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&captures).unwrap();

        let result =
            validate_capture_file_path(captures.join("run1.pcapng").to_str().unwrap(), &cwd);
        std::fs::remove_dir_all(&root).ok();
        assert!(result.is_ok(), "got: {result:?}");
    }

    // --- MAX_OBSERVED_DNS_NAMES (JAM-21) ---

    #[test]
    fn parse_max_observed_dns_names_falls_back_to_default_when_unset() {
        assert_eq!(
            parse_max_observed_dns_names(None),
            capture_agent::dns_names::DEFAULT_MAX_OBSERVED_DNS_NAMES
        );
        assert_eq!(
            parse_max_observed_dns_names(Some("  ".to_string())),
            capture_agent::dns_names::DEFAULT_MAX_OBSERVED_DNS_NAMES
        );
        assert_eq!(parse_max_observed_dns_names(Some(" 64 ".to_string())), 64);
    }

    #[test]
    #[should_panic(expected = "MAX_OBSERVED_DNS_NAMES=0")]
    fn parse_max_observed_dns_names_rejects_zero() {
        parse_max_observed_dns_names(Some("0".to_string()));
    }

    #[test]
    #[should_panic(expected = "MAX_OBSERVED_DNS_NAMES=lots")]
    fn parse_max_observed_dns_names_rejects_non_numeric() {
        parse_max_observed_dns_names(Some("lots".to_string()));
    }

    // --- MAX_ENDPOINTS / MAX_CONVERSATIONS / ROLLUP_TOP_N (KAN-131) ---

    #[test]
    fn rollup_env_parsing() {
        use capture_agent::rollup::*;
        type Parser = fn(Option<String>) -> usize;
        let cases: [(&str, Parser, usize, usize); 3] = [
            (
                "MAX_ENDPOINTS",
                parse_max_endpoints,
                DEFAULT_MAX_ENDPOINTS,
                MAX_ROLLUP_CAP,
            ),
            (
                "MAX_CONVERSATIONS",
                parse_max_conversations,
                DEFAULT_MAX_CONVERSATIONS,
                MAX_ROLLUP_CAP,
            ),
            (
                "ROLLUP_TOP_N",
                parse_rollup_top_n,
                DEFAULT_ROLLUP_TOP_N,
                MAX_ROLLUP_TOP_N,
            ),
        ];
        for (name, parse, default, max) in cases {
            assert_eq!(parse(None), default, "{name}");
            assert_eq!(parse(Some(String::new())), default, "{name}");
            assert_eq!(parse(Some("  ".to_string())), default, "{name}");
            assert_eq!(parse(Some("1".to_string())), 1, "{name}");
            assert_eq!(parse(Some(max.to_string())), max, "{name}");
            for bad in [
                "0".to_string(),
                "-1".to_string(),
                "x".to_string(),
                (max + 1).to_string(),
            ] {
                let result = std::panic::catch_unwind(|| parse(Some(bad.clone())));
                let payload = result.expect_err(&format!("{name}={bad} must panic"));
                let message = payload
                    .downcast_ref::<String>()
                    .cloned()
                    .unwrap_or_default();
                assert!(message.contains(name), "{message}");
                if bad == (max + 1).to_string() {
                    assert!(message.contains(&max.to_string()), "{message}");
                }
            }
        }
    }

    // --- learnable_dns_response (JAM-21) ---

    fn dns_response(rcode: u8) -> L7Info {
        L7Info::DnsResponse {
            query_name: "example.com".into(),
            id: 1,
            qtype: 1,
            rcode,
            answer_count: 1,
            answers: vec![DnsAnswer {
                name: "example.com".into(),
                rtype: 1,
                ttl: 60,
                data: "93.184.216.34".into(),
                data_truncated: false,
            }],
        }
    }

    fn answered(protocol: TxnProtocol) -> TxnEvent {
        TxnEvent::Answered {
            protocol,
            service_time_us: 1,
            request_frame_id: None,
        }
    }

    #[test]
    fn answered_noerror_dns_is_learnable() {
        let info = dns_response(0);
        let (name, answers) = learnable_dns_response(&info, &answered(TxnProtocol::Dns)).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(answers.len(), 1);
    }

    #[test]
    fn nxdomain_is_not_learnable() {
        assert!(learnable_dns_response(&dns_response(3), &answered(TxnProtocol::Dns)).is_none());
    }

    #[test]
    fn unmatched_response_is_not_learnable() {
        assert!(learnable_dns_response(&dns_response(0), &TxnEvent::Unmatched).is_none());
    }

    #[test]
    fn duplicate_response_is_not_learnable() {
        assert!(learnable_dns_response(&dns_response(0), &TxnEvent::DuplicateResponse).is_none());
    }

    #[test]
    fn answered_http_is_not_learnable() {
        assert!(learnable_dns_response(&dns_response(0), &answered(TxnProtocol::Http)).is_none());
    }

    // --- MAX_FLOWS (JAM-6/GitHub #73) ---
    //
    // Exercised through `parse_max_flows` rather than by setting the real
    // env var: `resolve_max_flows` is a one-line wrapper around this, and
    // mutating a process-global env var from a parallel test harness races
    // every other test in this binary (see `resolve_max_flows`' own doc
    // comment).

    #[test]
    fn parse_max_flows_falls_back_to_default_when_unset() {
        assert_eq!(
            parse_max_flows(None),
            capture_agent::flow::DEFAULT_MAX_FLOWS
        );
    }

    #[test]
    fn parse_max_flows_treats_empty_or_whitespace_as_unset() {
        // Same "empty means unset" tolerance `resolve_packet_source`
        // already applies to REPLAY_FILE — an exported-but-empty var is a
        // shell accident, not an operator asking for a zero-flow table.
        assert_eq!(
            parse_max_flows(Some(String::new())),
            capture_agent::flow::DEFAULT_MAX_FLOWS
        );
        assert_eq!(
            parse_max_flows(Some("   ".to_string())),
            capture_agent::flow::DEFAULT_MAX_FLOWS
        );
    }

    #[test]
    fn parse_max_flows_accepts_a_positive_integer() {
        assert_eq!(parse_max_flows(Some("250".to_string())), 250);
        // Surrounding whitespace is trimmed, not treated as garbage.
        assert_eq!(parse_max_flows(Some(" 64 ".to_string())), 64);
    }

    #[test]
    #[should_panic(expected = "MAX_FLOWS=not-a-number is not a valid positive integer")]
    fn parse_max_flows_panics_loudly_on_garbage() {
        let _ = parse_max_flows(Some("not-a-number".to_string()));
    }

    #[test]
    #[should_panic(expected = "not a valid positive integer")]
    fn parse_max_flows_rejects_zero() {
        // Parses fine as a usize, but a zero-capacity table evicts every
        // flow on insert — indistinguishable from a broken capture, so it
        // fails at startup instead of at runtime.
        let _ = parse_max_flows(Some("0".to_string()));
    }

    #[test]
    #[should_panic(expected = "not a valid positive integer")]
    fn parse_max_flows_rejects_a_negative_value() {
        let _ = parse_max_flows(Some("-1".to_string()));
    }

    // ---- JAM-182: replay reassembly clock ---------------------------------

    #[test]
    fn reassembly_runs_on_recorded_time_during_replay_and_agent_time_live() {
        let origin = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let later = origin + std::time::Duration::from_secs(20);

        // Replay: the frames' recorded timestamps, whatever the agent clock says.
        let mut clock = ReplayClock::default();
        assert_eq!(reassembly_now_ms(true, &mut clock, origin, 5), 0);
        assert_eq!(reassembly_now_ms(true, &mut clock, later, 6), 20_000);

        // Live: the agent clock, and the replay clock is left untouched.
        let mut clock = ReplayClock::default();
        assert_eq!(reassembly_now_ms(false, &mut clock, origin, 5), 5);
        assert_eq!(reassembly_now_ms(false, &mut clock, later, 6), 6);
        assert_eq!(
            clock.now_ms(later),
            0,
            "live mode never advanced the replay clock"
        );
    }

    #[test]
    fn replay_flow_aging_expires_reused_tuple_by_capture_time() {
        use capture_agent::parse::{self, LinkType};

        let origin = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let later =
            origin + std::time::Duration::from_secs(60) + std::time::Duration::from_millis(1);
        let mut replay_clock = ReplayClock::default();
        let replay_now = reassembly_now_ms(true, &mut replay_clock, origin, 1);
        let flows = Mutex::new(FlowTable::new(vec!["192.0.2.1".to_string()]));
        let replay_flow_clock = AtomicU64::new(0);
        let mut frame = Vec::new();
        etherparse::PacketBuilder::ethernet2([0; 6], [1; 6])
            .ipv4([192, 0, 2, 1], [198, 51, 100, 2], 64)
            .udp(53000, 53)
            .write(&mut frame, b"dns")
            .unwrap();
        let packet = parse::parse_packet(&frame, LinkType::Ethernet).unwrap();
        let first_flow_time = flow_aging_now_ms(true, replay_now, 1);
        let first =
            with_flow_observation(&flows, &replay_flow_clock, true, first_flow_time, |flows| {
                flows.observe_replay(&packet, &L7Info::None, first_flow_time)
            });
        assert!(first.is_some());
        assert_eq!(replay_flow_clock.load(Ordering::Relaxed), first_flow_time);
        let original_id = flows.lock().unwrap().snapshot(0)[0].key.connection_id();

        let replay_now = reassembly_now_ms(true, &mut replay_clock, later, 2);
        let flow_time = flow_aging_now_ms(true, replay_now, 2);
        assert_eq!(flow_time, 60_001);
        let second = with_flow_observation(&flows, &replay_flow_clock, true, flow_time, |flows| {
            flows.observe_replay(&packet, &L7Info::None, flow_time)
        });
        let second = second.unwrap();
        assert_eq!(replay_flow_clock.load(Ordering::Relaxed), flow_time);
        assert_eq!(
            second.closed_connection_id.as_deref(),
            Some(original_id.as_str())
        );
        let mut flows = flows.lock().unwrap();
        assert_eq!(flows.total_flows_observed(), 2);
        assert_eq!(flows.idle_evictions(), 1);
        assert_eq!(flows.snapshot(flow_time).len(), 1);
    }

    #[test]
    fn live_flow_aging_stays_on_agent_elapsed_time() {
        use capture_agent::parse::{self, LinkType};

        assert_eq!(flow_aging_now_ms(false, 99_000, 42), 42);

        let mut frame = Vec::new();
        etherparse::PacketBuilder::ethernet2([0; 6], [1; 6])
            .ipv4([192, 0, 2, 1], [198, 51, 100, 2], 64)
            .udp(53000, 53)
            .write(&mut frame, b"dns")
            .unwrap();
        let packet = parse::parse_packet(&frame, LinkType::Ethernet).unwrap();
        let mut flows = FlowTable::new(vec!["192.0.2.1".to_string()]);
        assert!(flows.observe(&packet, &L7Info::None, 1).is_some());
        assert!(flows.observe(&packet, &L7Info::None, 60_001).is_some());
        assert_eq!(
            flows.total_flows_observed(),
            1,
            "live flow behavior is unchanged"
        );
        assert_eq!(flows.idle_evictions(), 0, "live expiry remains periodic");
    }
}

#[cfg(test)]
mod control_capture_privacy_tests {
    use super::*;
    use capture_agent::follow_config::FollowPorts;

    /// Follow Stream on with this relay port and the default front door.
    fn on(relay: u16) -> Option<FollowPorts> {
        Some(FollowPorts {
            relay,
            front_door: 8443,
        })
    }

    fn frame(
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> parse::ParsedPacket {
        let mut data = Vec::new();
        etherparse::PacketBuilder::ethernet2([0; 6], [1; 6])
            .ipv4(src, dst, 64)
            .tcp(src_port, dst_port, 1, 65535)
            .write(&mut data, payload)
            .unwrap();
        parse::parse_packet(&data, parse::LinkType::Ethernet).unwrap()
    }
    #[test]
    fn live_control_frames_are_excluded_before_raw_outputs() {
        let token = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut auth = b"{\"type\":\"authenticate\",\"token\":\"".to_vec();
        auth.extend(token);
        auth.extend(b"\"}\n");
        // Full, split-token and reverse-direction ACK frames all belong to the private transport.
        for payload in [&auth[..], &token[..], b"{\"type\":\"authenticated\"}\n"] {
            let p = frame([127, 0, 0, 2], [127, 0, 0, 1], 42000, 9990, payload);
            assert!(exclude_live_control_capture(&p, true, None));
            assert!(
                !exclude_live_control_capture(&p, false, None),
                "replay data must remain intact"
            );
        }
        let reply = frame([127, 0, 0, 1], [127, 0, 0, 2], 9990, 42000, b"reply");
        assert!(exclude_live_control_capture(&reply, true, None));
        for p in [
            frame([127, 0, 0, 1], [127, 0, 0, 1], 42000, 8080, b"ordinary"),
            frame([192, 0, 2, 1], [192, 0, 2, 2], 42000, 9990, b"remote"),
            frame(
                [127, 0, 0, 2],
                [127, 0, 0, 3],
                42000,
                9990,
                b"different loopback service",
            ),
        ] {
            assert!(!exclude_live_control_capture(&p, true, None));
        }
    }
    fn frame6(
        src: std::net::Ipv6Addr,
        dst: std::net::Ipv6Addr,
        src_port: u16,
        dst_port: u16,
    ) -> parse::ParsedPacket {
        let mut data = Vec::new();
        etherparse::PacketBuilder::ethernet2([0; 6], [1; 6])
            .ipv6(src.octets(), dst.octets(), 64)
            .tcp(src_port, dst_port, 1, 65535)
            .write(&mut data, b"HTTP/1.1 200 OK\r\n")
            .unwrap();
        parse::parse_packet(&data, parse::LinkType::Ethernet).unwrap()
    }

    fn udp(src: [u8; 4], dst: [u8; 4], port: u16) -> parse::ParsedPacket {
        let mut data = Vec::new();
        etherparse::PacketBuilder::ethernet2([0; 6], [1; 6])
            .ipv4(src, dst, 64)
            .udp(42000, port)
            .write(&mut data, b"dns")
            .unwrap();
        parse::parse_packet(&data, parse::LinkType::Ethernet).unwrap()
    }

    /// An IPv6 TCP fragment: the parser keeps no IPv6 fragment state, so it
    /// arrives with no transport and no ports.
    fn fragment6(
        src: std::net::Ipv6Addr,
        dst: std::net::Ipv6Addr,
        offset: u16,
        more: bool,
    ) -> parse::ParsedPacket {
        let frag = etherparse::Ipv6FragmentHeader::new(
            etherparse::IpNumber::TCP,
            etherparse::IpFragOffset::try_new(offset).unwrap(),
            more,
            7,
        );
        let payload = [b'a'; 64];
        let ip = etherparse::Ipv6Header {
            traffic_class: 0,
            flow_label: Default::default(),
            payload_length: (frag.header_len() + payload.len()) as u16,
            next_header: etherparse::IpNumber::IPV6_FRAGMENTATION_HEADER,
            hop_limit: 64,
            source: src.octets(),
            destination: dst.octets(),
        };
        let mut data = Vec::new();
        ip.write(&mut data).unwrap();
        frag.write(&mut data).unwrap();
        data.extend(payload);
        parse::parse_packet(&data, parse::LinkType::Raw).unwrap()
    }

    #[test]
    fn with_follow_stream_on_relay_frames_are_excluded_both_ways() {
        let lo6 = std::net::Ipv6Addr::LOCALHOST;
        for port in [3000, 3100] {
            for p in [
                frame(
                    [127, 0, 0, 1],
                    [127, 0, 0, 1],
                    52000,
                    port,
                    b"POST /api/follow-stream",
                ),
                frame(
                    [127, 0, 0, 1],
                    [127, 0, 0, 1],
                    port,
                    52000,
                    b"{\"data\":\"...\"}",
                ),
                frame(
                    [127, 0, 0, 2],
                    [127, 0, 0, 3],
                    52000,
                    port,
                    b"other loopback address",
                ),
                frame6(lo6, lo6, 52000, port),
                frame6(lo6, lo6, port, 52000),
            ] {
                assert!(
                    exclude_live_control_capture(&p, true, on(port)),
                    "relay {port} frame kept"
                );
                assert!(
                    !exclude_live_control_capture(&p, false, on(port)),
                    "replay data must remain intact"
                );
            }
        }
        // The agent's own transport stays excluded too.
        let control = frame([127, 0, 0, 2], [127, 0, 0, 1], 42000, 9990, b"auth");
        assert!(exclude_live_control_capture(&control, true, on(3100)));
    }

    #[test]
    fn with_follow_stream_on_unrelated_traffic_is_kept() {
        let (doc1, doc2) = (
            "2001:db8::1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
        );
        for p in [
            frame(
                [127, 0, 0, 1],
                [127, 0, 0, 1],
                52000,
                8080,
                b"other loopback app",
            ),
            frame([192, 0, 2, 1], [192, 0, 2, 2], 52000, 3100, b"remote 3100"),
            frame6(doc1, doc2, 52000, 3100),
            udp([127, 0, 0, 1], [127, 0, 0, 1], 3100),
        ] {
            assert!(!exclude_live_control_capture(&p, true, on(3100)));
        }
    }

    #[test]
    fn with_follow_stream_on_decoded_loopback_ipv6_on_other_ports_is_kept() {
        let lo6 = std::net::Ipv6Addr::LOCALHOST;
        let mut udp6 = Vec::new();
        etherparse::PacketBuilder::ethernet2([0; 6], [1; 6])
            .ipv6(lo6.octets(), lo6.octets(), 64)
            .udp(42000, 3100)
            .write(&mut udp6, b"dns")
            .unwrap();
        let mut icmp6 = Vec::new();
        etherparse::PacketBuilder::ethernet2([0; 6], [1; 6])
            .ipv6(lo6.octets(), lo6.octets(), 64)
            .icmpv6_echo_request(1, 1)
            .write(&mut icmp6, b"ping")
            .unwrap();
        for p in [
            frame6(lo6, lo6, 52000, 8080),
            parse::parse_packet(&udp6, parse::LinkType::Ethernet).unwrap(),
            parse::parse_packet(&icmp6, parse::LinkType::Ethernet).unwrap(),
        ] {
            assert!(!matches!(p.protocol, parse::TransportProtocol::Other));
            assert!(
                !exclude_live_control_capture(&p, true, on(3100)),
                "{:?} on ::1 dropped",
                p.protocol
            );
        }
    }

    #[test]
    fn with_follow_stream_on_undecoded_loopback_ipv4_is_excluded() {
        // An AH-carrying IPv4 fragment reaches here with no fragment record
        // and no transport; any undecoded loopback IPv4 does the same.
        let ip = etherparse::Ipv4Header::new(
            8,
            64,
            etherparse::IpNumber::SCTP,
            [127, 0, 0, 1],
            [127, 0, 0, 1],
        )
        .unwrap();
        let mut data = ip.to_bytes().to_vec();
        data.extend([b'a'; 8]);
        let p = parse::parse_packet(&data, parse::LinkType::Raw).unwrap();
        assert!(p.ip_fragment.is_none() && matches!(p.protocol, parse::TransportProtocol::Other));
        assert!(exclude_live_control_capture(&p, true, on(3000)));
        assert!(
            !exclude_live_control_capture(&p, true, None),
            "feature off is unchanged"
        );
        assert!(!exclude_live_control_capture(&p, false, on(3000)));
    }

    #[test]
    fn with_relay_caller_auth_on_relay_frames_are_excluded() {
        // KAN-105 spec D9: with Follow Stream off, RELAY_CALLER_AUTH=1 alone
        // keeps relay credentials out of live capture.
        let ports =
            capture_agent::follow_config::resolve_excluded_ports(None, Some("1"), None, None)
                .unwrap();
        let bearer = format!(
            "GET /api/stream HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
            "a".repeat(64)
        );
        let lo6 = std::net::Ipv6Addr::LOCALHOST;
        for p in [
            frame(
                [127, 0, 0, 1],
                [127, 0, 0, 1],
                52000,
                3000,
                bearer.as_bytes(),
            ),
            frame(
                [127, 0, 0, 1],
                [127, 0, 0, 1],
                3000,
                52000,
                b"HTTP/1.1 200 OK",
            ),
            frame([127, 0, 0, 1], [127, 0, 0, 1], 52000, 8443, b"front door"),
            frame6(lo6, lo6, 52000, 3000),
        ] {
            assert!(
                exclude_live_control_capture(&p, true, ports),
                "relay frame kept"
            );
            assert!(
                !exclude_live_control_capture(&p, false, ports),
                "replay data must remain intact"
            );
        }
    }

    #[test]
    fn with_follow_stream_off_a_loopback_app_on_the_default_relay_port_is_kept() {
        let lo6 = std::net::Ipv6Addr::LOCALHOST;
        for p in [
            frame([127, 0, 0, 1], [127, 0, 0, 1], 52000, 3000, b"some app"),
            frame6(lo6, lo6, 52000, 3000),
        ] {
            assert!(!exclude_live_control_capture(&p, true, None));
        }
    }

    #[test]
    fn with_follow_stream_on_every_loopback_tcp_fragment_is_excluded() {
        let lo6 = std::net::Ipv6Addr::LOCALHOST;
        for (offset, more) in [(0, true), (8, false)] {
            let mut ip = etherparse::Ipv4Header::new(
                64,
                64,
                etherparse::IpNumber::TCP,
                [127, 0, 0, 2],
                [127, 0, 0, 3],
            )
            .unwrap();
            ip.more_fragments = more;
            ip.fragment_offset = etherparse::IpFragOffset::try_new(offset).unwrap();
            let mut data = ip.to_bytes().to_vec();
            data.extend([b'a'; 64]);
            let v4 = parse::parse_packet(&data, parse::LinkType::Raw).unwrap();
            assert!(
                !exclude_live_control_capture(&v4, true, None),
                "feature off keeps the 127.0.0.1-only rule"
            );
            assert!(exclude_live_control_capture(&v4, true, on(3000)));
            assert!(!exclude_live_control_capture(&v4, false, on(3000)));

            let v6 = fragment6(lo6, lo6, offset, more);
            assert!(
                v6.src_port.is_none() && matches!(v6.protocol, parse::TransportProtocol::Other)
            );
            assert!(
                !exclude_live_control_capture(&v6, true, None),
                "feature off is unchanged for IPv6"
            );
            assert!(exclude_live_control_capture(&v6, true, on(3000)));
            assert!(!exclude_live_control_capture(&v6, false, on(3000)));
            let (doc1, doc2) = (
                "2001:db8::1".parse().unwrap(),
                "2001:db8::2".parse().unwrap(),
            );
            assert!(!exclude_live_control_capture(
                &fragment6(doc1, doc2, offset, more),
                true,
                on(3000)
            ));
        }
    }

    #[test]
    fn live_loopback_tcp_fragments_are_excluded_without_ports() {
        for (offset, more) in [(0, true), (8, false)] {
            let mut ip = etherparse::Ipv4Header::new(
                64,
                64,
                etherparse::IpNumber::TCP,
                [127, 0, 0, 2],
                [127, 0, 0, 1],
            )
            .unwrap();
            ip.more_fragments = more;
            ip.fragment_offset = etherparse::IpFragOffset::try_new(offset).unwrap();
            let mut data = ip.to_bytes().to_vec();
            data.extend([b'a'; 64]);
            let mut p = parse::parse_packet(&data, parse::LinkType::Raw).unwrap();
            assert!(exclude_live_control_capture(&p, true, None));
            assert!(!exclude_live_control_capture(&p, false, None));
            p.ip_fragment.as_mut().unwrap().protocol = 17;
            assert!(
                !exclude_live_control_capture(&p, true, None),
                "non-TCP fragments are unaffected"
            );
            p.ip_fragment.as_mut().unwrap().protocol = 6;
            p.src_ip = "192.0.2.1".into();
            assert!(
                !exclude_live_control_capture(&p, true, None),
                "non-loopback fragments are unaffected"
            );
        }
    }

    #[test]
    fn with_follow_stream_on_front_door_frames_are_excluded_both_ways() {
        let lo6 = std::net::Ipv6Addr::LOCALHOST;
        for front_door in [8443, 9443] {
            let ports = Some(FollowPorts {
                relay: 3000,
                front_door,
            });
            for p in [
                frame(
                    [127, 0, 0, 1],
                    [127, 0, 0, 1],
                    52000,
                    front_door,
                    b"\x16\x03\x01 client hello",
                ),
                frame(
                    [127, 0, 0, 1],
                    [127, 0, 0, 1],
                    front_door,
                    52000,
                    b"\x17\x03\x03 app data",
                ),
                frame6(lo6, lo6, 52000, front_door),
                frame6(lo6, lo6, front_door, 52000),
            ] {
                assert!(
                    exclude_live_control_capture(&p, true, ports),
                    "front door {front_door} frame kept"
                );
                assert!(
                    !exclude_live_control_capture(&p, false, ports),
                    "replay data must remain intact"
                );
            }
        }
    }

    #[test]
    fn with_follow_stream_on_this_hosts_own_lan_address_on_a_follow_port_is_excluded() {
        // A browser here reaching the front door by the host's LAN address:
        // both ends are that address, carried over the loopback interface.
        for port in [8443, 3000] {
            for p in [
                frame([192, 0, 2, 5], [192, 0, 2, 5], 52000, port, b"lan self"),
                frame([192, 0, 2, 5], [192, 0, 2, 5], port, 52000, b"lan self"),
            ] {
                assert!(
                    exclude_live_control_capture(&p, true, on(3000)),
                    "self traffic on {port} kept"
                );
            }
        }
        // The same host to itself on another port stays visible.
        assert!(!exclude_live_control_capture(
            &frame([192, 0, 2, 5], [192, 0, 2, 5], 52000, 8080, b"x"),
            true,
            on(3000)
        ));
    }

    #[test]
    fn with_follow_stream_on_this_hosts_own_lan_address_fragments_are_excluded() {
        // Its later fragments carry no ports, as on loopback.
        let own6: std::net::Ipv6Addr = "2001:db8::5".parse().unwrap();
        for (offset, more) in [(0, true), (8, false)] {
            let mut ip = etherparse::Ipv4Header::new(
                64,
                64,
                etherparse::IpNumber::TCP,
                [192, 0, 2, 5],
                [192, 0, 2, 5],
            )
            .unwrap();
            ip.more_fragments = more;
            ip.fragment_offset = etherparse::IpFragOffset::try_new(offset).unwrap();
            let mut data = ip.to_bytes().to_vec();
            data.extend([b'a'; 64]);
            let v4 = parse::parse_packet(&data, parse::LinkType::Raw).unwrap();
            let v6 = fragment6(own6, own6, offset, more);
            for p in [&v4, &v6] {
                assert!(exclude_live_control_capture(p, true, on(3000)));
                assert!(
                    !exclude_live_control_capture(p, true, None),
                    "feature off keeps it"
                );
            }
        }
    }

    #[test]
    fn with_follow_stream_on_front_door_quic_is_excluded() {
        // Caddy serves HTTP/3 on the same port over UDP.
        for p in [
            udp([127, 0, 0, 1], [127, 0, 0, 1], 8443),
            udp([192, 0, 2, 5], [192, 0, 2, 5], 8443),
        ] {
            assert!(
                exclude_live_control_capture(&p, true, on(3000)),
                "front-door QUIC kept"
            );
            assert!(!exclude_live_control_capture(&p, true, None));
        }
        assert!(!exclude_live_control_capture(
            &udp([192, 0, 2, 9], [192, 0, 2, 5], 8443),
            true,
            on(3000)
        ));
        assert!(
            !exclude_live_control_capture(
                &udp([127, 0, 0, 1], [127, 0, 0, 1], 3000),
                true,
                on(3000)
            ),
            "the relay serves no UDP"
        );
    }

    #[test]
    fn with_follow_stream_on_another_hosts_front_door_traffic_is_kept() {
        // Another LAN client's mTLS session: not this host's own content, and
        // its keys never reach this agent.
        let p = frame(
            [192, 0, 2, 9],
            [192, 0, 2, 5],
            52000,
            8443,
            b"\x17\x03\x03 app data",
        );
        assert!(!exclude_live_control_capture(&p, true, on(3000)));
    }

    #[test]
    fn with_follow_stream_off_the_front_door_port_is_kept() {
        for p in [
            frame([127, 0, 0, 1], [127, 0, 0, 1], 52000, 8443, b"x"),
            frame([192, 0, 2, 5], [192, 0, 2, 5], 52000, 8443, b"x"),
        ] {
            assert!(!exclude_live_control_capture(&p, true, None));
        }
    }
}

#[cfg(test)]
mod tls_decrypt_state_tests {
    use super::*;

    #[test]
    fn consecutive_plaintext_records_advance_the_http2_sequence_after_zeroization() {
        fn data_frame(byte: u8) -> zeroize::Zeroizing<Vec<u8>> {
            zeroize::Zeroizing::new(vec![0, 0, 1, 0, 0, 0, 0, 0, 1, byte])
        }

        let mut direction = DecryptDirectionState::new();
        let mut first = data_frame(b'a');
        let first_outcomes = feed_plaintext_to_http2(&mut direction, &mut first);
        assert!(first_outcomes
            .iter()
            .any(|outcome| matches!(outcome, FrameOutcome::Frame { .. })));
        assert!(first.is_empty(), "plaintext buffer must be zeroized");

        let mut second = data_frame(b'b');
        let second_outcomes = feed_plaintext_to_http2(&mut direction, &mut second);
        assert!(second_outcomes
            .iter()
            .any(|outcome| matches!(outcome, FrameOutcome::Frame { .. })));
        assert!(second.is_empty(), "plaintext buffer must be zeroized");
        assert_eq!(direction.plaintext_sequence, 20);
    }

    #[test]
    fn decrypted_header_rendering_uses_a_zeroizing_output_buffer() {
        let headers = vec![
            ("authorization".to_string(), "[REDACTED]".to_string()),
            ("content-type".to_string(), "application/json".to_string()),
        ];
        let mut rendered = format_decrypted_headers(&headers);
        assert_eq!(
            rendered.as_str(),
            "authorization: [REDACTED]\ncontent-type: application/json"
        );
        zeroize::Zeroize::zeroize(&mut *rendered);
        assert!(rendered.is_empty());
    }

    #[test]
    fn early_data_trials_are_bounded_by_both_record_count_and_bytes() {
        let mut by_count = DecryptDirectionState::new();
        for _ in 0..MAX_EARLY_DATA_RECORDS {
            assert!(count_early_data_trial(&mut by_count, 1));
        }
        assert!(!count_early_data_trial(&mut by_count, 1));

        let mut by_bytes = DecryptDirectionState::new();
        for _ in 0..15 {
            assert!(count_early_data_trial(&mut by_bytes, 16_645));
        }
        assert!(!count_early_data_trial(&mut by_bytes, 16_645));
    }

    #[test]
    fn late_key_wait_is_bounded_by_capture_time_and_keeps_records_ordered() {
        let (tx, mut rx) = broadcast::channel(8);
        let mut direction = DecryptDirectionState::new();
        let mut deferred = VecDeque::new();
        defer_tls_record(
            &mut direction,
            &mut deferred,
            vec![1, 2, 3],
            10_000,
            "connection",
            Some(wire::DecryptionDirection::ServerToClient),
            &tx,
        );
        defer_tls_record(
            &mut direction,
            &mut deferred,
            vec![4, 5],
            10_100,
            "connection",
            Some(wire::DecryptionDirection::ServerToClient),
            &tx,
        );
        assert_eq!(deferred, VecDeque::from([vec![1, 2, 3], vec![4, 5]]));
        assert_eq!(direction.key_wait_bytes, 5);
        assert!(!key_wait_expired(&direction, 11_999));
        assert!(key_wait_expired(&direction, 12_000));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn periodic_key_poll_replays_waiting_records_before_expiring_them() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/tls13_rfc8446_vector.json"))
                .unwrap();
        let random = hex::decode(vector["client_random"].as_str().unwrap()).unwrap();
        let record = hex::decode(vector["encrypted_record"].as_str().unwrap()).unwrap();
        let expected_plaintext =
            hex::decode(vector["expected_plaintext"].as_str().unwrap()).unwrap();
        let secret = vector["client_traffic_secret_0"].as_str().unwrap();
        let keylog_path = std::env::temp_dir().join(format!(
            "jam204-periodic-key-wait-{}.log",
            std::process::id()
        ));
        std::fs::write(&keylog_path, "").unwrap();
        let mut watcher = KeyLogWatcher::new();
        watcher.register_eligible_pid(88, keylog_path.clone());

        let mut connection = DecryptConnectionState::new(88);
        connection.client_random = Some(random.clone());
        connection.client_is_outbound = Some(true);
        connection.outbound.cipher_suite = Some(0x1301);
        connection.outbound.handshake_epoch_started = true;
        connection.outbound.handshake_epoch_complete = true;
        connection.outbound.key_wait_since_ms = Some(1_000);
        connection.outbound.key_wait_bytes = record.len();
        connection.outbound.key_wait_records.push_back(record);
        let mut state = DecryptState::from([("conn".to_string(), connection)]);
        let (tx, _) = broadcast::channel(8);
        let limiter = Mutex::new(PacketEventLimiter::new(100, 1_000));

        // The app writes key-log secrets after packets reach the capture
        // agent. The periodic poll sees the new line while no packet arrives.
        std::fs::write(
            &keylog_path,
            format!(
                "CLIENT_TRAFFIC_SECRET_0 {} {secret}\n",
                hex::encode(&random)
            ),
        )
        .unwrap();
        watcher.poll();
        // Replaying at the exact expiry edge must win over timer expiry.
        replay_pending_tls_keys(&mut state, &mut watcher, 3_000, 3_000, &limiter, &tx);
        expire_tls_state_timers(&mut state, 3_000, &tx);

        let connection = &state["conn"];
        assert!(connection.outbound.key_wait_records.is_empty());
        assert_eq!(connection.outbound.app_sequence, 1);
        assert_eq!(
            connection.outbound.plaintext_sequence,
            expected_plaintext.len() as u64
        );
        assert_eq!(connection.outbound.terminal, None);
        std::fs::remove_file(keylog_path).unwrap();
    }

    #[test]
    fn late_key_wait_cap_terminates_and_clears_the_direction() {
        let (tx, mut rx) = broadcast::channel(8);
        let mut direction = DecryptDirectionState::new();
        let mut deferred = VecDeque::new();
        defer_tls_record(
            &mut direction,
            &mut deferred,
            vec![0; MAX_TLS_KEY_WAIT_BYTES],
            1,
            "connection",
            Some(wire::DecryptionDirection::ClientToServer),
            &tx,
        );
        defer_tls_record(
            &mut direction,
            &mut deferred,
            vec![1],
            2,
            "connection",
            Some(wire::DecryptionDirection::ClientToServer),
            &tx,
        );
        assert!(direction.key_wait_records.is_empty());
        assert_eq!(direction.key_wait_bytes, 0);
        assert_eq!(
            direction.terminal,
            Some((
                wire::DecryptionAvailability::Unavailable,
                wire::DecryptionReason::NoKey,
            ))
        );
        let event = rx.try_recv().unwrap();
        assert!(event.contains("decryption_status"));
        assert!(event.contains("no_key"));
    }

    #[test]
    fn periodic_capture_clock_expiry_terminates_idle_key_wait_and_tcp_gap() {
        let (tx, mut rx) = broadcast::channel(8);
        let mut connection = DecryptConnectionState::new(8);
        connection.client_is_outbound = Some(true);
        connection.outbound.key_wait_since_ms = Some(1_000);
        connection.inbound.gap_since_ms = Some(1_000);
        let mut state = DecryptState::from([("conn".to_string(), connection)]);

        expire_tls_state_timers(&mut state, 3_000, &tx);

        let connection = &state["conn"];
        assert_eq!(
            connection.outbound.terminal,
            Some((
                wire::DecryptionAvailability::Unavailable,
                wire::DecryptionReason::NoKey
            ))
        );
        assert_eq!(
            connection.inbound.terminal,
            Some((
                wire::DecryptionAvailability::Desynchronized,
                wire::DecryptionReason::TcpGap
            ))
        );
        assert!(rx.try_recv().unwrap().contains("no_key"));
        assert!(rx.try_recv().unwrap().contains("tcp_gap"));
    }

    #[test]
    fn cleartext_finished_cannot_advance_tls_handshake_epoch() {
        let mut direction = DecryptDirectionState::new();
        apply_plaintext_handshake_events(&mut direction, &[HandshakeEvent::Finished]);
        assert!(!direction.handshake_epoch_complete);
        assert!(direction.handshake_secret.is_none());
    }

    #[test]
    fn capture_truncation_ends_the_direction_with_explicit_status() {
        let (tx, mut rx) = broadcast::channel(8);
        let mut direction = DecryptDirectionState::new();
        assert!(mark_tls_capture_truncated(
            "conn",
            Some(wire::DecryptionDirection::ServerToClient),
            &mut direction,
            true,
            &tx,
        ));
        assert_eq!(
            direction.terminal,
            Some((
                wire::DecryptionAvailability::Desynchronized,
                wire::DecryptionReason::CaptureTruncated
            ))
        );
        let event = rx.try_recv().unwrap();
        assert!(event.contains("capture_truncated"));
    }

    #[test]
    fn terminating_direction_releases_partial_handshake_parser_capacity() {
        let (tx, _) = broadcast::channel(8);
        let mut direction = DecryptDirectionState::new();
        direction
            .handshake_parser
            .feed(&[1, 0, 0, 8, 0xaa])
            .unwrap();
        assert!(direction.handshake_parser.bytes_held() > 0);
        assert!(direction.held_bytes() > 0);

        terminate_decryption_direction(
            "conn",
            Some(wire::DecryptionDirection::ClientToServer),
            &mut direction,
            wire::DecryptionAvailability::Desynchronized,
            wire::DecryptionReason::TcpGap,
            &tx,
        );

        assert_eq!(direction.handshake_parser.bytes_held(), 0);
        assert_eq!(direction.held_bytes(), 0);
    }

    #[test]
    fn outbound_and_inbound_http2_parsers_keep_independent_state() {
        fn data_frame(byte: u8) -> Vec<u8> {
            vec![0, 0, 1, 0, 0, 0, 0, 0, 1, byte]
        }
        let mut connection = DecryptConnectionState::new(8);
        let outbound = connection.outbound.http2.feed(0, &data_frame(b'o'));
        let inbound = connection.inbound.http2.feed(0, &data_frame(b'i'));
        let FrameOutcome::Frame {
            body: outbound_body,
            ..
        } = &outbound[0]
        else {
            panic!("expected outbound HTTP/2 DATA frame");
        };
        let FrameOutcome::Frame {
            body: inbound_body, ..
        } = &inbound[0]
        else {
            panic!("expected inbound HTTP/2 DATA frame");
        };
        assert_eq!(outbound_body, b"o");
        assert_eq!(inbound_body, b"i");
    }

    #[test]
    fn per_pid_direction_eviction_does_not_evict_another_pid() {
        let (tx, mut rx) = broadcast::channel(8);
        let mut state = DecryptState::new();
        for index in 0..32 {
            let mut connection = DecryptConnectionState::new(10);
            connection.client_is_outbound = Some(true);
            connection.outbound.stream = Some(TlsDirectionStream::new(index));
            connection.inbound.stream = Some(TlsDirectionStream::new(index));
            connection.outbound.last_activity_ms = index as u64;
            connection.inbound.last_activity_ms = index as u64;
            state.insert(format!("pid10-{index}"), connection);
        }
        let mut other = DecryptConnectionState::new(20);
        other.client_is_outbound = Some(true);
        other.outbound.stream = Some(TlsDirectionStream::new(1));
        state.insert("pid20".to_string(), other);

        assert_eq!(
            active_tls_directions(&state, Some(10)),
            MAX_TLS_DIRECTIONS_PER_PID
        );
        make_tls_direction_room(&mut state, 10, "new-pid10", &tx);
        assert_eq!(
            active_tls_directions(&state, Some(10)),
            MAX_TLS_DIRECTIONS_PER_PID - 1
        );
        assert_eq!(active_tls_directions(&state, Some(20)), 1);
        assert!(
            rx.try_recv().is_ok(),
            "the evicted direction must report its budget status"
        );
    }

    #[test]
    fn aggregate_tls_budget_includes_and_evicts_plaintext_ring_allocations() {
        let (tx, _) = broadcast::channel(8);
        let mut state = DecryptState::new();
        for index in 0..17 {
            let mut connection = DecryptConnectionState::new(100 + index);
            connection.ring.push(vec![0x5a; DECRYPT_RING_CAP_BYTES]);
            state.insert(format!("conn-{index}"), connection);
        }
        let before = state
            .values()
            .map(DecryptConnectionState::held_bytes)
            .sum::<usize>();
        assert!(before > MAX_TLS_BUFFER_BYTES);

        enforce_tls_buffer_budget(&mut state, &tx);

        let after = state
            .values()
            .map(DecryptConnectionState::held_bytes)
            .sum::<usize>();
        assert!(after <= MAX_TLS_BUFFER_BYTES);
    }
}
/// KAN-110 Task 3c: the TCP segment one frame gives Follow Stream, or `None`
/// for anything but TCP and for an IP fragment still waiting for the rest
/// of its datagram (the capture loop passes the reassembled datagram once
/// it is complete).
fn follow_segment(packet: &parse::ParsedPacket, now_ms: u64) -> Option<follow::FollowSegment<'_>> {
    if !matches!(packet.protocol, parse::TransportProtocol::Tcp) || packet.ip_fragment.is_some() {
        return None;
    }
    let flags = packet.tcp_flags.as_ref()?;
    Some(follow::FollowSegment {
        seq: packet.seq?,
        ack_number: flags.ack_number,
        syn: flags.syn,
        ack: flags.ack,
        fin: flags.fin,
        rst: flags.rst,
        payload: &packet.payload,
        now_ms,
    })
}

/// Once per frame, inside the `FlowTable` observation lock (every path that
/// takes both locks takes `FlowTable` first), so the emitter cannot
/// evict the flow between observing and storing it. The flow observation
/// closed (a reused tuple) goes first, so the frame starts a new generation
/// rather than continuing the old bytes, then the frame is ingested under
/// `FlowTable::key_for`'s key. The store is locked only when there is
/// something to do.
fn feed_follow_store(
    store: &Mutex<follow::FollowStore>,
    closed: Option<&FlowKey>,
    flow: Option<&(FlowKey, bool)>,
    packet: &parse::ParsedPacket,
    now_ms: u64,
) {
    let ingest = flow.zip(follow_segment(packet, now_ms));
    if closed.is_none() && ingest.is_none() {
        return;
    }
    let mut store = store.lock().unwrap();
    if let Some(key) = closed {
        store.drop_flow(key);
    }
    if let Some(((key, outbound), segment)) = ingest {
        store.ingest(key, *outbound, segment);
    }
}

/// The emitter's tick, under the same `FlowTable` lock as `evict_stale`:
/// every flow it removed, idle or for capacity, so a flow re-created after
/// the sweep is not dropped, then capture time on the clock published under
/// that lock, so a fast replay ticks the same times at every speed.
fn tick_follow_store(
    store: &Mutex<follow::FollowStore>,
    evicted: &flow::EvictedFlows,
    now_ms: u64,
) {
    let mut store = store.lock().unwrap();
    store.expire_replay(Instant::now());
    for key in evicted.iter() {
        store.drop_flow(key);
    }
    store.tick(now_ms);
}

/// Whether a frame cut at capture stamps Follow Stream's snaplen time: one
/// that did not parse (it may have been TCP), a TCP frame, or a fragment of
/// a TCP datagram (the parser gives fragments protocol `Other`); never UDP,
/// ICMP or the relay and front door traffic excluded before it.
fn cut_reaches_follow(parsed: Option<&parse::ParsedPacket>) -> bool {
    parsed.is_none_or(|p| {
        matches!(p.protocol, parse::TransportProtocol::Tcp)
            || p.ip_fragment.as_ref().is_some_and(|f| f.protocol == 6)
    })
}

/// Never expose the live agent's private transport as captured user traffic.
/// A non-first IPv4 TCP fragment has no ports; conservatively omit loopback
/// TCP fragments involving our listening address rather than persist credentials.
/// Replay remains byte-faithful, and unrelated unfragmented traffic is retained.
///
/// KAN-110 Task 2: with Follow Stream on (`follow` is `Some`), the relay's
/// HTTP traffic carries retained stream content, and so does the mTLS front
/// door's in front of it (KAN-294), including its HTTP/3 over UDP. Both are
/// omitted on any loopback address pair, IPv4 or IPv6, and between one
/// address and itself (a browser here using the front door by this host's
/// LAN address). Fragments cannot be matched by port, so on those pairs
/// every TCP fragment is omitted, and every packet whose transport the
/// parser could not decode (an IPv6 fragment, or an IPv4 fragment carrying
/// AH, arrives that way). Another host's front-door session is kept: it is
/// not this host's content and its keys never reach the agent. With it
/// off, behaviour is unchanged.
///
/// KAN-105 spec D9: `RELAY_CALLER_AUTH=1` passes the same ports here without
/// Follow Stream (`resolve_excluded_ports`), since relay credentials cross
/// them in plaintext HTTP.
fn exclude_live_control_capture(
    packet: &parse::ParsedPacket,
    live: bool,
    follow: Option<capture_agent::follow_config::FollowPorts>,
) -> bool {
    if !live {
        return false;
    }
    let either_port = |hit: &dyn Fn(u16) -> bool| {
        packet.src_port.is_some_and(hit) || packet.dst_port.is_some_and(hit)
    };
    let loopback = |ip: &str| {
        ip.parse::<std::net::IpAddr>()
            .is_ok_and(|addr| addr.is_loopback())
    };
    // Only this host talks to itself with one address at both ends.
    let own_pair = follow.is_some() && packet.src_ip == packet.dst_ip;
    if !(loopback(&packet.src_ip) && loopback(&packet.dst_ip)) && !own_pair {
        return false;
    }
    if packet
        .ip_fragment
        .as_ref()
        .is_some_and(|fragment| fragment.protocol == 6)
    {
        return follow.is_some() || packet.src_ip == "127.0.0.1" || packet.dst_ip == "127.0.0.1";
    }
    match (packet.protocol, follow) {
        (parse::TransportProtocol::Other, Some(_)) => true,
        (parse::TransportProtocol::Udp, Some(f)) => either_port(&|n| n == f.front_door),
        (parse::TransportProtocol::Tcp, _) => {
            follow.is_some_and(|f| either_port(&|n| f.contains(n)))
                || (packet.src_ip == "127.0.0.1" && packet.src_port == Some(9990))
                || (packet.dst_ip == "127.0.0.1" && packet.dst_port == Some(9990))
        }
        _ => false,
    }
}

/// KAN-129 plan A2/A5: `get_tcp_samples` is answered inline on the
/// requesting connection's task and only to that connection.
#[cfg(test)]
mod tcp_samples_reply_path_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, DuplexStream};
    use tokio::time::timeout;

    const LOCAL: &str = "192.168.1.10";
    const REMOTE: &str = "93.184.216.34";

    fn flow_table_with_samples(n: u32) -> Arc<Mutex<FlowTable>> {
        let mut table = FlowTable::new(vec![LOCAL.to_string()]);
        for i in 0..n {
            let packet = parse::ParsedPacket {
                src_mac: "aa:aa:aa:aa:aa:aa".into(),
                dst_mac: "bb:bb:bb:bb:bb:bb".into(),
                src_ip: LOCAL.into(),
                dst_ip: REMOTE.into(),
                protocol: parse::TransportProtocol::Tcp,
                src_port: Some(51000),
                dst_port: Some(443),
                tcp_flags: Some(parse::TcpFlags {
                    ack: true,
                    ack_number: 1,
                    window_size: 500,
                    ..Default::default()
                }),
                seq: Some(1000 + i),
                ttl: 64,
                total_len: 55,
                payload: vec![b'x'],
                header_bytes: vec![],
                ip_header_len: 20,
                transport_header_len: 20,
                ip_version: 4,
                ip_checksum: Some(0),
                vlan_tag: None,
                ip_declared_payload_len: 21,
                ip_fragment: None,
            };
            table
                .observe(&packet, &l7::L7Info::None, 10 + u64::from(i))
                .unwrap();
        }
        Arc::new(Mutex::new(table))
    }

    fn shared(
        trace_tx: &broadcast::Sender<String>,
        flow_table: &Arc<Mutex<FlowTable>>,
    ) -> ConnectionShared {
        let (capture_config_tx, _) = mpsc::channel();
        let (writer_tx, _) = mpsc::sync_channel(1);
        ConnectionShared {
            paused: Arc::new(AtomicBool::new(false)),
            keylog_watcher: Arc::new(Mutex::new(KeyLogWatcher::new())),
            decrypt_state: Arc::new(Mutex::new(HashMap::new())),
            trace_tx: trace_tx.clone(),
            state_tx: watch::Sender::new(None),
            relay_lagged_events: Arc::new(AtomicU64::new(0)),
            capture_config_tx,
            writer_tx,
            writer_active: Arc::new(AtomicBool::new(false)),
            writer_stop_pending: Arc::new(AtomicBool::new(false)),
            capture_config_state: Arc::new(Mutex::new(wire::CaptureConfigJson {
                filter: None,
                snaplen: 65535,
                field_provenance: None,
            })),
            current_interface: Arc::new(Mutex::new(("en0".into(), LOCAL.into()))),
            current_link_type: Arc::new(Mutex::new(parse::LinkType::Ethernet)),
            hostname: "test-host".into(),
            io_shared: Arc::new(capture_agent::io_series::IoSeriesShared::with_random_epoch()),
            flow_table: flow_table.clone(),
            follow_store: None,
            relay_port: None,
            measurements: None,
            scanning: None,
            security: None,
            provenance: false,
            observe_stream_wipe: None,
        }
    }

    /// KAN-414: a connection whose agent has `security` (`None` is
    /// `SECURITY_FINDINGS` off). Returns the shared state too.
    pub(super) fn connect_with_security(
        trace_tx: &broadcast::Sender<String>,
        security: Option<Arc<capture_agent::security::dispatch::SecurityFindings>>,
    ) -> (DuplexStream, Arc<ConnectionShared>) {
        let (agent_end, peer) = tokio::io::duplex(256 * 1024);
        let mut shared = shared(trace_tx, &flow_table_with_samples(0));
        shared.security = security;
        let shared = Arc::new(shared);
        let task_shared = shared.clone();
        tokio::spawn(async move {
            let (read_half, write_half) = tokio::io::split(agent_end);
            serve_connection(BufReader::new(read_half), write_half, &task_shared).await;
        });
        (peer, shared)
    }

    /// KAN-314: `connect` for `delivery_tests`, which need no flows.
    pub(super) fn connect_for_delivery(
        trace_tx: &broadcast::Sender<String>,
        buffer: usize,
    ) -> (DuplexStream, Arc<ConnectionShared>) {
        connect(trace_tx, &flow_table_with_samples(0), buffer)
    }

    /// KAN-226: a connection whose agent has `measurements` (`None` is
    /// `MEASUREMENTS` off), for `measurement_control_tests`.
    pub(super) fn connect_with_measurements(
        trace_tx: &broadcast::Sender<String>,
        measurements: Option<Arc<capture_agent::measurement::dispatch::Dispatcher>>,
    ) -> DuplexStream {
        let (agent_end, peer) = tokio::io::duplex(256 * 1024);
        let mut shared = shared(trace_tx, &flow_table_with_samples(0));
        shared.measurements = measurements;
        tokio::spawn(async move {
            let (read_half, write_half) = tokio::io::split(agent_end);
            serve_connection(BufReader::new(read_half), write_half, &shared).await;
        });
        peer
    }

    /// KAN-402: as `connect_with_measurements`, with `scanning` (`None` is
    /// `ACTIVE_SCAN` off). Returns the shared state too.
    pub(super) fn connect_with_scanning(
        trace_tx: &broadcast::Sender<String>,
        scanning: Option<capture_agent::scan::ScanContext>,
    ) -> (DuplexStream, Arc<ConnectionShared>) {
        let (agent_end, peer) = tokio::io::duplex(256 * 1024);
        let mut shared = shared(trace_tx, &flow_table_with_samples(0));
        shared.scanning = scanning;
        let shared = Arc::new(shared);
        let task_shared = shared.clone();
        tokio::spawn(async move {
            let (read_half, write_half) = tokio::io::split(agent_end);
            serve_connection(BufReader::new(read_half), write_half, &task_shared).await;
        });
        (peer, shared)
    }

    /// Starts `serve_connection` on one end of a duplex pipe with an
    /// internal buffer of `buffer` bytes; returns the peer's end and the
    /// connection's shared state.
    fn connect(
        trace_tx: &broadcast::Sender<String>,
        flow_table: &Arc<Mutex<FlowTable>>,
        buffer: usize,
    ) -> (DuplexStream, Arc<ConnectionShared>) {
        let (agent_end, peer) = tokio::io::duplex(buffer);
        let shared = Arc::new(shared(trace_tx, flow_table));
        let task_shared = shared.clone();
        tokio::spawn(async move {
            let (read_half, write_half) = tokio::io::split(agent_end);
            serve_connection(BufReader::new(read_half), write_half, &task_shared).await;
        });
        (peer, shared)
    }

    fn request_line(n: u8) -> String {
        format!(
            "{{\"type\":\"get_tcp_samples\",\"requestId\":\"{:032x}\",\"connectionId\":\"Tcp-{LOCAL}:51000-{REMOTE}:443\"}}\n",
            n
        )
    }

    async fn next_line<R: tokio::io::AsyncBufRead + Unpin>(
        lines: &mut tokio::io::Lines<R>,
    ) -> serde_json::Value {
        let line = timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("a line in time")
            .unwrap()
            .expect("open");
        serde_json::from_str(&line).unwrap()
    }

    /// A control line padded with an unknown field to exactly `len` bytes,
    /// LF included.
    fn padded_pause(len: usize) -> Vec<u8> {
        let head = b"{\"type\":\"pause\",\"pad\":\"";
        let tail = b"\"}\n";
        let mut line = head.to_vec();
        line.resize(len - tail.len(), b'p');
        line.extend_from_slice(tail);
        line
    }

    #[tokio::test]
    async fn a_control_line_over_the_cap_closes_the_connection_unparsed() {
        let (trace_tx, _keep) = broadcast::channel::<String>(4);
        let flow_table = flow_table_with_samples(4);
        let (peer, shared) = connect(&trace_tx, &flow_table, 256 * 1024);
        let (read, mut write) = tokio::io::split(peer);
        let mut lines = BufReader::new(read).lines();
        assert_eq!(next_line(&mut lines).await["type"], "io_series_status");
        // KAN-314: the capture filter and snap length follow on connect.
        assert_eq!(next_line(&mut lines).await["type"], "capture_config");
        let max = capture_agent::control_line::MAX_CONTROL_LINE_BYTES;
        write.write_all(&padded_pause(max + 1)).await.unwrap();
        // Were it parsed, this would be answered.
        write.write_all(request_line(1).as_bytes()).await.unwrap();
        let end = timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("closed in time");
        assert!(matches!(end, Ok(None)), "connection stayed open: {end:?}");
        assert!(
            !shared.paused.load(Ordering::Relaxed),
            "the oversized line was acted on"
        );
    }

    #[tokio::test]
    async fn a_non_utf8_control_line_closes_the_connection_unparsed() {
        let (trace_tx, _keep) = broadcast::channel::<String>(4);
        let flow_table = flow_table_with_samples(4);
        let (peer, shared) = connect(&trace_tx, &flow_table, 64 * 1024);
        let (read, mut write) = tokio::io::split(peer);
        let mut lines = BufReader::new(read).lines();
        assert_eq!(next_line(&mut lines).await["type"], "io_series_status");
        // KAN-314: the capture filter and snap length follow on connect.
        assert_eq!(next_line(&mut lines).await["type"], "capture_config");
        write
            .write_all(b"{\"type\":\"pause\",\"x\":\"\xff\"}\n")
            .await
            .unwrap();
        write.write_all(request_line(3).as_bytes()).await.unwrap();
        let end = timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("closed in time");
        assert!(matches!(end, Ok(None)), "connection stayed open: {end:?}");
        assert!(!shared.paused.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn a_control_line_at_the_cap_is_acted_on_and_the_next_one_too() {
        let (trace_tx, _keep) = broadcast::channel::<String>(4);
        let flow_table = flow_table_with_samples(4);
        let (peer, shared) = connect(&trace_tx, &flow_table, 256 * 1024);
        let (read, mut write) = tokio::io::split(peer);
        let mut lines = BufReader::new(read).lines();
        assert_eq!(next_line(&mut lines).await["type"], "io_series_status");
        // KAN-314: the capture filter and snap length follow on connect.
        assert_eq!(next_line(&mut lines).await["type"], "capture_config");
        write
            .write_all(&padded_pause(
                capture_agent::control_line::MAX_CONTROL_LINE_BYTES,
            ))
            .await
            .unwrap();
        write.write_all(request_line(2).as_bytes()).await.unwrap();
        assert_eq!(next_line(&mut lines).await["type"], "tcp_samples");
        assert!(
            shared.paused.load(Ordering::Relaxed),
            "the line at the cap was not acted on"
        );
    }

    #[tokio::test]
    async fn a_reply_goes_only_to_the_requester_and_blocks_only_its_own_connection() {
        let (trace_tx, _keep) = broadcast::channel::<String>(4);
        let flow_table = flow_table_with_samples(200);
        let one_reply = wire::answer_tcp_samples(
            &flow_table,
            &match wire::classify_control_line(&request_line(1)) {
                wire::ControlLine::Message(wire::ControlMessage::GetTcpSamples(r)) => r,
                _ => unreachable!(),
            },
            wire::TCP_SAMPLES_MAX_LINE_BYTES,
            false,
        )
        .unwrap();
        let buffer = 1024;
        assert!(
            one_reply.len() > 4 * buffer,
            "the reply must not fit the pipe"
        );

        let (mut requester, requester_state) = connect(&trace_tx, &flow_table, buffer);
        let (bystander, _bystander_state) = connect(&trace_tx, &flow_table, 64 * 1024);
        let mut bystander = BufReader::new(bystander).lines();
        assert_eq!(next_line(&mut bystander).await["type"], "io_series_status");
        // KAN-314: the capture filter and snap length follow on connect.
        assert_eq!(next_line(&mut bystander).await["type"], "capture_config");

        // Two requests with a `pause` between them; the requester reads
        // nothing, so the first reply fills the pipe and parks its task.
        requester
            .write_all(
                format!(
                    "{}{}{}",
                    request_line(1),
                    "{\"type\":\"pause\"}\n",
                    request_line(2)
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !requester_state.paused.load(Ordering::Relaxed),
            "the line after the first request is still unread"
        );

        // The other connection keeps receiving broadcast events, and none of
        // them is a tcp_samples reply.
        for n in 0..10 {
            trace_tx
                .send(format!("{{\"type\":\"test_event\",\"n\":{n}}}\n"))
                .unwrap();
            let event = next_line(&mut bystander).await;
            assert_eq!(
                (event["type"].as_str(), event["n"].as_u64()),
                (Some("test_event"), Some(n))
            );
        }
        assert!(!requester_state.paused.load(Ordering::Relaxed));

        // Draining: both replies, in order, then the events that survived in
        // the 4-slot channel; the six it overwrote are counted as lag.
        let mut requester = BufReader::new(requester).lines();
        assert_eq!(next_line(&mut requester).await["type"], "io_series_status");
        // KAN-314: the capture filter and snap length follow on connect.
        assert_eq!(next_line(&mut requester).await["type"], "capture_config");
        let (mut replies, mut events, mut configs) = (Vec::new(), Vec::new(), 0);
        while replies.len() < 2 || events.len() < 4 {
            let line = next_line(&mut requester).await;
            match line["type"].as_str() {
                Some("tcp_samples") => {
                    replies.push(line["requestId"].as_str().unwrap().to_string())
                }
                Some("test_event") => events.push(line["n"].as_u64().unwrap()),
                // KAN-314: sent again after the lag.
                Some("capture_config") => configs += 1,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(replies, vec![format!("{:032x}", 1), format!("{:032x}", 2)]);
        assert_eq!(events, vec![6, 7, 8, 9]);
        assert_eq!(configs, 1);
        assert_eq!(
            requester_state.relay_lagged_events.load(Ordering::Relaxed),
            6
        );
        assert!(requester_state.paused.load(Ordering::Relaxed));

        // No tcp_samples line ever reached the broadcast channel.
        trace_tx
            .send("{\"type\":\"test_event\",\"n\":99}\n".into())
            .unwrap();
        assert_eq!(next_line(&mut bystander).await["n"], 99);
    }

    // ---------- KAN-110 Task 3c-2: get_stream ----------

    const FOLLOW_RELAY: u16 = 3000;
    const FOLLOW_ID: &str = "Tcp-192.168.1.10:51000-93.184.216.34:80";
    const SECRET: &str = "s3cr3t-bearer-value";

    fn follow_segment_at(
        seq: u32,
        ack_number: u32,
        syn: bool,
        ack: bool,
        payload: &[u8],
        now_ms: u64,
    ) -> follow::FollowSegment<'_> {
        follow::FollowSegment {
            seq,
            ack_number,
            syn,
            ack,
            fin: false,
            rst: false,
            payload,
            now_ms,
        }
    }

    /// A store holding one classified cleartext HTTP exchange whose request
    /// carries a credential.
    fn store_with_exchange() -> Arc<Mutex<follow::FollowStore>> {
        let mut store = follow::FollowStore::new(0xfeed);
        let key = FlowKey::from_connection_id(FOLLOW_ID).unwrap();
        let request =
            format!("GET / HTTP/1.1\r\nAuthorization: Bearer {SECRET}\r\nHost: a\r\n\r\n");
        store.ingest(&key, true, follow_segment_at(1000, 0, true, false, b"", 0));
        store.ingest(
            &key,
            false,
            follow_segment_at(5000, 1001, true, true, b"", 0),
        );
        store.ingest(
            &key,
            true,
            follow_segment_at(1001, 5001, false, true, request.as_bytes(), 0),
        );
        store.ingest(
            &key,
            false,
            follow_segment_at(
                5001,
                1001 + request.len() as u32,
                false,
                true,
                b"HTTP/1.1 200 OK\r\n\r\n",
                0,
            ),
        );
        store.tick(follow::CLASSIFY_MS);
        Arc::new(Mutex::new(store))
    }

    fn connect_follow(
        trace_tx: &broadcast::Sender<String>,
        follow_store: Option<Arc<Mutex<follow::FollowStore>>>,
        buffer: usize,
    ) -> DuplexStream {
        let (agent_end, peer) = tokio::io::duplex(buffer);
        let mut shared = shared(trace_tx, &flow_table_with_samples(0));
        shared.relay_port = follow_store.as_ref().map(|_| FOLLOW_RELAY);
        shared.follow_store = follow_store;
        tokio::spawn(async move {
            let (read_half, write_half) = tokio::io::split(agent_end);
            serve_connection(BufReader::new(read_half), write_half, &shared).await;
        });
        peer
    }

    fn get_stream(n: u8, relay_port: u16) -> String {
        format!(
            "{{\"type\":\"get_stream\",\"requestId\":\"{n:032x}\",\"connectionId\":\"{FOLLOW_ID}\",\"c2s\":{{\"offset\":0}},\"s2c\":{{\"offset\":0}},\"relayPort\":{relay_port}}}\n"
        )
    }

    fn observe_follow_wipe() -> (ConnectionShared, mpsc::Receiver<(usize, bool)>) {
        let (trace_tx, _) = broadcast::channel::<String>(4);
        let mut shared = shared(&trace_tx, &flow_table_with_samples(0));
        shared.relay_port = Some(FOLLOW_RELAY);
        shared.follow_store = Some(store_with_exchange());
        let (tx, rx) = mpsc::channel();
        shared.observe_stream_wipe = Some(Box::new(move |bytes| {
            let _ = tx.send((bytes.len(), bytes.iter().all(|byte| *byte == 0)));
        }));
        (shared, rx)
    }

    fn assert_reply_wiped(wipes: &mpsc::Receiver<(usize, bool)>) -> usize {
        let (len, zeroed) = wipes
            .try_recv()
            .expect("observe the reply wipe while its bytes are still allocated");
        assert!(
            len > 0,
            "the observer must see a non-empty reply wiped before it is cleared"
        );
        assert!(zeroed, "the reply was not fully wiped");
        assert!(
            wipes.try_recv().is_err(),
            "each reply is wiped once before clearing"
        );
        len
    }

    async fn follow_reply_started(
        shared: ConnectionShared,
    ) -> (BufReader<DuplexStream>, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncReadExt;

        // The peer takes one byte of the reply, leaving the writer pending
        // on a pipe too small to hold the rest of that reply.
        let (agent_end, peer) = tokio::io::duplex(64);
        let task = tokio::spawn(async move {
            let (read, write) = tokio::io::split(agent_end);
            serve_connection(BufReader::new(read), write, &shared).await;
        });
        let mut peer = BufReader::new(peer);
        let mut bootstrap = String::new();
        timeout(Duration::from_secs(5), peer.read_line(&mut bootstrap))
            .await
            .unwrap()
            .unwrap();
        assert!(bootstrap.contains("\"io_series_status\""));
        // KAN-314: the capture filter and snap length follow on connect.
        let mut config = String::new();
        timeout(Duration::from_secs(5), peer.read_line(&mut config))
            .await
            .unwrap()
            .unwrap();
        assert!(config.contains("\"capture_config\""));
        let request = get_stream(1, FOLLOW_RELAY);
        timeout(
            Duration::from_secs(5),
            peer.get_mut().write_all(request.as_bytes()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(5), peer.read_u8())
                .await
                .unwrap()
                .unwrap(),
            b'{'
        );
        (peer, task)
    }

    #[tokio::test]
    async fn follow_reply_is_wiped_after_successful_write() {
        let (shared, wipes) = observe_follow_wipe();
        let (mut peer, task) = follow_reply_started(shared).await;
        let mut line = String::from("{");
        timeout(Duration::from_secs(5), peer.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        let reply: serde_json::Value =
            serde_json::from_str(&line).expect("a complete stream reply");
        assert!(reply["found"] == true && reply["type"] == "stream_data");
        assert!(decoded(&reply, "clientToServer").starts_with(b"GET / HTTP/1.1\r\n"));
        assert_eq!(assert_reply_wiped(&wipes), line.len());
        assert!(!task.is_finished(), "the idle peer must still be connected");
        drop(peer);
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn follow_reply_is_wiped_when_peer_disconnects_during_write() {
        let (shared, wipes) = observe_follow_wipe();
        let (peer, task) = follow_reply_started(shared).await;
        assert!(wipes.try_recv().is_err());
        drop(peer);
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_reply_wiped(&wipes);
    }

    #[tokio::test]
    async fn follow_reply_is_wiped_when_pending_write_is_cancelled() {
        let (shared, wipes) = observe_follow_wipe();
        let (_peer, task) = follow_reply_started(shared).await;
        assert!(wipes.try_recv().is_err());
        task.abort();
        assert!(timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled());
        assert_reply_wiped(&wipes);
    }

    #[tokio::test]
    async fn follow_reply_is_wiped_after_a_writer_error() {
        use std::io;
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::AsyncWrite;

        #[derive(Default)]
        struct FailingWriter {
            offered_reply_bytes: usize,
        }

        impl AsyncWrite for FailingWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                // KAN-314: the two connect lines are written as usual.
                if bytes.starts_with(b"{\"type\":\"io_series_status\"")
                    || bytes.starts_with(b"{\"type\":\"capture_config\"")
                {
                    return Poll::Ready(Ok(bytes.len()));
                }
                assert!(bytes.starts_with(b"{\"type\":\"stream_data\""));
                self.offered_reply_bytes = bytes.len();
                Poll::Ready(Err(io::ErrorKind::Other.into()))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (shared, wipes) = observe_follow_wipe();
        let request = get_stream(1, FOLLOW_RELAY);
        let mut writer = FailingWriter::default();
        timeout(
            Duration::from_secs(5),
            serve_connection(request.as_bytes(), &mut writer, &shared),
        )
        .await
        .unwrap();
        assert_eq!(assert_reply_wiped(&wipes), writer.offered_reply_bytes);
    }

    /// Sends `requests`, then reads until `replies` stream_data lines came.
    async fn ask(peer: DuplexStream, requests: &[String], replies_wanted: usize) -> Vec<String> {
        let (read, mut write) = tokio::io::split(peer);
        let mut lines = BufReader::new(read).lines();
        assert_eq!(next_line(&mut lines).await["type"], "io_series_status");
        // KAN-314: the capture filter and snap length follow on connect.
        assert_eq!(next_line(&mut lines).await["type"], "capture_config");
        // Sent while replies are read, as the relay does: through a small
        // pipe, writing everything first would wait on the agent's replies.
        let requests_text = requests.concat();
        let sender = tokio::spawn(async move {
            write.write_all(requests_text.as_bytes()).await.unwrap();
            write
        });
        let mut replies = Vec::new();
        while replies.len() < replies_wanted {
            let line = timeout(Duration::from_secs(5), lines.next_line())
                .await
                .expect("a reply in time")
                .unwrap()
                .expect("open");
            if line.contains("\"stream_data\"") {
                replies.push(line);
            }
        }
        drop(
            timeout(Duration::from_secs(5), sender)
                .await
                .expect("requests sent"),
        );
        replies
    }

    fn decoded(reply: &serde_json::Value, dir: &str) -> Vec<u8> {
        let b64 = reply["directions"][dir]["dataBase64"].as_str().unwrap();
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap()
    }

    #[tokio::test]
    async fn get_stream_returns_the_masked_conversation_to_the_requester() {
        let (trace_tx, mut other_viewer) = broadcast::channel::<String>(16);
        let peer = connect_follow(&trace_tx, Some(store_with_exchange()), 256 * 1024);
        let replies = ask(peer, &[get_stream(1, FOLLOW_RELAY)], 1).await;
        let reply: serde_json::Value = serde_json::from_str(&replies[0]).unwrap();
        assert_eq!(
            (reply["requestId"].as_str(), reply["found"].as_bool()),
            (Some(&*format!("{:032x}", 1)), Some(true))
        );
        let c2s = decoded(&reply, "clientToServer");
        assert!(c2s.starts_with(b"GET / HTTP/1.1\r\nAuthorization: "));
        assert_eq!(
            decoded(&reply, "serverToClient"),
            b"HTTP/1.1 200 OK\r\n\r\n"
        );
        assert!(!replies[0].contains(SECRET), "the line carries the secret");
        assert!(
            !String::from_utf8_lossy(&c2s).contains(SECRET),
            "the bytes carry the secret"
        );
        assert!(
            other_viewer.try_recv().is_err(),
            "the reply reached the broadcast channel"
        );
    }

    #[tokio::test]
    async fn get_stream_expires_replay_before_the_next_emitter_tick() {
        let (trace_tx, _keep) = broadcast::channel::<String>(4);
        let store = store_with_exchange();
        store
            .lock()
            .unwrap()
            .finish_replay(Instant::now() - follow::REPLAY_EOF_RETENTION);
        assert_eq!(store.lock().unwrap().flow_count(), 1);
        let peer = connect_follow(&trace_tx, Some(Arc::clone(&store)), 64 * 1024);
        let reply: serde_json::Value =
            serde_json::from_str(&ask(peer, &[get_stream(2, FOLLOW_RELAY)], 1).await[0]).unwrap();
        assert_eq!(reply["found"], false);
        assert!(decoded(&reply, "clientToServer").is_empty());
        assert!(decoded(&reply, "serverToClient").is_empty());
        assert_eq!(store.lock().unwrap().flow_count(), 0);
    }

    #[tokio::test]
    async fn get_stream_with_follow_stream_off_says_disabled() {
        let (trace_tx, _keep) = broadcast::channel::<String>(4);
        let peer = connect_follow(&trace_tx, None, 64 * 1024);
        let reply: serde_json::Value =
            serde_json::from_str(&ask(peer, &[get_stream(2, FOLLOW_RELAY)], 1).await[0]).unwrap();
        assert_eq!(
            (reply["enabled"].as_bool(), reply["found"].as_bool()),
            (Some(false), Some(false))
        );
    }

    #[tokio::test]
    async fn get_stream_from_another_relay_port_gets_no_content() {
        let (trace_tx, _keep) = broadcast::channel::<String>(4);
        let peer = connect_follow(&trace_tx, Some(store_with_exchange()), 64 * 1024);
        let reply: serde_json::Value =
            serde_json::from_str(&ask(peer, &[get_stream(3, 3001)], 1).await[0]).unwrap();
        assert_eq!(reply["unavailable"], "relay_port_mismatch");
        assert_eq!(reply["directions"]["clientToServer"]["dataBase64"], "");
    }

    #[tokio::test]
    async fn a_malformed_get_stream_is_ignored_and_the_next_is_answered() {
        let (trace_tx, _keep) = broadcast::channel::<String>(4);
        let peer = connect_follow(&trace_tx, Some(store_with_exchange()), 64 * 1024);
        let bad = get_stream(4, FOLLOW_RELAY).replace(&format!("{:032x}", 4), "NOT-HEX");
        let replies = ask(peer, &[bad, get_stream(5, FOLLOW_RELAY)], 1).await;
        let reply: serde_json::Value = serde_json::from_str(&replies[0]).unwrap();
        assert_eq!(reply["requestId"], format!("{:032x}", 5));
    }

    #[tokio::test]
    async fn replies_behind_a_slow_reader_arrive_whole_and_in_order() {
        let (trace_tx, _keep) = broadcast::channel::<String>(64);
        // A pipe far smaller than one reply: each write waits for the reader.
        let peer = connect_follow(&trace_tx, Some(store_with_exchange()), 64);
        let event_tx = trace_tx.clone();
        let events = tokio::spawn(async move {
            for _ in 0..20 {
                let _ = event_tx.send("{\"type\":\"pause_marker\"}\n".to_string());
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        let requests: Vec<String> = (10..14).map(|n| get_stream(n, FOLLOW_RELAY)).collect();
        let replies = ask(peer, &requests, requests.len()).await;
        events.await.unwrap();
        for (n, line) in (10..14).zip(&replies) {
            let reply: serde_json::Value =
                serde_json::from_str(line).expect("a whole JSON line, not interleaved");
            assert_eq!(reply["requestId"], format!("{n:032x}"));
        }
    }

    // KAN-287: a capture-file control must never block a tokio worker on
    // the writer's bounded std channel. Each test runs serve_connection on
    // its own single-threaded runtime in a separate thread, so a blocking
    // send stalls only that runtime: the test thread waits with a timeout,
    // then drains the queue so a stalled runtime can still finish.

    /// The writer's queue, filled to its one slot with a Stats command.
    fn full_writer_queue() -> (
        mpsc::SyncSender<WriterCommand>,
        mpsc::Receiver<WriterCommand>,
    ) {
        let (writer_tx, writer_rx) = mpsc::sync_channel::<WriterCommand>(1);
        writer_tx
            .try_send(WriterCommand::Stats {
                received: 0,
                dropped: 0,
            })
            .unwrap();
        (writer_tx, writer_rx)
    }

    /// Starts `serve_connection` against `shared`; returns the peer's lines
    /// (past the bootstrap event) and its write half.
    async fn open(
        shared: &Arc<ConnectionShared>,
    ) -> (
        tokio::io::Lines<BufReader<tokio::io::ReadHalf<DuplexStream>>>,
        tokio::io::WriteHalf<DuplexStream>,
    ) {
        let (agent_end, peer) = tokio::io::duplex(64 * 1024);
        let task_shared = shared.clone();
        tokio::spawn(async move {
            let (read_half, write_half) = tokio::io::split(agent_end);
            serve_connection(BufReader::new(read_half), write_half, &task_shared).await;
        });
        let (read, write) = tokio::io::split(peer);
        let mut lines = BufReader::new(read).lines();
        assert_eq!(next_line(&mut lines).await["type"], "io_series_status");
        // KAN-314: the capture filter and snap length follow on connect.
        assert_eq!(next_line(&mut lines).await["type"], "capture_config");
        (lines, write)
    }

    /// Runs `body` on a fresh current-thread runtime in its own thread and
    /// waits up to 5s for the value it reports. Afterwards it drains
    /// `writer_rx` (unblocking a runtime stuck in a blocking send) and
    /// returns what was queued, in order, with the reported value.
    fn run_isolated<F, Fut>(
        writer_rx: mpsc::Receiver<WriterCommand>,
        body: F,
    ) -> (Option<serde_json::Value>, Vec<WriterCommand>)
    where
        F: FnOnce(mpsc::Sender<serde_json::Value>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()>,
    {
        let (report_tx, report_rx) = mpsc::channel();
        let runtime = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(body(report_tx));
        });
        let reported = report_rx.recv_timeout(Duration::from_secs(5)).ok();
        let mut queued = Vec::new();
        while let Ok(command) = writer_rx.recv_timeout(Duration::from_millis(500)) {
            queued.push(command);
        }
        // A stalled body may give up waiting and panic on its own thread;
        // what the test asserts is `reported` and `queued`.
        let _ = runtime.join();
        (reported, queued)
    }

    fn capture_file_path() -> String {
        std::env::temp_dir()
            .join("kan-287-test.pcapng")
            .display()
            .to_string()
    }

    #[test]
    fn a_stop_waiting_on_a_full_writer_queue_does_not_stall_other_connections() {
        let (trace_tx, _keep) = broadcast::channel::<String>(16);
        let flow_table = flow_table_with_samples(1);
        let (writer_tx, writer_rx) = full_writer_queue();
        let mut state = shared(&trace_tx, &flow_table);
        state.writer_tx = writer_tx;
        state.writer_active.store(true, Ordering::Relaxed);
        let shared = Arc::new(state);
        let observed = shared.clone();
        let events = trace_tx.clone();
        let (reported, queued) = run_isolated(writer_rx, move |report| async move {
            let (_a_lines, mut a) = open(&shared).await;
            let (mut b_lines, _b) = open(&shared).await;
            a.write_all(b"{\"type\":\"stop_capture_file\"}\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            events.send("{\"type\":\"probe\"}\n".to_string()).unwrap();
            let _ = report.send(next_line(&mut b_lines).await);
        });
        assert_eq!(
            reported.expect("connection B got no event while A's Stop waited")["type"],
            "probe"
        );
        // The Stop still reaches the writer, after what was queued before it.
        assert!(matches!(
            queued.as_slice(),
            [WriterCommand::Stats { .. }, WriterCommand::Stop]
        ));
        // And the capture thread stops feeding the queue at once.
        assert!(!observed.writer_active.load(Ordering::Relaxed));
    }

    #[test]
    fn a_repeated_stop_while_one_is_pending_queues_only_one() {
        let (trace_tx, _keep) = broadcast::channel::<String>(16);
        let flow_table = flow_table_with_samples(1);
        let (writer_tx, writer_rx) = full_writer_queue();
        let mut state = shared(&trace_tx, &flow_table);
        state.writer_tx = writer_tx;
        let shared = Arc::new(state);
        let events = trace_tx.clone();
        let (reported, queued) = run_isolated(writer_rx, move |report| async move {
            let (mut lines, mut write) = open(&shared).await;
            for _ in 0..3 {
                write
                    .write_all(b"{\"type\":\"stop_capture_file\"}\n")
                    .await
                    .unwrap();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            events.send("{\"type\":\"probe\"}\n".to_string()).unwrap();
            let _ = report.send(next_line(&mut lines).await);
        });
        assert_eq!(reported.expect("no event")["type"], "probe");
        // One Stop waits for room; the repeats add no thread and no Stop.
        assert!(matches!(
            queued.as_slice(),
            [WriterCommand::Stats { .. }, WriterCommand::Stop]
        ));
    }

    #[test]
    fn a_start_on_a_full_writer_queue_answers_busy_instead_of_blocking() {
        let (trace_tx, _keep) = broadcast::channel::<String>(16);
        let flow_table = flow_table_with_samples(1);
        let (writer_tx, writer_rx) = full_writer_queue();
        let mut state = shared(&trace_tx, &flow_table);
        state.writer_tx = writer_tx;
        let shared = Arc::new(state);
        let start = format!(
            "{{\"type\":\"start_capture_file\",\"path\":{}}}\n",
            serde_json::json!(capture_file_path())
        );
        let (reported, queued) = run_isolated(writer_rx, move |report| async move {
            let (mut lines, mut write) = open(&shared).await;
            write.write_all(start.as_bytes()).await.unwrap();
            let _ = report.send(next_line(&mut lines).await);
        });
        let event = reported.expect("no answer: the Start blocked");
        assert_eq!(event["type"], "capture_file_error");
        assert!(
            event["message"].as_str().unwrap().contains("busy"),
            "{event}"
        );
        assert!(matches!(queued.as_slice(), [WriterCommand::Stats { .. }]));
    }

    #[test]
    fn a_start_while_a_stop_is_pending_is_refused() {
        let (trace_tx, _keep) = broadcast::channel::<String>(16);
        let flow_table = flow_table_with_samples(1);
        let (writer_tx, writer_rx) = mpsc::sync_channel::<WriterCommand>(4);
        let mut state = shared(&trace_tx, &flow_table);
        state.writer_tx = writer_tx;
        state.writer_stop_pending.store(true, Ordering::SeqCst);
        let shared = Arc::new(state);
        let start = format!(
            "{{\"type\":\"start_capture_file\",\"path\":{}}}\n",
            serde_json::json!(capture_file_path())
        );
        let (reported, queued) = run_isolated(writer_rx, move |report| async move {
            let (mut lines, mut write) = open(&shared).await;
            write.write_all(start.as_bytes()).await.unwrap();
            let _ = report.send(next_line(&mut lines).await);
        });
        let event = reported.expect("no answer");
        assert_eq!(event["type"], "capture_file_error");
        assert!(
            event["message"].as_str().unwrap().contains("still closing"),
            "{event}"
        );
        assert!(queued.is_empty());
    }
}

// KAN-314: state events as whole ticks through a latest-value slot, stream
// events first but capped, and each client's own loss counts.
#[cfg(test)]
mod delivery_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, DuplexStream, WriteHalf};
    use tokio::time::timeout;

    const ROWS: usize = 10_000;
    const SLOW: Duration = Duration::from_micros(5);

    fn connection_line(i: usize) -> String {
        let connection = wire::ConnectionJson {
            id: format!("Tcp-192.168.1.10:{}-93.184.216.34:443", 10_000 + i),
            protocol: "HTTPS/TLS".into(),
            app_layer_protocol: "HTTPS/TLS".into(),
            transport_protocol: "TCP".into(),
            osi_stack: "L4:Tcp -> L3:IP".into(),
            local_addr: "192.168.1.10".into(),
            local_port: (10_000 + i) as u16,
            remote_addr: "93.184.216.34".into(),
            remote_port: 443,
            process_name: "Safari".into(),
            pid: 1234,
            rx_speed: 1234.5,
            tx_speed: 678.9,
            rx_bytes_total: 123_456_789,
            tx_bytes_total: 9_876_543,
            latency_ms: Some(23.4),
            packet_loss: 0.0,
            status: "ESTABLISHED".into(),
            encryption: "TLS".into(),
            sparkline: vec![],
            ja3_fingerprint: None,
            ja3_label: None,
            field_provenance: None,
        };
        // A connection-sized filler state line. The writer never looks at
        // a line's type, and 10,000 of them per tick (rather than ten
        // connections_snapshot parts) is what makes a reader slow.
        format!(
            "{{\"type\":\"test_state_row\",\"row\":{}}}\n",
            serde_json::to_string(&connection).unwrap()
        )
    }

    fn tick_of(tick: u64, rows: usize) -> Arc<TickState> {
        Arc::new(frame_tick(
            tick,
            0,
            0,
            (0..rows).map(connection_line).collect(),
        ))
    }

    fn json(line: &str) -> serde_json::Value {
        serde_json::from_str(line).expect("every line is whole JSON")
    }

    fn type_of(line: &str) -> String {
        json(line)["type"].as_str().unwrap_or_default().to_string()
    }

    type Lines = Arc<Mutex<Vec<String>>>;

    /// Reads every line, spinning `per_line` on each. The write half is
    /// returned so the agent doesn't see the connection close.
    fn spawn_reader(peer: DuplexStream, per_line: Duration) -> (Lines, WriteHalf<DuplexStream>) {
        let (read, write) = tokio::io::split(peer);
        let lines: Lines = Arc::default();
        let sink = lines.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(read).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let spin = Instant::now();
                while spin.elapsed() < per_line {}
                sink.lock().unwrap().push(line);
            }
        });
        (lines, write)
    }

    async fn wait_for(lines: &Lines, done: impl Fn(&[String]) -> bool) {
        timeout(Duration::from_secs(60), async {
            while !done(&lines.lock().unwrap()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("condition reached in time");
    }

    fn saw_tick_end(lines: &[String], tick: u64) -> bool {
        let end = format!("{{\"type\":\"tick_end\",\"tick\":{tick}}}");
        lines.iter().rev().any(|l| *l == end)
    }

    struct Group {
        tick: u64,
        state_lines: usize,
        complete: bool,
        max_stream_run: usize,
    }

    /// The ticks a client received, with any stream lines between two of
    /// a tick's state lines counted as runs.
    fn groups(lines: &[String]) -> Vec<Group> {
        let mut out: Vec<Group> = Vec::new();
        let mut open = false;
        let mut run = 0;
        for line in lines {
            let value = json(line);
            match value["type"].as_str().unwrap_or_default() {
                "tick_begin" => {
                    open = true;
                    run = 0;
                    out.push(Group {
                        tick: value["tick"].as_u64().unwrap(),
                        state_lines: 0,
                        complete: false,
                        max_stream_run: 0,
                    });
                }
                "tick_end" => {
                    let group = out.last_mut().expect("tick_end after tick_begin");
                    assert_eq!(Some(group.tick), value["tick"].as_u64());
                    group.complete = true;
                    open = false;
                }
                "test_state_row" if open => {
                    out.last_mut().unwrap().state_lines += 1;
                    run = 0;
                }
                _ if open => {
                    run += 1;
                    let group = out.last_mut().unwrap();
                    group.max_stream_run = group.max_stream_run.max(run);
                }
                _ => {}
            }
        }
        out
    }

    fn last_delivery_status(lines: &[String]) -> Option<serde_json::Value> {
        lines
            .iter()
            .rev()
            .find(|l| type_of(l) == "delivery_status")
            .map(|l| json(l))
    }

    // Review of #384: the per-tick copy used to announce the reset.
    #[test]
    fn an_interface_switch_announces_the_reset_capture_config() {
        let (tx, mut rx) = broadcast::channel::<String>(8);
        let state = Mutex::new(wire::CaptureConfigJson {
            filter: Some("tcp port 443".into()),
            snaplen: 128,
            field_provenance: None,
        });
        reset_capture_config_for_switch(&state, &tx);
        let line = rx.try_recv().expect("capture_config sent");
        let event = json(&line);
        assert_eq!(event["type"], "capture_config");
        assert!(event["config"]["filter"].is_null());
        assert_eq!(event["config"]["snaplen"], DEFAULT_SNAPLEN);
        assert_eq!(state.lock().unwrap().filter, None);
    }

    // KAN-215: the labels set once at startup survive an interface switch.
    #[test]
    fn an_interface_switch_keeps_capture_config_labels() {
        let (tx, mut rx) = broadcast::channel::<String>(8);
        let state = Mutex::new(
            wire::CaptureConfigJson {
                filter: Some("tcp port 443".into()),
                snaplen: 128,
                field_provenance: None,
            }
            .with_provenance(true),
        );
        reset_capture_config_for_switch(&state, &tx);
        let event = json(&rx.try_recv().expect("capture_config sent"));
        assert_eq!(
            event["config"]["fieldProvenance"]["filter"]["source"],
            "agent"
        );
        assert!(state.lock().unwrap().field_provenance.is_some());
    }

    #[test]
    fn a_tick_is_published_whole_and_framed() {
        let state = frame_tick(7, 2, 1_790_400_000_000, vec!["a\n".into(), "b\n".into()]);
        assert_eq!(state.tick, 7);
        assert_eq!(state.lines.len(), 4);
        assert_eq!(
            state.lines[0],
            "{\"type\":\"tick_begin\",\"tick\":7,\"interfaceEpoch\":2,\"agentTimeMs\":1790400000000}\n"
        );
        assert_eq!(&state.lines[1..3], &["a\n".to_string(), "b\n".to_string()]);
        assert_eq!(state.lines[3], "{\"type\":\"tick_end\",\"tick\":7}\n");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_new_client_gets_the_capture_config_at_once() {
        let (tx, _keep) = broadcast::channel::<String>(1024);
        let (peer, _shared) = tcp_samples_reply_path_tests::connect_for_delivery(&tx, 64 * 1024);
        let (lines, _write) = spawn_reader(peer, Duration::ZERO);
        wait_for(&lines, |l| l.len() >= 2).await;
        let lines = lines.lock().unwrap();
        assert_eq!(type_of(&lines[0]), "io_series_status");
        assert_eq!(type_of(&lines[1]), "capture_config");
        assert_eq!(json(&lines[1])["config"]["snaplen"], 65535);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reader_that_keeps_up_gets_every_tick_whole() {
        let (tx, _keep) = broadcast::channel::<String>(1024);
        let (peer, shared) = tcp_samples_reply_path_tests::connect_for_delivery(&tx, 64 * 1024);
        let (lines, _write) = spawn_reader(peer, Duration::ZERO);
        for tick in 1..=5 {
            shared.state_tx.send_replace(Some(tick_of(tick, ROWS)));
            wait_for(&lines, |l| saw_tick_end(l, tick)).await;
        }
        let groups = groups(&lines.lock().unwrap());
        assert_eq!(
            groups.iter().map(|g| g.tick).collect::<Vec<_>>(),
            [1, 2, 3, 4, 5]
        );
        assert!(groups.iter().all(|g| g.complete && g.state_lines == ROWS));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_slow_reader_gets_only_whole_ticks_the_newest_last_and_control_events() {
        let (tx, _keep) = broadcast::channel::<String>(1024);
        let (peer, shared) = tcp_samples_reply_path_tests::connect_for_delivery(&tx, 64 * 1024);
        let (lines, _write) = spawn_reader(peer, SLOW);
        // Built first: a debug build takes longer to encode a tick than a
        // 5 µs reader takes to read one.
        let ticks: Vec<_> = (1..=5).map(|tick| tick_of(tick, ROWS)).collect();
        for state in ticks {
            let tick = state.tick;
            shared.state_tx.send_replace(Some(state));
            if tick == 3 {
                let _ = tx.send(wire::encode_event(&wire::AgentEvent::InterfaceChanged {
                    interface: wire::InterfaceChangedJson {
                        name: "en1".into(),
                        ip_address: "10.0.0.5".into(),
                    },
                    interface_epoch: 1,
                }));
                let _ = tx.send(wire::encode_event(&wire::AgentEvent::CaptureConfigError {
                    message: "bad filter".into(),
                }));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        wait_for(&lines, |l| saw_tick_end(l, 5)).await;
        // The status is rate-limited to one a second.
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        let lines = lines.lock().unwrap();
        let groups = groups(&lines);
        assert!(groups.iter().all(|g| g.complete && g.state_lines == ROWS));
        assert_eq!(groups.last().unwrap().tick, 5);
        assert!(
            groups.len() < 5,
            "a 5 µs reader should skip ticks: {:?}",
            groups.iter().map(|g| g.tick).collect::<Vec<_>>()
        );
        let status = last_delivery_status(&lines).expect("a delivery_status");
        assert_eq!(
            status["stateTicksSkipped"].as_u64(),
            Some(5 - groups.len() as u64)
        );
        for control in ["interface_changed", "capture_config_error"] {
            assert!(
                lines.iter().any(|l| type_of(l) == control),
                "{control} arrived"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stuck_reader_holds_at_most_two_ticks() {
        let (tx, _keep) = broadcast::channel::<String>(1024);
        let (_peer, shared) = tcp_samples_reply_path_tests::connect_for_delivery(&tx, 64 * 1024);
        let mut published = Vec::new();
        for tick in 1..=10 {
            let state = tick_of(tick, 1_000);
            published.push(Arc::downgrade(&state));
            shared.state_tx.send_replace(Some(state));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let alive = published
            .iter()
            .filter(|weak| weak.upgrade().is_some())
            .count();
        assert!(alive <= 2, "{alive} ticks still held");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stream_loss_is_reported_only_to_the_client_that_lost() {
        let (tx, _keep) = broadcast::channel::<String>(16);
        let (stuck_peer, _a) = tcp_samples_reply_path_tests::connect_for_delivery(&tx, 4 * 1024);
        let (reading_peer, _b) = tcp_samples_reply_path_tests::connect_for_delivery(&tx, 64 * 1024);
        let (reading, _w) = spawn_reader(reading_peer, Duration::ZERO);
        let event = format!(
            "{{\"type\":\"finding_m\",\"pad\":\"{}\"}}\n",
            "x".repeat(1_000)
        );
        for _ in 0..200 {
            let _ = tx.send(event.clone());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let (stuck, _w2) = spawn_reader(stuck_peer, Duration::ZERO);
        wait_for(&stuck, |l| {
            l.iter().any(|x| type_of(x) == "delivery_status")
        })
        .await;
        let status = last_delivery_status(&stuck.lock().unwrap()).unwrap();
        assert!(status["streamEventsDropped"].as_u64().unwrap() > 0);
        assert_eq!(status["stateTicksSkipped"].as_u64(), Some(0));
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert!(last_delivery_status(&reading.lock().unwrap()).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lines_are_never_split() {
        let (tx, _keep) = broadcast::channel::<String>(1024);
        let (peer, shared) = tcp_samples_reply_path_tests::connect_for_delivery(&tx, 64 * 1024);
        let (lines, _write) = spawn_reader(peer, SLOW);
        let stop = Arc::new(AtomicBool::new(false));
        let injector = {
            let (tx, stop) = (tx.clone(), stop.clone());
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    let _ = tx.send("{\"type\":\"packet_m\"}\n".to_string());
                    tokio::time::sleep(Duration::from_micros(100)).await;
                }
            })
        };
        for tick in 1..=3 {
            shared.state_tx.send_replace(Some(tick_of(tick, ROWS)));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        wait_for(&lines, |l| saw_tick_end(l, 3)).await;
        stop.store(true, Ordering::Relaxed);
        injector.await.unwrap();
        // `json` panics on any line that isn't whole.
        let groups = groups(&lines.lock().unwrap());
        assert!(groups.iter().all(|g| g.complete));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ticks_still_complete_under_constant_stream_load() {
        let (tx, _keep) = broadcast::channel::<String>(1024);
        let (peer, shared) = tcp_samples_reply_path_tests::connect_for_delivery(&tx, 64 * 1024);
        let (lines, _write) = spawn_reader(peer, Duration::ZERO);
        let stop = Arc::new(AtomicBool::new(false));
        let flood = {
            let (tx, stop) = (tx.clone(), stop.clone());
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    for _ in 0..512 {
                        let _ = tx.send("{\"type\":\"packet_m\"}\n".to_string());
                    }
                    tokio::task::yield_now().await;
                }
            })
        };
        wait_for(&lines, |l| l.iter().any(|x| x.contains("packet_m"))).await;
        for tick in 1..=3 {
            shared.state_tx.send_replace(Some(tick_of(tick, 200)));
            wait_for(&lines, |l| saw_tick_end(l, tick)).await;
        }
        stop.store(true, Ordering::Relaxed);
        flood.await.unwrap();
        let groups = groups(&lines.lock().unwrap());
        assert_eq!(groups.len(), 3);
        assert!(groups.iter().all(|g| g.complete && g.state_lines == 200));
        let max_run = groups.iter().map(|g| g.max_stream_run).max().unwrap();
        assert!(max_run > 0, "the flood reached the client");
        assert!(max_run <= MAX_STREAM_LINES_BETWEEN_STATE_LINES, "{max_run}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_filter_change_is_not_undone_by_an_older_tick() {
        let (tx, _keep) = broadcast::channel::<String>(1024);
        let (peer, shared) = tcp_samples_reply_path_tests::connect_for_delivery(&tx, 64 * 1024);
        let (lines, _write) = spawn_reader(peer, SLOW);
        // A tick built before the change, still being written after it.
        shared.state_tx.send_replace(Some(tick_of(1, ROWS)));
        tokio::time::sleep(Duration::from_millis(5)).await;
        let _ = tx.send(wire::encode_event(&wire::AgentEvent::CaptureConfig {
            config: wire::CaptureConfigJson {
                filter: Some("tcp port 443".into()),
                snaplen: 65535,
                field_provenance: None,
            },
        }));
        wait_for(&lines, |l| saw_tick_end(l, 1)).await;
        let lines = lines.lock().unwrap();
        let last = lines
            .iter()
            .rev()
            .find(|l| type_of(l) == "capture_config")
            .unwrap();
        assert_eq!(json(last)["config"]["filter"], "tcp port 443");
    }
}

#[cfg(test)]
mod follow_feed_tests {
    use super::*;
    use capture_agent::follow::{Direction, FollowStore};

    const LOCAL: &str = "192.168.1.10";

    fn tcp(seq: u32, syn: bool, payload: &[u8]) -> parse::ParsedPacket {
        let mut data = Vec::new();
        let builder = etherparse::PacketBuilder::ethernet2([0; 6], [1; 6])
            .ipv4([192, 168, 1, 10], [93, 184, 216, 34], 64)
            .tcp(51000, 80, seq, 65535);
        let builder = if syn { builder.syn() } else { builder.ack(7) };
        builder.write(&mut data, payload).unwrap();
        parse::parse_packet(&data, parse::LinkType::Ethernet).unwrap()
    }

    fn flow(packet: &parse::ParsedPacket) -> (FlowKey, bool) {
        FlowTable::new(vec![LOCAL.to_string()])
            .key_for(packet)
            .unwrap()
    }

    fn stored(store: &FollowStore, key: &FlowKey) -> Option<(u64, u32)> {
        store.with_entry(&key.connection_id(), |e| {
            e.map(|e| {
                (
                    e.generation().counter,
                    e.direction(Direction::C2s).stored_bytes,
                )
            })
        })
    }

    #[test]
    fn a_tcp_frame_becomes_a_segment_with_its_real_header_fields() {
        let packet = tcp(1000, false, b"GET /");
        let segment = follow_segment(&packet, 42).unwrap();
        assert_eq!(
            (segment.seq, segment.ack_number, segment.payload),
            (1000, 7, &b"GET /"[..])
        );
        assert_eq!(
            (
                segment.syn,
                segment.ack,
                segment.fin,
                segment.rst,
                segment.now_ms
            ),
            (false, true, false, false, 42)
        );
        assert!(follow_segment(&tcp(1000, true, b""), 0).unwrap().syn);
    }

    #[test]
    fn an_incomplete_fragment_or_a_non_tcp_frame_is_not_a_segment() {
        let mut fragment = tcp(1000, false, b"GET /");
        fragment.ip_fragment = Some(parse::Ipv4Fragment {
            identification: 1,
            offset_bytes: 0,
            more_fragments: true,
            protocol: 6,
            header: vec![],
            payload: vec![],
        });
        assert!(follow_segment(&fragment, 0).is_none());
        let mut udp = tcp(1000, false, b"dns");
        udp.protocol = parse::TransportProtocol::Udp;
        assert!(follow_segment(&udp, 0).is_none());
    }

    #[test]
    fn only_a_tcp_or_unparsed_cut_frame_stamps_the_snaplen_time() {
        assert!(
            cut_reaches_follow(None),
            "an unparsed frame may have been TCP"
        );
        assert!(cut_reaches_follow(Some(&tcp(1000, false, b"x"))));
        let mut udp = tcp(1000, false, b"dns");
        udp.protocol = parse::TransportProtocol::Udp;
        assert!(!cut_reaches_follow(Some(&udp)));
        let mut fragment = udp.clone();
        fragment.protocol = parse::TransportProtocol::Other;
        fragment.ip_fragment = Some(parse::Ipv4Fragment {
            identification: 1,
            offset_bytes: 8,
            more_fragments: true,
            protocol: 6,
            header: vec![],
            payload: vec![],
        });
        assert!(
            cut_reaches_follow(Some(&fragment)),
            "a fragment of a TCP datagram"
        );
        fragment.ip_fragment.as_mut().unwrap().protocol = 17;
        assert!(
            !cut_reaches_follow(Some(&fragment)),
            "a fragment of a UDP datagram"
        );
        let mut icmp = udp.clone();
        icmp.protocol = parse::TransportProtocol::Icmp;
        assert!(!cut_reaches_follow(Some(&icmp)));
    }

    #[test]
    fn a_frame_is_stored_under_the_flow_tables_key() {
        let store = Mutex::new(FollowStore::new(1));
        let syn = tcp(999, true, b"");
        let data = tcp(1000, false, b"GET / HTTP/1.1\r\n");
        let key = flow(&syn);
        feed_follow_store(&store, None, Some(&key), &syn, 0);
        feed_follow_store(&store, None, Some(&key), &data, 1);
        assert_eq!(stored(&store.lock().unwrap(), &key.0), Some((1, 16)));
        // Without a flow key (ICMP, an unkeyed fragment) nothing is stored.
        feed_follow_store(&store, None, None, &data, 2);
        assert_eq!(store.lock().unwrap().flow_count(), 1);
    }

    #[test]
    fn a_tuple_flow_table_closed_is_dropped_before_the_new_frame() {
        let store = Mutex::new(FollowStore::new(1));
        let data = tcp(1000, false, b"first conversation");
        let key = flow(&data);
        feed_follow_store(&store, None, Some(&key), &data, 0);
        assert_eq!(stored(&store.lock().unwrap(), &key.0), Some((1, 18)));
        // FlowTable expired the stale tuple on this frame's arrival: the new
        // flow starts a new generation instead of continuing the old bytes.
        let reused = tcp(5000, false, b"second");
        feed_follow_store(&store, Some(&key.0), Some(&key), &reused, 1_900_000);
        assert_eq!(stored(&store.lock().unwrap(), &key.0), Some((2, 6)));
    }

    #[test]
    fn every_evicted_flow_is_dropped() {
        let store = Mutex::new(FollowStore::new(1));
        let a = tcp(1000, false, b"a");
        let mut b = tcp(1000, false, b"b");
        b.src_port = Some(51001);
        let (ka, kb) = (flow(&a), flow(&b));
        feed_follow_store(&store, None, Some(&ka), &a, 0);
        feed_follow_store(&store, None, Some(&kb), &b, 0);
        let evicted = flow::EvictedFlows {
            idle: vec![ka.0.clone()],
            capacity: vec![],
        };
        tick_follow_store(&store, &evicted, 1);
        let guard = store.lock().unwrap();
        assert_eq!(
            (stored(&guard, &ka.0), stored(&guard, &kb.0).is_some()),
            (None, true)
        );
        drop(guard);
        let evicted = flow::EvictedFlows {
            idle: vec![],
            capacity: vec![kb.0.clone()],
        };
        tick_follow_store(&store, &evicted, 2);
        assert_eq!(store.lock().unwrap().flow_count(), 0);
    }

    #[test]
    fn the_tick_expires_replay_with_frozen_capture_time() {
        let store = Mutex::new(FollowStore::new(1));
        let first = tcp(1000, false, b"abc");
        let key = flow(&first);
        feed_follow_store(&store, None, Some(&key), &first, 0);
        store
            .lock()
            .unwrap()
            .finish_replay(Instant::now() - follow::REPLAY_EOF_RETENTION);
        tick_follow_store(&store, &flow::EvictedFlows::default(), 0);
        assert_eq!(store.lock().unwrap().flow_count(), 0);
    }

    #[test]
    fn the_tick_advances_capture_time() {
        let store = Mutex::new(FollowStore::new(1));
        let first = tcp(1000, false, b"abc");
        let key = flow(&first);
        feed_follow_store(&store, None, Some(&key), &first, 0);
        // A hole: bytes 1003..1010 are missing, 1010.. is held.
        feed_follow_store(&store, None, Some(&key), &tcp(1010, false, b"xyz"), 0);
        assert_eq!(stored(&store.lock().unwrap(), &key.0), Some((1, 3)));
        tick_follow_store(&store, &flow::EvictedFlows::default(), 1_999);
        assert_eq!(
            stored(&store.lock().unwrap(), &key.0),
            Some((1, 3)),
            "still inside the reorder window"
        );
        tick_follow_store(&store, &flow::EvictedFlows::default(), 2_000);
        assert_eq!(
            stored(&store.lock().unwrap(), &key.0),
            Some((1, 6)),
            "the hole became a gap"
        );
    }
}

/// KAN-226 Task 6: measurement controls through a real `serve_connection`.
#[cfg(test)]
mod measurement_control_tests {
    use super::tcp_samples_reply_path_tests::connect_with_measurements;
    use super::*;
    use capture_agent::measurement::dispatch::{forward, Dispatcher};
    use capture_agent::measurement::runner::{CancelToken, Measurement, Runner, SampleSink};
    use capture_agent::measurement::store::Store;
    use capture_agent::measurement::Failure;
    use serde_json::{json, Value};
    use std::future::Future;
    use std::net::IpAddr;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, DuplexStream, ReadHalf};
    use tokio::time::timeout;

    #[derive(Clone)]
    struct Fake;

    impl Measurement for Fake {
        const KIND: &'static str = "fake";
        const VERSION: u16 = 1;
        const MAX_DEADLINE: Duration = Duration::from_secs(45);

        fn label_sample(_value: &mut serde_json::Value) {}

        fn label_summary(_summary: &mut serde_json::Value) {}

        fn validate(&self, _t: IpAddr, params: &Value) -> Result<Value, Failure> {
            Ok(params.clone())
        }

        // `async fn` would borrow `&self`, and the trait needs a 'static future.
        #[allow(clippy::manual_async_fn)]
        fn run(
            &self,
            _t: IpAddr,
            _e: Value,
            sink: SampleSink,
            _c: CancelToken,
        ) -> impl Future<Output = Result<Value, Failure>> + Send + 'static {
            async move {
                sink.push(json!({ "i": 0 }));
                Ok(json!({ "done": true }))
            }
        }
    }

    fn enabled(trace_tx: &broadcast::Sender<String>) -> Arc<Dispatcher> {
        let (events_tx, events_rx) = broadcast::channel(64);
        tokio::spawn(forward(events_rx, trace_tx.clone()));
        let runner = Runner::new(Arc::new(Mutex::new(Store::default_limits())), events_tx, 0);
        Arc::new(Dispatcher::new(runner).with_kind(Fake))
    }

    type Lines = tokio::io::Lines<BufReader<ReadHalf<DuplexStream>>>;

    /// Splits a peer and reads past the bootstrap lines, so the connection
    /// is subscribed to `trace_tx` when this returns.
    async fn open(peer: DuplexStream) -> (Lines, tokio::io::WriteHalf<DuplexStream>) {
        let (read, write) = tokio::io::split(peer);
        let mut lines = BufReader::new(read).lines();
        for expected in ["io_series_status", "capture_config"] {
            assert_eq!(line_of(&mut lines).await["type"], expected);
        }
        (lines, write)
    }

    async fn line_of(lines: &mut Lines) -> Value {
        let line = timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("a line in time")
            .unwrap()
            .expect("open");
        serde_json::from_str(&line).unwrap()
    }

    /// The next line whose `type` starts with `measurement_`.
    async fn next_measurement(lines: &mut Lines) -> Value {
        loop {
            let v = line_of(lines).await;
            if v["type"]
                .as_str()
                .is_some_and(|t| t.starts_with("measurement_"))
            {
                return v;
            }
        }
    }

    const START: &[u8] =
        b"{\"type\":\"start_measurement\",\"kind\":\"fake\",\"target\":\"127.0.0.1\",\"clientRef\":\"a-1\"}\n";

    #[tokio::test]
    async fn flag_off_refuses_with_measurement_disabled() {
        let (trace_tx, _keep) = broadcast::channel::<String>(64);
        let (mut lines, mut write) = open(connect_with_measurements(&trace_tx, None)).await;
        write.write_all(START).await.unwrap();
        let v = next_measurement(&mut lines).await;
        assert_eq!(v["type"], "measurement_error");
        assert_eq!(v["reason"], "measurement_disabled");
        assert_eq!(v["clientRef"], "a-1");
    }

    #[tokio::test]
    async fn events_reach_a_second_client() {
        let (trace_tx, _keep) = broadcast::channel::<String>(64);
        let d = enabled(&trace_tx);
        let (_a_lines, mut a) = open(connect_with_measurements(&trace_tx, Some(d.clone()))).await;
        let (mut b, _b_write) = open(connect_with_measurements(&trace_tx, Some(d))).await;
        a.write_all(START).await.unwrap();
        let v = next_measurement(&mut b).await;
        assert_eq!(v["type"], "measurement_state");
        assert_eq!(v["state"], "queued");
        assert_eq!(v["clientRef"], "a-1");
    }

    #[tokio::test]
    async fn get_reply_goes_only_to_the_asker() {
        let (trace_tx, _keep) = broadcast::channel::<String>(64);
        let d = enabled(&trace_tx);
        let (mut a_lines, mut a) =
            open(connect_with_measurements(&trace_tx, Some(d.clone()))).await;
        let (mut b, _b_write) = open(connect_with_measurements(&trace_tx, Some(d))).await;
        a.write_all(b"{\"type\":\"get_measurement\",\"id\":\"ms-0-999\"}\n")
            .await
            .unwrap();
        let v = next_measurement(&mut a_lines).await;
        assert_eq!(v["reason"], "not_found");
        // B sees nothing measurement-related.
        a.write_all(START).await.unwrap();
        let v = next_measurement(&mut b).await;
        assert_eq!(v["type"], "measurement_state", "{v}");
    }

    #[tokio::test]
    async fn flag_on_trace_route_refusal_is_reported_not_logged() {
        // 224.0.0.1 is refused before any probe, so the real traceroute
        // kind sends nothing here.
        let (trace_tx, _keep) = broadcast::channel::<String>(64);
        let (events_tx, events_rx) = broadcast::channel(64);
        tokio::spawn(forward(events_rx, trace_tx.clone()));
        let runner = Runner::new(Arc::new(Mutex::new(Store::default_limits())), events_tx, 0);
        let d = Arc::new(
            Dispatcher::new(runner).with_kind(capture_agent::traceroute::TracerouteKind::new()),
        );
        let (mut lines, mut write) = open(connect_with_measurements(&trace_tx, Some(d))).await;
        write
            .write_all(b"{\"type\":\"trace_route\",\"targetIp\":\"224.0.0.1\"}\n")
            .await
            .unwrap();
        let mut seen = Vec::new();
        loop {
            let v = line_of(&mut lines).await;
            assert_ne!(v["type"], "traceroute_hop", "a refused trace sends no hop");
            if v["type"] == "measurement_state" {
                seen.push(v["state"].as_str().unwrap().to_string());
                if v["state"] == "failed" {
                    assert_eq!(v["kind"], "traceroute");
                    assert_eq!(v["failure"]["reason"], "invalid_config");
                    break;
                }
            }
        }
        assert_eq!(seen, ["queued", "failed"]);
    }
}

#[cfg(test)]
mod interface_switch_snapshot_tests {
    use super::{capture_interface_snapshot, reset_flows_for_switch};
    use capture_agent::flow::FlowTable;
    use std::sync::{Arc, Mutex, TryLockError};
    use std::time::{Duration, Instant};

    // KAN-226 (#418 review): a session's capture interface must never pair
    // the new epoch with the old name. The test holds the name lock while a
    // switch runs; if the switch released the flow table before writing the
    // name, the advanced epoch would be readable here beside the old name.
    #[test]
    fn a_switch_never_exposes_the_new_epoch_with_the_old_name() {
        let flows = Arc::new(Mutex::new(FlowTable::new(vec!["10.0.0.2".into()])));
        let iface = Arc::new(Mutex::new(("en0".to_string(), "10.0.0.2".to_string())));
        let old_epoch = flows.lock().unwrap().interface_epoch();

        let name_guard = iface.lock().unwrap();
        let switch = {
            let (flows, iface) = (flows.clone(), iface.clone());
            std::thread::spawn(move || {
                reset_flows_for_switch(
                    &flows,
                    None,
                    &iface,
                    "en1",
                    "10.0.1.2",
                    vec!["10.0.1.2".into()],
                )
            })
        };
        let until = Instant::now() + Duration::from_millis(300);
        while Instant::now() < until {
            match flows.try_lock() {
                Ok(ft) => assert_eq!(
                    ft.interface_epoch(),
                    old_epoch,
                    "the epoch advanced while the old name was still readable"
                ),
                Err(TryLockError::WouldBlock) => {}
                Err(e) => panic!("{e}"),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(name_guard);
        let (_, new_epoch) = switch.join().unwrap();

        assert_eq!(
            capture_interface_snapshot(&flows, &iface),
            ("en1".to_string(), new_epoch)
        );
        assert_ne!(new_epoch, old_epoch);
        assert_eq!(iface.lock().unwrap().1, "10.0.1.2");
    }
}

/// KAN-402: scan controls on a live connection. The handler itself is
/// tested in `capture_agent::scan::dispatch`; this checks the wiring.
#[cfg(test)]
mod scan_control_tests {
    use super::tcp_samples_reply_path_tests::connect_with_scanning;
    use super::*;
    use capture_agent::scan::audit::AuditLog;
    use capture_agent::scan::dispatch::{Resolver, Scanner};
    use capture_agent::scan::policy_state::PolicyState;
    use capture_agent::scan::store::ScanStore;
    use capture_agent::scan::ScanContext;
    use serde_json::Value;
    use std::net::IpAddr;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, DuplexStream, ReadHalf};
    use tokio::time::timeout;

    const EXAMPLE: &[u8] = include_bytes!("../../docs/examples/scan-policy.json");

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("scan-main-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let policy = dir.join("scan-policy.json");
            std::fs::write(&policy, EXAMPLE).unwrap();
            std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
            Self(dir)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Answers every hostname with one in-scope address after `delay`.
    struct Slow(Duration);
    impl Resolver for Slow {
        fn resolve(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            std::thread::sleep(self.0);
            Ok(vec!["192.168.1.20".parse().unwrap()])
        }
    }

    fn scanning(dir: &Dir, trace_tx: &broadcast::Sender<String>, delay: Duration) -> ScanContext {
        let policy = PolicyState::load(Ok(dir.0.join("scan-policy.json")), true);
        let audit = AuditLog::open(&dir.0.join("scan"), 3, wall_clock_ms());
        let store = ScanStore::open(&dir.0.join("scan"), 3, wall_clock_ms());
        ScanContext {
            scanner: Arc::new(Scanner::new(policy, audit, store, 1, trace_tx.clone())),
            resolver: Arc::new(Slow(delay)),
        }
    }

    type Lines = tokio::io::Lines<BufReader<ReadHalf<DuplexStream>>>;

    fn split(peer: DuplexStream) -> (Lines, tokio::io::WriteHalf<DuplexStream>) {
        let (read, write) = tokio::io::split(peer);
        (BufReader::new(read).lines(), write)
    }

    /// Every line that arrives before `quiet` passes with nothing new.
    async fn drain(lines: &mut Lines, quiet: Duration) -> Vec<Value> {
        let mut out = Vec::new();
        while let Ok(Ok(Some(line))) = timeout(quiet, lines.next_line()).await {
            out.push(serde_json::from_str(&line).unwrap());
        }
        out
    }

    fn types(lines: &[Value]) -> Vec<String> {
        lines
            .iter()
            .map(|v| v["type"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    const START: &[u8] = b"{\"type\":\"start_scan\",\"method\":\"discovery\",\"scope\":\"home-lan\",\"targets\":[\"192.168.1.7\"],\"portSet\":\"top100\",\"clientRef\":\"a-1\",\"requestedBy\":{\"via\":\"session\"}}\n";
    const BAD_METHOD: &[u8] = b"{\"type\":\"start_scan\",\"method\":\"nope\",\"scope\":\"home-lan\",\"targets\":[],\"portSet\":\"top100\",\"requestedBy\":{\"via\":\"session\"}}\n";
    const HOSTNAME: &[u8] = b"{\"type\":\"start_scan\",\"method\":\"discovery\",\"scope\":\"home-lan\",\"targets\":[\"printer.lab\"],\"portSet\":\"top100\",\"requestedBy\":{\"via\":\"session\"}}\n";

    #[tokio::test]
    async fn flag_off_connect_output_is_unchanged() {
        let (trace_tx, _) = broadcast::channel(64);
        let (peer, _) = connect_with_scanning(&trace_tx, None);
        let (mut lines, _write) = split(peer);
        let first = drain(&mut lines, Duration::from_millis(300)).await;
        assert_eq!(types(&first), ["io_series_status", "capture_config"]);
    }

    #[tokio::test]
    async fn flag_off_scan_control_gets_scan_disabled() {
        let (trace_tx, _) = broadcast::channel(64);
        let (peer, _) = connect_with_scanning(&trace_tx, None);
        let (mut lines, mut write) = split(peer);
        drain(&mut lines, Duration::from_millis(200)).await;
        write.write_all(START).await.unwrap();
        let reply = drain(&mut lines, Duration::from_millis(300)).await;
        assert_eq!(reply.len(), 1, "{reply:?}");
        assert_eq!(reply[0]["type"], "scan_error");
        assert_eq!(reply[0]["reason"], "scan_disabled");
        assert_eq!(reply[0]["clientRef"], "a-1");
    }

    const LIST: &[u8] = b"{\"type\":\"list_scan_jobs\"}\n";
    const GET: &[u8] = b"{\"type\":\"get_scan_job\",\"id\":\"sj-1-0\"}\n";

    #[tokio::test]
    async fn flag_off_read_controls_get_scan_disabled() {
        let (trace_tx, _) = broadcast::channel(64);
        let (peer, _) = connect_with_scanning(&trace_tx, None);
        let (mut lines, mut write) = split(peer);
        drain(&mut lines, Duration::from_millis(200)).await;
        for (control, request) in [(LIST, "list_scan_jobs"), (GET, "get_scan_job")] {
            write.write_all(control).await.unwrap();
            let reply = drain(&mut lines, Duration::from_millis(300)).await;
            assert_eq!(reply.len(), 1, "{reply:?}");
            assert_eq!(reply[0]["reason"], "scan_disabled");
            assert_eq!(reply[0]["request"], request);
        }
    }

    #[tokio::test]
    async fn list_scan_jobs_reply_goes_only_to_the_asking_connection() {
        let dir = Dir::new("list-routing");
        let (trace_tx, _) = broadcast::channel(64);
        let ctx = scanning(&dir, &trace_tx, Duration::ZERO);
        let (a, _) = connect_with_scanning(&trace_tx, Some(ctx.clone()));
        let (b, _) = connect_with_scanning(&trace_tx, Some(ctx));
        let (mut a_lines, mut a_write) = split(a);
        let (mut b_lines, _b_write) = split(b);
        drain(&mut a_lines, Duration::from_millis(200)).await;
        drain(&mut b_lines, Duration::from_millis(200)).await;
        a_write.write_all(START).await.unwrap();
        drain(&mut a_lines, Duration::from_millis(300)).await;
        drain(&mut b_lines, Duration::from_millis(200)).await;

        a_write.write_all(LIST).await.unwrap();
        let a_got = drain(&mut a_lines, Duration::from_millis(300)).await;
        assert_eq!(types(&a_got), ["scan_job_list"]);
        assert_eq!(a_got[0]["jobs"].as_array().unwrap().len(), 1);
        assert!(drain(&mut b_lines, Duration::from_millis(200))
            .await
            .is_empty());
    }

    #[tokio::test]
    async fn scan_prune_loop_prunes_each_period_with_the_current_clock() {
        let dir = Dir::new("prune-loop");
        let (trace_tx, _) = broadcast::channel(64);
        let now = wall_clock_ms();
        let store_path = dir.0.join("scan").join("store.jsonl");
        let ctx = scanning(&dir, &trace_tx, Duration::ZERO);
        // A line from now: kept by the startup prune, past retention four
        // days on.
        std::fs::write(
            &store_path,
            format!("{{\"kind\":\"result\",\"at\":{now}}}\n"),
        )
        .unwrap();
        let scanner = ctx.scanner.clone();
        let task = spawn_prune(
            Arc::new(move |t| scanner.prune(t)),
            Duration::from_millis(50),
            move || now + 4 * 86_400_000,
        );
        let mut emptied = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            if std::fs::read_to_string(&store_path).unwrap().is_empty() {
                emptied = true;
                break;
            }
        }
        task.abort();
        assert!(emptied, "the loop pruned the expired line");
    }

    #[tokio::test]
    async fn flag_on_connect_writes_scan_policy_status() {
        let dir = Dir::new("status");
        let (trace_tx, _) = broadcast::channel(64);
        let ctx = scanning(&dir, &trace_tx, Duration::ZERO);
        let (peer, _) = connect_with_scanning(&trace_tx, Some(ctx));
        let (mut lines, _write) = split(peer);
        let first = drain(&mut lines, Duration::from_millis(300)).await;
        assert_eq!(
            types(&first),
            ["io_series_status", "capture_config", "scan_policy_status"]
        );
        assert_eq!(first[2]["state"], "available");
    }

    #[tokio::test]
    async fn start_scan_reply_goes_only_to_the_asking_connection_and_scan_job_to_all() {
        let dir = Dir::new("routing");
        let (trace_tx, _) = broadcast::channel(64);
        let ctx = scanning(&dir, &trace_tx, Duration::ZERO);
        let (a, _) = connect_with_scanning(&trace_tx, Some(ctx.clone()));
        let (b, _) = connect_with_scanning(&trace_tx, Some(ctx));
        let (mut a_lines, mut a_write) = split(a);
        let (mut b_lines, _b_write) = split(b);
        drain(&mut a_lines, Duration::from_millis(200)).await;
        drain(&mut b_lines, Duration::from_millis(200)).await;

        a_write.write_all(BAD_METHOD).await.unwrap();
        let a_got = drain(&mut a_lines, Duration::from_millis(300)).await;
        assert_eq!(types(&a_got), ["scan_error"]);
        assert!(drain(&mut b_lines, Duration::from_millis(200))
            .await
            .is_empty());

        a_write.write_all(START).await.unwrap();
        for lines in [&mut a_lines, &mut b_lines] {
            let got = drain(lines, Duration::from_millis(300)).await;
            assert_eq!(types(&got), ["scan_job", "scan_job"], "{got:?}");
            assert_eq!(got[1]["state"], "failed");
        }
    }

    #[tokio::test]
    async fn slow_resolver_does_not_block_cancel_on_the_same_connection() {
        let dir = Dir::new("slow-cancel");
        let (trace_tx, _) = broadcast::channel(64);
        let ctx = scanning(&dir, &trace_tx, Duration::from_secs(2));
        let (peer, _) = connect_with_scanning(&trace_tx, Some(ctx));
        let (mut lines, mut write) = split(peer);
        drain(&mut lines, Duration::from_millis(200)).await;
        write.write_all(HOSTNAME).await.unwrap();
        write
            .write_all(b"{\"type\":\"cancel_scan\",\"id\":\"sj-1-99\"}\n")
            .await
            .unwrap();
        let reply = drain(&mut lines, Duration::from_millis(500)).await;
        assert_eq!(
            types(&reply),
            ["scan_error"],
            "cancel waited behind the resolver"
        );
        assert_eq!(reply[0]["reason"], "not_found");
    }

    #[tokio::test]
    async fn slow_resolver_does_not_block_pause_on_the_same_connection() {
        let dir = Dir::new("slow");
        let (trace_tx, _) = broadcast::channel(64);
        let ctx = scanning(&dir, &trace_tx, Duration::from_secs(2));
        let (peer, shared) = connect_with_scanning(&trace_tx, Some(ctx));
        let (mut lines, mut write) = split(peer);
        drain(&mut lines, Duration::from_millis(200)).await;
        write.write_all(HOSTNAME).await.unwrap();
        write.write_all(b"{\"type\":\"pause\"}\n").await.unwrap();
        let started = Instant::now();
        while !shared.paused.load(Ordering::Relaxed) {
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "pause waited behind the resolver"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

#[cfg(test)]
mod security_control_tests {
    use super::tcp_samples_reply_path_tests::connect_with_security;
    use super::*;
    use capture_agent::security::dispatch::SecurityFindings;
    use capture_agent::security::model::{
        Confidence, ConfidenceLevel, EvidenceKind, EvidenceRef, FindingDraft, Grade, Subject,
    };
    use capture_agent::security::store::FindingStore;
    use serde_json::Value;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, DuplexStream, ReadHalf};
    use tokio::time::timeout;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("security-main-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn security(dir: &Dir, trace_tx: &broadcast::Sender<String>) -> Arc<SecurityFindings> {
        let store = FindingStore::open(&dir.0.join("security"), wall_clock_ms());
        Arc::new(
            SecurityFindings::new(store, true, 1, trace_tx.clone(), wall_clock_ms())
                .with_registry(&["test-code"]),
        )
    }

    fn draft(n: usize) -> FindingDraft {
        FindingDraft {
            code: "test-code",
            grade: Grade::ObservedWeakness,
            detector_id: "det-a",
            detector_version: "1",
            subjects: vec![Subject::Flow { id: n.to_string() }],
            evidence: vec![EvidenceRef {
                kind: EvidenceKind::Frame,
                id: "pkt-1".into(),
                source: None,
                expired: false,
            }],
            confidence: Confidence {
                level: ConfidenceLevel::High,
                reason: "seen".into(),
                field_provenance: None,
            },
            visibility_gaps: vec![],
            summary: "observed".into(),
            basis: None,
            version_only: false,
        }
    }

    type Lines = tokio::io::Lines<BufReader<ReadHalf<DuplexStream>>>;

    fn split(peer: DuplexStream) -> (Lines, tokio::io::WriteHalf<DuplexStream>) {
        let (read, write) = tokio::io::split(peer);
        (BufReader::new(read).lines(), write)
    }

    async fn drain(lines: &mut Lines, quiet: Duration) -> Vec<Value> {
        let mut out = Vec::new();
        while let Ok(Ok(Some(line))) = timeout(quiet, lines.next_line()).await {
            out.push(serde_json::from_str(&line).unwrap());
        }
        out
    }

    fn types(lines: &[Value]) -> Vec<String> {
        lines
            .iter()
            .map(|v| v["type"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    const LIST: &[u8] = b"{\"type\":\"list_security_findings\"}\n";
    const ACK: &[u8] =
        b"{\"type\":\"ack_security_finding\",\"id\":\"sf-1-0\",\"requestedBy\":{\"via\":\"session\"}}\n";

    #[tokio::test]
    async fn flag_off_security_controls_get_findings_disabled() {
        let (trace_tx, _) = broadcast::channel(64);
        let (peer, _) = connect_with_security(&trace_tx, None);
        let (mut lines, mut write) = split(peer);
        drain(&mut lines, Duration::from_millis(200)).await;
        for control in [LIST, ACK] {
            write.write_all(control).await.unwrap();
            let reply = drain(&mut lines, Duration::from_millis(300)).await;
            assert_eq!(types(&reply), ["security_error"], "{reply:?}");
            assert_eq!(reply[0]["reason"], "findings_disabled");
        }
    }

    #[tokio::test]
    async fn flag_on_connect_output_is_unchanged() {
        let dir = Dir::new("connect");
        let (trace_tx, _) = broadcast::channel(64);
        let (peer, _) = connect_with_security(&trace_tx, Some(security(&dir, &trace_tx)));
        let (mut lines, _write) = split(peer);
        let first = drain(&mut lines, Duration::from_millis(300)).await;
        assert_eq!(types(&first), ["io_series_status", "capture_config"]);
    }

    #[tokio::test]
    async fn flag_on_list_reply_goes_only_to_the_asking_connection() {
        let dir = Dir::new("list");
        let (trace_tx, _) = broadcast::channel(64);
        let sec = security(&dir, &trace_tx);
        let (a, _) = connect_with_security(&trace_tx, Some(sec.clone()));
        let (b, _) = connect_with_security(&trace_tx, Some(sec.clone()));
        let (mut a_lines, mut a_write) = split(a);
        let (mut b_lines, _b_write) = split(b);
        drain(&mut a_lines, Duration::from_millis(200)).await;
        drain(&mut b_lines, Duration::from_millis(200)).await;
        sec.record(draft(0), wall_clock_ms()).unwrap();
        for lines in [&mut a_lines, &mut b_lines] {
            let got = drain(lines, Duration::from_millis(300)).await;
            assert_eq!(types(&got), ["security_finding"], "to every client");
        }
        a_write.write_all(LIST).await.unwrap();
        let a_got = drain(&mut a_lines, Duration::from_millis(300)).await;
        assert_eq!(types(&a_got), ["security_finding_list"]);
        assert_eq!(a_got[0]["findings"].as_array().unwrap().len(), 1);
        assert!(drain(&mut b_lines, Duration::from_millis(200))
            .await
            .is_empty());
    }

    #[tokio::test]
    async fn flag_on_delivery_status_counts_dropped_findings() {
        let dir = Dir::new("dropped");
        let (trace_tx, _) = broadcast::channel(256);
        let sec = security(&dir, &trace_tx);
        let (peer, _) = connect_with_security(&trace_tx, Some(sec.clone()));
        let (mut lines, _write) = split(peer);
        drain(&mut lines, Duration::from_millis(200)).await;
        let now = wall_clock_ms();
        for n in 0..21 {
            sec.record(draft(n), now).unwrap();
        }
        let got = timeout(Duration::from_secs(3), async {
            loop {
                let line = lines.next_line().await.unwrap().unwrap();
                let v: Value = serde_json::from_str(&line).unwrap();
                if v["type"] == "delivery_status" {
                    return v;
                }
            }
        })
        .await
        .expect("a delivery_status");
        assert_eq!(got["securityFindingsDropped"], 1);
    }
}
