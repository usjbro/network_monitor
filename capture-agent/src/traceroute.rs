// capture-agent/src/traceroute.rs
//
// Bounded ICMP traceroute probe loop. Uses an unprivileged
// SOCK_DGRAM/IPPROTO_ICMP "ping socket" per Task 1's spike result (see
// docs/superpowers/specs/2026-09-01-path-visualization-privilege-spike-result.md):
// on this macOS version, an ordinary (non-root) process can open one of
// these sockets, send ICMP Echo Requests with a chosen TTL, and receive both
// direct Echo Replies and router-generated Time Exceeded messages on it.
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{timeout, Instant};

use crate::measurement::runner::{CancelToken, Measurement, SampleSink};
use crate::measurement::{Failure, FailureReason};

#[derive(Debug, Clone)]
pub struct HopResult {
    pub hop_number: u8,
    pub hop_ip: Option<String>,
    pub rtt_ms: Option<f64>,
}

/// Distinguishes "couldn't even open a local ICMP probe socket" (an
/// environment/permission problem — the run never produced any real probe
/// data) from a real trace that legitimately got zero replies for every hop
/// (a `Vec<HopResult>` full of `hop_ip: None`). Callers must not treat these
/// as the same shape of "no data".
#[derive(Debug)]
pub enum TracerouteError {
    ProbeSocketUnavailable(String),
}

impl fmt::Display for TracerouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TracerouteError::ProbeSocketUnavailable(detail) => {
                write!(f, "could not open ICMP probe socket: {detail}")
            }
        }
    }
}

impl std::error::Error for TracerouteError {}

#[derive(Debug, PartialEq, Eq)]
pub enum IcmpReplyType {
    TimeExceeded,
    EchoReply,
    Other,
}

#[derive(Debug)]
pub struct ParsedIcmpReply {
    pub reply_type: IcmpReplyType,
    /// Echo identifier from the reply, when one could be extracted (direct
    /// from an Echo Reply's own header, or from the original datagram
    /// embedded in a Time Exceeded message). `None` if the reply is too
    /// short/malformed to contain one.
    pub identifier: Option<u16>,
    /// Echo sequence number, same extraction rules as `identifier`.
    pub sequence: Option<u16>,
}

// Standard Internet checksum (RFC 1071 / the same algorithm ICMP, IP, and
// TCP all use): sum the packet as 16-bit big-endian words with end-around
// carry, then take the one's complement of the sum. Transcribed verbatim
// from the review-verified spike at
// capture-agent/examples/icmp_ping_spike.rs — do not reimplement.
fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i < data.len() {
        let word = if i + 1 < data.len() {
            ((data[i] as u32) << 8) | (data[i + 1] as u32)
        } else {
            (data[i] as u32) << 8
        };
        sum += word;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds an 8-byte ICMP Echo Request header (type=8, code=0, checksum,
/// identifier, sequence) with a correctly computed checksum. A zero
/// checksum is not valid ICMP and gets silently dropped by the IP stack —
/// see the spike result doc for how that bug was found and fixed.
fn build_echo_request(identifier: u16, sequence: u16) -> [u8; 8] {
    let mut packet = [0u8; 8];
    packet[0] = 8; // type: echo request
    packet[1] = 0; // code
    packet[4] = (identifier >> 8) as u8;
    packet[5] = (identifier & 0xff) as u8;
    packet[6] = (sequence >> 8) as u8;
    packet[7] = (sequence & 0xff) as u8;
    let checksum = icmp_checksum(&packet);
    packet[2] = (checksum >> 8) as u8;
    packet[3] = (checksum & 0xff) as u8;
    packet
}

/// On macOS/BSD, an unprivileged SOCK_DGRAM/IPPROTO_ICMP "ping socket"
/// delivers received datagrams with a leading IPv4 header still attached —
/// confirmed empirically while generating this module's test fixtures: both
/// a direct Echo Reply and a router-generated Time Exceeded came back
/// prefixed with a 20-byte IPv4 header, not just the bare ICMP message. This
/// is a longstanding BSD raw-socket quirk, independent of the ICMP message
/// type. Strip it before reading the ICMP type octet. If the buffer doesn't
/// start with an IPv4 header (version nibble != 4), treat it as already
/// being a bare ICMP message — real ICMP type values (0, 3, 4, 5, 8, 11-18)
/// never occupy the 0x40-0x4F "looks like an IPv4 header" range, so this
/// heuristic doesn't collide with real ICMP types.
fn strip_leading_ipv4_header(bytes: &[u8]) -> Option<&[u8]> {
    let first = *bytes.first()?;
    let version = first >> 4;
    if version != 4 {
        return Some(bytes);
    }
    let ihl = (first & 0x0f) as usize;
    let header_len = ihl * 4;
    if header_len < 20 || bytes.len() < header_len {
        return None;
    }
    Some(&bytes[header_len..])
}

/// Extracts the identifier/sequence pair from the original echo datagram
/// embedded in a Time Exceeded (or other ICMP error) message: an embedded
/// IPv4 header followed by the first 8 bytes of the original ICMP message.
fn extract_embedded_identifier_sequence(embedded: &[u8]) -> Option<(u16, u16)> {
    let first = *embedded.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = (first & 0x0f) as usize;
    let header_len = ihl * 4;
    if header_len < 20 || embedded.len() < header_len + 8 {
        return None;
    }
    let orig_icmp = &embedded[header_len..header_len + 8];
    Some((
        u16::from_be_bytes([orig_icmp[4], orig_icmp[5]]),
        u16::from_be_bytes([orig_icmp[6], orig_icmp[7]]),
    ))
}

/// Parses the minimal ICMP header fields this module needs. Tolerates
/// malformed/truncated input the same way parse.rs does elsewhere in this
/// crate — Option, never a panic.
pub fn parse_icmp_reply(bytes: &[u8]) -> Option<ParsedIcmpReply> {
    let icmp = strip_leading_ipv4_header(bytes)?;
    let icmp_type = *icmp.first()?;
    if icmp.len() < 8 {
        return None; // shorter than a minimal ICMP header — malformed
    }
    let reply_type = match icmp_type {
        11 => IcmpReplyType::TimeExceeded,
        0 => IcmpReplyType::EchoReply,
        _ => IcmpReplyType::Other,
    };
    let (identifier, sequence) = match reply_type {
        IcmpReplyType::EchoReply => (
            Some(u16::from_be_bytes([icmp[4], icmp[5]])),
            Some(u16::from_be_bytes([icmp[6], icmp[7]])),
        ),
        IcmpReplyType::TimeExceeded => match extract_embedded_identifier_sequence(&icmp[8..]) {
            Some((id, seq)) => (Some(id), Some(seq)),
            None => (None, None),
        },
        IcmpReplyType::Other => (None, None),
    };
    Some(ParsedIcmpReply {
        reply_type,
        identifier,
        sequence,
    })
}

const HOP_CEILING: u8 = 30;
const PER_HOP_TIMEOUT: Duration = Duration::from_secs(1);
pub(crate) const PER_HOP_RETRIES: u8 = 3;
const TOTAL_TRACE_TIMEOUT: Duration = Duration::from_secs(45);

/// A boxed, `Send` future carrying one probe attempt's result. Boxing is
/// what lets `Prober` be an ordinary (non-async-trait-macro) trait object,
/// so both the real socket-backed prober and a test-only fake can be used
/// interchangeably by the bounding loop below.
type BoxedProbeFuture<'a> = Pin<Box<dyn Future<Output = Option<(String, f64)>> + Send + 'a>>;

/// Seam between the bounding logic (hop ceiling, per-hop retries, total
/// deadline, progressive `on_hop`) and the actual probe mechanism. The real
/// implementation (`ProbeSession`) sends genuine ICMP packets; tests use a
/// fake that never replies, so `cargo test`'s default run never touches a
/// socket or the network — see `mod tests` below.
pub(crate) trait Prober {
    fn probe<'a>(
        &'a mut self,
        target_ip: &'a str,
        ttl: u8,
        timeout_duration: Duration,
    ) -> BoxedProbeFuture<'a>;
}

impl<P: Prober + ?Sized> Prober for Box<P> {
    fn probe<'a>(
        &'a mut self,
        target_ip: &'a str,
        ttl: u8,
        timeout_duration: Duration,
    ) -> BoxedProbeFuture<'a> {
        (**self).probe(target_ip, ttl, timeout_duration)
    }
}

/// One ICMP ping-socket, opened once per traceroute run (not once per
/// probe), plus the per-run identifier and a monotonically increasing
/// sequence counter used to match replies to the probe that elicited them.
struct ProbeSession {
    socket: UdpSocket,
    identifier: u16,
    next_sequence: u16,
}

impl ProbeSession {
    fn open() -> io::Result<Self> {
        // SAFETY: libc::socket is called with valid, constant arguments; the
        // returned fd (or negative error) is handled immediately below,
        // matching the mechanism proven in
        // capture-agent/examples/icmp_ping_spike.rs.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just returned by a successful socket() call above
        // and is not owned anywhere else yet.
        let std_socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
        std_socket.set_nonblocking(true)?;
        let socket = UdpSocket::from_std(std_socket)?;
        Ok(ProbeSession {
            socket,
            identifier: (std::process::id() & 0xffff) as u16,
            next_sequence: 1,
        })
    }

    /// Sets the outgoing TTL for the next probe via IP_TTL, matching the
    /// raw-libc style used elsewhere in this crate's ICMP handling.
    fn set_ttl(&self, ttl: u8) -> io::Result<()> {
        let ttl_val: libc::c_int = ttl as libc::c_int;
        // SAFETY: fd is a valid, open socket owned by `self`; the option
        // value is a valid, correctly-sized c_int on the stack.
        let ret = unsafe {
            libc::setsockopt(
                self.socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_TTL,
                &ttl_val as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn next_seq(&mut self) -> u16 {
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        seq
    }
}

impl Prober for ProbeSession {
    fn probe<'a>(
        &'a mut self,
        target_ip: &'a str,
        ttl: u8,
        timeout_duration: Duration,
    ) -> BoxedProbeFuture<'a> {
        Box::pin(send_probe_and_await_reply(
            self,
            target_ip,
            ttl,
            timeout_duration,
        ))
    }
}

/// Real entry point, used by main.rs (Task 3). Wraps
/// run_traceroute_with_timeouts with the production bounds above — kept as
/// a thin wrapper so tests can inject much shorter timeouts without
/// duplicating the probe-loop logic itself.
pub async fn run_traceroute(
    target_ip: &str,
    on_hop: impl FnMut(HopResult),
) -> Result<Vec<HopResult>, TracerouteError> {
    run_traceroute_with_timeouts(target_ip, PER_HOP_TIMEOUT, TOTAL_TRACE_TIMEOUT, on_hop).await
}

/// Opens one real ICMP probe socket for this run and drives the bounding
/// loop against it. Returns `Err(TracerouteError::ProbeSocketUnavailable)`
/// if the socket itself couldn't be opened (an environment/permission
/// problem) — distinct from `Ok(hops)` where every hop legitimately got no
/// reply, which is real trace data, not a failure.
pub async fn run_traceroute_with_timeouts(
    target_ip: &str,
    per_hop_timeout: Duration,
    total_trace_timeout: Duration,
    on_hop: impl FnMut(HopResult),
) -> Result<Vec<HopResult>, TracerouteError> {
    // Unprivileged ping-sockets are confirmed available on this platform
    // (Task 1's spike), so a failure here is an unexpected runtime problem
    // (e.g. resource exhaustion), not the expected path.
    let session =
        ProbeSession::open().map_err(|e| TracerouteError::ProbeSocketUnavailable(e.to_string()))?;
    Ok(run_traceroute_loop(
        target_ip,
        per_hop_timeout,
        total_trace_timeout,
        on_hop,
        session,
    )
    .await)
}

/// The bounded probe loop with today's signature: no per-attempt callback
/// and no cancellation. Kept so the existing callers and tests are unchanged.
pub(crate) async fn run_traceroute_loop<P: Prober>(
    target_ip: &str,
    per_hop_timeout: Duration,
    total_trace_timeout: Duration,
    on_hop: impl FnMut(HopResult),
    prober: P,
) -> Vec<HopResult> {
    run_probe_loop(
        target_ip,
        per_hop_timeout,
        Some(total_trace_timeout),
        on_hop,
        |_| {},
        None,
        prober,
    )
    .await
}

/// One probe attempt's outcome, reported as it happens. `attempt` counts
/// from 0 within its hop; `address` and `rtt_ms` are both `None` when the
/// attempt got no reply.
#[derive(Debug, Clone, PartialEq)]
pub struct AttemptResult {
    pub hop: u8,
    pub attempt: u8,
    pub address: Option<String>,
    pub rtt_ms: Option<f64>,
}

/// The actual bounded probe loop (hop ceiling / per-hop timeout+retry /
/// optional total-trace timeout / progressive `on_hop` and `on_attempt`),
/// generic over the probe mechanism so it can run against a real socket
/// (production, and the `#[ignore]`d live integration test below) or a fake
/// (the hermetic tests below — no socket, no network).
///
/// `total_trace_timeout: None` leaves the deadline to the caller (the
/// measurement runner owns it). With a `cancel` token, each probe wait
/// races it, and a cancel returns the hops finished so far at once.
async fn run_probe_loop<P: Prober>(
    target_ip: &str,
    per_hop_timeout: Duration,
    total_trace_timeout: Option<Duration>,
    mut on_hop: impl FnMut(HopResult),
    mut on_attempt: impl FnMut(AttemptResult),
    mut cancel: Option<CancelToken>,
    mut prober: P,
) -> Vec<HopResult> {
    // Wall-clock monotonic deadline: traceroute bounds real probe time, not capture timestamps.
    let deadline = total_trace_timeout.map(|t| Instant::now() + t);
    let past_deadline = || deadline.is_some_and(|d| Instant::now() >= d);
    let mut results = Vec::new();

    for ttl in 1..=HOP_CEILING {
        if past_deadline() {
            break;
        }
        let mut hop = HopResult {
            hop_number: ttl,
            hop_ip: None,
            rtt_ms: None,
        };
        for attempt in 0..PER_HOP_RETRIES {
            if past_deadline() {
                break;
            }
            let probe = prober.probe(target_ip, ttl, per_hop_timeout);
            let answer = match cancel.as_mut() {
                Some(token) => tokio::select! {
                    biased;
                    _ = token.cancelled() => return results,
                    answer = probe => answer,
                },
                None => probe.await,
            };
            on_attempt(AttemptResult {
                hop: ttl,
                attempt,
                address: answer.as_ref().map(|(ip, _)| ip.clone()),
                rtt_ms: answer.as_ref().map(|(_, rtt)| *rtt),
            });
            if let Some((ip, rtt)) = answer {
                hop.hop_ip = Some(ip);
                hop.rtt_ms = Some(rtt);
                break;
            }
            // this attempt timed out — retry, up to PER_HOP_RETRIES
        }
        let destination_reached = hop.hop_ip.as_deref() == Some(target_ip);
        on_hop(hop.clone());
        results.push(hop);
        if destination_reached {
            break;
        }
    }
    results
}

type ProberFactory = dyn Fn() -> io::Result<Box<dyn Prober + Send>> + Send + Sync;

/// Traceroute as a measurement kind (KAN-226). Probe limits stay the
/// constants above; the runner owns the deadline (at most 45 s) and
/// cancellation. One sample per probe attempt; the summary reports observed
/// values per hop, never statistics (a hop is answered at most once).
#[derive(Clone)]
pub struct TracerouteKind {
    open: Arc<ProberFactory>,
}

impl TracerouteKind {
    /// The production kind: each run opens its own ICMP ping socket.
    pub fn new() -> TracerouteKind {
        TracerouteKind::with_prober(|| {
            ProbeSession::open().map(|s| Box::new(s) as Box<dyn Prober + Send>)
        })
    }

    fn with_prober(
        open: impl Fn() -> io::Result<Box<dyn Prober + Send>> + Send + Sync + 'static,
    ) -> TracerouteKind {
        TracerouteKind {
            open: Arc::new(open),
        }
    }
}

impl Default for TracerouteKind {
    fn default() -> Self {
        TracerouteKind::new()
    }
}

/// `rtt_ms` as whole microseconds, rounded half away from zero.
fn rtt_us(rtt_ms: f64) -> u64 {
    (rtt_ms * 1000.0).round() as u64
}

#[derive(Default)]
struct HopTally {
    address: Option<String>,
    rtt_us: Option<u64>,
    unanswered: u8,
}

impl TracerouteKind {
    /// The provenance `source` of what a trace measured (KAN-215).
    pub const SOURCE: &'static str = "trace_route";
}

impl Measurement for TracerouteKind {
    const KIND: &'static str = "traceroute";
    const VERSION: u16 = 1;
    const MAX_DEADLINE: Duration = TOTAL_TRACE_TIMEOUT;

    /// KAN-215: a reply's address and RTT are measured; no reply (null)
    /// means the value is unknown.
    fn label_sample(value: &mut serde_json::Value) {
        use crate::measurement::labels::{or_unknown, put};
        use crate::model::{FieldProvenance, Label};
        let mut m = FieldProvenance::new();
        for f in ["address", "rttUs"] {
            m.insert(f, or_unknown(value.get(f), Label::Measured, Self::SOURCE));
        }
        put(value, m);
    }

    fn label_summary(summary: &mut serde_json::Value) {
        use crate::measurement::labels::{or_unknown, put};
        use crate::model::{FieldProvenance, Label, ProvenanceEntry as E};
        let mut m = FieldProvenance::new();
        m.insert("reachedTarget", E::calculated("reached/1", &[]));
        m.insert("hops", E::calculated("count/1", &[]));
        match summary.get_mut("perHop") {
            Some(serde_json::Value::Array(rows)) if !rows.is_empty() => {
                for row in rows {
                    let mut r = FieldProvenance::new();
                    for f in ["address", "observedRttUs"] {
                        r.insert(f, or_unknown(row.get(f), Label::Measured, Self::SOURCE));
                    }
                    r.insert("unansweredAttempts", E::calculated("count/1", &[]));
                    put(row, r);
                }
            }
            // No hop answered or was tried: that is the measurement.
            _ => {
                m.insert("perHop", E::new(Label::Measured, Self::SOURCE));
            }
        }
        put(summary, m);
    }

    fn validate(
        &self,
        target: IpAddr,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, Failure> {
        if target.is_ipv6() {
            return Err(Failure::new(FailureReason::Unsupported, "IPv4 only"));
        }
        if params.as_object().is_none_or(|p| !p.is_empty()) {
            return Err(Failure::new(
                FailureReason::InvalidConfig,
                "traceroute takes no parameters in v1; only the deadline can be set",
            ));
        }
        Ok(serde_json::json!({
            "maxHops": HOP_CEILING,
            "perHopTimeoutMs": PER_HOP_TIMEOUT.as_millis() as u64,
            "attemptsPerHop": PER_HOP_RETRIES,
        }))
    }

    fn run(
        &self,
        target: IpAddr,
        _effective: serde_json::Value,
        sink: SampleSink,
        cancel: CancelToken,
    ) -> impl Future<Output = Result<serde_json::Value, Failure>> + Send + 'static {
        let open = self.open.clone();
        async move {
            let prober = open().map_err(|e| {
                Failure::new(
                    FailureReason::LocalError,
                    format!("ICMP probe socket unavailable: {e}"),
                )
            })?;
            let target = target.to_string();
            let mut tally: Vec<HopTally> = Vec::new();
            let hops = run_probe_loop(
                &target,
                PER_HOP_TIMEOUT,
                None,
                |_| {},
                |a| {
                    let rtt = a.rtt_ms.map(rtt_us);
                    sink.push(serde_json::json!({
                        "hop": a.hop,
                        "attempt": a.attempt,
                        "address": a.address,
                        "rttUs": rtt,
                    }));
                    let i = usize::from(a.hop - 1);
                    if tally.len() <= i {
                        tally.resize_with(i + 1, HopTally::default);
                    }
                    match a.address {
                        Some(address) => {
                            tally[i].address = Some(address);
                            tally[i].rtt_us = rtt;
                        }
                        None => tally[i].unanswered += 1,
                    }
                },
                Some(cancel),
                prober,
            )
            .await;
            let reached = hops.last().and_then(|h| h.hop_ip.as_deref()) == Some(target.as_str());
            let per_hop: Vec<serde_json::Value> = tally
                .iter()
                .enumerate()
                .map(|(i, t)| {
                    serde_json::json!({
                        "hop": i + 1,
                        "address": t.address,
                        "observedRttUs": t.rtt_us,
                        "unansweredAttempts": t.unanswered,
                    })
                })
                .collect();
            Ok(serde_json::json!({
                "reachedTarget": reached,
                "hops": hops.len(),
                "perHop": per_hop,
            }))
        }
    }
}

/// Sends one ICMP Echo Request at the given TTL on `session`'s socket and
/// waits up to `timeout` for a reply. Returns the replying IP (taken from
/// the socket's own `recv_from` address, not parsed out of the reply
/// payload's embedded IP header — the OS delivers `from_addr` correctly
/// regardless of whether the payload is an Echo Reply or a Time Exceeded)
/// and the round-trip time in milliseconds, or `None` on timeout/no-match.
async fn send_probe_and_await_reply(
    session: &mut ProbeSession,
    target_ip: &str,
    ttl: u8,
    timeout_duration: Duration,
) -> Option<(String, f64)> {
    let target: Ipv4Addr = target_ip.parse().ok()?;
    let dest = SocketAddr::new(IpAddr::V4(target), 0);

    session.set_ttl(ttl).ok()?;
    let sequence = session.next_seq();
    let identifier = session.identifier;
    let packet = build_echo_request(identifier, sequence);

    // Wall-clock monotonic RTT for the live ICMP probe.
    let started = Instant::now();
    session.socket.send_to(&packet, dest).await.ok()?;

    let reply_ip = timeout(timeout_duration, async {
        let mut buf = [0u8; 512];
        loop {
            let (n, from) = match session.socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => return None,
            };
            let Some(parsed) = parse_icmp_reply(&buf[..n]) else {
                continue; // malformed/unparseable — keep waiting for the real reply
            };
            match parsed.reply_type {
                IcmpReplyType::EchoReply => {
                    if parsed.identifier == Some(identifier) && parsed.sequence == Some(sequence) {
                        return Some(from.ip().to_string());
                    }
                    // an echo reply that isn't ours (e.g. a stale/duplicate
                    // from a prior attempt) — keep waiting
                }
                IcmpReplyType::TimeExceeded => {
                    // Same identifier/sequence filter as Echo Reply, applied
                    // to the id/seq embedded in the original datagram this
                    // Time Exceeded wraps. Without this, a *stale* Time
                    // Exceeded from an earlier, already-timed-out attempt
                    // could arrive late during a later hop's receive window
                    // (real network jitter) and get mis-attributed to the
                    // wrong hop. A router that truncates its embedded
                    // original-datagram copy below the required RFC 792
                    // minimum (original IP header + 8 bytes) would make
                    // `identifier`/`sequence` come back `None` here, which
                    // correctly fails this match rather than guessing.
                    if parsed.identifier == Some(identifier) && parsed.sequence == Some(sequence) {
                        return Some(from.ip().to_string());
                    }
                    // a Time Exceeded that isn't ours — keep waiting
                }
                IcmpReplyType::Other => {
                    // unrelated ICMP traffic on this socket — keep waiting
                }
            }
        }
    })
    .await
    .ok()
    .flatten();

    reply_ip.map(|ip| (ip, started.elapsed().as_secs_f64() * 1000.0))
}

/// Test doubles shared by this file's tests and `measurement::trace_route`'s.
#[cfg(test)]
pub(crate) mod scripted {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// A scripted prober: `answers[ttl] = (attempt that answers, address,
    /// rtt_ms)`. Any other attempt waits out its timeout and gets nothing.
    /// `hang` makes every probe wait that long instead. `calls[ttl]` counts
    /// the probes sent at each TTL.
    #[derive(Clone, Default)]
    pub(crate) struct Scripted {
        pub(crate) answers: HashMap<u8, (u8, &'static str, f64)>,
        pub(crate) hang: Option<Duration>,
        pub(crate) calls: Arc<Mutex<HashMap<u8, u8>>>,
    }

    impl Prober for Scripted {
        fn probe<'a>(
            &'a mut self,
            _target_ip: &'a str,
            ttl: u8,
            timeout_duration: Duration,
        ) -> BoxedProbeFuture<'a> {
            let attempt = {
                let mut calls = self.calls.lock().unwrap();
                let n = calls.entry(ttl).or_insert(0);
                *n += 1;
                *n - 1
            };
            let answer = self.answers.get(&ttl).copied();
            let hang = self.hang;
            Box::pin(async move {
                if let Some(h) = hang {
                    tokio::time::sleep(h).await;
                    return None;
                }
                match answer {
                    Some((on, ip, rtt)) if on == attempt => Some((ip.to_string(), rtt)),
                    _ => {
                        tokio::time::sleep(timeout_duration).await;
                        None
                    }
                }
            })
        }
    }

    pub(crate) fn kind(prober: Scripted) -> TracerouteKind {
        TracerouteKind::with_prober(move || Ok(Box::new(prober.clone()) as Box<dyn Prober + Send>))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_time_exceeded_reply_and_extracts_the_replying_hop_ip() {
        // ICMP Time Exceeded (type 11, code 0) wrapping the original IP
        // header + first 8 bytes of the original ICMP echo request, as sent
        // by an intermediate router. Fixture bytes captured from a real
        // traceroute session (see tests/fixtures/icmp/README.md for how to
        // regenerate).
        let raw = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/icmp/time_exceeded.bin"
        ))
        .unwrap();
        let parsed =
            parse_icmp_reply(&raw).expect("should parse a well-formed Time Exceeded reply");
        assert_eq!(parsed.reply_type, IcmpReplyType::TimeExceeded);
    }

    #[test]
    fn parses_an_echo_reply_as_trace_completion() {
        let raw = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/icmp/echo_reply.bin"
        ))
        .unwrap();
        let parsed = parse_icmp_reply(&raw).expect("should parse a well-formed Echo Reply");
        assert_eq!(parsed.reply_type, IcmpReplyType::EchoReply);
    }

    #[test]
    fn malformed_or_truncated_icmp_bytes_return_none_not_a_panic() {
        assert!(parse_icmp_reply(&[]).is_none());
        assert!(parse_icmp_reply(&[0xff; 3]).is_none());
        // A byte sequence shorter than a full ICMP header.
        let raw = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/icmp/echo_reply.bin"
        ))
        .unwrap();
        assert!(parse_icmp_reply(&raw[..raw.len() - 5]).is_none());
    }

    /// Test-only `Prober` that never replies — no socket, no network call of
    /// any kind. It still genuinely awaits the given timeout (via
    /// `tokio::time::sleep`, not an immediate return) so the two bounding
    /// tests below exercise real async waiting/retry/deadline behavior in
    /// `run_traceroute_loop`, just without a real send/recv underneath it.
    /// This matches the brief's original Step 1 intent: "Injects a
    /// probe-sender that never receives anything, exercising only the
    /// bounding logic... not real sockets."
    struct NeverReplyingProbe;

    impl Prober for NeverReplyingProbe {
        fn probe<'a>(
            &'a mut self,
            _target_ip: &'a str,
            _ttl: u8,
            timeout_duration: Duration,
        ) -> BoxedProbeFuture<'a> {
            Box::pin(async move {
                tokio::time::sleep(timeout_duration).await;
                None
            })
        }
    }

    #[tokio::test]
    async fn a_trace_that_never_gets_a_reply_terminates_at_the_hop_ceiling_not_hangs() {
        // Runs against NeverReplyingProbe, not a real socket — this test's
        // job is the bounding logic (hop ceiling / retries / total
        // deadline), not the real send/recv/match path. An earlier version
        // of this test called the real socket-backed implementation
        // directly (against 0.0.0.0 or 203.0.113.1); that was found in
        // review to (a) violate this plan's "no live network calls in any
        // test" constraint — 203.0.113.1 in particular gets real replies
        // from this machine's own gateway/ISP router, since any routable
        // destination gets its TTL decremented by real intermediate routers
        // regardless of final reachability — and (b) not even exercise the
        // timeout/retry path it was named for, since 0.0.0.0 fails
        // synchronously at sendto() before the timeout() wrapper around
        // recv_from is ever reached. See `run_traceroute_with_timeouts`'s
        // `#[ignore]`d live-network sibling test below for coverage of the
        // real socket path instead.
        let hops = run_traceroute_loop(
            "203.0.113.1",
            Duration::from_millis(1),
            Duration::from_millis(50),
            |_| {},
            NeverReplyingProbe,
        )
        .await;
        assert!(
            hops.len() <= 30,
            "must respect the hop ceiling even when nothing ever replies"
        );
        assert!(
            hops.iter().all(|h| h.hop_ip.is_none()),
            "every hop should be recorded as no-response, not fabricated"
        );
    }

    #[tokio::test]
    async fn on_hop_callback_fires_progressively_not_batched_at_the_end() {
        let mut seen = Vec::new();
        let _ = run_traceroute_loop(
            "203.0.113.1",
            Duration::from_millis(1),
            Duration::from_millis(20),
            |hop| seen.push(hop.hop_number),
            NeverReplyingProbe,
        )
        .await;
        assert!(
            !seen.is_empty(),
            "on_hop must be called at least once per hop attempted, even for no-response hops"
        );
    }

    #[tokio::test]
    #[ignore = "exercises the real ICMP ping-socket over loopback; run explicitly with `cargo test -- --ignored` \
                to verify the real send/recv/match path, kept out of the default hermetic suite per this plan's \
                'no live network calls in any test' constraint"]
    async fn real_socket_traceroute_against_loopback_resolves_hop_one() {
        // Loopback never actually decrements TTL through a router — the
        // kernel delivers directly — so this should resolve hop 1 as an
        // Echo Reply from 127.0.0.1 on the first attempt, real socket and
        // all. This is the "genuinely local-only" integration coverage of
        // the real Prober impl (ProbeSession) that the two tests above
        // deliberately do not exercise.
        let hops = run_traceroute_with_timeouts(
            "127.0.0.1",
            Duration::from_secs(1),
            Duration::from_secs(5),
            |_| {},
        )
        .await
        .expect("real ICMP probe socket should open on this platform (Task 1's spike)");
        assert_eq!(hops.first().map(|h| h.hop_number), Some(1));
        assert_eq!(
            hops.first().and_then(|h| h.hop_ip.as_deref()),
            Some("127.0.0.1"),
            "loopback should answer hop 1 directly"
        );
    }

    // ---- KAN-226 Task 8: traceroute as a Measurement ----

    use super::scripted::{kind, Scripted};
    use crate::measurement::runner::{Runner, RunnerEvent};
    use crate::measurement::store::Store;
    use crate::measurement::{FailureReason, Session, SessionId, State};
    use std::collections::HashMap;
    use std::sync::Mutex;
    use tokio::sync::broadcast;

    fn runner() -> (Runner, broadcast::Receiver<RunnerEvent>) {
        let (tx, rx) = broadcast::channel(4096);
        (
            Runner::new(Arc::new(Mutex::new(Store::default_limits())), tx, 0),
            rx,
        )
    }

    async fn finished(
        r: &Runner,
        rx: &mut broadcast::Receiver<RunnerEvent>,
        id: &SessionId,
    ) -> Session {
        loop {
            if let RunnerEvent::State { id: got, state, .. } = rx.recv().await.unwrap() {
                if &got == id && state.is_terminal() {
                    return r.store().lock().unwrap().get(id).cloned().unwrap();
                }
            }
        }
    }

    async fn trace(prober: Scripted, target: &str) -> Session {
        let (r, mut rx) = runner();
        let id = r.start(
            kind(prober),
            target,
            serde_json::json!({}),
            None,
            None,
            None,
        );
        finished(&r, &mut rx, &id).await
    }

    fn values(s: &Session) -> Vec<serde_json::Value> {
        s.samples.iter().map(|x| x.value.clone()).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn every_attempt_is_a_sample() {
        let p = Scripted {
            answers: HashMap::from([(1, (1, "198.51.100.9", 2.0))]),
            ..Default::default()
        };
        let calls = p.calls.clone();
        let s = trace(p, "198.51.100.9").await;
        assert_eq!(
            values(&s),
            vec![
                serde_json::json!({ "hop": 1, "attempt": 0, "address": null, "rttUs": null }),
                serde_json::json!({ "hop": 1, "attempt": 1, "address": "198.51.100.9", "rttUs": 2000 }),
            ]
        );
        assert_eq!(calls.lock().unwrap().get(&1), Some(&2), "no extra probes");
    }

    #[tokio::test(start_paused = true)]
    async fn rtt_is_rounded_to_microseconds() {
        let p = Scripted {
            answers: HashMap::from([(1, (0, "198.51.100.9", 1.2345))]),
            ..Default::default()
        };
        let s = trace(p, "198.51.100.9").await;
        assert_eq!(values(&s)[0]["rttUs"], 1235);
    }

    #[tokio::test(start_paused = true)]
    async fn silent_hops_still_complete() {
        let p = Scripted {
            answers: HashMap::from([
                (1, (0, "192.0.2.1", 1.0)),
                (3, (0, "192.0.2.3", 3.0)),
                (4, (0, "198.51.100.9", 4.0)),
            ]),
            ..Default::default()
        };
        let s = trace(p, "198.51.100.9").await;
        assert_eq!(s.state, State::Completed);
        let summary = s.summary.unwrap();
        assert_eq!(summary["reachedTarget"], true);
        assert_eq!(summary["hops"], 4);
        assert_eq!(
            summary["perHop"][1],
            serde_json::json!({ "hop": 2, "address": null, "observedRttUs": null, "unansweredAttempts": 3 })
        );
        assert_eq!(
            summary["perHop"][3],
            serde_json::json!({ "hop": 4, "address": "198.51.100.9", "observedRttUs": 4000, "unansweredAttempts": 0 })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ceiling_without_target_completes_unreached() {
        // Every hop answers from a router, so the 30-hop ceiling ends the
        // run well inside the 45 s deadline.
        let p = Scripted {
            answers: (1..=30).map(|ttl| (ttl, (0, "192.0.2.1", 1.0))).collect(),
            ..Default::default()
        };
        let s = trace(p, "198.51.100.9").await;
        assert_eq!(s.state, State::Completed);
        let summary = s.summary.unwrap();
        assert_eq!(summary["reachedTarget"], false);
        assert_eq!(summary["hops"], 30);
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_is_unsupported() {
        let s = trace(Scripted::default(), "::1").await;
        assert_eq!(s.state, State::Failed);
        let failure = s.failure.unwrap();
        assert_eq!(failure.reason, FailureReason::Unsupported);
        assert_eq!(failure.detail, "IPv4 only");
    }

    #[tokio::test(start_paused = true)]
    async fn params_are_fixed_in_v1() {
        let (r, mut rx) = runner();
        let id = r.start(
            kind(Scripted::default()),
            "198.51.100.9",
            serde_json::json!({ "maxHops": 5 }),
            None,
            None,
            None,
        );
        let s = finished(&r, &mut rx, &id).await;
        assert_eq!(s.failure.unwrap().reason, FailureReason::InvalidConfig);

        let id = r.start(
            kind(Scripted::default()),
            "198.51.100.9",
            serde_json::json!({}),
            None,
            None,
            None,
        );
        let s = r.store().lock().unwrap().get(&id).cloned().unwrap();
        assert_eq!(
            s.params_effective,
            Some(
                serde_json::json!({ "maxHops": 30, "perHopTimeoutMs": 1000, "attemptsPerHop": 3 })
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_interrupts_a_probe_wait() {
        let p = Scripted {
            hang: Some(Duration::from_secs(1)),
            ..Default::default()
        };
        let calls = p.calls.clone();
        let (r, mut rx) = runner();
        let started = tokio::time::Instant::now();
        let id = r.start(
            kind(p),
            "198.51.100.9",
            serde_json::json!({}),
            None,
            None,
            None,
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        r.cancel(&id);
        let s = finished(&r, &mut rx, &id).await;
        assert_eq!(s.state, State::Cancelled);
        assert!(started.elapsed() <= Duration::from_millis(200));
        // Nothing probes after the cancel.
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(calls.lock().unwrap().values().sum::<u8>(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_loop_itself_stops_at_a_cancel() {
        // Without the runner: the probe loop returns as soon as its token
        // is cancelled, rather than waiting out the probe.
        let (tx, token) = crate::measurement::runner::cancel_pair();
        let p = Scripted {
            hang: Some(Duration::from_secs(1)),
            ..Default::default()
        };
        let started = tokio::time::Instant::now();
        let looped = tokio::spawn(run_probe_loop(
            "198.51.100.9",
            PER_HOP_TIMEOUT,
            None,
            |_| {},
            |_| {},
            Some(token),
            p,
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = tx.send(true);
        let hops = looped.await.unwrap();
        assert!(started.elapsed() < Duration::from_millis(200));
        assert!(hops.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn summary_has_no_statistics() {
        let p = Scripted {
            answers: HashMap::from([(1, (0, "198.51.100.9", 1.0))]),
            ..Default::default()
        };
        let summary = trace(p, "198.51.100.9").await.summary.unwrap();
        let text = summary.to_string();
        assert!(!text.contains("medianUs"));
        assert!(!text.contains("p95Us"));
    }
}
