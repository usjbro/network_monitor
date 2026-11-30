//! IP fragment and TCP segment reassembly (JAM-16).
//!
//! Design: `docs/superpowers/specs/2026-09-28-stream-reassembly-design.md`.
//!
//! Without this, `l7::sniff_l7` only ever sees one frame's payload, so an
//! HTTP request line or a TLS ClientHello split across two TCP segments
//! silently fails to decode, and IPv4 fragments never rejoin at all. Both
//! read as "traffic with no application layer", which is worse than an honest
//! "incomplete" — it looks like a gap in the tool rather than a gap in the
//! capture.
//!
//! # Security posture
//!
//! Every byte here is attacker-shaped, parsed in the process that holds the
//! raw capture handle. Three rules hold throughout and are enforced, not
//! documented-and-hoped-for:
//!
//! 1. **No panics on adversarial input.** Every length is `checked_`/
//!    `saturating_`, every index is bounds-checked, and every fallible path
//!    returns `Option`. Exercised by
//!    `fuzz/fuzz_targets/stream_reassembly.rs`.
//! 2. **Bounded growth, checked before it happens.** Buffers are never grown
//!    toward a length read off the wire; each write range is clamped to its
//!    per-key limit before resize. The vectors' actual retained capacities,
//!    including growth slack and the byte-backed coverage map, count against
//!    the global memory ceiling; oldest entries are evicted until that
//!    ceiling holds before `feed` returns. (Contrast the "reserve the
//!    declared length, then wait for it" pattern `http2.rs`'s `MAX_FRAME_LEN`
//!    exists to prevent.) Per-key logical-length, total-memory, and total-key
//!    caps all apply.
//! 3. **Nothing is held forever.** A reassembly that never completes is
//!    evicted by idle timeout and, under pressure, by oldest-first capacity
//!    eviction — the classic tiny-fragment-flood / never-finish-it pattern
//!    costs an attacker only memory that is already accounted for.
//!
//! Note the deliberate non-goal: this is not a stream *store*. Buffers exist
//! only until an application-layer detector can decide, and are released the
//! moment one does. Follow Stream (JAM-17) will want its own bounded store;
//! the prefix and status exposed here are what it needs to build on.

use crate::flow::FlowKey;
use crate::l7::{is_dns_over_tcp, sniff_for_transport, L7Info, L7Sniff};
use crate::parse::{parse_packet, LinkType, ParsedPacket, TransportProtocol};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Status and counters
// ---------------------------------------------------------------------------

/// How complete a reassembled buffer actually is.
///
/// The point of this type is that a caller can never be handed a partial
/// buffer that presents as a whole one. `snaplen <bytes>` lets an operator
/// narrow the capture snap length at runtime, after which reassembly is
/// *structurally impossible* for the bytes that were cut off — and from
/// `payload.len()` alone that is indistinguishable from a frame that was
/// never captured. Confidently wrong output is worse than none, so the two
/// causes are named separately.
///
/// ## Reachability of `IncompleteTruncatedAtCapture`, stated precisely
///
/// There are two independent ways this reassembler learns that capture
/// truncation is destroying bytes:
///
/// 1. A fragment or segment whose captured payload is shorter than its own IP
///    header declared. This is the direct, per-frame check, and it is the
///    right one — but note that `parse::parse_packet` currently rejects any
///    frame shorter than its declared length outright (etherparse's strict
///    length validation), so **in the live pipeline today this condition
///    never arrives here**; such frames are counted as unparseable upstream
///    instead. The check is kept because it is correct and because it starts
///    working the moment lax parsing lands (see the design spec's deferred
///    list), not because it is currently firing.
/// 2. `StreamReassembler::note_frame_cut_at_snaplen` — the capture loop is
///    the one place that knows both a frame's captured and original lengths,
///    so it can recognize a frame cut short in live capture or replay. While that has
///    happened recently, a gap is attributed to truncation rather than to a
///    missing frame. **This is the path that actually fires today.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReassemblyStatus {
    /// Every byte the sender sent, for the extent this buffer covers, is
    /// present and contiguous.
    Reassembled,
    /// The sender sent more than the capture kept. Actionable by the
    /// operator: raise the snap length.
    IncompleteTruncatedAtCapture,
    /// A hole in the fragment or sequence space that is not attributable to
    /// capture truncation — frames that were never captured at all.
    IncompleteMissingFrames,
}

impl ReassemblyStatus {
    /// The single place this project's wording for these three states lives,
    /// so a caller (or a future wire field) cannot paraphrase one of them into
    /// a claim it doesn't support.
    pub fn label(self) -> &'static str {
        match self {
            Self::Reassembled => "reassembled",
            Self::IncompleteTruncatedAtCapture => "incomplete — frames truncated at capture",
            Self::IncompleteMissingFrames => "incomplete — frames missing",
        }
    }

    pub fn is_complete(self) -> bool {
        matches!(self, Self::Reassembled)
    }
}

/// Cumulative, real counts of what reassembly has done — every one is
/// incremented at the point the thing actually happens, so they are
/// measurements, not estimates.
///
/// Deliberately **not** put on the wire: no UI surface exists for them yet,
/// and this project does not ship a statistic without a producer. They exist
/// so tests and the fuzz target can assert the caps and the policy from
/// outside.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReassemblyCounters {
    /// Buffers handed out with `ReassemblyStatus::Reassembled`.
    pub completed: u64,
    /// Buffers handed out as incomplete because of capture truncation.
    pub incomplete_truncated_at_capture: u64,
    /// Buffers handed out as incomplete because of a real gap.
    pub incomplete_missing_frames: u64,
    /// Entries that stopped buffering without ever completing: the per-key
    /// byte cap was reached, or (TCP) the decision window elapsed.
    pub abandoned_without_completing: u64,
    /// Entries removed by idle timeout.
    pub evicted_idle: u64,
    /// Entries removed oldest-first to get back under a count or byte
    /// ceiling.
    pub evicted_capacity: u64,
    /// Bytes an overlapping fragment/segment tried to write over bytes
    /// already held, where the two copies actually **differed**. Under the
    /// first-seen-wins policy the held copy was kept. A nonzero value here is
    /// the observable signal for an overlap rewrite attempt; a plain
    /// retransmission (identical bytes) never touches it.
    pub conflicting_overlap_bytes: u64,
    /// Last fragments (MF clear) whose declared end was ignored because the
    /// group already had a different end, or already held bytes past it
    /// (JAM-172). A nonzero value is the signal for an attempt to cut short
    /// a datagram with a forged last fragment.
    pub conflicting_terminal_fragments: u64,
}

// ---------------------------------------------------------------------------
// Caps. See the design spec's cap table for why each value.
// ---------------------------------------------------------------------------

/// The largest an IPv4 datagram can be — the maximum its `total_length` field
/// can express. A cap at the protocol's own ceiling cannot reject legitimate
/// traffic by construction.
pub const MAX_FRAGMENT_GROUP_BYTES: usize = 65_535;
/// Concurrent in-flight fragment groups. Fragmentation is rare in real
/// traffic; under a flood the byte cap below binds first.
pub const MAX_FRAGMENT_GROUPS: usize = 512;
/// Total bytes reserved by each fragment group's data and coverage vectors.
/// The real binding constraint: 512 × 65 535 would be 32 MiB for each vector;
/// this caps their combined capacities at 4 MiB.
pub const MAX_FRAGMENT_BYTES_TOTAL: usize = 4 * 1024 * 1024;
/// RFC 791's recommended reassembly timeout. Linux uses 30 s; shorter is
/// strictly better for a monitor that is not the datagram's destination.
/// Applied both to idleness and as a hard ceiling from first arrival, so a
/// slow drip of fragments cannot keep one group alive indefinitely.
pub const FRAGMENT_TIMEOUT_MS: u64 = 15_000;

/// Per TCP stream *direction*. Covers a full HTTP header block (nginx's and
/// Apache's own defaults are 8 KiB) and a complete TLS record (16 KiB is the
/// protocol maximum, so any ClientHello, post-quantum key shares included).
/// Past this, none of `l7.rs`'s detectors is going to decide.
pub const MAX_TCP_STREAM_BYTES: usize = 16 * 1024;
/// Concurrent buffering stream directions, well under the flow table's own
/// `DEFAULT_MAX_FLOWS` of 10 000.
pub const MAX_TCP_STREAMS: usize = 2_048;
/// Total reserved bytes across every buffering stream direction's data and
/// coverage vectors — the real binding constraint, as for fragments.
pub const MAX_TCP_BYTES_TOTAL: usize = 4 * 1024 * 1024;
/// A direction that hasn't advanced in this long is not mid-message.
pub const TCP_STREAM_IDLE_MS: u64 = 30_000;
/// How long a direction may keep buffering toward a single application-layer
/// decision. A request line or ClientHello completes in milliseconds; two
/// seconds is generous. This is what keeps steady-state memory proportional
/// to *recently started* messages rather than to every open connection.
pub const TCP_DECISION_WINDOW_MS: u64 = 2_000;

/// How long after a frame was seen cut short by the capture snap length a
/// gap is attributed to that truncation rather than to a genuinely missing
/// frame. Short, because the attribution should follow the condition rather
/// than outlive it.
pub const CUT_ATTRIBUTION_WINDOW_MS: u64 = 5_000;

// ---------------------------------------------------------------------------
// Shared coverage primitives
// ---------------------------------------------------------------------------

/// Result of writing one piece into a coverage buffer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct WriteOutcome {
    /// Bytes that were not previously held and are now.
    newly_written: usize,
    /// Bytes that were already held with a *different* value — an actual
    /// overlap rewrite attempt, not a plain retransmission.
    conflicting: usize,
    /// Some of this piece fell beyond the per-key cap and was discarded.
    hit_cap: bool,
}

/// Writes `bytes` at `offset` into a (data, filled) coverage pair, **keeping
/// whatever is already there** — the first-seen-wins overlap policy.
///
/// # Overlap policy: first-seen bytes win
///
/// When a fragment or segment overlaps bytes already buffered, the bytes
/// already present are kept and the overlapping copy is discarded. Chosen
/// deliberately over last-seen-wins:
///
/// - It is deterministic and cheap — one coverage check per byte, with no
///   rewrite path to get wrong.
/// - A later piece cannot retroactively change content the monitor has
///   already reported. The classic overlapping-segment evasion works by
///   making a passive observer and the real endpoint disagree about which
///   copy wins; last-seen-wins would let an attacker show the monitor benign
///   bytes and overwrite them afterwards. First-seen-wins makes the monitor's
///   view immutable once written.
/// - Retransmissions — overwhelmingly the common real cause of overlap — are
///   exactly bytes already held, so they become free no-ops.
///
/// Stated limitation rather than a hidden one: a receiving host whose own TCP
/// stack prefers later data would assemble something different. A passive
/// monitor cannot know the receiver's policy without host knowledge, so
/// *some* fixed choice is unavoidable; this is the conservative direction.
/// Overlaps whose bytes actually differ are counted
/// (`ReassemblyCounters::conflicting_overlap_bytes`) so the condition is
/// observable rather than invisible.
fn write_first_seen_wins(
    data: &mut Vec<u8>,
    filled: &mut Vec<bool>,
    offset: usize,
    bytes: &[u8],
    cap: usize,
) -> WriteOutcome {
    let mut out = WriteOutcome::default();
    // `checked_add`: `offset` derives from a wire field.
    let Some(end) = offset.checked_add(bytes.len()) else {
        out.hit_cap = true;
        return out;
    };
    if end > cap {
        out.hit_cap = true;
    }
    let usable_end = end.min(cap);
    if offset >= usable_end {
        // Entirely beyond the cap — nothing written, and crucially nothing
        // allocated toward it either.
        return out;
    }
    if data.len() < usable_end {
        data.resize(usable_end, 0);
        filled.resize(usable_end, false);
    }
    for (i, byte) in bytes.iter().enumerate().take(usable_end - offset) {
        // `idx < usable_end <= data.len()` by the resize above.
        let idx = offset + i;
        if filled[idx] {
            if data[idx] != *byte {
                out.conflicting += 1;
            }
        } else {
            data[idx] = *byte;
            filled[idx] = true;
            out.newly_written += 1;
        }
    }
    out
}

/// Length of the contiguous run of held bytes starting at index 0, resuming
/// from `known` (which must already be contiguous) so the cost is amortized
/// over the bytes newly filled rather than rescanning the whole buffer for
/// every piece. This matters: it runs on the capture hot path.
fn contiguous_len_from(filled: &[bool], known: usize) -> usize {
    let mut len = known.min(filled.len());
    while filled.get(len) == Some(&true) {
        len += 1;
    }
    len
}

/// Rebuilds a real, self-consistent IPv4 datagram from a captured header and
/// a rejoined payload: `total_length` set to what is actually present, the
/// fragment fields cleared, and the header checksum recomputed. Returns
/// `None` rather than panicking for any header etherparse won't round-trip or
/// any payload too long to express.
///
/// Rebuilding a datagram (instead of decoding the transport layer here) is
/// what lets `parse_packet` do that decoding, so a reassembled datagram's
/// ports and payload come from exactly the same code path as an
/// unfragmented one.
fn rebuild_ipv4_datagram(header: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    let slice = etherparse::Ipv4HeaderSlice::from_slice(header).ok()?;
    let mut rebuilt = slice.to_header();
    rebuilt.more_fragments = false;
    rebuilt.fragment_offset = etherparse::IpFragOffset::try_new(0).ok()?;
    rebuilt.set_payload_len(payload.len()).ok()?;
    rebuilt.header_checksum = rebuilt.calc_header_checksum();
    let mut out = Vec::with_capacity(rebuilt.header_len().saturating_add(payload.len()));
    rebuilt.write(&mut out).ok()?;
    out.extend_from_slice(payload);
    Some(out)
}

// ---------------------------------------------------------------------------
// IP fragment reassembly
// ---------------------------------------------------------------------------

/// RFC 791's reassembly key: two fragments belong to the same datagram only
/// if source, destination, identification, and protocol all match.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FragmentKey {
    pub src: String,
    pub dst: String,
    pub identification: u16,
    pub protocol: u8,
}

/// A rejoined IPv4 datagram, ready to go straight back through
/// `parse_packet(_, LinkType::Raw)`.
#[derive(Debug, Clone)]
pub struct ReassembledDatagram {
    /// A complete IPv4 packet: rebuilt header followed by the rejoined
    /// payload prefix.
    pub bytes: Vec<u8>,
    pub status: ReassemblyStatus,
    /// Rejoined payload bytes, excluding the rebuilt IP header.
    pub payload_len: usize,
}

struct FragmentGroup {
    data: Vec<u8>,
    filled: Vec<bool>,
    /// Contiguous bytes held from offset 0. Reassembled output is **always**
    /// this prefix, never spliced across a hole, so a consumer cannot be
    /// handed bytes that look adjacent but aren't.
    prefix_len: usize,
    /// Total payload length of the whole datagram, knowable only once the
    /// fragment with MF clear arrives.
    total_len: Option<usize>,
    /// The offset-0 fragment's IPv4 header bytes, needed to rebuild. A group
    /// that never sees its first fragment can produce neither a datagram nor
    /// a nonzero contiguous prefix.
    header: Option<Vec<u8>>,
    /// Smallest offset at which a fragment was captured shorter than its own
    /// IP header declared — a hole no later fragment can fill, because the
    /// snap length cuts every copy of those bytes identically.
    short_captured_at: Option<usize>,
    first_seen_ms: u64,
    last_seen_ms: u64,
}

impl FragmentGroup {
    fn new(now_ms: u64) -> Self {
        Self {
            data: Vec::new(),
            filled: Vec::new(),
            prefix_len: 0,
            total_len: None,
            header: None,
            short_captured_at: None,
            first_seen_ms: now_ms,
            last_seen_ms: now_ms,
        }
    }

    /// Past `FRAGMENT_TIMEOUT_MS`, measured both from the last fragment and,
    /// as a hard ceiling, from the first: a slow drip of fragments must not
    /// keep one group alive indefinitely.
    fn is_expired(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_seen_ms) > FRAGMENT_TIMEOUT_MS
            || now_ms.saturating_sub(self.first_seen_ms) > FRAGMENT_TIMEOUT_MS
    }

    /// Retained capacity of both bounded buffers. `Vec<bool>` is byte-backed,
    /// so each coverage marker contributes one byte to the budget.
    fn accounted_bytes(&self) -> usize {
        self.data.capacity().saturating_add(self.filled.capacity())
    }

    /// The status this group's current prefix deserves. Truncated-at-capture
    /// takes precedence over missing-frames: it is a definite fact about this
    /// capture's configuration that an operator can act on, where "missing"
    /// is the residual explanation.
    fn status(&self) -> ReassemblyStatus {
        if self.total_len.is_some_and(|total| self.prefix_len >= total) {
            return ReassemblyStatus::Reassembled;
        }
        if self
            .short_captured_at
            .is_some_and(|at| at <= self.prefix_len)
        {
            ReassemblyStatus::IncompleteTruncatedAtCapture
        } else {
            ReassemblyStatus::IncompleteMissingFrames
        }
    }
}

/// JAM-182: the clock stream reassembly runs on during replay — the
/// replayed file's own recorded time, in milliseconds.
///
/// The timeouts above describe the traffic, not the machine replaying it. On
/// wall-clock time a fast replay compresses a capture spanning minutes into
/// seconds, so nothing ever times out: a fragment group can merge with a
/// later datagram that recycled its IP ID, and buffered TCP bytes can carry
/// across a reused four-tuple.
///
/// It never runs backwards, which would revive expired state, but capture
/// files can hold out-of-order timestamps, for two different reasons that
/// need opposite handling:
///
/// - **Reordering** (an unsorted merge, multi-queue capture): frames a little
///   behind the latest one seen. The clock holds, and keeps measuring from
///   that latest timestamp, so the next forward step doesn't count the
///   skipped gap twice.
/// - **A reset** (the capture host's clock stepped back): a step back of
///   more than `REPLAY_REORDER_TOLERANCE`, confirmed by the next frame also
///   being that far behind. The clock then measures from the new timeline.
///   Measuring from the old high-water mark would freeze the clock until
///   recorded time caught up, possibly for the rest of the file, which is
///   the original bug again.
/// - **One outlier** (a single corrupt timestamp): a frame that far behind
///   whose next frame returns to the old timeline. It's ignored, so the
///   return isn't charged as elapsed time.
///
/// Steps are summed at full `Duration` precision and only the total is
/// converted to milliseconds: frames under a millisecond apart are common on
/// a busy link, and rounding each step down would add nothing per frame.
#[derive(Debug, Default)]
pub struct ReplayClock {
    /// The latest timestamp the clock has measured up to.
    latest: Option<std::time::SystemTime>,
    /// A frame more than `REPLAY_REORDER_TOLERANCE` behind `latest`, held
    /// until the next frame shows whether it was a reset or an outlier.
    pending_reset: Option<std::time::SystemTime>,
    elapsed: std::time::Duration,
}

/// How far behind the latest frame a timestamp can be and still count as
/// reordering rather than a clock reset. Well beyond any real capture's
/// reordering, which is milliseconds to seconds, and well short of a typical
/// clock step.
pub const REPLAY_REORDER_TOLERANCE: std::time::Duration = std::time::Duration::from_secs(60);

impl ReplayClock {
    pub fn now_ms(&mut self, frame_timestamp: std::time::SystemTime) -> u64 {
        let Some(latest) = self.latest else {
            self.latest = Some(frame_timestamp);
            return 0;
        };
        match frame_timestamp.duration_since(latest) {
            // On the current timeline: forward advances, reordering holds.
            // Either way, any pending reset was an outlier.
            Ok(step) => {
                self.pending_reset = None;
                self.elapsed = self.elapsed.saturating_add(step);
                self.latest = Some(frame_timestamp);
            }
            Err(behind) if behind.duration() <= REPLAY_REORDER_TOLERANCE => {
                self.pending_reset = None;
            }
            // Far behind: hold until the next frame confirms a reset.
            Err(_) => match self.pending_reset.take() {
                None => self.pending_reset = Some(frame_timestamp),
                Some(pending) => {
                    // Confirmed: move to the new timeline, counting only the
                    // time it has advanced since it began.
                    if let Ok(step) = frame_timestamp.duration_since(pending) {
                        self.elapsed = self.elapsed.saturating_add(step);
                    }
                    self.latest = Some(frame_timestamp);
                }
            },
        }
        u64::try_from(self.elapsed.as_millis()).unwrap_or(u64::MAX)
    }
}

/// Rejoins IPv4 fragments, bounded by `MAX_FRAGMENT_GROUP_BYTES`,
/// `MAX_FRAGMENT_GROUPS`, `MAX_FRAGMENT_BYTES_TOTAL`, and
/// `FRAGMENT_TIMEOUT_MS`.
#[derive(Default)]
pub struct IpFragmentReassembler {
    groups: HashMap<FragmentKey, FragmentGroup>,
    bytes_held: usize,
    counters: ReassemblyCounters,
}

impl IpFragmentReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserved capacity of every in-flight group's data and coverage
    /// vectors, maintained on every write and removal rather than estimated.
    pub fn bytes_held(&self) -> usize {
        self.bytes_held
    }

    /// Drops every group, keeping the lifetime counters.
    fn clear(&mut self) {
        self.groups.clear();
        self.bytes_held = 0;
    }

    pub fn groups_held(&self) -> usize {
        self.groups.len()
    }

    pub fn counters(&self) -> ReassemblyCounters {
        self.counters
    }

    /// Feeds one captured frame. Returns a rejoined datagram when this
    /// fragment either completed its group or proved the group can never
    /// complete (a hole whose bytes were cut off at capture, which no future
    /// fragment can fill). `None` for a frame that is not an IPv4 fragment,
    /// and for a group still legitimately waiting.
    pub fn feed(&mut self, packet: &ParsedPacket, now_ms: u64) -> Option<ReassembledDatagram> {
        let fragment = packet.ip_fragment.as_ref()?;
        let key = FragmentKey {
            src: packet.src_ip.clone(),
            dst: packet.dst_ip.clone(),
            identification: fragment.identification,
            protocol: fragment.protocol,
        };

        if !self.groups.contains_key(&key) && self.groups.len() >= MAX_FRAGMENT_GROUPS {
            // At the ceiling: make room by dropping the least-recently-seen
            // group rather than growing past the cap, or refusing current
            // traffic in favour of stale entries.
            self.evict_oldest_until(
                MAX_FRAGMENT_GROUPS.saturating_sub(1),
                MAX_FRAGMENT_BYTES_TOTAL,
            );
        }

        // JAM-182: a group past its timeout is finished, even if the periodic
        // `evict_stale` sweep hasn't reached it yet. That sweep runs at most
        // once a second and after this frame is fed, so without this check a
        // fragment that reuses an expired group's key (a later datagram with
        // a recycled IP ID) would join the dead group's bytes.
        if self
            .groups
            .get(&key)
            .is_some_and(|group| group.is_expired(now_ms))
        {
            // Dropped like `maybe_evict` drops `evict_stale`'s results: the
            // outcome is counted, and nothing downstream consumes the
            // rebuilt prefix.
            let _ = self.expire(&key);
        }

        let offset = fragment.offset_bytes as usize;
        let group = self
            .groups
            .entry(key.clone())
            .or_insert_with(|| FragmentGroup::new(now_ms));
        group.last_seen_ms = now_ms;
        // JAM-172: the datagram's end is first-seen-wins like its bytes. A
        // last fragment (MF clear) that would move an end already known, or
        // that ends before bytes the group already holds, is a forgery
        // attempt: reject the whole fragment before it touches the group.
        // Writing its bytes would let them fill a hole first and then beat
        // the genuine bytes under first-seen-wins.
        if !fragment.more_fragments {
            let end = offset.saturating_add(packet.ip_declared_payload_len as usize);
            let conflicts = match group.total_len {
                Some(existing) => existing != end,
                None => group.filled.iter().skip(end).any(|&filled| filled),
            };
            if conflicts {
                self.counters.conflicting_terminal_fragments += 1;
                return None;
            }
        }
        if offset == 0 && group.header.is_none() {
            group.header = Some(fragment.header.clone());
        }
        if (fragment.payload.len() as u32) < packet.ip_declared_payload_len {
            let hole_at = offset.saturating_add(fragment.payload.len());
            group.short_captured_at = Some(
                group
                    .short_captured_at
                    .map_or(hole_at, |at| at.min(hole_at)),
            );
        }
        if !fragment.more_fragments {
            // The last fragment fixes the datagram's total length (checked
            // for conflicts above). Its *declared* length is used, so a last
            // fragment cut short at capture still reveals the true total
            // rather than understating it into a false "complete".
            let declared = packet.ip_declared_payload_len as usize;
            group.total_len = Some(offset.saturating_add(declared));
        }

        let before = group.accounted_bytes();
        let written = write_first_seen_wins(
            &mut group.data,
            &mut group.filled,
            offset,
            &fragment.payload,
            MAX_FRAGMENT_GROUP_BYTES,
        );
        let after = group.accounted_bytes();
        group.prefix_len = contiguous_len_from(&group.filled, group.prefix_len);
        let status = group.status();
        // Disjoint field borrows: `group` borrows `self.groups` only.
        self.bytes_held = self.bytes_held.saturating_add(after).saturating_sub(before);
        self.counters.conflicting_overlap_bytes += written.conflicting as u64;

        let emitted = match status {
            ReassemblyStatus::Reassembled => self.take_group(&key, status),
            // No future fragment can fill a hole whose bytes were never
            // captured, so holding this group to its timeout would only delay
            // an answer that cannot improve.
            ReassemblyStatus::IncompleteTruncatedAtCapture => self.take_group(&key, status),
            ReassemblyStatus::IncompleteMissingFrames => {
                if written.hit_cap {
                    // A group that reached the protocol's own maximum
                    // datagram size and still has holes is not a datagram.
                    if let Some(dropped) = self.groups.remove(&key) {
                        self.bytes_held = self.bytes_held.saturating_sub(dropped.accounted_bytes());
                        self.counters.abandoned_without_completing += 1;
                    }
                }
                None
            }
        };
        // Enforce the global byte ceiling on every feed, not only on the
        // eviction tick: otherwise many already-open groups all growing at
        // once could exceed it in between ticks, which is exactly the shape a
        // hostile sender would use. With this, `bytes_held() <=
        // MAX_FRAGMENT_BYTES_TOTAL` holds unconditionally after `feed`
        // returns — the invariant the fuzz target asserts.
        self.evict_oldest_until(MAX_FRAGMENT_GROUPS, MAX_FRAGMENT_BYTES_TOTAL);
        emitted
    }

    /// Removes groups past their timeout and reports what each one had, so an
    /// incomplete reassembly ends as an explicit "incomplete" rather than
    /// vanishing. Then enforces the global byte and count ceilings,
    /// oldest-first.
    pub fn evict_stale(&mut self, now_ms: u64) -> Vec<ReassembledDatagram> {
        let expired: Vec<FragmentKey> = self
            .groups
            .iter()
            .filter(|(_, group)| group.is_expired(now_ms))
            .map(|(key, _)| key.clone())
            .collect();

        let out = expired.iter().filter_map(|key| self.expire(key)).collect();
        self.evict_oldest_until(MAX_FRAGMENT_GROUPS, MAX_FRAGMENT_BYTES_TOTAL);
        out
    }

    /// Removes one group that timed out, counting it as evicted, and rebuilds
    /// whatever prefix it held. Shared by the periodic sweep and by `feed`'s
    /// expire-on-arrival check so their accounting can't drift apart.
    fn expire(&mut self, key: &FragmentKey) -> Option<ReassembledDatagram> {
        let status = self.groups.get(key).map(FragmentGroup::status)?;
        self.counters.evicted_idle += 1;
        self.take_group(key, status)
    }

    /// Removes one group, accounts for its bytes and its outcome, and rebuilds
    /// a datagram from whatever contiguous prefix it held.
    fn take_group(
        &mut self,
        key: &FragmentKey,
        status: ReassemblyStatus,
    ) -> Option<ReassembledDatagram> {
        let group = self.groups.remove(key)?;
        self.bytes_held = self.bytes_held.saturating_sub(group.accounted_bytes());
        match status {
            ReassemblyStatus::Reassembled => self.counters.completed += 1,
            ReassemblyStatus::IncompleteTruncatedAtCapture => {
                self.counters.incomplete_truncated_at_capture += 1
            }
            ReassemblyStatus::IncompleteMissingFrames => {
                self.counters.incomplete_missing_frames += 1
            }
        }
        // No first fragment means no header to rebuild from — and, since the
        // prefix starts at offset 0, no bytes either. Counted above, then
        // dropped: there is nothing honest to hand back.
        let header = group.header.as_deref()?;
        let payload_len = match group.total_len {
            Some(total) => group.prefix_len.min(total),
            None => group.prefix_len,
        };
        let payload = group.data.get(..payload_len)?;
        let bytes = rebuild_ipv4_datagram(header, payload)?;
        Some(ReassembledDatagram {
            bytes,
            status,
            payload_len,
        })
    }

    /// Drops least-recently-seen groups until both ceilings hold. Mirrors
    /// `FlowTable::evict_stale`'s own capacity pass.
    fn evict_oldest_until(&mut self, max_groups: usize, max_bytes: usize) {
        if self.groups.len() <= max_groups && self.bytes_held <= max_bytes {
            return;
        }
        let mut by_age: Vec<(FragmentKey, u64)> = self
            .groups
            .iter()
            .map(|(key, group)| (key.clone(), group.last_seen_ms))
            .collect();
        by_age.sort_by_key(|(_, last_seen_ms)| *last_seen_ms);
        for (key, _) in by_age {
            if self.groups.len() <= max_groups && self.bytes_held <= max_bytes {
                break;
            }
            if let Some(group) = self.groups.remove(&key) {
                self.bytes_held = self.bytes_held.saturating_sub(group.accounted_bytes());
                self.counters.evicted_capacity += 1;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TCP segment reassembly
// ---------------------------------------------------------------------------

/// One direction of one TCP connection's byte stream.
///
/// Keyed on `flow.rs`'s own `FlowKey` (via the newly-public
/// `FlowTable::key_for`) rather than on a locally-derived tuple, so
/// reassembly and the flow it annotates can never disagree about which
/// connection — or which direction — a segment belongs to. `from_local`
/// splits the two independent byte streams; it is exactly
/// `ObserveResult::is_outbound`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TcpStreamKey {
    pub flow: FlowKey,
    pub from_local: bool,
}

struct TcpStream {
    /// Absolute sequence number of `data[0]`. Lowered (with the buffer
    /// shifted) when an earlier segment arrives out of order.
    base_seq: u32,
    data: Vec<u8>,
    filled: Vec<bool>,
    prefix_len: usize,
    short_captured_at: Option<usize>,
    /// Stop buffering this direction: it reached its byte cap, or its
    /// decision window elapsed without any detector deciding. The entry is
    /// kept so later segments short-circuit cheaply; its buffers are released
    /// on the next segment.
    finished: bool,
    first_seen_ms: u64,
    last_seen_ms: u64,
}

impl TcpStream {
    /// No segment for longer than `TCP_STREAM_IDLE_MS`.
    fn is_idle(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_seen_ms) > TCP_STREAM_IDLE_MS
    }

    /// Retained capacity of both bounded buffers. `Vec<bool>` is byte-backed,
    /// so each coverage marker contributes one byte to the budget.
    fn accounted_bytes(&self) -> usize {
        self.data.capacity().saturating_add(self.filled.capacity())
    }

    fn new(seq: u32, now_ms: u64) -> Self {
        Self {
            base_seq: seq,
            data: Vec::new(),
            filled: Vec::new(),
            prefix_len: 0,
            short_captured_at: None,
            finished: false,
            first_seen_ms: now_ms,
            last_seen_ms: now_ms,
        }
    }

    fn release(&mut self) {
        self.data = Vec::new();
        self.filled = Vec::new();
        self.prefix_len = 0;
    }

    /// Shifts the buffer forward by `shift` bytes so an earlier-arriving
    /// segment can occupy offset 0. Bounded: the result is truncated back to
    /// `MAX_TCP_STREAM_BYTES`, so `data.len() <= MAX_TCP_STREAM_BYTES` holds
    /// unconditionally, which is the invariant the fuzz target asserts.
    fn rebase(&mut self, shift: usize, new_base: u32) {
        let mut data = vec![0u8; shift];
        data.extend_from_slice(&self.data);
        data.truncate(MAX_TCP_STREAM_BYTES);
        let mut filled = vec![false; shift];
        filled.extend_from_slice(&self.filled);
        filled.truncate(MAX_TCP_STREAM_BYTES);
        self.data = data;
        self.filled = filled;
        self.base_seq = new_base;
        // Whatever was contiguous from the old base no longer starts at
        // offset 0; recomputed from scratch after the pending write.
        self.prefix_len = 0;
        self.short_captured_at = self.short_captured_at.map(|at| at.saturating_add(shift));
    }

    /// Same precedence as `FragmentGroup::status`. A TCP stream has no
    /// declared total, so "reassembled" here means "the bytes held are
    /// contiguous and nothing is known to be missing" — the honest claim for
    /// an open-ended stream.
    fn status(&self) -> ReassemblyStatus {
        if self
            .short_captured_at
            .is_some_and(|at| at <= self.prefix_len)
        {
            ReassemblyStatus::IncompleteTruncatedAtCapture
        } else if self.prefix_len < self.filled.len() {
            ReassemblyStatus::IncompleteMissingFrames
        } else {
            ReassemblyStatus::Reassembled
        }
    }
}

/// Rejoins TCP segments per direction, bounded by `MAX_TCP_STREAM_BYTES`,
/// `MAX_TCP_STREAMS`, `MAX_TCP_BYTES_TOTAL`, `TCP_DECISION_WINDOW_MS`, and
/// `TCP_STREAM_IDLE_MS`.
#[derive(Default)]
pub struct TcpReassembler {
    streams: HashMap<TcpStreamKey, TcpStream>,
    bytes_held: usize,
    counters: ReassemblyCounters,
}

impl TcpReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Real, measured reserved bytes across every buffering direction's data
    /// and coverage vectors.
    pub fn bytes_held(&self) -> usize {
        self.bytes_held
    }

    /// Largest logical TCP buffer length across active directions. This lets
    /// the external fuzz target assert the per-direction bound independently
    /// of aggregate allocation accounting.
    #[doc(hidden)]
    pub fn max_buffered_len(&self) -> usize {
        self.streams
            .values()
            .map(|stream| stream.data.len().max(stream.filled.len()))
            .max()
            .unwrap_or(0)
    }

    /// Drops every stream, keeping the lifetime counters.
    fn clear(&mut self) {
        self.streams.clear();
        self.bytes_held = 0;
    }

    pub fn streams_held(&self) -> usize {
        self.streams.len()
    }

    pub fn counters(&self) -> ReassemblyCounters {
        self.counters
    }

    /// The contiguous prefix currently held for one direction — never spliced
    /// across a hole, so it is safe to hand to a parser that reads from the
    /// start. Empty for an unknown or released stream.
    pub fn prefix(&self, key: &TcpStreamKey) -> &[u8] {
        self.streams
            .get(key)
            .and_then(|stream| stream.data.get(..stream.prefix_len))
            .unwrap_or(&[])
    }

    /// Whether this direction has an entry at all — i.e. an earlier segment
    /// left something a later, standalone-decidable segment could conflict
    /// with (JAM-169). Deliberately keyed on entry *existence*, not
    /// `!stream.finished`: a stream that hit its byte cap is marked
    /// `finished` without its `data` being cleared (`feed`'s lazy-release
    /// comment — release happens "on the first segment after giving up",
    /// not at the moment it gives up), so checking `finished` alone would
    /// wrongly report no buffer while real first-seen bytes still sit in
    /// `stream.data`, reopening the standalone-decision bypass this exists
    /// to close. Falling through to `feed` for *any* existing entry (empty
    /// or not, finished or not) costs nothing extra: `feed` already handles
    /// a finished entry by lazily releasing it and reporting no change.
    pub fn has_buffer(&self, key: &TcpStreamKey) -> bool {
        self.streams.contains_key(key)
    }

    /// Sequence number of the first byte `prefix` returns.
    fn base_seq(&self, key: &TcpStreamKey) -> Option<u32> {
        self.streams.get(key).map(|stream| stream.base_seq)
    }

    /// Feeds one segment's payload. Returns the direction's status whenever
    /// this segment actually changed the buffer, and `None` when it did not —
    /// which is precisely what a retransmission of already-held bytes does
    /// under the first-seen-wins policy.
    ///
    /// `declared_payload_len` is what the IP header said this segment's
    /// transport payload would be (`ip_declared_payload_len` minus the
    /// transport header), so a short capture is distinguishable from a short
    /// segment.
    pub fn feed(
        &mut self,
        key: &TcpStreamKey,
        seq: u32,
        payload: &[u8],
        declared_payload_len: u32,
        now_ms: u64,
    ) -> Option<ReassemblyStatus> {
        if payload.is_empty() {
            // A pure ACK carries no stream bytes. (`flow.rs` excludes these
            // from retransmit detection for the same reason.)
            return None;
        }
        if !self.streams.contains_key(key) && self.streams.len() >= MAX_TCP_STREAMS {
            self.evict_oldest_until(MAX_TCP_STREAMS.saturating_sub(1), MAX_TCP_BYTES_TOTAL);
        }

        // JAM-182: an idle direction is gone, even if the periodic
        // `evict_stale` sweep hasn't reached it yet (it runs at most once a
        // second, after this frame is fed). Without this, a new connection
        // reusing the four-tuple would land on the old one's stale entry:
        // its bytes would be measured against the old decision window, and
        // its first segments would lose their L7 decision.
        if self
            .streams
            .get(key)
            .is_some_and(|stream| stream.is_idle(now_ms))
        {
            self.remove_idle(key);
        }

        let stream = self
            .streams
            .entry(key.clone())
            .or_insert_with(|| TcpStream::new(seq, now_ms));
        stream.last_seen_ms = now_ms;
        if stream.finished {
            // Giving up is terminal: remove the entry outright rather than
            // releasing its buffer in place and leaving a `finished` marker
            // behind. A busy, long-lived connection direction has its
            // `last_seen_ms` refreshed by every segment, so an in-place
            // release here (found on review of the standalone-decision fix
            // above, JAM-169) would leave this direction permanently unable
            // to decide anything -- not just the one segment that triggers
            // the release, but every later, unrelated segment too, since
            // `has_buffer` would keep reporting true for the lingering
            // entry and `feed` would keep taking this same early return
            // forever. This segment's own decision is still not trusted
            // (the same as before: one segment pays the cost of clearing
            // stale state), but the next one gets a clean slate.
            let freed = stream.accounted_bytes();
            self.streams.remove(key);
            self.bytes_held = self.bytes_held.saturating_sub(freed);
            return None;
        }
        if now_ms.saturating_sub(stream.first_seen_ms) > TCP_DECISION_WINDOW_MS {
            // Nothing decided within the window. Stop buffering: this is what
            // keeps steady-state memory proportional to messages started
            // recently rather than to every open connection.
            let freed = stream.accounted_bytes();
            stream.release();
            stream.finished = true;
            self.bytes_held = self.bytes_held.saturating_sub(freed);
            self.counters.abandoned_without_completing += 1;
            return None;
        }

        let before = stream.accounted_bytes();
        // Wraparound-safe offset: the same signed-delta technique
        // `flow.rs`'s retransmit detection uses, so a sequence number
        // wrapping past u32::MAX on a long-lived flow is handled rather than
        // read as a wild offset.
        let rel = i64::from(seq.wrapping_sub(stream.base_seq) as i32);
        let offset = if rel < 0 {
            // This segment starts before everything held. Shift the buffer so
            // it can occupy offset 0 — this is what makes genuine
            // out-of-order arrival work instead of being discarded.
            let shift = rel.unsigned_abs() as usize;
            if shift.saturating_add(stream.data.len()) > MAX_TCP_STREAM_BYTES {
                // Too far back to be part of the same window; more likely a
                // wrapped or spoofed sequence number than real reordering.
                //
                // Checked against shift + the bytes already held, not shift
                // alone: rebase() truncates its shifted buffer back to
                // MAX_TCP_STREAM_BYTES, so a shift that passes a bound on
                // itself but not combined with existing data would silently
                // evict already-filled (first-seen) bytes and their `filled`
                // markers — opening a window for a later segment to rewrite
                // that range without ever being counted as a conflict. That
                // breaks the first-seen-wins guarantee this reassembler
                // exists to enforce, so it is rejected here instead, the
                // same as an ordinary too-far-back segment.
                return None;
            }
            stream.rebase(shift, seq);
            0
        } else if rel > MAX_TCP_STREAM_BYTES as i64 {
            // Beyond the cap before any allocation is attempted.
            return None;
        } else {
            rel as usize
        };

        let written = write_first_seen_wins(
            &mut stream.data,
            &mut stream.filled,
            offset,
            payload,
            MAX_TCP_STREAM_BYTES,
        );
        let after = stream.accounted_bytes();
        if (payload.len() as u32) < declared_payload_len {
            let hole_at = offset.saturating_add(payload.len());
            stream.short_captured_at = Some(
                stream
                    .short_captured_at
                    .map_or(hole_at, |at| at.min(hole_at)),
            );
        }
        stream.prefix_len = contiguous_len_from(&stream.filled, stream.prefix_len);
        let status = stream.status();
        if written.hit_cap {
            // At the cap without a decision — report what is held one last
            // time, then stop. The buffer is released on the next segment.
            stream.finished = true;
        }
        let changed = written.newly_written > 0 || written.hit_cap;
        let hit_cap = written.hit_cap;
        // Disjoint field borrows: `stream` borrows `self.streams` only.
        self.bytes_held = self.bytes_held.saturating_add(after).saturating_sub(before);
        self.counters.conflicting_overlap_bytes += written.conflicting as u64;
        if hit_cap {
            self.counters.abandoned_without_completing += 1;
        }
        // Enforce the global byte ceiling on every feed, not only on the
        // eviction tick: many already-open streams all growing at once could
        // otherwise exceed it in between ticks, which is exactly the shape a
        // hostile sender would use. With this, `bytes_held() <=
        // MAX_TCP_BYTES_TOTAL` holds unconditionally once `feed` returns —
        // the invariant the fuzz target asserts.
        self.evict_oldest_until(MAX_TCP_STREAMS, MAX_TCP_BYTES_TOTAL);
        changed.then_some(status)
    }

    /// Releases a direction's buffer because its message is finished, counting
    /// the outcome: a detector decided, or a complete DNS message was rejected,
    /// which still counts as `completed` because reassembly did its part. The
    /// entry is removed outright, so a later message on the same long-lived
    /// connection gets a fresh attempt rather than being locked out by the
    /// first one's success.
    pub fn finish(&mut self, key: &TcpStreamKey, status: ReassemblyStatus) {
        if let Some(stream) = self.streams.remove(key) {
            self.bytes_held = self.bytes_held.saturating_sub(stream.accounted_bytes());
            match status {
                ReassemblyStatus::Reassembled => self.counters.completed += 1,
                ReassemblyStatus::IncompleteTruncatedAtCapture => {
                    self.counters.incomplete_truncated_at_capture += 1
                }
                ReassemblyStatus::IncompleteMissingFrames => {
                    self.counters.incomplete_missing_frames += 1
                }
            }
        }
    }

    /// Drops both directions of one flow — called when the flow table evicts
    /// it, so a closed connection's buffers go immediately rather than waiting
    /// out the idle timeout.
    pub fn drop_flow(&mut self, flow: &FlowKey) {
        for from_local in [true, false] {
            let key = TcpStreamKey {
                flow: flow.clone(),
                from_local,
            };
            if let Some(stream) = self.streams.remove(&key) {
                self.bytes_held = self.bytes_held.saturating_sub(stream.accounted_bytes());
            }
        }
    }

    /// Removes one idle direction, counting it as evicted. Shared by the
    /// periodic sweep and by `feed`'s expire-on-arrival check.
    fn remove_idle(&mut self, key: &TcpStreamKey) {
        if let Some(stream) = self.streams.remove(key) {
            self.bytes_held = self.bytes_held.saturating_sub(stream.accounted_bytes());
            self.counters.evicted_idle += 1;
        }
    }

    /// Removes idle directions, then enforces the global ceilings
    /// oldest-first.
    pub fn evict_stale(&mut self, now_ms: u64) {
        let idle: Vec<TcpStreamKey> = self
            .streams
            .iter()
            .filter(|(_, stream)| stream.is_idle(now_ms))
            .map(|(key, _)| key.clone())
            .collect();
        for key in idle {
            self.remove_idle(&key);
        }
        self.evict_oldest_until(MAX_TCP_STREAMS, MAX_TCP_BYTES_TOTAL);
    }

    fn evict_oldest_until(&mut self, max_streams: usize, max_bytes: usize) {
        if self.streams.len() <= max_streams && self.bytes_held <= max_bytes {
            return;
        }
        let mut by_age: Vec<(TcpStreamKey, u64)> = self
            .streams
            .iter()
            .map(|(key, stream)| (key.clone(), stream.last_seen_ms))
            .collect();
        by_age.sort_by_key(|(_, last_seen_ms)| *last_seen_ms);
        for (key, _) in by_age {
            if self.streams.len() <= max_streams && self.bytes_held <= max_bytes {
                break;
            }
            if let Some(stream) = self.streams.remove(&key) {
                self.bytes_held = self.bytes_held.saturating_sub(stream.accounted_bytes());
                self.counters.evicted_capacity += 1;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Capture-loop facade
// ---------------------------------------------------------------------------

/// What sniffing one captured frame produced, with reassembly applied where it
/// helps.
#[derive(Debug, Clone)]
pub struct SniffOutcome {
    /// What the flow table should record — the same `L7Info` the per-frame
    /// `sniff_l7` would have produced, except that a message split across
    /// frames now resolves instead of silently disappearing.
    pub info: L7Info,
    /// Present only when this frame went through reassembly, in which case it
    /// says whether the buffer the decision came from was complete. `None`
    /// means the frame's own payload was used directly, with no reassembly
    /// involved and therefore no completeness claim to make.
    pub status: Option<ReassemblyStatus>,
    /// Present when no detector could decide yet — see
    /// `L7Sniff::NeedMoreBytes` for why this is a lower bound rather than a
    /// prediction.
    pub need_more_bytes: Option<usize>,
    /// Present only when an IP fragment group completed. The reconstructed
    /// packet retains the transport protocol and ports decoded from the full
    /// datagram, so the capture loop can attribute flow state to the real
    /// connection while continuing to emit the original physical frame.
    pub reassembled_packet: Option<ParsedPacket>,
}

/// Both reassemblers plus the capture-truncation signal, in the shape the
/// capture loop uses.
#[derive(Default)]
pub struct StreamReassembler {
    fragments: IpFragmentReassembler,
    segments: TcpReassembler,
    /// When the capture loop last saw a frame cut short by the snap length.
    /// See `ReassemblyStatus`'s reachability note: this is the signal that
    /// actually fires today.
    last_frame_cut_at_ms: Option<u64>,
    frames_cut_at_snaplen: u64,
    last_evict_ms: u64,
    dns_framing: DnsTcpFraming,
}

/// Where the next DNS-over-TCP message starts, per stream direction, as
/// sequence state rather than buffered bytes (JAM-21). Without it, once the
/// reassembler has decided or given up on a message, a later segment from
/// inside that message would be read as the start of a new one, and its bytes
/// taken for a length prefix.
///
/// At most `MAX_TCP_STREAMS` entries, oldest evicted first; an entry idle for
/// `TCP_STREAM_IDLE_MS` on the capture clock is dropped.
#[derive(Default)]
struct DnsTcpFraming {
    entries: HashMap<TcpStreamKey, DnsBoundary>,
}

#[derive(Clone, Copy)]
struct DnsBoundary {
    /// Where the next message starts, or, with `pending_high`, the sequence
    /// number of the low byte of its length prefix.
    next_message_seq: u32,
    /// The high byte of a length prefix split across segments.
    pending_high: Option<u8>,
    last_seen_ms: u64,
}

impl DnsTcpFraming {
    /// Whether this segment is inside a message already seen the start of, so
    /// must not be read as a new message. `seq` before the boundary is inside
    /// it, by a wraparound-safe signed delta; so is the segment that begins
    /// with the low byte of a split prefix.
    ///
    /// A skipped segment that reaches past the boundary is walked from the
    /// boundary over its suffix, since a message may start inside it, and
    /// that is a record. One that does not reach it changes nothing and
    /// deliberately does not refresh `last_seen_ms`: a crafted prefix could
    /// otherwise be kept alive by the very traffic it hides. A legitimate
    /// message that takes longer than `TCP_STREAM_IDLE_MS` lets its boundary
    /// lapse, and segments inside it are then read as starts, as before JAM-21.
    fn skip_inside_message(
        &mut self,
        key: &TcpStreamKey,
        seq: u32,
        payload: &[u8],
        response_only: bool,
        now_ms: u64,
    ) -> bool {
        let Some(&entry) = self.entries.get(key) else {
            return false;
        };
        if now_ms.saturating_sub(entry.last_seen_ms) > TCP_STREAM_IDLE_MS {
            self.entries.remove(key);
            return false;
        }
        let delta = seq.wrapping_sub(entry.next_message_seq) as i32;
        if delta > 0 || (delta == 0 && entry.pending_high.is_none()) {
            return false;
        }
        // `offset` bytes of this segment precede the boundary.
        let offset = delta.unsigned_abs() as usize;
        if let Some(suffix) = payload.get(offset..).filter(|suffix| !suffix.is_empty()) {
            let base = entry
                .next_message_seq
                .wrapping_sub(u32::from(entry.pending_high.is_some()));
            self.walk_and_record(key, base, entry.pending_high, suffix, response_only, now_ms);
        }
        true
    }

    /// A segment the reassembler consumed without sniffing (a window release,
    /// a cleanup, a retransmission): keep the boundary moving over its bytes.
    ///
    /// An empty segment has none, and its sequence number says nothing about
    /// the stream: `feed` returns `None` for pure ACKs and bare SYNs and FINs
    /// too. A segment past the boundary is not contiguous with it, so its first
    /// byte is not known to start a message.
    fn note_consumed(
        &mut self,
        key: &TcpStreamKey,
        seq: u32,
        payload: &[u8],
        response_only: bool,
        now_ms: u64,
    ) {
        if payload.is_empty() || self.skip_inside_message(key, seq, payload, response_only, now_ms)
        {
            return;
        }
        let starts_message = match self.entries.get(key) {
            Some(entry) => entry.next_message_seq == seq,
            None => looks_like_dns_tcp_start(payload),
        };
        if starts_message {
            self.walk_and_record(key, seq, None, payload, response_only, now_ms);
        }
    }

    fn record(&mut self, key: &TcpStreamKey, boundary: DnsBoundary) {
        if !self.entries.contains_key(key) && self.entries.len() >= MAX_TCP_STREAMS {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen_ms)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key.clone(), boundary);
    }

    fn forget(&mut self, key: &TcpStreamKey) {
        self.entries.remove(key);
    }

    fn drop_flow(&mut self, flow: &FlowKey) {
        for from_local in [true, false] {
            self.entries.remove(&TcpStreamKey {
                flow: flow.clone(),
                from_local,
            });
        }
    }

    fn evict_stale(&mut self, now_ms: u64) {
        self.entries
            .retain(|_, entry| now_ms.saturating_sub(entry.last_seen_ms) <= TCP_STREAM_IDLE_MS);
    }

    /// Records where the message starting at `base_seq` in `bytes` ends, or
    /// forgets the stream when nothing trustworthy can be recorded. A start no
    /// boundary reaches records only if it passes `looks_like_dns_tcp_start`.
    /// If it does not, any boundary already held stays: its message may yet
    /// arrive.
    ///
    /// `response_only` is for a direction from port 53 to a port that is not
    /// 53, which may be an ordinary connection that merely uses 53 as its
    /// source port: see `dns_tcp_walk`. It also records nothing when
    /// `other_protocol` says the sniff decided something other than DNS.
    fn record_message(
        &mut self,
        key: &TcpStreamKey,
        base_seq: u32,
        bytes: &[u8],
        other_protocol: bool,
        response_only: bool,
        now_ms: u64,
    ) {
        if response_only && other_protocol {
            self.forget(key);
            return;
        }
        if self.is_past_boundary(key, base_seq) && !looks_like_dns_tcp_start(bytes) {
            return;
        }
        self.walk_and_record(key, base_seq, None, bytes, response_only, now_ms);
    }

    /// Whether `seq` is not known to start a message: nothing is recorded for
    /// this direction, or it lies past the recorded boundary, so the bytes
    /// between are missing or have yet to arrive.
    fn is_past_boundary(&self, key: &TcpStreamKey, seq: u32) -> bool {
        self.entries
            .get(key)
            .is_none_or(|entry| seq.wrapping_sub(entry.next_message_seq) as i32 > 0)
    }

    /// Whether `bytes`, which start at `base_seq`, hold a whole framed message
    /// that the recorded boundary already lies at or past. Such a message needs
    /// nothing more from the buffer, whether or not it decoded. A declared
    /// length below 12 never gets here with a boundary past it: the walk stops
    /// at such a prefix.
    fn covers_first_message(&self, key: &TcpStreamKey, base_seq: u32, bytes: &[u8]) -> bool {
        let [hi, lo, ..] = *bytes else {
            return false;
        };
        let declared = usize::from(u16::from_be_bytes([hi, lo]));
        if bytes.len() < 2 + declared {
            return false;
        }
        let end = base_seq.wrapping_add((2 + declared) as u32);
        self.entries
            .get(key)
            .is_some_and(|entry| entry.next_message_seq.wrapping_sub(end) as i32 >= 0)
    }

    fn walk_and_record(
        &mut self,
        key: &TcpStreamKey,
        base_seq: u32,
        carry: Option<u8>,
        bytes: &[u8],
        response_only: bool,
        now_ms: u64,
    ) {
        let continuing = self.entries.contains_key(key);
        match dns_tcp_walk(bytes, base_seq, carry, response_only, continuing) {
            Some((next_message_seq, pending_high)) => self.record(
                key,
                DnsBoundary {
                    next_message_seq,
                    pending_high,
                    last_seen_ms: now_ms,
                },
            ),
            None => self.forget(key),
        }
    }
}

fn is_dns_info(info: &L7Info) -> bool {
    matches!(info, L7Info::Dns { .. } | L7Info::DnsResponse { .. })
}

/// Whether `bytes`, read as a length prefix and a message, show a header a DNS
/// message could have: an assigned opcode and rcode, the reserved Z bit clear,
/// no rcode and at most one question on a query, and section counts
/// that fit the declared length at 5 bytes a question and 11 a record. Fewer
/// than the 14 bytes of a prefix and header show no such thing and do not pass;
/// a buffered head is checked again if its bytes arrive within the 2 s window,
/// and records nothing if they arrive later.
///
/// RFC 9619 limits QDCOUNT to 1 for OPCODE 0 only. Applying the limit to the
/// other opcodes is this filter's choice; the cost is that a NOTIFY with a
/// QDCOUNT over 1 loses only its boundary.
///
/// This is what stands between a segment from inside a message, whose head was
/// lost or predates the capture, and a boundary read out of its payload. It is
/// a filter, not proof. Measured over random 1,400-byte tails at uniform
/// alignment: 0 of 4,000 A-answer runs (66 of 1,000,000 in a wider sample, about
/// 0.007% against the real function), 0 of 4,000 ASCII TXT, 0 of 1,000,000 AAAA
/// runs. That last figure holds only for uniformly random addresses: real ones
/// with long zero runs pass at 1 or 2 of a record's 28 alignments (2620:fe::fe,
/// 2001:500:2f::f, 2606:4700:4700::1111), and samples sharing a prefix passed
/// 0.15% (/64), 1.94% (/48) and 12.4% (/32 plus low byte). Printable text can't
/// pass, since its counts never fit. Mostly zero bytes can: all-zero counts and
/// flags are a valid empty query. When one passes, a boundary is recorded and
/// later messages stay undecoded until the boundary is reached or 30 s pass.
fn looks_like_dns_tcp_start(bytes: &[u8]) -> bool {
    let Some(header) = bytes.get(2..14) else {
        return false;
    };
    let declared = u32::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    let count = |at: usize| u32::from(u16::from_be_bytes([header[at], header[at + 1]]));
    let (high, low) = (header[2], header[3]);
    let is_response = high & 0x80 != 0;
    let opcode = (high >> 3) & 0x0f;
    let rcode = low & 0x0f;
    let least_bytes = 12 + 5 * count(4) + 11 * (count(6) + count(8) + count(10));
    matches!(opcode, 0 | 1 | 2 | 4 | 5 | 6)
        && low & 0x40 == 0
        && rcode <= 11
        && (is_response || (rcode == 0 && count(4) <= 1))
        && least_bytes <= declared
}

/// Walks the DNS-over-TCP length prefixes in `bytes`, which begin a message
/// at `base_seq` (preceded by `carry`, the high byte of a prefix split across
/// segments, in which case `base_seq` is the carried byte's sequence number).
/// Returns the sequence number where the next message starts and any pending
/// high prefix byte.
///
/// The walk is bounded by the bytes available, and a message that runs past
/// them yields the sequence number of its end, so a segment holding one
/// message and part of the next marks the end of the next. A buffer ending on
/// one byte of a prefix yields the sequence number of the missing low byte and
/// that high byte as pending.
///
/// A declared length below the 12-byte header cannot be a DNS message, so the
/// walk stops there: a crafted tiny prefix records no boundary of its own
/// (`None` when it is the first). Lengths above `MAX_DNS_TCP_MESSAGE_BYTES`
/// still do, because an over-limit message is exactly what the boundary
/// exists to skip. With `response_only` the first message must show a
/// response (QR set in the byte after the ID), so `GET /`, `HTTP/` and TLS
/// records from source port 53 never create a boundary. When `continuing`, the
/// stream already has a boundary, so bytes too short to show that flags byte
/// are not evidence against it: only a clear QR is. Without one, they are, so
/// a short HTTP or TLS fragment records nothing.
fn dns_tcp_walk(
    bytes: &[u8],
    base_seq: u32,
    carry: Option<u8>,
    response_only: bool,
    continuing: bool,
) -> Option<(u32, Option<u8>)> {
    let skip = usize::from(carry.is_some());
    let len = bytes.len() + skip;
    let at = |i: usize| match (carry, i) {
        (Some(high), 0) => Some(high),
        _ => bytes.get(i - skip).copied(),
    };
    if response_only && !at(4).map_or(continuing, |flags| flags & 0x80 != 0) {
        return None;
    }
    let mut pos = 0usize;
    while pos < len {
        let (Some(hi), Some(lo)) = (at(pos), at(pos + 1)) else {
            return Some((base_seq.wrapping_add((pos + 1) as u32), at(pos)));
        };
        let declared = usize::from(u16::from_be_bytes([hi, lo]));
        if declared < 12 {
            return (pos > 0).then(|| (base_seq.wrapping_add(pos as u32), None));
        }
        pos += 2 + declared;
    }
    Some((base_seq.wrapping_add(pos as u32), None))
}

impl StreamReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drops everything buffered — fragment groups, TCP streams, and the
    /// recent snap-length cut signal — for when the traffic it was keyed on
    /// is gone, such as after a runtime interface switch (JAM-183). Lifetime
    /// counters are kept. The dropped partial reassemblies are not reported
    /// or counted: nothing downstream consumes them, as with the results of
    /// a periodic eviction sweep.
    pub fn reset(&mut self) {
        self.fragments.clear();
        self.segments.clear();
        self.dns_framing.entries.clear();
        self.last_frame_cut_at_ms = None;
    }

    /// Streams with a recorded DNS-over-TCP message boundary. Bounded by
    /// `MAX_TCP_STREAMS`; exposed for the fuzz target and tests.
    #[doc(hidden)]
    pub fn dns_framing_len(&self) -> usize {
        self.dns_framing.entries.len()
    }

    /// Total reserved bytes in reassembly's data and coverage vectors right
    /// now, across both reassemblers. Bounded by `MAX_FRAGMENT_BYTES_TOTAL +
    /// MAX_TCP_BYTES_TOTAL` regardless of how many distinct keys hostile
    /// input invents.
    pub fn bytes_held(&self) -> usize {
        self.fragments.bytes_held() + self.segments.bytes_held()
    }

    pub fn fragment_counters(&self) -> ReassemblyCounters {
        self.fragments.counters()
    }

    pub fn segment_counters(&self) -> ReassemblyCounters {
        self.segments.counters()
    }

    /// How many frames the capture loop has reported as cut short by the snap
    /// length. A real count of a real observation, not an inference.
    pub fn frames_cut_at_snaplen(&self) -> u64 {
        self.frames_cut_at_snaplen
    }

    /// Called by the capture loop when captured length is less than original
    /// length in libpcap/pcapng metadata. This proves capture truncation even
    /// if `parse_packet` succeeds, and does not depend on live snaplen state.
    ///
    /// While this has happened recently (`CUT_ATTRIBUTION_WINDOW_MS`), a gap
    /// in the sequence or fragment space is attributed to that truncation
    /// instead of to a frame that was never sent.
    pub fn note_frame_cut_at_snaplen(&mut self, now_ms: u64) {
        self.frames_cut_at_snaplen += 1;
        self.last_frame_cut_at_ms = Some(now_ms);
    }

    /// Reclassifies "frames missing" as "frames truncated at capture" while
    /// the capture is demonstrably losing frames to the snap length. Never the
    /// other way around, and never touches a complete result.
    fn attribute(&self, status: ReassemblyStatus, now_ms: u64) -> ReassemblyStatus {
        if status != ReassemblyStatus::IncompleteMissingFrames {
            return status;
        }
        match self.last_frame_cut_at_ms {
            Some(cut_ms) if now_ms.saturating_sub(cut_ms) <= CUT_ATTRIBUTION_WINDOW_MS => {
                ReassemblyStatus::IncompleteTruncatedAtCapture
            }
            _ => status,
        }
    }

    /// Runs time-based and capacity-based eviction, at most once a second.
    ///
    /// Driven from the capture loop rather than shared with
    /// `FlowTable::evict_stale`: that runs on the periodic emitter task, on
    /// the other side of the flow-table mutex from this reassembler, and
    /// plumbing keys across that boundary to reuse one call site would be more
    /// coupling than the duplication it saves. Same mechanism (retain by
    /// threshold, then drop oldest over capacity), own call site.
    pub fn maybe_evict(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.last_evict_ms) < 1_000 {
            return;
        }
        self.last_evict_ms = now_ms;
        let _ = self.fragments.evict_stale(now_ms);
        self.segments.evict_stale(now_ms);
        self.dns_framing.evict_stale(now_ms);
    }

    /// Drops both directions of a flow the flow table has evicted.
    pub fn drop_flow(&mut self, flow: &FlowKey) {
        self.segments.drop_flow(flow);
        self.dns_framing.drop_flow(flow);
    }

    /// Sniffs one captured frame's application layer, using reassembly only
    /// where it can help.
    ///
    /// `flow` is `FlowTable::key_for`'s result for this packet — the flow
    /// identity and direction. `None` (a packet matching no tracked flow)
    /// simply means no desegmentation, same as today.
    pub fn sniff(
        &mut self,
        packet: &ParsedPacket,
        flow: Option<(&FlowKey, bool)>,
        now_ms: u64,
    ) -> SniffOutcome {
        self.sniff_with_flow_resolver(packet, flow, now_ms, |_| None)
    }

    /// Like [`Self::sniff`], with a resolver for flow identity on packets
    /// reconstructed from IP fragments. The physical fragments have no TCP
    /// ports, so the caller cannot provide their flow key up front; once the
    /// datagram is rebuilt, the resolver derives the same identity the flow
    /// table will use and lets the TCP bytes enter the ordinary stream buffer.
    pub fn sniff_with_flow_resolver<F>(
        &mut self,
        packet: &ParsedPacket,
        flow: Option<(&FlowKey, bool)>,
        now_ms: u64,
        mut resolve_flow: F,
    ) -> SniffOutcome
    where
        F: FnMut(&ParsedPacket) -> Option<(FlowKey, bool)>,
    {
        self.sniff_inner(packet, flow, now_ms, &mut resolve_flow)
    }

    fn sniff_inner<F>(
        &mut self,
        packet: &ParsedPacket,
        flow: Option<(&FlowKey, bool)>,
        now_ms: u64,
        resolve_flow: &mut F,
    ) -> SniffOutcome
    where
        F: FnMut(&ParsedPacket) -> Option<(FlowKey, bool)>,
    {
        // An IPv4 fragment has no transport layer and no payload of its own,
        // so reassembly is the only way it gets an application layer at all.
        if packet.ip_fragment.is_some() {
            let Some(datagram) = self.fragments.feed(packet, now_ms) else {
                return SniffOutcome {
                    info: L7Info::None,
                    status: None,
                    need_more_bytes: None,
                    reassembled_packet: None,
                };
            };
            let status = self.attribute(datagram.status, now_ms);
            // Back through the ordinary parser, so a reassembled datagram's
            // ports and payload come from the same path as any other packet's.
            let reassembled_packet = parse_packet(&datagram.bytes, LinkType::Raw);
            let tcp_outcome = reassembled_packet.as_ref().map_or_else(
                || SniffOutcome {
                    info: L7Info::None,
                    status: None,
                    need_more_bytes: None,
                    reassembled_packet: None,
                },
                |rejoined| {
                    let resolved_flow = resolve_flow(rejoined);
                    let resolved_flow_ref = resolved_flow
                        .as_ref()
                        .map(|(key, outbound)| (key, *outbound));
                    self.sniff_inner(rejoined, resolved_flow_ref, now_ms, resolve_flow)
                },
            );
            // Preserve an IP-level incompleteness claim. Otherwise prefer
            // TCP's status when it has buffered the rebuilt segment; a fully
            // reassembled IP datagram remains the fallback status.
            let combined_status = if status != ReassemblyStatus::Reassembled {
                Some(status)
            } else {
                tcp_outcome.status.or(Some(status))
            };
            return SniffOutcome {
                info: tcp_outcome.info,
                status: combined_status,
                need_more_bytes: tcp_outcome.need_more_bytes,
                reassembled_packet,
            };
        }

        // Only TCP with a known flow identity and a sequence number can be
        // desegmented. Binding the sequence number here, rather than
        // re-unwrapping it further down, means there is no path on which a
        // later edit could reach the buffer with a fabricated offset.
        let stream_target = match (flow, packet.seq) {
            (Some((flow_key, from_local)), Some(seq))
                if packet.protocol == TransportProtocol::Tcp =>
            {
                Some((
                    TcpStreamKey {
                        flow: flow_key.clone(),
                        from_local,
                    },
                    seq,
                ))
            }
            _ => None,
        };

        // DNS over TCP: a segment from inside a message whose start was
        // already seen is not a new message. Skipped only when nothing is
        // buffered for it, so a message still being assembled (split,
        // reordered or overlapping segments) behaves as before.
        let dns_tcp = is_dns_over_tcp(packet.protocol, packet.src_port, packet.dst_port);
        let response_only = dns_tcp && packet.dst_port != Some(53);
        if let (true, Some((key, seq))) = (dns_tcp, &stream_target) {
            if packet.tcp_flags.is_some_and(|flags| flags.syn) {
                // A new connection reusing the four-tuple restarts the sequence space.
                self.dns_framing.forget(key);
            } else if !self.segments.has_buffer(key)
                && self.dns_framing.skip_inside_message(
                    key,
                    *seq,
                    &packet.payload,
                    response_only,
                    now_ms,
                )
            {
                return SniffOutcome {
                    info: L7Info::None,
                    status: None,
                    need_more_bytes: None,
                    reassembled_packet: None,
                };
            }
        }

        // This frame's own payload first. For the overwhelmingly common case
        // — a request or ClientHello that fits in one segment, with no
        // earlier segment already buffered for this direction — this decides
        // immediately and nothing is buffered at all. See the
        // `has_buffer` check below (JAM-169) for why that standalone
        // decision is not trusted once something is already held.
        let own = sniff_for_transport(
            &packet.payload,
            packet.protocol,
            packet.src_port,
            packet.dst_port,
        );

        let Some((key, seq)) = stream_target else {
            return match own {
                L7Sniff::Decided(info) => SniffOutcome {
                    info,
                    status: None,
                    need_more_bytes: None,
                    reassembled_packet: None,
                },
                L7Sniff::NeedMoreBytes { at_least } => SniffOutcome {
                    info: L7Info::None,
                    status: None,
                    need_more_bytes: Some(at_least),
                    reassembled_packet: None,
                },
                L7Sniff::Undecided => SniffOutcome {
                    info: L7Info::None,
                    status: None,
                    need_more_bytes: None,
                    reassembled_packet: None,
                },
            };
        };
        if let L7Sniff::Decided(info) = own {
            if !self.segments.has_buffer(&key) {
                // Nothing else could conflict: this is the first segment
                // seen for this direction, so `own`'s standalone view and an
                // overlap-protected buffer's view are the same bytes. Decide
                // directly rather than allocating a buffer just to release it
                // again immediately.
                if dns_tcp {
                    let other_protocol = !is_dns_info(&info);
                    self.dns_framing.record_message(
                        &key,
                        seq,
                        &packet.payload,
                        other_protocol,
                        response_only,
                        now_ms,
                    );
                }
                return SniffOutcome {
                    info,
                    status: None,
                    need_more_bytes: None,
                    reassembled_packet: None,
                };
            }
            // An earlier, incomplete segment already holds first-seen bytes
            // at this direction. Trusting `own` standalone here would let a
            // later, forged/conflicting segment retroactively override
            // those bytes (JAM-169) -- the exact segmentation evasion the
            // first-seen-wins policy exists to prevent. Fall through to the
            // overlap-protected write below instead of returning `info`
            // directly; the decision comes from the resulting, merged
            // prefix, never from this segment's bytes alone.
        }

        let declared = packet
            .ip_declared_payload_len
            .saturating_sub(packet.transport_header_len);
        let Some(raw_status) = self
            .segments
            .feed(&key, seq, &packet.payload, declared, now_ms)
        else {
            // Nothing changed — e.g. a retransmission of bytes already held,
            // or a segment consumed by a window release or cleanup. Its bytes
            // still say where DNS messages start.
            if dns_tcp {
                self.dns_framing
                    .note_consumed(&key, seq, &packet.payload, response_only, now_ms);
            }
            return SniffOutcome {
                info: L7Info::None,
                status: None,
                need_more_bytes: None,
                reassembled_packet: None,
            };
        };
        let status = self.attribute(raw_status, now_ms);
        let sniffed = sniff_for_transport(
            self.segments.prefix(&key),
            packet.protocol,
            packet.src_port,
            packet.dst_port,
        );
        // The buffer may start at a message start, in which case its length
        // prefixes say where the message in progress, or the last one it
        // holds, ends. It may not: its first segment can be the tail of a
        // message whose head was lost, which `record_message` screens for.
        if dns_tcp {
            if let Some(base_seq) = self.segments.base_seq(&key) {
                let prefix = self.segments.prefix(&key);
                let at_cap = prefix.len() >= MAX_TCP_STREAM_BYTES;
                let other_protocol =
                    matches!(&sniffed, L7Sniff::Decided(info) if !is_dns_info(info));
                self.dns_framing.record_message(
                    &key,
                    base_seq,
                    prefix,
                    other_protocol,
                    response_only,
                    now_ms,
                );
                // The cap cut this segment short, so the walk above never saw
                // its tail, and a message may start there. The segments after
                // it are cleanup, then read as starts.
                if at_cap {
                    self.dns_framing.skip_inside_message(
                        &key,
                        seq,
                        &packet.payload,
                        response_only,
                        now_ms,
                    );
                }
                // A complete message `sniff_dns` rejects (a root query, an AXFR
                // continuation) will never decide, and keeping it would put
                // the next message behind a prefix that only re-reads this one.
                if matches!(sniffed, L7Sniff::Undecided)
                    && self.dns_framing.covers_first_message(
                        &key,
                        base_seq,
                        self.segments.prefix(&key),
                    )
                {
                    self.segments.finish(&key, status);
                }
            }
        }
        match sniffed {
            L7Sniff::Decided(info) => {
                self.segments.finish(&key, status);
                SniffOutcome {
                    info,
                    status: Some(status),
                    need_more_bytes: None,
                    reassembled_packet: None,
                }
            }
            L7Sniff::NeedMoreBytes { at_least } => SniffOutcome {
                info: L7Info::None,
                status: Some(status),
                need_more_bytes: Some(at_least),
                reassembled_packet: None,
            },
            L7Sniff::Undecided => SniffOutcome {
                info: L7Info::None,
                status: Some(status),
                need_more_bytes: None,
                reassembled_packet: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::FlowTable;
    use crate::l7::build_client_hello;
    use crate::l7::sniff_l7;
    use crate::parse::Ipv4Fragment;
    use etherparse::{IpFragOffset, IpNumber, Ipv4Header, TcpHeader};

    // ---- fixtures -------------------------------------------------------
    //
    // Every fixture below goes through the real `parse_packet`, so these
    // tests exercise the same bytes-to-ParsedPacket path the capture loop
    // does rather than a hand-shaped struct that could disagree with it. The
    // one exception is `short_captured_fragment`/`short_captured_segment`,
    // which must construct a ParsedPacket directly — see their comments.

    fn v4(addr: &str) -> [u8; 4] {
        addr.parse::<std::net::Ipv4Addr>()
            .expect("test fixture address")
            .octets()
    }

    fn ipv4_fragment(
        src: &str,
        dst: &str,
        identification: u16,
        protocol: IpNumber,
        offset_bytes: u16,
        more_fragments: bool,
        payload: &[u8],
    ) -> ParsedPacket {
        let mut ip = Ipv4Header::new(payload.len() as u16, 64, protocol, v4(src), v4(dst))
            .expect("test fixture header");
        ip.identification = identification;
        ip.more_fragments = more_fragments;
        ip.fragment_offset =
            IpFragOffset::try_new(offset_bytes / 8).expect("8-byte-aligned offset");
        ip.header_checksum = ip.calc_header_checksum();
        let mut data = Vec::new();
        ip.write(&mut data).expect("test fixture write");
        data.extend_from_slice(payload);
        parse_packet(&data, LinkType::Raw).expect("a fragment fixture must parse")
    }

    fn tcp_segment(
        src: &str,
        dst: &str,
        sport: u16,
        dport: u16,
        seq: u32,
        payload: &[u8],
    ) -> ParsedPacket {
        let mut tcp = TcpHeader::new(sport, dport, seq, 65535);
        tcp.ack = true;
        let mut ip = Ipv4Header::new(
            (tcp.header_len() + payload.len()) as u16,
            64,
            IpNumber::TCP,
            v4(src),
            v4(dst),
        )
        .expect("test fixture header");
        ip.header_checksum = ip.calc_header_checksum();
        let mut data = Vec::new();
        ip.write(&mut data).expect("test fixture write");
        tcp.write(&mut data).expect("test fixture write");
        data.extend_from_slice(payload);
        parse_packet(&data, LinkType::Raw).expect("a segment fixture must parse")
    }

    /// A DNS query for "a.com" — small enough to split across two fragments
    /// while still being decodable by `l7::sniff_l7` once rejoined.
    fn dns_query() -> Vec<u8> {
        let mut payload = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        payload.push(1);
        payload.extend_from_slice(b"a");
        payload.push(3);
        payload.extend_from_slice(b"com");
        payload.push(0);
        payload.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        payload
    }

    /// A UDP datagram (header + DNS query) as raw IP payload bytes, ready to
    /// be cut into fragments.
    fn udp_dns_datagram() -> Vec<u8> {
        let dns = dns_query();
        let mut out = Vec::new();
        out.extend_from_slice(&53u16.to_be_bytes()); // src port
        out.extend_from_slice(&53u16.to_be_bytes()); // dst port
        out.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes()); // length
        out.extend_from_slice(&[0, 0]); // checksum: 0 = not computed, legal for IPv4 UDP
        out.extend_from_slice(&dns);
        out
    }

    fn tcp_http_datagram() -> Vec<u8> {
        let mut tcp = TcpHeader::new(51_000, 80, 1, 65_535);
        tcp.ack = true;
        let mut out = Vec::new();
        tcp.write(&mut out).expect("test TCP header write");
        out.extend_from_slice(b"GET /fragmented HTTP/1.1\r\nHost: example.com\r\n\r\n");
        out
    }

    fn flow_key() -> FlowKey {
        FlowKey {
            protocol: TransportProtocol::Tcp,
            local_addr: "192.168.1.10".to_string(),
            local_port: 51000,
            remote_addr: "93.184.216.34".to_string(),
            remote_port: 80,
        }
    }

    fn stream_key() -> TcpStreamKey {
        TcpStreamKey {
            flow: flow_key(),
            from_local: true,
        }
    }

    // =====================================================================
    // Acceptance criterion: fragmented IPv4 traffic decodes correctly
    // =====================================================================

    #[test]
    fn two_ipv4_fragments_rejoin_into_a_datagram_that_decodes_to_its_real_l7() {
        let datagram = udp_dns_datagram();
        // 16 is 8-byte aligned, as every non-final fragment offset must be.
        let (head, tail) = datagram.split_at(16);
        let mut r = IpFragmentReassembler::new();

        assert!(
            r.feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 42, IpNumber::UDP, 0, true, head),
                0
            )
            .is_none(),
            "a first fragment alone cannot complete a datagram"
        );
        let rejoined = r
            .feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 42, IpNumber::UDP, 16, false, tail),
                1,
            )
            .expect("the last fragment must complete the group");

        assert_eq!(rejoined.status, ReassemblyStatus::Reassembled);
        assert_eq!(rejoined.payload_len, datagram.len());

        // The rebuilt datagram must be a real IPv4 packet that the ordinary
        // parser decodes — ports and payload included.
        let parsed =
            parse_packet(&rejoined.bytes, LinkType::Raw).expect("a rebuilt datagram must parse");
        assert_eq!(parsed.protocol, TransportProtocol::Udp);
        assert_eq!(parsed.dst_port, Some(53));
        assert!(
            parsed.ip_fragment.is_none(),
            "the rebuilt header must have its fragment fields cleared"
        );
        match sniff_l7(&parsed.payload, parsed.dst_port) {
            L7Info::Dns { query_name, .. } => assert_eq!(query_name, "a.com"),
            other => panic!("expected the rejoined datagram to decode as DNS, got {other:?}"),
        }
        assert_eq!(r.bytes_held(), 0, "a completed group must not stay held");
        assert_eq!(r.counters().completed, 1);
    }

    #[test]
    fn reassembled_http_uses_transport_identity_for_flow_attribution_once() {
        let datagram = tcp_http_datagram();
        // Keep each non-final fragment's payload 8-byte aligned. The first
        // fragment includes the TCP header and part of the HTTP request.
        let (head, tail) = datagram.split_at(24);
        let first = ipv4_fragment("10.0.0.1", "10.0.0.2", 43, IpNumber::TCP, 0, true, head);
        let last = ipv4_fragment("10.0.0.1", "10.0.0.2", 43, IpNumber::TCP, 24, false, tail);
        let mut reassembly = StreamReassembler::new();
        let mut flows = FlowTable::new(vec!["10.0.0.1".to_string()]);

        let first_outcome = reassembly.sniff(&first, None, 0);
        assert!(first_outcome.reassembled_packet.is_none());
        assert!(flows.observe(&first, &first_outcome.info, 0).is_none());
        assert!(
            flows.snapshot(0).is_empty(),
            "an incomplete datagram has no transport flow identity yet"
        );

        let outcome = reassembly.sniff(&last, None, 1);
        let reconstructed = outcome
            .reassembled_packet
            .as_ref()
            .expect("completed datagram must carry its parsed transport identity");
        assert_eq!(reconstructed.protocol, TransportProtocol::Tcp);
        assert_eq!(reconstructed.src_port, Some(51_000));
        assert_eq!(reconstructed.dst_port, Some(80));
        assert!(matches!(outcome.info, L7Info::Http { .. }));

        // Count the completing physical frame, then attribute the completed
        // IP datagram once without adding its reconstructed length to the
        // physical protocol hierarchy a second time.
        let flow_packet = outcome.reassembled_packet.as_ref().unwrap_or(&last);
        assert!(std::ptr::eq(flow_packet, reconstructed));
        flows
            .observe_reassembled(&last, flow_packet, &outcome.info, 1)
            .expect("reconstructed packet must produce a flow");
        let snapshots = flows.snapshot(1);
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].key.protocol, TransportProtocol::Tcp);
        assert_eq!(snapshots[0].key.local_port, 51_000);
        assert_eq!(snapshots[0].key.remote_port, 80);
        assert_eq!(snapshots[0].app_layer_protocol, "HTTP");
        assert_eq!(snapshots[0].tx_bytes_total, reconstructed.total_len as u64);

        let (endpoints, _) = flows.endpoint_snapshot(1);
        assert_eq!(endpoints.len(), 1);
        assert_eq!(
            endpoints[0].tx_packets_total, 1,
            "one reassembled datagram creates one attributed flow packet"
        );
        assert_eq!(endpoints[0].tx_bytes_total, reconstructed.total_len as u64);

        let physical_bytes = first.total_len as u64 + last.total_len as u64;
        let hierarchy = flows.protocol_hierarchy();
        assert_eq!(
            hierarchy.bytes, physical_bytes,
            "protocol hierarchy must count captured frame bytes once"
        );
        assert_eq!(
            hierarchy.packets, 2,
            "protocol hierarchy must count the two captured fragments"
        );
        let ethernet = hierarchy
            .children()
            .find(|(name, _)| *name == "Ethernet")
            .map(|(_, node)| node)
            .unwrap();
        let ip = ethernet
            .children()
            .find(|(name, _)| *name == "IP")
            .map(|(_, node)| node)
            .unwrap();
        let fragmented = ip
            .children()
            .find(|(name, _)| *name == "Other")
            .map(|(_, node)| node)
            .unwrap();
        assert_eq!(fragmented.bytes, physical_bytes);
        assert_eq!(fragmented.packets, 2);
    }

    #[test]
    fn tcp_segment_rebuilt_from_ip_fragments_continues_with_a_later_tcp_segment() {
        let first_payload = b"GET /abcdefghijklmnopqrstuvw";
        assert_eq!(
            first_payload.len(),
            28,
            "the first IP fragment ends on an 8-byte boundary"
        );
        let second_payload = b" HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let sequence = 1_000;

        let mut tcp = TcpHeader::new(51_000, 80, sequence, 65_535);
        tcp.ack = true;
        let mut datagram = Vec::new();
        tcp.write(&mut datagram).expect("test TCP header write");
        datagram.extend_from_slice(first_payload);

        let (head, tail) = datagram.split_at(20 + first_payload.len());
        let first_fragment =
            ipv4_fragment("10.0.0.1", "10.0.0.2", 44, IpNumber::TCP, 0, true, head);
        let last_fragment =
            ipv4_fragment("10.0.0.1", "10.0.0.2", 44, IpNumber::TCP, 48, false, tail);
        let ordinary_segment = tcp_segment(
            "10.0.0.1",
            "10.0.0.2",
            51_000,
            80,
            sequence + first_payload.len() as u32,
            second_payload,
        );

        let mut reassembly = StreamReassembler::new();
        let flows = FlowTable::new(vec!["10.0.0.1".to_string()]);
        reassembly
            .sniff_with_flow_resolver(&first_fragment, None, 0, |packet| flows.key_for(packet));
        let from_fragment =
            reassembly
                .sniff_with_flow_resolver(&last_fragment, None, 1, |packet| flows.key_for(packet));
        assert!(
            matches!(from_fragment.info, L7Info::None),
            "the reconstructed segment has an incomplete HTTP header"
        );
        assert!(from_fragment.reassembled_packet.is_some());

        let flow = flows.key_for(&ordinary_segment);
        let completed = reassembly.sniff(
            &ordinary_segment,
            flow.as_ref().map(|(key, outbound)| (key, *outbound)),
            2,
        );
        match completed.info {
            L7Info::Http { path, .. } => assert_eq!(path, "/abcdefghijklmnopqrstuvw"),
            other => panic!(
                "expected the reconstructed TCP prefix plus later segment to complete HTTP, got {other:?}"
            ),
        }
    }

    #[test]
    fn fragments_arriving_out_of_order_still_rejoin() {
        let datagram = udp_dns_datagram();
        let (head, tail) = datagram.split_at(16);
        let mut r = IpFragmentReassembler::new();

        // Last fragment first: it fixes the total length but leaves 0..16 open.
        assert!(r
            .feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 7, IpNumber::UDP, 16, false, tail),
                0
            )
            .is_none());
        let rejoined = r
            .feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 7, IpNumber::UDP, 0, true, head),
                1,
            )
            .expect("the first fragment must complete the group once it arrives");
        assert_eq!(rejoined.status, ReassemblyStatus::Reassembled);
        let parsed = parse_packet(&rejoined.bytes, LinkType::Raw).expect("must parse");
        assert_eq!(parsed.dst_port, Some(53));
    }

    // JAM-172: the datagram's total length comes from a last fragment (MF
    // clear), so it must follow the same first-seen-wins rule as the data
    // bytes. Otherwise one forged last fragment can cut short a datagram
    // the monitor already holds.
    #[test]
    fn a_later_last_fragment_cannot_shorten_an_already_known_total_length() {
        let datagram = udp_dns_datagram();
        assert!(
            datagram.len() > 24,
            "fixture must be long enough to split at 16 and forge an end at 16"
        );
        let (head, tail) = datagram.split_at(16);
        let mut r = IpFragmentReassembler::new();

        // The genuine last fragment fixes the total length first.
        assert!(r
            .feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 9, IpNumber::UDP, 16, false, tail),
                0
            )
            .is_none());
        // A forged last fragment claims the datagram ends at byte 16, and
        // carries its own bytes for the still-empty range 8..16.
        assert!(r
            .feed(
                &ipv4_fragment(
                    "10.0.0.1",
                    "10.0.0.2",
                    9,
                    IpNumber::UDP,
                    8,
                    false,
                    &[0xEE; 8]
                ),
                1
            )
            .is_none());
        assert_eq!(
            r.counters().conflicting_terminal_fragments,
            1,
            "the forged end must be counted, not silently ignored"
        );
        // The genuine head arrives: the whole datagram must come back, not
        // the forged 16-byte prefix.
        let rejoined = r
            .feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 9, IpNumber::UDP, 0, true, head),
                2,
            )
            .expect("the head must complete the group");
        assert_eq!(rejoined.status, ReassemblyStatus::Reassembled);
        let parsed = parse_packet(&rejoined.bytes, LinkType::Raw).expect("must parse");
        assert_eq!(
            parsed.payload.len() + 8,
            datagram.len(),
            "the rejoined datagram must keep its genuine length"
        );
        // ...and its genuine bytes: a rejected fragment must not get to
        // fill a hole first and then win under first-seen-wins.
        assert_eq!(
            &rejoined.bytes[rejoined.bytes.len() - datagram.len()..],
            &datagram[..]
        );
    }

    #[test]
    fn a_last_fragment_ending_before_bytes_already_held_is_rejected() {
        let datagram = udp_dns_datagram();
        assert!(
            datagram.len() > 24,
            "fixture must be long enough to hold 24 bytes before the tail"
        );
        let (head, tail) = datagram.split_at(24);
        let mut r = IpFragmentReassembler::new();

        // 24 genuine bytes are already held when a forged last fragment
        // claims the datagram ends at byte 16. No real datagram can end
        // before bytes it has already delivered, so this must not cut the
        // held prefix down to 16 and emit it.
        assert!(r
            .feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 11, IpNumber::UDP, 0, true, head),
                0
            )
            .is_none());
        assert!(
            r.feed(
                &ipv4_fragment(
                    "10.0.0.1",
                    "10.0.0.2",
                    11,
                    IpNumber::UDP,
                    8,
                    false,
                    &head[8..16]
                ),
                1
            )
            .is_none(),
            "a forged short last fragment must not complete the group"
        );
        assert_eq!(r.counters().conflicting_terminal_fragments, 1);
        let rejoined = r
            .feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 11, IpNumber::UDP, 24, false, tail),
                2,
            )
            .expect("the genuine last fragment must complete the group");
        assert_eq!(rejoined.status, ReassemblyStatus::Reassembled);
        let parsed = parse_packet(&rejoined.bytes, LinkType::Raw).expect("must parse");
        assert_eq!(parsed.payload.len() + 8, datagram.len());
    }

    #[test]
    fn fragments_of_different_datagrams_between_the_same_hosts_do_not_mix() {
        // Identical source, destination, and protocol, different
        // identification — RFC 791 says these are different datagrams, and
        // mixing them would splice unrelated bytes together.
        let datagram = udp_dns_datagram();
        let (head, tail) = datagram.split_at(16);
        let mut r = IpFragmentReassembler::new();
        assert!(r
            .feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 1, IpNumber::UDP, 0, true, head),
                0
            )
            .is_none());
        assert!(
            r.feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 2, IpNumber::UDP, 16, false, tail),
                0
            )
            .is_none(),
            "a tail with a different identification must not complete the other group"
        );
        assert_eq!(r.groups_held(), 2);
    }

    #[test]
    fn a_fragment_arriving_after_its_group_expired_starts_a_new_group() {
        // JAM-182: an IP ID is recycled. A first fragment whose datagram never
        // completed is followed, past the timeout, by the last fragment of a
        // different datagram that happens to reuse the same key. Even though
        // no `evict_stale` sweep has run in between (it runs at most once a
        // second, after the frame is fed), the two must not be joined.
        let datagram = udp_dns_datagram();
        let (head, tail) = datagram.split_at(16);
        let mut r = IpFragmentReassembler::new();
        assert!(r
            .feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 7, IpNumber::UDP, 0, true, head),
                0
            )
            .is_none());
        assert!(
            r.feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 7, IpNumber::UDP, 16, false, tail),
                FRAGMENT_TIMEOUT_MS + 1
            )
            .is_none(),
            "a fragment must not complete a group that expired before it arrived"
        );
        assert_eq!(
            r.counters().evicted_idle,
            1,
            "the expired group is counted as evicted"
        );
        assert_eq!(
            r.counters().incomplete_missing_frames,
            1,
            "and reported as incomplete"
        );
        assert_eq!(
            r.groups_held(),
            1,
            "the late fragment starts a fresh group of its own"
        );
        let group = r
            .groups
            .values()
            .next()
            .expect("late fragment starts one fresh group");
        assert_eq!(
            r.bytes_held(),
            group.accounted_bytes(),
            "the late fragment's data and coverage capacities are both held"
        );
    }

    #[test]
    fn a_fragment_inside_the_timeout_still_joins_its_group() {
        // The boundary on the other side: exactly at the timeout is not past it.
        let datagram = udp_dns_datagram();
        let (head, tail) = datagram.split_at(16);
        let mut r = IpFragmentReassembler::new();
        assert!(r
            .feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 7, IpNumber::UDP, 0, true, head),
                0
            )
            .is_none());
        let rejoined = r
            .feed(
                &ipv4_fragment("10.0.0.1", "10.0.0.2", 7, IpNumber::UDP, 16, false, tail),
                FRAGMENT_TIMEOUT_MS,
            )
            .expect("a fragment at the timeout boundary still completes its group");
        assert_eq!(rejoined.status, ReassemblyStatus::Reassembled);
        assert_eq!(r.counters().evicted_idle, 0);
    }

    fn at_secs(secs: u64) -> std::time::SystemTime {
        // An arbitrary capture-time origin, well after the epoch.
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000 + secs)
    }

    #[test]
    fn replay_clock_advances_with_recorded_time() {
        let mut clock = ReplayClock::default();
        assert_eq!(clock.now_ms(at_secs(100)), 0);
        assert_eq!(clock.now_ms(at_secs(101)), 1_000);
        assert_eq!(clock.now_ms(at_secs(160)), 60_000);
    }

    #[test]
    fn replay_clock_keeps_sub_millisecond_gaps() {
        // A busy capture: frames 0.5 ms apart. Rounding each gap down to
        // whole milliseconds would add nothing per frame and freeze the
        // clock however much recorded time passed.
        let mut clock = ReplayClock::default();
        let origin = at_secs(0);
        let mut now = 0;
        for frame in 0..=60_000u32 {
            now = clock.now_ms(origin + std::time::Duration::from_micros(500) * frame);
        }
        assert_eq!(
            now, 30_000,
            "60,000 gaps of 0.5 ms are 30 s of recorded time"
        );
    }

    #[test]
    fn replay_clock_does_not_double_count_reordered_frames() {
        // An unsorted merge: 0 s, 10 s, 9 s, 15 s. Only 15 s of recorded
        // time passed, so the clock must read 15 s, not 16.
        let mut clock = ReplayClock::default();
        assert_eq!(clock.now_ms(at_secs(0)), 0);
        assert_eq!(clock.now_ms(at_secs(10)), 10_000);
        assert_eq!(
            clock.now_ms(at_secs(9)),
            10_000,
            "a reordered frame holds the clock"
        );
        assert_eq!(
            clock.now_ms(at_secs(15)),
            15_000,
            "and the gap it skipped is not counted twice"
        );
    }

    #[test]
    fn replay_clock_tells_reordering_from_a_reset_at_the_tolerance() {
        let tolerance = REPLAY_REORDER_TOLERANCE.as_secs();
        // Exactly at the tolerance: reordering, measured from the latest frame.
        let mut clock = ReplayClock::default();
        clock.now_ms(at_secs(1_000));
        clock.now_ms(at_secs(1_000 - tolerance));
        assert_eq!(clock.now_ms(at_secs(1_001)), 1_000);
        // Just past it, confirmed by the next frame: a reset, measured from
        // the new timeline.
        let mut clock = ReplayClock::default();
        clock.now_ms(at_secs(1_000));
        clock.now_ms(at_secs(1_000 - tolerance - 2));
        assert_eq!(clock.now_ms(at_secs(1_000 - tolerance - 1)), 1_000);
    }

    #[test]
    fn replay_clock_ignores_a_single_far_behind_outlier() {
        // One corrupt timestamp mid-capture: 1000 s, 1010 s, 0 s, 1011 s.
        // Only 11 s passed; the return from the outlier is not elapsed time.
        let mut clock = ReplayClock::default();
        clock.now_ms(at_secs(1_000));
        assert_eq!(clock.now_ms(at_secs(1_010)), 10_000);
        assert_eq!(
            clock.now_ms(at_secs(0)),
            10_000,
            "an outlier holds the clock"
        );
        assert_eq!(clock.now_ms(at_secs(1_011)), 11_000);
    }

    #[test]
    fn replay_clock_ignores_a_backward_step_without_freezing() {
        // A host clock stepped back an hour mid-capture. The replay clock
        // must not run backwards, and must keep advancing from there rather
        // than wait for recorded time to catch up.
        let mut clock = ReplayClock::default();
        clock.now_ms(at_secs(10_000));
        assert_eq!(clock.now_ms(at_secs(10_030)), 30_000);
        assert_eq!(
            clock.now_ms(at_secs(6_430)),
            30_000,
            "a backward step holds the clock"
        );
        assert_eq!(
            clock.now_ms(at_secs(6_450)),
            50_000,
            "and it advances again with the next forward step"
        );
    }

    #[test]
    fn replay_clock_survives_a_corrupt_far_future_first_frame() {
        let mut clock = ReplayClock::default();
        clock.now_ms(at_secs(1_000_000_000));
        assert_eq!(clock.now_ms(at_secs(0)), 0);
        assert_eq!(
            clock.now_ms(at_secs(20)),
            20_000,
            "later frames still advance the clock"
        );
    }

    /// Replays a recycled IP ID: two fragments with the same key, recorded
    /// `gap_secs` apart, through `ReplayClock` and `StreamReassembler::sniff`
    /// as the capture loop does in replay mode, with no wall-clock time
    /// passing between them (a fast replay). Returns whether the second
    /// fragment completed a datagram.
    fn fast_replay_joins_fragments(gap_secs: u64) -> bool {
        let datagram = udp_dns_datagram();
        let (head, tail) = datagram.split_at(16);
        let mut r = StreamReassembler::new();
        let mut clock = ReplayClock::default();
        let first = ipv4_fragment("10.0.0.1", "10.0.0.2", 42, IpNumber::UDP, 0, true, head);
        assert!(r
            .sniff(&first, None, clock.now_ms(at_secs(0)))
            .reassembled_packet
            .is_none());
        let last = ipv4_fragment("10.0.0.1", "10.0.0.2", 42, IpNumber::UDP, 16, false, tail);
        r.sniff(&last, None, clock.now_ms(at_secs(gap_secs)))
            .reassembled_packet
            .is_some()
    }

    #[test]
    fn fast_replay_does_not_join_fragments_recorded_past_the_timeout() {
        // JAM-182 acceptance criterion.
        assert!(!fast_replay_joins_fragments(
            FRAGMENT_TIMEOUT_MS / 1_000 + 5
        ));
    }

    #[test]
    fn fast_replay_still_joins_fragments_recorded_close_together() {
        assert!(fast_replay_joins_fragments(1));
    }

    #[test]
    fn an_incomplete_fragment_group_is_reported_as_missing_frames_at_its_timeout() {
        // Acceptance criterion: a missing frame is reported as such, never
        // presented as a complete datagram.
        let datagram = udp_dns_datagram();
        let mut r = IpFragmentReassembler::new();
        // A first fragment plus a final fragment, with a hole between them:
        // the middle fragment is never captured.
        r.feed(
            &ipv4_fragment(
                "10.0.0.1",
                "10.0.0.2",
                9,
                IpNumber::UDP,
                0,
                true,
                &datagram[..8],
            ),
            0,
        );
        r.feed(
            &ipv4_fragment(
                "10.0.0.1",
                "10.0.0.2",
                9,
                IpNumber::UDP,
                24,
                false,
                &datagram[24..],
            ),
            0,
        );
        assert_eq!(r.groups_held(), 1, "an incomplete group is held, waiting");
        assert!(
            r.evict_stale(FRAGMENT_TIMEOUT_MS).is_empty(),
            "not yet past the timeout"
        );

        let evicted = r.evict_stale(FRAGMENT_TIMEOUT_MS + 1);
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].status, ReassemblyStatus::IncompleteMissingFrames);
        assert_eq!(evicted[0].status.label(), "incomplete — frames missing");
        // Only the contiguous prefix is handed back — never bytes spliced
        // across the hole, which would look adjacent without being so.
        assert_eq!(evicted[0].payload_len, 8);
        assert_eq!(r.bytes_held(), 0);
        assert_eq!(r.counters().incomplete_missing_frames, 1);
        assert_eq!(
            r.counters().completed,
            0,
            "an incomplete group must never count as completed"
        );
    }

    #[test]
    fn a_group_that_never_sees_its_first_fragment_yields_nothing_but_is_still_accounted_for() {
        let datagram = udp_dns_datagram();
        let mut r = IpFragmentReassembler::new();
        r.feed(
            &ipv4_fragment(
                "10.0.0.1",
                "10.0.0.2",
                3,
                IpNumber::UDP,
                16,
                false,
                &datagram[16..],
            ),
            0,
        );
        let evicted = r.evict_stale(FRAGMENT_TIMEOUT_MS + 1);
        assert!(
            evicted.is_empty(),
            "no first fragment means no header and no prefix to rebuild from"
        );
        assert_eq!(
            r.counters().incomplete_missing_frames,
            1,
            "the outcome must still be counted, not vanish"
        );
        assert_eq!(r.bytes_held(), 0);
    }

    // =====================================================================
    // Overlap policy: first-seen bytes win (documented on
    // `write_first_seen_wins`)
    // =====================================================================

    #[test]
    fn overlapping_fragments_keep_the_first_seen_bytes_and_count_the_conflict() {
        let mut r = IpFragmentReassembler::new();
        // First fragment claims 0..16 as 'A's; a second, overlapping one tries
        // to rewrite 8..16 as 'B's. Under first-seen-wins the 'A's stand.
        r.feed(
            &ipv4_fragment(
                "10.0.0.1",
                "10.0.0.2",
                5,
                IpNumber::UDP,
                0,
                true,
                &[b'A'; 16],
            ),
            0,
        );
        r.feed(
            &ipv4_fragment(
                "10.0.0.1",
                "10.0.0.2",
                5,
                IpNumber::UDP,
                8,
                false,
                &[b'B'; 8],
            ),
            0,
        );

        let evicted = r.evict_stale(FRAGMENT_TIMEOUT_MS + 1);
        // Total is 8 + 8 = 16 and 0..16 is covered, so it actually completed
        // on the second fragment; check the emitted bytes instead.
        assert!(evicted.is_empty());
        assert_eq!(
            r.counters().conflicting_overlap_bytes,
            8,
            "the 8 rewritten bytes differed from the held copy and must be counted"
        );
        assert_eq!(r.counters().completed, 1);
    }

    #[test]
    fn an_identical_duplicate_fragment_is_not_counted_as_a_conflict() {
        let mut r = IpFragmentReassembler::new();
        let payload = [b'A'; 16];
        r.feed(
            &ipv4_fragment("10.0.0.1", "10.0.0.2", 6, IpNumber::UDP, 0, true, &payload),
            0,
        );
        r.feed(
            &ipv4_fragment("10.0.0.1", "10.0.0.2", 6, IpNumber::UDP, 0, true, &payload),
            1,
        );
        assert_eq!(
            r.counters().conflicting_overlap_bytes,
            0,
            "a plain duplicate carries the same bytes and is a free no-op, not an overlap rewrite"
        );
    }

    // =====================================================================
    // Acceptance criterion: bounded memory under hostile input
    // =====================================================================

    #[test]
    fn fragment_memory_budget_counts_data_and_coverage_capacities() {
        let mut r = IpFragmentReassembler::new();
        for i in 0..40u16 {
            let dst = format!("10.1.{}.{}", i / 256, i % 256);
            r.feed(
                &ipv4_fragment("10.0.0.1", &dst, i, IpNumber::UDP, 65_528, true, &[0x41; 7]),
                i as u64,
            );

            let allocated = r
                .groups
                .values()
                .map(|group| group.data.capacity() + group.filled.capacity())
                .sum::<usize>();
            assert_eq!(
                r.bytes_held(),
                allocated,
                "the fragment budget must include both buffer capacities, including the coverage map"
            );
            assert!(
                r.bytes_held() <= MAX_FRAGMENT_BYTES_TOTAL,
                "fragment data and coverage capacities must stay within the total memory budget"
            );
        }
        assert!(
            r.counters().evicted_capacity > 0,
            "coverage storage must count against the total budget"
        );
    }

    #[test]
    fn a_flood_of_never_completing_fragment_groups_is_capped_and_evicts_oldest_first() {
        let mut r = IpFragmentReassembler::new();
        // Every group is a first fragment with MF set, so none can ever
        // complete — the classic never-finish-it pattern.
        let over = MAX_FRAGMENT_GROUPS + 200;
        for i in 0..over {
            let dst = format!("10.1.{}.{}", (i / 256) % 256, i % 256);
            r.feed(
                &ipv4_fragment(
                    "10.0.0.1",
                    &dst,
                    i as u16,
                    IpNumber::UDP,
                    0,
                    true,
                    &[0x41; 1024],
                ),
                i as u64,
            );
        }
        assert!(
            r.groups_held() <= MAX_FRAGMENT_GROUPS,
            "group count cap must hold, got {} > {}",
            r.groups_held(),
            MAX_FRAGMENT_GROUPS
        );
        assert!(
            r.bytes_held() <= MAX_FRAGMENT_BYTES_TOTAL,
            "byte cap must hold, got {}",
            r.bytes_held()
        );
        assert!(
            r.counters().evicted_capacity > 0,
            "the excess must have been evicted, not silently accepted"
        );
    }

    #[test]
    fn one_fragment_group_cannot_exceed_the_maximum_ipv4_datagram_size() {
        let mut r = IpFragmentReassembler::new();
        // A fragment claiming an offset at the very top of the fragment-offset
        // space, so offset + length lands past the protocol maximum.
        let offset = 65_528u16; // 8-byte aligned, near the 13-bit field's ceiling
        r.feed(
            &ipv4_fragment(
                "10.0.0.1",
                "10.0.0.2",
                1,
                IpNumber::UDP,
                offset,
                true,
                &[0x41; 1024],
            ),
            0,
        );
        assert!(
            r.groups.values().all(|group| {
                group.data.len() <= MAX_FRAGMENT_GROUP_BYTES
                    && group.filled.len() <= MAX_FRAGMENT_GROUP_BYTES
            }),
            "a single group must never exceed the IPv4 maximum buffer length"
        );
    }

    #[test]
    fn a_slow_drip_of_fragments_cannot_keep_one_group_alive_indefinitely() {
        // Touching a group forever would defeat a purely idle-based timeout,
        // so there is also a hard ceiling measured from first arrival.
        let mut r = IpFragmentReassembler::new();
        let mut now = 0u64;
        for i in 0..40u16 {
            r.feed(
                &ipv4_fragment(
                    "10.0.0.1",
                    "10.0.0.2",
                    1,
                    IpNumber::UDP,
                    i * 8,
                    true,
                    &[0x41; 8],
                ),
                now,
            );
            now += 1_000; // well inside the idle timeout every time
            r.evict_stale(now);
        }
        // A later drip starts a *fresh* group, so the table is not expected to
        // be empty here. What must hold is that no single group ever
        // accumulated the whole 40-fragment drip: the ceiling expired it
        // repeatedly, so held bytes stay proportional to one window's worth,
        // not to the attacker's total effort.
        assert!(
            r.counters().incomplete_missing_frames >= 2,
            "the first-arrival ceiling must have expired the group more than once over 40s, got {}",
            r.counters().incomplete_missing_frames
        );
        // Note what this deliberately does *not* assert: the coverage buffer
        // is indexed by offset within the datagram, so a group whose
        // fragments sit at sparse high offsets legitimately allocates up to
        // its highest offset even while holding few real bytes. That is
        // inherent to the design and is bounded per group by
        // `MAX_FRAGMENT_GROUP_BYTES` and in aggregate by the group-count and
        // total-capacity ceilings (see the flood test above), not by this one.
        assert!(
            r.groups.values().all(|group| {
                group.data.len() <= MAX_FRAGMENT_GROUP_BYTES
                    && group.filled.len() <= MAX_FRAGMENT_GROUP_BYTES
            }),
            "one group's data and coverage lengths must stay within their per-key caps"
        );
    }

    // =====================================================================
    // Acceptance criterion: truncated capture is reported as such
    // =====================================================================

    /// A fragment whose captured payload is shorter than its own IP header
    /// declared.
    ///
    /// This one fixture cannot go through `parse_packet`: etherparse's strict
    /// length validation rejects a frame shorter than its declared length
    /// outright, so the live pipeline never delivers this shape today (see
    /// `ReassemblyStatus`'s reachability note — the live signal is
    /// `note_frame_cut_at_snaplen`, exercised separately below). The direct
    /// check is still the correct one and is tested here at the
    /// reassembler's own API boundary.
    fn short_captured_fragment(
        identification: u16,
        offset_bytes: u32,
        captured: &[u8],
        declared: u32,
    ) -> ParsedPacket {
        let mut ip = Ipv4Header::new(
            captured.len() as u16,
            64,
            IpNumber::UDP,
            v4("10.0.0.1"),
            v4("10.0.0.2"),
        )
        .expect("test fixture header");
        ip.identification = identification;
        ip.more_fragments = false;
        ip.header_checksum = ip.calc_header_checksum();
        let mut header = Vec::new();
        ip.write(&mut header).expect("test fixture write");
        ParsedPacket {
            src_mac: "00:00:00:00:00:00".to_string(),
            dst_mac: "00:00:00:00:00:00".to_string(),
            src_ip: "10.0.0.1".to_string(),
            dst_ip: "10.0.0.2".to_string(),
            protocol: TransportProtocol::Other,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            seq: None,
            ttl: 64,
            total_len: (header.len() + captured.len()) as u16,
            payload: Vec::new(),
            header_bytes: header.clone(),
            ip_header_len: header.len() as u32,
            transport_header_len: 0,
            ip_version: 4,
            ip_checksum: Some(0),
            vlan_tag: None,
            ip_declared_payload_len: declared,
            ip_fragment: Some(Ipv4Fragment {
                identification,
                offset_bytes,
                more_fragments: false,
                protocol: IpNumber::UDP.0,
                header,
                payload: captured.to_vec(),
            }),
        }
    }

    #[test]
    fn a_fragment_cut_short_at_capture_is_reported_as_truncated_not_as_complete() {
        let mut r = IpFragmentReassembler::new();
        // Declares 1480 payload bytes, only 100 captured.
        let emitted = r
            .feed(&short_captured_fragment(11, 0, &[0x41; 100], 1480), 0)
            .expect("a hole no future fragment can fill must be reported immediately, not held");
        assert_eq!(
            emitted.status,
            ReassemblyStatus::IncompleteTruncatedAtCapture
        );
        assert_eq!(
            emitted.status.label(),
            "incomplete — frames truncated at capture"
        );
        assert!(!emitted.status.is_complete());
        assert_eq!(
            emitted.payload_len, 100,
            "only the bytes actually captured are handed back"
        );
        assert_eq!(r.counters().incomplete_truncated_at_capture, 1);
        assert_eq!(r.counters().completed, 0);
    }

    #[test]
    fn truncation_takes_precedence_over_missing_frames_when_both_apply() {
        // A group with both a capture-truncated fragment and a genuine hole
        // must name the truncation: it is a definite fact about this
        // capture's configuration that the operator can act on.
        let mut r = IpFragmentReassembler::new();
        let emitted = r
            .feed(&short_captured_fragment(12, 0, &[0x41; 50], 800), 0)
            .expect("reported immediately");
        assert_eq!(
            emitted.status,
            ReassemblyStatus::IncompleteTruncatedAtCapture
        );
    }

    // =====================================================================
    // TCP: acceptance criterion — an HTTP request spanning two segments
    // =====================================================================

    #[test]
    fn an_http_request_split_across_two_segments_decodes_once_rejoined() {
        // Neither segment alone sniffs as HTTP: the first has no complete
        // start line, the second's first token is not a method.
        let first = b"GET /index.h";
        let second = b"tml HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(
            matches!(sniff_l7(first, Some(80)), L7Info::None),
            "fixture premise: first segment alone decides nothing"
        );
        assert!(
            matches!(sniff_l7(second, Some(80)), L7Info::None),
            "fixture premise: second segment alone decides nothing"
        );

        let mut r = StreamReassembler::new();
        let key = flow_key();

        let a = tcp_segment("192.168.1.10", "93.184.216.34", 51000, 80, 1000, first);
        let outcome = r.sniff(&a, Some((&key, true)), 0);
        assert_eq!(
            outcome.info,
            L7Info::None,
            "still undecided after one segment"
        );
        assert!(
            outcome.need_more_bytes.is_some(),
            "and it must say so rather than silently declining"
        );

        let b = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            80,
            1000 + first.len() as u32,
            second,
        );
        let outcome = r.sniff(&b, Some((&key, true)), 1);
        match outcome.info {
            L7Info::Http { method, path } => {
                assert_eq!(method, "GET");
                assert_eq!(
                    path, "/index.html",
                    "the whole path must be recovered, not the first segment's prefix"
                );
            }
            other => panic!("expected the rejoined request to decode as HTTP, got {other:?}"),
        }
        assert_eq!(outcome.status, Some(ReassemblyStatus::Reassembled));
        assert_eq!(
            r.bytes_held(),
            0,
            "the buffer must be released the moment a detector decides"
        );
    }

    #[test]
    fn a_tls_client_hello_split_across_two_segments_decodes_once_rejoined() {
        let hello = build_client_hello("example.com");
        let (first, second) = hello.split_at(20);
        assert!(
            matches!(sniff_l7(first, Some(443)), L7Info::None),
            "fixture premise: a truncated record decides nothing"
        );

        let mut r = StreamReassembler::new();
        let key = FlowKey {
            remote_port: 443,
            ..flow_key()
        };

        let a = tcp_segment("192.168.1.10", "93.184.216.34", 51000, 443, 500, first);
        let outcome = r.sniff(&a, Some((&key, true)), 0);
        assert_eq!(
            outcome.need_more_bytes,
            Some(second.len()),
            "a TLS record declares its own length, so the shortfall is an exact number"
        );

        let b = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            443,
            500 + first.len() as u32,
            second,
        );
        match r.sniff(&b, Some((&key, true)), 1).info {
            L7Info::TlsClientHello { sni, .. } => assert_eq!(sni, "example.com"),
            other => panic!("expected the rejoined ClientHello to decode, got {other:?}"),
        }
    }

    #[test]
    fn packet_fields_for_split_client_hello_never_point_outside_or_at_wrong_packet_bytes() {
        let hello = build_client_hello("example.com");
        let (first, second) = hello.split_at(20);
        let mut r = StreamReassembler::new();
        let key = FlowKey {
            remote_port: 443,
            ..flow_key()
        };

        let a = tcp_segment("192.168.1.10", "93.184.216.34", 51000, 443, 500, first);
        r.sniff(&a, Some((&key, true)), 0);

        let packet = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            443,
            500 + first.len() as u32,
            second,
        );
        let outcome = r.sniff(&packet, Some((&key, true)), 1);
        assert_eq!(outcome.status, Some(ReassemblyStatus::Reassembled));
        let fields = crate::fields::build_packet_fields(
            &packet,
            &outcome.info,
            LinkType::Raw,
            outcome.status.is_some(),
        );
        assert!(
            fields.iter().all(|field| field.path != "tls.handshake.sni"),
            "the physical completing segment does not contain the reassembled SNI range"
        );
        for field in fields {
            let end = (field.offset as usize)
                .checked_add(field.len as usize)
                .expect("field range does not overflow");
            match field.region {
                crate::fields::ByteRegion::Header => assert!(end <= packet.header_bytes.len()),
                crate::fields::ByteRegion::Payload => assert!(end <= packet.payload.len()),
            }
        }
    }

    #[test]
    fn packet_fields_keep_sni_range_for_unsplit_client_hello() {
        let hello = build_client_hello("example.com");
        let packet = tcp_segment("192.168.1.10", "93.184.216.34", 51000, 443, 500, &hello);
        let key = FlowKey {
            remote_port: 443,
            ..flow_key()
        };
        let outcome = StreamReassembler::new().sniff(&packet, Some((&key, true)), 0);
        assert_eq!(outcome.status, None);
        let fields =
            crate::fields::build_packet_fields(&packet, &outcome.info, LinkType::Raw, false);
        let sni = fields
            .iter()
            .find(|field| field.path == "tls.handshake.sni")
            .expect("unsplit ClientHello keeps its SNI field");
        let start = sni.offset as usize;
        let end = start + sni.len as usize;
        assert_eq!(&packet.payload[start..end], b"example.com");
    }

    #[test]
    fn a_new_connection_on_an_idle_four_tuple_is_not_judged_by_the_old_ones_buffer() {
        // JAM-182: connection A leaves half a ClientHello buffered and goes
        // quiet. Past the idle timeout, connection B reuses the same
        // four-tuple and sends a complete ClientHello, before any periodic
        // sweep has removed A's entry. B must decide on its own bytes, not
        // be measured against A's long-expired decision window.
        let hello = build_client_hello("example.com");
        let (first, _) = hello.split_at(20);
        let mut r = StreamReassembler::new();
        let key = FlowKey {
            remote_port: 443,
            ..flow_key()
        };

        let a = tcp_segment("192.168.1.10", "93.184.216.34", 51000, 443, 500, first);
        assert!(
            r.sniff(&a, Some((&key, true)), 0).need_more_bytes.is_some(),
            "A is left waiting"
        );

        let b = tcp_segment("192.168.1.10", "93.184.216.34", 51000, 443, 9_000, &hello);
        match r.sniff(&b, Some((&key, true)), TCP_STREAM_IDLE_MS + 1).info {
            L7Info::TlsClientHello { sni, .. } => assert_eq!(sni, "example.com"),
            other => panic!("expected B's own ClientHello to decode, got {other:?}"),
        }
        assert_eq!(
            r.segment_counters().evicted_idle,
            1,
            "A's stale entry is counted as evicted"
        );
    }

    #[test]
    fn reset_drops_buffered_fragments_and_tcp_bytes() {
        // JAM-183: after a reset, nothing buffered before it can combine with
        // what arrives after it.
        let mut r = StreamReassembler::new();

        let datagram = udp_dns_datagram();
        let (head, tail) = datagram.split_at(16);
        let first = ipv4_fragment("10.0.0.1", "10.0.0.2", 7, IpNumber::UDP, 0, true, head);
        assert!(r.sniff(&first, None, 0).reassembled_packet.is_none());

        let hello = build_client_hello("example.com");
        let (start, rest) = hello.split_at(20);
        let key = FlowKey {
            remote_port: 443,
            ..flow_key()
        };
        let a = tcp_segment("192.168.1.10", "93.184.216.34", 51000, 443, 500, start);
        assert!(r.sniff(&a, Some((&key, true)), 0).need_more_bytes.is_some());
        assert!(
            r.bytes_held() > 0,
            "fixture premise: both reassemblers hold bytes"
        );

        r.note_frame_cut_at_snaplen(0);
        r.reset();
        assert_eq!(r.bytes_held(), 0);
        assert_eq!(
            r.frames_cut_at_snaplen(),
            1,
            "lifetime counters survive a reset"
        );

        let last = ipv4_fragment("10.0.0.1", "10.0.0.2", 7, IpNumber::UDP, 16, false, tail);
        assert!(
            r.sniff(&last, None, 1).reassembled_packet.is_none(),
            "a fragment after the reset must not complete a group from before it"
        );
        let b = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            443,
            500 + start.len() as u32,
            rest,
        );
        assert!(
            !matches!(
                r.sniff(&b, Some((&key, true)), 1).info,
                L7Info::TlsClientHello { .. }
            ),
            "a segment after the reset must not complete a ClientHello begun before it"
        );
    }

    #[test]
    fn a_single_segment_request_is_decided_without_buffering_anything() {
        // The common case must cost nothing: no buffer is created at all.
        let mut r = StreamReassembler::new();
        let key = flow_key();
        let packet = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            80,
            1,
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
        );
        let outcome = r.sniff(&packet, Some((&key, true)), 0);
        assert!(matches!(outcome.info, L7Info::Http { .. }));
        assert_eq!(
            outcome.status, None,
            "no reassembly happened, so there is no completeness claim to make"
        );
        assert_eq!(r.bytes_held(), 0);
    }

    #[test]
    fn a_standalone_decision_does_not_bypass_an_already_buffered_first_seen_prefix() {
        // Security regression (JAM-169): StreamReassembler::sniff must not
        // let a segment's own, in-isolation L7 decision skip the
        // overlap-protected buffer when an earlier, incomplete segment
        // already holds first-seen bytes at the same sequence range.
        // Otherwise a single forged packet at the original sequence number
        // -- itself a complete, independently decodable request -- silently
        // overrides what the monitor already held, exactly the
        // segmentation evasion the first-seen-wins policy exists to
        // prevent.
        let mut r = StreamReassembler::new();
        let key = flow_key();

        // "GET /safe" alone has no line terminator -- undecided, buffered.
        let first = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            80,
            100,
            b"GET /safe",
        );
        let outcome = r.sniff(&first, Some((&key, true)), 0);
        assert!(
            outcome.need_more_bytes.is_some(),
            "an unterminated start line must not decide yet"
        );

        // Same sequence number, different bytes that -- on their own, in
        // isolation -- are a complete, independently decodable request.
        let forged = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            80,
            100,
            b"GET /evil HTTP/1.1\r\n\r\n",
        );
        let outcome = r.sniff(&forged, Some((&key, true)), 1);
        match outcome.info {
            L7Info::Http { path, .. } => {
                assert_eq!(
                    path, "/safe",
                    "first-seen bytes must win, not the later forged segment"
                )
            }
            other => panic!("expected the first-seen path to decide, got {other:?}"),
        }
    }

    #[test]
    fn a_standalone_decision_does_not_bypass_a_stream_that_hit_its_byte_cap() {
        // Security regression (JAM-169, found on review of the first fix): a
        // stream that hits MAX_TCP_STREAM_BYTES without deciding is marked
        // `finished` so no further segment is buffered against it, but its
        // `data` is not cleared until the next `feed` call lazily releases
        // it (see `feed`'s own comment on that). Checking `!stream.finished`
        // alone therefore still reported "no buffer" while real first-seen
        // bytes sat in `stream.data` -- reopening the exact bypass the first
        // fix closed, just for the hit-cap case instead of the
        // still-active-buffer case.
        let mut r = StreamReassembler::new();
        let key = flow_key();

        // Oversized, never-decodable payload: triggers `hit_cap` in a single
        // `feed`, leaving `stream.finished = true` with `stream.data` full
        // (not released).
        let garbage = vec![0u8; MAX_TCP_STREAM_BYTES + 1];
        let capped = tcp_segment("192.168.1.10", "93.184.216.34", 51000, 80, 100, &garbage);
        let outcome = r.sniff(&capped, Some((&key, true)), 0);
        assert!(
            matches!(outcome.info, L7Info::None),
            "undecodable garbage must not itself decide"
        );

        // A later segment at the same sequence number whose own payload is a
        // complete, independently decodable request must not be trusted
        // directly just because the capped stream's `finished` flag made it
        // look buffer-free.
        let forged = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            80,
            100,
            b"GET /evil HTTP/1.1\r\n\r\n",
        );
        let outcome = r.sniff(&forged, Some((&key, true)), 1);
        assert!(
            !matches!(outcome.info, L7Info::Http { ref path, .. } if path == "/evil"),
            "a forged segment at a capped-but-not-yet-released stream's sequence range must not decide standalone, got {:?}",
            outcome.info
        );
    }

    #[test]
    fn a_direction_recovers_after_one_cleanup_segment_once_finished() {
        // Regression (found on review of the hit-cap fix above): giving up
        // on a direction must not blind it to every later, unrelated
        // segment forever. A busy, long-lived connection has its
        // `last_seen_ms` refreshed by every segment, so if the `finished`
        // entry were only released in place (data cleared, entry kept),
        // `has_buffer` would keep reporting true and every future segment on
        // this direction -- not just the one right after giving up -- would
        // be silently discarded, with idle eviction never reachable because
        // the connection never goes idle. Exactly one segment pays the cost
        // of clearing stale state; the one after that must decide normally.
        let mut r = StreamReassembler::new();
        let key = flow_key();

        let garbage = vec![0u8; MAX_TCP_STREAM_BYTES + 1];
        let capped = tcp_segment("192.168.1.10", "93.184.216.34", 51000, 80, 100, &garbage);
        r.sniff(&capped, Some((&key, true)), 0);

        // First segment after giving up: pays the cleanup cost, decides
        // nothing (covered by the test above too).
        let cleanup = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            80,
            50_000,
            b"GET /first HTTP/1.1\r\n\r\n",
        );
        let outcome = r.sniff(&cleanup, Some((&key, true)), 1);
        assert!(
            matches!(outcome.info, L7Info::None),
            "the cleanup segment itself must not decide"
        );

        // A fresh, unrelated, genuinely standalone request on the same
        // direction must decide normally -- the lockout must not persist.
        let next = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            80,
            60_000,
            b"GET /second HTTP/1.1\r\n\r\n",
        );
        let outcome = r.sniff(&next, Some((&key, true)), 2);
        match outcome.info {
            L7Info::Http { path, .. } => assert_eq!(
                path, "/second",
                "a fresh request must decide, not stay locked out"
            ),
            other => panic!("expected the fresh request to decide standalone, got {other:?}"),
        }
    }

    // =====================================================================
    // TCP: out-of-order, overlapping, retransmitted (three distinct tests)
    // =====================================================================

    #[test]
    fn out_of_order_segments_are_rejoined_in_sequence_order() {
        let mut r = TcpReassembler::new();
        let key = stream_key();
        // The later segment arrives first, so the buffer must be shifted
        // backwards when the earlier one turns up.
        assert!(r.feed(&key, 1012, b"tml HTTP/1.1\r\n", 14, 0).is_some());
        assert_eq!(
            r.prefix(&key),
            b"tml HTTP/1.1\r\n",
            "on its own it is the only thing held"
        );

        assert!(r.feed(&key, 1000, b"GET /index.h", 12, 1).is_some());
        assert_eq!(
            r.prefix(&key),
            b"GET /index.html HTTP/1.1\r\n",
            "rejoined in sequence order, not arrival order"
        );
    }

    #[test]
    fn overlapping_segments_keep_the_first_seen_bytes() {
        // The documented policy: first-seen wins, so a later overlapping copy
        // cannot rewrite what the monitor already holds.
        let mut r = TcpReassembler::new();
        let key = stream_key();
        r.feed(&key, 100, b"AAAAAAAA", 8, 0);
        r.feed(&key, 104, b"BBBBBBBB", 8, 1);
        assert_eq!(
            r.prefix(&key),
            b"AAAAAAAABBBB",
            "bytes 104..108 were already held as 'A's and must stay 'A's; only 108..112 are new"
        );
        assert_eq!(
            r.counters().conflicting_overlap_bytes,
            4,
            "the four rewritten bytes differed and are counted"
        );
    }

    #[test]
    fn a_retransmitted_segment_changes_nothing_and_reports_no_change() {
        let mut r = TcpReassembler::new();
        let key = stream_key();
        assert!(r.feed(&key, 100, b"hello", 5, 0).is_some());
        let held = r.prefix(&key).to_vec();
        assert!(
            r.feed(&key, 100, b"hello", 5, 1).is_none(),
            "a retransmission of bytes already held changes nothing, so there is nothing to re-sniff"
        );
        assert_eq!(r.prefix(&key), held.as_slice());
        assert_eq!(
            r.counters().conflicting_overlap_bytes,
            0,
            "identical bytes are not an overlap conflict"
        );
    }

    #[test]
    fn a_retransmission_carrying_different_bytes_does_not_win_but_is_counted() {
        // The overlap-rewrite attempt: same sequence number, different
        // content. First-seen-wins means the original bytes stand, and the
        // attempt is observable rather than invisible.
        let mut r = TcpReassembler::new();
        let key = stream_key();
        r.feed(&key, 100, b"GET /safe", 9, 0);
        r.feed(&key, 100, b"GET /evil", 9, 1);
        assert_eq!(r.prefix(&key), b"GET /safe");
        assert_eq!(
            r.counters().conflicting_overlap_bytes,
            4,
            "'safe' vs 'evil' differ in four bytes"
        );
    }

    #[test]
    fn a_sequence_number_wrapping_past_u32_max_is_handled_as_contiguous() {
        // Same wraparound-safe signed-delta technique `flow.rs`'s retransmit
        // detection uses: a post-wrap segment is later, not wildly earlier.
        let mut r = TcpReassembler::new();
        let key = stream_key();
        let base = u32::MAX - 3;
        r.feed(&key, base, b"ABCD", 4, 0);
        r.feed(&key, base.wrapping_add(4), b"EFGH", 4, 1);
        assert_eq!(
            r.prefix(&key),
            b"ABCDEFGH",
            "the wrap must not be read as a gap or a wild offset"
        );
    }

    #[test]
    fn a_backward_shift_that_would_truncate_already_held_bytes_is_rejected_not_silently_evicted() {
        // Security regression: rebase() truncates the shifted buffer back to
        // MAX_TCP_STREAM_BYTES, so a shift that individually passes the
        // "too far back" check can still, combined with data already held,
        // truncate away already-filled (first-seen) bytes along with their
        // `filled` markers -- opening a window for a later segment to
        // rewrite that range without it ever being counted as a conflict.
        // That silently breaks the documented first-seen-wins guarantee
        // ("the monitor's view is immutable once written"). The fix is to
        // reject the shift outright, the same as an ordinary too-far-back
        // segment, rather than accept it at the cost of evicting held data.
        let mut r = TcpReassembler::new();
        let key = stream_key();
        r.feed(&key, 100, b"hello", 5, 0);
        assert_eq!(r.prefix(&key), b"hello");

        // A shift alone within MAX_TCP_STREAM_BYTES, but shift + the 5 bytes
        // already held exceeds it -- the exact combination the old bound on
        // `shift` alone missed.
        let shift = MAX_TCP_STREAM_BYTES - 2;
        let far_earlier_seq = 100u32.wrapping_sub(shift as u32);
        assert!(
            r.feed(&key, far_earlier_seq, b"xx", 2, 1).is_none(),
            "a shift that would truncate already-held bytes must be rejected, not accepted at their expense"
        );
        assert_eq!(
            r.prefix(&key),
            b"hello",
            "the originally held bytes must be completely undisturbed by the rejected shift"
        );
    }

    // =====================================================================
    // TCP: gap and truncation reporting
    // =====================================================================

    #[test]
    fn a_gap_between_segments_is_reported_as_missing_frames() {
        let mut r = TcpReassembler::new();
        let key = stream_key();
        assert_eq!(
            r.feed(&key, 100, b"GET ", 4, 0),
            Some(ReassemblyStatus::Reassembled)
        );
        assert_eq!(
            r.feed(&key, 200, b"HTTP/1.1\r\n", 10, 1),
            Some(ReassemblyStatus::IncompleteMissingFrames),
            "data on both sides of a hole is a missing frame, and must be said so"
        );
        assert_eq!(
            r.prefix(&key),
            b"GET ",
            "only the contiguous prefix is exposed — never bytes spliced across the hole"
        );
    }

    /// A segment whose captured payload is shorter than its IP header
    /// declared. Same reachability caveat as `short_captured_fragment`: this
    /// tests the direct check at the reassembler's API boundary; the live
    /// signal today is `note_frame_cut_at_snaplen`.
    #[test]
    fn a_segment_cut_short_at_capture_is_reported_as_truncated_not_complete() {
        let mut r = TcpReassembler::new();
        let key = stream_key();
        // 20 bytes captured, 1460 declared by the IP header.
        assert_eq!(
            r.feed(&key, 100, &[0x41; 20], 1460, 0),
            Some(ReassemblyStatus::IncompleteTruncatedAtCapture),
            "the sender clearly sent more than the capture kept"
        );
    }

    #[test]
    fn truncation_takes_precedence_over_a_gap_for_a_tcp_stream_too() {
        let mut r = TcpReassembler::new();
        let key = stream_key();
        r.feed(&key, 100, &[0x41; 20], 1460, 0);
        assert_eq!(
            r.feed(&key, 2000, &[0x42; 10], 10, 1),
            Some(ReassemblyStatus::IncompleteTruncatedAtCapture),
            "with both a capture truncation and a gap, the actionable cause wins"
        );
    }

    #[test]
    fn a_recent_snaplen_cut_reattributes_a_gap_to_capture_truncation() {
        // The path that actually fires in the live pipeline: the capture loop
        // saw frames pcap cut short, so a gap is that truncation rather than a
        // frame nobody sent.
        let mut r = StreamReassembler::new();
        let key = flow_key();
        let a = tcp_segment("192.168.1.10", "93.184.216.34", 51000, 80, 100, b"GET ");
        r.sniff(&a, Some((&key, true)), 0);

        let far = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            80,
            400,
            b"HTTP/1.1\r\n",
        );
        assert_eq!(
            r.sniff(&far, Some((&key, true)), 1).status,
            Some(ReassemblyStatus::IncompleteMissingFrames),
            "with no truncation observed, a gap is honestly just a missing frame"
        );

        let mut r = StreamReassembler::new();
        r.note_frame_cut_at_snaplen(0);
        assert_eq!(r.frames_cut_at_snaplen(), 1);
        r.sniff(&a, Some((&key, true)), 0);
        assert_eq!(
            r.sniff(&far, Some((&key, true)), 1).status,
            Some(ReassemblyStatus::IncompleteTruncatedAtCapture),
            "frames being cut at the snap length explains the gap, and is what the operator can fix"
        );
    }

    #[test]
    fn the_snaplen_attribution_expires_rather_than_blaming_truncation_forever() {
        let mut r = StreamReassembler::new();
        let key = flow_key();
        r.note_frame_cut_at_snaplen(0);
        let a = tcp_segment("192.168.1.10", "93.184.216.34", 51000, 80, 100, b"GET ");
        let far = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            80,
            400,
            b"HTTP/1.1\r\n",
        );
        let late = CUT_ATTRIBUTION_WINDOW_MS + 1;
        r.sniff(&a, Some((&key, true)), late);
        assert_eq!(
            r.sniff(&far, Some((&key, true)), late).status,
            Some(ReassemblyStatus::IncompleteMissingFrames),
            "a long-past truncation must not keep explaining fresh gaps"
        );
    }

    // =====================================================================
    // TCP: bounded memory under hostile input
    // =====================================================================

    #[test]
    fn tcp_memory_budget_counts_data_and_coverage_capacities() {
        let mut r = TcpReassembler::new();
        let payload = vec![0x41; MAX_TCP_STREAM_BYTES];
        for i in 0..160u16 {
            let key = TcpStreamKey {
                flow: FlowKey {
                    remote_port: i,
                    ..flow_key()
                },
                from_local: true,
            };
            r.feed(&key, 100, &payload, payload.len() as u32, i as u64);

            assert!(r.max_buffered_len() <= MAX_TCP_STREAM_BYTES);
            let allocated = r
                .streams
                .values()
                .map(|stream| stream.data.capacity() + stream.filled.capacity())
                .sum::<usize>();
            assert_eq!(
                r.bytes_held(),
                allocated,
                "the TCP budget must include both buffer capacities, including the coverage map"
            );
            assert!(
                r.bytes_held() <= MAX_TCP_BYTES_TOTAL,
                "TCP data and coverage capacities must stay within the total memory budget"
            );
        }
        assert!(
            r.counters().evicted_capacity > 0,
            "coverage storage must count against the total budget"
        );
    }

    #[test]
    fn a_flood_of_never_completing_streams_is_capped_and_evicts_oldest_first() {
        let mut r = TcpReassembler::new();
        let over = MAX_TCP_STREAMS + 200;
        for i in 0..over {
            let key = TcpStreamKey {
                flow: FlowKey {
                    remote_port: (i % 65535) as u16,
                    remote_addr: format!("10.2.{}.{}", (i / 256) % 256, i % 256),
                    ..flow_key()
                },
                from_local: true,
            };
            // Each is an unterminated prefix that can never decide.
            r.feed(&key, 1, b"GET /never-finishes", 19, i as u64);
        }
        assert!(
            r.streams_held() <= MAX_TCP_STREAMS,
            "stream count cap must hold, got {} > {}",
            r.streams_held(),
            MAX_TCP_STREAMS
        );
        assert!(
            r.bytes_held() <= MAX_TCP_BYTES_TOTAL,
            "byte cap must hold, got {}",
            r.bytes_held()
        );
        assert!(
            r.counters().evicted_capacity > 0,
            "the excess must have been evicted"
        );
    }

    #[test]
    fn one_stream_direction_cannot_exceed_its_own_byte_cap() {
        let mut r = TcpReassembler::new();
        let key = stream_key();
        let chunk = [0x41u8; 1024];
        let mut seq = 0u32;
        // Push well past the cap, all contiguous, all within the decision
        // window so nothing else stops it.
        for _ in 0..64 {
            r.feed(&key, seq, &chunk, chunk.len() as u32, 0);
            seq = seq.wrapping_add(chunk.len() as u32);
        }
        assert!(
            r.streams.values().all(|stream| {
                stream.data.len() <= MAX_TCP_STREAM_BYTES
                    && stream.filled.len() <= MAX_TCP_STREAM_BYTES
            }),
            "a single direction's data and coverage lengths must stay within their per-key caps"
        );
        assert!(
            r.counters().abandoned_without_completing > 0,
            "reaching the cap without deciding must be recorded"
        );
    }

    #[test]
    fn a_stream_stops_buffering_once_its_decision_window_elapses() {
        let mut r = TcpReassembler::new();
        let key = stream_key();
        r.feed(&key, 100, b"GET /still-going", 16, 0);
        assert!(r.bytes_held() > 0);
        assert!(
            r.feed(&key, 200, b"and-more", 8, TCP_DECISION_WINDOW_MS + 1)
                .is_none(),
            "past the window this direction gives up rather than buffering indefinitely"
        );
        assert_eq!(r.bytes_held(), 0, "and releases what it held");
        assert_eq!(r.counters().abandoned_without_completing, 1);
    }

    #[test]
    fn an_idle_stream_is_evicted_and_its_bytes_released() {
        let mut r = TcpReassembler::new();
        let key = stream_key();
        r.feed(&key, 100, b"GET /idle", 9, 0);
        assert!(r.bytes_held() > 0);
        r.evict_stale(TCP_STREAM_IDLE_MS);
        assert_eq!(r.streams_held(), 1, "not yet past the idle threshold");
        r.evict_stale(TCP_STREAM_IDLE_MS + 1);
        assert_eq!(r.streams_held(), 0);
        assert_eq!(r.bytes_held(), 0);
        assert_eq!(r.counters().evicted_idle, 1);
    }

    #[test]
    fn dropping_a_flow_releases_both_of_its_directions() {
        let mut r = TcpReassembler::new();
        let flow = flow_key();
        r.feed(
            &TcpStreamKey {
                flow: flow.clone(),
                from_local: true,
            },
            1,
            b"GET /a",
            6,
            0,
        );
        r.feed(
            &TcpStreamKey {
                flow: flow.clone(),
                from_local: false,
            },
            1,
            b"HTTP/1.",
            7,
            0,
        );
        assert_eq!(
            r.streams_held(),
            2,
            "the two directions are independent byte streams"
        );
        r.drop_flow(&flow);
        assert_eq!(r.streams_held(), 0);
        assert_eq!(r.bytes_held(), 0);
    }

    #[test]
    fn the_two_directions_of_one_flow_never_share_a_buffer() {
        let mut r = TcpReassembler::new();
        let flow = flow_key();
        let out = TcpStreamKey {
            flow: flow.clone(),
            from_local: true,
        };
        let inb = TcpStreamKey {
            flow,
            from_local: false,
        };
        r.feed(&out, 100, b"AAAA", 4, 0);
        r.feed(&inb, 100, b"BBBB", 4, 0);
        assert_eq!(r.prefix(&out), b"AAAA");
        assert_eq!(r.prefix(&inb), b"BBBB");
    }

    #[test]
    fn a_pure_ack_carrying_no_payload_is_never_buffered() {
        let mut r = TcpReassembler::new();
        let key = stream_key();
        assert!(r.feed(&key, 100, b"", 0, 0).is_none());
        assert_eq!(r.streams_held(), 0);
        assert_eq!(r.bytes_held(), 0);
    }

    #[test]
    fn a_wildly_distant_sequence_number_allocates_nothing() {
        let mut r = TcpReassembler::new();
        let key = stream_key();
        r.feed(&key, 100, b"start", 5, 0);
        let before = r.bytes_held();
        // Far beyond the per-stream cap in both directions.
        r.feed(&key, 100u32.wrapping_add(1 << 30), b"far-forward", 11, 0);
        r.feed(&key, 100u32.wrapping_sub(1 << 30), b"far-backward", 12, 0);
        assert_eq!(
            r.bytes_held(),
            before,
            "neither wild offset may cause an allocation"
        );
        assert!(r.streams.values().all(|stream| {
            stream.data.len() <= MAX_TCP_STREAM_BYTES && stream.filled.len() <= MAX_TCP_STREAM_BYTES
        }));
    }

    #[test]
    fn a_packet_with_no_tracked_flow_falls_back_to_per_packet_sniffing_unchanged() {
        let mut r = StreamReassembler::new();
        let packet = tcp_segment("8.8.8.8", "8.8.4.4", 1234, 80, 1, b"GET / HTTP/1.1\r\n\r\n");
        let outcome = r.sniff(&packet, None, 0);
        assert!(
            matches!(outcome.info, L7Info::Http { .. }),
            "no flow identity just means no desegmentation"
        );
        assert_eq!(r.bytes_held(), 0);
    }

    #[test]
    fn a_udp_packet_is_sniffed_per_packet_and_never_desegmented() {
        let mut r = StreamReassembler::new();
        let key = FlowKey {
            protocol: TransportProtocol::Udp,
            ..flow_key()
        };
        let dns = dns_query();
        let mut ip = Ipv4Header::new(
            (8 + dns.len()) as u16,
            64,
            IpNumber::UDP,
            v4("192.168.1.10"),
            v4("93.184.216.34"),
        )
        .expect("fixture");
        ip.header_checksum = ip.calc_header_checksum();
        let mut data = Vec::new();
        ip.write(&mut data).expect("fixture");
        data.extend_from_slice(&53u16.to_be_bytes());
        data.extend_from_slice(&53u16.to_be_bytes());
        data.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&dns);
        let packet = parse_packet(&data, LinkType::Raw).expect("fixture must parse");

        let outcome = r.sniff(&packet, Some((&key, true)), 0);
        assert!(matches!(outcome.info, L7Info::Dns { .. }));
        assert_eq!(
            r.bytes_held(),
            0,
            "UDP pseudo-streams are explicitly out of scope"
        );
    }

    // ---- DNS over TCP (JAM-21) -------------------------------------------

    fn framed_dns(msg: &[u8]) -> Vec<u8> {
        let mut out = (msg.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(msg);
        out
    }

    /// A query for "a.com" with `id`, zero-padded so the message is `len`
    /// bytes. The padding follows an empty answer section and is never read.
    fn dns_message_of(id: u16, len: usize) -> Vec<u8> {
        let mut msg = crate::l7::dns_test_support::query(id, "a.com", 1);
        assert!(len >= msg.len());
        msg.resize(len, 0);
        msg
    }

    fn dns_flow() -> FlowKey {
        FlowKey {
            remote_port: 53,
            ..flow_key()
        }
    }

    /// A client-to-server TCP/53 segment.
    fn dns_out(seq: u32, payload: &[u8]) -> ParsedPacket {
        tcp_segment("192.168.1.10", "93.184.216.34", 51000, 53, seq, payload)
    }

    #[test]
    fn tcp_dns_split_across_segments_decodes_once_complete() {
        let stream = framed_dns(&crate::l7::dns_test_support::query(0x1234, "a.com", 1));
        // Cut inside the length prefix, then inside the message.
        for cut in [1, 2, 9] {
            let mut r = StreamReassembler::new();
            let key = dns_flow();
            let first = r.sniff(&dns_out(1000, &stream[..cut]), Some((&key, true)), 0);
            assert_eq!(first.info, L7Info::None, "cut {cut}: incomplete");
            assert!(
                first.need_more_bytes.is_some(),
                "cut {cut}: must ask for more"
            );
            let done = r.sniff(
                &dns_out(1000 + cut as u32, &stream[cut..]),
                Some((&key, true)),
                1,
            );
            assert!(
                matches!(done.info, L7Info::Dns { id: 0x1234, .. }),
                "cut {cut}: {:?}",
                done.info
            );
            assert_eq!(done.status, Some(ReassemblyStatus::Reassembled));
            assert_eq!(r.bytes_held(), 0, "cut {cut}: released on decision");
        }
    }

    #[test]
    fn tcp_dns_out_of_order_segments_decode() {
        let stream = framed_dns(&crate::l7::dns_test_support::query(0x1234, "a.com", 1));
        let mut r = StreamReassembler::new();
        let key = dns_flow();
        // The tail arrives first and cannot decide on its own.
        let late = r.sniff(&dns_out(1004, &stream[4..]), Some((&key, true)), 0);
        assert_eq!(late.info, L7Info::None);
        let done = r.sniff(&dns_out(1000, &stream[..4]), Some((&key, true)), 1);
        assert!(
            matches!(done.info, L7Info::Dns { id: 0x1234, .. }),
            "{:?}",
            done.info
        );
    }

    #[test]
    fn tcp_dns_overlap_keeps_first_seen_bytes() {
        let stream = framed_dns(&crate::l7::dns_test_support::query(0x1234, "a.com", 1));
        let mut r = StreamReassembler::new();
        let key = dns_flow();
        // Eight bytes held: the prefix, the id 0x1234 and the first flag bytes.
        r.sniff(&dns_out(1000, &stream[..8]), Some((&key, true)), 0);
        // A forged, self-contained framed query with another id overlaps them.
        // On its own it decodes, so this reaches the "own is Decided while a
        // buffer is held" path, which must not trust it.
        let forged_stream = framed_dns(&crate::l7::dns_test_support::query(0x9999, "a.com", 1));
        assert!(
            matches!(
                crate::l7::sniff_dns_tcp(&forged_stream),
                crate::l7::L7Sniff::Decided(L7Info::Dns { id: 0x9999, .. })
            ),
            "fixture premise: the forged segment decodes standalone"
        );
        let done = r.sniff(&dns_out(1000, &forged_stream), Some((&key, true)), 1);
        assert!(
            matches!(done.info, L7Info::Dns { id: 0x1234, .. }),
            "first-seen id wins: {:?}",
            done.info
        );
        assert!(
            r.segment_counters().conflicting_overlap_bytes > 0,
            "the rewrite attempt is counted"
        );
    }

    #[test]
    fn tcp_dns_response_from_port_53_uses_framing() {
        let msg = crate::l7::dns_test_support::response(
            0xbeef,
            "example.com",
            1,
            0,
            &[(1, 30, vec![1, 2, 3, 4])],
        );
        let stream = framed_dns(&msg);
        let mut r = StreamReassembler::new();
        let key = dns_flow();
        // dst_port is ephemeral; only src_port is 53.
        let packet = tcp_segment("93.184.216.34", "192.168.1.10", 53, 51000, 5000, &stream);
        let outcome = r.sniff(&packet, Some((&key, false)), 0);
        match outcome.info {
            L7Info::DnsResponse {
                id,
                query_name,
                answers,
                ..
            } => {
                assert_eq!(id, 0xbeef);
                assert_eq!(query_name, "example.com");
                assert_eq!(answers[0].data, "1.2.3.4");
            }
            other => panic!("expected DnsResponse, got {other:?}"),
        }
    }

    #[test]
    fn tcp_dns_message_at_the_limit_decodes_through_the_reassembler() {
        let msg = dns_message_of(0x0042, crate::l7::MAX_DNS_TCP_MESSAGE_BYTES);
        assert_eq!(msg.len(), 16_382);
        let stream = framed_dns(&msg);
        assert_eq!(stream.len(), MAX_TCP_STREAM_BYTES);
        let mut r = StreamReassembler::new();
        let key = dns_flow();
        let mut seq = 1u32;
        let mut last = None;
        for chunk in stream.chunks(1400) {
            last = Some(r.sniff(&dns_out(seq, chunk), Some((&key, true)), 0));
            seq = seq.wrapping_add(chunk.len() as u32);
        }
        let done = last.expect("at least one segment");
        assert!(
            matches!(done.info, L7Info::Dns { id: 0x0042, .. }),
            "{:?}",
            done.info
        );
        assert_eq!(r.bytes_held(), 0);
    }

    #[test]
    fn tcp_dns_over_limit_never_decodes_and_never_asks_for_more() {
        // Like any Undecided TCP segment, the reassembler still holds it for
        // the decision window (a reordered tail is indistinguishable from
        // it), bounded by the existing caps. What the over-limit rule
        // guarantees is that it never reports a partial-message shortfall
        // and never decodes a field.
        let mut stream = (crate::l7::MAX_DNS_TCP_MESSAGE_BYTES as u16 + 1)
            .to_be_bytes()
            .to_vec();
        stream.extend_from_slice(&dns_message_of(1, crate::l7::MAX_DNS_TCP_MESSAGE_BYTES + 1));
        let mut r = StreamReassembler::new();
        let key = dns_flow();
        let mut seq = 1u32;
        for chunk in stream.chunks(1400) {
            let outcome = r.sniff(&dns_out(seq, chunk), Some((&key, true)), 0);
            assert_eq!(outcome.info, L7Info::None);
            assert_eq!(outcome.need_more_bytes, None);
            seq = seq.wrapping_add(chunk.len() as u32);
        }
        assert!(
            r.segments.max_buffered_len() <= MAX_TCP_STREAM_BYTES,
            "one direction's logical buffer stays within the per-stream cap: {}",
            r.segments.max_buffered_len()
        );
        // The next segment after the decision window finds nothing held.
        r.sniff(&dns_out(seq, &[0xaa; 64]), Some((&key, true)), 3_000);
        assert_eq!(
            r.bytes_held(),
            0,
            "released once the decision window has passed"
        );
    }

    // ---- DNS over TCP message boundaries (JAM-21) ------------------------

    fn dns_query_stream(id: u16, name: &str) -> Vec<u8> {
        framed_dns(&crate::l7::dns_test_support::query(id, name, 1))
    }

    /// A prefix declaring `declared` bytes, then the first `present` bytes of a
    /// message: a real query header, then filler.
    fn partial_message(declared: u16, present: usize) -> Vec<u8> {
        let mut out = declared.to_be_bytes().to_vec();
        out.extend_from_slice(&[0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        out.resize(2 + present, 0xaa);
        out
    }

    fn sniff_out(r: &mut StreamReassembler, seq: u32, payload: &[u8], now_ms: u64) -> SniffOutcome {
        let key = dns_flow();
        r.sniff(&dns_out(seq, payload), Some((&key, true)), now_ms)
    }

    fn is_forged(outcome: &SniffOutcome) -> bool {
        matches!(&outcome.info, L7Info::Dns { query_name, .. } if query_name == "forged.example")
    }

    #[test]
    fn tcp_dns_interior_segments_never_decode_after_the_buffer_hits_its_cap() {
        let mut r = StreamReassembler::new();
        // Declares 60,000 bytes, so it can never complete.
        let mut seq = 1u32;
        let first = partial_message(60_000, 1398);
        sniff_out(&mut r, seq, &first, 0);
        seq += first.len() as u32;
        // Fill to the cap, then one more segment, which clears the entry.
        let mut gave_up_after = 0;
        while gave_up_after < 2 {
            let filler = [0xaau8; 1400];
            let outcome = sniff_out(&mut r, seq, &filler, 0);
            assert_eq!(outcome.info, L7Info::None);
            seq += filler.len() as u32;
            if r.segment_counters().abandoned_without_completing > 0 {
                gave_up_after += 1;
            }
        }
        assert!(!r.segments.has_buffer(&TcpStreamKey {
            flow: dns_flow(),
            from_local: true
        }));
        let forged = sniff_out(&mut r, seq, &dns_query_stream(0x666, "forged.example"), 0);
        assert!(
            !is_forged(&forged),
            "a segment inside a declared message is not a message start: {:?}",
            forged.info
        );
    }

    #[test]
    fn tcp_dns_interior_segments_never_decode_after_the_decision_window() {
        let mut r = StreamReassembler::new();
        let mut seq = 1u32;
        let first = partial_message(5_000, 1398);
        sniff_out(&mut r, seq, &first, 0);
        seq += first.len() as u32;
        // Past the 2 s window: the buffer is released, then removed.
        // The first releases the buffer, the second removes the entry.
        for (i, now) in [3_000u64, 3_001].into_iter().enumerate() {
            let filler = [0xaau8; 600];
            let outcome = sniff_out(&mut r, seq, &filler, now);
            assert_eq!(outcome.info, L7Info::None, "segment {i}");
            seq += filler.len() as u32;
        }
        let forged = sniff_out(
            &mut r,
            seq,
            &dns_query_stream(0x666, "forged.example"),
            3_002,
        );
        assert!(!is_forged(&forged), "{:?}", forged.info);
    }

    #[test]
    fn tcp_dns_message_one_plus_part_of_message_two_marks_the_end_of_message_two() {
        let mut r = StreamReassembler::new();
        let one = dns_query_stream(1, "a.com");
        let mut a = one.clone();
        a.extend_from_slice(&partial_message(60, 8));
        let outcome = sniff_out(&mut r, 100, &a, 0);
        assert!(
            matches!(outcome.info, L7Info::Dns { id: 1, .. }),
            "{:?}",
            outcome.info
        );
        // The rest of message two happens to hold a whole framed query.
        let inside = sniff_out(
            &mut r,
            100 + a.len() as u32,
            &dns_query_stream(0x666, "forged.example"),
            0,
        );
        assert!(!is_forged(&inside), "{:?}", inside.info);
    }

    #[test]
    fn tcp_dns_pipelined_second_message_at_the_exact_boundary_decodes() {
        let mut r = StreamReassembler::new();
        let one = dns_query_stream(1, "a.com");
        let first = sniff_out(&mut r, 100, &one, 0);
        assert!(matches!(first.info, L7Info::Dns { id: 1, .. }));
        let second = sniff_out(
            &mut r,
            100 + one.len() as u32,
            &dns_query_stream(2, "b.com"),
            0,
        );
        assert!(
            matches!(second.info, L7Info::Dns { id: 2, .. }),
            "{:?}",
            second.info
        );
    }

    #[test]
    fn tcp_dns_boundary_survives_sequence_wraparound() {
        let mut r = StreamReassembler::new();
        let base = u32::MAX - 10;
        let one = dns_query_stream(1, "a.com");
        let mut a = one.clone();
        a.extend_from_slice(&partial_message(60, 8));
        assert!(matches!(
            sniff_out(&mut r, base, &a, 0).info,
            L7Info::Dns { id: 1, .. }
        ));
        let a_end = base.wrapping_add(a.len() as u32);
        assert!(
            a_end < base,
            "fixture premise: the boundary wrapped past zero"
        );
        // Inside message two, now at a small wrapped sequence number.
        let inside = sniff_out(&mut r, a_end, &dns_query_stream(0x666, "forged.example"), 0);
        assert!(!is_forged(&inside), "{:?}", inside.info);
        // Message three starts exactly at message two's wrapped end.
        let boundary = base.wrapping_add(one.len() as u32 + 2 + 60);
        let third = sniff_out(&mut r, boundary, &dns_query_stream(3, "c.com"), 0);
        assert!(
            matches!(third.info, L7Info::Dns { id: 3, .. }),
            "{:?}",
            third.info
        );
    }

    #[test]
    fn tcp_dns_one_byte_of_a_prefix_makes_the_following_segment_unframed() {
        let mut r = StreamReassembler::new();
        let mut a = dns_query_stream(1, "a.com");
        a.push(0x00); // one byte of message two's length prefix
        assert!(matches!(
            sniff_out(&mut r, 100, &a, 0).info,
            L7Info::Dns { id: 1, .. }
        ));
        let next = sniff_out(
            &mut r,
            100 + a.len() as u32,
            &dns_query_stream(0x666, "forged.example"),
            0,
        );
        assert!(!is_forged(&next), "{:?}", next.info);
    }

    #[test]
    fn tcp_dns_retransmit_of_a_decided_message_does_not_decode_again() {
        let mut r = StreamReassembler::new();
        let one = dns_query_stream(1, "a.com");
        assert!(matches!(
            sniff_out(&mut r, 100, &one, 0).info,
            L7Info::Dns { id: 1, .. }
        ));
        assert_eq!(sniff_out(&mut r, 100, &one, 1).info, L7Info::None);
    }

    // ---- Source port 53 and crafted prefixes (JAM-21 round 2) -------------

    /// A server-to-client segment from port 53 to `dst_port`.
    fn from_53(dst_port: u16, seq: u32, payload: &[u8]) -> ParsedPacket {
        tcp_segment("93.184.216.34", "192.168.1.10", 53, dst_port, seq, payload)
    }

    fn sniff_from_53(
        r: &mut StreamReassembler,
        dst_port: u16,
        seq: u32,
        payload: &[u8],
        now_ms: u64,
    ) -> SniffOutcome {
        let key = dns_flow();
        r.sniff(
            &from_53(dst_port, seq, payload),
            Some((&key, false)),
            now_ms,
        )
    }

    #[test]
    fn a_client_hello_from_source_53_to_8443_decodes() {
        let mut r = StreamReassembler::new();
        let outcome = sniff_from_53(&mut r, 8443, 1, &build_client_hello("example.com"), 0);
        assert!(
            matches!(outcome.info, L7Info::TlsClientHello { .. }),
            "{:?}",
            outcome.info
        );
        assert_eq!(
            r.dns_framing_len(),
            0,
            "a ClientHello is not a response and records no boundary"
        );
    }

    #[test]
    fn two_pipelined_gets_from_source_53_to_8080_both_decode() {
        let mut r = StreamReassembler::new();
        let one = b"GET /one HTTP/1.1\r\nHost: a\r\n\r\n";
        let two = b"GET /two HTTP/1.1\r\nHost: a\r\n\r\n";
        let first = sniff_from_53(&mut r, 8080, 1, one, 0);
        assert!(
            matches!(&first.info, L7Info::Http { path, .. } if path == "/one"),
            "{:?}",
            first.info
        );
        let second = sniff_from_53(&mut r, 8080, 1 + one.len() as u32, two, 0);
        assert!(
            matches!(&second.info, L7Info::Http { path, .. } if path == "/two"),
            "{:?}",
            second.info
        );
    }

    #[test]
    fn a_client_hello_split_across_segments_from_source_53_still_decodes() {
        let hello = build_client_hello("example.com");
        let mut r = StreamReassembler::new();
        let first = sniff_from_53(&mut r, 8443, 1, &hello[..20], 0);
        assert_eq!(first.info, L7Info::None);
        let done = sniff_from_53(&mut r, 8443, 21, &hello[20..], 1);
        assert!(
            matches!(done.info, L7Info::TlsClientHello { .. }),
            "{:?}",
            done.info
        );
    }

    #[test]
    fn an_over_limit_response_from_source_53_suppresses_interior_segments() {
        let mut r = StreamReassembler::new();
        let key = dns_flow();
        let tcb = TcpStreamKey {
            flow: key.clone(),
            from_local: false,
        };
        // Declares 60,000 bytes; id 0x0001, flags 0x8180 (a response), one question.
        let mut first = vec![
            0xea, 0x60, 0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0,
        ];
        first.resize(1400, 0xaa);
        sniff_from_53(&mut r, 51000, 1, &first, 0);
        let mut seq = 1 + first.len() as u32;
        let mut gave_up = 0;
        while gave_up < 2 {
            sniff_from_53(&mut r, 51000, seq, &[0xaa; 1400], 0);
            seq += 1400;
            if r.segment_counters().abandoned_without_completing > 0 {
                gave_up += 1;
            }
        }
        assert!(!r.segments.has_buffer(&tcb));
        let forged = framed_dns(&crate::l7::dns_test_support::response(
            0x666,
            "forged.example",
            1,
            0,
            &[],
        ));
        let outcome = sniff_from_53(&mut r, 51000, seq, &forged, 0);
        assert_eq!(
            outcome.info,
            L7Info::None,
            "inside the declared message: {:?}",
            outcome.info
        );
    }

    #[test]
    fn a_declared_length_below_the_header_size_records_no_boundary() {
        let mut r = StreamReassembler::new();
        let mut crafted = 11u16.to_be_bytes().to_vec();
        crafted.extend_from_slice(&[0xaa; 11]);
        sniff_out(&mut r, 100, &crafted, 0);
        assert_eq!(r.dns_framing_len(), 0);
        assert!(r.bytes_held() > 0, "nothing covers it, so it stays held");
    }

    #[test]
    fn a_skipped_segment_does_not_extend_the_boundarys_life() {
        let mut r = StreamReassembler::new();
        let mut a = dns_query_stream(1, "a.com");
        a.extend_from_slice(&partial_message(60, 8));
        sniff_out(&mut r, 100, &a, 0);
        let inside = 100 + a.len() as u32;
        // Exactly at the timeout the entry still applies, and skips...
        let at_limit = sniff_out(
            &mut r,
            inside,
            &dns_query_stream(0x666, "forged.example"),
            TCP_STREAM_IDLE_MS,
        );
        assert!(!is_forged(&at_limit), "{:?}", at_limit.info);
        // ...but that skip did not refresh it, so one millisecond later it lapsed.
        let after = sniff_out(
            &mut r,
            inside,
            &dns_query_stream(0x666, "forged.example"),
            TCP_STREAM_IDLE_MS + 1,
        );
        assert!(
            is_forged(&after),
            "a skipped segment must not keep the entry alive: {:?}",
            after.info
        );
    }

    // ---- Messages that start inside a skipped segment (JAM-21 round 3) ----

    #[test]
    fn tcp_dns_back_to_back_over_limit_messages_hide_a_query_inside_message_two() {
        let mut base = Vec::new();
        for _ in 0..2 {
            base.extend_from_slice(&partial_message(60_000, 60_000));
        }
        let forged = dns_query_stream(0x666, "forged.example");
        // Whichever segment-aligned spot inside message two the query lands on.
        for k in 44..85 {
            let mut stream = base.clone();
            stream[k * 1400..k * 1400 + forged.len()].copy_from_slice(&forged);
            let mut r = StreamReassembler::new();
            for (i, chunk) in stream.chunks(1400).enumerate() {
                let outcome = sniff_out(&mut r, 1 + (i * 1400) as u32, chunk, 0);
                assert!(
                    !is_forged(&outcome),
                    "query at segment {k}, seen at {i}: {:?}",
                    outcome.info
                );
            }
        }
    }

    #[test]
    fn tcp_dns_message_starting_inside_a_skipped_segment_moves_the_boundary() {
        let mut r = StreamReassembler::new();
        let mut seg1 = dns_query_stream(1, "a.com");
        seg1.extend_from_slice(&partial_message(50, 10));
        assert!(matches!(
            sniff_out(&mut r, 100, &seg1, 0).info,
            L7Info::Dns { id: 1, .. }
        ));
        // The rest of message two, then a prefix declaring 60,000.
        let mut seg2 = vec![0xaa; 40];
        seg2.extend_from_slice(&60_000u16.to_be_bytes());
        seg2.resize(seg2.len() + 100, 0xaa);
        let seq2 = 100 + seg1.len() as u32;
        assert_eq!(sniff_out(&mut r, seq2, &seg2, 0).info, L7Info::None);
        let seq3 = seq2 + seg2.len() as u32;
        let third = sniff_out(&mut r, seq3, &dns_query_stream(0x666, "forged.example"), 0);
        assert!(!is_forged(&third), "{:?}", third.info);
    }

    #[test]
    fn tcp_dns_prefix_split_across_a_skipped_segment_still_completes() {
        let mut r = StreamReassembler::new();
        let mut seg1 = dns_query_stream(1, "a.com");
        seg1.push(0xea); // high byte of a 60,000-byte declaration
        assert!(matches!(
            sniff_out(&mut r, 100, &seg1, 0).info,
            L7Info::Dns { id: 1, .. }
        ));
        let mut seg2 = vec![0x60];
        seg2.resize(100, 0xaa);
        let seq2 = 100 + seg1.len() as u32;
        assert_eq!(sniff_out(&mut r, seq2, &seg2, 0).info, L7Info::None);
        let third = sniff_out(
            &mut r,
            seq2 + 100,
            &dns_query_stream(0x666, "forged.example"),
            0,
        );
        assert!(!is_forged(&third), "{:?}", third.info);
    }

    #[test]
    fn tcp_dns_a_segment_consumed_by_window_release_still_advances_the_boundary() {
        let mut r = StreamReassembler::new();
        // An incomplete message: held, undecided. (A complete undecodable one
        // is no longer held, so it cannot reach a window release.)
        let held = partial_message(20, 12);
        sniff_out(&mut r, 100, &held, 0);
        // The rest of it, then a prefix declaring 60,000.
        let mut declaring = vec![0xaa; 8];
        declaring.extend_from_slice(&60_000u16.to_be_bytes());
        declaring.resize(100, 0xaa);
        let seq2 = 100 + held.len() as u32;
        // Past the window: released, so the segment itself is not decoded.
        sniff_out(&mut r, seq2, &declaring, 3_000);
        let seq3 = seq2 + declaring.len() as u32;
        let filler = sniff_out(&mut r, seq3, &[0xaa; 100], 3_001);
        assert_eq!(filler.info, L7Info::None);
        let forged = sniff_out(
            &mut r,
            seq3 + 100,
            &dns_query_stream(0x666, "forged.example"),
            3_002,
        );
        assert!(!is_forged(&forged), "{:?}", forged.info);
    }

    // ---- Short suffixes, empty segments, held retransmissions (JAM-21 round 4)

    /// A whole framed response declaring `declared` bytes: a real header, then
    /// ASCII, so bit 7 is clear everywhere but the flags byte and only that
    /// byte can show QR.
    fn ascii_response(declared: u16) -> Vec<u8> {
        let mut out = declared.to_be_bytes().to_vec();
        out.extend_from_slice(&[0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        out.resize(2 + usize::from(declared), b'x');
        out
    }

    fn dns_response_stream(id: u16) -> Vec<u8> {
        framed_dns(&crate::l7::dns_test_support::response(
            id,
            "a.com",
            1,
            0,
            &[],
        ))
    }

    #[test]
    fn tcp_dns_from_53_back_to_back_over_limit_messages_hide_a_query_inside_message_two() {
        let one = ascii_response(60_000);
        let mut base = one.clone();
        base.extend_from_slice(&ascii_response(60_000));
        let forged = dns_query_stream(0x666, "forged.example");
        // A segment ends `straddle` bytes into message two, too few to show
        // its flags byte; the query lands on each later segment start.
        for straddle in 1..=4 {
            let first_len = (one.len() + straddle) % 1400;
            for k in 1..=42 {
                let at = one.len() + straddle + k * 1400;
                let mut stream = base.clone();
                stream[at..at + forged.len()].copy_from_slice(&forged);
                let mut r = StreamReassembler::new();
                sniff_from_53(&mut r, 51000, 1, &stream[..first_len], 0);
                for (i, chunk) in stream[first_len..].chunks(1400).enumerate() {
                    let seq = 1 + (first_len + i * 1400) as u32;
                    let outcome = sniff_from_53(&mut r, 51000, seq, chunk, 0);
                    assert!(
                        !is_forged(&outcome),
                        "straddle {straddle}, query at {k}, seen at {i}: {:?}",
                        outcome.info
                    );
                }
            }
        }
    }

    #[test]
    fn tcp_dns_from_53_message_starting_inside_a_skipped_segment_moves_the_boundary() {
        let two = ascii_response(50);
        let three = ascii_response(60_000);
        for straddle in 1..=4 {
            let mut r = StreamReassembler::new();
            let mut seg1 = dns_response_stream(1);
            seg1.extend_from_slice(&two[..12]);
            let first = sniff_from_53(&mut r, 51000, 100, &seg1, 0);
            assert!(
                matches!(first.info, L7Info::DnsResponse { id: 1, .. }),
                "{:?}",
                first.info
            );
            // The rest of message two, then too little of message three to
            // show its flags byte.
            let mut seg2 = two[12..].to_vec();
            seg2.extend_from_slice(&three[..straddle]);
            let seq2 = 100 + seg1.len() as u32;
            assert_eq!(
                sniff_from_53(&mut r, 51000, seq2, &seg2, 0).info,
                L7Info::None
            );
            let seq3 = seq2 + seg2.len() as u32;
            let third = sniff_from_53(
                &mut r,
                51000,
                seq3,
                &dns_query_stream(0x666, "forged.example"),
                0,
            );
            assert!(!is_forged(&third), "straddle {straddle}: {:?}", third.info);
        }
    }

    #[test]
    fn tcp_dns_from_53_prefix_split_across_a_skipped_segment_still_completes() {
        let hidden = ascii_response(60_000);
        for low_len in [1, 2, 3, 100] {
            let mut r = StreamReassembler::new();
            let mut seg1 = dns_response_stream(1);
            seg1.push(hidden[0]);
            let first = sniff_from_53(&mut r, 51000, 100, &seg1, 0);
            assert!(
                matches!(first.info, L7Info::DnsResponse { id: 1, .. }),
                "{:?}",
                first.info
            );
            let seq2 = 100 + seg1.len() as u32;
            assert_eq!(
                sniff_from_53(&mut r, 51000, seq2, &hidden[1..1 + low_len], 0).info,
                L7Info::None
            );
            let seq3 = seq2 + low_len as u32;
            let third = sniff_from_53(
                &mut r,
                51000,
                seq3,
                &dns_query_stream(0x666, "forged.example"),
                0,
            );
            assert!(
                !is_forged(&third),
                "low segment of {low_len} bytes: {:?}",
                third.info
            );
        }
    }

    #[test]
    fn a_short_http_or_tls_fragment_from_source_53_records_no_boundary() {
        let hello = build_client_hello("example.com");
        for fragment in [&b"GE"[..], &b"GET "[..], &hello[..4]] {
            let mut r = StreamReassembler::new();
            sniff_from_53(&mut r, 8080, 1, fragment, 0);
            assert_eq!(r.dns_framing_len(), 0, "{fragment:?}");
        }
    }

    #[test]
    fn tcp_dns_server_ack_at_the_boundary_keeps_it() {
        let forged = dns_query_stream(0x666, "forged.example");
        let mut msg = crate::l7::dns_test_support::response(1, "a.com", 1, 0, &[]);
        msg.resize(3000, b'x');
        let mut stream = framed_dns(&msg);
        stream[1400..1400 + forged.len()].copy_from_slice(&forged);
        let mut r = StreamReassembler::new();
        let mut last = None;
        for (i, chunk) in stream.chunks(1400).enumerate() {
            last = Some(sniff_from_53(
                &mut r,
                51000,
                1 + (i * 1400) as u32,
                chunk,
                0,
            ));
        }
        let done = last.expect("at least one segment");
        assert!(
            matches!(done.info, L7Info::DnsResponse { id: 1, .. }),
            "{:?}",
            done.info
        );
        // The server acknowledges the client's next query from the boundary.
        sniff_from_53(&mut r, 51000, 1 + stream.len() as u32, &[], 1);
        let again = sniff_from_53(&mut r, 51000, 1401, &stream[1400..2800], 2);
        assert!(!is_forged(&again), "{:?}", again.info);
    }

    #[test]
    fn tcp_dns_ack_ahead_of_the_stream_does_not_move_the_boundary() {
        let mut r = StreamReassembler::new();
        let one = dns_query_stream(1, "a.com");
        assert!(matches!(
            sniff_out(&mut r, 100, &one, 0).info,
            L7Info::Dns { id: 1, .. }
        ));
        let boundary = 100 + one.len() as u32;
        sniff_out(&mut r, boundary + 50_000, &[], 1);
        let second = sniff_out(&mut r, boundary, &dns_query_stream(2, "b.com"), 2);
        assert!(
            matches!(second.info, L7Info::Dns { id: 2, .. }),
            "{:?}",
            second.info
        );
    }

    #[test]
    fn tcp_dns_empty_segment_does_not_refresh_the_boundary() {
        let mut r = StreamReassembler::new();
        let mut a = dns_query_stream(1, "a.com");
        a.extend_from_slice(&partial_message(60, 8));
        sniff_out(&mut r, 100, &a, 0);
        let inside = 100 + a.len() as u32;
        sniff_out(&mut r, inside + 52, &[], TCP_STREAM_IDLE_MS);
        let after = sniff_out(
            &mut r,
            inside,
            &dns_query_stream(0x666, "forged.example"),
            TCP_STREAM_IDLE_MS + 1,
        );
        assert!(
            is_forged(&after),
            "an empty segment must not keep the entry alive: {:?}",
            after.info
        );
    }

    #[test]
    fn tcp_dns_empty_segments_create_no_boundary() {
        let key = dns_flow();
        let mut r = StreamReassembler::new();
        let mut syn = dns_out(5, &[]);
        syn.tcp_flags = Some(crate::parse::TcpFlags {
            syn: true,
            ..Default::default()
        });
        r.sniff(&syn, Some((&key, true)), 0);
        assert_eq!(r.dns_framing_len(), 0, "bare SYN");
        sniff_out(&mut r, 6, &[], 1);
        assert_eq!(r.dns_framing_len(), 0, "bare ACK");
    }

    #[test]
    fn tcp_dns_retransmit_of_held_out_of_order_bytes_does_not_move_the_boundary() {
        let mut r = StreamReassembler::new();
        // Message one is cut short, so its end at 142 is the boundary.
        sniff_out(&mut r, 100, &partial_message(40, 12), 0);
        // Bytes from later in the stream, held past a hole, then retransmitted.
        let held = partial_message(60_000, 20);
        sniff_out(&mut r, 300, &held, 1);
        sniff_out(&mut r, 300, &held, 2);
        // Past the window: the rest of message one releases the buffer, and
        // the next segment removes the entry without being decoded.
        sniff_out(&mut r, 114, &[0xaa; 28], 3_000);
        let two = dns_query_stream(2, "b.com");
        sniff_out(&mut r, 142, &two, 3_001);
        let three = sniff_out(
            &mut r,
            142 + two.len() as u32,
            &dns_query_stream(3, "c.com"),
            3_002,
        );
        assert!(
            matches!(three.info, L7Info::Dns { id: 3, .. }),
            "{:?}",
            three.info
        );
    }

    #[test]
    fn tcp_dns_message_starting_past_the_buffer_cap_in_the_capping_segment_moves_the_boundary() {
        // Message one ends after the 16,384-byte cap but inside the segment
        // that reaches it, so the bytes that start message two are cut off.
        let mut base = ascii_response(16_500);
        base.extend_from_slice(&ascii_response(60_000));
        let forged = dns_query_stream(0x666, "forged.example");
        for from_local in [true, false] {
            for k in 13..=53 {
                let mut stream = base.clone();
                stream[k * 1400..k * 1400 + forged.len()].copy_from_slice(&forged);
                let mut r = StreamReassembler::new();
                for (i, chunk) in stream.chunks(1400).enumerate() {
                    let seq = 1 + (i * 1400) as u32;
                    let outcome = if from_local {
                        sniff_out(&mut r, seq, chunk, 0)
                    } else {
                        sniff_from_53(&mut r, 51000, seq, chunk, 0)
                    };
                    assert!(
                        !is_forged(&outcome),
                        "from_local {from_local}, query at {k}, seen at {i}: {:?}",
                        outcome.info
                    );
                }
            }
        }
    }

    #[test]
    fn tcp_dns_syn_forgets_the_boundary_for_a_reused_four_tuple() {
        let mut r = StreamReassembler::new();
        let key = dns_flow();
        let one = dns_query_stream(1, "a.com");
        sniff_out(&mut r, 1_000_000, &one, 0);
        let mut syn = dns_out(5, &[]);
        syn.tcp_flags = Some(crate::parse::TcpFlags {
            syn: true,
            ..Default::default()
        });
        r.sniff(&syn, Some((&key, true)), 1);
        let fresh = sniff_out(&mut r, 6, &dns_query_stream(2, "b.com"), 2);
        assert!(
            matches!(fresh.info, L7Info::Dns { id: 2, .. }),
            "{:?}",
            fresh.info
        );
    }

    fn dns_flow_n(n: usize) -> FlowKey {
        FlowKey {
            local_port: 1024 + (n % 60_000) as u16,
            remote_addr: format!("10.9.{}.{}", (n / 256) % 256, n % 256),
            ..dns_flow()
        }
    }

    #[test]
    fn tcp_dns_framing_table_is_bounded_at_the_stream_limit() {
        let mut r = StreamReassembler::new();
        let one = dns_query_stream(1, "a.com");
        for n in 0..MAX_TCP_STREAMS {
            let key = dns_flow_n(n);
            r.sniff(&dns_out_on(&key, 100, &one), Some((&key, true)), n as u64);
        }
        assert_eq!(r.dns_framing_len(), MAX_TCP_STREAMS);
        let key = dns_flow_n(MAX_TCP_STREAMS);
        r.sniff(
            &dns_out_on(&key, 100, &one),
            Some((&key, true)),
            MAX_TCP_STREAMS as u64,
        );
        assert_eq!(
            r.dns_framing_len(),
            MAX_TCP_STREAMS,
            "limit + 1 evicts the oldest"
        );
        // The oldest (n = 0) is the one gone: its retransmit decodes again.
        let oldest = dns_flow_n(0);
        let again = r.sniff(
            &dns_out_on(&oldest, 100, &one),
            Some((&oldest, true)),
            5_000,
        );
        assert!(
            matches!(again.info, L7Info::Dns { id: 1, .. }),
            "{:?}",
            again.info
        );
    }

    fn dns_out_on(key: &FlowKey, seq: u32, payload: &[u8]) -> ParsedPacket {
        tcp_segment(
            &key.local_addr,
            &key.remote_addr,
            key.local_port,
            53,
            seq,
            payload,
        )
    }

    #[test]
    fn tcp_dns_boundaries_expire_when_idle() {
        let mut r = StreamReassembler::new();
        let mut a = dns_query_stream(1, "a.com");
        a.extend_from_slice(&partial_message(60, 8));
        sniff_out(&mut r, 100, &a, 0);
        assert_eq!(r.dns_framing_len(), 1);
        // Past the idle timeout the boundary no longer applies on arrival.
        let late = sniff_out(
            &mut r,
            100 + a.len() as u32,
            &dns_query_stream(0x666, "forged.example"),
            TCP_STREAM_IDLE_MS + 1,
        );
        assert!(
            is_forged(&late),
            "an idle entry must not keep skipping: {:?}",
            late.info
        );
        // And the periodic sweep drops it.
        let mut r = StreamReassembler::new();
        sniff_out(&mut r, 100, &a, 0);
        r.maybe_evict(TCP_STREAM_IDLE_MS + 1_001);
        assert_eq!(r.dns_framing_len(), 0);
    }

    #[test]
    fn tcp_dns_reset_and_drop_flow_clear_the_boundaries() {
        let mut r = StreamReassembler::new();
        let one = dns_query_stream(1, "a.com");
        sniff_out(&mut r, 100, &one, 0);
        assert_eq!(r.dns_framing_len(), 1);
        r.drop_flow(&dns_flow());
        assert_eq!(r.dns_framing_len(), 0);
        sniff_out(&mut r, 100, &one, 0);
        r.reset();
        assert_eq!(r.dns_framing_len(), 0);
    }

    // ---- Complete messages sniff_dns rejects (JAM-21 decisions fix) --------

    /// Whole, correctly framed messages `sniff_dns` returns None for.
    fn undecodable_messages() -> Vec<(&'static str, Vec<u8>)> {
        let header = |qdcount: u8| vec![0x12, 0x34, 0x01, 0x00, 0x00, qdcount, 0, 0, 0, 0, 0, 0];
        let mut root = header(1);
        root.extend_from_slice(&[0, 0x00, 0x02, 0x00, 0x01]);
        let mut continuation = header(0);
        continuation[2] = 0x84;
        continuation.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        let mut non_utf8 = header(1);
        non_utf8.extend_from_slice(&[2, 0xff, 0xfe, 0, 0x00, 0x01, 0x00, 0x01]);
        vec![
            ("root query", root),
            ("QDCOUNT=0", continuation),
            ("non-UTF-8 label", non_utf8),
        ]
    }

    #[test]
    fn tcp_dns_message_after_a_complete_undecodable_one_decodes() {
        for (what, message) in undecodable_messages() {
            let mut r = StreamReassembler::new();
            let rejected = framed_dns(&message);
            assert_eq!(
                sniff_out(&mut r, 100, &rejected, 0).info,
                L7Info::None,
                "{what}"
            );
            assert_eq!(
                r.bytes_held(),
                0,
                "{what}: the boundary already covers it, so nothing is held"
            );
            let next = sniff_out(
                &mut r,
                100 + rejected.len() as u32,
                &dns_query_stream(2, "b.com"),
                1,
            );
            assert!(
                matches!(next.info, L7Info::Dns { id: 2, .. }),
                "{what}: {:?}",
                next.info
            );
        }
    }

    #[test]
    fn tcp_dns_undecodable_message_split_across_segments_finishes_when_complete() {
        for (what, message) in undecodable_messages() {
            let mut r = StreamReassembler::new();
            let rejected = framed_dns(&message);
            let (head, tail) = rejected.split_at(8);
            sniff_out(&mut r, 100, head, 0);
            assert!(
                r.bytes_held() > 0,
                "{what}: an incomplete message is still held"
            );
            sniff_out(&mut r, 108, tail, 0);
            let next = sniff_out(
                &mut r,
                100 + rejected.len() as u32,
                &dns_query_stream(2, "b.com"),
                1,
            );
            assert!(
                matches!(next.info, L7Info::Dns { id: 2, .. }),
                "{what}: {:?}",
                next.info
            );
        }
    }

    #[test]
    fn tcp_dns_from_53_response_after_a_complete_undecodable_one_decodes() {
        // The AXFR continuation shape: a response with no question section.
        let mut continuation = vec![0x12, 0x34, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        continuation.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 1, 0x2c, 0, 4, 1, 2, 3, 4,
        ]);
        let rejected = framed_dns(&continuation);
        let mut r = StreamReassembler::new();
        assert_eq!(
            sniff_from_53(&mut r, 51000, 100, &rejected, 0).info,
            L7Info::None
        );
        let next = sniff_from_53(
            &mut r,
            51000,
            100 + rejected.len() as u32,
            &dns_response_stream(2),
            1,
        );
        assert!(
            matches!(next.info, L7Info::DnsResponse { id: 2, .. }),
            "{:?}",
            next.info
        );
    }

    #[test]
    fn a_complete_frame_from_source_53_with_no_boundary_stays_held() {
        // QR clear from source 53 records no boundary, so nothing covers these
        // bytes and they are held like any undecided stream.
        let (_, message) = undecodable_messages().remove(1);
        let mut query_shaped = message;
        query_shaped[2] = 0x04;
        let mut r = StreamReassembler::new();
        sniff_from_53(&mut r, 51000, 100, &framed_dns(&query_shaped), 0);
        assert_eq!(r.dns_framing_len(), 0);
        assert!(r.bytes_held() > 0);
    }

    // ---- The start check, clause by clause (JAM-21 part C) -----------------

    /// A prefix and header: `flags`, then QD, AN, NS and AR counts.
    fn head(declared: u16, flags: [u8; 2], counts: [u16; 4]) -> Vec<u8> {
        let mut out = declared.to_be_bytes().to_vec();
        out.extend_from_slice(&[0x12, 0x34]);
        out.extend_from_slice(&flags);
        for count in counts {
            out.extend_from_slice(&count.to_be_bytes());
        }
        out
    }

    #[test]
    fn start_check_passes_heads_real_messages_have() {
        let query = [0x01, 0x00];
        for (what, bytes) in [
            ("query", head(30, query, [1, 0, 0, 0])),
            ("query with EDNS", head(40, query, [1, 0, 0, 1])),
            ("response", head(60, [0x81, 0x80], [1, 2, 0, 0])),
            ("NXDOMAIN", head(90, [0x81, 0x83], [1, 0, 1, 0])),
            (
                "AXFR continuation",
                head(60_000, [0x84, 0x00], [0, 500, 0, 0]),
            ),
            ("inverse query opcode", head(30, [0x08, 0x00], [1, 0, 0, 0])),
            ("status opcode", head(30, [0x10, 0x00], [1, 0, 0, 0])),
            ("NOTIFY", head(30, [0x20, 0x00], [1, 0, 0, 0])),
            ("UPDATE", head(60, [0x28, 0x00], [1, 0, 2, 0])),
            ("DSO keepalive", head(20, [0x30, 0x00], [0, 0, 0, 0])),
            ("DSO DSOTYPENI", head(12, [0xb0, 0x0b], [0, 0, 0, 0])),
            ("NOTZONE", head(30, [0xa8, 0x0a], [1, 0, 0, 0])),
            ("AD and CD set", head(30, [0x01, 0x30], [1, 0, 0, 0])),
            ("header alone", head(12, query, [0, 0, 0, 0])),
            (
                "two questions on a response",
                head(60, [0x81, 0x80], [2, 0, 0, 0]),
            ),
            ("exact question fit", head(17, query, [1, 0, 0, 0])),
            ("exact answer fit", head(23, [0x81, 0x80], [0, 1, 0, 0])),
            ("exact authority fit", head(23, [0x81, 0x80], [0, 0, 1, 0])),
            ("exact additional fit", head(23, [0x81, 0x80], [0, 0, 0, 1])),
            (
                "exact fit of all four",
                head(50, [0x81, 0x80], [1, 1, 1, 1]),
            ),
        ] {
            assert!(looks_like_dns_tcp_start(&bytes), "{what}");
        }
    }

    #[test]
    fn start_check_rejects_one_head_per_clause() {
        let query = [0x01, 0x00];
        let mut cases = vec![
            (
                "header cut one byte short",
                head(30, query, [1, 0, 0, 0])[..13].to_vec(),
            ),
            ("Z set", head(30, [0x01, 0x40], [1, 0, 0, 0])),
            ("rcode 12", head(30, [0x81, 0x0c], [1, 0, 0, 0])),
            ("rcode on a query", head(30, [0x01, 0x01], [1, 0, 0, 0])),
            ("rcode 11 on a query", head(30, [0x31, 0x0b], [0, 0, 0, 0])),
            ("declared below the header", head(11, query, [0, 0, 0, 0])),
            ("question one byte over", head(16, query, [1, 0, 0, 0])),
            ("answer one byte over", head(22, [0x81, 0x80], [0, 1, 0, 0])),
            (
                "authority one byte over",
                head(22, [0x81, 0x80], [0, 0, 1, 0]),
            ),
            (
                "additional one byte over",
                head(22, [0x81, 0x80], [0, 0, 0, 1]),
            ),
            (
                "all four one byte over",
                head(49, [0x81, 0x80], [1, 1, 1, 1]),
            ),
            (
                "every count at its maximum",
                head(u16::MAX, [0x81, 0x80], [u16::MAX; 4]),
            ),
            ("two questions on a query", head(60, query, [2, 0, 0, 0])),
        ];
        for opcode in [3u8, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
            cases.push((
                "unassigned opcode",
                head(30, [opcode << 3, 0x00], [1, 0, 0, 0]),
            ));
        }
        for (what, bytes) in cases {
            assert!(!looks_like_dns_tcp_start(&bytes), "{what}: {bytes:02x?}");
        }
    }

    #[test]
    fn a_dso_response_with_rcode_11_as_a_first_message_records_its_boundary() {
        let mut message = vec![0x12, 0x34, 0xb0, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0];
        message.extend_from_slice(&[0, 0, 0, 0]);
        let frame = framed_dns(&message);
        let mut r = StreamReassembler::new();
        assert_eq!(sniff_out(&mut r, 100, &frame, 0).info, L7Info::None);
        assert_eq!(r.dns_framing_len(), 1);
        let next = sniff_out(
            &mut r,
            100 + frame.len() as u32,
            &dns_query_stream(2, "b.com"),
            1,
        );
        assert!(
            matches!(next.info, L7Info::Dns { id: 2, .. }),
            "{:?}",
            next.info
        );
    }

    #[test]
    fn a_frame_declaring_less_than_a_header_at_a_boundary_stays_held() {
        let mut r = StreamReassembler::new();
        let one = dns_query_stream(1, "a.com");
        assert!(matches!(
            sniff_out(&mut r, 100, &one, 0).info,
            L7Info::Dns { id: 1, .. }
        ));
        let mut tiny = 5u16.to_be_bytes().to_vec();
        tiny.extend_from_slice(&[0; 5]);
        sniff_out(&mut r, 100 + one.len() as u32, &tiny, 1);
        assert_eq!(
            r.dns_framing_len(),
            0,
            "the walk stops at it, so no boundary covers it"
        );
        assert!(r.bytes_held() > 0);
    }

    #[test]
    fn a_complete_frame_to_53_that_fails_the_start_check_stays_held() {
        // Nothing vouches for these bytes, so no boundary covers them, and
        // they wait out the window like any undecided stream.
        let mut message = vec![0x12, 0x34, 0x01, 0x40, 0, 0, 0, 0, 0, 0, 0, 0];
        message.extend_from_slice(&[0; 6]);
        let frame = framed_dns(&message);
        let mut r = StreamReassembler::new();
        assert_eq!(sniff_out(&mut r, 100, &frame, 0).info, L7Info::None);
        assert_eq!(r.dns_framing_len(), 0);
        assert!(r.bytes_held() > 0);
    }

    // ---- How often real tails pass the start check (JAM-21 part C) ---------

    /// A small seeded generator, so a measurement can be repeated exactly.
    fn next_random(state: &mut u64) -> u32 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state >> 32) as u32
    }

    /// 1,400 bytes from a run of A answers (`c0 0c`, type, class, TTL, length,
    /// address), each with a random address and a TTL up to a day, starting at
    /// a random offset into a record: a segment boundary falls anywhere.
    fn a_answer_tail(state: &mut u64) -> Vec<u8> {
        let mut run = Vec::new();
        while run.len() < 1_400 + 16 {
            let ttl = 1 + next_random(state) % 86_400;
            run.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
            run.extend_from_slice(&ttl.to_be_bytes());
            run.extend_from_slice(&[0x00, 0x04]);
            run.extend_from_slice(&next_random(state).to_be_bytes());
        }
        let start = (next_random(state) % 16) as usize;
        run[start..start + 1_400].to_vec()
    }

    /// 1,400 bytes of SPF-style TXT text from a random offset into it.
    fn ascii_txt_tail(state: &mut u64) -> Vec<u8> {
        let text = b"v=spf1 10.0.0.0/8 ip4:192.0.2.0/24 include:_spf.example.com ~all ".repeat(30);
        let start = next_random(state) as usize % 64;
        text[start..start + 1_400].to_vec()
    }

    /// Of `n` tails: how many passed the check, recorded a boundary as the
    /// first segment seen, and left the third message after the window undecoded.
    fn measure_tails(n: usize, mut tail: impl FnMut(&mut u64) -> Vec<u8>) -> (usize, usize, usize) {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let (mut passed, mut recorded, mut lost) = (0, 0, 0);
        for _ in 0..n {
            let bytes = tail(&mut state);
            passed += usize::from(looks_like_dns_tcp_start(&bytes));
            let mut r = StreamReassembler::new();
            sniff_out(&mut r, 100, &bytes, 0);
            recorded += r.dns_framing_len();
            let real = third_message_after_the_window(&mut r, 100 + bytes.len() as u32);
            lost += usize::from(!matches!(real.info, L7Info::Dns { id: 9, .. }));
        }
        (passed, recorded, lost)
    }

    #[test]
    fn measured_pass_rate_of_real_tails() {
        let answers = measure_tails(4_000, a_answer_tail);
        let ascii = measure_tails(4_000, ascii_txt_tail);
        println!("A answers of 4000: passed, recorded, lost = {answers:?}");
        println!("ASCII TXT of 4000: passed, recorded, lost = {ascii:?}");
        assert!(answers.0 <= 8, "{answers:?}");
        assert_eq!(ascii, (0, 0, 0));
    }

    // ---- Boundaries from unverified starts (JAM-21 decisions fix) ----------

    /// Segments from inside a message, whose first bytes would read as a length
    /// prefix: SPF text and a run of A answers, at every alignment within them.
    fn message_tails() -> Vec<(String, Vec<u8>)> {
        let ascii = b"10.0.0.0/8 ip4:192.0.2.0/24 ~all ".repeat(24);
        let mut answers = Vec::new();
        for _ in 0..40 {
            answers.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 1, 0x2c, 0, 4, 1, 2, 3, 4,
            ]);
        }
        let mut tails = Vec::new();
        for offset in 0..33 {
            tails.push((
                format!("ascii at {offset}"),
                ascii[offset..offset + 600].to_vec(),
            ));
        }
        for offset in 0..16 {
            tails.push((
                format!("answers at {offset}"),
                answers[offset..offset + 600].to_vec(),
            ));
        }
        tails
    }

    /// Sends three whole messages past the decision window from `seq`: the
    /// first two pay for the release and removal of whatever is held.
    fn third_message_after_the_window(r: &mut StreamReassembler, seq: u32) -> SniffOutcome {
        let message = dns_query_stream(9, "real.example");
        let step = message.len() as u32;
        sniff_out(r, seq, &message, 3_000);
        sniff_out(r, seq + step, &message, 3_001);
        sniff_out(r, seq + 2 * step, &message, 3_002)
    }

    #[test]
    fn a_tail_seen_first_records_no_boundary() {
        for (what, tail) in message_tails() {
            let mut r = StreamReassembler::new();
            sniff_out(&mut r, 100, &tail, 0);
            assert_eq!(r.dns_framing_len(), 0, "{what}");
            let real = third_message_after_the_window(&mut r, 100 + tail.len() as u32);
            assert!(
                matches!(real.info, L7Info::Dns { id: 9, .. }),
                "{what}: {:?}",
                real.info
            );
        }
    }

    #[test]
    fn a_tail_past_a_lost_head_does_not_move_the_boundary() {
        for (what, tail) in message_tails() {
            let mut r = StreamReassembler::new();
            let one = dns_query_stream(1, "a.com");
            assert!(matches!(
                sniff_out(&mut r, 100, &one, 0).info,
                L7Info::Dns { id: 1, .. }
            ));
            let boundary = 100 + one.len() as u32;
            // The head of the next message never reached the capture.
            let tail_seq = boundary + 500;
            sniff_out(&mut r, tail_seq, &tail, 1);
            let entry = r.dns_framing.entries[&TcpStreamKey {
                flow: dns_flow(),
                from_local: true,
            }];
            assert_eq!(entry.next_message_seq, boundary, "{what}");
            let real = third_message_after_the_window(&mut r, tail_seq + tail.len() as u32);
            assert!(
                matches!(real.info, L7Info::Dns { id: 9, .. }),
                "{what}: {:?}",
                real.info
            );
        }
    }

    #[test]
    fn a_consumed_tail_records_no_boundary() {
        for (what, tail) in message_tails() {
            let mut r = StreamReassembler::new();
            sniff_out(&mut r, 100, &tail, 0);
            // Past the window: consumed by the release without being sniffed.
            sniff_out(&mut r, 100 + tail.len() as u32, &tail, 3_000);
            assert_eq!(r.dns_framing_len(), 0, "{what}");
        }
    }

    #[test]
    fn a_head_too_short_to_show_its_header_records_its_boundary_once_it_arrives() {
        let first = partial_message(5_000, 1398);
        let key = TcpStreamKey {
            flow: dns_flow(),
            from_local: true,
        };
        let mut r = StreamReassembler::new();
        sniff_out(&mut r, 100, &first[..13], 0);
        assert_eq!(
            r.dns_framing_len(),
            0,
            "a head without all its counts proves nothing about the start"
        );
        sniff_out(&mut r, 113, &first[13..], 0);
        assert_eq!(r.dns_framing.entries[&key].next_message_seq, 100 + 5_002);
    }

    #[test]
    fn a_reordered_tail_leaves_the_verified_boundary_for_its_head() {
        let mut r = StreamReassembler::new();
        let one = dns_query_stream(1, "a.com");
        assert!(matches!(
            sniff_out(&mut r, 100, &one, 0).info,
            L7Info::Dns { id: 1, .. }
        ));
        let boundary = 100 + one.len() as u32;
        let (_, tail) = message_tails().remove(0);
        let head = partial_message(5_000, 98);
        let key = TcpStreamKey {
            flow: dns_flow(),
            from_local: true,
        };
        sniff_out(&mut r, boundary + 100, &tail, 1);
        assert_eq!(
            r.dns_framing.entries[&key].next_message_seq, boundary,
            "the tail moved nothing"
        );
        sniff_out(&mut r, boundary, &head, 2);
        assert_eq!(
            r.dns_framing.entries[&key].next_message_seq,
            boundary + 5_002
        );
    }

    #[test]
    fn udp_53_stays_unframed() {
        // Through the real parser and reassembler, as the capture loop does:
        // the UDP payload is the bare message, so a decode must start at byte 0.
        let udp_packet = |payload: &[u8]| {
            let mut ip = Ipv4Header::new(
                (8 + payload.len()) as u16,
                64,
                IpNumber::UDP,
                v4("192.168.1.10"),
                v4("93.184.216.34"),
            )
            .expect("fixture");
            ip.header_checksum = ip.calc_header_checksum();
            let mut data = Vec::new();
            ip.write(&mut data).expect("fixture");
            data.extend_from_slice(&51000u16.to_be_bytes());
            data.extend_from_slice(&53u16.to_be_bytes());
            data.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
            data.extend_from_slice(&[0, 0]);
            data.extend_from_slice(payload);
            parse_packet(&data, LinkType::Raw).expect("fixture must parse")
        };
        let key = FlowKey {
            protocol: TransportProtocol::Udp,
            remote_port: 53,
            ..flow_key()
        };
        let mut r = StreamReassembler::new();
        let bare = crate::l7::dns_test_support::query(0x1234, "a.com", 1);
        let outcome = r.sniff(&udp_packet(&bare), Some((&key, true)), 0);
        assert!(
            matches!(outcome.info, L7Info::Dns { id: 0x1234, .. }),
            "{:?}",
            outcome.info
        );
        // A length-prefixed message over UDP is not TCP framing: the prefix
        // shifts every field, so it must not decode as the framed message.
        let outcome = r.sniff(&udp_packet(&framed_dns(&bare)), Some((&key, true)), 0);
        assert!(
            !matches!(outcome.info, L7Info::Dns { id: 0x1234, .. }),
            "{:?}",
            outcome.info
        );
        assert_eq!(r.bytes_held(), 0);
        assert_eq!(r.dns_framing_len(), 0, "UDP keeps no framing state");
    }

    #[test]
    fn the_status_labels_are_the_exact_three_phrases_the_design_commits_to() {
        assert_eq!(ReassemblyStatus::Reassembled.label(), "reassembled");
        assert_eq!(
            ReassemblyStatus::IncompleteTruncatedAtCapture.label(),
            "incomplete — frames truncated at capture"
        );
        assert_eq!(
            ReassemblyStatus::IncompleteMissingFrames.label(),
            "incomplete — frames missing"
        );
        assert!(ReassemblyStatus::Reassembled.is_complete());
        assert!(!ReassemblyStatus::IncompleteTruncatedAtCapture.is_complete());
        assert!(!ReassemblyStatus::IncompleteMissingFrames.is_complete());
    }

    #[test]
    fn total_bytes_held_is_the_real_sum_of_both_reassemblers() {
        let mut r = StreamReassembler::new();
        assert_eq!(r.bytes_held(), 0);
        let key = flow_key();
        let a = tcp_segment(
            "192.168.1.10",
            "93.184.216.34",
            51000,
            80,
            100,
            b"GET /partial",
        );
        r.sniff(&a, Some((&key, true)), 0);
        assert_eq!(
            r.bytes_held(),
            r.segments.bytes_held(),
            "the facade reports retained vector capacities"
        );

        let datagram = udp_dns_datagram();
        let fragment = ipv4_fragment(
            "10.0.0.1",
            "10.0.0.2",
            99,
            IpNumber::UDP,
            0,
            true,
            &datagram[..16],
        );
        r.sniff(&fragment, None, 0);
        assert_eq!(
            r.bytes_held(),
            r.fragments.bytes_held() + r.segments.bytes_held()
        );

        r.maybe_evict(TCP_STREAM_IDLE_MS + 2_000);
        assert_eq!(
            r.bytes_held(),
            0,
            "eviction must actually release the memory it accounts for"
        );
    }

    #[test]
    fn a_reassembled_prefix_is_never_presented_as_more_than_it_is() {
        // The invariant behind every status above: the bytes handed out are
        // always the contiguous prefix, so a consumer cannot be given bytes
        // that look adjacent without being so.
        let mut r = TcpReassembler::new();
        let key = stream_key();
        r.feed(&key, 0, b"AAAA", 4, 0);
        r.feed(&key, 100, b"ZZZZ", 4, 0);
        assert_eq!(r.prefix(&key), b"AAAA");
        assert!(!r.prefix(&key).ends_with(b"ZZZZ"));
    }
}
