# Active Measurement Framework (KAN-226) — Design Spec

**Status:** approved by James in chat on 2026-12-14, including the builder-check calls. He chose:
- **First user:** traceroute moves onto the framework first.
- **Storage:** results stay in agent memory only.

**Consumers:**
- active scanning (KAN-400; KAN-401 and KAN-402 build on this);
- ICMP latency (KAN-231) and the other measurement issues under KAN-28.

**Shared with:** KAN-210 (unified data model) and KAN-215 (provenance), formerly GitHub #154 and #155. This spec fixes the identity, units and provenance fields they reuse. It does not design those issues' full models.

## Why

Every active test needs one evidence contract:
- what was asked;
- what actually ran;
- the raw samples;
- what was derived from them;
- how it ended;
- what the result can and can't show.

Without one, each test invents its own result shape, and correlating results later becomes fragile. Traceroute shows the problem today:
- `traceroute_hop` has no session identity;
- a failure is only written to the agent's stderr (`main.rs`, the `TraceRoute` control arm), so the caller never hears about it;
- there is no cancellation;
- nothing limits how many traces run at once.

## Goals, non-goals, anti-goals

**Goals:**
- One session model, with explicit lifecycle and failure states.
- Raw samples kept before summaries.
- Deterministic deadlines and cancellation, with partial results still viewable.
- Mandatory target, interface and address-family provenance.
- Limits enforced by the agent.
- A bounded in-memory store.
- Traceroute running on all of it.

**Non-goals:**
- New probe types (ICMP latency is KAN-231).
- Scheduling (active scanning's schedules are KAN-407).
- Writing results to disk: the KAN-326 query service and the KAN-403 scan store do that.
- IPv6 traceroute.
- A UI beyond what traceroute already shows.

**Anti-goals.** Each of these would make the design a failure even if it worked:
- a measurement runs without a deadline;
- a failure is reported as an empty success;
- samples are thrown away once a summary exists;
- a summary is computed from too few samples to mean anything;
- the UI implies a measurement caused traffic it merely overlapped.

## Approaches considered

| Option | What it means | Verdict |
|---|---|---|
| **Traceroute first** | Prove the framework on a probe that already runs | **Chosen.** Real probes test sessions, cancellation, deadlines and partial results, with no new probe type and no new privilege. |
| ICMP latency first | Ship KAN-231 together with the framework | Rejected. A new framework and a new probe would arrive untested at the same time. |
| Framework alone | No consumer until KAN-401 and KAN-402 | Rejected. Nothing real would exercise the framework. |

| Storage | Verdict |
|---|---|
| **Memory, 72 h, capped** | **Chosen.** It covers lost events, tab reloads and late viewers, and nothing new lands on disk. |
| Disk | Rejected. It duplicates KAN-326's query service and KAN-403's scan store. |

## Design

### Module and ownership

`capture-agent/src/measurement.rs` owns:
- sessions;
- the queue and concurrency limits;
- deadlines and cancellation;
- the store;
- summary computation.

Probe code (`traceroute.rs` now, more later) implements a `Measurement` trait and never manages its own lifecycle:

```rust
trait Measurement {
    const KIND: &'static str;        // "traceroute"
    const VERSION: u16;              // bumped when sample or parameter meaning changes
    fn validate(&self, params: &Params) -> Result<Effective, Failure>; // no probes sent
    async fn run(&self, eff: &Effective, out: &SampleSink, cancel: &CancelToken) -> Result<(), Failure>;
}
```

The privilege boundary doesn't change. Probes run inside the Rust agent with the access the agent already has. Traceroute keeps its unprivileged ICMP ping socket.

### Session

Every session carries these fields:

| Field | Meaning |
|---|---|
| `id` | `ms-<epoch_ms>-<seq>`, unique within one agent run |
| `kind`, `kindVersion` | e.g. `traceroute`, `1` |
| `target.requested` | What the caller sent |
| `target.resolved` | The address actually probed. Required before `running`. |
| `addressFamily` | `ipv4` or `ipv6`, always recorded |
| `interface` | The egress interface, if the kind binds one. Otherwise `os_routed`, never left out. Traceroute uses an unbound ping socket, so it's always `os_routed`. |
| `captureInterface` | The capture interface name and its `interfaceEpoch` at start, for correlation. It's recorded separately because probes may leave by another route. |
| `params.requested`, `params.effective` | Effective values are after the agent's clamps, so a caller can see when its request was changed |
| `queuedAtMs`, `startedAtMs`, `deadlineAtMs`, `endedAtMs` | Agent epoch milliseconds. `startedAtMs` and `deadlineAtMs` are null while queued. The deadline counts from the start of the run, not from queueing. |
| `state` | See Lifecycle |
| `failure` | Required when the state is `failed`; absent otherwise |
| `samples` | Ordered as measured; see Samples |
| `summary` | Derived only; see Statistics |
| `provenance` | `agentStartMs`, `agentVersion`, `requestedBy` (relay session or mTLS subject, if known), `correlation` |

### Lifecycle

```
queued ──▶ running ──▶ completed
   │          ├──────▶ partial      (deadline hit after at least one sample)
   │          ├──────▶ timed_out    (deadline hit before any sample)
   │          ├──────▶ cancelled    (cancel received; samples kept)
   │          └──────▶ failed       (failure.reason below)
   └──────────────────▶ cancelled | failed (before running)
```

**`failure.reason`** comes from a closed set:
- `unsupported`: a kind or address family this build can't run. IPv6 traceroute is `unsupported`, with the detail "IPv4 only".
- `invalid_config`: the target or parameters were refused by `validate`, and no probes were sent.
- `local_error`: for example, the probe socket couldn't be opened (today's `ProbeSocketUnavailable`).
- `remote_error`: a remote answer that makes the measurement meaningless, for example an ICMP administratively-prohibited reply at the target. Traceroute v1 never emits it; it's reserved for kinds that can detect it.

Every failure also carries a human-readable `detail`.

**Rules:**
- A terminal state is final.
- Every state except `failed` before `running` keeps all the samples gathered.
- `completed` means the run reached its normal end, whatever the answers were. A traceroute that ran to the target or to the hop ceiling is `completed`, with `reachedTarget` saying which. Silent hops don't make a run `partial`.
- `partial` means the deadline cut the run short after at least one sample.

### Samples

- Each sample has `seq` (from 0), `atMs` and a `kind`-specific `value`.
- Samples are appended as measured and never rewritten.
- **For traceroute,** a sample is one probe attempt's outcome: `{ hop, attempt, address | null, rttUs | null }`. "No reply" is a sample whose `address` and `rttUs` are null, not a missing sample.
  - The prober reports each attempt, including the unanswered ones it currently drops.
  - Probing doesn't change: up to 3 attempts per hop, stopping at the first reply, so there's no extra traffic.
  - `traceroute_hop` is still one event per hop, built from that hop's samples: the answering attempt, or none.
  - `rttUs` is `round(rtt_ms × 1000)`.
- **Units:** times in microseconds (`…Us`) or milliseconds (`…Ms`), always stated in the field name; sizes in bytes.

### Statistics

- Statistics are computed from samples, only over answered samples.
- **Fields:** `answered`, `unanswered`, `lossRatio`, `minUs`, `medianUs`, `p95Us` and `maxUs`. Percentiles are nearest-rank, as in `transaction.rs`.
- **Minimum sample count:** derived statistics (median, p95, loss ratio) need at least 3 samples of the same quantity. Below that, `summary.status` is `insufficient_samples` and those figures are left out rather than estimated.
- **For traceroute,** a hop is answered at most once, so its summary reports the **observed** values, never statistics:
  - per hop: `observedRttUs` (the answering attempt's RTT) and the number of attempts that went unanswered;
  - for the trace: `reachedTarget: bool` and `hops`.

  Nothing is labelled a median or a percentile.
- Each `kind` can raise its minimum, but never lower it.

### Limits (agent-enforced)

Whatever the caller sends:
- At most **4** sessions run at once. Up to **16** more queue. Beyond that, `start_measurement` is refused with `failed: local_error, detail: "queue full"`, which is recorded as a session so the refusal is visible.
- Every session has a deadline: `min(requested, kind maximum)`. **Traceroute's maximum is 45 s.** Its other limits stay as they are today: 30 hops, a 1 s timeout per hop and 3 retries.
- **Cancellation** takes effect within 1 s. A probe's wait is raced against the cancel token (`select!`), so cancel doesn't wait for the attempt's timeout. A queued session can be cancelled too.
- **Traceroute's parameters are fixed in v1.** Hops, timeout and retries stay compile-time constants. The only parameter a caller can set is a shorter deadline. The worst case is 30 hops × 3 attempts × 1 s = 90 s, so the 45 s limit can end a trace `partial`, which is today's behaviour, now labelled.
- **Target validation** runs before anything is sent. The target must parse as an IP address, with no hostnames in v1 so nothing resolves through DNS behind the caller's back. These targets are refused:
  - unspecified addresses (`0.0.0.0`, `::`);
  - multicast;
  - broadcast.

  Loopback is allowed; the tests use it.
- **Rate limit:** at most 8 new sessions per second per connection.

### Store

- Sessions are kept in agent memory until one of two limits is reached:
  - **72 hours** after `endedAtMs` (Standing Rule 7);
  - the cap of **1,000 sessions or 64 MiB** of estimated size, whichever comes first, oldest first.
- Every eviction is counted in `measurement_store_stats`, sent with `list_measurements` replies, so a missing session is explained, not silent.
- Running sessions are never evicted.
- An agent restart empties the store. That's documented, and it's why KAN-326 exists.

### Wire

Everything here sits behind **`MEASUREMENTS=1`** on the agent, registered in `docs/feature-flags.md`. With the flag off:
- the new controls get `capture_config_error`-style refusals (`measurement_disabled`);
- traceroute behaves exactly as it does today.

The change is made in Rust and TypeScript together, with `docs/wire-protocol.md` updated in the same PR.

**Controls (relay → agent):**
- `start_measurement { kind, target, params, clientRef? }`. `clientRef` is an opaque string, up to 64 bytes, that the caller can use to match the reply.
- `cancel_measurement { id }`
- `list_measurements { since?, limit≤100 }` returns IDs, states and summaries, without samples.
- `get_measurement { id }` returns the whole session, samples included, up to 1,024 samples. A larger session returns the first 1,024 plus `samplesTruncated: true`; traceroute can't exceed that.

**Who gets the events:** the store is process-wide, so sessions outlive the connection that started them. Like other stream events, the agent sends measurement events to every authenticated client, not only the one that asked. All of the agent's clients are the relay, at the same trust level. The rate limit on starting sessions is per connection.

**Events (agent → relay), all stream events (KAN-314 delivery):**
- `measurement_state { id, kind, state, failure?, clientRef? }` is sent on every transition.
- `measurement_sample { id, sample }`
- `measurement_summary { id, summary }` is sent once, at the end.
- `measurement_session { session }` replies to `get_measurement`. `measurement_list { sessions, storeStats }` replies to `list_measurements`.

**Traceroute during the switch:**
- The existing `trace_route` control and `traceroute_hop` event stay unchanged. The UI and `docs/geoip-protocol.md` depend on them.
- With `MEASUREMENTS=1`, a `trace_route` also creates a traceroute session with the same probes. The old events and the new events come from the same samples, so the two can't disagree.
- `traceroute_hop` gains an optional `sessionId`. That's an additive field, and existing consumers ignore it.
- **With the flag on,** `trace_route` goes through the framework fully: validation, the queue and the limits. A refused or failed trace emits `measurement_state` with its reason and no `traceroute_hop`. Today such a failure only reaches the agent's log, so the UI already shows nothing.
- **With the flag off,** traceroute is exactly as it is today: no validation, no queue, and the byte-for-byte test applies.
- Removing `traceroute_hop` is a later issue, once the UI reads sessions.

### Correlation with passive capture

`provenance.correlation` holds `{ sessionId, target.resolved, interfaceEpoch, startedAtMs, endedAtMs }`.

The UI can show:
- passive traffic seen on that interface;
- to or from that address;
- within that window.

It labels this as **"traffic observed during this measurement"**, and never as caused by it. The agent does not tag captured packets with session IDs: on a shared interface it can't know that a packet belongs to the probe.

### Shared with KAN-210 and KAN-215

These pieces are fixed here so those issues reuse them instead of inventing their own:
- **ID format:** `<prefix>-<epoch_ms>-<seq>` (`ms-`, the `sf-` already used by security findings, and so on).
- **Units:** stated in the field name.
- **Provenance:** `agentStartMs`, `agentVersion`, `interfaceEpoch`, `kind`/`kindVersion`.
- **Completeness:** `complete`, `partial` or `insufficient_samples`.

KAN-215 may add confidence and visibility fields. It must not rename these.

## Testing

All tests run without Internet access. They use loopback and the existing test-double prober (`traceroute.rs`, `mod tests`).

- **Lifecycle:** every allowed transition, and no transition out of a terminal state.
- **`validate`:** each refused target class sends no probes.
- **Deadline:** a fake prober that never answers ends `timed_out` at the deadline, ±100 ms. With some answers it ends `partial`, samples kept.
- **Cancellation:** cancel during a slow fake probe ends `cancelled` within 1 s, samples kept.
- **Limits:** the 5th concurrent session is queued, and the 21st is refused and recorded.
- **Store:** 72-hour expiry with an injected clock, cap eviction oldest first, eviction counters, and running sessions kept.
- **Statistics:** nearest-rank percentiles, `insufficient_samples` below 3, and loss ratio.
- **Wire:** Rust ↔ TypeScript round-trip for every new event and control, malformed controls refused, and `clientRef` echoed.
- **Traceroute:**
  - with the flag on, `traceroute_hop` and `measurement_sample` agree hop for hop;
  - with the flag off, the events are byte-for-byte what they are today;
  - IPv6 gives `failed: unsupported`.

## Plan shape

1. `measurement.rs` (model, lifecycle, limits, store, statistics) with unit tests. No wire change.
2. Wire controls and events behind `MEASUREMENTS=1`, with TypeScript mapping, types and docs.
3. Traceroute on the framework: optional `sessionId` on `traceroute_hop`, cancellation, and the failure reported instead of logged.

## Settled after the builder check *(Claude's calls)*

Each item below is now in the sections above:
1. **Traceroute samples:** one per probe attempt, with no extra traffic. The per-hop summary reports observed values, not statistics.
2. **`completed` vs `partial`:** a run is `completed` when it reaches its normal end; silent hops don't change that. It's `partial` only when the deadline cuts it short.
3. **`trace_route` with the flag on:** it goes through validation, the queue and the limits. With the flag off it's unchanged.
4. **Sessions and events:** sessions are process-wide, and events go to every authenticated client.
5. **Interfaces:** traceroute's egress is `os_routed`. The capture interface is recorded separately, for correlation.
6. **Deadline:** it counts from the start of the run, and the timestamps are null while queued.
7. **Cancellation:** it races the probe wait (`select!`). Traceroute's limits stay fixed, and the 45 s cap can end a trace `partial`.
8. **`remote_error`:** reserved; traceroute v1 never emits it.

Also left to the builder: the `Measurement` trait isn't object-safe as sketched, so kinds dispatch through an enum or a wrapper. It is a refactor of `run_traceroute_loop` and the `Prober` seam, not a thin wrap.

## Left to the builder

- Internal data structures.
- The exact session size estimate used for the 64 MiB cap.
- How the cancel token is threaded through tokio.
- Error-message wording.
