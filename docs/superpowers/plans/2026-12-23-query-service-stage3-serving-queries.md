# KAN-447 Stage 3: Serving Queries — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `netmon-query` answers four closed, bounded, read-only query kinds over `run/query.sock`, and the relay forwards them as `POST /api/query` to signed-in callers behind `QUERY_SERVICE=1`.

**Architecture:** A new `query` module tree in the `netmon-query` crate decodes and validates NDJSON requests, runs them on a small pool of read-only SQLite connections in Tokio's blocking pool, and serializes answers that always carry coverage. A server task beside the feed client accepts Unix-socket connections, checks the peer UID, and admits at most 4 running and 32 queued queries. The relay gets `lib/query/` (flag, validation, socket client) and `app/api/query/route.ts`.

**Tech Stack:** Rust (tokio `UnixListener`, rusqlite 0.44 read-only connections and `InterruptHandle`), TypeScript (Next.js route, `node:net`), vitest, cargo-fuzz.

**Spec:** `docs/superpowers/specs/2026-12-23-query-service-part1-design.md` ("Stage 3: serving queries"); the baseline `docs/superpowers/specs/2026-12-14-analytics-architecture-baseline-design.md` ("Limits by tier", "Coverage") governs where the spec is silent.

## Global Constraints

- Standing Rule 3: nothing new listens on TCP. The query process serves only `QUERY_ROOT/run/query.sock`.
- No new dependencies. Rust uses only crates already in `capture-agent/Cargo.lock`; the fuzz crate gains a path dependency on `netmon-query` (no new third-party crate). TypeScript uses Node built-ins only.
- No new `unsafe` in the query crate. `tokio::net::UnixStream::peer_cred()` gives the UID without it.
- No SQL, field names, table names or expressions come from the caller. Every value is allowlisted, then bound as a parameter.
- Logs name `requestId`, caller kind, query kind, status and duration only: never parameter values, keys or rows.
- Limits (baseline): 10,000 rows per page; a 5 s deadline; 64 MiB of working memory per query, counted by the process; at most 4 running and 32 queued, then `busy`. Hitting a limit returns `partial` with that limit, never a silent subset.
- One read transaction is held at most 2 s (baseline ingest bound).
- Relay: `QUERY_SERVICE=1` exactly, else 404. `RELAY_CALLER_AUTH` not `1` → `503 {"status":"unavailable","reason":"sign-in required"}` without touching the socket. 64 KiB body cap. 6 s timeout. `Cache-Control: no-store`.
- Flags off is today's product: with `QUERY_SERVICE` unset nothing on the relay changes; `netmon-query` without `relayUid` in its config serves no socket.

## Decisions (Claude's calls, for James to confirm with the plan)

1. **Socket mode by `chmod` after `bind`, not `umask 0117`.** The umask is process-wide, and the ingest thread creates WAL files concurrently. Bound under the process's `umask 077` the socket starts 0600 (stricter), then is set to 0660. Same end state as the spec, with no window wider than 0600.
2. **No `relayUid`, no socket.** Missing `relayUid` in `config.json` logs `netmon-query: relayUid not configured; not serving queries` and ingest carries on. Stage 4's installer writes it.
3. **The 2 s read-transaction bound applies per statement.** Each statement runs in its own implicit read transaction and is interrupted at 2 s, or at the query's 5 s deadline if sooner. Either returns `partial` with `limit: "deadline"`. A query is several statements (coverage plus data), so a 5 s query never holds one snapshot for over 2 s.
4. **`status` is about the query; `coverage` is about the data.** A query that ran fully is `complete` even over gaps. So a client can't mistake one for the other, `coverage.complete` is `true` only when the range has no missing minutes, no drop- or skip-affected minutes, no disconnect gaps, no configuration change or unknown configuration, and no cap removal.
5. **HTTP status from the answer's `status`:** `complete`/`partial` 200, `invalid` 400, `busy` 503 with `Retry-After: 1`, `unavailable` 503. The body is passed through unchanged.
6. **A `disabled` caller** gets `{"status":"unavailable","reason":"sign-in required"}` from the query process, the same words the relay uses.
7. **A newer-schema database** no longer parks the process: the socket is served and every request gets `unavailable` with the open error's text (`summaries.db is schema v2; this build knows v1` or as `OpenError` prints it).
8. **Memory note:** 4 running × 64 MiB is the home tier's whole 256 MiB. Each read connection's page cache is capped at 8 MiB (`PRAGMA cache_size=-8192`). The tier test (Task 8) measures the real peak; if any tier misses its ceiling, stage 3 stops and comes back to James rather than lowering limits silently.

## Review Focus

1. **A client that sends a request and never reads the answer.** The writer must not block a worker forever: a 6 s write timeout closes the connection and frees the slot. Test in Task 5.
2. **A request line with no newline that grows past 64 KiB.** Must be refused once 64 KiB + 1 bytes have arrived, not buffered to EOF. Test in Task 5.
3. **A query range entirely before retention or in the future.** Must be `complete` with empty rows and a coverage block that says every minute is missing, not an error. Test in Task 3.
4. **A stale `query.sock` left by a killed process, or a non-socket file at that path.** The stale socket is replaced; anything else (a regular file, a symlink) is refused and nothing is served. Test in Task 1.
5. **A findings cursor from a different query (different range or filters) or forged.** Must be `invalid` if malformed; a well-formed foreign cursor just pages from that point within the new filters, never errors or repeats rows. Test in Task 4.

---

### Task 1: Config `relayUid`, the `run/` directory and the peer-checked socket

**Files:**
- Modify: `capture-agent/query-service/src/config.rs` (add `relay_uid: Option<u32>`, JSON `relayUid`)
- Modify: `capture-agent/query-service/src/root.rs` (add `run_dir()`, `socket_path()`, `prepare_run()`)
- Create: `capture-agent/query-service/src/query/mod.rs`, `capture-agent/query-service/src/query/server.rs`
- Modify: `capture-agent/query-service/src/lib.rs` (`pub mod query;`)
- Test: `capture-agent/query-service/tests/config_root.rs`, `capture-agent/query-service/tests/server.rs`

**Interfaces:**
- Produces: `QueryRoot::run_dir() -> PathBuf` (`<root>/run`), `QueryRoot::socket_path() -> PathBuf` (`<root>/run/query.sock`), `QueryRoot::prepare_run() -> io::Result<()>` (creates `run/` 0750 if missing; refuses if it exists with any `o` bit or isn't a directory). `server::bind(path: &Path) -> io::Result<tokio::net::UnixListener>`: removes a stale socket (lstat says socket), refuses any other file type with `io::ErrorKind::AlreadyExists`, binds, `chmod 0660`. `server::accept_loop(listener, expected_uid: u32, handler: Arc<dyn Handler>, stats: Arc<Stats>)` where `Stats { refused_peers: AtomicU64, .. }` and `trait Handler: Send + Sync { fn handle(&self, line: &[u8], cancel: &Cancel) -> Vec<u8>; }` (Task 5 fills in the real handler; this task's tests use an echo handler).

- [ ] **Step 1: Write the failing tests**

`tests/config_root.rs`:
```rust
#[test]
fn relay_uid_is_read_and_optional() {
    // {"relayUid": 501} → Some(501); {} → None; {"relayUid": -1} → error naming relayUid
}
#[test]
fn run_dir_with_other_bits_is_refused() { /* run/ at 0757 → prepare_run() Err; 0750 → Ok */ }
```
`tests/server.rs`:
```rust
#[tokio::test]
async fn socket_is_0660() { /* bind → metadata mode & 0o777 == 0o660 */ }
#[tokio::test]
async fn wrong_uid_peer_is_closed_without_a_response_and_counted() {
    // accept_loop(listener, geteuid() + 1, echo, stats); connect, write "x\n";
    // read → EOF with 0 bytes; stats.refused_peers == 1
}
#[tokio::test]
async fn right_uid_peer_gets_the_handler_answer() { /* expected = geteuid(); echo answers one line */ }
#[tokio::test]
async fn stale_socket_is_replaced_and_a_regular_file_is_refused() {
    // bind, drop listener (file stays) → bind again Ok;
    // regular file or symlink at the path → Err(AlreadyExists), untouched
}
```

- [ ] **Step 2: Run to verify they fail**

Run: `cd capture-agent && cargo test --locked -p netmon-query --test server --test config_root`
Expected: compile errors (`relay_uid`, `server` missing).

- [ ] **Step 3: Implement** the config field (`deny_unknown_fields` stays), `prepare_run`, `bind`, and `accept_loop` (peer check via `stream.peer_cred()?.uid()`; mismatch → `refused_peers += 1`, drop the stream, log `netmon-query: refused socket peer uid <n>` once per 60 s at most).

- [ ] **Step 4: Run to verify they pass**

Run: `cd capture-agent && cargo test --locked -p netmon-query --test server --test config_root`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add capture-agent/query-service
git commit -m "KAN-447: relayUid, run directory and the peer-checked query socket"
```

---

### Task 2: The request decoder and its shared fixture

**Files:**
- Create: `capture-agent/query-service/src/query/request.rs`
- Create: `capture-agent/query-service/tests/fixtures/query-requests.json`
- Test: `capture-agent/query-service/tests/request.rs`

**Interfaces:**
- Produces:
  - `pub const MAX_REQUEST_BYTES: usize = 64 * 1024; pub const MAX_SPAN_MS: u64 = 7 * 24 * 3_600_000; pub const BUCKETS_MS: [u64; 4] = [60_000, 300_000, 900_000, 3_600_000]; pub const MAX_TOP: u32 = 100;`
  - `pub struct Request { pub request_id: String, pub caller: Caller, pub query: Query }`
  - `pub enum Caller { RelayToken, Session, Proxy, Disabled }` (wire: `relay-token`, `session`, `proxy`, `disabled`)
  - `pub struct Range { pub from_ms: u64, pub to_ms: u64 }`
  - `pub enum Source { Endpoint, Conversation, Protocol, ServiceTime, CaptureHealth }` (wire: `endpoint`, `conversation`, `protocol`, `serviceTime`, `captureHealth`)
  - `pub enum Select { Key(String), Top(u32) }`
  - `pub enum Query { Series { source: Source, select: Option<Select>, range: Range, bucket_ms: u64 }, Top { source: Source, metric: Metric, range: Range, limit: u32 }, Findings { range: Range, code: Option<String>, severity: Option<String>, cursor: Option<Cursor> }, Coverage { range: Range } }`
  - `pub enum Metric { Bytes, Packets }`; `pub struct Cursor { pub ts_ms: u64, pub agent_start_ms: u64, pub id: String }`
  - `pub struct Invalid { pub request_id: Option<String>, pub errors: Vec<String> }`
  - `pub fn decode(line: &[u8]) -> Result<Request, Invalid>`
- Wire shape: `{"requestId":"…","caller":"session","query":{"kind":"series","source":"endpoint","key":"203.0.113.5","range":{"fromMs":…,"toMs":…},"bucketMs":60000}}`. `top` replaces `key` for `series`. `findings` takes `code`, `severity`, `cursor` (`{"tsMs":…,"agentStartMs":…,"id":"…"}`).

**Validation rules** (each failure adds one error naming the field; all are collected):
- `requestId`: 1–64 chars of `[A-Za-z0-9-]`.
- Unknown top-level or query keys → `"<path>: unknown"` (serde `deny_unknown_fields`, decoded per kind).
- `range`: `fromMs < toMs`, `toMs - fromMs <= MAX_SPAN_MS`, both ≤ 2^53.
- `bucketMs` in `BUCKETS_MS`; `(toMs - fromMs) / bucketMs <= 10_000`.
- `series`: `captureHealth` takes neither `key` nor `top`; every other source needs exactly one. `top` 1–`MAX_TOP`.
- `top` kind: `source` only `endpoint` or `conversation`; `limit` 1–`MAX_TOP`.
- `key` and cursor `id`: 1–300 bytes of `[A-Za-z0-9._:/\[\]%|-]`.
- `code` in `retransmission`, `connection-reset`, `malformed-frame`, `unanswered-request`; `severity` in `error`, `warning`, `note`, `chat`.
- A line over `MAX_REQUEST_BYTES` or not UTF-8 JSON → `Invalid` with `request_id: None`.

- [ ] **Step 1: Write the fixture and the failing tests**

`tests/fixtures/query-requests.json`: an array of `{ "name": string, "request": object, "valid": bool }`, at least: one valid request of each kind; each invalid case from the rules above; and, for each string parameter (`requestId`, `key`, `code`, `severity`, cursor `id`, `source`, `metric`, `kind`), the injection strings `"x' OR '1'='1"`, `"x; DROP TABLE rollup;--"`, `"x\u0000"`, `"x\nkind"`, `"rollup.key"` each marked invalid. (`"rollup.key"` is valid only as a `key`, since `.` is a host-name character; in every enum-valued field it's invalid.)

`tests/request.rs`:
```rust
#[test]
fn fixture_cases_decode_as_marked() {
    // for each case: decode(serde_json::to_vec(&case.request)).is_ok() == case.valid, naming the case on failure
}
#[test]
fn errors_name_every_bad_field() {
    // requestId "" and bucketMs 7 together → two errors, one containing "requestId", one "bucketMs"
}
#[test]
fn oversized_line_is_invalid_without_request_id() { /* 64 KiB + 1 bytes → Invalid { request_id: None, .. } */ }
#[test]
fn bucket_count_over_10000_is_invalid() { /* 7 d at 60 s buckets = 10,080 → invalid; 6 d → valid */ }
```

- [ ] **Step 2: Run to verify they fail**

Run: `cd capture-agent && cargo test --locked -p netmon-query --test request`
Expected: compile error (`query::request` missing).

- [ ] **Step 3: Implement `decode`.** Deserialize into private serde structs with `deny_unknown_fields` (`kind` as an internally tagged enum), then validate into the public types.

- [ ] **Step 4: Run to verify they pass**

Run: `cd capture-agent && cargo test --locked -p netmon-query --test request`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add capture-agent/query-service
git commit -m "KAN-447: closed query request set with a shared validation fixture"
```

---

### Task 3: Coverage

**Files:**
- Create: `capture-agent/query-service/src/query/limits.rs`, `capture-agent/query-service/src/query/coverage.rs`
- Test: `capture-agent/query-service/tests/coverage.rs`

**Interfaces:**
- Consumes: `Range` (Task 2); store tables `minute_health`, `gap`, `config_epoch`, `note` (stage 2).
- Produces:
  - `limits.rs`: `pub struct Limits { pub max_rows: usize, pub max_bytes: usize, pub deadline: Duration, pub statement: Duration, pub running: usize, pub queued: usize }`, `impl Default` = 10_000, 64 MiB, 5 s, 2 s, 4, 32. `pub enum Limit { Rows, Deadline, Memory }` (wire `rows`, `deadline`, `memory`). `pub struct Guard` with `fn new(limits: &Limits, started: Instant) -> Guard`, `fn charge(&mut self, bytes: usize) -> Result<(), Limit>` (bytes are the estimated in-memory size of a materialized row: 64 + the length of each string), `fn row(&mut self) -> Result<(), Limit>`, `fn statement_deadline(&self) -> Instant` (now + `statement`, capped at `started + deadline`).
  - `coverage.rs`: `pub fn coverage(conn: &Connection, range: Range, guard: &mut Guard) -> Result<Coverage, Stop>` where `pub enum Stop { Limit(Limit), Sql(rusqlite::Error) }`, and `Coverage` (serde, camelCase):

```text
fromMs, toMs                       the requested range
minutes                            whole minutes in [floor(fromMs), toMs)
minutesWithData                    minutes with a minute_health row
missing:        [{fromMs, toMs}]   merged runs of minutes with no minute_health row
affected:       [{fromMs, toMs, ticksSkipped, streamDropped, captureDropped}]
                                   merged runs where ticks_skipped > 0, stream_dropped > 0,
                                   lossy = 1, or capture dropped/if_dropped rose since the
                                   previous minute of the same agent run
gaps:           [{fromMs, toMs|null, reason}]   gap rows overlapping the range
configEpochs:   [{agentStartMs, fromMs, filter, snaplen}]  epochs in force at any minute in range
configUnknown:  [{fromMs, toMs}]   merged runs of minutes whose config_epoch is NULL
capRemovals:    [{beforeMs}]       from notes "history before T removed: cap" with T > fromMs
truncated                          true if any list was cut at 1,000 entries
complete                           Decision 4
```

- [ ] **Step 1: Write the failing tests**, each building a store with stage 2's `Store::write` on constructed batches:

```rust
#[test] fn every_minute_present_and_clean_is_complete() { /* 10 clean minutes → complete true, missing [], minutes 10 */ }
#[test] fn missing_minutes_merge_into_runs() { /* minutes 0–2 and 6–9 present → missing [{3m,6m}], minutesWithData 7 */ }
#[test] fn skipped_ticks_and_stream_drops_mark_affected() { /* minute 4 ticks_skipped 2, minute 5 stream_dropped 3 → one run 4m–6m with both counts; complete false */ }
#[test] fn capture_drop_counter_rising_marks_affected() { /* dropped 0,0,5,5 → affected [{2m,3m}] only */ }
#[test] fn gaps_and_cap_removals_overlapping_the_range_are_listed() { /* gap 3m–4m disconnected; open gap from 8m; note before 2m → all listed */ }
#[test] fn config_change_inside_range_lists_both_epochs() { /* epochs at 0 and 5m → two; minute 5 config_epoch NULL → configUnknown [{5m,6m}] */ }
#[test] fn range_before_retention_is_all_missing_not_an_error() { /* empty db, range 7 d ago → missing one run, minutesWithData 0 */ }
#[test] fn lists_are_cut_at_1000_and_say_so() { /* 2,001 alternating minutes → missing.len() 1000, truncated true */ }
```

- [ ] **Step 2: Run to verify they fail**

Run: `cd capture-agent && cargo test --locked -p netmon-query --test coverage`
Expected: compile error.

- [ ] **Step 3: Implement** with one ordered scan of `minute_health` over the range (`minute_ms >= ?1 AND minute_ms < ?2 ORDER BY minute_ms, agent_start_ms`), merging runs in Rust, plus one statement each for `gap`, `config_epoch` and `note`. Each statement checks `guard.row()`/`guard.charge()` per row.

- [ ] **Step 4: Run to verify they pass**

Run: `cd capture-agent && cargo test --locked -p netmon-query --test coverage`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add capture-agent/query-service
git commit -m "KAN-447: coverage over missing minutes, drops, gaps, epochs and cap removals"
```

---

### Task 4: Query execution (series, top, findings) and the answer

**Files:**
- Create: `capture-agent/query-service/src/query/exec.rs`, `capture-agent/query-service/src/query/response.rs`
- Test: `capture-agent/query-service/tests/exec.rs`

**Interfaces:**
- Consumes: Tasks 2 and 3.
- Produces:
  - `response.rs`: `pub enum Status { Complete, Partial(Limit), Busy, Unavailable(String), Invalid(Vec<String>) }` and `pub fn encode(request_id: Option<&str>, status: &Status, coverage: Option<&Coverage>, body: Option<&Body>) -> Vec<u8>` (one JSON line plus LF). Wire: `{"requestId", "status": "complete"|"partial"|"busy"|"unavailable"|"invalid", "limit"?, "reason"?, "errors"?, "coverage"?, "rows"?, "nextCursor"?}`.
  - `exec.rs`: `pub fn execute(conn: &Connection, query: &Query, guard: &mut Guard) -> (Status, Option<Coverage>, Option<Body>)`. `Body { rows: Vec<serde_json::Value>, next_cursor: Option<Cursor> }`. Coverage runs first; a limit hit at any point returns `Partial(limit)` with whatever was gathered up to that point.
- Row shapes (camelCase JSON):
  - `series` rollup: `{bucketMs, key, rxBytes, txBytes, rxPackets, txPackets, partial, spansGap, inconsistent}`: the sum of the deltas in the bucket; the flags are true if any row in the bucket has them.
  - `series` protocol: `{bucketMs, key: path, bytes, packets, agentStartMs}`: the snapshot at the bucket's last minute (cumulative; the client takes differences).
  - `series` serviceTime: `{bucketMs, key: protocol, answered, unanswered, untracked, medianUsLast1024, p95UsLast1024, minUsSinceStart, maxUsSinceStart, agentStartMs}`: the last snapshot in the bucket, with the labels from the baseline.
  - `series` captureHealth: `{bucketMs, ticksSeen, ticksSkipped, streamDropped, received, dropped, ifDropped, agentStartMs}`: the tick counts summed, the capture counters from the last minute.
  - `series` with `top: N`: first rank keys as the `top` kind does over the range, then return those keys' series.
  - `top`: `{key, rxBytes, txBytes, rxPackets, txPackets}`, ordered by `rx+tx` of the chosen metric descending, then `key`.
  - `findings`: `{id, tsMs, timeSource, severity, code, frameId, flowId, agentStartMs, interfaceEpoch}`, ordered by `(tsMs, agentStartMs, id)` descending, where `tsMs = coalesce(capture_ms, minute_ms)`. `nextCursor` is the last row's key when the page hit `max_rows`.
- SQL is fixed text per (kind, source), chosen by `match`; the range, key, code, severity, cursor and limit are `?` parameters. The source chooses the table and the `kind` column value (`'endpoint'`/`'conversation'`) through that `match`, never through string building from input.

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn series_sums_deltas_per_bucket() { /* 3 minutes of 100 rx bytes at 5 m buckets → one row rxBytes 300 */ }
#[test] fn series_flags_partial_and_spans_gap_from_any_row() { /* one partial row in the bucket → partial true */ }
#[test] fn series_top_ranks_then_returns_series() { /* keys a 10, b 30, c 20, top 2 → keys b, c only */ }
#[test] fn protocol_series_returns_last_snapshot() { /* bytes 10, 20, 35 in one bucket → 35 */ }
#[test] fn top_orders_by_metric_then_key() { /* ties broken by key ascending */ }
#[test] fn findings_page_newest_first_with_stable_cursor() {
    // 25 findings, max_rows 10 → pages of 10, 10, 5, no repeats, no gaps; the third has no nextCursor
}
#[test] fn findings_filter_by_code_and_severity() {}
#[test] fn foreign_cursor_pages_within_new_filters() { /* a cursor from an unfiltered query used with code=retransmission → only retransmissions older than the cursor */ }
#[test] fn rows_limit_and_limit_plus_one() { /* 10,000 findings → complete; 10,001 → partial rows with nextCursor */ }
#[test] fn memory_limit_and_limit_plus_one() { /* max_bytes exactly the size of 3 rows → complete for 3, partial memory for 4 */ }
#[test] fn deadline_returns_partial() { /* deadline Duration::ZERO → partial deadline */ }
#[test] fn injection_shaped_keys_are_bound_not_parsed() { /* a valid key "a|b" with a row stored under "a|b" → found; no other rows returned */ }
```

- [ ] **Step 2: Run to verify they fail**

Run: `cd capture-agent && cargo test --locked -p netmon-query --test exec`
Expected: compile error.

- [ ] **Step 3: Implement `execute`.** Before each statement, arm a timer thread (or the pool's watchdog, see Task 5) that calls `conn.get_interrupt_handle().interrupt()` at `guard.statement_deadline()`; map `SQLITE_INTERRUPT` to `Partial(Deadline)`. Rows go through `guard.row()` and `guard.charge()` as they are read.

- [ ] **Step 4: Run to verify they pass**

Run: `cd capture-agent && cargo test --locked -p netmon-query --test exec`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add capture-agent/query-service
git commit -m "KAN-447: series, top and findings queries with row, memory and deadline limits"
```

---

### Task 5: Admission, cancellation and wiring into `netmon-query`

**Files:**
- Create: `capture-agent/query-service/src/query/pool.rs`, `capture-agent/query-service/src/query/handler.rs`
- Modify: `capture-agent/query-service/src/query/server.rs`, `capture-agent/query-service/src/main.rs`
- Test: `capture-agent/query-service/tests/server.rs`, `capture-agent/query-service/tests/ingest.rs` (binary test)

**Interfaces:**
- Consumes: Tasks 1–4.
- Produces:
  - `pool.rs`: `pub struct Pool`, `Pool::open(path: &Path, size: usize) -> rusqlite::Result<Pool>` opening `SQLITE_OPEN_READ_ONLY` connections with `PRAGMA query_only=1; PRAGMA cache_size=-8192;`, `fn get(&self) -> PooledConn` (blocks; never more than `size` out at once).
  - `handler.rs`: `pub enum Backend { Ready(Pool), Unavailable(String) }`; `pub struct QueryHandler { backend, limits }` implementing `Handler`: decode → `Disabled` caller → `Unavailable("sign-in required")` → execute → encode, and log one line per request: `netmon-query: query <requestId> caller=<kind> kind=<kind> status=<status> ms=<n>`.
  - `server.rs`: admission inside `accept_loop`: up to `limits.running` handlers run in `spawn_blocking`; up to `limits.queued` more wait; past that the connection gets `{"requestId":…,"status":"busy"}` at once. One request line at a time per connection; reading stops at `MAX_REQUEST_BYTES + 1` without a newline (answer `invalid`, close). A read EOF or error while a query runs sets `Cancel`, which interrupts the statement. Writing an answer has a 6 s timeout, after which the connection is closed.
  - `main.rs`: after `Store::open`, if `config.relay_uid` is `Some`, call `root.prepare_run()`, `bind`, and spawn `accept_loop` on the runtime next to the feed client. `NewerSchema` serves the socket with `Backend::Unavailable(e.to_string())` instead of parking (Decision 7).

- [ ] **Step 1: Write the failing tests** (`tests/server.rs`, with a gated test `Handler` that blocks until released and records cancellations):

```rust
#[tokio::test] async fn four_run_thirty_two_wait_the_next_is_busy() {
    // 36 connections each send a request → 4 handlers running, 32 waiting;
    // connection 37 gets status busy at once; after release all 36 get answers
}
#[tokio::test] async fn client_disconnect_cancels_its_query() { /* drop the client mid-query → handler sees cancel within 1 s */ }
#[tokio::test] async fn unterminated_line_over_64k_is_refused_early() { /* write 64 KiB + 1 without newline, keep the socket open → invalid answer, then EOF */ }
#[tokio::test] async fn a_client_that_never_reads_is_closed_after_6s() { /* tokio::time::pause; big answer; advance 6 s → slot free (a fifth query runs) */ }
#[test] fn disabled_caller_is_refused() { /* QueryHandler → status unavailable, reason "sign-in required" */ }
#[test] fn newer_schema_backend_answers_unavailable_with_reason() {}
```

In `tests/ingest.rs` (binary tests):
```rust
#[test] fn binary_serves_queries_when_relay_uid_is_set() {
    // config {"relayUid": <geteuid>} → run/query.sock appears 0660; a coverage request gets status complete
}
#[test] fn binary_without_relay_uid_serves_no_socket() { /* stderr has "relayUid not configured"; no run/query.sock */ }
```

- [ ] **Step 2: Run to verify they fail**

Run: `cd capture-agent && cargo test --locked -p netmon-query --test server --test ingest`
Expected: the new tests fail.

- [ ] **Step 3: Implement** the pool, handler, admission (a `tokio::sync::Semaphore` of `running` permits plus an `AtomicUsize` waiting count checked against `queued`) and main wiring. `binary_idles_on_newer_schema` (stage 2) is updated to expect the socket answer instead of an idle process. Its old assertion (the file untouched) stays.

- [ ] **Step 4: Run to verify they pass**

Run: `cd capture-agent && cargo test --locked -p netmon-query`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add capture-agent/query-service
git commit -m "KAN-447: query admission, cancellation and the socket in netmon-query"
```

---

### Task 6: The relay route

**Files:**
- Create: `lib/query/flag.ts`, `lib/query/validate.ts`, `lib/query/client.ts`, `app/api/query/route.ts`
- Modify: `lib/relay-auth/guard.ts` (export `relayCallerRejection(status: 401 | 503): Response`, used by `rejectUnlessRelayCaller` too)
- Modify: `.env.example` (`# QUERY_SERVICE=`), `docs/feature-flags.md` (row for `QUERY_SERVICE`)
- Test: `lib/__tests__/query-validate.test.ts`, `lib/__tests__/query-route.test.ts`

**Interfaces:**
- Consumes: the wire shape and fixture from Task 2 (`capture-agent/query-service/tests/fixtures/query-requests.json`), the status words from Task 4.
- Produces:
  - `queryServiceEnabled(env = process.env): boolean`: `env.QUERY_SERVICE === '1'`.
  - `validateQuery(query: unknown): { ok: true; query: object } | { ok: false; errors: string[] }`: the same rules as Task 2 for the `query` object (the relay builds `requestId` and `caller` itself).
  - `querySocketPath(env = process.env): string`: `<NETMON_QUERY_ROOT>/run/query.sock`, with the root defaulting to `/var/lib/network-monitor` (Linux) or `/Library/Application Support/NetworkMonitor` (macOS).
  - `sendQuery(path: string, line: string, timeoutMs = 6000): Promise<{ ok: true; body: string } | { ok: false; reason: 'query service not installed' | 'not running' | 'response too large' }>`: `ENOENT` → not installed; refused, reset, timeout or EOF without a line → not running; more than 16 MiB before the newline → response too large.
  - Route order in `POST`: flag off → `404 {"error":"query_disabled"}`; `RELAY_CALLER_AUTH` off → `503` sign-in required; `checkRelayCaller` → `relayCallerRejection`; `Content-Length` over 65,536, or more bytes than that read → `413 {"status":"invalid","errors":["body: over 64 KiB"]}`; bad JSON or `validateQuery` failure → `400 {"status":"invalid","errors":[…]}`; then `sendQuery` with `{requestId: randomUUID(), caller: via, query}`. The answer's status sets the HTTP code (Decision 5). Every response has `Cache-Control: no-store` and `Content-Type: application/json`. Any method other than `POST` → 405.

- [ ] **Step 1: Write the failing tests**

`query-validate.test.ts`: loads the Rust fixture and asserts `validateQuery(case.request.query).ok === case.valid` for every case whose failure is in `query` (cases about `requestId`/`caller` are skipped, by a `"scope": "envelope"` field on those fixture cases).

`query-route.test.ts` (a real `net.Server` on a Unix socket in a temp dir as the fake query process):
```ts
it('is 404 with QUERY_SERVICE unset', …)
it('says sign-in required with RELAY_CALLER_AUTH off and never connects', …)  // fake server sees 0 connections
it('rejects unauthenticated callers with the guard bodies', …)               // 401 {"error":"unauthorized"}
it('rejects a body over 64 KiB', …)                                           // 413
it('rejects an unknown kind with 400 and never connects', …)
it('forwards caller kind and passes the answer through with no-store', …)     // fake sees caller "session"; body byte-identical
it('maps busy to 503 with Retry-After and invalid to 400', …)
it('says not installed when the socket is missing', …)
it('says not running when the socket refuses or times out at 6 s', …)         // fake that never answers; fake timers
```

- [ ] **Step 2: Run to verify they fail**

Run: `npx vitest run lib/__tests__/query-validate.test.ts lib/__tests__/query-route.test.ts`
Expected: FAIL (modules missing).

- [ ] **Step 3: Implement** the four modules and the guard export. Add the `docs/feature-flags.md` row: off by default; `POST /api/query` for signed-in callers; needs `RELAY_CALLER_AUTH=1` and an installed query service; off → 404 and the socket is never touched.

- [ ] **Step 4: Run to verify they pass**

Run: `npx vitest run lib/__tests__/query-validate.test.ts lib/__tests__/query-route.test.ts lib/__tests__/relay-auth*.test.ts && ./node_modules/.bin/tsc --noEmit && npm run lint`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add lib/query app/api/query lib/relay-auth/guard.ts lib/__tests__/query-*.test.ts .env.example docs/feature-flags.md
git commit -m "KAN-447: POST /api/query behind QUERY_SERVICE=1, signed-in callers only"
```

---

### Task 7: Fuzz targets

**Files:**
- Modify: `capture-agent/fuzz/Cargo.toml` (path dependency `netmon-query = { path = "../query-service" }`; two `[[bin]]`s)
- Create: `capture-agent/fuzz/fuzz_targets/query_request.rs`, `capture-agent/fuzz/fuzz_targets/query_feed_event.rs`
- Modify: `.github/workflows/ci.yml` (the fuzz path filter adds `capture-agent/query-service/src/query/request\.rs|capture-agent/query-service/src/wire\.rs`; the run list adds both targets at the same 30 s)

**Interfaces:**
- Consumes: `netmon_query::query::request::decode`, `netmon_query::wire::parse_line`.

- [ ] **Step 1: Write the targets:** each feeds the raw bytes to its decoder and, for `query_request`, asserts that a decoded `Request` re-validates. Nothing else.

- [ ] **Step 2: Build and run each briefly**

Run: `cd capture-agent/fuzz && cargo +nightly fuzz run query_request -- -max_total_time=20 && cargo +nightly fuzz run query_feed_event -- -max_total_time=20`
Expected: no crash. If cargo-fuzz isn't installed locally, record that in the PR and rely on the CI fuzz job. `(cd fuzz && cargo fmt --check)` must pass either way.

- [ ] **Step 3: Commit**

```bash
git add capture-agent/fuzz .github/workflows/ci.yml
git commit -m "KAN-447: fuzz the query request and feed event decoders"
```

---

### Task 8: Tier targets, docs and status

**Files:**
- Create: `capture-agent/query-service/tests/tier_targets.rs` (`#[ignore]`)
- Modify: `.github/workflows/ci.yml` (step "Query tier targets": `cargo test --locked -p netmon-query --test tier_targets -- --ignored --test-threads=1 --nocapture`)
- Create: `docs/query-protocol.md` (the socket protocol, query kinds, row shapes, coverage block, limits, statuses and the relay route)
- Modify: `docs/superpowers/specs/2026-12-23-query-service-part1-design.md` ("Stage 3 as built" line), `CLAUDE.md` and `AGENTS.md` Project Map line for `capture-agent/query-service/` (now: serves queries on `run/query.sock`; relay `POST /api/query` behind `QUERY_SERVICE=1`), `.ai/TEST_STATUS.md`

- [ ] **Step 1: Write `tier_targets.rs`.** For each tier, build a 72 h `summaries.db` in a temp root through `Store::write` (4,320 minutes):
  - home: 200 endpoint and 200 conversation rows a minute, from 1,000 hosts;
  - office: 1,000 conversation rows a minute, from 20,000 pairs, and 200 endpoint rows;
  - datacenter: 1,000 of each (the agent's `MAX_ROLLUP_TOP_N`).
  
  Every minute gets a health row; 1% of minutes have a skipped tick; there are 50 findings an hour. Then start the `netmon-query` binary on that root with `relayUid` = the test's UID, and run a fixed mix of 50 requests over the socket:
  - 10 × `series top 10` over 72 h at 1 h buckets;
  - 10 × `series key` over 24 h at 5 min;
  - 10 × `top 100` over 72 h;
  - 10 × `findings` pages;
  - 10 × `coverage` over 72 h.
  
  Record the p95 wall time per tier and the binary's peak RSS (`ps -o rss= -p <pid>`, sampled every 50 ms). Assert the baseline targets: p95 < 500 ms / 1 s / 2 s; RSS ≤ 256 / 512 / 1,024 MiB. Print every number.

- [ ] **Step 2: Run it**

Run: `cd capture-agent && cargo test --locked -p netmon-query --test tier_targets -- --ignored --test-threads=1 --nocapture`
Expected: PASS with the numbers printed. **If any tier misses a target, stop and bring the numbers to James** (Decision 8); don't change limits or targets.

- [ ] **Step 3: Write the docs** listed above, with the measured numbers in `TEST_STATUS.md` and the spec's "as built" line.

- [ ] **Step 4: Full checks**

Run:
```sh
(cd capture-agent && cargo fmt --all --check && (cd fuzz && cargo fmt --check) && cargo test --locked --workspace && cargo clippy --workspace --all-targets --locked -- -D warnings)
npx vitest run && ./node_modules/.bin/tsc --noEmit && npm run lint
node .github/scripts/check-agent-docs-sync.mjs && node scripts/protocols/check-catalog.mjs
git diff origin/main -- . ':!*.md' | grep -nE '0\.0\.0\.0|\[::\]|-H +0'
```
Expected: all pass (the 5 known macOS `follow-replay-audit` vitest failures excepted); the bind grep prints nothing.

- [ ] **Step 5: Commit**

```bash
git add -A capture-agent/query-service/tests/tier_targets.rs .github/workflows/ci.yml docs CLAUDE.md AGENTS.md .ai/TEST_STATUS.md
git commit -m "KAN-447: tier query targets, query protocol doc and stage 3 status"
```
