# Capture Catalog Stage 4: Remove, Expiry, Packet Queries and Load Test (KAN-327) — Plan

Spec: `docs/superpowers/specs/2027-01-01-capture-catalog-design.md` (sections 5 and 6, "Acceptance"; decisions 1 and 6). Stage 2 (#453) built the importer and `packets.db`; stage 3 (#454) the relay handover, the read-only `recordings` query and the Recordings panel.

**Status:** approved by James (decisions A–F as recommended), 2027-01-02.

**This stage delivers:** Remove (operator deletion), the 72-hour expiry, paired and tombstoned deletion that resumes after a crash, the `packets` query, and the load test. No new flag: everything rides on `QUERY_SERVICE=1` (decision 6). No cap or retention changes (Standing Rule 7): the cap stays 2 GiB and the expiry stays 72 hours, both already in the code.

## What exists

- `recordings.expires_at_ms` is already set to import time + 72 h (`catalog/inbox.rs` `RETENTION_MS`), but nothing acts on it yet.
- `catalog/import.rs` `delete_rows` already deletes a recording's frames in batches of 10,000, then its flows, interfaces and sections. It runs when an import restarts, in one call, and never sets a tombstone.
- `packets.db` is created with `auto_vacuum=INCREMENTAL` (`catalog/schema.rs`), so deleted pages can be returned to the disk with `PRAGMA incremental_vacuum`. Nothing calls it yet, so the cap measure (file sizes) would not fall after a delete. `store.rs` already does this for summaries.
- The catalog thread (`inbox::run`) owns the only writer connection and scans every 2 s. The query socket's handler reads `packets.db` through a separate read-only connection (`catalog/list.rs`).
- The query socket is read-only by design (KAN-447 spec: "bounded, read-only queries"; `/api/query` "can only read, never reaches the agent's control path").
- KAN-258 (benchmarks) isn't built. Its spec says times are measured on James's Mac and reported in the PR, and CI never fails on time (runners vary by 2x; KAN-460).

## Decisions for James

**A. How Remove reaches the query service.** The socket has only ever answered reads.
1. *(Recommended)* A separate **command** line on the same socket, `{"requestId", "caller", "command": {"kind": "remove", "recordingId"}}`, beside `query`, never inside it. The relay sends it only from a new route, `POST /api/captures/remove`. `/api/query`'s validator keeps refusing anything but the read kinds, so the read-only route stays read-only. The handler passes the id to the catalog thread over a bounded channel and answers `accepted` at once. Deletion then runs in the background, and the catalog shows `deleting` until the row is gone.
2. A tombstone file, `inbox/<name>.remove`. This keeps the socket read-only, but any `netmon-clients` member could then remove any recording, with no caller kind or sign-in check.
3. A second socket for commands. This gives the same checks as option 1 plus one more socket, mode and installer change on both platforms.

**B. Who may remove.** *(Recommended)* Any signed-in caller (`relay-token`, `session`, `proxy`), the same as Index; `disabled` gets sign-in required. Removing the operator's own recordings needs no Standing Rule 1 plan: it's a feature of the app, not an operational change to the host, and it can only shorten retention.

**C. The `packets` query shape.**
- *(Recommended)* `{kind: "packets", recordingId, fromNs?, toNs?, addr?, port?, ipProtocol?, flowId?, order: "time" | "ordinal", limit?: 1–10000 (default 1000), cursor?: {tsNs, frameOrdinal, importedAtMs}}`.
  - Times are decimal strings of nanoseconds, as on the wire.
  - `addr` is one IPv4 or IPv6 address, matched as either end through `flows_a`/`flows_b`, then `frames_flow`. This is why the per-address frame indexes could be dropped in stage 2.
  - The cursor is bound to the recording's import: its `importedAtMs` must match, or the answer is `gone` (a re-import or a deletion). This binds it without putting the hash in an answer, which `recordings` already leaves out.
- **Rows:** the section 4 allowlist, with addresses as text. No payload, path or hash. The answer carries `recording: {state, framesIndexed, framesTotal, complete}`, so a partial index is never taken as whole. An importing, paused or partial recording answers the rows it has, with `complete: false`. A `deleting` or missing recording answers `gone`.

**D. UI in this stage.** *(Recommended)* A Remove control per catalog row in the Recordings panel, with a confirmation step. No packet table: the recorded-packet table gadget is in KAN-423's acceptance (spec section 7). `packets` is reachable through `/api/query` only.

**E. The load test.** *(Recommended)* Follow KAN-258's design, since it isn't built: measured on your Mac and reported in the PR, not gated in CI.
- An ignored Rust test (`tests/catalog_load.rs`, run like `tier_targets`) generates a 1-million-frame file, then alternates three 60 s idle windows with three 60 s windows each running a full import of it through the real importer code.
- It samples a running agent's CPU time by the PID you pass (`AGENT_PID`), with `ps`, and prints the idle and import means with each window's start and end.
- Drops come from the query service's own `captureHealth` series over those windows (`dropped`, `ifDropped`, `streamDropped`), which you read with the `/api/query` command the test prints.
- Pass: agent CPU and drops within 5% between idle and import windows. It needs your agent capturing live and can't run in CI or on this Mac's session (port 9990 is yours).

**F. Split stage 4 into two PRs.** *(Recommended)* Stage 3 was 41 files.
- **4a:** Remove, expiry, tombstoned deletion and vacuum, the panel's Remove.
- **4b:** `packets` and the load test.

Each gets its own reviews and CI; the plan covers both.

## Design

### 1. Tombstoned, paired deletion (4a)

- `state = 'deleting'` is added to the catalog states; no schema version change is needed, since `state` is free text.
- The catalog thread starts a deletion in three cases:
  - Remove: from the command channel, for a row in any state;
  - expiry: each scan, `expires_at_ms <= now`, for up to 16 rows;
  - start-up: any row already `deleting`.
- Each scan does at most one bounded step per deleting recording, so an import keeps moving:
  1. Set `deleting` (queries answer `gone` from here).
  2. Delete frames in batches of 10,000, each in its own transaction, for at most 250 ms per scan.
  3. Delete flows, interfaces and sections.
  4. Delete the private copy `query/captures/<name>.pcapng`, and any inbox copy under that name.
  5. Delete the catalog row.
  6. `PRAGMA incremental_vacuum` runs until the free list is empty, as `store.rs` does, so `usedBytes` falls.
- An import in progress for that recording stops at its next batch boundary, since it will check its state before each batch (new).
- **Failures are reported, not hidden.** A file that can't be deleted leaves the row `deleting` with `reason` (`copy_not_removed`), and the step is retried next scan. After 10 minutes it is logged once (rate-limited like the socket's refusals).
- Deleting an import also removes its `expected` row, so the same file can't be handed over again in this agent session (`not_announced`).
- The docs say that deleted rows aren't securely erased on an SSD (spec section 5).

### 2. Remove (4a; decisions A and B)

- **Query service:**
  - The request decoder takes either `query` or `command`, never both; an unknown command kind, an unknown key or a bad `recordingId` is `invalid`, with every bad field named.
  - `command.remove` answers `{requestId, status: "accepted", recordingId}` when the row exists, and `unavailable`, reason `not found`, when it doesn't. A `disabled` caller is refused first.
  - The command channel holds at most 16 requests; when it's full, the answer is `busy`.
- **Relay `POST /api/captures/remove`:** the same checks in the same order as `/api/captures/index`:
  - caller, cross-site, flag (404), sign-in (503), body of at most 1 KiB (413), strict `{recordingId}` (400);
  - the answer is mapped to 202 `{status: "removing"}`, 404 `unknown_recording`, 429 `busy` or 503.
- `/api/query` stays read-only: `lib/query/validate.ts` never accepts `command`.

### 3. Expiry (4a)

The catalog scan checks `expires_at_ms` every 2 s, as above. The `recordings` answer already carries `expiresAtMs`; the panel shows it as "expires in 2 h 10 m".

### 4. `packets` (4b; decision C)

- Read through the catalog's read-only connection, under the existing limits: 10,000 rows, 5 s deadline, 64 MiB, at most 4 running and 32 queued. A limit stop answers `partial` with `limit` and `nextCursor`.
- Plans, all with `frame_ordinal` as the tie-break so pages are stable:
  - by time: `frames_time (rec, ts_ns)`;
  - by flow: `frames_flow (rec, flow_id)`;
  - by address: `flows_a`/`flows_b` to flow ids, then `frames_flow`;
  - by ordinal: the primary key.
- The Rust decoder and `lib/query/validate.ts` change together, with shared fixture cases; the fuzz target `query_request` takes the new kind.

### 5. Load test (4b; decision E)

As described in E. The result (Mac model, windows, CPU means, drop deltas) goes into the spec's "As built" and the PR.

## Tasks

**4a:**
1. Tests first:
   - Remove and expiry delete rows, the private copy and any inbox copy together;
   - a crash mid-deletion, simulated by stopping after step 2, finishes on restart;
   - `usedBytes` falls after a delete;
   - queries answer `gone` during deletion;
   - an import stops when its recording is removed;
   - a file that can't be deleted leaves `deleting` with a reason.
2. `catalog/delete.rs`: the state machine; scan integration; the command channel.
3. The request decoder takes `command`; handler; fixtures; fuzz target.
4. Relay route and tests; `recordings-client.ts` `removeRecording`; panel Remove with confirmation, and the expiry display.
5. Docs: query protocol (commands, `deleting`, `gone`), feature flags, threat model row, the spec's "As built" note.

**4b:**
1. Tests first:
   - `packets` over the replay fixtures reconciles with the file's EPB count;
   - each filter and each order;
   - the cursor across pages, with no duplicates or gaps;
   - `gone` after a re-import;
   - the partial index flag;
   - each limit.
2. `query/packets.rs`, the decoder, the validator and fixtures, the fuzz target.
3. `tests/catalog_load.rs` (ignored) and its instructions.
4. The secret check:
   - a fixture recording with TLS traffic shows no payload bytes in `packets.db`, its WAL or temporary files;
   - scanned for the fixture's payload byte strings.
5. Docs.

## Acceptance (this stage)

The spec's acceptance items not yet met:
- retention (expiry and Remove delete the rows and the copy together; a crash midway finishes on restart);
- `packets` and `recordings` honour every existing limit;
- no secret reaches the index;
- the load test within 5%, measured on James's Mac and recorded.

Plus: PR CI green, /code-review and /security-review findings fixed, and SonarCloud, CodeQL and Snyk clean.
