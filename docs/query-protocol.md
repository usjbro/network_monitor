# Query protocol (KAN-447)

How the relay asks `netmon-query` for summary history. Spec: `docs/superpowers/specs/2026-12-23-query-service-part1-design.md` ("Stage 3: serving queries"). Code: `capture-agent/query-service/src/query/` (process) and `app/api/query/route.ts`, `lib/query/` (relay).

## The socket

- `<NETMON_QUERY_ROOT>/run/query.sock`, mode 0660, in `run/` (installed as 2750, group `netmon-clients`, so the socket takes that group and the relay's user, a member, can connect). The installers set this up: `capture-agent/query-service/packaging/linux/README.md` and `capture-agent/query-service/packaging/macos/README.md`. The root defaults to `/var/lib/network-monitor` (Linux) or `/Library/Application Support/NetworkMonitor` (macOS).
- Served only when `query/config.json` has `relayUid`. A connection from any other UID is closed without a response and counted; the log line for it is written at the 1st, 2nd, 4th, 8th… refusal.
- At most 64 open connections. A connection idle for 30 s between requests is closed; an answer not written within 6 s closes the connection.
- **Never half-close the socket.** End of input from the client means it has gone: a running query is cancelled and no answer is written. Keep the connection open until the answer line arrives.

## Requests and answers

NDJSON: one request line (at most 64 KiB) and one answer line per request, in order. A request line over 64 KiB is refused with `invalid` as soon as its 65,537th byte arrives, and the connection closes.

```json
{"requestId":"2b1c…","caller":"session","query":{"kind":"coverage","range":{"fromMs":1766000000000,"toMs":1766003600000}}}
```

- `requestId`: 1–64 characters of `A–Z a–z 0–9 -`. The relay sends a random UUID.
- `caller`: the KAN-105 caller kind, `relay-token`, `session`, `proxy` or `disabled`. `disabled` is refused with `unavailable`, reason `sign-in required`.
- `query`: one of the kinds below. Unknown kinds, unknown keys and values outside the allowlists are `invalid`; every bad field is named in `errors`.
- or `command` in place of `query` (KAN-327 stage 4): the one state-changing request, below. A line carries one or the other, never both.

**Commands.** `{"requestId", "caller", "command": {"kind": "remove", "recordingId": "<runId>-<segment>"}}` removes a recording's index and its copies (the operator's original is never touched; "Removing a recording" below). Only the relay's `POST /api/captures/remove` sends one; `/api/query` forwards queries only and refuses `command`. Answers: `{requestId, status: "accepted", recordingId}` once the removal is queued (the deletion runs in the background; `recordings` shows `deleting` until the row is gone); `busy` when 16 removals are already waiting; `unavailable` with reason `not found` (no such recording), `sign-in required` (caller `disabled`) or `capture catalog off`; `invalid` with `errors`.

Common values:
- `range` `{fromMs, toMs}`: whole milliseconds, `fromMs < toMs`, at most 7 days.
- `key` and cursor `id`: 1–300 bytes of letters, digits, space and `. _ : / [ ] % | -`.

| Kind | Parameters | Rows |
|---|---|---|
| `series` | `source` (`endpoint`, `conversation`, `protocol`, `serviceTime`, `captureHealth`); `key` or `top` (1–100; neither for `captureHealth`); `range`; `bucketMs` (60000, 300000, 900000 or 3600000, at most 10,000 buckets) | one row per bucket per series (below) |
| `top` | `source` (`endpoint` or `conversation`), `metric` (`bytes` or `packets`), `range`, `limit` (1–100) | `{key, rxBytes, txBytes, rxPackets, txPackets}`, by rx + tx of the metric, then key |
| `findings` | `range`; optional `code` (`retransmission`, `connection-reset`, `malformed-frame`, `unanswered-request`), `severity` (`error`, `warning`, `note`, `chat`), `cursor` `{tsMs, agentStartMs, id}` | `{id, tsMs, timeSource, severity, code, frameId, flowId, agentStartMs, interfaceEpoch}`, newest first by `(tsMs, agentStartMs, id)` |
| `coverage` | `range` | none: the coverage block alone |
| `recordings` (KAN-327) | no `range`; optional `recordingId` (`<runId>-<segment>`, the inbox name rules below) | none: `recordings`, `capBytes` and `usedBytes`, and with `recordingId` also `announced` (below) |

Series rows (`bucketMs` is the bucket's start, aligned to the bucket size from the Unix epoch):
- **Rollups:** `{bucketMs, key, rxBytes, txBytes, rxPackets, txPackets, partial, spansGap, inconsistent}`, the minute deltas summed. A flag is true if any minute in the bucket had it. With `top`, keys are ranked by rx + tx bytes over the range.
- **Protocol:** `{bucketMs, key, bytes, packets, agentStartMs}`, the cumulative snapshot at the bucket's last minute, per agent run. Take differences on the client. With `top`, keys are ranked by growth within each agent run, summed over runs (each run's counters start again from zero). Service-time `top` ranks the same way, by `answered`.
- **Service time:** `{bucketMs, key, answered, unanswered, untracked, medianUsLast1024, p95UsLast1024, minUsSinceStart, maxUsSinceStart, agentStartMs}`, the last snapshot in the bucket. Only the three counts are cumulative. The latency fields are labelled snapshots, never one bucket's latency.
- **Capture health:** `{bucketMs, ticksSeen, ticksSkipped, streamDropped, received, dropped, ifDropped, agentStartMs}`. The tick counts are summed; the capture counters are from the last minute.

A `recordings` answer is `{requestId, status: "complete", recordings, capBytes, usedBytes}`. `recordings` is the capture catalog, at most 256, newest first: `{recordingId, runId, segment, state, reason, bytes, framesTotal, framesIndexed, firstMs, lastMs, importedAtMs, expiresAtMs}` (times in ms; `reason`, `framesTotal`, `firstMs` and `lastMs` may be null). No path, hash or packet field. `capBytes` is the shared cap and `usedBytes` what the cap counts now (see "Capture inbox"), both at most 2^53. With `recordingId`, `recordings` holds only that recording (or nothing), wherever it falls in the list, and `announced` says whether the process still holds its `capture_file_finalized` event; without it a copy is never imported. Without the catalog (`packets.db` didn't open) the answer is `unavailable`, reason `capture catalog off`.

A findings page cut short by a limit (rows, memory or deadline) carries `nextCursor`, the last row kept; send it back as `cursor` for the next page.

## Answers

```json
{"requestId":"…","status":"complete","coverage":{…},"rows":[…]}
```

- `status` is about the query:
  - `complete`: the query ran to the end;
  - `partial`, with `limit`: a limit stopped it, and the rows are what was gathered until then;
  - `busy`: 4 queries are running and 32 are waiting, or this one waited 5 s for a running slot;
  - `unavailable`, with `reason`: for example a database from a newer build, or `database error`;
  - `invalid`, with `errors`: the request was refused.
- `coverage` is about the data (below). A `complete` query over a range with gaps is still `complete`; check `coverage.complete`.

Limits:
- 10,000 rows per page (`limit: "rows"`);
- 64 MiB of rows held per query (`"memory"`);
- 5 s per query, counted from when the request line arrives (time in the queue included), and 2 s per database statement (`"deadline"`);
- 4 running and 32 waiting, then `busy`.

## Coverage

| Field | Meaning |
|---|---|
| `fromMs`, `toMs` | the requested range |
| `minutes`, `minutesWithData` | whole minutes in the range, and those with a capture-health row |
| `missing` | runs `{fromMs, toMs}` of minutes with no data |
| `affected` | runs `{fromMs, toMs, ticksSkipped, streamDropped, captureDropped}` with skipped ticks, lost stream events, or a rise in the capture's drop counters (measured from the run's last earlier minute, or from zero in a run's first minute) |
| `gaps` | `{fromMs, toMs, reason}` overlapping the range (`toMs` null while open): `disconnected`, `ingest_behind`, `tick_too_large`, `write_failed`, … |
| `configEpochs` | `{agentStartMs, fromMs, filter, snaplen}` in force at some minute of the range |
| `configUnknown` | runs of minutes whose capture configuration isn't known |
| `capRemovals` | `{beforeMs}`: history before that time was removed to stay under the size cap |
| `truncated` | a list was cut at 1,000 entries |
| `complete` | none of the above apply: no missing or affected minutes, no gaps, one capture configuration, none unknown, no cap removal |

## The relay route

`POST /api/query` with body `{"query": {…}}`. The checks run in this order, all before the body is read:
1. The caller check (KAN-105): `401`/`503` with the usual bodies.
2. The cross-site check: `403`.
3. `QUERY_SERVICE=1`, else `404 {"error":"query_disabled"}`.
4. `RELAY_CALLER_AUTH=1`, else `503 {"status":"unavailable","reason":"sign-in required"}`.

Then:
- A body over 64 KiB is `413`. Bad JSON, any key other than `query`, or a query outside the closed set is `400 {"status":"invalid","errors":[…]}`. In none of these cases is the socket touched.
- The relay forwards `{requestId, caller, query}` and passes the answer line through unchanged, with `Cache-Control: no-store`. HTTP status:
  - `complete` and `partial`: 200;
  - `invalid`: 400;
  - `busy`: 503 with `Retry-After: 1`;
  - `unavailable`: 503.
- If the HTTP caller goes away mid-query, the relay closes the socket and the query process cancels the query.
- With no socket: `503 query service not installed`. When the socket refuses, closes, or doesn't answer within 6 s: `503 not running`. An answer over 16 MiB: `503 response too large`.

## Handing a recording over (KAN-327)

`POST /api/captures/index` with body `{"runId": "<uuid>", "segment": <n>}`, nothing else and never a path. Code: `app/api/captures/index/route.ts`, `lib/captures/`. The first four checks are the same as `/api/query`'s, in the same order (caller, cross-site, `QUERY_SERVICE=1`, sign-in; the last answers `503 {"error":"unavailable","reason":"sign-in required"}`). Then:

1. A body over 1 KiB is `413`. Anything but those two keys, or a name outside the query process's rules (a lowercase hyphenated UUID and a whole number 0 to 2^32 − 1), is `400 invalid`.
2. The relay must have seen a `capture_file_finalized` event for that name on its own agent connection in this agent session (it keeps the last 256 and forgets them when it authenticates again), else `404 unknown_recording`. The path, size and SHA-256 come from that event. No agent connection: `503 unavailable`.
3. One handover at a time: `429 busy`.
4. The relay asks for `recordings` with this `recordingId`. The query service not answering, or answering without a catalog: `503 unavailable` with its reason. A name already in the catalog in any state but `failed`: `409 already_indexed` with `state`. A name whose finalized event the query service doesn't hold (it hasn't arrived on its own feed yet, or it expired or was used up by a final refusal): `409 not_announced`, since the copy would only be deleted. A file needing more than the free space: `409 would_exceed_cap {neededBytes, freeBytes}`, where `neededBytes` is twice the file (the query service makes its private copy before the inbox copy goes).
5. The copy. Refusals leave nothing in the inbox:
   - `inbox/` must be a real directory (not a symlink) with mode 1770, else `503 inbox_unusable`;
   - at most 4 recording files (and partial copies) may be waiting, else `429 too_many_pending`. A partial copy of the relay's own untouched for 10 minutes is left from a copy that never finished (a relay stopped mid-copy) and is deleted first; another account's never is;
   - `<name>.pcapng` or `<name>.pcapng.part` already there: `409 already_pending`;
   - the source is opened read-only with `O_NOFOLLOW` (so its last path component is never a symlink; the directories above it are the agent's own capture path) and without waiting on a FIFO, and and must be a regular file owned by the relay's user, else `409 source_unusable`; missing, or not the announced size: `409 source_changed`;
   - the copy goes to `<name>.pcapng.part`, created exclusively, mode 0640, group set to the inbox's, hashed as it's written; a size or hash that doesn't match the event is `409 source_changed`;
   - it's synced, then hard-linked to `<name>.pcapng`, which never replaces a file already there (`409 already_pending`), and the `.part` name is removed;
   - the HTTP caller going away stops the copy (`499 cancelled`); any other I/O error is `503 copy_failed`.
6. `202 {"status":"queued","recordingId":"<name>"}`. The query process then checks the copy against its own feed's event and imports it (below); `recordings` shows its progress.

The original capture file is never changed.

## Removing a recording (KAN-327 stage 4)

`POST /api/captures/remove` with body `{"recordingId": "<runId>-<segment>"}`, nothing else. Code: `app/api/captures/remove/route.ts`. The first checks are the handover route's, in the same order: caller, cross-site, `QUERY_SERVICE=1` (`404 query_disabled`), sign-in (`503`), a body of at most 1 KiB (`413`), and the name by the query process's rules (`400 invalid`). It then sends one `remove` command and answers:
- `202 {"status":"removing","recordingId"}` when it was queued;
- `404 unknown_recording` when the catalog has no such recording;
- `429 busy` when 16 removals are waiting;
- `503 unavailable` with the reason otherwise (the query service not installed or not running, no catalog).

The Recordings panel's Remove control asks first, then calls it.

## Capture inbox (KAN-327)

`netmon-query` indexes capture files the relay hands over. Spec: `docs/superpowers/specs/2027-01-01-capture-catalog-design.md`. Code: `capture-agent/query-service/src/catalog/`. Stage 2 built the query-process side; stage 3 the relay's handover route (above) and the read-only `recordings` query; stage 4a removal and the 72-hour expiry (below). The `packets` query is stage 4b.

- **Where:** `<root>/inbox/` (installed 1770, owner `netmon-query`, group `netmon-clients`). A file is considered only if its name is `<runId>-<segment>.pcapng`: a lowercase v4-shaped UUID and a decimal segment with no leading zero. Other names are ignored.
- **Verification:** the file is taken only if this process's own feed carried a `capture_file_finalized` event for that `runId` and `segment` (at most 256 remembered, for 72 hours). It's opened without following symlinks and must be a regular file of the announced size. It's copied, while hashing, into `query/captures/<name>.pcapng` (0600); only if the copy's size and SHA-256 match the announcement is the inbox file deleted and the copy used. Everything after that reads only the private copy.
- **No announcement:** a file waits 10 minutes from when the process first saw it, then is deleted. It leaves no catalog row.
- **Index:** `query/packets.db`, separate from `summaries.db`. A file that isn't a readable version-1 index is moved aside as `packets.db.unknown-<ms>` and rebuilt; verified recordings are carried over as `reindexing` and imported again from their private copies, and recordings being removed as `deleting`, so the removal finishes. A set-aside file is deleted 72 hours after it was moved, or at once while any removal or expiry is under way (an unreadable file can't be purged per recording).
- **Removal and expiry:** a recording is removed when the operator asks (the `remove` command) or 72 hours after import (`expiresAtMs`), whatever its state. It's first marked `deleting` (committed, so a restart carries on), then its frames go 10,000 at a time, at most 250 ms of work per pass so imports keep moving, then its other rows, its private copy and any inbox copy under its name, and last its catalog row. Freed pages are returned to the disk (`incremental_vacuum`, checked every pass, so a vacuum cut short by a crash finishes after the restart), so `usedBytes` falls. An import of a recording being removed stops at its next batch. Its finalized event is dropped too, so the same file can't be handed over again. A copy that can't be deleted leaves the row `deleting` with reason `copy_not_removed` and is retried every pass. Deleting rows doesn't securely erase them from an SSD, and the operator's original file is never touched.
- **Limits:** batches of 5,000 frames or 32 MiB, one transaction each, with a checkpoint; at most 5 million frames per recording (more is indexed as `partial`, reason `frame_limit`). The shared cap (`capBytes`) counts both databases with their WAL and SHM files, the inbox and `query/captures/`; an import that would pass it pauses (`paused`, reason `cap`) and resumes when room frees.
- **What is stored:** link, network and transport headers, flow keys, block offsets into the private copy, and times. No payload bytes, and no custom options or comments from the file.

Catalog states: `importing`, `paused`, `reindexing`, `indexed`, `partial`, `failed`, `deleting`. A `failed` recording's reason is one of:

| Reason | Meaning |
|---|---|
| `source_mismatch` | the inbox file's size or SHA-256 isn't what the feed announced (a later correct copy may still be taken) |
| `not_a_regular_file` | the inbox entry is a symlink, directory or other non-file |
| `copy_missing` | the private copy disappeared before or during import |
| `not_pcapng` | the file doesn't start with a pcapng Section Header Block |
| `truncated_at <offset>` | the file ends mid-block |
| `bad_block <offset> <reason>` | a block's length or contents are invalid |
| `secrets_block <offset>` | the file holds a Decryption Secrets Block |
| `too_many_sections <offset>` / `too_many_interfaces <offset>` | more than 16 sections or 4,096 interfaces |
| `unsupported_block <offset> <type>` | a block type the importer doesn't know (refused, not skipped) |
| `unsupported_section <offset>` | a section of an unsupported pcapng version |
| `unsupported_link_type <offset> <type>` | an interface whose link type the parser doesn't decode |
| `io_error <offset> <message>` (preflight) or `io_error <kind>` (import) | reading the copy failed |

