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

Common values:
- `range` `{fromMs, toMs}`: whole milliseconds, `fromMs < toMs`, at most 7 days.
- `key` and cursor `id`: 1–300 bytes of letters, digits, space and `. _ : / [ ] % | -`.

| Kind | Parameters | Rows |
|---|---|---|
| `series` | `source` (`endpoint`, `conversation`, `protocol`, `serviceTime`, `captureHealth`); `key` or `top` (1–100; neither for `captureHealth`); `range`; `bucketMs` (60000, 300000, 900000 or 3600000, at most 10,000 buckets) | one row per bucket per series (below) |
| `top` | `source` (`endpoint` or `conversation`), `metric` (`bytes` or `packets`), `range`, `limit` (1–100) | `{key, rxBytes, txBytes, rxPackets, txPackets}`, by rx + tx of the metric, then key |
| `findings` | `range`; optional `code` (`retransmission`, `connection-reset`, `malformed-frame`, `unanswered-request`), `severity` (`error`, `warning`, `note`, `chat`), `cursor` `{tsMs, agentStartMs, id}` | `{id, tsMs, timeSource, severity, code, frameId, flowId, agentStartMs, interfaceEpoch}`, newest first by `(tsMs, agentStartMs, id)` |
| `coverage` | `range` | none: the coverage block alone |

Series rows (`bucketMs` is the bucket's start, aligned to the bucket size from the Unix epoch):
- **Rollups:** `{bucketMs, key, rxBytes, txBytes, rxPackets, txPackets, partial, spansGap, inconsistent}`, the minute deltas summed. A flag is true if any minute in the bucket had it. With `top`, keys are ranked by rx + tx bytes over the range.
- **Protocol:** `{bucketMs, key, bytes, packets, agentStartMs}`, the cumulative snapshot at the bucket's last minute, per agent run. Take differences on the client. With `top`, keys are ranked by growth within each agent run, summed over runs (each run's counters start again from zero). Service-time `top` ranks the same way, by `answered`.
- **Service time:** `{bucketMs, key, answered, unanswered, untracked, medianUsLast1024, p95UsLast1024, minUsSinceStart, maxUsSinceStart, agentStartMs}`, the last snapshot in the bucket. Only the three counts are cumulative. The latency fields are labelled snapshots, never one bucket's latency.
- **Capture health:** `{bucketMs, ticksSeen, ticksSkipped, streamDropped, received, dropped, ifDropped, agentStartMs}`. The tick counts are summed; the capture counters are from the last minute.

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
