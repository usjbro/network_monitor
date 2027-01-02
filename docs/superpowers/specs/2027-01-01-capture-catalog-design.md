# Capture Catalog and Packet Index (KAN-327) — Design Spec

**Status:** approved by James in chat on 2027-01-01, all seven decisions below included.

**Issue:** KAN-327, "Opt-in capture catalog and durable packet index". Blocks KAN-328 (the query planner across summaries and packets).

**Builds on:**
- the analytics baseline (KAN-326, `2026-12-14-analytics-architecture-baseline-design.md`), sections "Recordings and packet search", "Rollout and rollback" and "Threat model for this boundary";
- the KAN-125 spike (`2026-10-11-local-query-service-spike-result.md`), especially "Source grant", "Stored fields" and the import measurements;
- query service part 1 (KAN-447, `2026-12-23-query-service-part1-design.md`): the `_netmon-query` account, the sandbox, the read-only feed with its allowlist, the `inbox/` drop directory (mode 1770, group `netmon-clients`), the query socket and its limits;
- capture files (`2026-09-19-capture-files-design.md`): `start_capture_file`, `stop_capture_file`, ring rotation and the pcapng writer and reader in `capture-agent/src/pcapng.rs`.

## Why

Recording to a file works today, but a recording can only be replayed from the start. Nothing can answer "show me the packets between 14:02 and 14:05 to this host" without reading the whole file, and nothing outside the browser's live buffer can page through packets. KAN-327 gives the query service a durable, bounded index of recordings the operator chooses, so KAN-328 can plan packet queries, and later gadgets (KAN-421, KAN-423) can show packet tables and drill-downs over history.

## What the baseline already settled

These are approved (KAN-326, 2026-12-14) and this spec only fills them in:
- Recording stays opt-in and unchanged: `start_capture_file` and `stop_capture_file`, written by the agent as the user.
- Indexing is **per recording, chosen by the operator**. Only **finalized** recordings are indexed. Live tailing of a file still being written is a non-goal.
- The agent adds a `capture_file_finalized` stream event with the path, the final byte count and a SHA-256. It is on the feed credential's allowlist.
- The relay copies a finalized recording into `inbox/`. The query process imports that copy; it never reads the user's directories, and the original is never touched.
- The index stores header fields, offsets, flow keys and timestamps. Payload bytes stay in the inbox copy and are never copied into SQLite.
- Imports count against the 2 GiB cap. A recording that doesn't fit is refused with its size and the free space; summaries are never evicted to make room.
- An imported recording's index and its inbox copy are deleted together: when the operator removes it, or 72 hours after import.
- Recording indexes are **derived**: they live in their own SQLite file, and an unknown schema version is rebuilt from the inbox copy, never migrated.

## Goals, non-goals, anti-goals

**Goals:**
- Stable identities for a recording, its sections, interfaces and frames.
- An importer that is bounded, resumable after a crash, and idempotent on restart.
- Corrupt or truncated input reported explicitly, with the valid prefix kept only when the caller asks for partial coverage.
- A catalog of indexed recordings, and bounded packet queries over them.
- Paired deletion, the 72-hour limit and the 2 GiB cap enforced.

**Non-goals (separate issues, later):**
- Indexing a file while it is being written (the committed-segment manifest).
- Importing third-party captures (files this agent didn't write). The importer preflights every file anyway, but the handover accepts only files the agent announced as finalized.
- Decoded application-layer fields (HTTP, DNS names, TLS SNI) in the index. They need a reviewed redaction allowlist first (spike, "Stored fields").
- Payload or Follow Stream content from recordings.
- Queries that join summaries and packets (KAN-328 part 2).

**Anti-goals** (each would be a failure even if it worked):
- Decrypted TLS payload or key material reaches the index, the WAL, a temporary file or the inbox. Keylog files and decryption secrets blocks are refused at preflight.
- The query account can read the operator's original file or any user directory.
- Indexing a recording slows live capture.
- A recording is reported as fully indexed when part of it wasn't.
- Packet data is kept longer than the operator chose.

## Design

### 1. The `capture_file_finalized` event (agent)

The writer thread sends it after the file is closed and flushed (the point where `Writer::finish` returns), and after each ring segment rotates, once per file:

```json
{"type":"capture_file_finalized","path":"/Users/me/captures/run1_00003.pcapng",
 "runId":"<uuid>","segment":3,"bytes":104857600,"sha256":"<64 hex>",
 "packets":812345,"firstTsNs":"...","lastTsNs":"...","backpressureDrops":0,
 "reason":"rotated"}
```

- **`runId`** is a UUID made at `start_capture_file`, shared by every segment of one run. **`segment`** is the ring file number, `0` for a plain recording.
- **`sha256`** is computed incrementally by the writer as it writes (`ring::digest`, already a dependency), so finalizing costs no second read.
- **`packets`, `firstTsNs`, `lastTsNs`, `backpressureDrops`** are the writer's own counts for that file. Timestamps are decimal strings of nanoseconds, so JSON numbers never lose precision.
- **`reason`** is `stopped`, `rotated`, `autostop` or `lowDisk`.
- A file whose `finish` fails gets **no** finalized event; it gets a `capture_file_error`, as today. Only a file the writer closed cleanly can be indexed.

This is a wire change: Rust (`wire.rs`) and TypeScript (`lib/agent-mapping.ts`, `lib/types.ts`) change together, documented in `docs/wire-protocol.md`, and the event is added to the feed allowlist.

### 2. Handover (relay → inbox)

- **The operator chooses.** A new control on the existing capture-file panel, "Index this recording", appears for a finalized file when `QUERY_SERVICE=1`. For a ring run it offers each finalized segment. It calls `POST /api/captures/index` with the `runId` and `segment`, never a path.
- **The relay checks** that it saw a `capture_file_finalized` event for that `runId` and `segment` in this agent session, and takes the path, size and hash from that event.
- **The relay copies** the file into `inbox/` as `<runId>-<segment>.pcapng.part` (created 0640, group `netmon-clients`; `O_EXCL | O_NOFOLLOW`; the source opened read-only with `O_NOFOLLOW` and checked to be a regular file owned by the user with the event's size), then renames it to `<runId>-<segment>.pcapng`. It never follows a symlink, writes nowhere else, and never modifies the original.
- **The query process verifies independently.** It receives the same `capture_file_finalized` event on its own feed, so it knows the expected size and SHA-256 without trusting the relay. It imports an inbox file only if a finalized event for that name arrived on its feed, and the copy's size and SHA-256 match. A mismatch is refused, reported as `source_mismatch`, and the copy deleted.
- **Pending handovers are bounded:** at most 4 files waiting in the inbox, and the relay refuses a handover that wouldn't fit the free space under the cap (`would_exceed_cap`, with both numbers).

*(Claude's call)* The relay, not a new broker process, does the copy: it already runs as the user and is already trusted by the baseline (a compromised relay can read what the user can read). The spike's descriptor-passing broker adds a process without changing that residual risk.

### 3. Preflight and import (query process)

**Preflight**, before any row is written, bounded and streaming:
- The file must parse as pcapng from the first block: a Section Header Block first, at most 16 sections, at most 4,096 interfaces, every block length checked before allocation, at most 16 MiB per block (the existing reader's bounds).
- **Refused outright:** Decryption Secrets Blocks, and any block type the importer doesn't know (not skipped: refused, so nothing opaque can slip through). The file's own custom options and comments are ignored and never copied.
- Each failure is specific: `not_pcapng`, `truncated_at <offset>`, `bad_block <offset> <reason>`, `secrets_block`, `too_many_interfaces`, `unsupported_block <type>`.

**Import:**
- One importer at a time, in its own thread, at low priority. It reads the inbox copy sequentially with the existing `pcapng::Reader`, decodes headers with the agent's parser through a library call (no second capture agent, no duplicated protocol logic), and writes rows in batches of 5,000 packets or 32 MiB, one transaction per batch.
- **Checkpoints:** each batch's transaction also records the byte offset and frame ordinal it ended at. After a crash the importer validates the database (schema version, `PRAGMA integrity_check` on the recording's tables) and resumes from the last committed checkpoint. Rows are keyed by `(recording_id, frame_ordinal)`, so replaying a batch can't duplicate frames.
- **Limits:** at most 5 million frames per recording *(Claude's call; the spike measured about 32k packets/s import and about 160 bytes a row, so this is about 2.5 minutes and about 800 MiB)*. A larger file is imported up to the limit and marked `partial: frame_limit`, with the count indexed and the count left out.
- **Pressure:** if the cap would be exceeded mid-import, the import pauses at a committed boundary and reports `paused: cap`. It resumes only when the operator frees room.
- **Isolation from capture:** the importer works only on the inbox copy, in the query process, under its memory budget. It shares nothing with the agent, so it can't make the agent drop packets.

### 4. Identities and stored fields

Every identity carries the recording it belongs to; nothing is keyed by the five-tuple alone.

| Entity | Key | Notes |
|---|---|---|
| Recording | `recording_id`: `<runId>-<segment>` | Plus the SHA-256, byte count, import time and expiry. A different hash under the same name is refused. |
| Section | `(recording_id, section_ordinal)` | |
| Interface | `(recording_id, section_ordinal, interface_ordinal)` | Link type, snaplen, name (truncated to 256 bytes). |
| Frame | `(recording_id, frame_ordinal)` | `frame_ordinal` counts from 0 across the whole file. |

**Stored per frame** (the allowlist; anything not listed is not stored):
- timestamp (integer nanoseconds), captured length, original length, interface;
- byte offset and length of the Enhanced Packet Block in the inbox copy;
- link type, EtherType, VLAN IDs (up to 2);
- IP version, source and destination address, IP protocol, TTL or hop limit, fragment flag;
- source and destination port, TCP flags, TCP sequence and acknowledgement numbers, ICMP type and code;
- a flow key: `(recording_id, IP version, protocol, the two endpoints in a fixed order)` plus the direction of this frame;
- the agent decoder's label (`tcp`, `udp`, `dns`, `tls` and so on, from `l7.rs` detection), never decoded content.

**Never stored:** payload bytes, decoded application fields, anything from `DecryptedStore`, keylog contents, packet comments, custom options.

**Indexes:** by time, by flow key, and by each address; all end in `frame_ordinal`, so pages are stable.

### 5. Storage, cap and retention

- The packet index is its own SQLite file, `query/packets.db`, separate from the summary history (`query/summaries.db`). A rebuild of one can't touch the other.
- **The cap is shared:** summaries + packet index + inbox copies together stay under `capBytes` (2 GiB by default). The summary store's existing prune keeps working for summaries; recordings are never evicted to make room for summaries, and summaries never for recordings.
- **Deletion is paired and tombstoned.** Removing a recording first marks it `deleting` (queries then answer `gone`), then deletes its rows in batches, then deletes its inbox copy, then drops the catalog row. A crash midway resumes the deletion at start-up. Failures are reported, not hidden. Deleting rows doesn't securely erase an SSD; the docs say so, as the spike required.
- **72 hours after import**, a recording is deleted the same way. Deleting the index never touches the operator's original file.
- **Schema:** `packets.db` carries a schema version. An unknown version is rebuilt from the inbox copies, with the recordings marked `reindexing` until done.

### 6. Queries

Two new query kinds on the existing socket protocol (`docs/query-protocol.md`), with the existing limits (10,000 rows per page, 5 s deadline, 64 MiB working memory, at most 4 running and 32 queued):

- **`recordings`**: the catalog. For each: `recording_id`, run and segment, time span, frame count, state (`importing`, `indexed`, `partial`, `paused`, `failed`, `deleting`), the reason for any non-complete state, bytes on disk, import time and expiry.
- **`packets`**: frames of one recording, filtered by time range, address, port, protocol and flow key, ordered by time or by `frame_ordinal`, paged with a keyset cursor bound to the recording's hash. The answer always says whether the recording is fully indexed; a deleted or re-imported recording answers `gone`.

The relay forwards both through the existing `POST /api/query`, behind `QUERY_SERVICE=1`. No path, table name, SQL or expression is accepted from a caller. Packet detail (payload) isn't offered.

### 7. User interface

Dashboard gadgets can't show this yet: the gadget engine (KAN-421) isn't built. This issue's UI is therefore minimal and behind `QUERY_SERVICE=1`:
- the "Index this recording" control and per-recording state in the existing capture-file panel;
- a "Recordings" list (state, span, frames, expiry, Remove).

A recordings gadget and a recorded-packet table gadget are added to KAN-421's and KAN-423's acceptance instead, so this data lands in the dashboard as soon as gadgets exist.

## Flags

No new flag *(Claude's call)*: everything is behind the existing `QUERY_SERVICE=1` (relay) and `AGENT_FEED_CREDENTIAL=1` (agent), both off by default. The `capture_file_finalized` event itself is sent whenever a capture file finalizes; it's harmless without a query service, and the live UI ignores it. `docs/feature-flags.md` gets the new behaviour added to those two entries.

## Threat model additions

| Threat | Mitigation | Residual |
|---|---|---|
| A malformed or hostile pcapng attacks the importer | Bounded preflight, no opaque blocks, the existing reader's bounds, Rust with no new `unsafe`, a new fuzz target for preflight and import, all inside the sandboxed query account | The attacker can exhaust one import's budget; the import fails explicitly |
| A process substitutes a different file in the inbox | The query process checks size and SHA-256 against the event from its own feed, which the relay can't forge; `.part` files are never imported | A process running as the query account could replace the copy after the check; that account is already the trust root for the index |
| The relay is tricked into copying an arbitrary file | The relay copies only paths from `capture_file_finalized` events it saw; `O_NOFOLLOW`, regular-file, owner and size checks | A compromised relay can read the user's files anyway (baseline residual) |
| Secrets in a recording reach the index | Secrets blocks refused at preflight; payload never stored; decoded fields excluded | Packet headers themselves (addresses, ports) are sensitive and are stored, as recorded by the baseline |
| Packet data kept too long | 72-hour expiry, paired tombstoned deletion, reported failures | SSD remanence; the operator's own original file |

## Acceptance

**Fixtures:**
- The replay captures in `capture-agent/tests/fixtures/`: frame counts in the index reconcile exactly with the file's Enhanced Packet Blocks.
- A 1-million-frame recording: import rate, the cap-refusal path, paired deletion and the hash refusal.
- A file truncated mid-block, one with a bad block length, one with a Decryption Secrets Block, one with an unknown block type, one with 4,097 interfaces: each refused with its specific reason.
- A crash (the process killed) mid-import: on restart, it resumes from the checkpoint, and the final frame count equals a clean import's, with no duplicates.
- A ring run of 3 segments: each indexed on its own; a segment still being written is never offered.

**Tests that must pass:**
- The agent sends exactly one `capture_file_finalized` per closed file and per rotated segment, with a SHA-256 equal to the file's, and none when `finish` fails.
- The relay refuses a handover for a `runId`/`segment` it didn't see finalized, a symlinked source and a size mismatch.
- The query process refuses an inbox file with no matching finalized event on its feed, and a size or hash mismatch.
- Restart idempotence: importing the same file twice yields the same rows.
- Retention: expiry and Remove delete the rows and the inbox copy together; a crash midway finishes the deletion on restart.
- The cap: a recording that doesn't fit is refused with its size and the free space; summaries are never evicted for it.
- Load: live capture's drop counters and agent CPU are unchanged within 5% (KAN-258's method) while a 1-million-frame import runs.
- `packets` and `recordings` queries honour every existing limit, returning `partial` or `busy` with the reason.
- No secret reaches the index: a fixture recording with TLS traffic and an active keylog shows no payload bytes in `packets.db`, its WAL or temp files.

## Stages

Each stage is its own PR, as KAN-447 was. The plan for each goes to James with its PR.

| Stage | Delivers |
|---|---|
| 1 | `capture_file_finalized` (agent writer hash and counts, wire change in Rust and TypeScript, feed allowlist, docs) |
| 2 | Preflight, importer, checkpoints and `packets.db` in the query process, plus the fuzz target; imports from the inbox with the feed's verification |
| 3 | The relay handover route, the capture-panel control and the Recordings list |
| 4 | `recordings` and `packets` queries, paired deletion, the 72-hour expiry, the shared cap, and the load test |

## Decisions (approved by James, 2027-01-01)

1. **The stage split** above (four PRs).
2. **The relay does the copy** (no separate broker process), as in section 2.
3. **The import limit**: 5 million frames per recording, larger files imported up to the limit and marked partial.
4. **The stored-field allowlist** in section 4: headers, offsets, flow keys and the decoder's protocol label; no decoded application fields in v1.
5. **The UI scope**: a minimal control and Recordings list now, with the gadgets added to KAN-421's and KAN-423's acceptance.
6. **No new flag**: this rides on `QUERY_SERVICE=1` and `AGENT_FEED_CREDENTIAL=1`.
7. **The wire change** (`capture_file_finalized`), which CLAUDE.md asks to approve before touching the wire protocol.

## As built

*(Filled in as each stage merges.)*

**Stage 1** (#451, #452): `capture_file_finalized`, as in section 1.

**Stage 2** (query process: preflight, importer, `packets.db`). Plan: `docs/superpowers/plans/2027-01-01-capture-catalog-stage2-importer.md`. Where it differs from the design above:

- **A shared crate, not a library call into the agent** (decision A). The pcapng reader/writer and the header parser moved to `capture-agent/packet-core/` (`netmon_packet`), which both the agent and `netmon-query` use. The query process still doesn't link libpcap or any capture, TLS or decryption code (KAN-447).
- **No decoder label yet** (decision B, option 1). The stored fields are headers, flow keys, offsets and times; the l7 protocol label is KAN-618.
- **The query process imports its own copy, not the inbox file.** Security review: checking the inbox file's hash and then reading it again would let its writer swap the bytes in between. The announced file is copied, while hashing, into `query/captures/<name>.pcapng` (0600); only a copy whose size and SHA-256 match is used, and the inbox file is then deleted. The index's offsets point into the private copy. Section 5's deletion steps apply to it in place of "its inbox copy".
- **An unannounced file leaves no trace.** It waits 10 minutes from first sight (not its own modification time), then is deleted without a catalog row, so a file nobody announced can't mark a name as failed. After a `source_mismatch` the announcement is kept, so a later correct copy still imports.
- **Integrity check:** `PRAGMA quick_check` and the schema version when `packets.db` opens; an unknown or unreadable file is moved aside (`packets.db.unknown-<ms>`) and rebuilt, carrying verified recordings over as `reindexing`.
- **Resume** rescans the file from its start and skips frames below the checkpoint, so a resumed import matches a clean one exactly (tested).
- **Bounds:** at most 4,096 inbox entries read per scan (a fuller folder counts as full against the cap); announced recordings come from the remembered events (at most 256, 72 hours), 16 taken per scan.
- **Sandbox:** both installers give the service read-write access to `inbox/`; `query/captures/` sits inside `query/`. Both boundary suites probe creating, reading and deleting a file in `inbox/` as the service account.
- **Fuzzing:** `capture_preflight` runs arbitrary bytes through preflight and, when they pass, a real import into an in-memory index, asserting the indexed count equals preflight's.
- **Measured** (release build, Apple silicon, 1 million mixed frames in a 119 MiB file): 4.5 s for copy, hash, preflight and import, about 223,000 frames/s (the spike: about 32,000), and `packets.db` grows about **110 bytes a frame** (the spike: about 160), so the 5-million-frame limit is about 0.5 GiB of the 2 GiB shared cap. The first schema measured 355 bytes a frame; approved by James (2027-01-01), it was shrunk before merge: every derived row is keyed by a small integer `rec` instead of the 38-character recording name, and the per-address frame indexes were dropped (a host's frames are found through its flows: `flows_a`/`flows_b`, then `frames_flow`). No stored field was removed.
- **Cap reservation:** before each batch the importer needs room for 5,000 frames x 160 bytes x 4 (the WAL and the database both hold a batch's pages until the WAL is truncated, which it is after every batch). Measured peak per batch: about 1.15 MB against 3.2 MB reserved.

**Stage 3** (relay handover and Recordings panel). Plan: `docs/superpowers/plans/2027-01-02-capture-catalog-stage3-handover.md`, decisions A–D approved by James. Where it differs from the design above:

- **A read-only `recordings` query moved here from stage 4** (decision A): the catalog rows, `capBytes` and `usedBytes`, read through a separate read-only connection to `packets.db`. The panel, each file's state and the relay's cap check use it. Removing a recording, expiry and `packets` stay in stage 4.
- **The panel is new** (decision B): no capture-file panel existed, so a Recordings panel sits at the top of the Packets tab, shown only with `QUERY_SERVICE=1`. It lists this session's finalized files (from the feed) with an Index control, and the catalog.
- **The relay sets the copy's group** (decision C): `inbox/` isn't setgid, so the relay sets the partial copy's group to the inbox's, after checking the inbox is a real directory with mode 1770. The installers didn't change.
- **The inbox race is accepted** (decision D), as in `THREAT_MODEL.md`.
- **The cap check counts the file twice**, since the query process makes its private copy before the inbox copy goes.
- **Already indexed, or not expected:** the relay asks the query service about this one recording (`recordings` with `recordingId`, so none is missed past the list's 256) and refuses a name it holds in any state but `failed` (`already_indexed`), or whose finalized event it no longer holds (`not_announced`), since that copy would only be deleted.
- **Stale partial copies:** a relay stopped mid-copy leaves `<name>.pcapng.part`; the relay deletes its own partial copies untouched for 10 minutes before counting what's waiting.
- **No replace:** the finished copy is hard-linked into place rather than renamed, so it can never replace a file another member put under that name.
- **The browser still receives the event's path** on the live feed, as it does for the capture-file status events; only the handover route never takes one.
- **End-to-end** runs in two halves: the relay's copy against real files in a temporary inbox (Vitest), and the query process importing a copy made the same way and answering `recordings` (Rust). A browser test drives the panel against the fake agent.

**Stage 4a** (removal and expiry). Plan: `docs/superpowers/plans/2027-01-02-capture-catalog-stage4-retention.md`, decisions A–F approved by James. Where it differs from the design above:

- **Stage 4 is two PRs** (decision F): 4a removal and expiry, 4b the `packets` query and the load test.
- **Remove is a command, not a query** (decision A): a `command` line on the same socket, sent only by the relay's `POST /api/captures/remove`; `/api/query` stays read-only. Any signed-in caller may remove (decision B).
- **Deletion runs in bounded passes:** frames 10,000 at a time, at most 250 ms per pass, the catalog thread coming back every 20 ms while a deletion has more to do; then `incremental_vacuum` (the file was already `auto_vacuum=INCREMENTAL`).
- **Failed rows expire too**, so the catalog doesn't keep them forever.
- **A removed recording can't come back:** removal drops its finalized event, a rebuild carries a `deleting` row as `deleting`, and an import stops at its next batch.
- **Set-aside databases** (`packets.db.unknown-<ms>`) now expire at 72 hours, or go at once while any removal is under way.
- **The expiry shows as time left** in the panel, from the browser's clock when the catalog answered.

