# Capture catalog stage 2: preflight, importer and `packets.db` — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `netmon-query` imports a capture file from `inbox/` into its own `query/packets.db`, but only a file the agent announced on the feed as finalized, with a matching size and SHA-256. Every file is checked before any row is written (bounded preflight). The import is batched, checkpointed, resumable after a crash and idempotent on restart.

**Spec:** `docs/superpowers/specs/2027-01-01-capture-catalog-design.md`, sections 2 (the query side of the handover), 3, 4 and 5 (storage and schema only), and the stage 2 row. Stage 1 (the `capture_file_finalized` event) merged in #451 and #452.

**Not in this stage:** the relay copy and the UI (stage 3); `recordings` and `packets` queries, Remove, the 72-hour expiry, summaries counting toward the shared cap, and the load test (stage 4). Until stage 3 ships nothing writes to `inbox/`, so stage 2 changes nothing for a running system except the sandbox rule in Task 7.

## Global constraints

- **Dependencies:** nothing new. The new crate uses `etherparse` and `ring`, both already in `capture-agent/Cargo.lock` at their current versions.
- **Carried over from KAN-447, unchanged:** the query crate doesn't depend on `capture_agent`: no libpcap, no capture, TLS, keylog or decryption code in the sandboxed process. (This is why Decision A below exists.)
- `#![deny(unsafe_code)]` stays; no new `unsafe`.
- Nothing listens on TCP; nothing new listens at all.
- `packets.db` and its WAL and SHM files are 0600 under `query/` (0700), like `summaries.db`.
- No payload bytes, packet comments, custom options or Decryption Secrets Block content reaches `packets.db`, its WAL, a temporary file or a log line.
- Inbox file names are only ever `<uuid>-<segment>.pcapng`, checked by a strict parser; anything else in `inbox/` is ignored, never opened.

## Decisions (approved by James, 2027-01-01: A, and B option 1)

**A. A shared crate for the pcapng reader and header parser (changes nothing approved, but it's a new crate).** The spec says the importer decodes headers "with the agent's parser through a library call". Depending on `capture_agent` would break the KAN-447 constraint above, because that library also contains the TLS, keylog and decryption modules. Instead, `pcapng.rs` and `parse.rs`, which use only `etherparse`, `ring` and `std`, move into a new workspace crate, `capture-agent/packet-core/` (`netmon_packet`). `capture_agent` re-exports them as `capture_agent::pcapng` and `capture_agent::parse`, so no agent code, test or fuzz target changes its imports. `netmon-query` depends on `netmon_packet` only. *(Recommended.)*

**B. The decoder label waits (changes approved Decision 4 in part).** The label comes from `l7.rs`, which needs JA3, TCP reassembly and header redaction: payload decoding that doesn't belong in the query process, by the same constraint. Options:
1. **Leave the label out of stage 2** and file it as a follow-up *(recommended)*. Everything else in the allowlist is stored. Because `packets.db` is derived (an unknown schema version rebuilds from the inbox copies), adding the column later costs one rebuild and no migration.
2. Move `l7.rs` and its dependencies into `netmon_packet` too, putting payload parsing inside the sandbox. It's fuzzed Rust, but the move takes 4,000+ lines and the redaction code.
3. A port-only label (`443/tcp` → `https`). It's cheap but often wrong, and the project rule is not to invent data.

## File map

| File | Change |
|---|---|
| `capture-agent/packet-core/{Cargo.toml,src/lib.rs}` | new crate; `src/pcapng.rs` and `src/parse.rs` moved here with `git mv` |
| `capture-agent/Cargo.toml` | workspace member; `netmon_packet` dependency |
| `capture-agent/src/lib.rs` | `pub use netmon_packet::{pcapng, parse};` |
| `capture-agent/packet-core/src/pcapng.rs` | new public `BlockScanner`: every block with its byte offset, type and body; `decode_enhanced_packet` for one EPB against the section's interfaces |
| `capture-agent/query-service/src/catalog/mod.rs` | module root |
| `…/catalog/expected.rs` | finalized events from the feed, persisted and bounded |
| `…/catalog/preflight.rs` | the bounded preflight and its specific refusals |
| `…/catalog/schema.rs` | `packets.db` schema v1, open or rebuild |
| `…/catalog/import.rs` | the importer: batches, checkpoints, resume, frame limit, cap pause |
| `…/catalog/inbox.rs` | inbox scan, name parsing, verification, the importer thread |
| `capture-agent/query-service/src/{ticks.rs,main.rs,root.rs}` | route `CaptureFileFinalized` to the catalog; start the thread; `inbox_dir()` and `packets_db_path()` |
| `capture-agent/query-service/packaging/linux/install.sh`, `macos/netmon-query.sb` | `inbox/` read-write for the service (Task 7) |
| `capture-agent/fuzz/fuzz_targets/capture_preflight.rs` | new fuzz target |
| `docs/query-protocol.md`, `docs/wire-protocol.md`, spec "As built", `CLAUDE.md` and `AGENTS.md` Project Map | docs |

### Task 1: `netmon_packet` crate (a pure move)
- [ ] `git mv` `pcapng.rs` and `parse.rs` into `packet-core/src/`; `crate::parse` becomes `crate::parse` within the new crate (unchanged); `capture_agent` re-exports both.
- [ ] `ring::digest` (the `HashingFile`) and `etherparse` move with them.
- [ ] Check: the whole workspace builds and every existing test passes with no test edited; `cargo tree -p netmon-query` shows no `pcap` crate.

### Task 2: `BlockScanner` and EPB decoding
- [ ] Tests first: it yields every block of a file the `Writer` made with correct offsets; on a truncated block it gives `truncated_at <offset>`; a bad length gives `bad_block <offset>`. The existing limits (16 MiB block, 4,096 interfaces, 16 MiB of names) apply.
- [ ] It exposes the block type; it interprets nothing but SHB, IDB, EPB and ISB.

### Task 3: Preflight
- [ ] One streaming pass, with nothing written. Refusals: `not_pcapng` (the first block isn't an SHB), `truncated_at`, `bad_block`, `secrets_block` (type `0x0000000A`), `too_many_interfaces`, `too_many_sections` (more than 16), `unsupported_block <type>` (anything except SHB, IDB, EPB, ISB, and the Simple Packet Block, which is refused too: the agent never writes one).
- [ ] Fixtures built in tests from `Writer` output plus byte edits: one for each refusal, including 4,097 interfaces.
- [ ] Preflight also counts EPBs, so the import can report "indexed N of M".

### Task 4: `packets.db` schema v1
- [ ] Tables: `meta(schemaVersion)`, `recordings(recording_id PK, run_id, segment, sha256, bytes, state, reason, frames_total, frames_indexed, checkpoint_offset, checkpoint_frame, imported_at_ms, expires_at_ms)`, `sections`, `interfaces`, `frames(recording_id, frame_ordinal, …allowlist…, PRIMARY KEY (recording_id, frame_ordinal)) WITHOUT ROWID`, indexes by time, flow key and each address (each ending in `frame_ordinal`), `expected(recording_id PK, sha256, bytes, packets, seen_at_ms)`.
- [ ] Frame columns follow the spec's section 4 allowlist exactly, minus the label (Decision B).
- [ ] An unknown or newer `schemaVersion`: the file is renamed aside to `packets.db.unknown-<ms>` and a fresh one made; recordings whose inbox copies are still there re-import (`reindexing`). Stage 4's expiry removes the renamed file. Nothing is migrated.

### Task 5: Expected files from the feed
- [ ] `ticks.rs` already routes `CaptureFileFinalized` as a stream event; the catalog takes it from there (a channel to the catalog thread, never blocking the feed task).
- [ ] Stored in `expected`, at most 256 rows (the oldest go first) and 72 hours old at most, so a restart between the agent's event and the relay's copy still works.
- [ ] The same `recording_id` with a different hash: the newer one replaces it; an inbox file already imported under the old hash is refused with `source_mismatch`.

### Task 6: Inbox scan and importer thread
- [ ] One thread, polling `inbox/` every 2 s (no new watcher dependency). It considers only regular files named `<uuid>-<segment>.pcapng` (`.part` files and anything else are ignored), opened with `O_NOFOLLOW`, at most 4 at a time.
- [ ] Verification: an `expected` row must exist, and the file's size and streamed SHA-256 must match it; otherwise it's refused (`no_finalized_event` or `source_mismatch`) and the copy deleted.
- [ ] Then preflight, then import: batches of 5,000 frames or 32 MiB, one transaction each, recording the checkpoint offset and frame; `INSERT OR IGNORE` on `(recording_id, frame_ordinal)`. It yields between batches.
- [ ] Resume: at start-up an `importing` recording resumes from its checkpoint after `PRAGMA integrity_check`; a failed check rebuilds that recording from frame 0.
- [ ] The limit: 5,000,000 frames, then `partial` (`frame_limit`), with frames indexed and frames total recorded.
- [ ] The cap: before each batch, `summaries.db + packets.db + inbox/` is measured against `capBytes`; if a batch won't fit, the import pauses at the checkpoint (`paused`, `cap`). Stage 4 adds the operator's way to free room.
- [ ] Tests: a whole-file import reconciles exactly with the file's EPB count for every replay fixture in `capture-agent/tests/fixtures/`; importing the same file twice gives identical rows; a process killed mid-import (a test child process, then `SIGKILL`) resumes to the same frame count with no duplicates; refused files leave no rows.

### Task 7: The sandbox gives `inbox/` to the service
- [ ] Linux unit: `ReadWritePaths=$root/query $root/run $root/inbox`. macOS profile: `(subpath (under-root "/inbox"))` in the read-write rule.
- [ ] Boundary probes on both platforms: the service can read and delete a file in `inbox/`; it still can't read outside the root, a user's home or the agent's control token. The render tests are updated.

### Task 8: Fuzz, docs and acceptance
- [ ] `capture_preflight` fuzz target: arbitrary bytes through `BlockScanner`, preflight and an in-memory import; no panic and no allocation beyond the limits.
- [ ] Docs: `docs/query-protocol.md` (the inbox rules, with the refusal reasons logged; the queries themselves come in stage 4), the spec's "As built" for stage 2, the Project Map in `CLAUDE.md` and `AGENTS.md` (the new crate).
- [ ] Measured and recorded in the PR: import rate and `packets.db` bytes per frame on a 1-million-frame synthetic file.

## Review focus

- Nothing in `inbox/` is trusted: the name, size and hash are checked against the query process's own feed before preflight; preflight runs before any row is written.
- No payload byte reaches `packets.db`: a test scans the database, WAL and the temp directory for a marker string from a fixture's payload.
- The Task 1 move changes no behaviour: no existing test is edited.
