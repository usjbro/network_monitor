# Capture Catalog Stage 3: Relay Handover and Recordings UI (KAN-327) — Plan

Spec: `docs/superpowers/specs/2027-01-01-capture-catalog-design.md` (sections 2, 6 and 7; decisions 2, 5 and 6). Stage 2 (#453) built the query side: `netmon-query` takes a file from `inbox/` only if its own feed announced it, into a private copy whose size and SHA-256 match.

**Status:** approved by James (decisions A–D as recommended), 2027-01-01.

**This stage delivers:** the relay's handover route, a minimal Recordings panel (an "Index" control for this session's finalized capture files, and the catalog list), and, if decision A is approved, a read-only `recordings` query.

**Not in this stage:** Remove, the 72-hour expiry, the `packets` queries, and the load test (stage 4). No new flag: everything rides on `QUERY_SERVICE=1` (decision 6).

## What exists

- The relay (`lib/agent-client.ts`) receives `capture_file_finalized` on its own agent connection, **with** the path (the feed's allowlist removes the path only for `netmon-query`). It forwards every stream event to the browser. `lib/agent-mapping.ts` already maps the event (`mapCaptureFileFinalizedEvent`, stage 1); nothing displays it yet.
- `POST /api/query` (`app/api/query/route.ts`) has the route checks to copy: caller, cross-site, the flag, then sign-in. `lib/query/client.ts` finds the root (`NETMON_QUERY_ROOT`, with each platform's default).
- `inbox/` is `netmon-query:netmon-clients` 1770. The operator (the relay's user) and, since #453, the service account are in `netmon-clients`.
- **No capture-file panel exists.** The spec assumed one. The UI shows only a "● recording" marker in the header (`HeaderBar.tsx`), and no UI control starts a capture file (`use-control.ts` has the command; nothing calls it). So the "Index" control needs a new home (decision B).

## Decisions for James

**A. Move a read-only `recordings` query into stage 3.** *(Recommended.)* The Recordings list, the per-file state next to each "Index" control, and the relay's "would exceed the cap" check all need data only `netmon-query` has: catalog rows, `capBytes`, and the bytes used. The spec lists `recordings` in stage 4. This moves only its read-only form: rows (name, state, reason, frames indexed/total, first/last time, bytes, imported/expires) plus `capBytes` and `usedBytes`. Remove, expiry and `packets` stay in stage 4. The alternative is a list of only what this relay handed over, with no import state and no cap check, which doesn't meet the spec's UI.

**B. Where the UI goes.** *(Recommended: a "Recordings" panel in the Packets tab, shown only when `QUERY_SERVICE=1`.)* It lists this session's finalized files (from the SSE stream) with an "Index" button and each file's catalog state, then the catalog list. The Packets tab is where recorded packets will be read in stage 4. The alternatives are a new top-level tab, or a popover on the header's recording marker.

**C. How the handover file gets group `netmon-clients`.** *(Recommended: the relay sets it, `fchown(fd, -1, <inbox's gid>)`, after checking `inbox/` is a real directory (not a symlink) with mode 1770.)* `inbox/` isn't setgid, so a new file would otherwise take the operator's primary group and the service couldn't read it. The alternative is making `inbox/` setgid (3770) in both installers so files inherit the group; that changes the installers and their boundary tests again.

**D. Accept that the operator's own processes can race the inbox.** `inbox/` is writable by `netmon-clients`: the operator's account and the service. A process running as the operator can drop a bad file under a recording's name first. The query process refuses it (`source_mismatch`, retryable), and a correct copy still imports. At worst the relay's copy meets `EEXIST` and the route answers `already_pending`. This is availability only, within the baseline's trust (a compromised operator account can already read the original file), so the plan accepts it and documents it.

## Design

### 1. Relay: remember finalized files (`lib/captures/finalized.ts`)

- `AgentClient` keeps the last 256 `capture_file_finalized` events of the current agent session, keyed by `<runId>-<segment>`: path, bytes, SHA-256, packets, first and last time. It's cleared when the agent connection re-authenticates (a new session). Nothing is written to disk.
- The events still go to the browser as before. The browser never sees or sends a path.

### 2. Relay: `POST /api/captures/index` (`app/api/captures/index/route.ts`)

- Body `{"runId": "<uuid>", "segment": <u32>}`, at most 1 KiB, checked strictly (the same name rules as `netmon-query`).
- Checks in the repo's order, before the body is read: caller, cross-site, `QUERY_SERVICE=1`, sign-in required. Same helpers as `/api/query`.
- Then:
  1. The name must be in this session's finalized files, else 404 `unknown_recording`.
  2. At most 4 recording files already waiting in `inbox/`, else 429 `too_many_pending`.
  3. If decision A: ask `netmon-query` for `usedBytes`/`capBytes`. A file bigger than the free space is refused with 409 `would_exceed_cap {needed, free}`. If the query service doesn't answer: 503 `unavailable`.
  4. Open the source read-only with `O_NOFOLLOW`. `fstat` it: a regular file, owned by the relay's UID, with the announced size. Else 409 `source_changed`.
  5. `lstat` `inbox/`: a directory, mode 1770, not a symlink. Else 503 `inbox_unusable`.
  6. Create `inbox/<name>.pcapng.part` with `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0640. `fchown` it to the inbox's group (decision C). Copy while hashing, reading at most the announced size + 1 bytes, then `fsync`.
  7. A size or SHA-256 mismatch deletes the `.part` and answers 409 `source_changed` (the operator changed the file after the agent closed it). `EEXIST` answers 409 `already_pending`.
  8. Rename to `<name>.pcapng` and answer 202 `{"status":"queued","recordingId":"<name>"}`.
- The copy streams in 256 KiB chunks and never holds the file in memory. A caller abort deletes the `.part`.
- One handover at a time per relay: a second concurrent call gets 429 `busy`.
- Rule 3: no new listener. The route is another Next.js API route on the loopback server.

### 3. Query service: `recordings` (decision A)

- `{"query": {"kind": "recordings"}}` answers `{status: "complete", recordings: [...], capBytes, usedBytes}`, at most 256 rows, newest first. Read through a separate read-only connection to `packets.db` (WAL allows it alongside the catalog thread's writer).
- `usedBytes` is the catalog's existing cap measure (both databases with WAL and SHM, the inbox and `query/captures/`).
- Rust request decoder and TypeScript validator change together (`lib/query/validate.ts`, `src/query/request.rs`). Documented in `docs/query-protocol.md`, fuzzed by the existing `query_request` target.

### 4. UI: the Recordings panel (decision B)

- `lib/datalayer`: a `finalizedFiles` slice fed by the mapped SSE event (the last 64 of this session). A `recordings` slice is polled through `/api/query` every 5 s, only while the panel is on screen and the relay answers (a 404 from the route means `QUERY_SERVICE` is off, so the panel hides itself).
- The panel lists:
  - each finalized file: name, size, packets, reason, and an "Index" button. It shows queued, importing (frames indexed of total), paused (cap), indexed, partial or failed with the reason, from the catalog row with that name.
  - the catalog list: state, time span, frames, bytes, expires.
- Errors from the route show inline with the file (for example "would exceed the cap: needs 180 MB, 95 MB free").

## Tasks

1. **Finalized registry** in the relay, with unit tests: bounded, cleared on a new session, and path never sent to the browser.
2. **`recordings` query** (if A): the Rust decoder, answer and read connection; the TS validator; tests on both sides; docs; the fuzz target still passes.
3. **Handover route:** the checks, the copy and every error, with tests against a temporary root:
   - a symlink source, a non-regular source, another owner's file, a size change, a content change (hash mismatch);
   - `EEXIST`, too many pending, over the cap, an inbox that's a symlink or has the wrong mode;
   - an abort mid-copy (the `.part` is deleted), and the 0640 mode and inbox group on success.
4. **End to end** (Rust integration test, as the stage 2 tests do): the real agent writes a capture file with the feed on; the relay's copy logic hands it over; the real `netmon-query` imports it, and `recordings` shows it `indexed` with the right frame count. Runs in CI's Rust job (it needs 127.0.0.1:9990).
5. **UI:** slices, the panel, and Vitest tests for the state display and the error text. Playwright: the panel hidden with the flag off, and shown with a fake finalized event and a stubbed route.
6. **Docs:** `docs/query-protocol.md` (the route and `recordings`), the spec's As built, `docs/feature-flags.md` (`QUERY_SERVICE` now also gates the handover), `THREAT_MODEL.md` (the handover boundary and decision D).

## Acceptance (this stage)

- A capture file the agent finalized can be indexed from the UI, and its state shows through to `indexed`, with no path ever crossing the browser boundary.
- The relay refuses, with a specific reason, anything not announced in this session, changed since it was closed, over the cap, or already pending, and never follows a symlink or writes outside `inbox/`.
- With `QUERY_SERVICE` unset, nothing new is served or shown.
- Web checks (Vitest, tsc, lint, Playwright, including the relay-auth suite, since this adds an API route) and Rust checks pass. The bind grep stays empty.
