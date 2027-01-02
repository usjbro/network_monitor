# Threat Model

Stub: headings only. The current security posture is in `docs/security.md`; hardening decisions and TODOs are in `docs/ADR-hardening.md`.

## Scope

## Assets

## Trust Boundaries

### Analytics query service (Linux: KAN-447 stage 4; macOS: stage 5)

The query process runs under its own account (`_netmon-query` on macOS, `netmon-query` on Linux). It reads the agent feed through a read-only credential with an event allowlist, and it serves only the relay, over a Unix socket that checks the caller's UID. It can't read the control token, TLS keys, decrypted payloads or the operator's home directory.

**The agent's port while the agent is down (KAN-448).** Any local program can listen on `127.0.0.1:9990` when the agent isn't running. The feed handshake means such a program can't pose as the agent. The agent proves it holds the feed token before the query process proves it, so the program can't learn the token or a reusable proof, and nothing it sends is stored as history. Left over: the program can still deny service while it holds the port, and a program running as the agent's own user can read the token. The relay's control connection still sends its token in the clear on loopback, so a program holding the port can capture it there. That token is stale once the agent restarts with a new one. A follow-up gives the control connection the same handshake.

The baseline's table for this boundary (`docs/superpowers/specs/2026-12-14-analytics-architecture-baseline-design.md`, "Threat model for this boundary"), with what covers each row today. "Boundary probe" means a check in `capture-agent/query-service/packaging/linux/tests/boundary.sh` or `packaging/macos/tests/boundary.sh`, which CI runs against the installed service on every PR (Linux on ubuntu-latest, macOS on macos-latest).

| Threat | Mitigation | Residual | Status |
|---|---|---|---|
| The query process is compromised, for example through a malformed recording or event | Separate account, sandbox, read-only feed credential, no access to the control token or the user's files, Rust with no new `unsafe`, and a fuzz target for the importer and event decoder | The attacker can read indexed summaries and imported packets | Linux: account and systemd sandbox (stage 4). macOS: hidden account and a deny-by-default `sandbox-exec` profile (stage 5), with probes `service-is-sandboxed`, `no-outside-root`, `no-network` and `no-loopback-other-port` too. Boundary probes `no-control-token`, `no-home`, `no-tls-key`, `no-capture-device`, `feed-control-line-closes`. Fuzz targets `query_request` and `query_feed_event` (stage 3). The importer is KAN-327 |
| A local process impersonates the relay to the query process | The peer-UID check on the Unix socket | Another process running as the user's UID passes the check, as it already can with the agent | Built (stage 3). Boundary probes `relay-uid-answered` and `wrong-uid-refused` |
| A local process impersonates the agent to the query process (KAN-448) | The feed handshake: the agent proves it holds the feed token before the query process proves it | Another process running as the agent's UID can read the token | Built (#445). `an_impostor_on_the_agent_port_feeds_nothing_and_is_reported` |
| Queries are used to starve the agent | The query process is a separate feed client with the agent's existing per-client limits (KAN-314). A slow client is skipped, never waited for | — | Built (stages 1–2) |
| Packet bytes kept longer than chosen | Recording is opt-in, indexing is per recording, deletion is paired, and there is a 72-hour limit | Recordings the operator keeps themselves are their responsibility | Not yet: packet indexing is KAN-327 |
| Disk theft | Disk encryption, with the installer warning when it is off | With encryption off, data on disk is in the clear | Linux: the installer warns when LUKS isn't detected (stage 4). macOS: it warns when FileVault is off (stage 5) |
| Gaps in history hidden | Coverage is in every answer, and drops are recorded | — | Built (stage 3) |
| Decrypted TLS payload stored | `decrypted_payload` isn't on the feed credential's allowlist, so the query process never receives it | — | Built (stage 1): the allowlist test |

### Capture handover (KAN-327 stage 3)

The relay, running as the operator, copies a capture file the agent finalized into `inbox/` (`netmon-query:netmon-clients`, 1770) for the query process to index (`docs/query-protocol.md`, "Handing a recording over"). The browser names the recording by `runId` and `segment` only.

| Threat | Mitigation | Residual | Status |
|---|---|---|---|
| The relay is tricked into copying an arbitrary file | The route takes no path: it copies only a path from a `capture_file_finalized` event on its own authenticated agent connection in this agent session. The source is opened with `O_NOFOLLOW` (the file itself is never a symlink; the directories above it come from the agent's own path) and `O_NONBLOCK`, and must be a regular file owned by the relay's user, with the announced size and SHA-256 | A compromised relay can read the user's files anyway (baseline residual) | Built. `lib/__tests__/capture-handover.test.ts`, `captures-index-route.test.ts` |
| The copy is written somewhere else, or over another file | The destination is always `inbox/<name>.pcapng`, with a checked name; `inbox/` must be a real directory with mode 1770; the partial copy is created with `O_EXCL` and `O_NOFOLLOW`; the final name is a hard link, which never replaces an existing file | — | Built |
| A changed or swapped file is indexed | The relay checks size and SHA-256 while copying; the query process checks them again against its own feed's event and imports only its private copy | — | Built (stages 2 and 3) |
| Another member of `netmon-clients` races the inbox | Only the operator's own account and the service account are members. A file dropped first under a recording's name is refused by the query process (`source_mismatch`), and a correct copy still imports; the relay answers `already_pending` | A process running as the operator can delay a handover (availability only; it can already read the original file). Accepted by James (plan decision D) | Accepted |
| Handovers fill the disk | At most 4 files waiting; a file needing more than the free space under the shared cap (twice its size) is refused before copying | The inbox can be filled by a process running as the operator; the query process's cap counts it (fails closed) | Built |

### Capture removal and expiry (KAN-327 stage 4a)

The relay's `POST /api/captures/remove` sends the query process its only state-changing request, a `remove` command (`docs/query-protocol.md`, "Removing a recording").

| Threat | Mitigation | Residual | Status |
|---|---|---|---|
| The read-only query path is used to change state | Commands are a separate `command` line, never a query kind. `/api/query` and the relay's validator refuse them (shared fixture cases), and only the remove route sends one | — | Built. `tests/catalog_delete.rs`, `captures-remove-route.test.ts`, fuzz `query_request` |
| An unauthenticated local process removes recordings | The route needs a signed-in caller (`disabled` is refused by the relay and again by the query process) and passes the cross-site check; it takes a recording name only, never a path | A signed-in caller can remove any recording (it can only shorten retention; the original file is untouched) | Built |
| Packet data is kept longer than chosen | Removal and the 72-hour expiry delete the rows, the private copy and any inbox copy together, behind a committed `deleting` tombstone that a restart or a rebuild carries on; set-aside databases go at 72 hours or during any removal; a file that can't be deleted is reported and retried | SSD remanence; the operator's own original file | Built |
| A removed recording is imported again | Removal drops its finalized event, so a later copy under the name is never taken; an import in progress stops at its next batch | — | Built |

## Entry Points

## Threats

## Mitigations

## Residual Risks

## Open Questions
