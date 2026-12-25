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

## Entry Points

## Threats

## Mitigations

## Residual Risks

## Open Questions
