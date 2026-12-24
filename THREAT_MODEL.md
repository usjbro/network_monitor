# Threat Model

Stub: headings only. The current security posture is in `docs/security.md`; hardening decisions and TODOs are in `docs/ADR-hardening.md`.

## Scope

## Assets

## Trust Boundaries

### Analytics query service (KAN-326, planned, not built yet)

The query process runs under its own account (`_netmon-query` on macOS, `netmon-query` on Linux). It reads the agent feed through a read-only credential with an event allowlist, and it serves only the relay, over a Unix socket that checks the caller's UID. It can't read the control token, TLS keys, decrypted payloads or the operator's home directory.

**The agent's port while the agent is down (KAN-448).** Any local program can listen on `127.0.0.1:9990` when the agent isn't running. The feed handshake means such a program can't pose as the agent. The agent proves it holds the feed token before the query process proves it, so the program can't learn the token or a reusable proof, and nothing it sends is stored as history. Left over: the program can still deny service while it holds the port, and a program running as the agent's own user can read the token. The relay's control connection still sends its token in the clear on loopback, so a program holding the port can capture it there. That token is stale once the agent restarts with a new one. A follow-up gives the control connection the same handshake.

Threats, mitigations and what's left over are in `docs/superpowers/specs/2026-12-14-analytics-architecture-baseline-design.md` ("Threat model for this boundary").

## Entry Points

## Threats

## Mitigations

## Residual Risks

## Open Questions
