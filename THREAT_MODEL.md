# Threat Model

Stub: headings only. The current security posture is in `docs/security.md`; hardening decisions and TODOs are in `docs/ADR-hardening.md`.

## Scope

## Assets

## Trust Boundaries

### Analytics query service (KAN-326, planned, not built yet)

The query process runs under its own account (`_netmon-query` on macOS, `netmon-query` on Linux). It reads the agent feed through a read-only credential with an event allowlist, and it serves only the relay, over a Unix socket that checks the caller's UID. It can't read the control token, TLS keys, decrypted payloads or the operator's home directory.

Threats, mitigations and what's left over are in `docs/superpowers/specs/2026-12-14-analytics-architecture-baseline-design.md` ("Threat model for this boundary").

## Entry Points

## Threats

## Mitigations

## Residual Risks

## Open Questions
