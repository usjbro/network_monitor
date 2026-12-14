# Product Definition and Security Findings — Design Spec

**Status:** Approved by James in chat, 2026-12-14. This is spec 1 of the security-monitoring series. James chose to write one spec per gap, in this order:

1. this spec;
2. passive security detectors;
3. threat-intelligence feeds;
4. passive vulnerability correlation;
5. outside log ingestion.

**Context:**
- An external "continuous monitoring / NDR" proposal was reviewed on 2026-12-14.
- James confirmed the intent: device scanning and monitoring that identifies operational and security problems on a home LAN, in a datacenter or on a corporate network. It is **not** penetration testing.
- Active scanning (epic KAN-400, `2026-12-13-active-scanning-design.md`) stays.

## Product definition

These words go into `docs/architecture.md` ("Overview") and `README.md`:

> Network Monitor continuously monitors networks — a home LAN, a datacenter or a corporate network — actively and passively. It finds devices and services and surfaces operational and security problems, each backed by evidence, a stated confidence and its visibility limits.
>
> **Active** means device discovery and port/service checks within an operator-approved policy (active scanning), plus connectivity and performance measurements.
>
> **Network Monitor never** exploits a weakness, attempts credentials, sends vulnerability probes, manipulates application input, or blocks traffic or devices on its own.

Every later spec and issue in this series is checked against this definition.

## Two kinds of finding

**Expert Info findings are unchanged.** These are the existing `finding` events: `retransmission`, `connection-reset`, `malformed-frame` and `unanswered-request`. They keep their rule: "an annotated observation, never a verdict" (`docs/wire-protocol.md`, `finding`). No code or wording changes.

**Security findings are new.** A `security_finding` event is a separate wire event with its own rules, produced only by security detectors:
- spec 2's passive detectors;
- KAN-295's detectors (KAN-298, KAN-302, KAN-303 and others);
- spec 4's vulnerability correlation;
- active-scan results (KAN-400) where they show a weakness.

### Grades

| Grade | Meaning | Minimum evidence |
|---|---|---|
| `observed_weakness` | Direct evidence of an insecure setting or practice, e.g. TLS 1.0 negotiated or a plaintext login seen | One decoded observation that shows it |
| `potential_vulnerability` | Observations match a published advisory | A version observation plus a matching advisory. Never "confirmed": backports and misleading banners stay possible. |
| `suspicious_activity` | Behaviour departs from the device's baseline or expected protocol behaviour | A detector result with its baseline or rule reference |
| `suspected_exploitation` | Activity consistent with a known exploitation technique | **At least two independent evidence sources.** Different detectors, or one detector plus a log line or scan result. |
| `evidence_of_compromise` | Corroborated unauthorized activity | Corroboration that doesn't rest on a single heuristic. At least two independent sources, at least one of which is not behavioural. |
| `unknown` | Not enough visibility to grade | Used when evidence exists but the visibility gaps stop a grade |

**Rules:**
- No grade comes from a version string alone.
- A detector that can't meet a grade's minimum emits the next grade down, or `unknown`.
- Summaries say what was observed and why it maps to the grade. Words like "malicious" are only allowed in `suspected_exploitation` and `evidence_of_compromise`, and only with the evidence attached.

### Fields

```json
{
  "type": "security_finding",
  "finding": {
    "id": "sf-<epoch_ms>-<seq>",
    "schemaVersion": 1,
    "grade": "observed_weakness",
    "code": "tls-deprecated-version",
    "detector": { "id": "tls-version", "version": "1" },
    "subjects": [{ "kind": "device", "ip": "192.168.1.20", "mac": "aa:bb:cc:dd:ee:ff" }],
    "evidence": [{ "kind": "frame", "id": "pkt-…" }, { "kind": "flow", "id": "…" }],
    "confidence": { "level": "high", "reason": "ServerHello negotiated TLS 1.0" },
    "visibilityGaps": ["capture_drops"],
    "summary": "TLS 1.0 negotiated by 192.168.1.20:443",
    "firstSeen": "<epoch_ms>",
    "lastSeen": "<epoch_ms>",
    "occurrences": 3,
    "state": "open"
  }
}
```

- **`code`** comes from a closed set that can only grow (additive-only), like Expert Info codes. Each spec that adds a detector registers its codes in `docs/wire-protocol.md`.
- **`subjects`** uses kinds `device`, `flow`, `service` (ip, port, transport) and `external` (a remote address or name).
- **`evidence`** uses kinds `frame`, `flow`, `scan_result` (KAN-400), `log` (spec 5), `advisory` (spec 4) and `indicator` (spec 3). References must point at data the operator can open. A reference to data that has aged out is marked `expired`, never removed.
- **`confidence.level`** is `low`, `medium` or `high`. A reason is always required.
- **`visibilityGaps`** draws from a closed set:
  - `encrypted_payload`;
  - `capture_drops` (taken from `capture_stats` and KAN-354);
  - `partial_scan`;
  - `no_baseline`;
  - `single_source`;
  - `log_source_missing`.
- **De-duplication:** a repeat of the same `code` and subjects within 10 minutes updates `lastSeen` and `occurrences` instead of emitting a new finding.
- **Rate limit:** 20 findings per second per detector. Drops are counted in `delivery_status` like other stream events.

### Lifecycle

- **States:** `open`, `acknowledged`, `resolved` and `expired` (nothing seen for the retention period).
- Acknowledging and resolving are operator controls (`ack_security_finding`, `resolve_security_finding`) that require relay caller authentication (KAN-105). Resolving keeps the record.
- **Storage:** an agent-owned store at `~/.network-monitor/security/`, kept separate from the scan store, with 3-day retention (Standing Rule 7). It moves to KAN-253's persistence when that lands. Longer retention needs an approved plan.

## Constraints

- Behind `SECURITY_FINDINGS=1` (agent), off by default and registered in `docs/feature-flags.md`. With the flag off, no `security_finding` events are sent and nothing else changes.
- Rust (`wire.rs`) and TypeScript (`lib/agent-mapping.ts`, `lib/types.ts`) change together, along with `docs/wire-protocol.md`.
- The shape lines up with KAN-296's normalized telemetry and provenance. KAN-296 adopts this event as the output format for security detectors, so the two don't each invent their own.
- No simulated data in the UI (CLAUDE.md §7).

## UI (shape only)

A **Security** panel, hidden when the flag is off:
- findings grouped by grade, then by device;
- each finding opens its evidence (jump to frame or flow, scan result, log line), with its confidence reason and visibility gaps;
- Acknowledge and Resolve buttons.

KAN-306 (threat dashboard) builds on this panel rather than a separate one.

## Jira

**Filed 2026-12-14:** KAN-414 (model) blocks KAN-415 (panel). Comments were added to KAN-296, KAN-306 and KAN-242.

Two new issues under **KAN-295**, plus comments:

1. **Security finding model:** the `security_finding` wire event, grades and rules, de-duplication, rate limit, store, lifecycle controls, the flag, docs, and the product definition in `docs/architecture.md` and `README.md`.
2. **Security panel UI.**

Comments:
- KAN-296: adopt this event as the detector output format.
- KAN-306: build on the Security panel.
- KAN-242: the evidence-explainer links to `evidence[]`.

## Left to the builder

- Exact store format.
- Panel layout.
- Whether the de-duplication window becomes per-code configurable later.
