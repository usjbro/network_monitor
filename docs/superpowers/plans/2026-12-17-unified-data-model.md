# Unified Observability Data Model (KAN-210) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Put the canonical data model in one Rust module, one TypeScript module and one reference doc, and change no wire byte while doing it.

**Architecture:** Move `Subject`, `EvidenceRef`/`EvidenceKind` (from `security::model`) and `Completeness` (from `measurement::stats`) into a new `capture_agent::model` module, and re-export them from the old paths. Add the new value types (`DeviceKey`, `AddressLink`, `RetentionClass`) and the canonical-form helpers. Mirror them in `lib/model.ts`. Shared JSON fixtures under `capture-agent/tests/fixtures/model/` keep the two sides in agreement. `docs/data-model.md` holds the model and the event table.

**Tech Stack:** Rust (serde, std `IpAddr`), TypeScript, vitest. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-16-unified-data-model-design.md` (approved by James in chat, 2026-12-17).

## Global Constraints

- No wire change. Every existing fixture test (security-wire, scan-wire, measurement) passes unchanged, and no file under those fixture directories is edited.
- No new dependency (Cargo or npm).
- Rust and TypeScript change in the same PR.
- Retention classes are fixed at today's values: `live`, `short` (3 days), `summary` (72 hours), `recording`. No cap or period changes (Standing Rule 7).
- No behaviour change: nothing new is sent and nothing is stored differently. Existing producers are not switched to the canonical helpers in this PR.
- Canonical MAC: lowercase and colon-separated. Canonical IP: Rust `IpAddr` display after `to_canonical()`. Transport: `tcp` | `udp`.
- `macRandomized` is true when `first_octet & 0x02 != 0`. It never changes which key is chosen.
- Unknown is never `null` or zero. The only `null`s are the measurement `startedAtMs`, `deadlineAtMs` and `endedAtMs` already on the wire.

## Review Focus

1. **Odd MAC spellings** (`AA-BB-CC-DD-EE-FF`, mixed case, `aabb.ccdd.eeff`, 5 or 7 octets, one-digit octets). Hyphen and colon forms canonicalise. Every other form returns none and is never half-normalised. Pinned by `canonical_forms.json` (Task 2) on both sides.
2. **IPv6 spellings** (uppercase, uncompressed, `::ffff:192.0.2.1`, zone ids `fe80::1%en0`, IPv4 with leading zeros `01.2.3.4`). Rust and TypeScript must give the same answer for every one of them, or the same device gets two keys depending on which side computed it. Pinned by the shared fixture (Task 2, Task 3).
3. **A MAC is present but invalid, and the IP is valid.** The key falls back to `{ip, interfaceEpoch}`. It never becomes an empty-MAC key. Test in Task 2 and Task 3.
4. **Same IP in two interface epochs.** The keys are unequal. Test in Task 2 and Task 3.
5. **`AddressLink` with `firstSeenMs > lastSeenMs`, or an invalid IP or MAC.** Construction refuses it. Test in Task 2.

---

### Task 1: Move the shared types into `capture_agent::model`

A pure move. The existing fixture tests are the proof.

**Files:**
- Create: `capture-agent/src/model/mod.rs`, `subject.rs`, `evidence.rs`, `provenance.rs`, `retention.rs`
- Modify: `capture-agent/src/lib.rs` (add `pub mod model;`)
- Modify: `capture-agent/src/security/model.rs`. Delete `EvidenceKind`, its `impl`, `EvidenceRef` and `Subject`, and add `pub use crate::model::{EvidenceKind, EvidenceRef, Subject};`.
- Modify: `capture-agent/src/measurement/stats.rs`. Delete `Completeness` and add `pub use crate::model::Completeness;`.
- Modify: `capture-agent/src/measurement/store.rs`, `capture-agent/src/scan/store.rs`, `capture-agent/src/scan/audit.rs`, `capture-agent/src/security/store.rs`. Add a `RETENTION` constant to each.

**Interfaces:**
- Produces: `capture_agent::model::{Subject, EvidenceRef, EvidenceKind, Completeness, RetentionClass}`, with their serde attributes byte-for-byte as today. `EvidenceKind::is_passive` and `is_non_behavioural` become `pub(crate)`.
- Produces: `pub enum RetentionClass { Live, Short, Summary, Recording }`, with `Serialize` and `rename_all = "snake_case"`.
- Produces: `pub const RETENTION: RetentionClass` in each store named above: `Live` for the measurement store; `Short` for the scan store, the scan audit log and the security store.

- [ ] **Step 1: Write the failing test** `model::retention::tests::store_classes`. It asserts `measurement::store::RETENTION == RetentionClass::Live`, `scan::store::RETENTION == RetentionClass::Short`, `scan::audit::RETENTION == RetentionClass::Short` and `security::store::RETENTION == RetentionClass::Short`. It also asserts that `serde_json::to_string(&RetentionClass::Summary)` is `"\"summary\""`.
- [ ] **Step 2: Run it.** `cd capture-agent && cargo test --locked --lib model::` should fail to compile because `model` doesn't exist.
- [ ] **Step 3: Move the types and add `RetentionClass` and the constants.** Leave the doc comments on the moved types and add a pointer to `docs/data-model.md`. Callers keep their `security::model::…` and `stats::Completeness` paths through the re-exports.
- [ ] **Step 4: Run the full Rust suite.** Run `cargo test --locked`, `cargo clippy --all-targets --locked -- -D warnings` and `cargo fmt --check`. All existing tests pass, including the `wire.rs` security-wire and scan-wire fixture tests. Then run `git diff --stat -- capture-agent/tests/fixtures`. It should print nothing.
- [ ] **Step 5: Commit** `KAN-210: shared model module (Subject, EvidenceRef, Completeness moved; retention classes)`.

### Task 2: Canonical forms, device keys and address links (Rust), with shared fixtures

**Files:**
- Modify: `capture-agent/src/model/subject.rs`
- Create: `capture-agent/tests/fixtures/model/canonical_forms.json`, `device_keys.json`, `address_link.json`
- Test: `#[cfg(test)] mod tests` in `subject.rs`, reading the fixtures with `include_str!`

**Interfaces:**
- Consumes: the `model` module from Task 1.
- Produces:
  - `pub fn canonical_mac(s: &str) -> Option<String>`: exactly 6 octets of 2 hex digits, with all separators `:` or all `-`; returns lowercase with colons.
  - `pub fn canonical_ip(s: &str) -> Option<String>`: `s.parse::<IpAddr>().ok().map(|ip| ip.to_canonical().to_string())`.
  - `pub fn mac_randomized(canonical_mac: &str) -> bool`.
  - `pub enum DeviceKey { Mac { mac: String, mac_randomized: bool }, Ip { ip: String, interface_epoch: u64 } }`. It serializes untagged and camelCase, as `{"mac":"…"}` (plus `"macRandomized":true` only when true) or `{"ip":"…","interfaceEpoch":N}`. Derives `Clone, PartialEq, Eq, Hash, Serialize, Deserialize`.
  - `pub fn device_key(ip: Option<&str>, mac: Option<&str>, interface_epoch: u64) -> Option<DeviceKey>`: the canonical MAC if valid, otherwise the canonical IP with the epoch, otherwise `None`.
  - `pub enum LinkSource { Arp, Ndp, Dhcp, Frame, Scan }`, snake_case.
  - `pub struct AddressLink { ip, mac, interface: String, interface_epoch: u64, first_seen_ms: u64, last_seen_ms: u64, source: LinkSource }`, camelCase. `AddressLink::new(ip: &str, mac: &str, interface: &str, interface_epoch: u64, first_seen_ms: u64, last_seen_ms: u64, source: LinkSource) -> Option<AddressLink>` canonicalises both addresses. It returns `None` on an invalid address or when `first_seen_ms > last_seen_ms`.
- Fixture formats (the TypeScript tests in Task 3 read the same files):
  - `canonical_forms.json`: `[{"kind":"mac"|"ip","input":"…","expected":"…"|null}]`.
  - `device_keys.json`: `[{"ip":…|null,"mac":…|null,"interfaceEpoch":N,"expected":<DeviceKey JSON>|null}]`.
  - `address_link.json`: one link, exactly the spec's example.

- [ ] **Step 1: Write the fixtures.** `canonical_forms.json` covers at least:
  - MAC `AA:BB:CC:DD:EE:FF` → `aa:bb:cc:dd:ee:ff`;
  - `aa-bb-cc-dd-ee-ff` → same;
  - `aa:bb-cc:dd:ee:ff` → null (mixed separators);
  - `aabb.ccdd.eeff`, `a:b:c:d:e:f`, `aa:bb:cc:dd:ee` and `aa:bb:cc:dd:ee:ff:00` → null;
  - IP `192.0.2.1` → same; `2001:DB8:0:0:0:0:0:1` → `2001:db8::1`; `::ffff:192.0.2.1` → `192.0.2.1`; `2001:db8:0:1:0:0:0:1` → `2001:db8:0:1::1`;
  - `fe80::1%en0`, `01.2.3.4`, `256.1.1.1` and `""` → null.

  `device_keys.json` covers:
  - MAC and IP both valid → MAC key;
  - `02:00:00:00:00:01` → `macRandomized: true`;
  - invalid MAC with a valid IP → IP key;
  - IP only at epoch 3 → `{"ip":…,"interfaceEpoch":3}`;
  - both invalid → null.
- [ ] **Step 2: Write the failing tests:**
  - `canonical_forms_fixture`: each case, using `canonical_mac` or `canonical_ip`, equals `expected`.
  - `device_keys_fixture`: each case's `device_key(...)`, serialized, equals `expected`.
  - `same_ip_different_epoch_differs`.
  - `address_link_fixture_round_trips`: `AddressLink::new(...)` from the fixture's values serializes to the fixture byte-for-byte after normalising whitespace through `serde_json::Value`. It also checks that uppercase inputs give the same link.
  - `address_link_rejects`: `first > last`, a bad IP and a bad MAC each give `None`.
- [ ] **Step 3: Run** `cargo test --locked --lib model::subject`. It fails because the functions aren't defined.
- [ ] **Step 4: Implement the interfaces above** in `subject.rs`, and re-export them from `model/mod.rs`.
- [ ] **Step 5: Run** `cargo test --locked`, then clippy and fmt as in Task 1. Everything passes.
- [ ] **Step 6: Commit** `KAN-210: canonical forms, device keys and address links, with shared fixtures`.

### Task 3: `lib/model.ts`

**Files:**
- Create: `lib/model.ts`, `lib/__tests__/model.test.ts`
- Modify: `lib/types.ts` lines 921–938. `SECURITY_EVIDENCE_KINDS`, `SecuritySubject` and `SecurityEvidence` become re-exports of `EVIDENCE_KINDS`, `Subject` and `EvidenceRef`, so `lib/agent-mapping.ts` doesn't change.

**Interfaces:**
- Consumes: the fixture formats from Task 2.
- Produces, from `lib/model.ts` (which imports nothing from `./types`, to avoid a cycle):
  - `Subject` and `EvidenceRef`, identical to today's `SecuritySubject` and `SecurityEvidence`.
  - `EVIDENCE_KINDS`.
  - `COMPLETENESS = ['complete','partial','insufficient_samples'] as const`, and `Completeness`.
  - `RETENTION_CLASSES = ['live','short','summary','recording'] as const`, and `RetentionClass`.
  - `ADDRESS_LINK_SOURCES = ['arp','ndp','dhcp','frame','scan'] as const`.
  - `DeviceKey = { mac: string; macRandomized?: true } | { ip: string; interfaceEpoch: number }`.
  - `AddressLink`.
  - `canonicalMac(s: string): string | null`, `canonicalIp(s: string): string | null`, `isMacRandomized(mac: string): boolean` and `deviceKey(ip: string | null, mac: string | null, interfaceEpoch: number): DeviceKey | null`.
- `canonicalIp` is hand-written, since there's no dependency to lean on:
  - Strict dotted IPv4 (four decimal octets 0–255, no leading zeros, as Rust's parser).
  - IPv6 with an optional embedded IPv4 tail. Reject zone ids.
  - Render as RFC 5952 (lowercase, no leading zeros, compress the longest run of two or more zero groups, leftmost on a tie).
  - `::ffff:a.b.c.d` and `::ffff:XXXX:XXXX` → dotted IPv4.

  The shared fixture decides any disagreement with Rust.

- [ ] **Step 1: Write the failing tests** in `model.test.ts`. They read `capture-agent/tests/fixtures/model/*.json` by the path pattern `security-mapping.test.ts` uses:
  - every `canonical_forms.json` case;
  - every `device_keys.json` case (compare with `toEqual`);
  - same IP at a different epoch is unequal;
  - `ADDRESS_LINK_SOURCES` contains the fixture link's `source`;
  - `SECURITY_EVIDENCE_KINDS === EVIDENCE_KINDS` (same array, re-exported).
- [ ] **Step 2: Run** `npx vitest run lib/__tests__/model.test.ts`. It fails because the module isn't found.
- [ ] **Step 3: Implement `lib/model.ts`** and switch the `lib/types.ts` definitions to re-exports.
- [ ] **Step 4: Run** `npx vitest run && ./node_modules/.bin/tsc --noEmit && npm run lint`. Everything passes, including `security-mapping.test.ts` and `scan-mapping.test.ts` unchanged.
- [ ] **Step 5: Commit** `KAN-210: lib/model.ts mirrors the shared model`.

### Task 4: `docs/data-model.md` and pointers

**Files:**
- Create: `docs/data-model.md`
- Modify:
  - `docs/wire-protocol.md`: one line under "Adding a new field or event type". A new event follows `docs/data-model.md` and adds its row to the event table there.
  - `CLAUDE.md` and `AGENTS.md`: a §3 row, "Canonical data model, event-to-model table | `docs/data-model.md` | exists". Don't touch the Standing Rules block.
  - (The spec's status line was already set to approved with the plan.)

- [ ] **Step 1: Write `docs/data-model.md`** from the spec's "The model" and "Existing events mapped onto the model" sections. Add:
  - the ID prefix registry (`ms-`, `sj-`, `sf-`, `pkt-`);
  - the three allowed `null` fields;
  - the retention classes with each store's `RETENTION` constant;
  - the Rust and TypeScript locations of each type.
- [ ] **Step 2: Run** `node .github/scripts/check-agent-docs-sync.mjs` (passes) and `git diff origin/main -- . ':!*.md' | grep -nE '0\.0\.0\.0|\[::\]|-H +0'` (prints nothing).
- [ ] **Step 3: Commit** `KAN-210: docs/data-model.md, the living reference`.

### Finish

- [ ] Run every CLAUDE.md §4 web and Rust check from a clean tree. Record the results in `.ai/TEST_STATUS.md`.
- [ ] Get a fresh whole-branch review, then run `/code-review`. Then follow the runbook's per-issue cycle from step 5 (PR, the KAN-210 Jira comment and In Review, the review loop).
