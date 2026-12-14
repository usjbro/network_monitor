# Protocol Coverage: Name Every IANA Protocol and Port, Decode Through Descriptions — Design Spec

**Status:** Draft, awaiting James's approval. On 2026-12-13 James asked for every IANA IP protocol number and registered port, whether current, obsolete or vendor-specific, to be both **named** and **decoded**. He chose approach B (a protocol-description engine), then said "go with your pick" for the rest. Every call below marked *(Claude's call)* is open to correction.

**Catalog (the documentation of what is unsupported):** `docs/protocols/ip-protocol-numbers.csv` and `docs/protocols/service-names-port-numbers.csv`. Both were generated on 2026-12-13 from IANA's registries (`protocol-numbers-1.csv`, `service-names-port-numbers.csv`). Each row has a `status` column.

## Where things stand

Counts from the 2026-12-13 IANA snapshot, checked against `main` at `f7f1e29`:

| Registry | Entries | Decoded today | Length-only | Unsupported | Reserved/unassigned |
|---|---|---|---|---|---|
| IP protocol numbers | 152 rows (144 named) | 4: ICMP (1), TCP (6), UDP (17), IPv6-ICMP (58) | 4: HOPOPT (0), IPv6-Route (43), IPv6-Frag (44), IPv6-Opts (60) are walked by `etherparse` for their length; no fields | 136 | 8 (incl. 148–252 unassigned) |
| Service names and ports | 11,743 port entries (6,344 service names): 6,012 tcp, 5,618 udp, 88 sctp, 9 dccp | 4 entries: `domain` 53/tcp and 53/udp, `http` 80/tcp, `https` 443/tcp (HTTP/TLS over UDP or SCTP never reach a decoder) | — | 11,739 entries, 6,343 names | — |

1,422 of the port entries are system ports (0–1023) and 10,321 are user ports (1024–49151). For 83 entries, IANA notes unauthorized use reported. 1,076 service names have no port (SRV-only) and are out of scope (non-goal 4).

How decoding works today:

- **Lower layers:** `capture-agent/src/parse.rs` uses `etherparse`. It handles Ethernet, 802.1Q, BSD loopback and raw IP, then IPv4/IPv6. `TransportProtocol` is `Tcp | Udp | Icmp | Other`, and everything else is `Other`.
- **Application layer:** `capture-agent/src/l7.rs` `L7Info` covers HTTP/1.x requests and responses, DNS queries and responses, and TLS ClientHello (with `ja3.rs`). It detects them by content, not port, except DNS, which keys on 53. HTTP/2 is decoded only from TLS-decrypted streams (`http2.rs`, `tls_decrypt.rs`, opt-in).
- **Output:** every decoder emits `fields::Field` entries (`path`, `label`, `group`, `type`, `value`, `region`, `offset`, `len`). The packet detail tree (`components/FieldTree.tsx`), display filters (`display_filter.rs`), the IO graph (`UINT_PATHS`) and the protocol hierarchy (`protocol_hierarchy_update`) all consume those generic fields. A new protocol that emits `Field`s therefore reaches most of the UI without a new wire event.
- **Existing port names:** `well_known_protocol` in `capture-agent/src/flow.rs` labels 19 ports (KAN-144, PR #241). It's a display aid, and parsed application data takes precedence over it.
- **Static OSI table:** `lib/osi-engine.ts` lists QUIC, NetBIOS and SSL. That table is fixed reference text, not live data (CLAUDE.md §7). It must not be read as support.

### Privilege separation (spike #91)

`docs/security.md` records the 2026-09-19 decision. Capture and dissection stay in one process, and dissector breadth (KAN-22) is unblocked on two conditions:
- every new parser ships its own `cargo-fuzz` target in the same PR;
- no new `unsafe` code goes into the repo's own parsing code without explicit justification.

The engine meets them by construction: E5 generates a fuzz target per description, and every description PR must include its target. The interpreter is safe Rust with no `unsafe`. A description is data, not a new parser, but it still gets its own target, because what it adds is new paths through the interpreter.

## Intent

The operator should be able to look at any packet and see what it is and what it says. That applies equally to a historic protocol, an industrial one or a vendor's own, not just the web's three. "Other" should become rare. When something can't be decoded, the app should say why ("no public specification", "encrypted payload") rather than show nothing.

## Goals

1. **Name** every assigned IP protocol number and every registered port entry. The port name is a *registration*, not proof: traffic on 3306 is "registered to mysql", and only a successful decode says it *is* MySQL.
2. **Decode** every protocol in both registries that has a public specification. It shows as a field tree with byte ranges, display-filter paths and protocol-hierarchy nodes, like HTTP/DNS/TLS today.
3. Make decoding a protocol **data, not code**: a reviewed description file plus fixtures, interpreted by one hardened Rust engine.
4. Keep the catalog's `status` column true. CI fails if the catalog and the shipped descriptions disagree.
5. Off by default behind flags (Standing Rule 6), within resource budgets (Standing Rule 7).

## Non-goals

1. **Decrypting anything new.** Encrypted protocols (ESP payload, SSH after key exchange, QUIC protected payload, WireGuard data) get their cleartext headers decoded and nothing more. TLS decryption stays the existing per-process opt-in.
2. **Non-IANA link-layer protocols**, such as EtherTypes (ARP, LLDP, EAPOL, MPLS, PPPoE). James asked for IP protocol numbers and ports. A follow-up epic can reuse the engine, and the engine's dispatch must allow an EtherType key so that epic needs no redesign.
3. **Active probing or service fingerprinting.** Decoding stays passive and reads only captured bytes.
4. **SRV-only service names** (1,076 with no port), and dynamic ports (49152–65535). A protocol that commonly runs on dynamic ports (RTP) is found by content heuristics, not registry.
5. **Writing or replaying protocol traffic.**
6. **Hand-written decoders for everything.** That's approach A, rejected for scale. It survives only as the "needs code" track for protocols a description can't express.

## Anti-goals (failure even if it works)

- A packet-triggered crash, hang, unbounded allocation or CPU spike in the agent. The agent runs with capture privileges, and the engine reads attacker-supplied bytes for thousands of formats.
- **Mislabeling.** Calling traffic "MySQL" because it used port 3306 would be worse than "Other". A port only *suggests* a description, and the description's own validation must accept the bytes.
- Credentials or secrets in decoded fields: Telnet/FTP/POP3 passwords, SNMP communities, RADIUS attributes, TACACS+ bodies, database logins.
- Live capture falling behind (more `delivery_status` drops) because decoding got slower.
- Catalog drift: the CSV says "decoded" while nothing decodes it.

## Approaches considered

| | Approach | Trade-off | Outcome |
|---|---|---|---|
| A | Hand-written Rust decoder per protocol, in waves | Matches today's code; a few protocols a month, so never thousands | Kept only for protocols a description can't express |
| **B** | **One bounded Rust interpreter plus declarative description files** | Large up-front engine and security work; then each protocol is a reviewed data file | **Chosen by James** |
| C | Wireshark/nDPI dissectors in a sandboxed helper | Most coverage soonest; C code with a CVE history, GPLv2 licensing with no repo license yet, a new dependency | Rejected |

Naming runs first and independently. It needs only the registries and delivers value before the engine exists.

## Design

### Part 1: Naming

- **Where names resolve: the relay/UI, not the agent.** This follows KAN-144 (PR #241, `lib/mac-vendor.ts`, `lib/data/ieee-ma-l.json`), which kept its lookup table out of the capture process. The agent already sends `ip.protocol_num`/`ip6.next_header` and the port numbers, so naming needs **no wire change**. *(Revised 2026-12-13 after finding KAN-144; the first draft put generated tables in the agent.)*
- **Registry snapshot:**
  - the two IANA registries are reduced to JSON under `lib/data/` (`iana-protocol-numbers.json`, `iana-service-names.json`), with their source URL and fetch date recorded in `docs/protocols/README.md`;
  - a script, `scripts/protocols/refresh-iana.mjs`, re-fetches them and regenerates both the JSON and the catalog CSVs;
  - it runs by hand, never at build or run time, so both the app and CI work offline. *(Claude's call: Node, matching `.github/scripts/`, with no new dependency.)*
- **Lookup:** `lib/protocol-names.ts` maps an IP protocol number to its keyword and description, and a (port, transport) to its service names. It's off unless `PROTOCOL_NAMES=1`, a relay setting passed to the page the way the existing flags are.
- **Existing table:** today's 19-port `well_known_protocol` (`capture-agent/src/flow.rs`) keeps labelling flows on the wire. When the flag is on, the UI shows the registry name next to that label wherever the two differ, and nothing is removed from the agent in Part 1.
- **UI:**
  - the packet list's protocol column shows `Other (GRE)` for an IP protocol nothing decodes;
  - the detail tree shows "registered to: mysql" under a port;
  - the wording must say *registered*, never *is*.
- **Packet `protocol` string:** unchanged in Part 1. Changing its values is part of Part 2's wire change (E4).

### Part 2: The description engine

**Description format** *(Claude's call)*:

- One JSON file per protocol under `capture-agent/protocols/<family>/<name>.json`, validated against a JSON Schema in `docs/protocol-description-format.md`.
- JSON because `serde_json` is already a dependency: it goes in `[build-dependencies]`, with no new crate. TOML or YAML would read better but adds a crate. Switching later is a mechanical conversion.
- Descriptions are compiled into the agent by `build.rs` and never loaded at run time, so the set of formats the agent parses is fixed and reviewed.

The format is deliberately **not Turing-complete**. It has:

- `fields`: fixed-width unsigned integers (1–8 bytes, either endianness), bit fields within them, fixed and length-prefixed byte strings, NUL- or delimiter-terminated text (with a maximum length), IPv4/IPv6/MAC addresses;
- `enum` tables for value → name;
- `when`: a field present only if an earlier field equals, or is within a range of, a constant;
- `repeat`: by a count field, or until the end of an enclosing length, always with a declared `max`;
- `tlv`: type-length-value lists, including ASN.1 BER with a declared `max_depth`, needed for SNMP, LDAP and Kerberos;
- `validate`: constraints that must hold for the description to claim the bytes (version field equals 2, length field ≤ remaining, magic bytes);
- `next`: hand the remainder to another description by a field's value (GRE's protocol type → IPv4/IPv6/Ethernet) or back into `parse.rs` for an inner IP packet (tunnels);
- `sensitive: true` on a field, which redacts its value through the existing `redact.rs` rules (`[REDACTED]`), keeping the byte range;
- `stream: { framing: length_prefix | delimiter | fixed }` for protocols carried over TCP (Part 2, E7).

**No arithmetic beyond** "length = field − constant" and "length = field × constant". Any protocol needing more goes to the needs-code track.

**Interpreter** (`capture-agent/src/describe/`):

- Walks a description against a byte slice and emits `fields::Field`s with correct `region`/`offset`/`len`.
- Hard caps per packet:
  - fields emitted: 512;
  - nesting depth: 8, including tunnel re-entry;
  - interpreter steps: 10,000;
  - one `repeat`: 256 iterations;
  - text value length: 512 bytes, then truncated with a `.truncated` flag, as DNS TXT does.
- Exceeding any cap stops decoding that packet with a `describe.truncated` field. It never panics, and the engine never allocates more than the caps allow.

**Dispatch and precedence:**

1. Existing hand-written decoders (HTTP, DNS, TLS, HTTP/2) always win.
2. IP protocol number → description (e.g. 47 → GRE).
3. Transport port, destination then source → candidate descriptions, each tried only if its `validate` accepts the bytes.
4. Content heuristics for descriptions marked `heuristic: true` (RTP, QUIC, WireGuard), tried last, with a strict `validate`.

The first description that validates wins. When none validates, the packet keeps only its registry name (Part 1). The order is fixed and documented, so the same bytes always decode the same way.

**Wire and UI** (E4):

- No new event type. New top-level field groups use each description's `abbrev` (`gre`, `ntp`, `modbus`).
- `protocol` on packet events becomes the decoded description's display name. `lib/agent-mapping.ts` and any UI code that switches on `protocol` values must accept arbitrary strings.
- The display filter accepts description paths. `UINT_PATHS` gains the descriptions' uint paths, generated.
- The protocol hierarchy gains nodes per description.
- `docs/wire-protocol.md` documents the rules once, not per protocol. A generated `docs/protocols/fields.md` lists every path.
- Wire and mapping change together (CLAUDE.md §8).

**Flag:** `PROTOCOL_DESCRIPTIONS=1` for the capture agent, off by default, registered in `docs/feature-flags.md`. Off means no description runs; Part 1 naming still works under its own flag. *(Claude's call: two flags, so naming can ship and be turned on long before the engine has been fuzzed at scale.)*

**Security** (E5):

- One cargo-fuzz target per description is generated, plus one fuzzing the interpreter with random descriptions that pass the schema.
- CI runs every target for a short smoke run, as `capture-agent/fuzz` does today.
- `THREAT_MODEL.md` and `docs/security.md` gain the engine's caps and the redaction rule.
- Review checklist for each description PR:
  - every credential-bearing field is `sensitive`;
  - every `repeat` has a `max`;
  - `validate` rejects random bytes (measured: under 1 in 10,000 over 100,000 random payloads on the protocol's registered port).

**Performance** (E6):

- A Criterion-free benchmark (`cargo test --release` with timing, no new dependency) replays fixture traffic with all descriptions on.
- CI fails if per-packet decode time regresses more than 20% against the stored baseline, or if live replay at 50,000 packets per second shows new `delivery_status` drops.
- The numbers go in the planned budgets file once it exists (`docs/ADR-hardening.md`).

**Stream protocols** (E7): descriptions with `stream` framing run on bytes from the existing reassembler (`reassembly.rs`). They follow its buffer caps and idle timeout, and the same rules DNS-over-TCP follows: the first message per buffer, then the next boundary. Protocols that need cross-connection state (FTP data channels, SIP → RTP, SMB2 sessions) decode each connection alone. Association is needs-code work.

### Part 3: Descriptions, by family

Each family issue delivers description files, fixtures (hand-built bytes in Rust tests, or public sample captures only where the licence allows), fuzz targets and the catalog `status` updates. Within a family, a description ships only when it passes the review checklist. A protocol the format can't express is moved to the needs-code track with a reason rather than forced.

Catalog `status` values:

| Status | Meaning |
|---|---|
| `decoded` | A description or hand-written decoder ships it |
| `named` | Part 1 only |
| `no-public-spec` | Proprietary or undocumented: named, and the UI says so |
| `encrypted` | Cleartext headers decoded, payload not |
| `needs-code` | Linked to an issue |
| `length-only` | Skipped over for its length, no fields |
| `reserved` / `unassigned` | No protocol to decode |

The long tail (thousands of user-port registrations, many vendor-specific with no public specification) is handled by **range triage issues**, not one Jira issue per port. Each triage issue walks its range of the catalog, marks every entry `no-public-spec` or a description candidate, and writes the descriptions for candidates. A candidate group large enough for its own PR gets a sub-task. *(Claude's call: about 6,300 Jira issues would bury the board, while range issues keep every entry accounted for in the catalog, which CI keeps honest.)*

## Jira breakdown

**Revised 2026-12-13.** KAN already tracks part of this work under epic **KAN-22** (Dissector breadth) and epic **KAN-30** (Measured Wireshark parity). James chose to reuse those issues and file only the gaps: no new epics, with new issues filed under KAN-22. Each reused issue gets a comment linking this spec and saying which part it now covers.

**Reused** (existing issue → spec part):

| Existing | Covers |
|---|---|
| KAN-201 Shared decoder contract | E2's result types (`Complete`, `NeedMore`, `NotMine`, `Malformed`, `Truncated`) and bounded work. The interpreter implements this contract, so KAN-201 lands before or with E2. |
| KAN-143 Heuristic identification and "decode as" | E3, dispatch and precedence, plus the operator's "decode as" override from KAN-143's own scope |
| KAN-258 Measured performance with a CI regression budget | E6. The engine's step and allocation gate is added to that issue's budget. |
| KAN-142 Tunnel decapsulation | F2's GRE, VXLAN, GTP, WireGuard and IPsec identification, done as descriptions. F2's other tunnels are added to it. |
| KAN-140 Home-network protocols | DHCP, mDNS/SSDP, NTP and SSH from F5 and F8, as descriptions. ARP and ICMP detail stay hand-written in `parse.rs` (EtherType and existing ICMP path). |
| KAN-139 QUIC and HTTP/3 | QUIC header decoding from F16 |
| KAN-223 Protocol coverage batches | The batch process. Families F1–F16 and ranges L1–L11 are its batches, and the catalog `status` column is its scorecard input. |
| KAN-194 Parity inventory, KAN-255 Differential harness against tshark | Unchanged. Description fixtures join KAN-255's known-answer corpus where tshark decodes the protocol. |

**New, under KAN-22** (38, filed 2026-12-13):

| Issues | Keys |
|---|---|
| N1, N2, N3 | KAN-362, KAN-363, KAN-364 |
| E1, E2, E4, E5, E7, E8 | KAN-365, KAN-366, KAN-367, KAN-368, KAN-369, KAN-370 |
| F1, F3, F4a, F4b, F4c, F5 to F16 | KAN-371 to KAN-387, in that order |
| L1 to L11 | KAN-388 to KAN-398 |
| A1 | KAN-399 |

**Port ranges, rebalanced at filing by entry count.** The first draft split ports into equal 5,000-port ranges, but 1024–5999 alone held 7,712 entries. Each range below lists its unsupported entries:

| Range | Ports | Entries |
|---|---|---|
| L1 | 0–1023 | 1,418 |
| L2 | 1024–1999 | 1,966 |
| L3 | 2000–2999 | 2,002 |
| L4 | 3000–3499 | 1,003 |
| L5 | 3500–3999 | 996 |
| L6 | 4000–4999 | 970 |
| L7 | 5000–5999 | 775 |
| L8 | 6000–7999 | 859 |
| L9 | 8000–9999 | 712 |
| L10 | 10000–19999 | 471 |
| L11 | 20000–49151 | 567 |

The breakdown that follows was written before filing:

- **Naming:**
  - N1: IANA registry snapshot, refresh script and catalog regeneration;
  - N2: relay/UI name lookup behind `PROTOCOL_NAMES=1`, with the flag registered;
  - N3: CI check that the catalog `status` column matches the shipped decoders.
- **Engine:**
  - E1: description format, JSON Schema and `build.rs` compile-in;
  - E2: interpreter core with caps (implements KAN-201);
  - E4: wire and UI integration;
  - E5: security (redaction, generated fuzz targets, review checklist);
  - E7: stream framing over the reassembler;
  - E8: pilot (GRE, NTP and Syslog end to end).
- **Families:**
  - F1: IP routing and multicast;
  - F3: other transports (SCTP, DCCP, UDP-Lite);
  - F4a, F4b, F4c: the remaining IP protocol numbers, in three ranges;
  - F5: network infrastructure beyond KAN-140 (DHCPv6, SNMP, Syslog extensions, TFTP, LLMNR, NetBIOS, WS-Discovery);
  - F6: routing over TCP/UDP;
  - F7: VPN control planes beyond KAN-142 (IKE, OpenVPN, L2TP, PPTP);
  - F8: remote access and file transfer beyond KAN-140's SSH;
  - F9: mail and messaging;
  - F10: directory and authentication;
  - F11: voice, video and real-time;
  - F12: industrial;
  - F13: IoT;
  - F14: databases;
  - F15: flow export;
  - F16: modern transport headers beyond KAN-139's QUIC (DNS over TLS/QUIC framing, WebSocket).
- **Long tail:** L1–L11, the port ranges as listed in "Part 3".
- **Needs code:** A1, the intake for protocols a description can't express.

The protocols in each family are as listed in the first draft below. Order:

1. N1–N3 can start now.
2. KAN-201 comes before E2.
3. E1, E2, then KAN-143 (as E3), E4 and E7 in that order. E5 and KAN-258 run alongside them.
4. E8 gates every family, range and reused protocol issue (KAN-140, KAN-142, KAN-139) when it's built as descriptions.

**First draft's family lists (still the scope of each family issue):**

**Epic 3: Protocol families (Part 3)**, each starting after E8. Families 12–14 list IP protocol numbers.

12. F1: IP routing and multicast: IGMP 2, EGP 8, IGP 9, RSVP 46, EIGRP 88, OSPF 89, PIM 103, VRRP 112, plus fields for the IPv6 extension headers 0/43/44/60 and Mobility Header 135.
13. F2: Tunnels and IP security headers: IP-in-IP 4, IPv6 41, GRE extensions 47, ESP 50 and AH 51 (headers only), ETHERIP 97, IPComp 108, L2TPv3 115, MPLS-in-IP 137, plus UDP tunnels VXLAN 4789, Geneve 6081, GTP 2123/2152 and Teredo 3544.
14. F3: Other transports: SCTP 132 (chunks), DCCP 33, UDP-Lite 136, and port naming over SCTP/DCCP.
15. F4a: Remaining IP protocol numbers 2–60 not in F1–F3: decode where a public spec exists, otherwise `no-public-spec`.
16. F4b: The same for 61–100.
17. F4c: The same for 101–147.
18. F5: Network infrastructure: DHCP 67/68, DHCPv6 546/547, NTP extensions, SNMP 161/162 (BER, communities `sensitive`), Syslog extensions, TFTP 69, mDNS 5353, LLMNR 5355, NetBIOS 137/138, SSDP 1900, WS-Discovery 3702.
19. F6: Routing and control over TCP/UDP: BGP 179, RIP 520, RIPng 521, LDP 646, BFD 3784/3785, HSRP 1985.
20. F7: VPN control planes: IKE/ISAKMP 500 and NAT-T 4500, OpenVPN 1194, L2TP 1701, PPTP 1723, WireGuard (heuristic; not IANA-registered). Cleartext headers only.
21. F8: Remote access and file transfer:
    - SSH 22 (banner and key exchange);
    - Telnet 23 and rlogin/rsh 513/514 (credentials `sensitive`);
    - FTP 21 (control channel);
    - SMB/NetBIOS-SSN 445/139 (headers);
    - ONC-RPC portmapper 111 and NFS 2049;
    - rsync 873, VNC 5900;
    - RDP 3389 (X.224/TPKT header).
22. F9: Mail and messaging: SMTP 25/587, POP3 110, IMAP 143, NNTP 119, IRC 6667, XMPP 5222, AMQP 5672.
23. F10: Directory and authentication: LDAP 389 (BER), Kerberos 88, RADIUS 1812/1813, TACACS+ 49, Diameter 3868. Every secret-bearing field is `sensitive`.
24. F11: Voice, video and real-time: SIP 5060, SDP, RTP/RTCP (heuristic), STUN/TURN 3478, RTSP 554, H.225 1720, MGCP 2427.
25. F12: Industrial and building automation: Modbus/TCP 502, DNP3 20000, BACnet/IP 47808, EtherNet/IP 44818/2222, S7comm over ISO-TSAP 102, IEC 60870-5-104 2404, OPC UA 4840.
26. F13: IoT: MQTT 1883/8883 (cleartext only), CoAP 5683, LwM2M.
27. F14: Databases and caches: MySQL 3306, PostgreSQL 5432, TDS 1433, Oracle TNS 1521, Redis 6379, MongoDB 27017, Memcached 11211, Cassandra 9042. Logins are `sensitive`.
28. F15: Flow export and monitoring: NetFlow v5/v9 2055, IPFIX 4739, sFlow 6343.
29. F16: Modern transport headers: QUIC long and short headers (cleartext parts only), DNS over TLS 853 and DNS over QUIC (framing only), WebSocket framing after an HTTP Upgrade.

**Epic 4: Long tail and needs-code**

30. L1: System ports 0–1023 not covered by F5–F16: triage and descriptions.
31. L2: User ports 1024–5999.
32. L3: 6000–9999.
33. L4: 10000–14999.
34. L5: 15000–19999.
35. L6: 20000–24999.
36. L7: 25000–29999.
37. L8: 30000–34999.
38. L9: 35000–39999.
39. L10: 40000–44999.
40. L11: 45000–49151.
41. A1: Needs-code intake: collect every protocol moved to `needs-code`, spec each hand-written decoder (approach A), and open one issue per decoder as each is specced.

Order: N1–N3 can start now and need nothing else. E1–E7 are sequential except E5 and E6, which run alongside E3–E4. E8 gates every family and long-tail issue. Families and range issues can run in parallel once E8 merges.


## Constraints

- Standing Rule 3: no binds change, and decoding is passive.
- Rule 5: no secrets, and `sensitive` redaction covers decoded credentials.
- Rule 6: two flags, both off by default.
- Rule 7: the caps above, plus the CI performance gate.
- No new runtime crate. `serde_json` gains a build-dependency entry for the same crate, which still changes `Cargo.toml` and needs James's OK under "ask first".
- Wire changes keep the Rust and TypeScript contracts in step (`docs/wire-protocol.md`).
- `lib/osi-engine.ts` stays reference text. The UI must not present it as live coverage.
- IANA registries are published for unrestricted use. Each snapshot records its source URL and fetch date.

## Settled after the builder check *(Claude's calls unless marked)*

1. **Protocols with no magic bytes.** There are two confidence levels:
   - **Heuristic.** A description tried on any port must reject random bytes at under 1 in 10,000.
   - **Port-bound.** A description that can't meet that bar (Modbus, TFTP, Syslog, NetFlow) is marked `dispatch: port` and is tried only on its registered ports. There it must reject random bytes at under 1 in 100, measured the same way. Its top group carries `<abbrev>.by_port: true`, and the UI shows "decoded by port".

   A description that meets neither bar doesn't ship. The protocol stays `named`, with the measured rate in the catalog notes.
2. **Long-tail triage is mechanical first.** Each L-issue runs a script pass:
   - entries whose IANA `Reference` cites an RFC or other public standard become description candidates;
   - entries with only an assignee/contact and no reference default to `no-public-spec`.

   Judgment is spent only on candidates, plus a quick search for vendor-published specs on entries the issue's author picks. The catalog records which entries a human looked at (`reviewed: yes`).
3. **Performance gate.** CI measures **interpreter steps and allocations per packet**, which are deterministic, not wall time. The gate fails on a 20% increase over a baseline that E6 records at first merge. Wall-time and 50,000 pps replay numbers are run locally and recorded in the PR, not gated, because shared CI runners are too noisy.
4. **Several candidates on one port.**
   - At most 4 candidate descriptions are tried per packet, in catalog order.
   - The 10,000-step cap covers the whole packet, across all attempts.
   - A failed `validate` moves to the next candidate.
   - Hitting the step cap stops all decoding for that packet and emits `describe.truncated`, so the two outcomes are distinguishable.
5. **Field namespaces.**
   - `build.rs` rejects duplicate `abbrev`s and any `abbrev` in the reserved list: `frame eth ip ip6 tcp udp icmp http dns tls http2 describe`.
   - `UINT_PATHS` becomes a generated table: the hand-written list plus the description paths.
   - Fields decoded inside a tunnel are offsets into the `payload` region of the outer packet, which the engine adds itself. Inner groups are prefixed with the tunnel's depth (`inner1.ip`, `inner1.tcp`), so paths stay unique within a packet.
6. **`protocol` consumers.**
   - A search of `app/`, `components/` and `lib/` finds only `lib/osi-mon-client.ts` comparing `protocol` against fixed strings.
   - E4 audits that file, the macOS app (a WKWebView of the same UI) and capture export.
   - Already-decoded traffic keeps today's values (`HTTP`, `DNS`, `TLS`, `TCP`, `UDP`, `ICMP`). Only packets a description decodes get new values.
7. **Stream buffer cap.** The 16 KiB per-stream cap (`MAX_TCP_STREAM_BYTES`) stays (Standing Rule 7). A framed message larger than the cap decodes only the fields within its first 16 KiB, marked `<abbrev>.truncated`. Raising the cap needs its own approved plan.
8. **Approvals** *(James's call, 2026-12-13)*: approving this spec also approves the `serde_json` build-dependency (E1) and the wire change described in E4. James still reviews and merges each PR.
9. **`Other (GRE)`** is UI text built from `ip.protocol_num` through the relay/UI lookup (Part 1). The serialized `protocol` string doesn't change in Part 1. With `PROTOCOL_NAMES` off, the UI shows `Other` as today.

## Left to the builder

- Exact JSON Schema shape and naming within the constraints above.
- Fixture sourcing per protocol, provided licences allow redistribution.
- Which UI component shows "registered to", provided the wording says *registered*.
- Splitting any family or range issue into sub-tasks when one PR would be too large to review.
