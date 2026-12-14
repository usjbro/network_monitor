# Active Scanning: Device Discovery, Port Scanning and Continuous Monitoring — Design Spec

**Status:** Approved by James in chat, 2026-12-13.

On 2026-12-13 James asked for an optional capability that, once enabled, actively scans every device on his network and keeps monitoring it. He also asked that the design cover how a security team would use it to monitor a corporate or datacenter network. He chose to skip the design questions ("just dive in"), so every call below is Claude's unless it says otherwise.

**Supersedes, for this capability only:** the scanning non-goals in:
- KAN-244: "no range scanning", "arbitrary port scanning is out of scope";
- KAN-247: "no unrestricted scanning";
- KAN-252: "no arbitrary port scanning", "no automatic fan-out across ports".

Those three diagnostics keep their restrictions. Scanning is a separate, separately enabled capability. It is never something a diagnostic turns into. Section "Jira" says how the three issues get updated.

**Reviewed and folded in:** the externally drafted "Network Manager — Active Network Discovery and Security Intelligence Expansion" proposal (reviewed in chat on 2026-12-13). Its target authorization, reachability states, port states, scheduling, evidence and change-detection requirements are adopted here. Its vulnerability intelligence (Epic D), software-version and active OS fingerprinting (parts of Epic B), and runtime module framework (Epic E) are deferred; see Non-goals.

## Where things stand

Checked against `main` at `329d33c`.

- **Passive monitoring exists.** Live capture, flows, decoders, the display filter and the rollups already show which devices are *talking*. Nothing finds a device that stays quiet, and nothing tells you which ports a device *accepts*.
- **One active probe exists: traceroute** (`capture-agent/src/traceroute.rs`). It uses an unprivileged `SOCK_DGRAM`/`IPPROTO_ICMP` ping socket (line 108). It is on demand and bounded (CLAUDE.md §7).
- **The agent holds no elevated privilege** beyond read access to capture devices. Spike #91 (`docs/security.md` "Privilege separation") kept capture and decoding in one process on exactly that premise.
- **The shared active-measurement model is not built.** KAN-226 (session, target, samples, cancellation, limits) is To Do. So are device discovery (KAN-247), device identity (KAN-251), the persistent event model (KAN-162), historical storage (KAN-253) and the platform capability model (KAN-250).
- **Who can call the relay:** relay caller authentication (`RELAY_CALLER_AUTH=1`, KAN-105) is shipped, off by default. LAN access is only through the mTLS front door.
- **Fleet mode** (many sensors, central ingest) is planned and not built.

## Intent

**Home or small office.** Turn it on, and Network Monitor finds every device on the local network, including quiet ones. It shows which services each device exposes and keeps watching. A new device, a newly opened port or a device that disappears shows up as an event, with the evidence behind it.

**Corporate or datacenter.** A security team runs the same capability as a sanctioned internal scanner. It works:
- inside scope the team defines and the scanner enforces;
- at rates that won't knock over fragile equipment;
- in approved time windows;
- with every job attributable and audited.

Results feed the team's own tools, and the team's intrusion detection can tell the scanner's traffic apart from an attacker's.

## Goals

1. **Discover devices.** Find every responsive device in authorized subnets, IPv4 and IPv6, including ones that drop ping. Record how each was found.
2. **Scan ports.** Scan TCP and UDP ports on discovered or listed devices, with honest states (open, closed, filtered, open|filtered, unknown). Every state carries its evidence.
3. **Identify services, conservatively.** Identify what answers on an open port, using the decoders that already exist and a fixed list of safe protocol greetings.
4. **Monitor continuously.** Run approved recurring scans and compare each run against a baseline. Emit change events: device appeared or disappeared, port opened or closed, service changed.
5. **Enforce authorization in the agent.** A policy file defines what may be scanned, how fast and when. The browser, relay and CLI can only ask for scans inside it.
6. **Fit corporate use.** Scope per sensor, fragile-host profiles, maintenance windows, change-ticket references, an audit log, SIEM-friendly export, and scanner identification for the IDS.
7. **Never hurt passive capture.** Scanning backs off when capture starts dropping.
8. **Off by default, twice over.** A flag (Standing Rule 6) **and** a policy file must both be present.

## Non-goals

1. **Exploitation, credential guessing, or any authentication attempt.** This includes SNMP community guessing and default-password checks. Credentialed scanning is a separate future decision.
2. **Vulnerability or CVE matching, and software-version-to-CVE correlation.** This is the external proposal's Epic D. It needs reliable version identification first, plus a new outbound data path under the enrichment opt-in rules.
3. **Active OS fingerprinting and SYN ("half-open") scanning in Phases 1–3.** Both need hand-built raw packets, which is new privilege (Phase 5).
4. **Passive OS hints** from TTL and TCP options of observed traffic are allowed. They are labelled *estimates*.
5. **Runtime-loaded scan modules or downloadable signatures.** The protocol-coverage spec (`2026-12-13-protocol-coverage-design.md`) compiles descriptions in and loads nothing at run time, and so does this capability.
6. **Any automatic response:** no blocking, firewall changes or device configuration.
7. **Scanning from or to the internet by default.** Public (globally routable) addresses are denied unless the policy names them explicitly (see Policy).
8. **A new listener.** Standing Rule 3 is unchanged: loopback only, LAN through mTLS. Fleet sensors dial out.

## Anti-goals (failure even if it works)

- **A scan that takes down a device:** a printer, PLC, medical device or cheap IoT camera. Rates and fragile profiles exist for this.
- **Scanning anything outside authorized scope**, through hostname resolution, IPv6 expansion, a crafted control message or a relay compromise.
- **"No response" reported as "offline" or "closed".** UDP silence reported as "open".
- **Scan traffic that degrades capture** without saying so.
- **Results that become an attacker's map.** An unauthenticated local process, or a LAN client without a certificate, must not be able to read the inventory.
- **A corporate SOC that can't tell this scanner from an intruder.**

## Approaches considered

| | Approach | Trade-off | Outcome |
|---|---|---|---|
| A | **Unprivileged scanning in the agent, behind a policy file (tiered)** | No new privilege, so spike #91's premise holds. Connect scans are slower and noisier in target logs than SYN scans. | **Chosen for Phases 1–4** |
| B | Raw-packet scanner (SYN, crafted ARP and ICMP) inside the agent | Fast and quiet, the nmap model. It gives the process that holds TLS key material raw-socket privilege, which reverses #91's premise. | Rejected |
| C | Raw-packet scanner as a separate least-privilege helper process (`scan-helper`) that the agent drives over a local socket | Fast scans and OS fingerprinting without widening the agent's privilege. It's a new process and install step, and needs per-platform privilege handling. | **Phase 5**, behind its own decision |
| D | Wrap nmap or masscan | Mature. It's a new dependency, GPL-family licensing, output parsing, and its own privilege story. | Rejected |

## Design

### 1. How scanning works without new privilege (Approach A)

**Device discovery on a local subnet ("neighbor discovery by kernel resolution").** For each in-scope address, the agent makes the kernel look up the address on the local link, then reads the neighbor table. Any device that answers the lookup appears there, even if it drops ping and has no open ports.
- **Triggering the lookup:** a ping-socket echo (as traceroute does), or a UDP datagram to a closed high port.
- **Reading the table:**
  - macOS: `sysctl` `NET_RT_FLAGS`/`RTF_LLINFO`;
  - Linux: `/proc/net/arp` and netlink `RTM_GETNEIGH` for IPv6.

Each found device records:
- MAC, method (`neighbor`, `echo`, `tcp`, `passive`), interface and timestamp;
- the passive evidence already captured: DHCP, mDNS, SSDP, observed flows.

**IPv6.** Discovery never enumerates the address space. Candidates come from:
- the IPv6 neighbor table;
- one multicast echo to ff02::1 on the interface;
- mDNS/LLMNR answers;
- addresses already seen in capture.

**Beyond the local subnet** (routed segments, which is the corporate case), there's no neighbor table. Discovery falls back to ICMP echo through the ping socket, plus TCP connect to a short policy-defined "liveness" port list (default 22, 80, 443, 445, 3389). Results are labelled `reachable` or `no_response`. A `no_response` result never means offline.

**TCP port scanning.** The scanner uses non-blocking `connect()` with per-attempt deadlines.
- **Open:** the connection completes.
- **Closed:** connection refused, meaning the target sent a reset.
- **Filtered:** an ICMP unreachable, administratively prohibited, arrives. The kernel reports it as host or network unreachable, and the agent's own capture confirms it.
- **Unknown:** the deadline passes with no answer. That is never reported as closed.

Connections that complete are closed immediately, after the optional service greeting (section 3).

**UDP port scanning.** UDP has no handshake, so each probe is one of two kinds:
- a protocol-correct request from the fixed safe list (DNS query, NTP client request, SNMP is excluded, SSDP M-SEARCH, mDNS, NetBIOS name query, IKE is excluded);
- an empty datagram.

| Evidence | State |
|---|---|
| A valid application reply | `open` |
| ICMP port-unreachable, seen by the agent's own capture and matched by 5-tuple | `closed` |
| Other ICMP unreachable | `filtered` |
| Silence | `open|filtered` |

Sending successfully is never evidence of anything. `closed`, `filtered` and `open|filtered` all rely on the agent being able to **see** the replies, so a job first checks its evidence coverage:

1. The scanning interface is being captured.
2. The active capture filter admits:
   - UDP from each target to the scanner's source ports;
   - ICMP and ICMPv6 errors addressed to the scanner.

   The agent checks this by compiling the filter and testing representative reply and ICMP-error packets against it, not by matching filter text.
3. The capture configuration doesn't change during the job.

If any condition fails, or a `set_interface` or `set_capture_filter` happens mid-job, UDP results from that point are `unknown`, with the reason (`no_capture`, `filter_excludes_replies` or `capture_changed`). They are never `open|filtered`. Phase 3 does not change the operator's filter on its own. *(Found by Codex review on #406.)*

**Rate shaping:**
- token buckets for global probes per second, per-host probes per second, and concurrent connections;
- jittered ordering across hosts, so no single device sees a burst;
- every limit comes from the policy, with hard ceilings in code.

### 2. Policy file and enforcement

**The agent is the enforcement point.** Standing Rule 8 says new authorization logic should read a policy file, and this is the first feature that does.

- **Where it lives:** the agent reads `ACTIVE_SCAN_POLICY_FILE` (default `~/.network-monitor/scan-policy.json`) at start, and on an explicit `reload_scan_policy` control.
- **File checks:** it must be a regular file owned by the agent's user, mode 0600 or 0400, not a symlink. The same checks as `AGENT_TOKEN_FILE`.
- **When scanning is unavailable:** a missing, invalid or unreadable policy makes scanning `unavailable`, with the reason given. The agent never falls back to defaults.
- **Format:** JSON, because `serde_json` is already a dependency.
- **The relay cannot override it.** The relay only forwards requests. A request outside policy is rejected by the agent with the rule that blocked it.

**Policy fields** *(Claude's call; exact schema is E1's job)*:

| Field | Meaning | Default when omitted |
|---|---|---|
| `scopes[]` | Named scopes, each with `include` CIDRs/ranges and `exclude` CIDRs/addresses, plus the `interface` or source address to scan from | none (nothing scannable) |
| `allow_public` | Allow globally routable targets. Each must also appear in an `include`. | `false` |
| `max_addresses_per_job` | Hard ceiling after expansion and dedupe | 1,024 |
| `ports` | Named port sets, e.g. `top100`, `common_udp`, `all` | `top100` only |
| `allow_all_ports` | Permit the `all` (1–65535) set | `false` |
| `rates` | `global_pps`, `per_host_pps`, `max_concurrent` | 100, 5, 64 |
| `profiles` | `normal`, `fragile` (1 pps per host, TCP only, no greetings) and custom ones. Each scope or host list picks one. | `normal` |
| `fragile_hosts` | Addresses or CIDRs that always use the `fragile` profile, e.g. printers, OT/ICS or medical devices | empty |
| `windows` | Allowed days and hours (local time zone named) for **scheduled** scans | none: no scheduled scans |
| `schedules[]` | Recurring jobs: scope, ports, profile, interval of at least 15 minutes | none |
| `require_ticket` | Every manual job must carry a change or ticket reference string | `false` |
| `announce` | Scanner identity to publish (see section 6) | off |
| `retention_days` | How long scan results and baselines are kept | 3 (Standing Rule 7) |

**Target resolution rules:**
- Hostnames are resolved once, at job start. Every resolved address is re-checked against scope.
- Targets are counted **without materializing them**, and the job is rejected before anything is sent if the count exceeds `max_addresses_per_job`.
  - **Counting:** each include is a CIDR or range, so its size is arithmetic. Excludes are subtracted as interval arithmetic over the union of includes, which also removes duplicates between overlapping includes. Hostnames add their resolved addresses.
  - **Memory:** the effective target set is kept as merged intervals, not a list of addresses, and walked lazily during the scan, so memory is bounded by the number of include and exclude entries.
  - **Limits:** a policy with more than 256 include or exclude entries per scope is rejected when it loads.
  - An IPv4 /8 or any IPv6 prefix wider than the limit is rejected in constant time. *(Found by Codex review on #406.)*
- Multicast, broadcast, unspecified and loopback addresses are never targets, except the single ff02::1 discovery echo.
- Every job records its requested and effective scope.

**Who may start a job:**
- The relay refuses every scan control unless `RELAY_CALLER_AUTH=1` (KAN-105).
- LAN use goes through mTLS, as today.
- In v1 there is a single operator, with no roles. A corporate deployment that needs roles waits for fleet security (KAN-33), and the policy file stays the authority.

### 3. Service identification on open ports

- **Server-speaks-first:** for 2 seconds after connect, read up to 1 KiB of what the server sends on its own (SSH banner, SMTP, FTP or POP3 greeting, and so on). Decode it with the existing decoders and, once they land, the protocol descriptions (KAN-365 onward).
- **Client-speaks-first:** send one greeting from a fixed, compiled-in list, then read the reply:
  - an HTTP `HEAD /` with `Host` set to the target;
  - a TLS ClientHello carrying SNI when a hostname is known. The certificate is recorded and the handshake is aborted.
  - an RDP X.224 connection request;
  - an SMB2 negotiate;
  - a MySQL or PostgreSQL startup read (server-first or protocol-defined with no credentials).
- **Never sent:** credentials or anything that authenticates.
- **Banner text** is redacted through `redact.rs` and capped at 512 bytes.
- **Recorded result:** a service name with confidence `confirmed` (decoded), `probable` (greeting matched) or `registered` (IANA port name only, from KAN-363). Version strings are stored as **reported**, never as verified.
- **The `fragile` profile skips greetings entirely.**

### 4. Jobs, monitoring and change events

- **Jobs follow KAN-226's measurement model:**
  - session ID, scope, parameters and requested/effective targets;
  - states: queued, running, cancelled, partial, completed, failed;
  - samples per probe, then per-host and per-port summaries.

  This capability is KAN-226's first real user. KAN-226 lands first, or with Phase 1.
- **Manual jobs** start from the UI, the CLI (KAN-156, later) or a control message. They need the scope name and port set, plus a ticket if `require_ticket` is set. Opening a page never starts a scan.
- **Scheduled jobs** come only from `schedules[]` in the policy and run only inside `windows`. They are off unless the policy has both.
- **A newly discovered device never triggers a port scan automatically.** It is added to the next scheduled job's targets only if it's inside that job's scope.
- **Baseline and change events:**
  - Each scheduled job compares with the last **comparable completed** job for the same schedule.
  - Partial or cancelled jobs never produce "port closed" or "device disappeared". They produce `not_inspected` for what they missed.
  - Events: `device_new`, `device_missing` (after N consecutive comparable misses, default 3), `port_opened`, `port_closed`, `service_changed`, `mac_changed_for_ip`, `scan_coverage_dropped`.
  - Events use KAN-162's event model when it lands. Until then they are wire events that are kept in the scan store below.
- **Storage:**
  - Results, baselines and the audit log go into the persistence layer from KAN-253 when it lands.
  - Until then, an agent-owned store at `~/.network-monitor/scan/` (0700) keeps job results as compact JSON lines, pruned to `retention_days` (default 3).
  - Raising retention needs an approved plan (Standing Rule 7). A security team that needs 90 days of baselines asks for it explicitly.

### 5. Coexistence with passive capture

- The scanner watches `delivery_status` drops and the capture-health counters (KAN-354, when available). If drops rise during a job, it halves its rates. If drops continue for 10 seconds, it pauses and emits `scan_backoff` with the reason.
- Scan traffic stays visible in capture, never hidden. Each probe's 5-tuple is recorded against its job, so the UI can show "this traffic came from scan job X". The display filter gets a `scan.job` field (E4 of the protocol spec, plus this spec's wire work).
- Scanning from the capture interface is the default, so UDP and ICMP evidence is seen. Scanning from an interface that isn't being captured, or under a capture filter that hides the replies, is allowed. Its UDP results become `unknown`, as in §1.

### 6. Corporate and datacenter operation

- **Placement:**
  - One sensor scans the segments it can reach.
  - In a corporate network it sits on a management VLAN with routed reach into the target segments, or one sensor goes on each segment.
  - With fleet mode (KAN-33, KAN-34, KAN-36; not built), each sensor has its own policy, pushed and signed centrally. It scans only its scopes and reports outward. Nothing dials in to a sensor (Standing Rule 3).
  - Until fleet exists, each sensor is a separate single-host install with its own policy.
- **Scanner identification for the security operations team** (`announce`):
  - the policy names the scanner's source addresses and a stable scanner ID;
  - every job writes a start and end record to the audit log and the SIEM export, with scope, port set, rates, ticket and source addresses, so the team can whitelist it or link it to alerts;
  - the TCP greeting for HTTP carries a `User-Agent: NetworkMonitor-Scanner/<version> (<scanner-id>)` header *(Claude's call)*.
- **Our own threat detection:** KAN-295's detection treats probes matching a recorded job's 5-tuples as `authorized_scan`, not reconnaissance. Unrelated observations are never suppressed.
- **Fragile networks:** an OT/ICS, medical or building-automation segment gets the `fragile` profile: 1 pps per host, TCP connect only, no greetings, no UDP. The policy can also exclude a segment outright. This is documented in `docs/security.md` as the expected setting.
- **Change control:** `require_ticket` plus `windows` gives the usual "approved scans only, inside maintenance windows" posture. The audit log records who asked: the relay session or the mTLS client certificate subject.
- **Export:**
  - newline-delimited JSON of jobs, results and change events, with a stable schema and version, for any SIEM or CMDB to ingest;
  - a CSV of the current inventory;
  - written to a file the operator chooses through the existing capture-file path rules;
  - no outbound push in v1.
- **Legal and policy guidance:** `docs/security.md` gains a "Scanning" section:
  - only scan networks you own or are authorized in writing to test;
  - public addresses are denied by default;
  - the employer's written authorization is what makes a corporate scan legitimate.

### 7. Threat model

| Threat | Mitigation |
|---|---|
| Another local user asks the relay to scan | `RELAY_CALLER_AUTH=1` is required for any scan control. The agent control token is unchanged. |
| A web page (CSRF/DNS rebinding) starts a scan | Existing cross-site checks and Host allowlist, plus caller auth. Scans are POST-only controls. |
| A relay compromise or crafted control turns the agent on arbitrary targets | Scope enforcement in the agent from the 0600 policy file. The relay can't change policy. `reload_scan_policy` only rereads the file. |
| Hostname or IPv6 tricks widen scope | Resolve once, re-check every address, no IPv6 enumeration, expansion is checked before sending |
| Scanning knocks over devices | Rate ceilings in code, fragile profile, per-host limits, no UDP payloads outside the safe list |
| Scan results leak (they map every open port) | The store is 0700/0600, results reach the UI only through authenticated relay/mTLS, 3-day retention, banners redacted |
| Scanner abused to attack the internet | `allow_public=false` by default, and public targets must also appear in an explicit include |
| Hostile replies attack the agent | Replies are parsed by the existing fuzzed decoders and descriptions (spike #91 conditions). The greeting reader is capped at 1 KiB and 2 s. |
| A SOC mistakes the scanner for an intruder | `announce`, audit records and SIEM export |
| Scanning hides capture loss | Backoff, plus `scan_backoff` events and capture-health reporting |

`THREAT_MODEL.md` gains these rows. Its scanning section is the first non-stub section of that file.

### 8. Phase 5 (privileged helper, separate decision)

`scan-helper` is a separate binary with only the raw-socket privilege its platform needs:
- Linux: `CAP_NET_RAW`;
- macOS: BPF write access through `access_bpf`, or a root launchd helper.

It holds no TLS keys and no capture ring. The agent sends it jobs over an authenticated loopback socket and receives results. It would add:
- SYN scans;
- crafted ARP sweeps;
- active OS fingerprinting probes.

All of it runs under the same policy file, read by **both** processes. Phase 5 needs its own spec and James's approval, because it changes the privilege model `docs/security.md` records.

### 9. UI *(shape only; details left to the builder)*

A **Scan** panel that is hidden unless the agent reports scanning `available`. It has:
- policy status: which scopes, the ceilings, next scheduled run;
- "Start scan", with scope, port set and ticket, plus the estimated job size before it starts;
- job progress, with a cancel button;
- **Devices**: address, MAC, vendor (KAN-144), names, how it was found, first and last seen, state;
- **Ports**: per device, state, service and confidence;
- **Changes**: the change event feed.

Every state shows its evidence on hover: method, time and probe result.

## Constraints

- **Standing Rule 3:** no new listener; outbound probes only.
- **Rule 5:** the policy holds no secrets. Ticket strings are not secrets.
- **Rule 6:** `ACTIVE_SCAN=1` (agent) is off by default and registered in `docs/feature-flags.md`. A policy file is also required.
- **Rule 7:** rate ceilings in code; 3-day retention unless an approved plan raises it.
- **Rule 8:** the policy file is the authority.
- **CLAUDE.md §7:** traceroute stays on demand and bounded. Scanning doesn't change it. No simulated traffic or results anywhere.
- **Wire:** new events `scan_policy_status`, `scan_job`, `scan_result` (batched per host), `scan_change`, `scan_backoff`; new controls `start_scan`, `cancel_scan`, `reload_scan_policy`. Rust and TypeScript change together, and `docs/wire-protocol.md` is updated.
- **No new dependency in Phases 1–4.** Neighbor-table reads use `libc` (already a dependency).
- **Platforms:** macOS and Linux in Phase 1. Windows follows KAN-47. Unsupported pieces report `unsupported` through KAN-250.

## Phases

1. **Foundations:** KAN-226 measurement model, policy file and enforcement, the `ACTIVE_SCAN` flag, wire events, the audit log, the scan store, and threat-model and security docs.
2. **Discovery:** local neighbor discovery (IPv4 and IPv6), routed liveness, merge with passive evidence. This feeds KAN-247 and KAN-251.
3. **Port scanning:** TCP connect, UDP with capture-correlated evidence, rate shaping, backoff, service identification.
4. **Monitoring and corporate:** schedules and windows, baselines and change events, export, `announce`, the KAN-295 authorized-scan link, fragile profiles and the UI.
5. **Privileged helper:** a separate spec and approval.

## Jira

**Filed 2026-12-13:** epic **KAN-400**, with S1–S12 as KAN-401 to KAN-412 in the order listed below and the Phase 5 placeholder as KAN-413. Comments were added to KAN-226, KAN-247, KAN-251, KAN-162, KAN-250, KAN-295 and KAN-156, scope notes to KAN-244 and KAN-252, and duplicate notes to KAN-19 and KAN-12. Both duplicates were already Done, so they were noted rather than transitioned.

These are filed only after James approves this spec. They follow the same reuse rules as the protocol spec.

- **Reuse and expand:**
  - KAN-226: active measurement framework; this capability is its first user;
  - KAN-247: discovery, with a comment that this spec supersedes "no unrestricted scanning" for the scanning capability;
  - KAN-251: device identity;
  - KAN-162: change events;
  - KAN-250: capability reporting;
  - KAN-295/KAN-297: the authorized-scan link;
  - KAN-156: CLI, later.
- **Update scope notes:** KAN-244 and KAN-252 get a comment. They keep their limits, and port scanning lives in the new epic.
- **Close duplicates:** KAN-19 duplicates KAN-5, and KAN-12 duplicates KAN-28. Both are closed as duplicates, with a note that Done on them proves nothing.
- **New epic, "Active scanning", about 12 issues:**
  1. policy file and enforcement;
  2. flag, wire and audit log;
  3. scan store and retention;
  4. local neighbor discovery;
  5. routed liveness;
  6. TCP connect scanning;
  7. UDP scanning with capture correlation;
  8. rate shaping and capture backoff;
  9. service identification greetings;
  10. schedules, baselines and change events;
  11. corporate: export, announce, fragile profiles and docs;
  12. Scan UI.

  Phase 5 gets one placeholder issue, "privileged scan-helper spec".

## Left to the builder

- Exact policy schema field names, within the table above.
- Neighbor-table read details per platform.
- Port-set contents, e.g. `top100` taken from IANA plus common practice, documented.
- UI layout.
- Batching sizes for `scan_result` events.
