# Active Scanning S1: Scan Policy File and Enforcement (KAN-401) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the agent a policy file that defines what may be scanned, how fast and when, and one function that turns a scan request into a set of addresses that is provably inside that policy.

**Architecture:**
- A new library module, `capture-agent/src/scan_policy/`, has four parts:
  - target syntax and interval sets (`addr.rs`);
  - the policy schema and its validation (`schema.rs`);
  - the safe file loader (`load.rs`);
  - request authorization (`authorize.rs`).
- Everything is interval arithmetic: no address list is ever built, so counting and checking cost the same for a /8 as for a /32.
- An independent per-address predicate, `Policy::permits`, is the oracle that property tests and the fuzz target check the interval code against.

**Tech stack:** Rust; `serde`, `serde_json` and `libc`, all existing dependencies. **No new dependency.** Property tests use a small seeded generator written in the test module, not a crate.

**Spec:** `docs/superpowers/specs/2026-12-13-active-scanning-design.md` §2 (approved 2026-12-13, merged #406). It's the authority; read §2 and the Threat model (§7) with this plan.

**Delivery:** one PR, Tasks 1–6.

## Global Constraints

- **Library only.** No `main.rs` change, no wire change, no flag. KAN-402 adds `ACTIVE_SCAN=1`, loads the policy at start, adds `reload_scan_policy` and the `scan_policy_status` event. Reading the file at start before the flag exists would change default behaviour (Standing Rule 6).
- **No fallback.** A missing, unreadable or invalid policy is `Unavailable` with a reason. No field of a broken file is used.
- **Every rejection names its rule.** The `Rejection { rule, detail }` type is used for both load and request errors. `rule` is a stable dotted name from the table in Task 2 and `docs/active-scanning-policy.md`.
- **Hard ceilings in code** (`scan_policy::ceilings`). A policy value above a ceiling is rejected and never clamped.

  | Ceiling | Value |
  |---|---|
  | `MAX_ADDRESSES_PER_JOB` | 65,536 |
  | `GLOBAL_PPS` | 1,000 |
  | `PER_HOST_PPS` | 50 |
  | `MAX_CONCURRENT` | 256 |
  | `MAX_ENTRIES_PER_SCOPE` (include + exclude) | 256 |
  | `MAX_SCOPES` | 64 |
  | `MAX_TARGETS_PER_REQUEST` | 256 |
  | `MAX_ADDRESSES_PER_HOSTNAME` | 64 |
  | `RETENTION_DAYS` | 3 (Standing Rule 7; raising it needs an approved plan) |
  | `MIN_SCHEDULE_INTERVAL_MINUTES` | 15 |
  | `MAX_POLICY_BYTES` | 1 MiB |

- **Defaults** (spec table): `allow_public` false, `max_addresses_per_job` 1,024, rates `global_pps` 100 / `per_host_pps` 5 / `max_concurrent` 64, `retention_days` 3, `require_ticket` false, no windows, no schedules, no announce.
- **Never targets**, whatever the policy says:
  - IPv4: 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/4, 240.0.0.0/4 (which includes 255.255.255.255);
  - IPv6: `::/128`, `::1/128`, `ff00::/8`.

  The ff02::1 discovery echo is Phase 2's single exception. It isn't a target, and this module never yields it.
- **Notation can't widen scope.** An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is checked as the IPv4 address. A CIDR written in mapped notation is rejected with "use IPv4 notation".
- **Public** means anything not in this private list:
  - IPv4: 10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16;
  - IPv6: fc00::/7, fe80::/10.

  Documentation and benchmark ranges count as public. Unknown space errs toward needing `allow_public`.
- **Platforms:** macOS and Linux. The file checks use `libc::fstat` on an `O_NOFOLLOW` descriptor, as `control_auth.rs` does.

## Review Focus

1. **Mapped and embedded notation:** `::ffff:127.0.0.1`, `::ffff:8.8.8.8` or `::ffff:10.0.0.0/104` used to slip past the never-target, public or scope checks. These are refused or normalized (Task 1 test `mapped_notation_is_checked_as_ipv4`).
2. **Malformed ranges:**
   - a backwards range (`10.0.0.9-10.0.0.1`);
   - mixed families (`10.0.0.1-::1`);
   - a prefix past the width (`/33`, `/129`);
   - host bits set (`10.0.0.1/24`);
   - octal-looking `010.0.0.1`.

   All are rejected with `request.target` or `scopes.include`, never reinterpreted (Task 1 `malformed_targets_are_rejected`).
3. **A hostname that resolves partly out of scope:** a mix of in-scope, out-of-scope, loopback and public addresses, as DNS rebinding would produce. The whole request is rejected and names the address (Task 4 `a_hostname_with_any_out_of_scope_address_rejects_the_request`).
4. **A misspelled policy field:** `"allow_pubic": true` or `"rate": {...}` is rejected as `policy.schema`, not ignored (Task 2 `unknown_fields_are_rejected`).
5. **Address-space edges:** an interval ending at 255.255.255.255 or `ffff:…:ffff`, and a count over a /0 v6 include. Iteration and counting neither overflow nor wrap (Task 1 `iteration_stops_at_the_top_of_the_space`, Task 4 `an_ipv6_slash_32_is_counted_and_rejected_without_walking`).

---

## File Structure

| File | Responsibility |
|---|---|
| `capture-agent/src/scan_policy/mod.rs` | `Rejection`, `ceilings`, re-exports |
| `capture-agent/src/scan_policy/addr.rs` | `TargetSpec` parsing, `Ranges<T>` interval sets, `TargetSet`, `is_public`, `never_target_set` |
| `capture-agent/src/scan_policy/schema.rs` | serde schema (`PolicyFile`), validation into `Policy`, `Policy::permits` |
| `capture-agent/src/scan_policy/load.rs` | path from env, safe open and read, `PolicyStatus` |
| `capture-agent/src/scan_policy/authorize.rs` | `ScanRequest` → `AuthorizedJob`, the `Resolver` trait, `SystemResolver` |
| `capture-agent/src/lib.rs` | `pub mod scan_policy;` |
| `capture-agent/fuzz/fuzz_targets/scan_targets.rs`, `fuzz/Cargo.toml`, `.github/workflows/ci.yml` | fuzz target, plus the CI path filter |
| `docs/active-scanning-policy.md`, `docs/examples/scan-policy.json` | schema reference and a checked-in example the tests parse |

---

### Task 1: Target syntax and interval sets

**Files:** create `capture-agent/src/scan_policy/mod.rs` and `capture-agent/src/scan_policy/addr.rs`; modify `capture-agent/src/lib.rs`.

**Interfaces (produces):**
- `pub struct Rejection { pub rule: String, pub detail: String }` with `Rejection::new(rule: &str, detail: impl Into<String>)` and `Display` (`"<rule>: <detail>"`), in `mod.rs`.
- `pub enum TargetSpec { Addr(IpAddr), Cidr(IpAddr, u8), Range(IpAddr, IpAddr), Host(String) }`.
- `pub fn parse_target(s: &str, rule: &str) -> Result<TargetSpec, Rejection>`. It accepts an address, `addr/len`, `a-b` (same family, `a <= b`) or a hostname (ASCII letters, digits, `-` and `.`, at most 253 bytes, with at least one letter). Host bits set in a CIDR is a rejection.
- `pub struct Ranges<T>`: sorted, merged, inclusive `(T, T)` pairs for `T = u32` and `u128`, with:
  - `union`, `subtract` and `intersect`;
  - `len() -> u128`, saturating;
  - `contains(T) -> bool`;
  - `iter() -> impl Iterator<Item = T>`, which is lazy and never overflows at `T::MAX`.
- `pub struct TargetSet { pub v4: Ranges<u32>, pub v6: Ranges<u128> }`, with:
  - `from_spec(&TargetSpec) -> TargetSet` (panics on `Host`; callers resolve first);
  - `len() -> u128`;
  - `contains(IpAddr) -> bool`;
  - `iter() -> impl Iterator<Item = IpAddr>`, all v4 then all v6.
- `pub fn normalize(ip: IpAddr) -> IpAddr`, which maps `::ffff:a.b.c.d` to v4.
- `pub fn is_public(ip: IpAddr) -> bool`.
- `pub fn never_target_set() -> TargetSet`.

- [ ] **Step 1: Write the failing tests** in `addr.rs` `mod tests`:
  - `targets_parse`:
    - `"10.0.0.5"` is `Addr`;
    - `"10.0.0.0/30"` is `Cidr(_, 30)`;
    - `"10.0.0.1-10.0.0.3"` is `Range`;
    - `"printer.local"` is `Host`;
    - `"2001:db8::/126"` is `Cidr(_, 126)`.
  - `malformed_targets_are_rejected`: each of the following is `Err` with `rule == "request.target"`: `"10.0.0.9-10.0.0.1"`, `"10.0.0.1-::1"`, `"10.0.0.0/33"`, `"::/129"`, `"10.0.0.1/24"`, `"010.0.0.1"`, `""`, `"a".repeat(254)`, `"1234"`, `"host name"`.
  - `mapped_notation_is_checked_as_ipv4`:
    - `normalize("::ffff:127.0.0.1")` is `127.0.0.1`;
    - `never_target_set().contains(normalize(..))` is true;
    - `parse_target("::ffff:10.0.0.0/104", ..)` is `Err` with detail containing `"use IPv4 notation"`.
  - `interval_algebra`: `[10.0.0.0/30] ∪ [10.0.0.2-10.0.0.5]` has `len` 6; subtracting `10.0.0.3` leaves `len` 5 and `!contains(10.0.0.3)`; and `iter()` yields exactly 10.0.0.0, .1, .2, .4, .5.
  - `iteration_stops_at_the_top_of_the_space`: `Range(255.255.255.254, 255.255.255.255)` iterates exactly two addresses; the same holds at v6 `ffff:…:fffe`–`ffff:…:ffff`.
  - `public_classification`:
    - `is_public` is false for 10.1.2.3, 172.31.0.1, 192.168.0.1, 100.64.0.1, 169.254.1.1, fd00::1 and fe80::1;
    - it's true for 8.8.8.8, 172.32.0.1, 192.0.2.1 and 2001:db8::1.
  - `never_targets`: `never_target_set()` contains 0.0.0.0, 127.0.0.1, 224.0.0.1, 255.255.255.255, 240.0.0.1, `::`, `::1` and ff02::1, and doesn't contain 10.0.0.1.

- [ ] **Step 2: Run.** `cd capture-agent && cargo test --locked --lib scan_policy::addr`. Expected: compile failure (module missing).
- [ ] **Step 3: Implement** the Interfaces above. The `Ranges<T>` algebra is generic over a small private trait implemented for `u32` and `u128`, with `MAX`, `checked_add(1)` and `checked_sub(1)`. `iter()` walks each pair with `checked_add` and stops at `None`.
- [ ] **Step 4: Run.** The same command. Expected: 7 passed.
- [ ] **Step 5: Commit.** `KAN-401: scan target syntax and interval sets`.

### Task 2: Policy schema and validation

**Files:** create `capture-agent/src/scan_policy/schema.rs` and `docs/examples/scan-policy.json`.

**Interfaces:**
- Consumes `parse_target`, `TargetSet`, `Ranges`, `is_public`, `never_target_set`, `normalize` and `Rejection` (Task 1).
- Produces:
  - `pub fn parse_policy(json: &[u8]) -> Result<Policy, Rejection>`;
  - `pub struct Policy`, validated, with public read-only accessors:
    - `scope(name) -> Option<&Scope>`;
    - `allow_public()`;
    - `max_addresses_per_job() -> u64`;
    - `port_set_allowed(name) -> bool`;
    - `profile(name) -> Option<&Profile>`;
    - `profile_for(scope, ip) -> &Profile`, which gives `fragile` when `fragile_hosts` contains `ip`;
    - `require_ticket()`;
    - `rates() -> Rates`;
    - `retention_days() -> u32`.
  - `pub struct Scope { pub name: String, pub include: TargetSet, pub exclude: TargetSet, pub interface: Option<String>, pub profile: String }`.
  - `pub fn permits(&self, scope: &str, ip: IpAddr) -> bool`, the oracle. It checks each raw include and exclude entry directly (not through `Ranges`), plus never-target and public. It's deliberately written separately from the interval code.

**Schema** (`#[serde(deny_unknown_fields)]` on every struct; `version` must be `1`):

```json
{
  "version": 1,
  "scopes": [{"name": "home-lan", "include": ["192.168.1.0/24"], "exclude": ["192.168.1.1"],
              "interface": "en0", "profile": "normal"}],
  "allow_public": false,
  "max_addresses_per_job": 1024,
  "ports": {"web": {"tcp": ["80", "443", "8000-8100"], "udp": []}},
  "allow_all_ports": false,
  "rates": {"global_pps": 100, "per_host_pps": 5, "max_concurrent": 64},
  "profiles": {"slow": {"per_host_pps": 1, "tcp_only": true, "greetings": false}},
  "fragile_hosts": ["192.168.1.50"],
  "windows": {"timezone": "local", "allowed": [{"days": ["sat", "sun"], "start": "01:00", "end": "05:00"}]},
  "schedules": [{"name": "nightly", "scope": "home-lan", "port_set": "top100", "profile": "normal", "interval_minutes": 1440}],
  "require_ticket": false,
  "announce": {"scanner_id": "nm-sensor-1", "source_addresses": ["192.168.1.10"]},
  "retention_days": 3
}
```

Only `version` and `scopes` are required.

**Built-in names:**
- Port sets: `top100` and `common_udp` are always allowed; `all` needs `allow_all_ports`. Their contents land with KAN-406/KAN-407; here they are names only.
- Profiles: `normal` uses `rates`. `fragile` is 1 pps per host, TCP only, no greetings. Both names are reserved.

**Rule names:** `policy.schema`, `policy.version`, `scopes`, `scopes.include`, `scopes.exclude`, `scopes.entries`, `allow_public`, `max_addresses_per_job`, `ports`, `rates`, `profiles`, `fragile_hosts`, `windows`, `schedules`, `announce`, `retention_days`.

- [ ] **Step 1: Write the failing tests**:
  - `the_documented_example_parses`: `parse_policy(include_bytes!("../../../docs/examples/scan-policy.json"))` is `Ok`, and `scope("home-lan")` excludes 192.168.1.1.
  - `defaults_apply_when_omitted`: `{"version":1,"scopes":[…]}` gives `max_addresses_per_job` 1024, rates (100, 5, 64), `retention_days` 3, `allow_public` false, `port_set_allowed("top100")` true and `port_set_allowed("all")` false.
  - `unknown_fields_are_rejected`: `"allow_pubic": true` at the top level, and `"rate"` inside a scope, are each `policy.schema`.
  - `ceilings_reject_not_clamp`: each of the following is rejected with the given rule:

    | Input | Rule |
    |---|---|
    | `max_addresses_per_job` 65,537 | `max_addresses_per_job` |
    | `global_pps` 1,001 | `rates` |
    | `per_host_pps` 51 | `rates` |
    | `max_concurrent` 257 | `rates` |
    | `retention_days` 4 | `retention_days` |
    | `interval_minutes` 14 | `schedules` |
    | a scope with 257 entries | `scopes.entries` |
    | 65 scopes | `scopes` |

  - `public_includes_need_allow_public`: an include of `8.8.8.0/24` with `allow_public` false is `allow_public`, and the same include with `allow_public` true is `Ok`. An include of `10.0.0.0/7`, which spans 11/8, is `allow_public`.
  - `never_targets_in_an_include_are_refused`: an include of `127.0.0.0/8` or `224.0.0.0/4` is `scopes.include`, with a detail naming the never-target range. An include that merely overlaps one, such as `0.0.0.0/0` with `allow_public` true, loads; the never-targets are removed at authorization.
  - `references_must_resolve`: a schedule naming an unknown scope, port set or profile is `schedules`. A scope naming an unknown profile is `scopes`. Redefining `normal` or `fragile` is `profiles`. Using `all` in a schedule without `allow_all_ports` is `ports`.
  - `schedules_need_windows`: schedules with no `windows` is `schedules`, detail `"schedules need windows"`.
  - `windows_are_well_formed`: each of the following is `windows`:
    - `"timezone": "America/New_York"`, with detail `"use \"local\" or a fixed offset like \"UTC-05:00\""`;
    - `start` equal to `end`;
    - `"25:00"`;
    - day `"funday"`.

    `"UTC+05:30"` and an end before the start (crossing midnight) are `Ok`.
  - `duplicate_names_are_rejected`: two scopes named `lan` is `scopes`; two schedules with one name is `schedules`.
  - `fragile_hosts_pick_the_fragile_profile`: `profile_for("home-lan", 192.168.1.50)` is `fragile`, and `.51` is `normal`.
  - `permits_matches_the_rules`: for the example policy, `permits` is:
    - true for 192.168.1.20;
    - false for .1 (excluded), 192.168.2.1 (outside) and 127.0.0.1;
    - false for an unknown scope.

- [ ] **Step 2: Run.** `cargo test --locked --lib scan_policy::schema`. Expected: compile failure.
- [ ] **Step 3: Implement.** serde structs mirror the JSON; `validate` turns them into `Policy`. Validation order: version, then scope count and entries, then targets and never-targets, then public, then ceilings, then names and references, then windows. The first failure wins. Port entries are a port `"1-65535"` or a range `"a-b"`; 0 or a backwards range is `ports`.
- [ ] **Step 4: Run.** The same command. Expected: 12 passed.
- [ ] **Step 5: Commit.** `KAN-401: scan policy schema, validation and ceilings`.

### Task 3: Safe policy file loading

**Files:** create `capture-agent/src/scan_policy/load.rs`.

**Interfaces:**
- Consumes `parse_policy` and `Rejection`.
- Produces:
  - `pub enum PolicyStatus { Available(Arc<Policy>), Unavailable(Rejection) }`;
  - `pub fn policy_path() -> Result<PathBuf, Rejection>`, which reads `ACTIVE_SCAN_POLICY_FILE`, falling back to `$HOME/.network-monitor/scan-policy.json`. It never creates directories, and a relative path is `policy.file`.
  - `pub fn load(path: &Path) -> PolicyStatus`.

**Checks**, every failure `policy.file` with a specific detail:
- The path is absolute.
- The immediate parent is not a symlink (`symlink_metadata`).
- The file is opened with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` and checked with `fstat` on that descriptor (no race between check and read):
  - `S_IFREG`;
  - `st_uid == geteuid()`;
  - `mode & 0o7777` is `0o600` or `0o400`;
  - `st_nlink == 1`;
  - `st_size <= MAX_POLICY_BYTES`.
- The read is capped at `MAX_POLICY_BYTES + 1`, and a longer file is rejected.
- Then `parse_policy`. Its rejection passes through unchanged.

- [ ] **Step 1: Write the failing tests** (`tempfile`-free: a directory under `std::env::temp_dir()` named per test with the pid; removed at the end):
  - `a_0600_and_a_0400_file_load`: both are `Available`.
  - `a_missing_file_is_unavailable`: rule `policy.file`, detail containing `"not found"`.
  - `group_or_world_bits_are_refused`: 0640 and 0644 are refused, with detail containing `"mode"`.
  - `a_symlinked_file_is_refused`: a symlink to a valid 0600 file is `Unavailable`.
  - `a_symlinked_parent_is_refused`.
  - `a_hard_linked_file_is_refused`: an `nlink` of 2.
  - `a_directory_is_refused`.
  - `an_oversized_file_is_refused`: 1 MiB + 1 bytes of spaces.
  - `an_invalid_policy_reports_its_rule`: a 0600 file with `"retention_days": 9` is `Unavailable` with rule `retention_days`.
  - `relative_env_path_is_refused`: `policy_path` with the env var set to `"scan.json"`. Use a serial env guard: tests that set env vars share one `static ENV_LOCK: Mutex<()>`.

  `st_uid` can't be tested without root. That's a deliberate gap, noted in the doc comment.

- [ ] **Step 2: Run.** `cargo test --locked --lib scan_policy::load`. Expected: compile failure.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: 10 passed.
- [ ] **Step 5: Commit.** `KAN-401: load the scan policy file with the token file's checks`.

### Task 4: Request authorization

**Files:** create `capture-agent/src/scan_policy/authorize.rs`.

**Interfaces:**
- Consumes `Policy`, `Scope`, `TargetSet`, `parse_target`, `normalize`, `is_public`, `never_target_set` and `Rejection`.
- Produces:
  - `pub struct ScanRequest { pub scope: String, pub targets: Vec<String>, pub port_set: String, pub profile: Option<String>, pub ticket: Option<String> }`. Empty `targets` means the whole scope.
  - `pub trait Resolver { fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>>; }`.
  - `pub struct SystemResolver;`, which uses `(host, 0).to_socket_addrs()`. It blocks; KAN-402 calls it from `spawn_blocking`.
  - `pub struct AuthorizedJob { pub scope: String, pub requested: Vec<String>, pub targets: TargetSet, pub count: u64, pub port_set: String, pub profile: String, pub ticket: Option<String> }`. `targets` is the effective set, and `count == targets.len()`.
  - `pub fn authorize(policy: &Policy, req: &ScanRequest, resolver: &dyn Resolver) -> Result<AuthorizedJob, Rejection>`.

**Order**; the first failure is returned, naming its rule:
1. `request.scope`: the scope is unknown.
2. `require_ticket`: a ticket is required, and it's missing or blank. A ticket is at most 128 bytes, printable ASCII (`request.ticket` otherwise).
3. `ports` / `allow_all_ports`: the port set.
4. `profiles`: the profile, defaulting to the scope's.
5. `request.target`: the target count is over `MAX_TARGETS_PER_REQUEST`, or a target fails to parse.
6. Each hostname is resolved once:
   - `request.resolve` if resolution fails, returns nothing, or returns more than `MAX_ADDRESSES_PER_HOSTNAME` addresses;
   - every address is normalized.
7. Each requested spec, and each resolved address, must lie **entirely** inside the scope's include. Otherwise the whole request fails with `scopes.include`, with a detail naming the target and, for a hostname, the address.
8. A public address with `allow_public` false is `allow_public`.
9. Effective set = requested (or the whole include) − scope exclude − `never_target_set()`. Requested addresses inside an exclude are dropped, not refused.
10. `count == 0` is `request.empty`, detail `"no addresses left after excludes"`.
11. `count > max_addresses_per_job` is `max_addresses_per_job`, with the count in the detail. Nothing is iterated before this check.

- [ ] **Step 1: Write the failing tests** (a `FakeResolver(HashMap<&str, Vec<IpAddr>>)`):
  - `a_whole_scope_request_is_the_include_minus_excludes`: the example policy, empty targets, gives count 255 (the /24's 256 addresses minus the excluded .1; .0 and .255 stay in, see R4).
  - `a_target_outside_the_include_is_rejected_by_name`: `"192.168.2.5"` is `scopes.include`, detail containing `192.168.2.5`.
  - `a_partly_outside_cidr_is_rejected`: `"192.168.1.0/23"` is `scopes.include`.
  - `excluded_addresses_are_dropped`: `["192.168.1.1-192.168.1.3"]` gives count 2, with `targets` not containing .1.
  - `a_fully_excluded_request_is_empty`: `["192.168.1.1"]` is `request.empty`.
  - `a_hostname_with_any_out_of_scope_address_rejects_the_request`: the resolver returns `[192.168.1.20, 127.0.0.1]` and the request is `scopes.include`, detail naming `127.0.0.1`. The same holds for `[192.168.1.20, 8.8.8.8]`.
  - `a_hostname_is_resolved_once`: a counting resolver is called exactly once for a hostname listed once.
  - `public_targets_need_allow_public_and_an_include`: with `allow_public` false, a scope including `8.8.8.8` can't load (Task 2). With `allow_public` true and include `8.8.8.0/30`, a request for `8.8.8.1` is `Ok`, and one for `8.8.4.4` is `scopes.include`.
  - `an_ipv6_slash_32_is_counted_and_rejected_without_walking`: a scope with include `fd00::/8` and request `fd00::/32` is `max_addresses_per_job` and returns in under 50 ms. The count saturates; the detail shows it.
  - `the_ticket_rule_applies`: with `require_ticket` true, no ticket is `require_ticket` and `"CHG-1"` is `Ok`.
  - `property_every_yielded_address_is_permitted`: 2,000 seeded cases (xorshift64, seed fixed and printed on failure). Each builds a random valid policy inside `10.0.0.0/22`, and inside `fd00::/118` for v6, with 1–4 includes, 0–4 excludes, `fragile_hosts` and random requests. For every `Ok` job:
    - `job.targets.iter().all(|ip| policy.permits(&scope, ip))`;
    - `job.count == job.targets.iter().count()`;
    - every address in the universe that is `permits` **and** in the request is yielded.

    For every `Err`, `rule` is non-empty.

- [ ] **Step 2: Run.** `cargo test --locked --lib scan_policy::authorize`. Expected: compile failure.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: 11 passed. Then `cargo test --locked --lib scan_policy`, all green.
- [ ] **Step 5: Commit.** `KAN-401: authorize scan requests against the policy`.

### Task 5: Fuzz target

**Files:** create `capture-agent/fuzz/fuzz_targets/scan_targets.rs`; modify `capture-agent/fuzz/Cargo.toml` (new `[[bin]]` like `display_filter`) and `.github/workflows/ci.yml`:
- add `src/scan_policy/` to the path filter at the `run_fuzz` grep (line 179);
- add a `Fuzz scan_targets` step, `cargo +nightly fuzz run scan_targets -- -max_total_time=30`, after `Fuzz display_filter`, with the same `if:`;
- update the target count in the comment at line 144.

**Property:**
- The input's first byte splits it into policy bytes and request bytes. The request is a newline-separated list: scope, port set, then targets.
- The resolver maps any hostname to the address made from a hash of its bytes, alternating v4 and v6.
- `parse_policy` never panics. On `Ok`, `authorize` never panics. On `Ok(job)`, the first 4,096 addresses of `job.targets.iter()` all satisfy `policy.permits`, and `job.count <= policy.max_addresses_per_job()`.

- [ ] **Step 1: Write** the target, and a seed corpus file containing the example policy plus a request.
- [ ] **Step 2: Run.** `cd capture-agent/fuzz && cargo +nightly fuzz run scan_targets -- -max_total_time=60`. Expected: no crash. Record the run count. If nightly isn't installed locally, record that as skipped; CI runs it.
- [ ] **Step 3: Run.** `(cd capture-agent/fuzz && cargo fmt --check)`. Expected: clean.
- [ ] **Step 4: Commit.** `KAN-401: fuzz scan policy parsing and target authorization`.

### Task 6: Documentation

**Files:** create `docs/active-scanning-policy.md`; modify `docs/security.md` (a short "Scanning policy (KAN-401)" paragraph linking to the new doc; the full "Scanning" guidance section is KAN-411) and `.ai/BACKLOG_RUNBOOK.md` (one line).

`docs/active-scanning-policy.md` covers:
- status: the policy is read by the agent only once KAN-402 lands; until then it's library code and tests;
- file location and checks;
- every field, with its default and ceiling;
- the rule-name table;
- the target syntax;
- the never-target and private lists;
- the request authorization order;
- a pointer to `docs/examples/scan-policy.json`.

It doesn't describe scanning behaviour that doesn't exist yet.

- [ ] **Step 1: Write** the doc. Check that every rule name in it appears in `schema.rs`/`authorize.rs`: `grep -o '\`[a-z_.]*\`'` and compare by eye.
- [ ] **Step 2: Run** the whole Rust check from CLAUDE.md §4 and `node .github/scripts/check-agent-docs-sync.mjs`. Expected: all green.
- [ ] **Step 3: Commit.** `KAN-401: document the scan policy file`.

---

## Rulings made in this plan

- **R1, library only:** KAN-401 adds no `main.rs` or wire change. Loading at start and `reload_scan_policy` move to KAN-402, together with the `ACTIVE_SCAN` flag. *Cost if wrong:* KAN-401's "reads at start" scope line lands one issue later.
- **R2, whole-request rejection:** a requested target or a resolved address that isn't entirely inside the scope's include rejects the whole request. It isn't clipped. Excludes drop addresses silently, because carving out is what they're for. *Cost if wrong:* a broad request has to be narrowed by hand.
- **R3, time zones:** `windows.timezone` is `"local"` or a fixed `UTC±HH:MM`. IANA names are refused, because resolving them needs a tz database dependency. *Cost if wrong:* a DST-observing site writes two windows or uses `local`.
- **R4, broadcast:** only the limited broadcast (255.255.255.255) is a never-target. A subnet's own network and broadcast addresses depend on the interface's prefix, which S4 (discovery) knows. *Cost if wrong:* a /24 whole-scope job includes .0 and .255 until S4.
- **R5, ceilings:** the ceiling values in Global Constraints are Claude's; the spec says only "hard ceilings in code". Retention is capped at the 3-day default, because raising it needs an approved plan. *Cost if wrong:* a corporate user hits a ceiling and asks for an approved change.
- **R6, built-in port sets:** `top100`, `common_udp` and `all` are names only until KAN-406/KAN-407 define their contents.
- **R7, schedules:** schedules without windows are a load error, not a silently inert setting.
