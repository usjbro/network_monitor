# Active Scanning Policy File (KAN-401)

The scan policy file says what the agent may scan, how fast and when. The agent is the enforcement point. The relay, browser and CLI can only ask for scans that fall inside the policy, and every refusal names the rule that blocked it.

**Status:** library code and tests only, in `capture-agent/src/scan_policy/`. Nothing reads the file yet:
- KAN-402 adds the `ACTIVE_SCAN=1` flag, loads the policy at start and on `reload_scan_policy`, and reports it in `scan_policy_status`.
- Later issues in epic KAN-400 do the scanning itself.

Spec: `docs/superpowers/specs/2026-12-13-active-scanning-design.md` §2. A complete example is `docs/examples/scan-policy.json`, which the tests parse.

## Where it lives and what the file must be

- **Path:** `ACTIVE_SCAN_POLICY_FILE`, an absolute path. When unset, `$HOME/.network-monitor/scan-policy.json`. Nothing is created.
- **The file's directory:**
  - not a symlink (the directories above it may be);
  - owned by the agent's user;
  - mode `0700`.
- **The file:**
  - a regular file, not a symlink;
  - owned by the agent's user;
  - mode `0600` or `0400`;
  - exactly one hard link;
  - at most 1 MiB.

  It's opened relative to the checked directory and checked on its own descriptor, as `AGENT_TOKEN_FILE` is.
- **No fallback:** a missing, unreadable or invalid file makes scanning unavailable, with the reason. No part of a broken file is used.

## Fields

Every object refuses unknown fields, so a misspelling is an error, not a silently ignored setting. Only `version` and `scopes` are required.

| Field | Meaning | Default | Limit in code |
|---|---|---|---|
| `version` | Schema version | required, must be `1` | |
| `scopes[]` | `name`, `include` (required), `exclude`, `interface`, `profile` (default `normal`) | required, at least one | 64 scopes; 256 include + exclude entries per scope |
| `allow_public` | Allow public addresses. Each must also be inside an `include`. | `false` | |
| `max_addresses_per_job` | Most addresses one job may scan, after excludes | 1,024 | 65,536 |
| `ports` | Named custom port sets: `{"tcp": [...], "udp": [...]}`, each entry a port or `a-b` | none | more than 1,024 ports on either transport needs `allow_all_ports` |
| `allow_all_ports` | Permit the built-in `all` set (1–65535) | `false` | |
| `rates` | `global_pps`, `per_host_pps` (at most `global_pps`), `max_concurrent` | 100, 5, 64 | 1,000, 50, 256 |
| `profiles` | Custom profiles: `per_host_pps`, `tcp_only`, `greetings` | none | `per_host_pps` at most `rates.per_host_pps` |
| `fragile_hosts` | Addresses, prefixes or ranges that always use the `fragile` profile | empty | |
| `windows` | `timezone` (`"local"` or a fixed offset such as `"UTC-05:00"`) and `allowed[]`: `days` (`mon` … `sun`), `start` and `end` (`HH:MM`; an end before the start crosses midnight) | none | |
| `schedules[]` | `name`, `scope`, `port_set`, `profile` (default `normal`), `interval_minutes` | none | at least 15 minutes; needs `windows` |
| `require_ticket` | Every manual job must carry a ticket reference | `false` | ticket at most 128 bytes of printable ASCII |
| `announce` | `scanner_id` (1–64 letters, digits, `.`, `_`, `-`) and `source_addresses` | none | |
| `retention_days` | How long results are kept | 3 | 3 (Standing Rule 7: longer needs an approved plan) |

A value over a limit is refused, never reduced to the limit. Numbers are plain ASCII digits: a sign, a space or a leading zero on a prefix length is refused.

**Which profile probes a host:** the job's profile (the scope's, or a gentler one the request picked), except that an address in `fragile_hosts` always gets `fragile`.

**Built-in names:**
- Port sets: `top100` and `common_udp` are always allowed; `all` needs `allow_all_ports`. Their contents are defined by the TCP and UDP scanning issues (KAN-406, KAN-407).
- Profiles: `normal` uses `rates`. `fragile` is 1 probe per second per host, TCP only, no greetings. Both names are reserved.

IANA time zone names are refused, because resolving them would need a time-zone database dependency. Use `local` or a fixed offset.

## Targets

**Syntax:** an address (`192.168.1.20`), a prefix with no host bits set (`192.168.1.0/24`), a same-family range (`192.168.1.10-192.168.1.20`), or, in a request only, a hostname. Scopes and `fragile_hosts` take addresses, prefixes and ranges only. An IPv4-mapped IPv6 address (`::ffff:10.0.0.7`) is the IPv4 address it reaches, and a mapped prefix longer than /96 is refused ("use IPv4 notation").

**Never scanned**, whatever the policy says:

| Range | What it is |
|---|---|
| `0.0.0.0/8`, `127.0.0.0/8` | this host, loopback |
| `224.0.0.0/4` | multicast |
| `240.0.0.0/4` | reserved, includes 255.255.255.255 |
| `169.254.169.254`, `fd00:ec2::254` | cloud instance metadata |
| `::/96` | IPv4-compatible, includes `::` and `::1` |
| `::ffff:0:0/96`, `::ffff:0:0:0/96` | IPv4-mapped and IPv4-translated |
| `64:ff9b::/96`, `64:ff9b:1::/48` | NAT64, well-known and local-use |
| `2002::/16`, `2001::/32` | 6to4 and Teredo |
| `ff00::/8` | IPv6 multicast |

The well-known IPv6 blocks that embed an IPv4 address are there so an IPv6 range can't reach an IPv4 address in disguise through them. A site's own NAT64 prefix (RFC 6052) can sit anywhere, even inside `fc00::/7`, and can't be recognized: put it in the scope's `exclude`. Phase 2's single ff02::1 discovery echo is not a target and doesn't pass through here.

**Private** (scannable without `allow_public`): `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fc00::/7` and `fe80::/10`. Everything else is public, including carrier-grade NAT (`100.64.0.0/10`, which holds other customers' addresses) and the documentation ranges.

A subnet's own network and broadcast addresses (a /24's `.0` and `.255`) are not removed yet. That needs the interface's prefix, which discovery (KAN-404) knows.

## How a request is checked

A request names a scope, its targets (empty means the whole scope), a port set, an optional profile and an optional ticket. The checks run in this order, and the first failure is returned:

| Step | Rule on failure |
|---|---|
| The scope exists | `request.scope` |
| The ticket is at most 128 bytes of printable ASCII, and present if `require_ticket` | `request.ticket`, `require_ticket` |
| The port set is allowed | `ports`, `allow_all_ports` |
| The profile exists and is no less gentle than the scope's (rate no higher, `tcp_only` and no-greetings kept) | `profiles` |
| At most 256 targets, each well formed | `request.target` |
| Each hostname resolves, once, to 1–64 addresses, none of them never scanned | `request.resolve` (names the address) |
| Every target and every resolved address lies entirely inside the scope's include | `scopes.include` (the whole request fails; nothing is trimmed) |
| No public address unless `allow_public` | `allow_public` |
| Excluded addresses and never-targets are dropped; something must be left | `request.empty` |
| The count is within `max_addresses_per_job` | `max_addresses_per_job` |

Counting is arithmetic over ranges: no address list is built, so a request for an IPv6 /32 is refused as quickly as one for a /24. The job's targets are walked lazily when it runs.

## Rule names

These are the stable names a refusal can carry.

**When the file loads:** `policy.file`, `policy.schema`, `policy.version`, `scopes`, `scopes.include`, `scopes.exclude`, `scopes.entries`, `allow_public`, `allow_all_ports`, `max_addresses_per_job`, `ports`, `rates`, `profiles`, `fragile_hosts`, `windows`, `schedules`, `announce`, `retention_days`.

**When a request is checked:** `request.scope`, `request.ticket`, `require_ticket`, `ports`, `allow_all_ports`, `profiles`, `request.target`, `request.resolve`, `scopes.include`, `allow_public`, `request.empty`, `max_addresses_per_job`.

## Tests

- **Unit tests:** `cargo test --lib scan_policy`.
- **Randomized test:** `property_every_yielded_address_is_permitted` checks 2,000 seeded policies and requests. Every address a job yields must pass `Policy::permits`, a per-address check written apart from the range code. Every permitted address that was asked for must be yielded.
- **Fuzz target:** `scan_targets` (`capture-agent/fuzz/`) checks the same property on arbitrary input.
- **Not covered:** the owner checks can't be tested without root.
