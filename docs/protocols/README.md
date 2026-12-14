# Protocol registry snapshot and coverage catalog

Checked-in copies of IANA's two protocol registries, and the catalog that records how far Network Monitor decodes each entry. Spec: `docs/superpowers/specs/2026-12-13-protocol-coverage-design.md` ("Part 1: Naming").

**Sources:**
- [Protocol Numbers](https://www.iana.org/assignments/protocol-numbers/protocol-numbers-1.csv)
- [Service Name and Transport Protocol Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv)

**Last refreshed:** 2026-12-14

## Files

| File | What it holds |
|---|---|
| `lib/data/iana-protocol-numbers.json` | IP protocol number → `{ keyword, name }`, for every number with a real protocol (status `named` before curation). Reserved, experimental, "any …" placeholder and unassigned numbers are left out. |
| `lib/data/iana-service-names.json` | Transport (`tcp`, `udp`, `sctp`, `dccp`, or `any` for registrations IANA lists without one) → port → every `{ service, description }` registered there, in registry order. Port ranges are expanded. |
| `docs/protocols/ip-protocol-numbers.csv` | The IP protocol catalog: one row per registry entry, plus `status`. |
| `docs/protocols/service-names-port-numbers.csv` | The port catalog: one row per registration with both a service name and a port, plus `status`. |

Both JSON files are the source for the UI's names (KAN-363). Nothing fetches them at build or run time.

## Refreshing

```sh
node scripts/protocols/refresh-iana.mjs              # fetch from iana.org
node scripts/protocols/refresh-iana.mjs --from DIR   # use local copies of the two CSVs
```

Run it by hand only, and commit what it changes. It regenerates the JSON and both catalogs from the registries:
- whitespace in cells is collapsed;
- `unauthorized_use_reported` becomes `yes` or empty.

The date above changes only when an output changes, so a second run with no IANA change leaves the tree untouched.

## What ships: `decoders.json`

`docs/protocols/decoders.json` declares what the agent decodes today:
- `ip_protocols`: IP protocol numbers the parser turns into a known transport;
- `length_only_ip_protocols`: IPv6 extension headers it skips by length;
- `ports`: (port, transport) pairs a hand-written decoder handles;
- `descriptions`: protocols shipped as descriptions (empty until E1).

Two checks keep it and the catalog honest (KAN-364):
- `capture-agent/tests/catalog_decoders.rs` runs every entry through the real parser or L7 sniffer and fails if any isn't decoded. It also fails in three other cases, so add a check with each new decoder:
  - an entry names a decoder the test doesn't know;
  - a decoder is paired with the wrong IP protocol number;
  - a port is outside the ports that decoder applies to (its `decoder_ports` table). HTTP, DNS and TLS are also sniffed by content on any port, so a payload check alone wouldn't prove a port.
- `node scripts/protocols/check-catalog.mjs` (CI, Web job) fails when:
  - a `decoded` or `encrypted` row has nothing in `decoders.json` decoding it;
  - a declared decoder or description has no `decoded`/`encrypted` row;
  - `length-only` rows and `length_only_ip_protocols` differ;
  - a `needs-code` row has no `issue` column holding a `KAN-n` key.
  - a range row (`148-252`, `6000-6063`) is marked `decoded`, `encrypted` or `length-only`, or a declared value is covered only by a range row. Split the range so the value has its own row; a range never vouches for a decoder.

A PR that ships or removes a decoder updates `decoders.json` and the catalog together. The first `needs-code` row adds an `issue` column after `status`; the refresh script keeps it (see above).

## Catalog `status`

The values are the spec's:

| Status | Meaning | Set by |
|---|---|---|
| `decoded` | A description or hand-written decoder ships it | hand, or the issue that ships it |
| `no-public-spec` | Proprietary or undocumented: named, and the UI says so | the range triage issues |
| `encrypted` | Cleartext headers decoded, payload not | the issue that ships it |
| `needs-code` | Linked to an issue | the issue that moves it |
| `length-only` | Skipped over for its length, no fields | hand |
| `named` | Named from the registry, not decoded (Part 1 only) | the refresh script |
| `reserved` | No protocol to decode: reserved, experimental, or "any …" placeholders | the refresh script |
| `unassigned` | No protocol to decode | the refresh script |

A refresh keeps the first five, and every column after `status`, by row key: the number for IP protocols; service, port and transport for ports. It recomputes the last three from the registry. It refuses to run, and writes nothing, in three cases:
- a catalog row holds a value outside this list;
- a row with a curated status or a filled extra column no longer matches a registry row (IANA renamed, split or removed it), so it has to be carried over by hand;
- a port or protocol-number cell isn't a number or range within 0–65535 or 0–255.
