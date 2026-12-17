// KAN-210: the shared observability data model, mirroring
// capture-agent/src/model/. The living reference is docs/data-model.md.
// The canonical-form helpers agree with Rust through the shared fixtures
// in capture-agent/tests/fixtures/model/. Imports nothing from ./types,
// which re-exports from here.

/** What evidence is about (moved from SecuritySubject, KAN-414). */
export type Subject =
  | { kind: 'device'; ip?: string; mac?: string }
  | { kind: 'flow'; id: string }
  | { kind: 'service'; ip: string; port: number; transport: string }
  | { kind: 'external'; address?: string; name?: string };

export const EVIDENCE_KINDS = ['frame', 'flow', 'scan_result', 'log', 'advisory', 'indicator'] as const;
export type EvidenceKind = (typeof EVIDENCE_KINDS)[number];

/** A reference to raw data a derived record cites (moved from SecurityEvidence). */
export interface EvidenceRef {
  kind: EvidenceKind;
  id: string;
  /** The detector that produced a frame or flow reference. */
  source?: string;
  /** The data has aged out; the reference is kept. */
  expired?: true;
}

export const COMPLETENESS = ['complete', 'partial', 'insufficient_samples'] as const;
export type Completeness = (typeof COMPLETENESS)[number];

export const RETENTION_CLASSES = ['live', 'short', 'summary', 'recording'] as const;
export type RetentionClass = (typeof RETENTION_CLASSES)[number];

export const ADDRESS_LINK_SOURCES = ['arp', 'ndp', 'dhcp', 'frame', 'scan'] as const;
export type AddressLinkSource = (typeof ADDRESS_LINK_SOURCES)[number];

/** One observed device: never assigned, never merged. A value, not an id. */
export type DeviceKey = { mac: string; macRandomized?: true } | { ip: string; interfaceEpoch: number };

/** The record that an IP was seen with a MAC. Not sent yet (KAN-247, KAN-404). */
export interface AddressLink {
  ip: string;
  mac: string;
  interface: string;
  interfaceEpoch: number;
  firstSeenMs: number;
  lastSeenMs: number;
  source: AddressLinkSource;
}

const HEX_OCTET = /^[0-9a-fA-F]{2}$/;

/** Six two-digit hex octets, all `:` or all `-`; lowercase with colons. */
export function canonicalMac(s: string): string | null {
  const octets = s.split(s.includes('-') ? '-' : ':');
  if (octets.length !== 6 || !octets.every((o) => HEX_OCTET.test(o))) return null;
  return octets.join(':').toLowerCase();
}

/** The locally-administered bit of a canonical MAC. Never changes the key. */
export function isMacRandomized(mac: string): boolean {
  const first = Number.parseInt(mac.slice(0, 2), 16);
  return Number.isInteger(first) && (first & 0x02) !== 0;
}

const DEC_OCTET = /^(0|[1-9][0-9]{0,2})$/;
const HEX_GROUP = /^[0-9a-fA-F]{1,4}$/;

/** Strict dotted IPv4, as Rust's parser: no leading zeros, each ≤ 255. */
function parseIpv4(s: string): number[] | null {
  const parts = s.split('.');
  if (parts.length !== 4 || !parts.every((p) => DEC_OCTET.test(p))) return null;
  const bytes = parts.map(Number);
  return bytes.every((b) => b <= 255) ? bytes : null;
}

/** Groups of one side of `::`, with an optional IPv4 tail when `last`. */
function parseGroups(s: string, last: boolean): number[] | null {
  if (s === '') return [];
  const parts = s.split(':');
  const groups: number[] = [];
  for (const [i, p] of parts.entries()) {
    if (last && i === parts.length - 1 && p.includes('.')) {
      const v4 = parseIpv4(p);
      if (!v4) return null;
      groups.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
    } else if (HEX_GROUP.test(p)) {
      groups.push(Number.parseInt(p, 16));
    } else {
      return null;
    }
  }
  return groups;
}

function parseIpv6(s: string): number[] | null {
  const halves = s.split('::');
  if (halves.length > 2) return null;
  if (halves.length === 1) {
    const groups = parseGroups(s, true);
    return groups && groups.length === 8 ? groups : null;
  }
  const head = parseGroups(halves[0], false);
  const tail = parseGroups(halves[1], true);
  // `::` stands for at least one zero group, as in Rust's parser.
  if (!head || !tail || head.length + tail.length > 7) return null;
  return [...head, ...new Array<number>(8 - head.length - tail.length).fill(0), ...tail];
}

/** RFC 5952, as Rust displays it: compress the longest run of two or more zero groups, leftmost on a tie. */
function formatIpv6(g: number[]): string {
  let bestStart = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = (xs: number[]) => xs.map((x) => x.toString(16)).join(':');
  if (bestStart < 0) return hex(g);
  return `${hex(g.slice(0, bestStart))}::${hex(g.slice(bestStart + bestLen))}`;
}

/** Rust's `IpAddr` display after `to_canonical()`: IPv4-mapped IPv6 becomes IPv4. Zone ids are refused. */
export function canonicalIp(s: string): string | null {
  const v4 = parseIpv4(s);
  if (v4) return v4.join('.');
  if (!s.includes(':')) return null;
  const g = parseIpv6(s);
  if (!g) return null;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return [g[6] >> 8, g[6] & 0xff, g[7] >> 8, g[7] & 0xff].join('.');
  }
  return formatIpv6(g);
}

/** The MAC key when the MAC is valid, otherwise the IP within its interface epoch, otherwise null. */
export function deviceKey(ip: string | null, mac: string | null, interfaceEpoch: number): DeviceKey | null {
  const m = mac === null ? null : canonicalMac(mac);
  if (m) return isMacRandomized(m) ? { mac: m, macRandomized: true } : { mac: m };
  const i = ip === null ? null : canonicalIp(ip);
  return i ? { ip: i, interfaceEpoch } : null;
}
