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

// ---------------------------------------------------------------------------
// KAN-215: per-field provenance, mirroring capture_agent::model::provenance.
// Spec: docs/superpowers/specs/2026-12-17-provenance-confidence-design.md.

export const PROVENANCE_LABELS = [
  'observed',
  'measured',
  'calculated',
  'inferred',
  'geolocated',
  'estimated',
  'unknown',
] as const;
export type ProvenanceLabel = (typeof PROVENANCE_LABELS)[number];

/** Weakest first, as Rust's `Confidence` orders them. */
export const CONFIDENCE_LEVELS = ['unknown', 'low', 'medium', 'high'] as const;
export type Confidence = (typeof CONFIDENCE_LEVELS)[number];

/** Registered reason codes, in serialization order (docs/data-model.md). */
export const PROVENANCE_REASONS = [
  'stale',
  'conflicting_sources',
  'lookup_failed',
  'capture_drops',
  'partial_flow',
  'insufficient_samples',
  'single_source',
  'heuristic',
] as const;
export type ProvenanceReason = (typeof PROVENANCE_REASONS)[number];

const INHERITED_REASONS: readonly ProvenanceReason[] = ['capture_drops', 'partial_flow', 'stale'];

export interface ProvenanceAlternative {
  value: unknown;
  source: string;
  atMs?: number;
}

/** One field's provenance, in its expanded form. */
export interface ProvenanceEntry {
  label: ProvenanceLabel;
  confidence: Confidence;
  source?: string;
  method?: string;
  atMs?: number;
  from?: string[];
  reasons?: ProvenanceReason[];
  alternatives?: ProvenanceAlternative[];
}

export type FieldProvenance = Record<string, ProvenanceEntry>;

/** The wire key of the per-field map. */
export const FIELD_PROVENANCE_KEY = 'fieldProvenance';

const rank = (c: Confidence) => CONFIDENCE_LEVELS.indexOf(c);
const minConfidence = (a: Confidence, b: Confidence): Confidence => (rank(a) <= rank(b) ? a : b);

function ceilingOf(label: ProvenanceLabel): Confidence {
  switch (label) {
    case 'observed':
    case 'measured':
    case 'calculated':
      return 'high';
    case 'unknown':
      return 'unknown';
    default:
      return 'medium';
  }
}

function lowered(c: Confidence): Confidence {
  return c === 'high' ? 'medium' : c === 'unknown' ? 'unknown' : 'low';
}

function sortReasons(rs: Iterable<ProvenanceReason>): ProvenanceReason[] {
  return [...new Set(rs)].sort((a, b) => PROVENANCE_REASONS.indexOf(a) - PROVENANCE_REASONS.indexOf(b));
}

/** Adds one reason: a new reason lowers confidence a step (never below
 *  low); `conflicting_sources` caps it at low. A repeat changes nothing. */
export function withReason(e: ProvenanceEntry, r: ProvenanceReason): ProvenanceEntry {
  if (e.reasons?.includes(r)) return e;
  let confidence = lowered(e.confidence);
  if (r === 'conflicting_sources') confidence = minConfidence(confidence, 'low');
  return { ...e, confidence, reasons: sortReasons([...(e.reasons ?? []), r]) };
}

/** A value from `source`, at its label's ceiling, lowered by its reasons. */
export function entry(
  label: ProvenanceLabel,
  source?: string,
  opts: {
    method?: string;
    atMs?: number;
    reasons?: readonly ProvenanceReason[];
    alternatives?: ProvenanceAlternative[];
  } = {},
): ProvenanceEntry {
  let e: ProvenanceEntry = { label, confidence: ceilingOf(label) };
  if (source !== undefined) e.source = source;
  if (opts.method !== undefined) e.method = opts.method;
  if (opts.atMs !== undefined) e.atMs = opts.atMs;
  for (const r of opts.reasons ?? []) e = withReason(e, r);
  if (opts.alternatives?.length) e = withReason({ ...e, alternatives: opts.alternatives }, 'conflicting_sources');
  return e;
}

export function unknownEntry(): ProvenanceEntry {
  return { label: 'unknown', confidence: 'unknown' };
}

/** A lookup was tried and failed; the field itself is absent. */
export function lookupFailed(source: string): ProvenanceEntry {
  return entry('unknown', source, { reasons: ['lookup_failed'] });
}

/** As strong as the weakest input; inherits drop, partial-flow and
 *  staleness reasons without lowering again. */
export function calculated(method: string, inputs: Record<string, ProvenanceEntry>): ProvenanceEntry {
  const names = Object.keys(inputs);
  const confidence = names.reduce<Confidence>((c, n) => minConfidence(c, inputs[n].confidence), 'high');
  const e: ProvenanceEntry = { label: 'calculated', confidence, method };
  if (names.length) e.from = names;
  const inherited = sortReasons(
    names.flatMap((n) => (inputs[n].reasons ?? []).filter((r) => INHERITED_REASONS.includes(r))),
  );
  if (inherited.length) e.reasons = inherited;
  return e;
}

/** Adds `stale` when the value is older than `maxAgeMs`. An entry without
 *  `atMs` is as fresh as its event. */
export function staleIf(e: ProvenanceEntry, nowMs: number, maxAgeMs: number): ProvenanceEntry {
  return e.atMs !== undefined && nowMs - e.atMs > maxAgeMs ? withReason(e, 'stale') : e;
}

/** The source a bare-label entry stands for: the agent's own capture. */
export const COMPACT_SOURCE = 'capture';

/** The wire form: the bare label for a high-confidence `capture` entry
 *  with nothing else; readers expand it back to `source: "capture"`. */
export function serializeEntry(e: ProvenanceEntry): string | Record<string, unknown> {
  const compact =
    e.confidence === 'high' &&
    e.source === COMPACT_SOURCE &&
    e.method === undefined &&
    e.atMs === undefined &&
    !e.from?.length &&
    !e.reasons?.length &&
    !e.alternatives?.length;
  if (compact) return e.label;
  const out: Record<string, unknown> = { label: e.label, confidence: e.confidence };
  if (e.source !== undefined) out.source = e.source;
  if (e.method !== undefined) out.method = e.method;
  if (e.atMs !== undefined) out.atMs = e.atMs;
  if (e.from?.length) out.from = e.from;
  if (e.reasons?.length) out.reasons = e.reasons;
  if (e.alternatives?.length) out.alternatives = e.alternatives;
  return out;
}

/** A `fieldProvenance` map as it is on the wire: compact or expanded entries. */
export type WireFieldProvenance = Record<string, string | Record<string, unknown>>;

/** Key order as Rust's BTreeMap gives it (code-unit order, the same as byte
 *  order for the ASCII field names on the wire); not locale order. */
function byCodeUnit(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** Relay-side provenance inputs for an event the relay builds (KAN-215). */
export interface RelayProvenance {
  nowMs: number;
  /** When the value was looked up; for a cache hit, the original lookup. */
  retrievedAtMs: number;
  /** Overrides the registered maximum age (tests). */
  maxAgeMs?: number;
}

export function serializeFieldProvenance(map: FieldProvenance): WireFieldProvenance {
  return Object.fromEntries(
    Object.keys(map)
      .sort(byCodeUnit)
      .map((k) => [k, serializeEntry(map[k])]),
  ) as WireFieldProvenance;
}

const isOneOf = <T extends string>(set: readonly T[], v: unknown): v is T =>
  typeof v === 'string' && (set as readonly string[]).includes(v);

function readEntry(raw: unknown): ProvenanceEntry | undefined {
  if (isOneOf(PROVENANCE_LABELS, raw)) return { label: raw, confidence: 'high', source: COMPACT_SOURCE };
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const r = raw as Record<string, unknown>;
  if (!isOneOf(PROVENANCE_LABELS, r.label) || !isOneOf(CONFIDENCE_LEVELS, r.confidence)) return undefined;
  const e: ProvenanceEntry = { label: r.label, confidence: r.confidence };
  if (typeof r.source === 'string') e.source = r.source;
  if (typeof r.method === 'string') e.method = r.method;
  if (typeof r.atMs === 'number' && Number.isFinite(r.atMs)) e.atMs = r.atMs;
  if (Array.isArray(r.from)) e.from = r.from.filter((x): x is string => typeof x === 'string');
  if (r.reasons !== undefined) {
    if (!Array.isArray(r.reasons)) return undefined;
    // The reason set grows: a code this reader doesn't know is dropped, and
    // the entry's label and confidence are kept.
    const known = r.reasons.filter((x): x is ProvenanceReason => isOneOf(PROVENANCE_REASONS, x));
    if (known.length) e.reasons = known;
  }
  if (Array.isArray(r.alternatives)) {
    e.alternatives = r.alternatives
      .filter((a): a is Record<string, unknown> => !!a && typeof a === 'object' && typeof a.source === 'string')
      .map((a) => ({
        value: a.value,
        source: a.source as string,
        ...(typeof a.atMs === 'number' ? { atMs: a.atMs } : {}),
      }));
  }
  return e;
}

/** Reads a wire `fieldProvenance` map. Untrusted input: an unreadable
 *  entry is dropped, never thrown on. */
export function readFieldProvenance(raw: unknown): FieldProvenance | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const out: FieldProvenance = {};
  for (const [k, v] of Object.entries(raw)) {
    const e = readEntry(v);
    if (e) out[k] = e;
  }
  return out;
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v);

function isContainer(v: unknown): boolean {
  if (isPlainObject(v)) return true;
  return Array.isArray(v) && v.length > 0 && v.every(isPlainObject);
}

function isLookupFailedRaw(v: unknown): boolean {
  return isPlainObject(v) && Array.isArray(v.reasons) && v.reasons.includes('lookup_failed');
}

/** Test helper, same rules as Rust's `uncovered`: paths that break "every
 *  field labelled". Containers carry their own maps. */
export function uncovered(value: unknown, structural: readonly string[]): string[] {
  const out: string[] = [];
  const walk = (v: unknown, at: string) => {
    if (Array.isArray(v)) {
      v.forEach((item, i) => walk(item, `${at}[${i}]`));
      return;
    }
    if (!isPlainObject(v)) return;
    const map = isPlainObject(v[FIELD_PROVENANCE_KEY]) ? (v[FIELD_PROVENANCE_KEY] as Record<string, unknown>) : undefined;
    let needsMap = false;
    for (const k of Object.keys(v).sort(byCodeUnit)) {
      if (k === FIELD_PROVENANCE_KEY || structural.includes(k)) continue;
      if (isContainer(v[k])) {
        walk(v[k], `${at}.${k}`);
        continue;
      }
      needsMap = true;
      if (map && !(k in map)) out.push(`${at}.${k}`);
    }
    if (!map) {
      if (needsMap) out.push(at);
      return;
    }
    for (const k of Object.keys(map).sort(byCodeUnit)) {
      if (!(k in v) && !isLookupFailedRaw(map[k])) out.push(`${at}.${FIELD_PROVENANCE_KEY}.${k}`);
    }
  };
  walk(value, '$');
  return out;
}

/** `PROVENANCE=1` turns per-field provenance on; anything else is off. */
export function isProvenanceEnabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  return env.PROVENANCE === '1';
}
