// lib/enrichment-mapping.ts
import { EnrichmentRecord } from './enrichment/types';
import { WhoisAllowlistEntry } from './enrichment/whois-client';
import {
  type FieldProvenance,
  type RelayProvenance,
  type WireFieldProvenance,
  entry,
  lookupFailed,
  readFieldProvenance,
  serializeFieldProvenance,
  staleIf,
} from './model';
import { NetworkConnection } from './types';

function asString(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 && v.length < 4096 ? v : undefined;
}

/**
 * Extracts org/country (and, where present, ASN fields) from a raw RDAP
 * "ip network" response object. Treated as untrusted third-party input —
 * mirrors the posture capture-agent/src/parse.rs takes toward untrusted
 * packet bytes: never throw, always return *something* usable even from
 * hostile/malformed/wrong-shaped JSON.
 */
export function extractIpRdap(json: unknown): Omit<EnrichmentRecord, 'source' | 'fetchedAt'> {
  try {
    const obj = json as Record<string, unknown>;
    if (!obj || typeof obj !== 'object') return {};

    const country = asString(obj.country);

    let org: string | undefined;
    const entities = Array.isArray(obj.entities) ? obj.entities : [];
    for (const entity of entities) {
      const vcardArray = (entity as Record<string, unknown>)?.vcardArray;
      if (!Array.isArray(vcardArray) || !Array.isArray(vcardArray[1])) continue;
      const fields = vcardArray[1] as unknown[];
      const fn = fields.find((f) => Array.isArray(f) && f[0] === 'fn');
      if (Array.isArray(fn) && typeof fn[3] === 'string') {
        org = asString(fn[3]);
        if (org) break;
      }
    }
    // Fall back to the top-level `name`/`handle` if no vCard org was found —
    // some RIR responses only carry a network block name, no entities.
    if (!org) org = asString(obj.name) ?? asString(obj.handle);

    return { org, country };
  } catch {
    // Belt-and-suspenders: the try/catch above should never be reached given
    // the defensive checks, but untrusted-input code gets this guarantee
    // unconditionally, not "as long as I didn't miss a case."
    return {};
  }
}

/**
 * Extracts ONLY organization-level registrant fields from a domain RDAP
 * response's vCard entities — deliberately never reads `fn` (personal name),
 * `email`, `tel`, or `adr` (postal address). This is a safety property of
 * *which vCard keys this function ever looks at*, not a redaction step
 * applied after the fact — there's no code path here that could
 * accidentally forward a personal field, because the personal fields are
 * never read into a variable in the first place.
 */
export function extractDomainRdap(json: unknown): { registrant?: string; country?: string } {
  try {
    const obj = json as Record<string, unknown>;
    if (!obj || typeof obj !== 'object') return {};
    const entities = Array.isArray(obj.entities) ? obj.entities : [];
    for (const entity of entities) {
      const roles = (entity as Record<string, unknown>)?.roles;
      if (!Array.isArray(roles) || !roles.includes('registrant')) continue;
      const vcardArray = (entity as Record<string, unknown>)?.vcardArray;
      if (!Array.isArray(vcardArray) || !Array.isArray(vcardArray[1])) continue;
      const fields = vcardArray[1] as unknown[];
      const orgField = fields.find((f) => Array.isArray(f) && f[0] === 'org');
      if (Array.isArray(orgField) && typeof orgField[3] === 'string') {
        return { registrant: asString(orgField[3]) };
      }
    }
    return {};
  } catch {
    return {};
  }
}

/**
 * Extracts org/registrant text out of a raw port-43 WHOIS response using
 * only the field patterns an allowlist entry (lib/enrichment/whois-client.ts)
 * itself defines. Like extractDomainRdap above, this is a safety property of
 * *which keys are ever read* — an entry that only defines an `org` pattern
 * has no code path here that could read a personal field, because
 * WHOIS_ALLOWLIST entries are deliberately never given patterns for
 * personal fields (name/email/phone/address) in the first place.
 */
export function extractWhois(text: string, entry: WhoisAllowlistEntry): { org?: string; registrant?: string } {
  try {
    const result: { org?: string; registrant?: string } = {};
    for (const [key, pattern] of Object.entries(entry.fieldPatterns)) {
      if (key !== 'org' && key !== 'registrant') continue;
      // Trimmed before the check, so a blank or whitespace-only field is
      // left unset rather than stored as ''.
      const value = text.match(pattern)?.[1]?.trim().slice(0, 500); // guard against pathologically long matches
      if (value) {
        if (key === 'org') result.org = value;
        if (key === 'registrant') result.registrant = value;
      }
    }
    return result;
  } catch {
    return {};
  }
}

export function buildEnrichmentEvent(
  connectionId: string,
  remoteAddr: string,
  record: EnrichmentRecord,
  // Extended tier only (Task 15): the reverse-DNS hostname resolved as the
  // prerequisite for the domain registrant lookup, surfaced onto the
  // connection's own top-level `remoteHostname` field (lib/types.ts) — the
  // same field the connections table already displays in place of the raw
  // remote address (components/ConnectionsView.tsx) but that, per
  // docs/wire-protocol.md, the capture agent itself never populates.
  // Omitted entirely (not even as `undefined`) when no hostname resolved,
  // so `'remoteHostname' in event` cleanly distinguishes "resolved" from
  // "never attempted/failed."
  remoteHostname?: string,
  // KAN-215, PROVENANCE=1: labels the event. Absent, the event is exactly
  // as before. `source` names where a cache hit's record came from.
  provenance?: RelayProvenance & {
    source?: 'rdap' | 'whois';
    /** Lookups that were tried and failed: their absent fields are
     *  labelled lookup_failed (spec "Unknown, absent, failure"). */
    failed?: { remoteHostname?: boolean; registrant?: 'rdap' | 'whois' };
    /** The registrant's own lookup, when it came from a separate (domain
     *  RDAP or WHOIS) query. */
    registrant?: { source: 'rdap' | 'whois'; retrievedAtMs: number };
  },
): {
  type: 'connection_enrichment';
  connectionId: string;
  remoteAddr: string;
  remoteHostname?: string;
  enrichment: EnrichmentRecord & { fieldProvenance?: WireFieldProvenance };
  fieldProvenance?: WireFieldProvenance;
} {
  const event = {
    type: 'connection_enrichment' as const,
    connectionId,
    remoteAddr,
    ...(remoteHostname ? { remoteHostname } : {}),
    enrichment: { ...record } as EnrichmentRecord & { fieldProvenance?: WireFieldProvenance },
  };
  if (!provenance) return event;
  const source = provenance.source ?? (record.source === 'cache' ? 'rdap' : record.source);
  const maxAge = provenance.maxAgeMs ?? ENRICHMENT_MAX_AGE_MS;
  const owned: FieldProvenance = {};
  for (const f of ['org', 'asn', 'asnOrg', 'country', 'registrant'] as const) {
    if (record[f] === undefined) continue;
    const own = f === 'registrant' ? provenance.registrant : undefined;
    owned[f] = staleIf(
      entry('inferred', own?.source ?? source, { atMs: own?.retrievedAtMs ?? provenance.retrievedAtMs }),
      provenance.nowMs,
      maxAge,
    );
  }
  if (record.registrant === undefined && provenance.failed?.registrant) {
    owned.registrant = lookupFailed(provenance.failed.registrant);
  }
  if (Object.keys(owned).length) event.enrichment.fieldProvenance = serializeFieldProvenance(owned);
  const top: FieldProvenance = { remoteAddr: entry('observed', 'capture') };
  if (remoteHostname) top.remoteHostname = entry('inferred', 'reverse_dns');
  else if (provenance.failed?.remoteHostname) top.remoteHostname = lookupFailed('reverse_dns');
  return { ...event, fieldProvenance: serializeFieldProvenance(top) };
}

/** KAN-215: how old an ownership record may be before it is `stale`: the
 *  enrichment cache's TTL (lib/enrichment.ts). */
export const ENRICHMENT_MAX_AGE_MS = 14 * 24 * 60 * 60 * 1000;

export function applyEnrichmentEvent(
  connections: NetworkConnection[],
  event: {
    connectionId: string;
    enrichment: (Omit<NonNullable<NetworkConnection['enrichment']>, 'fieldProvenance'> & { fieldProvenance?: unknown }) | undefined;
    remoteHostname?: string;
    fieldProvenance?: unknown;
  },
): NetworkConnection[] {
  const idx = connections.findIndex((c) => c.id === event.connectionId);
  if (idx === -1) return connections;
  const next = [...connections];
  // KAN-215: the row keeps the looked-up hostname, so it keeps that
  // field's entry from the event's top-level map too.
  const hostnameEntry = event.remoteHostname ? readFieldProvenance(event.fieldProvenance)?.remoteHostname : undefined;
  next[idx] = {
    ...next[idx],
    enrichment: event.enrichment && readEnrichmentProvenance(event.enrichment),
    ...(event.remoteHostname ? { remoteHostname: event.remoteHostname } : {}),
    ...(hostnameEntry ? { fieldProvenance: { ...next[idx].fieldProvenance, remoteHostname: hostnameEntry } } : {}),
  };
  return next;
}

// KAN-314: a tick's connection list replaces the previous one. The agent's
// flow table has no order, so a flow already listed keeps its place and a
// new one goes first, newest first as before. The rows never carry ownership
// results or looked-up names: those arrive once, in connection_enrichment,
// so they are carried across to the same connection id.
export function replaceConnections(previous: NetworkConnection[], next: NetworkConnection[]): NetworkConnection[] {
  const listed = new Map(previous.map((c, index) => [c.id, { c, index }]));
  const carry = (c: NetworkConnection): NetworkConnection => {
    const old = listed.get(c.id)?.c;
    if (!old || (old.enrichment === undefined && old.remoteHostname === undefined)) return c;
    return {
      ...c,
      ...(old.enrichment !== undefined ? { enrichment: old.enrichment } : {}),
      ...(old.remoteHostname !== undefined ? { remoteHostname: old.remoteHostname } : {}),
      ...(old.fieldProvenance?.remoteHostname
        ? { fieldProvenance: { ...c.fieldProvenance, remoteHostname: old.fieldProvenance.remoteHostname } }
        : {}),
    };
  };
  const fresh = next.filter((c) => !listed.has(c.id));
  const kept = next
    .filter((c) => listed.has(c.id))
    .sort((a, b) => listed.get(a.id)!.index - listed.get(b.id)!.index)
    .map(carry);
  return [...fresh, ...kept];
}

// KAN-323: after `enrich clear`, no ownership result or looked-up PTR name
// stays on a connection. Connections without either are kept as they are.
export function withoutEnrichment(connections: NetworkConnection[]): NetworkConnection[] {
  if (!connections.some((c) => c.enrichment !== undefined || c.remoteHostname !== undefined)) return connections;
  return connections.map((c) => {
    if (c.enrichment === undefined && c.remoteHostname === undefined) return c;
    const { enrichment: _enrichment, remoteHostname: _remoteHostname, ...rest } = c;
    if (rest.fieldProvenance?.remoteHostname) {
      const { remoteHostname: _entry, ...fieldProvenance } = rest.fieldProvenance;
      return { ...rest, fieldProvenance };
    }
    return rest;
  });
}

// KAN-215: the wire map is untrusted input; keep only readable entries.
// Every place that stores an enrichment (connection rows, Hosts rollups)
// goes through this.
export function readEnrichmentProvenance<T extends { fieldProvenance?: unknown }>(
  o: T,
): Omit<T, 'fieldProvenance'> & { fieldProvenance?: FieldProvenance } {
  const { fieldProvenance, ...rest } = o;
  const fp = fieldProvenance === undefined ? undefined : readFieldProvenance(fieldProvenance);
  return fp ? { ...rest, fieldProvenance: fp } : rest;
}
