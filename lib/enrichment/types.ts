// lib/enrichment/types.ts
export interface EnrichmentRecord {
  org?: string;
  asn?: string;
  asnOrg?: string;
  country?: string;
  registrant?: string;
  source: 'rdap' | 'whois' | 'cache';
  fetchedAt: string;
}

/** KAN-215: a cached IP record may also keep where its registrant came
 *  from (a separate domain RDAP or WHOIS lookup). Stored only with
 *  PROVENANCE=1 and never sent on the wire. */
export interface StoredEnrichmentRecord extends EnrichmentRecord {
  registrantSource?: 'rdap' | 'whois';
  registrantFetchedAt?: string;
}

export interface CacheEntry {
  key: string;
  record: EnrichmentRecord | null;
  expiresAt: number;
}

export interface QueryLogEntry {
  target: string;
  endpoint: string;
  cacheStatus: 'hit' | 'miss';
  timestamp: string;
}
