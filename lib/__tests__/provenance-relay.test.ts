import type { NetworkConnection } from '../types';
// KAN-215: fieldProvenance on the relay's own events, connection_enrichment
// and geo_hop_update (PROVENANCE=1).
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { applyEnrichmentEvent, buildEnrichmentEvent, readEnrichmentProvenance, replaceConnections, withoutEnrichment } from '../enrichment-mapping';
import { GeoIpClient } from '../geoip';
import { buildGeoHopEvent } from '../geoip-mapping';
import { readFieldProvenance, uncovered } from '../model';

const DIR = path.join(__dirname, 'fixtures/provenance');
const load = (name: string): any[] => JSON.parse(readFileSync(path.join(DIR, name), 'utf8'));
const STRUCTURAL = ['type', 'connectionId', 'targetIp', 'hopNumber', 'source', 'fetchedAt'];
const PROVIDER = 'example-geoip-provider.invalid';

const enrichment = (c: ReturnType<typeof load>[number], provenance = true, maxAgeMs?: number) =>
  buildEnrichmentEvent(
    c.args.connectionId,
    c.args.remoteAddr,
    c.args.record,
    c.args.remoteHostname,
    provenance ? { nowMs: c.nowMs, retrievedAtMs: c.retrievedAtMs, maxAgeMs } : undefined,
  );

const geo = (c: ReturnType<typeof load>[number], provenance = true, maxAgeMs?: number) =>
  buildGeoHopEvent(
    c.args.hopIp,
    c.args.hopNumber,
    c.args.targetIp,
    c.args.location,
    provenance ? { nowMs: c.nowMs, retrievedAtMs: c.retrievedAtMs, maxAgeMs, provider: PROVIDER } : undefined,
  );

function strip(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(strip);
  if (v && typeof v === 'object') {
    return Object.fromEntries(Object.entries(v).filter(([k]) => k !== 'fieldProvenance').map(([k, x]) => [k, strip(x)]));
  }
  return v;
}

describe('connection_enrichment', () => {
  const [fresh] = load('connection_enrichment.json');
  it('matches the fixture and labels every field', () => {
    expect(enrichment(fresh)).toStrictEqual(fresh.expected);
    expect(uncovered(fresh.expected, STRUCTURAL)).toEqual([]);
  });
  it('a max age shorter than the age adds stale and lowers confidence to low', () => {
    const org = readFieldProvenance(enrichment(fresh, true, 500).enrichment.fieldProvenance)?.org;
    expect(org).toEqual({ label: 'inferred', confidence: 'low', source: 'rdap', atMs: fresh.retrievedAtMs, reasons: ['stale'] });
  });
  it('a cache hit keeps the original source', () => {
    const hit = buildEnrichmentEvent('c', '93.184.216.34', { ...fresh.args.record, source: 'cache' }, undefined, {
      nowMs: fresh.nowMs,
      retrievedAtMs: fresh.retrievedAtMs,
      source: 'whois',
    });
    expect(readFieldProvenance(hit.enrichment.fieldProvenance)?.org?.source).toBe('whois');
  });
  it('a registrant from WHOIS is labelled with WHOIS and its own time', () => {
    const e = buildEnrichmentEvent('c', '93.184.216.34', { ...fresh.args.record, registrant: 'Reg Inc' }, 'h.example', {
      nowMs: fresh.nowMs,
      retrievedAtMs: fresh.retrievedAtMs,
      registrant: { source: 'whois', retrievedAtMs: 42 },
    });
    expect(readFieldProvenance(e.enrichment.fieldProvenance)?.registrant).toEqual({
      label: 'inferred', confidence: 'low', source: 'whois', atMs: 42, reasons: ['stale'],
    });
  });
  it('the row keeps the looked-up hostname\'s entry, across snapshot ticks, until enrich clear', () => {
    const row = { id: 'c', fieldProvenance: { localPort: { label: 'observed', confidence: 'high', source: 'capture' } } } as unknown as NetworkConnection;
    const event = buildEnrichmentEvent('c', '93.184.216.34', fresh.args.record, 'h.example', { nowMs: fresh.nowMs, retrievedAtMs: fresh.retrievedAtMs });
    const [applied] = applyEnrichmentEvent([row], event);
    expect(applied.remoteHostname).toBe('h.example');
    expect(applied.fieldProvenance?.remoteHostname).toEqual({ label: 'inferred', confidence: 'medium', source: 'reverse_dns' });
    expect(applied.fieldProvenance?.localPort).toEqual(row.fieldProvenance?.localPort);
    const tick = { id: 'c', fieldProvenance: { localPort: { label: 'observed', confidence: 'high', source: 'capture' } } } as unknown as NetworkConnection;
    const [carried] = replaceConnections([applied], [tick]);
    expect(carried.fieldProvenance?.remoteHostname).toEqual(applied.fieldProvenance?.remoteHostname);
    const [cleared] = withoutEnrichment([carried]);
    expect(cleared.fieldProvenance?.remoteHostname).toBeUndefined();
    expect(cleared.fieldProvenance?.localPort).toBeDefined();
  });

  it('the browser reads the map before storing it (rows and rollups alike)', () => {
    const read = readEnrichmentProvenance({ ...fresh.args.record, fieldProvenance: { org: 'observed', asn: 7 } });
    expect(read.fieldProvenance).toEqual({ org: { label: 'observed', confidence: 'high', source: 'capture' } });
    expect('fieldProvenance' in readEnrichmentProvenance(fresh.args.record)).toBe(false);
  });

  it('flag off: today\'s shape', () => {
    expect(enrichment(fresh, false)).toStrictEqual(strip(fresh.expected));
  });
});

describe('geo_hop_update', () => {
  const cases = load('geo_hop_update.json');
  it.each(cases.map((c) => [c.name, c]))('%s matches and labels every field', (_name, c) => {
    expect(geo(c)).toStrictEqual(c.expected);
    expect(uncovered(c.expected, STRUCTURAL)).toEqual([]);
  });
  it('a max age shorter than the age adds stale', () => {
    const city = readFieldProvenance(geo(cases[0], true, 1000).location?.fieldProvenance)?.city;
    expect(city).toMatchObject({ confidence: 'low', reasons: ['stale'] });
  });
  it('flag off: today\'s shape', () => {
    for (const c of cases) expect(geo(c, false)).toStrictEqual(strip(c.expected));
  });
});

describe('GeoIpClient retrieval time', () => {
  let dir: string | undefined;
  afterEach(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  it('a cache hit reports expiresAt − TTL; a fresh lookup reports now', async () => {
    dir = mkdtempSync(path.join(tmpdir(), 'geo-prov-'));
    const client = new GeoIpClient({
      cachePath: path.join(dir, 'cache.json'),
      providerUrl: (ip) => `https://${PROVIDER}/lookup/${ip}`,
      fetchImpl: (async () => new Response(JSON.stringify({ city: 'Paris' }))) as typeof fetch,
    });
    client.enable();
    const results: { retrievedAtMs?: number; provider?: string }[] = [];
    client.on('result', (r) => results.push(r));
    const before = Date.now();
    await client.lookup('203.0.113.9');
    await client.lookup('203.0.113.9');
    expect(results[0].retrievedAtMs).toBeGreaterThanOrEqual(before);
    expect(results[0].provider).toBe(PROVIDER);
    const entry = (client as any).cache.getForIp('203.0.113.9');
    expect(results[1].retrievedAtMs).toBe(entry.expiresAt - 30 * 24 * 60 * 60 * 1000);
    await client.idle();
  });

  // Review finding 1: a failed lookup must still carry what the stream needs
  // to label `location` lookup_failed.
  it.each([
    ['a non-ok reply', (async () => new Response('', { status: 503 })) as typeof fetch],
    ['a thrown fetch', (async () => { throw new Error('offline'); }) as typeof fetch],
  ])('%s still reports retrievedAtMs and provider', async (_name, fetchImpl) => {
    dir = mkdtempSync(path.join(tmpdir(), 'geo-prov-'));
    const client = new GeoIpClient({
      cachePath: path.join(dir, 'cache.json'),
      providerUrl: (ip) => `https://${PROVIDER}/lookup/${ip}`,
      fetchImpl,
    });
    client.enable();
    const results: { location: unknown; retrievedAtMs?: number; provider?: string }[] = [];
    client.on('result', (r) => results.push(r));
    await client.lookup('203.0.113.9');
    expect(results).toHaveLength(1);
    expect(results[0].location).toBeNull();
    expect(typeof results[0].retrievedAtMs).toBe('number');
    expect(results[0].provider).toBe(PROVIDER);
  });
});
