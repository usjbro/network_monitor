// lib/enrichment/bootstrap.ts
import { cidrContains } from './scope-filter';
import { hasOnlyFields, readJsonIfExists } from './cache';
import { rmSync } from 'node:fs';
import { atomicWriteJson } from './fs-util';

export interface BootstrapService {
  prefixes: string[];
  url: string;
}

// Request-controlled: this list of known RIR RDAP hosts is static and never
// derived from request input. Response-controlled hardening happens in
// parseIpBootstrap below, which drops any URL whose host isn't in this set —
// the bootstrap *response body* is third-party network data and is never
// trusted just because IANA's server returned it (spec Components §5).
const KNOWN_RIR_HOSTS = new Set([
  'rdap.arin.net',
  'rdap.db.ripe.net',
  'rdap.apnic.net',
  'rdap.lacnic.net',
  'rdap.afrinic.net',
]);

function isAllowedUrl(url: unknown, hosts: ReadonlySet<string>): url is string {
  if (typeof url !== 'string' || !url.startsWith('https://')) return false;
  try {
    const parsed = new URL(url);
    return parsed.username === '' && parsed.password === '' && hosts.has(parsed.host);
  } catch {
    return false;
  }
}

function isStringList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

interface BootstrapCacheFile<S> {
  fetchedAt: number;
  services: S[];
}

const BOOTSTRAP_CACHE_FIELDS: readonly (keyof BootstrapCacheFile<unknown>)[] = ['fetchedAt', 'services'];

function isUsableCacheFile<S>(value: unknown, isService: (s: unknown) => s is S): value is BootstrapCacheFile<S> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const file = value as Partial<Record<keyof BootstrapCacheFile<S>, unknown>>;
  return (
    hasOnlyFields(value, BOOTSTRAP_CACHE_FIELDS) &&
    typeof file.fetchedAt === 'number' &&
    Number.isFinite(file.fetchedAt) &&
    file.fetchedAt <= Date.now() &&
    Array.isArray(file.services) &&
    file.services.length > 0 &&
    file.services.every(isService)
  );
}

// KAN-324: the cache file is checked before it's trusted, as cache.json is
// (KAN-322). An unusable one (wrong shape, a host the parser would have
// dropped, no services, or a date ahead of the clock) is a cache miss: it
// is removed, so a failed refetch doesn't meet it again, then refetched.
// The log line names none of its contents.
function readBootstrapCache<S>(
  cachePath: string,
  ttlMs: number,
  isService: (value: unknown) => value is S,
): S[] | undefined {
  const cached = readJsonIfExists<unknown>(cachePath);
  if (cached === undefined) return undefined;
  if (!isUsableCacheFile(cached, isService)) {
    console.error('[enrichment] ignored an unusable RDAP bootstrap cache file');
    rmSync(cachePath, { force: true });
    return undefined;
  }
  return Date.now() - cached.fetchedAt < ttlMs ? cached.services : undefined;
}

// An empty list is not saved: the next start fetches again rather than
// trusting a bootstrap with no services for the whole TTL.
async function saveBootstrapCache<S>(cachePath: string, services: S[]): Promise<void> {
  if (services.length === 0) return;
  await atomicWriteJson(cachePath, { fetchedAt: Date.now(), services } satisfies BootstrapCacheFile<S>);
}

function isServiceRecord(value: unknown, list: string, hosts: ReadonlySet<string>): boolean {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const service = value as Record<string, unknown>;
  return hasOnlyFields(service, [list, 'url']) && isStringList(service[list]) && isAllowedUrl(service.url, hosts);
}

function isIpService(value: unknown): value is BootstrapService {
  return isServiceRecord(value, 'prefixes', KNOWN_RIR_HOSTS);
}

// The parser lowercases TLDs and lookups compare lowercase.
function isDomainService(value: unknown): value is DomainBootstrapService {
  return (
    isServiceRecord(value, 'tlds', KNOWN_DOMAIN_REGISTRY_HOSTS) &&
    (value as DomainBootstrapService).tlds.every((tld) => tld === tld.toLowerCase())
  );
}

export function parseIpBootstrap(json: unknown): BootstrapService[] {
  const obj = json as { services?: unknown } | null;
  if (!obj || !Array.isArray(obj.services)) return [];
  const out: BootstrapService[] = [];
  for (const entry of obj.services) {
    if (!Array.isArray(entry) || entry.length < 2) continue;
    const [prefixes, urls] = entry;
    if (!Array.isArray(prefixes) || !Array.isArray(urls)) continue;
    const url = urls.find((u: unknown): u is string => typeof u === 'string' && u.startsWith('https://'));
    if (!isAllowedUrl(url, KNOWN_RIR_HOSTS)) continue;
    out.push({ prefixes: prefixes.filter((p: unknown): p is string => typeof p === 'string'), url });
  }
  return out;
}

// Mirrors RdapClient's timeout + streamed-size-cap hardening (Task 2) for
// the two bootstrap fetches below, which call fetchImpl directly rather
// than going through RdapClient — they need their own guard against a
// hung/oversized response from data.iana.org, since without one a stalled
// fetch here would hang forever (no AbortController) and, because
// bootstrapPromise/domainBootstrapPromise are memoized and awaited by every
// lookup(), would wedge every future enrichment lookup behind it
// indefinitely. Deliberately not routed through RdapClient itself: that
// class's per-host backoff/circuit-breaker state is keyed and tuned for
// RIR/registrar RDAP hosts hit on every lookup, not this one-per-30-days
// bootstrap fetch, and reusing it would require broader signature changes
// to this module's existing (test-covered) fetchImpl-based API.
const BOOTSTRAP_TIMEOUT_MS = 10_000;
const BOOTSTRAP_MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // IANA's real ipv4.json/dns.json are well under 1MB

async function fetchBootstrapJson(url: string, fetchImpl: typeof fetch): Promise<unknown> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), BOOTSTRAP_TIMEOUT_MS);
  try {
    const res = await fetchImpl(url, { redirect: 'manual', signal: controller.signal });
    if ((res as Response & { type?: string }).type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      throw new Error(`bootstrap fetch redirected: ${url}`);
    }
    if (!res.ok) throw new Error(`bootstrap fetch failed: ${res.status}`);
    const reader = res.body?.getReader();
    if (!reader) throw new Error('bootstrap response has no body');
    let received = 0;
    const chunks: Uint8Array[] = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.byteLength;
      if (received > BOOTSTRAP_MAX_RESPONSE_BYTES) {
        controller.abort();
        throw new Error('bootstrap response too large');
      }
      chunks.push(value);
    }
    const text = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
    return JSON.parse(text);
  } finally {
    clearTimeout(timer);
  }
}

export function resolveRdapBaseForIp(ip: string, services: BootstrapService[]): string | null {
  for (const service of services) {
    for (const prefix of service.prefixes) {
      if (cidrContains(prefix, ip)) return service.url;
    }
  }
  return null;
}

const IANA_IPV4_BOOTSTRAP_URL = 'https://data.iana.org/rdap/ipv4.json';

// Only the IPv4 bootstrap file is fetched. `cidrContains` (Task 1's
// scope-filter, reused here for prefix routing) parses dotted-decimal IPv4
// only — it returns false for any IPv6-shaped input rather than matching an
// IPv6 CIDR — so a service list built from ipv6.json could never be matched
// by resolveRdapBaseForIp below. Fetching it would just be an unused
// outbound request against a third party; add it back if/when CIDR routing
// grows real IPv6 support.
export async function loadIpBootstrap(
  cachePath: string,
  fetchImpl: typeof fetch,
  ttlMs: number = 30 * 24 * 60 * 60 * 1000,
): Promise<BootstrapService[]> {
  const cached = readBootstrapCache(cachePath, ttlMs, isIpService);
  if (cached) return cached;

  const json = await fetchBootstrapJson(IANA_IPV4_BOOTSTRAP_URL, fetchImpl);
  const services = parseIpBootstrap(json);
  await saveBootstrapCache(cachePath, services);
  return services;
}

// --- Domain-name RDAP bootstrap (extended tier, Task 13) ---

export interface DomainBootstrapService {
  tlds: string[];
  url: string;
}

// Domain-name RDAP bootstrap uses a genuinely different set of hosts than
// the IP one (registries like Verisign, PIR, etc.) — a separate allowlist
// from KNOWN_RIR_HOSTS is deliberate, not an oversight (spec Scope: "an
// earlier draft ... was a factual error" about conflating the two).
const KNOWN_DOMAIN_REGISTRY_HOSTS = new Set([
  'rdap.verisign.com',
  'rdap.publicinterestregistry.org',
  // extend deliberately, same posture as KNOWN_RIR_HOSTS
]);

export function parseDomainBootstrap(json: unknown): DomainBootstrapService[] {
  const obj = json as { services?: unknown } | null;
  if (!obj || !Array.isArray(obj.services)) return [];
  const out: DomainBootstrapService[] = [];
  for (const entry of obj.services) {
    if (!Array.isArray(entry) || entry.length < 2) continue;
    const [tlds, urls] = entry;
    if (!Array.isArray(tlds) || !Array.isArray(urls)) continue;
    const url = urls.find((u: unknown): u is string => typeof u === 'string' && u.startsWith('https://'));
    if (!isAllowedUrl(url, KNOWN_DOMAIN_REGISTRY_HOSTS)) continue;
    out.push({ tlds: tlds.filter((t: unknown): t is string => typeof t === 'string').map((t) => t.toLowerCase()), url });
  }
  return out;
}

export function resolveRdapBaseForDomain(domain: string, services: DomainBootstrapService[]): string | null {
  const tld = domain.toLowerCase().split('.').pop() ?? '';
  for (const service of services) {
    if (service.tlds.includes(tld)) return service.url;
  }
  return null;
}

const IANA_DNS_BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';

export async function loadDomainBootstrap(
  cachePath: string,
  fetchImpl: typeof fetch,
  ttlMs: number = 30 * 24 * 60 * 60 * 1000,
): Promise<DomainBootstrapService[]> {
  const cached = readBootstrapCache(cachePath, ttlMs, isDomainService);
  if (cached) return cached;

  const json = await fetchBootstrapJson(IANA_DNS_BOOTSTRAP_URL, fetchImpl);
  const services = parseDomainBootstrap(json);
  await saveBootstrapCache(cachePath, services);
  return services;
}
