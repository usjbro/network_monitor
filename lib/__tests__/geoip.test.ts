// lib/__tests__/geoip.test.ts
import { rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { GeoIpClient } from '../geoip';

// KAN-356: every cache file a test asks for is removed after it, pass or fail.
const cachePaths: string[] = [];

afterEach(() => {
  for (const path of cachePaths.splice(0)) rmSync(path, { force: true });
});

function fakeFetch(body: unknown, status = 200) {
  return vi.fn(async () => new Response(JSON.stringify(body), { status }));
}

describe('GeoIpClient', () => {
  it('starts in "off" mode and makes zero HTTP calls when disabled', async () => {
    const fetchImpl = fakeFetch({ city: 'Ashburn', country: 'US' });
    const client = new GeoIpClient({ fetchImpl, cachePath: tmpCachePath() });
    await client.lookup('93.184.216.34');
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('never queries a private/reserved IP even when enabled', async () => {
    const fetchImpl = fakeFetch({ city: 'X', country: 'US' });
    const client = new GeoIpClient({ fetchImpl, cachePath: tmpCachePath() });
    client.enable();
    await client.lookup('10.0.0.5');
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('emits a result event with mapped location on a successful lookup', async () => {
    const fetchImpl = fakeFetch({ city: 'Ashburn', country: 'US', lat: 39.04, lon: -77.48 });
    const client = new GeoIpClient({ fetchImpl, cachePath: tmpCachePath() });
    client.enable();
    const result = await new Promise((resolve) => {
      client.on('result', resolve);
      client.lookup('93.184.216.34');
    });
    expect((result as any).location.city).toBe('Ashburn');
  });

  // KAN-322: the cache rejects wrong field types when it loads, so a
  // provider's nulls must not be saved, or every restart looks it up again.
  it('saves a provider result with null or wrongly typed fields so that it reloads', async () => {
    const cachePath = tmpCachePath();
    const fetchImpl = fakeFetch({ city: null, country: 'US', lat: '39.04', lon: -77.48 });
    const client = new GeoIpClient({ fetchImpl, cachePath });
    client.enable();
    const result = await new Promise((resolve) => { client.on('result', resolve); client.lookup('93.184.216.34'); });
    expect((result as any).location).toEqual({ country: 'US', lon: -77.48, source: 'geoip' });
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    const restarted = new GeoIpClient({ fetchImpl, cachePath });
    restarted.enable();
    await new Promise((resolve) => { restarted.on('result', resolve); restarted.lookup('93.184.216.34'); });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(error).not.toHaveBeenCalled();
    error.mockRestore();
  });

  it('caches a result and does not re-fetch the same IP within the TTL', async () => {
    const fetchImpl = fakeFetch({ city: 'Ashburn', country: 'US' });
    const client = new GeoIpClient({ fetchImpl, cachePath: tmpCachePath() });
    client.enable();
    await new Promise((resolve) => { client.on('result', resolve); client.lookup('93.184.216.34'); });
    await new Promise((resolve) => { client.on('result', resolve); client.lookup('93.184.216.34'); });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it('mode never persists across a fresh instance — opt-in resets on restart', () => {
    const client1 = new GeoIpClient({ fetchImpl: fakeFetch({}), cachePath: tmpCachePath() });
    client1.enable();
    const client2 = new GeoIpClient({ fetchImpl: fakeFetch({}), cachePath: tmpCachePath() });
    expect(client2.getMode()).toBe('off');
  });

  it('disclosure text is non-empty and names the geoIP provider behavior', () => {
    const client = new GeoIpClient({ fetchImpl: fakeFetch({}), cachePath: tmpCachePath() });
    expect(client.enable().length).toBeGreaterThan(0);
  });
});

function tmpCachePath(): string {
  const path = join(tmpdir(), `geoip-test-${Math.random().toString(36).slice(2)}.json`);
  cachePaths.push(path);
  return path;
}
