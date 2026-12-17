// lib/geoip-mapping.ts
//
// Maps a GeoIpClient 'result' event into the relay-originated `geo_hop_update`
// SSE event. See docs/geoip-protocol.md for the full contract.
import { GeoLocation } from './geoip';
import {
  type FieldProvenance,
  type RelayProvenance,
  type WireFieldProvenance,
  entry,
  lookupFailed,
  serializeFieldProvenance,
  staleIf,
} from './model';

/** KAN-215: how old a location may be before it is `stale`: the GeoIP
 *  cache's TTL (lib/geoip.ts). */
export const GEOIP_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;

// `provenance` (KAN-215, PROVENANCE=1) labels the event; absent, the event
// is exactly as before. `provider` is the lookup service's host.
export function buildGeoHopEvent(
  hopIp: string,
  hopNumber: number,
  targetIp: string,
  location: GeoLocation | null,
  provenance?: RelayProvenance & { provider: string },
): {
  type: 'geo_hop_update';
  targetIp: string;
  hopNumber: number;
  hopIp: string;
  location: (GeoLocation & { fieldProvenance?: WireFieldProvenance }) | null;
  fieldProvenance?: WireFieldProvenance;
} {
  const event = {
    type: 'geo_hop_update' as const,
    targetIp,
    hopNumber,
    hopIp,
    location: location as (GeoLocation & { fieldProvenance?: WireFieldProvenance }) | null,
  };
  if (!provenance) return event;
  const top: FieldProvenance = { hopIp: entry('measured', 'trace_route') };
  if (location) {
    const source = `geoip:${provenance.provider}`;
    const maxAge = provenance.maxAgeMs ?? GEOIP_MAX_AGE_MS;
    const owned: FieldProvenance = {};
    for (const f of ['city', 'country', 'lat', 'lon'] as const) {
      if (location[f] === undefined) continue;
      owned[f] = staleIf(entry('geolocated', source, { atMs: provenance.retrievedAtMs }), provenance.nowMs, maxAge);
    }
    event.location = Object.keys(owned).length
      ? { ...location, fieldProvenance: serializeFieldProvenance(owned) }
      : location;
  } else {
    top.location = lookupFailed('geoip');
  }
  return { ...event, fieldProvenance: serializeFieldProvenance(top) };
}
