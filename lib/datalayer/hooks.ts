'use client';
// KAN-422: reading the data layer from React.
import { createContext, useContext, useEffect, useSyncExternalStore } from 'react';
import type { CaptureStats } from '@/lib/types';
import type { DataLayer, SliceKey, SliceValues } from './store';
import type { EnrichmentAction } from './enrichment';

export const DataLayerContext = createContext<DataLayer | null>(null);

export function useDataLayer(): DataLayer {
  const layer = useContext(DataLayerContext);
  if (!layer) throw new Error('useDataLayer needs a DataLayerProvider above it');
  return layer;
}

/** Subscribe to one slice: re-renders when, and only when, that slice changes. */
export function useSlice<K extends SliceKey>(key: K): SliceValues[K] {
  const layer = useDataLayer();
  const slice = layer.slice(key);
  useEffect(() => layer.retain(key), [layer, key]);
  return useSyncExternalStore(slice.subscribe, slice.get, slice.get);
}

/** Ownership enrichment: the shared mode, lookup states and actions (KAN-422 stage 2). */
export function useEnrichment() {
  const layer = useDataLayer();
  const mode = useSlice('enrichmentMode');
  const disclosureText = useSlice('disclosureText');
  const lookingUpIds = useSlice('lookingUpIds');
  const unavailableIds = useSlice('unavailableIds');
  const { enrichment } = layer;
  return {
    mode,
    disclosureText,
    lookingUpIds,
    unavailableIds,
    requestLookup: (connectionId: string, remoteAddr: string) => enrichment.requestLookup(connectionId, remoteAddr),
    control: (action: EnrichmentAction) => enrichment.control(action),
    dismissDisclosure: () => enrichment.dismissDisclosure(),
  };
}

/** On-demand traceroute: hops and in-flight state per connection, and the start action. */
export function useTraceroute() {
  const layer = useDataLayer();
  const traceroute = useSlice('traceroute');
  const traceInFlight = useSlice('traceInFlight');
  const controller = layer.traceroute;
  return {
    traceroute,
    traceInFlight,
    start: (connectionId: string, remoteAddr: string) => controller.start(connectionId, remoteAddr),
  };
}

/** KAN-314: when the tables went stale (the last complete tick's time), or null while live. */
export function useStaleSince(): number | null {
  const stale = useSlice('stale');
  const lastCompleteTickAt = useSlice('lastCompleteTickAt');
  return stale ? lastCompleteTickAt : null;
}

/** Whether the capture is losing or failing to read frames (drives the degraded markers). */
export function captureDegraded(stats: CaptureStats | null): boolean {
  return (
    stats !== null &&
    (stats.dropped > 0 || stats.ifDropped > 0 || stats.relayLaggedEvents > 0 || stats.unparseableFrames > 0)
  );
}

// KAN-314: no complete tick for over this long marks the tables stale.
export const STALE_AFTER_MS = 5_000;

/** KAN-314: sets the stale flag once no complete tick has come for STALE_AFTER_MS. StaleMarker counts the seconds itself, so this re-renders once when it goes stale, not every second. */
export function useStaleTimer(): void {
  const layer = useDataLayer();
  const lastCompleteTickAt = useSlice('lastCompleteTickAt');
  useEffect(() => {
    if (lastCompleteTickAt === null) return;
    const timeout = setTimeout(() => layer.slice('stale').set(true), STALE_AFTER_MS + 1);
    return () => clearTimeout(timeout);
  }, [layer, lastCompleteTickAt]);
}
