'use client';
// KAN-422: reading the data layer from React.
import { createContext, useContext, useEffect, useSyncExternalStore } from 'react';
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
