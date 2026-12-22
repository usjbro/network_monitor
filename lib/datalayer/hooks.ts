'use client';
// KAN-422: reading the data layer from React.
import { createContext, useContext, useEffect, useSyncExternalStore } from 'react';
import type { DataLayer, SliceKey, SliceValues } from './store';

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
