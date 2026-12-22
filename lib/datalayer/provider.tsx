'use client';
// KAN-422: one data layer per browser tab. The layer is made once; the feed
// opens in an effect and closes in its cleanup, so Strict Mode's mount,
// unmount, mount leaves exactly one feed open. With retainAll, every slice
// is kept alive for the provider's life (the main page holds everything it
// shows, whichever tab is open).
import { useEffect, useState, type ReactNode } from 'react';
import { DataLayer } from './store';
import { DataLayerContext } from './hooks';
import { SLICE_KEYS } from './slices';

export function DataLayerProvider({ retainAll = false, children }: { retainAll?: boolean; children: ReactNode }) {
  const [layer] = useState(() => new DataLayer());
  useEffect(() => {
    const releases = retainAll ? SLICE_KEYS.map((key) => layer.retain(key)) : [];
    layer.start();
    return () => {
      layer.stop();
      for (const release of releases) release();
    };
  }, [layer, retainAll]);
  return <DataLayerContext.Provider value={layer}>{children}</DataLayerContext.Provider>;
}
