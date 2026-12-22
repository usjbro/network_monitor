'use client';
// KAN-422 stage 2: which connection Follow Stream shows, moved out of
// app/page.tsx. Called by the page; closed on an interface switch (the old
// interface's flow is gone), and by the page on leaving the Connections tab
// and on `reset`.
import { useCallback, useEffect, useState } from 'react';
import type { NetworkConnection } from '@/lib/types';
import { useDataLayer } from './hooks';

export function useFollowStream() {
  const layer = useDataLayer();
  const [connection, setConnection] = useState<NetworkConnection | null>(null);
  useEffect(() => layer.on('interface_changed', () => setConnection(null)), [layer]);
  const follow = useCallback((c: NetworkConnection) => setConnection(c), []);
  const close = useCallback(() => setConnection(null), []);
  // A new selection in the table closes a stream that belongs to another row.
  const closeOnSelectionChange = useCallback((id: string | undefined) => {
    setConnection((current) => (current?.id === id ? current : null));
  }, []);
  return { connection, follow, close, closeOnSelectionChange };
}

export type FollowStream = ReturnType<typeof useFollowStream>;
