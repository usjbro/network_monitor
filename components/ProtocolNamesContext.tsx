'use client';
// KAN-363: protocol and port names, only when the relay runs with
// PROTOCOL_NAMES=1. app/layout.tsx reads the environment on the server and
// passes it down. With it on, the IANA tables load once as a separate chunk
// from this app's own server; with it off they are never downloaded.
// useProtocolNames() is null while off or loading.
import React, { createContext, useContext, useEffect, useState } from 'react';
import { createProtocolNames, type ProtocolNames } from '@/lib/protocol-names';

const ProtocolNamesContext = createContext<ProtocolNames | null>(null);

export function ProtocolNamesProvider({ enabled, children }: { enabled: boolean; children: React.ReactNode }) {
  const [names, setNames] = useState<ProtocolNames | null>(null);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    import('@/lib/protocol-names-data')
      .then(({ IANA_REGISTRY }) => {
        if (live) setNames(createProtocolNames(IANA_REGISTRY));
      })
      .catch(() => {
        // Names are an annotation; without them the UI shows the agent's labels.
      });
    return () => {
      live = false;
    };
  }, [enabled]);
  return <ProtocolNamesContext.Provider value={enabled ? names : null}>{children}</ProtocolNamesContext.Provider>;
}

export const useProtocolNames = (): ProtocolNames | null => useContext(ProtocolNamesContext);
