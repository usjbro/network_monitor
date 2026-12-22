'use client';
// KAN-422 stage 2: the TCP graphs panel for one flow (KAN-129), moved out
// of app/page.tsx. Called by the page, so an open panel survives leaving
// and returning to the Connections tab; polled from /api/tcp-samples only
// while `live` (open, on screen and the capture running).
import { useEffect, useRef, useState } from 'react';
import type { PanelTab } from '@/components/TcpGraphsView';
import { emptyState as emptyTcpGraphState, type TcpGraphState } from '@/lib/tcp-graphs';
import { TcpSamplesPoller, fetchTcpSamples } from '@/lib/tcp-samples-poll';

export function useTcpGraphs(live: boolean) {
  const [openFor, setOpenFor] = useState<string | null>(null);
  const [state, setState] = useState<TcpGraphState | null>(null);
  const [error, setError] = useState<number | null>(null);
  // KAN-130 plan P8: the panel's tab; both tabs read the one poller's state.
  const [tab, setTab] = useState<PanelTab>('graphs');
  const poller = useRef<TcpSamplesPoller | null>(null);

  useEffect(() => {
    if (openFor === null) return;
    const current = new TcpSamplesPoller(openFor, fetchTcpSamples, { onState: setState, onError: setError });
    poller.current = current;
    return () => {
      current.stop();
      poller.current = null;
    };
  }, [openFor]);
  useEffect(() => {
    const current = poller.current;
    if (!current) return;
    if (live) current.start();
    else current.stop();
  }, [openFor, live]);

  const open = (connectionId: string, panelTab: PanelTab = 'graphs') => {
    setTab(panelTab);
    // Already open: its poller holds the samples, so keep what is shown.
    if (connectionId === openFor) return;
    setOpenFor(connectionId);
    setState(emptyTcpGraphState(connectionId));
    setError(null);
  };
  const close = () => setOpenFor(null);

  return { openFor, state, error, tab, setTab, open, close };
}

export type TcpGraphs = ReturnType<typeof useTcpGraphs>;
