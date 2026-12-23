'use client';
// KAN-422 stage 3: what the Packets tab is asked to show from other tabs,
// moved out of app/page.tsx. An IO graph interval (JAM-18 Task 4) replaces
// the shared display filter there with the series' own filter; a linked
// ladder arrow (KAN-130 P7) selects one frame. The open functions read the
// IO history, series status and packets from the layer at click time; the
// caller switches to the Packets tab when they succeed.
import { useCallback, useEffect, useState } from 'react';
import { compileDisplayFilter, type CompiledDisplayFilter } from '@/lib/display-filter';
import { drillDown, type DrillHeader, type IoInterval } from '@/lib/io-graph';
import { useDataLayer } from './hooks';

export interface PacketDrill {
  timeRange: { fromMs: number; toMs: number };
  header: DrillHeader;
  predicate?: CompiledDisplayFilter;
}

export function usePacketNav() {
  const layer = useDataLayer();
  // Opening a frame reads the packets slice at click time, so it stays
  // held while this hook is mounted, without re-rendering on each packet.
  useEffect(() => layer.retain('packets'), [layer]);
  const [drill, setDrill] = useState<PacketDrill | null>(null);
  const [focusPacketId, setFocusPacketId] = useState<string | undefined>(undefined);

  // The agent's counts for the interval are captured now; the header
  // compares them with the packets buffered, which it recounts on render.
  const openDrill = useCallback((seriesId: string, interval: IoInterval, startMs: number): boolean => {
    const info = drillDown(layer.slice('io').get().history, seriesId, interval, startMs);
    if (!info) return false;
    const filter = layer.slice('ioStatus').get()?.series.find((s) => s.id === seriesId)?.filter ?? '';
    let predicate: CompiledDisplayFilter | undefined;
    let filterError: string | undefined;
    if (filter.trim()) {
      const compiled = compileDisplayFilter(filter);
      if (compiled.ok) predicate = compiled.predicate;
      else filterError = `${compiled.error.message} at position ${compiled.error.position}`;
    }
    setDrill({ timeRange: { fromMs: info.fromMs, toMs: info.toMs }, header: { info, filter, filterError }, predicate });
    return true;
  }, [layer]);

  // Returns why the frame can't be shown, or null once it is focused.
  const openFrame = useCallback((packetId: string, shared?: CompiledDisplayFilter): string | null => {
    const target = layer.slice('packets').get().find((p) => p.id === packetId);
    if (!target) return 'This frame has left the packet view.';
    if (shared && !shared({ kind: 'packet', packet: target })) {
      return 'That frame is hidden by the display filter.';
    }
    setDrill(null);
    setFocusPacketId(packetId);
    return null;
  }, [layer]);

  const clearDrill = useCallback(() => setDrill(null), []);
  const clearFocus = useCallback(() => setFocusPacketId(undefined), []);

  return { drill, focusPacketId, openDrill, openFrame, clearDrill, clearFocus };
}

export type PacketNav = ReturnType<typeof usePacketNav>;
