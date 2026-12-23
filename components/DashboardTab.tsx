'use client';
// KAN-422 stage 5: the Dashboard tab. Reads the live layer stats, system
// stats (issue #64), bandwidth history and the stale marker (KAN-314)
// from the data layer. Which layer the inspector shows belongs to the
// page, so choosing one goes back through onSelectLayer.
import { useMemo } from 'react';
import type { OSILayerNumber, ThemeConfig } from '@/lib/types';
import { mergeLayerStats } from '@/lib/agent-mapping';
import { useSlice, useStaleSince } from '@/lib/datalayer/hooks';
import { DashboardView } from './DashboardView';

export function DashboardTab({ theme, onSelectLayer }: { theme: ThemeConfig; onSelectLayer: (num: OSILayerNumber) => void }) {
  const liveLayers = useSlice('liveLayers');
  const layers = useMemo(() => mergeLayerStats(liveLayers), [liveLayers]);
  const stats = useSlice('stats');
  const historyRx = useSlice('historyRx');
  const historyTx = useSlice('historyTx');
  const staleSince = useStaleSince();

  return (
    <DashboardView
      layers={layers}
      stats={stats}
      theme={theme}
      onSelectLayer={onSelectLayer}
      historyRx={historyRx}
      historyTx={historyTx}
      staleSince={staleSince}
    />
  );
}
