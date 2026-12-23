'use client';
// KAN-422 stage 4: the Topology tab. Reads the live layer stats, the
// measured protocol hierarchy (JAM-13) and service response times (JAM-15)
// from the data layer. Which layer the inspector shows belongs to the page,
// so choosing one goes back through onSelectLayer.
import { useMemo } from 'react';
import type { OSILayerNumber, ThemeConfig } from '@/lib/types';
import { mergeLayerStats } from '@/lib/agent-mapping';
import { useSlice } from '@/lib/datalayer/hooks';
import { ProtocolMatrixView } from './ProtocolMatrixView';
import { ServiceTimeView } from './ServiceTimeView';

export function TopologyTab({ theme, onSelectLayer }: { theme: ThemeConfig; onSelectLayer: (num: OSILayerNumber) => void }) {
  const liveLayers = useSlice('liveLayers');
  const layers = useMemo(() => mergeLayerStats(liveLayers), [liveLayers]);
  const hierarchy = useSlice('protocolHierarchy');
  const serviceTimes = useSlice('serviceTimes');

  return (
    <div className="space-y-3">
      <ProtocolMatrixView layers={layers} theme={theme} hierarchy={hierarchy} onSelectLayer={onSelectLayer} />
      <div className="px-3 pb-3">
        <ServiceTimeView summaries={serviceTimes} theme={theme} />
      </div>
    </div>
  );
}
