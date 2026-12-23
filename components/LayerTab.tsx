'use client';
// KAN-422 stage 5: the Layer inspector tab. Reads the live layer stats
// from the data layer; the selected layer is page state (the F2 label and
// the Dashboard and Topology tabs set it).
import { useMemo } from 'react';
import type { OSILayerNumber, ThemeConfig } from '@/lib/types';
import { mergeLayerStats } from '@/lib/agent-mapping';
import { useSlice } from '@/lib/datalayer/hooks';
import { LayerDetailView } from './LayerDetailView';

export function LayerTab({
  theme,
  selectedLayerNum,
  onBack,
  onSelectLayer,
}: {
  theme: ThemeConfig;
  selectedLayerNum: OSILayerNumber;
  onBack: () => void;
  onSelectLayer: (num: OSILayerNumber) => void;
}) {
  const liveLayers = useSlice('liveLayers');
  const layers = useMemo(() => mergeLayerStats(liveLayers), [liveLayers]);
  const activeLayer = layers.find((l) => l.layer === selectedLayerNum) || layers[0];

  return <LayerDetailView layer={activeLayer} theme={theme} onBack={onBack} onSelectLayer={onSelectLayer} />;
}
