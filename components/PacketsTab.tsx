'use client';
// KAN-422 stage 3: the Packets tab. Reads packets, decrypted segments,
// findings, capture stats and the packet buffer limit from the data layer;
// the IO drill and the focused frame come from the page's usePacketNav, since
// other tabs open them. PacketStreamView keeps the props it had when the
// page passed everything.
import type { ThemeConfig } from '@/lib/types';
import type { CompiledDisplayFilter } from '@/lib/display-filter';
import { useDataLayer, useSlice } from '@/lib/datalayer/hooks';
import type { PacketNav } from '@/lib/datalayer/use-packet-nav';
import { PacketStreamView } from './PacketStreamView';
import { RecordingsPanel } from './RecordingsPanel';

export function PacketsTab({
  theme,
  displayFilter,
  nav,
}: {
  theme: ThemeConfig;
  displayFilter: { expression: string; predicate: CompiledDisplayFilter } | null;
  nav: PacketNav;
}) {
  const layer = useDataLayer();
  const packets = useSlice('packets');
  const decryptedSegments = useSlice('decryptedSegments');
  const findings = useSlice('findings');
  const captureStats = useSlice('captureStats');
  const { packets: bufferLimit } = useSlice('bufferLimits');
  const { drill } = nav;

  return (
    <>
      {/* KAN-327: hidden unless QUERY_SERVICE=1. */}
      <RecordingsPanel theme={theme} />
      <PacketStreamView
        packets={packets}
        theme={theme}
        onClearPackets={() => layer.slice('packets').set([])}
        decryptedSegments={decryptedSegments}
        totalObserved={captureStats?.received}
        bufferLimit={bufferLimit}
        // While an IO drill is open, its series filter replaces the shared one.
        displayFilter={drill ? drill.predicate : displayFilter?.predicate}
        displayFilterExpression={drill ? drill.header.filter : displayFilter?.expression}
        findings={findings}
        timeRange={drill?.timeRange}
        drillHeader={drill?.header}
        onClearDrill={nav.clearDrill}
        focusPacketId={nav.focusPacketId}
        onFocusHandled={nav.clearFocus}
      />
    </>
  );
}
