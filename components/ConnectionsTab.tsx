'use client';
// KAN-422 stage 2: the Connections tab. Reads its live data, enrichment and
// traceroute from the data layer; the open TCP graph panel and Follow Stream
// come from the page's hooks, so they survive a tab switch. The views keep
// the props they had when the page passed everything.
import type { ThemeConfig } from '@/lib/types';
import type { CompiledDisplayFilter } from '@/lib/display-filter';
import { captureDegraded, useEnrichment, useSlice, useStaleSince, useTraceroute } from '@/lib/datalayer/hooks';
import type { TcpGraphs } from '@/lib/datalayer/use-tcp-graphs';
import type { FollowStream } from '@/lib/datalayer/use-follow-stream';
import { ConnectionsView } from './ConnectionsView';
import { FollowStreamView } from './FollowStreamView';
import { TcpGraphsView } from './TcpGraphsView';
import { FlowLadderView } from './FlowLadderView';

export function ConnectionsTab({
  theme,
  displayFilter,
  tcpGraphs,
  follow,
  onOpenFrame,
}: {
  theme: ThemeConfig;
  displayFilter: { expression: string; predicate: CompiledDisplayFilter } | null;
  tcpGraphs: TcpGraphs;
  follow: FollowStream;
  /** A linked ladder arrow opens its frame in the Packets view; returns why it can't, or null. */
  onOpenFrame: (packetId: string) => string | null;
}) {
  const connections = useSlice('connections');
  const packets = useSlice('packets');
  const findings = useSlice('findings');
  const captureStats = useSlice('captureStats');
  const interfaceLoading = useSlice('interfaceLoading');
  const { packets: packetBufferLimit, connections: connectionBufferLimit } = useSlice('bufferLimits');
  const staleSince = useStaleSince();
  const enrichment = useEnrichment();
  const trace = useTraceroute();
  const tcpConnection = tcpGraphs.openFor === null ? undefined : connections.find((c) => c.id === tcpGraphs.openFor);

  return (
    <>
      {follow.connection && <FollowStreamView connection={follow.connection} onClose={follow.close} />}

      <ConnectionsView
        connections={connections}
        staleSince={staleSince}
        loading={interfaceLoading}
        theme={theme}
        enrichmentMode={enrichment.mode}
        onRequestLookup={enrichment.requestLookup}
        lookingUpIds={enrichment.lookingUpIds}
        unavailableIds={enrichment.unavailableIds}
        traceroute={trace.traceroute}
        traceInFlight={trace.traceInFlight}
        onTraceRoute={trace.start}
        onOpenTcpGraphs={(id) => tcpGraphs.open(id, 'graphs')}
        onOpenLadder={(id) => tcpGraphs.open(id, 'ladder')}
        onFollowStream={follow.follow}
        onSelectionChange={follow.closeOnSelectionChange}
        captureDegraded={captureDegraded(captureStats)}
        totalObserved={captureStats?.totalConnectionsObserved}
        capacityEvictions={captureStats?.capacityEvictions}
        observedNameEvictions={captureStats?.observedNameEvictions}
        bufferLimit={connectionBufferLimit}
        displayFilter={displayFilter?.predicate}
        displayFilterExpression={displayFilter?.expression}
        findings={findings}
      />

      {tcpGraphs.openFor !== null && tcpGraphs.state && (
        <TcpGraphsView
          key={tcpGraphs.openFor}
          state={tcpGraphs.state}
          error={tcpGraphs.error}
          theme={theme}
          latencyMs={tcpConnection?.latencyMs}
          onClose={tcpGraphs.close}
          tab={tcpGraphs.tab}
          onTab={tcpGraphs.setTab}
          ladder={
            <FlowLadderView
              state={tcpGraphs.state}
              connection={tcpConnection}
              packets={packets}
              bufferLimit={packetBufferLimit}
              theme={theme}
              onOpenFrame={onOpenFrame}
            />
          }
        />
      )}
    </>
  );
}
