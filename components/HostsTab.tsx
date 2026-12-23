'use client';
// KAN-422 stage 4: the Hosts tab. Reads the endpoint and conversation
// rollups (JAM-14/KAN-131), the stale marker and interface loading state
// (KAN-314) and ownership enrichment from the data layer. EndpointsView
// keeps the props it had when the page passed everything.
import type { ThemeConfig } from '@/lib/types';
import { useEnrichment, useSlice, useStaleSince } from '@/lib/datalayer/hooks';
import { EndpointsView } from './EndpointsView';

export function HostsTab({ theme }: { theme: ThemeConfig }) {
  const endpoints = useSlice('endpoints');
  const conversations = useSlice('conversations');
  const interfaceLoading = useSlice('interfaceLoading');
  const staleSince = useStaleSince();
  const enrichment = useEnrichment();

  return (
    <EndpointsView
      endpoints={endpoints}
      staleSince={staleSince}
      loading={interfaceLoading}
      conversations={conversations}
      theme={theme}
      enrichmentMode={enrichment.mode}
      // JAM-14: there's no host-keyed wire event, so the host string stands
      // in for the connection id. The feed applies a connection_enrichment
      // result to every endpoint and conversation row with that address.
      onRequestLookup={(host) => enrichment.requestLookup(host, host)}
      lookingUpIds={enrichment.lookingUpIds}
      unavailableIds={enrichment.unavailableIds}
    />
  );
}
