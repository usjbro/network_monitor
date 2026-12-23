'use client';
// KAN-422 stage 6: the ownership enrichment disclosure banner, moved from
// app/page.tsx unchanged. The text comes from the enrichment controller
// in the layer (lib/datalayer/enrichment.ts).
import { useDataLayer, useSlice } from '@/lib/datalayer/hooks';

export function EnrichmentDisclosure() {
  const layer = useDataLayer();
  const disclosureText = useSlice('disclosureText');
  const dismissDisclosure = () => layer.enrichment.dismissDisclosure();

  return (
    <>
      {/* Ownership enrichment disclosure — re-shown on every "enrich on" /
          "enrich background on", per spec §1. Simple dismissible banner,
          consistent with the "agent not connected" banner's styling above,
          not a full modal. */}
      {disclosureText && (
        <div className="w-full bg-amber-900/40 border-b border-amber-700 text-amber-100 text-sm px-4 py-2 flex items-start justify-between gap-3">
          <span>{disclosureText}</span>
          <button
            onClick={dismissDisclosure}
            className="shrink-0 text-amber-200 hover:text-white font-bold"
            aria-label="Dismiss disclosure"
          >
            [CLOSE]
          </button>
        </div>
      )}
    </>
  );
}
