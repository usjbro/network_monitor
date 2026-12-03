import React from 'react';

// KAN-314: no complete tick has reached this tab for over 5 s, so the table
// below is the last one it got, not live. A tab that still gets a complete
// tick every few seconds isn't stale; its skips show in the delivery banner.
export const StaleMarker: React.FC<{ seconds: number | null | undefined }> = ({ seconds }) =>
  seconds == null ? null : (
    <div role="status" className="text-[11px] font-mono text-amber-300 bg-amber-950/40 border border-amber-800 rounded px-2 py-1">
      not updating — last update {seconds} s ago
    </div>
  );

/** Greys a table that isn't updating. */
export const staleClass = (seconds: number | null | undefined) => (seconds == null ? '' : 'opacity-50');
