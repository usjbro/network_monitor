import React, { useEffect, useState } from 'react';

// KAN-314: no complete tick has reached this tab for over 5 s, so the table
// below is the last one it got, not live. A tab that still gets a complete
// tick every few seconds isn't stale; its skips show in the delivery banner.
// `since` is when that last tick arrived (browser clock), null while live.
// The marker counts the seconds itself, so only it re-renders each second.
export const StaleMarker: React.FC<{ since: number | null | undefined }> = ({ since }) =>
  since == null ? null : <StaleFor key={since} since={since} />;

// Mounted when the tab goes stale, so its clock starts then.
const StaleFor: React.FC<{ since: number }> = ({ since }) => {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const interval = setInterval(() => setNow(Date.now()), 1_000);
    return () => clearInterval(interval);
  }, []);
  return (
    <div role="status" className="text-[11px] font-mono text-amber-300 bg-amber-950/40 border border-amber-800 rounded px-2 py-1">
      not updating — last update {Math.floor((now - since) / 1000)} s ago
    </div>
  );
};

/** Greys a view that isn't updating. */
export const staleClass = (since: number | null | undefined) => (since == null ? '' : 'opacity-50');
