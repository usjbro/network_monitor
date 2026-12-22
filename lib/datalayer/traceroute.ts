// KAN-422 stage 2: on-demand traceroute, moved out of app/page.tsx. This is
// still the sole trigger for a trace anywhere in the app (the traceroute
// design spec's "Explicitly out of scope" section). The logic is the page's,
// unchanged apart from where it writes.
import { relayFetch } from '@/lib/relay-session';
import type { TracerouteHop } from '@/lib/types';
import type { DataLayer } from './store';

export class TracerouteController {
  /**
   * The traceroute_hop/geo_hop_update wire events only carry targetIp, not
   * connectionId: this remembers which connection asked for a trace against
   * a given target IP, so the feed can route hops back to it.
   */
  readonly targets = new Map<string, string>();

  constructor(private readonly layer: DataLayer) {}

  start(connectionId: string, remoteAddr: string): void {
    const layer = this.layer;
    let previousHops: TracerouteHop[] | undefined;
    const previousOwner = this.targets.get(remoteAddr);
    this.targets.set(remoteAddr, connectionId);
    layer.slice('traceroute').set((prev) => {
      previousHops = prev[connectionId];
      return { ...prev, [connectionId]: [] };
    });
    layer.slice('traceInFlight').set((prev) => ({ ...prev, [connectionId]: true }));
    layer.clearOwnControlError('Traceroute');
    // KAN-290: a trace that never started sends no hops and no completion,
    // so the button is re-enabled, the last trace is put back and the
    // failure shown here.
    void (async () => {
      try {
        const res = await relayFetch('/api/traceroute/start', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ connectionId, remoteAddr }),
        });
        if (res.ok) return;
        layer.setControlError(`Traceroute request failed (HTTP ${res.status}).`);
      } catch {
        layer.setControlError('Traceroute request failed.');
      }
      // Hand late hops for this target back to whichever trace owned it.
      if (this.targets.get(remoteAddr) === connectionId) {
        if (previousOwner) this.targets.set(remoteAddr, previousOwner);
        else this.targets.delete(remoteAddr);
      }
      layer.slice('traceroute').set((prev) => {
        // Restore only while nothing has been merged since the reset.
        if (prev[connectionId]?.length) return prev;
        const next = { ...prev };
        if (previousHops) next[connectionId] = previousHops;
        else delete next[connectionId];
        return next;
      });
      layer.slice('traceInFlight').set((prev) => ({ ...prev, [connectionId]: false }));
    })();
  }
}
