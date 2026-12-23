// KAN-422 stage 2: ownership enrichment, moved out of app/page.tsx. One per
// data layer, so the Connections and Hosts tables share the same lookups.
// The logic is the page's, unchanged apart from where it writes.
import { withoutEnrichment } from '@/lib/enrichment-mapping';
import { relayFetch } from '@/lib/relay-session';
import { withEnrichment } from '@/lib/rollup-state';
import type { DataLayer } from './store';

export type EnrichmentAction = 'enable' | 'disable' | 'enable_background' | 'disable_background' | 'clear';

// How long to wait for a connection_enrichment event before treating a
// lookup as "Unavailable" rather than leaving it on "Looking up…"
// forever. Generous on purpose: RequestQueue can hold a lookup for up to
// ~10s of jittered spacing (lib/enrichment/request-queue.ts) before even
// dispatching it, on top of RdapClient's own 10s request timeout
// (lib/enrichment/rdap-client.ts) — 25s covers both with margin.
export const LOOKUP_TIMEOUT_MS = 25_000;

const without = (id: string) => (prev: Set<string>) => {
  if (!prev.has(id)) return prev;
  const next = new Set(prev);
  next.delete(id);
  return next;
};

export class EnrichmentController {
  // KAN-323: set by a clear, until enrichment is turned on again here. A
  // result already on its way when the clear ran would otherwise reappear.
  private clearedFlag = false;
  // Per-connectionId lookup timers: not rendered, and needing synchronous
  // set/clear access from both requestLookup and the result listener.
  private readonly lookupTimers = new Map<string, ReturnType<typeof setTimeout>>();

  constructor(private readonly layer: DataLayer) {
    // The feed applies the result to the rows (lib/datalayer/feed.ts); this
    // ends the lookup's "in flight" state. A result also supersedes an
    // earlier "unavailable" (e.g. a slow background lookup that finished late).
    layer.on('connection_enrichment', (data) => {
      if (this.clearedFlag) return;
      const connectionId = data.connectionId as string;
      const timer = this.lookupTimers.get(connectionId);
      if (timer) {
        clearTimeout(timer);
        this.lookupTimers.delete(connectionId);
      }
      layer.slice('lookingUpIds').set(without(connectionId));
      layer.slice('unavailableIds').set(without(connectionId));
    });
  }

  /** True after a clear, until enrichment is turned on again. */
  get cleared(): boolean {
    return this.clearedFlag;
  }

  dismissDisclosure(): void {
    this.layer.slice('disclosureText').set(null);
  }

  // Wipe any in-flight/unavailable bookkeeping along with the server-side
  // cache+log clear — a stale "Looking up…" or "Unavailable" badge left over
  // from before the clear would be misleading once enrichment is off and the
  // cache is gone. KAN-323: results already on screen go too, and results
  // arriving before enrichment is turned on again are ignored.
  private resetAfterClear(): void {
    const layer = this.layer;
    this.clearedFlag = true;
    layer.slice('enrichmentMode').set('off');
    for (const timer of this.lookupTimers.values()) clearTimeout(timer);
    this.lookupTimers.clear();
    layer.slice('lookingUpIds').set(new Set());
    layer.slice('unavailableIds').set(new Set());
    layer.rollupEnrichment.clear();
    layer.slice('connections').set(withoutEnrichment);
    layer.slice('endpoints').set((prev) =>
      prev.status === 'ready' ? { ...prev, rows: withEnrichment(layer.endpointRows, layer.rollupEnrichment) } : prev,
    );
    layer.slice('conversations').set((prev) =>
      prev.status === 'ready' ? { ...prev, rows: withEnrichment(layer.conversationRows, layer.rollupEnrichment) } : prev,
    );
  }

  /** Toggles the mode via /api/enrichment/control; re-shows the disclosure on every enable (spec §1). */
  async control(action: EnrichmentAction): Promise<void> {
    const layer = this.layer;
    // Every enrichment message, including the "waiting for the disk" one,
    // starts with "Enrichment ".
    layer.clearControlErrorStartingWith('Enrichment ');
    try {
      const res = await relayFetch('/api/enrichment/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action }),
      });
      if (!res.ok) {
        layer.setControlError(`Enrichment control request failed (HTTP ${res.status}).`);
        // The server turns lookups off before it wipes, so a clear it
        // reports as failed or timed out has still turned them off (KAN-317,
        // KAN-319). Any other failure may not have reached it, so the mode
        // is left as it was.
        if (action === 'clear' && res.status === 500) {
          const failure = await res.json().catch(() => null);
          if (failure?.error === 'clear failed' || failure?.error === 'clear timed out') this.resetAfterClear();
          if (failure?.error === 'clear timed out') {
            layer.setControlError('Enrichment clear is waiting for the disk. Lookups are off; run enrich clear again later to confirm it finished.');
          }
        }
        return;
      }
      const body = await res.json();
      if (body.disclosureText) layer.slice('disclosureText').set(body.disclosureText); // re-shown on every enable, per spec §1
      if (action === 'enable' || action === 'enable_background') this.clearedFlag = false;
      if (action === 'enable') layer.slice('enrichmentMode').set('on-demand');
      if (action === 'enable_background') layer.slice('enrichmentMode').set('background');
      if (action === 'disable') layer.slice('enrichmentMode').set('off');
      if (action === 'disable_background') layer.slice('enrichmentMode').set('on-demand');
      if (action === 'clear') this.resetAfterClear();
    } catch {
      layer.setControlError('Enrichment control request failed.');
    }
  }

  /** An on-demand lookup; for a host row, the host stands in for connectionId (JAM-14). */
  requestLookup(connectionId: string, remoteAddr: string): void {
    const layer = this.layer;
    layer.slice('lookingUpIds').set((prev) => new Set(prev).add(connectionId));
    layer.slice('unavailableIds').set(without(connectionId));

    const existing = this.lookupTimers.get(connectionId);
    if (existing) clearTimeout(existing);
    // Ends this lookup as "Unavailable", unless a newer lookup for the same
    // connection has replaced it.
    const isCurrent = () => this.lookupTimers.get(connectionId) === timer;
    const markUnavailable = () => {
      if (!isCurrent()) return;
      clearTimeout(timer);
      this.lookupTimers.delete(connectionId);
      layer.slice('lookingUpIds').set(without(connectionId));
      layer.slice('unavailableIds').set((prev) => new Set(prev).add(connectionId));
    };
    const timer = setTimeout(markUnavailable, LOOKUP_TIMEOUT_MS);
    this.lookupTimers.set(connectionId, timer);

    // KAN-290: a lookup the server never accepted can't produce a result,
    // so it's unavailable now rather than after LOOKUP_TIMEOUT_MS, and the
    // banner says the request failed rather than that no data exists.
    layer.clearOwnControlError('Ownership lookup');
    void (async () => {
      try {
        const res = await relayFetch('/api/enrichment/lookup', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ connectionId, remoteAddr }),
        });
        if (res.ok || !isCurrent()) return;
        layer.setControlError(`Ownership lookup request failed (HTTP ${res.status}).`);
      } catch {
        if (!isCurrent()) return;
        layer.setControlError('Ownership lookup request failed.');
      }
      markUnavailable();
    })();
  }
}
