// KAN-422: the per-tab data layer. One per browser tab (DataLayerProvider).
// Holds every slice by key and counts who reads each one; a slice nobody
// reads is reset after a grace period, so a view that unmounts and remounts
// on a tab switch keeps its data. Only live data is evicted (EVICTABLE). The main page keeps every slice it shows
// alive for its whole life, so nothing it holds today is dropped.
import { Slice } from './slice';
import { startFeed } from './feed';
import { EnrichmentController } from './enrichment';
import { TracerouteController } from './traceroute';
import { EnrichmentMap } from '@/lib/rollup-state';
import type { Conversation, Endpoint } from '@/lib/types';
import { EVICTABLE, SLICE_INITIAL, type SliceKey, type SliceValues } from './slices';

export type { SliceKey, SliceValues } from './slices';

/** The most any `buffer` limit may be (KAN-422; James, 2026-12-22). */
export const BUFFER_CEILING = 10_000;

type BufferKind = 'packets' | 'decrypted' | 'connections';
type Listener = (event: { type: string } & Record<string, unknown>) => void;

export class DataLayer {
  readonly graceMs: number;
  private readonly slices = new Map<SliceKey, Slice<unknown>>();
  private readonly holders = new Map<SliceKey, number>();
  private readonly evictions = new Map<SliceKey, ReturnType<typeof setTimeout>>();
  private readonly listeners = new Map<string, Set<Listener>>();
  private stopFeed: (() => void) | null = null;

  /** The rollup rows as received (before enrichment), and the enrichment merged into them (KAN-131). */
  endpointRows: Endpoint[] = [];
  conversationRows: Conversation[] = [];
  readonly rollupEnrichment = new EnrichmentMap();
  /** Ownership lookups and the enrichment mode (KAN-422 stage 2). */
  readonly enrichment: EnrichmentController;
  /** On-demand traceroute (KAN-422 stage 2). */
  readonly traceroute: TracerouteController;

  constructor(options: { graceMs?: number } = {}) {
    this.graceMs = options.graceMs ?? 5000;
    this.enrichment = new EnrichmentController(this);
    this.traceroute = new TracerouteController(this);
  }

  slice<K extends SliceKey>(key: K): Slice<SliceValues[K]> {
    let s = this.slices.get(key);
    if (!s) {
      s = new Slice<unknown>(SLICE_INITIAL[key] as () => unknown);
      this.slices.set(key, s);
    }
    return s as Slice<SliceValues[K]>;
  }

  /** Count one reader of a slice; the returned release is safe to call more than once. */
  retain(key: SliceKey): () => void {
    const pending = this.evictions.get(key);
    if (pending !== undefined) {
      clearTimeout(pending);
      this.evictions.delete(key);
    }
    this.holders.set(key, (this.holders.get(key) ?? 0) + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const left = (this.holders.get(key) ?? 1) - 1;
      this.holders.set(key, left);
      if (left > 0 || !EVICTABLE.has(key)) return;
      this.evictions.set(
        key,
        setTimeout(() => {
          this.evictions.delete(key);
          if ((this.holders.get(key) ?? 0) === 0) this.slices.get(key)?.reset();
        }, this.graceMs),
      );
    };
  }

  /** Reset (header button and `reset`): empties the live connection, packet, decrypted and findings buffers. */
  clearLiveBuffers(): void {
    this.slice('connections').set([]);
    this.slice('packets').set([]);
    this.slice('decryptedSegments').set([]);
    this.slice('findings').set([]);
  }

  /** Open the live feed (once; a second call while running does nothing). */
  start(): void {
    if (this.stopFeed) return;
    this.stopFeed = startFeed(this);
  }

  stop(): void {
    this.stopFeed?.();
    this.stopFeed = null;
  }

  /**
   * The `buffer <kind> <n>` command: clamps to BUFFER_CEILING. Packets and
   * decrypted segments are truncated at once; connections is a display
   * limit only (KAN-314), so every live row stays.
   */
  setBufferLimit(kind: BufferKind, n: number): { applied: number; clamped: boolean } {
    const applied = Math.min(n, BUFFER_CEILING);
    this.slice('bufferLimits').set((prev) => ({ ...prev, [kind]: applied }));
    if (kind === 'packets') this.slice('packets').set((prev) => (prev.length > applied ? prev.slice(0, applied) : prev));
    if (kind === 'decrypted') this.slice('decryptedSegments').set((prev) => (prev.length > applied ? prev.slice(0, applied) : prev));
    return { applied, clamped: applied < n };
  }

  /** The page's control error banner (one message at a time). */
  setControlError(message: string | null): void {
    this.slice('controlError').set(message);
  }

  /**
   * KAN-290: a new request clears only its own earlier failure, so opening
   * the interface picker or starting a trace doesn't wipe an unrelated
   * error before it has been read.
   */
  clearControlErrorStartingWith(prefix: string): void {
    this.slice('controlError').set((prev) => (prev?.startsWith(prefix) ? null : prev));
  }

  clearOwnControlError(label: string): void {
    this.clearControlErrorStartingWith(`${label} request failed`);
  }

  /** Listen for one event type; runs after the slices have taken the event. */
  on(type: string, listener: Listener): () => void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
    return () => set.delete(listener);
  }

  /** Called by the feed for every applied event. */
  emit(event: { type: string } & Record<string, unknown>): void {
    const set = this.listeners.get(event.type);
    if (set) for (const listener of [...set]) listener(event);
  }
}
