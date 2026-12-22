// KAN-422: the per-tab data layer. One per browser tab (DataLayerProvider).
// Holds every slice by key and counts who reads each one; a slice nobody
// reads is reset after a grace period, so a view that unmounts and remounts
// on a tab switch keeps its data. The main page keeps every slice it shows
// alive for its whole life, so nothing it holds today is dropped.
import { Slice } from './slice';
import { SLICE_INITIAL, type SliceKey, type SliceValues } from './slices';

export type { SliceKey, SliceValues } from './slices';

export class DataLayer {
  readonly graceMs: number;
  private readonly slices = new Map<SliceKey, Slice<unknown>>();
  private readonly holders = new Map<SliceKey, number>();
  private readonly evictions = new Map<SliceKey, ReturnType<typeof setTimeout>>();

  constructor(options: { graceMs?: number } = {}) {
    this.graceMs = options.graceMs ?? 5000;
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
      if (left > 0) return;
      this.evictions.set(
        key,
        setTimeout(() => {
          this.evictions.delete(key);
          if ((this.holders.get(key) ?? 0) === 0) this.slices.get(key)?.reset();
        }, this.graceMs),
      );
    };
  }
}
