// KAN-422: one kind of live data in the per-tab data layer. Plain
// TypeScript; React reads it through useSlice (useSyncExternalStore), so a
// change re-renders only the readers of this slice.

export class Slice<T> {
  private value: T;
  private readonly listeners = new Set<() => void>();

  constructor(private readonly initial: () => T) {
    this.value = initial();
  }

  /** The current value: the same reference until the next change. */
  get = (): T => this.value;

  /** Replace the value (or derive it from the previous one). An identical value changes nothing. */
  set = (next: T | ((prev: T) => T)): void => {
    const value = typeof next === 'function' ? (next as (prev: T) => T)(this.value) : next;
    if (Object.is(value, this.value)) return;
    this.value = value;
    for (const listener of [...this.listeners]) listener();
  };

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  /** Back to a fresh initial value (eviction). */
  reset(): void {
    this.set(this.initial());
  }
}
