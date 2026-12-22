// KAN-422 stage 1: slices and the per-tab registry (refcount, eviction).
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Slice } from '@/lib/datalayer/slice';
import { DataLayer } from '@/lib/datalayer/store';

afterEach(() => vi.useRealTimers());

describe('Slice', () => {
  it('setting the same value does not notify; a new value notifies once and changes identity', () => {
    const s = new Slice<number[]>(() => []);
    const listener = vi.fn();
    s.subscribe(listener);
    const first = s.get();
    s.set(first);
    expect(listener).not.toHaveBeenCalled();
    s.set((prev) => [...prev, 1]);
    expect(listener).toHaveBeenCalledTimes(1);
    expect(s.get()).not.toBe(first);
    expect(s.get()).toEqual([1]);
  });

  it('reset goes back to a fresh initial value and notifies', () => {
    const s = new Slice<number[]>(() => []);
    s.set([1, 2]);
    const listener = vi.fn();
    s.subscribe(listener);
    s.reset();
    expect(s.get()).toEqual([]);
    expect(listener).toHaveBeenCalledTimes(1);
  });
});

describe('DataLayer', () => {
  it('a slice released to zero keeps its data for 4999 ms and is reset at 5000 ms', () => {
    vi.useFakeTimers();
    const layer = new DataLayer();
    const release = layer.retain('packets');
    layer.slice('packets').set([{ id: 'p1' } as never]);
    release();
    vi.advanceTimersByTime(4999);
    expect(layer.slice('packets').get()).toHaveLength(1);
    vi.advanceTimersByTime(1);
    expect(layer.slice('packets').get()).toHaveLength(0);
  });

  it('released then retained again within the grace period keeps its data', () => {
    vi.useFakeTimers();
    const layer = new DataLayer();
    const release = layer.retain('packets');
    layer.slice('packets').set([{ id: 'p1' } as never]);
    release();
    vi.advanceTimersByTime(3000);
    const again = layer.retain('packets');
    vi.advanceTimersByTime(10_000);
    expect(layer.slice('packets').get()).toHaveLength(1);
    again();
  });

  it('a release function called twice decrements once', () => {
    vi.useFakeTimers();
    const layer = new DataLayer();
    const a = layer.retain('packets');
    const b = layer.retain('packets');
    layer.slice('packets').set([{ id: 'p1' } as never]);
    a();
    a();
    vi.advanceTimersByTime(10_000);
    expect(layer.slice('packets').get()).toHaveLength(1); // b still holds it
    b();
    vi.advanceTimersByTime(5000);
    expect(layer.slice('packets').get()).toHaveLength(0);
  });

  it('eviction resets live data only; settings and state slices keep their values', () => {
    vi.useFakeTimers();
    const layer = new DataLayer();
    layer.setBufferLimit('packets', 5000);
    layer.slice('captureConfig').set({ bpfFilter: 'tcp' } as never);
    layer.slice('traceInFlight').set({ c1: true });
    for (const key of ['bufferLimits', 'captureConfig', 'traceInFlight', 'packets'] as const) layer.retain(key)();
    layer.slice('packets').set([{ id: 'p1' } as never]);
    vi.advanceTimersByTime(5000);
    expect(layer.slice('bufferLimits').get().packets).toBe(5000);
    expect(layer.slice('captureConfig').get()).toEqual({ bpfFilter: 'tcp' });
    expect(layer.slice('traceInFlight').get()).toEqual({ c1: true });
    expect(layer.slice('packets').get()).toHaveLength(0);
  });

  it('clears the control error only when it starts with the given prefix', () => {
    const layer = new DataLayer();
    layer.setControlError('Enrichment control request failed.');
    layer.clearControlErrorStartingWith('Traceroute');
    expect(layer.slice('controlError').get()).toBe('Enrichment control request failed.');
    layer.clearControlErrorStartingWith('Enrichment ');
    expect(layer.slice('controlError').get()).toBeNull();
    layer.setControlError('Traceroute request failed (HTTP 500).');
    layer.clearOwnControlError('Ownership lookup');
    expect(layer.slice('controlError').get()).toBe('Traceroute request failed (HTTP 500).');
    layer.clearOwnControlError('Traceroute');
    expect(layer.slice('controlError').get()).toBeNull();
  });

  it('initial values match the page defaults', () => {
    const layer = new DataLayer();
    expect(layer.slice('endpoints').get()).toEqual({ status: 'waiting' });
    expect(layer.slice('agentConnected').get()).toBe(false);
    expect(layer.slice('bufferLimits').get()).toEqual({ packets: 100, decrypted: 100, connections: 200 });
    expect(layer.slice('signInState').get()).toBe('unknown');
  });
});
