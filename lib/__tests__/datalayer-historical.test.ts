// KAN-422 stage 1: a historical subscription never lets an older response
// replace a newer one, and closing or re-querying cancels the request.
import { describe, expect, it, vi } from 'vitest';
import { HistoricalSubscription, type HistoricalSource } from '@/lib/datalayer/historical';

function controlledSource() {
  const pending: { query: string; signal: AbortSignal; resolve: (r: string) => void; reject: (e: unknown) => void }[] = [];
  const source: HistoricalSource<string, string> = {
    request: (query, signal) => new Promise((resolve, reject) => pending.push({ query, signal, resolve, reject })),
  };
  return { source, pending };
}

const flush = () => new Promise((r) => setTimeout(r, 0));

describe('HistoricalSubscription', () => {
  it('an older response arriving after a newer one is dropped, and the older request was aborted', async () => {
    const { source, pending } = controlledSource();
    const onResult = vi.fn();
    const sub = new HistoricalSubscription(source, onResult, vi.fn());
    sub.setQuery('A');
    sub.setQuery('B');
    expect(pending[0].signal.aborted).toBe(true);
    pending[1].resolve('result B');
    await flush();
    pending[0].resolve('result A');
    await flush();
    expect(onResult).toHaveBeenCalledTimes(1);
    expect(onResult).toHaveBeenCalledWith('result B');
  });

  it('after close, a late result calls nothing and the request was aborted', async () => {
    const { source, pending } = controlledSource();
    const onResult = vi.fn();
    const onError = vi.fn();
    const sub = new HistoricalSubscription(source, onResult, onError);
    sub.setQuery('A');
    sub.close();
    expect(pending[0].signal.aborted).toBe(true);
    pending[0].resolve('late');
    await flush();
    expect(onResult).not.toHaveBeenCalled();
    expect(onError).not.toHaveBeenCalled();
  });

  it('a rejection from an aborted request does not report an error; a current one does', async () => {
    const { source, pending } = controlledSource();
    const onError = vi.fn();
    const sub = new HistoricalSubscription(source, vi.fn(), onError);
    sub.setQuery('A');
    sub.setQuery('B');
    pending[0].reject(new DOMException('aborted', 'AbortError'));
    await flush();
    expect(onError).not.toHaveBeenCalled();
    pending[1].reject(new Error('down'));
    await flush();
    expect(onError).toHaveBeenCalledWith(new Error('down'));
  });
});
