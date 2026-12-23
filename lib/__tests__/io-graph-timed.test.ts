import { afterEach, describe, expect, it, vi } from 'vitest';
import { timed } from '@/lib/io-graph';

describe('timed (KAN-422 stage 3: lives in lib/)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    performance.clearMeasures();
  });

  it('returns the result and records one measure under the name', () => {
    expect(timed('kan422-timed', () => 42)).toBe(42);
    expect(performance.getEntriesByName('kan422-timed', 'measure')).toHaveLength(1);
  });

  it('still returns the result when performance.measure throws', () => {
    vi.spyOn(performance, 'measure').mockImplementation(() => {
      throw new Error('older engine');
    });
    expect(timed('kan422-throws', () => 'ok')).toBe('ok');
  });
});
