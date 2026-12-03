import { describe, expect, it } from 'vitest';
import { appendBandwidthSample } from '@/lib/bandwidth-history';

describe('bandwidth history', () => {
  it('keeps only the newest 60 samples in order without mutating previous state', () => {
    let history: (number | null)[] = [];
    for (let sample = 0; sample < 60; sample++) {
      history = appendBandwidthSample(history, sample);
    }
    const next = appendBandwidthSample(history, 60);
    expect(next).toHaveLength(60);
    expect(next).toEqual(Array.from({ length: 60 }, (_, index) => index + 1));
    expect(history).toEqual(Array.from({ length: 60 }, (_, index) => index));
  });

  it('retains measured zero and fractional rates without filling missing samples', () => {
    const first = appendBandwidthSample([], 0);
    expect(first).toEqual([0]);
    expect(appendBandwidthSample(first, 0.125)).toEqual([0, 0.125]);
    expect(first).toEqual([0]);
  });

  it('puts one gap before the sample per skipped tick, never more than the history holds', () => {
    expect(appendBandwidthSample([1], 2, 2)).toEqual([1, null, null, 2]);
    const far = appendBandwidthSample([1, 2, 3], 4, 10_000);
    expect(far).toHaveLength(60);
    expect(far.filter((v) => v === null)).toHaveLength(59);
    expect(far.at(-1)).toBe(4);
  });
});
