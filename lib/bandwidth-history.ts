export const BANDWIDTH_HISTORY_LENGTH = 60;

/**
 * Retain up to 60 entries, oldest first; values are decimal Mbps. KAN-314:
 * `skipped` ticks this tab never received go in before the sample as gaps
 * (null), at most as many as leave room for the sample itself.
 */
export function appendBandwidthSample(history: (number | null)[], sample: number, skipped = 0): (number | null)[] {
  const gaps = Math.min(Math.max(0, skipped), BANDWIDTH_HISTORY_LENGTH - 1);
  return [...history, ...new Array<null>(gaps).fill(null), sample].slice(-BANDWIDTH_HISTORY_LENGTH);
}
