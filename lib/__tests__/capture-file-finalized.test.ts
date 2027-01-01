// KAN-327 stage 1: the agent's capture_file_finalized event. The sample is
// byte-for-byte the line capture-agent/src/wire.rs's
// `encodes_capture_file_finalized_flat_with_exact_fields` asserts the
// encoder produces, so a drift on either side fails one of the two tests.
import { describe, expect, it } from 'vitest';
import { mapCaptureFileFinalizedEvent, TICK_STATE_EVENT_TYPES } from '../agent-mapping';

const SHA = 'ab'.repeat(32);
const LINE =
  '{"type":"capture_file_finalized",' +
  '"path":"/Users/me/captures/run1-0003.pcapng",' +
  '"runId":"0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90",' +
  `"segment":3,"bytes":104857600,"sha256":"${SHA}",` +
  '"packets":812345,' +
  '"firstTsNs":"1800000000123456789",' +
  '"lastTsNs":"1800000060123456789",' +
  '"backpressureDrops":2,"reason":"rotated"}';

describe('capture_file_finalized', () => {
  it('maps the agent encoder output, keeping timestamps exact', () => {
    expect(mapCaptureFileFinalizedEvent(JSON.parse(LINE))).toEqual({
      path: '/Users/me/captures/run1-0003.pcapng',
      runId: '0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90',
      segment: 3,
      bytes: 104857600,
      sha256: SHA,
      packets: 812345,
      firstTsNs: BigInt('1800000000123456789'),
      lastTsNs: BigInt('1800000060123456789'),
      backpressureDrops: 2,
      reason: 'rotated',
    });
  });

  it('leaves timestamps out for a file with no packets', () => {
    const empty = JSON.parse(LINE);
    delete empty.firstTsNs;
    delete empty.lastTsNs;
    const mapped = mapCaptureFileFinalizedEvent(empty);
    expect(mapped.firstTsNs).toBeUndefined();
    expect(mapped.lastTsNs).toBeUndefined();
  });

  it('refuses a missing field, a bad reason or a non-decimal timestamp', () => {
    for (const mutate of [
      (e: Record<string, unknown>) => delete e.sha256,
      (e: Record<string, unknown>) => delete e.runId,
      (e: Record<string, unknown>) => (e.reason = 'exploded'),
      (e: Record<string, unknown>) => (e.firstTsNs = 1.5),
      (e: Record<string, unknown>) => (e.lastTsNs = '12x'),
      (e: Record<string, unknown>) => (e.segment = -1),
    ]) {
      const event = JSON.parse(LINE);
      mutate(event);
      expect(() => mapCaptureFileFinalizedEvent(event)).toThrow();
    }
  });

  it('is a stream event, never tick state', () => {
    expect(TICK_STATE_EVENT_TYPES.has('capture_file_finalized')).toBe(false);
  });
});
