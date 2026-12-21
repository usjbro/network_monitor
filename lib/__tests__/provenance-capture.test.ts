// KAN-215 phase 3: fieldProvenance on capture and coverage events. The
// fixtures are shared with the Rust side (capture-agent/src/wire.rs
// `*_fixture` tests).
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  mapCaptureConfigEvent,
  mapCaptureStatsEvent,
  mapDeliveryStatusEvent,
  mapFindingEvent,
  mapPacketEvent,
} from '../agent-mapping';
import { readFieldProvenance, uncovered } from '../model';
import { TabDelivery } from '../tab-delivery';

const MAP_KEY = 'fieldProvenance';
const DIR = path.join(__dirname, '../../capture-agent/tests/fixtures/provenance');
const load = (name: string): any => JSON.parse(readFileSync(path.join(DIR, `${name}.json`), 'utf8'));

// The Rust structural lists (wire.rs PACKET_STRUCTURAL, FINDING_STRUCTURAL,
// COVERAGE_STRUCTURAL).
const PACKET = ['type', 'id', 'path', 'label', 'group', 'region'];
const FINDING = ['type', 'id', 'frameId', 'flowId'];
const COVERAGE = ['type'];

function stripped(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stripped);
  if (v && typeof v === 'object') {
    return Object.fromEntries(
      Object.entries(v as Record<string, unknown>)
        .filter(([k]) => k !== MAP_KEY)
        .map(([k, x]) => [k, stripped(x)]),
    );
  }
  return v;
}

const fp = (raw: { fieldProvenance?: unknown }) => readFieldProvenance(raw.fieldProvenance);
const noMaps = (v: unknown) => !JSON.stringify(v).includes(`"${MAP_KEY}"`);

describe('phase 3 fixtures are fully labelled', () => {
  it.each([
    ['packet', PACKET],
    ['finding', FINDING],
    ['capture_stats', COVERAGE],
    ['delivery_status', COVERAGE],
    ['capture_config', COVERAGE],
  ])('%s', (name, structural) => {
    expect(uncovered(load(name), structural)).toEqual([]);
  });
});

describe('packet', () => {
  it('keeps the top-level map and every field row map', () => {
    const raw = load('packet').packet;
    const mapped = mapPacketEvent(raw);
    expect(mapped.fieldProvenance).toEqual(fp(raw));
    expect(mapped.fields).toHaveLength(raw.fields.length);
    raw.fields.forEach((row: any, i: number) => {
      expect(mapped.fields[i].fieldProvenance).toEqual(fp(row));
      expect(mapped.fields[i].path).toBe(row.path);
    });
    expect(mapped.fields[3].fieldProvenance?.offset).toEqual({ label: 'unknown', confidence: 'unknown' });
  });

  it('adds nothing with the flag off', () => {
    const raw = stripped(load('packet').packet) as any;
    const mapped = mapPacketEvent(raw);
    expect(noMaps(mapped)).toBe(true);
    expect(mapped.fields).toEqual(raw.fields);
  });
});

describe.each([
  ['finding', (e: any) => mapFindingEvent(e), (e: any) => e.finding],
  ['capture_stats', (e: any) => mapCaptureStatsEvent(e), (e: any) => e.stats],
  ['capture_config', (e: any) => mapCaptureConfigEvent(e), (e: any) => e.config],
  ['delivery_status', (e: any) => mapDeliveryStatusEvent(e), (e: any) => e],
])('%s', (name, map, inner) => {
  it('keeps the map', () => {
    const event = load(name);
    expect((map(event) as any).fieldProvenance).toEqual(fp(inner(event)));
  });

  it('adds nothing with the flag off', () => {
    expect(noMaps(map(stripped(load(name))))).toBe(true);
  });
});

describe('the relay labels each tab delivery_status', () => {
  const status = (provenance?: boolean) =>
    new TabDelivery(() => {}, { now: () => 1_765_700_000_000, ...(provenance !== undefined && { provenance }) }).status();

  it('is labelled with the flag on', () => {
    const s = status(true) as any;
    const sum = { label: 'calculated', confidence: 'high', method: 'sum/1' };
    expect(s.fieldProvenance).toEqual({
      stateTicksSkipped: sum,
      streamEventsDropped: sum,
      sinceMs: { label: 'observed', confidence: 'high', source: 'relay' },
    });
    expect(uncovered(s, COVERAGE)).toEqual([]);
    expect(Object.keys(s).at(-1)).toBe(MAP_KEY);
  });

  it('is unchanged with the flag off', () => {
    const expected = { type: 'delivery_status', stateTicksSkipped: 0, streamEventsDropped: 0, sinceMs: 1_765_700_000_000 };
    expect(status()).toEqual(expected);
    expect(status(false)).toEqual(expected);
  });

  it('labels the security count when it is sent', () => {
    const s = new TabDelivery(() => {}, {
      agentBaseline: { stateTicksSkipped: 0, streamEventsDropped: 0, securityFindingsDropped: 1 },
      provenance: true,
    }).status() as any;
    expect(s.fieldProvenance.securityFindingsDropped).toEqual({ label: 'calculated', confidence: 'high', method: 'sum/1' });
    expect(uncovered(s, COVERAGE)).toEqual([]);
  });
});
