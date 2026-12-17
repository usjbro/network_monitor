// KAN-215: fieldProvenance on measurement events and traceroute_hop. The
// fixtures are shared with the Rust side
// (capture-agent/src/measurement/labels.rs).
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  mapMeasurementSampleEvent,
  mapMeasurementSessionEvent,
  mapMeasurementStateEvent,
  mapMeasurementSummaryEvent,
  mapTracerouteHopEvent,
} from '../agent-mapping';
import { readFieldProvenance, uncovered } from '../model';

const DIR = path.join(__dirname, '../../capture-agent/tests/fixtures/provenance');
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const load = (name: string): any[] => JSON.parse(readFileSync(path.join(DIR, name), 'utf8'));
const MEASUREMENT_STRUCTURAL = [
  'type', 'id', 'kind', 'kindVersion', 'clientRef', 'seq', 'hop', 'attempt', 'requested', 'params', 'provenance',
];
const HOP_STRUCTURAL = ['type', 'targetIp', 'hopNumber', 'sessionId'];

function strip(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(strip);
  if (v && typeof v === 'object') {
    return Object.fromEntries(Object.entries(v).filter(([k]) => k !== 'fieldProvenance').map(([k, x]) => [k, strip(x)]));
  }
  return v;
}

const fp = readFieldProvenance;

describe('every field labelled', () => {
  it.each([
    ['measurement_session.json', MEASUREMENT_STRUCTURAL],
    ['measurement_state.json', MEASUREMENT_STRUCTURAL],
    ['measurement_sample.json', MEASUREMENT_STRUCTURAL],
    ['measurement_summary.json', MEASUREMENT_STRUCTURAL],
    ['traceroute_hop.json', HOP_STRUCTURAL],
  ])('%s', (name, structural) => {
    for (const line of load(name)) expect(uncovered(line, structural)).toEqual([]);
  });
});

describe('the mappers keep the maps', () => {
  it('measurement_state', () => {
    const [running, failed] = load('measurement_state.json');
    expect(mapMeasurementStateEvent(running).fieldProvenance).toEqual(fp(running.fieldProvenance));
    const m = mapMeasurementStateEvent(failed);
    expect(m.failure?.fieldProvenance).toEqual(fp(failed.failure.fieldProvenance));
    expect(m.failure?.fieldProvenance?.reason).toEqual({ label: 'observed', confidence: 'high', source: 'agent' });
  });

  it('measurement_sample keeps the sample map and the raw value map', () => {
    const [reply, none] = load('measurement_sample.json');
    const m = mapMeasurementSampleEvent(reply);
    expect(m.sample.fieldProvenance).toEqual(fp(reply.sample.fieldProvenance));
    expect((m.sample.value as Record<string, unknown>).fieldProvenance).toEqual(reply.sample.value.fieldProvenance);
    expect(fp((mapMeasurementSampleEvent(none).sample.value as Record<string, unknown>).fieldProvenance)?.rttUs).toEqual({
      label: 'unknown',
      confidence: 'unknown',
    });
  });

  it('measurement_summary passes the summary through with its maps', () => {
    const [summary] = load('measurement_summary.json');
    expect(mapMeasurementSummaryEvent(summary).summary).toEqual(summary.summary);
  });

  it('measurement_session', () => {
    const [done, failed] = load('measurement_session.json');
    const m = mapMeasurementSessionEvent(done);
    expect(m.fieldProvenance).toEqual(fp(done.fieldProvenance));
    expect(m.session.fieldProvenance).toEqual(fp(done.session.fieldProvenance));
    expect(m.session.target.fieldProvenance).toEqual(fp(done.session.target.fieldProvenance));
    expect(m.session.captureInterface?.fieldProvenance).toEqual(fp(done.session.captureInterface.fieldProvenance));
    expect(m.session.samples[0].fieldProvenance).toEqual(fp(done.session.samples[0].fieldProvenance));
    expect(mapMeasurementSessionEvent(failed).session.failure?.fieldProvenance).toEqual(
      fp(failed.session.failure.fieldProvenance),
    );
  });

  it('traceroute_hop labels only a hop that replied', () => {
    const [reply, none] = load('traceroute_hop.json');
    expect(mapTracerouteHopEvent(reply).fieldProvenance).toEqual(fp(reply.hop.fieldProvenance));
    expect('fieldProvenance' in mapTracerouteHopEvent(none)).toBe(false);
  });
});

describe('flag off', () => {
  it('maps without any fieldProvenance key', () => {
    const mapped = [
      ...load('measurement_state.json').map((l) => mapMeasurementStateEvent(strip(l))),
      ...load('measurement_sample.json').map((l) => mapMeasurementSampleEvent(strip(l))),
      ...load('measurement_session.json').map((l) => mapMeasurementSessionEvent(strip(l))),
      ...load('traceroute_hop.json').map((l) => mapTracerouteHopEvent(strip(l))),
    ];
    expect(JSON.stringify(mapped)).not.toContain('fieldProvenance');
  });
});
