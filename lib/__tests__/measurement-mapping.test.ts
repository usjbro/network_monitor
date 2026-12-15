// KAN-226 Task 7: measurement wire events and controls. Every example here
// is the one in docs/wire-protocol.md ("Measurement events" and
// "Measurement controls"); capture-agent/src/wire.rs's measurement_tests
// pins the same JSON on the Rust side.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { NextRequest } from 'next/server';
import {
  mapMeasurementErrorEvent,
  mapMeasurementListEvent,
  mapMeasurementSampleEvent,
  mapMeasurementSessionEvent,
  mapMeasurementStateEvent,
  mapMeasurementSummaryEvent,
} from '../agent-mapping';
import { POST } from '@/app/api/control/route';
import type { AgentClient } from '@/lib/agent-client';

const STATE = { type: 'measurement_state', id: 'ms-1765700000000-0', kind: 'traceroute', state: 'running', clientRef: 'ui-1' };
const FAILED = {
  type: 'measurement_state',
  id: 'ms-1765700000000-0',
  kind: 'traceroute',
  state: 'failed',
  failure: { reason: 'local_error', detail: 'queue full' },
};
const SAMPLE = {
  type: 'measurement_sample',
  id: 'ms-1765700000000-0',
  sample: { seq: 0, atMs: 1765700000120, value: { hop: 1, attempt: 1, address: '192.0.2.1', rttUs: 812 } },
};
const SUMMARY = { type: 'measurement_summary', id: 'ms-1765700000000-0', summary: { reachedTarget: true, hops: 3 } };
const SESSION = {
  type: 'measurement_session',
  samplesTruncated: false,
  session: {
    id: 'ms-1765700000000-0',
    kind: 'traceroute',
    kindVersion: 1,
    target: { requested: '192.0.2.7', resolved: '192.0.2.7' },
    addressFamily: 'ipv4',
    interface: 'os_routed',
    captureInterface: null,
    params: { requested: {}, effective: { deadlineMs: 45000 } },
    queuedAtMs: 1765700000000,
    startedAtMs: 1765700000001,
    deadlineAtMs: 1765700045001,
    endedAtMs: 1765700002400,
    state: 'completed',
    samples: [{ seq: 0, atMs: 1765700000120, value: { hop: 1, attempt: 1, address: '192.0.2.1', rttUs: 812 } }],
    samplesDropped: 0,
    summary: { reachedTarget: true, hops: 3 },
    provenance: {
      agentStartMs: 1765699000000,
      agentVersion: '0.1.0',
      correlation: {
        sessionId: 'ms-1765700000000-0',
        targetResolved: '192.0.2.7',
        interfaceEpoch: null,
        startedAtMs: 1765700000001,
        endedAtMs: 1765700002400,
      },
    },
  },
};
const LIST = {
  type: 'measurement_list',
  sessions: [
    {
      id: 'ms-1765700000000-0',
      kind: 'traceroute',
      state: 'failed',
      failure: { reason: 'invalid_config', detail: 'hostnames are not accepted' },
      queuedAtMs: 1765700000000,
      startedAtMs: null,
      endedAtMs: 1765700000001,
      summary: null,
    },
  ],
  storeStats: { sessions: 1, estBytes: 900, evictedExpired: 0, evictedCap: 2 },
};
const ERROR = {
  type: 'measurement_error',
  request: 'start_measurement',
  reason: 'rate_limited',
  detail: 'more than 8 starts in one second',
  clientRef: 'ui-1',
};

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

describe('measurement mappers accept the documented examples', () => {
  it('measurement_state', () => {
    expect(mapMeasurementStateEvent(STATE)).toEqual({
      id: 'ms-1765700000000-0',
      kind: 'traceroute',
      state: 'running',
      failure: undefined,
      clientRef: 'ui-1',
    });
    expect(mapMeasurementStateEvent(FAILED).failure).toEqual({ reason: 'local_error', detail: 'queue full' });
  });

  it('measurement_sample', () => {
    expect(mapMeasurementSampleEvent(SAMPLE)).toEqual({ id: 'ms-1765700000000-0', sample: SAMPLE.sample });
  });

  it('measurement_summary', () => {
    expect(mapMeasurementSummaryEvent(SUMMARY)).toEqual({ id: 'ms-1765700000000-0', summary: SUMMARY.summary });
  });

  it('measurement_session', () => {
    const { session, samplesTruncated } = mapMeasurementSessionEvent(SESSION);
    expect(samplesTruncated).toBe(false);
    expect(session.id).toBe('ms-1765700000000-0');
    expect(session.state).toBe('completed');
    expect(session.target).toEqual({ requested: '192.0.2.7', resolved: '192.0.2.7' });
    expect(session.interface).toBe('os_routed');
    expect(session.samples).toHaveLength(1);
    expect(session.samples[0].value).toEqual({ hop: 1, attempt: 1, address: '192.0.2.1', rttUs: 812 });
    expect(session.provenance.correlation.sessionId).toBe('ms-1765700000000-0');
  });

  it('measurement_list', () => {
    const list = mapMeasurementListEvent(LIST);
    expect(list.sessions).toHaveLength(1);
    expect(list.sessions[0].failure?.reason).toBe('invalid_config');
    expect(list.storeStats).toEqual({ sessions: 1, estBytes: 900, evictedExpired: 0, evictedCap: 2 });
  });

  it('measurement_error', () => {
    expect(mapMeasurementErrorEvent(ERROR)).toEqual({
      request: 'start_measurement',
      reason: 'rate_limited',
      detail: 'more than 8 starts in one second',
      clientRef: 'ui-1',
    });
  });
});

describe('an empty clientRef is a valid opaque value', () => {
  it('is kept on state and error events', () => {
    expect(mapMeasurementStateEvent({ ...STATE, clientRef: '' }).clientRef).toBe('');
    expect(mapMeasurementErrorEvent({ ...ERROR, clientRef: '' }).clientRef).toBe('');
  });
});

describe('measurement mappers throw on malformed events', () => {
  it('a missing id', () => {
    for (const [map, event] of [
      [mapMeasurementStateEvent, STATE],
      [mapMeasurementSampleEvent, SAMPLE],
      [mapMeasurementSummaryEvent, SUMMARY],
    ] as const) {
      const bad = clone(event) as Record<string, unknown>;
      delete bad.id;
      expect(() => map(bad)).toThrow();
    }
    const session = clone(SESSION);
    delete (session.session as Partial<typeof SESSION.session>).id;
    expect(() => mapMeasurementSessionEvent(session)).toThrow();
    const list = clone(LIST);
    delete (list.sessions[0] as Partial<(typeof LIST.sessions)[0]>).id;
    expect(() => mapMeasurementListEvent(list)).toThrow();
  });

  it('a state outside the closed set', () => {
    expect(() => mapMeasurementStateEvent({ ...STATE, state: 'done' })).toThrow();
    const session = clone(SESSION);
    session.session.state = 'finished';
    expect(() => mapMeasurementSessionEvent(session)).toThrow();
    const list = clone(LIST);
    list.sessions[0].state = 'gone';
    expect(() => mapMeasurementListEvent(list)).toThrow();
  });

  it('a failure reason outside the closed set, or failed without a failure', () => {
    expect(() => mapMeasurementStateEvent({ ...FAILED, failure: { reason: 'oops', detail: 'x' } })).toThrow();
    expect(() => mapMeasurementStateEvent({ ...FAILED, failure: { reason: 'local_error' } })).toThrow();
    expect(() => mapMeasurementStateEvent({ ...FAILED, failure: undefined })).toThrow();
  });

  it('an error reason outside the closed set', () => {
    expect(() => mapMeasurementErrorEvent({ ...ERROR, reason: 'busy' })).toThrow();
  });
});

function req(body: unknown): NextRequest {
  return {
    url: 'http://127.0.0.1:3000/api/control',
    headers: new Headers({ 'sec-fetch-site': 'same-origin' }),
    json: async () => body,
  } as unknown as NextRequest;
}

describe('POST /api/control: measurement controls', () => {
  let sendControl: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    sendControl = vi.fn();
    global.__agentClient = { sendControl } as unknown as AgentClient;
  });

  afterEach(() => {
    global.__agentClient = undefined;
  });

  it('forwards the four documented controls, rebuilt from validated fields', async () => {
    const examples = [
      { type: 'start_measurement', kind: 'traceroute', target: '192.0.2.7', params: {}, deadlineMs: 20000, clientRef: 'ui-1' },
      { type: 'cancel_measurement', id: 'ms-1765700000000-0' },
      { type: 'list_measurements', since: 1765700000000, limit: 50 },
      { type: 'get_measurement', id: 'ms-1765700000000-0' },
    ];
    for (const body of examples) {
      const res = await POST(req({ ...body, extra: 'dropped' }));
      expect(res.status).toBe(200);
      expect(sendControl).toHaveBeenLastCalledWith(body);
    }
    // Optional fields may be left out.
    const res = await POST(req({ type: 'start_measurement', kind: 'traceroute', target: '192.0.2.7' }));
    expect(res.status).toBe(200);
    expect(sendControl).toHaveBeenLastCalledWith({ type: 'start_measurement', kind: 'traceroute', target: '192.0.2.7' });
    // A limit over 100 is the agent's to clamp, not an error.
    expect((await POST(req({ type: 'list_measurements', limit: 500 }))).status).toBe(200);
  });

  it('refuses malformed measurement controls without forwarding them', async () => {
    const bad = [
      { type: 'start_measurement', kind: 'traceroute' },
      { type: 'start_measurement', kind: 'Trace Route', target: '192.0.2.7' },
      { type: 'start_measurement', kind: 'traceroute', target: 'x'.repeat(65) },
      { type: 'start_measurement', kind: 'traceroute', target: '192.0.2.7', params: [] },
      { type: 'start_measurement', kind: 'traceroute', target: '192.0.2.7', params: { pad: 'x'.repeat(2048) } },
      { type: 'start_measurement', kind: 'traceroute', target: '192.0.2.7', deadlineMs: 0 },
      { type: 'start_measurement', kind: 'traceroute', target: '192.0.2.7', deadlineMs: 1.5 },
      { type: 'start_measurement', kind: 'traceroute', target: '192.0.2.7', clientRef: 'é'.repeat(33) },
      { type: 'cancel_measurement', id: 'abc' },
      { type: 'get_measurement' },
      { type: 'list_measurements', limit: -1 },
      { type: 'list_measurements', since: 'yesterday' },
    ];
    for (const body of bad) {
      const res = await POST(req(body));
      expect(res.status, JSON.stringify(body)).toBe(400);
    }
    expect(sendControl).not.toHaveBeenCalled();
  });

  it('still refuses unknown controls', async () => {
    const res = await POST(req({ type: 'start_scan' }));
    expect(res.status).toBe(400);
    expect(sendControl).not.toHaveBeenCalled();
  });
});
