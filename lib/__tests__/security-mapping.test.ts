// KAN-414: security finding wire events. The fixtures are shared with the
// Rust side (capture-agent/src/wire.rs security_wire_tests), so a field
// renamed on one side fails on both.
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  mapDeliveryStatusEvent,
  mapSecurityErrorEvent,
  mapSecurityFindingDetailEvent,
  mapSecurityFindingEvent,
  mapSecurityFindingListEvent,
} from '../agent-mapping';

const FIXTURES = path.join(__dirname, '../../capture-agent/tests/fixtures/security-wire');

function fixture(name: string): Record<string, unknown> {
  return JSON.parse(readFileSync(path.join(FIXTURES, name), 'utf8'));
}

const MAPPERS: Record<string, (json: unknown) => unknown> = {
  security_finding: mapSecurityFindingEvent,
  security_finding_list: mapSecurityFindingListEvent,
  security_finding_detail: mapSecurityFindingDetailEvent,
  security_error: mapSecurityErrorEvent,
};

describe('security wire mappers', () => {
  const events = readdirSync(FIXTURES)
    .filter((name) => name.startsWith('security_'))
    .sort();

  it('has a fixture for every event mapper', () => {
    const covered = new Set(events.map((name) => name.split('.')[0]));
    expect([...covered].sort()).toEqual(Object.keys(MAPPERS).sort());
  });

  it.each(events)('maps %s field for field', (name) => {
    const json = fixture(name);
    const { type, ...rest } = json;
    const mapper = MAPPERS[type as string];
    expect(mapper).toBeDefined();
    expect(mapper(json)).toStrictEqual(rest);
  });

  it('maps delivery_status with securityFindingsDropped, and without it', () => {
    const { type: _t, ...rest } = fixture('delivery_status.with_security.json');
    expect(mapDeliveryStatusEvent(fixture('delivery_status.with_security.json'))).toStrictEqual(rest);
    const { securityFindingsDropped: _s, ...without } = rest;
    expect(mapDeliveryStatusEvent({ type: 'delivery_status', ...without })).toStrictEqual(without);
  });

  it('rejects a finding with an unknown grade', () => {
    const json = fixture('security_finding.open.json');
    const finding = { ...(json.finding as object), grade: 'confirmed' };
    expect(() => mapSecurityFindingEvent({ ...json, finding })).toThrow('malformed security event: "grade"');
  });

  it('rejects a visibility gap outside the closed set', () => {
    const json = fixture('security_finding.open.json');
    const finding = { ...(json.finding as object), visibilityGaps: ['bad_luck'] };
    expect(() => mapSecurityFindingEvent({ ...json, finding })).toThrow('malformed security event: "visibilityGaps[]"');
  });

  it('rejects a code that is not a code-shaped string', () => {
    const json = fixture('security_finding.open.json');
    const finding = { ...(json.finding as object), code: 'Has Spaces' };
    expect(() => mapSecurityFindingEvent({ ...json, finding })).toThrow('malformed security event: "code"');
  });

  it('rejects a finding without a confidence reason', () => {
    const json = fixture('security_finding.open.json');
    const finding = { ...(json.finding as object), confidence: { level: 'high' } };
    expect(() => mapSecurityFindingEvent({ ...json, finding })).toThrow('malformed security event');
  });

  it('rejects a security_error reason outside the closed set', () => {
    expect(() => mapSecurityErrorEvent({ ...fixture('security_error.not_found.json'), reason: 'nope' })).toThrow(
      'malformed security event: "reason"',
    );
  });
});
