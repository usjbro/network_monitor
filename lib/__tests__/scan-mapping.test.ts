// KAN-402: scan wire events. The fixtures are shared with the Rust side
// (capture-agent/src/wire.rs scan_wire_tests), so a field renamed on one
// side fails on both.
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  mapScanBackoffEvent,
  mapScanChangeEvent,
  mapScanErrorEvent,
  mapScanJobDetailEvent,
  mapScanJobEvent,
  mapScanJobListEvent,
  mapScanPolicyStatusEvent,
  mapScanResultEvent,
} from '../agent-mapping';

const FIXTURES = path.join(__dirname, '../../capture-agent/tests/fixtures/scan-wire');

function fixture(name: string): Record<string, unknown> {
  return JSON.parse(readFileSync(path.join(FIXTURES, name), 'utf8'));
}

const MAPPERS: Record<string, (json: unknown) => unknown> = {
  scan_policy_status: mapScanPolicyStatusEvent,
  scan_job: mapScanJobEvent,
  scan_job_list: mapScanJobListEvent,
  scan_job_detail: mapScanJobDetailEvent,
  scan_error: mapScanErrorEvent,
  scan_result: mapScanResultEvent,
  scan_change: mapScanChangeEvent,
  scan_backoff: mapScanBackoffEvent,
};

describe('scan wire mappers', () => {
  const events = readdirSync(FIXTURES)
    .filter((name) => name.startsWith('scan_'))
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

  it('rejects a scan_job with an unknown state', () => {
    const job = { ...fixture('scan_job.queued.json'), state: 'exploded' };
    expect(() => mapScanJobEvent(job)).toThrow('malformed scan event: "state"');
  });

  it('rejects scan_error without reason', () => {
    const { reason: _reason, ...noReason } = fixture('scan_error.rejected.json');
    expect(() => mapScanErrorEvent(noReason)).toThrow('malformed scan event');
  });

  it('rejects a scan_error reason outside the closed set', () => {
    expect(() => mapScanErrorEvent({ ...fixture('scan_error.rejected.json'), reason: 'nope' })).toThrow(
      'malformed scan event: "reason"',
    );
  });

  it('failure is present only on failed jobs', () => {
    const { failure: _failure, ...failedWithout } = fixture('scan_job.failed.json');
    expect(() => mapScanJobEvent(failedWithout)).toThrow('"failure" missing on a failed job');
    const queuedWith = { ...fixture('scan_job.queued.json'), failure: { reason: 'method_unavailable', detail: 'x' } };
    expect(() => mapScanJobEvent(queuedWith)).toThrow('"failure" on a job that is not failed');
  });

  it('rejects an available status without its policy summary', () => {
    const { scopes: _scopes, ...noScopes } = fixture('scan_policy_status.available.json');
    expect(() => mapScanPolicyStatusEvent(noScopes)).toThrow('malformed scan event: "scopes"');
  });

  it('rejects an unavailable status without a reason', () => {
    const { reason: _reason, ...noReason } = fixture('scan_policy_status.unavailable.json');
    expect(() => mapScanPolicyStatusEvent(noReason)).toThrow('malformed scan event: "reason"');
  });

  it('rejects a port outside 0..65535 in scan_result', () => {
    const result = fixture('scan_result.json');
    const ports = [{ port: 70000, transport: 'tcp', state: 'open', evidence: 'connected' }];
    expect(() => mapScanResultEvent({ ...result, ports })).toThrow('malformed scan event: "port"');
  });

  it('rejects a scan_job without queuedAtMs or with a negative endedAtMs', () => {
    const { queuedAtMs: _q, ...noQueued } = fixture('scan_job.queued.json');
    expect(() => mapScanJobEvent(noQueued)).toThrow('malformed scan event: "queuedAtMs"');
    expect(() => mapScanJobEvent({ ...fixture('scan_job.failed.json'), endedAtMs: -1 })).toThrow(
      'malformed scan event: "endedAtMs"',
    );
  });

  it('rejects a scan_job_list whose jobs is not an array', () => {
    expect(() => mapScanJobListEvent({ ...fixture('scan_job_list.json'), jobs: {} })).toThrow(
      'malformed scan event: "jobs"',
    );
  });

  it('rejects a scan_job_detail without a boolean resultsTruncated', () => {
    expect(() => mapScanJobDetailEvent({ ...fixture('scan_job_detail.json'), resultsTruncated: 'no' })).toThrow(
      'malformed scan event: "resultsTruncated"',
    );
  });
});
