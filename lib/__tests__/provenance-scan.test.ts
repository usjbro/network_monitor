// KAN-215 phase 4: fieldProvenance on scan and security events. The
// fixtures are shared with the Rust side (capture-agent/src/wire.rs
// `scan_*_fixture` and `security_finding_fixture`).
import { describe, expect, it } from 'vitest';
import {
  mapScanChangeEvent,
  mapScanJobDetailEvent,
  mapScanJobEvent,
  mapScanJobListEvent,
  mapScanResultEvent,
  mapSecurityFindingDetailEvent,
  mapSecurityFindingEvent,
  mapSecurityFindingListEvent,
} from '../agent-mapping';
import { uncovered } from '../model';
import { fp, load, noMaps, stripped } from './helpers/provenance-fixtures';

// The Rust structural lists (wire.rs SCAN_STRUCTURAL,
// security::model::FINDING_STRUCTURAL).
const SCAN = ['type', 'id', 'jobId', 'requested', 'clientRef'];
const FINDING = ['type', 'id', 'schemaVersion', 'detector', 'subjects', 'evidence'];

describe('phase 4 fixtures are fully labelled', () => {
  it.each([
    ['scan_job', SCAN],
    ['scan_result', SCAN],
    ['scan_change', SCAN],
    ['security_finding', FINDING],
  ])('%s', (name, structural) => {
    expect(uncovered(load(name), structural)).toEqual([]);
  });
});

describe('scan mappers keep each map', () => {
  it('scan_job and its failure', () => {
    const raw = load('scan_job');
    const job = mapScanJobEvent(raw);
    expect(job.fieldProvenance).toEqual(fp(raw));
    expect(job.failure?.fieldProvenance).toEqual(fp(raw.failure));
  });

  it('scan_result and each port', () => {
    const raw = load('scan_result');
    const result = mapScanResultEvent(raw);
    expect(result.fieldProvenance).toEqual(fp(raw));
    raw.ports.forEach((p: { fieldProvenance?: unknown }, i: number) => {
      expect(result.ports[i].fieldProvenance).toEqual(fp(p));
    });
  });

  it('scan_change', () => {
    const raw = load('scan_change');
    expect(mapScanChangeEvent(raw).fieldProvenance).toEqual(fp(raw));
  });

  it('the list and detail replies keep their entries’ maps', () => {
    const job = load('scan_job');
    const result = load('scan_result');
    const { type: _j, ...jobEntry } = job;
    const { type: _r, ...resultEntry } = result;
    const list = mapScanJobListEvent({ type: 'scan_job_list', jobs: [jobEntry] });
    expect(list.jobs[0].fieldProvenance).toEqual(fp(job));
    const detail = mapScanJobDetailEvent({
      type: 'scan_job_detail',
      job: jobEntry,
      results: [resultEntry],
      resultsTruncated: false,
    });
    expect(detail.job.failure?.fieldProvenance).toEqual(fp(job.failure));
    expect(detail.results[0].ports[0].fieldProvenance).toEqual(fp(result.ports[0]));
  });

  it.each([
    ['scan_job', mapScanJobEvent],
    ['scan_result', mapScanResultEvent],
    ['scan_change', mapScanChangeEvent],
  ] as const)('%s with the flag off maps without maps', (name, map) => {
    expect(noMaps(map(stripped(load(name))))).toBe(true);
  });
});

describe('security mappers keep each map', () => {
  it('security_finding, its confidence and stateChangedBy', () => {
    const raw = load('security_finding');
    const { finding } = mapSecurityFindingEvent(raw);
    expect(finding.fieldProvenance).toEqual(fp(raw.finding));
    expect(finding.confidence.fieldProvenance).toEqual(fp(raw.finding.confidence));
    expect(finding.stateChangedBy?.fieldProvenance).toEqual(fp(raw.finding.stateChangedBy));
  });

  it('the list and detail replies keep them', () => {
    const raw = load('security_finding');
    const list = mapSecurityFindingListEvent({ type: 'security_finding_list', findings: [raw.finding] });
    expect(list.findings[0].fieldProvenance).toEqual(fp(raw.finding));
    const detail = mapSecurityFindingDetailEvent({ type: 'security_finding_detail', finding: raw.finding });
    expect(detail.finding.confidence.fieldProvenance).toEqual(fp(raw.finding.confidence));
  });

  it('with the flag off maps without maps', () => {
    expect(noMaps(mapSecurityFindingEvent(stripped(load('security_finding'))))).toBe(true);
  });
});
