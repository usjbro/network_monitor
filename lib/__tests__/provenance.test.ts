// KAN-215: per-field provenance. The entry cases are shared with the Rust
// side (capture-agent/src/model/provenance.rs), so both build and
// serialize entries the same way.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  type ProvenanceEntry,
  type ProvenanceLabel,
  type ProvenanceReason,
  calculated,
  entry,
  isProvenanceEnabled,
  lookupFailed,
  readFieldProvenance,
  serializeEntry,
  serializeFieldProvenance,
  staleIf,
  unknownEntry,
  uncovered,
} from '../model';

const FIXTURE = path.join(__dirname, '../../capture-agent/tests/fixtures/provenance/entries.json');

interface Build {
  label?: ProvenanceLabel;
  source?: string;
  method?: string;
  atMs?: number;
  reasons?: ProvenanceReason[];
  alternatives?: { value: unknown; source: string; atMs?: number }[];
  calculated?: string;
  inputs?: [string, Build][];
  lookupFailed?: string;
  unknown?: true;
}

function build(b: Build): ProvenanceEntry {
  if (b.lookupFailed) return lookupFailed(b.lookupFailed);
  if (b.unknown) return unknownEntry();
  if (b.calculated) {
    return calculated(b.calculated, Object.fromEntries((b.inputs ?? []).map(([n, i]) => [n, build(i)])));
  }
  return entry(b.label as ProvenanceLabel, b.source, {
    method: b.method,
    atMs: b.atMs,
    reasons: b.reasons,
    alternatives: b.alternatives,
  });
}

describe('shared entry cases', () => {
  const cases = JSON.parse(readFileSync(FIXTURE, 'utf8')) as { build: Build; expected: unknown }[];
  for (const c of cases) {
    it(JSON.stringify(c.build), () => {
      expect(serializeEntry(build(c.build))).toEqual(c.expected);
    });
  }
});

describe('reading the wire', () => {
  it('expands the compact form, drops unreadable entries and unknown reasons', () => {
    expect(
      readFieldProvenance({
        a: 'observed',
        b: { label: 'inferred', confidence: 'medium', source: 'process_lookup' },
        c: 'guessed',
        d: { label: 'observed', confidence: 'high', reasons: ['nope'] },
      }),
    ).toEqual({
      a: { label: 'observed', confidence: 'high', source: 'capture' },
      b: { label: 'inferred', confidence: 'medium', source: 'process_lookup' },
      // A reason a newer agent added is dropped; the entry stays.
      d: { label: 'observed', confidence: 'high' },
    });
    expect(readFieldProvenance(undefined)).toBeUndefined();
    expect(readFieldProvenance('observed')).toBeUndefined();
  });
});

describe('key order', () => {
  it('matches Rust BTreeMap order (code units), not locale order', () => {
    const e = entry('observed', 'capture');
    expect(Object.keys(serializeFieldProvenance({ b: e, B: e, a: e }))).toEqual(['B', 'a', 'b']);
  });
});

describe('staleness', () => {
  it('uses atMs and the max age', () => {
    const e = entry('geolocated', 'geoip:x', { atMs: 1000 });
    expect(staleIf(e, 1600, 500).reasons).toEqual(['stale']);
    expect(staleIf(e, 1400, 500).reasons).toBeUndefined();
    expect(staleIf(entry('observed', 'capture'), Number.MAX_SAFE_INTEGER, 1).reasons).toBeUndefined();
  });
});

describe('coverage', () => {
  const structural = ['id'];
  it('matches the Rust cases', () => {
    expect(uncovered({ id: 'x', a: 1, fieldProvenance: { a: 'observed' } }, structural)).toEqual([]);
    expect(uncovered({ id: 'x' }, structural)).toEqual([]);
    expect(uncovered({ id: 'x', a: 1, b: 2, fieldProvenance: { a: 'observed' } }, structural)).toEqual(['$.b']);
    expect(uncovered({ a: 1, fieldProvenance: { a: 'observed', z: 'observed' } }, structural)).toEqual([
      '$.fieldProvenance.z',
    ]);
    expect(
      uncovered(
        {
          a: 1,
          fieldProvenance: {
            a: 'observed',
            loc: { label: 'unknown', confidence: 'unknown', reasons: ['lookup_failed'] },
          },
        },
        structural,
      ),
    ).toEqual([]);
    expect(uncovered({ rows: [{ a: 1 }] }, structural)).toEqual(['$.rows[0]']);
  });
});

describe('flag', () => {
  it('is on only for exactly "1"', () => {
    expect(isProvenanceEnabled({ PROVENANCE: '1' })).toBe(true);
    for (const v of ['true', '', '0', undefined]) expect(isProvenanceEnabled({ PROVENANCE: v })).toBe(false);
  });
});
