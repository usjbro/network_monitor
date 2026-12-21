// KAN-215: helpers for the shared provenance fixtures
// (capture-agent/tests/fixtures/provenance/), read by the Rust and
// TypeScript tests alike.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { readFieldProvenance } from '../../model';

// A literal, not lib/model's constant: a test against the constant would
// pass trivially if the constant itself were wrong.
export const MAP_KEY = 'fieldProvenance';

const DIR = path.join(__dirname, '../../../capture-agent/tests/fixtures/provenance');

/** One fixture, parsed. */
export const load = (name: string): any => JSON.parse(readFileSync(path.join(DIR, `${name}.json`), 'utf8'));

/** The flag-off event: the fixture without any map. */
export function stripped(v: unknown): unknown {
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

/** The map a mapper should keep for this wire object. */
export const fp = (raw: { fieldProvenance?: unknown }) => readFieldProvenance(raw.fieldProvenance);

/** True when no object anywhere in `v` has a fieldProvenance key. */
export function noMaps(v: unknown): boolean {
  return !JSON.stringify(v).includes(`"${MAP_KEY}"`);
}
