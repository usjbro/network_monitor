// KAN-447 stage 3: the relay's query validation matches the query process's,
// case for case, from the fixture both test suites read.
import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { validateQuery } from '@/lib/query/validate';

type Case = { name: string; scope: 'envelope' | 'query'; request: { query?: unknown }; valid: boolean };

const FIXTURE = path.resolve(__dirname, '../../capture-agent/query-service/tests/fixtures/query-requests.json');
const cases = JSON.parse(fs.readFileSync(FIXTURE, 'utf8')) as Case[];

describe('validateQuery', () => {
  it('reads the shared fixture', () => {
    expect(cases.filter((c) => c.scope === 'query').length).toBeGreaterThan(50);
  });

  it.each(cases.filter((c) => c.scope === 'query').map((c) => [c.name, c] as const))('%s', (_name, c) => {
    const result = validateQuery(c.request.query);
    expect(result.ok, JSON.stringify(result)).toBe(c.valid);
  });

  it('names the bad fields', () => {
    const result = validateQuery({ kind: 'series', source: 'endpoint', key: 'a', range: { fromMs: 0, toMs: 60000 }, bucketMs: 7 });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.errors.join(' ')).toContain('bucketMs');
  });
});
