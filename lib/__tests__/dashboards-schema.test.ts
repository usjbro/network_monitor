// KAN-418: dashboard configuration schema v1 and its validator.
import { describe, expect, it } from 'vitest';
import { CURRENT_SCHEMA_VERSION, LIMITS, validateDashboard } from '@/lib/dashboards/schema';
import { G1, validDashboard, validGadget } from './helpers/dashboards';

function errorsOf(value: unknown): string[] {
  const r = validateDashboard(value);
  return r.ok ? [] : r.errors;
}

describe('validateDashboard', () => {
  it('a valid dashboard passes and round-trips through JSON unchanged', () => {
    const d = validDashboard();
    const back = JSON.parse(JSON.stringify(d));
    expect(back).toEqual(d);
    const r = validateDashboard(back);
    expect(r).toEqual({ ok: true, dashboard: d });
    expect(CURRENT_SCHEMA_VERSION).toBe(1);
  });

  it('an unknown key is rejected at any depth', () => {
    expect(errorsOf({ ...validDashboard(), script: 'x' })).toContain('script: unknown key');
    const d = validDashboard();
    (d.gadgets[1] as unknown as Record<string, unknown>).onLoad = 'alert(1)';
    expect(errorsOf(d)).toContain('gadgets[1].onLoad: unknown key');
  });

  it('__proto__, constructor and prototype keys in query data are rejected', () => {
    for (const key of ['__proto__', 'constructor', 'prototype']) {
      const d = validDashboard();
      d.gadgets[0].query = JSON.parse(`{"a":{"${key}":{"x":1}}}`);
      expect(errorsOf(d)).toContain(`gadgets[0].query.a.${key}: forbidden key`);
    }
  });

  it('query deeper than 8 or larger than 16 KiB is rejected', () => {
    let deep: unknown = 1;
    for (let i = 0; i < 9; i++) deep = { a: deep };
    const d1 = validDashboard();
    d1.gadgets[0].query = deep;
    expect(errorsOf(d1).some((e) => e.startsWith('gadgets[0].query') && e.includes('deeper than 8'))).toBe(true);

    const d2 = validDashboard();
    d2.gadgets[0].query = { s: 'x'.repeat(LIMITS.maxJsonBytes) };
    expect(errorsOf(d2)).toContain('gadgets[0].query: larger than 16384 bytes');

    // The cap is UTF-8 bytes, not UTF-16 code units: 6,000 three-byte
    // characters are about 6,000 code units but 18,000 bytes.
    const d3 = validDashboard();
    d3.gadgets[0].query = { s: '界'.repeat(6000) };
    expect(errorsOf(d3)).toContain('gadgets[0].query: larger than 16384 bytes');
  });

  it('a layout item naming a missing gadget fails with its path', () => {
    const d = validDashboard();
    d.layout.items[1].gadgetId = '33333333-3333-4333-8333-333333333333';
    expect(errorsOf(d)).toContain('layout.items[1].gadgetId: unknown gadget');
  });

  it('a link to a missing gadget, or to itself, fails', () => {
    const d = validDashboard();
    d.gadgets[0].links = [
      { toGadget: '33333333-3333-4333-8333-333333333333', field: 'host' },
      { toGadget: G1, field: 'host' },
    ];
    const errors = errorsOf(d);
    expect(errors).toContain('gadgets[0].links[0].toGadget: unknown gadget');
    expect(errors).toContain('gadgets[0].links[1].toGadget: links to itself');
  });

  it('a layout item past the column count fails', () => {
    const d = validDashboard();
    d.layout.items[0] = { gadgetId: G1, x: 10, y: 0, w: 4, h: 2 };
    expect(errorsOf(d)).toContain('layout.items[0]: x + w exceeds 12 columns');
  });

  it('more than 200 gadgets, or a 121-character name, fails', () => {
    const many = Array.from({ length: 201 }, (_, i) =>
      validGadget(`00000000-0000-4000-8000-${String(i).padStart(12, '0')}`),
    );
    expect(errorsOf(validDashboard({ gadgets: many, layout: { cols: 12, items: [] } }))).toContain(
      'gadgets: more than 200',
    );
    expect(errorsOf(validDashboard({ name: 'n'.repeat(121) }))).toContain('name: longer than 120 characters');
  });

  it('an interval refresh below 1000 ms fails; an absolute time with from >= to fails', () => {
    const d = validDashboard();
    d.gadgets[0].refresh = { kind: 'interval', everyMs: 999 };
    d.gadgets[1].time = { kind: 'absolute', fromMs: 5, toMs: 5 };
    const errors = errorsOf(d);
    expect(errors).toContain('gadgets[0].refresh.everyMs: out of range 1000..86400000');
    expect(errors).toContain('gadgets[1].time: fromMs must be before toMs');
  });

  it('duplicate gadget ids and a bad identifier fail', () => {
    const d = validDashboard();
    d.gadgets[1].id = G1;
    d.gadgets[0].source = 'Bad Source';
    const errors = errorsOf(d);
    expect(errors).toContain('gadgets[1].id: duplicate gadget id');
    expect(errors).toContain('gadgets[0].source: not an identifier');
  });

  it('a non-object is rejected without throwing', () => {
    expect(errorsOf(null)).toEqual(['(root): not an object']);
    expect(errorsOf([])).toEqual(['(root): not an object']);
  });
});
