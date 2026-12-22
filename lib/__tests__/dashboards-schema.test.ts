// KAN-418/KAN-331: dashboard configuration schema (v2: tabs and sections) and its validator.
import { describe, expect, it } from 'vitest';
import { CURRENT_SCHEMA_VERSION, LIMITS, validateDashboard } from '@/lib/dashboards/schema';
import { G1, G2, S1, S2, T1, T2, validDashboard, validGadget } from './helpers/dashboards';
import type { Dashboard, Section } from '@/lib/dashboards/schema';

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
    expect(CURRENT_SCHEMA_VERSION).toBe(2);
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
    d.layout.tabs[0].sections[0].items[1].gadgetId = '77777777-7777-4777-8777-777777777777';
    expect(errorsOf(d)).toContain('layout.tabs[0].sections[0].items[1].gadgetId: unknown gadget');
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
    d.layout.tabs[0].sections[0].items[0] = { gadgetId: G1, x: 10, y: 0, w: 4, h: 2 };
    expect(errorsOf(d)).toContain('layout.tabs[0].sections[0].items[0]: x + w exceeds 12 columns');
  });

  it('more than 200 gadgets, or a 121-character name, fails', () => {
    const many = Array.from({ length: 201 }, (_, i) =>
      validGadget(`00000000-0000-4000-8000-${String(i).padStart(12, '0')}`),
    );
    expect(errorsOf(validDashboard({ gadgets: many, layout: { cols: 12, tabs: [{ id: T1, title: '', sections: [section(S1, [])] }] } }))).toContain(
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

  it('a v2 dashboard with one tab and one section is valid', () => {
    expect(validateDashboard(validDashboard()).ok).toBe(true);
  });

  it('layout.tabs empty, or more than 20 tabs, fails at layout.tabs', () => {
    expect(errorsOf(withTabs([]))).toContain('layout.tabs: empty');
    const many = Array.from({ length: 21 }, (_, i) => ({ id: uuidN(100 + i), title: '', sections: [section(uuidN(200 + i), [])] }));
    many[0].sections[0].items = allItems();
    expect(errorsOf(withTabs(many))).toContain('layout.tabs: more than 20');
  });

  it('a tab with no sections, or more than 20, fails at layout.tabs[0].sections', () => {
    expect(errorsOf(withTabs([{ id: T1, title: '', sections: [] }, tab2()]))).toContain('layout.tabs[0].sections: empty');
    const many = Array.from({ length: 21 }, (_, i) => section(uuidN(300 + i), i === 0 ? allItems() : []));
    expect(errorsOf(withTabs([{ id: T1, title: '', sections: many }]))).toContain('layout.tabs[0].sections: more than 20');
  });

  it('a gadget placed in two sections fails "placed twice"; a gadget placed nowhere fails "not placed"', () => {
    const twice = withTabs([{ id: T1, title: '', sections: [section(S1, allItems()), section(S2, [item(G1)])] }]);
    expect(errorsOf(twice)).toContain('layout.tabs[0].sections[1].items[0].gadgetId: placed twice');
    const nowhere = withTabs([{ id: T1, title: '', sections: [section(S1, [item(G1)])] }]);
    expect(errorsOf(nowhere)).toContain('gadgets[1]: not placed');
  });

  it('tab and section ids must be UUIDs and unique across the dashboard', () => {
    const dup = withTabs([{ id: T1, title: '', sections: [section(T1, allItems())] }]);
    expect(errorsOf(dup)).toContain('layout.tabs[0].sections[0].id: duplicate id');
    const bad = withTabs([{ id: 'nope', title: '', sections: [section(S1, allItems())] }]);
    expect(errorsOf(bad)).toContain('layout.tabs[0].id: not a lowercase UUID');
  });

  it('titles over 120 characters fail; empty titles are valid', () => {
    expect(errorsOf(withTabs([{ id: T1, title: '', sections: [{ ...section(S1, allItems()), title: '' }] }]))).toEqual([]);
    const long = withTabs([{ id: T1, title: 't'.repeat(121), sections: [{ ...section(S1, allItems()), title: 's'.repeat(121) }] }]);
    const errors = errorsOf(long);
    expect(errors).toContain('layout.tabs[0].title: longer than 120 characters');
    expect(errors).toContain('layout.tabs[0].sections[0].title: longer than 120 characters');
  });

  it('collapsed must be boolean', () => {
    const d = validDashboard();
    (d.layout.tabs[0].sections[0] as unknown as Record<string, unknown>).collapsed = 'yes';
    expect(errorsOf(d)).toContain('layout.tabs[0].sections[0].collapsed: not a boolean');
  });

  it('unknown keys on a tab or section fail', () => {
    const d = validDashboard();
    (d.layout.tabs[0] as unknown as Record<string, unknown>).html = '<b>';
    (d.layout.tabs[0].sections[0] as unknown as Record<string, unknown>).script = 'x';
    const errors = errorsOf(d);
    expect(errors).toContain('layout.tabs[0].html: unknown key');
    expect(errors).toContain('layout.tabs[0].sections[0].script: unknown key');
  });

  it('the old v1 layout shape is rejected', () => {
    const d = { ...validDashboard(), layout: { cols: 12, items: [] } };
    expect(errorsOf(d)).toContain('layout.items: unknown key');
  });

  it('a non-object is rejected without throwing', () => {
    expect(errorsOf(null)).toEqual(['(root): not an object']);
    expect(errorsOf([])).toEqual(['(root): not an object']);
  });
});

function uuidN(n: number): string {
  return `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
}
function item(gadgetId: string, x = 0, y = 0) {
  return { gadgetId, x, y, w: 6, h: 4 };
}
function allItems() {
  return [item(G1, 0, 0), item(G2, 6, 0)];
}
function section(id: string, items: Section['items']): Section {
  return { id, title: 'Section', collapsed: false, items };
}
function tab2() {
  return { id: T2, title: 'Second', sections: [section(S2, allItems())] };
}
function withTabs(tabs: Dashboard['layout']['tabs']): Dashboard {
  return validDashboard({ layout: { cols: 12, tabs } });
}
