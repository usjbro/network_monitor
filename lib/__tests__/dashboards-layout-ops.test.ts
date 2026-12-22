// KAN-331: pure layout operations. Every change the page makes (mouse,
// keyboard, menus) goes through these, so they carry the rules.
import { describe, expect, it } from 'vitest';
import { cloneLayout, moveElement, verticalCompactor } from 'react-grid-layout/core';
import {
  addGadget,
  addSection,
  addTab,
  adjacentSectionId,
  applyGridLayout,
  deleteSection,
  deleteTab,
  duplicateGadget,
  gadgetsInReadingOrder,
  keyboardStep,
  moveSection,
  moveTab,
  moveToSection,
  removeGadget,
  renameSection,
  renameTab,
  setCollapsed,
  updateGadget,
} from '@/lib/dashboards/layout-ops';
import { LIMITS, validateDashboard, type Dashboard, type LayoutItem } from '@/lib/dashboards/schema';
import { G1, G2, S1, S2, T1, T2, validDashboard, validGadget } from './helpers/dashboards';

let n = 0;
const uuid = () => `00000000-0000-4000-8000-${String(++n).padStart(12, '0')}`;

const items = (d: Dashboard, sectionId = S1): LayoutItem[] =>
  d.layout.tabs.flatMap((t) => t.sections).find((s) => s.id === sectionId)!.items;
const itemOf = (d: Dashboard, gadgetId: string): LayoutItem =>
  d.layout.tabs.flatMap((t) => t.sections).flatMap((s) => s.items).find((i) => i.gadgetId === gadgetId)!;
const valid = (d: Dashboard) => expect(validateDashboard(d)).toEqual({ ok: true, dashboard: d });

/** Two tabs: T1 holds S1 (G1, G2) and S2 (empty); T2 holds one empty section. */
function twoTabs(): Dashboard {
  const d = validDashboard();
  d.layout.tabs[0].sections.push({ id: S2, title: 'Details', collapsed: false, items: [] });
  d.layout.tabs.push({ id: T2, title: 'DNS', sections: [{ id: uuid(), title: 'Main', collapsed: false, items: [] }] });
  return d;
}

function deepFreeze<T>(v: T): T {
  if (v && typeof v === 'object') {
    Object.values(v as object).forEach(deepFreeze);
    Object.freeze(v);
  }
  return v;
}

describe('gadgets', () => {
  it('addGadget places a 4×3 gadget at x 0 below the lowest item, with KAN-418 defaults, and the result validates', () => {
    const d = addGadget(validDashboard(), S1, { title: 'DNS errors', visualization: 'line-chart' }, uuid);
    const added = d.gadgets[d.gadgets.length - 1];
    expect(added).toMatchObject({
      title: 'DNS errors',
      source: 'none',
      query: {},
      transforms: [],
      visualization: { type: 'line-chart', options: {} },
      display: {},
      time: { kind: 'live' },
      refresh: { kind: 'manual' },
      links: [],
    });
    expect(itemOf(d, added.id)).toEqual({ gadgetId: added.id, x: 0, y: 4, w: 4, h: 3 });
    valid(d);
  });

  it('addGadget on a 24-column dashboard is 8×3', () => {
    const base = validDashboard();
    base.layout.cols = 24;
    const d = addGadget(base, S1, { title: 'Wide', visualization: 'heatmap' }, uuid);
    expect(itemOf(d, d.gadgets[2].id)).toMatchObject({ w: 8, h: 3 });
  });

  it('addGadget past 200 gadgets is refused', () => {
    const d = validDashboard();
    const gadgets = Array.from({ length: LIMITS.maxGadgets }, () => validGadget(uuid()));
    const full: Dashboard = {
      ...d,
      gadgets,
      layout: { cols: 12, tabs: [{ id: T1, title: '', sections: [{ id: S1, title: '', collapsed: false, items: gadgets.map((g, i) => ({ gadgetId: g.id, x: 0, y: i, w: 1, h: 1 })) }] }] },
    };
    expect(addGadget(full, S1, { title: 'One more', visualization: 'line-chart' }, uuid)).toBe(full);
  });

  it('addGadget with an empty title is refused (the result would not validate)', () => {
    const d = validDashboard();
    expect(addGadget(d, S1, { title: '', visualization: 'line-chart' }, uuid)).toBe(d);
  });

  it('duplicateGadget at a 120-character title keeps it at 120 characters ending in " (copy)"', () => {
    const base = validDashboard();
    base.gadgets[1].title = 't'.repeat(120);
    const d = duplicateGadget(base, G2, uuid);
    const copy = d.gadgets[2];
    expect(copy.title).toHaveLength(120);
    expect(copy.title.endsWith(' (copy)')).toBe(true);
    expect(itemOf(d, copy.id)).toMatchObject({ x: 6, y: 4, w: 6, h: 4 }); // directly below the original
    valid(d);
  });

  it('removeGadget drops links that pointed to it', () => {
    const d = removeGadget(validDashboard(), G2);
    expect(d.gadgets.map((g) => g.id)).toEqual([G1]);
    expect(d.gadgets[0].links).toEqual([]);
    expect(items(d).map((i) => i.gadgetId)).toEqual([G1]);
    valid(d);
  });

  it('updateGadget sets the title and visualization; an over-long title is refused', () => {
    const base = validDashboard();
    const d = updateGadget(base, G1, { title: 'Bandwidth', visualization: 'area-chart' });
    expect(d.gadgets[0]).toMatchObject({ title: 'Bandwidth', visualization: { type: 'area-chart' } });
    expect(updateGadget(base, G1, { title: 'x'.repeat(121) })).toBe(base);
  });
});

describe('tabs and sections', () => {
  it('addTab adds an untitled tab with one empty section; refused at 20', () => {
    const d = addTab(validDashboard(), uuid);
    expect(d.layout.tabs).toHaveLength(2);
    expect(d.layout.tabs[1]).toMatchObject({ title: '', sections: [{ title: '', collapsed: false, items: [] }] });
    valid(d);
    let full = validDashboard();
    for (let i = 1; i < LIMITS.maxTabs; i++) full = addTab(full, uuid);
    expect(full.layout.tabs).toHaveLength(20);
    expect(addTab(full, uuid)).toBe(full);
  });

  it('addSection is refused at 20 sections in a tab', () => {
    let d = validDashboard();
    for (let i = 1; i < LIMITS.maxSectionsPerTab; i++) d = addSection(d, T1, uuid);
    expect(d.layout.tabs[0].sections).toHaveLength(20);
    expect(addSection(d, T1, uuid)).toBe(d);
  });

  it('renameTab and renameSection set titles; empty is allowed', () => {
    const d = renameSection(renameTab(validDashboard(), T1, 'Overview 2'), S1, '');
    expect(d.layout.tabs[0].title).toBe('Overview 2');
    expect(d.layout.tabs[0].sections[0].title).toBe('');
    valid(d);
  });

  it('moveTab and moveSection refuse moving past the ends', () => {
    const d = twoTabs();
    expect(moveTab(d, T1, -1)).toBe(d);
    expect(moveTab(d, T2, 1)).toBe(d);
    expect(moveTab(d, T2, -1).layout.tabs.map((t) => t.id)).toEqual([T2, T1]);
    expect(moveSection(d, S1, -1)).toBe(d);
    expect(moveSection(d, S2, 1)).toBe(d);
    expect(moveSection(d, S2, -1).layout.tabs[0].sections.map((s) => s.id)).toEqual([S2, S1]);
  });

  it('deleteTab on the last tab and deleteSection on a tab\'s last section are refused (same reference)', () => {
    const d = validDashboard();
    expect(deleteTab(d, T1)).toBe(d);
    expect(deleteSection(d, S1)).toBe(d);
  });

  it('deleteSection removes its gadgets and the result validates', () => {
    const d = deleteSection(twoTabs(), S1);
    expect(d.layout.tabs[0].sections.map((s) => s.id)).toEqual([S2]);
    expect(d.gadgets).toEqual([]);
    valid(d);
  });

  it('deleteTab removes its sections\' gadgets and the result validates', () => {
    const d = deleteTab(twoTabs(), T1);
    expect(d.layout.tabs.map((t) => t.id)).toEqual([T2]);
    expect(d.gadgets).toEqual([]);
    valid(d);
  });

  it('setCollapsed sets a section\'s collapsed flag', () => {
    expect(setCollapsed(validDashboard(), S1, true).layout.tabs[0].sections[0].collapsed).toBe(true);
  });
});

describe('grid moves', () => {
  it('keyboardStep move left at x 0 is a no-op; move right into a neighbour pushes it down, never overlapping', () => {
    const d = validDashboard();
    expect(keyboardStep(d, S1, G1, 'left', 'move')).toBe(d);
    const moved = keyboardStep(d, S1, G1, 'right', 'move');
    const a = itemOf(moved, G1);
    const b = itemOf(moved, G2);
    expect(a.x).toBe(1);
    const overlap = a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
    expect(overlap).toBe(false);
    valid(moved);
  });

  it('keyboardStep swaps gadgets stacked in one column, down and up, as a mouse drag would', () => {
    const stacked = (top: number, bottom: number) => {
      const d = validDashboard();
      d.layout.tabs[0].sections[0].items = [
        { gadgetId: G1, x: 0, y: 0, w: 12, h: top },
        { gadgetId: G2, x: 0, y: top, w: 12, h: bottom },
      ];
      return d;
    };
    const down = keyboardStep(stacked(2, 2), S1, G1, 'down', 'move');
    expect(itemOf(down, G2)).toMatchObject({ y: 0 });
    expect(itemOf(down, G1)).toMatchObject({ y: 2 });
    valid(down);
    const up = keyboardStep(stacked(2, 2), S1, G2, 'up', 'move');
    expect(itemOf(up, G2)).toMatchObject({ y: 0 });
    expect(itemOf(up, G1)).toMatchObject({ y: 2 });
    const shortOverTall = keyboardStep(stacked(1, 3), S1, G1, 'down', 'move');
    expect(itemOf(shortOverTall, G2)).toMatchObject({ y: 0 });
    expect(itemOf(shortOverTall, G1)).toMatchObject({ y: 3 });
    // The bottom gadget can't go further down, the top one can't go further up.
    expect(keyboardStep(stacked(2, 2), S1, G2, 'down', 'move')).toEqual(stacked(2, 2));
    const top = stacked(2, 2);
    expect(keyboardStep(top, S1, G1, 'up', 'move')).toBe(top);
  });

  it('keyboardStep resize right stops at the grid edge; resize up stops at h 1', () => {
    const d = validDashboard();
    expect(keyboardStep(d, S1, G2, 'right', 'resize')).toBe(d); // G2 already reaches column 12
    const short = { ...d, layout: { ...d.layout, tabs: [{ ...d.layout.tabs[0], sections: [{ ...d.layout.tabs[0].sections[0], items: [
      { gadgetId: G1, x: 0, y: 0, w: 6, h: 1 },
      { gadgetId: G2, x: 6, y: 0, w: 6, h: 1 },
    ] }] }] } };
    expect(keyboardStep(short, S1, G1, 'up', 'resize')).toBe(short);
    expect(itemOf(keyboardStep(d, S1, G1, 'down', 'resize'), G1)).toMatchObject({ w: 6, h: 5 });
    expect(itemOf(keyboardStep(d, S1, G1, 'left', 'resize'), G1)).toMatchObject({ w: 5, h: 4 });
  });

  it("keyboardStep results equal the library's own moveElement + verticalCompactor for the same move", () => {
    const d = validDashboard();
    const lib = cloneLayout(items(d).map((i) => ({ i: i.gadgetId, x: i.x, y: i.y, w: i.w, h: i.h })));
    const target = lib.find((l) => l.i === G2)!;
    const expected = verticalCompactor.compact(moveElement(lib, target, 6, 1, true, false, 'vertical', 12), 12);
    const ours = items(keyboardStep(d, S1, G2, 'down', 'move'));
    for (const e of expected) expect(ours.find((o) => o.gadgetId === e.i)).toEqual({ gadgetId: e.i, x: e.x, y: e.y, w: e.w, h: e.h });
  });

  it('applyGridLayout keeps gadget ids and replaces x,y,w,h; ids not in the section are ignored', () => {
    const d = applyGridLayout(validDashboard(), S1, [
      { i: G1, x: 0, y: 4, w: 12, h: 2 },
      { i: G2, x: 0, y: 0, w: 12, h: 4 },
      { i: 'stranger', x: 0, y: 9, w: 1, h: 1 },
    ]);
    expect(items(d)).toEqual([
      { gadgetId: G1, x: 0, y: 4, w: 12, h: 2 },
      { gadgetId: G2, x: 0, y: 0, w: 12, h: 4 },
    ]);
    valid(d);
  });

  it('moveToSection into a collapsed section expands it and places the gadget at its bottom', () => {
    const base = setCollapsed(twoTabs(), S2, true);
    const d = moveToSection(base, G2, S2);
    expect(d.layout.tabs[0].sections[1].collapsed).toBe(false);
    expect(items(d, S2)).toEqual([{ gadgetId: G2, x: 0, y: 0, w: 6, h: 4 }]);
    expect(items(d, S1).map((i) => i.gadgetId)).toEqual([G1]);
    valid(d);
  });

  it('adjacentSectionId stays inside its tab and returns null at the ends', () => {
    const d = twoTabs();
    const t2s = d.layout.tabs[1].sections[0].id;
    expect(adjacentSectionId(d, S1, -1)).toBeNull();
    expect(adjacentSectionId(d, S1, 1)).toBe(S2);
    expect(adjacentSectionId(d, S2, 1)).toBeNull(); // the next tab is not reachable from here
    expect(adjacentSectionId(d, t2s, -1)).toBeNull();
  });

  it('gadgetsInReadingOrder sorts by y, then x', () => {
    const section = { id: S1, title: '', collapsed: false, items: [
      { gadgetId: 'c', x: 0, y: 5, w: 1, h: 1 },
      { gadgetId: 'b', x: 6, y: 0, w: 1, h: 1 },
      { gadgetId: 'a', x: 0, y: 0, w: 1, h: 1 },
    ] };
    expect(gadgetsInReadingOrder(section).map((i) => i.gadgetId)).toEqual(['a', 'b', 'c']);
  });
});

describe('purity', () => {
  it('no operation mutates its input', () => {
    const d = deepFreeze(twoTabs());
    const ops: ((x: Dashboard) => Dashboard)[] = [
      (x) => addGadget(x, S1, { title: 'A', visualization: 'line-chart' }, uuid),
      (x) => removeGadget(x, G1),
      (x) => duplicateGadget(x, G1, uuid),
      (x) => updateGadget(x, G1, { title: 'B' }),
      (x) => addTab(x, uuid),
      (x) => renameTab(x, T1, 'C'),
      (x) => moveTab(x, T2, -1),
      (x) => deleteTab(x, T2),
      (x) => addSection(x, T1, uuid),
      (x) => renameSection(x, S1, 'D'),
      (x) => moveSection(x, S2, -1),
      (x) => deleteSection(x, S2),
      (x) => setCollapsed(x, S1, true),
      (x) => applyGridLayout(x, S1, [{ i: G1, x: 0, y: 9, w: 3, h: 3 }]),
      (x) => keyboardStep(x, S1, G1, 'right', 'move'),
      (x) => keyboardStep(x, S1, G1, 'down', 'resize'),
      (x) => moveToSection(x, G1, S2),
    ];
    for (const op of ops) expect(() => op(d)).not.toThrow();
  });
});
