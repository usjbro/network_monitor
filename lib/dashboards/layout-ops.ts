// KAN-331: pure operations on a dashboard's layout. The page applies every
// change (mouse, keyboard, menus) through these, via useDashboardDraft().edit.
//
// Each takes a Dashboard and returns a new one; the input is never mutated.
// A refused change (a limit, the last tab, a step off the grid, a result that
// would not validate) returns the input itself, so callers can compare by
// reference to tell "nothing happened".
import { cloneLayout, moveElement, verticalCompactor, type LayoutItem as GridItem } from 'react-grid-layout/core';
import { LIMITS, validateDashboard, type Dashboard, type Gadget, type LayoutItem, type Section, type Tab } from './schema';

export type Uuid = () => string;
export type Step = 'left' | 'right' | 'up' | 'down';

const COPY_SUFFIX = ' (copy)';
/** A new gadget's source until KAN-421 defines real ones (must pass the identifier rule). */
export const NO_SOURCE = 'none';

/** Accept `next` only if it validates; otherwise keep `d`. */
function checked(d: Dashboard, next: Dashboard): Dashboard {
  return validateDashboard(next).ok ? next : d;
}

function mapTabs(d: Dashboard, fn: (tab: Tab) => Tab): Dashboard {
  return { ...d, layout: { ...d.layout, tabs: d.layout.tabs.map(fn) } };
}

function mapSection(d: Dashboard, sectionId: string, fn: (section: Section) => Section): Dashboard {
  return mapTabs(d, (t) => ({ ...t, sections: t.sections.map((s) => (s.id === sectionId ? fn(s) : s)) }));
}

function findSection(d: Dashboard, sectionId: string): Section | undefined {
  for (const t of d.layout.tabs) for (const s of t.sections) if (s.id === sectionId) return s;
  return undefined;
}

function sectionOf(d: Dashboard, gadgetId: string): Section | undefined {
  for (const t of d.layout.tabs) for (const s of t.sections) if (s.items.some((i) => i.gadgetId === gadgetId)) return s;
  return undefined;
}

function bottomOf(items: readonly LayoutItem[]): number {
  return items.reduce((m, i) => Math.max(m, i.y + i.h), 0);
}

function swap<T>(list: readonly T[], index: number, delta: -1 | 1): T[] | null {
  const to = index + delta;
  if (index < 0 || to < 0 || to >= list.length) return null;
  const next = [...list];
  [next[index], next[to]] = [next[to], next[index]];
  return next;
}

/** Remove gadgets and every link pointing at them. */
function withoutGadgets(d: Dashboard, ids: ReadonlySet<string>): Dashboard['gadgets'] {
  return d.gadgets
    .filter((g) => !ids.has(g.id))
    .map((g) => (g.links.some((l) => ids.has(l.toGadget)) ? { ...g, links: g.links.filter((l) => !ids.has(l.toGadget)) } : g));
}

// ---- gadgets ---------------------------------------------------------------

export function addGadget(d: Dashboard, sectionId: string, input: { title: string; visualization: string }, uuid: Uuid): Dashboard {
  const section = findSection(d, sectionId);
  if (!section || d.gadgets.length >= LIMITS.maxGadgets) return d;
  const gadget: Gadget = {
    id: uuid(),
    title: input.title,
    source: NO_SOURCE,
    query: {},
    transforms: [],
    visualization: { type: input.visualization, options: {} },
    display: {},
    time: { kind: 'live' },
    refresh: { kind: 'manual' },
    links: [],
  };
  const item: LayoutItem = { gadgetId: gadget.id, x: 0, y: bottomOf(section.items), w: d.layout.cols === 24 ? 8 : 4, h: 3 };
  const next = mapSection({ ...d, gadgets: [...d.gadgets, gadget] }, sectionId, (s) => ({ ...s, items: [...s.items, item] }));
  return checked(d, next);
}

export function removeGadget(d: Dashboard, gadgetId: string): Dashboard {
  if (!d.gadgets.some((g) => g.id === gadgetId)) return d;
  const next = mapTabs({ ...d, gadgets: withoutGadgets(d, new Set([gadgetId])) }, (t) => ({
    ...t,
    sections: t.sections.map((s) => ({ ...s, items: s.items.filter((i) => i.gadgetId !== gadgetId) })),
  }));
  return checked(d, next);
}

export function duplicateGadget(d: Dashboard, gadgetId: string, uuid: Uuid): Dashboard {
  const original = d.gadgets.find((g) => g.id === gadgetId);
  const section = sectionOf(d, gadgetId);
  if (!original || !section || d.gadgets.length >= LIMITS.maxGadgets) return d;
  const item = section.items.find((i) => i.gadgetId === gadgetId)!;
  const title = original.title.slice(0, LIMITS.maxText - COPY_SUFFIX.length) + COPY_SUFFIX;
  const copy: Gadget = { ...structuredClone(original), id: uuid(), title };
  const placed: LayoutItem = { ...item, gadgetId: copy.id, y: item.y + item.h };
  const layout = toGrid([...section.items, placed]);
  const next = mapSection({ ...d, gadgets: [...d.gadgets, copy] }, section.id, (s) => ({
    ...s,
    items: fromGrid(s.items.concat(placed), verticalCompactor.compact(layout, d.layout.cols)),
  }));
  return checked(d, next);
}

export function updateGadget(d: Dashboard, gadgetId: string, patch: { title?: string; visualization?: string }): Dashboard {
  if (!d.gadgets.some((g) => g.id === gadgetId)) return d;
  const next: Dashboard = {
    ...d,
    gadgets: d.gadgets.map((g) =>
      g.id !== gadgetId
        ? g
        : {
            ...g,
            ...(patch.title !== undefined ? { title: patch.title } : {}),
            ...(patch.visualization !== undefined ? { visualization: { ...g.visualization, type: patch.visualization } } : {}),
          },
    ),
  };
  return checked(d, next);
}

// ---- tabs and sections -----------------------------------------------------

function emptySection(uuid: Uuid): Section {
  return { id: uuid(), title: '', collapsed: false, items: [] };
}

export function addTab(d: Dashboard, uuid: Uuid): Dashboard {
  if (d.layout.tabs.length >= LIMITS.maxTabs) return d;
  const tab: Tab = { id: uuid(), title: '', sections: [emptySection(uuid)] };
  return checked(d, { ...d, layout: { ...d.layout, tabs: [...d.layout.tabs, tab] } });
}

export function renameTab(d: Dashboard, tabId: string, title: string): Dashboard {
  if (!d.layout.tabs.some((t) => t.id === tabId)) return d;
  return checked(d, mapTabs(d, (t) => (t.id === tabId ? { ...t, title } : t)));
}

export function moveTab(d: Dashboard, tabId: string, delta: -1 | 1): Dashboard {
  const tabs = swap(d.layout.tabs, d.layout.tabs.findIndex((t) => t.id === tabId), delta);
  return tabs ? { ...d, layout: { ...d.layout, tabs } } : d;
}

export function deleteTab(d: Dashboard, tabId: string): Dashboard {
  const tab = d.layout.tabs.find((t) => t.id === tabId);
  if (!tab || d.layout.tabs.length <= 1) return d;
  const gone = new Set(tab.sections.flatMap((s) => s.items.map((i) => i.gadgetId)));
  const next: Dashboard = {
    ...d,
    gadgets: withoutGadgets(d, gone),
    layout: { ...d.layout, tabs: d.layout.tabs.filter((t) => t.id !== tabId) },
  };
  return checked(d, next);
}

export function addSection(d: Dashboard, tabId: string, uuid: Uuid): Dashboard {
  const tab = d.layout.tabs.find((t) => t.id === tabId);
  if (!tab || tab.sections.length >= LIMITS.maxSectionsPerTab) return d;
  return checked(d, mapTabs(d, (t) => (t.id === tabId ? { ...t, sections: [...t.sections, emptySection(uuid)] } : t)));
}

export function renameSection(d: Dashboard, sectionId: string, title: string): Dashboard {
  if (!findSection(d, sectionId)) return d;
  return checked(d, mapSection(d, sectionId, (s) => ({ ...s, title })));
}

export function moveSection(d: Dashboard, sectionId: string, delta: -1 | 1): Dashboard {
  const tab = d.layout.tabs.find((t) => t.sections.some((s) => s.id === sectionId));
  if (!tab) return d;
  const sections = swap(tab.sections, tab.sections.findIndex((s) => s.id === sectionId), delta);
  return sections ? mapTabs(d, (t) => (t.id === tab.id ? { ...t, sections } : t)) : d;
}

export function deleteSection(d: Dashboard, sectionId: string): Dashboard {
  const tab = d.layout.tabs.find((t) => t.sections.some((s) => s.id === sectionId));
  if (!tab || tab.sections.length <= 1) return d;
  const section = tab.sections.find((s) => s.id === sectionId)!;
  const gone = new Set(section.items.map((i) => i.gadgetId));
  const next = mapTabs({ ...d, gadgets: withoutGadgets(d, gone) }, (t) =>
    t.id === tab.id ? { ...t, sections: t.sections.filter((s) => s.id !== sectionId) } : t,
  );
  return checked(d, next);
}

export function setCollapsed(d: Dashboard, sectionId: string, collapsed: boolean): Dashboard {
  const section = findSection(d, sectionId);
  if (!section || section.collapsed === collapsed) return d;
  return mapSection(d, sectionId, (s) => ({ ...s, collapsed }));
}

// ---- grid moves ------------------------------------------------------------

function toGrid(items: readonly LayoutItem[]): GridItem[] {
  return cloneLayout(items.map((i) => ({ i: i.gadgetId, x: i.x, y: i.y, w: i.w, h: i.h })));
}

/** Copy positions from the library's layout back onto our items, keeping our order. */
function fromGrid(items: readonly LayoutItem[], grid: readonly GridItem[]): LayoutItem[] {
  const byId = new Map(grid.map((g) => [g.i, g]));
  return items.map((i) => {
    const g = byId.get(i.gadgetId);
    return g ? { gadgetId: i.gadgetId, x: g.x, y: g.y, w: g.w, h: g.h } : i;
  });
}

/** Positions reported by the grid (mouse drag or resize) for one section. */
export function applyGridLayout(d: Dashboard, sectionId: string, grid: readonly { i: string; x: number; y: number; w: number; h: number }[]): Dashboard {
  const section = findSection(d, sectionId);
  if (!section) return d;
  const items = fromGrid(section.items, grid as GridItem[]);
  if (items.every((it, k) => it === section.items[k])) return d;
  return checked(d, mapSection(d, sectionId, (s) => ({ ...s, items })));
}

/**
 * One keyboard step. 'move' goes through the library's moveElement and
 * vertical compactor, the same path a mouse drag takes, so keyboard and mouse
 * produce the same layouts. 'resize' grows right/down and shrinks left/up.
 */
export function keyboardStep(d: Dashboard, sectionId: string, gadgetId: string, step: Step, mode: 'move' | 'resize'): Dashboard {
  const section = findSection(d, sectionId);
  const item = section?.items.find((i) => i.gadgetId === gadgetId);
  if (!section || !item) return d;
  const cols = d.layout.cols;
  const grid = toGrid(section.items);
  const target = grid.find((g) => g.i === gadgetId)!;
  let result: readonly GridItem[];
  if (mode === 'move') {
    const dx = step === 'left' ? -1 : step === 'right' ? 1 : 0;
    const dy = step === 'up' ? -1 : step === 'down' ? 1 : 0;
    const x = item.x + dx;
    const y = item.y + dy;
    if (x < 0 || x + item.w > cols || y < 0) return d;
    const moveTo = (ty: number) => {
      const fresh = toGrid(section.items); // moveElement changes the layout it is given
      const self = fresh.find((g) => g.i === gadgetId)!;
      return verticalCompactor.compact(moveElement(fresh, self, x, ty, true, false, 'vertical', cols), cols);
    };
    result = moveTo(y);
    // One row up or down between gadgets stacked in a column compacts straight
    // back. A mouse drag swaps them once the pointer passes the neighbour, so
    // the keyboard jumps past the nearest neighbour in that direction too.
    if (dy !== 0 && unchanged(section.items, result)) {
      const overlapsColumns = (o: LayoutItem) => o.gadgetId !== gadgetId && o.x < item.x + item.w && item.x < o.x + o.w;
      const neighbours = section.items.filter((o) => overlapsColumns(o) && (dy > 0 ? o.y >= item.y + item.h : o.y + o.h <= item.y));
      if (neighbours.length > 0) {
        const n = neighbours.reduce((a, b) => (dy > 0 ? (b.y < a.y ? b : a) : (b.y > a.y ? b : a)), neighbours[0]);
        result = moveTo(dy > 0 ? n.y + n.h : n.y);
      }
    }
  } else {
    const w = item.w + (step === 'right' ? 1 : step === 'left' ? -1 : 0);
    const h = item.h + (step === 'down' ? 1 : step === 'up' ? -1 : 0);
    if (w < 1 || h < 1 || item.x + w > cols) return d;
    const resized = grid.map((g) => (g.i === gadgetId ? { ...g, w, h } : g));
    result = verticalCompactor.compact(resized, cols);
  }
  if (unchanged(section.items, result)) return d;
  const items = fromGrid(section.items, result);
  return checked(d, mapSection(d, sectionId, (s) => ({ ...s, items })));
}

function unchanged(items: readonly LayoutItem[], grid: readonly GridItem[]): boolean {
  const next = fromGrid(items, grid);
  return next.every((it, k) => it.x === items[k].x && it.y === items[k].y && it.w === items[k].w && it.h === items[k].h);
}

/** Move a gadget to the bottom of another section, expanding it if collapsed. */
export function moveToSection(d: Dashboard, gadgetId: string, toSectionId: string): Dashboard {
  const from = sectionOf(d, gadgetId);
  const to = findSection(d, toSectionId);
  if (!from || !to || from.id === to.id) return d;
  const item = from.items.find((i) => i.gadgetId === gadgetId)!;
  const placed: LayoutItem = { ...item, x: 0, y: bottomOf(to.items) };
  const next = mapTabs(d, (t) => ({
    ...t,
    sections: t.sections.map((s) => {
      if (s.id === from.id) return { ...s, items: s.items.filter((i) => i.gadgetId !== gadgetId) };
      if (s.id === to.id) return { ...s, collapsed: false, items: [...s.items, placed] };
      return s;
    }),
  }));
  return checked(d, next);
}

/**
 * The previous or next section on the same tab; null at the tab's ends. A
 * keyboard move never carries a gadget onto a tab that isn't showing (the
 * gadget menu's "Move to section…" reaches other tabs).
 */
export function adjacentSectionId(d: Dashboard, sectionId: string, delta: -1 | 1): string | null {
  const tab = d.layout.tabs.find((t) => t.sections.some((s) => s.id === sectionId));
  const all = tab ? tab.sections.map((s) => s.id) : [];
  const i = all.indexOf(sectionId);
  if (i < 0) return null;
  return all[i + delta] ?? null;
}

/** Items in reading order: by row, then column. */
export function gadgetsInReadingOrder(section: Section): LayoutItem[] {
  return [...section.items].sort((a, b) => a.y - b.y || a.x - b.x);
}
