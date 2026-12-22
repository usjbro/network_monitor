// KAN-418 (D1): the dashboard and gadget configuration schema, v1.
//
// Shared by the relay (store, routes) and the browser (draft). A
// configuration is data only: every object is closed (unknown keys are
// rejected), and the free-form parts (query, transform params, visualization
// options, display) are bounded JSON that nothing ever evaluates, renders as
// HTML or uses as a URL. Plan: docs/superpowers/plans/2026-12-21-dashboard-config-model.md.

export const CURRENT_SCHEMA_VERSION = 1;

// Size caps are UTF-8 bytes, as stored and sent; TextEncoder runs in the browser and Node alike.
const UTF8 = new TextEncoder();

export const LIMITS = {
  maxFileBytes: 1024 * 1024,
  maxGadgets: 200,
  maxDashboards: 500,
  maxText: 120,
  maxLinks: 16,
  maxTransforms: 16,
  maxJsonDepth: 8,
  maxJsonBytes: 16 * 1024,
  minRefreshMs: 1000,
  maxRefreshMs: 86_400_000,
} as const;

export type DashboardKind = 'personal' | 'system' | 'template';
export type JsonData = unknown;

export type TimeSpec =
  | { kind: 'live' }
  | { kind: 'relative'; lastMs: number }
  | { kind: 'absolute'; fromMs: number; toMs: number };

export type RefreshSpec = { kind: 'manual' } | { kind: 'interval'; everyMs: number };

export interface GadgetLink {
  toGadget: string;
  field: string;
}

export interface Gadget {
  id: string;
  title: string;
  source: string;
  query: JsonData;
  transforms: { op: string; params: JsonData }[];
  visualization: { type: string; options: JsonData };
  display: JsonData;
  time: TimeSpec;
  refresh: RefreshSpec;
  links: GadgetLink[];
}

export interface LayoutItem {
  gadgetId: string;
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface Dashboard {
  schemaVersion: number;
  id: string;
  name: string;
  folder: string | null;
  kind: DashboardKind;
  revision: number;
  createdAt: number;
  updatedAt: number;
  layout: { cols: 12 | 24; items: LayoutItem[] };
  gadgets: Gadget[];
}

export type ValidateResult = { ok: true; dashboard: Dashboard } | { ok: false; errors: string[] };

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const IDENT_RE = /^[a-z][a-z0-9_.-]{0,63}$/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const KINDS: readonly DashboardKind[] = ['personal', 'system', 'template'];

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function at(path: string, key: string): string {
  return path ? `${path}.${key}` : key;
}

class Checker {
  readonly errors: string[] = [];

  fail(path: string, msg: string): void {
    this.errors.push(`${path || '(root)'}: ${msg}`);
  }

  // A closed object: false (and an error) unless `v` is an object; every key
  // outside `allowed` is an error, and every key in it must be present.
  obj(v: unknown, path: string, allowed: readonly string[]): v is Obj {
    if (!isObj(v)) {
      this.fail(path, 'not an object');
      return false;
    }
    for (const key of Object.keys(v)) {
      if (!allowed.includes(key)) this.fail(at(path, key), 'unknown key');
    }
    for (const key of allowed) {
      if (!Object.prototype.hasOwnProperty.call(v, key)) this.fail(at(path, key), 'missing');
    }
    return true;
  }

  text(v: unknown, path: string): void {
    if (typeof v !== 'string') this.fail(path, 'not a string');
    else if (v.length > LIMITS.maxText) this.fail(path, `longer than ${LIMITS.maxText} characters`);
    else if (v.trim() === '') this.fail(path, 'empty');
  }

  ident(v: unknown, path: string): void {
    if (typeof v !== 'string' || !IDENT_RE.test(v)) this.fail(path, 'not an identifier');
  }

  uuid(v: unknown, path: string): void {
    if (typeof v !== 'string' || !UUID_RE.test(v)) this.fail(path, 'not a lowercase UUID');
  }

  int(v: unknown, path: string, min: number, max = Number.MAX_SAFE_INTEGER): void {
    if (typeof v !== 'number' || !Number.isInteger(v)) this.fail(path, 'not an integer');
    else if (v < min || v > max) this.fail(path, `out of range ${min}..${max}`);
  }

  array(v: unknown, path: string, max: number): v is unknown[] {
    if (!Array.isArray(v)) {
      this.fail(path, 'not an array');
      return false;
    }
    if (v.length > max) {
      this.fail(path, `more than ${max}`);
      return false;
    }
    return true;
  }

  // Bounded JSON data: plain values only, no forbidden keys, depth and size capped.
  json(v: unknown, path: string): void {
    const before = this.errors.length;
    this.walkJson(v, path, 1);
    if (this.errors.length > before) return;
    if (UTF8.encode(JSON.stringify(v)).byteLength > LIMITS.maxJsonBytes) this.fail(path, `larger than ${LIMITS.maxJsonBytes} bytes`);
  }

  private walkJson(v: unknown, path: string, depth: number): void {
    if (v === null || typeof v === 'string' || typeof v === 'boolean') return;
    if (typeof v === 'number') {
      if (!Number.isFinite(v)) this.fail(path, 'not a finite number');
      return;
    }
    if (typeof v !== 'object') {
      this.fail(path, 'not JSON data');
      return;
    }
    if (depth > LIMITS.maxJsonDepth) {
      this.fail(path, `deeper than ${LIMITS.maxJsonDepth}`);
      return;
    }
    if (Array.isArray(v)) {
      v.forEach((item, i) => this.walkJson(item, `${path}[${i}]`, depth + 1));
      return;
    }
    for (const key of Object.keys(v)) {
      if (FORBIDDEN_KEYS.has(key)) {
        this.fail(at(path, key), 'forbidden key');
        continue;
      }
      this.walkJson((v as Obj)[key], at(path, key), depth + 1);
    }
  }
}

function checkTime(c: Checker, v: unknown, path: string): void {
  if (!isObj(v)) return c.fail(path, 'not an object');
  if (v.kind === 'live') {
    c.obj(v, path, ['kind']);
  } else if (v.kind === 'relative') {
    if (c.obj(v, path, ['kind', 'lastMs'])) c.int(v.lastMs, at(path, 'lastMs'), 1);
  } else if (v.kind === 'absolute') {
    if (!c.obj(v, path, ['kind', 'fromMs', 'toMs'])) return;
    c.int(v.fromMs, at(path, 'fromMs'), 0);
    c.int(v.toMs, at(path, 'toMs'), 0);
    if (typeof v.fromMs === 'number' && typeof v.toMs === 'number' && v.fromMs >= v.toMs) {
      c.fail(path, 'fromMs must be before toMs');
    }
  } else {
    c.fail(at(path, 'kind'), 'not live, relative or absolute');
  }
}

function checkRefresh(c: Checker, v: unknown, path: string): void {
  if (!isObj(v)) return c.fail(path, 'not an object');
  if (v.kind === 'manual') {
    c.obj(v, path, ['kind']);
  } else if (v.kind === 'interval') {
    if (c.obj(v, path, ['kind', 'everyMs'])) {
      c.int(v.everyMs, at(path, 'everyMs'), LIMITS.minRefreshMs, LIMITS.maxRefreshMs);
    }
  } else {
    c.fail(at(path, 'kind'), 'not manual or interval');
  }
}

const GADGET_KEYS = [
  'id', 'title', 'source', 'query', 'transforms', 'visualization', 'display', 'time', 'refresh', 'links',
] as const;

function checkGadget(c: Checker, g: unknown, path: string): void {
  if (!c.obj(g, path, GADGET_KEYS)) return;
  c.uuid(g.id, at(path, 'id'));
  c.text(g.title, at(path, 'title'));
  c.ident(g.source, at(path, 'source'));
  c.json(g.query, at(path, 'query'));
  if (c.array(g.transforms, at(path, 'transforms'), LIMITS.maxTransforms)) {
    g.transforms.forEach((t, i) => {
      const tp = `${at(path, 'transforms')}[${i}]`;
      if (!c.obj(t, tp, ['op', 'params'])) return;
      c.ident(t.op, at(tp, 'op'));
      c.json(t.params, at(tp, 'params'));
    });
  }
  const vp = at(path, 'visualization');
  if (c.obj(g.visualization, vp, ['type', 'options'])) {
    c.ident(g.visualization.type, at(vp, 'type'));
    c.json(g.visualization.options, at(vp, 'options'));
  }
  c.json(g.display, at(path, 'display'));
  checkTime(c, g.time, at(path, 'time'));
  checkRefresh(c, g.refresh, at(path, 'refresh'));
  if (c.array(g.links, at(path, 'links'), LIMITS.maxLinks)) {
    g.links.forEach((l, i) => {
      const lp = `${at(path, 'links')}[${i}]`;
      if (!c.obj(l, lp, ['toGadget', 'field'])) return;
      c.uuid(l.toGadget, at(lp, 'toGadget'));
      c.ident(l.field, at(lp, 'field'));
    });
  }
}

const DASHBOARD_KEYS = [
  'schemaVersion', 'id', 'name', 'folder', 'kind', 'revision', 'createdAt', 'updatedAt', 'layout', 'gadgets',
] as const;

export function validateDashboard(value: unknown): ValidateResult {
  const c = new Checker();
  if (!c.obj(value, '', DASHBOARD_KEYS)) return { ok: false, errors: c.errors };
  const d = value;
  if (d.schemaVersion !== CURRENT_SCHEMA_VERSION) c.fail('schemaVersion', `not ${CURRENT_SCHEMA_VERSION}`);
  c.uuid(d.id, 'id');
  c.text(d.name, 'name');
  if (d.folder !== null) c.text(d.folder, 'folder');
  if (!KINDS.includes(d.kind as DashboardKind)) c.fail('kind', 'not personal, system or template');
  c.int(d.revision, 'revision', 0);
  c.int(d.createdAt, 'createdAt', 0);
  c.int(d.updatedAt, 'updatedAt', 0);

  const ids = new Set<string>();
  if (c.array(d.gadgets, 'gadgets', LIMITS.maxGadgets)) {
    d.gadgets.forEach((g, i) => {
      checkGadget(c, g, `gadgets[${i}]`);
      const id = isObj(g) ? g.id : undefined;
      if (typeof id === 'string') {
        if (ids.has(id)) c.fail(`gadgets[${i}].id`, 'duplicate gadget id');
        ids.add(id);
      }
    });
    d.gadgets.forEach((g, i) => {
      if (!isObj(g) || !Array.isArray(g.links)) return;
      g.links.forEach((l, j) => {
        if (!isObj(l) || typeof l.toGadget !== 'string') return;
        const lp = `gadgets[${i}].links[${j}].toGadget`;
        if (l.toGadget === g.id) c.fail(lp, 'links to itself');
        else if (!ids.has(l.toGadget)) c.fail(lp, 'unknown gadget');
      });
    });
  }

  if (c.obj(d.layout, 'layout', ['cols', 'items'])) {
    const cols = d.layout.cols;
    if (cols !== 12 && cols !== 24) c.fail('layout.cols', 'not 12 or 24');
    if (c.array(d.layout.items, 'layout.items', LIMITS.maxGadgets)) {
      d.layout.items.forEach((item, i) => {
        const ip = `layout.items[${i}]`;
        if (!c.obj(item, ip, ['gadgetId', 'x', 'y', 'w', 'h'])) return;
        c.uuid(item.gadgetId, at(ip, 'gadgetId'));
        if (typeof item.gadgetId === 'string' && UUID_RE.test(item.gadgetId) && !ids.has(item.gadgetId)) {
          c.fail(at(ip, 'gadgetId'), 'unknown gadget');
        }
        const maxCols = cols === 24 ? 24 : 12;
        c.int(item.x, at(ip, 'x'), 0, maxCols - 1);
        c.int(item.y, at(ip, 'y'), 0);
        c.int(item.w, at(ip, 'w'), 1, maxCols);
        c.int(item.h, at(ip, 'h'), 1);
        if (typeof item.x === 'number' && typeof item.w === 'number' && item.x + item.w > maxCols) {
          c.fail(ip, `x + w exceeds ${maxCols} columns`);
        }
      });
    }
  }

  return c.errors.length === 0 ? { ok: true, dashboard: d as unknown as Dashboard } : { ok: false, errors: c.errors };
}
