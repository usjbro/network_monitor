// KAN-418: forward migrations and the read-only fallback.
import { describe, expect, it } from 'vitest';
import { MIGRATIONS, migrate, type Migration } from '@/lib/dashboards/migrate';
import { UUID_RE, type Dashboard } from '@/lib/dashboards/schema';
import { validDashboard, validDashboardV1 } from './helpers/dashboards';

// A pretend v0 that called the dashboard's name `title`; migration 0 renames
// it to v1, and the real migration 1 then takes it to v2.
function v0Doc(): Record<string, unknown> {
  const { name, ...rest } = validDashboardV1();
  return { ...rest, schemaVersion: 0, title: name };
}
const renameTitle: Migration = (doc) => {
  const { title, ...rest } = doc;
  return { ...rest, schemaVersion: 1, name: title };
};
const REGISTRY = { 0: renameTitle, 1: MIGRATIONS[1] };

describe('migrate', () => {
  it('MIGRATIONS has exactly key 1', () => {
    expect(Object.keys(MIGRATIONS)).toEqual(['1']);
    expect(Object.isFrozen(MIGRATIONS)).toBe(true);
  });

  it('a v1 document migrates to v2: one tab "Main", one section "Main", collapsed false, items unchanged, fresh UUID ids, migratedFrom 1', () => {
    const input = validDashboardV1();
    const copy = structuredClone(input);
    const r = migrate(input);
    if (r.status !== 'ok') throw new Error(`not ok: ${JSON.stringify(r)}`);
    expect(r.migratedFrom).toBe(1);
    const { tabs } = r.dashboard.layout;
    expect(tabs).toHaveLength(1);
    expect(tabs[0].title).toBe('Main');
    expect(tabs[0].sections).toHaveLength(1);
    const [section] = tabs[0].sections;
    expect(section).toMatchObject({ title: 'Main', collapsed: false, items: (copy.layout as { items: unknown }).items });
    expect(tabs[0].id).toMatch(UUID_RE);
    expect(section.id).toMatch(UUID_RE);
    expect(section.id).not.toBe(tabs[0].id);
    expect(r.dashboard.schemaVersion).toBe(2);
    expect(r.dashboard.gadgets).toEqual(copy.gadgets);
    expect(input).toEqual(copy); // never mutates its input
  });

  it('a v0 document migrates through v1 to v2 in memory and reports migratedFrom 0', () => {
    const input = v0Doc();
    const copy = structuredClone(input);
    const r = migrate(input, REGISTRY, 2);
    expect(r).toMatchObject({ status: 'ok', migratedFrom: 0 });
    expect(r.status === 'ok' && (r.dashboard as Dashboard).name).toBe('Home network');
    expect(input).toEqual(copy);
  });

  it('a current-version document returns migratedFrom null', () => {
    expect(migrate(validDashboard())).toEqual({ status: 'ok', dashboard: validDashboard(), migratedFrom: null });
  });

  it('a newer version opens read_only future_version', () => {
    const r = migrate({ ...validDashboard(), schemaVersion: 7 });
    expect(r).toMatchObject({ status: 'read_only', reason: 'future_version', version: 7 });
  });

  it('a migration that throws gives read_only migration_failed with the message', () => {
    const r = migrate(v0Doc(), { 0: () => { throw new Error('boom'); }, 1: MIGRATIONS[1] }, 2);
    expect(r).toMatchObject({ status: 'read_only', reason: 'migration_failed', version: 0 });
    expect(r.status === 'read_only' && r.detail).toContain('boom');
  });

  it('a migration whose output fails validation gives read_only migration_failed', () => {
    const r = migrate(v0Doc(), { 0: (doc) => ({ ...doc, schemaVersion: 1 }), 1: MIGRATIONS[1] }, 2);
    expect(r).toMatchObject({ status: 'read_only', reason: 'migration_failed', version: 0 });
    expect(r.status === 'read_only' && r.detail).toContain('title: unknown key');
  });

  it('a gap in the registry gives read_only migration_failed', () => {
    const r = migrate({ ...v0Doc(), schemaVersion: -1 }, REGISTRY, 2);
    expect(r).toMatchObject({ status: 'corrupt' });
    const gap = migrate(v0Doc(), {}, 2);
    expect(gap).toMatchObject({ status: 'read_only', reason: 'migration_failed', version: 0 });
  });

  it('a missing or non-integer schemaVersion is corrupt', () => {
    const { schemaVersion: _drop, ...rest } = validDashboard();
    expect(migrate(rest)).toMatchObject({ status: 'corrupt' });
    expect(migrate({ ...validDashboard(), schemaVersion: '1' })).toMatchObject({ status: 'corrupt' });
    expect(migrate('not an object')).toMatchObject({ status: 'corrupt' });
  });

  it('a current-version document that fails validation is corrupt, with the errors', () => {
    const r = migrate({ ...validDashboard(), script: 'x' });
    expect(r).toMatchObject({ status: 'corrupt' });
    expect(r.status === 'corrupt' && r.detail).toContain('script: unknown key');
  });

  it('v1 → v2 places gadgets the v1 layout left out and drops repeated items, so a valid v1 file still opens', () => {
    const input = validDashboardV1() as unknown as { gadgets: { id: string }[]; layout: { items: { gadgetId: string; y: number; h: number }[] } };
    const [g1, g2] = input.gadgets.map((g) => g.id);
    const first = input.layout.items.find((i) => i.gadgetId === g1)!;
    input.layout.items = [first, { ...first }]; // g1 twice, g2 not placed: v1 allowed both
    const r = migrate(input);
    expect(r.status).toBe('ok');
    if (r.status !== 'ok') return;
    const items = r.dashboard.layout.tabs[0].sections[0].items;
    expect(items.map((i) => i.gadgetId)).toEqual([g1, g2]);
    expect(items[0]).toEqual(first);
    expect(items[1].y).toBeGreaterThanOrEqual(first.y + first.h);
  });
});
