// KAN-418: forward migrations and the read-only fallback.
import { describe, expect, it } from 'vitest';
import { MIGRATIONS, migrate, type Migration } from '@/lib/dashboards/migrate';
import { validDashboard } from './helpers/dashboards';

// A pretend v0 that called the dashboard's name `title`; migration 0 renames it.
function v0Doc(): Record<string, unknown> {
  const { name, ...rest } = validDashboard();
  return { ...rest, schemaVersion: 0, title: name };
}
const renameTitle: Migration = (doc) => {
  const { title, ...rest } = doc;
  return { ...rest, schemaVersion: 1, name: title };
};
const REGISTRY = { 0: renameTitle };

describe('migrate', () => {
  it('ships with no migrations at v1', () => {
    expect(MIGRATIONS).toEqual({});
  });

  it('a v0 document migrates to v1 in memory and reports migratedFrom 0', () => {
    const input = v0Doc();
    const copy = structuredClone(input);
    const r = migrate(input, REGISTRY, 1);
    expect(r).toEqual({ status: 'ok', dashboard: validDashboard(), migratedFrom: 0 });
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
    const r = migrate(v0Doc(), { 0: () => { throw new Error('boom'); } }, 1);
    expect(r).toMatchObject({ status: 'read_only', reason: 'migration_failed', version: 0 });
    expect(r.status === 'read_only' && r.detail).toContain('boom');
  });

  it('a migration whose output fails validation gives read_only migration_failed', () => {
    const r = migrate(v0Doc(), { 0: (doc) => ({ ...doc, schemaVersion: 1 }) }, 1);
    expect(r).toMatchObject({ status: 'read_only', reason: 'migration_failed', version: 0 });
    expect(r.status === 'read_only' && r.detail).toContain('title: unknown key');
  });

  it('a gap in the registry gives read_only migration_failed', () => {
    const r = migrate({ ...v0Doc(), schemaVersion: -1 }, REGISTRY, 1);
    expect(r).toMatchObject({ status: 'corrupt' });
    const gap = migrate(v0Doc(), {}, 1);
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
});
