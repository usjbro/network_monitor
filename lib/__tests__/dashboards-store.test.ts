// KAN-418: the relay's file store for dashboard configuration.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { DashboardStore } from '@/lib/dashboards/store';
import { MIGRATIONS, type Migration } from '@/lib/dashboards/migrate';
import { LIMITS, type Dashboard } from '@/lib/dashboards/schema';
import { validDashboard, validDashboardV1 } from './helpers/dashboards';

let root: string;
let dir: string;
let clock: number;
const now = () => clock;

function store(extra: ConstructorParameters<typeof DashboardStore>[1] = {}): DashboardStore {
  return new DashboardStore(dir, { now, ...extra });
}

const mode = async (p: string) => (await fs.stat(p)).mode & 0o777;
const file = (id: string) => join(dir, `${id}.json`);

async function created(s: DashboardStore, kind: 'personal' | 'template' = 'personal'): Promise<Dashboard> {
  const r = await s.create({ name: 'Home', kind });
  if (!r.ok) throw new Error(`create failed: ${r.reason}`);
  return r.dashboard;
}

beforeEach(async () => {
  root = await fs.mkdtemp(join(tmpdir(), 'dash-'));
  dir = join(root, 'dashboards');
  clock = 1_700_000_000_000;
});

afterEach(async () => {
  await fs.rm(root, { recursive: true, force: true });
});

describe('DashboardStore', () => {
  it('create writes <id>.json mode 0600 in a 0700 dir, and get returns it', async () => {
    const s = store();
    const d = await created(s);
    expect(d).toMatchObject({ schemaVersion: 2, name: 'Home', folder: null, kind: 'personal', revision: 0 });
    expect(d.gadgets).toEqual([]);
    expect(await mode(dir)).toBe(0o700);
    expect(await mode(file(d.id))).toBe(0o600);
    expect(await s.get(d.id)).toEqual({ status: 'ok', dashboard: d, migratedFrom: null });
  });

  it('save with the current baseRevision bumps revision; a stale one is refused and the file is unchanged', async () => {
    const s = store();
    const d = await created(s);
    clock += 1000;
    const first = await s.save(d.id, { ...d, name: 'Office' }, 0);
    expect(first).toMatchObject({ ok: true, dashboard: { name: 'Office', revision: 1, updatedAt: clock } });

    const before = await fs.readFile(file(d.id));
    const stale = await s.save(d.id, { ...d, name: 'Other tab' }, 0);
    expect(stale).toEqual({ ok: false, reason: 'revision' });
    expect(await fs.readFile(file(d.id))).toEqual(before);
  });

  it('save keeps createdAt and ignores a client revision or updatedAt', async () => {
    const s = store();
    const d = await created(s);
    clock += 5;
    const r = await s.save(d.id, { ...d, revision: 99, createdAt: 1, updatedAt: 2 }, 0);
    expect(r).toMatchObject({ ok: true, dashboard: { revision: 1, createdAt: d.createdAt, updatedAt: clock } });
  });

  it('an invalid JSON file is listed corrupt, get reports corrupt, and save and delete refuse it', async () => {
    const s = store();
    const d = await created(s);
    await fs.writeFile(file(d.id), '{not json', { mode: 0o600 });
    const before = await fs.readFile(file(d.id));

    expect(await s.list()).toEqual([expect.objectContaining({ id: d.id, status: 'corrupt' })]);
    expect(await s.get(d.id)).toMatchObject({ status: 'corrupt' });
    expect(await s.save(d.id, d, 0)).toMatchObject({ ok: false, reason: 'corrupt' });
    expect(await s.delete(d.id, 0)).toMatchObject({ ok: false, reason: 'corrupt' });
    expect(await fs.readFile(file(d.id))).toEqual(before);
  });

  it('a file whose id differs from its name is corrupt', async () => {
    const s = store();
    const d = await created(s);
    const other = validDashboard();
    await fs.writeFile(file(d.id), JSON.stringify(other), { mode: 0o600 });
    expect(await s.get(d.id)).toMatchObject({ status: 'corrupt' });
  });

  it('a future-version file opens read_only and save and delete refuse it', async () => {
    const s = store();
    const d = await created(s);
    await fs.writeFile(file(d.id), JSON.stringify({ ...d, schemaVersion: 3 }), { mode: 0o600 });
    expect(await s.get(d.id)).toMatchObject({ status: 'read_only', reason: 'future_version' });
    expect(await s.save(d.id, d, 0)).toMatchObject({ ok: false, reason: 'read_only' });
    expect(await s.delete(d.id, 0)).toMatchObject({ ok: false, reason: 'read_only' });
  });

  it('the first save after a migration keeps the old file as <id>.v0.json', async () => {
    const d = await created(store());
    const { name, ...rest } = { ...validDashboardV1(), id: d.id } as Record<string, unknown>;
    const v0 = JSON.stringify({ ...rest, schemaVersion: 0, title: name });
    await fs.writeFile(file(d.id), v0, { mode: 0o600 });
    const rename: Migration = ({ title, ...doc }) => ({ ...doc, schemaVersion: 1, name: title });
    const s = store({ registry: { 0: rename, 1: MIGRATIONS[1] } });

    const got = await s.get(d.id);
    expect(got).toMatchObject({ status: 'ok', migratedFrom: 0 });
    expect(await fs.readFile(file(d.id), 'utf8')).toBe(v0); // get never writes

    if (got.status !== 'ok') throw new Error('not ok');
    expect(await s.save(d.id, got.dashboard, 0)).toMatchObject({ ok: true });
    const backup = join(dir, `${d.id}.v0.json`);
    expect(await fs.readFile(backup, 'utf8')).toBe(v0);
    expect(await mode(backup)).toBe(0o600);
    expect(JSON.parse(await fs.readFile(file(d.id), 'utf8')).schemaVersion).toBe(2);
    expect((await s.list()).map((e) => e.id)).toEqual([d.id]); // the backup is not a dashboard
  });

  it('the first save after a v1 -> v2 migration writes v2 and keeps <id>.v1.json byte-identical', async () => {
    const s = store();
    const d = await created(s);
    const v1 = JSON.stringify({ ...validDashboardV1(), id: d.id }, null, 2);
    await fs.writeFile(file(d.id), v1, { mode: 0o600 });

    const got = await s.get(d.id);
    expect(got).toMatchObject({ status: 'ok', migratedFrom: 1 });
    if (got.status !== 'ok') throw new Error('not ok');
    expect(await s.save(d.id, got.dashboard, 0)).toMatchObject({ ok: true });

    expect(await fs.readFile(join(dir, `${d.id}.v1.json`), 'utf8')).toBe(v1);
    const saved = JSON.parse(await fs.readFile(file(d.id), 'utf8'));
    expect(saved.schemaVersion).toBe(2);
    expect(saved.layout.tabs[0].sections[0].items).toEqual((validDashboardV1().layout as { items: unknown }).items);
  });

  it('create writes a v2 dashboard with one tab and one empty section', async () => {
    const d = await created(store());
    expect(d.schemaVersion).toBe(2);
    expect(d.layout.cols).toBe(12);
    expect(d.layout.tabs).toHaveLength(1);
    expect(d.layout.tabs[0]).toMatchObject({ title: 'Main', sections: [{ title: 'Main', collapsed: false, items: [] }] });
  });

  it.skipIf(process.getuid?.() === 0)('an unreadable file is reported corrupt and the others still list', async () => {
    const s = store();
    const good = await created(s);
    const bad = await created(s);
    await fs.chmod(file(bad.id), 0o000);
    try {
      const list = await s.list();
      expect(list).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ id: good.id, status: 'ok' }),
          expect.objectContaining({ id: bad.id, status: 'corrupt', detail: expect.stringContaining('unreadable') }),
        ]),
      );
      expect(await s.get(bad.id)).toMatchObject({ status: 'corrupt' });
      expect(await s.save(bad.id, bad, 0)).toMatchObject({ ok: false, reason: 'corrupt' });
    } finally {
      await fs.chmod(file(bad.id), 0o600);
    }
  });

  it('a failed backup write leaves no partial backup and the main file unchanged', async () => {
    const d = await created(store());
    const v1 = JSON.stringify({ ...validDashboardV1(), id: d.id });
    await fs.writeFile(file(d.id), v1, { mode: 0o600 });
    const s = store();
    const realLink = fs.link;
    const spy = vi.spyOn(fs, 'link').mockRejectedValueOnce(Object.assign(new Error('disk full'), { code: 'ENOSPC' }));
    await expect(s.save(d.id, d, 0)).rejects.toThrow('disk full');
    expect(await fs.readFile(file(d.id), 'utf8')).toBe(v1);
    expect((await fs.readdir(dir)).filter((n) => n.includes('.v1.'))).toEqual([]);
    spy.mockImplementation(realLink);
    expect(await s.save(d.id, d, 0)).toMatchObject({ ok: true });
    expect(await fs.readFile(join(dir, `${d.id}.v1.json`), 'utf8')).toBe(v1);
  });

  it('a symlinked file is reported corrupt and never read', async () => {
    const s = store();
    const d = await created(s);
    const target = join(root, 'elsewhere.json');
    await fs.writeFile(target, JSON.stringify(d));
    await fs.rm(file(d.id));
    await fs.symlink(target, file(d.id));
    const r = await s.get(d.id);
    expect(r).toMatchObject({ status: 'corrupt' });
    expect(r.status === 'corrupt' && r.detail).toContain('not a regular file');
  });

  it('the directory is refused if it is a symlink or not 0700', async () => {
    await fs.mkdir(dir, { mode: 0o755 });
    await fs.chmod(dir, 0o755);
    await expect(store().list()).rejects.toThrow(/dashboard directory refused/);

    await fs.rm(dir, { recursive: true });
    const real = join(root, 'real');
    await fs.mkdir(real, { mode: 0o700 });
    await fs.symlink(real, dir);
    await expect(store().list()).rejects.toThrow(/dashboard directory refused/);
  });

  it('a leftover temp file is removed and the saved file is unchanged', async () => {
    const d = await created(store());
    const before = await fs.readFile(file(d.id));
    const temp = `${file(d.id)}.tmp-0123456789ab`;
    await fs.writeFile(temp, '{"half":');
    const s = store();
    expect((await s.list()).map((e) => e.id)).toEqual([d.id]);
    await expect(fs.stat(temp)).rejects.toThrow();
    expect(await fs.readFile(file(d.id))).toEqual(before);
  });

  it('create past the dashboard limit is refused; a file over 1 MiB is corrupt', async () => {
    const s = store({ maxDashboards: 2 });
    await created(s);
    const second = await created(s);
    expect(await s.create({ name: 'Third', kind: 'personal' })).toEqual({ ok: false, reason: 'limit' });
    expect(LIMITS.maxDashboards).toBe(500);

    await fs.writeFile(file(second.id), ' '.repeat(LIMITS.maxFileBytes + 1), { mode: 0o600 });
    const r = await s.get(second.id);
    expect(r.status === 'corrupt' && r.detail).toContain('larger than');
  });

  it('system dashboards cannot be created, saved or deleted', async () => {
    const s = store();
    expect(await s.create({ name: 'Ops', kind: 'system' as 'personal' })).toEqual({ ok: false, reason: 'system' });
    const d = await created(s);
    expect(await s.save(d.id, { ...d, kind: 'system' }, 0)).toEqual({ ok: false, reason: 'system' });
    await fs.writeFile(file(d.id), JSON.stringify({ ...d, kind: 'system' }), { mode: 0o600 });
    expect(await s.save(d.id, d, 0)).toEqual({ ok: false, reason: 'system' });
    expect(await s.delete(d.id, 0)).toEqual({ ok: false, reason: 'system' });
  });

  it('save refuses a body whose id differs from the path id, and an invalid body', async () => {
    const s = store();
    const d = await created(s);
    expect(await s.save(d.id, { ...d, id: validDashboard().id }, 0)).toEqual({ ok: false, reason: 'id_mismatch' });
    const bad = await s.save(d.id, { ...d, name: '' }, 0);
    expect(bad).toMatchObject({ ok: false, reason: 'invalid', errors: ['name: empty'] });
  });

  it('delete with the current revision removes the file; a stale one is refused', async () => {
    const s = store();
    const d = await created(s);
    expect(await s.delete(d.id, 5)).toEqual({ ok: false, reason: 'revision' });
    expect(await s.delete(d.id, 0)).toEqual({ ok: true });
    expect(await s.get(d.id)).toEqual({ status: 'not_found' });
    expect(await s.delete(d.id, 0)).toEqual({ ok: false, reason: 'not_found' });
  });

  it('create refuses an invalid name', async () => {
    const r = await store().create({ name: 'n'.repeat(121), kind: 'personal' });
    expect(r).toMatchObject({ ok: false, reason: 'invalid' });
  });
});
