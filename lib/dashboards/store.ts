// KAN-418 (D1): the relay's store for dashboard configuration.
//
// One JSON file per dashboard or template, `<dir>/<id>.json`, 0600 in a 0700
// directory (spec "Dashboard configuration"). Configuration persists until
// deleted: nothing here prunes. Files are migrated in memory and written only
// on Save; the first Save after a migration keeps the old file as
// `<id>.v<N>.json`. A file this build can't read (corrupt, a newer version, a
// failed migration) is reported and never written over.
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { atomicWriteJson, SerialWrites, tempPathFor } from '@/lib/enrichment/fs-util';
import { MIGRATIONS, migrate, type MigrateResult, type Migration } from './migrate';
import {
  CURRENT_SCHEMA_VERSION,
  defaultLayout,
  LIMITS,
  UUID_RE,
  validateDashboard,
  type Dashboard,
  type DashboardKind,
} from './schema';

export interface DashboardListEntry {
  id: string;
  name: string | null;
  folder: string | null;
  kind: DashboardKind | null;
  revision: number | null;
  updatedAt: number | null;
  status: 'ok' | 'read_only' | 'corrupt';
  detail?: string;
}

export type StoreGet = MigrateResult | { status: 'not_found' };

export type CreateResult =
  | { ok: true; dashboard: Dashboard }
  | { ok: false; reason: 'limit' | 'system' | 'invalid'; errors?: string[] };

export type SaveRefusal = 'not_found' | 'revision' | 'corrupt' | 'read_only' | 'system' | 'invalid' | 'id_mismatch';
export type SaveResult = { ok: true; dashboard: Dashboard } | { ok: false; reason: SaveRefusal; errors?: string[] };

export type DeleteResult =
  | { ok: true }
  | { ok: false; reason: 'not_found' | 'revision' | 'corrupt' | 'read_only' | 'system' };

export interface DashboardStoreOptions {
  now?: () => number;
  registry?: Readonly<Record<number, Migration>>;
  current?: number;
  maxDashboards?: number;
}

const FILE_RE = /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.json$/;
const TEMP_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json\.tmp-[0-9a-f]{12}$/;

type Loaded = { result: StoreGet; raw: string | null };

// One file the relay can't read (EACCES, say) is reported corrupt on its own;
// it never takes the list, or any other dashboard, down with it.
function unreadable(err: unknown): Loaded {
  const code = (err as NodeJS.ErrnoException).code ?? 'error';
  return { result: { status: 'corrupt', detail: `unreadable: ${code}` }, raw: null };
}

export class DashboardStore {
  private readonly now: () => number;
  private readonly registry: Readonly<Record<number, Migration>>;
  private readonly current: number;
  private readonly maxDashboards: number;
  private readonly writes = new SerialWrites();
  private ready: Promise<void> | null = null;

  constructor(
    private readonly dir: string,
    opts: DashboardStoreOptions = {},
  ) {
    this.now = opts.now ?? Date.now;
    this.registry = opts.registry ?? MIGRATIONS;
    this.current = opts.current ?? CURRENT_SCHEMA_VERSION;
    this.maxDashboards = opts.maxDashboards ?? LIMITS.maxDashboards;
  }

  async list(): Promise<DashboardListEntry[]> {
    await this.init();
    const entries: DashboardListEntry[] = [];
    for (const id of await this.ids()) {
      const { result } = await this.load(id);
      if (result.status === 'not_found') continue;
      if (result.status === 'ok') {
        const d = result.dashboard;
        entries.push({
          id, name: d.name, folder: d.folder, kind: d.kind, revision: d.revision, updatedAt: d.updatedAt, status: 'ok',
        });
      } else {
        entries.push({
          id, name: null, folder: null, kind: null, revision: null, updatedAt: null,
          status: result.status, detail: result.detail,
        });
      }
    }
    return entries;
  }

  async get(id: string): Promise<StoreGet> {
    await this.init();
    return (await this.load(id)).result;
  }

  create(input: { name: string; folder?: string | null; kind: DashboardKind }): Promise<CreateResult> {
    return this.serial(async () => {
      if (input.kind === 'system') return { ok: false, reason: 'system' };
      if ((await this.ids()).length >= this.maxDashboards) return { ok: false, reason: 'limit' };
      const at = this.now();
      const draft: Dashboard = {
        schemaVersion: CURRENT_SCHEMA_VERSION,
        id: randomUUID(),
        name: input.name,
        folder: input.folder ?? null,
        kind: input.kind,
        revision: 0,
        createdAt: at,
        updatedAt: at,
        layout: defaultLayout(() => crypto.randomUUID()),
        gadgets: [],
      };
      const checked = validateDashboard(draft);
      if (!checked.ok) return { ok: false, reason: 'invalid', errors: checked.errors };
      await atomicWriteJson(this.file(draft.id), draft);
      return { ok: true, dashboard: draft };
    });
  }

  save(id: string, dashboard: Dashboard, baseRevision: number): Promise<SaveResult> {
    return this.serial(async () => {
      const { result, raw } = await this.load(id);
      if (result.status === 'not_found') return { ok: false, reason: 'not_found' };
      if (result.status === 'corrupt') return { ok: false, reason: 'corrupt' };
      if (result.status === 'read_only') return { ok: false, reason: 'read_only' };
      const stored = result.dashboard;
      if (stored.kind === 'system' || dashboard?.kind === 'system') return { ok: false, reason: 'system' };
      if (dashboard?.id !== id) return { ok: false, reason: 'id_mismatch' };
      if (stored.revision !== baseRevision) return { ok: false, reason: 'revision' };

      const next = {
        ...dashboard,
        schemaVersion: CURRENT_SCHEMA_VERSION,
        revision: stored.revision + 1,
        createdAt: stored.createdAt,
        updatedAt: this.now(),
      };
      const checked = validateDashboard(next);
      if (!checked.ok) return { ok: false, reason: 'invalid', errors: checked.errors };

      if (result.migratedFrom !== null && raw !== null) {
        await this.keepOldVersion(id, result.migratedFrom, raw);
      }
      await atomicWriteJson(this.file(id), checked.dashboard);
      return { ok: true, dashboard: checked.dashboard };
    });
  }

  delete(id: string, baseRevision: number): Promise<DeleteResult> {
    return this.serial(async () => {
      const { result } = await this.load(id);
      if (result.status === 'not_found') return { ok: false, reason: 'not_found' };
      if (result.status === 'corrupt') return { ok: false, reason: 'corrupt' };
      if (result.status === 'read_only') return { ok: false, reason: 'read_only' };
      if (result.dashboard.kind === 'system') return { ok: false, reason: 'system' };
      if (result.dashboard.revision !== baseRevision) return { ok: false, reason: 'revision' };
      await fs.rm(this.file(id));
      return { ok: true };
    });
  }

  private serial<T>(work: () => Promise<T>): Promise<T> {
    return this.init().then(() => this.writes.run(work));
  }

  private file(id: string): string {
    if (!UUID_RE.test(id)) throw new Error('invalid dashboard id');
    return join(this.dir, `${id}.json`);
  }

  private init(): Promise<void> {
    if (!this.ready) {
      this.ready = this.prepare();
      this.ready.catch(() => {
        this.ready = null; // let a fixed directory be retried
      });
    }
    return this.ready;
  }

  // Creates the directory (0700) or checks the one there: a real directory,
  // owned by this user, mode 0700, as lib/agent-auth.ts checks its token's.
  // Then removes temp files a crash left behind.
  private async prepare(): Promise<void> {
    await fs.mkdir(this.dir, { recursive: true, mode: 0o700 }).catch((err: NodeJS.ErrnoException) => {
      if (err.code !== 'EEXIST') throw err;
    });
    const st = await fs.lstat(this.dir);
    const uid = typeof process.getuid === 'function' ? process.getuid() : st.uid;
    if (st.isSymbolicLink() || !st.isDirectory() || st.uid !== uid || (st.mode & 0o7777) !== 0o700) {
      throw new Error(`dashboard directory refused: ${this.dir} must be a real directory owned by this user, mode 0700`);
    }
    for (const name of await fs.readdir(this.dir)) {
      if (TEMP_RE.test(name)) await fs.rm(join(this.dir, name), { force: true });
    }
  }

  private async ids(): Promise<string[]> {
    const ids: string[] = [];
    for (const name of await fs.readdir(this.dir)) {
      const m = FILE_RE.exec(name);
      if (m) ids.push(m[1]);
    }
    return ids.sort((a, b) => a.localeCompare(b));
  }

  private async load(id: string): Promise<Loaded> {
    const path = this.file(id);
    let st;
    try {
      st = await fs.lstat(path);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { result: { status: 'not_found' }, raw: null };
      return unreadable(err);
    }
    if (!st.isFile()) return { result: { status: 'corrupt', detail: 'not a regular file' }, raw: null };
    if (st.size > LIMITS.maxFileBytes) {
      return { result: { status: 'corrupt', detail: `larger than ${LIMITS.maxFileBytes} bytes` }, raw: null };
    }
    let raw: string;
    try {
      raw = await fs.readFile(path, 'utf8');
    } catch (err) {
      return unreadable(err);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      return { result: { status: 'corrupt', detail: `invalid JSON: ${(err as Error).message}` }, raw };
    }
    const result = migrate(parsed, this.registry, this.current);
    if (result.status === 'ok' && result.dashboard.id !== id) {
      return { result: { status: 'corrupt', detail: 'id does not match the file name' }, raw };
    }
    return { result, raw };
  }

  // Written whole to a temp file, then linked into place, so a crash never
  // leaves a partial backup; link refuses to replace an existing backup (the
  // first copy is kept). A failed backup fails the save before the main file
  // is touched.
  private async keepOldVersion(id: string, version: number, raw: string): Promise<void> {
    const backup = join(this.dir, `${id}.v${version}.json`);
    const tmp = tempPathFor(join(this.dir, `${id}.json`));
    await fs.writeFile(tmp, raw, { mode: 0o600, flag: 'wx' });
    try {
      await fs.link(tmp, backup);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
    } finally {
      await fs.rm(tmp, { force: true });
    }
  }
}

declare global {
  var __dashboardStore: DashboardStore | undefined;
}

/** The relay's store: `DASHBOARD_DIR`, or `.data/dashboards` under the working directory. */
export function getDashboardStore(): DashboardStore {
  if (!global.__dashboardStore) {
    const dir = process.env.DASHBOARD_DIR || join(process.cwd(), '.data', 'dashboards');
    global.__dashboardStore = new DashboardStore(dir);
  }
  return global.__dashboardStore;
}
