// KAN-418 (D1): forward migrations for dashboard configuration.
//
// A stored file is migrated in memory only; the store writes it back on Save
// (keeping the old file beside it). A version newer than this build, or a
// migration that fails, opens the dashboard read-only with the reason: the
// file is never changed to recover (spec "Rollout and rollback").
import { CURRENT_SCHEMA_VERSION, validateDashboard, type Dashboard } from './schema';

/** Upgrades a document from version n (its registry key) to n + 1. */
export type Migration = (doc: Record<string, unknown>) => Record<string, unknown>;

/**
 * v1 → v2 (KAN-331): the one flat grid becomes one tab "Main" holding one
 * section "Main", with the items unchanged. Returns a new object.
 */
const v1ToV2: Migration = (doc) => {
  const layout = (doc.layout ?? {}) as Record<string, unknown>;
  return {
    ...doc,
    schemaVersion: 2,
    layout: {
      cols: layout.cols,
      tabs: [
        {
          id: crypto.randomUUID(),
          title: 'Main',
          sections: [{ id: crypto.randomUUID(), title: 'Main', collapsed: false, items: layout.items }],
        },
      ],
    },
  };
};

/** Version n → migration from n to n + 1. */
export const MIGRATIONS: Readonly<Record<number, Migration>> = Object.freeze({ 1: v1ToV2 });

export type MigrateResult =
  | { status: 'ok'; dashboard: Dashboard; migratedFrom: number | null }
  | { status: 'read_only'; reason: 'future_version' | 'migration_failed'; detail: string; version: number }
  | { status: 'corrupt'; detail: string };

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function migrate(
  raw: unknown,
  registry: Readonly<Record<number, Migration>> = MIGRATIONS,
  current: number = CURRENT_SCHEMA_VERSION,
): MigrateResult {
  if (!isObj(raw)) return { status: 'corrupt', detail: 'not a JSON object' };
  const version = raw.schemaVersion;
  if (typeof version !== 'number' || !Number.isInteger(version) || version < 0) {
    return { status: 'corrupt', detail: 'schemaVersion missing or not a non-negative integer' };
  }
  if (version > current) {
    return {
      status: 'read_only',
      reason: 'future_version',
      detail: `schemaVersion ${version} is newer than this build (${current})`,
      version,
    };
  }

  let doc: Record<string, unknown> = structuredClone(raw);
  if (version < current) {
    try {
      for (let v = version; v < current; v++) {
        const step = Object.prototype.hasOwnProperty.call(registry, v) ? registry[v] : undefined;
        if (!step) throw new Error(`no migration from version ${v}`);
        doc = step(doc);
      }
    } catch (err) {
      return { status: 'read_only', reason: 'migration_failed', detail: (err as Error).message, version };
    }
  }

  const checked = validateDashboard(doc);
  if (!checked.ok) {
    const detail = checked.errors.join('; ');
    return version < current
      ? { status: 'read_only', reason: 'migration_failed', detail, version }
      : { status: 'corrupt', detail };
  }
  return { status: 'ok', dashboard: checked.dashboard, migratedFrom: version < current ? version : null };
}
