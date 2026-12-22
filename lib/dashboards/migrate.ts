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
 * section "Main", with the items unchanged. v2 places every gadget exactly
 * once, which v1 didn't check, so a repeated item is dropped (the first
 * stays) and an unplaced gadget is added at the bottom. Returns a new object.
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
          sections: [{ id: crypto.randomUUID(), title: 'Main', collapsed: false, items: placeEveryGadget(doc.gadgets, layout.items, layout.cols) }],
        },
      ],
    },
  };
};

function placeEveryGadget(gadgets: unknown, items: unknown, cols: unknown): unknown {
  if (!Array.isArray(items) || !Array.isArray(gadgets)) return items; // the validator reports the shape
  const seen = new Set<unknown>();
  const kept = items.filter((item) => {
    const id = (item as { gadgetId?: unknown } | null)?.gadgetId;
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
  let bottom = kept.reduce((max: number, item) => {
    const { y, h } = (item ?? {}) as { y?: unknown; h?: unknown };
    return typeof y === 'number' && typeof h === 'number' ? Math.max(max, y + h) : max;
  }, 0);
  for (const g of gadgets) {
    const id = (g as { id?: unknown } | null)?.id;
    if (typeof id !== 'string' || seen.has(id)) continue;
    seen.add(id);
    kept.push({ gadgetId: id, x: 0, y: bottom, w: cols === 24 ? 8 : 4, h: 3 });
    bottom += 3;
  }
  return kept;
}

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
