// KAN-418 (D1): manual save. Edits change only the draft; the saved version
// changes only when the store accepts a Save (acceptSaved). Pure, so the
// browser hook and tests share it.
import type { Dashboard } from './schema';

export interface DraftState {
  saved: Dashboard;
  draft: Dashboard;
  dirty: boolean;
}

// JSON with object keys sorted, so key order never makes a draft look dirty.
function canonical(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) =>
    v && typeof v === 'object' && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : v,
  );
}

export function openDraft(saved: Dashboard): DraftState {
  return { saved: structuredClone(saved), draft: structuredClone(saved), dirty: false };
}

/** Applies `update` to a copy of the draft; the saved version is never passed to it. */
export function editDraft(state: DraftState, update: (draft: Dashboard) => Dashboard): DraftState {
  const draft = update(structuredClone(state.draft));
  return { saved: state.saved, draft, dirty: canonical(draft) !== canonical(state.saved) };
}

export function discardDraft(state: DraftState): DraftState {
  return openDraft(state.saved);
}

/**
 * The store accepted `sent`. If the draft moved on while the save was in
 * flight, keep those later edits (on top of the server's revision and
 * timestamps) instead of replacing them with what was saved.
 */
export function acceptSaved(state: DraftState, saved: Dashboard, sent: Dashboard): DraftState {
  const now = canonical(state.draft);
  // Unchanged since it was sent, or discarded back to the old saved version
  // while the save was in flight: either way the server's version is the draft.
  if (now === canonical(sent) || now === canonical(state.saved)) return openDraft(saved);
  const draft: Dashboard = {
    ...structuredClone(state.draft),
    schemaVersion: saved.schemaVersion,
    revision: saved.revision,
    createdAt: saved.createdAt,
    updatedAt: saved.updatedAt,
  };
  const next = structuredClone(saved);
  return { saved: next, draft, dirty: canonical(draft) !== canonical(next) };
}
