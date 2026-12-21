'use client';
// KAN-418 (D1): one dashboard's draft in the browser. Loads the saved version,
// keeps edits as a draft until save(), reverts on discard(), and asks before
// the page is left with unsaved changes. A Save that loses a race (409
// revision) keeps the draft and never retries or overwrites. A dashboard the
// relay can't read (corrupt, newer, failed migration) opens read-only.
import { useCallback, useEffect, useRef, useState } from 'react';
import { relayFetch } from '@/lib/relay-session';
import { acceptSaved, discardDraft, editDraft, openDraft, type DraftState } from '@/lib/dashboards/draft';
import type { Dashboard } from '@/lib/dashboards/schema';

export type SaveOutcome = { ok: true } | { ok: false; reason: string };
export interface ReadOnly {
  reason: string;
  detail: string;
}

export interface UseDashboardDraft {
  state: DraftState | null;
  readOnly: ReadOnly | null;
  error: string | null;
  edit: (update: (draft: Dashboard) => Dashboard) => void;
  discard: () => void;
  save: () => Promise<SaveOutcome>;
}

type Fetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

interface Loaded {
  id: string;
  state: DraftState | null;
  readOnly: ReadOnly | null;
  error: string | null;
}

export function useDashboardDraft(id: string, opts: { fetcher?: Fetcher } = {}): UseDashboardDraft {
  const fetcher = opts.fetcher ?? relayFetch;
  // What was loaded, keyed by id: a different id reads as "loading" until its
  // own load lands, so nothing from the previous dashboard leaks through.
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const current = loaded?.id === id ? loaded : null;
  const state = current?.state ?? null;

  // The latest draft, written synchronously by every change, so a handler that
  // calls edit() and then save() sends the edited draft.
  const stateRef = useRef<DraftState | null>(null);

  useEffect(() => {
    let live = true;
    stateRef.current = null;
    const done = (next: Omit<Loaded, 'id'>) => {
      if (!live) return;
      stateRef.current = next.state;
      setLoaded({ id, ...next });
    };
    void (async () => {
      try {
        const res = await fetcher(`/api/dashboards/${id}`);
        const body = await res.json();
        if (!res.ok) {
          done({ state: null, readOnly: null, error: body?.error ?? `HTTP ${res.status}` });
        } else if (body.status === 'ok') {
          done({ state: openDraft(body.dashboard), readOnly: null, error: null });
        } else {
          const reason = body.status === 'corrupt' ? 'corrupt' : body.reason;
          done({ state: null, readOnly: { reason, detail: body.detail ?? '' }, error: null });
        }
      } catch (err) {
        done({ state: null, readOnly: null, error: (err as Error).message });
      }
    })();
    return () => {
      live = false;
    };
  }, [id, fetcher]);

  const dirty = state?.dirty === true;
  useEffect(() => {
    if (!dirty) return;
    const onLeave = (event: BeforeUnloadEvent) => {
      event.preventDefault();
    };
    window.addEventListener('beforeunload', onLeave);
    return () => window.removeEventListener('beforeunload', onLeave);
  }, [dirty]);

  const update = useCallback(
    (change: (s: DraftState) => DraftState) => {
      const cur = stateRef.current;
      if (!cur) return;
      const next = change(cur);
      stateRef.current = next;
      setLoaded((l) => (l && l.id === id && l.state ? { ...l, state: next } : l));
    },
    [id],
  );

  const edit = useCallback((fn: (draft: Dashboard) => Dashboard) => update((s) => editDraft(s, fn)), [update]);
  const discard = useCallback(() => update(discardDraft), [update]);

  const save = useCallback(async (): Promise<SaveOutcome> => {
    const s = stateRef.current;
    if (!s) return { ok: false, reason: 'read_only' };
    let res: Response;
    try {
      res = await fetcher(`/api/dashboards/${id}`, {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ dashboard: s.draft, baseRevision: s.saved.revision }),
      });
    } catch {
      return { ok: false, reason: 'network' }; // the draft stays as it was
    }
    const body = await res.json().catch(() => ({}));
    if (!res.ok) return { ok: false, reason: body?.error ?? `HTTP ${res.status}` };
    update((prev) => acceptSaved(prev, body.dashboard, s.draft));
    return { ok: true };
  }, [id, fetcher, update]);

  return { state, readOnly: current?.readOnly ?? null, error: current?.error ?? null, edit, discard, save };
}
