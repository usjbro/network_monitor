'use client';
// KAN-331: the list of dashboards and a button to make a new one. Renaming,
// folders, templates and deleting from here are KAN-419.
import { useEffect, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { relayFetch } from '@/lib/relay-session';
import type { DashboardListEntry } from '@/lib/dashboards/store';
import { PRIMARY } from './Dialogs';

type Fetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const STATUS_TEXT: Record<string, string> = { corrupt: 'Damaged', read_only: 'Read-only' };

function ago(ms: number): string {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return 'just now';
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h ago`;
  return new Date(ms).toLocaleDateString();
}

export function DashboardList({ fetcher = relayFetch }: { fetcher?: Fetcher }) {
  const router = useRouter();
  const [entries, setEntries] = useState<DashboardListEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  useEffect(() => {
    let live = true;
    void (async () => {
      try {
        const res = await fetcher('/api/dashboards');
        const body = await res.json().catch(() => ({}));
        if (!live) return;
        if (res.ok) setEntries(body.dashboards ?? []);
        else setError(body?.error ?? `HTTP ${res.status}`);
      } catch (err) {
        if (live) setError((err as Error).message);
      }
    })();
    return () => {
      live = false;
    };
  }, [fetcher]);

  const create = async () => {
    setCreating(true);
    try {
      const res = await fetcher('/api/dashboards', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'Untitled dashboard', kind: 'personal' }),
      });
      const body = await res.json().catch(() => ({}));
      if (res.ok && body.dashboard?.id) router.push(`/dashboards/${body.dashboard.id}`);
      else setError(body?.error ?? `HTTP ${res.status}`);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setCreating(false);
    }
  };

  return (
    <main className="min-h-screen bg-slate-950 p-6 text-slate-200">
      <div className="mb-4 flex items-center">
        <h1 className="flex-1 text-lg font-semibold">Dashboards</h1>
        <button type="button" className={PRIMARY} onClick={() => void create()} disabled={creating}>
          New dashboard
        </button>
      </div>
      {error && (
        <p role="alert" className="mb-3 text-sm text-amber-300">
          Couldn&apos;t load dashboards: {error}
        </p>
      )}
      {entries === null && !error && <p className="text-sm text-slate-400">Loading…</p>}
      {entries?.length === 0 && <p className="text-sm text-slate-400">No dashboards yet.</p>}
      {entries && entries.length > 0 && (
        <ul className="divide-y divide-slate-800 rounded border border-slate-800">
          {entries.map((e) => (
            <li key={e.id} className="flex items-center gap-3 px-3 py-2">
              <Link href={`/dashboards/${e.id}`} className="flex-1 text-sm text-sky-300 hover:underline">
                {e.name ?? e.id}
              </Link>
              {STATUS_TEXT[e.status] && (
                <span className="rounded bg-amber-900/60 px-2 py-0.5 text-xs text-amber-200" title={e.detail}>
                  {STATUS_TEXT[e.status]}
                </span>
              )}
              {e.updatedAt !== null && <span className="text-xs text-slate-500">updated {ago(e.updatedAt)}</span>}
            </li>
          ))}
        </ul>
      )}
    </main>
  );
}
