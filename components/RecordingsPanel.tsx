'use client';
// KAN-327 stage 3: the Recordings panel in the Packets tab. It lists the
// capture files the agent finalized this session, each with an "Index"
// control that hands it to the query service, and the query service's
// catalog, each row with a "Remove" control (stage 4) and its expiry. It hides itself when QUERY_SERVICE is off (the relay answers
// 404), and polls the catalog only while it's on screen.
import { useCallback, useEffect, useState } from 'react';
import type { CaptureFileFinalized, ThemeConfig } from '@/lib/types';
import { useSlice } from '@/lib/datalayer/hooks';
import { fetchCatalog, indexRecording, removeRecording, type Catalog, type RecordingRow } from '@/lib/captures/recordings-client';

export const CATALOG_POLL_MS = 5000;

const MiB = 1024 * 1024;
const size = (bytes: number) => (bytes >= MiB ? `${(bytes / MiB).toFixed(1)} MiB` : `${Math.ceil(bytes / 1024)} KiB`);
const basename = (p: string) => p.slice(p.lastIndexOf('/') + 1);
const when = (ms: number | null) => (ms === null ? '—' : new Date(ms).toLocaleString());
const idOf = (f: { runId: string; segment: number }) => `${f.runId}-${f.segment}`;

/**
 * How long until a recording expires, from the query service's expiry time
 * and this browser's clock ("in 2 h 10 m"; "due" once passed).
 */
export function expiresIn(expiresAtMs: number, nowMs: number): string {
  const left = expiresAtMs - nowMs;
  if (left <= 0) return 'due';
  const minutes = Math.ceil(left / 60_000);
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  return h > 0 ? `in ${h} h ${m} m` : `in ${m} m`;
}

/** A catalog row's state as the operator reads it. */
export function describeRow(row: RecordingRow): string {
  switch (row.state) {
    case 'deleting':
      return row.reason === 'copy_not_removed' ? "removing: a copy couldn't be deleted, retrying" : 'removing';
    case 'importing':
    case 'reindexing':
      return row.framesTotal ? `importing ${row.framesIndexed} of ${row.framesTotal} frames` : 'importing';
    case 'indexed':
      return `indexed (${row.framesIndexed} frames)`;
    default:
      return row.reason ? `${row.state}: ${row.reason}` : row.state;
  }
}

/**
 * What this page did for a file. `queued` remembers the catalog row's
 * import time when the handover was accepted (null with no row): a row with
 * a different import time is the query service's answer to this handover.
 * No clocks are compared, so a browser on another machine reads it right.
 */
type Local =
  | { phase: 'sending'; priorImportedAt: number | null }
  | { phase: 'queued'; priorImportedAt: number | null }
  | { phase: 'error'; message: string };

/** The catalog, a refresh, and this browser's time when it answered. */
function useCatalog(): [Catalog, () => void, number] {
  const [catalog, setCatalog] = useState<Catalog>({ status: 'loading' });
  const [answeredAt, setAnsweredAt] = useState(0);
  const [tick, setTick] = useState(0);
  const off = catalog.status === 'off';
  useEffect(() => {
    if (off) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    // The next poll waits for this one to settle, so a slow answer (the
    // relay waits up to 6 s) is never cut off by the next poll.
    const next = () => {
      if (!controller.signal.aborted) timer = setTimeout(() => setTick((t) => t + 1), CATALOG_POLL_MS);
    };
    fetchCatalog(controller.signal).then((c) => {
      setCatalog(c);
      setAnsweredAt(Date.now());
      next();
    }, next);
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [tick, off]);
  return [catalog, useCallback(() => setTick((t) => t + 1), []), answeredAt];
}

function FileRow({
  file,
  row,
  local,
  onIndex,
  theme,
}: {
  file: CaptureFileFinalized;
  row: RecordingRow | undefined;
  local: Local | undefined;
  onIndex: () => void;
  theme: ThemeConfig;
}) {
  const waiting = local?.phase === 'sending' || local?.phase === 'queued';
  // A row the service wrote after this handover replaces the local state.
  const answered = row !== undefined && waiting && row.importedAtMs !== local.priorImportedAt;
  let state = '';
  let canIndex = false;
  if (waiting && !answered) {
    state = local.phase === 'queued' ? 'queued' : 'handing over…';
  } else if (row) {
    state = describeRow(row);
    canIndex = row.state === 'failed';
  } else {
    canIndex = true;
  }
  return (
    <li data-testid="finalized-file" className="flex flex-wrap items-center gap-x-3 gap-y-1 py-1">
      <span className={theme.text}>{basename(file.path)}</span>
      <span className="opacity-70">
        {size(file.bytes)} · {file.packets} packets · {file.reason}
      </span>
      {state && <span className={theme.secondaryAccent}>{state}</span>}
      {canIndex && (
        <button type="button" onClick={onIndex} className={`border ${theme.border} px-2 ${theme.accent} hover:opacity-80`}>
          Index
        </button>
      )}
      {local?.phase === 'error' && (
        <span role="alert" className="text-red-400">
          {local.message}
        </span>
      )}
    </li>
  );
}

/** Removal, per catalog row: asked to confirm, sending, or refused. */
type Removal = { phase: 'confirm' } | { phase: 'sending' } | { phase: 'error'; message: string };

function CatalogRow({
  row,
  nowMs,
  removal,
  onAsk,
  onCancel,
  onRemove,
  theme,
}: {
  row: RecordingRow;
  nowMs: number;
  removal: Removal | undefined;
  onAsk: () => void;
  onCancel: () => void;
  onRemove: () => void;
  theme: ThemeConfig;
}) {
  const button = `border ${theme.border} px-2 ${theme.accent} hover:opacity-80`;
  let control: React.ReactNode = null;
  if (row.state === 'deleting') {
    control = null;
  } else if (removal?.phase === 'confirm') {
    control = (
      <span>
        Remove its index and copies? The original file stays.{' '}
        <button type="button" onClick={onRemove} className={button}>
          Yes, remove
        </button>{' '}
        <button type="button" onClick={onCancel} className={button}>
          Keep
        </button>
      </span>
    );
  } else if (removal?.phase === 'sending') {
    control = <span>removing…</span>;
  } else {
    control = (
      <button type="button" onClick={onAsk} className={button}>
        Remove
      </button>
    );
  }
  return (
    <tr data-testid="catalog-row">
      <td className="pr-3" title={row.recordingId}>
        {row.runId.slice(0, 8)} #{row.segment}
      </td>
      <td className="pr-3">{describeRow(row)}</td>
      <td className="pr-3">
        {when(row.firstMs)} – {when(row.lastMs)}
      </td>
      <td className="pr-3">{size(row.bytes)}</td>
      <td className="pr-3" title={when(row.expiresAtMs)}>
        {expiresIn(row.expiresAtMs, nowMs)}
      </td>
      <td>
        {control}
        {removal?.phase === 'error' && (
          <span role="alert" className="ml-2 text-red-400">
            {removal.message}
          </span>
        )}
      </td>
    </tr>
  );
}

export function RecordingsPanel({ theme }: { theme: ThemeConfig }) {
  const files = useSlice('finalizedFiles');
  const [catalog, refresh, answeredAt] = useCatalog();
  const [local, setLocal] = useState<Record<string, Local>>({});
  const [removals, setRemovals] = useState<Record<string, Removal>>({});
  const setRemoval = useCallback((id: string, removal: Removal | undefined) => {
    setRemovals((r) => {
      const next = { ...r };
      if (removal) next[id] = removal;
      else delete next[id];
      return next;
    });
  }, []);

  const rows = catalog.status === 'ready' ? catalog.recordings : [];
  const byId = new Map(rows.map((r) => [r.recordingId, r]));

  const index = useCallback(
    async (file: CaptureFileFinalized, prior: RecordingRow | undefined) => {
      const id = idOf(file);
      const priorImportedAt = prior?.importedAtMs ?? null;
      setLocal((l) => ({ ...l, [id]: { phase: 'sending', priorImportedAt } }));
      const result = await indexRecording(file.runId, file.segment);
      setLocal((l) => ({
        ...l,
        [id]: result.ok ? { phase: 'queued', priorImportedAt } : { phase: 'error', message: result.message },
      }));
      if (result.ok) refresh();
    },
    [refresh],
  );

  const remove = useCallback(
    async (id: string) => {
      setRemoval(id, { phase: 'sending' });
      const result = await removeRecording(id);
      // Accepted: the row shows "removing" from the next catalog answer.
      setRemoval(id, result.ok ? undefined : { phase: 'error', message: result.message });
      if (result.ok) refresh();
    },
    [refresh, setRemoval],
  );

  if (catalog.status === 'off') return null;

  return (
    <details data-testid="recordings-panel" open className={`mx-2 mt-2 border ${theme.border} ${theme.cardBg} px-3 py-2 text-xs font-mono`}>
      <summary className={`cursor-pointer select-none ${theme.accent} uppercase`}>
        Recordings
        {catalog.status === 'ready' && (
          <span className="ml-3 normal-case opacity-70">
            {size(catalog.usedBytes)} of {size(catalog.capBytes)} used
          </span>
        )}
      </summary>
      {catalog.status === 'unavailable' && (
        <p role="status" className="mt-1 opacity-80">
          Catalog unavailable: {catalog.reason}
        </p>
      )}
      <h3 className="mt-2 opacity-70">Finalized this session</h3>
      {files.length === 0 ? (
        <p className="opacity-60">No capture file has been finalized since the page opened.</p>
      ) : (
        <ul>
          {files.map((file) => (
            <FileRow
              key={idOf(file)}
              file={file}
              row={byId.get(idOf(file))}
              local={local[idOf(file)]}
              onIndex={() => void index(file, byId.get(idOf(file)))}
              theme={theme}
            />
          ))}
        </ul>
      )}
      <h3 className="mt-2 opacity-70">Catalog</h3>
      {rows.length === 0 ? (
        <p className="opacity-60">{catalog.status === 'loading' ? 'Loading…' : 'Nothing indexed yet.'}</p>
      ) : (
        <table className="w-full text-left">
          <thead className="opacity-70">
            <tr>
              <th className="pr-3 font-normal">Recording</th>
              <th className="pr-3 font-normal">State</th>
              <th className="pr-3 font-normal">Span</th>
              <th className="pr-3 font-normal">Size</th>
              <th className="pr-3 font-normal">Expires</th>
              <th className="font-normal">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <CatalogRow
                key={row.recordingId}
                row={row}
                nowMs={answeredAt}
                removal={removals[row.recordingId]}
                onAsk={() => setRemoval(row.recordingId, { phase: 'confirm' })}
                onCancel={() => setRemoval(row.recordingId, undefined)}
                onRemove={() => void remove(row.recordingId)}
                theme={theme}
              />
            ))}
          </tbody>
        </table>
      )}
    </details>
  );
}
