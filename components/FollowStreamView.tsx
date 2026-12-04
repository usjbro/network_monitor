import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createFollowStreamSession, FollowStreamHttpError } from '@/lib/follow-stream-client';
import {
  buildFollowRows, FOLLOW_STATUS_LABELS, FOLLOW_STOP_REASON_LABELS, renderHexRows,
} from '@/lib/stream-render';
import type { FollowRow } from '@/lib/stream-render';
import type { FollowAccumulation, FollowDirectionAccumulation, NetworkConnection } from '@/lib/types';
import { relayFetch } from '@/lib/relay-session';

type Direction = 'c2s' | 's2c';

const DIRECTIONS = ['c2s', 's2c'] as const;
const DIRECTION_STYLES = {
  c2s: { key: 'clientToServer', arrow: '→', color: 'text-sky-300', filename: 'stream-1.bin' },
  s2c: { key: 'serverToClient', arrow: '←', color: 'text-orange-300', filename: 'stream-2.bin' },
} as const;
const BUTTON = 'rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-slate-200 enabled:hover:border-slate-400 disabled:opacity-45';
const WRAP = { overflowWrap: 'anywhere' } as const;

function endpoint(addr: string, port: number): string {
  const host = addr.includes(':') && !addr.startsWith('[') ? `[${addr}]` : addr;
  return `${host}:${port}`;
}

function endpoints(connection: NetworkConnection, clientIsLocal: boolean | null) {
  const local = endpoint(connection.localAddr, connection.localPort);
  const remote = endpoint(connection.remoteAddr, connection.remotePort);
  if (clientIsLocal === null) return [`Local ${local}`, `Remote ${remote}`];
  return clientIsLocal ? [`Client ${local}`, `Server ${remote}`] : [`Client ${remote}`, `Server ${local}`];
}

function canRead(direction: FollowDirectionAccumulation): boolean {
  return direction.classification === 'cleartext' || (direction.classification === 'tls' && direction.tlsFrom !== null);
}

function downloadable(view: FollowAccumulation | null): Direction[] {
  if (!view?.found || !view.enabled || !view.generation || view.busy || view.unavailable || view.turnsNext !== null ||
    view.turns.some((turn) => turn.dir === 'unknown') ||
    view.lastTurn?.dir === 'unknown' ||
    DIRECTIONS.some((dir) => view.directions[DIRECTION_STYLES[dir].key].classification === 'unknown')) {
    return [];
  }
  return DIRECTIONS.filter((dir) => {
    const direction = view.directions[DIRECTION_STYLES[dir].key];
    return canRead(direction) && direction.bytes.length > 0;
  });
}

function saveDirection(bytes: Uint8Array, dir: Direction) {
  const blob = new Blob([new Uint8Array(bytes)], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = DIRECTION_STYLES[dir].filename;
  link.hidden = true;
  try {
    document.body.append(link);
    link.click();
  } finally {
    link.remove();
    // Let the browser start reading the Blob before releasing the URL.
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}

function rowBytes(row: Exclude<FollowRow, { kind: 'status' | 'gap' }>, view: FollowAccumulation): string {
  const direction = view.directions[DIRECTION_STYLES[row.dir].key];
  const bytes = direction.bytes.subarray(row.offset, row.offset + row.length);
  return renderHexRows(bytes, row.offset)
    .map(({ offset, hex, ascii }) => `${offset.toString(16).padStart(8, '0')}  ${hex}  ${ascii}`)
    .join('\n');
}

function DirectionLabel({ dir, labels }: { dir: Direction; labels: string[] }) {
  return (
    <span className={DIRECTION_STYLES[dir].color} style={WRAP}>
      <span aria-hidden="true">{DIRECTION_STYLES[dir].arrow}</span>
      {' '}<span>{labels[dir === 'c2s' ? 0 : 1]}</span>
      {' to '}<span>{labels[dir === 'c2s' ? 1 : 0]}</span>
    </span>
  );
}

function ConversationRow({ row, view, hex, labels }: {
  row: Exclude<FollowRow, { kind: 'status' }>;
  view: FollowAccumulation;
  hex: boolean;
  labels: string[];
}) {
  let text = row.text;
  if (hex && row.kind !== 'gap') text = rowBytes(row, view);
  return (
    <div className="min-w-0 border-t border-slate-800 py-1.5">
      <div className="mb-0.5 text-[10px]"><DirectionLabel dir={row.dir} labels={labels} /></div>
      <span
        className={`whitespace-pre-wrap ${row.kind === 'mask' ? 'rounded bg-amber-950 text-amber-200'
          : row.kind === 'gap' ? 'text-amber-300' : DIRECTION_STYLES[row.dir].color}`}
        style={WRAP}
        title={row.kind === 'mask' ? `Masked range (${row.reason})` : undefined}
      >
        {text}
      </span>
    </div>
  );
}

interface FollowStreamViewProps {
  connection: NetworkConnection;
  onClose: () => void;
}

type ViewState = { view: FollowAccumulation | null; status?: 'loading' | FollowStreamHttpError['reason'] };

export function FollowStreamView(props: FollowStreamViewProps) {
  return <SelectedFollowStream key={props.connection.id} {...props} />;
}

function SelectedFollowStream({ connection, onClose }: FollowStreamViewProps) {
  // KAN-105: relayFetch sends the session token when one is stored.
  const [session] = useState(() => createFollowStreamSession(relayFetch));
  const [state, setState] = useState<ViewState>({ view: null, status: 'loading' });
  const [hex, setHex] = useState(false);
  const [saveOpen, setSaveOpen] = useState(false);
  const [selection, setSelection] = useState<Direction>('c2s');
  const requestEpoch = useRef(0);
  const inFlight = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    if (inFlight.current) return;
    const controller = new AbortController();
    const epoch = ++requestEpoch.current;
    inFlight.current = controller;
    setSaveOpen(false);
    setState({ view: null, status: 'loading' });
    try {
      const view = await session.load({ connectionId: connection.id, c2s: { offset: 0 }, s2c: { offset: 0 } }, controller.signal);
      if (requestEpoch.current === epoch) setState({ view });
    } catch (error) {
      if (requestEpoch.current === epoch && !controller.signal.aborted) {
        const status = error instanceof FollowStreamHttpError ? error.reason : 'unavailable';
        setState({ view: null, status });
      }
    } finally {
      if (requestEpoch.current === epoch) inFlight.current = null;
    }
  }, [connection.id, session]);

  const cancel = useCallback(() => {
    requestEpoch.current++;
    inFlight.current?.abort();
    inFlight.current = null;
    session.reset();
  }, [session]);

  useEffect(() => {
    let active = true;
    // The parent mounts this view from its explicit Follow Stream action.
    // Deferring to a microtask also skips React's discarded Strict Mode mount.
    queueMicrotask(() => { if (active) void load(); });
    return () => {
      active = false;
      cancel();
    };
  }, [cancel, load]);

  const { view, status } = state;
  const rows = useMemo(() => view ? buildFollowRows({ ...view, stale: false }) : [], [view]);
  const labels = endpoints(connection, view?.clientIsLocal ?? null);
  const directions = downloadable(view);
  const selectedDir = directions.includes(selection) ? selection : directions[0];
  const isLoading = status === 'loading';
  const tls = rows.some((row) => row.kind === 'status' && (row.status === 'encrypted' || row.status === 'switched_to_tls'));
  const cleartext = Boolean(view?.found && !view.busy && DIRECTIONS.some((dir) => canRead(view.directions[DIRECTION_STYLES[dir].key])));

  function save() {
    if (!view || !selectedDir || inFlight.current) return;
    saveDirection(view.directions[DIRECTION_STYLES[selectedDir].key].bytes, selectedDir);
  }

  return (
    <section aria-label="Follow Stream" data-testid="follow-stream" className="m-3 min-w-0 rounded border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-300">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-bold text-slate-100">Follow Stream</h2>
        <div className="flex flex-wrap gap-1.5">
          <button type="button" className={BUTTON} aria-pressed={!hex} onClick={() => setHex(false)}>Text</button>
          <button type="button" className={BUTTON} aria-pressed={hex} onClick={() => setHex(true)}>Hex</button>
          <button type="button" className={BUTTON} disabled={!selectedDir} aria-expanded={saveOpen} onClick={() => setSaveOpen(!saveOpen)}>Save</button>
          <button type="button" className={BUTTON} disabled={isLoading || view?.enabled === false} onClick={() => void load()}>Load more</button>
          <button type="button" className={BUTTON} onClick={onClose}>Close</button>
        </div>
      </header>

      <div role="status" className="mt-2 space-y-1 border-b border-slate-800 pb-2 text-slate-300">
        {isLoading && <div>Loading Follow Stream…</div>}
        {(status === 'busy' || status === 'unavailable') && <div>{FOLLOW_STATUS_LABELS[status]}</div>}
        {status === 'relay_port_mismatch' && <div>{FOLLOW_STATUS_LABELS.unavailable} · <span>relay port mismatch</span></div>}
        {view?.stale && <div>{FOLLOW_STATUS_LABELS.restarted}</div>}
        {rows.map((row, i) => row.kind === 'status' && (
          <div key={i} className="flex flex-wrap gap-x-2">
            <span>{row.label}</span>
            {row.stopReason && <span>{FOLLOW_STOP_REASON_LABELS[row.stopReason]}</span>}
            {row.dir && <DirectionLabel dir={row.dir} labels={labels} />}
            {row.detail && <span>{row.detail}</span>}
          </div>
        ))}
        {view?.enabled === false && <p>Start the capture agent with <code>FOLLOW_STREAM=1</code> to enable Follow Stream.</p>}
        {tls && <p>For opt-in TLS decryption with <code>bin/osi-inspect.js</code>, see decrypted content in Live PCAP.</p>}
        {cleartext && <p>content is shown as captured; only credential header lines are masked</p>}
      </div>

      {saveOpen && selectedDir && (
        <div className="mt-2 space-y-2 rounded border border-amber-800 p-2">
          <p>Gaps or partial data may be present. The file contains only the fetched, masked bytes in order. Missing bytes are omitted.</p>
          <div className="flex flex-wrap items-center gap-2">
            <label>
              Direction{' '}
              <select
                className={BUTTON}
                value={selectedDir}
                onChange={(event) => setSelection(event.target.value === 's2c' ? 's2c' : 'c2s')}
              >
                {directions.map((dir) => <option key={dir} value={dir}>{dir === 'c2s' ? `→ ${labels[0]}` : `← ${labels[1]}`}</option>)}
              </select>
            </label>
            <button type="button" className={BUTTON} onClick={save}>Download</button>
          </div>
        </div>
      )}

      {view && (
        <div className="mt-2 max-h-[65vh] overflow-y-auto">
          {rows.map((row, i) => row.kind !== 'status' && (
            <ConversationRow key={i} row={row} view={view} hex={hex} labels={labels} />
          ))}
        </div>
      )}
    </section>
  );
}
