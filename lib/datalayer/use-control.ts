'use client';
// KAN-422 stage 6: the page's control senders, moved unchanged. Each posts
// one control message through the relay and reports a failed or refused
// request in the control-error banner, naming the control and clearing
// only that control's earlier failure (KAN-290). The agent still
// validates every message and reports its own rejections as events.
import { relayFetch } from '@/lib/relay-session';
import type { SetIoSeriesMessage } from '@/lib/io-graph';
import type { DataLayer } from './store';
import { useDataLayer } from './hooks';
import type { CaptureOption } from '@/lib/command-bar';

export type { CaptureOption };

export interface Control {
  sendPauseResume(type: 'pause' | 'resume'): Promise<boolean>;
  sendGeoIp(action: 'enable' | 'disable' | 'clear'): Promise<void>;
  postControl(label: string, message: Record<string, unknown>): Promise<void>;
  sendCaptureFilter(filter: string): void;
  sendSnaplen(bytes: number): void;
  sendStartCaptureFile(path: string, ring?: CaptureOption, autostop?: CaptureOption): void;
  sendStopCaptureFile(): void;
  sendListInterfaces(): void;
  sendSetInterface(name: string): void;
}

// JAM-18: replaces the agent's shared IO graph series set. The route
// validates and forwards; the agent's answer arrives as io_series_status.
export async function sendIoSeries(message: SetIoSeriesMessage): Promise<boolean> {
  try {
    const res = await relayFetch('/api/control', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(message),
    });
    return res.ok;
  } catch {
    return false;
  }
}

function createControl(layer: DataLayer): Control {
  const setControlError = (message: string | null) => layer.setControlError(message);
  // Per control label: a slower earlier request must not report over a
  // later one.
  const controlSeq = new Map<string, number>();

  // Sends a pause/resume control message to the capture agent via the relay.
  const sendPauseResume = async (type: 'pause' | 'resume') => {
    layer.clearOwnControlError('Capture control');
    try {
      const res = await relayFetch('/api/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type }),
      });
      if (!res.ok) {
        setControlError(`Capture control request failed (HTTP ${res.status}).`);
        return false;
      }
      return true;
    } catch {
      setControlError('Capture control request failed.');
      return false;
    }
  };

  // GeoIP mode is opt-in and runtime-only (never persisted) — see
  // lib/geoip.ts and docs/geoip-protocol.md.
  const sendGeoIp = async (action: 'enable' | 'disable' | 'clear') => {
    layer.clearOwnControlError('GeoIP control');
    try {
      const res = await relayFetch('/api/geoip/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action }),
      });
      if (!res.ok) setControlError(`GeoIP control request failed (HTTP ${res.status}).`);
    } catch {
      setControlError('GeoIP control request failed.');
    }
  };

  const postControl = async (label: string, message: Record<string, unknown>) => {
    layer.clearOwnControlError(label);
    const seq = (controlSeq.get(label) ?? 0) + 1;
    controlSeq.set(label, seq);
    const isLatest = () => controlSeq.get(label) === seq;
    try {
      const res = await relayFetch('/api/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(message),
      });
      if (!res.ok && isLatest()) setControlError(`${label} request failed (HTTP ${res.status}).`);
    } catch {
      if (isLatest()) setControlError(`${label} request failed.`);
    }
  };

  return {
    sendPauseResume,
    sendGeoIp,
    postControl,
    // Capture-time controls (issue #68) — the same /api/control route as
    // pause/resume.
    sendCaptureFilter: (filter) => void postControl('Capture filter', { type: 'set_capture_filter', filter }),
    sendSnaplen: (bytes) => void postControl('Snaplen', { type: 'set_snaplen', bytes }),
    // Capture-to-file (epic #55/JAM-132, ring rotation JAM-5). The agent is
    // the authoritative validator and reports a rejection via
    // capture_file_error. A new explicit attempt supersedes the previous
    // rejection; if it is also rejected, the agent sends a fresh error.
    sendStartCaptureFile: (path, ring, autostop) => {
      layer.slice('captureFileError').set(null);
      void postControl('Capture file start', { type: 'start_capture_file', path, ring, autostop });
    },
    sendStopCaptureFile: () => void postControl('Capture file stop', { type: 'stop_capture_file' }),
    // Interface selection (issue #69). Listing is on demand only (the
    // header picker or `iface list`), never fetched automatically.
    sendListInterfaces: () => void postControl('Interface list', { type: 'list_interfaces' }),
    sendSetInterface: (name) => void postControl('Interface switch', { type: 'set_interface', name }),
  };
}

// One set of senders per data layer, so every caller (header, command
// bar, page) shares the per-control sequence numbers.
const controls = new WeakMap<DataLayer, Control>();

/** The control senders of this data layer: the same object for every caller and render. */
export function useControl(): Control {
  const layer = useDataLayer();
  let control = controls.get(layer);
  if (!control) {
    control = createControl(layer);
    controls.set(layer, control);
  }
  return control;
}
