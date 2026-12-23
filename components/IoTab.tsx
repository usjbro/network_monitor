'use client';
// KAN-422 stage 5: the IO graph tab (JAM-18). Reads the bucket history
// (once-per-frame version), the shared series set and the connection state
// from the data layer. Opening an interval in Packets switches tabs, which
// is the page's business, so it goes back through onDrill.
import type { ThemeConfig } from '@/lib/types';
import type { IoInterval } from '@/lib/io-graph';
import { relayFetch } from '@/lib/relay-session';
import { useSlice } from '@/lib/datalayer/hooks';
import { IoGraphView, type SetIoSeriesMessage } from './IoGraphView';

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

export function IoTab({
  theme,
  onDrill,
}: {
  theme: ThemeConfig;
  onDrill: (seriesId: string, interval: IoInterval, startMs: number) => void;
}) {
  const status = useSlice('ioStatus');
  const { history, version } = useSlice('io');
  const connected = useSlice('agentConnected');

  return (
    <IoGraphView
      history={history}
      version={version}
      status={status}
      connected={connected}
      theme={theme}
      onSend={sendIoSeries}
      onDrill={onDrill}
    />
  );
}
