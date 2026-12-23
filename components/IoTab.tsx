'use client';
// KAN-422 stage 5: the IO graph tab (JAM-18). Reads the bucket history
// (once-per-frame version), the shared series set and the connection state
// from the data layer. Opening an interval in Packets switches tabs, which
// is the page's business, so it goes back through onDrill.
import type { ThemeConfig } from '@/lib/types';
import type { IoInterval } from '@/lib/io-graph';
import { useSlice } from '@/lib/datalayer/hooks';
import { sendIoSeries } from '@/lib/datalayer/use-control';
import { IoGraphView } from './IoGraphView';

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
