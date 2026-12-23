'use client';
// KAN-422 stage 6: the header bar with its data from the layer: system
// stats (issue #64), capture config (issue #68), capture file status
// (JAM-132) and the interface list (issue #69), whose list and switch
// requests go through useControl. Theme, pause, Reset, CRT and the install
// dialog are the page's.
import type { TerminalTheme, ThemeConfig } from '@/lib/types';
import { useSlice } from '@/lib/datalayer/hooks';
import { useControl } from '@/lib/datalayer/use-control';
import { HeaderBar } from './HeaderBar';

export function AppHeader(props: {
  theme: ThemeConfig;
  onSelectTheme: (theme: TerminalTheme) => void;
  isPaused: boolean;
  onTogglePause: () => void;
  onReset: () => void;
  crtEnabled: boolean;
  onToggleCrt: () => void;
  onOpenInstall: () => void;
}) {
  const stats = useSlice('stats');
  const captureConfig = useSlice('captureConfig');
  const captureFileStatus = useSlice('captureFileStatus');
  const availableInterfaces = useSlice('availableInterfaces');
  const { sendListInterfaces, sendSetInterface } = useControl();

  return (
    <HeaderBar
      stats={stats}
      captureConfig={captureConfig}
      captureFileStatus={captureFileStatus}
      availableInterfaces={availableInterfaces}
      onListInterfaces={sendListInterfaces}
      onSelectInterface={sendSetInterface}
      {...props}
    />
  );
}
