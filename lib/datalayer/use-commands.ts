'use client';
// KAN-422 stage 6: the command bar handler, moved out of app/page.tsx. It
// parses one command line (lib/command-bar.ts), then runs it through the
// control senders, the layer and enrichment, or hands it to the page for
// what is UI state (tab, layer, theme, install dialog, display filter,
// Reset). Unknown commands do nothing, as before.
import { useCallback } from 'react';
import { parseCommand } from '@/lib/command-bar';
import type { AppTab, OSILayerNumber, TerminalTheme } from '@/lib/types';
import { useDataLayer } from './hooks';
import { useControl } from './use-control';

export interface CommandUi {
  setActiveTab(tab: AppTab): void;
  selectLayer(num: OSILayerNumber): void;
  setTheme(theme: TerminalTheme): void;
  openInstall(): void;
  reset(): void;
  applyDisplayFilter(expression: string): void;
  clearDisplayFilter(): void;
}

export function useCommands(ui: CommandUi): (cmdStr: string) => void {
  const layer = useDataLayer();
  const control = useControl();

  return useCallback(
    (cmdStr: string) => {
      const cmd = parseCommand(cmdStr);
      if (!cmd) return;
      // The async control senders report their own failures in the banner.
      switch (cmd.kind) {
        case 'tab':
          ui.setActiveTab(cmd.tab);
          break;
        case 'layer':
          ui.selectLayer(cmd.num);
          ui.setActiveTab('layer');
          break;
        case 'theme':
          ui.setTheme(cmd.theme);
          break;
        // The command form doesn't change the header's paused state; only
        // the header toggle does (as before).
        case 'pause':
        case 'resume':
          void control.sendPauseResume(cmd.kind);
          break;
        case 'reset':
          ui.reset();
          break;
        case 'geoip':
          void control.sendGeoIp(cmd.action);
          break;
        case 'install':
          ui.openInstall();
          break;
        case 'enrich':
          // Through the controller, not useEnrichment, so the command bar
          // doesn't subscribe to lookup state.
          void layer.enrichment.control(cmd.action);
          break;
        case 'display':
          ui.applyDisplayFilter(cmd.expression);
          break;
        case 'display-clear':
          ui.clearDisplayFilter();
          break;
        case 'capture-filter':
          control.sendCaptureFilter(cmd.filter);
          break;
        case 'snaplen':
          control.sendSnaplen(cmd.bytes);
          break;
        case 'iface-list':
          control.sendListInterfaces();
          break;
        case 'iface':
          control.sendSetInterface(cmd.name);
          break;
        case 'capture-stop':
          control.sendStopCaptureFile();
          break;
        case 'capture-start':
          control.sendStartCaptureFile(cmd.path, cmd.ring, cmd.autostop);
          break;
        case 'buffer': {
          // The layer truncates what is already held at once (packets and
          // decrypted; connections is a display limit only, KAN-314) and
          // never keeps more than BUFFER_CEILING (KAN-422).
          const { applied, clamped } = layer.setBufferLimit(cmd.target, cmd.n);
          if (clamped) layer.setControlError(`buffer ${cmd.target}: limited to ${applied.toLocaleString('en-US')}.`);
          break;
        }
      }
    },
    [layer, control, ui],
  );
}
