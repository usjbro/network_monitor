'use client';

// The main page: layout, tab selection and wiring. Live data, capture
// status and controls live in the data layer (lib/datalayer/, KAN-422);
// each tab reads its own slices. What stays here is UI state: the open
// tab, the selected layer, theme, CRT, pause, the install dialog and the
// display filter.
import { useState, useRef, useCallback, useMemo } from 'react';
import type { AppTab, OSILayerNumber, TerminalTheme } from '@/lib/types';
import { THEMES } from '@/lib/osi-engine';
import { initialSignInState } from '@/lib/relay-session';
import type { IoInterval } from '@/lib/io-graph';
import { useDisplayFilter } from '@/lib/use-display-filter';
import { DataLayerProvider } from '@/lib/datalayer/provider';
import { useDataLayer, useSlice, useStaleTimer } from '@/lib/datalayer/hooks';
import { useControl } from '@/lib/datalayer/use-control';
import { useCommands, type CommandUi } from '@/lib/datalayer/use-commands';
import { useSignInSync } from '@/lib/datalayer/use-sign-in';
import { useTcpGraphs } from '@/lib/datalayer/use-tcp-graphs';
import { usePacketNav } from '@/lib/datalayer/use-packet-nav';
import { useFollowStream } from '@/lib/datalayer/use-follow-stream';
import { AppHeader } from '@/components/AppHeader';
import { TabBar } from '@/components/TabBar';
import { StatusBanners } from '@/components/StatusBanners';
import { EnrichmentDisclosure } from '@/components/EnrichmentDisclosure';
import { SignInNotice } from '@/components/SignInNotice';
import { DashboardTab } from '@/components/DashboardTab';
import { LayerTab } from '@/components/LayerTab';
import { ConnectionsTab } from '@/components/ConnectionsTab';
import { HostsTab } from '@/components/HostsTab';
import { PacketsTab } from '@/components/PacketsTab';
import { TopologyTab } from '@/components/TopologyTab';
import { IoTab } from '@/components/IoTab';
import { FindingsTab } from '@/components/FindingsTab';
import type { FindingNavigateTarget } from '@/components/FindingsPanel';
import { InstallModal } from '@/components/InstallModal';
import { CommandLineBar } from '@/components/CommandLineBar';

export default function TerminalApp() {
  return (
    <DataLayerProvider retainAll>
      <TerminalAppInner />
    </DataLayerProvider>
  );
}

function TerminalAppInner() {
  const layer = useDataLayer();
  const control = useControl();
  const [activeTab, setTab] = useState<AppTab>('dashboard');
  // Follow Stream: which connection it shows (lib/datalayer/use-follow-stream.ts).
  const follow = useFollowStream();
  const { close: closeFollow } = follow;
  const setActiveTab = useCallback((tab: AppTab) => {
    if (tab !== 'connections') closeFollow();
    setTab(tab);
  }, [closeFollow]);
  // JAM-18 Task 4 / KAN-130 P7: an IO graph interval or a ladder frame
  // opened in the Packets view (lib/datalayer/use-packet-nav.ts).
  const packetNav = usePacketNav();
  const [selectedLayerNum, setSelectedLayerNum] = useState<OSILayerNumber>(7);
  const [selectedTheme, setSelectedTheme] = useState<TerminalTheme>('sophisticated');
  const [isPaused, setIsPaused] = useState(false);
  const pausePending = useRef(false);
  const [crtEnabled, setCrtEnabled] = useState(false);
  const [isInstallOpen, setIsInstallOpen] = useState(false);
  const agentConnected = useSlice('agentConnected');
  // KAN-105: whether this browser is signed in to a relay that requires it.
  const signInState = useSignInSync();
  // KAN-314: the stale marker on the tables.
  useStaleTimer();
  const { displayFilter, displayFilterError, applyDisplayFilter, clearDisplayFilter } = useDisplayFilter();

  // KAN-129: the TCP graphs panel for one flow, polled from
  // /api/tcp-samples while it is open and the capture is live.
  // Polled only while it is on screen: the panel lives in the Sockets tab.
  const tcpGraphsLive = agentConnected && !isPaused && activeTab === 'connections';
  const tcpGraphs = useTcpGraphs(tcpGraphsLive);
  // KAN-130 spec D4 / plan P7: a linked ladder arrow opens its frame in the
  // Packets view. The lookup is repeated at click time.
  const openLadderFrame = (packetId: string): string | null => {
    const refusal = packetNav.openFrame(packetId, displayFilter?.predicate);
    if (refusal === null) setActiveTab('packets');
    return refusal;
  };
  // JAM-18 Task 4: open one series' interval in the Packets view.
  const openIoDrill = (seriesId: string, interval: IoInterval, startMs: number) => {
    if (packetNav.openDrill(seriesId, interval, startMs)) setActiveTab('packets');
  };

  // Reset (header button and `reset`): empties the live buffers and closes
  // Follow Stream.
  const reset = useCallback(() => {
    layer.clearLiveBuffers();
    closeFollow();
  }, [layer, closeFollow]);
  const selectLayer = (num: OSILayerNumber) => {
    setSelectedLayerNum(num);
    setActiveTab('layer');
  };

  const commandUi = useMemo<CommandUi>(() => ({
    setActiveTab,
    selectLayer: setSelectedLayerNum,
    setTheme: setSelectedTheme,
    openInstall: () => setIsInstallOpen(true),
    reset,
    applyDisplayFilter,
    clearDisplayFilter,
  }), [setActiveTab, reset, applyDisplayFilter, clearDisplayFilter]);
  const handleExecuteCommand = useCommands(commandUi);

  const themeConfig = THEMES[selectedTheme];

  return (
    <div className={`min-h-screen ${themeConfig.bg} ${themeConfig.text} font-mono flex flex-col justify-between overflow-x-hidden relative select-none transition-colors duration-300`}>
      <SignInNotice state={signInState} />

      <StatusBanners />

      <EnrichmentDisclosure />

      {/* CRT Scanline Overlay Effect */}
      {crtEnabled && <div className="pointer-events-none fixed inset-0 z-50 crt-scanlines opacity-40"></div>}

      <div className="flex-1 flex flex-col">
        {/* Header Navigation Bar */}
        <AppHeader
          theme={themeConfig}
          onSelectTheme={setSelectedTheme}
          isPaused={isPaused}
          onTogglePause={async () => {
            if (pausePending.current) return;
            pausePending.current = true;
            try {
              const next = !isPaused;
              if (await control.sendPauseResume(next ? 'pause' : 'resume')) setIsPaused(next);
            } finally {
              pausePending.current = false;
            }
          }}
          onReset={reset}
          crtEnabled={crtEnabled}
          onToggleCrt={() => setCrtEnabled(!crtEnabled)}
          onOpenInstall={() => setIsInstallOpen(true)}
        />

        {/* View Navigation Tabs Bar (F1-F8) */}
        <TabBar theme={themeConfig} activeTab={activeTab} selectedLayerNum={selectedLayerNum} onSelect={setActiveTab} />

        {/* Active View Container */}
        <main className="flex-1 max-w-7xl w-full mx-auto">
          {activeTab === 'dashboard' && <DashboardTab theme={themeConfig} onSelectLayer={selectLayer} />}

          {activeTab === 'layer' && (
            <LayerTab
              theme={themeConfig}
              selectedLayerNum={selectedLayerNum}
              onBack={() => setActiveTab('dashboard')}
              onSelectLayer={(num) => setSelectedLayerNum(num)}
            />
          )}

          {activeTab === 'connections' && (
            <ConnectionsTab
              theme={themeConfig}
              displayFilter={displayFilter}
              tcpGraphs={tcpGraphs}
              follow={follow}
              onOpenFrame={openLadderFrame}
            />
          )}

          {activeTab === 'hosts' && <HostsTab theme={themeConfig} />}

          {activeTab === 'packets' && <PacketsTab theme={themeConfig} displayFilter={displayFilter} nav={packetNav} />}

          {activeTab === 'topology' && <TopologyTab theme={themeConfig} onSelectLayer={selectLayer} />}

          {activeTab === 'io' && <IoTab theme={themeConfig} onDrill={openIoDrill} />}

          {activeTab === 'findings' && (
            <FindingsTab
              theme={themeConfig}
              onNavigate={(target: FindingNavigateTarget) => {
                setActiveTab(target.kind === 'frame' ? 'packets' : 'connections');
              }}
            />
          )}
        </main>
      </div>

      {/* macOS Terminal & App Installer Modal */}
      <InstallModal
        isOpen={isInstallOpen}
        onClose={() => setIsInstallOpen(false)}
        theme={themeConfig}
        // Whether the relay requires sign-in, as far as this page has seen:
        // any state but unknown/not-required means it does. A stored token
        // counts too (read when the dialog opens, not during the server render).
        relayTokenRequired={
          isInstallOpen &&
          (['signed-in', 'signed-out', 'link-invalid', 'sign-in-failed'].includes(signInState) ||
            (signInState === 'unknown' && initialSignInState() === 'signed-in'))
        }
      />

      {/* Interactive Bottom CLI Command Bar */}
      <CommandLineBar theme={themeConfig} onExecuteCommand={handleExecuteCommand} displayFilterError={displayFilterError} />
    </div>
  );
}
