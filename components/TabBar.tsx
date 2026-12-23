'use client';
// KAN-422 stage 6: the F1–F8 tab bar, moved from app/page.tsx unchanged.
// Its counts come from the layer (connections, packets, findings, and the
// tracked hosts in the latest endpoint rollup); which tab is open belongs
// to the page.
import { Activity, BarChart2, Globe, Layers, Network, Radio, ShieldAlert, Users } from 'lucide-react';
import type { AppTab, OSILayerNumber, ThemeConfig } from '@/lib/types';
import { useSlice } from '@/lib/datalayer/hooks';

export function TabBar({
  theme,
  activeTab,
  selectedLayerNum,
  onSelect,
}: {
  theme: ThemeConfig;
  activeTab: AppTab;
  selectedLayerNum: OSILayerNumber;
  onSelect: (tab: AppTab) => void;
}) {
  const connections = useSlice('connections');
  const packets = useSlice('packets');
  const findings = useSlice('findings');
  const endpoints = useSlice('endpoints');

  return (
    <nav className={`bg-slate-950 border-b ${theme.border} px-3 py-1.5 flex items-center space-x-1 overflow-x-auto text-xs`}>
      <button
        onClick={() => onSelect('dashboard')}
        data-testid="tab-dashboard"
        className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
          activeTab === 'dashboard'
            ? theme.highlight
            : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
        }`}
      >
        <BarChart2 className="h-3.5 w-3.5" />
        <span>F1: DASHBOARD</span>
      </button>

      <button
        onClick={() => onSelect('layer')}
        className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
          activeTab === 'layer'
            ? theme.highlight
            : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
        }`}
      >
        <Layers className="h-3.5 w-3.5" />
        <span>F2: LAYER {selectedLayerNum} INSPECTOR</span>
      </button>

      <button
        onClick={() => onSelect('connections')}
        data-testid="tab-connections"
        className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
          activeTab === 'connections'
            ? theme.highlight
            : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
        }`}
      >
        <Network className="h-3.5 w-3.5" />
        <span>F3: SOCKETS ({connections.length})</span>
      </button>

      <button
        onClick={() => onSelect('hosts')}
        className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
          activeTab === 'hosts'
            ? theme.highlight
            : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
        }`}
      >
        <Users className="h-3.5 w-3.5" />
        <span>F7: HOSTS ({endpoints.status === 'ready' ? endpoints.bounds.tracked.toLocaleString('en-US') : '–'})</span>
      </button>

      <button
        onClick={() => onSelect('packets')}
        className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
          activeTab === 'packets'
            ? theme.highlight
            : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
        }`}
      >
        <Radio className="h-3.5 w-3.5" />
        <span>F4: LIVE PCAP ({packets.length})</span>
      </button>

      <button
        onClick={() => onSelect('topology')}
        className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
          activeTab === 'topology'
            ? theme.highlight
            : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
        }`}
      >
        <Globe className="h-3.5 w-3.5" />
        <span>F5: TOPOLOGY</span>
      </button>

      <button
        onClick={() => onSelect('findings')}
        className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
          activeTab === 'findings'
            ? theme.highlight
            : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
        }`}
      >
        <ShieldAlert className="h-3.5 w-3.5" />
        <span>F6: FINDINGS ({findings.length})</span>
      </button>

      <button
        onClick={() => onSelect('io')}
        className={`flex items-center space-x-1.5 px-3 py-1.5 rounded transition font-bold ${
          activeTab === 'io'
            ? theme.highlight
            : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
        }`}
        data-testid="tab-io"
      >
        <Activity className="h-3.5 w-3.5" />
        <span>F8: IO GRAPH</span>
      </button>

    </nav>
  );
}
