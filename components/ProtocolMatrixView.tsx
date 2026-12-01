'use client';

import React, { useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  Layers,
} from 'lucide-react';
import { OSILayerInfo, ThemeConfig, OSILayerNumber, ProtocolNode } from '@/lib/types';
import { formatSpeed } from '@/lib/osi-engine';

interface ProtocolMatrixViewProps {
  layers: OSILayerInfo[];
  theme: ThemeConfig;
  onSelectLayer: (num: OSILayerNumber) => void;
  // JAM-13: the measured protocol hierarchy from the agent's
  // protocol_hierarchy_update event. Absent until the first tick arrives.
  hierarchy?: ProtocolNode | null;
}

interface MeasuredShare {
  name: string;
  bytes: number;
  packets: number;
  percent: number;
}

function findChild(node: ProtocolNode | undefined, name: string): ProtocolNode | undefined {
  return node?.children.find((c) => c.name === name);
}

// The tree's fixed root path (Ethernet -> IP) both rollups below start
// from — kept in one place so a future change to that path (e.g. a new
// intermediate layer) can't update one rollup and silently leave the other
// stale.
function getIpNode(hierarchy: ProtocolNode | null | undefined): ProtocolNode | undefined {
  return findChild(findChild(hierarchy ?? undefined, 'Ethernet'), 'IP');
}

// Rolls up the tree's transport-protocol level (TCP/UDP/ICMP/Other) directly
// under IP — this is what Layer 4's card shows measured shares for.
function measuredTransportShares(hierarchy: ProtocolNode | null | undefined): MeasuredShare[] {
  const ip = getIpNode(hierarchy);
  if (!ip || ip.bytes === 0) return [];
  return ip.children
    .map((t) => ({ name: t.name, bytes: t.bytes, packets: t.packets, percent: (t.bytes / ip.bytes) * 100 }))
    .sort((a, b) => b.bytes - a.bytes);
}

// Rolls up the tree's app-protocol level, merged across every transport it
// rode over (Layer 7 doesn't care whether HTTP arrived over TCP) — this is
// what Layer 7's card shows measured shares for. An "Unknown" entry here is
// real, unidentified traffic (JAM-13's acceptance criteria) and is never
// filtered out.
function measuredAppShares(hierarchy: ProtocolNode | null | undefined): MeasuredShare[] {
  const ip = getIpNode(hierarchy);
  if (!ip || ip.bytes === 0) return [];
  const totals = new Map<string, { bytes: number; packets: number }>();
  for (const transport of ip.children) {
    for (const app of transport.children) {
      const existing = totals.get(app.name) ?? { bytes: 0, packets: 0 };
      totals.set(app.name, { bytes: existing.bytes + app.bytes, packets: existing.packets + app.packets });
    }
  }
  return Array.from(totals.entries())
    .map(([name, v]) => ({ name, bytes: v.bytes, packets: v.packets, percent: (v.bytes / ip.bytes) * 100 }))
    .sort((a, b) => b.bytes - a.bytes);
}

const MeasuredShares: React.FC<{ shares: MeasuredShare[] }> = ({ shares }) => {
  if (shares.length === 0) {
    return <span className="text-slate-500 italic">not yet measured</span>;
  }
  return (
    <div className="flex items-center space-x-1.5">
      {shares.map((s) => (
        <span
          key={s.name}
          title={`${s.bytes} bytes, ${s.packets} packets`}
          className="bg-slate-900 text-slate-300 border border-slate-800 px-2 py-0.5 rounded text-[10px] flex items-center space-x-1"
        >
          <span>{s.name}</span>
          <span className="text-slate-500">{s.percent.toFixed(1)}%</span>
        </span>
      ))}
    </div>
  );
};

// Static, illustrative per-layer header overhead (KAN-39). A Record over
// every OSILayerNumber, so a layer without its own entry is a compile error
// rather than silently inheriting another layer's text. Session and
// presentation add no header of their own in the TCP/IP stack.
const HEADER_OVERHEAD: Record<OSILayerNumber, string> = {
  7: '0 Bytes (Raw Data)',
  6: 'None (no separate header in TCP/IP)',
  5: 'None (no separate header in TCP/IP)',
  4: '+20 Bytes (TCP Header)',
  3: '+20 Bytes (IPv4 Header)',
  2: '+14 Bytes (Ethernet II Frame)',
  1: '+8 Bytes (Preamble & SFD)',
};

export const ProtocolMatrixView: React.FC<ProtocolMatrixViewProps> = ({
  layers,
  theme,
  onSelectLayer,
  hierarchy,
}) => {
  const [direction, setDirection] = useState<'ENCAPSULATION' | 'DECAPSULATION'>('ENCAPSULATION');

  const orderedLayers = direction === 'ENCAPSULATION' ? [...layers].reverse() : [...layers];

  return (
    <div className="space-y-4 font-mono text-xs p-3">
      {/* Top Banner Control */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-950 p-3 rounded border border-slate-800">
        <div>
          <h2 className="text-sm font-bold text-slate-100 flex items-center space-x-2">
            <Layers className={`h-4 w-4 ${theme.accent}`} />
            <span>OSI 7-LAYER ENCAPSULATION & DATA FLOW TOPOLOGY</span>
          </h2>
          <p className="text-[11px] text-slate-400">
            Visualizing packet overhead construction from Application Data down to Physical Bits.
          </p>
        </div>

        {/* Direction Toggle */}
        <div className="flex items-center space-x-2 bg-slate-900 p-1 rounded border border-slate-800">
          <button
            onClick={() => setDirection('ENCAPSULATION')}
            className={`flex items-center space-x-1 px-2.5 py-1 rounded text-[11px] font-bold transition ${
              direction === 'ENCAPSULATION'
                ? 'bg-emerald-950 text-emerald-300 border border-emerald-600'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <ArrowDown className="h-3.5 w-3.5" />
            <span>ENCAPSULATION (TX)</span>
          </button>

          <button
            onClick={() => setDirection('DECAPSULATION')}
            className={`flex items-center space-x-1 px-2.5 py-1 rounded text-[11px] font-bold transition ${
              direction === 'DECAPSULATION'
                ? 'bg-sky-950 text-sky-300 border border-sky-600'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <ArrowUp className="h-3.5 w-3.5" />
            <span>DECAPSULATION (RX)</span>
          </button>
        </div>
      </div>

      {/* 7 Layers Interactive Architecture Flow Chart */}
      <div className="space-y-3">
        {orderedLayers.map((layer, index) => {
          return (
            <div
              key={layer.layer}
              data-layer-card
              className={`p-3 rounded border ${theme.border} bg-slate-950/80 hover:bg-slate-900 transition cursor-pointer relative group space-y-2`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center space-x-3">
                  {/* Layer Number Pill */}
                  {/* KAN-38: the pill is the card's button, stretched over the
                      whole card so a click anywhere opens the layer, while the
                      card's measured figures stay readable outside it. */}
                  <button
                    type="button"
                    onClick={() => onSelectLayer(layer.layer)}
                    className={`px-2.5 py-1 rounded text-xs font-bold cursor-pointer after:absolute after:inset-0 after:content-[''] ${layer.badgeBg} ${layer.badgeText}`}
                  >
                    Layer {layer.layer}: {layer.name}
                  </button>

                  {/* PDU Type */}
                  <span className="bg-slate-900 border border-slate-700 px-2 py-0.5 rounded text-[10px] text-slate-300 font-bold">
                    PDU: {layer.pdu}
                  </span>
                </div>

                {/* Measured protocol shares — real counters, not the old
                    static per-layer illustration. Only layers 4 (transport)
                    and 7 (application) have an independent measured
                    breakdown in this tree; other layers show nothing here
                    rather than a static list presented as if it were real. */}
                {layer.layer === 7 && <MeasuredShares shares={measuredAppShares(hierarchy)} />}
                {layer.layer === 4 && <MeasuredShares shares={measuredTransportShares(hierarchy)} />}
              </div>

              {/* Data Flow Indicator / Payload Envelope Box */}
              <div className="p-2 bg-black/60 rounded border border-slate-800/80 flex items-center justify-between text-[11px] text-slate-300">
                <div className="flex items-center space-x-2">
                  <span className="text-slate-500 font-bold">Header Overhead:</span>
                  <span className="text-emerald-400 font-bold" data-testid="header-overhead">
                    {HEADER_OVERHEAD[layer.layer]}
                  </span>
                </div>

                <div className="text-right">
                  <span className="text-slate-400">Current Speed: </span>
                  <span className="font-bold text-slate-200">{formatSpeed(layer.rxSpeed + layer.txSpeed)}</span>
                </div>
              </div>

              {/* Connector Arrow between steps */}
              {index < orderedLayers.length - 1 && (
                <div className="flex justify-center -mb-2 pt-1 opacity-60">
                  {direction === 'ENCAPSULATION' ? (
                    <ArrowDown className="h-4 w-4 text-emerald-400 animate-bounce" />
                  ) : (
                    <ArrowUp className="h-4 w-4 text-sky-400 animate-bounce" />
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
