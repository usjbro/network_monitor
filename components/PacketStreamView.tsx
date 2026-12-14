'use client';

import React, { useEffect, useRef, useState } from 'react';
import {
  Code,
  Download,
  Pause,
  Play,
  Search,
  Trash2,
} from 'lucide-react';
import type { DecryptedPayloadSegment, Finding, PacketFrame, ThemeConfig, WireField } from '@/lib/types';
import { SEVERITY_CLASS } from '@/components/FindingsPanel';
import { FieldTree } from '@/components/FieldTree';
import { mostSpecificFieldAtOffset } from '@/lib/field-tree';
import { isActivationKey, itemData, moveRovingFocus } from '@/lib/keyboard-activate';
import { lookupMacVendor } from '@/lib/mac-vendor';
import { useProtocolNames } from '@/components/ProtocolNamesContext';
// Only packetsToJson is imported here. decryptedSegments is deliberately
// never passed to it — see lib/export.ts's header and
// lib/__tests__/decrypted-export-exclusion.test.ts.
import { downloadBlob, packetsToJson } from '@/lib/export';
import type { CompiledDisplayFilter } from '@/lib/display-filter';
import { answeredBy, formatServiceTime, responseLinkOf } from '@/lib/service-time';
import { describeDrill, type DrillInfo } from '@/lib/io-graph';

/** An IO graph click-through (JAM-18 Task 4): the agent's counts for the interval. */
export interface DrillHeader {
  info: DrillInfo;
  /** The series filter source, as shown in the header. */
  filter: string;
  /**
   * Set when the series filter does not compile in the browser's evaluator
   * (the agent's accepted it). The view then lists every packet in the time
   * range and says the filter was not applied, rather than counting k
   * against a filter it could not evaluate.
   */
  filterError?: string;
  /** For tests: the time zone the interval bounds are shown in. */
  timeZone?: string;
}

interface PacketStreamViewProps {
  packets: PacketFrame[];
  theme: ThemeConfig;
  onClearPackets: () => void;
  // Tier B (opt-in decrypted TLS content) — optional so this component
  // stays backward compatible with call sites that never pass it.
  decryptedSegments?: DecryptedPayloadSegment[];
  // The "showing N of M observed" horizon (JAM-6/GitHub #73): every packet
  // the agent has reported this session, from capture_stats' `received`.
  // Optional — omitted (or before the first capture_stats tick) the view
  // says nothing about a horizon rather than claiming one it can't
  // substantiate.
  totalObserved?: number;
  // The current client-side retention cap (`buffer packets <n>`), shown so
  // the horizon text explains WHY only N are listed.
  bufferLimit?: number;
  displayFilter?: CompiledDisplayFilter;
  displayFilterExpression?: string;
  // Expert Info (JAM-12) row markers — optional so this component stays
  // backward compatible with call sites that never pass findings.
  findings?: Finding[];
  // IO graph click-through (JAM-18 Task 4). A UI constraint next to the
  // display filter, not filter grammar: only packets whose timestamp is in
  // [fromMs, toMs) are listed. Optional, so existing call sites are unchanged.
  timeRange?: { fromMs: number; toMs: number };
  // The agent's counts for that interval; the header compares them with the
  // packets actually buffered (k), computed here on every render.
  drillHeader?: DrillHeader;
  onClearDrill?: () => void;
  // KAN-130 plan P7: select and inspect this frame, clearing this view's own
  // search, layer filter and freeze so it is listed. onFocusHandled is
  // called once per id, whether or not the frame is still buffered.
  focusPacketId?: string;
  onFocusHandled?: () => void;
}

function HexPane({ packetId, hexDump, fields, activePath, selectedPath, hoveredByte, onHoverByte, onSelectField, testId }: {
  packetId: string;
  hexDump: string;
  fields: WireField[];
  // The byte range to visually highlight — hover-or-selected, so previewing
  // a tree row's bytes on hover doesn't require actually selecting it.
  activePath: string | null;
  // The true click-selection only, independent of any hover preview. A
  // byte click's toggle-off must compare against this, not `activePath` —
  // otherwise a tree row left hovered (mouse resting there right up until
  // the click, which a real browser reports via mouseenter/leave but a
  // fast synthetic click might not) makes activePath equal the clicked
  // field's path even when nothing is actually selected yet, so the first
  // click would toggle off a selection that was never made.
  selectedPath: string | null;
  hoveredByte: number | null;
  onHoverByte: (index: number | null) => void;
  onSelectField: (path: string | null) => void;
  testId: string;
}) {
  const selected = fields.find((field) => field.path === activePath);
  // The payload dump is capped by the agent at 64 bytes; rendering only
  // available bytes naturally clips a field whose range continues beyond it.
  const bytes = hexDump.trim() ? hexDump.trim().split(/\s+/) : [];
  // Each byte's field, for its name and its button role (at most a few
  // hundred bytes against a few dozen fields, so cheap enough per render).
  const byteFields = bytes.map((_, index) => mostSpecificFieldAtOffset(fields, index));
  // Bytes -> field (JAM-11): a byte resolves to one deterministic field even
  // when siblings share it (see mostSpecificFieldAtOffset), and selecting
  // it again toggles it off, as in the field tree. A byte no field covers
  // (e.g. raw payload past the decoded portion) is a no-op — it must not
  // clear an unrelated field still selected elsewhere in this pane.
  const selectByte = (index: number) => {
    const field = byteFields[index];
    if (!field) return;
    onSelectField(field.path === selectedPath ? null : field.path);
  };
  // KAN-38: one Tab stop per pane: the selected field's first byte (never
  // the hovered one), else the byte last focused, else the first byte a
  // field covers. Only covered bytes are buttons; a byte no field covers
  // does nothing when pressed, so it isn't one. Left/Right/Home/End move
  // between buttons; Enter or Space selects. The focused byte starts afresh
  // for each packet.
  const [focusedByte, setFocusedByte] = useState<number | null>(null);
  const [focusPacket, setFocusPacket] = useState(packetId);
  if (packetId !== focusPacket) {
    setFocusPacket(packetId);
    setFocusedByte(null);
  }
  const selectedField = fields.find((field) => field.path === selectedPath);
  const tabStop = selectedField && selectedField.offset < bytes.length ? selectedField.offset
    : focusedByte !== null && focusedByte < bytes.length ? focusedByte : byteFields.findIndex(Boolean);
  const byteOf = (event: React.SyntheticEvent) => {
    const index = itemData(event, '[data-byte-index]', 'byteIndex');
    return index === undefined ? null : Number(index);
  };
  const onKeyDown = (event: React.KeyboardEvent<HTMLPreElement>) => {
    if (moveRovingFocus(event, '[data-byte-index][role="button"]', { prev: 'ArrowLeft', next: 'ArrowRight' })) return;
    const index = byteOf(event);
    if (index !== null && isActivationKey(event)) {
      event.preventDefault();
      selectByte(index);
    }
  };
  return (
    // No `select-all` here (JAM-11): now that individual bytes are
    // clickable, a pane-wide `user-select: all` makes a plain click drag-
    // select the entire dump as native browser text, visually burying the
    // per-field highlight under a selection overlay. Whole-dump copying
    // has its own explicit "COPY HEX" button; per-field copying has its
    // own button in the field tree.
    <pre data-testid={testId} onKeyDown={onKeyDown} onFocus={(event) => setFocusedByte(byteOf(event))} className="p-2 bg-black text-emerald-400 text-[10px] rounded border border-slate-800 leading-tight overflow-x-auto">
      {bytes.map((byte, index) => {
        const inSelectedRange = selected && index >= selected.offset && index < selected.offset + selected.len;
        const highlighted = inSelectedRange || hoveredByte === index;
        const field = byteFields[index];
        const text = `${byte}${index < bytes.length - 1 ? ' ' : ''}`;
        const highlightClass = highlighted ? 'bg-emerald-500/40 text-emerald-200 rounded-sm' : '';
        // A byte no field covers is plain text: pressing it would do nothing.
        if (!field) {
          return (
            <span key={index} data-byte-index={index} className={highlightClass}
              onMouseEnter={() => onHoverByte(index)} onMouseLeave={() => onHoverByte(null)}
            >{text}</span>
          );
        }
        return (
          <span key={index} data-byte-index={index}
            role="button" tabIndex={index === tabStop ? 0 : -1}
            aria-label={`Byte ${index}: ${byte}, ${field.label}`}
            // Pressed exactly when pressing it would deselect: its own field
            // is the selected one (a selected group highlights more bytes
            // than this, but pressing one of them selects its own field).
            aria-pressed={field.path === selectedPath}
            onMouseEnter={() => onHoverByte(index)} onMouseLeave={() => onHoverByte(null)}
            // preventDefault on mousedown stops an incidental native
            // drag-selection from a fast click without blocking the click
            // event itself.
            onMouseDown={(event) => event.preventDefault()}
            onClick={() => selectByte(index)}
            className={`cursor-pointer ${highlightClass}`}
          >{text}</span>
        );
      })}
    </pre>
  );
}

// The export's filename, stamped when the button is clicked. A module-level
// function rather than an inline `Date.now()` in the onClick: the React
// compiler's purity lint misreads that inline call as happening during
// render once this component holds the JAM-15 link bars below.
function packetsExportFilename(): string {
  return `packets-${Date.now()}.json`;
}

// JAM-15: one line linking a selected request or response to its
// counterpart, with a button to select it when it's listed, or a note saying
// why it can't be.
function TransactionLinkBar({ text, target, buttonLabel, onSelect }: {
  text: string;
  target: { packet?: PacketFrame; note?: string };
  buttonLabel: string;
  onSelect: (packet: PacketFrame) => void;
}) {
  const { packet, note } = target;
  return (
    <div data-testid="transaction-link" className="text-[11px] text-sky-300 flex items-center justify-between gap-2">
      <span>
        {text}
        {note && <span className="text-slate-500"> ({note})</span>}
      </span>
      {packet && (
        <button type="button" onClick={() => onSelect(packet)}
          className="px-1.5 py-0.5 rounded border border-sky-800/60 hover:bg-sky-950 whitespace-nowrap">
          {buttonLabel}
        </button>
      )}
    </div>
  );
}

export const PacketStreamView: React.FC<PacketStreamViewProps> = ({
  packets,
  theme,
  onClearPackets,
  decryptedSegments = [],
  totalObserved,
  bufferLimit,
  displayFilter,
  displayFilterExpression,
  findings = [],
  timeRange,
  drillHeader,
  onClearDrill,
  focusPacketId,
  onFocusHandled,
}) => {
  const protocolNames = useProtocolNames();
  const protocolLabel = (pkt: PacketFrame) => (protocolNames ? protocolNames.otherProtocolLabel(pkt) : pkt.protocol);
  const [searchTerm, setSearchTerm] = useState('');
  const [isFrozen, setIsFrozen] = useState(false);
  const [layerFilter, setLayerFilter] = useState<number>(0); // 0 = all
  const [selectedPacket, setSelectedPacket] = useState<PacketFrame | null>(packets[0] || null);
  const [inspectorPacketId, setInspectorPacketId] = useState<string | null>(packets[0]?.id ?? null);
  // Transient feedback for the hex-dump copy button: a clipboard write can
  // legitimately fail (no permission, or no navigator.clipboard at all on a
  // non-secure origin), and silently doing nothing would read as a broken
  // button.
  const [hexCopyState, setHexCopyState] = useState<'idle' | 'copied' | 'failed'>('idle');
  const [selectedHeaderFieldPath, setSelectedHeaderFieldPath] = useState<string | null>(null);
  const [selectedPayloadFieldPath, setSelectedPayloadFieldPath] = useState<string | null>(null);
  const [hoveredHeaderFieldPath, setHoveredHeaderFieldPath] = useState<string | null>(null);
  const [hoveredPayloadFieldPath, setHoveredPayloadFieldPath] = useState<string | null>(null);
  const [hoveredHeaderByte, setHoveredHeaderByte] = useState<number | null>(null);
  const [hoveredPayloadByte, setHoveredPayloadByte] = useState<number | null>(null);
  // KAN-130: the focus request last applied, so each one is applied once.
  const [appliedFocus, setAppliedFocus] = useState<string | undefined>(undefined);
  if (focusPacketId !== appliedFocus) {
    setAppliedFocus(focusPacketId);
    const target = focusPacketId === undefined ? undefined : packets.find((p) => p.id === focusPacketId);
    if (target) {
      setSearchTerm('');
      setLayerFilter(0);
      setIsFrozen(false);
      setSelectedPacket(target);
    }
  }
  useEffect(() => {
    if (focusPacketId === undefined) return;
    const row = Array.from(document.querySelectorAll<HTMLElement>('[data-packet-row]')).find((el) => el.dataset.packetId === focusPacketId);
    row?.scrollIntoView?.({ block: 'nearest' });
    onFocusHandled?.();
  }, [focusPacketId, onFocusHandled]);

  // First finding wins per frame — a row shows one marker, not a stack;
  // the panel (FindingsPanel) is where every finding for a frame is listed.
  const findingByFrameId = new Map<string, Finding>();
  for (const finding of findings) {
    if (finding.frameId && !findingByFrameId.has(finding.frameId)) {
      findingByFrameId.set(finding.frameId, finding);
    }
  }

  // Packet timestamps are epoch milliseconds (the frame's own time, the same
  // clock as the IO graph's bucket keys).
  const inRange = timeRange
    ? packets.filter((packet) => {
      const t = Number(packet.timestamp);
      return t >= timeRange.fromMs && t < timeRange.toMs;
    })
    : packets;
  const sharedMatches = displayFilter ? inRange.filter((packet) => displayFilter({ kind: 'packet', packet })) : inRange;
  // k: buffered packets in the interval that match the series filter. Never clamped.
  const drill = !timeRange || !drillHeader ? null : drillHeader.filterError
    ? {
      headline: `${sharedMatches.length} packets in this interval are listed, unfiltered: the series filter \`${drillHeader.filter}\` could not be evaluated here (${drillHeader.filterError}).`,
      detail: ["The agent's count for the series is not compared, since these are not the same packets."],
    }
    : describeDrill(drillHeader.info, sharedMatches.length, { filter: drillHeader.filter, bufferLimit, timeZone: drillHeader.timeZone });
  const displayedPackets = sharedMatches.filter((pkt) => {
    const matchesSearch =
      protocolLabel(pkt).toLowerCase().includes(searchTerm.toLowerCase()) ||
      pkt.src.includes(searchTerm) ||
      pkt.dst.includes(searchTerm) ||
      pkt.summary.toLowerCase().includes(searchTerm.toLowerCase());

    if (layerFilter === 0) return matchesSearch;
    return matchesSearch && pkt.layer === layerFilter;
  });
  const visibleSelectedPacket = displayedPackets.find((packet) => packet.id === selectedPacket?.id) ?? displayedPackets[0] ?? null;
  if (inspectorPacketId !== (visibleSelectedPacket?.id ?? null)) {
    setInspectorPacketId(visibleSelectedPacket?.id ?? null);
    setSelectedHeaderFieldPath(null);
    setSelectedPayloadFieldPath(null);
    setHoveredHeaderFieldPath(null);
    setHoveredPayloadFieldPath(null);
    setHoveredHeaderByte(null);
    setHoveredPayloadByte(null);
  }
  const headerFields = visibleSelectedPacket?.fields.filter((field) => field.region === 'header') ?? [];
  const macVendorAnnotations = new Map(headerFields
    .filter((field) => (field.path === 'eth.src' || field.path === 'eth.dst') && typeof field.value === 'string')
    .map((field) => [field.path, lookupMacVendor(String(field.value)) ?? 'Unknown vendor']));
  // KAN-363: with PROTOCOL_NAMES on, "registered to: …" under each registered port.
  const headerAnnotations = protocolNames
    ? new Map([...macVendorAnnotations, ...protocolNames.portAnnotations(headerFields)])
    : macVendorAnnotations;
  const payloadFields = visibleSelectedPacket?.fields.filter((field) => field.region === 'payload') ?? [];
  // JAM-15: request/response link for the selected packet, either way round.
  const selectedResponseLink = visibleSelectedPacket ? responseLinkOf(visibleSelectedPacket) : null;
  const selectedAnswer = visibleSelectedPacket && !selectedResponseLink ? answeredBy(visibleSelectedPacket.id, packets) : undefined;
  const selectedAnswerLink = selectedAnswer ? responseLinkOf(selectedAnswer) : null;
  const selectPacket = (pkt: PacketFrame) => {
    if (selectedPacket?.id !== pkt.id) {
      setSelectedHeaderFieldPath(null);
      setSelectedPayloadFieldPath(null);
      setHoveredHeaderFieldPath(null);
      setHoveredPayloadFieldPath(null);
      setHoveredHeaderByte(null);
      setHoveredPayloadByte(null);
    }
    setSelectedPacket(pkt);
  };
  // KAN-38: the packet list is a single-select listbox where selection
  // follows focus (as in Wireshark): the selected row is the one Tab stop,
  // and focusing a row, by arrow key or otherwise, selects it.
  const packetListRef = useRef<HTMLDivElement>(null);
  const focusedRowId = useRef<string | null>(null);
  const restoringFocus = useRef(false);
  const selectRowOf = (event: React.SyntheticEvent) => {
    const id = itemData(event, '[data-packet-row]', 'packetId');
    const pkt = id === undefined ? undefined : displayedPackets.find((p) => p.id === id);
    if (pkt) selectPacket(pkt);
  };
  const onPacketListKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (moveRovingFocus(event, '[data-packet-row]', { prev: 'ArrowUp', next: 'ArrowDown' })) return;
    if (isActivationKey(event)) {
      event.preventDefault();
      selectRowOf(event);
    }
  };
  // A focused row can leave the list (buffer eviction, a filter, Clear),
  // and the browser then drops focus to <body>. The list remembers which row
  // has focus; a blur forgets it when focus really left (to another element,
  // or to nowhere while the row is still on the page, checked once removal
  // has finished). If the remembered row is gone and nothing has focus,
  // focus goes back to the list's Tab stop, whether or not the browser
  // reported a blur for the removed node.
  const restorePacketListFocus = () => {
    const id = focusedRowId.current;
    const list = packetListRef.current;
    if (id === null || !list || document.activeElement !== document.body) return;
    if (Array.from(list.querySelectorAll<HTMLElement>('[data-packet-row]')).some((row) => row.dataset.packetId === id)) return;
    focusedRowId.current = null;
    // Only focus moves back: the Tab stop may be the fallback first row
    // (the selected packet is still buffered but filtered out), and making
    // that a real selection would lose the user's choice and field picks.
    restoringFocus.current = true;
    (list.querySelector<HTMLElement>('[tabindex="0"]') ?? list).focus({ preventScroll: true });
    restoringFocus.current = false;
  };
  useEffect(restorePacketListFocus);
  const onPacketListFocus = (event: React.FocusEvent<HTMLDivElement>) => {
    focusedRowId.current = itemData(event, '[data-packet-row]', 'packetId') ?? null;
    if (!restoringFocus.current) selectRowOf(event);
  };
  const onPacketListBlur = (event: React.FocusEvent<HTMLDivElement>) => {
    const row = event.target;
    if (event.relatedTarget) {
      focusedRowId.current = null;
      return;
    }
    queueMicrotask(() => {
      if (row.isConnected) focusedRowId.current = null;
      else restorePacketListFocus();
    });
  };
  // A linked packet can be buffered yet filtered out of the list, and
  // selecting a hidden packet would silently fall back to the first shown.
  const linkTarget = (id: string): { packet?: PacketFrame; note?: string } => {
    const packet = packets.find((p) => p.id === id);
    if (!packet) return { note: "no longer in this tab's buffer" };
    if (!displayedPackets.some((p) => p.id === id)) return { note: 'hidden by the current filter' };
    return { packet };
  };
  const highlightedHeaderPaths = new Set(headerFields.filter((field) => hoveredHeaderByte !== null && hoveredHeaderByte >= field.offset && hoveredHeaderByte < field.offset + field.len).map((field) => field.path));
  const highlightedPayloadPaths = new Set(payloadFields.filter((field) => hoveredPayloadByte !== null && hoveredPayloadByte >= field.offset && hoveredPayloadByte < field.offset + field.len).map((field) => field.path));

  return (
    <div className="space-y-3 font-mono text-xs p-3">
      {/* Top Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-950 p-2.5 rounded border border-slate-800">
        <div className="flex items-center space-x-2 flex-1 min-w-[240px]">
          <Search className="h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Filter live pcap stream by keyword, IP, port, or protocol..."
            className="w-full bg-transparent text-slate-200 placeholder-slate-600 focus:outline-none text-xs"
          />
        </div>

        {/* Layer Filter Buttons */}
        <div className="flex items-center space-x-1">
          <button
            onClick={() => setLayerFilter(0)}
            className={`px-2 py-0.5 rounded text-[10px] font-bold ${
              layerFilter === 0
                ? `${theme.highlight}`
                : 'bg-slate-900 border border-slate-800 text-slate-400'
            }`}
          >
            All Layers
          </button>
          {[7, 4, 3].map((l) => (
            <button
              key={l}
              onClick={() => setLayerFilter(l)}
              className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                layerFilter === l
                  ? `${theme.highlight}`
                  : 'bg-slate-900 border border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              L{l}
            </button>
          ))}
        </div>

        {/* Freeze & Clear Controls */}
        <div className="flex items-center space-x-2">
          <button
            onClick={() => setIsFrozen(!isFrozen)}
            className={`flex items-center space-x-1 px-2 py-1 rounded text-[10px] font-bold border ${
              isFrozen
                ? 'bg-amber-950 text-amber-300 border-amber-600'
                : 'bg-slate-800 border-slate-700 text-slate-300'
            }`}
          >
            {isFrozen ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
            <span>{isFrozen ? 'RESUME STREAM' : 'FREEZE'}</span>
          </button>

          {/* Export (JAM-7/GitHub #74) — the displayed packets only, and
              never decryptedSegments, which packetsToJson cannot accept. */}
          <button
            onClick={() => downloadBlob(packetsToJson(displayedPackets), packetsExportFilename(), 'application/json')}
            disabled={displayedPackets.length === 0}
            title="Download the frames currently shown as JSON"
            className="flex items-center space-x-1 px-2 py-1 rounded text-[10px] font-bold border bg-slate-800 border-slate-700 text-slate-300 hover:text-emerald-300 disabled:opacity-40 disabled:hover:text-slate-300 transition"
          >
            <Download className="h-3 w-3" />
            <span>EXPORT JSON</span>
          </button>

          <button
            onClick={onClearPackets}
            className="p-1 rounded bg-slate-800 border border-slate-700 text-slate-400 hover:text-rose-400 transition"
            title="Clear Stream Buffer"
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {drill && (
        <div data-testid="drill-header" role="status" className="text-[11px] text-sky-200 bg-sky-950/40 border border-sky-900/60 rounded p-2 space-y-1">
          <div className="flex items-start justify-between gap-2">
            <span className="font-bold">IO graph interval: {drill.headline}</span>
            {onClearDrill && (
              <button type="button" data-testid="drill-clear" onClick={onClearDrill}
                className="px-1.5 py-0.5 rounded border border-sky-800/60 hover:bg-sky-950 whitespace-nowrap">
                clear time range
              </button>
            )}
          </div>
          {drill.detail.map((line) => <div key={line} className="text-sky-300/80">{line}</div>)}
        </div>
      )}

      {displayFilter && !drill && (
        <div className="text-[11px] text-slate-400" role="status">
          Display filter{displayFilterExpression ? ` (${displayFilterExpression})` : ''}: {sharedMatches.length} of {packets.length} buffered packets match; hidden packets remain buffered.
        </div>
      )}

      {/* Main Packet Split View */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        {/* Left Column: Live Packet Log Stream (2 cols) */}
        <div className={`lg:col-span-2 rounded border ${theme.border} ${theme.cardBg} overflow-hidden flex flex-col h-[480px]`}>
          <div className="bg-slate-950 px-3 py-2 border-b border-slate-800 flex justify-between items-center text-[10px] text-slate-400 font-bold">
            <span>PACKET CAPTURE FEED ({displayedPackets.length} FRAMES)</span>
            <span>{isFrozen ? '[STREAM PAUSED]' : '[LIVE CAPTURING]'}</span>
          </div>

          {/* Honest horizon (JAM-6/GitHub #73). This buffer holds the most
              recent `bufferLimit` frames; `totalObserved` is every frame
              the agent reported this session. Saying so explicitly is the
              point of the issue — a 100-row list silently standing in for
              400,000 observed frames is the dishonesty being fixed.

              The `>= packets.length` guard matters: `totalObserved` comes
              from capture_stats' `received`, which is libpcap's own
              `pcap::Stat` and is therefore 0 for a REPLAYED file (there's
              no live capture handle to ask). Printing "showing last 25 of
              0 observed" there would be its own dishonesty, so when the
              counter can't support the claim the total is simply omitted
              rather than shown as a number known to be wrong. */}
          {(totalObserved !== undefined || bufferLimit !== undefined) && (
            <div className="bg-slate-950/60 px-3 py-1 border-b border-slate-800 text-[10px] text-slate-500">
              showing last {packets.length}
              {totalObserved !== undefined && totalObserved >= packets.length && ` of ${totalObserved} observed`}
              {bufferLimit !== undefined && ` — this tab keeps ${bufferLimit} (\`buffer packets <n>\` to change)`}
            </div>
          )}

          <div className="flex-1 overflow-y-auto divide-y divide-slate-800/80"
            // tabIndex -1: focusable, as an interactive role must be
            // (S6852), without a second Tab stop beside the selected row.
            role="listbox" aria-label="Captured packets" ref={packetListRef} tabIndex={-1}
            onKeyDown={onPacketListKeyDown}
            onFocus={onPacketListFocus} onBlur={onPacketListBlur}>
            {displayedPackets.map((pkt) => {
              const isSelected = visibleSelectedPacket?.id === pkt.id;
              const finding = findingByFrameId.get(pkt.id);
              const responseLink = responseLinkOf(pkt);

              return (
                <div
                  key={pkt.id}
                  data-packet-row
                  data-packet-id={pkt.id}
                  data-selected={isSelected}
                  role="option"
                  tabIndex={isSelected ? 0 : -1}
                  aria-selected={isSelected}
                  onClick={() => selectPacket(pkt)}
                  className={`p-2 hover:bg-slate-900/90 transition cursor-pointer flex items-start space-x-2 text-[11px] ${
                    isSelected ? 'bg-slate-900 border-l-2 border-emerald-400 font-semibold' : ''
                  }`}
                >
                  {/* Timestamp */}
                  <span className="text-slate-500 text-[10px] whitespace-nowrap">{pkt.timestamp}</span>

                  {/* Layer Badge */}
                  <span className="px-1.5 py-0.2 rounded text-[10px] font-bold bg-slate-800 text-slate-300 whitespace-nowrap">
                    L{pkt.layer}
                  </span>

                  {/* Protocol Badge */}
                  <span className="px-1.5 py-0.2 rounded text-[10px] font-bold bg-emerald-950 text-emerald-400 border border-emerald-800/60 whitespace-nowrap">
                    {protocolLabel(pkt)}
                  </span>

                  {/* Expert Info marker (JAM-12) */}
                  {finding && (
                    <span
                      data-testid="finding-marker"
                      title={finding.summary}
                      className={`px-1.5 py-0.2 rounded text-[10px] font-bold border whitespace-nowrap ${SEVERITY_CLASS[finding.severity]}`}
                    >
                      {finding.code}
                    </span>
                  )}

                  {/* Service time on a matched response (JAM-15) */}
                  {responseLink && (
                    <span
                      data-testid="service-time-badge"
                      title={`${responseLink.protocol} response${responseLink.requestId ? ` to ${responseLink.requestId}` : ''}`}
                      className="px-1.5 py-0.2 rounded text-[10px] font-bold border whitespace-nowrap bg-sky-950 text-sky-300 border-sky-800/60"
                    >
                      ↩ {formatServiceTime(responseLink.serviceTimeUs)}
                    </span>
                  )}

                  {/* Packet summary */}
                  <div className="flex-1 min-w-0 truncate text-slate-200">
                    <span className="text-slate-400">{pkt.src} → {pkt.dst}:</span> {pkt.summary}
                  </div>

                  {/* Length */}
                  <span className="text-[10px] text-slate-500">{pkt.length}B</span>
                </div>
              );
            })}

            {displayedPackets.length === 0 && (
              <div className="p-8 text-center text-slate-500">
                No packet frames in capture buffer matching current filter.
              </div>
            )}
          </div>
        </div>

        {/* Right Column: Selected Packet Frame Inspector */}
        <div className={`rounded border ${theme.border} ${theme.cardBg} p-3 space-y-3 overflow-y-auto h-[480px]`}>
          {visibleSelectedPacket ? (
            <>
              <div className="border-b border-slate-800 pb-2">
                <div className="text-xs font-bold text-slate-100 flex items-center justify-between">
                  <span>PACKET HEADER INSPECTOR</span>
                  <span className="text-[10px] text-emerald-400 font-mono">ID: {visibleSelectedPacket.id}</span>
                </div>
                <div className="text-[10px] text-slate-400 mt-0.5">
                  Protocol: {protocolLabel(visibleSelectedPacket)} | Length: {visibleSelectedPacket.length} Bytes
                </div>
              </div>

              {/* JAM-15: the request this response answers, or the response
                  that answered this request. */}
              {selectedResponseLink && (
                <TransactionLinkBar
                  text={selectedResponseLink.requestId
                    ? `${selectedResponseLink.protocol} response to ${selectedResponseLink.requestId} in ${formatServiceTime(selectedResponseLink.serviceTimeUs)}`
                    : `${selectedResponseLink.protocol} response in ${formatServiceTime(selectedResponseLink.serviceTimeUs)}`}
                  target={selectedResponseLink.requestId ? linkTarget(selectedResponseLink.requestId) : { note: 'its request was not sent to this view' }}
                  buttonLabel="Show request"
                  onSelect={selectPacket}
                />
              )}
              {selectedAnswer && selectedAnswerLink && (
                <TransactionLinkBar
                  text={`${selectedAnswerLink.protocol} request answered by ${selectedAnswer.id} in ${formatServiceTime(selectedAnswerLink.serviceTimeUs)}`}
                  target={linkTarget(selectedAnswer.id)}
                  buttonLabel="Show response"
                  onSelect={selectPacket}
                />
              )}

              <div className="space-y-1 text-[11px]">
                <div className="text-[10px] font-bold text-slate-400">HEADER FIELDS</div>
                <FieldTree fields={headerFields} theme={theme} selectedPath={selectedHeaderFieldPath}
                  highlightedPaths={highlightedHeaderPaths} onSelectField={setSelectedHeaderFieldPath}
                  onHoverField={setHoveredHeaderFieldPath} annotations={headerAnnotations} />
              </div>

              <div className="space-y-1">
                <div className="text-[10px] font-bold text-slate-400">HEADER BYTES</div>
                <HexPane packetId={visibleSelectedPacket.id} testId="header-hex-dump" hexDump={visibleSelectedPacket.headerHexDump} fields={headerFields}
                  activePath={hoveredHeaderFieldPath ?? selectedHeaderFieldPath} selectedPath={selectedHeaderFieldPath}
                  hoveredByte={hoveredHeaderByte} onHoverByte={setHoveredHeaderByte}
                  onSelectField={setSelectedHeaderFieldPath} />
              </div>

              {payloadFields.length > 0 && (
                <div className="space-y-1 text-[11px]">
                  <div className="text-[10px] font-bold text-slate-400">APPLICATION FIELDS</div>
                  <FieldTree fields={payloadFields} theme={theme} selectedPath={selectedPayloadFieldPath}
                    highlightedPaths={highlightedPayloadPaths} onSelectField={setSelectedPayloadFieldPath}
                    onHoverField={setHoveredPayloadFieldPath} />
                </div>
              )}

              {/* Raw Hex Dump Box */}
              <div className="space-y-1">
                <div className="text-[10px] font-bold text-slate-400 flex items-center justify-between">
                  <span className="flex items-center space-x-1">
                    <Code className="h-3 w-3 inline" />
                    <span>RAW HEX PAYLOAD DUMP</span>
                  </span>
                  {/* Copy the single selected frame's hex dump (JAM-7/GitHub
                      #74's third export form). navigator.clipboard is absent
                      on a non-secure origin other than localhost, so the
                      button reports failure rather than appearing to work. */}
                  <button
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(visibleSelectedPacket.hexDump);
                        setHexCopyState('copied');
                      } catch {
                        setHexCopyState('failed');
                      }
                      setTimeout(() => setHexCopyState('idle'), 2000);
                    }}
                    title="Copy this frame's hex dump to the clipboard"
                    className="px-2 py-0.5 rounded text-[10px] font-bold border bg-slate-800 border-slate-700 text-slate-300 hover:text-emerald-300 transition"
                  >
                    {hexCopyState === 'copied' ? 'COPIED' : hexCopyState === 'failed' ? 'COPY FAILED' : 'COPY HEX'}
                  </button>
                </div>
                <HexPane packetId={visibleSelectedPacket.id} testId="payload-hex-dump" hexDump={visibleSelectedPacket.hexDump} fields={payloadFields}
                  activePath={hoveredPayloadFieldPath ?? selectedPayloadFieldPath} selectedPath={selectedPayloadFieldPath}
                  hoveredByte={hoveredPayloadByte} onHoverByte={setHoveredPayloadByte}
                  onSelectField={setSelectedPayloadFieldPath} />
              </div>
            </>
          ) : (
            <div className="p-8 text-center text-slate-500">
              Select any packet frame from the left log stream to inspect header fields.
            </div>
          )}
        </div>
      </div>

      {/* Tier B: Decrypted TLS Content Pane — additive to the ciphertext
          view above, never replacing it. Only rendered at all when at
          least one decrypted segment has been seen, so this stays
          invisible (and the "never ambient" requirement holds) for anyone
          not running osi-inspect. */}
      {decryptedSegments.length > 0 && (
        <div className={`rounded border ${theme.border} ${theme.cardBg} overflow-hidden`}>
          <div className="bg-slate-950 px-3 py-2 border-b border-slate-800 flex justify-between items-center text-[10px] text-slate-400 font-bold">
            <span>DECRYPTED CONTENT ({decryptedSegments.length} SEGMENTS)</span>
            <span className="text-amber-400">[TIER B — OPT-IN]</span>
          </div>
          <div className="max-h-64 overflow-y-auto divide-y divide-slate-800/80">
            {decryptedSegments.map((seg, idx) => (
              <div key={`${seg.connectionId}-${seg.streamId ?? 'x'}-${idx}`} className="p-2 text-[11px] space-y-1">
                <div className="flex items-center space-x-2 text-[10px] text-slate-500">
                  <span className="px-1.5 py-0.2 rounded font-bold bg-amber-950 text-amber-400 border border-amber-800/60">
                    Decrypted
                  </span>
                  <span>{seg.connectionId}</span>
                  {seg.streamId !== undefined && <span>stream {seg.streamId}</span>}
                </div>
                <pre
                  className={`p-2 rounded border border-slate-800 overflow-x-auto whitespace-pre-wrap break-all ${
                    seg.redacted ? 'redacted italic opacity-70 text-slate-500 bg-black/40' : 'text-emerald-300 bg-black'
                  }`}
                >
                  {seg.text}
                </pre>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
