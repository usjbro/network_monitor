// KAN-422 stage 6: the command bar's parsing rules, moved out of
// app/page.tsx unchanged. parseCommand reads one command line into a typed
// command, or null when it isn't one (the page ignored those too).
// Routing is case-insensitive; a BPF filter, a capture path and a display
// filter keep their case.
import { THEMES } from './osi-engine';
import type { AppTab, OSILayerNumber, TerminalTheme } from './types';
import type { EnrichmentAction } from './datalayer/enrichment';

export type CaptureOption = { mode: string; threshold: number };
export type BufferTarget = 'packets' | 'connections' | 'decrypted';

export type Command =
  | { kind: 'tab'; tab: AppTab }
  | { kind: 'layer'; num: OSILayerNumber }
  | { kind: 'theme'; theme: TerminalTheme }
  | { kind: 'pause' }
  | { kind: 'resume' }
  | { kind: 'reset' }
  | { kind: 'geoip'; action: 'enable' | 'disable' | 'clear' }
  | { kind: 'install' }
  | { kind: 'enrich'; action: EnrichmentAction }
  | { kind: 'display'; expression: string }
  | { kind: 'display-clear' }
  | { kind: 'capture-filter'; filter: string }
  | { kind: 'snaplen'; bytes: number }
  | { kind: 'iface-list' }
  | { kind: 'iface'; name: string }
  | { kind: 'capture-stop' }
  | { kind: 'capture-start'; path: string; ring?: CaptureOption; autostop?: CaptureOption }
  | { kind: 'buffer'; target: BufferTarget; n: number };

const TAB_WORDS: Record<string, AppTab> = {
  dash: 'dashboard',
  dashboard: 'dashboard',
  conn: 'connections',
  sockets: 'connections',
  connections: 'connections',
  pcap: 'packets',
  packets: 'packets',
  matrix: 'topology',
  topology: 'topology',
  io: 'io',
  iograph: 'io',
};

const ENRICH: Record<string, EnrichmentAction> = {
  on: 'enable',
  off: 'disable',
  'background on': 'enable_background',
  'background off': 'disable_background',
  clear: 'clear',
};

// Parses the `ring`/`autostop` option pairs out of a `capture <path> ...`
// command's token list. Returns `undefined` when the keyword is absent
// (the common case — a plain, non-rotating capture) and `null` when it's
// present but malformed, which the caller treats as "don't send anything"
// rather than silently starting a capture with the option dropped.
export function parseCaptureOption(tokens: string[], keyword: string, allowedModes: string[]): CaptureOption | undefined | null {
  const idx = tokens.indexOf(keyword);
  if (idx === -1) return undefined;
  const mode = tokens[idx + 1];
  const threshold = Number(tokens[idx + 2]);
  if (!mode || !allowedModes.includes(mode)) return null;
  if (!Number.isInteger(threshold) || threshold <= 0) return null;
  return { mode, threshold };
}

// Own keys only: a command word like `constructor` must not match a
// built-in object property.
const own = (table: object, key: string | undefined): key is string => key !== undefined && Object.hasOwn(table, key);

// The text after the first space of the ORIGINAL command line, so a
// case-sensitive argument keeps its case.
const restOf = (cmdStr: string) => cmdStr.slice(cmdStr.indexOf(' ') + 1).trim();

export function parseCommand(cmdStr: string): Command | null {
  const parts = cmdStr.toLowerCase().split(' ');
  const mainCmd = parts[0];
  const arg1 = parts[1];

  if (own(TAB_WORDS, mainCmd)) return { kind: 'tab', tab: TAB_WORDS[mainCmd] };
  switch (mainCmd) {
    case 'layer': {
      if (!arg1) return null;
      const num = Number.parseInt(arg1, 10);
      return num >= 1 && num <= 7 ? { kind: 'layer', num: num as OSILayerNumber } : null;
    }
    case 'theme':
      return own(THEMES, arg1) ? { kind: 'theme', theme: arg1 as TerminalTheme } : null;
    case 'pause':
      return { kind: 'pause' };
    case 'resume':
      return { kind: 'resume' };
    case 'reset':
      return { kind: 'reset' };
    case 'geoip':
      return arg1 === 'enable' || arg1 === 'disable' || arg1 === 'clear' ? { kind: 'geoip', action: arg1 } : null;
    case 'install':
    case 'macos':
    case 'brew':
    case 'curl':
    case 'sw_vers':
      return { kind: 'install' };
    case 'enrich': {
      // `parts` is split on single spaces, so the three-token form
      // "background on/off" is reachable.
      const key = arg1 === 'background' ? `background ${parts[2]}` : arg1;
      return own(ENRICH, key) ? { kind: 'enrich', action: ENRICH[key] } : null;
    }
    case 'display': {
      const expression = cmdStr.includes(' ') ? restOf(cmdStr) : '';
      return expression.toLowerCase() === 'clear' ? { kind: 'display-clear' } : { kind: 'display', expression };
    }
    case 'filter': {
      if (!arg1) return null;
      if (arg1 === 'clear') return { kind: 'capture-filter', filter: '' };
      // The BPF expression's case matters (e.g. a hostname in `host
      // Example.com`).
      const filter = restOf(cmdStr);
      return filter ? { kind: 'capture-filter', filter } : null;
    }
    case 'snaplen': {
      if (!arg1) return null;
      if (arg1 === 'full') return { kind: 'snaplen', bytes: 65535 };
      const bytes = Number.parseInt(arg1, 10);
      return Number.isInteger(bytes) && bytes > 0 ? { kind: 'snaplen', bytes } : null;
    }
    case 'iface':
      // Interface names (en0, lo0, utun8, ...) are conventionally already
      // lowercase, so the lowercased token is fine here.
      if (!arg1) return null;
      return arg1 === 'list' ? { kind: 'iface-list' } : { kind: 'iface', name: arg1 };
    case 'capture': {
      if (!arg1) return null;
      if (arg1 === 'stop') return { kind: 'capture-stop' };
      // `capture /Users/Me/Captures/Run1.pcapng ring size 104857600 autostop duration 3600`
      // The path keeps its case; the option keywords and mode names are
      // command syntax, matched case-insensitively.
      const tokens = restOf(cmdStr).split(/\s+/);
      const path = tokens[0];
      const optionTokens = tokens.map((t) => t.toLowerCase());
      const ring = parseCaptureOption(optionTokens, 'ring', ['size', 'duration', 'count']);
      const autostop = parseCaptureOption(optionTokens, 'autostop', ['duration', 'totalsize']);
      if (!path || ring === null || autostop === null) return null;
      // The wire contract spells this mode "totalSize" (camelCase).
      return { kind: 'capture-start', path, ring, autostop: autostop && autostop.mode === 'totalsize' ? { ...autostop, mode: 'totalSize' } : autostop };
    }
    case 'buffer': {
      // Purely client-side: re-caps what this tab keeps. A non-positive or
      // unparseable count is ignored rather than clamped.
      if (!arg1 || !parts[2]) return null;
      const n = Number.parseInt(parts[2], 10);
      if (!Number.isInteger(n) || n <= 0) return null;
      return arg1 === 'packets' || arg1 === 'connections' || arg1 === 'decrypted' ? { kind: 'buffer', target: arg1, n } : null;
    }
    default:
      return null;
  }
}
