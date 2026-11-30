import { escapeCapturedText } from './safe-characters';
import { FOLLOW_LIMITS } from './types';
import type {
  FollowAccumulation, FollowDirection, FollowDirectionAccumulation, FollowGap, FollowMask, FollowStopReason,
} from './types';

export interface HexRow {
  offset: number;
  hex: string;
  ascii: string;
}

export const FOLLOW_STATUS_LABELS = {
  complete: 'complete so far',
  gaps_missing: 'gaps: frames missing',
  gaps_snaplen: 'gaps: snap length likely too small',
  gaps_unknown: 'gaps: unknown reason',
  head_only: 'head only',
  start_missing: 'flow start not captured',
  classifying: 'classifying…',
  loading_turns: 'turn order still loading',
  encrypted: 'encrypted (TLS)',
  switched_to_tls: 'switched to TLS',
  disabled: 'not enabled',
  not_retained: 'no longer retained',
  restarted: 'restarted: flow was replaced',
  busy: 'busy, try again',
  unavailable: 'unavailable',
  unknown_classification: 'unknown classification',
  unknown_direction: 'unknown direction',
} as const;

export const FOLLOW_STOP_REASON_LABELS = {
  store_cap: 'store cap',
  gap_limit: 'gap limit',
  turn_limit: 'turn limit',
  redaction_limit: 'redaction limit',
  unknown: 'unknown stop reason',
} satisfies Record<FollowStopReason, string>;

export type FollowStatus = keyof typeof FOLLOW_STATUS_LABELS;
type KnownDirection = Exclude<FollowDirection, 'unknown'>;

interface DirectionRow {
  dir: KnownDirection;
  offset: number;
  text: string;
}

interface StatusRow {
  kind: 'status';
  status: FollowStatus;
  label: string;
  dir?: KnownDirection;
  detail?: string;
  stopReason?: FollowStopReason;
}

export type FollowRow =
  | DirectionRow & { kind: 'text'; length: number }
  | DirectionRow & { kind: 'gap'; missing: number; reason: FollowGap['reason'] }
  | DirectionRow & { kind: 'mask'; length: number; reason: FollowMask['reason'] }
  | StatusRow;

const DIRECTIONS = ['c2s', 's2c'] as const;
const GAP_LABELS = {
  missing: { status: 'gaps_missing', detail: 'frames missing' },
  snaplen_likely: { status: 'gaps_snaplen', detail: 'snap length likely too small — raise it with snaplen' },
  unknown: { status: 'gaps_unknown', detail: 'unknown reason' },
} as const satisfies Record<FollowGap['reason'], { status: FollowStatus; detail: string }>;

function hexByte(byte: number): string {
  return byte.toString(16).padStart(2, '0');
}

// Return -1 at a malformed byte so the caller can escape that original
// byte and attempt decoding again at the next byte, even after a bad lead.
function utf8CodePoint(bytes: Uint8Array, offset: number, end: number): number {
  const lead = bytes[offset];
  if (lead < 0x80) return lead;
  if (lead < 0xc2 || lead > 0xf4) return -1;

  const length = lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
  if (offset + length > end) return -1;
  let value = lead & (0x7f >> length);
  for (let i = offset + 1; i < offset + length; i++) {
    const byte = bytes[i];
    if ((byte & 0xc0) !== 0x80) return -1;
    value = (value << 6) | (byte & 0x3f);
  }

  if ((length === 3 && value < 0x800) || (length === 4 && value < 0x10000) ||
      (value >= 0xd800 && value <= 0xdfff) || value > 0x10ffff) return -1;
  return value;
}

function decodeText(
  bytes: Uint8Array, start: number, end: number, textOffsets?: Uint32Array, textStart = 0,
): string {
  let text = '';
  let offset = start;
  while (offset < end) {
    const point = utf8CodePoint(bytes, offset, end);
    const length = point < 0x80 ? 1 : point < 0x800 ? 2 : point < 0x10000 ? 3 : 4;
    text += point < 0
      ? '\\x' + hexByte(bytes[offset])
      : escapeCapturedText(String.fromCodePoint(point), { allowLfTab: true });
    // A glyph that crosses turn boundaries belongs to its first byte.
    // Every raw byte still belongs to its original row in Hex mode.
    textOffsets?.fill(textStart + text.length, offset + 1, offset + length + 1);
    offset += length;
  }
  return text;
}

export function renderTextBytes(bytes: Uint8Array): string {
  return decodeText(bytes, 0, bytes.length);
}

export function renderHexRows(bytes: Uint8Array, offset: number): HexRow[] {
  const rows: HexRow[] = [];
  for (let start = 0; start < bytes.length; start += 16) {
    const hex: string[] = [];
    let ascii = '';
    for (const byte of bytes.subarray(start, start + 16)) {
      hex.push(hexByte(byte));
      ascii += byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.';
    }
    rows.push({ offset: offset + start, hex: hex.join(' '), ascii });
  }
  return rows;
}

interface DirectionRender {
  dir: KnownDirection;
  end: number;
  text: string;
  textOffsets: Uint32Array;
  gaps: FollowGap[];
  masks: FollowMask[];
  offset: number;
  gapIndex: number;
  maskIndex: number;
}

function prepareDirection(dir: KnownDirection, direction: FollowDirectionAccumulation): DirectionRender {
  const { bytes, nextOffset, tlsFrom, classification } = direction;
  // The agent reports an upgraded stream as TLS and keeps its cleartext prefix.
  const hasCleartext = classification === 'cleartext' || (classification === 'tls' && tlsFrom !== null);
  const end = hasCleartext
    ? Math.min(bytes.length, nextOffset, FOLLOW_LIMITS.directionBytes, tlsFrom ?? Infinity)
    : 0;
  const gaps = hasCleartext
    ? direction.gaps.filter((gap) => gap.at <= end).sort((a, b) => a.at - b.at)
    : [];
  const masks = direction.redactedRanges.filter((mask) => mask.start < end).sort((a, b) => a.start - b.start);
  const textOffsets = new Uint32Array(end + 1);
  let text = '';
  let start = 0;
  for (const gap of gaps) {
    text += decodeText(bytes, start, gap.at, textOffsets, text.length);
    start = gap.at;
  }
  text += decodeText(bytes, start, end, textOffsets, text.length);
  return { dir, end, text, textOffsets, gaps, masks, offset: 0, gapIndex: 0, maskIndex: 0 };
}

function appendGaps(rows: FollowRow[], direction: DirectionRender): void {
  while (direction.gaps[direction.gapIndex]?.at === direction.offset) {
    const { at, missing, reason } = direction.gaps[direction.gapIndex++];
    rows.push({
      kind: 'gap', dir: direction.dir, offset: at, missing, reason,
      text: `── ${missing} bytes not captured (${GAP_LABELS[reason].detail}) ──`,
    });
  }
}

function appendDirectionRows(rows: FollowRow[], direction: DirectionRender, through: number): void {
  const { dir, end, gaps, masks, text, textOffsets } = direction;
  const limit = Math.min(through, end);
  while (direction.offset < limit) {
    appendGaps(rows, direction);
    const offset = direction.offset;
    while (direction.maskIndex < masks.length) {
      const mask = masks[direction.maskIndex];
      if (mask.start + mask.len > offset) break;
      direction.maskIndex++;
    }
    const mask = masks[direction.maskIndex];
    const gapAt = gaps[direction.gapIndex]?.at ?? limit;
    if (mask && mask.start <= offset) {
      const next = Math.min(limit, gapAt, mask.start + mask.len);
      const length = next - offset;
      rows.push({ kind: 'mask', dir, offset, length, reason: mask.reason, text: '*'.repeat(length) });
      direction.offset = next;
    } else {
      const next = Math.min(limit, gapAt, mask?.start ?? limit);
      rows.push({
        kind: 'text', dir, offset, length: next - offset,
        text: text.slice(textOffsets[offset], textOffsets[next]),
      });
      direction.offset = next;
    }
  }
}

function statusRow(status: FollowStatus, details: Pick<StatusRow, 'dir' | 'detail' | 'stopReason'> = {}): StatusRow {
  return { kind: 'status', status, label: FOLLOW_STATUS_LABELS[status], ...details };
}

const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];

function formatByteCount(bytes: number): string {
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
    value /= 1024;
    unit++;
  }
  const prefix = bytes === Number.MAX_SAFE_INTEGER ? '≥' : '';
  return `${prefix}${Number(value.toFixed(1))} ${BYTE_UNITS[unit]}`;
}

function directionStatuses(dir: KnownDirection, direction: FollowDirectionAccumulation): StatusRow[] {
  const { classification, tlsFrom, stoppedReason, storedBytes, seenBytes } = direction;
  const rows: StatusRow[] = [];
  if (classification === 'pending') rows.push(statusRow('classifying', { dir }));
  if (classification === 'tls' && tlsFrom === null) rows.push(statusRow('encrypted', { dir }));
  if (classification === 'unknown') rows.push(statusRow('unknown_classification', { dir }));
  if (tlsFrom !== null) {
    rows.push(statusRow('switched_to_tls', {
      dir, detail: `── switched to TLS at byte ${tlsFrom} — later content is encrypted ──`,
    }));
  }
  if (stoppedReason) {
    rows.push(statusRow('head_only', {
      dir, stopReason: stoppedReason,
      detail: `── stored head only: ${formatByteCount(storedBytes)} of ${formatByteCount(seenBytes)} seen ──`,
    }));
  }
  return rows;
}

export function buildFollowRows(response: FollowAccumulation): FollowRow[] {
  if (response.busy) return [statusRow('busy')];
  if (!response.enabled) return [statusRow('disabled')];
  if (response.unavailable) {
    const detail = response.unavailable === 'relay_port_mismatch' ? 'relay port mismatch' : 'unknown reason';
    return [statusRow('unavailable', { detail })];
  }
  if (response.stale) return [statusRow('restarted')];
  if (!response.found) return [statusRow('not_retained')];

  const { clientToServer, serverToClient } = response.directions;
  const directions = {
    c2s: prepareDirection('c2s', clientToServer),
    s2c: prepareDirection('s2c', serverToClient),
  };
  const gapReasons = new Set([...directions.c2s.gaps, ...directions.s2c.gaps].map((gap) => gap.reason));
  const rows: FollowRow[] = [];
  for (const reason of ['missing', 'snaplen_likely', 'unknown'] as const) {
    if (gapReasons.has(reason)) rows.push(statusRow(GAP_LABELS[reason].status));
  }
  if (!response.flowStartCaptured) rows.push(statusRow('start_missing'));
  rows.push(...directionStatuses('c2s', clientToServer), ...directionStatuses('s2c', serverToClient));
  if (response.turns.some(({ dir }) => dir === 'unknown')) rows.push(statusRow('unknown_direction'));
  if (response.turnsNext !== null) rows.push(statusRow('loading_turns'));
  if (rows.length === 0) rows.push(statusRow('complete'));

  for (const turn of response.turns) {
    if (turn.dir === 'unknown') continue;
    const direction = directions[turn.dir];
    if (turn.start <= direction.offset) appendDirectionRows(rows, direction, turn.start + turn.len);
  }
  // Byte pages can get ahead of turn pages. Only the indexed turns establish
  // the ordering of fetched bytes. Terminal gaps have no associated turn.
  if (response.turnsNext === null) {
    for (const dir of DIRECTIONS) {
      const direction = directions[dir];
      if (direction.offset === direction.end) appendGaps(rows, direction);
    }
  }
  return rows;
}
