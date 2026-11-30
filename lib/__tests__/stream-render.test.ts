import { describe, expect, it } from 'vitest';
import {
  buildFollowRows,
  FOLLOW_STOP_REASON_LABELS,
  renderHexRows,
  renderTextBytes,
} from '../stream-render';
import type { FollowAccumulation, FollowDirectionAccumulation, FollowTurn } from '../types';

function bytes(...values: number[]) {
  return Uint8Array.of(...values);
}

function utf8(text: string) {
  return new TextEncoder().encode(text);
}

function direction(
  payload = bytes(),
  metadata: Partial<FollowDirectionAccumulation> = {},
): FollowDirectionAccumulation {
  return {
    classification: 'cleartext',
    tlsFrom: null,
    nextOffset: payload.length,
    storedBytes: payload.length,
    seenBytes: payload.length,
    stoppedReason: null,
    gaps: [],
    conflictingOverlapBytes: 0,
    redactedRanges: [],
    bytes: payload,
    ...metadata,
  };
}

function flow(options: Partial<FollowAccumulation> = {}): FollowAccumulation {
  return {
    type: 'stream_data',
    requestId: '01'.repeat(16),
    connectionId: 'test-flow',
    enabled: true,
    found: true,
    stale: false,
    generation: '01'.repeat(16),
    flowStartCaptured: true,
    closed: false,
    clientIsLocal: true,
    directions: { clientToServer: direction(), serverToClient: direction() },
    turnsFrom: 0,
    turnsNext: null,
    lastTurn: null,
    turns: [],
    ...options,
  };
}

function content(c2s: FollowDirectionAccumulation, turns: FollowTurn[], s2c = direction()) {
  return flow({ directions: { clientToServer: c2s, serverToClient: s2c }, turns });
}

describe('renderTextBytes', () => {
  it('renders valid UTF-8, LF, TAB and markup-looking text while escaping unsafe scalars', () => {
    const payload = utf8('\ufeff<script></div>\n\té漢🙂�\u001b[2J\r\u0000\u061c\ufe0f\u{e0100}');
    expect(renderTextBytes(payload)).toBe(
      '\\u{feff}<script></div>\n\té漢🙂�\\u{001b}[2J\\u{000d}\\u{0000}\\u{061c}\\u{fe0f}\\u{e0100}',
    );
  });

  it.each([
    ['lone continuation', [0x80], '\\x80'],
    ['truncated three-byte sequence', [0xe2, 0x82], '\\xe2\\x82'],
    ['truncated four-byte sequence', [0xf0, 0x9f, 0x99], '\\xf0\\x9f\\x99'],
    ['overlong two-byte encoding', [0xc0, 0xaf], '\\xc0\\xaf'],
    ['overlong three-byte encoding', [0xe0, 0x80, 0x80], '\\xe0\\x80\\x80'],
    ['overlong four-byte encoding', [0xf0, 0x80, 0x80, 0x80], '\\xf0\\x80\\x80\\x80'],
    ['surrogate encoding', [0xed, 0xa0, 0x80], '\\xed\\xa0\\x80'],
    ['code point above U+10FFFF', [0xf4, 0x90, 0x80, 0x80], '\\xf4\\x90\\x80\\x80'],
    ['out-of-range lead byte', [0xff], '\\xff'],
  ] as const)('preserves the original bytes of %s', (_name, invalid, escaped) => {
    expect(renderTextBytes(bytes(0x41, ...invalid, 0x42, ...utf8('é'), ...invalid))).toBe('A' + escaped + 'Bé' + escaped);
  });
});

describe('renderHexRows', () => {
  it('uses 16 bytes per row, stored offsets, lowercase hex and printable ASCII only', () => {
    expect(renderHexRows(bytes(
      0x20, 0x21, 0x7e, 0x7f, 0x00, 0x09, 0x0a, 0x1f, 0xc3, 0xa9, 0xff, 0x30, 0x41, 0x5a, 0x61, 0x7a, 0x2e, 0x80,
    ), 0x120)).toEqual([
      { offset: 0x120, hex: '20 21 7e 7f 00 09 0a 1f c3 a9 ff 30 41 5a 61 7a', ascii: ' !~........0AZaz' },
      { offset: 0x130, hex: '2e 80', ascii: '..' },
    ]);
    expect(renderHexRows(bytes(), 32)).toEqual([]);
  });
});

describe('buildFollowRows', () => {
  it('interleaves turns and represents gaps and masked bytes at stored offsets', () => {
    const c2s = direction(utf8('AB**Z'), {
      gaps: [{ at: 2, missing: 1460, reason: 'missing' }, { at: 5, missing: 380, reason: 'snaplen_likely' }],
      redactedRanges: [{ start: 2, len: 2, reason: 'credential' }],
    });
    const s2c = direction(utf8('*?'), { redactedRanges: [{ start: 0, len: 1, reason: 'uncertain' }] });
    expect(buildFollowRows(content(c2s, [
      { dir: 'c2s', start: 0, len: 4, firstSeenMs: 1 },
      { dir: 's2c', start: 0, len: 2, firstSeenMs: 2 },
      { dir: 'c2s', start: 4, len: 1, firstSeenMs: 3 },
    ], s2c))).toEqual([
      { kind: 'status', status: 'gaps_missing', label: 'gaps: frames missing' },
      { kind: 'status', status: 'gaps_snaplen', label: 'gaps: snap length likely too small' },
      { kind: 'text', dir: 'c2s', offset: 0, length: 2, text: 'AB' },
      { kind: 'gap', dir: 'c2s', offset: 2, missing: 1460, reason: 'missing',
        text: '── 1460 bytes not captured (frames missing) ──' },
      { kind: 'mask', dir: 'c2s', offset: 2, length: 2, reason: 'credential', text: '**' },
      { kind: 'mask', dir: 's2c', offset: 0, length: 1, reason: 'uncertain', text: '*' },
      { kind: 'text', dir: 's2c', offset: 1, length: 1, text: '?' },
      { kind: 'text', dir: 'c2s', offset: 4, length: 1, text: 'Z' },
      { kind: 'gap', dir: 'c2s', offset: 5, missing: 380, reason: 'snaplen_likely',
        text: '── 380 bytes not captured (snap length likely too small — raise it with snaplen) ──' },
    ]);
  });

  it('rebuilds fetched text from zero so a paged character can resolve across turns', () => {
    const turns: FollowTurn[] = [
      { dir: 'c2s', start: 0, len: 2, firstSeenMs: 1 },
      { dir: 's2c', start: 0, len: 1, firstSeenMs: 2 },
      { dir: 'c2s', start: 2, len: 3, firstSeenMs: 3 },
    ];
    const s2c = direction(utf8('!'));
    expect(buildFollowRows(content(direction(bytes(0x41, 0xe2, 0x82), { storedBytes: 5 }), turns, s2c))).toEqual([
      { kind: 'status', status: 'complete', label: 'complete so far' },
      { kind: 'text', dir: 'c2s', offset: 0, length: 2, text: 'A\\xe2' },
      { kind: 'text', dir: 's2c', offset: 0, length: 1, text: '!' },
      { kind: 'text', dir: 'c2s', offset: 2, length: 1, text: '\\x82' },
    ]);
    expect(buildFollowRows(content(direction(utf8('A€Z')), turns, s2c))).toEqual([
      { kind: 'status', status: 'complete', label: 'complete so far' },
      { kind: 'text', dir: 'c2s', offset: 0, length: 2, text: 'A€' },
      { kind: 'text', dir: 's2c', offset: 0, length: 1, text: '!' },
      { kind: 'text', dir: 'c2s', offset: 2, length: 3, text: 'Z' },
    ]);
  });

  it('breaks UTF-8 at a capture gap even when the stored bytes on both sides form a character', () => {
    const c2s = direction(utf8('€'), { gaps: [{ at: 1, missing: 64, reason: 'unknown' }] });
    expect(buildFollowRows(content(c2s, [{ dir: 'c2s', start: 0, len: 3, firstSeenMs: 1 }]))).toEqual([
      { kind: 'status', status: 'gaps_unknown', label: 'gaps: unknown reason' },
      { kind: 'text', dir: 'c2s', offset: 0, length: 1, text: '\\xe2' },
      { kind: 'gap', dir: 'c2s', offset: 1, missing: 64, reason: 'unknown',
        text: '── 64 bytes not captured (unknown reason) ──' },
      { kind: 'text', dir: 'c2s', offset: 1, length: 2, text: '\\x82\\xac' },
    ]);
  });

  it('renders terminal gaps that have no associated turn or bytes', () => {
    const c2s = direction(bytes(), { gaps: [{ at: 0, missing: 12, reason: 'missing' }] });
    expect(buildFollowRows(content(c2s, []))).toEqual([
      { kind: 'status', status: 'gaps_missing', label: 'gaps: frames missing' },
      { kind: 'gap', dir: 'c2s', offset: 0, missing: 12, reason: 'missing',
        text: '── 12 bytes not captured (frames missing) ──' },
    ]);
  });

  it('defers fetched bytes and masks until their turn metadata is available', () => {
    const c2s = direction(utf8('A*'), { redactedRanges: [{ start: 1, len: 1, reason: 'unknown' }] });
    const pending = flow({
      directions: { clientToServer: c2s, serverToClient: direction() },
      turns: [{ dir: 'c2s', start: 0, len: 1, firstSeenMs: 1 }],
      turnsNext: 1,
    });
    expect(buildFollowRows(pending)).toEqual([
      { kind: 'status', status: 'loading_turns', label: 'turn order still loading' },
      { kind: 'text', dir: 'c2s', offset: 0, length: 1, text: 'A' },
    ]);
    expect(buildFollowRows({
      ...pending, turnsNext: null,
      turns: [...pending.turns, { dir: 'c2s', start: 1, len: 1, firstSeenMs: 2 }],
    })).toEqual([
      { kind: 'status', status: 'complete', label: 'complete so far' },
      { kind: 'text', dir: 'c2s', offset: 0, length: 1, text: 'A' },
      { kind: 'mask', dir: 'c2s', offset: 1, length: 1, reason: 'unknown', text: '*' },
    ]);
  });

  it('keeps both fetched directions in indexed order across a full turn page', () => {
    const turns = Array.from({ length: 258 }, (_, index): FollowTurn => ({
      dir: index % 2 === 0 ? 's2c' : 'c2s', start: Math.floor(index / 2), len: 1, firstSeenMs: index,
    }));
    const all = content(direction(utf8('C'.repeat(129))), turns, direction(utf8('S'.repeat(129))));
    const pending = buildFollowRows({ ...all, turns: turns.slice(0, 256), turnsNext: 256 });
    expect(pending).toHaveLength(257);
    expect(pending.slice(-2)).toEqual([
      { kind: 'text', dir: 's2c', offset: 127, length: 1, text: 'S' },
      { kind: 'text', dir: 'c2s', offset: 127, length: 1, text: 'C' },
    ]);
    const complete = buildFollowRows(all);
    expect(complete.slice(1, 257)).toEqual(pending.slice(1));
    expect(complete.slice(257)).toEqual([
      { kind: 'text', dir: 's2c', offset: 128, length: 1, text: 'S' },
      { kind: 'text', dir: 'c2s', offset: 128, length: 1, text: 'C' },
    ]);
  });

  it.each([
    [{ enabled: false, found: false }, 'disabled', 'not enabled'],
    [{ found: false }, 'not_retained', 'no longer retained'],
    [{ stale: true, found: false }, 'restarted', 'restarted: flow was replaced'],
    [{ busy: true, found: false }, 'busy', 'busy, try again'],
  ] as const)('reports disposition %j without carrying an earlier payload into it', (flags, status, label) => {
    const earlier = content(direction(utf8('earlier')), [{ dir: 'c2s', start: 0, len: 7, firstSeenMs: 1 }]);
    expect(buildFollowRows({ ...earlier, ...flags })).toEqual([{ kind: 'status', status, label }]);
  });

  it('does not render more than the direction cap, including a long unbroken line', () => {
    const c2s = direction(utf8('a'.repeat(262_144) + 'omitted'));
    expect(buildFollowRows(content(c2s, [
      { dir: 'c2s', start: 0, len: c2s.bytes.length, firstSeenMs: 1 },
    ]))).toEqual([
      { kind: 'status', status: 'complete', label: 'complete so far' },
      { kind: 'text', dir: 'c2s', offset: 0, length: 262_144, text: 'a'.repeat(262_144) },
    ]);
  });

  it('reports a relay port mismatch without interpreting the empty placeholder pages', () => {
    expect(buildFollowRows(flow({ found: false, unavailable: 'relay_port_mismatch' }))).toEqual([
      { kind: 'status', status: 'unavailable', label: 'unavailable', detail: 'relay port mismatch' },
    ]);
  });

  it('reports a missing flow start', () => {
    expect(buildFollowRows(flow({ flowStartCaptured: false, clientIsLocal: null }))).toEqual([
      { kind: 'status', status: 'start_missing', label: 'flow start not captured' },
    ]);
  });

  it.each([
    ['pending', 'classifying', 'classifying…'],
    ['tls', 'encrypted', 'encrypted (TLS)'],
    ['unknown', 'unknown_classification', 'unknown classification'],
  ] as const)('reports %s without decoding data for that direction', (classification, status, label) => {
    const c2s = direction(utf8('withheld'), { classification });
    expect(buildFollowRows(content(c2s, [{ dir: 'c2s', start: 0, len: 8, firstSeenMs: 1 }]))).toEqual([
      { kind: 'status', status, dir: 'c2s', label },
    ]);
  });

  it('reports an upgrade at the stored offset and only emits the cleartext prefix', () => {
    const c2s = direction(utf8('OKtail'), { classification: 'tls', tlsFrom: 2 });
    expect(buildFollowRows(content(c2s, [{ dir: 'c2s', start: 0, len: 6, firstSeenMs: 1 }]))).toEqual([
      { kind: 'status', status: 'switched_to_tls', dir: 'c2s', label: 'switched to TLS',
        detail: '── switched to TLS at byte 2 — later content is encrypted ──' },
      { kind: 'text', dir: 'c2s', offset: 0, length: 2, text: 'OK' },
    ]);
  });

  it.each([
    ['store_cap', 'store cap'],
    ['gap_limit', 'gap limit'],
    ['turn_limit', 'turn limit'],
    ['redaction_limit', 'redaction limit'],
    ['unknown', 'unknown stop reason'],
  ] as const)('reports a stored head with stop reason %s', (stoppedReason, reasonLabel) => {
    const c2s = direction(bytes(), { stoppedReason, storedBytes: 262_144, seenBytes: 1_468_006 });
    expect(buildFollowRows(content(c2s, []))).toEqual([
      { kind: 'status', status: 'head_only', dir: 'c2s', label: 'head only', stopReason: stoppedReason,
        detail: '── stored head only: 256 KiB of 1.4 MiB seen ──' },
    ]);
    expect(FOLLOW_STOP_REASON_LABELS[stoppedReason]).toBe(reasonLabel);
  });

  it('marks saturated seen-byte counts as a lower bound', () => {
    const c2s = direction(bytes(), { stoppedReason: 'store_cap', storedBytes: 262_144, seenBytes: Number.MAX_SAFE_INTEGER });
    expect(buildFollowRows(content(c2s, []))).toEqual([
      { kind: 'status', status: 'head_only', dir: 'c2s', label: 'head only', stopReason: 'store_cap',
        detail: '── stored head only: 256 KiB of ≥8 PiB seen ──' },
    ]);
  });

  it('keeps unknown turn direction visible without attributing it to either endpoint', () => {
    expect(buildFollowRows(content(direction(), [{ dir: 'unknown', start: 0, len: 1, firstSeenMs: 1 }]))).toEqual([
      { kind: 'status', status: 'unknown_direction', label: 'unknown direction' },
    ]);
  });
});
