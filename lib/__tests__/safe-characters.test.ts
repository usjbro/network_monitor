import { describe, expect, it } from 'vitest';
import { escapeCapturedText } from '../safe-characters';

describe('escapeCapturedText', () => {
  it('makes terminal controls visible and retains LF and TAB only in payload mode', () => {
    const text = '\u001b[2J \u001b]8;;https://example.test\u0007click\u001b]8;;\u0007\rX\u0000\u009b\n\t';
    const escaped = '\\u{001b}[2J \\u{001b}]8;;https://example.test\\u{0007}click\\u{001b}]8;;\\u{0007}\\u{000d}X\\u{0000}\\u{009b}';
    expect(escapeCapturedText(text)).toBe(escaped + '\\u{000a}\\u{0009}');
    expect(escapeCapturedText(text, { allowLfTab: true })).toBe(escaped + '\n\t');
  });

  it('escapes every bidirectional control along with the other format characters', () => {
    const text = '\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069' +
      '\u00ad\u2060\u200b\u200c\u200d\ufeff\u{e0001}\u{e0061}\u{e007f}';
    expect(escapeCapturedText(text)).toBe(
      '\\u{061c}\\u{200e}\\u{200f}\\u{202a}\\u{202b}\\u{202c}\\u{202d}\\u{202e}\\u{2066}\\u{2067}\\u{2068}\\u{2069}' +
      '\\u{00ad}\\u{2060}\\u{200b}\\u{200c}\\u{200d}\\u{feff}\\u{e0001}\\u{e0061}\\u{e007f}',
    );
  });

  it('escapes both variation-selector ranges, separators, private use, lone surrogates and unassigned points', () => {
    expect(escapeCapturedText('\ufe00\ufe0f\u{e0100}\u{e01ef}\u2028\u2029\ue000\u{f0000}\ud800X\udfff\u0378')).toBe(
      '\\u{fe00}\\u{fe0f}\\u{e0100}\\u{e01ef}\\u{2028}\\u{2029}\\u{e000}\\u{f0000}\\u{d800}X\\u{dfff}\\u{0378}',
    );
  });

  it('preserves printable Unicode, markup-looking text and a literal source escape', () => {
    expect(escapeCapturedText('é🙂<script></div> \\u061c \u061c')).toBe('é🙂<script></div> \\u061c \\u{061c}');
  });
});
