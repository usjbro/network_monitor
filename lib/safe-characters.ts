// D10: browser payload text and the generated terminal client share this
// classification. RegExp construction keeps the ES2017 TypeScript target.
const capturedCharacters = new RegExp(
  String.raw`[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cs}\p{Cn}\uFE00-\uFE0F\u{E0100}-\u{E01EF}]`,
  'gu',
);

type EscapeOptions = { allowLfTab?: boolean };

// The installer serializes this factory into a dependency-free program.
// Keep its state explicit: the generated function has no module scope.
function createCapturedCharacterPolicy(unsafe: RegExp, cli: boolean) {
  return (text: string, options?: EscapeOptions): string => text.replace(unsafe, (character) => {
    if (options?.allowLfTab && (character === '\n' || character === '\t')) return character;
    const codePoint = character.codePointAt(0)!;
    const hex = codePoint.toString(16);
    // Preserve the terminal client's established field escape spelling.
    if (cli && codePoint < 0x100) return '\\x' + hex.padStart(2, '0');
    if (cli && codePoint <= 0xffff) return '\\u' + hex.padStart(4, '0');
    return '\\u{' + hex.padStart(4, '0') + '}';
  });
}

export const escapeCapturedText = createCapturedCharacterPolicy(capturedCharacters, false);

export function capturedCharacterPolicySource(): string {
  return `const escapeCapturedText = (${createCapturedCharacterPolicy.toString()})(${capturedCharacters}, true);`;
}
