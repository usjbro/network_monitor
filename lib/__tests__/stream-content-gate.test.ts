import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import { isStreamContentAllowed } from '../stream-content-gate';

it('keeps Follow content policy independent of decrypted-payload policy', () => {
  const source = readFileSync(join(__dirname, '../stream-content-gate.ts'), 'utf8');
  expect(source).not.toMatch(/from\s+['"][^'"]*decrypted-payload-gate/);
  for (const value of [undefined, 'true', 'false', '', 'TRUE']) {
    const headers = new Headers();
    if (value !== undefined) headers.set('x-mtls-verified', value);
    expect(isStreamContentAllowed(new Request('http://localhost/', { headers }))).toBe(value === undefined || value === 'true');
  }
});
