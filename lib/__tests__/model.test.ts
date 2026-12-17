// KAN-210: the shared data model. The fixtures are shared with the Rust
// side (capture-agent/src/model/subject.rs), so both sides give one
// device the same key.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ADDRESS_LINK_SOURCES,
  EVIDENCE_KINDS,
  canonicalIp,
  canonicalMac,
  deviceKey,
  isMacRandomized,
} from '../model';
import { SECURITY_EVIDENCE_KINDS } from '../types';

const FIXTURES = path.join(__dirname, '../../capture-agent/tests/fixtures/model');

function fixture<T>(name: string): T {
  return JSON.parse(readFileSync(path.join(FIXTURES, name), 'utf8')) as T;
}

interface FormCase {
  kind: 'mac' | 'ip';
  input: string;
  expected: string | null;
}

interface KeyCase {
  ip: string | null;
  mac: string | null;
  interfaceEpoch: number;
  expected: unknown;
}

describe('canonical forms', () => {
  for (const c of fixture<FormCase[]>('canonical_forms.json')) {
    it(`${c.kind} ${JSON.stringify(c.input)} → ${JSON.stringify(c.expected)}`, () => {
      const got = c.kind === 'mac' ? canonicalMac(c.input) : canonicalIp(c.input);
      expect(got).toBe(c.expected);
    });
  }
});

describe('device keys', () => {
  for (const c of fixture<KeyCase[]>('device_keys.json')) {
    it(`ip=${c.ip} mac=${c.mac} epoch=${c.interfaceEpoch}`, () => {
      expect(deviceKey(c.ip, c.mac, c.interfaceEpoch)).toEqual(c.expected);
    });
  }

  it('same IP in another interface epoch is another key', () => {
    expect(deviceKey('192.0.2.1', null, 1)).not.toEqual(deviceKey('192.0.2.1', null, 2));
  });

  it('reads the locally-administered bit', () => {
    expect(isMacRandomized('a8:bb:cc:dd:ee:ff')).toBe(false);
    expect(isMacRandomized('aa:bb:cc:dd:ee:ff')).toBe(true);
  });
});

describe('shared vocabulary', () => {
  it('knows the fixture address link source', () => {
    const link = fixture<{ source: string }>('address_link.json');
    expect(ADDRESS_LINK_SOURCES).toContain(link.source);
  });

  it('re-exports evidence kinds into types', () => {
    expect(SECURITY_EVIDENCE_KINDS).toBe(EVIDENCE_KINDS);
  });
});
