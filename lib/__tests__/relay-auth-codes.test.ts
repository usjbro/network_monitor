// KAN-105 Task 1: one-time sign-in codes (spec D3, D7).
import { expect, test } from 'vitest';
import { CODE_TTL_MS, MAX_CODES, OneTimeCodes } from '../relay-auth/codes';

function clock(start = 1_000_000) {
  let now = start;
  return { now: () => now, advance: (ms: number) => { now += ms; } };
}

test('the spec values', () => {
  expect(CODE_TTL_MS).toBe(60_000);
  expect(MAX_CODES).toBe(4);
});

test('a code is 64 lowercase hex characters and works exactly once', () => {
  const codes = new OneTimeCodes();
  const code = codes.issue();
  expect(code).toMatch(/^[0-9a-f]{64}$/);
  expect(codes.redeem(code)).toBe(true);
  expect(codes.redeem(code)).toBe(false);
});

test('a code works at its TTL and not one millisecond after', () => {
  const t = clock();
  const codes = new OneTimeCodes(t.now);
  const atLimit = codes.issue();
  const late = codes.issue();
  t.advance(CODE_TTL_MS);
  expect(codes.redeem(atLimit)).toBe(true);
  t.advance(1);
  expect(codes.redeem(late)).toBe(false);
});

test('a clock stepped backwards cannot hide an expired code behind a live one', () => {
  let now = 1000;
  const codes = new OneTimeCodes(() => now);
  const a = codes.issue();
  now = 0;
  const b = codes.issue();
  now = 60_500; // a is 59.5 s old, b is 60.5 s old
  expect(codes.redeem(b)).toBe(false);
  expect(codes.redeem(a)).toBe(true);
});

test('a fifth code evicts the oldest', () => {
  const codes = new OneTimeCodes();
  const issued = Array.from({ length: MAX_CODES + 1 }, () => codes.issue());
  expect(codes.redeem(issued[0])).toBe(false);
  for (const code of issued.slice(1)) expect(codes.redeem(code)).toBe(true);
});

test('codes are distinct', () => {
  const codes = new OneTimeCodes();
  expect(new Set([codes.issue(), codes.issue(), codes.issue()]).size).toBe(3);
});

test.each(['', 'a'.repeat(63), 'a'.repeat(65), 'A'.repeat(64), 'z'.repeat(64)])('rejects malformed %j', (value) => {
  const codes = new OneTimeCodes();
  codes.issue();
  expect(codes.redeem(value)).toBe(false);
});
