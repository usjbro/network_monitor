// KAN-105: random values and constant-time comparison for relay credentials.
import crypto from 'node:crypto';

/** 32 random bytes as 64 lowercase hex characters. */
export function randomToken(): string {
  return crypto.randomBytes(32).toString('hex');
}

/** Constant-time equality; unequal lengths are unequal without comparing. */
export function sameSecret(a: string, b: string): boolean {
  const left = Buffer.from(a, 'latin1');
  const right = Buffer.from(b, 'latin1');
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}
