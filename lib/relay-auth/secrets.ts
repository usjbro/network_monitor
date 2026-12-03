// KAN-105: random values and constant-time comparison for relay credentials.
import crypto from 'node:crypto';

/** 32 random bytes as 64 lowercase hex characters. */
export function randomToken(): string {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * Constant-time equality over UTF-8 bytes (not latin1, which would fold
 * characters above U+00FF onto their low byte); unequal byte lengths are
 * unequal without comparing.
 */
export function sameSecret(a: string, b: string): boolean {
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}
