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

/**
 * KAN-105 (spec D10): the relay's answer to a client's challenge.
 * HMAC-SHA256 under the relay token over the nonce and the address the
 * client connected to, so a server elsewhere that forwards the challenge
 * to the real relay gets back a proof for the wrong address.
 */
export function relayProof(relayToken: string, nonce: string, authority: string): string {
  return crypto.createHmac('sha256', relayToken).update(`relay-proof:v1:${nonce}:${authority}`).digest('hex');
}
