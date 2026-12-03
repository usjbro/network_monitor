// KAN-105 (spec D3, D7): single-use sign-in codes for the browser.
import { performance } from 'node:perf_hooks';
import { randomToken, sameSecret } from './secrets';

export const MAX_CODES = 4;
export const CODE_TTL_MS = 60_000;

const CODE = /^[0-9a-f]{64}$/;

export class OneTimeCodes {
  // Oldest first, so eviction takes the head.
  private readonly issued: { code: string; at: number }[] = [];

  // Monotonic by default: a wall clock stepped backwards must not stretch a
  // code past CODE_TTL_MS.
  constructor(private readonly now: () => number = () => performance.now()) {}

  issue(): string {
    this.dropExpired();
    if (this.issued.length >= MAX_CODES) this.issued.shift();
    const code = randomToken();
    this.issued.push({ code, at: this.now() });
    return code;
  }

  /** True once for a live code; the code is gone afterwards either way. */
  redeem(code: string): boolean {
    this.dropExpired();
    if (!CODE.test(code)) return false;
    // Compare against every entry so the time taken doesn't depend on which one matches.
    let match = -1;
    this.issued.forEach((entry, i) => {
      if (sameSecret(entry.code, code)) match = i;
    });
    if (match === -1) return false;
    this.issued.splice(match, 1);
    return true;
  }

  /** Checks every entry, so an out-of-order clock can't hide an expired code behind a live one. */
  private dropExpired(): void {
    const now = this.now();
    for (let i = this.issued.length - 1; i >= 0; i--) {
      if (now - this.issued[i].at > CODE_TTL_MS) this.issued.splice(i, 1);
    }
  }
}
