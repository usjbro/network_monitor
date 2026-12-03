// KAN-105 (spec D8): relay caller authentication is off unless
// RELAY_CALLER_AUTH is exactly "1", like FOLLOW_STREAM.
export function isRelayCallerAuthEnabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  return env.RELAY_CALLER_AUTH === '1';
}
