// KAN-105 (spec D1, D5, D8): the relay's credentials, created once per
// process. App Router and Pages API routes are separate bundles, so the state
// lives on globalThis, as the agent client does (lib/agent-client-singleton.ts).
import fs from 'node:fs';
import { readAgentToken } from '../agent-auth';
import { OneTimeCodes } from './codes';
import { isRelayCallerAuthEnabled } from './flag';
import { randomToken } from './secrets';
import { resolveProxySecretPath, resolveRelayTokenPath, writeRelayToken } from './token-file';

export type RelayAuth =
  | { status: 'disabled' }
  | { status: 'failed' }
  | { status: 'ready'; relayToken: string; sessionToken: string; proxySecret: string | null; codes: OneTimeCodes };

declare global {
  var __relayAuth: RelayAuth | undefined;
}

function failed(message: string): RelayAuth {
  console.error(`[relay-auth] ${message}; every API route answers 503`);
  return { status: 'failed' };
}

/** `null` when the file doesn't exist; throws when it exists but is unsafe. */
function readProxySecret(file: string): string | null {
  try {
    fs.lstatSync(file);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
  return readAgentToken(file);
}

function createRelayAuth(): RelayAuth {
  if (!isRelayCallerAuthEnabled()) return { status: 'disabled' };

  let tokenPath: string;
  try {
    tokenPath = resolveRelayTokenPath();
  } catch {
    return failed('RELAY_TOKEN_FILE must be an absolute path');
  }
  const relayToken = randomToken();
  try {
    writeRelayToken(tokenPath, relayToken);
  } catch {
    return failed(`cannot write relay token file ${tokenPath}`);
  }

  let secretPath: string;
  try {
    secretPath = resolveProxySecretPath();
  } catch {
    return failed('RELAY_PROXY_SECRET_FILE must be an absolute path');
  }
  let proxySecret: string | null;
  try {
    proxySecret = readProxySecret(secretPath);
  } catch {
    return failed(`unsafe or unreadable proxy secret file ${secretPath}`);
  }

  return { status: 'ready', relayToken, sessionToken: randomToken(), proxySecret, codes: new OneTimeCodes() };
}

export function getRelayAuth(): RelayAuth {
  globalThis.__relayAuth ??= createRelayAuth();
  return globalThis.__relayAuth;
}

export function resetRelayAuthForTests(): void {
  globalThis.__relayAuth = undefined;
}
