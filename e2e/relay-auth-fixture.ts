import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface RelayAuthFiles {
  /** RELAY_TOKEN_FILE: the relay writes it on its first guarded request. */
  tokenFile: string;
  /** RELAY_PROXY_SECRET_FILE: never created, so no request passes as Caddy. */
  proxySecretFile: string;
}

/**
 * KAN-105: private relay credential paths for the flag-on suite, created by
 * the runner and inherited by workers and Next. They keep the relay away
 * from the operator's ~/.network-monitor files.
 */
export function ensureRelayAuthFiles(): RelayAuthFiles {
  let dir = process.env.NETWORK_MONITOR_E2E_RELAY_AUTH_DIR;
  if (!dir) {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'network-monitor-e2e-relay-'));
    fs.chmodSync(dir, 0o700);
    process.env.NETWORK_MONITOR_E2E_RELAY_AUTH_DIR = dir;
    const created = dir;
    // Only the creator removes its own directory, after runner teardown.
    process.once('exit', () => fs.rmSync(created, { recursive: true, force: true }));
  }
  return {
    tokenFile: path.join(dir, 'relay-token'),
    proxySecretFile: path.join(dir, 'relay-proxy-secret'),
  };
}
