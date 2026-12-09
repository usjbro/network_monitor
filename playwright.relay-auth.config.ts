import { defineConfig, devices } from '@playwright/test';
import fs from 'node:fs';
import { ensureE2EAgentCredential } from './e2e/agent-auth-fixture';
import { ensureRelayAuthFiles } from './e2e/relay-auth-fixture';

// KAN-105: the browser suite with RELAY_CALLER_AUTH=1. Like the default
// suite it runs one Next.js server against the fake agent on 127.0.0.1:9990,
// so it runs on its own, after that suite exits (one worker, its own port).
const agentTokenFile = ensureE2EAgentCredential();
const relayAuth = ensureRelayAuthFiles();

const PORT = 3101;

const chromiumExecutablePath = process.env.FOLLOW_TEST_CHROMIUM ?? (
  process.env.CI ? undefined : ['/opt/pw-browsers/chromium', '/usr/bin/chromium'].find(p => fs.existsSync(p))
);

export default defineConfig({
  testDir: './e2e',
  testMatch: 'relay-auth.spec.ts',
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['github'], ['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    trace: 'on-first-retry',
  },
  projects: [
    {
      name: 'chromium',
      use: {
        ...devices['Desktop Chrome'],
        ...(chromiumExecutablePath ? { launchOptions: { executablePath: chromiumExecutablePath } } : {}),
      },
    },
  ],
  webServer: {
    // As playwright.config.ts: a production build under E2E_PRODUCTION=1
    // (CI), `next dev` otherwise. Loopback only, --webpack kept.
    command: process.env.E2E_PRODUCTION === '1'
      ? `npx next build --webpack && npx next start -H 127.0.0.1 -p ${PORT}`
      : `npx next dev -H 127.0.0.1 --webpack -p ${PORT}`,
    url: `http://127.0.0.1:${PORT}`,
    reuseExistingServer: false,
    env: {
      AGENT_TOKEN_FILE: agentTokenFile,
      RELAY_CALLER_AUTH: '1',
      RELAY_TOKEN_FILE: relayAuth.tokenFile,
      RELAY_PROXY_SECRET_FILE: relayAuth.proxySecretFile,
    },
    timeout: process.env.E2E_PRODUCTION === '1' ? 300_000 : 120_000,
  },
});
