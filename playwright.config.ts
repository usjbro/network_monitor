import { defineConfig, devices } from '@playwright/test';
import fs from 'node:fs';
import { ensureE2EAgentCredential } from './e2e/agent-auth-fixture';
const agentTokenFile = ensureE2EAgentCredential();

const PORT = 3100;

// CI uses Playwright's pinned browser. A local test run may use the
// workspace/system Chromium or explicitly select FOLLOW_TEST_CHROMIUM.
const chromiumExecutablePath = process.env.FOLLOW_TEST_CHROMIUM ?? (
  process.env.CI ? undefined : ['/opt/pw-browsers/chromium', '/usr/bin/chromium'].find(p => fs.existsSync(p))
);

export default defineConfig({
  testDir: './e2e',
  // Each runs under its own config: playwright.follow-real.config.ts and
  // playwright.relay-auth.config.ts (KAN-105, RELAY_CALLER_AUTH=1).
  testIgnore: ['follow-stream-real.spec.ts', 'relay-auth.spec.ts'],
  // A single fake-agent TCP double (bound to the real capture agent's well-
  // known 127.0.0.1:9990) backs the one real Next.js server this config's
  // webServer starts — running more than one worker would mean two test
  // files racing to bind the same port. The whole suite is one smoke-test
  // file, so this costs nothing in practice.
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  // The 'html' report is only written to disk in CI, where a failure's
  // upload-artifact step (.github/workflows/ci.yml) needs playwright-report/
  // to exist — locally, `npx playwright show-report` after a `list`-only
  // run still works off the last run's trace via `--trace on-first-retry`.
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
    // E2E_PRODUCTION=1 (what CI sets, .github/workflows/ci.yml) builds and
    // serves a production bundle: `next build --webpack` then `next start`.
    // The IO graph spec (e2e/io-graph.spec.ts) enforces its one-frame
    // budget only in that mode, since `next dev` renders twice (StrictMode)
    // and adds dev-only checks, so its timings are not the shipped code's.
    //
    // Unset (the local default), it runs `next dev`, matching this repo's
    // own `npm run dev` convention and starting much faster. Both keep the
    // loopback-only `-H 127.0.0.1` bind and the `--webpack` flag CLAUDE.md
    // says not to drop.
    command: process.env.E2E_PRODUCTION === '1'
      ? `npx next build --webpack && npx next start -H 127.0.0.1 -p ${PORT}`
      : `npx next dev -H 127.0.0.1 --webpack -p ${PORT}`,
    url: `http://127.0.0.1:${PORT}`,
    reuseExistingServer: false,
    env: { AGENT_TOKEN_FILE: agentTokenFile },
    timeout: process.env.E2E_PRODUCTION === '1' ? 300_000 : 120_000,
  },
});
