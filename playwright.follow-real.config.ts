import { defineConfig, devices } from '@playwright/test';
import { existsSync } from 'node:fs';

// CI installs the revision pinned by Playwright. Local workspaces may use
// the sandbox's Chromium or a system installation.
const chromium = process.env.FOLLOW_TEST_CHROMIUM ?? (
  process.env.CI ? undefined : ['/opt/pw-browsers/chromium', '/usr/bin/chromium'].find(existsSync)
);

export default defineConfig({
  testDir: './e2e',
  testMatch: 'follow-stream-real.spec.ts',
  workers: 1,
  timeout: 60000,
  expect: { timeout: 12000 },
  use: {
    ...devices['Desktop Chrome'],
    ...(chromium ? { launchOptions: { executablePath: chromium } } : {}),
  },
});
