import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fakeAgentConfig } from './e2e/fake-agent-config';

// KAN-331: the dashboard pages with DASHBOARDS=1, against a fresh dashboard
// directory in a private temp folder (never the repo's .data/). Runs after
// the default suite, like playwright.relay-auth.config.ts.
const dashboardDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nm-dashboards-e2e-'));

export default fakeAgentConfig({
  port: 3102,
  testMatch: 'dashboards.spec.ts',
  env: { DASHBOARDS: '1', DASHBOARD_DIR: dashboardDir },
});
