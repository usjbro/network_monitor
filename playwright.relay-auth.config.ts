import { fakeAgentConfig } from './e2e/fake-agent-config';
import { ensureRelayAuthFiles } from './e2e/relay-auth-fixture';

// KAN-105: the browser suite with RELAY_CALLER_AUTH=1, against the same fake
// agent as playwright.config.ts, so it runs after that suite exits. The
// relay's credential files live in a private temp directory, never in the
// operator's ~/.network-monitor.
const relayAuth = ensureRelayAuthFiles();

export default fakeAgentConfig({
  port: 3101,
  testMatch: 'relay-auth.spec.ts',
  env: {
    RELAY_CALLER_AUTH: '1',
    RELAY_TOKEN_FILE: relayAuth.tokenFile,
    RELAY_PROXY_SECRET_FILE: relayAuth.proxySecretFile,
  },
});
