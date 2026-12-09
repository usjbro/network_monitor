import { fakeAgentConfig } from './e2e/fake-agent-config';

export default fakeAgentConfig({
  port: 3100,
  // Each runs under its own config: playwright.follow-real.config.ts and
  // playwright.relay-auth.config.ts (KAN-105, RELAY_CALLER_AUTH=1).
  testIgnore: ['follow-stream-real.spec.ts', 'relay-auth.spec.ts'],
});
