import { test, expect, type APIRequestContext } from '@playwright/test';
import { readAgentToken } from '../lib/agent-auth';
import { FakeAgentDouble } from './fake-agent';
import { ensureRelayAuthFiles } from './relay-auth-fixture';

// KAN-105 Task 6: the real browser against a relay started with
// RELAY_CALLER_AUTH=1 (playwright.relay-auth.config.ts). Sign-in through the
// `#auth=` fragment, the notices for a reused link and a missing session,
// and every guarded route refusing a caller without a credential.

// Every API route the guard protects (the session routes have their own rules).
const GUARDED_ROUTES = [
  ['GET', '/api/stream'],
  ['GET', '/api/install'],
  ['POST', '/api/control'],
  ['POST', '/api/enrichment/control'],
  ['POST', '/api/enrichment/lookup'],
  ['POST', '/api/geoip/control'],
  ['POST', '/api/traceroute/start'],
  ['POST', '/api/follow-stream'],
  ['POST', '/api/tcp-samples'],
] as const;

let agent: FakeAgentDouble;

test.beforeAll(async () => {
  agent = new FakeAgentDouble();
  await agent.start();
});

test.afterAll(async () => {
  await agent.stop();
});

/** The relay token, which the relay writes on its first guarded request. */
async function relayToken(request: APIRequestContext): Promise<string> {
  const { tokenFile } = ensureRelayAuthFiles();
  await expect.poll(async () => (await request.post('/api/session/bootstrap')).status()).toBe(401);
  return readAgentToken(tokenFile);
}

/** What `npm run open` does: trade the relay token for a one-time code. */
async function signInCode(request: APIRequestContext): Promise<string> {
  const token = await relayToken(request);
  const reply = await request.post('/api/session/bootstrap', { headers: { Authorization: `Bearer ${token}` } });
  expect(reply.status()).toBe(200);
  const { code } = await reply.json();
  expect(code).toMatch(/^[0-9a-f]{64}$/);
  return code;
}

test('a sign-in link signs the browser in, and a control reaches the agent', async ({ page, request }) => {
  const code = await signInCode(request);
  await page.goto('/#auth=' + code);

  // The code leaves the address bar at once, before anything else can read it.
  await expect.poll(() => new URL(page.url()).hash).toBe('');
  await expect(page.getByText(/capture agent not connected/i)).toBeHidden({ timeout: 15_000 });
  await expect(page.getByRole('alert').filter({ hasText: /npm run open/ })).toHaveCount(0);

  const commandInput = page.getByPlaceholder(/Type CLI command/i);
  await commandInput.fill('pause');
  await commandInput.press('Enter');
  await agent.waitForControlMessage(
    (msg) => typeof msg === 'object' && msg !== null && (msg as { type?: string }).type === 'pause'
  );
});

test('a sign-in link already used shows the link-invalid notice', async ({ browser, request, baseURL }) => {
  const code = await signInCode(request);
  const first = await browser.newContext({ baseURL });
  const firstPage = await first.newPage();
  await firstPage.goto('/#auth=' + code);
  await expect(firstPage.getByText(/capture agent not connected/i)).toBeHidden({ timeout: 15_000 });
  await first.close();

  const second = await browser.newContext({ baseURL });
  const page = await second.newPage();
  // The feed opens after the failed exchange and gets its own 401, which
  // must not replace the link notice with "Not signed in".
  const feedRefused = page.waitForResponse(r => new URL(r.url()).pathname === '/api/stream' && r.status() === 401);
  await page.goto('/#auth=' + code);
  await feedRefused;
  await expect(page.getByText('This sign-in link has expired or was already used.', { exact: false })).toBeVisible();
  await expect(page.getByText('Not signed in.', { exact: false })).toHaveCount(0);
  await expect.poll(() => new URL(page.url()).hash).toBe('');
  await second.close();
});

test('without a stored session the page shows the signed-out notice', async ({ page, request }) => {
  await page.goto('/#auth=' + await signInCode(request));
  await expect(page.getByText(/capture agent not connected/i)).toBeHidden({ timeout: 15_000 });

  await page.evaluate(() => window.localStorage.clear());
  await page.reload();
  await expect(page.getByText('Not signed in.', { exact: false })).toBeVisible();
});

test('every guarded route refuses a caller without a credential', async ({ request }) => {
  await relayToken(request);
  for (const [method, route] of GUARDED_ROUTES) {
    const reply = await request.fetch(route, { method, data: method === 'POST' ? {} : undefined, timeout: 10_000 });
    expect(reply.status(), `${method} ${route}`).toBe(401);
    expect(await reply.json(), `${method} ${route}`).toEqual({ error: 'unauthorized' });
  }
});

test('a valid bearer with a forged X-Mtls-Verified is refused', async ({ request }) => {
  const token = await relayToken(request);
  for (const [method, route] of GUARDED_ROUTES) {
    const reply = await request.fetch(route, {
      method,
      data: method === 'POST' ? {} : undefined,
      timeout: 10_000,
      headers: { Authorization: `Bearer ${token}`, 'X-Mtls-Verified': 'true' },
    });
    expect(reply.status(), `${method} ${route}`).toBe(401);
  }
});
