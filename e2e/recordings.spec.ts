import { test, expect } from '@playwright/test';
import { FakeAgentDouble } from './fake-agent';

// KAN-327 stage 3: the Recordings panel in the Packets tab. This suite runs
// with QUERY_SERVICE unset, so the relay's routes are 404 and the panel
// stays hidden; the second test stands in for the relay's answers in the
// browser to show the panel with a real finalized event from the agent.

const RUN = '0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90';
const FINALIZED = {
  type: 'capture_file_finalized',
  path: '/tmp/netmon-e2e/run1-3.pcapng',
  runId: RUN,
  segment: 3,
  bytes: 4096,
  sha256: 'ab'.repeat(32),
  packets: 12,
  backpressureDrops: 0,
  reason: 'stopped',
};

let agent: FakeAgentDouble;

test.beforeAll(async () => {
  agent = new FakeAgentDouble();
  await agent.start();
});

test.afterAll(async () => {
  await agent.stop();
});

test('with QUERY_SERVICE off the handover and remove routes are 404 and the panel is hidden', async ({ page, request }) => {
  const res = await request.post('/api/captures/index', { data: { runId: RUN, segment: 3 } });
  expect(res.status()).toBe(404);
  const removed = await request.post('/api/captures/remove', { data: { recordingId: `${RUN}-3` } });
  expect(removed.status()).toBe(404);
  await page.goto('/');
  await expect(page.getByText(/capture agent not connected/i)).toBeHidden({ timeout: 15_000 });
  const asked = page.waitForResponse((r) => r.url().endsWith('/api/query'));
  await page.getByRole('button', { name: /LIVE PCAP/ }).click();
  expect((await asked).status()).toBe(404);
  await expect(page.getByTestId('recordings-panel')).toHaveCount(0);
});

test('a finalized file can be handed over by runId and segment', async ({ page }) => {
  let handedOver: unknown = null;
  await page.route('**/api/query', (route) =>
    route.fulfill({ json: { status: 'complete', recordings: [], capBytes: 100 * 1024 * 1024, usedBytes: 0 } }),
  );
  await page.route('**/api/captures/index', (route) => {
    handedOver = route.request().postDataJSON();
    return route.fulfill({ status: 202, json: { status: 'queued', recordingId: `${RUN}-3` } });
  });
  await page.goto('/');
  await expect(page.getByText(/capture agent not connected/i)).toBeHidden({ timeout: 15_000 });
  await page.getByRole('button', { name: /LIVE PCAP/ }).click();
  await expect(page.getByTestId('recordings-panel')).toBeVisible();
  agent.send(FINALIZED);
  const row = page.getByTestId('finalized-file');
  await expect(row).toContainText('run1-3.pcapng');
  await row.getByRole('button', { name: 'Index' }).click();
  await expect(row).toContainText('queued');
  expect(handedOver).toEqual({ runId: RUN, segment: 3 });
});
