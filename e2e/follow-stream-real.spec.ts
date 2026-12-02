import { setTimeout as delay } from 'node:timers/promises';
import { expect, test, type Page, type Request, type Response } from '@playwright/test';
import { FOLLOW_LIMITS, type FollowRequest, type FollowResponse } from '../lib/types';
import { openRealReplay, type ReplayServer } from './real-replay-server';
import { bothLocalIds, connectionId, credentialMask, fixturePorts, hostileText, maskedRequest, pagingTail, pagingText, responseText, tlsUpgradePrefix } from './follow-replay-fixture';

function isFollowRequest(request: Request) {
  return new URL(request.url()).pathname === '/api/follow-stream' && request.method() === 'POST';
}

function isFollowResponse(response: Response) {
  return isFollowRequest(response.request());
}

async function selectConnection(page: Page, port: number, id = connectionId(port)) {
  await page.getByTestId('tab-connections').click();
  await page.locator(`[data-connection-row="${id}"]`).click();
}

async function followBody(reply: Response, port: number, id = connectionId(port)): Promise<FollowResponse> {
  expect(reply.status()).toBe(200);
  const body: FollowResponse = await reply.json();
  expect(body).toMatchObject({ enabled: true, found: true, stale: false, connectionId: id });
  return body;
}

async function view(page: Page, port: number, id = connectionId(port)): Promise<FollowResponse> {
  await selectConnection(page, port, id);
  const response = page.waitForResponse(isFollowResponse);
  await page.getByRole('button', { name: /^follow stream$/i }).click();
  return followBody(await response, port, id);
}

// The fixture's HTTP conversation (port 51000), as Follow Stream must show it.
function expectHttpExchange(reply: FollowResponse) {
  expect(Buffer.from(reply.directions.clientToServer.dataBase64, 'base64').toString()).toBe(maskedRequest);
  expect(reply.directions.clientToServer.redactedRanges).toEqual([credentialMask]);
  expect(Buffer.from(reply.directions.serverToClient.dataBase64, 'base64').toString()).toBe(responseText);
}

// Both endpoints on this host, as on loopback: one conversation, not one row
// per direction (docs/superpowers/specs/2026-11-29-follow-stream-local-flow-and-expiry-design.md).
// Swapped, the client sorts after the server, so client/server roles must come
// from the handshake, not from the canonical endpoint order.
for (const { speed, swapped } of [{ speed: 'fast', swapped: false }, { speed: 'realtime', swapped: true }] as const) {
  test.describe(`real TCP capture replay with both endpoints local (${speed}, client sorts ${swapped ? 'after' : 'before'} server)`, () => {
    let server: ReplayServer;
    test.beforeAll(async () => {
      test.setTimeout(75000);
      server = await openRealReplay(speed, { localAddrs: '192.0.2.1,198.51.100.80', swapEndpoints: swapped });
    });
    test.afterAll(async () => { await server?.close(); });

    test('shows one row per conversation and follows both directions by handshake role', async ({ page }) => {
      await page.goto(server.url);
      await page.getByTestId('tab-connections').click();
      const expected = fixturePorts.map(port => bothLocalIds(port, swapped));
      for (const { id } of expected) await expect(page.locator(`[data-connection-row="${id}"]`)).toHaveCount(1);
      const rows = await page.locator('[data-connection-row]').evaluateAll(els => els.map(el => el.getAttribute('data-connection-row')));
      expect(rows.sort()).toEqual(expected.map(({ id }) => id).sort());
      const http = bothLocalIds(51000, swapped);
      const reply = await view(page, 51000, http.id);
      expect(reply).toMatchObject({ closed: true, flowStartCaptured: true, clientIsLocal: http.clientIsLocal });
      expectHttpExchange(reply);
      const panel = page.getByRole('region', { name: 'Follow Stream' });
      await expect(panel.getByText(hostileText, { exact: false }).first()).toBeVisible();
    });
  });
}

for (const speed of ['fast', 'realtime'] as const) {
  test.describe(`real TCP capture replay at ${speed} speed`, () => {
    let server: ReplayServer;
    test.beforeAll(async () => {
      test.setTimeout(75000);
      server = await openRealReplay(speed);
    });
    test.afterAll(async () => { await server?.close(); });

    test('reassembles, renders and downloads both masked directions without leaking to SSE', async ({ page, browser }) => {
      const other = await browser.newContext();
      try {
        const observer = await other.newPage();
        const cdp = await other.newCDPSession(observer);
        await cdp.send('Network.enable');
        let observerUpdates = 0;
        let leaked = false;
        cdp.on('Network.eventSourceMessageReceived', ({ data }) => {
          if (data.includes('"type":"connections_snapshot"') && data.includes(connectionId(51000))) observerUpdates++;
          if (data.includes('"stream_data"') || data.includes('"dataBase64"') || data.includes('fixture-markup')) leaked = true;
        });
        await observer.goto(server.url);
        await expect.poll(() => observerUpdates).toBeGreaterThan(0);
        let followPosts = 0;
        page.on('request', request => { if (isFollowRequest(request)) followPosts++; });
        await page.goto(server.url);
        const reply = await view(page, 51000);
        expect(reply).toMatchObject({ closed: true, flowStartCaptured: true, clientIsLocal: true });
        expectHttpExchange(reply);
        const panel = page.getByRole('region', { name: 'Follow Stream' });
        const literalMarkup = panel.getByText(hostileText, { exact: false }).first();
        await expect(panel.getByText(/complete so far/i).first()).toBeVisible();
        await expect(literalMarkup).toBeVisible();
        await expect(page.locator('#fixture-markup')).toHaveCount(0);
        await expect(panel.getByRole('button', { name: 'Load more' })).toBeEnabled();
        const postsAfterOpen = followPosts;

        await panel.getByRole('button', { name: 'Hex', exact: true }).click();
        await expect(panel.getByText('48 54 54 50 2f 31 2e 31', { exact: false })).toBeVisible();
        await expect(literalMarkup).toHaveCount(0);
        await expect(page.locator('#fixture-markup')).toHaveCount(0);
        await panel.getByRole('button', { name: 'Text', exact: true }).click();
        await expect(literalMarkup).toBeVisible();
        await expect(page.locator('#fixture-markup')).toHaveCount(0);

        await panel.getByRole('button', { name: 'Save', exact: true }).click();
        await expect(panel.getByText('Gaps or partial data may be present. The file contains only the fetched, masked bytes in order. Missing bytes are omitted.')).toBeVisible();
        for (const [direction, filename, expected] of [
          ['c2s', 'stream-1.bin', maskedRequest],
          ['s2c', 'stream-2.bin', responseText],
        ] as const) {
          await panel.getByRole('combobox', { name: /^Direction\b/ }).selectOption(direction);
          const [download] = await Promise.all([
            page.waitForEvent('download'),
            panel.getByRole('button', { name: 'Download', exact: true }).click(),
          ]);
          try {
            expect(download.suggestedFilename()).toBe(filename);
            const chunks: Buffer[] = [];
            for await (const chunk of await download.createReadStream()) chunks.push(Buffer.from(chunk));
            const bytes = Buffer.concat(chunks);
            expect(bytes).toEqual(Buffer.from(expected));
            expect(bytes.includes('fixture-only')).toBe(false);
          } finally {
            await download.delete();
          }
        }
        const count = observerUpdates;
        await expect.poll(() => observerUpdates).toBeGreaterThan(count);
        expect(followPosts).toBe(postsAfterOpen);
        expect(leaked).toBe(false);
      } finally { await other.close(); }
    });

    test('keeps a real content response out of inspected runtime outputs', async ({ page, request }) => {
      await page.goto(server.url);
      await selectConnection(page, 51007);
      const reply = await request.post(server.url + '/api/follow-stream', {
        data: { connectionId: connectionId(51007), c2s: { offset: 0 }, s2c: { offset: 0 } },
      });
      expect(reply.status()).toBe(200);
      expect(reply.headers()['cache-control']).toContain('no-store');
      const body: FollowResponse = await reply.json();
      const encoded = Buffer.from(server.auditPayload).toString('base64');
      expect(body.directions.clientToServer.dataBase64 === encoded).toBe(true);
      await server.checkOutputs();
    });

    for (const [port, status, reason] of [
      [51001, 'gaps: frames missing', 'missing'],
      [51002, 'gaps: snap length likely too small', 'snaplen_likely'],
      [51003, 'encrypted (TLS)', 'tls'],
      [51004, 'switched to TLS', 'upgrade'],
      [51005, 'classifying', 'pending'],
    ] as const) {
      test(`shows ${status} from the recorded packet clock`, async ({ page }) => {
        await page.goto(server.url);
        // Even a focused run must cross the 2 s classifier deadline in wall
        // time after EOF. Replay time stays at the last packet.
        if (reason === 'pending') await delay(2100);
        const reply = await view(page, port);
        const dir = reply.directions.clientToServer;
        await expect(page.getByText(status, { exact: false }).first()).toBeVisible();
        if (reason === 'missing' || reason === 'snaplen_likely') {
          expect(dir.gaps).toEqual([{ at: 7, missing: 4, reason }]);
          expect(Buffer.from(dir.dataBase64, 'base64').toString()).toBe('prefix\n****\nvisible\n');
          expect(dir.redactedRanges).toEqual([{ start: 7, len: 4, reason: 'uncertain' }]);
        } else if (reason === 'upgrade') {
          expect(dir).toMatchObject({ classification: 'tls', tlsFrom: 20480 });
          expect(Buffer.from(dir.dataBase64, 'base64').toString()).toBe(tlsUpgradePrefix);
        } else {
          expect(dir.classification).toBe(reason);
          expect(dir.dataBase64).toBe('');
        }
      });
    }

    test('drains the recorded pages once and probes again only on Load more', async ({ page }) => {
      const requests: FollowRequest[] = [];
      const responses: Response[] = [];
      let overlapping = false;
      page.on('request', request => {
        if (!isFollowRequest(request)) return;
        overlapping ||= requests.length !== responses.length;
        requests.push(request.postDataJSON());
      });
      page.on('response', response => { if (isFollowResponse(response)) responses.push(response); });
      await page.goto(server.url);
      await selectConnection(page, 51006);
      expect(requests).toHaveLength(0);

      await page.getByRole('button', { name: /^follow stream$/i }).click();
      const tail = page.getByText(pagingTail.trim(), { exact: false }).first();
      const loadMore = page.getByRole('button', { name: /^load more$/i });
      await expect(tail).toBeVisible();
      await expect(loadMore).toBeEnabled();
      expect(requests.map(query => query.c2s.offset)).toEqual([0, FOLLOW_LIMITS.pageBytes, pagingText.length]);
      expect(responses).toHaveLength(3);
      const [first, second, terminal] = await Promise.all(responses.map(response => followBody(response, 51006)));
      expect(first.generation).toBeTruthy();
      expect([second.generation, terminal.generation]).toEqual([first.generation, first.generation]);

      const firstPage = first.directions.clientToServer;
      const secondPage = second.directions.clientToServer;
      const emptyTail = { offset: pagingText.length, nextOffset: pagingText.length, dataBase64: '' };
      expect(firstPage).toMatchObject({ offset: 0, nextOffset: FOLLOW_LIMITS.pageBytes, storedBytes: pagingText.length });
      expect(secondPage).toMatchObject({ offset: FOLLOW_LIMITS.pageBytes, nextOffset: pagingText.length });
      expect(terminal.directions.clientToServer).toMatchObject(emptyTail);
      expect(Buffer.concat([firstPage, secondPage].map(direction => Buffer.from(direction.dataBase64, 'base64'))).toString())
        .toBe(pagingText);

      // The agent has reached EOF. One open drains the known pages and the
      // terminal probe; subsequent checks at that offset are user-driven.
      await delay(2100);
      expect(requests).toHaveLength(3);
      const continuation = page.waitForResponse(isFollowResponse);
      await loadMore.click();
      const latest = await followBody(await continuation, 51006);
      expect(requests).toHaveLength(4);
      expect(requests[3]).toMatchObject({ generation: first.generation, c2s: { offset: pagingText.length } });
      expect(latest.generation).toBe(first.generation);
      expect(latest.directions.clientToServer).toMatchObject(emptyTail);
      await expect(tail).toBeVisible();
      expect(overlapping).toBe(false);
    });
  });
}
