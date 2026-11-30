// Real Next App/Pages bundles and HTTP transport, with an authenticated TCP
// double. The separate follow-stream-real suite owns real capture acceptance.
import { expect, test } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import net from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { ensureE2EAgentCredential } from './agent-auth-fixture';
import { FakeAgentDouble } from './fake-agent';

let agent: FakeAgentDouble;
const ID = 'Tcp-192.0.2.1:51000-198.51.100.80:80';
const GEN = '00000000feedbeef:1';
const CONTENT = 'fixture response\n'.repeat(1800);
const input = { connectionId: ID, c2s: { offset: 0 }, s2c: { offset: 0 }, turnsFrom: 0 };
const LOOPBACK = '127.0.0.1';

function response(requestId: string) {
  const direction = (text: string) => ({
    classification: 'cleartext', tlsFrom: null, offset: 0,
    nextOffset: Buffer.byteLength(text), storedBytes: Buffer.byteLength(text),
    seenBytes: Buffer.byteLength(text), stoppedReason: null, gaps: [],
    conflictingOverlapBytes: 0, redactedRanges: [], dataBase64: Buffer.from(text).toString('base64'),
  });
  const turn = { dir: 's2c', start: 0, len: Buffer.byteLength(CONTENT), firstSeenMs: 1 };
  return {
    type: 'stream_data', requestId, connectionId: ID, enabled: true, found: true,
    stale: false, generation: GEN, flowStartCaptured: true, closed: true, clientIsLocal: true,
    directions: { clientToServer: direction(''), serverToClient: direction(CONTENT) },
    turnsFrom: 0, turnsNext: null, turns: [turn], lastTurn: { ...turn, index: 0 },
  };
}

test.beforeAll(async () => {
  agent = new FakeAgentDouble();
  agent.responder = request => request.type === 'get_stream' ? response(String(request.requestId)) : null;
  await agent.start();
});
test.afterAll(async () => { await agent.stop(); });

test('App stream and Pages Follow share one authenticated connection and exclude replies from SSE', async ({ page, request, baseURL }) => {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('Network.enable');
  const events: string[] = [];
  cdp.on('Network.eventSourceMessageReceived', event => events.push(event.data));
  await page.goto('/');
  await expect.poll(() => agent.authenticatedConnectionCount).toBe(1);
  const initial = events.length;
  agent.send({ type: 'capture_stats', stats: { received: 0, dropped: 0, ifDropped: 0, relayLaggedEvents: 0, unparseableFrames: 0, totalConnectionsObserved: 0, capacityEvictions: 0, idleEvictions: 0 } });
  await expect.poll(() => events.length).toBeGreaterThan(initial);
  const reply = await request.post('/api/follow-stream', {
    headers: { 'sec-fetch-site': 'same-origin' }, data: input,
  });
  expect(reply.status()).toBe(200);
  const json = await reply.json();
  expect(Buffer.from(json.directions.serverToClient.dataBase64, 'base64').toString()).toBe(CONTENT);
  const control = await agent.waitForControlMessage(value => (value as { type: string }).type === 'get_stream') as Record<string, unknown>;
  expect(control.relayPort).toBe(Number(new URL(baseURL!).port));
  expect(control.requestId).toMatch(/^[0-9a-f]{32}$/);
  // Inject a late/unknown reply directly on the real authenticated socket.
  agent.send(response('ffffffffffffffffffffffffffffffff'));
  const after = events.length;
  agent.send({ type: 'capture_stats', stats: { received: 0, dropped: 0, ifDropped: 0, relayLaggedEvents: 0, unparseableFrames: 0, totalConnectionsObserved: 0, capacityEvictions: 0, idleEvictions: 0 } });
  await expect.poll(() => events.length).toBeGreaterThan(after);
  expect(events.some(value => value.includes('stream_data') || value.includes('dataBase64'))).toBe(false);
  expect(agent.authenticatedConnectionCount).toBe(1);
  expect(reply.headers()['cache-control']).toContain('no-store');
});

test('actual Next request construction preserves cross-site guard parity', async ({ request, baseURL }) => {
  await expect.poll(() => agent.authenticatedConnectionCount).toBe(1);
  const port = new URL(baseURL!).port;
  for (const host of ['localhost', '127.0.0.1']) {
    const cases: Record<string, string>[] = [
      { origin: `http://${host}:${port}` },
      { origin: 'https://evil.invalid' },
      { origin: `https://${host}:${port}`, 'x-forwarded-proto': 'https', 'x-mtls-verified': 'true' },
      { origin: 'https://evil.invalid', 'sec-fetch-site': 'cross-site' },
      { origin: `http://${host}:${port}`, 'sec-fetch-site': 'same-site' },
    ];
    for (const extras of cases) {
      const headers = { host: `${host}:${port}`, ...extras };
      const control = await request.post('/api/control', { headers, data: { type: 'pause' } });
      const follow = await request.post('/api/follow-stream', { headers, data: input });
      expect(follow.status() === 403, JSON.stringify(headers)).toBe(control.status() === 403);
    }
  }
  for (const marker of ['false', '']) {
    const denied = await request.post('/api/follow-stream', {
      headers: { 'sec-fetch-site': 'same-origin', 'x-mtls-verified': marker }, data: input,
    });
    expect(denied.status()).toBe(403);
  }
  const hostDenied = await request.post('/api/follow-stream', {
    headers: { host: 'evil.invalid', 'sec-fetch-site': 'same-origin' }, data: input,
  });
  expect(hostDenied.status()).toBe(421);
});

test('real HTTP body, port and encoding handling remain bounded', async ({ request }) => {
  for (const encoding of ['identity', 'gzip']) {
    const reply = await request.post('/api/follow-stream', {
      headers: { 'sec-fetch-site': 'same-origin', 'accept-encoding': encoding }, data: input,
    });
    expect(reply.status()).toBe(200);
    expect(Buffer.from((await reply.json()).directions.serverToClient.dataBase64, 'base64')).toHaveLength(Buffer.byteLength(CONTENT));
    if (encoding === 'identity') expect(reply.headers()['content-encoding']).toBeUndefined();
    else if (process.env.E2E_PRODUCTION === '1') expect(reply.headers()['content-encoding']).toBe('gzip');
    console.log(`Follow HTTP ${encoding}: content-encoding=${reply.headers()['content-encoding'] ?? 'identity'}`);
  }
  const large = await request.post('/api/follow-stream', {
    headers: { 'sec-fetch-site': 'same-origin' }, data: { ...input, padding: 'x'.repeat(2048) },
  });
  expect(large.status()).toBe(413);
  expect(Buffer.byteLength(await large.text())).toBeLessThanOrEqual(256);
  const unsafe = await request.post('/api/follow-stream', {
    headers: { 'sec-fetch-site': 'same-origin' }, data: { ...input, c2s: { offset: -1 } },
  });
  expect(unsafe.status()).toBe(400);
  expect(Buffer.byteLength(await unsafe.text())).toBeLessThanOrEqual(256);
});

async function reserveLoopback(port: number): Promise<net.Server> {
  const server = net.createServer(socket => socket.destroy());
  try {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject).listen(port, LOOPBACK, resolve);
    });
  } catch (error) {
    test.skip((error as NodeJS.ErrnoException).code === 'EADDRINUSE', `${LOOPBACK}:${port} is already in use`);
    throw error;
  }
  return server;
}

function releaseLoopback(server: net.Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve());
  });
}

async function stopNextDev(child: ChildProcess, closed: Promise<void>): Promise<void> {
  if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
  const timeout = new AbortController();
  const exited = closed.then(() => true);
  const waitForExit = () => Promise.race([exited, delay(3000, false, { signal: timeout.signal })]);
  try {
    if (await waitForExit()) return;
    // The CLI normally shuts down its server worker. Also cover a stuck CLI
    // by signaling the process group created for this test on Unix.
    if (process.platform !== 'win32' && child.pid !== undefined) {
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ESRCH') throw error;
      }
    } else {
      child.kill('SIGKILL');
    }
    if (!(await waitForExit())) throw new Error('Next.js dev fixture did not shut down');
  } finally {
    timeout.abort();
  }
}

test('Next dev port fallback sends the actual HTTP listener port to the agent', async ({ request }) => {
  test.skip(process.env.E2E_PRODUCTION !== '1', 'The suite dev server already owns the .next/dev lock');
  test.setTimeout(90_000);
  const defaultPort = 3000;
  const fallbackPort = 3001;
  const url = `http://${LOOPBACK}:${fallbackPort}`;
  const occupied = await reserveLoopback(defaultPort);
  try {
    await releaseLoopback(await reserveLoopback(fallbackPort));
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      AGENT_TOKEN_FILE: ensureE2EAgentCredential(),
      NEXT_TELEMETRY_DISABLED: '1',
    };
    delete env.PORT;
    const dev = spawn(process.execPath, [require.resolve('next/dist/bin/next'), 'dev', '-H', LOOPBACK, '--webpack'], {
      env,
      detached: process.platform !== 'win32',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const closed = new Promise<void>(resolve => dev.once('close', resolve));
    let spawnError: NodeJS.ErrnoException | undefined;
    dev.once('error', (error: NodeJS.ErrnoException) => { spawnError = error; });
    let listening = false;
    let tail = '';
    dev.stdout.setEncoding('utf8').on('data', (chunk: string) => {
      const output = tail + chunk;
      listening ||= output.includes(url);
      tail = output.slice(1 - url.length);
    });
    try {
      await expect.poll(() => {
        if (spawnError) throw new Error(`Next.js dev spawn failed (${spawnError.code ?? spawnError.name})`);
        if (dev.exitCode !== null || dev.signalCode !== null) {
          throw new Error(`Next.js dev exited before listening (${dev.exitCode ?? dev.signalCode})`);
        }
        return listening;
      }, { message: `Next.js dev startup on ${url}`, timeout: 40_000 }).toBe(true);

      // The first request starts this process's own relay connection. Retry
      // the read while that connection completes its authentication.
      await expect.poll(async () => {
        const reply = await request.post(`${url}/api/follow-stream`, {
          headers: { 'sec-fetch-site': 'same-origin' },
          data: { ...input, generation: GEN },
          timeout: 30_000,
        });
        try {
          const status = reply.status();
          if (status !== 503) {
            expect(status).toBe(200);
            expect(await reply.json()).toMatchObject({ connectionId: ID, generation: GEN });
          }
          return status;
        } finally {
          await reply.dispose();
        }
      }, { message: 'Follow over the fallback HTTP listener', timeout: 35_000 }).toBe(200);
      const control = await agent.waitForControlMessage(value => {
        const message = value as Record<string, unknown>;
        return message.type === 'get_stream' && message.connectionId === ID && message.generation === GEN;
      }, 2_000) as Record<string, unknown>;
      expect(control.relayPort).toBe(fallbackPort);
    } finally {
      await stopNextDev(dev, closed);
    }
  } finally {
    await releaseLoopback(occupied);
  }
});
