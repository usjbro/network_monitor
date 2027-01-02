// KAN-327 stage 3: the relay remembers the capture files the agent
// finalized in this agent session; the handover route reads only these.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import net from 'node:net';
import { AgentClient } from '../agent-client';
import { FinalizedFiles, MAX_FINALIZED, recordingId } from '../captures/finalized';
import { createAuthFixture } from './fixtures/agent-auth';

const RUN = '0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90';
const event = (segment: number, extra: Record<string, unknown> = {}) => ({
  type: 'capture_file_finalized',
  path: `/Users/me/captures/run1-${segment}.pcapng`,
  runId: RUN,
  segment,
  bytes: 1000 + segment,
  sha256: 'ab'.repeat(32),
  packets: 7,
  backpressureDrops: 0,
  reason: 'rotated',
  ...extra,
});

describe('recordingId', () => {
  it('accepts only the query process recording names', () => {
    expect(recordingId(RUN, 0)).toBe(`${RUN}-0`);
    expect(recordingId(RUN, 0xffff_ffff)).toBe(`${RUN}-4294967295`);
    for (const [run, segment] of [
      [RUN.toUpperCase(), 0],
      [RUN.replaceAll('-', ''), 0],
      [`${RUN}/..`, 0],
      [RUN, -1],
      [RUN, 1.5],
      [RUN, 2 ** 32],
      [RUN, '3'],
      [42, 0],
    ] as const) {
      expect(recordingId(run, segment), `${run} ${segment}`).toBeNull();
    }
  });
});

describe('FinalizedFiles', () => {
  it('keeps each file by name, ignoring malformed events', () => {
    const files = new FinalizedFiles();
    files.record(event(3));
    files.record(event(4, { sha256: 'nope' }));
    files.record(event(5, { runId: 'not-a-uuid' }));
    files.record(null);
    expect(files.size()).toBe(1);
    expect(files.get(`${RUN}-3`)).toMatchObject({ path: '/Users/me/captures/run1-3.pcapng', bytes: 1003 });
  });

  it(`keeps the newest ${MAX_FINALIZED}`, () => {
    const files = new FinalizedFiles();
    for (let i = 0; i <= MAX_FINALIZED; i++) files.record(event(i));
    expect(files.size()).toBe(MAX_FINALIZED);
    expect(files.get(`${RUN}-0`)).toBeUndefined();
    expect(files.get(`${RUN}-${MAX_FINALIZED}`)).toBeDefined();
  });
});

describe('AgentClient finalized files', () => {
  let auth: ReturnType<typeof createAuthFixture>;
  let server: net.Server;
  beforeEach(() => {
    auth = createAuthFixture();
  });
  afterEach(() => {
    server?.close();
    auth.close();
  });

  it('records them from the feed, still forwards the event, and forgets them on disconnect', async () => {
    let agentSocket: net.Socket | undefined;
    server = auth.createServer((socket) => {
      agentSocket = socket;
      socket.write(`${JSON.stringify(event(3))}\n`);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as net.AddressInfo).port;
    const client = new AgentClient('127.0.0.1', port, auth.file);
    const forwarded = await new Promise<{ type?: string }>((resolve) => {
      client.on('event', resolve);
      client.start();
    });
    expect(forwarded.type).toBe('capture_file_finalized');
    expect(client.finalizedFile(`${RUN}-3`)?.bytes).toBe(1003);
    const disconnected = new Promise((resolve) => client.once('status', resolve));
    agentSocket!.destroy();
    await disconnected;
    expect(client.finalizedFile(`${RUN}-3`)).toBeUndefined();
    client.stop();
  });
});
