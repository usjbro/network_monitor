import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { replayOutputAudit } from './follow-replay-audit';
import { browserPcap } from './follow-replay-fixture';

export interface ReplayServer {
  url: string;
  auditPayload: string;
  checkOutputs(): Promise<void>;
  close(): Promise<void>;
}

const LOOPBACK = '127.0.0.1';
const AGENT_PORT = 9990;

function running(child: ChildProcess) {
  return child.pid !== undefined && child.exitCode === null && child.signalCode === null;
}

async function stop(child: ChildProcess) {
  if (!running(child)) return;
  let onExit!: () => void;
  const exited = new Promise<void>(resolve => { onExit = resolve; });
  child.once('exit', onExit);
  const timeout = new AbortController();
  child.kill('SIGTERM');
  const kill = setTimeout(() => child.kill('SIGKILL'), 2000);
  try {
    await Promise.race([
      exited,
      delay(4000, undefined, { signal: timeout.signal }).then(() => {
        throw new Error('replay fixture process did not exit');
      }),
    ]);
  } finally {
    timeout.abort();
    clearTimeout(kill);
    child.off('exit', onExit);
  }
}

async function reservePort(port: number): Promise<net.Server> {
  const listener = net.createServer(socket => socket.destroy());
  await new Promise<void>((resolve, reject) => {
    listener.once('error', reject).listen(port, LOOPBACK, resolve);
  });
  return listener;
}

function releasePort(listener: net.Server): Promise<void> {
  return new Promise((resolve, reject) => {
    listener.close(error => error ? reject(error) : resolve());
  });
}

function start(executable: string, args: string[], options: { env: NodeJS.ProcessEnv; cwd?: string }, marker: string,
  audit?: ReturnType<typeof replayOutputAudit>) {
  const child = spawn(executable, args, { ...options, stdio: ['ignore', 'pipe', 'pipe'] });
  let failure: string | undefined;
  let ready = false;
  let tail = '';
  child.on('error', (error: NodeJS.ErrnoException) => { failure = error.code ?? error.name; });
  if (audit) {
    child.stdout.on('data', audit.observe());
    child.stderr.on('data', audit.observe());
  } else {
    child.stderr.resume();
  }
  const closed = new Promise<void>(resolve => child.once('close', () => resolve()));
  child.stdout.on('data', (chunk: Buffer) => {
    const text = tail + chunk.toString('utf8');
    ready ||= text.includes(marker);
    tail = text.slice(-(marker.length - 1));
  });
  return { child, closed, failure: () => failure, ready: () => ready };
}

async function waitFor(description: string, process: ReturnType<typeof start>, predicate: () => boolean | Promise<boolean>) {
  function assertRunning() {
    const failure = process.failure();
    if (failure) throw new Error(`${description}: ${failure}`);
    if (!running(process.child)) {
      throw new Error(`${description}: process exited (${process.child.exitCode ?? process.child.signalCode})`);
    }
  }
  const until = performance.now() + 30000;
  while (performance.now() < until) {
    assertRunning();
    if (process.ready() && await predicate()) {
      assertRunning();
      return;
    }
    await delay(100);
  }
  throw new Error(`${description}: readiness timeout`);
}

function responds(url: string): Promise<boolean> {
  return new Promise(resolve => {
    const request = http.get(url, { agent: false, signal: AbortSignal.timeout(1000) }, response => {
      response.resume();
      resolve(response.statusCode === 200);
    });
    request.once('error', () => resolve(false));
  });
}

// `localAddrs` is the agent's REPLAY_LOCAL_ADDRS; listing both fixture
// addresses makes every conversation both-local. `swapEndpoints` makes
// 198.51.100.80 the client of every conversation.
export async function openRealReplay(
  speed: 'fast' | 'realtime',
  { localAddrs = '192.0.2.1', swapEndpoints = false }: { localAddrs?: string; swapEndpoints?: boolean } = {},
): Promise<ReplayServer> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'follow-replay-'));
  const auditPayload = 'replay-audit-' + randomUUID() + '\n';
  const audit = replayOutputAudit(auditPayload);
  const children: ChildProcess[] = [];
  let nextClosed: Promise<void> | undefined;
  let checkedResponse = false;
  let relayReservation: net.Server | undefined;
  let closing: Promise<void> | undefined;
  function close() {
    closing ??= Promise.allSettled([
      ...children.map(stop),
      ...(relayReservation ? [releasePort(relayReservation)] : []),
    ]).then(async results => {
      fs.rmSync(dir, { recursive: true, force: true });
      const failures = results.filter(result => result.status === 'rejected');
      if (failures.length) throw new AggregateError(failures.map(result => result.reason), 'replay fixture cleanup failed');
      if (checkedResponse && nextClosed) {
        // ChildProcess 'close' follows exit and closure of its output pipes.
        await Promise.race([nextClosed, delay(2000, undefined, { ref: false }).then(() => {
          throw new Error('Next output pipes did not close');
        })]);
        console.log('follow-runtime-output-audit', JSON.stringify({ stage: 'after-next-close', ...await audit.assertClean() }));
      }
    });
    return closing;
  }
  try {
    // Rust must own the fixed agent port. Its private token file and EOF
    // marker, and Next's own listening marker, confirm startup after binding.
    await releasePort(await reservePort(AGENT_PORT));
    relayReservation = await reservePort(0);
    const { port } = relayReservation.address() as net.AddressInfo;
    const url = `http://${LOOPBACK}:${port}`;
    const capture = path.join(dir, 'fixture.pcap');
    fs.writeFileSync(capture, browserPcap(auditPayload, swapEndpoints), { mode: 0o600 });
    const token = path.join(dir, 'token');
    const env: NodeJS.ProcessEnv = { ...process.env, AGENT_TOKEN_FILE: token };
    delete env.NETWORK_MONITOR_E2E_TOKEN_FILE;
    const agentEnv: NodeJS.ProcessEnv = {
      ...env,
      FOLLOW_STREAM: '1', RELAY_PORT: String(port),
      REPLAY_FILE: capture, REPLAY_SPEED: speed, REPLAY_LOCAL_ADDRS: localAddrs,
    };
    for (const setting of ['CAPTURE_INTERFACE', 'FRONT_DOOR_PORT', 'MAX_FLOWS', 'MAX_OBSERVED_DNS_NAMES', 'REPLAY_WAIT_FOR_IO_SERIES']) {
      delete agentEnv[setting];
    }
    const binary = path.resolve(process.env.FOLLOW_TEST_AGENT ?? 'capture-agent/target/debug/capture-agent');
    const agent = start(binary, [], { cwd: dir, env: agentEnv }, 'capture-agent: replay finished');
    children.push(agent.child);
    await waitFor('agent replay', agent, () => fs.existsSync(token));

    await releasePort(relayReservation);
    relayReservation = undefined;
    const next = start(process.execPath, [require.resolve('next/dist/bin/next'), 'start', '-H', LOOPBACK, '-p', String(port)], {
      env,
    }, 'Ready in ', audit);
    nextClosed = next.closed;
    children.push(next.child);
    await waitFor('Next.js', next, () => responds(url));
    return { url, close, auditPayload, async checkOutputs() {
      checkedResponse = true;
      console.log('follow-runtime-output-audit', JSON.stringify({ stage: 'after-content-response', ...await audit.assertClean() }));
    } };
  } catch (error) {
    try {
      await close();
    } catch (cleanupError) {
      throw new AggregateError([error, cleanupError], 'replay fixture startup and cleanup failed');
    }
    throw error;
  }
}
