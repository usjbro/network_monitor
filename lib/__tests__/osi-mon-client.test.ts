// JAM-185: the `osi-mon` terminal client that /api/install writes must show
// only values with a real producer. These tests run the generated program
// itself, extracted from the installer, against a fake /api/stream, and
// check what it prints.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import vm from 'node:vm';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { NextRequest } from 'next/server';
import { GET } from '@/app/api/install/route';

const ESC = '\u001b';

async function installerScript(host = 'localhost:3000'): Promise<string> {
  const req = { headers: new Headers({ host }) } as unknown as NextRequest;
  return (await GET(req)).text();
}

// The program between the installer's `cat << 'EOF' > "$CLI_FILE"` and the
// heredoc's closing `EOF` line, exactly as the installer writes it to disk.
async function osiMonSource(host?: string): Promise<string> {
  const script = await installerScript(host);
  const start = script.indexOf(`cat << 'EOF' > "$CLI_FILE"\n`);
  expect(start).toBeGreaterThan(-1);
  const body = script.slice(start).split('\n').slice(1);
  const end = body.indexOf('EOF');
  expect(end).toBeGreaterThan(-1);
  return body.slice(0, end).join('\n');
}

interface FakeResponse {
  emit(event: 'data' | 'end', chunk?: string): void;
}

// Runs osi-mon in a sandbox whose `http`/`https` modules hand back a
// response the test drives, and whose stdout is captured. Timers never fire
// on their own.
async function runOsiMon(
  opts: {
    statusCode?: number;
    connectError?: string;
    host?: string;
    env?: Record<string, string>;
    // What /api/session/prove answers: a proof under this key for this address, or a status.
    prove?: { key: string; authority: string } | number | 'unreachable';
  } = {},
) {
  const source = (await osiMonSource(opts.host)).replace(/^#!.*\n/, '');
  const writes: string[] = [];
  const requested: string[] = [];
  const sentHeaders: Record<string, string>[] = [];
  const proveCalls: { port: unknown }[] = [];
  const handlers: Record<string, ((chunk?: string) => void)[]> = {};
  const errorHandlers: ((err: Error) => void)[] = [];
  const response = {
    statusCode: opts.statusCode ?? 200,
    setEncoding() {},
    resume() {},
    on(event: string, fn: (chunk?: string) => void) {
      (handlers[event] ??= []).push(fn);
      return response;
    },
  };
  const fakeHttp = {
    request(options: { port: unknown; path: string }, onResponse: (res: unknown) => void) {
      proveCalls.push({ port: options.port });
      const listeners: Record<string, ((arg?: unknown) => void)[]> = {};
      const req = {
        on(event: string, fn: (arg?: unknown) => void) {
          (listeners[event] ??= []).push(fn);
          return req;
        },
        destroy() {},
        end(body: string) {
          const nonce = JSON.parse(body).nonce;
          const answer = opts.prove;
          if (answer === 'unreachable') {
            queueMicrotask(() => (listeners.error ?? []).forEach((fn) => fn(new Error('connect ECONNREFUSED'))));
            return;
          }
          const status = typeof answer === 'number' ? answer : answer ? 200 : 404;
          const text = typeof answer === 'object'
            ? JSON.stringify({ proof: crypto.createHmac('sha256', answer.key).update(`relay-proof:v1:${nonce}:${answer.authority}`).digest('hex') })
            : '{}';
          const resHandlers: Record<string, ((chunk?: string) => void)[]> = {};
          const res = {
            statusCode: status,
            setEncoding() {},
            resume() {},
            on(event: string, fn: (chunk?: string) => void) {
              (resHandlers[event] ??= []).push(fn);
              return res;
            },
          };
          queueMicrotask(() => {
            onResponse(res);
            (resHandlers.data ?? []).forEach((fn) => fn(text));
            (resHandlers.end ?? []).forEach((fn) => fn());
          });
        },
      };
      return req;
    },
    get(url: URL, options: { headers: Record<string, string> }, onResponse: (res: typeof response) => void) {
      requested.push(String(url));
      sentHeaders.push(options.headers);
      const req = {
        on(event: string, fn: (err: Error) => void) {
          if (event === 'error') errorHandlers.push(fn);
          return req;
        },
      };
      if (opts.connectError) {
        queueMicrotask(() => errorHandlers.forEach((fn) => fn(new Error(opts.connectError))));
      } else {
        queueMicrotask(() => onResponse(response));
      }
      return req;
    },
  };
  const context = vm.createContext({
    require: (name: string) => {
      if (name === 'http' || name === 'https') return fakeHttp;
      if (name === 'fs') return fs;
      if (name === 'crypto') return crypto;
      if (name === 'path') return path;
      throw new Error(`unexpected require(${name})`);
    },
    process: { stdout: { write: (s: string) => writes.push(s) }, on() {}, env: opts.env ?? {}, getuid: () => process.getuid!() },
    Buffer,
    console: { log: (s: string) => writes.push(s + '\n') },
    setInterval: () => 0,
    setTimeout: () => 0,
    URL,
    Date,
  });
  vm.runInContext(source, context);
  await new Promise((resolve) => setTimeout(resolve, 0));
  const res: FakeResponse = {
    emit(event, chunk) {
      (handlers[event] ?? []).forEach((fn) => fn(chunk));
    },
  };
  return {
    res,
    requested,
    sentHeaders,
    proveCalls,
    // The most recent full-screen frame.
    lastFrame: () => writes[writes.length - 1] ?? '',
    sse: (event: unknown) => res.emit('data', `data: ${JSON.stringify(event)}\n\n`),
  };
}

const systemStats = {
  type: 'system_stats',
  stats: {
    hostname: 'osi-gw-01',
    interfaceName: 'en0',
    ipAddress: '192.168.1.104',
    rxTotalMbps: 4.68,
    txTotalMbps: 3.7,
    rxPpsTotal: 480,
    txPpsTotal: 220,
    totalPacketsCaptured: 184200,
  },
};

const layerUpdate = {
  type: 'layer_update',
  layers: [
    { layer: 3, rxSpeed: 2_500_000, txSpeed: 900, rxPacketsPerSec: 0, txPacketsPerSec: 0, totalBytes: 1, errorRate: 0, activeSockets: 5, sparkline: [] },
    { layer: 4, rxSpeed: 2_500_000, txSpeed: 900, rxPacketsPerSec: 0, txPacketsPerSec: 0, totalBytes: 1, errorRate: 0, activeSockets: 5, sparkline: [] },
    { layer: 7, rxSpeed: 1536, txSpeed: 585, rxPacketsPerSec: 0, txPacketsPerSec: 0, totalBytes: 1, errorRate: 0, activeSockets: 5, sparkline: [] },
  ],
};

describe('osi-mon (generated by /api/install)', () => {
  it('contains no fabricated or hardcoded measurements', async () => {
    const source = await osiMonSource();
    expect(source).not.toMatch(/Math\.random/);
    expect(source).not.toMatch(/UPTIME/i);
    expect(source).not.toMatch(/\d+(\.\d+)?\s*Gbps/);
    expect(source).not.toMatch(/10GBase|Fiber PHY/);
  });

  it('reads the live stream from the server it was installed from', async () => {
    const { requested } = await runOsiMon({ host: '127.0.0.1:3000' });
    expect(requested).toEqual(['http://127.0.0.1:3000/api/stream']);
    // KAN-105: a localhost install connects to 127.0.0.1, the relay's only
    // bind, since localhost can resolve to ::1 first.
    expect((await runOsiMon()).requested).toEqual(['http://127.0.0.1:3000/api/stream']);
  });

  it('shows no figures at all until the agent has reported some', async () => {
    const { lastFrame } = await runOsiMon();
    expect(lastFrame()).toMatch(/waiting for the agent/i);
    expect(lastFrame()).not.toMatch(/\d\s*(B\/s|KB\/s|MB\/s|Mbps|pps)/);
  });

  it('prints exactly the values the agent reported', async () => {
    const run = await runOsiMon();
    run.sse({ type: 'connection_status', connected: true });
    run.sse(systemStats);
    run.sse(layerUpdate);
    const frame = run.lastFrame();
    expect(frame).toContain('osi-gw-01');
    expect(frame).toContain('en0');
    expect(frame).toContain('192.168.1.104');
    expect(frame).toContain('RX 4.68 Mbps');
    expect(frame).toContain('TX 3.70 Mbps');
    expect(frame).toContain('RX 480 pps');
    expect(frame).toContain('TX 220 pps');
    expect(frame).toContain('184200 packets captured');
    expect(frame).toMatch(/L7: APPLICATION[^\n]*RX 1\.5 KB\/s[^\n]*TX 585 B\/s/);
    expect(frame).toMatch(/L3: NETWORK[^\n]*RX 2\.38 MB\/s[^\n]*TX 900 B\/s/);
  });

  it('says which layers the agent cannot measure separately instead of inventing a number', async () => {
    const run = await runOsiMon();
    run.sse(systemStats);
    run.sse(layerUpdate);
    const frame = run.lastFrame();
    for (const name of ['L6: PRESENTATION', 'L5: SESSION', 'L2: DATA LINK', 'L1: PHYSICAL']) {
      expect(frame).toMatch(new RegExp(`${name}[^\\n]*not measured separately`));
    }
  });

  it('handles events split across chunks', async () => {
    const run = await runOsiMon();
    const text = `data: ${JSON.stringify(systemStats)}\n\n`;
    run.res.emit('data', text.slice(0, 20));
    run.res.emit('data', text.slice(20));
    expect(run.lastFrame()).toContain('RX 4.68 Mbps');
  });

  it('reports a disconnected agent rather than its last figures as current', async () => {
    const run = await runOsiMon();
    run.sse(systemStats);
    run.sse({ type: 'connection_status', connected: false });
    expect(run.lastFrame()).toMatch(/agent disconnected/i);
    expect(run.lastFrame()).not.toContain('RX 4.68 Mbps');
  });

  it('reports a server it cannot reach instead of showing figures', async () => {
    const run = await runOsiMon({ connectError: 'connect ECONNREFUSED 127.0.0.1:3000' });
    expect(run.lastFrame()).toContain('ECONNREFUSED');
    expect(run.lastFrame()).not.toMatch(/Mbps/);
  });

  it('reports a non-200 stream response', async () => {
    const run = await runOsiMon({ statusCode: 421 });
    expect(run.lastFrame()).toContain('HTTP 421');
  });

  it('escapes control characters in agent-reported text before writing them to the terminal', async () => {
    const run = await runOsiMon();
    run.sse({ ...systemStats, stats: { ...systemStats.stats, hostname: `evil${ESC}]0;pwned\u0007host` } });
    const frame = run.lastFrame();
    expect(frame).toContain('evil\\x1b]0;pwned\\x07host');
    expect(frame).not.toContain(`${ESC}]0;`);
  });

  it('escapes the shared Unicode categories in terminal fields and keeps field whitespace escaped', async () => {
    const run = await runOsiMon();
    run.sse({ ...systemStats, stats: {
      ...systemStats.stats,
      hostname: 'a\u061c\u00ad\u2060\u200b\ufeff\u{e0061}\ufe0f\u{e0100}\u2028\u2029\ue000\ud800\u0378\n\tb',
      interfaceName: '\\u061c',
    } });
    const frame = run.lastFrame();
    expect(frame).toContain(
      'a\\u061c\\xad\\u2060\\u200b\\ufeff\\u{e0061}\\ufe0f\\u{e0100}\\u2028\\u2029\\ue000\\ud800\\u0378\\x0a\\x09b',
    );
    expect(frame).toContain(ESC + '[0m\\u061c');
    expect(frame).toMatch(/^\u001b\[H\u001b\[2J/u);
  });

  it('never contains a bare EOF line that would end the installer heredoc early', async () => {
    const source = await osiMonSource();
    const script = await installerScript();
    expect(script).toContain(source);
    expect(source.split('\n')).not.toContain('EOF');
  });

  describe('relay token (KAN-105)', () => {
    const TOKEN = 'e'.repeat(64);
    let dir = '';
    let file = '';
    beforeEach(() => {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-mon-token-'));
      fs.chmodSync(dir, 0o700);
      file = path.join(dir, 'relay-token');
      fs.writeFileSync(file, TOKEN + '\n', { mode: 0o600 });
    });
    afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

    it('sends the relay token to a loopback http server', async () => {
      const run = await runOsiMon({ env: { RELAY_TOKEN_FILE: file }, prove: { key: TOKEN, authority: '127.0.0.1:3000' } });
      expect(run.proveCalls).toEqual([{ port: '3000' }]);
      expect(run.sentHeaders[0].Authorization).toBe('Bearer ' + TOKEN);
      expect(run.sentHeaders[0].Accept).toBe('text/event-stream');
    });

    it('never sends it to a non-loopback (https) server', async () => {
      const run = await runOsiMon({ host: 'monitor.example', env: { RELAY_TOKEN_FILE: file } });
      expect(run.requested[0]).toMatch(/^https:/);
      expect(run.sentHeaders[0].Authorization).toBeUndefined();
    });

    it('sends nothing when the file is missing or unsafe', async () => {
      const missing = await runOsiMon({ env: { RELAY_TOKEN_FILE: path.join(dir, 'absent') } });
      expect(missing.sentHeaders[0].Authorization).toBeUndefined();
      fs.chmodSync(file, 0o644);
      const unsafe = await runOsiMon({ env: { RELAY_TOKEN_FILE: file } });
      expect(unsafe.sentHeaders[0].Authorization).toBeUndefined();
    });

    it('connects a localhost install to 127.0.0.1, with the token', async () => {
      const run = await runOsiMon({ host: 'localhost:3000', env: { RELAY_TOKEN_FILE: file }, prove: { key: TOKEN, authority: '127.0.0.1:3000' } });
      expect(run.requested[0]).toBe('http://127.0.0.1:3000/api/stream');
      expect(run.sentHeaders[0].Authorization).toBe('Bearer ' + TOKEN);
    });

    it('sends no token to [::1], which the relay never binds', async () => {
      const run = await runOsiMon({ host: '[::1]:3000', env: { RELAY_TOKEN_FILE: file } });
      expect(run.requested[0]).toBe('http://[::1]:3000/api/stream');
      expect(run.sentHeaders[0].Authorization).toBeUndefined();
    });

    it('sends no token to a server that proves for another address (a forwarded challenge)', async () => {
      const run = await runOsiMon({ env: { RELAY_TOKEN_FILE: file }, prove: { key: TOKEN, authority: '127.0.0.1:3100' } });
      expect(run.sentHeaders).toEqual([]);
      expect(run.lastFrame()).toContain('did not prove it is the relay');
      expect(run.lastFrame()).not.toContain(TOKEN);
    });

    it('a relay that is not running reads as unreachable, not as an impostor', async () => {
      const run = await runOsiMon({ env: { RELAY_TOKEN_FILE: file }, prove: 'unreachable' });
      expect(run.sentHeaders).toEqual([]);
      expect(run.lastFrame()).toContain('Cannot reach');
      expect(run.lastFrame()).not.toContain('did not prove');
    });

    it('connects without a token when the relay runs without the flag (prove answers 404)', async () => {
      const run = await runOsiMon({ env: { RELAY_TOKEN_FILE: file }, prove: 404 });
      expect(run.sentHeaders[0].Authorization).toBeUndefined();
    });

    it('explains a 401 without printing the token', async () => {
      const run = await runOsiMon({ statusCode: 401, env: { RELAY_TOKEN_FILE: file }, prove: { key: TOKEN, authority: '127.0.0.1:3000' } });
      expect(run.lastFrame()).toContain('needs its relay token');
      expect(run.lastFrame()).not.toContain(TOKEN);
    });
  });
});
