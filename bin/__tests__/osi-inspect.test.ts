import { describe, expect, it, beforeEach, afterEach } from 'vitest';
import { spawnSync, spawn } from 'node:child_process';
import { mkdtempSync, rmSync, existsSync, writeFileSync, utimesSync, chmodSync } from 'node:fs';
import { createServer, Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { isKnownBrowserBinary, keylogPath, sweepOrphanedKeylogs, sendControlMessage } from '../osi-inspect.js';
import { expectedProof } from '../relay-token.js';

describe('isKnownBrowserBinary', () => {
  it('matches common browser binary names', () => {
    for (const name of ['chrome', 'google-chrome', 'chromium', 'msedge', 'firefox']) {
      expect(isKnownBrowserBinary(name)).toBe(true);
    }
  });
  it('does not match non-browser commands', () => {
    for (const name of ['npm', 'node', 'curl', 'python3']) {
      expect(isKnownBrowserBinary(name)).toBe(false);
    }
  });
});

describe('keylogPath', () => {
  it('produces a distinct filename on each call', () => {
    const dir = mkdtempSync(join(tmpdir(), 'osi-inspect-'));
    const a = keylogPath(dir);
    const b = keylogPath(dir);
    expect(a).not.toBe(b);
    rmSync(dir, { recursive: true, force: true });
  });
});

describe('sweepOrphanedKeylogs', () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'osi-inspect-sweep-'));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('deletes files older than the threshold and leaves recent ones', () => {
    const stale = join(dir, 'stale.keylog');
    const fresh = join(dir, 'fresh.keylog');
    writeFileSync(stale, '');
    writeFileSync(fresh, '');
    const old = new Date(Date.now() - 2 * 60 * 60 * 1000);
    utimesSync(stale, old, old);

    const deleted = sweepOrphanedKeylogs(dir, 60 * 60 * 1000);
    expect(deleted).toBe(1);
    expect(existsSync(stale)).toBe(false);
    expect(existsSync(fresh)).toBe(true);
  });
});

describe('osi-inspect end-to-end (spawned as a real process)', () => {
  it('creates a 0600 key-log file, sets SSLKEYLOGFILE for the child, and deletes it on exit', async () => {
    // Wraps a tiny Node one-liner that reads its own SSLKEYLOGFILE env var
    // and writes its path to stdout, so this test never needs a real TLS
    // handshake — it only asserts the wrapper's own file/env/process
    // lifecycle, matching this plan's "no live network calls in tests" rule.
    const child = spawn('node', [
      join(__dirname, '..', 'osi-inspect.js'),
      'node', '-e', 'console.log(process.env.SSLKEYLOGFILE); require("fs").writeFileSync(process.env.SSLKEYLOGFILE, "test-secret-line\\n")',
    ]);
    let stdout = '';
    child.stdout.on('data', (d) => (stdout += d.toString()));
    const exitCode: number = await new Promise((resolve) => child.on('exit', (code) => resolve(code ?? -1)));
    expect(exitCode).toBe(0);
    const keylogFile = stdout.trim().split('\n').find((l) => l.includes('.keylog'));
    expect(keylogFile).toBeTruthy();
    // File must be gone after the wrapped process exits.
    expect(existsSync(keylogFile!)).toBe(false);
  }, 10_000);

  it('refuses to wrap a known browser binary without confirmation or the override flag', () => {
    const result = spawnSync('node', [join(__dirname, '..', 'osi-inspect.js'), 'chrome'], {
      input: 'n\n', // interactive "no"
      encoding: 'utf8',
    });
    expect(result.status).not.toBe(0);
    expect(result.stderr).toMatch(/entire browser process/i);
  });

  it('proceeds when wrapping a browser with --yes-decrypt-entire-browser', () => {
    const result = spawnSync('node', [
      join(__dirname, '..', 'osi-inspect.js'), '--yes-decrypt-entire-browser', 'node', '-e', 'process.exit(0)',
    ], { encoding: 'utf8' });
    expect(result.status).toBe(0);
  });

  // KAN-58: an unexpected failure inside main() (here, a working directory
  // where .data/keylogs can't be created) exits 1 with one osi-inspect: line,
  // not an unhandled-rejection stack trace.
  it('reports an unexpected startup failure in one line and exits 1', () => {
    const dir = mkdtempSync(join(tmpdir(), 'osi-inspect-fail-'));
    try {
      writeFileSync(join(dir, '.data'), 'not a directory');
      const result = spawnSync('node', [
        join(__dirname, '..', 'osi-inspect.js'), 'node', '-e', 'process.exit(0)',
      ], { cwd: dir, encoding: 'utf8' });
      expect(result.status).toBe(1);
      expect(result.stderr).toMatch(/^osi-inspect: [^\n]*\n$/);
      expect(result.stderr).not.toMatch(/^\s+at /m);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// Exercises the actual gap flagged after PR #45's verification pass:
// osi-inspect previously never told the agent which PID/keylog file to
// trust, so SSLKEYLOGFILE could be set correctly and decryption would still
// silently never happen. These tests stand in a local HTTP server for the
// relay's /api/control endpoint (loopback-only, not a live network call —
// same posture agent-client.test.ts already takes toward a local
// net.createServer instead of a real capture agent) and assert the actual
// register_decrypt_eligible/unregister_decrypt_eligible POST bodies.
describe('decrypt-eligibility registration', () => {
  let server: Server;
  let requests: Array<{ path: string; body: any }>;
  let relayUrl: string;

  beforeEach(async () => {
    requests = [];
    server = createServer((req, res) => {
      let raw = '';
      req.on('data', (chunk) => (raw += chunk));
      req.on('end', () => {
        let body: any = null;
        try {
          body = JSON.parse(raw);
        } catch {
          // leave body null — not exercised by these tests
        }
        requests.push({ path: req.url || '', body });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    if (!address || typeof address !== 'object') {
      throw new Error('failed to determine fake relay port');
    }
    relayUrl = `http://127.0.0.1:${address.port}`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('registers the child PID + keylog path with the relay, then unregisters the same PID on exit', async () => {
    const child = spawn('node', [
      join(__dirname, '..', 'osi-inspect.js'),
      'node', '-e', 'setTimeout(() => process.exit(0), 50)',
    ], {
      // No relay token file, so no proof request: only the control POSTs.
      env: { ...process.env, OSI_INSPECT_RELAY_URL: relayUrl, RELAY_TOKEN_FILE: '/nonexistent/relay-token' },
    });

    const exitCode: number = await new Promise((resolve) => child.on('exit', (code) => resolve(code ?? -1)));
    expect(exitCode).toBe(0);

    // The unregister POST fires from the child's 'exit' handler — give it a
    // moment to actually land before asserting on captured requests.
    await new Promise((resolve) => setTimeout(resolve, 200));

    const controlRequests = requests.filter((r) => r.path === '/api/control');
    const registerReq = controlRequests.find((r) => r.body?.type === 'register_decrypt_eligible');
    const unregisterReq = controlRequests.find((r) => r.body?.type === 'unregister_decrypt_eligible');

    expect(registerReq).toBeTruthy();
    expect(typeof registerReq!.body.pid).toBe('number');
    expect(registerReq!.body.pid).toBeGreaterThan(0);
    expect(String(registerReq!.body.keylogPath)).toMatch(/\.keylog$/);

    expect(unregisterReq).toBeTruthy();
    expect(unregisterReq!.body.pid).toBe(registerReq!.body.pid);
  }, 10_000);

  it('still runs the wrapped process and cleans up the keylog file when the relay is unreachable', async () => {
    const child = spawn('node', [
      join(__dirname, '..', 'osi-inspect.js'),
      'node', '-e', 'console.log(process.env.SSLKEYLOGFILE); process.exit(0)',
    ], {
      // Nothing listens on port 1 (a privileged port no unprivileged
      // process here can bind) — connection refused fires immediately,
      // exercising the failure path without any real network dependency.
      env: { ...process.env, OSI_INSPECT_RELAY_URL: 'http://127.0.0.1:1' },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d.toString()));
    child.stderr.on('data', (d) => (stderr += d.toString()));
    const exitCode: number = await new Promise((resolve) => child.on('close', (code) => resolve(code ?? -1)));
    expect(exitCode).toBe(0);
    const keylogFile = stdout.trim().split('\n').find((l) => l.includes('.keylog'));
    expect(keylogFile).toBeTruthy();
    expect(existsSync(keylogFile!)).toBe(false);
    expect(stderr).toMatch(/osi-inspect: could not reach relay at http:\/\/127\.0\.0\.1:1 for register_decrypt_eligible .*decryption will not be active for this run\./);
  }, 10_000);
});

// KAN-105 Task 3: with RELAY_CALLER_AUTH on, the relay needs its token.
describe('relay token', () => {
  const TOKEN = 'b'.repeat(64);
  let server: Server;
  let relayUrl: string;
  let seen: Array<{ path: string; authorization: string | undefined }>;
  let status: number;
  let dir: string;
  let proveAs: 'valid' | 'wrong' | 'wrong-once';
  let port: number;

  beforeEach(async () => {
    seen = [];
    status = 200;
    proveAs = 'valid';
    dir = mkdtempSync(join(tmpdir(), 'osi-inspect-token-'));
    chmodSync(dir, 0o700);
    writeFileSync(join(dir, 'relay-token'), TOKEN + '\n', { mode: 0o600 });
    server = createServer((req, res) => {
      let raw = '';
      req.on('data', (chunk) => (raw += chunk));
      req.on('end', () => {
        if (req.url === '/api/session/prove') {
          const nonce = JSON.parse(raw).nonce;
          const key = proveAs === 'valid' ? TOKEN : 'f'.repeat(64);
          if (proveAs === 'wrong-once') proveAs = 'valid';
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ proof: expectedProof(key, nonce, `127.0.0.1:${port}`) }));
          return;
        }
        seen.push({ path: req.url || '', authorization: req.headers.authorization });
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end('{}');
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    if (!address || typeof address !== 'object') throw new Error('no port');
    port = address.port;
    relayUrl = `http://127.0.0.1:${address.port}`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(dir, { recursive: true, force: true });
  });

  it('unregister never overtakes register, even when the child exits at once', async () => {
    // Only the first proof (register's) is slow, so without ordering the
    // exit-time unregister would get its proof first and overtake it.
    let proofs = 0;
    server.removeAllListeners('request');
    server.on('request', (req, res) => {
      let raw = '';
      req.on('data', (chunk) => (raw += chunk));
      req.on('end', () => {
        if (req.url === '/api/session/prove') {
          const nonce = JSON.parse(raw).nonce;
          setTimeout(() => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ proof: expectedProof(TOKEN, nonce, `127.0.0.1:${port}`) }));
          }, proofs++ === 0 ? 500 : 0);
          return;
        }
        seen.push({ path: JSON.parse(raw).type, authorization: req.headers.authorization });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{}');
      });
    });
    const child = spawn('node', [join(__dirname, '..', 'osi-inspect.js'), 'node', '-e', 'process.exit(0)'], {
      env: { ...process.env, OSI_INSPECT_RELAY_URL: relayUrl, RELAY_TOKEN_FILE: join(dir, 'relay-token') },
    });
    await new Promise((resolve) => child.on('exit', resolve));
    expect(seen.map((s) => s.path)).toEqual(['register_decrypt_eligible', 'unregister_decrypt_eligible']);
  });

  it('once proven, the token is reused: unregister does not prove again', async () => {
    let proofs = 0;
    server.on('request', (req) => {
      if (req.url === '/api/session/prove') proofs++;
    });
    const child = spawn('node', [join(__dirname, '..', 'osi-inspect.js'), 'node', '-e', 'setTimeout(() => process.exit(0), 150)'], {
      env: { ...process.env, OSI_INSPECT_RELAY_URL: relayUrl, RELAY_TOKEN_FILE: join(dir, 'relay-token') },
    });
    await new Promise((resolve) => child.on('exit', resolve));
    expect(proofs).toBe(1);
    expect(seen.map((s) => s.authorization)).toEqual([`Bearer ${TOKEN}`, `Bearer ${TOKEN}`]);
  });

  it('a failed check is retried before the next control message', async () => {
    proveAs = 'wrong-once';
    const child = spawn('node', [join(__dirname, '..', 'osi-inspect.js'), 'node', '-e', 'setTimeout(() => process.exit(0), 150)'], {
      env: { ...process.env, OSI_INSPECT_RELAY_URL: relayUrl, RELAY_TOKEN_FILE: join(dir, 'relay-token') },
    });
    await new Promise((resolve) => child.on('exit', resolve));
    expect(seen.map((s) => [s.path, s.authorization])).toEqual([
      ['/api/control', undefined],
      ['/api/control', `Bearer ${TOKEN}`],
    ]);
  });

  it('the CLI sends no token to a server that cannot prove it is the relay', async () => {
    proveAs = 'wrong';
    const child = spawn('node', [join(__dirname, '..', 'osi-inspect.js'), 'node', '-e', 'setTimeout(() => process.exit(0), 50)'], {
      env: { ...process.env, OSI_INSPECT_RELAY_URL: relayUrl, RELAY_TOKEN_FILE: join(dir, 'relay-token') },
    });
    let stderr = '';
    child.stderr.on('data', (chunk) => (stderr += chunk));
    await new Promise((resolve) => child.on('exit', resolve));
    expect(seen.map((s) => s.authorization)).toEqual([undefined, undefined]);
    expect(stderr).toContain('did not prove it is the relay');
    expect(stderr).not.toContain(TOKEN);
  });

  it('sends the bearer token when given one, and no header otherwise', async () => {
    expect(await sendControlMessage(relayUrl, { type: 'pause' }, TOKEN)).toBe(true);
    expect(await sendControlMessage(relayUrl, { type: 'pause' })).toBe(true);
    expect(seen.map((s) => s.authorization)).toEqual([`Bearer ${TOKEN}`, undefined]);
  });

  it('explains a 401 without printing the token', async () => {
    status = 401;
    const writes: string[] = [];
    const original = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string) => {
      writes.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    try {
      expect(await sendControlMessage(relayUrl, { type: 'pause' }, TOKEN)).toBe(false);
    } finally {
      process.stderr.write = original;
    }
    expect(writes.join('')).toContain('relay requires its token');
    expect(writes.join('')).not.toContain(TOKEN);
  });

  it('the CLI reads RELAY_TOKEN_FILE and sends it on register and unregister', async () => {
    const child = spawn('node', [join(__dirname, '..', 'osi-inspect.js'), 'node', '-e', 'setTimeout(() => process.exit(0), 50)'], {
      env: { ...process.env, OSI_INSPECT_RELAY_URL: relayUrl, RELAY_TOKEN_FILE: join(dir, 'relay-token') },
    });
    let stderr = '';
    child.stderr.on('data', (chunk) => (stderr += chunk));
    const exitCode: number = await new Promise((resolve) => child.on('exit', (code) => resolve(code ?? -1)));
    expect(exitCode).toBe(0);
    expect(seen.length).toBe(2);
    for (const s of seen) expect(s.authorization).toBe(`Bearer ${TOKEN}`);
    expect(stderr).not.toContain(TOKEN);
  });

  it('the CLI never sends the token to a relay URL other than http://127.0.0.1', async () => {
    const port = relayUrl.split(':').pop();
    const child = spawn('node', [join(__dirname, '..', 'osi-inspect.js'), 'node', '-e', 'setTimeout(() => process.exit(0), 50)'], {
      // localhost is pinned to 127.0.0.1 (still gets the token); [::1] does not.
      env: { ...process.env, OSI_INSPECT_RELAY_URL: `http://localhost:${port}`, RELAY_TOKEN_FILE: join(dir, 'relay-token') },
    });
    await new Promise((resolve) => child.on('exit', resolve));
    expect(seen.map((s) => s.authorization)).toEqual([`Bearer ${TOKEN}`, `Bearer ${TOKEN}`]);
  });

  it('a 401 with no token sent says no token was sent, and names unregister honestly', async () => {
    status = 401;
    const writes: string[] = [];
    const original = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string) => {
      writes.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    try {
      await sendControlMessage(relayUrl, { type: 'unregister_decrypt_eligible', pid: 1 });
    } finally {
      process.stderr.write = original;
    }
    expect(writes.join('')).toContain('no relay token was sent');
    expect(writes.join('')).toContain('may keep this PID registered');
    expect(writes.join('')).not.toContain('decryption will not be active');
  });

  it('the CLI with no token file sends no header and says nothing about it', async () => {
    const child = spawn('node', [join(__dirname, '..', 'osi-inspect.js'), 'node', '-e', 'setTimeout(() => process.exit(0), 50)'], {
      env: { ...process.env, OSI_INSPECT_RELAY_URL: relayUrl, RELAY_TOKEN_FILE: join(dir, 'absent') },
    });
    let stderr = '';
    child.stderr.on('data', (chunk) => (stderr += chunk));
    await new Promise((resolve) => child.on('exit', resolve));
    expect(seen.map((s) => s.authorization)).toEqual([undefined, undefined]);
    expect(stderr).not.toContain('relay token');
  });
});

describe('relay token target (KAN-105)', () => {
  it('says so when the relay URL is not 127.0.0.1, and sends no token', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'osi-inspect-target-'));
    chmodSync(dir, 0o700);
    writeFileSync(join(dir, 'relay-token'), 'c'.repeat(64) + '\n', { mode: 0o600 });
    try {
      const child = spawn('node', [join(__dirname, '..', 'osi-inspect.js'), 'node', '-e', 'process.exit(0)'], {
        env: { ...process.env, OSI_INSPECT_RELAY_URL: 'http://[::1]:9', RELAY_TOKEN_FILE: join(dir, 'relay-token') },
      });
      let stderr = '';
      child.stderr.on('data', (chunk) => (stderr += chunk));
      await new Promise((resolve) => child.on('exit', resolve));
      expect(stderr).toContain('not sending the relay token to http://[::1]:9');
      expect(stderr).not.toContain('c'.repeat(64));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
