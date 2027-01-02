// KAN-447 stage 3: one request line to the query process's Unix socket and
// one answer line back. The socket is never half-closed: the query process
// reads EOF as "the client left" and cancels the query.
import net from 'node:net';
import path from 'node:path';

export const QUERY_TIMEOUT_MS = 6000;
export const MAX_ANSWER_BYTES = 16 * 1024 * 1024;

export type QueryFailure = 'query service not installed' | 'not running' | 'response too large' | 'cancelled';
export type QueryResult = { ok: true; body: string } | { ok: false; reason: QueryFailure };

/** `NETMON_QUERY_ROOT`, or the platform's default root. */
export function queryRoot(env: Readonly<Record<string, string | undefined>> = process.env): string {
  return env.NETMON_QUERY_ROOT || (process.platform === 'darwin' ? '/Library/Application Support/NetworkMonitor' : '/var/lib/network-monitor');
}

/** `<root>/run/query.sock`. */
export function querySocketPath(env: Readonly<Record<string, string | undefined>> = process.env): string {
  return path.join(queryRoot(env), 'run', 'query.sock');
}

/**
 * `signal` is the HTTP caller's: when it aborts, the socket closes, and the
 * query process cancels the query instead of running it for nobody.
 */
export function sendQuery(
  socketPath: string,
  line: string,
  timeoutMs = QUERY_TIMEOUT_MS,
  signal?: AbortSignal,
): Promise<QueryResult> {
  return new Promise((resolve) => {
    if (signal?.aborted) {
      resolve({ ok: false, reason: 'cancelled' });
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let settled = false;
    const socket = net.createConnection({ path: socketPath });
    const onAbort = () => finish({ ok: false, reason: 'cancelled' });
    const finish = (result: QueryResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      socket.destroy();
      resolve(result);
    };
    const timer = setTimeout(() => finish({ ok: false, reason: 'not running' }), timeoutMs);
    signal?.addEventListener('abort', onAbort, { once: true });
    socket.on('connect', () => socket.write(line));
    socket.on('data', (chunk: Buffer) => {
      const nl = chunk.indexOf(0x0a);
      const take = nl < 0 ? chunk : chunk.subarray(0, nl);
      size += take.length;
      if (size > MAX_ANSWER_BYTES) return finish({ ok: false, reason: 'response too large' });
      chunks.push(take);
      if (nl >= 0) finish({ ok: true, body: Buffer.concat(chunks).toString('utf8') });
    });
    socket.on('error', (err: NodeJS.ErrnoException) => {
      finish({ ok: false, reason: err.code === 'ENOENT' ? 'query service not installed' : 'not running' });
    });
    socket.on('end', () => finish({ ok: false, reason: 'not running' }));
  });
}
