// KAN-327 stage 3: copies one finalized capture file into the query
// service's inbox (spec section 2). The relay runs as the operator, so it
// can read the agent's capture files; the query process can't, and only
// ever reads this copy, which it checks again against its own feed's
// finalized event before importing anything.
//
// Nothing here takes a path from a caller: the source comes from the
// relay's own finalized-file registry, and the destination is always
// `<inbox>/<recordingId>.pcapng`, with a name the route has checked.
import { createHash } from 'node:crypto';
import { constants as C } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';

/** At most this many recording files may wait in the inbox. */
export const MAX_PENDING = 4;
/** The inbox's mode: owner and group rwx, sticky. */
export const INBOX_MODE = 0o1770;
const CHUNK_BYTES = 256 * 1024;
/** A partial copy of the relay's own untouched this long is left from a
 * copy that never finished (a relay crash or restart mid-copy): a live
 * copy writes to it continuously. */
export const STALE_PART_MS = 10 * 60 * 1000;
/** At most this many entries are read when counting pending files. */
const MAX_SCAN_ENTRIES = 4096;
const INBOX_FILE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-(0|[1-9][0-9]{0,9})\.pcapng(\.part)?$/;

export type HandoverError =
  | 'inbox_unusable'
  | 'too_many_pending'
  | 'already_pending'
  | 'source_unusable'
  | 'source_changed'
  | 'cancelled'
  | 'copy_failed';

export type HandoverResult = { ok: true } | { ok: false; error: HandoverError };

export interface HandoverSource {
  path: string;
  bytes: number;
  sha256: string;
}

export interface HandoverOptions {
  inboxDir: string;
  /** The recording name, already checked (`recordingId`). */
  recordingId: string;
  source: HandoverSource;
  signal?: AbortSignal;
  /** The UID the source must belong to: the relay's own. */
  uid?: number;
  /** Now, for the stale partial copy rule (tests). */
  nowMs?: number;
}

const fail = (error: HandoverError): HandoverResult => ({ ok: false, error });

function code(e: unknown): string | undefined {
  return (e as NodeJS.ErrnoException | null)?.code;
}

/** The inbox's group, if it's a real directory with the expected mode. */
async function inboxGroup(dir: string): Promise<number | null> {
  try {
    const st = await fs.lstat(dir);
    if (!st.isDirectory() || st.isSymbolicLink() || (st.mode & 0o7777) !== INBOX_MODE) return null;
    return st.gid;
  } catch {
    return null;
  }
}

/** Removes `name` if it's a partial copy of the relay's own left stale. */
async function removeIfStale(dir: string, name: string, uid: number | undefined, nowMs: number): Promise<boolean> {
  if (!name.endsWith('.part') || uid === undefined) return false;
  const p = path.join(dir, name);
  try {
    const st = await fs.lstat(p);
    if (!st.isFile() || st.uid !== uid || nowMs - st.mtimeMs < STALE_PART_MS) return false;
    await fs.unlink(p);
    return true;
  } catch {
    return false;
  }
}

/** Recording files (and partial copies) waiting in the inbox, after
 * removing the relay's own stale partial copies; an inbox too full to
 * count counts as full. */
async function pending(dir: string, uid: number | undefined, nowMs: number): Promise<number> {
  const handle = await fs.opendir(dir);
  let seen = 0;
  let count = 0;
  try {
    for await (const entry of handle) {
      if (++seen > MAX_SCAN_ENTRIES) return Number.MAX_SAFE_INTEGER;
      if (!INBOX_FILE.test(entry.name)) continue;
      if (!(await removeIfStale(dir, entry.name, uid, nowMs))) count++;
    }
  } catch {
    return Number.MAX_SAFE_INTEGER;
  }
  return count;
}

async function exists(p: string): Promise<boolean> {
  try {
    await fs.lstat(p);
    return true;
  } catch (e) {
    return code(e) !== 'ENOENT';
  }
}

/** Reads `file` into `out`, at most `limit` bytes, hashing as it goes. */
async function copy(
  file: fs.FileHandle,
  out: fs.FileHandle,
  limit: number,
  signal: AbortSignal | undefined,
): Promise<{ bytes: number; sha256: string } | 'cancelled'> {
  const hash = createHash('sha256');
  const buf = Buffer.allocUnsafe(CHUNK_BYTES);
  let total = 0;
  while (total < limit) {
    if (signal?.aborted) return 'cancelled';
    const want = Math.min(CHUNK_BYTES, limit - total);
    const { bytesRead } = await file.read(buf, 0, want, total);
    if (bytesRead === 0) break;
    hash.update(buf.subarray(0, bytesRead));
    let written = 0;
    while (written < bytesRead) {
      const { bytesWritten } = await out.write(buf, written, bytesRead - written);
      written += bytesWritten;
    }
    total += bytesRead;
  }
  return { bytes: total, sha256: hash.digest('hex') };
}

export async function handOver(opts: HandoverOptions): Promise<HandoverResult> {
  const { inboxDir, recordingId, source, signal } = opts;
  const uid = opts.uid ?? process.getuid?.();
  const gid = await inboxGroup(inboxDir);
  if (gid === null) return fail('inbox_unusable');
  const finalPath = path.join(inboxDir, `${recordingId}.pcapng`);
  const partPath = `${finalPath}.part`;
  let waiting: number;
  try {
    waiting = await pending(inboxDir, uid, opts.nowMs ?? Date.now());
  } catch {
    return fail('inbox_unusable');
  }
  if ((await exists(finalPath)) || (await exists(partPath))) return fail('already_pending');
  if (waiting >= MAX_PENDING) return fail('too_many_pending');

  // O_NONBLOCK: opening a FIFO must not wait for a writer.
  let file: fs.FileHandle;
  try {
    file = await fs.open(source.path, C.O_RDONLY | C.O_NOFOLLOW | C.O_NONBLOCK);
  } catch (e) {
    return fail(code(e) === 'ENOENT' ? 'source_changed' : 'source_unusable');
  }
  let out: fs.FileHandle | undefined;
  let created = false;
  try {
    const st = await file.stat();
    if (!st.isFile() || (uid !== undefined && st.uid !== uid)) return fail('source_unusable');
    if (st.size !== source.bytes) return fail('source_changed');
    try {
      out = await fs.open(partPath, C.O_WRONLY | C.O_CREAT | C.O_EXCL | C.O_NOFOLLOW, 0o640);
    } catch (e) {
      return fail(code(e) === 'EEXIST' ? 'already_pending' : 'copy_failed');
    }
    created = true;
    // The umask may have taken the group's read bit; the query service
    // reads this copy through the inbox's group.
    await out.chmod(0o640);
    await out.chown(-1, gid);
    // One byte more than announced: a file that grew is caught, not cut.
    const copied = await copy(file, out, source.bytes + 1, signal);
    if (copied === 'cancelled') return fail('cancelled');
    if (copied.bytes !== source.bytes || copied.sha256 !== source.sha256) return fail('source_changed');
    await out.sync();
    await out.close();
    out = undefined;
    // link, not rename: it never replaces a file another member put there.
    try {
      await fs.link(partPath, finalPath);
    } catch (e) {
      return fail(code(e) === 'EEXIST' ? 'already_pending' : 'copy_failed');
    }
    return { ok: true };
  } catch {
    return fail('copy_failed');
  } finally {
    await file.close().catch(() => {});
    await out?.close().catch(() => {});
    // The partial copy this call made never stays: on success the final
    // name holds the same file.
    if (created) await fs.unlink(partPath).catch(() => {});
  }
}
