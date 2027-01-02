// KAN-327 stage 3: the relay's copy of a finalized capture file into the
// query service's inbox. Each refusal leaves nothing behind in the inbox.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { handOver, INBOX_MODE, MAX_PENDING, STALE_PART_MS } from '@/lib/captures/handover';

const RUN = '0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90';
const ID = `${RUN}-3`;

let dir: string;
let inbox: string;
let src: string;
const body = Buffer.from('pcapng bytes '.repeat(50_000));
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const source = () => ({ path: src, bytes: body.length, sha256: sha(body) });

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'handover-'));
  inbox = path.join(dir, 'inbox');
  fs.mkdirSync(inbox);
  // A temporary folder may take its parent's group; the copy is given the
  // inbox's group, which must be one this process is in.
  fs.chownSync(inbox, process.getuid!(), process.getgid!());
  fs.chmodSync(inbox, INBOX_MODE);
  src = path.join(dir, 'run1-0003.pcapng');
  fs.writeFileSync(src, body);
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

const inboxNames = () => fs.readdirSync(inbox).sort();

describe('handOver', () => {
  it('copies the file as <name>.pcapng, 0640, in the inbox group, with no partial copy left', async () => {
    expect(await handOver({ inboxDir: inbox, recordingId: ID, source: source() })).toEqual({ ok: true });
    expect(inboxNames()).toEqual([`${ID}.pcapng`]);
    const copy = path.join(inbox, `${ID}.pcapng`);
    const st = fs.statSync(copy);
    expect(st.mode & 0o777).toBe(0o640);
    expect(st.gid).toBe(fs.statSync(inbox).gid);
    expect(sha(fs.readFileSync(copy))).toBe(sha(body));
    // The original is never changed.
    expect(fs.readFileSync(src).equals(body)).toBe(true);
  });

  it('refuses a symlink, a directory and a FIFO as the source', async () => {
    const link = path.join(dir, 'link.pcapng');
    fs.symlinkSync(src, link);
    const fifo = path.join(dir, 'fifo');
    execFileSync('mkfifo', [fifo]);
    for (const p of [link, dir, fifo]) {
      const result = await handOver({ inboxDir: inbox, recordingId: ID, source: { ...source(), path: p } });
      expect(result, p).toEqual({ ok: false, error: 'source_unusable' });
    }
    expect(inboxNames()).toEqual([]);
  });

  it("refuses a file that isn't the relay's own", async () => {
    const result = await handOver({ inboxDir: inbox, recordingId: ID, source: source(), uid: process.getuid!() + 1 });
    expect(result).toEqual({ ok: false, error: 'source_unusable' });
  });

  it('refuses a file whose size or contents changed since it was finalized', async () => {
    expect(await handOver({ inboxDir: inbox, recordingId: ID, source: { ...source(), bytes: body.length - 1 } })).toEqual({
      ok: false,
      error: 'source_changed',
    });
    const changed = Buffer.from(body);
    changed[10] ^= 0xff;
    fs.writeFileSync(src, changed);
    expect(await handOver({ inboxDir: inbox, recordingId: ID, source: source() })).toEqual({ ok: false, error: 'source_changed' });
    fs.rmSync(src);
    expect(await handOver({ inboxDir: inbox, recordingId: ID, source: source() })).toEqual({ ok: false, error: 'source_changed' });
    expect(inboxNames()).toEqual([]);
  });

  it('refuses a recording already waiting, or partly copied, without touching it', async () => {
    fs.writeFileSync(path.join(inbox, `${ID}.pcapng`), 'theirs');
    expect(await handOver({ inboxDir: inbox, recordingId: ID, source: source() })).toEqual({ ok: false, error: 'already_pending' });
    expect(fs.readFileSync(path.join(inbox, `${ID}.pcapng`), 'utf8')).toBe('theirs');
    fs.rmSync(path.join(inbox, `${ID}.pcapng`));
    fs.writeFileSync(path.join(inbox, `${ID}.pcapng.part`), 'partial');
    expect(await handOver({ inboxDir: inbox, recordingId: ID, source: source() })).toEqual({ ok: false, error: 'already_pending' });
    expect(inboxNames()).toEqual([`${ID}.pcapng.part`]);
  });

  it(`refuses a fifth file while ${MAX_PENDING} wait`, async () => {
    for (let i = 0; i < MAX_PENDING; i++) fs.writeFileSync(path.join(inbox, `${RUN}-${10 + i}.pcapng`), 'x');
    // Other names don't count.
    fs.writeFileSync(path.join(inbox, 'notes.txt'), 'x');
    expect(await handOver({ inboxDir: inbox, recordingId: ID, source: source() })).toEqual({ ok: false, error: 'too_many_pending' });
    fs.rmSync(path.join(inbox, `${RUN}-10.pcapng`));
    expect(await handOver({ inboxDir: inbox, recordingId: ID, source: source() })).toEqual({ ok: true });
  });

  it('refuses an inbox that is a symlink or has the wrong mode', async () => {
    const link = path.join(dir, 'inbox-link');
    fs.symlinkSync(inbox, link);
    expect(await handOver({ inboxDir: link, recordingId: ID, source: source() })).toEqual({ ok: false, error: 'inbox_unusable' });
    fs.chmodSync(inbox, 0o770);
    expect(await handOver({ inboxDir: inbox, recordingId: ID, source: source() })).toEqual({ ok: false, error: 'inbox_unusable' });
    expect(await handOver({ inboxDir: path.join(dir, 'missing'), recordingId: ID, source: source() })).toEqual({
      ok: false,
      error: 'inbox_unusable',
    });
    fs.chmodSync(inbox, INBOX_MODE);
    expect(inboxNames()).toEqual([]);
  });

  it('clears its own partial copies left by a copy that never finished, and only those', async () => {
    const part = path.join(inbox, `${ID}.pcapng.part`);
    const others = Array.from({ length: MAX_PENDING }, (_, i) => path.join(inbox, `${RUN}-${20 + i}.pcapng.part`));
    for (const p of [part, ...others]) fs.writeFileSync(p, 'left over');
    // Fresh: a copy may still be writing them.
    expect(await handOver({ inboxDir: inbox, recordingId: ID, source: source() })).toEqual({ ok: false, error: 'already_pending' });
    expect(inboxNames()).toHaveLength(MAX_PENDING + 1);
    // Untouched for longer than STALE_PART_MS: left by a relay that stopped mid-copy.
    const later = Date.now() + STALE_PART_MS + 1000;
    expect(await handOver({ inboxDir: inbox, recordingId: ID, source: source(), nowMs: later })).toEqual({ ok: true });
    expect(inboxNames()).toEqual([`${ID}.pcapng`]);
  });

  it("never clears another account's partial copy", async () => {
    const part = path.join(inbox, `${ID}.pcapng.part`);
    fs.writeFileSync(part, 'theirs');
    const later = Date.now() + STALE_PART_MS + 1000;
    // As if the file belonged to another UID: the relay's is given as one more.
    const result = await handOver({ inboxDir: inbox, recordingId: ID, source: source(), uid: process.getuid!() + 1, nowMs: later });
    expect(result).toEqual({ ok: false, error: 'already_pending' });
    expect(fs.readFileSync(part, 'utf8')).toBe('theirs');
  });

  it('stops and removes its partial copy when the caller goes away', async () => {
    const controller = new AbortController();
    controller.abort();
    expect(await handOver({ inboxDir: inbox, recordingId: ID, source: source(), signal: controller.signal })).toEqual({
      ok: false,
      error: 'cancelled',
    });
    expect(inboxNames()).toEqual([]);
  });
});
