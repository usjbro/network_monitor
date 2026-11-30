import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, expect, it } from 'vitest';
import { replayOutputAudit } from '../../e2e/follow-replay-audit';

const roots: string[] = [];
function fixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'follow-audit-test-'));
  roots.push(root);
  fs.mkdirSync(path.join(root, '.next'), { recursive: true });
  const marker = 'synthetic-audit-negative-probe\n';
  return { root, marker, audit: replayOutputAudit(marker, root) };
}
afterEach(() => { for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true }); });

it.each(['raw', 'base64'] as const)('detects a %s marker split across process-output chunks', async encoding => {
  const { audit, marker } = fixture();
  const needle = encoding === 'raw' ? marker : Buffer.from(marker).toString('base64');
  const observe = audit.observe();
  observe(needle.slice(0, 8));
  observe(needle.slice(8));
  await expect(audit.assertClean()).rejects.toThrow('synthetic Follow response persisted');
});

it.each(['raw', 'base64'] as const)('detects a %s marker split across allowlisted file reads', async encoding => {
  const { audit, marker, root } = fixture();
  const needle = encoding === 'raw' ? marker : Buffer.from(marker).toString('base64');
  fs.writeFileSync(path.join(root, '.next/trace'), 'x'.repeat(65530) + needle);
  await expect(audit.assertClean()).rejects.toThrow('synthetic Follow response persisted');
});

it('reports only the explicit output scope and excludes fixture and download artifacts', async () => {
  const { audit, marker, root } = fixture();
  fs.writeFileSync(path.join(root, 'fixture.pcap'), marker);
  fs.mkdirSync(path.join(root, 'test-results'));
  fs.writeFileSync(path.join(root, 'test-results/download.bin'), marker);
  fs.writeFileSync(path.join(root, '.next/trace'), 'runtime metadata');
  const report = await audit.assertClean();
  expect(report.inspectedFiles).toEqual([{ path: '.next/trace', bytes: 16 }]);
  expect(report.fileBytes).toBe(16);
  expect(report.limits.fileBytes).toBe(8 * 1024 * 1024);
});

it('fails closed when process output exceeds its bounded work budget', async () => {
  const { audit } = fixture();
  const observe = audit.observe();
  observe(Buffer.alloc(8 * 1024 * 1024));
  observe('x');
  await expect(audit.assertClean()).rejects.toThrow('process output byte limit');
});

it('rejects symlinked output paths before reading them', async () => {
  const { audit, root } = fixture();
  fs.writeFileSync(path.join(root, 'excluded'), 'do not inspect');
  fs.symlinkSync(path.join(root, 'excluded'), path.join(root, '.next/trace'));
  await expect(audit.assertClean()).rejects.toThrow('unexpected replay output symlink');
});

it('fails closed when an allowed file exceeds the scan byte budget', async () => {
  const { audit, root } = fixture();
  const file = path.join(root, '.next/trace');
  fs.writeFileSync(file, '');
  fs.truncateSync(file, 8 * 1024 * 1024 + 1);
  await expect(audit.assertClean()).rejects.toThrow('replay output byte limit');
});

it('bounds directory enumeration even for names excluded from content inspection', async () => {
  const { audit, root } = fixture();
  const directory = path.join(root, '.next/logs');
  fs.mkdirSync(directory);
  for (let i = 0; i <= 256; i++) fs.writeFileSync(path.join(directory, String(i)), '');
  await expect(audit.assertClean()).rejects.toThrow('replay output entry limit');
});
