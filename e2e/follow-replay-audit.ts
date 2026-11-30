// Inspect only named runtime outputs. The replay pcap, agent credential,
// keylogs, browser downloads and Playwright artifacts are outside this list.
import fs from 'node:fs';
import path from 'node:path';

const outputFiles = [
  '.next/server/pages/api/follow-stream.html', '.next/server/pages/api/follow-stream.json',
  '.next/server/pages/api/follow-stream.meta', '.next/server/app/api/follow-stream.body',
  '.next/server/app/api/follow-stream.meta', '.next/trace',
  '.data/enrichment/query-log.ndjson', '.data/enrichment/cache.json', '.data/geoip/cache.json',
  '.data/enrichment/bootstrap-ipv4.json', '.data/enrichment/bootstrap-dns.json',
];
const outputDirs: [string, RegExp][] = [
  ['.next/cache/fetch-cache', /^[a-f0-9]{64}$/],
  ['.next/logs', /^next[-.\w]*\.log$/],
  ['.data/enrichment', /^(?:cache\.json|bootstrap-ipv4\.json|bootstrap-dns\.json|query-log\.ndjson)\.tmp-[a-f0-9]{12}$/],
  ['.data/geoip', /^cache\.json\.tmp-[a-f0-9]{12}$/],
];
const byteLimit = 8 * 1024 * 1024;
const entryLimit = 256;

export function replayOutputAudit(marker: string, root = process.cwd()) {
  const needles = [marker.trimEnd(), Buffer.from(marker).toString('base64')];
  const overlap = Math.max(...needles.map(needle => needle.length)) - 1;
  const startedAt = new Date().toISOString();
  let leaked = false;
  let outputBytes = 0;
  let outputExceeded = false;

  // Each stream owns its tail so a marker split across writes is detected.
  function scanner() {
    let tail = '';
    return (chunk: Buffer | string) => {
      const text = tail + (typeof chunk === 'string' ? chunk : chunk.toString('latin1'));
      leaked ||= needles.some(needle => text.includes(needle));
      tail = text.slice(-overlap);
    };
  }

  function observe() {
    const scan = scanner();
    return (chunk: Buffer | string) => {
      const length = Buffer.byteLength(chunk);
      if (outputExceeded || length > byteLimit - outputBytes) {
        outputExceeded = true;
        return;
      }
      outputBytes += length;
      scan(chunk);
    };
  }

  async function assertClean() {
    const scanStartedAt = new Date().toISOString();
    const scanStarted = performance.now();
    // Refuse symlinks before inspecting contents, including symlinked ancestors.
    function present(relative: string) {
      const file = path.resolve(root, relative);
      if (!fs.existsSync(file)) return false;
      if (fs.realpathSync(file) !== file) throw new Error('unexpected replay output symlink');
      return true;
    }
    const files = [...outputFiles];
    let entries = 0;
    for (const [dir, allowed] of outputDirs) {
      if (!present(dir)) continue;
      for await (const entry of await fs.promises.opendir(path.resolve(root, dir))) {
        if (++entries > entryLimit) throw new Error('replay output entry limit exceeded');
        if (allowed.test(entry.name)) files.push(path.join(dir, entry.name));
      }
    }
    let fileBytes = 0;
    const inspectedFiles: { path: string; bytes: number }[] = [];
    const absentFiles: string[] = [];
    for (const relative of files) {
      if (!present(relative)) { absentFiles.push(relative); continue; }
      const file = path.resolve(root, relative);
      if (!fs.lstatSync(file).isFile()) throw new Error('unexpected replay output file type');
      const scan = scanner();
      const inspected = { path: relative, bytes: 0 };
      const stream = fs.createReadStream(file, {
        fd: fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW), autoClose: true, highWaterMark: 65536,
      });
      for await (const chunk of stream) {
        if (chunk.length > byteLimit - fileBytes) throw new Error('replay output byte limit exceeded');
        fileBytes += chunk.length;
        inspected.bytes += chunk.length;
        scan(chunk);
      }
      inspectedFiles.push(inspected);
    }
    if (outputExceeded) throw new Error('replay process output byte limit exceeded');
    if (leaked) throw new Error('synthetic Follow response persisted in an inspected runtime output');
    return {
      startedAt, scanStartedAt, completedAt: new Date().toISOString(), scanMs: Math.round(performance.now() - scanStarted),
      root: path.resolve(root), inspectedFiles, absentFiles,
      directoryRules: outputDirs.map(([dir, allowed]) => ({ path: dir, namePattern: allowed.source, present: present(dir) })),
      entries, fileBytes, outputBytes,
      limits: { directoryEntries: entryLimit, fileBytes: byteLimit, processOutputBytes: byteLimit, readChunkBytes: 65536 },
    };
  }
  return { observe, assertClean };
}
