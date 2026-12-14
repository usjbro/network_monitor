#!/usr/bin/env node
// KAN-362 (protocol naming N1): refresh the IANA registry snapshot by hand.
//
//   node scripts/protocols/refresh-iana.mjs            # fetch from iana.org
//   node scripts/protocols/refresh-iana.mjs --from DIR # use local copies of
//                                                      # the two registry CSVs
//
// Regenerates lib/data/iana-protocol-numbers.json,
// lib/data/iana-service-names.json and the two catalog CSVs under
// docs/protocols/, keeping each catalog row's curated status and any extra
// columns. Nothing in the app, the build or CI runs this or fetches anything;
// the outputs are committed. The "Last refreshed" date in
// docs/protocols/README.md changes only when an output changes, so a second
// run with no IANA change leaves the tree untouched.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildOutputs } from './iana.mjs';

export const SOURCES = {
  protocols: 'https://www.iana.org/assignments/protocol-numbers/protocol-numbers-1.csv',
  services: 'https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv',
};

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const OUT = {
  protocolNumbers: path.join(root, 'lib/data/iana-protocol-numbers.json'),
  serviceNames: path.join(root, 'lib/data/iana-service-names.json'),
  ipCatalog: path.join(root, 'docs/protocols/ip-protocol-numbers.csv'),
  portCatalog: path.join(root, 'docs/protocols/service-names-port-numbers.csv'),
  readme: path.join(root, 'docs/protocols/README.md'),
};

/** @param {string} file */
const readIfExists = (file) => (existsSync(file) ? readFileSync(file, 'utf8') : undefined);

/** @param {string} url */
async function download(url) {
  const res = await fetch(url, {
    headers: { 'user-agent': 'network-monitor-registry-refresh' },
    signal: AbortSignal.timeout(60_000),
  });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.text();
}

async function main() {
  const fromIdx = process.argv.indexOf('--from');
  const fromDir = fromIdx >= 0 ? process.argv[fromIdx + 1] : undefined;
  if (fromIdx >= 0 && !fromDir) throw new Error('usage: refresh-iana.mjs [--from DIR]');
  const [protocolsCsv, servicesCsv] = fromDir
    ? [readFileSync(path.join(fromDir, 'protocol-numbers-1.csv'), 'utf8'),
       readFileSync(path.join(fromDir, 'service-names-port-numbers.csv'), 'utf8')]
    : await Promise.all([download(SOURCES.protocols), download(SOURCES.services)]);

  const out = buildOutputs({
    protocolsCsv,
    servicesCsv,
    ipCatalog: readIfExists(OUT.ipCatalog),
    portCatalog: readIfExists(OUT.portCatalog),
  });

  const files = {
    [OUT.protocolNumbers]: JSON.stringify(out.protocolNumbers) + '\n',
    [OUT.serviceNames]: JSON.stringify(out.serviceNames) + '\n',
    [OUT.ipCatalog]: out.ipCatalogCsv,
    [OUT.portCatalog]: out.portCatalogCsv,
  };
  const changed = Object.entries(files).filter(([file, text]) => readIfExists(file) !== text);

  // Check the README before writing anything, so a failure leaves every file as it was.
  const readme = readFileSync(OUT.readme, 'utf8');
  const dateLine = /^\*\*Last refreshed:\*\* .*$/m;
  if (!dateLine.test(readme)) throw new Error('docs/protocols/README.md has no "**Last refreshed:**" line to update');
  if (changed.length > 0) {
    const today = new Date().toISOString().slice(0, 10);
    for (const [file, text] of changed) writeFileSync(file, text);
    writeFileSync(OUT.readme, readme.replace(dateLine, `**Last refreshed:** ${today}`));
  }
  console.log(changed.length === 0 ? 'No change.' : `Updated ${changed.map(([f]) => path.relative(root, f)).join(', ')}.`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
