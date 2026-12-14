#!/usr/bin/env node
// KAN-364 (protocol naming N3): fail CI when the protocol catalog's `status`
// column disagrees with what the agent ships.
//
// docs/protocols/decoders.json is the declaration of shipped decoders (and,
// from E1, descriptions); capture-agent/tests/catalog_decoders.rs proves each
// entry against the real parser. This script checks the catalog against it:
// - a `decoded` (or `encrypted`) row that nothing in the declaration decodes;
// - a declared decoder or description whose rows aren't `decoded`/`encrypted`;
// - `length-only` rows and the declared list out of step;
// - a `needs-code` row without a KAN issue in an `issue` column.
//
//   node scripts/protocols/check-catalog.mjs
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseCsv } from './iana.mjs';

const DECODED = new Set(['decoded', 'encrypted']);
const ISSUE = /^KAN-\d+$/;

/**
 * @param {string} text
 * @returns {Record<string, string>[]}
 */
function rows(text) {
  const [header, ...body] = parseCsv(text);
  return body.map((r) => Object.fromEntries(header.map((h, i) => [h, r[i] ?? ''])));
}

/**
 * The values a catalog cell covers: "N", or every value of an IANA range "N-M".
 * @param {string} cell
 * @returns {string[]}
 */
function values(cell) {
  const m = /^(\d+)(?:-(\d+))?$/.exec(cell);
  if (!m) return [cell];
  const lo = Number(m[1]);
  const hi = m[2] === undefined ? lo : Number(m[2]);
  return Array.from({ length: Math.max(0, hi - lo + 1) }, (_, i) => String(lo + i));
}

const DECLARATION_KEYS = ['ip_protocols', 'length_only_ip_protocols', 'ports', 'descriptions'];

/**
 * @typedef {{ port: number, transport: string }} PortRef
 * @typedef {{
 *   ip_protocols: { number: number, decoder: string }[],
 *   length_only_ip_protocols: number[],
 *   ports: (PortRef & { decoder: string })[],
 *   descriptions: { abbrev: string, ip_protocol?: number, ports?: PortRef[] }[],
 * }} Declaration
 */

/**
 * @param {{ ipCsv: string, portCsv: string, declaration: Declaration }} input
 * @returns {string[]} one message per disagreement; empty when they agree
 */
export function checkCatalog({ ipCsv, portCsv, declaration }) {
  const shape = DECLARATION_KEYS.filter((k) => !Array.isArray(/** @type {Record<string, unknown>} */ (declaration)[k]));
  if (shape.length > 0) return shape.map((k) => `decoders.json: \`${k}\` must be an array`);
  const errors = [];

  // What ships, with who ships it.
  /** @type {Map<string, string>} */
  const ipDecoders = new Map(declaration.ip_protocols.map((e) => [String(e.number), e.decoder]));
  /** @type {Map<string, string>} */
  const portDecoders = new Map(declaration.ports.map((e) => [`${e.port}/${e.transport}`, e.decoder]));
  for (const d of declaration.descriptions) {
    if (d.ip_protocol !== undefined) ipDecoders.set(String(d.ip_protocol), d.abbrev);
    for (const p of d.ports ?? []) portDecoders.set(`${p.port}/${p.transport}`, d.abbrev);
  }
  const lengthOnly = new Set(declaration.length_only_ip_protocols.map(String));

  // IP protocol numbers.
  /** @type {Map<string, string>} */
  const ipStatus = new Map();
  for (const r of rows(ipCsv)) {
    const covered = values(r.number);
    for (const n of covered) ipStatus.set(n, r.status);
    const what = `IP protocol ${r.number} (${r.keyword || r.protocol})`;
    if (DECODED.has(r.status) && !covered.some((n) => ipDecoders.has(n))) {
      errors.push(`${what} is marked ${r.status}, but nothing in decoders.json decodes it`);
    }
    if (r.status === 'length-only' && !covered.every((n) => lengthOnly.has(n))) {
      errors.push(`${what} is marked length-only but is not declared in length_only_ip_protocols`);
    }
    if (r.status === 'needs-code' && !ISSUE.test(r.issue ?? '')) {
      errors.push(`${what} is needs-code with no linked issue (an \`issue\` column holding KAN-n)`);
    }
  }
  for (const [number, decoder] of ipDecoders) {
    const status = ipStatus.get(number);
    if (status === undefined) errors.push(`IP protocol ${number} is decoded by ${decoder} but has no catalog row`);
    else if (!DECODED.has(status)) errors.push(`IP protocol ${number} is decoded by ${decoder} but the catalog says ${status}`);
  }
  for (const number of lengthOnly) {
    const status = ipStatus.get(number);
    if (status !== 'length-only') {
      errors.push(`IP protocol ${number} is declared length-only but the catalog says ${status ?? 'nothing (no row)'}`);
    }
  }

  // Ports: a declared (port, transport) needs at least one decoded row there.
  /** @type {Map<string, string[]>} */
  const portStatuses = new Map();
  for (const r of rows(portCsv)) {
    const keys = values(r.port).map((p) => `${p}/${r.transport}`);
    for (const key of keys) portStatuses.set(key, [...(portStatuses.get(key) ?? []), r.status]);
    const what = `${r.port}/${r.transport} (${r.service})`;
    if (DECODED.has(r.status) && !keys.some((key) => portDecoders.has(key))) {
      errors.push(`${what} is marked ${r.status}, but nothing in decoders.json decodes it`);
    }
    if (r.status === 'needs-code' && !ISSUE.test(r.issue ?? '')) {
      errors.push(`${what} is needs-code with no linked issue (an \`issue\` column holding KAN-n)`);
    }
  }
  for (const [key, decoder] of portDecoders) {
    const statuses = portStatuses.get(key);
    if (!statuses) errors.push(`${key} is decoded by ${decoder} but has no catalog row`);
    else if (!statuses.some((s) => DECODED.has(s))) {
      errors.push(`${key} is decoded by ${decoder} but no catalog row there is decoded (${[...new Set(statuses)].join(', ')})`);
    }
  }

  return errors;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
  const read = (/** @type {string} */ p) => readFileSync(path.join(root, p), 'utf8');
  const errors = checkCatalog({
    ipCsv: read('docs/protocols/ip-protocol-numbers.csv'),
    portCsv: read('docs/protocols/service-names-port-numbers.csv'),
    declaration: JSON.parse(read('docs/protocols/decoders.json')),
  });
  if (errors.length > 0) {
    console.error(`Protocol catalog disagrees with docs/protocols/decoders.json:\n- ${errors.join('\n- ')}`);
    process.exit(1);
  }
  console.log('Protocol catalog matches decoders.json.');
}
