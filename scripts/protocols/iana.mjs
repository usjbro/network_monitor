// KAN-362 (protocol naming N1). Pure functions that reduce IANA's two
// registries to the lib/data/ JSON snapshots and regenerate the
// docs/protocols/ catalog CSVs. No I/O here: refresh-iana.mjs fetches and
// writes. Spec: docs/superpowers/specs/2026-12-13-protocol-coverage-design.md,
// "Part 1: Naming" and the catalog `status` table.

/**
 * Catalog statuses from the spec. The first group is curated by hand (or by
 * later issues) and survives a refresh; the second is recomputed from the
 * registry every time.
 */
export const CURATED_STATUSES = ['decoded', 'no-public-spec', 'encrypted', 'needs-code', 'length-only'];
export const REGISTRY_STATUSES = ['named', 'reserved', 'unassigned'];
const ALL_STATUSES = new Set([...CURATED_STATUSES, ...REGISTRY_STATUSES]);

const IP_HEADER = ['number', 'keyword', 'protocol', 'ipv6_extension_header', 'reference', 'status'];
const PORT_HEADER = ['service', 'port', 'transport', 'description', 'reference', 'unauthorized_use_reported', 'status'];

/**
 * RFC 4180 CSV parser: quoted fields may hold commas, doubled quotes and
 * line breaks. A trailing line break does not produce an empty row.
 * @param {string} text
 * @returns {string[][]}
 */
export function parseCsv(text) {
  /** @type {string[][]} */
  const rows = [];
  /** @type {string[]} */
  let row = [];
  let field = '';
  let quoted = false;
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 2;
          continue;
        }
        quoted = false;
      } else {
        field += c;
      }
      i += 1;
      continue;
    }
    if (c === '"') {
      quoted = true;
    } else if (c === ',') {
      row.push(field);
      field = '';
    } else if (c === '\r' || c === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
      if (c === '\r' && text[i + 1] === '\n') i += 1;
    } else {
      field += c;
    }
    i += 1;
  }
  if (quoted) throw new Error('CSV ends inside a quoted field');
  if (field !== '' || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

/**
 * CSV writer matching the existing catalog files (Python's csv module
 * defaults): CRLF line endings, quotes only around fields that need them.
 * @param {string[][]} rows
 * @returns {string}
 */
export function writeCsv(rows) {
  const cell = (/** @type {string} */ v) => (/[",\r\n]/.test(v) ? `"${v.replaceAll('"', '""')}"` : v);
  return rows.map((r) => r.map(cell).join(',') + '\r\n').join('');
}

/** @param {string} s */
const squash = (s) => s.replace(/\s+/g, ' ').trim();

/**
 * Parse a registry CSV into objects, failing if a column we depend on moved.
 * @param {string} text
 * @param {string[]} required
 * @returns {Record<string, string>[]}
 */
function records(text, required) {
  const [header, ...body] = parseCsv(text);
  for (const name of required) {
    if (!header.includes(name)) throw new Error(`IANA registry is missing the "${name}" column; check the reduction`);
  }
  return body
    .filter((r) => r.some((v) => v !== ''))
    .map((r) => Object.fromEntries(header.map((h, i) => [h, r[i] ?? ''])));
}

/**
 * Read an existing catalog: its header and, per row key, the cells of every
 * column after the registry columns (`status` and anything added later).
 * @param {string | undefined} text
 * @param {string[]} baseHeader registry columns, ending with `status`
 * @param {(row: string[]) => string} keyOf
 */
function readCurated(text, baseHeader, keyOf) {
  const registryCols = baseHeader.length - 1;
  if (!text) return { extraHeader: ['status'], byKey: new Map(), used: new Set() };
  const [header, ...body] = parseCsv(text);
  if (header.slice(0, registryCols).join() !== baseHeader.slice(0, registryCols).join() || header[registryCols] !== 'status') {
    throw new Error(`existing catalog header does not start with ${baseHeader.join(',')}`);
  }
  /** @type {Map<string, string[]>} */
  const byKey = new Map();
  for (const row of body) {
    const extra = header.slice(registryCols).map((_, i) => row[registryCols + i] ?? '');
    if (!ALL_STATUSES.has(extra[0])) {
      throw new Error(`catalog row ${keyOf(row)} has status "${extra[0]}", which is not in the spec's vocabulary`);
    }
    byKey.set(keyOf(row), extra);
  }
  return { extraHeader: header.slice(registryCols), byKey, used: new Set() };
}

/**
 * Throw if a row carrying curated data (a curated status, or any filled
 * column after `status`) no longer matches a registry row, so a refresh
 * never drops hand-made work silently. Carry such rows over by hand.
 * @param {{ byKey: Map<string, string[]>, used: Set<string> }} curated
 * @param {string} file
 */
function assertNoOrphans(curated, file) {
  const orphans = [...curated.byKey]
    .filter(([key, extra]) => !curated.used.has(key) && (CURATED_STATUSES.includes(extra[0]) || extra.slice(1).some((v) => v !== '')))
    .map(([key, extra]) => `${key} (${extra.join(', ')})`);
  if (orphans.length > 0) {
    throw new Error(`${file}: curated rows no longer in the registry; carry them over by hand: ${orphans.join('; ')}`);
  }
}

/**
 * Parse "N" or "N-M" into an inclusive integer range within [0, max].
 * @param {string} cell
 * @param {number} max
 */
function range(cell, max) {
  const m = /^(\d+)(?:-(\d+))?$/.exec(cell);
  const lo = m ? Number(m[1]) : Number.NaN;
  const hi = m && m[2] !== undefined ? Number(m[2]) : lo;
  if (!m || hi < lo || hi > max) throw new Error(`"${cell}" is not a number or range within 0-${max}`);
  return [lo, hi];
}

/**
 * Registry columns plus curated columns, keeping a curated status and
 * recomputing a registry-derived one.
 * @param {string[]} registryCells
 * @param {string} key
 * @param {string} defaultStatus
 * @param {{ extraHeader: string[], byKey: Map<string, string[]>, used: Set<string> }} curated
 */
function catalogRow(registryCells, key, defaultStatus, curated) {
  curated.used.add(key);
  const previous = curated.byKey.get(key);
  const extra = curated.extraHeader.map((_, i) => previous?.[i] ?? '');
  extra[0] = previous && CURATED_STATUSES.includes(previous[0]) ? previous[0] : defaultStatus;
  return [...registryCells, ...extra];
}

/**
 * @param {Record<string, string>} r a protocol-numbers record
 * @returns {string}
 */
function ipDefaultStatus(r) {
  if (squash(r.Protocol) === 'Unassigned') return 'unassigned';
  if (!r.Keyword || r.Keyword === 'Reserved') return 'reserved';
  return 'named';
}

/**
 * @param {{ protocolsCsv: string, servicesCsv: string, ipCatalog: string | undefined, portCatalog: string | undefined }} input
 */
export function buildOutputs({ protocolsCsv, servicesCsv, ipCatalog, portCatalog }) {
  // IP protocol numbers.
  const protocols = records(protocolsCsv, ['Decimal', 'Keyword', 'Protocol', 'IPv6 Extension Header', 'Reference']);
  /** @type {Record<string, { keyword: string, name: string }>} */
  const protocolNumbers = {};
  const ipCurated = readCurated(ipCatalog, IP_HEADER, (row) => row[0]);
  const ipRows = [[...IP_HEADER.slice(0, -1), ...ipCurated.extraHeader]];
  for (const r of protocols) {
    const number = squash(r.Decimal);
    const status = ipDefaultStatus(r);
    const [lo, hi] = range(number, 255);
    if (status === 'named') {
      for (let n = lo; n <= hi; n += 1) protocolNumbers[String(n)] = { keyword: squash(r.Keyword), name: squash(r.Protocol) };
    }
    const cells = [number, squash(r.Keyword), squash(r.Protocol), squash(r['IPv6 Extension Header']), squash(r.Reference)];
    ipRows.push(catalogRow(cells, number, status, ipCurated));
  }

  // Service names and port numbers.
  const services = records(servicesCsv, [
    'Service Name', 'Port Number', 'Transport Protocol', 'Description', 'Reference', 'Unauthorized Use Reported',
  ]);
  /** @type {Record<string, Record<string, { service: string, description: string }[]>>} */
  const serviceNames = {};
  const portKey = (/** @type {string[]} */ row) => `${row[0]}|${row[1]}|${row[2]}`;
  const portCurated = readCurated(portCatalog, PORT_HEADER, portKey);
  const portRows = [[...PORT_HEADER.slice(0, -1), ...portCurated.extraHeader]];
  for (const r of services) {
    const service = squash(r['Service Name']);
    const port = squash(r['Port Number']);
    if (!service || !port) continue;
    const transport = squash(r['Transport Protocol']);
    const description = squash(r.Description);
    const bucket = (serviceNames[transport || 'any'] ??= {});
    const [lo, hi] = range(port, 65535);
    for (let p = lo; p <= hi; p += 1) (bucket[String(p)] ??= []).push({ service, description });
    const cells = [
      service, port, transport, description, squash(r.Reference), squash(r['Unauthorized Use Reported']) ? 'yes' : '',
    ];
    portRows.push(catalogRow(cells, portKey(cells), 'named', portCurated));
  }

  assertNoOrphans(ipCurated, 'ip-protocol-numbers.csv');
  assertNoOrphans(portCurated, 'service-names-port-numbers.csv');
  return {
    protocolNumbers,
    serviceNames,
    ipCatalogCsv: writeCsv(ipRows),
    portCatalogCsv: writeCsv(portRows),
  };
}
