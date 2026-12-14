// KAN-362 (protocol naming N1): turning IANA's two registries into the
// lib/data/ JSON snapshots and the docs/protocols/ catalog CSVs.
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { buildOutputs, parseCsv, writeCsv } from '../iana.mjs';

const PROTOCOLS_CSV = [
  'Decimal,Keyword,Protocol,IPv6 Extension Header,Reference',
  '0,HOPOPT,IPv6 Hop-by-Hop Option,Y,[RFC 8200]',
  '1,ICMP,Internet Control Message,,[RFC 792]',
  '47,GRE,Generic Routing Encapsulation,,"[RFC 2784]',
  '[Tony_Li]"',
  '61,,any host internal protocol,,[Internet_Assigned_Numbers_Authority]',
  '148-252,,Unassigned,,[Internet_Assigned_Numbers_Authority]',
  '253,,Use for experimentation and testing,Y,[RFC 3692]',
  '255,Reserved,,,[Internet_Assigned_Numbers_Authority]',
  '',
].join('\r\n');

const SERVICES_CSV = [
  'Service Name,Port Number,Transport Protocol,Description,Assignee,Contact,Registration Date,Modification Date,Reference,Service Code,Unauthorized Use Reported,Assignment Notes',
  ',0,tcp,Reserved,,,,,[RFC 6335],,,',
  'finger,79,tcp,Finger,[Dave],[Dave],,,,,Unauthorized use by some mail users (see [RFC4146] for details),',
  'http,80,tcp,World Wide Web HTTP,,,,,,,,',
  'www,80,tcp,World Wide Web HTTP,,,,,,,,',
  'http,80,udp,World Wide Web HTTP,,,,,,,,',
  '"whois++",63,tcp,"whois++',
  '',
  'IANA assigned this well-formed service name as a replacement for ""whois++"".",,,,,,,,',
  'x11,6000-6002,tcp,X Window System,,,,,,,,',
  'boe-cms,6400,,Business Objects CMS contact port,,,,,,,,',
  'nfsrdma,,,Network File System (NFS) over RDMA,,,,,,,,',
  '',
].join('\r\n');

const empty = { ipCatalog: undefined, portCatalog: undefined };

describe('parseCsv / writeCsv', () => {
  it('round-trips quoted fields with commas, quotes and newlines', () => {
    const rows = [['a', 'b,c', 'say "hi"', 'two\nlines'], ['', 'x', '', '']];
    expect(parseCsv(writeCsv(rows))).toEqual(rows);
  });

  it('writes CRLF line endings and quotes only when needed, like the existing catalog', () => {
    expect(writeCsv([['a', 'b'], ['c,d', 'e']])).toBe('a,b\r\n"c,d",e\r\n');
  });
});

describe('protocol numbers', () => {
  const out = buildOutputs({ protocolsCsv: PROTOCOLS_CSV, servicesCsv: SERVICES_CSV, ...empty });

  it('names every real protocol and leaves placeholders and unassigned numbers out', () => {
    expect(out.protocolNumbers['47']).toEqual({ keyword: 'GRE', name: 'Generic Routing Encapsulation' });
    expect(out.protocolNumbers['61']).toBeUndefined();
    expect(out.protocolNumbers['150']).toBeUndefined();
  });

  it('gives default catalog statuses from the spec vocabulary', () => {
    const status = Object.fromEntries(parseCsv(out.ipCatalogCsv).slice(1).map((r) => [r[0], r.at(-1)]));
    expect(status).toEqual({
      '0': 'named',
      '1': 'named',
      '47': 'named',
      '61': 'reserved',
      '148-252': 'unassigned',
      '253': 'reserved',
      '255': 'reserved',
    });
  });

  it('collapses whitespace in catalog cells', () => {
    const gre = parseCsv(out.ipCatalogCsv).find((r) => r[0] === '47');
    expect(gre?.[4]).toBe('[RFC 2784] [Tony_Li]');
  });
});

describe('service names', () => {
  const out = buildOutputs({ protocolsCsv: PROTOCOLS_CSV, servicesCsv: SERVICES_CSV, ...empty });

  it('maps (port, transport) to every registered name, in registry order', () => {
    expect(out.serviceNames.tcp['80']).toEqual([
      { service: 'http', description: 'World Wide Web HTTP' },
      { service: 'www', description: 'World Wide Web HTTP' },
    ]);
    expect(out.serviceNames.udp['80']).toEqual([{ service: 'http', description: 'World Wide Web HTTP' }]);
  });

  it('expands port ranges and files transport-less registrations under "any"', () => {
    expect(Object.keys(out.serviceNames.tcp).filter((p) => p.startsWith('600'))).toEqual(['6000', '6001', '6002']);
    expect(out.serviceNames.any['6400']).toEqual([
      { service: 'boe-cms', description: 'Business Objects CMS contact port' },
    ]);
  });

  it('skips reserved rows with no service name and names with no port', () => {
    expect(out.serviceNames.tcp['0']).toBeUndefined();
    const services = parseCsv(out.portCatalogCsv).slice(1).map((r) => r[0]);
    expect(services).not.toContain('');
    expect(services).not.toContain('nfsrdma');
  });

  it('writes the catalog columns the existing file uses, with unauthorized use as yes', () => {
    const rows = parseCsv(out.portCatalogCsv);
    expect(rows[0]).toEqual([
      'service', 'port', 'transport', 'description', 'reference', 'unauthorized_use_reported', 'status',
    ]);
    expect(rows.find((r) => r[0] === 'finger')).toEqual(['finger', '79', 'tcp', 'Finger', '', 'yes', 'named']);
    expect(rows.find((r) => r[0] === 'whois++')?.[3]).toBe(
      'whois++ IANA assigned this well-formed service name as a replacement for "whois++".',
    );
  });
});

describe('curated catalog columns survive a refresh', () => {
  const first = buildOutputs({ protocolsCsv: PROTOCOLS_CSV, servicesCsv: SERVICES_CSV, ...empty });
  const curatedPorts = first.portCatalogCsv
    .replace('http,80,tcp,World Wide Web HTTP,,,named', 'http,80,tcp,World Wide Web HTTP,,,decoded')
    .replace('status\r\n', 'status,notes\r\n');
  const curatedIp = first.ipCatalogCsv.replace('1,ICMP,Internet Control Message,,[RFC 792],named', '1,ICMP,Internet Control Message,,[RFC 792],decoded');

  const again = buildOutputs({
    protocolsCsv: PROTOCOLS_CSV,
    servicesCsv: SERVICES_CSV,
    ipCatalog: curatedIp,
    portCatalog: curatedPorts,
  });

  it('keeps a curated status and extra columns by row key', () => {
    const http = parseCsv(again.portCatalogCsv).find((r) => r[0] === 'http' && r[2] === 'tcp');
    expect(http?.slice(-2)).toEqual(['decoded', '']);
    expect(parseCsv(again.portCatalogCsv)[0].slice(-2)).toEqual(['status', 'notes']);
    expect(parseCsv(again.ipCatalogCsv).find((r) => r[0] === '1')?.at(-1)).toBe('decoded');
  });

  it('is idempotent: a second refresh with the same registries changes nothing', () => {
    const third = buildOutputs({
      protocolsCsv: PROTOCOLS_CSV,
      servicesCsv: SERVICES_CSV,
      ipCatalog: again.ipCatalogCsv,
      portCatalog: again.portCatalogCsv,
    });
    expect(third).toEqual(again);
  });

  it('recomputes a status that is not curated, such as named, from the registry', () => {
    const relabelled = curatedIp.replace('47,GRE,Generic Routing Encapsulation,,[RFC 2784] [Tony_Li],named', '47,GRE,Generic Routing Encapsulation,,[RFC 2784] [Tony_Li],unassigned');
    const out = buildOutputs({ protocolsCsv: PROTOCOLS_CSV, servicesCsv: SERVICES_CSV, ipCatalog: relabelled, portCatalog: undefined });
    expect(parseCsv(out.ipCatalogCsv).find((r) => r[0] === '47')?.at(-1)).toBe('named');
  });

  it('rejects a status outside the spec vocabulary instead of guessing', () => {
    const bad = curatedIp.replace(',[RFC 792],decoded', ',[RFC 792],unsupported');
    expect(() =>
      buildOutputs({ protocolsCsv: PROTOCOLS_CSV, servicesCsv: SERVICES_CSV, ipCatalog: bad, portCatalog: undefined }),
    ).toThrow(/unsupported/);
  });
});

describe('header checks', () => {
  it('fails loudly if IANA changes a column the reduction depends on', () => {
    expect(() =>
      buildOutputs({
        protocolsCsv: PROTOCOLS_CSV.replace('Keyword', 'Key word'),
        servicesCsv: SERVICES_CSV,
        ...empty,
      }),
    ).toThrow(/Keyword/);
  });
});

describe('nothing in the app or build reaches the refresh script', () => {
  it('no file under app/, components/ or lib/, nor next.config.ts, imports scripts/protocols', () => {
    const root = path.resolve(__dirname, '..', '..', '..');
    const hits: string[] = [];
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (/\.(ts|tsx|js|mjs)$/.test(entry.name) && fs.readFileSync(full, 'utf8').includes('scripts/protocols')) {
          hits.push(path.relative(root, full));
        }
      }
    };
    for (const dir of ['app', 'components', 'lib']) walk(path.join(root, dir));
    if (fs.readFileSync(path.join(root, 'next.config.ts'), 'utf8').includes('scripts/protocols')) hits.push('next.config.ts');
    expect(hits).toEqual([]);
  });
});

describe('curated data is never dropped silently', () => {
  it('refuses a refresh that would orphan a curated status or note', () => {
    const first = buildOutputs({ protocolsCsv: PROTOCOLS_CSV, servicesCsv: SERVICES_CSV, ...empty });
    const curated = first.portCatalogCsv.replace(
      'http,80,udp,World Wide Web HTTP,,,named',
      'http,80,udp,World Wide Web HTTP,,,decoded',
    );
    const renamed = SERVICES_CSV.replace('http,80,udp,', 'http-alt,80,udp,');
    expect(() =>
      buildOutputs({ protocolsCsv: PROTOCOLS_CSV, servicesCsv: renamed, ipCatalog: undefined, portCatalog: curated }),
    ).toThrow(/http\|80\|udp/);
  });

  it('lets an uncurated row disappear quietly', () => {
    const first = buildOutputs({ protocolsCsv: PROTOCOLS_CSV, servicesCsv: SERVICES_CSV, ...empty });
    const renamed = SERVICES_CSV.replace('http,80,udp,', 'http-alt,80,udp,');
    expect(() =>
      buildOutputs({ protocolsCsv: PROTOCOLS_CSV, servicesCsv: renamed, ipCatalog: undefined, portCatalog: first.portCatalogCsv }),
    ).not.toThrow();
  });
});

describe('only real protocol names reach the UI data', () => {
  it('leaves reserved, experimental and "any ..." placeholders out of the JSON', () => {
    const out = buildOutputs({ protocolsCsv: PROTOCOLS_CSV, servicesCsv: SERVICES_CSV, ...empty });
    expect(Object.keys(out.protocolNumbers)).toEqual(['0', '1', '47']);
  });
});

describe('ranges are validated', () => {
  it('rejects a port cell that is not a number or a range of numbers', () => {
    const bad = SERVICES_CSV.replace('x11,6000-6002,', 'x11,6000a,');
    expect(() => buildOutputs({ protocolsCsv: PROTOCOLS_CSV, servicesCsv: bad, ...empty })).toThrow(/6000a/);
  });

  it('rejects a port above 65535 and a protocol number above 255', () => {
    const badPort = SERVICES_CSV.replace('x11,6000-6002,', 'x11,65536,');
    expect(() => buildOutputs({ protocolsCsv: PROTOCOLS_CSV, servicesCsv: badPort, ...empty })).toThrow(/65536/);
    const badNumber = PROTOCOLS_CSV.replace('148-252,', '148-256,');
    expect(() => buildOutputs({ protocolsCsv: badNumber, servicesCsv: SERVICES_CSV, ...empty })).toThrow(/148-256/);
  });
});
