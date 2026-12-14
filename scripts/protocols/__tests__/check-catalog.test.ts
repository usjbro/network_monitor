// KAN-364 (protocol naming N3): CI check that the catalog's status column
// matches docs/protocols/decoders.json, which capture-agent's
// tests/catalog_decoders.rs proves against the real parser.
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { checkCatalog } from '../check-catalog.mjs';

const IP_HEADER = 'number,keyword,protocol,ipv6_extension_header,reference,status';
const PORT_HEADER = 'service,port,transport,description,reference,unauthorized_use_reported,status';

const ipCsv = (rows: string[]) => [IP_HEADER, ...rows].join('\r\n') + '\r\n';
const portCsv = (rows: string[], header = PORT_HEADER) => [header, ...rows].join('\r\n') + '\r\n';

const declaration = {
  ip_protocols: [{ number: 6, decoder: 'TCP' }],
  length_only_ip_protocols: [0],
  ports: [{ port: 53, transport: 'udp', decoder: 'DNS' }],
  descriptions: [] as { abbrev: string; ip_protocol?: number; ports?: { port: number; transport: string }[] }[],
};

const goodIp = ipCsv(['0,HOPOPT,IPv6 Hop-by-Hop Option,Y,[RFC 8200],length-only', '6,TCP,Transmission Control,,[RFC 9293],decoded', '47,GRE,Generic Routing Encapsulation,,[RFC 2784],named']);
const goodPorts = portCsv(['domain,53,udp,Domain Name Server,[RFC 1035],,decoded', 'domain,53,tcp,Domain Name Server,[RFC 1035],,named']);

describe('checkCatalog', () => {
  it('passes when the catalog and the declaration agree', () => {
    expect(checkCatalog({ ipCsv: goodIp, portCsv: goodPorts, declaration })).toEqual([]);
  });

  it('fails when a row says decoded and nothing decodes it', () => {
    const ip = goodIp.replace('47,GRE,Generic Routing Encapsulation,,[RFC 2784],named', '47,GRE,Generic Routing Encapsulation,,[RFC 2784],decoded');
    const ports = goodPorts.replace('domain,53,tcp,Domain Name Server,[RFC 1035],,named', 'domain,53,tcp,Domain Name Server,[RFC 1035],,decoded');
    const errors = checkCatalog({ ipCsv: ip, portCsv: ports, declaration });
    expect(errors).toEqual(expect.arrayContaining([
      expect.stringMatching(/IP protocol 47 .*decoded.*nothing/),
      expect.stringMatching(/53\/tcp .*decoded.*nothing/),
    ]));
  });

  it('fails when a shipped decoder or description is not marked decoded', () => {
    const withDescription = {
      ...declaration,
      descriptions: [{ abbrev: 'gre', ip_protocol: 47, ports: [{ port: 123, transport: 'udp' }] }],
    };
    const errors = checkCatalog({ ipCsv: goodIp, portCsv: goodPorts, declaration: withDescription });
    expect(errors).toEqual(expect.arrayContaining([
      expect.stringMatching(/IP protocol 47 .*gre.*named/),
      expect.stringMatching(/123\/udp .*gre.*no catalog row/),
    ]));
    const undecodedTcp = goodIp.replace('[RFC 9293],decoded', '[RFC 9293],named');
    expect(checkCatalog({ ipCsv: undecodedTcp, portCsv: goodPorts, declaration })).toEqual([
      expect.stringMatching(/IP protocol 6 .*TCP.*named/),
    ]);
  });

  it('counts encrypted as decoded (its cleartext headers are)', () => {
    const ports = goodPorts.replace('[RFC 1035],,decoded', '[RFC 1035],,encrypted');
    expect(checkCatalog({ ipCsv: goodIp, portCsv: ports, declaration })).toEqual([]);
  });

  it('keeps length-only rows and the declared list in step', () => {
    const extra = goodIp.replace('47,GRE,Generic Routing Encapsulation,,[RFC 2784],named', '47,GRE,Generic Routing Encapsulation,,[RFC 2784],length-only');
    expect(checkCatalog({ ipCsv: extra, portCsv: goodPorts, declaration })).toEqual([
      expect.stringMatching(/IP protocol 47 .*length-only.*not declared/),
    ]);
    const missing = goodIp.replace('[RFC 8200],length-only', '[RFC 8200],named');
    expect(checkCatalog({ ipCsv: missing, portCsv: goodPorts, declaration })).toEqual([
      expect.stringMatching(/IP protocol 0 .*declared length-only.*named/),
    ]);
  });

  it('fails when a needs-code row has no linked issue', () => {
    const noColumn = goodIp.replace('[RFC 2784],named', '[RFC 2784],needs-code');
    expect(checkCatalog({ ipCsv: noColumn, portCsv: goodPorts, declaration })).toEqual([
      expect.stringMatching(/IP protocol 47 .*needs-code.*issue/),
    ]);
    const header = `${PORT_HEADER},issue`;
    const linked = portCsv(['domain,53,udp,Domain Name Server,[RFC 1035],,decoded,', 'domain,53,tcp,Domain Name Server,[RFC 1035],,needs-code,KAN-999'], header);
    expect(checkCatalog({ ipCsv: goodIp, portCsv: linked, declaration })).toEqual([]);
    const unlinked = linked.replace('needs-code,KAN-999', 'needs-code,soon');
    expect(checkCatalog({ ipCsv: goodIp, portCsv: unlinked, declaration })).toEqual([
      expect.stringMatching(/53\/tcp .*needs-code.*issue/),
    ]);
  });
});

describe('declaration shape and ranges', () => {
  it('names a missing or malformed key instead of crashing', () => {
    const { ports: _ports, ...noPorts } = declaration;
    expect(checkCatalog({ ipCsv: goodIp, portCsv: goodPorts, declaration: noPorts as never })).toEqual([
      expect.stringMatching(/decoders\.json: `ports` must be an array/),
    ]);
  });

  it('never lets a range row stand in for a decoded value (fails closed)', () => {
    const ip = goodIp + '148-252,,Unassigned,,[IANA],decoded\r\n';
    const ports = goodPorts + 'x11,6000-6063,tcp,X Window System,,,decoded\r\n';
    const decl = {
      ...declaration,
      descriptions: [{ abbrev: 'demo', ip_protocol: 150, ports: [{ port: 6010, transport: 'tcp' }] }],
    };
    expect(checkCatalog({ ipCsv: ip, portCsv: ports, declaration: decl })).toEqual(expect.arrayContaining([
      expect.stringMatching(/IP protocol 148-252 .*range.*split/),
      expect.stringMatching(/6000-6063\/tcp .*range.*split/),
      expect.stringMatching(/IP protocol 150 .*demo.*range row 148-252/),
      expect.stringMatching(/6010\/tcp .*demo.*range row 6000-6063/),
    ]));
  });

  it('still requires an issue on a needs-code range row', () => {
    const ip = goodIp + '148-252,,Unassigned,,[IANA],needs-code\r\n';
    expect(checkCatalog({ ipCsv: ip, portCsv: goodPorts, declaration })).toEqual([
      expect.stringMatching(/IP protocol 148-252 .*needs-code.*issue/),
    ]);
  });

  it('rejects a number or port cell that is neither a value nor a range', () => {
    const ip = goodIp + '-5,,Odd,,[IANA],named\r\n';
    const ports = goodPorts + 'odd,12a,tcp,Odd,,,named\r\n';
    expect(checkCatalog({ ipCsv: ip, portCsv: ports, declaration })).toEqual([
      expect.stringMatching(/IP protocol -5 .*not a number or range/),
      expect.stringMatching(/12a\/tcp .*not a number or range/),
    ]);
  });

  it('names the covering range when a declared value has no row of its own', () => {
    const ip = goodIp + '148-252,,Unassigned,,[IANA],unassigned\r\n';
    const decl = { ...declaration, descriptions: [{ abbrev: 'demo', ip_protocol: 150 }] };
    expect(checkCatalog({ ipCsv: ip, portCsv: goodPorts, declaration: decl })).toEqual([
      expect.stringMatching(/IP protocol 150 .*demo.*only by range row 148-252.*split/),
    ]);
  });
});

describe('the repository', () => {
  it('has a catalog that matches decoders.json', () => {
    const root = path.resolve(__dirname, '..', '..', '..');
    const read = (p: string) => fs.readFileSync(path.join(root, p), 'utf8');
    expect(checkCatalog({
      ipCsv: read('docs/protocols/ip-protocol-numbers.csv'),
      portCsv: read('docs/protocols/service-names-port-numbers.csv'),
      declaration: JSON.parse(read('docs/protocols/decoders.json')),
    })).toEqual([]);
  });
});
