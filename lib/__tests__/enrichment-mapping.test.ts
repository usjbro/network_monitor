import { describe, expect, it } from 'vitest';
import { applyEnrichmentEvent, buildEnrichmentEvent, extractDomainRdap, extractIpRdap, extractWhois, withoutEnrichment } from '../enrichment-mapping';
import { WHOIS_ALLOWLIST } from '../enrichment/whois-client';
import { NetworkConnection } from '../types';

const VALID_RDAP_IP_NETWORK = {
  objectClassName: 'ip network',
  handle: 'NET-93-184-216-0-1',
  name: 'EXAMPLE-NET',
  country: 'US',
  entities: [
    {
      objectClassName: 'entity',
      roles: ['registrant'],
      vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Example Org, Inc.']]],
    },
  ],
};

describe('extractIpRdap', () => {
  it('extracts org/country from a well-formed RDAP ip-network response', () => {
    const record = extractIpRdap(VALID_RDAP_IP_NETWORK);
    expect(record.org).toBe('Example Org, Inc.');
    expect(record.country).toBe('US');
  });

  it('never throws on malformed/oversized/wrong-shaped input — untrusted third-party JSON', () => {
    const hostileInputs: unknown[] = [
      null,
      undefined,
      42,
      'a string, not an object',
      {},
      { entities: 'not an array' },
      { entities: [{ vcardArray: 'not an array' }] },
      { entities: [{ vcardArray: ['vcard', 'not an array'] }] },
      { country: { nested: 'object where a string was expected' } },
      { name: 'x'.repeat(1_000_000) }, // pathologically long string
      JSON.parse('{"a":' + '[1,'.repeat(50) + '1' + ']'.repeat(50) + '}'), // deep nesting
    ];
    for (const input of hostileInputs) {
      expect(() => extractIpRdap(input)).not.toThrow();
    }
  });

  it('returns an empty-ish record (all fields undefined) when nothing usable is present', () => {
    const record = extractIpRdap({ objectClassName: 'ip network' });
    expect(record.org).toBeUndefined();
    expect(record.country).toBeUndefined();
  });
});

describe('buildEnrichmentEvent / applyEnrichmentEvent', () => {
  it('upserts onto an existing connection by id without disturbing other fields', () => {
    const base: NetworkConnection = {
      id: 'conn-1', protocol: 'HTTPS/TLS', appLayerProtocol: 'HTTPS/TLS', transportProtocol: 'TCP',
      osiStack: 'x', localAddr: '192.168.1.10', localPort: 51000, remoteAddr: '93.184.216.34', remotePort: 443,
      processName: 'Safari', pid: 1234, rxSpeed: 0, txSpeed: 0, rxBytesTotal: 0, txBytesTotal: 0,
      latencyMs: 0, packetLoss: 0, status: 'ESTABLISHED', encryption: 'TLS', sparkline: [],
    };
    const event = buildEnrichmentEvent('conn-1', '93.184.216.34', {
      org: 'Example Org', source: 'rdap', fetchedAt: '2026-08-28T00:00:00.000Z',
    });
    const result = applyEnrichmentEvent([base], event);

    expect(result).toHaveLength(1);
    expect(result[0].enrichment?.org).toBe('Example Org');
    expect(result[0].processName).toBe('Safari'); // untouched — owned by connection_update
  });

  it('is a no-op (returns the array unchanged in content) when the connection id is not present', () => {
    const event = buildEnrichmentEvent('conn-missing', '1.2.3.4', { source: 'rdap', fetchedAt: 'x' });
    const result = applyEnrichmentEvent([], event);
    expect(result).toEqual([]);
  });

  it('carries an optional remoteHostname through to the connection (Task 15: extended-tier reverse-DNS result)', () => {
    const base: NetworkConnection = {
      id: 'conn-1', protocol: 'HTTPS/TLS', appLayerProtocol: 'HTTPS/TLS', transportProtocol: 'TCP',
      osiStack: 'x', localAddr: '192.168.1.10', localPort: 51000, remoteAddr: '93.184.216.34', remotePort: 443,
      processName: 'Safari', pid: 1234, rxSpeed: 0, txSpeed: 0, rxBytesTotal: 0, txBytesTotal: 0,
      latencyMs: 0, packetLoss: 0, status: 'ESTABLISHED', encryption: 'TLS', sparkline: [],
    };
    const event = buildEnrichmentEvent(
      'conn-1',
      '93.184.216.34',
      { org: 'Example Org', registrant: 'Example Registrant Org', source: 'rdap', fetchedAt: '2026-08-28T00:00:00.000Z' },
      'example.com',
    );
    const result = applyEnrichmentEvent([base], event);
    expect(result[0].remoteHostname).toBe('example.com');
  });

  it('leaves remoteHostname unset on the event/connection when no hostname was resolved', () => {
    const event = buildEnrichmentEvent('conn-1', '93.184.216.34', { org: 'Example Org', source: 'rdap', fetchedAt: 'x' });
    expect(event).not.toHaveProperty('remoteHostname');
  });
});

describe('extractDomainRdap — registrant extraction drops personal/vCard/postal fields', () => {
  it('extracts only organization-level fields, never name/email/phone/address', () => {
    const rdapDomainResponse = {
      objectClassName: 'domain',
      entities: [
        {
          roles: ['registrant'],
          vcardArray: ['vcard', [
            ['version', {}, 'text', '4.0'],
            ['fn', {}, 'text', 'Jane Doe'],                 // personal name — must NOT leak
            ['org', {}, 'text', 'Example Registrant Org'],   // org — should be extracted
            ['email', {}, 'text', 'jane@example.com'],       // personal — must NOT leak
            ['tel', {}, 'text', '+1.5551234567'],            // personal — must NOT leak
            ['adr', {}, 'text', ['', '', '123 Main St', 'Anytown', 'CA', '99999', 'US']], // postal — must NOT leak
          ]],
        },
      ],
    };
    const result = extractDomainRdap(rdapDomainResponse);
    expect(result.registrant).toBe('Example Registrant Org');
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain('Jane Doe');
    expect(serialized).not.toContain('jane@example.com');
    expect(serialized).not.toContain('555');
    expect(serialized).not.toContain('123 Main St');
  });

  it('never throws on malformed/wrong-shaped input — untrusted third-party JSON', () => {
    const hostileInputs: unknown[] = [
      null,
      undefined,
      42,
      'a string, not an object',
      {},
      { entities: 'not an array' },
      { entities: [{ roles: ['registrant'], vcardArray: 'not an array' }] },
      { entities: [{ roles: 'not an array' }] },
    ];
    for (const input of hostileInputs) {
      expect(() => extractDomainRdap(input)).not.toThrow();
    }
  });

  it('returns an empty-ish record when no registrant entity is present', () => {
    const result = extractDomainRdap({ objectClassName: 'domain', entities: [] });
    expect(result.registrant).toBeUndefined();
  });
});

describe('extractWhois — only allowlisted org-level field patterns are ever extracted', () => {
  it('extracts org from a matching field pattern and ignores everything else in the response', () => {
    const text = [
      'Domain Name: EXAMPLE.TEST',
      'Registrant Organization: Example Org',
      'Registrant Name: Jane Doe',      // personal — the entry's fieldPatterns below deliberately has no pattern for this key
      'Registrant Email: jane@example.test',
    ].join('\r\n');
    const entry = {
      matches: () => true,
      host: 'whois.example.test',
      fieldPatterns: { org: /^Registrant Organization:\s*(.+)$/m },
    };
    const result = extractWhois(text, entry);
    expect(result.org).toBe('Example Org');
    expect(JSON.stringify(result)).not.toContain('Jane Doe');
  });

  // KAN-45 (S8786): `\s*` crossed the line break, so an empty Organisation:
  // line took the next line, possibly a personal field, as the org.
  function denicEntry() {
    const entry = WHOIS_ALLOWLIST.find((e) => e.host === 'whois.denic.de');
    if (!entry) throw new Error('whois.denic.de is missing from WHOIS_ALLOWLIST');
    return entry;
  }

  it.each(['\n', '\r\n'])('reads no org from an empty DENIC Organisation: line (%j endings)', (eol) => {
    const text = ['Domain: example.de', 'Organisation:', 'Address: 1 Private Street', 'Name: Jane Doe'].join(eol);
    expect(extractWhois(text, denicEntry()).org).toBeUndefined();
  });

  it('reads no org from a DENIC Organisation: line of only spaces and tabs', () => {
    expect(extractWhois('Domain: example.de\nOrganisation: \t \nAddress: x', denicEntry()).org).toBeUndefined();
  });

  it("doesn't take a later contact's Organisation: when the first one is empty", () => {
    const text = ['Domain: example.de', 'Organisation:', '', '[Tech-C]', 'Organisation: Some Registrar GmbH'].join('\n');
    expect(extractWhois(text, denicEntry()).org).toBeUndefined();
  });

  it('still reads a DENIC Organisation: line that has a value', () => {
    expect(extractWhois('Domain: example.de\nOrganisation:\t Example GmbH\nAddress: x', denicEntry()).org).toBe('Example GmbH');
  });

  it('never throws on malformed/adversarial WHOIS text', () => {
    const entry = { matches: () => true, host: 'x', fieldPatterns: { org: /Organization:\s*(.+)/ } };
    const hostile = ['', 'x'.repeat(1_000_000), '\0\0\0binary garbage\0\0\0', 'Organization:'.repeat(10000)];
    for (const text of hostile) {
      expect(() => extractWhois(text, entry)).not.toThrow();
    }
  });

  it('truncates a pathologically long match rather than returning it in full', () => {
    const entry = { matches: () => true, host: 'x', fieldPatterns: { org: /Organization:\s*(.+)/ } };
    const text = `Organization: ${'X'.repeat(10_000)}`;
    const result = extractWhois(text, entry);
    expect(result.org!.length).toBeLessThanOrEqual(500);
  });

  it('only reads field names literally "org" or "registrant" from fieldPatterns, even if given others', () => {
    const text = 'Email: jane@example.test\r\nOrganization: Example Org';
    const entry = {
      matches: () => true,
      host: 'x',
      fieldPatterns: { email: /Email:\s*(.+)/, org: /Organization:\s*(.+)/ } as Record<string, RegExp>,
    };
    const result = extractWhois(text, entry);
    expect(result.org).toBe('Example Org');
    expect(JSON.stringify(result)).not.toContain('jane@example.test');
  });
});

// KAN-323: enrich clear drops results and looked-up PTR names, nothing else.
describe('withoutEnrichment', () => {
  const plain = {
    id: 'conn-1', protocol: 'HTTPS/TLS', appLayerProtocol: 'HTTPS/TLS', transportProtocol: 'TCP',
    osiStack: 'x', localAddr: '192.168.1.10', localPort: 51000, remoteAddr: '93.184.216.34', remotePort: 443,
    processName: 'Safari', pid: 1234, rxSpeed: 0, txSpeed: 0, rxBytesTotal: 0, txBytesTotal: 0,
    latencyMs: 0, packetLoss: 0, status: 'ESTABLISHED', encryption: 'TLS', sparkline: [],
  } as unknown as NetworkConnection;

  it('removes the enrichment and PTR name and keeps the rest', () => {
    const enriched = {
      ...plain, remoteHostname: 'ptr.example.net',
      enrichment: { org: 'Example Org', source: 'rdap', fetchedAt: '2026-12-01T00:00:00.000Z' },
    } as NetworkConnection;
    expect(withoutEnrichment([enriched])).toEqual([plain]);
  });

  it('returns the same list when nothing was looked up', () => {
    const list = [plain];
    expect(withoutEnrichment(list)).toBe(list);
  });
});
