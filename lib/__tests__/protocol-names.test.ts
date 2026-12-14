// KAN-363 (protocol naming N2): offline names for IP protocol numbers and
// registered ports, from the KAN-362 IANA snapshot.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createProtocolNames } from '@/lib/protocol-names';
import { IANA_REGISTRY } from '@/lib/protocol-names-data';
import type { WireField, PacketFrame } from '@/lib/types';

const field = (path: string, value: number): WireField => ({
  path, label: path, type: 'uint', group: path.split('.')[0], region: 'header', value, offset: 0, len: 1,
});

const otherPacket = (fields: WireField[], protocol = 'OTHER'): Pick<PacketFrame, 'protocol' | 'fields'> => ({
  protocol, fields,
});

afterEach(() => vi.unstubAllGlobals());

const { ipProtocolName, registeredServices, otherProtocolLabel, portAnnotations, registeredAlongside } =
  createProtocolNames(IANA_REGISTRY);

describe('ipProtocolName', () => {
  it('names a registered IP protocol number', () => {
    expect(ipProtocolName(47)).toEqual({ keyword: 'GRE', name: 'Generic Routing Encapsulation' });
  });

  it('returns nothing for placeholders, unassigned numbers and nonsense', () => {
    for (const n of [61, 150, 255, -1, 256, 1.5]) expect(ipProtocolName(n)).toBeUndefined();
  });
});

describe('registeredServices', () => {
  it('lists every name registered for the port and transport', () => {
    expect(registeredServices(80, 'tcp')).toEqual(expect.arrayContaining(['http', 'www']));
    expect(registeredServices(3306, 'tcp')).toContain('mysql');
  });

  it('includes registrations IANA lists without a transport', () => {
    expect(registeredServices(6400, 'tcp')).toContain('boe-cms');
  });

  it('returns an empty list for an unregistered or invalid port', () => {
    expect(registeredServices(65535, 'tcp')).toEqual([]);
    expect(registeredServices(-1, 'udp')).toEqual([]);
  });
});

describe('otherProtocolLabel', () => {
  it('names an undecoded IPv4 or IPv6 protocol as Other (keyword)', () => {
    expect(otherProtocolLabel(otherPacket([field('ip.protocol_num', 47)]))).toBe('Other (GRE)');
    expect(otherProtocolLabel(otherPacket([field('ip6.next_header', 50)]))).toBe('Other (ESP)');
  });

  it('leaves a decoded protocol, an unknown number and a missing field unchanged', () => {
    expect(otherProtocolLabel(otherPacket([field('ip.protocol_num', 6)], 'TCP'))).toBe('TCP');
    expect(otherProtocolLabel(otherPacket([field('ip.protocol_num', 150)]))).toBe('OTHER');
    expect(otherProtocolLabel(otherPacket([]))).toBe('OTHER');
  });
});

describe('wording says registered, never is', () => {
  it('annotates ports as "registered to"', () => {
    const notes = portAnnotations([field('tcp.dst_port', 3306), field('tcp.src_port', 51000), field('udp.src_port', 53)]);
    expect(notes.get('tcp.dst_port')).toBe('registered to: mysql');
    expect(notes.get('udp.src_port')).toBe('registered to: domain');
    expect(notes.has('tcp.src_port')).toBe(false);
  });

  it('shows the registry name beside an agent label only when they differ', () => {
    expect(registeredAlongside('Microsoft SQL Server', 1433, 'TCP')).toBe('registered to: ms-sql-s');
    expect(registeredAlongside('HTTPS/TLS', 443, 'TCP')).toBeUndefined();
    expect(registeredAlongside('MySQL', 3306, 'TCP')).toBeUndefined();
    expect(registeredAlongside('Custom', 65535, 'TCP')).toBeUndefined();
  });

  it('never phrases a name as what the traffic is', () => {
    const texts = [
      ...portAnnotations([field('tcp.dst_port', 3306), field('udp.dst_port', 53)]).values(),
      registeredAlongside('Microsoft SQL Server', 1433, 'TCP') ?? '',
    ];
    for (const text of texts) {
      expect(text).toMatch(/^registered to: /);
      expect(text).not.toMatch(/\bis\b/i);
    }
  });
});

describe('no network requests', () => {
  it('answers every lookup with fetch unavailable', () => {
    const fetchSpy = vi.fn(() => { throw new Error('network access attempted'); });
    vi.stubGlobal('fetch', fetchSpy);
    ipProtocolName(47);
    registeredServices(80, 'tcp');
    otherProtocolLabel(otherPacket([field('ip.protocol_num', 47)]));
    portAnnotations([field('tcp.dst_port', 80)]);
    registeredAlongside('X', 80, 'TCP');
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
