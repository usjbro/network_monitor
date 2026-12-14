// KAN-363 (protocol naming N2): offline names for IP protocol numbers and
// registered ports, from the KAN-362 IANA snapshot (docs/protocols/README.md).
// Resolved in the UI like lib/mac-vendor.ts; no wire change, no network.
//
// A registered name says what IANA assigned a number or port to, not what the
// traffic is, so every port text here says "registered to". Shown only with
// PROTOCOL_NAMES=1 (components/ProtocolNamesContext.tsx).
//
// The tables (about 840 KB) are passed in rather than imported here, so the
// page bundle doesn't carry them: lib/protocol-names-data.ts imports them, and
// the provider loads that module only when the flag is on.
import type { PacketFrame, WireField } from '@/lib/types';

export type ProtocolName = { keyword: string; name: string };
export type Registration = { service: string; description: string };
export type ProtocolRegistry = {
  protocols: Record<string, ProtocolName>;
  services: Record<string, Record<string, Registration[]>>;
};

export type RegistryTransport = 'tcp' | 'udp' | 'sctp' | 'dccp';

/** The registered keyword and name for an IP protocol number, if it has one. */
function ipProtocolName(protocols: ProtocolRegistry['protocols'], num: number): ProtocolName | undefined {
  if (!Number.isInteger(num) || num < 0 || num > 255) return undefined;
  return Object.hasOwn(protocols, String(num)) ? protocols[String(num)] : undefined;
}

/** Every service name IANA registered on this port, for this transport or with none. */
function registeredServices(services: ProtocolRegistry['services'], port: number, transport: RegistryTransport): string[] {
  if (!Number.isInteger(port) || port < 0 || port > 65535) return [];
  const key = String(port);
  const names = [transport, 'any'].flatMap((t) =>
    Object.hasOwn(services, t) && Object.hasOwn(services[t], key) ? services[t][key].map((r) => r.service) : [],
  );
  return [...new Set(names)];
}

const numberField = (fields: readonly WireField[], path: string): number | undefined => {
  const value = fields.find((f) => f.path === path)?.value;
  return typeof value === 'number' ? value : undefined;
};

/**
 * The packet list label: `Other (GRE)` for an IP protocol nothing decodes,
 * named from `ip.protocol_num` or `ip6.next_header`. Anything else, or an
 * unregistered number, keeps the agent's label.
 */
function otherProtocolLabel(protocols: ProtocolRegistry['protocols'], packet: Pick<PacketFrame, 'protocol' | 'fields'>): string {
  if (packet.protocol.toUpperCase() !== 'OTHER') return packet.protocol;
  const num = numberField(packet.fields, 'ip.protocol_num') ?? numberField(packet.fields, 'ip6.next_header');
  const named = num === undefined ? undefined : ipProtocolName(protocols, num);
  const label = named?.keyword || named?.name;
  return label ? `Other (${label})` : packet.protocol;
}

const PORT_FIELDS: Record<string, RegistryTransport> = {
  'tcp.src_port': 'tcp',
  'tcp.dst_port': 'tcp',
  'udp.src_port': 'udp',
  'udp.dst_port': 'udp',
};

/** Detail-tree notes, by field path: "registered to: …" under each registered port. */
function portAnnotations(services: ProtocolRegistry['services'], fields: readonly WireField[]): Map<string, string> {
  const notes = new Map<string, string>();
  for (const f of fields) {
    const transport = PORT_FIELDS[f.path];
    if (!transport || typeof f.value !== 'number') continue;
    const names = registeredServices(services, f.value, transport);
    if (names.length > 0) notes.set(f.path, `registered to: ${names.join(', ')}`);
  }
  return notes;
}

/**
 * Beside the agent's label for a connection (its 19-port table): the registry
 * names for the remote port, only when none of them already appears in the
 * label.
 */
function registeredAlongside(
  services: ProtocolRegistry['services'],
  label: string,
  port: number,
  transport: string,
): string | undefined {
  const t = transport.toLowerCase();
  if (t !== 'tcp' && t !== 'udp' && t !== 'sctp' && t !== 'dccp') return undefined;
  const names = registeredServices(services, port, t);
  if (names.length === 0) return undefined;
  const words = new Set(label.toLowerCase().split(/[^a-z0-9-]+/));
  if (names.some((n) => words.has(n.toLowerCase()))) return undefined;
  return `registered to: ${names.join(', ')}`;
}

/** The lookups, bound to one registry. */
export function createProtocolNames(registry: ProtocolRegistry) {
  const { protocols, services } = registry;
  return {
    ipProtocolName: (num: number) => ipProtocolName(protocols, num),
    registeredServices: (port: number, transport: RegistryTransport) => registeredServices(services, port, transport),
    otherProtocolLabel: (packet: Pick<PacketFrame, 'protocol' | 'fields'>) => otherProtocolLabel(protocols, packet),
    portAnnotations: (fields: readonly WireField[]) => portAnnotations(services, fields),
    registeredAlongside: (label: string, port: number, transport: string) =>
      registeredAlongside(services, label, port, transport),
  };
}

export type ProtocolNames = ReturnType<typeof createProtocolNames>;
