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

// IPv6 extension headers (HOPOPT, Route, Frag, Opts, Mobility, Shim6,
// Reserved) name the first header in the chain, not the protocol carried, so
// they never become a label. 0 is also the agent's fallback when the byte is
// missing. ESP and AH stay: they are what the packet carries.
const NOT_A_CARRIED_PROTOCOL = new Set([0, 43, 44, 60, 135, 139, 140]);

/**
 * The packet list label: `Other (GRE)` for an IP protocol nothing decodes,
 * named from `ip.protocol_num` or `ip6.next_header`. Anything else, or an
 * unregistered number, keeps the agent's label.
 */
function otherProtocolLabel(protocols: ProtocolRegistry['protocols'], packet: Pick<PacketFrame, 'protocol' | 'fields'>): string {
  if (packet.protocol.toUpperCase() !== 'OTHER') return packet.protocol;
  const num = numberField(packet.fields, 'ip.protocol_num') ?? numberField(packet.fields, 'ip6.next_header');
  const named = num === undefined || NOT_A_CARRIED_PROTOCOL.has(num) ? undefined : ipProtocolName(protocols, num);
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

// The agent's own labels (capture-agent/src/flow.rs `well_known_protocol`,
// plus its L7 labels) for services IANA registers under another name.
const SAME_SERVICE: Record<string, string[]> = {
  dns: ['domain'],
  dhcp: ['bootps', 'bootpc'],
  smb: ['microsoft-ds'],
  rdp: ['ms-wbt-server'],
  'microsoft sql server': ['ms-sql-s'],
  'https/tls': ['https'],
};

/**
 * Beside a connection's label: the registry names for its service-side port,
 * only when they name a different service from the label. The service side
 * is the lower of the two ports, so an inbound connection to a local server
 * is named by the server's port, not the client's ephemeral one.
 */
function registeredAlongside(
  services: ProtocolRegistry['services'],
  label: string,
  localPort: number,
  remotePort: number,
  transport: string,
): string | undefined {
  const t = transport.toLowerCase();
  if (t !== 'tcp' && t !== 'udp' && t !== 'sctp' && t !== 'dccp') return undefined;
  const names = registeredServices(services, Math.min(localPort, remotePort), t);
  if (names.length === 0) return undefined;
  const lower = label.toLowerCase();
  const same = new Set([...lower.split(/[^a-z0-9-]+/), ...(SAME_SERVICE[lower] ?? [])]);
  if (names.some((n) => same.has(n.toLowerCase()))) return undefined;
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
    registeredAlongside: (label: string, localPort: number, remotePort: number, transport: string) =>
      registeredAlongside(services, label, localPort, remotePort, transport),
  };
}

export type ProtocolNames = ReturnType<typeof createProtocolNames>;
