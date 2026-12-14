// KAN-363: the IANA snapshot tables (KAN-362), kept in their own module so the
// page loads them only when PROTOCOL_NAMES is on (components/ProtocolNamesContext.tsx).
import protocols from '@/lib/data/iana-protocol-numbers.json';
import services from '@/lib/data/iana-service-names.json';
import type { ProtocolRegistry } from '@/lib/protocol-names';

export const IANA_REGISTRY: ProtocolRegistry = {
  protocols: protocols as ProtocolRegistry['protocols'],
  services: services as ProtocolRegistry['services'],
};
