import { beforeEach, vi } from 'vitest';
import type { PacketFrame } from '@/lib/types';

// A TCP/TLS packet with an Ethernet header whose bytes and fields line up:
// Destination MAC at bytes 0-5, Source MAC at 6-11, under the 14-byte
// Ethernet II group; the payload's TLS bytes map to the SNI field.
export const ethernetTlsPacket: PacketFrame = {
  id: 'pkt-1', timestamp: '1000', relativeTimeMs: 1, layer: 4,
  protocol: 'TCP', src: '192.168.1.10:51000', dst: '93.184.216.34:443',
  length: 60, summary: 'TCP packet', hexDump: '16 03 01 00 a5',
  headerHexDump: '06 07 08 09 0a 0b 00 01 02 03 04 05 08 00',
  fields: [
    { path: 'eth', label: 'Ethernet II', type: 'group', region: 'header', offset: 0, len: 14 },
    { path: 'eth.dst', label: 'Destination MAC', type: 'addr', group: 'eth', value: '06:07:08:09:0a:0b', region: 'header', offset: 0, len: 6 },
    { path: 'eth.src', label: 'Source MAC', type: 'addr', group: 'eth', value: '00:01:02:03:04:05', region: 'header', offset: 6, len: 6 },
    { path: 'tls', label: 'TLS', type: 'group', region: 'payload', offset: 0, len: 5 },
    { path: 'tls.handshake.sni', label: 'Server Name', type: 'str', group: 'tls', value: 'example.com', region: 'payload', offset: 0, len: 5 },
  ],
};

/** Registers a beforeEach giving jsdom a resolving navigator.clipboard. */
export function mockClipboard() {
  beforeEach(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
      configurable: true,
    });
  });
}
