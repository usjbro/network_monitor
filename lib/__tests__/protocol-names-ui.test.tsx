// @vitest-environment jsdom
// KAN-363: registry names in the packet list, detail tree and connections
// table, only with PROTOCOL_NAMES on.
import { afterEach, describe, expect, it } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { PacketStreamView } from '@/components/PacketStreamView';
import { ConnectionsView } from '@/components/ConnectionsView';
import { ProtocolNamesProvider } from '@/components/ProtocolNamesContext';
import { THEMES } from '@/lib/osi-engine';
import type { NetworkConnection, PacketFrame } from '@/lib/types';

afterEach(cleanup);

const grePacket: PacketFrame = {
  id: 'gre-packet', timestamp: '1000', relativeTimeMs: 1, layer: 3,
  protocol: 'OTHER', src: '10.0.0.1:0', dst: '10.0.0.2:0',
  length: 60, summary: 'Other 10.0.0.1 -> 10.0.0.2', hexDump: '', headerHexDump: '',
  fields: [
    { path: 'ip', label: 'Internet Protocol Version 4', type: 'group', region: 'header', offset: 14, len: 20 },
    { path: 'ip.protocol_num', label: 'Protocol', type: 'uint', group: 'ip', value: 47, region: 'header', offset: 23, len: 1 },
  ],
};

const mysqlPacket: PacketFrame = {
  id: 'mysql-packet', timestamp: '1001', relativeTimeMs: 2, layer: 4,
  protocol: 'TCP', src: '10.0.0.1:51000', dst: '10.0.0.2:3306',
  length: 60, summary: 'TCP packet', hexDump: '', headerHexDump: '',
  fields: [
    { path: 'tcp', label: 'Transmission Control Protocol', type: 'group', region: 'header', offset: 34, len: 20 },
    { path: 'tcp.dst_port', label: 'Destination Port', type: 'uint', group: 'tcp', value: 3306, region: 'header', offset: 36, len: 2 },
  ],
};

const sqlConn: NetworkConnection = {
  id: 'tcp-10.0.0.1:51000-10.0.0.2:8080',
  protocol: 'HTTP', appLayerProtocol: 'HTTP', transportProtocol: 'TCP',
  osiStack: 'L4:TCP -> L3:IP', localAddr: '10.0.0.1', localPort: 51000, remoteAddr: '10.0.0.2', remotePort: 8080,
  processName: 'curl', pid: 1, rxSpeed: 0, txSpeed: 0, rxBytesTotal: 0, txBytesTotal: 0,
  packetLoss: 0, status: 'ESTABLISHED', encryption: 'NONE', sparkline: [],
};

const packets = (enabled: boolean, list: PacketFrame[]) => (
  <ProtocolNamesProvider enabled={enabled}>
    <PacketStreamView packets={list} theme={THEMES.matrix} onClearPackets={() => {}} />
  </ProtocolNamesProvider>
);

describe('PROTOCOL_NAMES on', () => {
  it('labels an undecoded IP protocol Other (GRE) in the packet list', async () => {
    render(packets(true, [grePacket]));
    expect((await screen.findAllByText('Other (GRE)')).length).toBeGreaterThan(0);
  });

  it('finds a packet by the name it shows', async () => {
    render(packets(true, [grePacket, mysqlPacket]));
    await screen.findAllByText('Other (GRE)');
    fireEvent.change(screen.getByPlaceholderText(/Filter live pcap stream/), { target: { value: 'gre' } });
    expect(screen.getAllByText('Other (GRE)').length).toBeGreaterThan(0);
    expect(screen.queryByText('TCP packet')).toBeNull();
  });

  it('shows "registered to" under a port in the detail tree', async () => {
    render(packets(true, [mysqlPacket]));
    expect(await screen.findByText(/registered to: mysql/)).toBeInTheDocument();
  });

  it('shows the registry name beside a differing agent label in the connections table', async () => {
    render(
      <ProtocolNamesProvider enabled>
        <ConnectionsView connections={[sqlConn]} theme={THEMES.matrix} />
      </ProtocolNamesProvider>,
    );
    expect(await screen.findByText(/registered to: http-alt/)).toBeInTheDocument();
  });
});

describe('PROTOCOL_NAMES off: the UI is unchanged', () => {
  it('keeps the agent label and adds no registry text', () => {
    render(packets(false, [grePacket, mysqlPacket]));
    expect(screen.queryByText(/Other \(GRE\)/)).toBeNull();
    expect(screen.getAllByText('OTHER').length).toBeGreaterThan(0);
    fireEvent.click(screen.getByText('TCP packet'));
    expect(screen.queryByText(/registered to/)).toBeNull();
  });

  it('is off without a provider', () => {
    render(<ConnectionsView connections={[sqlConn]} theme={THEMES.matrix} />);
    expect(screen.queryByText(/registered to/)).toBeNull();
  });
});
