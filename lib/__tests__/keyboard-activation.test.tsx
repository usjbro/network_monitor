// @vitest-environment jsdom
// KAN-38 (SonarCloud S6848): the clickable packet rows, layer cards,
// field-tree rows and hex bytes can be reached from the keyboard and
// activated with Enter or Space, doing exactly what a click does.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { PacketStreamView } from '@/components/PacketStreamView';
import { ProtocolMatrixView } from '@/components/ProtocolMatrixView';
import { DashboardView } from '@/components/DashboardView';
import { mergeLayerStats } from '@/lib/agent-mapping';
import { THEMES } from '@/lib/osi-engine';
import type { PacketFrame } from '@/lib/types';

afterEach(cleanup);

beforeEach(() => {
  Object.defineProperty(navigator, 'clipboard', {
    value: { writeText: vi.fn().mockResolvedValue(undefined) },
    configurable: true,
  });
});

const packet: PacketFrame = {
  id: 'pkt-1', timestamp: '1000', relativeTimeMs: 1, layer: 4,
  protocol: 'TCP', src: '192.168.1.10:51000', dst: '93.184.216.34:443',
  length: 60, summary: 'TCP packet', hexDump: '16 03 01 00 a5',
  headerHexDump: '06 07 08 09 0a 0b 00 01 02 03 04 05 08 00',
  fields: [
    { path: 'eth', label: 'Ethernet II', type: 'group', region: 'header', offset: 0, len: 14 },
    { path: 'eth.dst', label: 'Destination MAC', type: 'addr', group: 'eth', value: '06:07:08:09:0a:0b', region: 'header', offset: 0, len: 6 },
    { path: 'eth.src', label: 'Source MAC', type: 'addr', group: 'eth', value: '00:01:02:03:04:05', region: 'header', offset: 6, len: 6 },
  ],
};
const nextPacket: PacketFrame = { ...packet, id: 'pkt-2', timestamp: '2000', summary: 'Second packet' };

function expectFocusable(el: Element) {
  expect(el).toHaveAttribute('tabindex', '0');
  (el as HTMLElement).focus();
  expect(el).toHaveFocus();
}

describe.each(['Enter', ' '])('keyboard activation with %j', (key) => {
  it('selects a packet row', () => {
    render(<PacketStreamView packets={[packet, nextPacket]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const row = Array.from(document.querySelectorAll('[data-packet-row]')).find((r) => r.getAttribute('data-selected') !== 'true')!;
    expect(row).toHaveAttribute('role', 'button');
    expectFocusable(row);
    fireEvent.keyDown(row, { key });
    expect(row).toHaveAttribute('data-selected', 'true');
  });

  it('selects a field-tree row, and a second press clears it, like a click', () => {
    render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const row = document.querySelector('[data-field-path="eth.src"]')!;
    expect(row).toHaveAttribute('role', 'treeitem');
    expectFocusable(row);
    fireEvent.keyDown(row, { key });
    expect(row).toHaveAttribute('data-highlighted', 'true');
    expect(row).toHaveAttribute('aria-selected', 'true');
    fireEvent.keyDown(row, { key });
    expect(row).not.toHaveAttribute('data-highlighted', 'true');
  });

  it("ignores the key when it was pressed on the row's own expand button", () => {
    render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const toggle = screen.getByRole('button', { name: 'Collapse Ethernet II' });
    fireEvent.keyDown(toggle, { key });
    expect(document.querySelector('[data-field-path="eth"]')).not.toHaveAttribute('data-highlighted', 'true');
  });

  it("selects a hex byte's field", () => {
    render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const byte = screen.getByTestId('header-hex-dump').querySelector('[data-byte-index="7"]')!;
    expect(byte).toHaveAttribute('role', 'button');
    fireEvent.keyDown(byte, { key });
    expect(document.querySelector('[data-field-path="eth.src"]')).toHaveAttribute('data-highlighted', 'true');
  });

  it.each([
    ['ProtocolMatrixView', (onSelectLayer: (layer: number) => void) =>
      <ProtocolMatrixView layers={mergeLayerStats({} as never)} theme={THEMES.matrix} onSelectLayer={onSelectLayer} />],
    ['DashboardView', (onSelectLayer: (layer: number) => void) =>
      <DashboardView layers={mergeLayerStats({} as never)} theme={THEMES.matrix} onSelectLayer={onSelectLayer} stats={null} historyRx={[]} historyTx={[]} />],
  ] as const)('selects a %s layer card', (_name, view) => {
    const onSelectLayer = vi.fn();
    render(view(onSelectLayer));
    const card = screen.getByText(/^Layer 4: /).closest('[role="button"]')!;
    expect(card).not.toBeNull();
    expectFocusable(card);
    fireEvent.keyDown(card, { key });
    expect(onSelectLayer).toHaveBeenCalledWith(4);
  });
});

describe('hex byte focus', () => {
  it('has one Tab stop per pane, and the arrow keys move between bytes', () => {
    render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const pane = screen.getByTestId('header-hex-dump');
    const stops = pane.querySelectorAll('[data-byte-index][tabindex="0"]');
    expect(stops).toHaveLength(1);
    const first = stops[0] as HTMLElement;
    act(() => first.focus());
    fireEvent.keyDown(first, { key: 'ArrowRight' });
    expect(pane.querySelector(`[data-byte-index="${Number(first.dataset.byteIndex) + 1}"]`)).toHaveFocus();
    fireEvent.keyDown(document.activeElement!, { key: 'ArrowLeft' });
    expect(first).toHaveFocus();
  });

  it("puts the Tab stop on the selected field's first byte", () => {
    render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    fireEvent.click(screen.getByText('Source MAC'));
    expect(screen.getByTestId('header-hex-dump').querySelector('[tabindex="0"]')).toHaveAttribute('data-byte-index', '6');
  });
});

it('marks the field tree as a tree', () => {
  render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
  expect(screen.getAllByRole('tree').length).toBeGreaterThan(0);
});
