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

const rows = () => Array.from(document.querySelectorAll<HTMLElement>('[data-packet-row]'));
const stops = (root: ParentNode) => root.querySelectorAll('[tabindex="0"]');

describe('packet list', () => {
  it('is a single-select listbox with one Tab stop', () => {
    render(<PacketStreamView packets={[packet, nextPacket]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const list = screen.getByRole('listbox', { name: 'Captured packets' });
    expect(screen.getAllByRole('option')).toHaveLength(2);
    expect(stops(list)).toHaveLength(1);
    expect(list).toHaveAttribute('tabindex', '-1');
    expect(rows().find((r) => r.getAttribute('aria-selected') === 'true')).toHaveAttribute('tabindex', '0');
  });

  it('selects the row focus moves to, so the Tab stop is always the selected row', () => {
    render(<PacketStreamView packets={[packet, nextPacket]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const [first, second] = rows();
    act(() => first.focus());
    fireEvent.keyDown(first, { key: 'ArrowDown' });
    expect(second).toHaveFocus();
    expect(second).toHaveAttribute('aria-selected', 'true');
    expect(second).toHaveAttribute('data-selected', 'true');
    expect(second).toHaveAttribute('tabindex', '0');
    expect(first).toHaveAttribute('tabindex', '-1');
    fireEvent.keyDown(second, { key: 'Home' });
    expect(first).toHaveFocus();
    expect(first).toHaveAttribute('aria-selected', 'true');
  });

  it.each(['Enter', ' '])('selects the row under focus with %j', (key) => {
    render(<PacketStreamView packets={[packet, nextPacket]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const second = rows().find((r) => r.getAttribute('aria-selected') !== 'true')!;
    fireEvent.keyDown(second, { key });
    expect(second).toHaveAttribute('aria-selected', 'true');
  });

  it('moves focus back into the list when the focused row is removed', () => {
    const { rerender } = render(<PacketStreamView packets={[packet, nextPacket]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const doomed = rows().find((r) => r.dataset.packetId === 'pkt-2')!;
    act(() => doomed.focus());
    rerender(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    expect(rows()[0]).toHaveFocus();
  });

  it('ignores auto-repeat and keys with a modifier held', () => {
    render(<PacketStreamView packets={[packet, nextPacket]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const second = rows().find((r) => r.getAttribute('aria-selected') !== 'true')!;
    fireEvent.keyDown(second, { key: 'Enter', repeat: true });
    fireEvent.keyDown(second, { key: 'Enter', metaKey: true });
    fireEvent.keyDown(second, { key: ' ', shiftKey: true });
    expect(second).toHaveAttribute('aria-selected', 'false');
    act(() => second.focus());
    fireEvent.keyDown(second, { key: 'ArrowUp', altKey: true });
    expect(second).toHaveFocus();
  });
});

describe('hex dump', () => {
  it.each(['Enter', ' '])("has one Tab stop, arrows move, and %j selects the byte's field", (key) => {
    render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const pane = screen.getByTestId('header-hex-dump');
    expect(stops(pane)).toHaveLength(1);
    const first = pane.querySelector<HTMLElement>('[tabindex="0"]')!;
    expect(first).toHaveAttribute('role', 'button');
    act(() => first.focus());
    fireEvent.keyDown(first, { key: 'End' });
    const last = pane.querySelector<HTMLElement>('[data-byte-index="13"]')!;
    expect(last).toHaveFocus();
    for (let i = 0; i < 6; i++) fireEvent.keyDown(document.activeElement!, { key: 'ArrowLeft' });
    const byte7 = pane.querySelector('[data-byte-index="7"]')!;
    expect(byte7).toHaveFocus();
    expect(byte7).toHaveAttribute('tabindex', '0');
    fireEvent.keyDown(byte7, { key });
    expect(document.querySelector('[data-field-path="eth.src"]')).toHaveAttribute('data-highlighted', 'true');
  });

  it("puts the Tab stop on the selected field's first byte, not on a hovered one", () => {
    render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const pane = screen.getByTestId('header-hex-dump');
    fireEvent.click(screen.getByText('Source MAC'));
    expect(pane.querySelector('[tabindex="0"]')).toHaveAttribute('data-byte-index', '6');
    fireEvent.mouseEnter(document.querySelector('[data-field-path="eth.dst"]')!);
    expect(pane.querySelector('[tabindex="0"]')).toHaveAttribute('data-byte-index', '6');
  });

  it('names each byte by its field and says whether that field is selected', () => {
    render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const byte7 = screen.getByTestId('header-hex-dump').querySelector('[data-byte-index="7"]')!;
    expect(byte7).toHaveAccessibleName('Byte 7: 01, Source MAC');
    expect(byte7).toHaveAttribute('aria-pressed', 'false');
    fireEvent.click(byte7);
    expect(byte7).toHaveAttribute('aria-pressed', 'true');
  });

  it('moves the Tab stop to a newly selected field even after a byte had focus', () => {
    render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const pane = screen.getByTestId('header-hex-dump');
    const byte13 = pane.querySelector<HTMLElement>('[data-byte-index="13"]')!;
    act(() => byte13.focus());
    expect(byte13).toHaveAttribute('tabindex', '0');
    fireEvent.click(screen.getByText('Source MAC'));
    expect(pane.querySelector('[tabindex="0"]')).toHaveAttribute('data-byte-index', '6');
  });

  it('starts the Tab stop afresh for each packet', () => {
    render(<PacketStreamView packets={[packet, nextPacket]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const byte13 = () => screen.getByTestId('header-hex-dump').querySelector<HTMLElement>('[data-byte-index="13"]')!;
    act(() => byte13().focus());
    fireEvent.click(rows().find((r) => r.getAttribute('aria-selected') !== 'true')!);
    expect(screen.getByTestId('header-hex-dump').querySelector('[tabindex="0"]')).toHaveAttribute('data-byte-index', '0');
  });

  it('ignores auto-repeat', () => {
    render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const byte7 = screen.getByTestId('header-hex-dump').querySelector('[data-byte-index="7"]')!;
    fireEvent.keyDown(byte7, { key: 'Enter', repeat: true });
    expect(document.querySelector('[data-field-path="eth.src"]')).not.toHaveAttribute('data-highlighted', 'true');
  });
});

// Native buttons get Tab, Enter and Space from the browser; these check the
// element really is one and still does what the click did.
describe('native buttons', () => {
  it('selects a field from its own button in the field tree, and clears it on a second press', () => {
    render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const select = document.querySelector<HTMLElement>('[data-field-path="eth.src"]')!;
    expect(select.tagName).toBe('BUTTON');
    expect(select).toHaveAttribute('type', 'button');
    fireEvent.click(select);
    expect(select).toHaveAttribute('aria-pressed', 'true');
    expect(select).toHaveAttribute('data-highlighted', 'true');
    fireEvent.click(select);
    expect(select).toHaveAttribute('aria-pressed', 'false');
  });

  it("previews a field's bytes while the pointer is anywhere on its row, copy buttons included", () => {
    render(<PacketStreamView packets={[packet]} theme={THEMES.matrix} onClearPackets={() => {}} />);
    const byte6 = screen.getByTestId('header-hex-dump').querySelector('[data-byte-index="6"]')!;
    fireEvent.mouseEnter(screen.getByRole('button', { name: 'Copy value for Source MAC' }));
    expect(byte6.className).toContain('bg-emerald-500/40');
  });

  it.each([
    ['ProtocolMatrixView', (onSelectLayer: (layer: number) => void) =>
      <ProtocolMatrixView layers={mergeLayerStats({} as never)} theme={THEMES.matrix} onSelectLayer={onSelectLayer} />],
    ['DashboardView', (onSelectLayer: (layer: number) => void) =>
      <DashboardView layers={mergeLayerStats({} as never)} theme={THEMES.matrix} onSelectLayer={onSelectLayer} stats={null} historyRx={[]} historyTx={[]} />],
  ] as const)('makes each %s layer card a button', (_name, view) => {
    const onSelectLayer = vi.fn();
    render(view(onSelectLayer));
    const card = screen.getByRole('button', { name: 'Open Layer 4: Transport inspector' });
    expect(card).toHaveAttribute('type', 'button');
    fireEvent.click(card);
    expect(onSelectLayer).toHaveBeenCalledWith(4);
  });
});
