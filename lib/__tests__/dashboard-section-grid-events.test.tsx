// @vitest-environment jsdom
// KAN-331: the grid's own layout reports must not undo keyboard edits. The
// real grid calls onLayoutChange with its internal (older) layout after the
// layout prop changes; the page takes positions from the grid only when a
// mouse drag or resize ends. Found by the browser test: a keyboard move and
// the grid's report undid each other in a loop.
import { useEffect, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import type { Dashboard } from '@/lib/dashboards/schema';
import { G1, validDashboard } from './helpers/dashboards';

type L = { i: string; x: number; y: number; w: number; h: number }[];
const grid: { first: L | null; props: Record<string, unknown> | null } = { first: null, props: null };

vi.mock('react-grid-layout', async () => {
  const { useEffect: useFx } = await import('react');
  function FakeGrid(props: { layout: L; children: React.ReactNode; onLayoutChange?: (l: L) => void }) {
    // Like the real grid: report the layout it holds internally (the first one) after every render.
    useFx(() => {
      grid.props = props as unknown as Record<string, unknown>;
      if (grid.first === null) grid.first = props.layout.map((l) => ({ ...l }));
      props.onLayoutChange?.(grid.first);
    });
    return <div className="react-grid-layout">{props.children}</div>;
  }
  return { default: FakeGrid, useContainerWidth: () => ({ width: 1200, containerRef: { current: null } }) };
});

import { SectionGrid } from '@/components/dashboards/SectionGrid';

function Harness({ initial, onState }: { initial: Dashboard; onState: (d: Dashboard) => void }) {
  const [d, setD] = useState(initial);
  useEffect(() => onState(d), [d, onState]);
  return (
    <SectionGrid
      dashboard={d}
      section={d.layout.tabs[0].sections[0]}
      mode="edit"
      onEdit={(op) => setD((cur) => op(cur))}
      announce={() => {}}
      onMaximize={() => {}}
      onMenu={() => {}}
    />
  );
}

function setup() {
  grid.first = null;
  const holder = { current: validDashboard() };
  render(<Harness initial={holder.current} onState={(d) => { holder.current = d; }} />);
  const item = () => holder.current.layout.tabs[0].sections[0].items.find((i) => i.gadgetId === G1)!;
  return { holder, item };
}

describe('SectionGrid and the grid library', () => {
  it("a keyboard move survives the grid's stale onLayoutChange report", () => {
    const { item } = setup();
    const frame = screen.getAllByRole('group')[0];
    act(() => { fireEvent.keyDown(frame, { key: 'Enter' }); });
    act(() => { fireEvent.keyDown(frame, { key: 'ArrowDown', shiftKey: true }); });
    expect(item()).toMatchObject({ w: 6, h: 5 });
  });

  it('a mouse drag or resize that ends is applied', () => {
    const { item } = setup();
    const moved: L = [
      { i: G1, x: 0, y: 4, w: 6, h: 4 },
      { i: '22222222-2222-4222-8222-222222222222', x: 0, y: 0, w: 6, h: 4 },
    ];
    act(() => { (grid.props!.onDragStop as (l: L) => void)(moved); });
    expect(item()).toMatchObject({ x: 0, y: 4 });
    act(() => { (grid.props!.onResizeStop as (l: L) => void)(moved.map((l) => (l.i === G1 ? { ...l, w: 3 } : l))); });
    expect(item()).toMatchObject({ w: 3 });
  });
});
