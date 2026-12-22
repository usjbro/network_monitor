// @vitest-environment jsdom
// KAN-331: one section's grid — view vs edit, keyboard move and resize, and
// what a screen reader hears.
import { useEffect, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { SectionGrid } from '@/components/dashboards/SectionGrid';
import type { Dashboard } from '@/lib/dashboards/schema';
import { G1, G2, S2, validDashboard } from './helpers/dashboards';

function base(): Dashboard {
  const d = validDashboard();
  d.gadgets[0].title = 'Bandwidth';
  d.gadgets[0].visualization = { type: 'line-chart', options: {} };
  d.gadgets[1].title = 'DNS errors';
  d.layout.tabs[0].sections[0].items = [
    { gadgetId: G1, x: 0, y: 0, w: 4, h: 3 },
    { gadgetId: G2, x: 6, y: 0, w: 6, h: 3 },
  ];
  d.layout.tabs[0].sections.push({ id: S2, title: 'Details', collapsed: false, items: [] });
  return d;
}

function Harness({ mode, onMenu = vi.fn(), log, initial, onState = () => {}, onReady }: {
  mode: 'view' | 'edit';
  onMenu?: (id: string, action: string) => void;
  log: string[];
  initial: Dashboard;
  onState?: (d: Dashboard) => void;
  /** Receives an edit function, standing in for edits made elsewhere on the page. */
  onReady?: (edit: (op: (d: Dashboard) => Dashboard) => void) => void;
}) {
  const [d, setD] = useState(initial);
  useEffect(() => onState(d), [d, onState]);
  useEffect(() => onReady?.((op) => setD((cur) => op(cur))), [onReady]);
  const section = d.layout.tabs[0].sections[0];
  return (
    <SectionGrid
      dashboard={d}
      section={section}
      mode={mode}
      width={1200}
      onEdit={(op) => setD((cur) => op(cur))}
      announce={(text) => log.push(text)}
      onMaximize={vi.fn()}
      onMenu={onMenu}
    />
  );
}

function setup(mode: 'view' | 'edit', onMenu?: (id: string, action: string) => void) {
  const log: string[] = [];
  const holder = { current: base() };
  const onState = (d: Dashboard) => { holder.current = d; };
  render(<Harness mode={mode} log={log} initial={holder.current} onState={onState} onMenu={onMenu} />);
  const frame = screen.getByRole('group', { name: 'Bandwidth, Line chart' });
  const key = (k: string, opts: Partial<KeyboardEventInit> = {}) => act(() => { fireEvent.keyDown(frame, { key: k, ...opts }); });
  const item = (id: string) => holder.current.layout.tabs.flatMap((t) => t.sections).flatMap((s) => s.items).find((i) => i.gadgetId === id)!;
  return { log, holder, frame, key, item };
}

describe('SectionGrid', () => {
  it('view mode: no drag or resize handles; maximize button present; Enter does not pick up', () => {
    const { key, log } = setup('view');
    expect(document.querySelector('.gadget-drag-handle')).toBeNull();
    // The library keeps a hidden handle under .react-resizable-hide (its CSS hides it).
    const handles = [...document.querySelectorAll('.react-resizable-handle')];
    expect(handles.every((h) => h.closest('.react-resizable-hide'))).toBe(true);
    expect(screen.getByRole('button', { name: 'Maximize Bandwidth' })).toBeTruthy();
    key('Enter');
    expect(log).toEqual([]);
  });

  it('edit mode: Enter picks up and announces the instructions', () => {
    const { key, log } = setup('edit');
    expect(document.querySelector('.gadget-drag-handle')).not.toBeNull();
    key('Enter');
    expect(log).toEqual(['Picked up Bandwidth. Arrow keys move, Shift and arrow keys resize, Enter drops, Escape cancels.']);
  });

  it('ArrowRight then Enter moves one column right and announces the position, then the drop', () => {
    const { key, log, item } = setup('edit');
    key('Enter');
    key('ArrowRight');
    key('Enter');
    expect(item(G1)).toMatchObject({ x: 1, y: 0 });
    expect(log.slice(1)).toEqual(['Bandwidth moved to column 2, row 1', 'Bandwidth dropped']);
  });

  it('Shift+ArrowDown resizes and announces the size', () => {
    const { key, log, item } = setup('edit');
    key(' ');
    key('ArrowDown', { shiftKey: true });
    expect(item(G1)).toMatchObject({ w: 4, h: 4 });
    expect(log[1]).toBe('Bandwidth resized to 4 by 4');
  });

  it('a step off the grid is announced and changes nothing', () => {
    const { key, log, item } = setup('edit');
    key('Enter');
    key('ArrowLeft');
    expect(item(G1)).toMatchObject({ x: 0, y: 0 });
    expect(log[1]).toBe("Bandwidth can't go further");
  });

  it('Escape after two moves restores the pick-up layout and announces it', () => {
    const { key, log, item } = setup('edit');
    key('Enter');
    key('ArrowRight');
    key('ArrowRight');
    key('Escape');
    expect(item(G1)).toMatchObject({ x: 0, y: 0, w: 4, h: 3 });
    expect(log[log.length - 1]).toBe('Move cancelled');
  });

  it('Escape restores only this gadget section\'s positions, keeping edits made elsewhere meanwhile', () => {
    const log: string[] = [];
    const holder = { current: base() };
    let edit: ((op: (d: Dashboard) => Dashboard) => void) | null = null;
    const onReady = (e: typeof edit) => { edit = e; };
    render(<Harness mode="edit" log={log} initial={holder.current} onState={(d) => { holder.current = d; }} onReady={onReady} />);
    const frame = screen.getByRole('group', { name: 'Bandwidth, Line chart' });
    act(() => { fireEvent.keyDown(frame, { key: 'Enter' }); });
    act(() => { fireEvent.keyDown(frame, { key: 'ArrowRight' }); });
    act(() => { edit!((d) => ({ ...d, name: 'Renamed meanwhile' })); });
    act(() => { fireEvent.keyDown(frame, { key: 'Escape' }); });
    expect(holder.current.name).toBe('Renamed meanwhile');
    const g1 = holder.current.layout.tabs[0].sections[0].items.find((i) => i.gadgetId === G1)!;
    expect(g1).toMatchObject({ x: 0, y: 0 });
  });

  it('Alt+ArrowDown while picked up moves to the next section and announces it', () => {
    const { key, log, holder } = setup('edit');
    key('Enter');
    key('ArrowDown', { altKey: true });
    expect(holder.current.layout.tabs[0].sections[1].items.map((i) => i.gadgetId)).toEqual([G1]);
    expect(log[1]).toBe('Bandwidth moved to section Details');
  });

  it('Alt+ArrowDown from the last section of a tab stays put', () => {
    const log: string[] = [];
    const initial = base();
    initial.layout.tabs[0].sections.pop(); // only one section on this tab
    initial.layout.tabs.push({ id: '77777777-7777-4777-8777-777777777777', title: 'TCP', sections: [
      { id: '88888888-8888-4888-8888-888888888888', title: 'Other', collapsed: false, items: [] },
    ] });
    const holder = { current: initial };
    render(<Harness mode="edit" log={log} initial={initial} onState={(d) => { holder.current = d; }} />);
    const frame = screen.getByRole('group', { name: 'Bandwidth, Line chart' });
    act(() => { fireEvent.keyDown(frame, { key: 'Enter' }); });
    act(() => { fireEvent.keyDown(frame, { key: 'ArrowDown', altKey: true }); });
    expect(holder.current.layout.tabs[0].sections[0].items.map((i) => i.gadgetId)).toContain(G1);
    expect(log[1]).toBe("Bandwidth can't go further");
  });

  it('gadgets come in reading order in the page (Tab order), whatever order they were added', () => {
    const initial = base();
    initial.layout.tabs[0].sections[0].items = [
      { gadgetId: G1, x: 0, y: 3, w: 4, h: 3 },
      { gadgetId: G2, x: 0, y: 0, w: 4, h: 3 },
    ];
    render(<Harness mode="edit" log={[]} initial={initial} />);
    const labels = screen.getAllByRole('group').map((g) => g.getAttribute('aria-label') ?? '');
    expect(labels[0]).toMatch(/^DNS errors, /);
    expect(labels[1]).toMatch(/^Bandwidth, /);
  });

  it('Delete in edit mode asks to remove through the menu handler', () => {
    const onMenu = vi.fn();
    const { key } = setup('edit', onMenu);
    key('Delete');
    expect(onMenu).toHaveBeenCalledWith(G1, 'remove');
  });

  it('a title containing markup renders as text', () => {
    const initial = base();
    initial.gadgets[0].title = '<b>x</b>';
    render(<Harness mode="view" log={[]} initial={initial} />);
    expect(screen.getByText('<b>x</b>')).toBeTruthy();
    expect(document.querySelector('b')).toBeNull();
  });

  it('every gadget shows the no-data placeholder', () => {
    setup('view');
    expect(screen.getAllByText('No data source yet — KAN-421')).toHaveLength(2);
  });
});
