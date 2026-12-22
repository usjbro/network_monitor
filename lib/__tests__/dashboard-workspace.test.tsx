// @vitest-environment jsdom
// KAN-331: the dashboard page — tabs, sections, view and edit modes, Save and
// Discard, and what a read-only dashboard or a narrow screen gets.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { DashboardWorkspace } from '@/components/dashboards/DashboardWorkspace';
import type { Dashboard } from '@/lib/dashboards/schema';
import { S2, T2, validDashboard } from './helpers/dashboards';

vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function dashboard(): Dashboard {
  const d = validDashboard();
  d.gadgets[0].title = 'Bandwidth';
  d.gadgets[1].title = 'DNS errors';
  d.layout.tabs[0].sections.push({ id: S2, title: 'Details', collapsed: false, items: [] });
  d.layout.tabs.push({ id: T2, title: 'TCP', sections: [{ id: '77777777-7777-4777-8777-777777777777', title: 'Main', collapsed: false, items: [] }] });
  return d;
}

let narrow = false;
beforeEach(() => {
  narrow = false;
  window.matchMedia = vi.fn((query: string) => ({
    matches: narrow && query.includes('max-width'),
    media: query,
    onchange: null,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    addListener: vi.fn(),
    removeListener: vi.fn(),
    dispatchEvent: vi.fn(),
  })) as unknown as typeof window.matchMedia;
});
afterEach(() => vi.restoreAllMocks());

type Route = (url: string, init?: RequestInit) => Response;
function fetcher(route: Route) {
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => route(String(input), init));
}
const getOk = (d = dashboard()): Route => (_url, init) =>
  !init?.method || init.method === 'GET' ? json(200, { status: 'ok', dashboard: d, migratedFrom: null }) : json(500, {});

async function open(route: Route = getOk()) {
  const f = fetcher(route);
  render(<DashboardWorkspace id={dashboard().id} fetcher={f} width={1200} />);
  await screen.findByRole('heading', { name: 'Home network' });
  return f;
}
const click = (name: string | RegExp) => act(() => { fireEvent.click(screen.getByRole('button', { name })); });

describe('DashboardWorkspace', () => {
  it("loads and shows the first tab's sections and gadget placeholders", async () => {
    await open();
    expect(screen.getByRole('tab', { name: 'Overview', selected: true })).toBeTruthy();
    expect(screen.getByRole('tab', { name: 'TCP', selected: false })).toBeTruthy();
    expect(screen.getByRole('region', { name: 'Health' })).toBeTruthy();
    expect(screen.getByRole('region', { name: 'Details' })).toBeTruthy();
    expect(screen.getByRole('group', { name: /^Bandwidth, / })).toBeTruthy();
    expect(screen.getAllByText('No data source yet — KAN-421')).toHaveLength(2);
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
  });

  it('Edit → + Gadget with title and type adds it; Save sends PUT with baseRevision and the new gadget', async () => {
    const puts: unknown[] = [];
    const f = await open((url, init) => {
      if (init?.method === 'PUT') {
        const body = JSON.parse(String(init.body));
        puts.push(body);
        return json(200, { ok: true, dashboard: { ...body.dashboard, revision: 1 } });
      }
      return getOk()(url, init);
    });
    click('Edit');
    const details = screen.getByRole('region', { name: 'Details' });
    act(() => { fireEvent.click(within(details).getByRole('button', { name: 'Add gadget' })); });
    const dialog = screen.getByRole('dialog', { name: 'Add gadget' });
    act(() => {
      fireEvent.change(within(dialog).getByLabelText('Title'), { target: { value: 'Retransmits' } });
      fireEvent.change(within(dialog).getByLabelText('Visualization'), { target: { value: 'area-chart' } });
      fireEvent.click(within(dialog).getByRole('button', { name: 'Add' }));
    });
    expect(screen.getByRole('group', { name: 'Retransmits, Area chart' })).toBeTruthy();
    expect(screen.getByText('Unsaved changes')).toBeTruthy();
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Save' })); });
    await waitFor(() => expect(puts).toHaveLength(1));
    const sent = puts[0] as { baseRevision: number; dashboard: Dashboard };
    expect(sent.baseRevision).toBe(0);
    expect(sent.dashboard.gadgets.map((g) => g.title)).toContain('Retransmits');
    expect(sent.dashboard.layout.tabs[0].sections[1].items).toHaveLength(1);
    await waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
    expect(f).toHaveBeenCalled();
  });

  it('a gadget picked up before Save is dropped by the Save; Escape afterwards changes nothing', async () => {
    await open((url, init) => {
      if (init?.method === 'PUT') {
        const body = JSON.parse(String(init.body));
        return json(200, { ok: true, dashboard: { ...body.dashboard, revision: 1 } });
      }
      return getOk()(url, init);
    });
    click('Edit');
    const frame = () => screen.getByRole('group', { name: /^Bandwidth, / });
    act(() => { fireEvent.keyDown(frame(), { key: 'Enter' }); });
    act(() => { fireEvent.keyDown(frame(), { key: 'ArrowDown', shiftKey: true }); });
    expect(screen.getByText('Unsaved changes')).toBeTruthy();
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Save' })); });
    await waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
    act(() => { fireEvent.keyDown(frame(), { key: 'Escape' }); });
    expect(screen.queryByText('Unsaved changes')).toBeNull();
  });

  it('Discard reverts', async () => {
    await open();
    click('Edit');
    click('Add section');
    expect(screen.getByText('Unsaved changes')).toBeTruthy();
    expect(screen.getAllByRole('region')).toHaveLength(3);
    click('Discard');
    expect(screen.queryByText('Unsaved changes')).toBeNull();
    expect(screen.getAllByRole('region')).toHaveLength(2);
  });

  it('switching to View while dirty offers Save, Discard, Keep editing', async () => {
    await open();
    click('Edit');
    click('Add section');
    click('View');
    const dialog = screen.getByRole('dialog', { name: 'Unsaved changes' });
    expect(within(dialog).getByRole('button', { name: 'Save' })).toBeTruthy();
    expect(within(dialog).getByRole('button', { name: 'Keep editing' })).toBeTruthy();
    act(() => { fireEvent.click(within(dialog).getByRole('button', { name: 'Discard' })); });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.getByRole('button', { name: 'Edit' })).toBeTruthy();
    expect(screen.getAllByRole('region')).toHaveLength(2);
  });

  it('view-mode collapse does not dirty; edit-mode collapse does', async () => {
    await open();
    click('Collapse Health');
    expect(screen.getByRole('button', { name: 'Expand Health' }).getAttribute('aria-expanded')).toBe('false');
    expect(screen.queryByRole('group', { name: /^Bandwidth, / })).toBeNull();
    click('Edit');
    expect(screen.queryByText('Unsaved changes')).toBeNull();
    click('Collapse Details');
    expect(screen.getByText('Unsaved changes')).toBeTruthy();
  });

  it('deleting a section with 2 gadgets asks with the count', async () => {
    await open();
    click('Edit');
    click('Options for section Health');
    act(() => { fireEvent.click(screen.getByRole('menuitem', { name: 'Delete' })); });
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).getByText('Delete Health and its 2 gadgets?')).toBeTruthy();
    act(() => { fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' })); });
    expect(screen.queryByRole('region', { name: 'Health' })).toBeNull();
    expect(screen.queryByRole('group', { name: /^Bandwidth, / })).toBeNull();
  });

  it('Move left on the first tab is disabled', async () => {
    await open();
    click('Edit');
    click('Options for tab Overview');
    expect((screen.getByRole('menuitem', { name: 'Move left' }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole('menuitem', { name: 'Move right' }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('a 409 revision keeps the draft and shows the message', async () => {
    await open((url, init) => (init?.method === 'PUT' ? json(409, { error: 'revision' }) : getOk()(url, init)));
    click('Edit');
    click('Add section');
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Save' })); });
    expect(await screen.findByText('Changed elsewhere — reload to see it; your edits stay until you leave')).toBeTruthy();
    expect(screen.getByText('Unsaved changes')).toBeTruthy();
    expect(screen.getAllByRole('region')).toHaveLength(3);
  });

  it('read-only dashboard shows reason and detail, no Edit button', async () => {
    const f = fetcher(() => json(200, { status: 'read_only', reason: 'future_version', detail: 'schemaVersion 3 is newer than this build (2)', version: 3 }));
    render(<DashboardWorkspace id={dashboard().id} fetcher={f} width={1200} />);
    expect(await screen.findByText('schemaVersion 3 is newer than this build (2)')).toBeTruthy();
    expect(screen.getByText(/saved by a newer version/i)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
    expect(screen.queryByRole('tab')).toBeNull();
  });

  it('narrow viewport: single column, no Edit', async () => {
    narrow = true;
    await open();
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
    expect(screen.getByText('Editing needs a wider screen.')).toBeTruthy();
    expect(document.querySelector('.react-grid-layout')).toBeNull();
    const groups = screen.getAllByRole('group').map((g) => g.getAttribute('aria-label'));
    expect(groups[0]).toMatch(/^Bandwidth, /);
    expect(groups[1]).toMatch(/^DNS errors, /);
  });

  it('a dashboard that is not found says so with a link to the list', async () => {
    const f = fetcher(() => json(404, { error: 'not_found' }));
    render(<DashboardWorkspace id={dashboard().id} fetcher={f} width={1200} />);
    expect(await screen.findByText('Dashboard not found')).toBeTruthy();
    expect(screen.getByRole('link', { name: 'All dashboards' }).getAttribute('href')).toBe('/dashboards');
  });
});
