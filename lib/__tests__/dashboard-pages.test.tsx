// @vitest-environment jsdom
// KAN-331: /dashboards and /dashboards/<id>, behind DASHBOARDS=1, and the
// list page.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';

const notFound = vi.fn(() => {
  throw new Error('NEXT_NOT_FOUND');
});
const push = vi.fn();
vi.mock('next/navigation', () => ({ notFound: () => notFound(), useRouter: () => ({ push }) }));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} data-client-route="" {...rest}>
      {children}
    </a>
  ),
}));
// The pages render client-only wrappers; their contents are tested below and in the workspace tests.
vi.mock('@/components/dashboards/ClientPages', () => ({
  DashboardListPage: () => <p>list</p>,
  DashboardWorkspacePage: ({ id }: { id: string }) => <p>workspace {id}</p>,
}));

import DashboardsPage from '@/app/dashboards/page';
import DashboardPage from '@/app/dashboards/[id]/page';
import { DashboardList } from '@/components/dashboards/DashboardList';
import { DashboardSignIn } from '@/components/dashboards/DashboardSignIn';

const ID = '00000000-0000-4000-8000-000000000000';

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.clearAllMocks();
});

describe('pages', () => {
  it('flag off: both pages call notFound', async () => {
    vi.stubEnv('DASHBOARDS', '');
    expect(() => DashboardsPage()).toThrow('NEXT_NOT_FOUND');
    await expect(DashboardPage({ params: Promise.resolve({ id: ID }) })).rejects.toThrow('NEXT_NOT_FOUND');
    expect(notFound).toHaveBeenCalledTimes(2);
  });

  it('bad id: the detail page calls notFound', async () => {
    vi.stubEnv('DASHBOARDS', '1');
    await expect(DashboardPage({ params: Promise.resolve({ id: '../etc' }) })).rejects.toThrow('NEXT_NOT_FOUND');
  });

  it('flag on: the pages render their client parts', async () => {
    vi.stubEnv('DASHBOARDS', '1');
    render(DashboardsPage());
    render(await DashboardPage({ params: Promise.resolve({ id: ID }) }));
    expect(screen.getByText('list')).toBeTruthy();
    expect(screen.getByText(`workspace ${ID}`)).toBeTruthy();
  });
});

describe('DashboardList', () => {
  it('shows names and a corrupt badge, and New dashboard posts and navigates', async () => {
    const fetcher = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === 'POST') {
        expect(JSON.parse(String(init.body))).toEqual({ name: 'Untitled dashboard', kind: 'personal' });
        return json(201, { dashboard: { id: '11111111-1111-4111-8111-111111111111' } });
      }
      return json(200, {
        dashboards: [
          { id: ID, name: 'Home network', folder: null, kind: 'personal', revision: 2, updatedAt: Date.now() - 60_000, status: 'ok' },
          { id: '22222222-2222-4222-8222-222222222222', name: null, folder: null, kind: null, revision: null, updatedAt: null, status: 'corrupt', detail: 'not JSON' },
        ],
      });
    });
    render(<DashboardList fetcher={fetcher} />);
    const link = await screen.findByRole('link', { name: 'Home network' });
    expect(link.getAttribute('href')).toBe(`/dashboards/${ID}`);
    expect(screen.getByText('Damaged')).toBeTruthy();
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'New dashboard' })); });
    expect(push).toHaveBeenCalledWith('/dashboards/11111111-1111-4111-8111-111111111111');
  });

  it('an empty list shows "No dashboards yet."', async () => {
    render(<DashboardList fetcher={vi.fn(async () => json(200, { dashboards: [] }))} />);
    expect(await screen.findByText('No dashboards yet.')).toBeTruthy();
  });

  it('a failed list says so', async () => {
    render(<DashboardList fetcher={vi.fn(async () => json(503, { error: 'store_unavailable' }))} />);
    expect(await screen.findByText("Couldn't load dashboards: store_unavailable")).toBeTruthy();
  });
});

describe('DashboardSignIn', () => {
  it('signed-out shows the sign-in notice with a link to /', () => {
    render(<DashboardSignIn initial="signed-out" />);
    expect(screen.getByRole('alert').textContent).toContain('Not signed in');
    expect(screen.getByRole('link', { name: 'Open Network Monitor' }).getAttribute('href')).toBe('/');
  });

  it('the recovery link is a full page load, so the draft\'s leave prompt (beforeunload) covers unsaved edits', () => {
    render(<DashboardSignIn initial="signed-out" />);
    expect(screen.getByRole('link', { name: 'Open Network Monitor' }).hasAttribute('data-client-route')).toBe(false);
  });

  it('signed-in shows nothing', () => {
    const { container } = render(<DashboardSignIn initial="signed-in" />);
    expect(container.textContent).toBe('');
  });
});
