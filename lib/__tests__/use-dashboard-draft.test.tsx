// @vitest-environment jsdom
// KAN-418: useDashboardDraft — manual save, discard, and a prompt on leaving.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook, waitFor } from '@testing-library/react';
import { useDashboardDraft } from '@/components/dashboards/useDashboardDraft';
import { validDashboard } from './helpers/dashboards';

const ID = validDashboard().id;

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function fetcherFor(...responses: Response[]) {
  return vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => {
    const next = responses.shift();
    if (!next) throw new Error('unexpected fetch');
    return next;
  });
}

function leave(): boolean {
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
}

afterEach(() => {
  vi.restoreAllMocks();
});

async function loaded(fetcher: ReturnType<typeof fetcherFor>) {
  const hook = renderHook(() => useDashboardDraft(ID, { fetcher }));
  await waitFor(() => expect(hook.result.current.state).not.toBeNull());
  return hook;
}

describe('useDashboardDraft', () => {
  it('loads the saved version from /api/dashboards/<id>', async () => {
    const fetcher = fetcherFor(json(200, { status: 'ok', dashboard: validDashboard(), migratedFrom: null }));
    const { result } = await loaded(fetcher);
    expect(fetcher.mock.calls[0][0]).toBe(`/api/dashboards/${ID}`);
    expect(result.current.state).toEqual({ saved: validDashboard(), draft: validDashboard(), dirty: false });
    expect(result.current.readOnly).toBeNull();
  });

  it('beforeunload is prevented only while dirty', async () => {
    const { result, unmount } = await loaded(fetcherFor(json(200, { status: 'ok', dashboard: validDashboard(), migratedFrom: null })));
    expect(leave()).toBe(false);
    act(() => result.current.edit((d) => ({ ...d, name: 'Office' })));
    expect(leave()).toBe(true);
    act(() => result.current.discard());
    expect(leave()).toBe(false);
    act(() => result.current.edit((d) => ({ ...d, name: 'Office' })));
    unmount();
    expect(leave()).toBe(false);
  });

  it('save sends baseRevision and accepts the saved version', async () => {
    const saved = { ...validDashboard(), name: 'Office', revision: 1 };
    const fetcher = fetcherFor(
      json(200, { status: 'ok', dashboard: validDashboard(), migratedFrom: null }),
      json(200, { dashboard: saved }),
    );
    const { result } = await loaded(fetcher);
    act(() => result.current.edit((d) => ({ ...d, name: 'Office' })));
    let outcome;
    await act(async () => {
      outcome = await result.current.save();
    });
    expect(outcome).toEqual({ ok: true });
    const [url, init] = fetcher.mock.calls[1];
    expect(url).toBe(`/api/dashboards/${ID}`);
    expect(init?.method).toBe('PUT');
    expect(JSON.parse(String(init?.body))).toEqual({ dashboard: { ...validDashboard(), name: 'Office' }, baseRevision: 0 });
    expect(result.current.state).toEqual({ saved, draft: saved, dirty: false });
  });

  it('an edit made while a save is in flight is kept, and the draft stays dirty', async () => {
    let resolvePut: (r: Response) => void = () => {};
    const putPending = new Promise<Response>((r) => {
      resolvePut = r;
    });
    const fetcher = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) =>
      init?.method === 'PUT' ? putPending : json(200, { status: 'ok', dashboard: validDashboard(), migratedFrom: null }),
    );
    const { result } = await loaded(fetcher as unknown as ReturnType<typeof fetcherFor>);
    act(() => result.current.edit((d) => ({ ...d, name: 'Office' })));
    let saving: Promise<unknown> = Promise.resolve();
    act(() => {
      saving = result.current.save();
    });
    act(() => result.current.edit((d) => ({ ...d, folder: 'Work' })));
    await act(async () => {
      resolvePut(json(200, { dashboard: { ...validDashboard(), name: 'Office', revision: 1 } }));
      await saving;
    });
    expect(result.current.state?.saved).toMatchObject({ name: 'Office', revision: 1, folder: null });
    expect(result.current.state?.draft).toMatchObject({ name: 'Office', revision: 1, folder: 'Work' });
    expect(result.current.state?.dirty).toBe(true);
    expect(leave()).toBe(true);
  });

  it('edit then save in the same handler sends the edited draft', async () => {
    const fetcher = fetcherFor(
      json(200, { status: 'ok', dashboard: validDashboard(), migratedFrom: null }),
      json(200, { dashboard: { ...validDashboard(), name: 'Office', revision: 1 } }),
    );
    const { result } = await loaded(fetcher);
    await act(async () => {
      result.current.edit((d) => ({ ...d, name: 'Office' }));
      await result.current.save();
    });
    expect(JSON.parse(String(fetcher.mock.calls[1][1]?.body)).dashboard.name).toBe('Office');
    expect(result.current.state?.dirty).toBe(false);
  });

  it('a network failure on save returns a failed outcome and keeps the draft', async () => {
    const fetcher = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === 'PUT') throw new TypeError('Failed to fetch');
      return json(200, { status: 'ok', dashboard: validDashboard(), migratedFrom: null });
    });
    const { result } = await loaded(fetcher as unknown as ReturnType<typeof fetcherFor>);
    act(() => result.current.edit((d) => ({ ...d, name: 'Office' })));
    let outcome;
    await act(async () => {
      outcome = await result.current.save();
    });
    expect(outcome).toEqual({ ok: false, reason: 'network' });
    expect(result.current.state?.draft.name).toBe('Office');
    expect(result.current.state?.dirty).toBe(true);
  });

  it('on 409 revision, save keeps the draft and the saved version unchanged', async () => {
    const fetcher = fetcherFor(
      json(200, { status: 'ok', dashboard: validDashboard(), migratedFrom: null }),
      json(409, { error: 'revision' }),
    );
    const { result } = await loaded(fetcher);
    act(() => result.current.edit((d) => ({ ...d, name: 'Office' })));
    let outcome;
    await act(async () => {
      outcome = await result.current.save();
    });
    expect(outcome).toEqual({ ok: false, reason: 'revision' });
    expect(fetcher).toHaveBeenCalledTimes(2); // no automatic retry
    expect(result.current.state?.saved).toEqual(validDashboard());
    expect(result.current.state?.draft.name).toBe('Office');
    expect(result.current.state?.dirty).toBe(true);
  });

  it('a read_only GET exposes readOnly, and edit and save do nothing', async () => {
    const fetcher = fetcherFor(
      json(200, { status: 'read_only', reason: 'future_version', detail: 'schemaVersion 2 is newer', version: 2 }),
    );
    const hook = renderHook(() => useDashboardDraft(ID, { fetcher }));
    await waitFor(() => expect(hook.result.current.readOnly).not.toBeNull());
    expect(hook.result.current.readOnly).toEqual({ reason: 'future_version', detail: 'schemaVersion 2 is newer' });
    act(() => hook.result.current.edit((d) => ({ ...d, name: 'x' })));
    expect(leave()).toBe(false);
    let outcome;
    await act(async () => {
      outcome = await hook.result.current.save();
    });
    expect(outcome).toEqual({ ok: false, reason: 'read_only' });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it('a corrupt GET is read-only with the detail', async () => {
    const fetcher = fetcherFor(json(200, { status: 'corrupt', detail: 'invalid JSON' }));
    const hook = renderHook(() => useDashboardDraft(ID, { fetcher }));
    await waitFor(() => expect(hook.result.current.readOnly).toEqual({ reason: 'corrupt', detail: 'invalid JSON' }));
  });
});
