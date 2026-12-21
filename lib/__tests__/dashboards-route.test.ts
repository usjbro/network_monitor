// KAN-418: /api/dashboards behind DASHBOARDS=1.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { NextRequest } from 'next/server';
import * as listRoute from '@/app/api/dashboards/route';
import * as itemRoute from '@/app/api/dashboards/[id]/route';
import { DashboardStore } from '@/lib/dashboards/store';
import { LIMITS } from '@/lib/dashboards/schema';
import { resetRelayAuthForTests } from '../relay-auth/state';

let dir = '';
const BASE = 'http://127.0.0.1:3000/api/dashboards';

function req(method: string, url: string, body?: unknown, headers: Record<string, string> = {}): NextRequest {
  return new NextRequest(url, {
    method,
    headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin', ...headers },
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
  });
}

const ctx = (id: string) => ({ params: Promise.resolve({ id }) });

async function createOne(name = 'Home') {
  const res = await listRoute.POST(req('POST', BASE, { name, kind: 'personal' }));
  expect(res.status).toBe(201);
  return (await res.json()).dashboard;
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dash-route-'));
  fs.chmodSync(dir, 0o700);
  vi.stubEnv('DASHBOARDS', '1');
  vi.stubEnv('DASHBOARD_DIR', path.join(dir, 'dashboards'));
  vi.stubEnv('RELAY_CALLER_AUTH', '');
  resetRelayAuthForTests();
  global.__dashboardStore = undefined;
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  resetRelayAuthForTests();
  global.__dashboardStore = undefined;
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('/api/dashboards', () => {
  it('with DASHBOARDS unset every method returns 404 dashboards_disabled and the store is never called', async () => {
    vi.stubEnv('DASHBOARDS', '');
    const touched = vi.spyOn(DashboardStore.prototype, 'list');
    const id = '00000000-0000-4000-8000-000000000000';
    const responses = [
      await listRoute.GET(req('GET', BASE)),
      await listRoute.POST(req('POST', BASE, { name: 'x', kind: 'personal' })),
      await itemRoute.GET(req('GET', `${BASE}/${id}`), ctx(id)),
      await itemRoute.PUT(req('PUT', `${BASE}/${id}`, {}), ctx(id)),
      await itemRoute.DELETE(req('DELETE', `${BASE}/${id}?revision=0`), ctx(id)),
    ];
    for (const res of responses) {
      expect(res.status).toBe(404);
      expect(await res.json()).toEqual({ error: 'dashboards_disabled' });
    }
    expect(touched).not.toHaveBeenCalled();
    expect(fs.existsSync(path.join(dir, 'dashboards'))).toBe(false);
  });

  it('a cross-site request is refused before the flag check', async () => {
    vi.stubEnv('DASHBOARDS', '');
    const res = await listRoute.GET(req('GET', BASE, undefined, { 'sec-fetch-site': 'cross-site' }));
    expect(res.status).toBe(403);
  });

  it('with RELAY_CALLER_AUTH=1 and no session, the caller guard refuses first', async () => {
    vi.stubEnv('RELAY_CALLER_AUTH', '1');
    vi.stubEnv('RELAY_TOKEN_FILE', path.join(dir, 'relay-token'));
    vi.stubEnv('RELAY_PROXY_SECRET_FILE', path.join(dir, 'relay-proxy-secret'));
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    resetRelayAuthForTests();
    const res = await listRoute.GET(req('GET', BASE, undefined, { 'sec-fetch-site': 'cross-site' }));
    expect(res.status).toBe(401);
  });

  it('a non-UUID id is 400 invalid_id', async () => {
    for (const id of ['../x', 'ABC', '00000000-0000-4000-8000-00000000000G']) {
      const res = await itemRoute.GET(req('GET', `${BASE}/x`), ctx(id));
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: 'invalid_id' });
    }
  });

  it('a body over 1 MiB is 413', async () => {
    const big = JSON.stringify({ name: 'x', kind: 'personal', pad: ' '.repeat(LIMITS.maxFileBytes) });
    expect((await listRoute.POST(req('POST', BASE, big))).status).toBe(413);
    const d = await createOne();
    expect((await itemRoute.PUT(req('PUT', `${BASE}/${d.id}`, big), ctx(d.id))).status).toBe(413);
  });

  it('a malformed body is 400', async () => {
    expect((await listRoute.POST(req('POST', BASE, '{nope'))).status).toBe(400);
    expect((await listRoute.POST(req('POST', BASE, { name: 'x' }))).status).toBe(400);
  });

  it('POST then GET round-trips, and the list shows it', async () => {
    const d = await createOne();
    const got = await itemRoute.GET(req('GET', `${BASE}/${d.id}`), ctx(d.id));
    expect(got.status).toBe(200);
    expect(await got.json()).toEqual({ status: 'ok', dashboard: d, migratedFrom: null });
    const list = await (await listRoute.GET(req('GET', BASE))).json();
    expect(list.dashboards).toEqual([expect.objectContaining({ id: d.id, name: 'Home', status: 'ok' })]);
  });

  it('PUT saves with the base revision; a stale revision is 409 revision', async () => {
    const d = await createOne();
    const ok = await itemRoute.PUT(req('PUT', `${BASE}/${d.id}`, { dashboard: { ...d, name: 'Office' }, baseRevision: 0 }), ctx(d.id));
    expect(ok.status).toBe(200);
    expect((await ok.json()).dashboard).toMatchObject({ name: 'Office', revision: 1 });
    const stale = await itemRoute.PUT(req('PUT', `${BASE}/${d.id}`, { dashboard: d, baseRevision: 0 }), ctx(d.id));
    expect(stale.status).toBe(409);
    expect(await stale.json()).toEqual({ error: 'revision' });
  });

  it('PUT with an invalid dashboard is 400 with the errors', async () => {
    const d = await createOne();
    const res = await itemRoute.PUT(req('PUT', `${BASE}/${d.id}`, { dashboard: { ...d, script: 1 }, baseRevision: 0 }), ctx(d.id));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'invalid', errors: ['script: unknown key'] });
  });

  it('GET of a corrupt dashboard returns 200 status corrupt, and PUT is 409 corrupt', async () => {
    const d = await createOne();
    fs.writeFileSync(path.join(dir, 'dashboards', `${d.id}.json`), '{bad', { mode: 0o600 });
    const got = await itemRoute.GET(req('GET', `${BASE}/${d.id}`), ctx(d.id));
    expect(got.status).toBe(200);
    expect(await got.json()).toMatchObject({ status: 'corrupt' });
    const put = await itemRoute.PUT(req('PUT', `${BASE}/${d.id}`, { dashboard: d, baseRevision: 0 }), ctx(d.id));
    expect(put.status).toBe(409);
    expect(await put.json()).toEqual({ error: 'corrupt' });
  });

  it('GET of an unknown id is 404; DELETE needs a numeric revision', async () => {
    const id = '00000000-0000-4000-8000-000000000000';
    expect((await itemRoute.GET(req('GET', `${BASE}/${id}`), ctx(id))).status).toBe(404);
    const d = await createOne();
    expect((await itemRoute.DELETE(req('DELETE', `${BASE}/${d.id}`), ctx(d.id))).status).toBe(400);
    expect((await itemRoute.DELETE(req('DELETE', `${BASE}/${d.id}?revision=0`), ctx(d.id))).status).toBe(200);
  });

  it('a refused store directory is 503 store_unavailable', async () => {
    fs.mkdirSync(path.join(dir, 'dashboards'), { mode: 0o755 });
    fs.chmodSync(path.join(dir, 'dashboards'), 0o755);
    const res = await listRoute.GET(req('GET', BASE));
    expect(res.status).toBe(503);
    expect((await res.json()).error).toBe('store_unavailable');
  });
});
