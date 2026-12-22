// KAN-418: read, save and delete one dashboard. Off unless DASHBOARDS=1.
// A dashboard this build can't read (corrupt, newer, failed migration) is
// returned with its status so the UI opens it read-only; nothing writes it.
import { NextResponse, type NextRequest } from 'next/server';
import { getDashboardStore } from '@/lib/dashboards/store';
import type { Dashboard } from '@/lib/dashboards/schema';
import { readJsonBody, refuseBadId, refuseDashboardRequest, refusal, withStore } from '@/lib/dashboards/http';

type Ctx = { params: Promise<{ id: string }> };

export async function GET(request: NextRequest, ctx: Ctx) {
  const refused = refuseDashboardRequest(request);
  if (refused) return refused;
  const { id } = await ctx.params;
  const badId = refuseBadId(id);
  if (badId) return badId;
  return withStore(async () => {
    const r = await getDashboardStore().get(id);
    return r.status === 'not_found' ? refusal('not_found') : NextResponse.json(r);
  });
}

export async function PUT(request: NextRequest, ctx: Ctx) {
  const refused = refuseDashboardRequest(request);
  if (refused) return refused;
  const { id } = await ctx.params;
  const badId = refuseBadId(id);
  if (badId) return badId;
  const body = await readJsonBody(request);
  if (!body.ok) return body.response;
  const input = body.value as { dashboard?: unknown; baseRevision?: unknown } | null;
  if (!input || typeof input !== 'object' || typeof input.dashboard !== 'object' || input.dashboard === null || !Number.isInteger(input.baseRevision)) {
    return NextResponse.json({ error: 'invalid', errors: ['body: needs dashboard and an integer baseRevision'] }, { status: 400 });
  }
  return withStore(async () => {
    const r = await getDashboardStore().save(id, input.dashboard as Dashboard, input.baseRevision as number);
    return r.ok ? NextResponse.json({ dashboard: r.dashboard }) : refusal(r.reason, r.errors);
  });
}

export async function DELETE(request: NextRequest, ctx: Ctx) {
  const refused = refuseDashboardRequest(request);
  if (refused) return refused;
  const { id } = await ctx.params;
  const badId = refuseBadId(id);
  if (badId) return badId;
  const raw = request.nextUrl.searchParams.get('revision');
  const revision = raw !== null && /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
  if (!Number.isSafeInteger(revision)) {
    return NextResponse.json({ error: 'invalid', errors: ['revision: needs ?revision=<n>'] }, { status: 400 });
  }
  return withStore(async () => {
    const r = await getDashboardStore().delete(id, revision);
    return r.ok ? NextResponse.json({ ok: true }) : refusal(r.reason);
  });
}
