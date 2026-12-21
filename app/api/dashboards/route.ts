// KAN-418: list and create dashboards. Off unless DASHBOARDS=1.
import { NextResponse, type NextRequest } from 'next/server';
import { getDashboardStore } from '@/lib/dashboards/store';
import { readJsonBody, refuseDashboardRequest, refusal, withStore } from '@/lib/dashboards/http';

export async function GET(request: NextRequest) {
  const refused = refuseDashboardRequest(request);
  if (refused) return refused;
  return withStore(async () => NextResponse.json({ dashboards: await getDashboardStore().list() }));
}

export async function POST(request: NextRequest) {
  const refused = refuseDashboardRequest(request);
  if (refused) return refused;
  const body = await readJsonBody(request);
  if (!body.ok) return body.response;
  const input = body.value as { name?: unknown; folder?: unknown; kind?: unknown } | null;
  if (
    !input ||
    typeof input !== 'object' ||
    typeof input.name !== 'string' ||
    (input.folder !== undefined && input.folder !== null && typeof input.folder !== 'string') ||
    (input.kind !== 'personal' && input.kind !== 'template' && input.kind !== 'system')
  ) {
    return NextResponse.json({ error: 'invalid', errors: ['body: needs name and kind (personal or template)'] }, { status: 400 });
  }
  return withStore(async () => {
    const r = await getDashboardStore().create({ name: input.name as string, folder: (input.folder as string | null | undefined) ?? null, kind: input.kind as 'personal' });
    return r.ok ? NextResponse.json({ dashboard: r.dashboard }, { status: 201 }) : refusal(r.reason, r.errors);
  });
}
