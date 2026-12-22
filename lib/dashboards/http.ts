// KAN-418: what every /api/dashboards handler does before and after the store.
import { NextResponse, type NextRequest } from 'next/server';
import { rejectUnlessRelayCaller } from '@/lib/relay-auth/guard';
import { rejectIfCrossSite } from '@/lib/same-origin';
import { dashboardsEnabled } from './flag';
import { LIMITS, UUID_RE } from './schema';

/**
 * The checks in order: caller (KAN-105), cross-site (JAM-151), the flag, then
 * (for one dashboard) refuseBadId. Returns the refusal, or null to go on. Nothing here reads the body.
 */
export function refuseDashboardRequest(request: NextRequest): Response | null {
  const denied = rejectUnlessRelayCaller(request);
  if (denied) return denied;
  const crossSite = rejectIfCrossSite(request);
  if (crossSite) return crossSite;
  if (!dashboardsEnabled()) return NextResponse.json({ error: 'dashboards_disabled' }, { status: 404 });
  return null;
}

/** A path id that is not a lowercase UUID never reaches the filesystem. */
export function refuseBadId(id: string): Response | null {
  return UUID_RE.test(id) ? null : NextResponse.json({ error: 'invalid_id' }, { status: 400 });
}

/** Reads a JSON body of at most LIMITS.maxFileBytes, stopping as soon as it is over. */
export async function readJsonBody(request: NextRequest): Promise<{ ok: true; value: unknown } | { ok: false; response: Response }> {
  const tooLarge = () => ({
    ok: false as const,
    response: NextResponse.json({ error: 'too_large', limit: LIMITS.maxFileBytes }, { status: 413 }),
  });
  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > LIMITS.maxFileBytes) return tooLarge();

  const chunks: Uint8Array[] = [];
  let size = 0;
  if (request.body) {
    const reader = request.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > LIMITS.maxFileBytes) {
        await reader.cancel().catch(() => {});
        return tooLarge();
      }
      chunks.push(value);
    }
  }
  try {
    return { ok: true, value: JSON.parse(Buffer.concat(chunks).toString('utf8')) };
  } catch {
    return { ok: false, response: NextResponse.json({ error: 'invalid_json' }, { status: 400 }) };
  }
}

/** A store refusal as a response: missing → 404, bad input → 400, conflicts → 409. */
export function refusal(reason: string, errors?: string[]): Response {
  if (reason === 'not_found') return NextResponse.json({ error: reason }, { status: 404 });
  if (reason === 'invalid' || reason === 'id_mismatch') {
    return NextResponse.json(errors ? { error: reason, errors } : { error: reason }, { status: 400 });
  }
  if (reason === 'limit') return NextResponse.json({ error: reason, limit: LIMITS.maxDashboards }, { status: 409 });
  return NextResponse.json({ error: reason }, { status: 409 });
}

/** Runs store work; a refused or unreadable store directory is 503, never a crash. */
export async function withStore(work: () => Promise<Response>): Promise<Response> {
  try {
    return await work();
  } catch (err) {
    console.warn(`[dashboards] store error: ${(err as Error).message}`);
    return NextResponse.json({ error: 'store_unavailable', detail: (err as Error).message }, { status: 503 });
  }
}
