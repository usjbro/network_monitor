// KAN-105 (spec D3): the page trades a one-time code for the browser session
// token. The one API route without the caller guard: it can't require the
// credential it hands out. It keeps the cross-site check and reads at most
// EXCHANGE_MAX_BODY_BYTES.
import { NextRequest } from 'next/server';
import { rejectIfCrossSite } from '@/lib/same-origin';
import { getRelayAuth } from '@/lib/relay-auth/state';
import { EXCHANGE_MAX_BODY_BYTES, readBoundedBody, sessionJson } from '@/lib/relay-auth/session-response';

export async function POST(request: NextRequest) {
  const auth = getRelayAuth();
  if (auth.status === 'disabled') return sessionJson({ error: 'not_enabled' }, 404);
  if (auth.status === 'failed') return sessionJson({ error: 'relay_auth_unavailable' }, 503);
  const crossSite = rejectIfCrossSite(request);
  if (crossSite) return crossSite;

  const body = await readBoundedBody(request, EXCHANGE_MAX_BODY_BYTES);
  if (body === null) return sessionJson({ error: 'request_too_large' }, 413);
  let code: unknown;
  try {
    code = (JSON.parse(body) as { code?: unknown })?.code;
  } catch {
    code = undefined;
  }
  if (typeof code !== 'string' || !auth.codes.redeem(code)) return sessionJson({ error: 'code_invalid' }, 401);
  return sessionJson({ token: auth.sessionToken }, 200);
}
