// KAN-105 (spec D3): `npm run open` trades the relay token for a one-time
// browser sign-in code. Only the relay token is accepted here.
import { rejectUnlessRelayCaller } from '@/lib/relay-auth/guard';
import { getRelayAuth } from '@/lib/relay-auth/state';
import { sessionJson } from '@/lib/relay-auth/session-response';

export async function POST(request: Request) {
  if (getRelayAuth().status === 'disabled') return sessionJson({ error: 'not_enabled' }, 404);
  const denied = rejectUnlessRelayCaller(request, { relayTokenOnly: true });
  if (denied) return denied;
  const auth = getRelayAuth();
  if (auth.status !== 'ready') return sessionJson({ error: 'relay_auth_unavailable' }, 503);
  return sessionJson({ code: auth.codes.issue() }, 200);
}
