// KAN-105 (spec D10): before a local client sends the relay token, it checks
// that this really is the relay holding that token. The client sends a random
// nonce; the relay answers with relayProof(token, nonce, "127.0.0.1:<port>"),
// using the port it is listening on, not the Host header. Unguarded, like
// exchange: the client can't authenticate before it trusts the server. The
// proof reveals nothing about the token, and is bound to this address.
import { NextRequest } from 'next/server';
import { rejectIfCrossSite } from '@/lib/same-origin';
import { getRelayAuth } from '@/lib/relay-auth/state';
import { relayProof } from '@/lib/relay-auth/secrets';
import { PROVE_MAX_BODY_BYTES, listenerAuthority, readBoundedBody, sessionJson } from '@/lib/relay-auth/session-response';

const NONCE = /^[0-9a-f]{64}$/;

export async function POST(request: NextRequest) {
  const crossSite = rejectIfCrossSite(request);
  if (crossSite) return crossSite;
  const auth = getRelayAuth();
  if (auth.status === 'disabled') return sessionJson({ error: 'not_enabled' }, 404);
  if (auth.status === 'failed') return sessionJson({ error: 'relay_auth_unavailable' }, 503);

  const body = await readBoundedBody(request, PROVE_MAX_BODY_BYTES);
  if (!body.ok) {
    return body.reason === 'too_large'
      ? sessionJson({ error: 'request_too_large' }, 413)
      : sessionJson({ error: 'invalid_request' }, 400);
  }
  let nonce: unknown;
  try {
    nonce = (JSON.parse(body.text) as { nonce?: unknown })?.nonce;
  } catch {
    nonce = undefined;
  }
  if (typeof nonce !== 'string' || !NONCE.test(nonce)) return sessionJson({ error: 'invalid_request' }, 400);
  return sessionJson({ proof: relayProof(auth.relayToken, nonce, listenerAuthority(request)) }, 200);
}
