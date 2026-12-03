// Next.js runs this once when the server starts.
//
// Creating the enrichment client starts its query-log pruning, so the 30-day
// retention does not wait for a first request (KAN-321). Nothing is looked up:
// ownership enrichment itself stays off until it is turned on. `next build`
// and the edge runtime also call this and must not touch the log.
import { errorLabel } from './lib/enrichment/error-label';

export async function register() {
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    if (process.env.NEXT_PHASE === 'phase-production-build') return;
    try {
      const { getEnrichmentClient } = await import('./lib/stream-response');
      getEnrichmentClient();
    } catch (err) {
      console.error('[enrichment] could not start query-log pruning:', errorLabel(err));
    }
    // KAN-105: with RELAY_CALLER_AUTH=1, write the relay token file now, so
    // `npm run open` works before the first API request. It logs its own failures.
    try {
      const { getRelayAuth } = await import('./lib/relay-auth/state');
      getRelayAuth();
    } catch (err) {
      console.error('[relay-auth] could not create credentials at startup:', errorLabel(err));
    }
  }
}
