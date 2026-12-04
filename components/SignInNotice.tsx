// KAN-105 (spec D3): tells the operator how to sign this browser in to a
// relay running with RELAY_CALLER_AUTH=1. Renders nothing otherwise.
import React from 'react';
import type { SignInState } from '@/lib/relay-session';

export const SIGN_IN_COPY: Partial<Record<SignInState, React.ReactNode>> = {
  'signed-out': (
    <>
      Not signed in. Run <code>npm run open</code> on this computer to sign in.
    </>
  ),
  'link-invalid': (
    <>
      This sign-in link has expired or was already used. Run <code>npm run open</code> again.
    </>
  ),
  'sign-in-failed': (
    <>
      Could not complete the sign-in: the relay or the network failed. Check the relay&apos;s log, then run <code>npm run open</code> again.
    </>
  ),
};

export function SignInNotice({ state }: { state: SignInState }) {
  const copy = SIGN_IN_COPY[state];
  if (!copy) return null;
  return (
    <div role="alert" className="w-full bg-amber-900/40 border-b border-amber-700 text-amber-200 text-sm px-4 py-2">
      {copy}
    </div>
  );
}
