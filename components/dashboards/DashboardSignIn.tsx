'use client';
// KAN-331: the dashboard pages don't run the sign-in exchange (sign-in links
// land on /); they show the existing notice when an API call says this tab
// isn't signed in, with a way back to the main page.
import { useEffect, useState } from 'react';
import Link from 'next/link';
import { initialSignInState, nextSignInState, onSignInStateChange, type SignInState } from '@/lib/relay-session';
import { SIGN_IN_COPY, SignInNotice } from '@/components/SignInNotice';

export function DashboardSignIn({ initial }: { initial?: SignInState }) {
  const [state, setState] = useState<SignInState>(() => initial ?? initialSignInState());
  useEffect(() => onSignInStateChange((reported) => setState((current) => nextSignInState(current, reported))), []);
  if (!SIGN_IN_COPY[state]) return null;
  return (
    <div>
      <SignInNotice state={state} />
      <p className="bg-amber-950/40 px-4 py-1 text-sm">
        <Link href="/" className="text-sky-400 underline">
          Open Network Monitor
        </Link>
      </p>
    </div>
  );
}
