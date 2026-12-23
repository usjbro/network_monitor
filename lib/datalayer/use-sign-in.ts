'use client';
// KAN-422 stage 6: the page's KAN-105 sign-in sync, moved unchanged. A 401
// from any API call reports signed-out; a token stored by another tab (npm
// run open) reloads a signed-out page so it picks the session up.
import { useEffect, useRef } from 'react';
import { nextSignInState, onSignInStateChange, STORAGE_KEY as RELAY_SESSION_KEY, type SignInState } from '@/lib/relay-session';
import { useDataLayer, useSlice } from './hooks';

export function useSignInSync(): SignInState {
  const layer = useDataLayer();
  const signInState = useSlice('signInState');
  // For the storage listener, which must not reload from inside a state updater.
  const signInStateRef = useRef<SignInState>('unknown');
  useEffect(() => {
    signInStateRef.current = signInState;
  }, [signInState]);

  useEffect(() => {
    const setSignInState = layer.slice('signInState').set;
    const off = onSignInStateChange((reported) => setSignInState((current) => nextSignInState(current, reported)));
    const onStorage = (event: StorageEvent) => {
      const current = signInStateRef.current;
      if (event.key === RELAY_SESSION_KEY && event.newValue && (current === 'signed-out' || current === 'link-invalid' || current === 'sign-in-failed')) {
        window.location.reload();
      }
    };
    window.addEventListener('storage', onStorage);
    return () => {
      off();
      window.removeEventListener('storage', onStorage);
    };
  }, [layer]);

  return signInState;
}
