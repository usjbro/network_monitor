'use client';
// KAN-331 (KAN-446 #8): ask before in-app navigation drops unsaved edits.
//
// Next's App Router has no API to block navigation, so this covers the two
// in-app ways out of a dashboard page: browser back/forward (a guard history
// entry pushed while dirty; a popstate re-pushes it unless the user confirms)
// and links (confirmLeave, used by GuardedLink). Reload and close are
// useDashboardDraft's beforeunload.
import { useCallback, useEffect, useRef } from 'react';

export const LEAVE_MESSAGE = 'Discard unsaved changes?';

type Confirm = (message: string) => boolean;
const browserConfirm: Confirm = (message) => window.confirm(message);

export function useNavigationGuard(dirty: boolean, confirm: Confirm = browserConfirm): { confirmLeave: () => boolean } {
  const dirtyRef = useRef(dirty);
  const confirmRef = useRef(confirm);
  useEffect(() => {
    dirtyRef.current = dirty;
    confirmRef.current = confirm;
  });

  useEffect(() => {
    const onGuardEntry = (window.history.state as { guard?: boolean } | null)?.guard === true;
    if (!dirty) {
      // Saved or discarded while the guard entry is current: step back off it,
      // so Back afterwards leaves at once instead of landing on a dead entry.
      if (onGuardEntry) window.history.back();
      return;
    }
    let leaving = false;
    if (!onGuardEntry) window.history.pushState({ guard: true }, '');
    const onPop = () => {
      if (leaving || !dirtyRef.current) return;
      if (confirmRef.current(LEAVE_MESSAGE)) {
        leaving = true;
        window.history.back(); // past the page's own entry, where the user was going
      } else {
        window.history.pushState({ guard: true }, ''); // stay
      }
    };
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, [dirty]);

  const confirmLeave = useCallback(() => !dirtyRef.current || confirmRef.current(LEAVE_MESSAGE), []);
  return { confirmLeave };
}
