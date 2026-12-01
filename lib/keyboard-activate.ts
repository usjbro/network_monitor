import type { KeyboardEvent } from 'react';

/**
 * A keydown handler that runs `activate` on Enter or Space, the keys a
 * native button responds to. Keys pressed on a focusable child (a nested
 * button, say) are left to that child (KAN-38).
 */
export function onActivateKey(activate: () => void) {
  return (event: KeyboardEvent<HTMLElement>) => {
    if (event.target !== event.currentTarget) return;
    if (event.key !== 'Enter' && event.key !== ' ') return;
    event.preventDefault();
    activate();
  };
}
