import type { KeyboardEvent, SyntheticEvent } from 'react';

// Keyboard helpers for the composite widgets that can't be native buttons
// (KAN-38): the packet list and the hex dump. Each container takes one
// delegated onKeyDown, keeps a single Tab stop, and leaves keys with a
// modifier held (browser and OS shortcuts) alone.

function hasModifier(event: KeyboardEvent): boolean {
  return event.altKey || event.ctrlKey || event.metaKey || event.shiftKey;
}

/** True for a fresh Enter or Space press: not auto-repeat, no modifier. */
export function isActivationKey(event: KeyboardEvent): boolean {
  return (event.key === 'Enter' || event.key === ' ') && !event.repeat && !hasModifier(event);
}

/**
 * Moves focus between the items matching `itemSelector` inside the
 * container that owns the handler: `prev`/`next` keys step by one (stopping
 * at the ends), Home and End jump. Returns true when the key was handled.
 */
export function moveRovingFocus(
  event: KeyboardEvent<HTMLElement>,
  itemSelector: string,
  keys: { prev: string; next: string },
): boolean {
  if (hasModifier(event)) return false;
  const items = Array.from(event.currentTarget.querySelectorAll<HTMLElement>(itemSelector));
  // From the container itself (focused by a click between items), step
  // from the item holding the Tab stop rather than from before the first.
  const under = items.findIndex((item) => item.contains(event.target as Node));
  const at = under >= 0 ? under : items.findIndex((item) => item.tabIndex === 0);
  let next: number;
  if (event.key === keys.prev) next = Math.max(0, at - 1);
  else if (event.key === keys.next) next = Math.min(items.length - 1, at + 1);
  else if (event.key === 'Home') next = 0;
  else if (event.key === 'End') next = items.length - 1;
  else return false;
  event.preventDefault();
  items[next]?.focus();
  return true;
}

/** The `data-*` value of the item under `event.target`, if any. */
export function itemData(event: SyntheticEvent, itemSelector: string, key: string): string | undefined {
  return (event.target as HTMLElement).closest<HTMLElement>(itemSelector)?.dataset[key];
}
