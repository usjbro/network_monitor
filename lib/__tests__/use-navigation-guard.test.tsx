// @vitest-environment jsdom
// KAN-331 (KAN-446 #8): asking before in-app navigation drops unsaved edits.
// Reload and close are useDashboardDraft's beforeunload; this covers browser
// back/forward and links on the page.
import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, renderHook, screen } from '@testing-library/react';
import { useNavigationGuard, LEAVE_MESSAGE } from '@/components/dashboards/useNavigationGuard';
import { GuardedLink } from '@/components/dashboards/GuardedLink';

vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: React.AnchorHTMLAttributes<HTMLAnchorElement> & { href: string }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));

function popstate() {
  act(() => {
    window.dispatchEvent(new PopStateEvent('popstate', { state: null }));
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  window.history.replaceState(null, ''); // no guard entry carried into the next test
});

describe('useNavigationGuard', () => {
  it('clean: popstate does not ask', () => {
    const confirm = vi.fn(() => true);
    renderHook(() => useNavigationGuard(false, confirm));
    popstate();
    expect(confirm).not.toHaveBeenCalled();
  });

  it('dirty: popstate asks; cancel stays (pushState called again)', () => {
    const push = vi.spyOn(window.history, 'pushState');
    const confirm = vi.fn(() => false);
    renderHook(() => useNavigationGuard(true, confirm));
    expect(push).toHaveBeenCalledTimes(1); // the guard entry
    popstate();
    expect(confirm).toHaveBeenCalledWith(LEAVE_MESSAGE);
    expect(push).toHaveBeenCalledTimes(2); // pushed back: still on the page
  });

  it('dirty: popstate confirm navigates back', () => {
    const back = vi.spyOn(window.history, 'back').mockImplementation(() => {});
    const confirm = vi.fn(() => true);
    renderHook(() => useNavigationGuard(true, confirm));
    popstate();
    expect(back).toHaveBeenCalledTimes(1);
    popstate(); // the back() itself arrives as a popstate: no second prompt
    expect(confirm).toHaveBeenCalledTimes(1);
  });

  it('becoming clean stops the prompts', () => {
    const confirm = vi.fn(() => false);
    const { rerender } = renderHook(({ dirty }) => useNavigationGuard(dirty, confirm), { initialProps: { dirty: true } });
    rerender({ dirty: false });
    popstate();
    expect(confirm).not.toHaveBeenCalled();
  });

  it('after a save or discard, steps back off the guard entry and never stacks a second one', () => {
    window.history.replaceState(null, '');
    const push = vi.spyOn(window.history, 'pushState');
    const back = vi.spyOn(window.history, 'back').mockImplementation(() => {});
    const { rerender } = renderHook(({ dirty }) => useNavigationGuard(dirty, vi.fn(() => false)), { initialProps: { dirty: true } });
    expect(push).toHaveBeenCalledTimes(1);
    rerender({ dirty: false }); // saved: the guard entry is still current
    expect(back).toHaveBeenCalledTimes(1);
    rerender({ dirty: true }); // edited again before back() landed: no second entry
    expect(push).toHaveBeenCalledTimes(1);
  });

  it("the hook's own step back, landing after a new edit, doesn't ask and re-arms the guard", () => {
    window.history.replaceState(null, '');
    const push = vi.spyOn(window.history, 'pushState');
    vi.spyOn(window.history, 'back').mockImplementation(() => {});
    const confirm = vi.fn(() => true);
    const { rerender } = renderHook(({ dirty }) => useNavigationGuard(dirty, confirm), { initialProps: { dirty: true } });
    rerender({ dirty: false }); // undo: back() queued
    rerender({ dirty: true }); // a new edit before it lands
    act(() => {
      window.history.replaceState(null, ''); // where the queued back() lands
      window.dispatchEvent(new PopStateEvent('popstate', { state: null }));
    });
    expect(confirm).not.toHaveBeenCalled();
    expect(push).toHaveBeenCalledTimes(2); // the guard entry again
    expect((window.history.state as { guard?: boolean } | null)?.guard).toBe(true);
  });

  it('confirmLeave asks only while dirty', () => {
    const confirm = vi.fn(() => false);
    const { result, rerender } = renderHook(({ dirty }) => useNavigationGuard(dirty, confirm), { initialProps: { dirty: false } });
    expect(result.current.confirmLeave()).toBe(true);
    rerender({ dirty: true });
    expect(result.current.confirmLeave()).toBe(false);
    expect(confirm).toHaveBeenCalledWith(LEAVE_MESSAGE);
  });
});

describe('GuardedLink', () => {
  it('while dirty asks; cancel prevents navigation', () => {
    const confirm = vi.fn(() => false);
    render(<GuardedLink href="/dashboards" dirty confirm={confirm}>Dashboards</GuardedLink>);
    const click = new MouseEvent('click', { bubbles: true, cancelable: true });
    fireEvent(screen.getByRole('link', { name: 'Dashboards' }), click);
    expect(confirm).toHaveBeenCalledWith(LEAVE_MESSAGE);
    expect(click.defaultPrevented).toBe(true);
  });

  it('while dirty, confirm lets the click through', () => {
    const confirm = vi.fn(() => true);
    render(<GuardedLink href="/dashboards" dirty confirm={confirm}>Dashboards</GuardedLink>);
    const click = new MouseEvent('click', { bubbles: true, cancelable: true });
    fireEvent(screen.getByRole('link', { name: 'Dashboards' }), click);
    expect(click.defaultPrevented).toBe(false);
  });

  it('clean does not ask', () => {
    const confirm = vi.fn(() => false);
    render(<GuardedLink href="/dashboards" dirty={false} confirm={confirm}>Dashboards</GuardedLink>);
    fireEvent.click(screen.getByRole('link', { name: 'Dashboards' }));
    expect(confirm).not.toHaveBeenCalled();
  });
});
