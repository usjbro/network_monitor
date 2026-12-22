'use client';
// KAN-331: a link that asks before leaving a dashboard with unsaved edits.
import React from 'react';
import Link from 'next/link';
import { LEAVE_MESSAGE } from './useNavigationGuard';

interface GuardedLinkProps {
  href: string;
  dirty: boolean;
  children: React.ReactNode;
  className?: string;
  confirm?: (message: string) => boolean;
}

export function GuardedLink({ href, dirty, children, className, confirm = (m) => window.confirm(m) }: GuardedLinkProps) {
  const onClick = (event: React.MouseEvent<HTMLAnchorElement>) => {
    if (dirty && !confirm(LEAVE_MESSAGE)) event.preventDefault();
  };
  return (
    <Link href={href} className={className} onClick={onClick}>
      {children}
    </Link>
  );
}
