'use client';
// KAN-331: the dashboard pages' client parts, rendered in the browser only.
// The grid positions gadgets with inline styles, which the CSP
// (style-src 'self') allows only when set from script, not in server HTML.
import dynamic from 'next/dynamic';
import { DashboardSignIn } from './DashboardSignIn';

const DashboardList = dynamic(() => import('./DashboardList').then((m) => m.DashboardList), { ssr: false });
const DashboardWorkspace = dynamic(() => import('./DashboardWorkspace').then((m) => m.DashboardWorkspace), { ssr: false });

export function DashboardListPage() {
  return (
    <>
      <DashboardSignIn />
      <DashboardList />
    </>
  );
}

export function DashboardWorkspacePage({ id }: { id: string }) {
  return (
    <>
      <DashboardSignIn />
      <DashboardWorkspace id={id} />
    </>
  );
}
