// KAN-331: the dashboard list. Off (404) unless DASHBOARDS=1.
import { notFound } from 'next/navigation';
import { dashboardsEnabled } from '@/lib/dashboards/flag';
import { DashboardListPage } from '@/components/dashboards/ClientPages';

export default function DashboardsPage() {
  if (!dashboardsEnabled()) notFound();
  return <DashboardListPage />;
}
