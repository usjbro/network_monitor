// KAN-331: one dashboard. Off (404) unless DASHBOARDS=1; an id that isn't a
// UUID is a 404 too.
import { notFound } from 'next/navigation';
import { dashboardsEnabled } from '@/lib/dashboards/flag';
import { UUID_RE } from '@/lib/dashboards/schema';
import { DashboardWorkspacePage } from '@/components/dashboards/ClientPages';

export default async function DashboardPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!dashboardsEnabled() || !UUID_RE.test(id)) notFound();
  return <DashboardWorkspacePage id={id} />;
}
