// KAN-418: dashboards are off by default (Standing Rule 6). `DASHBOARDS=1`
// on the relay turns on /api/dashboards; anything else leaves it off.
export function dashboardsEnabled(): boolean {
  return process.env.DASHBOARDS === '1';
}
