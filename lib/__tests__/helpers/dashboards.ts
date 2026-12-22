// KAN-418: shared dashboard fixtures for the dashboard tests.
import type { Dashboard, Gadget } from '@/lib/dashboards/schema';

export const G1 = '11111111-1111-4111-8111-111111111111';
export const G2 = '22222222-2222-4222-8222-222222222222';

export function validGadget(id: string, extra: Partial<Gadget> = {}): Gadget {
  return {
    id,
    title: 'Top talkers',
    source: 'endpoints',
    query: { sort: 'bytes', limit: 10 },
    transforms: [{ op: 'top', params: { n: 10 } }],
    visualization: { type: 'bar', options: { stacked: false } },
    display: { units: 'bytes' },
    time: { kind: 'relative', lastMs: 3_600_000 },
    refresh: { kind: 'interval', everyMs: 5000 },
    links: [],
    ...extra,
  };
}

export function validDashboard(extra: Partial<Dashboard> = {}): Dashboard {
  return {
    schemaVersion: 1,
    id: '00000000-0000-4000-8000-000000000000',
    name: 'Home network',
    folder: null,
    kind: 'personal',
    revision: 0,
    createdAt: 1_700_000_000_000,
    updatedAt: 1_700_000_000_000,
    layout: {
      cols: 12,
      items: [
        { gadgetId: G1, x: 0, y: 0, w: 6, h: 4 },
        { gadgetId: G2, x: 6, y: 0, w: 6, h: 4 },
      ],
    },
    gadgets: [validGadget(G1, { links: [{ toGadget: G2, field: 'host' }] }), validGadget(G2)],
    ...extra,
  };
}
