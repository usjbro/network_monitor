// KAN-331: the visualization registry the add-gadget form offers, and that
// KAN-431 will extend. Names must match the catalog; ids are stored in
// dashboards, so they must pass the schema's identifier rule.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { VISUALIZATIONS, visualizationName } from '@/lib/dashboards/visualizations';
import { validateDashboard } from '@/lib/dashboards/schema';
import { validDashboard } from './helpers/dashboards';

function catalogNames(): string[] {
  const text = readFileSync(join(process.cwd(), 'docs/dashboard-catalog.md'), 'utf8');
  const section = text.slice(text.indexOf('## 1. Visualization types'), text.indexOf('## 2. Gadget categories'));
  return section
    .split('\n')
    .map((line) => /^\| (\d+) \| ([^|]+?) \|/.exec(line))
    .filter((m): m is RegExpExecArray => m !== null)
    .map((m) => m[2]);
}

describe('VISUALIZATIONS', () => {
  it('has 60 entries, ids unique, every id passes the schema identifier rule, names match the catalog', () => {
    expect(VISUALIZATIONS).toHaveLength(60);
    expect(new Set(VISUALIZATIONS.map((v) => v.id)).size).toBe(60);
    expect(VISUALIZATIONS.map((v) => v.name)).toEqual(catalogNames());
    for (const v of VISUALIZATIONS) {
      const d = validDashboard();
      d.gadgets[0].visualization = { type: v.id, options: {} };
      expect(validateDashboard(d).ok, v.id).toBe(true);
    }
  });

  it('visualizationName gives the display name, or the id itself when unknown', () => {
    expect(visualizationName('line-chart')).toBe('Line chart');
    expect(visualizationName('box-and-whisker-plot')).toBe('Box-and-whisker plot');
    expect(visualizationName('not-a-type')).toBe('not-a-type');
  });
});
