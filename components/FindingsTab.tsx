'use client';
// KAN-422 stage 5: the Findings tab (Expert Info, JAM-12). Reads the
// findings from the data layer; a finding's link switches tabs, which is
// the page's business, so it goes back through onNavigate.
import type { ThemeConfig } from '@/lib/types';
import { useSlice } from '@/lib/datalayer/hooks';
import { FindingsPanel, type FindingNavigateTarget } from './FindingsPanel';

export function FindingsTab({ theme, onNavigate }: { theme: ThemeConfig; onNavigate: (target: FindingNavigateTarget) => void }) {
  const findings = useSlice('findings');
  return <FindingsPanel findings={findings} theme={theme} onNavigate={onNavigate} />;
}
