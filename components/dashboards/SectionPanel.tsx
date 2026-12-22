'use client';
// KAN-331: one section — a collapsible titled region holding its grid. On a
// narrow screen the grid becomes one column of gadgets in reading order.
import React from 'react';
import { ChevronDown, ChevronRight, MoreVertical, Plus } from 'lucide-react';
import type { Dashboard, Section } from '@/lib/dashboards/schema';
import { gadgetsInReadingOrder } from '@/lib/dashboards/layout-ops';
import { ActionMenu } from './Dialogs';
import { GadgetFrame, type GadgetAction } from './GadgetFrame';
import { SectionGrid, type EditOp } from './SectionGrid';

export type SectionAction = 'rename' | 'up' | 'down' | 'delete';
export const sectionTitle = (s: Section) => s.title || 'Untitled section';

export function SectionPanel(props: {
  dashboard: Dashboard;
  section: Section;
  index: number;
  count: number;
  mode: 'view' | 'edit';
  collapsed: boolean;
  narrow: boolean;
  width?: number;
  onToggle: () => void;
  onEdit: (op: EditOp) => void;
  announce: (text: string) => void;
  onMaximize: (gadgetId: string) => void;
  onMenu: (gadgetId: string, action: GadgetAction) => void;
  onAddGadget: () => void;
  onAction: (action: SectionAction) => void;
}) {
  const { dashboard, section, index, count, mode, collapsed, narrow } = props;
  const title = sectionTitle(section);
  return (
    <section aria-label={title} className="mb-4">
      <div className="flex items-center gap-1 border-b border-slate-800 py-1">
        <button
          type="button"
          aria-label={`${collapsed ? 'Expand' : 'Collapse'} ${title}`}
          aria-expanded={!collapsed}
          onClick={props.onToggle}
          className="min-h-6 min-w-6 p-1 text-slate-400 hover:text-slate-100"
        >
          {collapsed ? <ChevronRight size={16} /> : <ChevronDown size={16} />}
        </button>
        <h3 className="flex-1 text-sm font-medium text-slate-300">{title}</h3>
        {mode === 'edit' && (
          <>
            <button type="button" aria-label="Add gadget" onClick={props.onAddGadget} className="min-h-6 min-w-6 p-1 text-slate-400 hover:text-slate-100">
              <Plus size={16} />
            </button>
            <ActionMenu
              label={`Options for section ${title}`}
              items={[
                { label: 'Rename', onSelect: () => props.onAction('rename') },
                { label: 'Move up', disabled: index === 0, onSelect: () => props.onAction('up') },
                { label: 'Move down', disabled: index === count - 1, onSelect: () => props.onAction('down') },
                { label: 'Delete', disabled: count === 1, onSelect: () => props.onAction('delete') },
              ]}
            >
              <MoreVertical size={14} />
            </ActionMenu>
          </>
        )}
      </div>
      {!collapsed &&
        (narrow ? (
          <div className="flex flex-col gap-3 pt-3">
            {gadgetsInReadingOrder(section).map((item) => {
              const gadget = dashboard.gadgets.find((g) => g.id === item.gadgetId);
              return gadget ? (
                <div key={gadget.id} className="h-40">
                  <GadgetFrame gadget={gadget} mode="view" picked={false} onKeyDown={() => {}} onMaximize={() => props.onMaximize(gadget.id)} onMenu={() => {}} />
                </div>
              ) : null;
            })}
          </div>
        ) : (
          <SectionGrid
            dashboard={dashboard}
            section={section}
            mode={mode}
            width={props.width}
            onEdit={props.onEdit}
            announce={props.announce}
            onMaximize={props.onMaximize}
            onMenu={props.onMenu}
          />
        ))}
      {!collapsed && section.items.length === 0 && (
        <p className="py-3 text-xs text-slate-500">{mode === 'edit' ? 'No gadgets yet. Use + to add one.' : 'No gadgets in this section.'}</p>
      )}
    </section>
  );
}
