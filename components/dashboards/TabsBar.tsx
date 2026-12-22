'use client';
// KAN-331: the dashboard's tabs (ARIA tabs pattern). Edit mode adds a tab
// menu (rename, move, delete) and an add-tab button.
import React, { useRef } from 'react';
import { MoreVertical, Plus } from 'lucide-react';
import type { Tab } from '@/lib/dashboards/schema';
import { ActionMenu } from './Dialogs';

export type TabAction = 'rename' | 'left' | 'right' | 'delete';
export const tabTitle = (t: Tab) => t.title || 'Untitled tab';

export function TabsBar({ tabs, activeId, mode, onSelect, onAdd, onAction }: {
  tabs: Tab[];
  activeId: string;
  mode: 'view' | 'edit';
  onSelect: (id: string) => void;
  onAdd: () => void;
  onAction: (id: string, action: TabAction) => void;
}) {
  const refs = useRef(new Map<string, HTMLButtonElement>());
  const onKey = (index: number) => (e: React.KeyboardEvent) => {
    const to = e.key === 'ArrowRight' ? index + 1 : e.key === 'ArrowLeft' ? index - 1 : e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : -1;
    if (to < 0 || to >= tabs.length) return;
    e.preventDefault();
    onSelect(tabs[to].id);
    refs.current.get(tabs[to].id)?.focus();
  };
  return (
    <div className="flex items-center gap-1 border-b border-slate-700">
      <div role="tablist" aria-label="Dashboard tabs" className="flex flex-wrap items-center gap-1">
        {tabs.map((t, i) => {
          const selected = t.id === activeId;
          return (
            <div key={t.id} className={`flex items-center ${selected ? 'border-b-2 border-sky-400' : ''}`}>
              <button
                ref={(el) => {
                  if (el) refs.current.set(t.id, el);
                  else refs.current.delete(t.id);
                }}
                type="button"
                role="tab"
                aria-selected={selected}
                tabIndex={selected ? 0 : -1}
                onClick={() => onSelect(t.id)}
                onKeyDown={onKey(i)}
                className={`min-h-6 px-3 py-1.5 text-sm ${selected ? 'text-slate-100' : 'text-slate-400 hover:text-slate-200'}`}
              >
                {tabTitle(t)}
              </button>
              {mode === 'edit' && (
                <ActionMenu
                  label={`Options for tab ${tabTitle(t)}`}
                  items={[
                    { label: 'Rename', onSelect: () => onAction(t.id, 'rename') },
                    { label: 'Move left', disabled: i === 0, onSelect: () => onAction(t.id, 'left') },
                    { label: 'Move right', disabled: i === tabs.length - 1, onSelect: () => onAction(t.id, 'right') },
                    { label: 'Delete', disabled: tabs.length === 1, onSelect: () => onAction(t.id, 'delete') },
                  ]}
                >
                  <MoreVertical size={14} />
                </ActionMenu>
              )}
            </div>
          );
        })}
      </div>
      {mode === 'edit' && (
        <button type="button" aria-label="Add tab" onClick={onAdd} className="min-h-6 min-w-6 p-1 text-slate-400 hover:text-slate-100">
          <Plus size={16} />
        </button>
      )}
    </div>
  );
}
