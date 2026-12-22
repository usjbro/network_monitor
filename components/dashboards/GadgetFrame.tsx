'use client';
// KAN-331: one gadget on the grid. Until KAN-421 draws data it shows a
// placeholder: title, visualization type, and a note. Titles are text.
import React from 'react';
import { Maximize2, GripVertical, MoreVertical } from 'lucide-react';
import type { Gadget } from '@/lib/dashboards/schema';
import { visualizationName } from '@/lib/dashboards/visualizations';

export type GadgetAction = 'rename' | 'type' | 'duplicate' | 'move' | 'remove';

const ACTIONS: { action: GadgetAction; label: string }[] = [
  { action: 'rename', label: 'Rename' },
  { action: 'type', label: 'Change type' },
  { action: 'duplicate', label: 'Duplicate' },
  { action: 'move', label: 'Move to section…' },
  { action: 'remove', label: 'Remove' },
];

interface GadgetFrameProps {
  gadget: Gadget;
  mode: 'view' | 'edit';
  picked: boolean;
  onKeyDown: (event: React.KeyboardEvent<HTMLDivElement>) => void;
  onMaximize: () => void;
  onMenu: (action: GadgetAction) => void;
}

export function GadgetFrame({ gadget, mode, picked, onKeyDown, onMaximize, onMenu }: GadgetFrameProps) {
  const type = visualizationName(gadget.visualization.type);
  const [menuOpen, setMenuOpen] = React.useState(false);
  return (
    <div
      role="group"
      aria-label={`${gadget.title}, ${type}`}
      aria-roledescription="gadget"
      tabIndex={0}
      data-gadget-id={gadget.id}
      onKeyDown={onKeyDown}
      className={`h-full flex flex-col rounded border bg-slate-900 text-slate-200 outline-none focus-visible:ring-2 focus-visible:ring-sky-400 ${
        picked ? 'border-sky-400 ring-2 ring-sky-400' : 'border-slate-700'
      }`}
    >
      <div className="flex items-center gap-1 border-b border-slate-700 px-2 py-1">
        {mode === 'edit' && (
          <span className="gadget-drag-handle cursor-move text-slate-500" aria-hidden="true">
            <GripVertical size={16} />
          </span>
        )}
        <span className="flex-1 truncate text-sm font-medium">{gadget.title}</span>
        {mode === 'view' && (
          <button type="button" className="min-h-6 min-w-6 p-1 text-slate-400 hover:text-slate-100" aria-label={`Maximize ${gadget.title}`} onClick={onMaximize}>
            <Maximize2 size={14} />
          </button>
        )}
        {mode === 'edit' && (
          <div className="relative">
            <button
              type="button"
              className="min-h-6 min-w-6 p-1 text-slate-400 hover:text-slate-100"
              aria-label={`Options for ${gadget.title}`}
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen((o) => !o)}
              onMouseDown={(e) => e.stopPropagation()}
            >
              <MoreVertical size={14} />
            </button>
            {menuOpen && (
              <ul role="menu" className="absolute right-0 z-20 mt-1 w-44 rounded border border-slate-700 bg-slate-950 py-1 text-sm shadow-lg">
                {ACTIONS.map(({ action, label }) => (
                  <li key={action} role="none">
                    <button
                      type="button"
                      role="menuitem"
                      className="block w-full px-3 py-1.5 text-left hover:bg-slate-800"
                      onMouseDown={(e) => e.stopPropagation()}
                      onClick={() => {
                        setMenuOpen(false);
                        onMenu(action);
                      }}
                    >
                      {label}
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>
      <div className="flex flex-1 flex-col items-center justify-center gap-1 p-2 text-center">
        <span className="text-xs uppercase tracking-wide text-slate-400">{type}</span>
        <span className="text-xs text-slate-500">No data source yet — KAN-421</span>
      </div>
    </div>
  );
}
