'use client';
// KAN-331: add a gadget — a title and a visualization type. The rest of a
// gadget's configuration is KAN-421.
import React, { useId, useState } from 'react';
import { LIMITS } from '@/lib/dashboards/schema';
import { VISUALIZATIONS } from '@/lib/dashboards/visualizations';
import { Dialog, PRIMARY, SECONDARY } from './Dialogs';

export function AddGadgetForm({ onSubmit, onCancel }: {
  onSubmit: (input: { title: string; visualization: string }) => void;
  onCancel: () => void;
}) {
  const [title, setTitle] = useState('');
  const [visualization, setVisualization] = useState(VISUALIZATIONS[0].id);
  const titleId = useId();
  const typeId = useId();
  const blocked = title.trim() === '';
  return (
    <Dialog title="Add gadget" onClose={onCancel}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!blocked) onSubmit({ title: title.trim(), visualization });
        }}
      >
        <label htmlFor={titleId} className="mb-1 block text-xs text-slate-400">
          Title
        </label>
        <input
          id={titleId}
          value={title}
          maxLength={LIMITS.maxText}
          onChange={(e) => setTitle(e.target.value)}
          className="mb-3 w-full rounded border border-slate-600 bg-slate-950 px-2 py-1 text-sm"
        />
        <label htmlFor={typeId} className="mb-1 block text-xs text-slate-400">
          Visualization
        </label>
        <select
          id={typeId}
          value={visualization}
          onChange={(e) => setVisualization(e.target.value)}
          className="mb-4 w-full rounded border border-slate-600 bg-slate-950 px-2 py-1 text-sm"
        >
          {VISUALIZATIONS.map((v) => (
            <option key={v.id} value={v.id}>
              {v.name}
            </option>
          ))}
        </select>
        <div className="flex justify-end gap-2">
          <button type="button" className={SECONDARY} onClick={onCancel}>
            Cancel
          </button>
          <button type="submit" className={PRIMARY} disabled={blocked}>
            Add
          </button>
        </div>
      </form>
    </Dialog>
  );
}
