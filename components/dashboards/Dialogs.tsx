'use client';
// KAN-331: small dialogs and menus for the dashboard editor. Text only; no
// markup from configuration is ever rendered as HTML.
import React, { useEffect, useId, useRef, useState } from 'react';

interface DialogProps {
  title: string;
  onClose: () => void;
  children: React.ReactNode;
}

export function Dialog({ title, onClose, children }: DialogProps) {
  const titleId = useId();
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    ref.current?.querySelector<HTMLElement>('input, select, button')?.focus();
  }, []);
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="w-full max-w-sm rounded border border-slate-700 bg-slate-900 p-4 text-slate-200 shadow-xl"
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            e.stopPropagation();
            onClose();
          }
        }}
      >
        <h2 id={titleId} className="mb-3 text-sm font-semibold">
          {title}
        </h2>
        {children}
      </div>
    </div>
  );
}

const BUTTON = 'min-h-6 rounded px-3 py-1 text-sm';
export const PRIMARY = `${BUTTON} bg-sky-600 text-white hover:bg-sky-500`;
export const SECONDARY = `${BUTTON} border border-slate-600 text-slate-200 hover:bg-slate-800`;

export function ConfirmDialog({ title, message, confirmLabel, onConfirm, onCancel }: {
  title: string;
  message: string;
  confirmLabel: string;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <Dialog title={title} onClose={onCancel}>
      <p className="mb-4 text-sm">{message}</p>
      <div className="flex justify-end gap-2">
        <button type="button" className={SECONDARY} onClick={onCancel}>
          Cancel
        </button>
        <button type="button" className={PRIMARY} onClick={onConfirm}>
          {confirmLabel}
        </button>
      </div>
    </Dialog>
  );
}

export function TextDialog({ title, label, initial, maxLength, required = false, onSubmit, onCancel }: {
  title: string;
  label: string;
  initial: string;
  maxLength: number;
  required?: boolean;
  onSubmit: (value: string) => void;
  onCancel: () => void;
}) {
  const [value, setValue] = useState(initial);
  const inputId = useId();
  const blocked = required && value.trim() === '';
  return (
    <Dialog title={title} onClose={onCancel}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!blocked) onSubmit(value);
        }}
      >
        <label htmlFor={inputId} className="mb-1 block text-xs text-slate-400">
          {label}
        </label>
        <input
          id={inputId}
          value={value}
          maxLength={maxLength}
          onChange={(e) => setValue(e.target.value)}
          className="mb-4 w-full rounded border border-slate-600 bg-slate-950 px-2 py-1 text-sm"
        />
        <div className="flex justify-end gap-2">
          <button type="button" className={SECONDARY} onClick={onCancel}>
            Cancel
          </button>
          <button type="submit" className={PRIMARY} disabled={blocked}>
            Save
          </button>
        </div>
      </form>
    </Dialog>
  );
}

export function ChoiceDialog({ title, label, options, initial, submitLabel, onSubmit, onCancel }: {
  title: string;
  label: string;
  options: readonly { value: string; label: string }[];
  initial: string;
  submitLabel: string;
  onSubmit: (value: string) => void;
  onCancel: () => void;
}) {
  const [value, setValue] = useState(initial);
  const selectId = useId();
  return (
    <Dialog title={title} onClose={onCancel}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          onSubmit(value);
        }}
      >
        <label htmlFor={selectId} className="mb-1 block text-xs text-slate-400">
          {label}
        </label>
        <select
          id={selectId}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          className="mb-4 w-full rounded border border-slate-600 bg-slate-950 px-2 py-1 text-sm"
        >
          {options.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
        <div className="flex justify-end gap-2">
          <button type="button" className={SECONDARY} onClick={onCancel}>
            Cancel
          </button>
          <button type="submit" className={PRIMARY}>
            {submitLabel}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

export interface MenuItem {
  label: string;
  disabled?: boolean;
  onSelect: () => void;
}

/** A button that opens a short list of actions. */
export function ActionMenu({ label, items, children }: { label: string; items: MenuItem[]; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="relative">
      <button
        type="button"
        aria-label={label}
        aria-haspopup="menu"
        aria-expanded={open}
        className="min-h-6 min-w-6 p-1 text-slate-400 hover:text-slate-100"
        onClick={() => setOpen((o) => !o)}
        onKeyDown={(e) => {
          if (e.key === 'Escape') setOpen(false);
        }}
      >
        {children}
      </button>
      {open && (
        <ul role="menu" className="absolute right-0 z-30 mt-1 w-40 rounded border border-slate-700 bg-slate-950 py-1 text-sm shadow-lg">
          {items.map((item) => (
            <li key={item.label} role="none">
              <button
                type="button"
                role="menuitem"
                disabled={item.disabled}
                className="block w-full px-3 py-1.5 text-left hover:bg-slate-800 disabled:cursor-not-allowed disabled:text-slate-600"
                onClick={() => {
                  setOpen(false);
                  item.onSelect();
                }}
              >
                {item.label}
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
