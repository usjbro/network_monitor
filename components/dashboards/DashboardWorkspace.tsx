'use client';
// KAN-331: one dashboard's page — tabs of collapsible sections, each a grid of
// gadgets. View mode is the default; edit mode adds, removes, arranges and
// configures, and nothing is kept until Save (KAN-418's draft). Leaving with
// unsaved edits asks first. Below 768 px it is one column, view only.
import { useCallback, useState, useSyncExternalStore } from 'react';
import Link from 'next/link';
import { Maximize, Minimize2 } from 'lucide-react';
import type { Dashboard } from '@/lib/dashboards/schema';
import { LIMITS } from '@/lib/dashboards/schema';
import { VISUALIZATIONS, visualizationName } from '@/lib/dashboards/visualizations';
import {
  addGadget,
  addSection,
  addTab,
  deleteSection,
  deleteTab,
  duplicateGadget,
  moveSection,
  moveTab,
  moveToSection,
  removeGadget,
  renameSection,
  renameTab,
  setCollapsed,
  updateGadget,
} from '@/lib/dashboards/layout-ops';
import { useDashboardDraft, type ReadOnly } from './useDashboardDraft';
import { useNavigationGuard } from './useNavigationGuard';
import { GuardedLink } from './GuardedLink';
import { Announcer, useAnnouncer } from './Announcer';
import { AddGadgetForm } from './AddGadgetForm';
import { ChoiceDialog, ConfirmDialog, Dialog, PRIMARY, SECONDARY, TextDialog } from './Dialogs';
import { TabsBar, tabTitle, type TabAction } from './TabsBar';
import { SectionPanel, sectionTitle, type SectionAction } from './SectionPanel';
import type { GadgetAction } from './GadgetFrame';
import type { EditOp } from './SectionGrid';

type Fetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const NARROW_QUERY = '(max-width: 767px)';
const uuid = () => crypto.randomUUID();

function useNarrow(): boolean {
  return useSyncExternalStore(
    (onChange) => {
      const mq = window.matchMedia(NARROW_QUERY);
      mq.addEventListener('change', onChange);
      return () => mq.removeEventListener('change', onChange);
    },
    () => window.matchMedia(NARROW_QUERY).matches,
    () => false,
  );
}

const READ_ONLY_TEXT: Record<string, string> = {
  future_version: 'This dashboard was saved by a newer version of Network Monitor, so it opens read-only here.',
  migration_failed: "This dashboard couldn't be upgraded to this version's format, so it opens read-only.",
  corrupt: "This dashboard's file is damaged and can't be opened.",
};

const SAVE_TEXT: Record<string, string> = {
  revision: 'Changed elsewhere — reload to see it; your edits stay until you leave',
  network: 'Not saved — try again',
};

type Pending =
  | { kind: 'add-gadget'; sectionId: string }
  | { kind: 'confirm'; title: string; message: string; confirmLabel: string; run: () => void }
  | { kind: 'text'; title: string; label: string; initial: string; required: boolean; run: (value: string) => void }
  | { kind: 'choice'; title: string; label: string; options: { value: string; label: string }[]; initial: string; submitLabel: string; run: (value: string) => void }
  | { kind: 'leave-edit' };

function BackToList() {
  return (
    <Link href="/dashboards" className="text-sm text-sky-400 underline">
      All dashboards
    </Link>
  );
}

function Unavailable({ readOnly }: { readOnly: ReadOnly }) {
  return (
    <div className="space-y-2 p-6 text-slate-200">
      <h1 className="text-lg font-semibold">Dashboard can&apos;t be edited</h1>
      <p className="text-sm">{READ_ONLY_TEXT[readOnly.reason] ?? `This dashboard opens read-only (${readOnly.reason}).`}</p>
      {readOnly.detail && <p className="font-mono text-xs text-slate-400">{readOnly.detail}</p>}
      <BackToList />
    </div>
  );
}

export function DashboardWorkspace({ id, fetcher, width }: { id: string; fetcher?: Fetcher; width?: number }) {
  const draft = useDashboardDraft(id, fetcher ? { fetcher } : {});
  const narrow = useNarrow();
  const { message, announce } = useAnnouncer();
  const [requestedMode, setMode] = useState<'view' | 'edit'>('view');
  const [activeTab, setActiveTab] = useState<string | null>(null);
  const [viewCollapsed, setViewCollapsed] = useState<Record<string, boolean>>({});
  const [pending, setPending] = useState<Pending | null>(null);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);
  const [maximized, setMaximized] = useState<string | null>(null);
  // Bumped by Discard. With the saved revision and the mode it keys each
  // section's grid, so a keyboard pick-up never outlives a Save, a Discard or
  // a mode switch (its Escape would put back a layout from before them).
  const [discards, setDiscards] = useState(0);
  const dirty = draft.state?.dirty === true;
  useNavigationGuard(dirty);

  const edit = draft.edit;
  const onEdit = useCallback((op: EditOp) => edit(op), [edit]);

  const save = useCallback(async () => {
    const outcome = await draft.save();
    if (outcome.ok) setSaveMessage(null);
    else setSaveMessage(SAVE_TEXT[outcome.reason] ?? `Not saved: ${outcome.reason}`);
    return outcome.ok;
  }, [draft]);

  if (draft.readOnly) return <Unavailable readOnly={draft.readOnly} />;
  if (draft.error) {
    return (
      <div className="space-y-2 p-6 text-slate-200">
        <p className="text-lg font-semibold">{draft.error === 'not_found' ? 'Dashboard not found' : `Couldn't load the dashboard: ${draft.error}`}</p>
        <BackToList />
      </div>
    );
  }
  if (!draft.state) return <p className="p-6 text-sm text-slate-400">Loading…</p>;

  const d: Dashboard = draft.state.draft;
  const savedRevision = draft.state.saved.revision;
  const mode: 'view' | 'edit' = narrow ? 'view' : requestedMode;
  const tab = d.layout.tabs.find((t) => t.id === activeTab) ?? d.layout.tabs[0];
  const gadgetsIn = (sectionIds: string[]) =>
    d.layout.tabs.flatMap((t) => t.sections).filter((s) => sectionIds.includes(s.id)).reduce((n, s) => n + s.items.length, 0);

  const isCollapsed = (sectionId: string, saved: boolean) => (mode === 'edit' ? saved : viewCollapsed[sectionId] ?? saved);

  const leaveEdit = () => {
    if (dirty) setPending({ kind: 'leave-edit' });
    else setMode('view');
  };

  const onTabAction = (tabId: string, action: TabAction) => {
    const t = d.layout.tabs.find((x) => x.id === tabId)!;
    if (action === 'rename') {
      setPending({ kind: 'text', title: 'Rename tab', label: 'Tab name', initial: t.title, required: false, run: (v) => onEdit((x) => renameTab(x, tabId, v)) });
    } else if (action === 'left' || action === 'right') {
      const delta = action === 'left' ? -1 : 1;
      const position = d.layout.tabs.findIndex((x) => x.id === tabId) + delta + 1;
      onEdit((x) => moveTab(x, tabId, delta));
      announce(`Tab ${tabTitle(t)} moved to position ${position}`);
    } else {
      const n = gadgetsIn(t.sections.map((s) => s.id));
      const run = () => onEdit((x) => deleteTab(x, tabId));
      if (n === 0) run();
      else setPending({ kind: 'confirm', title: 'Delete tab', message: `Delete ${tabTitle(t)} and its ${n} gadget${n === 1 ? '' : 's'}?`, confirmLabel: 'Delete', run });
    }
  };

  const onSectionAction = (sectionId: string, action: SectionAction) => {
    const s = tab.sections.find((x) => x.id === sectionId)!;
    if (action === 'rename') {
      setPending({ kind: 'text', title: 'Rename section', label: 'Section name', initial: s.title, required: false, run: (v) => onEdit((x) => renameSection(x, sectionId, v)) });
    } else if (action === 'up' || action === 'down') {
      const delta = action === 'up' ? -1 : 1;
      const position = tab.sections.findIndex((x) => x.id === sectionId) + delta + 1;
      onEdit((x) => moveSection(x, sectionId, delta));
      announce(`Section ${sectionTitle(s)} moved to position ${position}`);
    } else {
      const n = s.items.length;
      const run = () => onEdit((x) => deleteSection(x, sectionId));
      if (n === 0) run();
      else setPending({ kind: 'confirm', title: 'Delete section', message: `Delete ${sectionTitle(s)} and its ${n} gadget${n === 1 ? '' : 's'}?`, confirmLabel: 'Delete', run });
    }
  };

  const onGadgetMenu = (gadgetId: string, action: GadgetAction) => {
    const g = d.gadgets.find((x) => x.id === gadgetId);
    if (!g) return;
    if (action === 'rename') {
      setPending({ kind: 'text', title: 'Rename gadget', label: 'Title', initial: g.title, required: true, run: (v) => onEdit((x) => updateGadget(x, gadgetId, { title: v.trim() })) });
    } else if (action === 'type') {
      setPending({
        kind: 'choice',
        title: 'Change type',
        label: 'Visualization',
        options: VISUALIZATIONS.map((v) => ({ value: v.id, label: v.name })),
        initial: g.visualization.type,
        submitLabel: 'Change',
        run: (v) => onEdit((x) => updateGadget(x, gadgetId, { visualization: v })),
      });
    } else if (action === 'duplicate') {
      onEdit((x) => duplicateGadget(x, gadgetId, uuid));
    } else if (action === 'move') {
      const options = d.layout.tabs.flatMap((t) =>
        t.sections.filter((s) => !s.items.some((i) => i.gadgetId === gadgetId)).map((s) => ({ value: s.id, label: `${tabTitle(t)} / ${sectionTitle(s)}` })),
      );
      if (options.length === 0) {
        announce('There is no other section to move it to');
        return;
      }
      setPending({
        kind: 'choice',
        title: 'Move to section',
        label: 'Section',
        options,
        initial: options[0].value,
        submitLabel: 'Move',
        run: (v) => {
          onEdit((x) => moveToSection(x, gadgetId, v));
          announce(`${g.title} moved to section ${options.find((o) => o.value === v)?.label ?? ''}`);
        },
      });
    } else {
      setPending({ kind: 'confirm', title: 'Remove gadget', message: `Remove ${g.title}?`, confirmLabel: 'Remove', run: () => onEdit((x) => removeGadget(x, gadgetId)) });
    }
  };

  const toggleSection = (sectionId: string, saved: boolean) => {
    if (mode === 'edit') onEdit((x) => setCollapsed(x, sectionId, !saved));
    else setViewCollapsed((c) => ({ ...c, [sectionId]: !(c[sectionId] ?? saved) }));
  };

  const fullScreen = () => {
    const el = document.getElementById('dashboard-workspace');
    if (document.fullscreenElement) void document.exitFullscreen();
    else void el?.requestFullscreen?.();
  };
  const canFullScreen = typeof document !== 'undefined' && document.fullscreenEnabled === true;
  const maxGadget = maximized ? d.gadgets.find((g) => g.id === maximized) : undefined;

  return (
    <div id="dashboard-workspace" className="min-h-screen bg-slate-950 p-4 text-slate-200">
      <Announcer message={message} />
      <header className="mb-3 flex flex-wrap items-center gap-2">
        <nav aria-label="Breadcrumb" className="text-sm text-slate-400">
          <GuardedLink href="/dashboards" dirty={dirty} className="hover:text-slate-200">
            Dashboards
          </GuardedLink>
          <span aria-hidden="true"> / </span>
        </nav>
        <h1 className="text-lg font-semibold">{d.name}</h1>
        {dirty && <span className="rounded bg-amber-900/60 px-2 py-0.5 text-xs text-amber-200">Unsaved changes</span>}
        <div className="ml-auto flex items-center gap-2">
          {mode === 'edit' ? (
            <>
              <button type="button" className={PRIMARY} onClick={() => void save()} disabled={!dirty}>
                Save
              </button>
              <button type="button" className={SECONDARY} onClick={() => { draft.discard(); setDiscards((n) => n + 1); setSaveMessage(null); }} disabled={!dirty}>
                Discard
              </button>
              <button type="button" className={SECONDARY} onClick={leaveEdit}>
                View
              </button>
            </>
          ) : (
            !narrow && (
              <button type="button" className={SECONDARY} onClick={() => setMode('edit')}>
                Edit
              </button>
            )
          )}
          {canFullScreen && (
            <button type="button" className={SECONDARY} onClick={fullScreen}>
              Full screen
            </button>
          )}
        </div>
      </header>
      {narrow && <p className="mb-2 text-xs text-slate-400">Editing needs a wider screen.</p>}
      {saveMessage && (
        <p role="alert" className="mb-2 rounded border border-amber-700 bg-amber-950/60 px-3 py-2 text-sm text-amber-200">
          {saveMessage}
        </p>
      )}

      <TabsBar
        tabs={d.layout.tabs}
        activeId={tab.id}
        mode={mode}
        onSelect={setActiveTab}
        onAdd={() => {
          if (d.layout.tabs.length >= LIMITS.maxTabs) {
            announce(`A dashboard can have at most ${LIMITS.maxTabs} tabs`);
            return;
          }
          const newId = uuid();
          let n = 0;
          onEdit((x) => addTab(x, () => (n++ === 0 ? newId : uuid())));
          setActiveTab(newId);
        }}
        onAction={onTabAction}
      />

      <div role="tabpanel" aria-label={tabTitle(tab)} className="pt-3">
        {tab.sections.map((s, i) => (
          <SectionPanel
            key={`${s.id}:${mode}:${savedRevision}:${discards}`}
            dashboard={d}
            section={s}
            index={i}
            count={tab.sections.length}
            mode={mode}
            collapsed={isCollapsed(s.id, s.collapsed)}
            narrow={narrow}
            width={width}
            onToggle={() => toggleSection(s.id, s.collapsed)}
            onEdit={onEdit}
            announce={announce}
            onMaximize={setMaximized}
            onMenu={onGadgetMenu}
            onAddGadget={() => {
              if (s.collapsed) onEdit((x) => setCollapsed(x, s.id, false));
              setPending({ kind: 'add-gadget', sectionId: s.id });
            }}
            onAction={(action) => onSectionAction(s.id, action)}
          />
        ))}
        {mode === 'edit' && (
          <button
            type="button"
            className={SECONDARY}
            disabled={tab.sections.length >= LIMITS.maxSectionsPerTab}
            onClick={() => onEdit((x) => addSection(x, tab.id, uuid))}
          >
            Add section
          </button>
        )}
      </div>

      {maxGadget && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={maxGadget.title}
          className="fixed inset-0 z-40 flex flex-col bg-slate-950 p-4"
          onKeyDown={(e) => {
            if (e.key === 'Escape') setMaximized(null);
          }}
        >
          <div className="mb-2 flex items-center">
            <h2 className="flex-1 text-lg font-semibold">{maxGadget.title}</h2>
            <button type="button" autoFocus className={SECONDARY} aria-label={`Restore ${maxGadget.title}`} onClick={() => setMaximized(null)}>
              <Minimize2 size={14} />
            </button>
          </div>
          <div className="flex flex-1 flex-col items-center justify-center rounded border border-slate-700">
            <Maximize size={20} className="mb-2 text-slate-600" aria-hidden="true" />
            <span className="text-sm uppercase tracking-wide text-slate-400">{visualizationName(maxGadget.visualization.type)}</span>
            <span className="text-sm text-slate-500">No data source yet — KAN-421</span>
          </div>
        </div>
      )}

      {pending?.kind === 'add-gadget' && (
        <AddGadgetForm
          onCancel={() => setPending(null)}
          onSubmit={(input) => {
            const sectionId = pending.sectionId;
            setPending(null);
            if (d.gadgets.length >= LIMITS.maxGadgets) {
              announce(`A dashboard can have at most ${LIMITS.maxGadgets} gadgets`);
              return;
            }
            onEdit((x) => addGadget(x, sectionId, input, uuid));
            announce(`${input.title} added`);
          }}
        />
      )}
      {pending?.kind === 'confirm' && (
        <ConfirmDialog
          title={pending.title}
          message={pending.message}
          confirmLabel={pending.confirmLabel}
          onCancel={() => setPending(null)}
          onConfirm={() => {
            setPending(null);
            pending.run();
          }}
        />
      )}
      {pending?.kind === 'text' && (
        <TextDialog
          title={pending.title}
          label={pending.label}
          initial={pending.initial}
          maxLength={LIMITS.maxText}
          required={pending.required}
          onCancel={() => setPending(null)}
          onSubmit={(v) => {
            setPending(null);
            pending.run(v);
          }}
        />
      )}
      {pending?.kind === 'choice' && (
        <ChoiceDialog
          title={pending.title}
          label={pending.label}
          options={pending.options}
          initial={pending.initial}
          submitLabel={pending.submitLabel}
          onCancel={() => setPending(null)}
          onSubmit={(v) => {
            setPending(null);
            pending.run(v);
          }}
        />
      )}
      {pending?.kind === 'leave-edit' && (
        <Dialog title="Unsaved changes" onClose={() => setPending(null)}>
          <p className="mb-4 text-sm">Save your changes before switching to view mode?</p>
          <div className="flex justify-end gap-2">
            <button type="button" className={SECONDARY} onClick={() => setPending(null)}>
              Keep editing
            </button>
            <button
              type="button"
              className={SECONDARY}
              onClick={() => {
                draft.discard();
                setDiscards((n) => n + 1);
                setSaveMessage(null);
                setPending(null);
                setMode('view');
              }}
            >
              Discard
            </button>
            <button
              type="button"
              className={PRIMARY}
              onClick={() => {
                setPending(null);
                void save().then((ok) => {
                  if (ok) setMode('view');
                });
              }}
            >
              Save
            </button>
          </div>
        </Dialog>
      )}
    </div>
  );
}
