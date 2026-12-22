# Dashboard layout engine (KAN-331) — design

**Issue:** KAN-331 (Dashboard Runbook Phase 3). **Builds on:** KAN-418 configuration model (#432). **Parent spec:** `docs/superpowers/specs/2026-12-14-analytics-architecture-baseline-design.md` ("Dashboard layout: `react-grid-layout`"). **Catalog rows:** `docs/dashboard-catalog.md`, "Layout management (16–27)".

## Intent

Network Monitor is getting a real dashboard workspace, dashboard first: every producer that lands after this issue appears in a gadget at once (James, 2026-12-21). KAN-418 gave dashboards a saved format, a store and an API. This issue gives them a page: a grid of gadgets you can arrange by mouse or keyboard, grouped into tabs and sections, with separate view and edit modes, and edits that stay a draft until Save.

Success: an operator opens `/dashboards`, creates a dashboard, adds gadgets, arranges them across tabs and sections with mouse or keyboard alone, saves, restarts the relay, and finds it exactly as saved.

## Goals

- A page per dashboard at `/dashboards/<id>`, and a minimal list at `/dashboards` (James chose a page of its own over a tab in the existing app).
- Tabs, then sections inside tabs, each section with its own grid. Sections have a title and collapse.
- **View mode** (default): gadgets fixed; maximize one gadget; full-screen the dashboard; collapse and expand sections; switch tabs. Nothing is saved from view mode.
- **Edit mode:** add, remove and duplicate gadgets; drag and resize; add, rename, reorder and delete tabs and sections; move a gadget to another section; Save and Discard.
- **Keyboard parity** for everything the mouse does in edit mode, and screen-reader announcements for every move and resize.
- **Unsaved-edit guard:** leaving the page, reloading, using browser back/forward, or switching to view mode with a dirty draft asks first.
- **Narrow screens** (below 768 px): one column, view mode only.
- Saved format v2 with tabs and sections, and the first real migration, v1 → v2.

## Non-goals

- Drawing data. Gadgets show a labelled placeholder (title, visualization type, "No data source yet — KAN-421"). Rendering is KAN-421/KAN-431, data is KAN-422 on `/api/query`.
- Configuring a gadget's query, transforms or visualization options. Edit mode sets a gadget's **title** and **visualization type** only; the rest is KAN-421.
- Dashboard management beyond list and create: rename, folders, templates, delete from the list, import/export are KAN-419. Navigation (menus, breadcrumbs, links from the main app) is KAN-420.
- Live stream data on this page. The main app at `/` is untouched.
- Autosave. Save is manual (KAN-418).

## Anti-goals

- Anything executable in a configuration, or HTML from configuration rendered as markup. Titles are text.
- A draft silently overwriting the saved dashboard, or a saved dashboard silently lost by migration.
- An editor that only works with a mouse.
- Changing the main app, `next.config.ts`, the Caddyfile, binds or caps.

## Constraints

- `DASHBOARDS=1` gates the pages as well as the API: with it off, both pages are a 404 and nothing touches the disk. The page checks `dashboardsEnabled()` on the server and calls `notFound()`.
- Dependency: `react-grid-layout`, approved for this issue (Jira KAN-331 comment, 2026-12-14). Pin the exact version (3.1.0 today, MIT, peers `react >=16.3`) and record it in the PR. No other new dependency. Its two transitive packages (`react-draggable`, `react-resizable`) come with it.
- CSP is `style-src 'self'` without `'unsafe-inline'`. The grid sets positions as inline styles; those work when set from client script, not when server-rendered into HTML. Render the grid client-only, and import the library's stylesheet as a CSS file.
- API calls go through `relayFetch` (relay caller auth, KAN-105); the existing routes already refuse unauthenticated and cross-site callers.
- Limits stay as KAN-418 set them (1 MiB a dashboard, 200 gadgets, 120-character text, and so on). New limits for this issue: **20 tabs a dashboard, 20 sections a tab** (my call; well above use, small enough to keep the file bounded).
- Accessibility: WCAG 2.2 AA for the editor's own controls (focus visible, labels, 24×24 px targets, no keyboard trap).

## Approaches considered

1. **`react-grid-layout` for pointer drag and resize, with our own keyboard layer that edits the same layout data** — chosen. The library is approved and does pointer interaction, collision and compaction well; it has no keyboard support, so we add it on the data, not on the DOM.
2. **A hand-built CSS-grid editor.** Rejected: re-implements what the approved library does, and discards the approval.
3. **A general drag library (such as dnd-kit) instead.** Rejected: a second new dependency for the same job, and it has no grid packing.

Where the page lives (James): **its own page** at `/dashboards/<id>`, over a tab in the existing single-page app. Shareable links, real navigation for the unsaved-edit guard, and `app/page.tsx` untouched. Gadgets won't need the live stream: the parent spec feeds them from `/api/query`.

## Design

### Saved format v2

`CURRENT_SCHEMA_VERSION` becomes 2. `layout` changes from one grid to tabs:

```ts
layout: {
  cols: 12 | 24;
  tabs: Tab[];            // 1..20
}
Tab     = { id: uuid; title: text; sections: Section[] }            // sections 1..20
Section = { id: uuid; title: text; collapsed: boolean; items: LayoutItem[] }
LayoutItem = { gadgetId; x; y; w; h }                               // unchanged
```

- `gadgets[]` stays a flat list at the top level. Every gadget is placed exactly once across all sections; a layout item naming no gadget, or a gadget placed twice or not at all, is invalid (the v1 rules, extended across sections).
- `collapsed` is saved: collapsing is how a dashboard's author presents it. **In edit mode, toggling a section's collapse is a draft edit** (it dirties the draft and Save keeps it). In view mode a viewer may collapse and expand freely; that is page state outside the draft, never saved, and reset on reload. My call.
- **Collapsed sections in edit mode:** "+ Gadget", "Move to section…" and Alt+Up/Down into a collapsed section expand it first (a draft edit), then place the gadget. My call.
- Titles follow KAN-418's text rules (120 characters, no control characters). Tab and section titles may be empty strings; the UI shows "Untitled tab" / "Untitled section".
- **Migration v1 → v2** goes in `MIGRATIONS[1]`: one tab "Main", one section "Main", `collapsed: false`, holding the v1 `layout.items` unchanged; fresh UUIDs for the tab and section. The store already migrates in memory and keeps the v1 file as `<id>.v1.json` on the first save (KAN-418), so nothing is lost. A v2 file read by a v1 build already opens read-only (`future_version`).
- The validator's v1-only test fixtures move to v2; the migration test that used a pretend v0 → v1 gets a real v1 → v2 test beside it.

### Pages

- `app/dashboards/page.tsx` — the list: name and last-updated time for each dashboard from `GET /api/dashboards`, a link to each, a status for corrupt and read-only entries, and one **New dashboard** button (`POST`, then go to the new page). A new dashboard has one tab and one empty section. Empty state: a short line and the button.
- `app/dashboards/[id]/page.tsx` — server component: flag check and `notFound()`; renders a client `DashboardWorkspace` with the id. A bad id or `404` from the API shows "Dashboard not found" with a link to the list.
- Read-only and corrupt dashboards show **the reason and the store's detail only, no grid**, and no Edit button. The store returns no body for them (`MigrateResult` `read_only` is `{reason, detail, version}`), and a future-version or failed-migration document can't be drawn by this build anyway. The KAN-418 API contract is unchanged. My call.
- **New dashboards:** `store.create` changes to the v2 default (one tab "Main", one empty section "Main", `cols: 12`). `POST /api/dashboards` still takes `name` and `kind` only. There is no UI to switch to 24 columns in this issue; `cols: 24` stays valid in the format. My call.
- **Sign-in:** the relay session is per browser tab, and sign-in links land on `/`. The pages subscribe to `onSignInStateChange` and show the existing `SignInNotice` when a call comes back signed out, with a link to `/`; they don't run the sign-in code exchange themselves. Opening `/dashboards` from a signed-in tab works; a fresh tab with relay auth on shows the notice. My call.

### Workspace layout

```
┌ Dashboards / Network overview ─────────────── [Edit] [Full screen] ┐
│ [Overview] [DNS] [TCP] (+ tab in edit mode)                        │
│ ▾ Health ─────────────────────────────────────────────────────────│
│ ┌ Bandwidth ──────┐┌ DNS errors ─┐┌ Retransmits ─────────────────┐│
│ │ line chart      ││ stat        ││ time series                  ││
│ │ No data source  ││             ││                              ││
│ └─────────────────┘└─────────────┘└──────────────────────────────┘│
│ ▸ Details (collapsed)                                              │
└────────────────────────────────────────────────────────────────────┘
Edit mode adds: [Save] [Discard] [View], "+ Gadget" per section,
"+ Section", per-gadget [⋮] menu (rename, type, duplicate, move to section, remove),
drag handles and resize corners.
```

- Only the active tab's expanded sections render a grid; other tabs and collapsed sections aren't mounted. Sections grow downward without a row limit; no virtualization (the 200-gadget cap bounds the work). My call.
- One `react-grid-layout` grid per expanded section, all sharing `cols` and a fixed row height. `compactType: 'vertical'`, `preventCollision: false` (the library's default packing). Drag and resize are enabled only in edit mode.
- **Maximize** (view mode): one gadget fills the workspace area over the grid; Esc or the button restores it. Not saved.
- **Full screen**: the browser Fullscreen API on the workspace element; Esc exits.
- **Add gadget**: a small form (title, visualization type from the catalog's visualization list) adds a gadget with KAN-418's defaults (`source: ''`, empty query and transforms, `time: live`, `refresh: manual`) at the bottom of that section, 4 columns by 3 rows on a 12-column grid (scaled for 24).
- **Duplicate** copies the gadget with a new id and title "<title> (copy)" (truncated to the limit), placed directly below.
- **Delete a section or tab** that holds gadgets asks first and removes its gadgets too; the last tab and the last section of a tab can't be deleted.
- Moving a gadget between sections is by the gadget menu ("Move to section…") and by keyboard (below), not by dragging across grids. My call: cross-grid drag in `react-grid-layout` is fragile, and the menu path is accessible.

### Keyboard and screen readers

- Every gadget is a focusable region labelled with its title and visualization type. Tab order: tabs bar, then sections in order, gadgets in reading order (by `y`, then `x`).
- In edit mode, on a focused gadget:
  - **Enter** or **Space** picks it up ("Picked up Bandwidth. Arrow keys move, Shift and arrow keys resize, Enter drops, Escape cancels.").
  - **Arrows** move one cell; **Shift+arrows** resize one cell (right/down grow, left/up shrink), within the library's bounds (min 1×1, max the grid width).
  - **Enter** drops and keeps the change; **Escape** returns it to where it was picked up.
  - **Alt+Up / Alt+Down** while picked up moves it to the previous or next section, at the bottom.
  - **Delete** opens the remove confirmation.
- Moves go through one function that applies the change to the layout data and then packs it with the library's own exported compaction, so keyboard and mouse produce the same layouts.
- An `aria-live="polite"` region announces each step: "Bandwidth moved to column 4, row 2", "resized to 6 by 3", "moved to section Details", "dropped", "move cancelled".
- Tabs use the ARIA tabs pattern (arrow keys between tabs). Sections' collapse buttons carry `aria-expanded`.
- **Reordering tabs and sections** (edit mode) is by **Move left / Move right** on a tab's menu and **Move up / Move down** on a section's menu: ordinary buttons, so mouse, keyboard and screen reader share one path, announced as "Tab DNS moved to position 2". No drag for tabs or sections. My call.

### Unsaved-edit guard (KAN-446 #8)

- Reload, close and typed-URL navigation: the existing `beforeunload` in `useDashboardDraft`.
- In-page links (breadcrumb back to the list, and any later link): a `GuardedLink` that asks "Discard unsaved changes?" before navigating while dirty.
- Browser back/forward: on entering edit mode the page pushes a history entry; a `popstate` while dirty re-pushes and asks. Next's App Router has no navigation-blocking API, so this is our own small hook, tested on its own.
- Switching from edit to view mode while dirty offers **Save**, **Discard** or **Keep editing**.
- A failed Save keeps the draft and shows why (`409 revision`: "Changed elsewhere — reload to see it; your edits stay until you leave"; network: "Not saved — try again").

### Narrow screens

Below 768 px the workspace shows each section as one column (gadgets in reading order, full width), view mode only, with the Edit button hidden and a one-line note. My call: editing a 12-column grid on a phone isn't usable, and view-only keeps the code small.

### Where the code goes

- `lib/dashboards/schema.ts`, `migrate.ts`: v2 format, limits, migration.
- `lib/dashboards/layout-ops.ts`: pure functions on a dashboard — add/remove/duplicate gadget, add/rename/reorder/delete tab and section, move/resize by keyboard step, move between sections, pack. All unit-tested without a browser.
- `components/dashboards/`: `DashboardWorkspace`, `TabsBar`, `SectionGrid` (the only file importing `react-grid-layout`), `GadgetFrame` (placeholder + menu + keyboard), `AddGadgetForm`, `useNavigationGuard`, `GuardedLink`, `Announcer`.
- `app/dashboards/page.tsx`, `app/dashboards/[id]/page.tsx`.

## Testing

- Unit: schema v2 (valid, each invalid placement, tab and section limits), v1 → v2 migration round trip through the store (v1 file kept), every `layout-ops` function including edge cases (last tab, last section, gadget at the grid edge, duplicate title at 120 characters).
- Component (jsdom): keyboard pick-up/move/resize/drop/cancel produces the expected layout and announcements; view mode has no drag or resize; the guard asks on link, back and mode switch while dirty and not when clean.
- Playwright (fake agent, `DASHBOARDS=1`, temp `DASHBOARD_DIR`): create a dashboard, add gadgets, arrange by keyboard alone, add a tab and a section, save, reload the page and see the same layout; restart is the same store read, which the store tests cover. Flag off: both pages 404. Narrow viewport: one column, no Edit. Run the relay-auth Playwright suite too (new pages, existing routes).
- CSP: the Playwright run fails on any CSP violation in the console.

## Left to the builder

- Row height, margins, colours, icons, and exact copy beyond what's quoted here (follow the existing theme in `lib/types.ts` `ThemeConfig` and the app's Tailwind classes).
- The visualization-type list for the add form: a constant in `lib/dashboards/visualizations.ts` mapping a stable slug id (such as `line-chart`, which passes the schema's identifier rule) to the catalog's display name, for all 60 catalog visualizations. KAN-431 isn't built and has no naming yet, so this constant becomes the registry KAN-431 extends; renaming an id later needs a migration. My call.
- Component boundaries inside `components/dashboards/` beyond `SectionGrid` being the only importer of the library.

## Calls I made (for James to check)

- 20 tabs a dashboard, 20 sections a tab.
- `collapsed` is saved by the author; a viewer's collapse is not.
- Gadgets move between sections by menu and keyboard, not cross-grid drag.
- Below 768 px: one column, view only.
- Edit mode sets only a gadget's title and visualization type.
- v1 dashboards migrate to one tab and one section, both titled "Main".
- Read-only and corrupt dashboards show reason and detail only, no grid; the API is unchanged.
- New dashboards start as v2 with 12 columns; no column switch yet.
- The pages show the existing sign-in notice when signed out; sign-in itself stays on `/`.
- Collapse is a draft edit in edit mode and page-only state in view mode.
- Tabs and sections reorder by Move buttons, not drag.
- Visualization types are stored as slugs from a new constant that KAN-431 will extend.
- Only the active tab's open sections render; no virtualization.
