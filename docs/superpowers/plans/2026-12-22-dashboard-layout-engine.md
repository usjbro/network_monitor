# Dashboard Layout Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A dashboard page at `/dashboards/<id>` (and a list at `/dashboards`) where gadgets are arranged in tabs and collapsible sections on a `react-grid-layout` grid, by mouse or keyboard, with view and edit modes and manual Save, behind `DASHBOARDS=1`.

**Architecture:** Saved format v2 (tabs → sections → items) with a v1 → v2 migration. Pure layout operations in `lib/dashboards/layout-ops.ts` do every change (mouse, keyboard, menus) on the `Dashboard` document; the UI applies them through KAN-418's `useDashboardDraft().edit`. One grid component per section is the only React importer of the library.

**Tech Stack:** Next.js 16 App Router, React 19, TypeScript, Tailwind, vitest + Testing Library (jsdom), Playwright with the fake agent, `react-grid-layout` 3.1.0 (pinned; approved for KAN-331 on 2026-12-14).

**Spec:** `docs/superpowers/specs/2026-12-22-dashboard-layout-engine-design.md` (approved by James, 2026-12-22).

## Global Constraints

- `DASHBOARDS=1` gates pages and API. Flag off: both pages `notFound()` (404); nothing reads the disk.
- One new dependency: `react-grid-layout`, exact version `3.1.0` in `package.json` (no caret). No other new package.
- CSP `style-src 'self'` (no `'unsafe-inline'`): the grid renders client-only (`next/dynamic` with `ssr: false`); the library CSS is imported as `react-grid-layout/css/styles.css`. Playwright fails on any CSP console error.
- Library imports: `react-grid-layout/core` (pure helpers) only from `lib/dashboards/layout-ops.ts`; `react-grid-layout` (React) only from `components/dashboards/SectionGrid.tsx`. (Ruling: the spec's "only importer" means the React component; the spec also requires the library's own compaction for keyboard moves.)
- All API calls through `relayFetch`. Titles are rendered as text, never as markup.
- Limits: KAN-418's (`LIMITS`), plus `maxTabs: 20`, `maxSectionsPerTab: 20`.
- WCAG 2.2 AA for editor controls: visible focus, labels, targets ≥ 24×24 px, no keyboard trap.
- Worktree has no `node_modules` until Task 3 installs; before that use `../../node_modules/.bin/{vitest,tsc,eslint}`. After `npm ci`/`npm install` in the worktree use `./node_modules/.bin/...`.
- After any `next dev` or Playwright run: `git checkout -- AGENTS.md next-env.d.ts` (Next rewrites them; never commit those changes).

## Review Focus

1. A v1 dashboard on disk opened and saved by this build: must migrate, save as v2, and keep `<id>.v1.json` byte-identical to the original. (Task 2 test.)
2. Keyboard move at the grid edge or into an occupied cell: must stay in bounds and push neighbours exactly as a mouse drag would (library compaction), never overlap. (Task 4 tests.)
3. Deleting the last tab or the last section of a tab, or a section holding gadgets: refused, or removes its gadgets so the document stays valid. (Task 4 tests.)
4. Browser Back while the draft is dirty: asks, and on cancel the page and draft stay. (Task 5 test.)
5. A dashboard that is corrupt or read-only: reason and detail only, no grid, no Edit. (Task 8 test.)

---

### Task 1: Saved format v2 and validator

**Files:**
- Modify: `lib/dashboards/schema.ts` (types, `CURRENT_SCHEMA_VERSION`, `LIMITS`, layout validation at the `c.obj(d.layout, ...)` block)
- Modify: `lib/__tests__/helpers/dashboards.ts` (fixtures become v2; add `validDashboardV1()`)
- Test: `lib/__tests__/dashboards-schema.test.ts`; update `dashboards-draft.test.ts`, `dashboards-store.test.ts`, `dashboards-route.test.ts`, `use-dashboard-draft.test.tsx` only where they build `layout` by hand

**Interfaces:**
- Produces:
  ```ts
  export const CURRENT_SCHEMA_VERSION = 2;
  LIMITS.maxTabs = 20; LIMITS.maxSectionsPerTab = 20;
  export interface Section { id: string; title: string; collapsed: boolean; items: LayoutItem[] }
  export interface Tab { id: string; title: string; sections: Section[] }
  Dashboard.layout: { cols: 12 | 24; tabs: Tab[] }
  ```
  Helpers: `validDashboard()` (v2: one tab `T1`, one section `S1`, items G1 and G2 as today), `validDashboardV1()` (today's v1 shape, `schemaVersion: 1`), exported UUID constants `T1`, `T2`, `S1`, `S2` (same pattern as `G1`/`G2`, digits 3–6).

- [ ] **Step 1: Write failing tests** in `dashboards-schema.test.ts`:
  - `a v2 dashboard with one tab and one section is valid`
  - `layout.tabs empty, or more than 20 tabs, fails at layout.tabs`; `a tab with no sections, or more than 20, fails at layout.tabs[0].sections`
  - `a gadget placed in two sections fails "placed twice"; a gadget placed nowhere fails "not placed"` — errors `layout.tabs[0].sections[1].items[0].gadgetId: placed twice` and `gadgets[1]: not placed`
  - `tab and section ids must be UUIDs and unique across the dashboard` — error contains `duplicate id`
  - `titles over 120 characters fail; empty titles are valid`; `collapsed must be boolean`
  - `unknown keys on a tab or section fail` (closed objects, as v1)
  - Existing v1-shaped cases (x + w bounds, unknown gadget) move to a section's items with paths `layout.tabs[0].sections[0].items[i]`.
- [ ] **Step 2: Run** `../../node_modules/.bin/vitest run lib/__tests__/dashboards-schema.test.ts` — Expected: FAIL (layout.tabs unknown key / version mismatch).
- [ ] **Step 3: Implement** in `schema.ts`: closed objects `layout {cols, tabs}`, `tab {id,title,sections}`, `section {id,title,collapsed,items}`; reuse the existing text, uuid, int and item checks; one `Set` of placed gadget ids across the whole dashboard for "placed twice"/"not placed"; one `Set` of tab+section ids for "duplicate id". `validateDashboard` accepts only `schemaVersion === CURRENT_SCHEMA_VERSION` as before.
- [ ] **Step 4: Update fixtures and the other dashboard test files** to v2; run `../../node_modules/.bin/vitest run lib/__tests__/dashboards-*.test.ts lib/__tests__/use-dashboard-draft.test.tsx` — Expected: schema tests PASS; the store's `create` and migration tests may FAIL (fixed in Task 2). Note which in the commit message.
- [ ] **Step 5: Commit** `KAN-331: dashboard format v2 with tabs and sections`.

### Task 2: v1 → v2 migration and v2 default for new dashboards

**Files:**
- Modify: `lib/dashboards/migrate.ts` (`MIGRATIONS[1]`), `lib/dashboards/store.ts:110-130` (`create`)
- Test: `lib/__tests__/dashboards-migrate.test.ts`, `lib/__tests__/dashboards-store.test.ts`

**Interfaces:**
- Consumes: Task 1 types and `validDashboardV1()`.
- Produces: `MIGRATIONS: { 1: Migration }` (frozen); `defaultLayout(uuid: () => string): Dashboard['layout']` exported from `lib/dashboards/schema.ts` (one tab "Main", one section "Main", `collapsed: false`, `items: []`, `cols: 12`), used by `create` and by Task 4.

- [ ] **Step 1: Write failing tests:**
  - migrate: `MIGRATIONS has exactly key 1`; `a v1 document migrates to v2: one tab "Main", one section "Main", collapsed false, items unchanged, fresh UUID ids, migratedFrom 1` (assert ids match `UUID_RE` and differ from each other). Replace the `expect(MIGRATIONS).toEqual({})` test; keep the pretend-v0 tests, passing their own registry and `current = 1`.
  - store: `the first save after a v1 → v2 migration writes v2 and keeps <id>.v1.json byte-identical` (write `validDashboardV1()` JSON by hand, `get` → status ok with `migratedFrom: 1`, `save` with revision 0, read both files); `create writes a v2 dashboard with one tab and one empty section`. Adjust the existing `.v0.json` test to pass its own v0 registry.
- [ ] **Step 2: Run** `../../node_modules/.bin/vitest run lib/__tests__/dashboards-migrate.test.ts lib/__tests__/dashboards-store.test.ts` — Expected: FAIL.
- [ ] **Step 3: Implement** `MIGRATIONS[1]` (uses `crypto.randomUUID()`; returns a new object with `schemaVersion: 2` and the new layout; never mutates its input) and `defaultLayout`; `create` uses `defaultLayout(() => crypto.randomUUID())`.
- [ ] **Step 4: Run** all dashboard tests (`dashboards-*.test.ts`, `use-dashboard-draft.test.tsx`) — Expected: PASS. Then `../../node_modules/.bin/tsc --noEmit` — Expected: 0 errors.
- [ ] **Step 5: Commit** `KAN-331: migrate v1 dashboards to v2; new dashboards start as v2`.

### Task 3: Dependency and visualization registry

**Files:**
- Modify: `package.json`, `package-lock.json` (`npm install react-grid-layout@3.1.0 --save-exact`)
- Create: `lib/dashboards/visualizations.ts`
- Test: `lib/__tests__/dashboards-visualizations.test.ts`

**Interfaces:**
- Produces: `export const VISUALIZATIONS: readonly { id: string; name: string }[]` (60 entries, catalog order, from `docs/dashboard-catalog.md` table rows 1–60), `export function visualizationName(id: string): string` (unknown id → the id itself).

- [ ] **Step 1: Write failing test:** `has 60 entries, ids unique, every id passes the schema identifier rule (a gadget using it validates), names match the catalog's Visualization column` (read `docs/dashboard-catalog.md`, parse rows `| N | Name | …` for N 1–60, compare names in order); `visualizationName('line-chart') === 'Line chart'`; unknown id returns itself.
- [ ] **Step 2: Run** it — Expected: FAIL (module missing).
- [ ] **Step 3: Implement.** Ids: lowercase name, non-alphanumerics → `-`, trimmed (e.g. `box-and-whisker-plot`). Install the dependency: `npm install react-grid-layout@3.1.0 --save-exact --ignore-scripts`; confirm `package.json` reads `"react-grid-layout": "3.1.0"` and the lockfile adds only it, `react-draggable`, `react-resizable` and their own deps. Run the audit as CI does (`.github/workflows/ci.yml:314`): `npm audit --json > /private/tmp/claude-501/s/268834829148/scratchpad/npm-audit.json; node .github/scripts/check-npm-audit.mjs /private/tmp/claude-501/s/268834829148/scratchpad/npm-audit.json` — Expected: "OK -- no high/critical severity advisories".
- [ ] **Step 4: Run** the test — Expected: PASS.
- [ ] **Step 5: Commit** `KAN-331: pin react-grid-layout 3.1.0; visualization registry`.

### Task 4: Layout operations

**Files:**
- Create: `lib/dashboards/layout-ops.ts`
- Test: `lib/__tests__/dashboards-layout-ops.test.ts`

**Interfaces:**
- Consumes: Task 1 types, `defaultLayout`, `LIMITS`; `react-grid-layout/core` (`verticalCompactor`, `moveElement`).
- Produces (all pure: `(d: Dashboard, …) => Dashboard`, input never mutated; refused operations return `d` unchanged — callers compare by reference):
  ```ts
  type Uuid = () => string;
  addGadget(d, sectionId, input: { title: string; visualization: string }, uuid: Uuid): Dashboard   // 4×3 on 12 cols (8×3 on 24) at the section's bottom, x 0; KAN-418 defaults: source '', query {}, transforms [], options {}, display {}, time live, refresh manual, links []
  removeGadget(d, gadgetId): Dashboard              // also drops links pointing to it
  duplicateGadget(d, gadgetId, uuid): Dashboard     // "<title> (copy)" cut to 120 chars, directly below, links copied
  updateGadget(d, gadgetId, patch: { title?: string; visualization?: string }): Dashboard
  addTab(d, uuid): Dashboard                        // title '', one empty section; refused at 20
  renameTab(d, tabId, title): Dashboard
  moveTab(d, tabId, delta: -1 | 1): Dashboard       // refused at the ends
  deleteTab(d, tabId): Dashboard                    // refused for the last tab; removes its gadgets
  addSection(d, tabId, uuid): Dashboard             // refused at 20
  renameSection(d, sectionId, title): Dashboard
  moveSection(d, sectionId, delta: -1 | 1): Dashboard
  deleteSection(d, sectionId): Dashboard            // refused for a tab's last section; removes its gadgets
  setCollapsed(d, sectionId, collapsed: boolean): Dashboard
  applyGridLayout(d, sectionId, items: { i: string; x: number; y: number; w: number; h: number }[]): Dashboard  // from the grid's onLayoutChange
  keyboardStep(d, sectionId, gadgetId, step: 'left' | 'right' | 'up' | 'down', mode: 'move' | 'resize'): Dashboard
  moveToSection(d, gadgetId, toSectionId): Dashboard  // placed at the bottom; expands the target if collapsed
  adjacentSectionId(d, sectionId, delta: -1 | 1): string | null   // across tabs, in order
  gadgetsInReadingOrder(section: Section): LayoutItem[]           // by y, then x
  ```
  `keyboardStep` 'move' calls `moveElement(layout, item, x, y, true, false, 'vertical', cols)` then `verticalCompactor.compact(layout, cols)`; 'resize' changes w (right +1/left −1) or h (down +1/up −1), clamped to `1 ≤ w ≤ cols − x` and `h ≥ 1`, then compacts. Every result is checked with `validateDashboard`; an invalid result is refused (returns `d`).

- [ ] **Step 1: Write failing tests**, one `describe` per group, names stating the behaviour, e.g.:
  - `addGadget places a 4×3 gadget at x 0 below the lowest item, with KAN-418 defaults, and the result validates`
  - `addGadget past 200 gadgets is refused`
  - `duplicateGadget at a 120-character title keeps it at 120 characters ending in " (copy)"`
  - `removeGadget drops links that pointed to it`
  - `deleteTab on the last tab and deleteSection on a tab's last section are refused (same reference)`
  - `deleteSection removes its gadgets and the result validates`
  - `moveTab and moveSection refuse moving past the ends`
  - `keyboardStep move left at x 0 is a no-op; move right into a neighbour pushes it down, never overlapping`
  - `keyboardStep resize right stops at the grid edge; resize up stops at h 1`
  - `keyboardStep results equal the library's own moveElement + verticalCompactor for the same move` (compute expected with the library directly)
  - `applyGridLayout keeps gadget ids and replaces x,y,w,h; ids not in the section are ignored`
  - `moveToSection into a collapsed section expands it and places the gadget at its bottom`
  - `adjacentSectionId crosses into the next tab's first section and returns null at the ends`
  - `no operation mutates its input` (deep-freeze the input with `Object.freeze` recursively)
- [ ] **Step 2: Run** `./node_modules/.bin/vitest run lib/__tests__/dashboards-layout-ops.test.ts` — Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `lib/dashboards/layout-ops.ts` to the signatures above.
- [ ] **Step 4: Run** it — Expected: PASS. `./node_modules/.bin/tsc --noEmit` — Expected: 0.
- [ ] **Step 5: Commit** `KAN-331: pure layout operations`.

### Task 5: Unsaved-edit guard

**Files:**
- Create: `components/dashboards/useNavigationGuard.ts`, `components/dashboards/GuardedLink.tsx`
- Test: `lib/__tests__/use-navigation-guard.test.tsx` (`// @vitest-environment jsdom`)

**Interfaces:**
- Produces:
  ```ts
  useNavigationGuard(dirty: boolean, confirm?: (message: string) => boolean): { confirmLeave: () => boolean }
  // message: "Discard unsaved changes?"; default confirm = window.confirm
  GuardedLink(props: { href: string; dirty: boolean; children; className?; confirm? }) // next/link; while dirty, click asks and preventDefault on cancel
  ```
  While `dirty` becomes true, push one history entry (`history.pushState({ guard: true }, '')`); on `popstate` while dirty, ask: cancel → push again (stay); confirm → `history.back()` past the guard entry. When `dirty` returns to false, no further prompts (the extra entry may remain; harmless). `beforeunload` stays in `useDashboardDraft`.

- [ ] **Step 1: Write failing tests:** `clean: popstate does not ask`; `dirty: popstate asks; cancel stays (pushState called again)`; `dirty: popstate confirm navigates back`; `GuardedLink while dirty asks; cancel prevents navigation; clean does not ask`.
- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** `KAN-331: guard against leaving with unsaved edits`.

### Task 6: Section grid, gadget frame and keyboard

**Files:**
- Create: `components/dashboards/SectionGrid.tsx`, `components/dashboards/GadgetFrame.tsx`, `components/dashboards/Announcer.tsx`
- Test: `lib/__tests__/dashboard-section-grid.test.tsx` (jsdom)

**Interfaces:**
- Consumes: Task 4 (`keyboardStep`, `applyGridLayout`, `moveToSection`, `adjacentSectionId`, `gadgetsInReadingOrder`), `visualizationName`.
- Produces:
  ```ts
  useAnnouncer(): { message: string; announce: (text: string) => void }; <Announcer message /> // aria-live="polite", visually hidden
  <SectionGrid dashboard section mode: 'view' | 'edit' onEdit: (op: (d: Dashboard) => Dashboard) => void announce onMaximize: (gadgetId) => void onMenu: (gadgetId, action: 'rename' | 'type' | 'duplicate' | 'move' | 'remove') => void />
  <GadgetFrame gadget item mode picked: boolean onKeyDown onMaximize onMenu />
  ```
  SectionGrid: `GridLayout` from `react-grid-layout` with `useContainerWidth`, `gridConfig={{ cols, rowHeight: 60, margin: [12, 12] }}`, `dragConfig={{ enabled: mode === 'edit', handle: '.gadget-drag-handle' }}`, `resizeConfig={{ enabled: mode === 'edit' }}`, `compactor` = `verticalCompactor`; `onLayoutChange` → `onEdit(d => applyGridLayout(d, section.id, layout))` only in edit mode and only when positions differ. GadgetFrame: `role="group"`, `aria-label="<title>, <visualization name>"`, `tabIndex 0`, placeholder text "No data source yet — KAN-421", buttons: maximize (view), drag handle and `⋮` menu (edit). Keyboard per spec "Keyboard and screen readers": Enter/Space pick up, arrows/Shift+arrows step, Enter drop, Escape restores the layout captured at pick-up (`onEdit(() => snapshot)`), Alt+Up/Down `moveToSection(adjacentSectionId)`, Delete → `onMenu(id, 'remove')`. Announcements use the spec's exact strings, with column and row 1-based ("moved to column 4, row 2").

- [ ] **Step 1: Write failing tests** (render with a fixed `width` so jsdom has no measurement): `view mode: no drag handles or resize handles; maximize button present`; `edit mode: Enter picks up and announces "Picked up Bandwidth. Arrow keys move, Shift and arrow keys resize, Enter drops, Escape cancels."`; `ArrowRight then Enter calls onEdit with a layout one column right and announces "Bandwidth moved to column 2, row 1" then "dropped"`; `Shift+ArrowDown announces "resized to 4 by 4"`; `Escape after two moves restores the pick-up layout and announces "move cancelled"`; `Alt+ArrowDown moves to the next section and announces "moved to section Details"`; `the gadget's accessible name is "<title>, <visualization name>"`; `a title containing <b>x</b> renders as text`.
- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** `useContainerWidth` returns 0 in jsdom; accept an optional `width` prop that overrides it (tests pass one).
- [ ] **Step 4: Run** — Expected: PASS. Lint the new files — Expected: 0.
- [ ] **Step 5: Commit** `KAN-331: section grid with keyboard move, resize and announcements`.

### Task 7: Dashboard workspace

**Files:**
- Create: `components/dashboards/DashboardWorkspace.tsx`, `components/dashboards/TabsBar.tsx`, `components/dashboards/SectionPanel.tsx`, `components/dashboards/AddGadgetForm.tsx`, `components/dashboards/GadgetMenu.tsx`
- Test: `lib/__tests__/dashboard-workspace.test.tsx` (jsdom, `fetcher` injected into `useDashboardDraft`)

**Interfaces:**
- Consumes: `useDashboardDraft(id, { fetcher })`, Tasks 4–6, `VISUALIZATIONS`.
- Produces: `<DashboardWorkspace id: string fetcher?: Fetcher />`.
  - Header: breadcrumb `GuardedLink` "Dashboards" → `/dashboards`, dashboard name, buttons Edit / (edit mode) Save, Discard, View; Full screen (`element.requestFullscreen()`; hidden if unsupported).
  - Tabs: ARIA tabs pattern; edit mode adds "+ Tab" and per-tab menu (Rename, Move left, Move right, Delete). Untitled → "Untitled tab".
  - Sections: collapse button with `aria-expanded`; view-mode collapse is local state (a `Set` of ids toggled from the saved value), edit-mode collapse is `setCollapsed` through `edit`. Edit mode: "+ Gadget", "+ Section", section menu (Rename, Move up, Move down, Delete). Only the active tab's expanded sections mount a `SectionGrid`.
  - Deleting a tab or section with gadgets asks "Delete <name> and its N gadgets?"; removing a gadget asks "Remove <title>?".
  - View → edit → view while dirty: dialog with Save / Discard / Keep editing.
  - Save outcomes: `409` reason `revision` → "Changed elsewhere — reload to see it; your edits stay until you leave"; `network` → "Not saved — try again"; other → "Not saved: <reason>".
  - Maximize (view): one gadget over the workspace, Escape or button restores.
  - Narrow (< 768 px, `matchMedia('(max-width: 767px)')`): sections render gadgets as a single column in reading order, no `SectionGrid`, Edit hidden, note "Editing needs a wider screen."
  - Read-only / corrupt (`readOnly` set): reason and detail only; no tabs, grid or Edit.

- [ ] **Step 1: Write failing tests:** `loads and shows the first tab's sections and gadget placeholders`; `Edit → + Gadget with title and type adds it; Save sends PUT with baseRevision and the new gadget`; `Discard reverts`; `switching to View while dirty offers Save, Discard, Keep editing`; `view-mode collapse does not dirty; edit-mode collapse does`; `deleting a section with 2 gadgets asks with the count`; `Move left on the first tab is disabled`; `a 409 revision keeps the draft and shows the message`; `read-only dashboard shows reason and detail, no Edit button`; `narrow viewport: single column, no Edit`.
- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — Expected: PASS. tsc and lint — Expected: 0.
- [ ] **Step 5: Commit** `KAN-331: dashboard workspace with view and edit modes`.

### Task 8: Pages, list and flag

**Files:**
- Create: `app/dashboards/page.tsx`, `app/dashboards/[id]/page.tsx`, `components/dashboards/DashboardList.tsx`, `components/dashboards/DashboardSignIn.tsx`
- Test: `lib/__tests__/dashboard-pages.test.tsx` (jsdom for components; node for the flag)

**Interfaces:**
- Consumes: `dashboardsEnabled()`, `UUID_RE`, `DashboardWorkspace`, `relayFetch`, `onSignInStateChange`, `SignInNotice`.
- Produces: server pages that `notFound()` when the flag is off or (detail page) the id fails `UUID_RE`; they render client components via `next/dynamic(..., { ssr: false })`. `DashboardList`: rows (name link, "updated <relative time>", status badge for corrupt/read-only), "New dashboard" (`POST {name: 'Untitled dashboard', kind: 'personal'}` → `router.push('/dashboards/<id>')`), empty state "No dashboards yet." `DashboardSignIn`: subscribes to `onSignInStateChange` and shows `SignInNotice` for signed-out/invalid states with a link "Open Network Monitor to sign in" to `/`.

- [ ] **Step 1: Write failing tests:** `flag off: both pages call notFound`; `bad id: detail page calls notFound`; `list shows names, a corrupt badge, and New dashboard posts and navigates`; `empty list shows "No dashboards yet."`; `signed-out state shows the sign-in notice with a link to /`.
- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** Mock `next/navigation` (`notFound`, `useRouter`) in tests.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** `KAN-331: /dashboards pages behind DASHBOARDS=1`.

### Task 9: End-to-end, docs and full checks

**Files:**
- Create: `e2e/dashboards.spec.ts`, `playwright.dashboards.config.ts` (`fakeAgentConfig({ port: 3200, testMatch: 'dashboards.spec.ts', env: { DASHBOARDS: '1', DASHBOARD_DIR: <mkdtemp path> } })`)
- Modify: `playwright.config.ts` (`testIgnore` adds `dashboards.spec.ts`), `.github/workflows/ci.yml` (add a step `./node_modules/.bin/playwright test --config playwright.dashboards.config.ts` right after the relay-auth step at line 383), `docs/feature-flags.md` (dashboard row: pages, layout engine, `react-grid-layout` 3.1.0), `docs/dashboard-catalog.md` row "Layout management (16–27)" status, `.ai/TEST_STATUS.md`, `CONTRIBUTING.md` if it lists Playwright configs.

- [ ] **Step 1: Write the spec** `e2e/dashboards.spec.ts`: collect `console` errors and fail on any containing `Content Security Policy`; `create, arrange by keyboard alone, save, reload`: open `/dashboards`, New dashboard, Edit, add two gadgets via the form (keyboard only), focus the second, Enter, ArrowUp, Enter, add a tab and a section, Save, reload, assert gadget order/positions (via `aria-label` and computed grid position attributes) and the new tab are as saved; `narrow viewport: one column and no Edit button` (`page.setViewportSize({ width: 600, height: 900 })`). A second describe in the default suite (no flag): `/dashboards` returns 404.
- [ ] **Step 2: Run** `npx playwright test -c playwright.dashboards.config.ts` — Expected: PASS (if a step fails, debug the product code, not the test). Then `git checkout -- AGENTS.md next-env.d.ts`.
- [ ] **Step 3: Full checks:** `./node_modules/.bin/vitest run` (expected: only the 5 known macOS `follow-replay-audit` failures), `tsc --noEmit`, `npm run lint`, `npx playwright test` (default suite), `npx playwright test -c playwright.relay-auth.config.ts`, `node .github/scripts/check-agent-docs-sync.mjs`, `node scripts/protocols/check-catalog.mjs`, the manual bind grep (prints nothing), `npm run build` (the CSP/SSR check for the client-only grid).
- [ ] **Step 4: Update docs** listed above with verified results.
- [ ] **Step 5: Commit** `KAN-331: end-to-end test, docs and test status`.
