# Dashboard Configuration Model (KAN-418, D1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A versioned dashboard and gadget configuration schema, stored by the relay one file per dashboard, with forward migrations, a read-only fallback, corrupt-file reporting, and a client draft that never overwrites the saved version without Save. Everything sits behind `DASHBOARDS=1`, which is off by default.

**Architecture:**
- **`lib/dashboards/`:** pure TypeScript, which the relay and browser share:
  - `schema.ts`: types, limits and a hand-written validator;
  - `migrate.ts`: the migration registry;
  - `store.ts`: relay-only file store;
  - `draft.ts`: pure draft state.
- **`/api/dashboards` routes:** expose the store behind the KAN-105 caller guard and the cross-site guard.
- **`useDashboardDraft`:** a client hook that holds the draft and warns on leaving.
- **Out of scope:**
  - No page or UI. Layout is KAN-331; management and folders are KAN-419.
  - No agent or wire-protocol change.

**Tech Stack:** TypeScript, Next.js route handlers, Node `fs`, vitest, and `@testing-library/react` for the hook. There is no new dependency: there is no schema library, so validation is hand-written, and ids use `crypto.randomUUID`.

**Spec:** `docs/superpowers/specs/2026-12-14-analytics-architecture-baseline-design.md`, sections "Dashboard configuration" and "Rollout and rollback". James approved it on 2026-12-14. KAN-418 holds the issue scope and acceptance. `.ai/DASHBOARD_RUNBOOK.md` "Rules every phase keeps" also applies.

## Global Constraints

- **Storage:**
  - one JSON file per dashboard or template, `<dir>/<id>.json`;
  - files are 0600 in a 0700 directory, and each file carries `schemaVersion`;
  - the directory defaults to `join(process.cwd(), '.data', 'dashboards')`, which is gitignored, as the spec says;
  - `DASHBOARD_DIR` overrides the directory, for tests and operators.
- **Retention:** configuration persists until it is deleted, so nothing prunes it. The 72-hour retention rule is for telemetry only.
- **Flag:** `DASHBOARDS=1`, read on the relay. With it off, every `/api/dashboards` route returns `404 {error:'dashboards_disabled'}` and nothing touches the disk. Register the flag in `docs/feature-flags.md`.
- **Migrations:**
  - migrate forward in memory;
  - write the file only on Save. Before the first Save that raises a file's `schemaVersion`, copy the old file to `<id>.v<N>.json` (0600) so the previous version stays readable;
  - a failed migration leaves the file untouched and opens the dashboard read-only with the error;
  - a `schemaVersion` newer than `CURRENT_SCHEMA_VERSION` opens read-only.
- **Corrupt files are reported and never reset.** That covers invalid JSON, a failed validation, and anything that is not a regular file. List, get and save all report `corrupt` with a reason. Save and delete refuse to write over the file; the operator deletes it by hand.
- **No executable code:**
  - every object in the schema is closed, so unknown keys are rejected;
  - free-form parts (`query`, transform `params`, visualization `options`, `display`) are bounded JSON data: depth ≤ 8, ≤ 16 KiB each when serialized, and keys `__proto__`, `constructor` and `prototype` are rejected;
  - nothing in a configuration is ever evaluated, rendered as HTML or used as a URL. KAN-421 inherits this rule.
- **New limits.** These are new caps, not raised ones; James confirms the values:

  | Limit | Value |
  |---|---|
  | File or request body | 1 MiB |
  | Gadgets per dashboard | 200 |
  | Dashboards | 500 |
  | `name`, `title`, `folder` | 120 characters |
  | Links per gadget | 16 |
  | Transforms per gadget | 16 |

- **`system` dashboards are read-only through the API.** Create, save and delete refuse `kind: 'system'`, and KAN-423 ships them.
- **Every route checks the caller first:** `rejectUnlessRelayCaller`, then `rejectIfCrossSite`, on every method, GET included.
- Id path params must match a lowercase UUID, `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`. Anything else gets `400`, before any filesystem call.

## Review Focus

1. **Two tabs save the same dashboard.** The second Save must get `409 revision`, not overwrite. The test is in Task 3, `save with a stale baseRevision is refused`.
2. **A crash during a write.** The previous file must stay intact: the store writes through `atomicWriteJson`, and stale temp files are swept at start. The test is in Task 3, `a leftover temp file is removed and the saved file is unchanged`.
3. **A symlink or a wrongly owned or wrongly permissioned directory under `DASHBOARD_DIR`.** The store refuses to use it rather than following it. The test is in Task 3, `a symlinked file is reported corrupt and never read`.
4. **A layout item or link that names a gadget that does not exist, or a link from a gadget to itself.** Validation fails with the path. The tests are in Task 1.
5. **Leaving the page with unsaved changes.** A `beforeunload` prompt appears only while the draft is dirty. The test is in Task 5.

---

### Task 1: Schema, limits and validator

**Files:**
- Create: `lib/dashboards/schema.ts`
- Test: `lib/__tests__/dashboards-schema.test.ts`

**Interfaces:**
- **Produces:**
  - `CURRENT_SCHEMA_VERSION = 1`;
  - `LIMITS` (the table above, as `maxFileBytes`, `maxGadgets`, `maxDashboards`, `maxText`, `maxLinks`, `maxTransforms`, `maxJsonDepth`, `maxJsonBytes`);
  - the types `Dashboard`, `Gadget`, `LayoutItem`, `GadgetLink`, `TimeSpec`, `RefreshSpec`, `DashboardKind = 'personal' | 'system' | 'template'`;
  - `validateDashboard(value: unknown): { ok: true; dashboard: Dashboard } | { ok: false; errors: string[] }`. Each error starts with a JSON path, for example `gadgets[2].links[0].toGadget: unknown gadget`.
- **Schema v1:**
  - `Dashboard`:
    - `{ schemaVersion: 1, id, name, folder: string | null, kind, revision: int ≥ 0, createdAt: int ms, updatedAt: int ms, layout: { cols: 12 | 24, items: LayoutItem[] }, gadgets: Gadget[] }`;
    - `LayoutItem` is `{ gadgetId, x, y, w, h }`: integers, with `x + w ≤ cols` and `w, h ≥ 1`.
  - `Gadget`:
    - `{ id, title, source: Ident, query: JsonData, transforms: { op: Ident, params: JsonData }[], visualization: { type: Ident, options: JsonData }, display: JsonData, time: TimeSpec, refresh: RefreshSpec, links: GadgetLink[] }`;
    - `Ident` matches `^[a-z][a-z0-9_.-]{0,63}$`;
    - `TimeSpec` is `{kind:'live'} | {kind:'relative', lastMs} | {kind:'absolute', fromMs, toMs}`, with `fromMs < toMs`;
    - `RefreshSpec` is `{kind:'manual'} | {kind:'interval', everyMs}`, with `1000 ≤ everyMs ≤ 86_400_000`;
    - `GadgetLink` is `{ toGadget: id, field: Ident }`;
    - each gadget has its own `time` and `refresh`, per "Each gadget is independent".

- [ ] **Step 1: Write the failing tests.** Start from a fixture `validDashboard()`.
  - `a valid dashboard passes and round-trips through JSON unchanged`: `JSON.parse(JSON.stringify(d))` is deep-equal to `d`, and it validates.
  - `an unknown key is rejected at any depth`. Use the cases `{ ...d, script: 'x' }` and a gadget with `onLoad`. Expect an error containing `script: unknown key`.
  - `__proto__, constructor and prototype keys in query data are rejected`. Build the input with `JSON.parse('{"__proto__":{}}')`.
  - `query deeper than 8 or larger than 16 KiB is rejected`.
  - `a layout item naming a missing gadget fails with its path`.
  - `a link to a missing gadget, or to itself, fails`.
  - `a layout item past the column count fails`. Use `x: 10, w: 4, cols: 12`.
  - `more than 200 gadgets, or a 121-character name, fails`.
  - `an interval refresh below 1000 ms fails; an absolute time with from >= to fails`.
- [ ] **Step 2: Run and confirm it fails.** Run `npx vitest run lib/__tests__/dashboards-schema.test.ts`. Expected: FAIL, because the module does not exist.
- [ ] **Step 3: Implement `schema.ts`.** Write the walker with one closed-object checker, `checkKeys(obj, allowed, path, errors)`. It collects every error and does not stop at the first.
- [ ] **Step 4: Run again.** Expected: PASS.
- [ ] **Step 5: Commit.** Message: `KAN-418: dashboard configuration schema v1 and validator`.

### Task 2: Migration registry

**Files:**
- Create: `lib/dashboards/migrate.ts`
- Test: `lib/__tests__/dashboards-migrate.test.ts`

**Interfaces:**
- **Consumes:** `CURRENT_SCHEMA_VERSION` and `validateDashboard` from Task 1.
- **Produces:**
  - `type Migration = (doc: Record<string, unknown>) => Record<string, unknown>`. Migration `n` upgrades version `n` to `n+1`.
  - `MIGRATIONS: Readonly<Record<number, Migration>>`. It is empty in v1.
  - `migrate(raw: unknown, registry = MIGRATIONS, current = CURRENT_SCHEMA_VERSION): MigrateResult`, where `MigrateResult` is one of:

    ```
    | { status: 'ok'; dashboard: Dashboard; migratedFrom: number | null }
    | { status: 'read_only'; reason: 'future_version' | 'migration_failed'; detail: string; version: number }
    | { status: 'corrupt'; detail: string }
    ```

- [ ] **Step 1: Write the failing tests.** Use a test registry where `current = 2` and migration `1` renames `name` to `title`. Pass both as parameters.
  - `a v1 document migrates to v2 in memory and reports migratedFrom 1`. It must leave the input object unmutated, so deep-copy before migrating.
  - `a current-version document returns migratedFrom null`.
  - `a newer version opens read_only future_version`.
  - `a migration that throws gives read_only migration_failed with the message`.
  - `a migration whose output fails validation gives read_only migration_failed`.
  - `a missing or non-integer schemaVersion is corrupt`.
- [ ] **Step 2: Run and confirm it fails.**
- [ ] **Step 3: Implement `migrate.ts`.** Apply the registry from the file's version up to `current`, deep-copying with `structuredClone`, and validate only at the end. A gap in the registry counts as `migration_failed`.
- [ ] **Step 4: Run again.** Expected: PASS.
- [ ] **Step 5: Commit.** Message: `KAN-418: forward migrations with a read-only fallback`.

### Task 3: File store

**Files:**
- Create: `lib/dashboards/store.ts`
- Test: `lib/__tests__/dashboards-store.test.ts`, run in a temp `DASHBOARD_DIR` from `mkdtemp`.

**Interfaces:**
- **Consumes:**
  - `migrate` from Task 2 and `validateDashboard` and `LIMITS` from Task 1;
  - `atomicWriteJson`, `removeTempFiles` and `SerialWrites` from `lib/enrichment/fs-util.ts`. Import them; don't move them.
- **Produces:** `class DashboardStore`, with:
  - `constructor(dir: string, opts: { now?: () => number; registry?: Record<number, Migration>; current?: number } = {})` (defaults: `Date.now`, `MIGRATIONS`, `CURRENT_SCHEMA_VERSION`);
  - `list(): Promise<DashboardListEntry[]>`, where an entry is `{ id, name, folder, kind, revision, updatedAt, status: 'ok' | 'read_only' | 'corrupt', detail?: string }`;
  - `get(id): Promise<StoreGet>`, where `StoreGet` is a `MigrateResult` or `{ status: 'not_found' }`;
  - `create(input: { name; folder?; kind: 'personal' | 'template' }): Promise<Dashboard>`. It assigns a server `id` and sets `revision: 0`, `layout: {cols: 12, items: []}` and `gadgets: []`.
  - `save(id, dashboard: Dashboard, baseRevision: number): Promise<SaveResult>`. It increments `revision` and sets `updatedAt`. `SaveResult` is one of:
    - `{ok: true, dashboard}`;
    - `{ok: false, reason: 'not_found' | 'revision' | 'corrupt' | 'read_only' | 'system' | 'invalid' | 'id_mismatch', errors?}`.
  - `delete(id, baseRevision): Promise<{ok: true} | {ok: false, reason: 'not_found' | 'revision' | 'corrupt' | 'system'}>`.
  - `getDashboardStore(): DashboardStore`, a relay singleton on `global.__dashboardStore` that resolves `DASHBOARD_DIR` or the default.
  - Every write goes through one `SerialWrites` queue. The first use creates the directory (0700) and runs `removeTempFiles` for each file.

- [ ] **Step 1: Write the failing tests.**
  - `create writes <id>.json mode 0600 in a 0700 dir, and get returns it`.
  - `save with the current baseRevision bumps revision; a stale baseRevision is refused with revision and the file is unchanged`. Compare the file bytes before and after.
  - `an invalid JSON file is listed corrupt, get reports corrupt, and save and delete refuse it with the bytes unchanged`.
  - `a future-version file opens read_only and save refuses it`.
  - `the first save after a migration keeps the old file as <id>.v1.json`. Inject a test registry through `opts.registry` and `opts.current`.
  - `a symlinked file is reported corrupt and never read`. Use `lstat`; the symlink target must stay unread.
  - `the directory is refused if it is a symlink or not 0700`.
  - `a leftover temp file is removed and the saved file is unchanged`.
  - `a 501st dashboard is refused; a file over 1 MiB is corrupt`.
  - `system dashboards cannot be created, saved or deleted`.
  - `save refuses a body whose id differs from the path id`.
- [ ] **Step 2: Run and confirm it fails.**
- [ ] **Step 3: Implement `store.ts`.**
  - Read with `lstat` first, then `readFile` with a size check against `LIMITS.maxFileBytes`.
  - Check the directory the way `lib/agent-auth.ts:15` does: not a symlink, owned by this uid, mode 0700.
- [ ] **Step 4: Run again.** Expected: PASS.
- [ ] **Step 5: Commit.** Message: `KAN-418: relay file store for dashboard configuration`.

### Task 4: API routes and the flag

**Files:**
- Create: `app/api/dashboards/route.ts` (GET list, POST create) and `app/api/dashboards/[id]/route.ts` (GET, PUT `{dashboard, baseRevision}`, DELETE `?revision=<n>`).
- Create: `lib/dashboards/flag.ts`, with `dashboardsEnabled(): boolean`, which is `process.env.DASHBOARDS === '1'`.
- Modify: `docs/feature-flags.md` (a new row), `.env.example` (`# DASHBOARDS=`, `# DASHBOARD_DIR=`), and `docs/security.md`, which gets one line for the new routes under the relay routes list.
- Test: `lib/__tests__/dashboards-route.test.ts`, with the request stub in the style of `geoip-control-route.test.ts`.

**Interfaces:**
- **Consumes:** `getDashboardStore` from Task 3, `rejectUnlessRelayCaller` from `lib/relay-auth/guard.ts`, and `rejectIfCrossSite` from `lib/same-origin.ts`.
- **Produces:**
  - **Order of checks on every handler:** the caller guard, then the cross-site guard, then the flag (`404 {error:'dashboards_disabled'}`), then the id regex (`400 {error:'invalid_id'}`), then the body. The body is read as text and refused with `413` above 1 MiB before parsing.
  - **Status mapping:**
    - `not_found` → 404;
    - `revision`, `corrupt`, `read_only` and `system` → 409 `{error: reason, detail?}`;
    - `invalid` and `id_mismatch` → 400 `{error, errors}`;
    - GET of a read-only or corrupt dashboard → 200 with `{status, reason, detail, dashboard?}`. The UI then opens it read-only and shows the error; nothing on this path writes.

- [ ] **Step 1: Write the failing tests.**
  - `with DASHBOARDS unset every method returns 404 dashboards_disabled and the store is never called`.
  - `a cross-site request is refused before the flag check`.
  - `with RELAY_CALLER_AUTH=1 and no session, the caller guard refuses first`. Follow the existing caller-guard test helper.
  - `a non-UUID id is 400 invalid_id`. Use the cases `../x` and `ABC`.
  - `a body over 1 MiB is 413`.
  - `PUT with a stale revision is 409 revision`.
  - `GET of a corrupt dashboard returns 200 status corrupt`.
  - `POST then GET round-trips`.
- [ ] **Step 2: Run and confirm it fails.**
- [ ] **Step 3: Implement both route files and `flag.ts`, and update the docs.**
- [ ] **Step 4: Run the route tests, then `npx playwright test -c playwright.relay-auth.config.ts`.** That suite is required because this adds API routes. Expected: PASS.
- [ ] **Step 5: Commit.** Message: `KAN-418: /api/dashboards behind DASHBOARDS=1`.

### Task 5: Draft state and `useDashboardDraft`

**Files:**
- Create: `lib/dashboards/draft.ts` and `components/dashboards/useDashboardDraft.ts`.
- Test: `lib/__tests__/dashboards-draft.test.ts` (pure) and `lib/__tests__/use-dashboard-draft.test.tsx` (`// @vitest-environment jsdom`).

**Interfaces:**
- **Consumes:** the `Dashboard` type from Task 1, and the routes from Task 4 through `fetch`.
- **Produces:**
  - **Pure draft functions:**
    - `DraftState = { saved: Dashboard; draft: Dashboard; dirty: boolean }`;
    - `openDraft(saved)`;
    - `editDraft(state, update: (d: Dashboard) => Dashboard)`, where `dirty` is a structural comparison against `saved`;
    - `discardDraft(state)`;
    - `acceptSaved(state, saved)`.
  - **`useDashboardDraft(id: string)`** returns `{ state, readOnly: null | {reason, detail}, edit, discard, save: () => Promise<SaveOutcome>, error }`:
    - `save` PUTs with `baseRevision = state.saved.revision`;
    - on 409 `revision`, `save` keeps the draft and returns `{ok:false, reason:'revision'}`. It never retries automatically and never overwrites;
    - while `dirty`, it registers `beforeunload` (`event.preventDefault()`) and removes it when the draft is clean or the component unmounts.

- [ ] **Step 1: Write the failing tests.**
  - `edit marks dirty; editing back to the saved value clears dirty`.
  - `discard restores the saved version`.
  - `the saved version is never changed by edit`.
  - `beforeunload is prevented only while dirty`. Dispatch a cancelable `beforeunload` and check `defaultPrevented`.
  - `save sends baseRevision and, on 409, keeps the draft and saved unchanged`. Stub `fetch`.
  - `a read_only GET exposes readOnly and edit is a no-op`.
- [ ] **Step 2: Run and confirm it fails.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run again.** Expected: PASS.
- [ ] **Step 5: Commit.** Message: `KAN-418: draft state with manual save, discard and leave prompt`.

### Task 6: Full checks and handoff docs

- [ ] Run `npx vitest run`, `tsc --noEmit` (with the main checkout's `node_modules/.bin/tsc`), `npm run lint`, `node .github/scripts/check-agent-docs-sync.mjs`, the default Playwright suite, the relay-auth Playwright suite, and the manual bind grep.
  - Expected: all pass apart from the 5 known macOS `follow-replay-audit` failures.
  - No Rust change, so Rust checks are not needed.
- [ ] Add the KAN-418 entry to `.ai/TEST_STATUS.md` with the real results. Add the `lib/dashboards/` row to CLAUDE.md §3 and AGENTS.md §3 only if James wants it listed.
- [ ] Commit with the message `KAN-418: test status`.
