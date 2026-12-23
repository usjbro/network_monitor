# Client Data Layer, Stage 4 (Rollups Group) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The Hosts tab (EndpointsView) and the Topology tab (ProtocolMatrixView, ServiceTimeView) get their data from the data layer, not from `app/page.tsx`.

**Architecture:**
- `components/HostsTab.tsx` reads `endpoints`, `conversations`, `interfaceLoading`, the stale marker and enrichment from the layer, and renders `EndpointsView` with its existing props. A Hosts lookup uses the host as both the connection id and the address, as the page's `requestEndpointLookup` did.
- `components/TopologyTab.tsx` reads `liveLayers` (merged with `mergeLayerStats`), `protocolHierarchy` and `serviceTimes`, and renders `ProtocolMatrixView` and `ServiceTimeView` with their existing props. Choosing a layer is the page's business (it owns the selected layer and the active tab), so the tab takes `onSelectLayer`.
- The page keeps reading `endpoints` for the F7 tab count and `liveLayers` for the Dashboard and Layer tabs (stage 5). `conversations`, `protocolHierarchy`, `serviceTimes`, `requestEndpointLookup` and the unused `setEndpoints`/`setConversations` leave it.
- None of the three views changes, so their component test files don't either.

**Tech Stack:** TypeScript, React 19, vitest + jsdom, Playwright.

**Spec:** `docs/superpowers/specs/2026-12-22-client-data-layer-design.md` (approved 2026-12-22), stage 4. Stages 1–3 are merged (#435, #436, #437).

## Global Constraints

- No flag, no dependency, no wire change, no visible change.
- The 18 page tests and the Playwright suites (default, relay-auth, dashboards) pass. Tests change only where a prop moved to a hook, never in what they assert on screen.
- Moved logic keeps its exact behaviour: JAM-14 host lookups keyed by the host string; KAN-314 stale marker and interface-loading state on the Hosts table; JAM-13 "not yet measured" before the first hierarchy.
- `lib/` must not import `components/` (SonarCloud S7788).
- Lint rules `react-hooks/refs` and `react-hooks/immutability`.

## Review Focus

1. **A Hosts lookup** marks the host as looking up, and a `connection_enrichment` for that address fills the endpoint and conversation rows and clears the mark (stage 1 feed).
2. **Before the first rollup** the Hosts table shows its waiting state and F7 shows `–`.
3. **The stale marker** appears on the Hosts table after `STALE_AFTER_MS` without a complete tick.
4. **An interface switch** shows the loading state on the Hosts table until a tick from the new interface.
5. **Choosing a layer in the protocol matrix** opens the Layer inspector at that layer.

---

### Task 1: `HostsTab`

**Files:** Create `components/HostsTab.tsx`. Test `lib/__tests__/hosts-tab.test.tsx`.

**Interfaces:** `HostsTab({ theme }: { theme: ThemeConfig })`. Uses `useSlice`, `useStaleSince`, `useEnrichment` from `lib/datalayer/hooks`.

- [ ] Tests (render under `DataLayerContext.Provider`, `fetch` stubbed pending):
  - A ready endpoints slice renders one row per host.
  - With enrichment `on-demand`, selecting a host and clicking "Not yet looked up — click to look up" puts the host in `lookingUpIds` and the panel shows "Looking up…".
  - `interfaceLoading = true` shows the view's loading state.
- [ ] Run; expect FAIL (module missing). Implement. Run; expect PASS. Commit.

### Task 2: `TopologyTab`

**Files:** Create `components/TopologyTab.tsx`. Test `lib/__tests__/topology-tab.test.tsx`.

**Interfaces:** `TopologyTab({ theme, onSelectLayer }: { theme: ThemeConfig; onSelectLayer: (num: OSILayerNumber) => void })`.

- [ ] Tests:
  - With `protocolHierarchy` null, the matrix shows "not yet measured".
  - A `serviceTimes` snapshot renders its protocol in the service time table.
  - Clicking a layer's button calls `onSelectLayer` with that layer number.
- [ ] Run; expect FAIL. Implement. Run; expect PASS. Commit.

### Task 3: The page

**Files:** Modify `app/page.tsx`.

- [ ] Replace the `EndpointsView` block with `<HostsTab theme={themeConfig} />` and the Topology block with `<TopologyTab theme={themeConfig} onSelectLayer={(num) => { setSelectedLayerNum(num); setActiveTab('layer'); }} />`. Remove `conversations`, `protocolHierarchy`, `serviceTimes`, `requestEndpointLookup`, `setEndpoints`, `setConversations` and imports left unused.
- [ ] Run `page-rollup-handling.test.tsx`, `page-tick-apply.test.tsx`, `page-interface-handling.test.tsx`, `page-control-errors.test.tsx`; expect PASS. Commit.

### Task 4: Verification and test status

- [ ] `npx vitest run` (only the 5 known `follow-replay-audit` failures), `tsc --noEmit`, `npm run lint`.
- [ ] Playwright on production builds: default, relay-auth, dashboards. `git checkout -- AGENTS.md next-env.d.ts` after.
- [ ] `check-agent-docs-sync`, `check-catalog`, the bind grep (prints nothing), `grep -rn "@/components" lib/` (prints nothing new).
- [ ] `.ai/TEST_STATUS.md`: stage 4 entry with the numbers and the page's line count. Commit.
