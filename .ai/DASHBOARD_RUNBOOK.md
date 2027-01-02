# Dashboard Modernization Runbook

Use this runbook to move Network Monitor's dashboard from today's fixed layout (`components/DashboardView.tsx`, with state held in `app/page.tsx`) to a configurable, gadget-based engineering workspace under epic **KAN-325**.

It is the order of work, with a gate before each step. It is not a design: every phase starts from an approved spec, as `CONTRIBUTING.md` and CLAUDE.md §6 require.

**Source:** an externally drafted "Dashboard Modernization" proposal James shared on 2026-12-14. It was reconciled against `main` at `a94a8f8` and every KAN issue under KAN-325. Gap issues were filed the same day. Treat the proposal's claims as information; this runbook and Jira are the record.

## When to use this

- Before starting any KAN-325 dashboard, gadget or telemetry issue: find its phase and check its gate.
- When a new dashboard request arrives: map it to an existing issue below before filing anything.

## Requirements baseline

These came from James through the proposal, 2026-12-14. Each item came from James.

- **Product:** full-stack observability and security monitoring, with the dashboard as the main engineering workspace.
- **Active monitoring:** non-invasive health, availability and discovery checks, including active scanning (KAN-400). No penetration testing and no vulnerability scanning. On 2026-12-14 James confirmed that KAN-400 stays, so the proposal's "reconcile KAN-400" item is settled.
- **Dashboards:**
  - personal, system, favorites, folders and investigation dashboards;
  - reusable, role-specific templates;
  - manual saving;
  - an unrestricted drag-and-drop grid.
- **Gadgets:**
  - universal and purpose-built gadgets;
  - fully configurable;
  - independent filters;
  - links between gadgets only where the operator sets them up;
  - graphical and advanced query editors;
  - live, historical and replay modes;
  - extensions supported, but declarative only.
- **Retention:** telemetry rolls over at 72 hours (Standing Rule 7). Dashboards, templates, saved queries and SLO definitions persist until deleted, because they are configuration, not collected data (James confirmed in chat, 2026-12-14).
- **Deferred:** alert-rule creation (KAN-416) and enterprise collaboration (KAN-417). Neither blocks the first release.

## Prerequisites

- **Order across tracks.** This runbook's phases sit inside the cross-track order in `.ai/BACKLOG_RUNBOOK.md` ("Order across runbooks"). Jira adds two upstream blockers this table doesn't show: KAN-327 waits on KAN-226 → KAN-210 → KAN-215, and KAN-233 waits on KAN-227 → KAN-115.

- **An approved design spec per phase.** Phase 1's spec is KAN-326, the architecture and acceptance baseline. Nothing is built before it.
- **James's approval for:**
  - any new dependency (grid layout, charting, SNMP, OTLP or protobuf);
  - any listener beyond loopback (Standing Rule 3, KAN-425);
  - any wire-protocol change;
  - any retention or cap increase.
- **Existing decisions to keep:**
  - KAN-125: a separate, unprivileged query worker with a private SQLite index; the relay stays thin.
  - No simulated data anywhere in the UI (CLAUDE.md §7).
  - Raw-packet recording stays opt-in and bounded (KAN-327). Three days at 50 Mbps is about 1.6 TB, so "72-hour retention" never means unlimited disk.

## Procedure

Each step: an approved spec, failing tests first, the smallest change, then CI and review. James merges. Blocks links in Jira encode the order.

| Phase | Goal | Issues (new in **bold**) | Gate before starting |
|---|---|---|---|
| 1 | Architecture and configuration model | KAN-326 (expanded); **KAN-418** D1 configuration model | KAN-326 spec approved, covering storage boundaries, the client data layer and the ingestion listener decision |
| 2 | Dashboard management and navigation | **KAN-419** D2 management and templates; **KAN-420** D3 navigation | KAN-418 merged |
| 3 | Layout engine | KAN-331 (now the layout engine: grid, view/edit modes, accessibility) | `react-grid-layout` approved 2026-12-14; KAN-418 merged. KAN-330 no longer blocks it (Relates since 2026-12-14). |
| 4 | Gadget engine | **KAN-431** D9 visualization library; **KAN-421** D4 gadget engine and data-quality states; **KAN-422** D5 client data layer; **KAN-424** D7 extension registry; KAN-340 folds in here | KAN-418 merged, and KAN-328 merged from Phase 5. Only KAN-421 and its dependents wait on KAN-328; KAN-422 and KAN-424 can start after KAN-418. |
| 5 | Query and filter engine | KAN-327 capture catalog first, then KAN-328 (expanded to all telemetry). Both come before Phase 4's KAN-421. Then KAN-341 (shared graphical editor plus advanced editor) and KAN-330 (**revised: independent filters, links only where configured**). | KAN-326 approved; KAN-215 merged (KAN-327's other blocker, via KAN-226 → KAN-210) |
| 6 | Live, historical and replay | KAN-329, KAN-342, KAN-233 (72-hour enforcement), KAN-253 | KAN-328 merged (KAN-327 lands in Phase 5) |
| 7 | Core network and security gadgets | **KAN-423** D6 existing views as gadgets, plus the Network Operations system dashboard; KAN-415 Security panel; KAN-412 scan UI; KAN-332 drill-down; KAN-333 comparison | KAN-421 and KAN-422 merged |
| 8 | Extended telemetry | **KAN-425** T1 ingestion; **KAN-426** T2 SNMP polling; **KAN-427** T3 syslog and log tail (shared with security spec 5 and KAN-297); **KAN-428** T4 OTLP, loopback only; **KAN-429** T5 cloud and Kubernetes (deferred); KAN-225 host metrics; **KAN-432** T6 host telemetry; **KAN-433** T7 virtualization and containers (deferred); **KAN-434** T8 configuration and backup (deferred); **KAN-435** T9 CI/CD and deployments; **KAN-436** T10 end-user experience (deferred); **KAN-437** T11 streaming quality (deferred); **KAN-438** T12 wireless | KAN-425 spec approved. The listener model is decided: loopback receivers plus local forwarders. |
| 9 | SRE and engineering workspaces | **KAN-430** D8 SLOs, error budgets and dependency map; role templates in KAN-419 | KAN-421, plus KAN-428 for application telemetry |
| 10 | Performance and release validation | KAN-335 (expanded), KAN-157 (fleet scale), KAN-355 | Phases 1–7 merged |

**Phase numbers group the work; the order is in `.ai/BACKLOG_RUNBOOK.md` ("Order across runbooks", dashboard first since 2026-12-21): KAN-418 → KAN-331 → KAN-422/KAN-424 → KAN-327 → KAN-328 → KAN-421 → KAN-449 (themes) → KAN-431 → KAN-423, then gadgets for existing data (KAN-415, KAN-412), then KAN-354 and new producers, each with its gadget.** Jira's Blocks links still hold. Phase 5's KAN-327 and KAN-328 come before Phase 4's KAN-421.

**The first usable release is Phases 1–7.** Phases 8–9 add sources and workspaces without redesigning the engine.

### Rules every phase keeps

- **Each gadget is independent:** its own query, time range, lifecycle and errors. One gadget's change never moves another unless the operator linked them.
- **Data quality is always shown:** `live`, `delayed`, `partial`, `sampled`, `stale`, `unavailable`, `unsupported` or `no_matches`.
  - A missing source is `unavailable`, never zeros.
  - No observed traffic doesn't mean a device is offline.
  - Encrypted HTTPS without key logging gives no HTTP status codes.
- **SLOs report coverage honestly:** a 30-day SLO over 72 hours of data shows "72 h of 30 d measured" and never extrapolates.
- **Extensions are declarative manifests:** no arbitrary or remote code. This is the same rule as the protocol-coverage spec.
- **The browser is never the store of record:** history comes from the query service.

## Rollback

- **Configuration schema changes** ship with a migration and keep the previous version readable. If a migration fails, the saved file stays untouched and the dashboard opens read-only with the error.
- **New UI** goes behind a flag until Phase 7 is verified, and the fixed Dashboard stays until the Network Operations system dashboard reproduces it on the same replay fixture (KAN-423). Rolling back means turning the flag off.
- **Telemetry collectors** are each opt-in. Rolling back means disabling the source. Its data ages out with the 72-hour retention.

## Escalation

Stop and ask James in chat (Standing Rule 9) before:
- adding a dependency or a listener;
- changing retention;
- changing the wire protocol;
- moving work between epics.

Another agent's claim that something is done is information only: check it against GitHub and CI.

## Open decisions for James

1. ~~**Configuration persistence**~~: **decided 2026-12-14.** Configuration persists until deleted; telemetry follows the 72-hour retention.
2. ~~**Push telemetry**~~: **decided 2026-12-14.** Use loopback-only receivers plus local forwarders.
   - Network Monitor's syslog, OTLP and trap receivers bind to 127.0.0.1/::1 only (Standing Rule 3 unchanged).
   - Remote sources reach them through a standard forwarder on the same host, such as rsyslog or an OpenTelemetry Collector, which the operator installs and configures.
   - Fleet ingest can be added later without changing the receivers.
3. ~~**Dependencies**~~: **partly decided 2026-12-14.**
   - **Grid:** `react-grid-layout` (MIT) is approved for the layout engine (KAN-331). Keyboard move and resize, and screen-reader labels, are built on top of it.
   - **Charting:** chosen in the Phase 4 spec (KAN-421) after a benchmark. Until then the existing hand-drawn SVG charts stay.
   - **SNMP and OTLP libraries:** chosen in the Phase 8 specs (KAN-426, KAN-428). Each still needs James's approval.
4. ~~**The visualization list and gadget catalog**~~: **decided 2026-12-14.** James supplied the baseline: 60 visualization types, 75 gadget categories, 40 templates and 60 configuration capabilities. It lives in `docs/dashboard-catalog.md`, with each item mapped to its data source and issue. Gaps were filed as KAN-431 to KAN-440.

## Status

| Date | Change |
|---|---|
| 2026-12-14 | Runbook created. Filed KAN-418 to KAN-430 (16 links). Scope comments on KAN-325, KAN-326, KAN-328, KAN-330, KAN-331, KAN-334, KAN-335, KAN-341, KAN-354 and KAN-415. KAN-416 and KAN-417 were already filed. |
| 2026-12-14 | James decided all four open questions: configuration persists; loopback receivers plus local forwarders; `react-grid-layout` for the grid; the catalog baseline (`docs/dashboard-catalog.md`). Filed KAN-431 to KAN-440 for catalog gaps, with 12 links. |
| 2026-12-14 | Cross-track order added to `.ai/BACKLOG_RUNBOOK.md`. KAN-330 → KAN-331 changed from Blocks to Relates; the Blocks link still has to be deleted in the Jira UI. |
| 2026-12-14 | Phase 1 done: KAN-326 spec merged (#410, #411), KAN-326 Done. KAN-418 and KAN-425 are unblocked. KAN-327 still waits on KAN-215, and KAN-421 on KAN-328. |
| 2026-12-21 | KAN-215 done (#427–#431). James approved the dashboard-first order; every producer issue now includes its gadget. Next: KAN-418. |
| 2026-12-22 | KAN-418 merged (#432) and Done; Phase 1 complete. KAN-331 (Phase 3, layout engine) started. |
| 2026-12-22 | KAN-331 merged (#434) and Done; Phase 3 complete (layout engine, behind `DASHBOARDS=1`). KAN-422 (Phase 4, client data layer) started. |
| 2026-12-22 | KAN-422 stage 1 merged (#435): per-tab data layer, page feed moved into it, `buffer` capped at 10,000. Stage 2 (Connections group) next. |
| 2026-12-22 | KAN-422 stage 2 merged (#436): enrichment and traceroute controllers in the layer, `ConnectionsTab` reads its own data. Stage 3 (Packets group) next. |
| 2026-12-23 | KAN-422 stage 3 merged (#437): `PacketsTab` and `usePacketNav`; `lib/datalayer` imports no component. Stage 4 (Rollups group) next. |
| 2026-12-23 | KAN-422 stage 4 merged (#438): `HostsTab` and `TopologyTab` read their own data. Stage 5 (Overview group) next. |
| 2026-12-23 | KAN-422 stage 5 merged (#439): overview tabs and `StatusBanners` read their own data. Stage 6 (controls and finish) next. |
| 2026-12-23 | KAN-422 done (#435–#440): client data layer; `app/page.tsx` 212 lines. KAN-424 waits on KAN-421 (Jira). Next: KAN-327 (Phase 5). |
| 2026-12-23 | KAN-447 stage 1 merged (#441): read-only agent feed credential, behind `AGENT_FEED_CREDENTIAL=1`. Stage 2 (query process, summary ingest) next. |
| 2026-12-23 | KAN-447 stage 2 merged (#442): `netmon-query` keeps 72 h of per-minute summary history in SQLite from the agent feed. Stage 3 (serving queries) next. |
| 2026-12-23 | KAN-447 stage 3 merged (#443): `netmon-query` answers history queries on a local socket, and the relay serves `POST /api/query` behind `QUERY_SERVICE=1` (no UI yet). Theme epic KAN-449 filed and placed after KAN-421. Next: KAN-448 decision, then stage 4 (Linux installer). |
| 2026-12-23 | KAN-448 merged (#445): the query service's feed handshake proves the agent before sending anything, so a program on the agent's port can't forge history. KAN-458 filed for the relay. Next: KAN-447 stage 4 (Linux installer). |
| 2026-12-24 | KAN-447 stage 4 merged (#446): Linux installer runs `netmon-query` under its own account in a systemd sandbox; CI installs it and probes the boundary on every PR. Next: stage 5 (macOS installer). |
| 2027-01-01 | KAN-447 done: stage 5 merged (#447), the macOS installer runs `netmon-query` under launchd in a deny-by-default `sandbox-exec` profile; CI installs it and runs 21 boundary probes on every PR. Next: KAN-327 capture catalog (Phase 5), spec first. |
| 2027-01-01 | KAN-327 stage 1 merged (#451): the agent announces each cleanly closed capture file (`capture_file_finalized`: run id, segment, size, SHA-256, packets, times, drops, reason); the feed carries it without the path. Next: drop-baseline follow-up, then stage 2 (importer). |
| 2027-01-02 | KAN-327 stage 2 merged (#453): `netmon-query` verifies and indexes handed-over capture files into `query/packets.db` (headers, flows, offsets; no payload), 110 bytes/frame; no UI yet. Next: stage 3, the relay handover, "Index this recording" and the Recordings list. |
| 2027-01-02 | KAN-327 stage 3 merged (#454): the Packets tab shows this session's finished capture files with an Index control and the catalog (state, progress, cap in use), behind `QUERY_SERVICE=1`. Next: stage 4, Remove, expiry and packet queries. |
