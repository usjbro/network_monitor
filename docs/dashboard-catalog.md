# Dashboard Catalog

**Status:** the requirements baseline James supplied in chat on 2026-12-14. It's the answer to the runbook's open decision 4, replacing the earlier "15 visualization types and 21 categories". It has 60 visualization types, 75 gadget categories, 40 templates and 60 configuration capabilities.

This is a scope catalog, **not** a list of components or issues. Visualizations share rendering engines (KAN-431), and gadgets share the query and telemetry layers. Each row is mapped to its data source and Jira issue against `main` on 2026-12-14. Issues **in bold** were filed that day for gaps.

**Status key:**
- ✅ A data source exists in the code today. The gadget still needs the engine (KAN-421).
- 🟡 Planned. The source is tracked in the issue shown.

Scope limits carried over from James: no penetration testing, no vulnerability scanning or exploitation, non-invasive active monitoring only, 72-hour telemetry retention, manual saving, independent gadget filters. Alerting (KAN-416) and enterprise features (KAN-417) are deferred.

Gadgets never show simulated data or invented host metrics (CLAUDE.md §7). A category whose source isn't available reports `unavailable` or `unsupported`.

## 1. Visualization types (60) — KAN-431

| # | Type | Group | Rendering engine | Existing code |
|---|---|---|---|---|
| 1 | Line chart | General charts and metrics | cartesian | IoGraphView |
| 2 | Multi-series line chart | General charts and metrics | cartesian | IoGraphView |
| 3 | Area chart | General charts and metrics | cartesian | DashboardView bandwidth |
| 4 | Stacked area chart | General charts and metrics | cartesian |  |
| 5 | Percentage-stacked area chart | General charts and metrics | cartesian |  |
| 6 | Vertical bar chart | General charts and metrics | cartesian | ProtocolMatrixView (bars) |
| 7 | Horizontal bar chart | General charts and metrics | cartesian |  |
| 8 | Grouped bar chart | General charts and metrics | cartesian |  |
| 9 | Stacked bar chart | General charts and metrics | cartesian |  |
| 10 | Percentage-stacked bar chart | General charts and metrics | cartesian |  |
| 11 | Pie chart | General charts and metrics | radial/gauge |  |
| 12 | Donut chart | General charts and metrics | radial/gauge |  |
| 13 | Metric counter (single statistic) | General charts and metrics | stat | DashboardView KPIs |
| 14 | Multi-metric counter | General charts and metrics | stat |  |
| 15 | Radial gauge | General charts and metrics | radial/gauge |  |
| 16 | Linear gauge | General charts and metrics | radial/gauge |  |
| 17 | Bullet chart | General charts and metrics | radial/gauge |  |
| 18 | Progress bar | General charts and metrics | radial/gauge |  |
| 19 | Sparkline | General charts and metrics | cartesian |  |
| 20 | Combined line and bar chart | General charts and metrics | cartesian |  |
| 21 | Histogram | Statistical and analytical | statistical | ServiceTimeView |
| 22 | Scatter plot | Statistical and analytical | cartesian | TcpGraphsView |
| 23 | Bubble chart | Statistical and analytical | cartesian |  |
| 24 | Box-and-whisker plot | Statistical and analytical | statistical |  |
| 25 | Violin plot | Statistical and analytical | statistical |  |
| 26 | Density plot | Statistical and analytical | statistical |  |
| 27 | Heatmap | Statistical and analytical | matrix |  |
| 28 | Calendar heatmap | Statistical and analytical | matrix |  |
| 29 | Correlation matrix | Statistical and analytical | matrix |  |
| 30 | Cumulative distribution chart | Statistical and analytical | statistical |  |
| 31 | Percentile distribution chart | Statistical and analytical | statistical |  |
| 32 | Candlestick / OHLC chart | Statistical and analytical | cartesian |  |
| 33 | Control chart | Statistical and analytical | cartesian |  |
| 34 | Radar chart | Statistical and analytical | radial/gauge |  |
| 35 | Pareto chart | Statistical and analytical | cartesian |  |
| 36 | Data table | Data and event | tabular | ConnectionsView/EndpointsView |
| 37 | Pivot table | Data and event | tabular |  |
| 38 | Hierarchical tree table | Data and event | tabular |  |
| 39 | Live packet stream | Data and event | stream/timeline | PacketStreamView |
| 40 | Live log stream | Data and event | stream/timeline |  |
| 41 | Live event stream | Data and event | stream/timeline | FindingsPanel |
| 42 | Event timeline | Data and event | stream/timeline | FlowLadderView |
| 43 | State timeline | Data and event | stream/timeline |  |
| 44 | Status history chart | Data and event | stream/timeline |  |
| 45 | Status grid | Data and event | stream/timeline |  |
| 46 | Trace waterfall chart | Data and event | stream/timeline |  |
| 47 | Gantt chart | Data and event | stream/timeline |  |
| 48 | Flame graph | Data and event | stream/timeline |  |
| 49 | Network topology graph | Network and relationship | graph/flow |  |
| 50 | Service dependency graph | Network and relationship | graph/flow |  |
| 51 | Geographic map | Network and relationship | geographic |  |
| 52 | Geographic density map | Network and relationship | geographic |  |
| 53 | Geographic connection map | Network and relationship | geographic |  |
| 54 | Sankey diagram | Network and relationship | graph/flow |  |
| 55 | Chord diagram | Network and relationship | graph/flow |  |
| 56 | Traffic matrix | Network and relationship | matrix |  |
| 57 | Treemap | Network and relationship | matrix |  |
| 58 | Sunburst chart | Network and relationship | radial/gauge |  |
| 59 | Markdown and formatted text panel | Informational | informational |  |
| 60 | Image, diagram and architecture panel | Informational | informational |  |

## 2. Gadget categories (75)

| # | Category | Area | Status | Data source and issue |
|---|---|---|---|---|
| 1 | Network performance | Network engineering | 🟡 | flows + TCP samples today; active measurements KAN-226/KAN-252 |
| 2 | Packet analysis | Network engineering | ✅ | PacketStreamView, malformed-frame findings |
| 3 | Network flows | Network engineering | ✅ | ConnectionsView, rollups |
| 4 | Network interfaces | Network engineering | 🟡 | interface list today (no counters, CLAUDE.md §7); counters via SNMP KAN-426 |
| 5 | Network protocols | Network engineering | ✅ | ProtocolMatrixView, hierarchy; breadth KAN-362–KAN-399 |
| 6 | TCP analysis | Network engineering | ✅ | TcpGraphsView, retransmission/reset findings |
| 7 | UDP analysis | Network engineering | 🟡 | flows today; loss indicators need description engine KAN-370 |
| 8 | ICMP analysis | Network engineering | 🟡 | KAN-140 ICMP detail |
| 9 | DNS monitoring | Network engineering | ✅ | DNS decode, service time |
| 10 | DHCP monitoring | Network engineering | 🟡 | KAN-140 |
| 11 | ARP and neighbor discovery | Network engineering | 🟡 | KAN-140, KAN-404 |
| 12 | Routing monitoring | Network engineering | 🟡 | KAN-371, KAN-377, KAN-266 |
| 13 | Switching monitoring | Network engineering | 🟡 | KAN-426 (SNMP bridge MIBs), **KAN-440** (LLDP/CDP/STP) |
| 14 | VLAN and subnet monitoring | Network engineering | 🟡 | 802.1Q tags decoded today; segments KAN-5 |
| 15 | Wireless networking | Network engineering | 🟡 | **KAN-438**, KAN-234 |
| 16 | Internet and ISP monitoring | Network engineering | 🟡 | traceroute today; KAN-6, KAN-252 |
| 17 | VPN and tunnel monitoring | Network engineering | 🟡 | KAN-142, KAN-378 |
| 18 | Network topology | Network engineering | 🟡 | KAN-158, **KAN-440** |
| 19 | Network path analysis | Network engineering | ✅ | traceroute (on demand); history KAN-266 |
| 20 | Geographic network analysis | Network engineering | ✅ | GeoIP/ownership enrichment (opt-in); KAN-6 |
| 21 | Network capacity planning | Network engineering | 🟡 | needs history KAN-253 + KAN-426 |
| 22 | Quality of Service (QoS) | Network engineering | 🟡 | DSCP from IP header via KAN-367 fields; queue drops via KAN-426 |
| 23 | Load balancer monitoring | Network engineering | 🟡 | KAN-427 logs, KAN-428 OTLP |
| 24 | Proxy monitoring | Network engineering | 🟡 | KAN-427, KAN-428 |
| 25 | Security monitoring | Security engineering | 🟡 | KAN-414, KAN-415, KAN-295 |
| 26 | TLS and encryption monitoring | Security engineering | ✅ | ClientHello/SNI/JA3 today; version/cipher findings in security spec 2 |
| 27 | Certificate monitoring | Security engineering | 🟡 | security spec 2, KAN-262, KAN-409 |
| 28 | Firewall monitoring | Security engineering | 🟡 | KAN-297, KAN-427 |
| 29 | Intrusion detection | Security engineering | 🟡 | KAN-295 children, security spec 2 |
| 30 | Threat intelligence | Security engineering | 🟡 | security spec 3 (not yet written) |
| 31 | Network anomaly detection | Security engineering | 🟡 | KAN-220, KAN-303 |
| 32 | Data exfiltration monitoring | Security engineering | 🟡 | KAN-303 |
| 33 | Reconnaissance detection | Security engineering | 🟡 | KAN-298 |
| 34 | Authentication monitoring | Security engineering | 🟡 | KAN-427, KAN-300 |
| 35 | Identity and access monitoring | Security engineering | 🟡 | KAN-300, KAN-427 |
| 36 | Vulnerability intelligence | Security engineering | 🟡 | security spec 4 (not yet written) |
| 37 | Security posture monitoring | Security engineering | 🟡 | KAN-414 observed_weakness, KAN-400 |
| 38 | Endpoint security monitoring | Security engineering | 🟡 | **KAN-432** |
| 39 | Security incident investigation | Security engineering | 🟡 | KAN-301, KAN-334, KAN-242 |
| 40 | Network segmentation monitoring | Security engineering | 🟡 | KAN-303, KAN-400 scopes |
| 41 | Coordinated threat detection | Security engineering | 🟡 | KAN-295 |
| 42 | Data privacy monitoring | Security engineering | 🟡 | **KAN-439** |
| 43 | Device inventory | Systems engineering and IT operations | 🟡 | KAN-247, KAN-251, KAN-400 |
| 44 | Device health | Systems engineering and IT operations | 🟡 | KAN-405, KAN-252, KAN-426 |
| 45 | Operating system monitoring | Systems engineering and IT operations | 🟡 | KAN-225, **KAN-432** |
| 46 | CPU monitoring | Systems engineering and IT operations | 🟡 | KAN-225 (local), KAN-426/KAN-428 (remote) |
| 47 | Memory monitoring | Systems engineering and IT operations | 🟡 | KAN-225, KAN-426/KAN-428 |
| 48 | Storage monitoring | Systems engineering and IT operations | 🟡 | KAN-225, KAN-428 |
| 49 | Process monitoring | Systems engineering and IT operations | 🟡 | per-connection process names today; full list **KAN-432** |
| 50 | System service monitoring | Systems engineering and IT operations | 🟡 | **KAN-432** |
| 51 | Hardware monitoring | Systems engineering and IT operations | 🟡 | **KAN-432**, KAN-426 |
| 52 | Virtualization monitoring | Systems engineering and IT operations | 🟡 | **KAN-433** (deferred) |
| 53 | Configuration monitoring | Systems engineering and IT operations | 🟡 | **KAN-434** (deferred) |
| 54 | Backup and recovery monitoring | Systems engineering and IT operations | 🟡 | **KAN-434** (deferred) |
| 55 | Software inventory | Systems engineering and IT operations | 🟡 | **KAN-432**; observed versions KAN-409 |
| 56 | HTTP and API monitoring | Software engineering and application observability | ✅ | cleartext HTTP decode + service time today; HTTPS via osi-inspect or KAN-428 |
| 57 | Application performance monitoring (APM) | Software engineering and application observability | 🟡 | KAN-428 |
| 58 | Distributed tracing | Software engineering and application observability | 🟡 | KAN-428 |
| 59 | Database monitoring | Software engineering and application observability | 🟡 | KAN-385 decoders, KAN-428 |
| 60 | Cache monitoring | Software engineering and application observability | 🟡 | KAN-385, KAN-428 |
| 61 | Message queue monitoring | Software engineering and application observability | 🟡 | KAN-380, KAN-384, KAN-428 |
| 62 | Application profiling | Software engineering and application observability | 🟡 | KAN-428 (OTLP profiles signal) |
| 63 | Logs and events | Software engineering and application observability | 🟡 | KAN-427 |
| 64 | Application dependency monitoring | Software engineering and application observability | 🟡 | KAN-430, flows |
| 65 | End-user experience monitoring | Software engineering and application observability | 🟡 | **KAN-436** (deferred) |
| 66 | Streaming quality monitoring | Software engineering and application observability | 🟡 | **KAN-437** (deferred) |
| 67 | Cloud infrastructure monitoring | Cloud, DevOps, platform engineering and SRE | 🟡 | KAN-429 (deferred) |
| 68 | Container monitoring | Cloud, DevOps, platform engineering and SRE | 🟡 | **KAN-433** (deferred), KAN-429 |
| 69 | Kubernetes monitoring | Cloud, DevOps, platform engineering and SRE | 🟡 | KAN-429 (deferred) |
| 70 | CI/CD monitoring | Cloud, DevOps, platform engineering and SRE | 🟡 | **KAN-435** |
| 71 | Deployment and release monitoring | Cloud, DevOps, platform engineering and SRE | 🟡 | **KAN-435** |
| 72 | Site reliability engineering | Cloud, DevOps, platform engineering and SRE | 🟡 | KAN-430 |
| 73 | Synthetic monitoring | Cloud, DevOps, platform engineering and SRE | 🟡 | KAN-226, KAN-252, KAN-262, KAN-405 |
| 74 | Monitoring platform health | Cloud, DevOps, platform engineering and SRE | ✅ | capture_stats, delivery_status today; KAN-354/KAN-355 |
| 75 | Custom analytics | Cloud, DevOps, platform engineering and SRE | 🟡 | KAN-421, KAN-328 |

10 categories have a data source today and 65 are planned. Every planned category has an issue, so none is unaccounted for.

## 3. Dashboard templates (40) — KAN-419

A template is shown only when its sources exist. Otherwise it appears as unavailable, with the reason. **First release** means its core sources exist today.

| # | Template | First release |
|---|---|---|
| 1 | Network Operations Overview | ✅ |
| 2 | Network Engineering |  |
| 3 | Network Performance |  |
| 4 | Live Packet Analysis | ✅ |
| 5 | Network Traffic Analysis | ✅ |
| 6 | TCP Diagnostics | ✅ |
| 7 | UDP Diagnostics |  |
| 8 | DNS Monitoring | ✅ |
| 9 | DHCP Monitoring |  |
| 10 | Routing and Switching |  |
| 11 | Wireless Network Monitoring |  |
| 12 | ISP and WAN Monitoring |  |
| 13 | VPN Monitoring |  |
| 14 | Network Topology |  |
| 15 | Geographic Traffic Analysis | ✅ |
| 16 | Network Capacity Planning |  |
| 17 | Security Operations Center (SOC) |  |
| 18 | Threat Detection |  |
| 19 | Threat Intelligence |  |
| 20 | Security Incident Investigation |  |
| 21 | Firewall Monitoring |  |
| 22 | TLS and Certificate Monitoring |  |
| 23 | Network Segmentation |  |
| 24 | Network Anomaly Detection |  |
| 25 | Device Inventory |  |
| 26 | Device Health |  |
| 27 | Systems Engineering |  |
| 28 | Server Infrastructure |  |
| 29 | Software Engineering |  |
| 30 | Application Performance Monitoring |  |
| 31 | HTTP and API Monitoring | ✅ |
| 32 | Database Performance |  |
| 33 | Logs and Events |  |
| 34 | Cloud Infrastructure |  |
| 35 | Kubernetes Operations |  |
| 36 | DevOps Engineering |  |
| 37 | Site Reliability Engineering |  |
| 38 | Streaming Quality of Experience |  |
| 39 | Monitoring Platform Health | ✅ |
| 40 | Executive and Management Overview |  |

## 4. Dashboard and gadget configuration capabilities (60)

| Group | Capabilities | Issues |
|---|---|---|
| Dashboard management (1–15) | Create, edit, delete, duplicate, rename, descriptions, tags, folders, favorites, default, manual save, discard, save as template, create from template, search | KAN-418, KAN-419 |
| Layout management (16–27) | Unrestricted grid, drag-and-drop, horizontal/vertical resize, duplicate/remove/maximize gadget, full-screen, tabs, sections, collapsible sections, responsive | KAN-331 (react-grid-layout), behind `DASHBOARDS=1`: grid, drag/resize by mouse and keyboard, duplicate/remove/maximize, full screen, tabs, collapsible sections, one view-only column below 768 px |
| Data and query configuration (28–45) | Independent sources/filters/series filters/time ranges/refresh; graphical builder; advanced editor; autocomplete; validation; field discovery; saved queries; variables; multiple series; transformations; expressions; aggregation; grouping/sorting; cross-source correlation | KAN-421, KAN-341, KAN-329, KAN-328 |
| Presentation and interaction (46–60) | Titles, descriptions, colors, conditional formatting, thresholds, units, axes, legends, table columns, visualization switching, cross-gadget interaction, evidence drill-down, live/historical/replay modes | KAN-421, KAN-431, KAN-330, KAN-332, KAN-329, KAN-342 |

## Gap issues filed for this catalog (2026-12-14)

| Key | Issue |
|---|---|
| KAN-431 | Visualization library: rendering engines for the 60 types |
| KAN-432 | Host telemetry beyond KAN-225 |
| KAN-433 | Virtualization and container runtime telemetry (deferred) |
| KAN-434 | Configuration-drift and backup-status monitoring (deferred) |
| KAN-435 | CI/CD and deployment events |
| KAN-436 | End-user experience telemetry (deferred) |
| KAN-437 | Streaming quality of experience (deferred) |
| KAN-438 | Wireless telemetry |
| KAN-439 | Data privacy monitoring (under KAN-35) |
| KAN-440 | EtherType coverage: LLDP, CDP, STP, LACP, EAPOL (under KAN-22) |
