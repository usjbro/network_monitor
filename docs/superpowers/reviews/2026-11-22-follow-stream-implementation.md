# Follow Stream implementation security review (KAN-110)

## Local follow-up — 2026-11-30

The cloud-era checklist below is retained as historical evidence. Since that review, macOS live recapture checks passed on relay ports 3126 and 3000, including IPv4/IPv6 exact bidirectional pages, mismatch rejection and interface reset. Linux-only fragment acceptance was explicitly excluded by James. Both-local flows now share a canonical flow key. Replay EOF/read failure starts a five-minute monotonic payload deadline; emitter and request paths enforce expiry, with observed zeroization in boundary tests. Already fetched masked copies and scheduling delays remain outside a strict physical-cleanup deadline.

Independent scoped code/security review and a final fixture/doc recheck found no actionable findings. Full Rust passed (1,004 tests, 20 ignored), plus the subsequently added emitter regression; all-target Clippy and release build passed. These replace the older live-pending and indefinite-EOF-retention assessments below. The browser UI was not rerun after these two fixes at the time; prior browser evidence remains historical. No remote CI/scanner pass is claimed here.

**Post-merge note (2026-11-30, KAN-110 closeout):** #363 merged as `3e0aef2` with Rust, Web, E2E (real-agent replay in Chromium and Linux live recapture), Fuzz, CodeQL, SonarCloud and Snyk passing. Real-agent browser tests for conversations whose endpoints are both local (`e2e/follow-stream-real.spec.ts`, "both endpoints local") now cover the loopback fix: exactly one row per conversation, and directions by handshake role, including a client that sorts after its server (`clientIsLocal: false`). Disabling the both-local branch in `flow.rs` fails both; taking roles from the endpoint order instead of the handshake fails the swapped one.

## Historical cloud review

Local Tasks 4–7 integrated on base `2c119404f9c5e40e1b62a71be0b4eaa63fbb2a6f`.
The original implementation at `a6db720` is preserved separately. Independent
unit, whole-change, correction and current-main integration reviews are
recorded in the task handoff; runtime acceptance remains separately recorded.
These are uncommitted implementation changes; this document does not certify
publication, LAN suitability or unrun acceptance cases. It applies every
item of [the review checklist](../../security-plan-review-checklist.md) to
the implementation. The approved design's earlier checklist remains its
plan-time record.

| Checklist item | Result | Implementation assessment |
|---|---|---|
| 1. Wire lengths before allocation | Pass | HTTP body is counted before copying into its 2,048-byte buffer. Agent replies are framed as bytes with a 192 KiB Follow ceiling, then structurally mapped before requester delivery. Ordinary event envelopes have a separate 16 MiB ceiling; malformed/unclassified layouts start with the Follow ceiling. Boundary and malformed-reply verification is recorded in the task tests. |
| 1. Capacity budgets and pressure | Pass | Existing Rust reserved-capacity store budgets remain; four HTTP reservations of 192 KiB each survive correlation through finish/close/error and the write deadline. Browser accumulation has direction/metadata/turn bounds. JavaScript reservations are logical, not a claim about total V8 heap or zeroization. |
| 1. Reordering and overlaps | Pass | Existing agent storage retains first-seen bytes, reports conflicts and bounded missing ranges, and uses capture-time reorder expiry. Browser merging validates cursors, overlapping metadata and turn coverage; it never fabricates a gap's bytes. |
| 1. Bounded parsing and arithmetic | Pass | Existing checked/wrapping sequence logic is retained. Browser page walks are finite per explicit action, serial and cancellable; limits and no-progress responses stop them. |
| 2. Failure recovery and deadlines | Pass | Fixed HTTP errors distinguish invalid request/reply, overload, port mismatch, agent absence and timeout. Correlation is 5 s; response writes are bounded to 10 s. Busy retries require an explicit action. Generation replacement clears old data; classification shrink triggers a clean refetch. |
| 2. Fail-closed content | Pass | Disabled, missing, stale, busy, malformed and port-mismatched replies carry no stream content. Pending/TLS bytes remain withheld by the agent. Unknown classification/direction cannot be promoted into a binary download. |
| 2. Direction state | Pass | Byte, gap and mask cursors remain separate per direction; turn order is indexed independently. A terminal probe handles a direction closing before the whole flow. |
| 2. Injection/drop/reorder attack | Pass | Gaps and uncertainty are visible; forged or lost transport can reduce visibility or cause denial of service. This passive capture feature does not authenticate the observed application's conversation. Conservative fragment exclusion also hides unrelated loopback traffic. |
| 3. Cipher/suite choice | Not applicable | Not applicable to new code: Follow Stream does not decrypt or choose cryptography. Structural TLS classification is not guaranteed encryption detection. |
| 3. Nonces/sequences | Not applicable | Not applicable: existing decrypted-content cryptography is unchanged. |
| 3. Key derivation/update | Not applicable | Not applicable: no cryptographic key-derivation path is added. |
| 3. Constant-time secret comparisons | Not applicable | No new secret comparison. Existing authenticated agent connection is reused. HTTP caller authentication remains the documented KAN-105 prerequisite for LAN enablement. |
| 4. Sensitive-data ownership/cleanup | Pass | Existing Rust store owns original bytes. Per-connection reply allocation is wiped on successful write, writer error, disconnect and cancellation before reuse; short-lived relay/browser copies are not logged or cached. Closing the panel does not erase the agent's retained head. |
| 4. Secret types and diagnostic output | Pass | Rust output stays in `Zeroizing` storage. The cleanup observer sees only length and all-zero status while allocation is live. Fixed errors contain no captured text. JS strings/objects cannot promise reliable wiping. |
| 4. Zeroization seam | Pass | Four actual Tokio serve-connection wipe tests pass; the success case observes the wipe while the peer remains connected. Store zeroization coverage is retained. |
| 4. Separate decrypted store and disk boundary | Pass (live recapture passed in CI at `3e0aef2`) | The Follow path does not import or merge the decrypted store. Existing decrypted gate/export tests remain unchanged. Raw Save is explicit, browser-only, masked bytes with fixed filenames and a partial-data warning. Current real-agent browser replay inspected the exact unique raw/base64 marker after a content-bearing response and after Next shutdown at both speeds: it was absent from observed Next output and the probe's named output/cache/log paths. Each inspection read the 52,943-byte trace; other named outputs were absent. This bounded, timed observation is not a whole-filesystem or transient-file guarantee. Live recapture was unrun in that environment (raw sockets returned EPERM, no sudo); it later passed in CI on main at `3e0aef2` (run 46496848290, both live recapture steps). The compiled Linux fixture includes independent inbound observation of exact IPv6 fragments and dual-stack positive controls. |
| 4. Retention cap/time | Pass (decision recorded 2026-11-29) | Existing 256 KiB/direction, 256-flow and 16 MiB reserved-capacity limits apply. Live aging uses the agent clock. James authorized a fixed five-minute monotonic deadline from replay EOF or read failure on 2026-11-29 (`docs/superpowers/specs/2026-11-29-follow-stream-local-flow-and-expiry-design.md`); it shipped in #363. Rust storage is not memory-locked. |
| 5. Replay clock | Pass | Capture retention/classification use the existing capture clock. Relay deadlines and explicit browser actions use wall time for request lifetime, not capture classification. |
| 6. Wire contracts and unknown enums | Pass | Existing Tasks 1–3 wire shapes and mapper are reused without a new Rust wire field. HTTP control IDs/ports are relay-owned. Unknown received enum values remain nonthrowing mapper values and fail closed where content/export eligibility depends on them. |
| 6. Status/event gating | Pass | Follow replies are requester-only and excluded before broadcast/SSE; content follows the existing transport predicate through a separately named entry point. UI state wording lives in one renderer table. |
| 7. Failing-first and boundaries | Pass | Renderer/client/reply-cleanup and relay tests record red/green evidence and limits. No test pass is inferred from compilation or source alone. Full test, browser and live results are listed in `.ai/TEST_STATUS.md`. |
| 7. Fuzz coverage/CI | Pass | Existing `follow_store` exercises storage and response paging; the target and CI path filters are retained. The current-source nightly run completed 3,388 iterations in 31 seconds with no failure; tracked dependencies are unchanged. CI configuration is separate evidence. |
| 7. Reviewer evidence | Source reviews complete; runtime acceptance partial | Independent relay, renderer, UI and Rust reviews, whole-change review, scoped correction re-review and current-main integration review are recorded in the task handoff. No Critical or Important source finding remains in those scopes. Privileged live acceptance and explicit retention acceptance remain outstanding. No Claude runtime or Aikido scanner is available in this environment; neither Claude review nor Aikido scan is claimed. |

The feature remains `FOLLOW_STREAM=1` opt-in and keeps the existing loopback
and mTLS boundaries. See [security posture](../../security.md#follow-stream-content-boundary)
for caller-authentication, secret-masking, retention and JavaScript limits.
