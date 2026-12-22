# Reliability Review and Refactoring

## Status

Started 2026-09-06 against `560754de`. This is an evolving review, not a completed
security audit. Source inspection is distinguished from reproduced behavior.

See [current verification coverage](review-verification.md) for the latest
evidence, exported check inventory, and outstanding acceptance work. Milestone
sections below retain historical failures and their subsequent fixes.

The [Kademlia workstream](kademlia-workstream-acceptance.md) is complete through
RM-1 at `ceb6e4e2`. The bounded
[recovery timer and event ownership review](recovery-event-ownership-review.md)
is also complete. The [pairing/session](pairing-session-lifecycle-review.md) and
[Android lifecycle](https://github.com/hermetic-foundation/p2p-vpn/blob/fb4ef5545f920e475289f4bf1fc7f5066477cdc2/docs/developer/android-lifecycle-audit.md) reviews are complete within their
documented limits. Sustained resource attribution and final platform acceptance remain.

## Completion Criteria

| Requirement | Required Evidence | Status |
| --- | --- | --- |
| Correctness review | Findings with source references and disposition | In progress |
| Authorization consistency | Shared policy and cross-consumer regression tests | In progress |
| Runtime ownership | Cohesive state owners and testable recovery decisions | In progress |
| Operational verification | Restart, revocation, minimal LAN/relay recovery, isolation | In progress |
| Resource behavior | Comparable idle CPU, memory, connection, and retry measurements | In progress |
| Documentation | Architecture and user instructions match verified behavior | Pending |

Confirmed correctness or security findings must be fixed, or explicitly deferred
with user agreement. Refactoring alone does not satisfy these criteria.

## Initial Findings

### R1: Pairing and DNS Disagree About Name Ownership

Priority: P2. Status: reproduced and fixed; Rust validation passed.

`validate_pairing_hostname_available` checks local configuration and names in
effective membership grants. It receives no signed hostname updates and does
not inspect configured remote names.

DNS instead replaces legacy grant names with effective signed hostname records
and includes configured names. After a rename, pairing can reject a released
name or accept an occupied name, producing a DNS conflict after admission.

| Evidence | Location at Review Baseline |
| --- | --- |
| Pairing validation | `src/runtime/runner.rs:15353` |
| Existing pairing conflict tests | `src/runtime/runner.rs:22630` |
| DNS name precedence | `src/dns.rs:240` |
| Rename regression coverage for DNS | `src/dns.rs:783` |

Required regression cases:

- Renamed member: reject its current name and permit its released name.
- Configured member: reject an occupied name while it remains authorized.
- Revoked member: do not retain name ownership through static metadata.
- DNS disabled: pairing must still enforce effective name ownership.

Implemented `dns::effective_peer_names` for DNS and pairing. Both code protocol
versions, approval, and file pairing pass current signed hostname state.
Fallback labels are also reserved while their owner remains authorized.

The configured-owner test failed before the fix. All 147 pairing-filtered
library tests pass afterward, including response-generation comparisons with
DNS across rename, expiry, and revocation. Workspace validation passed 1,142
tests with 14 ignored; required Clippy groups and formatting passed. Peerless
code pairing and relayed file pairing passed isolated namespace tests.

Direct file pairing exposed R5 below. Full operational gates remain pending.

### R2: Effective Authorization Is Rebuilt Independently

Priority: architectural. Status: confirmed duplication, not a newly proven bypass.

The recent revocation correction added consistent static/signed precedence,
but consumers still independently reconstruct local eligibility and remote sets.
That leaves future policy changes dependent on coordinated edits.

| Consumer | Location at Review Baseline |
| --- | --- |
| Route compilation | `src/config.rs:119` |
| Forwarding transport set | `src/runtime/forward.rs:770` |
| Forwarding packet set | `src/runtime/forward.rs:800` |
| Packet authorization constructor | `src/runtime/packet.rs:165` |
| Runtime membership | `src/runtime/runner.rs:9288` |
| DNS eligibility | `src/dns.rs:289` |
| Inventory eligibility | `src/network_peer.rs:440` |

Introduce an evaluated authorization view with explicit local eligibility,
remote membership, and signed/static provenance. Preserve audit records without
treating their presence as packet or route authority.

Implemented the borrowed `EffectiveAuthorization` policy view in `membership.rs`.
Routes, DNS, pairing name ownership, packet admission, runtime membership, and
inventory ordering now use its local eligibility and static/signed precedence.

Forwarding derives the packet allowlist from its transport-peer map, eliminating
one repeated ledger evaluation per construction, merge, and configuration update.
Forwarding now also shares one evaluated ledger between route compilation and
transport admission. Internal prepared and post-commit runtime membership views
now copy that snapshot. Live and prepared TUN views also copy forwarding routes.
Daemon DNS now borrows retained effective membership; public constructors are preserved.

Inventory now derives audit and effective views from one ledger evaluation per
request. It retains revoked/expired provenance; live inventory observation timing
relative to committed forwarding remains under review.
The [bounded diagnostic](inventory-evaluation-measurement.md) records joint/separate
evaluation timings and their limits; no daemon-level performance claim follows.

New policy tests cover unknown versus configured identities, exact grant expiry,
and local expiry/resignation without erasing surviving network membership.
The cross-consumer integration test exercises minimal configuration, remote
revocation, local resignation, and retained audit state through public constructors.

#### Pairing Transaction Clock Consistency

The follow-up found a behavioral defect in `prepare_pairing_runtime_enrollment`:
forwarding used the supplied transaction time, while membership and TUN constructors
read wall-clock time again. Persisted-enrollment recovery also mixed clock reads.

- A future-time fixture reproduced successful preparation with the joiner absent from membership.
- Both paths now pass one captured timestamp to membership, TUN, and forwarding evaluation.
- The regression checks joiner membership, TUN routes, and committed transport authorization.

This initially fixed inconsistent evaluation times, not repeated ledger evaluation.
The later prepared-membership and TUN changes now share forwarding authority as well.
No clock-skew exploit or physical network failure is claimed from this unit reproduction.

### R3: Recovery State Has Distributed Ownership

Priority: architectural. Status: confirmed coupling; behavioral audit pending.

`RuntimeNetworkChangeContext` coordinates paths, connection epochs, discovery,
relay reservations, packet sessions, capabilities, probes, and in-flight packets.
The network-change handler resets these and immediately invokes redial logic.

| Evidence | Location at Review Baseline |
| --- | --- |
| Network-change state and effects | `src/runtime/runner.rs:4435` |
| Periodic discovery and redial effects | `src/runtime/runner.rs:5904` |
| Runtime size | 21,262 lines before the main test module |

Extract recovery decisions with explicit time and generation inputs. Keep
libp2p effects in the runtime adapter. Test obsolete completions, LAN-first
holdoff, relay replacement, cancellation, and quiet-state retry bounds.

### R4: Architecture Documentation Contains Stale Governance Language

Priority: documentation. Status: corrected.

`architecture.md` describes signed records as a delegated trust graph and
`README.md` indexes membership as a trust graph. The current ledger implements
flat any-member governance with non-cascading revocation and legacy restoration.

Update these descriptions with the implementation changes and retain explicit
migration information in the membership reference.

Architecture and the developer index now describe ownerless governance, event-time
authorization, non-cascading revocation, and the local operational boundary.

### R5: Identify Can Disconnect a File-Pairing Probe

Priority: P1. Status: fixed; direct and relayed namespace verification passed.

`handle_identify_received` exempts active code-pairing sessions from non-relay
infrastructure rejection, but does not preserve a bounded file-pairing probe.
Identify can therefore disconnect an admitted probe before its pairing response.

| Evidence | Observation |
| --- | --- |
| Changed direct namespace run | Timed out after repeated connection closures |
| Baseline `25aa73a3`, three runs | Passed eventually; retained trace confirms the same disconnect race |
| Baseline inviter trace | `identified_non_relay_peer`, then `pairing_response_dropped` and `ConnectionClosed` |
| Decision point | `handle_identify_received`, baseline `src/runtime/runner.rs:19497` |

The baseline's eventual success does not establish stable behavior. Preserve
pairing-capable probes only within their existing admission and expiry bounds;
protocol advertisement must never grant overlay membership or infrastructure status.

The policy regression covers unadmitted identities, mismatched connections,
missing protocol support, deadline expiry, and quarantine. The direct namespace
test now rejects traces with Identify-driven non-relay disconnections, even if
pairing eventually succeeds. Both direct and relayed file pairing passed with
the fix, including traffic and the direct test's existing replay rejection.

Post-fix validation: 1,143 workspace tests passed, with 14 ignored in the default
run. Peerless code pairing also passed separately. Formatting and the required
Clippy correctness, suspicious, and performance checks passed; style warnings remain.

### R6: Legacy Packet Allowlist Constructor Ignores Signed History

Priority: P2 API risk. Status: reproduced and fixed.

`AuthorizedPeers::from_config` in `src/runtime/packet.rs` collects static peer IDs
without evaluating signed history. Current production callers use the fallible
constructor or the forwarder's evaluated map; no live runtime bypass is established.

The added regression demonstrated that the exported infallible constructor allowed
a revoked configured peer. It now retains its signature but delegates to the shared
policy and fails closed on invalid input.

Coverage checks active signed members, revoked configured peers, malformed peer IDs,
invalid signatures, and cross-consumer agreement after local resignation.

### R7: Queued Datagram Sends Retain Stale Authorization

Priority: P1. Status: reproduced and fixed; workspace and namespace checks passed.

`Forwarder::queued_packet_frame_with_mtu` (`forward.rs:223` at `c832134a`) only
checked size before constructing a frame. Owned datagram sends called it directly,
unlike stream requests, which also checked the current transport-peer map.

A queued packet could therefore retain authority after membership expiry or route
withdrawal while its old packet-plane session remained installed. Queue admission
is not sufficient authorization for a later send.

| Regression | Evidence |
| --- | --- |
| Membership expires after queueing | New assertion failed before the fix; local and remote expiry are covered. |
| Source or destination route is withdrawn | New regression failed before the fix while the peer remained configured. |
| Destination changes owner | The old queued owner is rejected even when both peers remain authorized. |
| UDP session remains installed | Queue-drain test withdraws peer authority after a successful transfer and requires no second datagram. |

The shared frame boundary now checks current peer authorization, local source
ownership, and the resolved destination owner. Stale packets are dropped rather
than silently reassigned to another peer. MTU checks remain in place.

Destination-owner changes use the existing `NoRoute(destination)` error and
outbound no-route counter. A fresh packet can use the new owner; the old queued
packet cannot. Configuration, wire formats, and the public error enum are unchanged.

| Validation | Result |
| --- | --- |
| Offline workspace tests | 1,163 passed; 15 intentionally ignored. |
| Explicit serial namespace suite | All 11 passed in 208.00 seconds. |
| Live UDP regression | First transfer succeeds; queued transfer after authority withdrawal is dropped with no receiver frame. |
| Format, whitespace, and required Clippy groups | Passed; non-fatal style warnings remain. |

This adds route checks at dequeue time. Hot-path performance measurement remains
part of the broader resource review. Authorization-driven session, discovery,
retry, and queue cleanup is still open; this fix does not depend on that cleanup.

Receive-side inspection found an existing current-peer check before payload
dispatch in `handle_packet_plane_received`. Installed UDP sessions expire by
establishment age, not received activity. Remaining teardown work should not be
described as a demonstrated inbound TUN-authorization bypass.

### R8: Owned Sessions Outlive Authorization Changes

Priority: P2 lifecycle/resource issue. Status: packet-session/cache cleanup implemented;
broader authorization-driven runtime cleanup remains open.

Transport disconnect handling intentionally retains active owned packet sessions
for ordinary recovery. Previously, membership changes had no equivalent teardown
boundary, so removed members could retain session and negotiation state until expiry.

The runtime now reconciles owned packet state before selecting the next event
after a forwarder effective-authorization revision changes. Unchanged revisions do not scan
session maps. The current forwarder authorization is the policy source.

| Removed State | Preserved State |
| --- | --- |
| Unauthorized UDP sessions and endpoint associations | Other peers sharing an endpoint; UDP listeners |
| Unauthorized QUIC sessions and connection handles | Authorized sessions; QUIC endpoint |
| Pending initiator/responder negotiations and task handles | Authorized pending work |
| Healthy owned-datagram path status and pending probes | Public libp2p connections and other transport paths |
| Unauthorized queues, including empty historical entries | Aggregate lifetime queue drop and expiry counters |
| Cached capabilities for unauthorized peers | Authorized peer capabilities and queued traffic |

Cancelled task generations cannot install late QUIC results. Tests cover both
negotiation roles, idempotent UDP removal, shared endpoints, authorized-session
retention, and cleanup of established UDP and QUIC sessions.

| Validation | Result |
| --- | --- |
| Offline workspace tests | 1,167 passed; 15 intentionally ignored. |
| Explicit serial namespace suite | All 11 passed in 238.77 seconds after the authorization-revision correction. |
| Formatting and whitespace | Passed. |
| Required Clippy groups | Passed; non-fatal style warnings remain. |

Queue retirement removes scheduled entries and records unsent packets as
missing-transport drops, without misclassifying them as expired. Repeated cleanup
does not double-count; reauthorization starts a fresh per-peer queue history.

Tests also cover fair scheduling of remaining peers, retirement of empty queues,
retained historical drop/expiry totals, and rejected late capability insertion.
Already-issued requests remain tracked for normal completion or timeout.

The original cleanup trigger used the membership-history revision, which misses
static peer/route reconfiguration. A separate internal authorization revision now
tracks effective snapshot replacement, including signed expiry and configuration
changes. History-only updates and unchanged authority do not trigger rescans.

Remaining: discovery/retry ownership, in-flight request lifecycle, and
restart/convergence scenarios. This boundary reacts to committed authorization;
it does not itself discover or propagate membership changes.

### R9: Periodic Redial Retains Unauthorized Overlay Targets

Priority: P2 recovery/resource issue. Status: reproduced and fixed.

At `66b94635`, periodic redial passed startup-configured addresses and retained
discovery addresses directly to `pending_redial_targets`. The planner checked
connection/path state but not current overlay authority. Revocation updates the
forwarder, not those cached transport inputs.

The regression retained all six targets after removal: three unauthorized overlay
addresses, one authorized overlay address, and two independently configured
infrastructure addresses. Only the latter three should remain eligible.

| Boundary | Corrected Behavior |
| --- | --- |
| Periodic recovery | Direct and relayed overlay targets require current forwarding authority. |
| Queue/path-loss recovery | Explicitly selected, authorized overlay peers constrain planning. |
| Infrastructure | Bootstrap and relay roles remain independently eligible. |
| Dial condition | A removed overlay identity serving infrastructure uses infrastructure connection rules. |
| Readmission | Restored authority makes cached overlay addresses eligible again. |

Regression coverage includes configuration withdrawal, dual-role infrastructure,
readmission, signed revocation with static metadata retained, and local resignation.
Packet admission already rejects unauthorized peers; this is not a demonstrated
data-plane authorization bypass.

| Validation | Result |
| --- | --- |
| Regression before filtering | Failed: six targets retained instead of three. |
| Offline workspace tests | 1,168 passed; 15 intentionally ignored. |
| Explicit serial namespace suite | All 11 passed in 249.24 seconds. |
| Formatting and whitespace | Passed. |
| Required Clippy groups | Passed; non-fatal style warnings remain. |

#### Targeted Query Cleanup

Outstanding targeted queries had no authorization-removal cleanup. They could
retain the single recovery-query slot until completion, the one-minute timeout,
quiet-mode cancellation, or a network reset, delaying another authorized peer.

Effective-authorization changes now retire unauthorized query/cooldown records.
The state transition returns owned query IDs; the runtime finishes only those
Kademlia queries before selecting its next event. Unrelated Kademlia queries and
the shared dial-backoff map are untouched.

Tests exercise immediate slot reuse, actual Kademlia cancellation, retained
authorized queries, late completion of a cancelled ID, cooldown retirement,
readmission with fresh attempt state, and preserved infrastructure backoff.
`peer_recovery_discovery_authorization_removed` reports cancelled-query counts.

| Query Cleanup Validation | Result |
| --- | --- |
| Offline workspace tests | 1,169 passed; 15 intentionally ignored. |
| Explicit serial namespace suite | All 11 passed in 209.09 seconds. |
| Formatting and whitespace | Passed. |
| Required Clippy groups | Passed; non-fatal style warnings remain. |

Outstanding ownership work: retirement of discovery entries and separation of
overlay/infrastructure dial backoff. The
shared retry map includes infrastructure attempts and must not be cleared merely
because a peer lacks overlay membership.

### R10: Nix Packaging Omits the Authorization Integration Test

Priority: P2 verification gap. Status: source omission reproduced and corrected;
Nix source-parity check passed.

The Rust source fileset explicitly listed `pair_cli.rs` and `tun_namespace.rs`.
It omitted the newer `authorization.rs`, so a successful Nix package test phase
would not prove the cross-consumer authorization regression passed.

| Source Bundle | Cargo Integration Targets |
| --- | --- |
| Before correction | `pair_cli`, `tun_namespace` |
| After correction | `authorization`, `pair_cli`, `tun_namespace` |

The fileset now includes Rust files under `tests/` automatically. A new
`rust-test-sources` check compares Cargo metadata from the repository and packaged
source, and is included in the operational gate. Non-Rust test fixtures still
require explicit fileset inclusion.

### R11: Android Destruction Can Discard Native Cleanup

Priority: P2. Status: fixed; owner tests and Android emulator lifecycle validation passed.

The previous per-service executor queued native cleanup behind ongoing work, waited six
seconds, then discarded pending tasks with `shutdownNow()`. A blocked worker could
therefore prevent cleanup from running even after that work eventually returns.

A standalone JVM reproducer confirms the discarded cleanup. A second model shows
why merely delaying unscoped cleanup can stop a replacement process-global runtime.
Neither result is an Android device or JNI end-to-end reproduction.

The [Android lifecycle review](https://github.com/hermetic-foundation/p2p-vpn/blob/fb4ef5545f920e475289f4bf1fc7f5066477cdc2/docs/developer/android-lifecycle-review.md) records source references,
reproduction steps, and the process-wide ownership implementation. Five owner tests
cover teardown ordering, replacement isolation, retired admission, and timer cleanup.
The current-source API 35 emulator passed always-on ownership, APK replacement,
lockdown stop, and recovery. Instrumentation also passed same-process replacement
with an occupied worker and real native cleanup; an indefinitely stuck JNI call
remains outside that test's scope.

### R12: Pairing Route Deltas Could Omit Installed Expired Routes

Priority: correctness. Status: reproduced and corrected in runtime transaction ownership.

| Responsibility | Source |
| --- | --- |
| Prepared state and commit | `src/runtime/runner.rs`: `prepare_pairing_runtime_enrollment`, `commit_pairing_runtime_enrollment_with_route_update` |
| Kernel command delta and inverses | `src/runtime/tun.rs`: `pairing_reconciliation_from`, `route_update_from` |
| Evaluated route authority | `src/runtime/forward.rs`: `ForwarderUpdate::authorized_routes` |

`prepare_pairing_runtime_enrollment` reconstructed current routes from the ledger.
Expiry could remove a route from that reconstruction while the route remained installed.
Linux then applied an incomplete additive delta and recorded the route as already absent.

- The regression installs a grant at time 1009, expires it at 1010, and pairs at 1011.
- Before the fix, pairing committed without issuing `route del 10.88.0.0/24`.
- The command delta now uses the installed snapshot immediately before application.
- Prepared TUN views use the route table in the exact `ForwarderUpdate` being committed.

Pairing reconciliation permits adding local addresses and replacing/removing remote
routes. It rejects identity/MTU changes or removing local addresses. If an added
address changes a retained route's preferred source, that route is replaced too.

Tests check command inverses, no-op reconciliation, protected metadata, expiry cleanup,
and existing transaction failure behavior. Forwarding already rejected withdrawn
authority; this reproduces stale kernel-route intent, not an overlay admission bypass.

### R13: Live Inventory Could Disagree With Committed Membership

Priority: P2 presentation consistency. Status: reproduced and corrected.

| Responsibility | Source |
| --- | --- |
| Committed effective view and audit evaluation time | `src/runtime/forward.rs`: `effective_membership`, `membership_audit` |
| Shared inventory rendering and bounds | `src/network_peer.rs`: `network_peer_inventory_from_source`, `from_inventory_at` |
| Live list and snapshot requests | `src/runtime/runner.rs`: `runtime_peer_inventory`, `runtime_peer_snapshot` |

Live inventory independently evaluated records at request wall-clock time.
After forwarding committed expiry at 1100, a snapshot observed at 1001 reported
the same peer as active. Forwarding remained withdrawn; this was not packet admission.

- The regression failed with `Active` instead of `Expired` before the fix.
- Live rendering now borrows forwarding membership and derives audit history at its committed evaluation time.
- Observation timestamps remain request timestamps, even when different from the authorization evaluation time.
- Explicit-time public constructors preserve their record validation, evaluation, and response schemas.

The same test covers a future observation without prematurely expiring a committed
active view, peer-list consistency, and historical API compatibility. Audit remains
on demand; no second permanent membership map is added to the daemon.

### R14: Membership-Page Fallback Recomputed Remote Authorization

Priority: P2 control-plane authorization consistency. Status: reproduced and corrected.

| Responsibility | Source |
| --- | --- |
| Normal admission and inactive-local exception | `src/runtime/forward.rs`: `authorizes_membership_sync` |
| Membership-page request dispatch | `src/runtime/runner.rs`: `ControlRequest::MembershipRecords` |

The fallback independently evaluated signed history at wall-clock time. After
committing remote expiry at a later time, it could still authorize that remote
identity to retrieve membership pages. Packet authorization remained withdrawn.

- The regression failed by returning `true` after committed remote expiry.
- The decision now belongs to the forwarder and uses its committed effective view.
- Local expiry still permits active signed remote members to retrieve records.
- Unknown peers remain rejected; existing resignation/revocation tests retain their coverage.

Page-size, rate-limit, snapshot, and network-scope validation are unchanged.
The recovery exception does not grant packet, service, or mutation authority.

### R15: Startup Reconstructed Installed TUN State

Priority: P2 route-state ownership. Status: installed-snapshot handoff implemented.

| Responsibility | Source |
| --- | --- |
| Optional installed-state handoff | `src/runtime/runner.rs`: `RuntimePlatform::with_installed_tun`, `startup_tun_runtime` |
| Successful Linux installation | `src/main.rs`: `up` |
| Android activation baseline | `crates/p2p-vpn-android/src/supervisor.rs`: `NetworkControl::activate` |

The CLI installed routes before daemon startup. The runtime later reconstructed
its installed baseline using a fresh ledger evaluation. Expiry between those
steps could erase the delta needed to remove the earlier installed route.

Android reactivation resets dispatch to reserved routes. Its runtime must likewise
receive that reserved snapshot, not assume a new config evaluation matches dispatch.

- The startup test retains pre-expiry routes until reconciliation emits every deletion.
- Metadata mismatches fail before packet-reader startup; legacy callers retain config-derived behavior.
- The CLI and Android adapter now supply actual integration-owned snapshots.
- Android reactivation tests assert that each generation receives the reserved snapshot.
- Startup overlay membership derives peers from the forwarder rather than a second clock read.

This fixes installed-state ownership, not the packet authorization policy. Final
Android device and NixOS VM validation remain in the acceptance map.

### Membership-Sync Lifecycle Review

The [bounded source review](membership-sync-review.md) identifies wrong-type
response dispatch, authorization-driven retirement, and history-retention cases.
Wrong-type dispatch, authorization withdrawal, history growth, and terminal
stale-response ownership are reproduced and fixed.
Control-event and owner tests cover revoked replies, expiry, static-peer removal,
local recovery, bounded reconnect history, and controlled retirement after a real
loopback response. Broader lifecycle review and final platform gates remain.

The [Android multi-network run](android-multi-network-review.md) validates normal
traffic and lifecycle behavior at `f026342f`, not those hostile-response cases.

### NixOS Membership VM Evidence

The four-VM `nixos-vm-membership-convergence` check passed all 18 subtests.
The test script took 412.30 seconds; package compilation is excluded.

| Scenario | Result |
| --- | --- |
| Peerless configuration, delegated admission, indirect DNS and reachability | Passed |
| Offline persisted membership restoration and simultaneous daemon restart | Passed |
| Isolated VLAN relay fallback, cold restart, and return to direct LAN | Passed |
| Recovery attempt bounds under failure pressure | Passed |
| Signed DNS expiry and hostname precedence | Passed |
| Revocation removes names and routes across restart | Passed |
| Higher-epoch re-admission and inviter revocation without cascading | Passed |
| Self-resignation and subsequent pairing | Passed |

These are controlled VM results, not public-relay or Android evidence. Retry
counter assertions do not replace comparable idle CPU and memory measurements.
The focused VM package disables duplicate Rust tests; source parity verifies
target inclusion, not execution of those tests by that package.

The run used one Nix build job and two compile cores. Cache and source downloads
were capped separately at 600 KiB/s, with one cache connection. Filesystem usage
increased approximately 2 GiB; no additional Cargo target directory was created.

## Historical Verification Notes

### Namespace Verification Findings

The failures and counts in this subsection are historical investigation results.
They were resolved by the follow-ups recorded here; the current all-11 result
and remaining acceptance work are in [verification coverage](review-verification.md).

The expanded suite exposed stale capability-event assertions and a datagram wait
for `inbound_accepted_packets` on `daemon-state`, which does not expose that metric.
Use the structured event and query `daemon-status` for inbound evidence instead.

The harness waited for process exit before draining piped diagnostics. A failed
assertion could fill the pipe and appear as a 90-second timeout. Capture now drains
both streams concurrently with a 1 MiB per-stream limit, and node guards reap
children on assertion unwind. Focused capture and cleanup regressions pass.

The pre-refactor runtime at `7300f55e` also failed the direct UDP namespace case
with no packet-plane session. The changed runtime's expanded run had discovery,
owned datagram, and relay-promotion failures; these are not waived operational gates.
Separate stale evidence checks from runtime negotiation and discovery defects next.

After correcting the metric surface, owned QUIC passed on the pre-refactor runtime.
Both direct UDP and owned QUIC passed with the shared authorization view as well.
The default workspace suite passes 1,148 tests, with 14 ignored; required Clippy
groups and formatting pass. Style warnings remain; operational coverage is incomplete.

The DHT fixture used `10.252.0.0/24` and no prior peer address. Public-discovery
address admission deliberately rejects third-party private transports. Check fixture
scope against that security boundary before considering any production-policy change.

The mDNS snapshot from that investigation had one validated peer, one healthy UDP session, five
transmitted packets, and five accepted inbound packets, but no datagram transmissions.
Check whether the fixed ping burst precedes path promotion: session existence alone
does not prove a usable datagram path. Preserve traffic evidence when repairing the test.

Authorization-policy increment's namespace run: 8 passed, 3 failed in 229 seconds.
The failures at that milestone were DHT discovery, mDNS datagram evidence, and relay promotion.
Direct UDP, owned QUIC, relay forwarding, file/code pairing, invite import, and
network-move recovery passed. No full-suite or production-readiness claim follows.

The fixture follow-up uses simulated public addresses in isolated namespaces and
explicit external listeners because fixture AutoNAT is disabled. Public-discovery
validation is unchanged. Datagram pings wait for path selection, not just session creation.

An additional mDNS run exposed simultaneous first-handshake failure. The 15-second
startup budget could expire before a 10-second failure backoff and the next 10-second
retry tick. The fixture now allows 30 seconds for that bounded recovery cycle.

Capability evidence now checks accepted-capability counters, including inbound
requests. Receiving capabilities without acceptance still fails the regression.
Previously, the outbound-response-only log assertion rejected valid inbound handshakes.

After these corrections, all 11 namespace scenarios passed together in 184.51 seconds.
Three additional mDNS runs passed. These checks retain actual packet traffic,
datagram counters, route ownership, and relay-promotion assertions.

The final workspace run passed 1,149 tests with 14 ignored, including the repaired
infallible allowlist and cross-consumer authorization regression.

Required Clippy groups and formatting passed at that milestone. The table below
lists broader review areas, not the disposition of those historical namespace failures.

### Broader Review Areas

| Area | Evidence Inspected | Next Check |
| --- | --- | --- |
| Membership | Time-ordered ledger, version and epoch decisions | Adversarial ordering, compaction, trust anchors |
| Persistence | State load/save, pairing reconciliation, revoke application | Failure injection between durable and runtime transitions |
| Isolation | Android dispatch generations and overlap rejection | Stale leases, inbound validation, shared-TUN tests |
| Discovery | Network-change reset and periodic redial | Full timer/connection completion lifecycle |
| Android | Mutation polling, teardown, scheduled task cancellation | Slow native shutdown, stale callbacks, per-network independence |
| Resources | Live service identity and memory counters | Controlled baseline and comparable post-change sampling |

No absence-of-bug claim follows from these partial inspections.

## Implementation Sequence

1. Complete the review incrementally and add reproducers for confirmed defects.
2. Fix naming divergence and introduce shared effective authorization decisions.
3. Give membership evaluation and application a clear owner and transaction boundary.
4. Extract discovery/recovery state, decisions, and bounded effects.
5. Extract pairing orchestration and transport-session lifecycle where justified.
6. Address Android/CLI findings with focused changes and preserved interfaces.
7. Run operational gates, compare resource measurements, and reconcile docs.

Each change must have one reviewable purpose and an atomic Conventional Commit.
Push each verified commit to `main`; preserve user changes and wire/config formats.

### Targeted Recovery Query Ownership Plan

Extract targeted overlay query state from `DiscoveredPeerAddresses` into a private
owner. Keep public infrastructure dial history and address retention independent.

1. Preserve query limits, stale-state eviction, and retry timings.
2. Return query IDs for timeout, suppression, authorization loss, and reset;
   apply Kademlia cancellation only in the runner.
3. Test deadline boundaries, late completion, cancellation, and fresh reset.
4. Retain integration coverage proving unrelated Kademlia queries survive.

No wire, configuration, CLI, or persistence format changes are intended.

Implemented the private `RecoveryQueries` owner with no Kademlia behavior handle.
All cancellation paths return owned IDs to the runner's effect adapter. Stale
state pruning cannot silently remove pending query ownership.

Focused validation: 25 recovery-filtered tests passed, including six new owner
tests. Existing integration tests still prove actual Kademlia cancellation and
preservation of unrelated infrastructure queries.

| Query Owner Validation | Result |
| --- | --- |
| Workspace | 1,175 passed; 15 opt-in tests ignored. |
| Serial namespace scenarios | All 11 passed in 188.46 seconds. |
| Required Clippy groups and Rust formatting | Passed; unrelated style warnings remain. |
| Nix integration-target source parity | Passed. |

The earlier 18-subtest NixOS VM result predates this extraction. No new Android
device or public-network result is claimed. Full runtime ownership and comparable
idle-resource measurements remain required.

### Forwarding Snapshot Milestone

`ForwardingAuthorization` groups routes, transport IDs, and packet admission.
Construction, membership merge, and prepared reconfiguration each build a complete
replacement from one evaluated ledger and timestamp before mutating live state.

| Boundary | Result or Remaining Work |
| --- | --- |
| Evaluation | One ledger evaluation feeds both forwarding routes and transport authorization. |
| Forwarder state | One private snapshot replaces derived authority; history and replay state remain separate. |
| Prepared updates | Runtime call sites prepare and commit synchronously; no intervening forwarder mutation was found. |
| Revision handling | Merge still detects history or effective-authority changes; reconfiguration retains its existing history-change rule. |
| Regression tests | Failed preparation preserves forwarding; local/remote expiry removes routes and packet authority together. |

Keep existing public constructors and serialized contracts. Do not equate an audit
entry with operational authority or erase history to simplify the snapshot.

`ForwarderUpdate` remains a replacement, not a merge or generation-checked token.
The public API does not prevent callers from committing a stale or foreign update.
Runtime callers do not do this; changing that contract needs separate design and
coverage rather than silently ignoring updates in this refactor.

Remaining ownership work includes live inventory observation timing, reviewing revision
consumers, and extracting recovery decisions and timer effects.

### Runtime Membership Snapshot Plan

1. Preserve public record-based membership constructors and replacement APIs.
2. Let internal post-commit refreshes copy authorized peers from the forwarder.
3. Keep local identity inclusion and configured infrastructure admission separate.
4. Verify existing membership, expiry, revocation, and namespace behavior.

This removes independent ledger evaluation after a forwarding commit. The follow-up
below also covers prepared runtime membership and live TUN reconciliation.
R12 extends snapshot sharing to prepared TUN views and corrects command-delta ownership.

Implemented `OverlayMembership::replace_from_forwarder` for all six internal
post-commit refresh paths. Public record-based APIs remain unchanged. Both paths
share infrastructure extraction, and replacement validates before mutating either set.

Compatibility comparisons cover static peers, local identity replacement,
bootstrap/relay isolation, and a committed expiry timestamp ahead of wall clock.
The last case ensures copying cannot reactivate a grant by re-evaluating it earlier.

Workspace validation passed 1,182 enabled tests, with 15 opt-in tests ignored.
All 11 explicit serial namespace scenarios passed in 190.05 seconds, including
network movement and relay promotion. Android and full NixOS VM validation have
not been repeated for this snapshot-copy change.
Required Clippy groups, Rust formatting, and Nix test-source parity pass; existing
style warnings remain. No throughput or memory improvement is claimed from these checks.

#### Prepared Membership Follow-Up

- Crate-private `ForwarderUpdate` accessors expose the configuration and evaluated peer set.
- Pairing, persisted-enrollment recovery, and local revocation derive membership from that update.
- Prepared and committed membership share one constructor, preserving local identity inclusion.
- Expiry tests compare prepared, committed, and compatible record-based views at the same timestamp.

Both local and remote expiry withdraw remote overlay admission without erasing
signed history or promoting configured bootstrap infrastructure into the overlay.
All membership preparation remains fallible before route application and commit.

#### Committed TUN Route Follow-Up

Live reconciliation previously evaluated retained history independently of forwarding.
The expiry regression reproduced restored routes when reconciliation received a time
earlier than the forwarding refresh, despite committed transport authorization being withdrawn.

- Live reconciliation now copies `Forwarder::authorized_routes()` without a clock input.
- The crate-private TUN adapter excludes local routes and preserves interface/address metadata.
- Existing failed-command coverage requires the installed route snapshot to remain unchanged.
- Startup file-based route accounting and public record-based constructors remain unchanged.

This aligns kernel route intent with committed forwarding policy. It does not make
forwarding policy itself monotonic under system-clock changes, or prove a NAT/recovery fix.
The later R12 follow-up covers prepared TUN snapshot and command-delta ownership.

#### DNS Snapshot Follow-Up

| Responsibility | Source |
| --- | --- |
| Retained evaluated membership | `src/runtime/forward.rs`: construction, merge, prepared commit |
| Borrowed or record-based projection | `src/dns.rs`: `from_membership_source_at` |
| Common publication and failure handling | `src/runtime/dns.rs`: `refresh_zone_at` |
| Daemon integration | `src/runtime/runner.rs`: binding and `refresh_dns_zone_if_needed` |

DNS borrows the same evaluated membership used for forwarding. Public record-based
constructors still validate and evaluate their supplied records at their requested time.
The shared projection preserves DNS validation order and signed hostname precedence.

- A runtime test commits future expiry, then proves earlier-time DNS refresh cannot revive the peer.
- A forced second refresh remains withdrawn; the record-based compatibility constructor stays time-specific.
- Provenance-only future activation advances membership-view revision without packet-policy revision churn.
- Existing DNS tests retain fail-closed publication, retry, UDP/TCP, and size-limit coverage.

Retaining the evaluated member map adds memory beyond the prior transient projection.
The [signed-ledger comparison](forwarder-resource-comparison.md) samples RSS through
256 records. Exact allocation cost and final Android measurements remain outstanding.

#### Unchanged Refresh Follow-Up

`Forwarder::refresh_membership_records` previously reevaluated the full retained
ledger on every timer call, even with no new records or signed-time transitions.
Debug diagnostics exposed this repeated work; production CPU cost is not established.

| Ownership | Rule |
| --- | --- |
| `MembershipRefreshWindow` | Last evaluation time and earliest future issue/expiry among all retained records. |
| Forwarder construction and successful updates | Replace the window together with the derived membership. |
| Timer refresh | Reuse only inside that window; reevaluate before its start or at/after its end. |
| Ingestion and public prune API | Preserve the existing full validation path and result contract. |

Tests compare cached refreshes with full evaluation through activation, expiry,
clock rollback, and integer-limit time. Rejected merges preserve the window;
skipped timer work still drains pending authorization-change notifications.

### Snapshot Validation and Recovery Finding

| Check | Result |
| --- | --- |
| Forwarder tests | 47 passed, including failed preparation and exact local/remote expiry. |
| Workspace | 1,151 passed; 14 ignored. |
| Required Clippy groups and formatting | Passed; existing style warnings remain. |
| Serial namespace suite | 10 passed; network-move recovery failed. |
| Isolated network-move repeat | Failed at the outer 90-second deadline. |
| Unchanged `95bbcb44` comparison | Also failed at the outer 90-second deadline. |

The suite failure timed out restoring `direct_udp_datagram` after relay fallback.
The last state retained a selected relay and an unconfirmed UDP path. Later log
entries reported UDP promotion. The isolated changed and baseline runs also showed
pending-hello expiry followed by delayed renegotiation.

Retained local evidence:

- `/tmp/p2p-vpn-network-move-tun-e2e-712261`: changed full-suite failure and daemon snapshots.
- `/tmp/p2p-vpn-network-move-tun-e2e-717537`: unchanged-baseline timeout and node logs.

This was a reproduced recovery-test failure, not a waived gate or proof of a
production outage. The fixture forces three-second session lifetimes. The
following handshake-timeout work fixed the missing retry without increasing
deadlines; subsequent namespace runs include passing network-move coverage.

### Handshake Timeout Follow-up

The timeout handler removed pending negotiations without starting another attempt.
A deterministic runner test reproduced the missing retry with cached capabilities
and a healthy direct path, without a new connection or capability event.

Timeout and session-expiry paths now share negotiation eligibility. Each timeout
can start one replacement; subsequent timer ticks preserve its 25-second deadline.
Revoked/unknown peers and relay-only paths cannot use this retry path.

Pending initiators also own their libp2p request ID. Late accept/reject responses
from expired attempts are discarded before they can replace or remove a newer
negotiation. This does not change the wire format or configuration.

The regression failed before the retry and passed afterward. Workspace validation
passes 1,152 enabled tests. Network-move recovery passed in the serial suite and
two isolated repeats (47.25 and 47.21 seconds), without changing its deadlines.
Formatting and required Clippy groups pass; existing style warnings remain.

`/tmp/p2p-vpn-network-move-tun-e2e-733676` retains a passing trace showing a pending
hello expire, a new request ID, and direct UDP promotion. The test verifies traffic
before link loss, over relay fallback, and after direct-path restoration.

The complete namespace run was still 10/11: relay promotion established healthy
direct TCP and UDP paths but failed its explicit DCUtR-success assertion. Node B
reported `AttemptsExceeded(3)`; neither node reported success. This is not evidence
of successful hole punching. The following deduplication work resolved this
failure; subsequent complete namespace runs also pass relay promotion.

Retained failure: `/tmp/p2p-vpn-relay-promotion-tun-e2e-732272`. Neither the new
timeout-retry branch nor stale-response branch ran in that failure trace.
Inbound handshake ordering and the broader session-ownership audit also remain open.

### Hole-Punch Deduplication Review

Two deterministic defects were found while tracing the relay-promotion failure:

| Defect | Evidence | Correction |
| --- | --- | --- |
| Socket direction substitutes for handshake role | Two-peer regression left no common surviving connection during simultaneous open. | Use the transport-realized handshake role; ordinary listeners remain responders. |
| Duplicate retirement erases completed DCUtR evidence | Success from a current, retiring connection was filtered before metrics/logging. | Accept current-epoch completion evidence without making the connection usable. |

Both regressions failed before their fixes. Existing ordinary-connection
deduplication checks still pass. Ping/Identify eligibility remains unchanged;
unknown and old-epoch DCUtR success events remain rejected.

The pinned libp2p core documents role override specifically for simultaneous open.
Its DCUtR behavior queues success during outbound establishment, so application
deduplication can retire the connection before that queued result is consumed.

QUIC is tested separately: the pinned transport still dials as a client for
`PortUse::Reuse`, including listener overrides. Only a listener override with
`PortUse::New` selects its receive-side hole-punch operation.

| Verification | Result |
| --- | --- |
| Offline workspace tests | 1,155 passed; 14 intentionally ignored. |
| Explicit serial namespace suite | All 11 passed, including relay promotion and network movement. |
| Additional isolated relay-promotion run | Passed in 22.07 seconds. |
| Format and whitespace checks | Passed. |
| Workspace/all-target Clippy | Passed; existing style warnings remain. |

The direct-datagram fixture also needed explicit readiness before its finite ping
burst. One failure sent the entire burst over TCP before UDP negotiation finished,
then waited for datagram counters without generating further traffic.

Both direct fixtures now wait for sessions and selected datagram paths on both
nodes. Traffic and acceptance assertions remain intact. The reproduced defects
above are fixed; isolated tests do not establish traversal of real public NATs.

### Update Failure Audit

| Path | Observed Behavior | Follow-up |
| --- | --- | --- |
| Prepared pairing/revocation | Install routes before committing forwarding and runtime membership. | Preserve failed-preparation and route rollback coverage. |
| Expiry timer | Refresh forwarding first; TUN reconciliation errors propagate out of the runtime. | Test supervisor restart and persisted expiry behavior. |
| Revision consumers | DNS refresh and membership persistence use the same revision counter. | Review whether effective-only changes need separate dirty tracking. |

The expiry path consumes its pending-change flag before installing routes, but
the caller exits on error. Source inspection does not establish a stale-authority
retry defect: no in-process retry occurs on that path today.

### Persistence Failure Boundaries

The store audit adds three tests in `src/runtime/membership_store.rs` without
changing runtime behavior or the persisted format.

| Boundary | Verified Behavior |
| --- | --- |
| Invalid replacement history | Save rejects the records; previous bytes remain unchanged and loadable. |
| Directory sync fails after rename | Save reports failure; the replacement is visible and loadable, with no temporary file left behind. A subsequent save succeeds. |
| Unsupported directory sync | Only `InvalidInput` and `Unsupported` are tolerated; permission and other I/O errors propagate. |

All nine store tests pass using the cached Nix Rust toolchain, offline, with two
build jobs. The injected sync error tests visibility and error propagation, not
power-loss durability or filesystem crash recovery.

The runtime test
`membership_checkpoint_retries_failed_hostname_only_updates_and_restores_them`
exercises the checkpoint and restoration helpers with a real temporary store.

| Runtime Boundary | Verified Behavior |
| --- | --- |
| Hostname-only update | Advances the checkpoint revision despite an unchanged membership ledger. |
| Missing storage directory | Save fails, increments failure metrics, and leaves the persisted revision unchanged. |
| Storage repaired | Retrying saves once; a subsequent unchanged checkpoint performs no additional save. |
| Restart restoration | Restores the signed hostname and preserves the configured transport-peer set. |

Source inspection finds error propagation at initial persistence, local
revocation, pairing approval, and the event-loop checkpoint. The live runtime
exits on checkpoint failure; the test's explicit retry is not an automatic
in-process recovery claim.

### Supervisor Recovery After Storage Repair

`tests/nixos/storage_recovery.py` adds a shared VM assertion, included in the
module-lifecycle test. It makes the membership file group/world readable,
observes a load failure and an automatic restart attempt, then repairs only its mode.

| Assertion | Scope |
| --- | --- |
| Failure evidence | A journal cursor excludes earlier errors; the service restart counter must increase. |
| Automatic recovery | No start/restart command follows permission repair. |
| DNS recovery | The daemon and resolver helper must be active; resolver caches are flushed before querying. |
| State preservation | Membership-file digest and owner-only mode remain correct. |
| Stable replacement | The recovered PID remains nonzero and unchanged for six seconds. |

The focused run uses one node from the cached membership-convergence VM driver,
with the current offline-built binary substituted through a runtime unit override.
The other three VMs are not started. No physical hosts are changed.

Binary SHA-256:
`be23fc0a459ac5cc9116abb933b142ca41002bc7698fc2797c85bb08f893bf14`.
Driver: `/nix/store/jmr6h5fdsg4xyg3k0cpxmjnz1qd05ram-nixos-test-driver-p2p-vpn-nixos-vm-membership-convergence`.

Final focused run passed in 26.39 seconds; the recovery assertion took 12.92 seconds.
Evidence: `/tmp/p2p-vpn-review-storage-vm-final.log`. The driver stopped the VM and
removed its disk state. Nix evaluation, generated-script compilation, and Nix
formatting passed.

This isolates startup rejection and supervisor recovery. It does not simulate
ENOSPC, a mid-write crash, or lost revocation records. The complete module-lifecycle
flake check remains unrun: its offline, substitution-disabled plan requires 95 builds.

### Address Retention: Confirmed Growth

Priority: P2. Status: reproduced through admission at `909a9482`; admission fix
implemented, broader source-ownership review still open.

`DiscoveredPeerAddresses::insert_at` (`runner.rs:8899` at this milestone) appends
each distinct peer/address pair without an entry cap. Entries have a one-hour
TTL. The admission path restricts retained entries to authorized overlay peers,
but that does not bound repeated address changes from an authorized peer.

| State | Bound Before This Fix |
| --- | --- |
| Recovery dial attempts | Explicit maximum and periodic pruning |
| Recovery discovery queries | Explicit total and concurrent maxima |
| Retained discovered addresses | TTL only; no total or per-peer entry limit found |

#### Admission Measurement

The opt-in `measure_discovered_address_retention_through_admission` diagnostic
supplies distinct public TCP addresses through `learn_peer_address`. It never
polls the swarm and does not send network traffic. Production limits are unchanged.

| Peer Authorization | Supplied | Runtime Entries | Runtime Address Bytes | Additional Kademlia Entries |
| --- | ---: | ---: | ---: | ---: |
| Authorized | 32 | 32 | 256 | 32 |
| Authorized | 128 | 128 | 1,024 | 128 |
| Authorized | 512 | 512 | 4,096 | 512 |
| Not authorized for overlay | 512 | 0 | 0 | 512 |

After advancing the expiry timestamp beyond the one-hour TTL, all 512 authorized
runtime entries disappeared. All 512 additional Kademlia entries remained.
The fixture starts with five Kademlia addresses; totals therefore reach 517.

This proves cumulative retained-state growth, not process memory exhaustion or a
measured idle-CPU regression. Byte counts cover encoded runtime multiaddresses
only, excluding allocation overhead, peer IDs, downstream copies, and dial state.

| Downstream Store | Pinned Implementation | Implication |
| --- | --- | --- |
| Kademlia `Addresses` | Distinct values appended to `SmallVec`; no per-peer entry cap | Runtime eviction alone cannot bound this copy. |
| AutoNAT request-response addresses | `PeerAddresses` LRU: 100 peers, 10 addresses each | Entry count is bounded independently; encoded address bytes still need admission limits. |
| AutoNAT server removal | Removes server eligibility, not its request-response addresses | Do not assume removal clears retained address memory. |

#### Ownership Plan

1. Introduce one bounded discovered-address owner with explicit admission,
   refresh, eviction, expiry, and authorization-removal effects.
2. Bound encoded address size, entries per peer, and total retained entries.
   Reserve capacity across peers and keep fresh LAN and relay alternatives usable.
3. Apply admission before downstream insertion, including public infrastructure
   peers that are intentionally not authorized overlay members.
4. Reconcile Kademlia copies on replacement and expiry without removing explicitly
   configured bootstrap addresses or active paths owned by another source.
5. Preserve retry quarantine on repeated announcements. Report capacity rejection
   and eviction separately from invalid-address rejection.

Acceptance requires deterministic overflow, refresh, source-ownership, expiry,
and revocation tests, followed by minimal-config namespace recovery scenarios.
Repeat this diagnostic after implementation; a passing diagnostic alone is not
evidence that a security bound exists. Bounded admission below resolves the
reproduced entry growth; the broader downstream-source audit remains open.

#### Bounded Admission Implementation

`runtime/address_retention.rs` now owns discovered-address admission, refresh,
budget partitioning, and eviction/expiry effects. The runner applies those effects
to its recovery metadata and primary Kademlia address copies.

| Limit | Value |
| --- | ---: |
| Canonical encoded address, including destination peer ID | 2,048 bytes |
| Addresses per peer, across both budgets | 64 |
| Overlay-discovery budget | 4,096 addresses |
| Public-infrastructure budget | 512 addresses |

Within a peer's budget, churn replaces an older address in the incoming category
when possible: private direct, public direct, or relay. Across peers, an existing
peer first rotates its own allocation. New peers can displace the oldest entry.

Explicit bootstrap, configured-peer, and relay addresses are protected from
downstream removal. Eviction does not close active connections. Repeated addresses
with and without a destination suffix share retention and retry-quarantine state.

Capacity evictions and oversized-address rejections have distinct, sampled log
events. Oversized addresses also increment the existing rejection counter. No
additional configuration is required, and limits do not allocate capacity upfront.

Deterministic coverage includes independent infrastructure/overlay budgets,
promotion into a full budget, preserved LAN/relay alternatives, expiry, and
configured-address protection through real admission.

| Verification | Result |
| --- | --- |
| Offline workspace tests | 1,161 passed; 15 intentionally ignored. |
| Explicit serial namespace suite | All 11 passed in 188.21 seconds. |
| Final library rerun after category caching | 913 passed; 3 intentionally ignored. |
| Formatting and required Clippy groups | Passed; non-fatal style warnings remain. |
| Build storage | Reused target directory remains approximately 1.2 GiB. |

Repeated diagnostic, after 512 supplied addresses:

| Observation | Before | After |
| --- | ---: | ---: |
| Authorized runtime entries | 512 | 64 |
| Raw runtime address bytes | 4,096 | 512 |
| Additional Kademlia entries, either peer class | 512 | 64 |
| Additional Kademlia entries after expiry | 512 | 0 |
| Authorized admission elapsed time | 27.1 ms | 28.5 ms |
| Infrastructure admission elapsed time | 10.1 ms | 14.7 ms |

Times are single unoptimized diagnostic runs, including logging and cleanup, not
statistical throughput or idle-CPU claims. Caching address categories eliminated
repeated parsing during victim selection; the initial uncached version took
148 ms for authorized admission and 133 ms for infrastructure admission.

Remaining: inspect addresses inserted internally by Kademlia, the separate public
pairing Kademlia path, and authorization-removal lifecycle. These are not proven
bounded by tests of `learn_peer_address`; do not treat this as a global memory bound.

#### Public-Pairing Identify Admission Plan

`handle_identify_received` directly inserts public-pairing-only routing addresses,
bypassing `learn_peer_address` and its retention owner. This applies to the primary
public DHT and to a separate public DHT alongside a private overlay DHT.

1. Extract this insertion boundary and reproduce cumulative address growth.
2. Apply the existing infrastructure retention budget before insertion.
3. Remove expired/evicted copies from both DHTs without closing active connections.
4. Protect default public bootstrap seeds alongside explicit configured addresses.
5. Test both DHT modes, downstream expiry, and protected-address preservation.

The regression failed against the extracted direct-insertion branch. Public-pairing
Identify now uses bounded infrastructure admission, and expiry/eviction removes
unprotected copies from both DHTs. Default public bootstrap seeds are protected.

The regression passes with 512 advertisements in each DHT mode, checks the
64-address per-peer limit, and verifies that expiry returns the DHT to its seeded
address count. No overlay discovery entries are created for these routing peers.

This closes the demonstrated Identify bypass, not internal libp2p insertion.
The separate DHT's query-driven address lifecycle still requires review.

The [pinned Kademlia source audit](kademlia-retention-review.md) now maps internal
connection, pending-bucket, query, and address-change mutations. Manual insertion
mode and routing-event cleanup alone are insufficient. A loopback diagnostic now
reproduces 65 retained addresses after 65 connections in both DHT modes. Internal
enforcement and peak query-retention measurement remain outstanding.

Post-fix workspace validation: 1,183 passed, 15 opt-in tests ignored. Explicit
peerless code-pairing and DHT-discovery namespace cases both passed in 25.37 seconds.
The other namespace scenarios and Android/VM gates were not repeated for this fix.
Required Clippy groups, Rust formatting, and Nix test-source parity pass. Existing
style warnings remain; no new public-network result is claimed.

## Verification and Resource Plan

| Layer | Approach |
| --- | --- |
| Rust | Focused regressions, workspace tests, format, required Clippy groups |
| Integration | Namespace tests and focused NixOS VM scenarios |
| Android | JVM tests, lint, native supervisor tests, reproducible APK |
| End to end | Revocation/restart, minimal LAN/relay recovery, network isolation |
| Physical/public | Record topology and exact binary; distinguish from local proofs |
| Full gate | Inspect exported checks, then execute in bounded batches |

Use at most two Cargo build jobs and one Nix build job during this work.
Run one VM scenario at a time. Keep downloads within the requested 10 Mbps cap.
Use cached dependencies where possible; do not start unrestricted fetches.

Use one reusable task target directory with debug information and incremental
compilation disabled when practical. Inspect its size before expensive stages;
pause builds for cleanup at 10 GiB of task-created temporary output.

Do not garbage-collect unrelated Nix roots or user caches. Clean task-created
temporary artifacts after their final use.

### Controlled Idle Measurement Plan

Use the existing isolated two-node UDP namespace fixture. Establish and verify
packet forwarding first, then warm up for 30 seconds before a bounded idle sample.

1. Keep normal namespace tests unchanged unless sampling is explicitly enabled.
2. Record process start identity, CPU ticks, RSS, threads, socket descriptors,
   TCP states, and start/end daemon counters without generating payload traffic.
3. Record binary hash, clock tick frequency, elapsed time, and topology.
4. Run identical fixture code and build settings against baseline and reviewed
   runtime revisions; retain raw samples before interpreting deltas.

This LAN fixture cannot establish public-DHT or mobile idle resource behavior.

#### Reviewed-Build Capture

Runtime source: `2dfa965a`, with measurement-only fixture additions. Rust 1.97.1,
unoptimized integration tests, debug information and incremental compilation off.
The fixture logs metrics every second. No task builds ran during the final capture.

| Setting | Recorded Value |
| --- | --- |
| Warmup / interval | 30 / 60 seconds |
| Samples | 61 per node, approximately one second apart |
| Clock ticks / available CPUs | 100 per second / 16 |
| Kernel | `6.18.47` |
| Host one-minute load, before / after | 3.98 / 3.43 |

| Observation | Node A | Node B |
| --- | ---: | ---: |
| CPU, percent of one core | 0.250 | 0.233 |
| RSS range, KiB | 34,756-34,804 | 34,300-34,320 |
| Threads | 20 | 20 |
| Socket FD range | 13-14 | 11-12 |
| New direct connections | 1 | 1 |
| Redial attempts | 0 | 1 |
| New outgoing connection errors | 0 | 0 |
| Path probes sent | 12 | 12 |
| Probe failures / path demotions | 0 / 0 | 0 / 0 |

Both interval boundaries selected direct UDP. Payload-send and accepted-inbound
counters did not increase. TCP reconnect activity remains visible despite stable
endpoint socket counts; this is not a zero-background-work claim.

Raw report: `/tmp/p2p-vpn-tun_namespace_ping_crosses_two_node_overlay-1183087/idle-sample.json`.
Executable SHA-256:
`4a599126d487379378e934e9defa653971f522ec60480c2702d3a573cee1e6e5`.

The three sampler/parser regressions and replay-export assertions pass. Workspace:
1,178 passed, 15 ignored. Required Clippy groups, formatting, and Nix source parity
pass. The sampling fixture passed twice; normal mode passed in 15.07 seconds,
without the sampling delay.

A [same-fixture baseline comparison](idle-resource-comparison.md) now records two
successful captures per revision and one baseline startup failure. CPU and connection
activity are similar; the reviewed node A has a higher resident footprint.

Large signed ledgers, release-profile footprint, public routing, and Android remain
outside this measurement. It does not prove production performance or complete
the broader resource review.

### Live Service Observations

On 2026-09-06, both local instances were running the store output
`s5mvmma78p5s0mlq936gp6n21fmf1aha-p2p-vpn-0.1.0`.
This is not evidence that the deployed binary matches the review baseline.

| Instance | MemoryCurrent | TasksCurrent |
| --- | ---: | ---: |
| monarchic-runners | 45,215,744 bytes | 19 |
| personal-devices | 50,794,496 bytes | 19 |

These are single service-cgroup observations, not an idle benchmark. Record
binary identity, duration, topology, workload, and counter deltas for comparisons.

### Validation Environment Recovery

The development shell could not be realized on 2026-09-06: missing dependencies
triggered source builds, and the Bash source fetch failed with HTTP 502.
No complete Nix-shell or package verification is claimed from that attempt.

Focused validation uses installed Nix Rust 1.97.1 and matching Cargo, Clippy, and
rustfmt binaries downloaded from the Nix cache with a 1,200 KiB/s limit. Archive
hashes are checked against cache metadata. Cargo dependencies are offline.

The fallback must retain `RUST_MIN_STACK=8388608` from the flake. Omitting it
caused a CLI test-thread stack overflow; library tests had passed. The complete
workspace subsequently passed with the intended setting.
