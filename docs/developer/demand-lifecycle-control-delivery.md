# Event-Driven Dormant Control Delivery

## Status

The contract was published before implementation. Coalesced member/checkpoint
capability delivery, hostname catch-up, native cancellation, and control-only
quarantine leases are implemented. Production quiet support remains disabled.

This milestone is not a deployed or measured battery-efficiency result.

## Ownership

| Resource | Owner And Bound |
| --- | --- |
| Latest capabilities | One shared current snapshot in the existing membership-record sync owner |
| Dirty recipients | Authorized packet peers or live members of the verified checkpoint roster; bounded by existing admission limits |
| Native requests | Extend the existing control-sync pending map; share its four-flight budget with record pages |
| Per-recipient work | One latest dirty generation, one outstanding capability request, and one finite delivery round |
| Delivery round | At most three attempts within 45 seconds; failed attempts respect backoff |
| Native retirement | Exact peer/request terminal event; semantic expiry never recycles a native slot |
| Scheduling | Existing runtime events/ticks; no new timer or perpetual resend of unchanged capabilities |

- Coalesce superseded local changes before sending; do not retain a payload per queued generation.
- Keep old native IDs as inert tombstones after authority loss, expiry, or supersession.
- An old response cannot acknowledge the current dirty generation.
- Prefer established control connections over cold LAN reservations when allocating the shared budget.
- Preserve bounded record paging, byte limits, restart limits, and failure history.
- Recheck current authority before dialing, sending, accepting, or retrying.
- Unchanged observations and maintenance do not reset deadlines, budgets, or application activity.
- Actual network changes or a fresh connection may start another finite delivery opportunity.
- Explicit capability refresh after new application demand can re-arm an exhausted opportunity; unchanged maintenance cannot.

## Connection Policy

1. Reuse an existing usable secure connection when available.
2. For a disconnected dirty member, use the existing LAN-first discovery/recovery window.
3. Then allow retained direct/relay reachability through the ordinary native transport.
4. Stop initiating attempts when the round expires; retain only the latest bounded dirty marker.
5. Leave packet quiet permission and the application-demand timestamp unchanged.

Control delivery is not authority to install a packet path. Incoming capability
validation, network scope, current membership, and native stream limits still apply.
The minimal JSON and native Nix configuration surfaces do not change.

An unconfirmed QUIC data path does not invalidate packet capabilities already
acknowledged on the current control connection. Negotiation may refresh them
for new, recent application traffic, at most once per observed demand version
and still subject to the ten-second rate limit. An idle retry does not spend
that allowance. A new control binding or a change to packet capabilities still
requires acknowledgment even without application traffic.

## Checkpoint Hostnames

| Boundary | Requirement |
| --- | --- |
| Trigger | A validated event can indicate hostname changes at unchanged checkpoint authority rank |
| Compatibility | Put any additive hint on the permissive outer capabilities object, not the strict checkpoint descriptor |
| Authority | A hint is not a signed hostname claim or permission to change membership |
| Transfer | Fetch through the existing authenticated, bounded checkpoint transfer owner |
| Verification | Install only verified monotonic hostname claims; preserve authority rank and incarnation checks |
| Deduplication | Repeated identical hints and completed/no-op transfers cannot restart catch-up forever |
| Failure | Bound attempts/deadlines and keep native request ownership until terminal delivery |
| Legacy | A newly usable connection with a matching checkpoint descriptor can fetch once without a hint. Hostname-only changes may wait for a reconnect or another genuine sync. |

- Keep a failed hint dirty across at most three 15-second transfer rounds within one original 45-second window.
- Consume a hint only after a verified complete offer, including a valid no-op; bind completion to the inventory captured by that native transfer.
- A newer hint during paging cannot be acknowledged by an older transfer.
- When the finite window expires, idle ticks and repeated identical advertisements do not re-arm it.
- A new authenticated connection can re-arm a failed, unconsumed hint once; repeated events for the same connection cannot renew its window.
- Completed/no-op hints stay consumed across reconnection unless the advertised inventory changes.

## Quarantine Boundary

- Only an active, deadline-bound native control owner may temporarily suspend an old probe block.
- Roster membership, cached advertisements, dirty markers, and native tombstones are not such owners.
- Existing full-member and configured infrastructure authorization remains unchanged; the temporary exception is control-only.
- Preserve failure count and the original retry deadline; do not turn the exception into authorization.
- Restore any still-live quarantine when the owning control window ends.
- Reply eligibility is connection-bound; keep packet, route, pairing, and snapshot authority checks unchanged.

## Checkpoint-Only Announcements

| Boundary | Contract |
| --- | --- |
| Eligibility | Read the installed verified checkpoint roster, even when local forwarding is gated; omit self and expired/removed members |
| Legacy peers | Preserve the existing configured packet-peer eligibility; do not broaden legacy authority |
| Scheduling | Queue startup and actual capability/state changes; remove the separate five-second connected-peer broadcast |
| Ownership | Use the same coalesced capability snapshot, finite round, native cancellation, and shared four-flight budget |
| Connection | A new authenticated connection can retry existing dirty work; duplicate connection events cannot extend the opportunity |
| Control-only reply | Validate network/tag and checkpoint anchor before acknowledgement; retire the exact native owner before the root's control-only fast path consumes the event |
| Authority changes | Recheck the installed projection before sending or accepting; retired native slots grant no exception |
| Isolation | Roster/control eligibility does not install routes, packet sessions, cached packet capabilities, or application demand |

Use the existing checkpoint projection rather than a second roster or request
ledger. Repeated idle ticks, unchanged snapshots, and catch-up rounds are not
new publication events and must not renew an exhausted delivery opportunity.

The checkpoint transfer owner still verifies signed offers. A valid capability
reply proves control delivery, not participation or permission to forward IP.

The separate periodic sender is removed. Startup, durable capability changes,
pairing acceptance, and actual new connections use the shared native owner.
No timer broadcasts unchanged checkpoint capabilities to connected peers.

## Native Queue And Write Deadline

- Attach the original monotonic control-round deadline to the existing native outbound message.
- Keep normal `send_request` and all existing protocol/frame formats unchanged.
- Add deadline-bearing and cancellable native send APIs without changing legacy call sites.
- Refuse an expired message before requesting a substream and before invoking its codec.
- Bound the complete active write, close, and response operation by the earlier native timeout/deadline.
- Preserve exact native request IDs and normal terminal events; queued expiry is not synthetic cancellation.
- Store no second request registry and add no periodic timer or idle-peer keepalive.
- Reuse the same deadline mechanism for capability publication and checkpoint pages.
- A native transport queue may still retain bounded work until its normal terminal event; it must not transmit expired application messages.
- Local cancellation wakes queued or active native work and emits its original terminal event; dropping a handle does not cancel.
- A negotiating substream retains FIFO ownership until completion/failure and never invokes its codec after cancellation.

## Packet Metadata Acknowledgement

The publication owner exposes a read-only packet-metadata acknowledgement
query. Queueing a snapshot is not delivery. Runner negotiation guards are a
separate integration step; the query alone does not change packet startup.

| Boundary | Contract |
| --- | --- |
| Completion | Only an accepted, current, authorized native capability ticket records acknowledgement |
| Packet projection | Network/tag, wire/protocol/header/MTU, datagram support, UDP/QUIC endpoints and certificate |
| Changed packet metadata | Requires a new acknowledgement, including a return to an older endpoint |
| Other metadata | Hostname, member records and direct-address updates still need ordinary delivery, but do not erase packet acknowledgement |
| New connection | A newer native connection invalidates the recipient's acknowledgement; duplicate or older connection events do not |
| Authority | Query rechecks current eligibility; removed/expired recipients cannot reuse saved acknowledgement |
| Resources | Reuse the existing publication and recipient bounds; no new request ledger, timer, dial or payload demand |
| Compatibility | Internal state only; no wire fields, public configuration or native send API changes |

Acknowledgement proves receipt of metadata, not UDP reachability, a NAT mapping,
or permission to promote a path. Exact authenticated path validation and current
route ownership remain independent requirements.

### Isolated Component Checks

| Check | Result and boundary |
| --- | --- |
| Control delivery | 25 tests pass, including seven new packet-acknowledgement cases and generation exhaustion |
| Android arm64 release | Default JNI crate cross-check passes; not an APK link or device test |
| Static checks | Workspace/all-target Clippy correctness, suspicious and performance groups pass; advisory warnings remain |
| Packaging sources | Nix Rust test-source parity and workspace formatting pass |
| Excluded | Local Runner negotiation guards, Android activation, NAT reachability and battery measurements |

## Remaining Integration

The [bounded control-discovery implementation](demand-lifecycle-control-discovery.md)
adds scoped public provider/peer lookup and private signed-value recovery after
LAN-first attempts, using the existing native targeted-query owner.

| Boundary | Work Still Required |
| --- | --- |
| Cold public recovery | Local native client-mode discovery and control delivery pass; integrated public-WAN and long-dormancy validation remain |
| Quiet discovery | Preserve necessary control recovery while suppressing idle DHT/NAT and offline-peer repair loops |
| Activation | Exercise first IP payloads, extended incoming reachability, relay replacement, roaming, and legacy peers |
| Energy | Fresh matched paired/reversed-order cellular measurements; no improvement is established by these source tests |

## Acceptance

| Scenario | Required Evidence |
| --- | --- |
| Disconnected update | A real native reconnect delivers the latest capabilities without payload demand |
| Coalescing | Many local updates retain only current state and respect the shared four-flight bound |
| Supersession/expiry | Late events release only their native slot and cannot acknowledge replacement work |
| Revocation | Authority withdrawal prevents retry/acceptance and preserves inert native slots |
| Failure | Unreachable peers exhaust a finite round; repeated idle ticks cannot restart it |
| Hostname | Equal-rank rename catches up; unchanged/no-op hints do not create fetch loops |
| Security | Foreign scope, stale incarnation, unauthorized peer, and expired owners gain no rights |
| Quiet behavior | Control updates do not clear quiet or advance application-demand versions |
| Energy | Fresh matched replicated cellular measurements remain required after functional activation |

## Verification

| Check | Result |
| --- | --- |
| Workspace/all-targets | 2,086 passed; zero failures; 50 existing/opt-in ignores |
| Cold control recovery | Seven driver tests and three explicit native namespace runs pass; finite scoped discovery preserves packet dormancy |
| Coalesced member delivery | 18 regressions pass, including retained LAN delivery and duplicate/older connection suppression |
| Native connection callback | Normal and gated TCP establishment send owned control work; a gated callback installs no packet path or demand |
| Checkpoint-only delivery | Seven new regressions pass: gated roster view, expiry/legacy eligibility, finite idle work, native reply ownership, revocation, connection callback, and ID deduplication |
| Native deadline/cancellation | 18 socket/handler regressions pass; legacy send APIs remain covered |
| Checkpoint runtime | 58 regressions pass, including failed/no-op hints, authority loss, leases, and exact native retirement |
| Hostname filter | 47 matching tests pass, including older wire data and signed claim validation |
| Package sources | Linux and Android ARM64/x86-64 evaluate; runtime, patched dependency, and lockfile match byte-for-byte |
| Rust test inventory | All 41 Rust integration/support source files appear in the evaluated Linux source |
| Formatting | Workspace, included hostname tests, and vendored Rust pass |
| Clippy | Workspace correctness, suspicious, and performance groups pass; other advisory warnings remain |
| Not exercised | Full Nix/APK builds, live device deployment, long dormancy, public-relay activation, and cellular energy |

The complete Rust run uses cached Nix tools, two jobs, the existing target, and
no incremental compilation. Full Nix builds remain outside this cached-only
validation: the earlier dry run required an uncached bootstrap toolchain.

These executable checks are not a formal proof or a battery comparison.
