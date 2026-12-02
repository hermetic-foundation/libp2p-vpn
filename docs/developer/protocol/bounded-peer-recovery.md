# Bounded Peer Recovery

This profile governs when a member searches for a path to another member.
It changes no packet format, membership rule, relay protocol, or advertised
capability. See the [implementation plan](../bounded-peer-recovery-plan.md)
for SDK defaults and qualification status.

The [discovery budget and flowcharts](recovery-discovery-budget.md) cover
the member candidate limits and the separate public directory scheduling plan.

## Contract

Keep a healthy member path ready, even when idle. When the last usable path
fails, try **one recovery round**, not one dial. A round can try several routes.
If no route stays up and there is no demand, stop searching for that member.

| Term | Meaning |
| --- | --- |
| Dial | One attempt to establish a connection over a candidate route. |
| Lookup | A request for addresses. It may contact several directory peers; it is not a dial to the member. |
| Round | One bounded search per network instance and authorized member, shared by all local recovery triggers. |
| Demand | A real outbound packet, authenticated incoming application request, or outstanding control change that requires delivery. |
| Incoming reachability | A verified incoming LAN path or usable relay reservation. A reservation is not a member circuit. |

## State transitions

| Current state and event | Required action |
| --- | --- |
| Newly enabled network or newly authorized member | May start one eager round. Re-reading unchanged membership MUST NOT start another. |
| Usable path; unrelated or redundant connection closes | Keep the usable path. Do not start loss recovery. Preferred-path promotion remains separate. |
| Last usable path closes unexpectedly | Start or join one round, even if idle. Duplicate failure notifications join that round. |
| Round finds an authorized, validated path | Use it immediately. Suspend other attempts; retain the round's history while the path proves stable. |
| Replacement drops before it proves stable | Resume with remaining candidates and budget. A brief success MUST NOT earn a fresh round. |
| Replacement remains healthy for the stability interval | Mark it established and end the round. A later genuine loss can start a new round. |
| Round exhausted; no usable path and no demand | Enter **idle fallback**. Preserve identity, routes and admissible address hints; stop member-specific dials, lookups and probes. |
| Round exhausted with demand outstanding | Use bounded active recovery with backoff and queue expiry. Coalesce packets and duplicate control updates; do not start a round per packet. |
| Idle fallback; fresh demand or a material path change | Serve an admitted incoming connection or begin a bounded round. Do not wait for a periodic retry. |
| Authorization withdrawn or instance disabled | Cancel pending work. Reject late results. An old round cannot restore authority. |

## Search rules

1. Reuse any eligible, validated path. Otherwise give current LAN candidates
   the existing LAN-first opportunity. Do not multicast on cellular.
2. Try credible direct addresses and usable relay entrances for this member.
   A failed endpoint does not rule out other transports, addresses or relays.
3. If hints are stale or insufficient, allow a bounded discovery refresh inside
   the round. Admit newly learned candidates under the same deadline and budgets.
4. Deduplicate equivalent attempts by member, route generation, transport,
   endpoint and relay identity where applicable. Reordered hints are not new routes.
5. Recheck authority, interface eligibility and path validation at use time.
   A DHT result, an open socket or a relay reservation alone is not success.

Use finite limits on elapsed search time, dials, lookups and concurrency.
Share instance-wide capacity fairly across members. Reserve an opportunity for
alternate route classes when available; many stale addresses must not consume
every attempt before an eligible relay can be tried.

Implementations MUST define a positive stability interval measured from path
validation, not from socket open. Use existing health evidence and elapsed
time; do not generate idle packets solely to prove stability. A path may carry
the first packet immediately. It need not wait for the interval to pass.

If the search deadline expires while a usable replacement is settling, keep
using it but launch no more dials. An early drop then exhausts the round;
survival to the stability interval restores normal eager behavior.

## What can wake an idle member?

| Starts or satisfies recovery | Does not restart idle recovery |
| --- | --- |
| A packet for this member or an authenticated incoming request | Keepalive, probe timer, status polling, or the passage of time |
| A new authorized membership or routing change that needs delivery | Republishing the same control state or retrying a delivered revision |
| A newly usable LAN route or changed OS network that affects this member | Duplicate OS notifications, cached hints seen again, or a second close event |

Coalesce related notifications. Ignore stale results from earlier network
generations. An unsolicited public referral alone cannot wake an idle member.
An authorized inbound connection may be used; repeated short inbound sessions
MUST NOT replenish the local outbound search budget.

## Interoperability and reachability

- This is local retry policy. No new wire message or capability bit is required.
  Both ends must implement it to bound retries in both directions.
- Idle fallback means **stop local searches**, not negotiated dormancy. Never
  claim a legacy peer is quiet or reject legitimate incoming traffic because it is idle.
- The [optional lifecycle exchange](../demand-lifecycle-wire.md) still governs
  deliberately retiring a working path. Intentional retirement is not a failure.
- Maintain incoming reachability independently per instance. If its last
  reservation fails, repair it with bounded backoff; do not wake every idle member.
- Preserve [public discovery egress rules](discovery.md) and
  [preferred handoff](preferred-handoff.md). Keep a working fallback until
  its replacement meets the existing handoff proof.
