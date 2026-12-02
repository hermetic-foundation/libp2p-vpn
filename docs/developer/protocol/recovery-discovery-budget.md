# Recovery discovery budget

The native SDK uses the [member recovery budgets](../bounded-peer-recovery-plan.md#sdk-defaults)
when it needs a member path. Public directory work and incoming relay
reservations have separate triggers; neither is a periodic check for members.

## When to search

```mermaid
flowchart TD
    E["Wait for an event"] --> I{"Usable, authorized path now?"}
    I -->|Yes, including a new inbound path| U["Use the path; no periodic idle member ping"]
    I -->|No| T{"Last path lost, new demand, or meaningful route change?"}
    T -->|No| W["Wait without dialing or sending LAN queries"]
    T -->|Yes| L["Start or join one round: one LAN query"]
    L --> K["Try eligible LAN replies, then known direct or relay paths"]
    K --> A{"Validated member path?"}
    A -->|Yes| U
    A -->|No| B{"Fresh addresses needed and time left?"}
    B -->|Yes| P["Targeted public lookup; try distinct eligible results"]
    P --> V{"Validated member path?"}
    V -->|Yes| U
    V -->|No usable result before exhaustion| D{"Demand still pending?"}
    B -->|No| D
    D -->|No| W
    D -->|Yes| R["Back off; start a new round only if demand remains"]
```

- Use a validated path immediately. Success does not schedule another search.
- If a replacement drops before stability, resume the **same** round with the
  remaining time and candidates. Do not repeat its LAN query or refill its budget.
- Silence means no LAN reply **this round**. Start the next genuine round on
  LAN again. Overlapping LAN passes share the query. A late, authenticated
  LAN path can still win.

### No idle discovery or liveness polls

- **LAN discovery:** Keep the mDNS listener available on eligible LAN links
  and answer incoming queries. Do not arm a periodic outbound query timer:
  the recovery round owns the single shared query, not each peer or dial.
- **Member liveness:** Do not schedule libp2p pings or path probes just to
  check an idle member connection. Accept a reported close immediately; if the
  path fails silently, a failed real send can start recovery.

These rules do not remove validation before a handoff, maintenance needed for
the only incoming path, or deadlines for work in progress. They do not change
QUIC transport keepalives.

## What counts

| Work | Rule |
| --- | --- |
| LAN discovery | Send one logical multicast query on eligible LAN links per round. Share it across overlapping searches. Consider all eligible replies, not just the first four. |
| Direct internet | Dial the member itself. Consider distinct, credible addresses without a fixed host count; stop on success or deadline. |
| Built-in public contacts | The whole eligible seed list is available for bootstrap or a necessary switch. Use limited concurrency; do not test every seed after a contact works. |
| Relay search | Default: try **at most ten distinct relay peer IDs per search**. Stop earlier on success, exhaustion or deadline. This is not a concurrency or reservation target. |
| Time | Retain the SDK's tunable 75-second search window and eight-second targeted lookup slot. Eight seconds is not a per-host dial timeout. Neither referrals nor brief connections restart the clock. |

Charge a relay candidate when first contacted to assess or use its relay
service, **before** finding out whether it supports relaying or has capacity.
Two addresses for the same identity cost one candidate slot; deduplicate dial
attempts and bound concurrency. At ten, stop seeking more relays in that search.

A directory-only lookup does not consume a relay slot. If that same peer is
later tried as a relay, it counts. Directory queries still have their own
lookup and time limits: a referral is not a reason to start another search.

## Lookup is not forwarding

| Need | Action | Who carries the VPN packets? |
| --- | --- | --- |
| Reach a member directly | Use the member's known address, or look up its signed address record when needed. | The two members; no public peer forwards packets. |
| Reach a member through a relay | Use a known or discovered circuit address for that member and authenticate it over the circuit. | The relay named in that address, not the peer that supplied it. |
| Remain reachable for incoming connections | Find a relay that offers the service and accepts a reservation. Publish the usable entrance. | That relay forwards when another member opens a circuit. |

## Public discovery

**A caller must have a specific lookup or publication to perform.** This does
not require a user command. For example, member recovery can request fresh
addresses after LAN and known paths fail. A working path needs no such lookup.

```mermaid
flowchart TD
    A["Public lookup or publication is needed"] --> B{"Have a usable directory contact?"}
    B -->|Yes| C["Use the current contact"]
    B -->|No| D["Try an eligible cached or built-in contact on the OS default network"]
    D --> E{"Did a contact answer?"}
    E -->|Yes| F["Use that contact and refresh the contact list"]
    E -->|No| G{"Untried contacts and time left?"}
    G -->|Yes| D
    G -->|No| H["Report discovery unavailable; stop this search"]
    C --> I{"What happened?"}
    F --> I
    I -->|Lookup or publication finished| J["Return the result; stop discovery"]
    I -->|Useful untried referral and budget left| K["Follow the lead within this lookup"]
    K --> I
    I -->|Contact failed| G
    I -->|Deadline or no useful leads| H
```

- **Startup:** Bootstrap if an operation needs the public directory. Enabling
  an instance alone does not require a sweep of the built-in list.
- **Switch:** If a contact fails during needed work, try another eligible
  contact. Learn fresh contacts during that exchange; do not probe every referral.
- **Stop:** Completion, cancellation or exhaustion ends the operation. An idle
  timer, an expired cooldown or a cached referral does not start another one.
- **Keep reachability separate:** Renew a needed incoming relay reservation
  before expiry. Renewal is not a reason to search for spare relays or members.
  With public directory discovery disabled, a node that needs a reservation
  can still contact a configured relay-capable seed. That dial does not start
  a directory lookup. A seed entry alone is not a reason to dial it.

A result can name a direct member address or a relay circuit. Trying that path
belongs to member recovery, outside this graph.
