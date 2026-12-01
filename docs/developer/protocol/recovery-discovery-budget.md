# Proposed recovery discovery budget

**Status: proposal, not implemented.** Keep [one recovery round](bounded-peer-recovery.md),
but change how it counts candidates. The [current SDK defaults](../bounded-peer-recovery-plan.md#sdk-defaults)
limit LAN, direct and relayed paths to four addresses each.

## When to search

```mermaid
flowchart TD
    E["Wait for an event"] --> I{"Usable, authorized path now?"}
    I -->|Yes, including a new inbound path| U["Use the path; wait for a new event"]
    I -->|No| T{"Last path lost, new demand, or meaningful route change?"}
    T -->|No| W["Wait without dialing"]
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
  LAN again. A late, authenticated LAN path can still win.

## What counts

| Work | Proposed rule |
| --- | --- |
| LAN discovery | Send one logical multicast query on eligible LAN links per round. Share it across overlapping searches. Consider all eligible replies, not just the first four. |
| Direct internet | Dial the member itself. Consider distinct, credible addresses without a fixed host count; stop on success or deadline. |
| Built-in public contacts | The whole eligible seed list is available for bootstrap or a necessary switch. Use limited concurrency; do not test every seed after a contact works. |
| Relay search | Suggested default: try **at most ten distinct relay peer IDs per search**. Stop earlier on success, exhaustion or deadline. This is not a concurrency or reservation target. |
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

Bootstrap at startup when public discovery is needed. If a required directory
contact fails, try another and refresh contacts during that switch. Cache
referrals without dialing them all. Do not poll public peers just to check
which ones are alive. Renewal of a needed incoming reservation is separate.
