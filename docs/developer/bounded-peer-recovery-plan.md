# Bounded Peer Recovery Implementation Plan

**Planning only.** The [protocol draft](protocol/bounded-peer-recovery.md)
defines the proposed behavior. No implementation, default change, device
deployment or battery improvement is claimed.

## Milestones

| Deliverable | Exit condition |
| --- | --- |
| 1. Model one member's recovery round in the shared SDK | Fake-clock traces below pass. Every dial has one round owner; duplicate events cannot refill its budget. |
| 2. Connect discovery and dialing to that owner | A failed LAN or direct candidate does not consume the whole search. A usable alternative carries authorized traffic. Public dials stay on the eligible network. |
| 3. Connect idle, demand and incoming reachability | After exhaustion neither endpoint retries from timers alone. A first packet from either side wakes the peer. Loss of the incoming reservation repairs reachability independently. |
| 4. Exercise adapters and mixed versions | Linux and Android use the same decisions for equivalent events. Legacy peers can still connect; their retries are reported separately. Existing preferred handoff and explicit routes still pass. |
| 5. Qualify before changing defaults | Verify the warm and cold paths, multi-peer idle plateau and failure cases below. Record limitations by platform. Evaluate battery in a separate comparison. |

## Integration points

- Start with [peer lifecycle](../../src/runtime/lifecycle.rs) and the
  [runner lifecycle driver](../../src/runtime/runner/demand_lifecycle.rs).
  Keep search state per instance and member, not in each transport adapter.
- Inventory LAN promotion, path loss, pending packets, control delivery and DHT
  callbacks before wiring them. Route member-specific work through the same decision.
- Reuse [query budgets](../../src/runtime/recovery_queries.rs) and
  [control delivery](../../src/runtime/runner/control_delivery.rs).
  Track an actual undelivered revision separately from a routine refresh.
- Keep [incoming repair](../../src/runtime/runner/incoming_recovery.rs) and
  [preferred handoff](../../src/runtime/runner/preferred_handoff.rs) distinct.
  Neither should turn loss of a spare connection into a mesh-wide search.
- Record round start/end reasons, candidate classes attempted, early drops,
  budget exhaustion and wake source. Reading counters must not initiate traffic.

## Deterministic acceptance traces

| Scenario | Observable result |
| --- | --- |
| Direct address fails; alternate relay works | Several dials, one round. The first packet uses the validated relay immediately. |
| Stable path later fails | A fresh round is permitted. A spare closing alongside it does not start a second round. |
| Relay repeatedly accepts then closes before stability | Later candidates still get a turn. No candidate or lookup can reset the deadline. Idle dial counts eventually stop increasing. |
| Duplicate close, stale callback, unchanged control revision | No new round, path promotion or budget refill. Revocation wins over late success. |
| Unreachable member while application sends a burst | Work is coalesced and bounded. Expired packets are discarded; continuing demand does not create one search per packet. |
| Idle fallback, then real work or a LAN return | Either member can initiate. A material network change retries eligible paths once; repeated notifications do not. |
| Last incoming reservation disappears during idle fallback | Restore or report incoming reachability with backoff. Other members remain idle. |
| New peer opposite a legacy peer | Local retry suppression still works. Accept valid inbound connections without claiming remote suppression. |

## Integration evidence

1. Run two native endpoints with at least two candidate routes. Fail the first,
   then make a relay repeatedly accept and close. Verify recovery and bounded
   exhaustion with monotonic counters and traffic observed on both ends.
2. Repeat with multiple members and no application traffic. Check that
   **member recovery** traffic stops after exhaustion, not that all packets stop.
   Separately identify incoming reservations, required control updates and public maintenance.
3. Leave a phone screen-off on cellular for at least 30 minutes. Test a first
   request in each direction from separate idle runs, without a management
   ping first. Record first-payload latency and failures, not just connection time.
4. Compare first-payload latency for an already-warm path with the current
   build; test LAN return, relay loss and active transfers. Do not call a
   successful redial proof of a working VPN packet path.
5. Measure idle modem energy and app-attributed consumption in matched runs
   separately. A reduction in dials is a correctness result, not an energy measurement.

## Decisions for the implementation goal

- Set finite search time, dial and lookup limits, and a stability interval.
  Use deterministic boundary tests and multi-peer traces to select defaults.
  These are local policy values, not peer-negotiated timers.
- Choose acceptable warm-path regression and cold first-payload latency before
  the integration run. Do not use setup time alone or invent a latency guarantee.
- Stage runtime changes as independently verifiable commits. Qualify the
  shared policy on Linux and Android before proposing a default rollout.
  Do not claim browser or other platform coverage without adapter evidence.
