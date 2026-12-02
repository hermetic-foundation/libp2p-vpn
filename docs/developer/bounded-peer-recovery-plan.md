# Bounded Peer Recovery Implementation Plan

The [protocol](protocol/bounded-peer-recovery.md) defines the shared SDK
behavior. The native runner implements it. Linux verification does not qualify
the Android app for rollout or establish an energy improvement.

## SDK defaults

| Limit | Default |
| --- | --- |
| Search window | 75 seconds; initial LAN-first grace can defer the start of the public search window. |
| LAN and direct addresses | No fixed per-class count. Only eligible, distinct endpoints within the round deadline get tried. |
| Relayed addresses | Ten distinct relay peer IDs per member round. Additional eligible endpoints for a relay already tried do not spend another slot. |
| Targeted discovery | Two lookups per round, capped at eight seconds per lookup with a shared slot. |
| Stability | 90 seconds from validation, without requiring new idle traffic. The path is usable immediately. |
| Backoff under demand | At least five seconds after exhausting a round. |

The SDK defaults are local policy values, not negotiated protocol timers.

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

### Read-only observations

Use the existing runtime state or status command. Reading these fields does
not trigger discovery.

| Field | Interpretation |
| --- | --- |
| `app_member_recovery_rounds_searching` | Searches that can still admit a dial or lookup. Excludes replacements that are proving stability. |
| `app_member_recovery_rounds_idle` | Exhausted members waiting for demand, with no usable path. |
| `app_member_recovery_candidates_admitted` | Cumulative recovery address admissions, including attempts deferred by local capacity. It is not a socket or packet count. |
| `relay_server_circuits_accepted` | Circuits actually accepted by the relay. Read at the relay, not at a VPN endpoint. |

Do not use total redials as a member-idle assertion. Bootstrap, relay
reservations and other infrastructure can still need a connection.

### Native relay regression

Run the real encrypted TCP/relay fixture without changing host routes:

```sh
cargo test --locked --offline --test connection_recovery relay_circuit_expiry
```

The idle scenario stops packet input after first delivery. It waits for both
short-lived circuits to expire, then compares the member admission counters
and the relay acceptance counters across a 23-second idle window.

It disconnects both relay reservations and waits for both to return. Neither
member may leave idle fallback, and neither relay may accept a new member
circuit before the test sends one packet. That packet must arrive unaided.

All four native relay expiry checks passed, including active traffic across
expiry and preservation of a newer circuit when the old one closes.

### Linux mixed-version regression

Provide an installed pre-change Linux CLI. The fixture starts it on a real
TUN device inside an isolated network namespace, not on the host's VPN.

```sh
P2P_VPN_LEGACY_PEER=/run/current-system/sw/bin/p2p-vpn \
  cargo test --locked --offline --test connection_recovery \
  mixed_version::legacy_daemon_replies_to_first_packet_after_idle_fallback \
  -- --ignored --exact
```

Two member paths start unavailable, then become reachable without a VPN
packet. Both must stay idle. The first packet wakes only the legacy member
and gets an echo reply from its kernel. A later packet wakes the other member.

The isolated Linux run passed using the previously installed p2p-vpn daemon.
Restoring both paths produced no new member dials during the 12-second idle
window. The first packet woke only its target. These results do not establish
an Internet or cellular latency guarantee.

### Physical Android acceptance

Use a signed, optimized build on the physical handset. Record its APK digest
and the Linux peer build. Confirm that the VPN socket uses cellular. USB is
for managing the handset, not for forwarding VPN traffic.

| Phase | Record or assert |
| --- | --- |
| Warm baseline | Time a payload over an existing path. Confirm delivery through the overlay. |
| Cold setup | Lose the last path, let the member exhaust recovery while idle, and confirm that the incoming relay reservation stays ready. |
| Screen-off hold | Leave the handset idle for 30 minutes. Do not send VPN probes or use the remote peer during the hold. Compare read-only snapshots at its boundaries. |
| Linux initiates | Send one overlay packet from Linux. Record whether it arrives and the time to the first response. Check which transport carried it. |
| Android initiates | Repeat the setup and hold before sending one packet from Android. The Linux-initiated run must not warm this trial. |

If a path stays warm throughout the hold, record that as warm-path evidence
only. Do not count it as an idle-fallback wake. Verify reservation recovery
independently; killing the only incoming relay is not the cold-wake setup.

#### Pixel 8 Pro result

Both trials used SDK `5f2e07e6e151a55d962f49f83137e2e2e5c5ec5b`, a
signed Android test APK, and the staged Linux app pin.

APK SHA-256: `96c7ff2332b0028244e98a86909f92754166e580cd35838c7cdbac9ab8bbfdcf`.

| Initiator | Screen-off cellular hold | First overlay echo reply | Path |
| --- | --- | --- | --- |
| Android | 1,801.78 seconds | 0.897 seconds | Circuit relay |
| Linux | 1,801.38 seconds | 13.492 seconds | Circuit relay |

Each trial used a fresh enrollment. A Linux namespace fault closed the
existing member path without changing the Android underlay. The fault ended
before the hold. Both endpoints entered idle fallback with usable incoming
relay reservations before either clock started.

Member dial admissions, circuit counts, and outbound overlay packet counters
were unchanged across both holds. Each trial sent exactly one IPv4 echo
request after the hold, with a 35-second reply timeout.

These are first-packet observations, not a latency guarantee, a warm-path
benchmark, or a battery measurement.

## Release checks

- Choose acceptable warm-path regression and cold first-payload latency before
  the integration run. Do not use setup time alone or invent a latency guarantee.
- Qualify the shared policy on Linux and Android before moving the app's
  production SDK pin.
  Do not claim browser or other platform coverage without adapter evidence.
