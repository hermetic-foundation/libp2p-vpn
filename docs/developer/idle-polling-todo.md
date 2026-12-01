# Idle polling to-do log

Replace periodic checks with events where possible. Keep deadlines that belong
to a pending operation or an expiring lease. The items below are open; publishing
the design does not implement it or establish battery savings.

## Agreed work

### 1. Wake the tunnel reader on packets or local stop

- [ ] Replace the [Android TUN reader's](../../crates/p2p-vpn-android/src/lib.rs)
  250 ms shutdown check with a blocking wait for packet readiness or local stop.
- [ ] Signal stop on orderly teardown, including disconnect and tunnel replacement.
  Stop must work before or during the wait, without a final packet from a peer.
- [ ] Verify an idle reader has no periodic timeout, the first packet wakes it,
  and disconnect and replacement both finish without leaking a reader.

### 2. Implement the member recovery budget

Follow the [member recovery diagram](protocol/recovery-discovery-budget.md#when-to-search)
and [budget rules](protocol/recovery-discovery-budget.md#what-counts).

- [ ] Share one eligible LAN query per round; consider all eligible replies.
  A failed public dial does not repeat the broadcast. A genuine new round starts on LAN again.
- [ ] Disable periodic outbound mDNS queries between rounds. Verify an idle
  listener still answers a query initiated by another member.
- [ ] Remove fixed host counts for LAN and credible direct paths. Keep the full
  eligible built-in list available without requiring a sweep after success.
- [ ] Use the proposed ten distinct relay peer IDs per search, not ten concurrent
  connections. Charge unsuccessful relay assessments, not directory-only referrals.
- [ ] Retain bounded concurrency, the tunable 75-second search window and
  eight-second targeted lookup slot. A referral or brief connection does not refill the round.
- [ ] Verify a fifth LAN or direct candidate can succeed, an eleventh relay is not
  tried, and an exhausted idle member waits without dialing.

### 3. Trigger public discovery only for needed work

Follow the [public discovery diagram](protocol/recovery-discovery-budget.md#public-discovery).

- [ ] Start with a concrete lookup or publication. Reuse a working contact.
  If a needed contact fails, switch on the OS default physical network and refresh contacts then.
- [ ] Stop on completion, cancellation or exhaustion. No idle sweep, cooldown-only
  retry, or new search just because a referral arrived.
- [ ] Verify idle time alone starts no public lookup; failing a directory contact
  during a needed lookup recovers within that search. Keep required relay renewal independent.

### 4. Remove the idle pair-by-code poll

- [ ] Replace the [shared runner's](../../src/runtime/runner.rs) one-second pairing
  tick with session events and one-shot deadlines. With no pending work, arm no timer.
- [ ] Check expiry when handling a request. Reject expired codes even if cleanup
  has not run. Withdraw an advertised invitation at expiry without waiting for a request.
- [ ] Schedule retries, canceled-session cleanup and temporary membership-check
  connection expiry only while that work is pending. Cancel obsolete deadlines.
- [ ] Verify with a controlled clock: idle time causes no pairing wakeups, an unused
  invitation is withdrawn on time, and a request at or after expiry is rejected.

### 5. Drop expired packets when using the queue

- [ ] On dequeue, check each packet's own expiry. Discard expired packets
  and continue to the next eligible packet in the same pass.
- [ ] Before rejecting a new packet for lack of space, reclaim expired entries.
  Preserve the [queue's](../../src/queue.rs) packet and byte limits and expiry counters.
- [ ] Before starting or retrying recovery on behalf of the queue, check for
  fresh demand. Expired packets alone must not cause a dial or lookup.
- [ ] Remove the periodic packet sweep; do not replace it with a packet expiry alarm.
  Keep membership, replay and packet-session deadlines independent of queue access.
- [ ] Verify that two expired packets followed by a fresh one deliver only the
  fresh packet, and that an untouched queue causes no packet-cleanup wakeups.

### 6. Process membership checkpoints on events

- [ ] Replace the one-second checkpoint poll with events for authorized joins,
  revocations, and validated incoming checkpoint updates. A disconnect is not a revocation.
- [ ] On startup or reconnection, reconcile missed changes under the existing
  checkpoint rules. A new connection alone never grants or restores membership.
- [ ] Wake other work now driven by the same tick on its own trigger, including
  hostname changes, pairing completion, and pending route installation.
- [ ] Arm one-shot deadlines for actual expiry, pending decisions or retries.
  With no change or pending work, leave the checkpoint timer disarmed.
- [ ] Verify that an unchanged roster causes no polling, a connected member
  applies a valid revocation on receipt, and a returning member catches up after missing it.

### 7. Probe member paths only when the result is needed

- [ ] Stop sending five-second probes just to refresh the status of an unused
  member path. Treat it as last known working, not recently verified.
- [ ] Apply the [same idle rule](protocol/recovery-discovery-budget.md#no-idle-discovery-or-liveness-polls)
  to libp2p ping; verify that its own interval does not generate substitute probes.
- [ ] Keep targeted validation for [preferred handoff](protocol/preferred-handoff.md).
  Keep the working path until the replacement meets the existing proof requirements.
- [ ] Start or join [bounded recovery](protocol/bounded-peer-recovery.md) on
  reported loss of the last usable path, a relevant network change, or a failed real send.
- [ ] Verify that an idle member sends no path probes, a silent failure can
  recover on demand, and an unvalidated replacement never displaces a working path.

Incoming relay reservation renewal is separate. Move pending control delivery
and negotiation retries off the shared probe tick without dropping either job.

### 8. Remove the ten-second redial poll

- [ ] Remove the [shared runner's](../../src/runtime/runner.rs) recurring redial
  tick. Do not replace it with a ten-second timer per member.
- [ ] On loss of the last usable path, start or join one bounded repair round.
  After idle exhaustion, wait for fresh demand or a material route change.
- [ ] Drive handoff and membership delivery from their own events. Preserve
  one-shot deadlines for pending retries and incoming relay reservation renewal or loss.
- [ ] Verify that advancing an idle clock causes no redial scan or member dial.
  Then test last-path loss, inbound reachability after relay expiry, and a timely preferred-path return.

### 9. Run AutoNAT probes when incoming reachability depends on the result

- [ ] Keep AutoNAT available to verify a new public address before relying on it.
  Skip periodic outbound probes while a usable incoming relay exists and no decision needs a direct address.
- [ ] If direct access is the only incoming path, keep a bounded recheck or
  establish a usable relay first. A previously verified address can silently stop working.
- [ ] Verify both cases: relay-backed idle produces no outbound AutoNAT probes
  and still accepts connections; silent loss of direct-only access triggers recovery without local traffic.

### 10. Refresh Identify on demand

- [ ] Keep the initial Identify exchange on connection and continue answering
  incoming requests. Do not repeat the exchange locally every five minutes just because the connection is open.
- [ ] Apply pushed address and protocol updates. If current information is
  needed for a decision, such as selecting a relay, request it rather than assuming the peer sends updates.
- [ ] Verify that an idle connection sends no scheduled Identify request after
  the initial exchange. Test both a pushed change and an on-demand refresh with a peer that never pushes.

### 11. Renew public directory records only while needed

- [x] Review Kademlia replication and republication separately from public
  lookups. For each record type, identify who owns it, who needs to find it, and when it expires.
- [x] For a still-needed local advertisement, schedule renewal before expiry.
  Replace stale addresses when they change; do not renew obsolete records.
- [x] Cancel an invitation's renewal as soon as pairing closes or expires.
  Do not assume that stopping local publication deletes copies already cached by other peers.
- [x] Verify that a member with no application traffic can still be found by a
  fresh lookup across a renewal, and that a closed invitation is never republished.

Native renewal owners:

| Record | Renew while | Deadline |
| --- | --- | --- |
| Signed address on a private DHT | The member has at least one eligible address in the current scope. | Re-sign after 15 minutes. The signed record expires after 30 minutes. |
| Public member provider | Publication is enabled and the member advertises a usable address or relay entrance. | Renew after 12 hours. Address changes replace the local advertisement sooner. |
| Membership hint | Publication is enabled and the current scope has records to advertise. | Renew after 22 hours. A changed bundle replaces the previous one. |
| Pairing provider (v1 and v2) | The invitation is open. | Allow two early refreshes while routes settle, then refresh every 30 seconds until closure. |

An explicitly configured private DHT server still replicates records for other
peers. Client renewal and lookup scheduling are separate. A remote cache may
retain a withdrawn record until its own expiry.

The [native renewal tests](../../src/runtime/runner/record_renewal_live_tests.rs)
use real loopback DHT exchanges and simulated renewal times. A fresh reader
finds the replacement signed address and renewed public provider.

Cancel and expiry both withdraw the two invitation keys. This is not
public-network or device qualification.

### 12. Wake the browser foreground loop on events

- [ ] Replace the visible tab's repeated 100 ms wait with a wait for a network
  event, user action, visibility change, or the next deadline for pending work.
- [ ] Continue processing inbound connections and packets without a user gesture.
  Cancel or reschedule waits on disconnect, tab visibility changes, and relay lease changes.
- [ ] Verify a quiet visible tab has no periodic foreground poll but accepts
  a new connection and its first packet. Check hide, resume, and disconnect while waiting.

### 13. Replace Android connected-status polling with notifications

- [ ] Replace the [VPN service's two-second connected poll](https://github.com/hermetic-foundation/p2p-vpn/blob/41e18123526d6681ee727abad23b897486903b52/android/app/src/main/java/org/hermeticfoundation/p2pvpn/P2pVpnService.java#L726-L801)
  with native state and failure notifications. Read peer and diagnostic snapshots on demand.
- [ ] Verify LAN permission and VPN lockdown transitions with the service running
  and the app UI closed. Do not remove a check until its replacement detects the change.
- [ ] Keep the separate 30-second blocked-mode fallback unless a verified signal
  restores a requested connection when lockdown clears, without opening the app.
- [ ] Verify that a healthy idle service makes no periodic status reads and that
  a native runtime failure still triggers recovery without user interaction.

## Other timers to review

These are review candidates, not decisions to delete them.

| Timer | Question |
| --- | --- |
| Native libp2p QUIC idle keepalive (five-second default) | Leave unchanged for now. Revisit only with evidence that incoming reachability is preserved. |
| Optional metrics reporting | The CLI and NixOS module default to no reporting interval. When requested, the timer prints a local diagnostic snapshot; it does not contact peers. |
