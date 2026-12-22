# Public Discovery And Dual-Stack Relay Acceptance

## Scope

These features build on the published
[physical-network policy](physical-network-policy.md). They do not change
overlay identity, membership, IP addressing, or the minimum configuration.

| Track | Change | Not in scope |
| --- | --- | --- |
| Default-network discovery | Constrain automatic public bootstrap, Kademlia and relay infrastructure to the OS-selected default physical network | Applying default-only routing to direct members, LAN discovery or unrelated sockets |
| Cross-family relay | Prefer useful dual-stack HOP relay candidates and publish both usable routes to the same reservation | NAT, arbitrary IP translation or making arbitrary IPv6-only services reachable |

## Default-Network Contract

- Select the default physical network before dialing an automatic public endpoint.
  Reachability through an alternate interface does not make an endpoint eligible.
- Try other eligible addresses and peers. Reevaluate when OS preference changes;
  do not fall back to a secondary interface just because a candidate is unreachable.
- Keep DNS, socket establishment and connection reuse inside the same policy.
  A connection established for another purpose does not authorize public work.
- Apply the same ownership check to automatically learned public circuit
  entrances. Configured entrances and direct member paths keep their policy.
- If cellular is the OS default, cellular is eligible. The policy does not
  hardcode preference for Wi-Fi, Ethernet, IPv4 or IPv6.

| Case | Evidence required |
| --- | --- |
| Default and secondary both have Internet routes | Automatic public discovery succeeds through eligible candidates on the default; zero attributable outbound discovery packets on the secondary |
| A public peer has addresses on both interfaces | Try the eligible address; a successful response must not depend on dialing the alternate |
| A public peer is reachable only via the secondary | No dial, DNS fallback or preexisting secondary socket carries the automatic public operation |
| Default changes during activity | Old selection is invalidated and discovery resumes on the new default; capture distinguishes old-path shutdown from new work |
| Mixed-purpose peer/connection | A direct member reachable on the secondary still passes authenticated overlay traffic; no public work rides that secondary connection |
| LAN and explicit configuration | Preserve existing LAN discovery, member and explicitly configured relay behavior without adding configuration |

Use an isolated two-underlay fixture, an eligible responding discovery peer,
and an otherwise reachable secondary-only candidate. Count packets separately
by fixture destination and interface. Do not equate a failed handshake with zero
packets; include connection setup and resolver traffic.

## Cross-Family Relay Contract

- Associate validated advertised candidates with the authenticated HOP peer ID.
  An advertisement is not proof that both addresses are reachable.
- Keep address and candidate counts bounded. Do not crowd out workable
  single-family candidates or downgrade address-admission rules.
- Publish eligible relay addresses only while the local reservation is live.
  Withdraw them with the reservation, not merely with one advertisement.

| Case | Evidence required |
| --- | --- |
| IPv4-only caller; IPv6-only reservation owner | Authenticated overlay payload both ways through one relay Peer ID |
| IPv6-only caller; IPv4-only reservation owner | Same test with the roles reversed |
| Family isolation | Each member has only its assigned Internet address family; neither a direct path nor a secondary interface can carry the payload |
| Wrong, missing or unreachable advertised address | No cross-family success claim; normal fallback remains available |
| Reservation expires or is removed | Its usable advertised paths are withdrawn; retain unrelated claims and working reservations |

Record the actual outer socket family on each leg and the selected overlay
transport. A relay address, reservation alone, or discovery result is not
end-to-end proof.

The [Chromium/Linux gateway test](browser-relay-gateway-validation.md#ipv6-caller-and-ipv4-reservation-owner)
exercises the reverse direction with a stock mDNS policy and IPv6-only
external underlay. The caller's unpeered IPv4 dummy is host-local; it has
no prefix or default route and the test requires zero IPv4 packets on both
caller underlay links. The fixture without any non-loopback IPv4 address
remains blocked by Chromium's IPv6 mDNS multicast bind.

## Verification And Publication

| Evidence | Result | Scope |
| --- | --- | --- |
| Fallback authorization unit test | Passed | Automatic pending/accepted relay reservations do not grant alternate-network permission; configured members and explicit relays retain it |
| Dual-underlay bootstrap baseline | Reproduced: 25 outbound bootstrap-port packets on the secondary link | Direct member ping and direct TCP path succeeded on the same secondary link; default-only transport wiring not active in this build |
| Linux dual-underlay cutover | Passed: zero secondary bootstrap-port packets, scoped seed moved when the default changed, no old-link increase after retirement | Production LAN-first startup grace retained; direct-member ICMP passed before and after cutover |
| Linux resolver on wire | Passed: DNS and authenticated seed connection on the default; zero DNS or seed packets on the secondary before cutover | Isolated DNS fixture with a secondary-only resolver route; TCP/UDP port 53 counters, plus direct member pings |
| Linux Kademlia referral on wire | The seed served `FindNode`; the client attempted an unconfigured referred peer with zero packets to that peer on the secondary | The referred peer authenticated to the seed over the secondary link. The client still passed direct member traffic on that link |
| Linux cross-family relay namespace run | Both reservation/dial roles passed; bidirectional TUN payload through one authenticated relay ID | Disjoint v4/v6 veth networks, learned private-DHT address records, no member addresses in config; no Android device claim |
| Later scoped-reservation rerun | IPv4 reservation passed; IPv6 reservation lost its startup route epoch and did not complete within the initial wait | Earlier cross-family evidence is not a pass for the combined source; existing reservation retry allowed in the next run |
| Integrated cross-family rerun | Both cases passed (90.91 seconds total) | Waited for the relay to receive the address record, including the existing reservation retry after startup epoch invalidation; exact-family payload assertions unchanged |
| Provider alias withdrawal on wire | Passed: both aliases, then one, then none; direct address retained in every publication | Real Kademlia provider messages; stale local swarm relay entry does not reappear in fresh publications |
| Android native build check | ARM64 Rust library type-check passed | API 29 cross-toolchain; not a device or radio capture |
| Scoped circuit and reservation namespace run | Three passed: dual-underlay DNS, bootstrap and accepted auto reservation; both cross-family roles | Real TUN, no secondary public traffic in the dual-underlay fixture; both cross-family paths authenticated |
| Linux compatibility regression | mDNS and explicitly configured relay TUN tests passed; 29 automatic-relay tests passed | LAN discovery, single-family explicit relay, candidate admission and reservation limits |
| Relay renewal compatibility | Seven relay-drain tests and the alias-renewal unit passed | Unchanged entrances still emit renewals. Removed aliases expire only after replacement entrances are reported |
| Android API 35 emulator handoff | One run delivered 80/80 probes across Wi-Fi, cellular, outage recovery, and Wi-Fi return without restarting the runtime | APK from `9c7cbae7`; older Linux fixture. The rerun got 3/5 Android-to-Linux IPv6 replies after the simulated outage |
| Android diagnostic validation | Real exports passed with the restored traffic counter checks | The initial emulator run failed its diagnostic gate, not its traffic checks. The same-revision fixture hit a checkpoint pairing gate before it could test handoff |

Linux namespace acceptance was published in `9c7cbae7`. Emulator results
do not verify public discovery on a physical Android handset.

### Android Bootstrap Counters

The API 35 emulator ran the `9c7cbae7` APK with a test seed configured
under the public Kademlia protocol. Guest kernel counters matched the app UID,
the seed's IPv4/TCP endpoint, and the actual output interface. Counts are
cumulative within each run.

| Test | Wi-Fi default | Cellular default | Wi-Fi restored |
| --- | --- | --- | --- |
| Reachable seed | 22 Wi-Fi, 0 cellular | 22 Wi-Fi, 22 cellular | 43 Wi-Fi, 22 cellular |
| Seed rejected on Wi-Fi initially | 1 Wi-Fi attempt, 0 cellular over the next eight seconds | 1 Wi-Fi, 23 cellular | 22 Wi-Fi, 23 cellular |

Both networks were validated in the Wi-Fi phases. The same runtime followed
the default and returned to Wi-Fi in both tests. The rejection rule applied
only to the test seed and was removed before Wi-Fi returned.

These counts cover one automatic TCP bootstrap endpoint, not QUIC,
public relay or carrier traffic.

### Android Direct Member On The Secondary Network

The API 35 emulator kept Wi-Fi as the OS default and both networks validated.
Guest rules rejected the configured member and one public-protocol bootstrap
seed on Wi-Fi, but allowed both on cellular. Another seed was reachable on Wi-Fi.

| TCP endpoint | Wi-Fi packets | Cellular packets | Observed result |
| --- | ---: | ---: | --- |
| Configured direct member | 3 rejected | 263 | Authenticated direct TCP path; 5/5 IPv4 TUN replies in each direction |
| Reachable public-protocol seed | 17 | 0 | Seed authenticated the Android Peer ID over the Wi-Fi leg |
| Public-protocol seed rejected on Wi-Fi | 1 rejected | 0 | No cellular fallback for the seed |

The direct path's live socket was owned by the cellular Android Network.
All counts match the app UID and one fixture endpoint. The runtime stayed
in the same generation throughout.

This verifies authenticated bootstrap transport, not serving a Kademlia RPC.
The reachable seed did not retain its connection through the final snapshot.

### Android DNS Packet Capture

The same APK resolved a unique name configured as a public bootstrap
endpoint. The emulator used Android's resolver with encrypted Private DNS
disabled. The packet capture matched only that name in IPv4/UDP DNS.

| Default network | New DNS queries on Wi-Fi | New DNS queries on cellular |
| --- | --- | --- |
| Initial Wi-Fi | 1 | 0 |
| Cellular after switch | 0 | 1 |
| Restored Wi-Fi | 1 | 0 |

Each query received a matching response on its output interface. Both
underlays were validated in the Wi-Fi phases, and the app kept the same
runtime generation throughout. This test does not cover encrypted Private DNS.

### Android QUIC And Relay Counters

The API 35 emulator used the same APK. Guest counters matched the app UID,
the controlled endpoint and the output interface. These counts are
cumulative within each run.

| Test | Wi-Fi default | Cellular default | Wi-Fi restored |
| --- | --- | --- | --- |
| IPv4 QUIC bootstrap | 17 Wi-Fi, 0 cellular | 17 Wi-Fi, 17 cellular | 33 Wi-Fi, 17 cellular |
| Automatic HOP reservation over IPv4/TCP | 17 Wi-Fi, 0 cellular | 17 Wi-Fi, 29 cellular | 61 Wi-Fi, 58 cellular |

The QUIC server logged three connections from the same authenticated peer.
For HOP, the guest mapped a synthetic public endpoint to a local relay and
blocked other relay candidates. No explicit app reservation was configured.
The server accepted a new reservation from the app in each phase.

On HOP return, the cellular counter reached 58 before the post-switch
observation window and did not increase while the Wi-Fi reservation formed.
This measures the settled interface choice, not every packet during cutover.
Neither run restarted the VPN runtime.

The Android HOP test does not establish cross-family payload delivery. The
Linux namespace tests above cover that in both reservation roles.

### Android Single-Family Relay Payload

The API 35 emulator ran the same APK against the compatible Linux fixture
with `android-e2e.sh --scenario pairing-traffic --path-mode relay-only`.
Code pairing completed without configured overlay peer addresses.

| Direction | IPv4 overlay replies | IPv6 overlay replies |
| --- | --- | --- |
| Linux to Android | 5/5 | 5/5 |
| Android to Linux | 5/5 | 5/5 |

Both endpoints selected circuit relay, and the direct-path checks passed.
The diagnostic and cleanup checks also passed. This confirms relay payload
compatibility over an IPv4 underlay, not an Android cross-family relay.

### Android Cross-Family Relay Payload

The API 35 emulator ran the same app APK against a Linux member in an
IPv6-only network namespace. The guest restricted the app to the relay's
IPv4 entrance on Wi-Fi. Both endpoints received only the other member's
Peer ID and one same-family address for the relay.

| Reservation owner | Circuit caller | Android to Linux | Linux to Android |
| --- | --- | --- | --- |
| Linux over TCP/IPv6 | Android over TCP/IPv4 | 5/5 IPv4, 5/5 IPv6 | 5/5 IPv4, 5/5 IPv6 |
| Android over TCP/IPv4 | Linux over TCP/IPv6 | 5/5 IPv4, 5/5 IPv6 | 5/5 IPv4, 5/5 IPv6 |

Both endpoints selected an authenticated HOP circuit owned by the same
relay Peer ID. The relay terminated TCP/IPv4 and TCP/IPv6 independently.
The guest IPv4 frontend only forwarded bytes within the IPv4 leg; it did
not translate between address families. No direct paths carried payload.

To reproduce, build the debug instrumentation APK with the pinned Android
development shell. Use an x86_64 debug app APK and Linux CLI built from the
same source. The emulator launcher comes from the `android-emulator` flake
package; reuse existing artifacts to avoid rebuilding the SDK.

Run these APK and emulator checks from the application repository.

```sh
nix develop .#android -c gradle -p android :app:assembleDebugAndroidTest
TEST_APK=android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
APP_APK="$(nix build .#android-debug-apk --no-link --print-out-paths)/p2p-vpn-debug.apk"
P2P_VPN="$(nix build .#default --no-link --print-out-paths)/bin/p2p-vpn"
EMULATOR_PACKAGE="$(nix build .#android-emulator --no-link --print-out-paths)"
export P2P_VPN_ADB="$(nix build .#android-sdk --no-link --print-out-paths)/bin/adb"
for role in linux-reserves android-reserves; do
  bash scripts/android-cross-family-relay.sh "$role" "$APP_APK" "$TEST_APK" \
    "$EMULATOR_PACKAGE/bin/run-test-emulator" "$P2P_VPN"
done
```

The host needs unprivileged Linux user and network namespaces, a TUN device,
Python 3.11 or newer, and the usual ADB and iproute2 tools. The script starts
a disposable emulator; do not substitute a physical device. Each run prints
a private evidence directory with probe logs, selected paths and relay sockets.

### Physical Pixel Ownership Check

The [physical-device runbook](android-physical-public-discovery.md) ran on
a Pixel 8 Pro (API 37) with the ARM64 APK from `9c7cbae7`. Android kept
Wi-Fi as its physical default and cellular validated throughout the
126-second capture. The app stayed in one runtime generation.

| Snapshot | Current Wi-Fi control sockets | Current cellular control sockets | Active automatic relay reservations |
| --- | ---: | ---: | ---: |
| Before | 11 | 0 | 1 |
| Middle | 21 | 0 | 1 |
| After | 38 | 0 | 1 |

A recent accepted reservation and its ready addresses matched one current
TCP dial to the same public relay, owned by Wi-Fi. No observed physical
control socket was assigned to a cellular Android Network.

The app UID's untagged physical mobile totals in the overlapping two-hour
accounting bucket did not increase. Wi-Fi totals increased by 4,555 received
and 4,298 transmitted packets. These are reporting deltas, not packet
timestamps or discovery-only counts.

The stock device denied raw interface counters. This check verifies
ownership of observed connections, not the absence of all cellular packets.
Packet-level assertions come from the controlled fixtures above.
No battery claim is made.
