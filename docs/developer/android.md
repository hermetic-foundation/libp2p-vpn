# Android SDK

The [embedding guide](extraction.md#embed-the-android-jni-library) covers the AAR.
The [application guide](https://github.com/hermetic-foundation/p2p-vpn/blob/fb4ef5545f920e475289f4bf1fc7f5066477cdc2/docs/developer/android.md)
covers consent, profile storage, service lifecycle, and device procedures.

## Platform Boundary

The shared runtime receives a `RuntimePlatform`.

The AAR exposes three host adapters in `org.hermeticfoundation.p2pvpn`:

1. Collect callbacks in `PhysicalNetworkInventory`. Publish its serialized
   snapshot with `NativeBridge.nativePhysicalNetworkInventoryChanged` before
   signaling a change. Keep callback registration and network selection
   evidence in the host.
2. Use `AndroidTunPlan.encodeRequest` and `AndroidTunPlan.preflight`.
   Apply the returned MTU, addresses and routes to the VPN builder, without
   recomputing a per-profile union. Only after consent and successful
   preflight, establish the TUN and pass the same request and detached fd
   to the native supervisor.
3. Generate an ID with `PairingOperationId.generate()` for each new invite
   or join. Save it before the first request and reuse it on restart.
   Call `ConnectedEnrollment.advance` for a connected invite or join. The
   save callback must persist both the updated profile and receipt before
   returning. Throw on failure to prevent acknowledgement. Pass the saved
   receipt on restart to retry acknowledgement without applying the
   enrollment twice. A `COMPLETE_IN_PLACE` result means there is no profile
   to install. For example, checkpoint membership is already durable in
   the runtime's store and must not be exported as legacy records. Clear
   the pending operation without restarting the VPN. The host still owns
   approval and storage.

The supervisor hands each runtime the reserved per-network TUN snapshot through
`RuntimePlatform::with_installed_tun`. Reactivation resets dispatch to those
reserved routes and supplies the same snapshot, before persisted updates replay.

One shared immutable snapshot is retained per supervisor network. Runtime startup
owns its installed-state copy; it is not reconstructed from current wall-clock
membership, which may have changed while the network was stopped.

| Concern | Linux | Android |
| --- | --- | --- |
| TUN creation | Rust `tun` crate | `VpnService.Builder` |
| Interface addresses | Netlink commands | `Builder.addAddress` |
| Overlay routes | Netlink commands | `Builder.addRoute` |
| Physical packet read/write | Linux TUN file | One reader and one writer over the detached descriptor |
| Runtime packet I/O | Linux TUN file | Isolated supervisor port and queues |
| Runtime route updates | Netlink reconciliation | Atomic in-memory dispatch validation |
| Local control | Unix socket | In-process channel |
| Service lifecycle | systemd or CLI | Foreground `VpnService` |

Linux behavior and protocol encodings remain unchanged.

## JNI Contract

| Method | Result |
| --- | --- |
| `nativeCreateProfile` | Minimal validated config and derived routes |
| `nativeInspectProfile` | Peer ID, MTU, addresses, and routes |
| `nativeStart` | Starts one runtime over the supplied TUN descriptor |
| `nativeValidateStartNetworks` | Preflights an enabled runtime set without a TUN |
| `nativeStartNetworks` | Validates and starts an isolated runtime set over one TUN |
| `nativeStatus` | Aggregate and per-network phase plus control status lines |
| `nativeNetworkChanged` | Invalidates stale paths and rediscovers without stopping TUN |
| `nativeStop` | Requests shutdown and joins the runtime thread |
| `nativePairRpc` | Calls the existing daemon pairing state machine |
| `nativePairRpcForNetwork` | Calls one selected network's pairing state machine |
| `nativeApplyPairingArtifacts` | Applies signed artifacts to the profile |
| `nativeJoinProfileByCode` | Discovers an inviter and returns one authenticated profile |
| `nativeCancelProfileJoin` | Cancels the active profile-free discovery operation |

Every JNI response uses a bounded JSON envelope:

```json
{"ok":true,"value":{}}
```

Native panics are caught before crossing JNI.

`nativeStart` remains a compatibility entry point for one network.

Single-network status and `nativeNetworkChanged` retain their legacy aggregate
detail, line, and direct change-object shapes. Multi-network change responses
wrap successful per-network results in a `networks` array.

`nativeStartNetworks` accepts schema version `1`, one stable presentation
address pair, and 1 to 16 network records. Each record carries a canonical UUID,
validated config JSON, and an isolated pairing and membership state directory.

Unknown fields, future schemas, repeated identities, network names, DNS zones,
UUIDs, or state directories are rejected before the TUN workers start.

The service calls `nativeValidateStartNetworks` before establishing Android's
TUN. The preflight also builds the dispatch registry, so overlapping addresses
or routes fail before Android replaces the active VPN interface.

## TUN Ownership

`ParcelFileDescriptor.detachFd()` transfers ownership to JNI.

JNI adopts the descriptor before any fallible string conversion.

The native adapter duplicates it once. The supervisor owns one physical reader
and one physical writer for the complete Android VPN interface.

| Descriptor | Use |
| --- | --- |
| Original | Shared polling packet writer |
| Duplicate | Shared event-driven packet reader |

Both descriptors use nonblocking I/O. The reader waits for the TUN or a
local stop event without a periodic timeout. Shutdown signals the workers,
closes queues, and joins the runtime and TUN threads.

Rust RAII then closes both descriptor owners.

Physical TUN write backpressure is bounded to 250 ms per packet. A timeout
drops that packet and releases any network-removal gate.

## Shared Packet Supervisor

The supervisor separates physical TUN ownership from network runtimes.

Each network receives an isolated `PacketIo` port and route controller. The
JNI supervisor creates one port and runtime task per validated network.

The runtime tasks share one bounded Tokio worker pool. They do not share
identity, control channels, state files, packet queues, or route ownership.

### Packet Flow

```text
physical TUN reader
  -> parse inner destination address
  -> deterministic route lookup
  -> selected network outbound queue
  -> network runtime
  -> network inbound queue
  -> fair physical TUN writer
```

The outbound dispatcher uses the packet's inner IPv4 or IPv6 destination.
Routes are ordered by longest prefix, then stable network ID order.

Cross-network overlap is rejected, so one destination cannot belong to two
active networks.

The packet source must belong to the selected network. An unowned source or a
source owned by another network is dropped before it reaches either runtime.

Runtime-to-TUN packets are parsed again at the supervisor boundary. Their
source must be remote-owned and their destination must be local to that port.

### Queue Bounds

Every network has independent queues in both directions.

| Direction | Packet limit | Byte limit |
| --- | ---: | ---: |
| TUN to runtime | 256 | 1 MiB |
| Runtime to TUN | 256 | 1 MiB |

Full and oversized queues drop the packet without failing the runtime. Queue
pressure in one network does not consume another network's queue allowance.

Packets larger than a network's MTU are dropped before its runtime reader.
Disabling marks its writer inactive, removes its routes, then closes and
discards its packet queues.

The inbound writer visits ready network queues in round-robin order. A busy
network cannot continuously take the first write slot.

### Route Validation

The supervisor validates the complete candidate route map before activation.

| Conflict | Result |
| --- | --- |
| Duplicate network ID | Reject supervisor creation |
| Local address or prefix overlaps its remote route | Reject supervisor creation |
| Any local or remote prefix overlaps another network | Reject supervisor creation |
| Live update conflicts with another network | Reject update; fail affected network closed |
| Live update is based on stale installed routes | Reject update; fail affected network closed |
| Live update changes any local address | Reject update; require a TUN rebuild |
| More than 1,024 prefixes in one network | Reject activation or update |
| More than 4,096 prefixes across the supervisor | Reject activation or update |

Live updates replace the dispatch map atomically only after validation.

Route preparation records the target network generation and installed routes.
The commit checks those network-local values again under the write lock.

An unrelated network update can advance the global dispatch generation first.
The pending update then rebases onto the latest map and validates all overlaps
again before commit.

A stale update for the same network still fails closed.

Removing a network removes its routes and closes only its packet queues.
Rejected reconciliation also closes only that network, even if the core
membership source had already committed its candidate records.

### Network Isolation

Isolation is enforced at the packet port, route, and queue boundaries.

| Boundary | Guarantee |
| --- | --- |
| Runtime input | Receives only packets dispatched to its network routes |
| Runtime output | Must match current remote-source and local-destination ownership |
| Queue capacity | Cannot consume another network's packet or byte allowance |
| Route ownership | Cannot activate a prefix owned by another network |
| Removal | Closes only the removed network's routes and queues |

All runtimes remain in one native process. The supervisor is packet-plane
isolation, not an operating-system process sandbox.

### Counters

Native status is an internal app contract. Per-network runtime lines can include
peer IDs and path endpoints, while supervisor lines use stable network UUIDs.

The exported Android diagnostic report does not serialize those raw lines. It
parses only bounded aggregate counters and fixed event names.

| Scope | Counters |
| --- | --- |
| Supervisor | Malformed and unroutable outbound packets |
| Supervisor | Source-ownership mismatch drops |
| Per network UUID | Outbound enqueued, queue drops, oversized drops |
| Per network UUID | Outbound and inbound presentation-translation drops |
| Per network UUID | Inbound malformed, ownership, queue, and oversized drops |
| Per network UUID | Packets discarded during removal or shutdown |
| Per network UUID | Inbound written, backpressure drops, and write failures |
| Per network UUID | Rejected live route updates |

These counters distinguish route failures from queue pressure. Raw status must
not be copied into an exported diagnostic artifact.

### Current Boundary

The supervisor can model multiple isolated network ports, validates their
combined route ownership, and accepts one stable IPv4/IPv6 presentation pair.

At the shared TUN boundary, it translates that pair to each network's primary
overlay addresses. IPv4 header, transport pseudo-header, and quoted ICMP
checksums are updated in place.

The concurrent data plane supports TCP, UDP, UDP-Lite, ICMP, ICMPv6, and packets
without a next header. The policy applies uniformly to every active network.

IP source routing and IPv6 Home Address options fail closed in the ownership
parser and count as malformed packets. Mobility, HIP, Shim6, invalid mandatory
checksums, and unsupported transports count as per-network translation drops.

Fragment and quoted ICMP handling preserve checksums and presentation-side flow
identity after reassembly. Queue or translation failure drops one packet without
stopping another network.

The native lifecycle can activate concurrent networks and isolate a failed
runtime task. The Android service launches every enabled collection entry with
`nativeStartNetworks`; `nativeStart` remains a compatibility entry point.

The shared Android TUN uses the collection's stable presentation IPv4 and IPv6
addresses. It adds each enabled network's extra local addresses, deduplicates
their Android routes, and uses the smallest enabled MTU.

Disabled entries remain encrypted and inspected but receive no runtime, packet
queues, discovery work, or TUN routes. A collection with no enabled entries
stays disconnected without entering the reconnect backoff loop.

`VpnService.Builder` routes are fixed when the interface is established.
Runtime-learned custom prefixes currently update native dispatch only. The
multi-network lifecycle must re-establish or replace the TUN before reporting
those prefixes as active Android routes.

## Build Outputs

The SDK exposes these Android outputs on `x86_64-linux`.

| Output | Purpose |
| --- | --- |
| `.#android-aar` | Java JNI bridge and native libraries for both ABIs |
| `.#android-aar-demand-lifecycle-trial` | AAR with the lifecycle trial feature |
| `.#android-native-arm64` | API 29 arm64 JNI library |
| `.#android-native-x86_64` | API 29 x86_64 JNI library |
| `.#android-native` | Combined arm64 and x86_64 libraries |
| `.#android-rust-tests` | Host-side bridge tests |
| `.#android-e2e-fixture` | Reusable Linux peer fixture for Android E2E |
| `.#android-sdk` | Pinned SDK and platform tools |
| `devShells.android` | JDK, SDK, NDK, and ADB |
| `checks.android` | Host bridge tests, JNI ABI checks, and ELF alignment checks |

Build SDK outputs from this repository. Run APK, installation, emulator, and
physical-device commands from the application checkout.

## Toolchain

| Layer | Version |
| --- | --- |
| Rust targets | `aarch64-unknown-linux-android`, `x86_64-linux-android` |
| Rust minimum API | 29 |
| Arm64 Rust toolchain | nixpkgs prebuilt NDK 27 target |
| x86_64 Rust toolchain | `build-std` with NDK 28.2 |
| Android SDK platform | 37 |
| Android build tools | 37.0.0 |
| Java | 17 |

Both JNI libraries support 16 KiB Android page sizes.

The NDK 27 arm64 build uses explicit page-size linker flags. The SDK check
validates every ELF `LOAD` segment. The app check validates APK alignment.
