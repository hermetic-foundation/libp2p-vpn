# SDK extraction

Extract the reusable VPN implementation from `p2p-vpn`. A consumer must
be able to join a network and move traffic without importing an application
or reimplementing pairing, authorization, or recovery.

## Baseline

Use upstream browser branch commit `8938e991288438ab0ac7ffc91da05c003b9f923c`.
It includes the Preferred Interface Handoff work ending at `b2d7e4c7`
and the subsequent exact-connection stream admission fixes.

Do not change wire formats, stored identities, checkpoint formats, or
protocol IDs as part of extraction. Preserve authorship and keep the
product's visibility and deployment decisions separate.

## Ownership

| Area | SDK | Application |
| --- | --- | --- |
| Protocol | Identity, pairing, membership, discovery, route authority, forwarding, path handoff, vectors and protocol documentation | User-facing actions and presentation |
| Native | Existing `RuntimePlatform` runner; packet I/O, route and underlay adapters; control transport and private state | CLI, signals, NixOS units, executable packaging |
| Android | JNI, TUN fd ownership, shared packet switch, per-network supervision, socket binding, DNS and underlay inventory ingestion | Consent, activation preferences, foreground notifications, UI and service restart decisions |
| Browser | WASM peer API, WebRTC and relay driver, stream admission, checkpoint validation, userspace packet stack | Screens and site storage policy |
| Windows | Wintun device and route operations, cancellation, named pipe and private-state protections | CLI thread sizing, verified DLL distribution and service packaging |

## Initial embedding contract

Reuse the native `run_config_until_with_runtime_platform` entry and
`RuntimeControlHandle`. The host supplies packet I/O, installed routes,
state locations and shutdown. It can query runtime state and signal a
physical-network change without restarting the runtime.

Publish Android and browser bindings above those existing entry points.
Keep JNI fd ownership and the WASM peer API compatible during the move.
Use the SDK's transport types and operations. Production hosts do not
need a direct libp2p dependency or access to a mutable swarm. The
`test-fixtures` feature exposes low-level helpers for integration tests
only. Do not enable it in a production dependency.

Run the native packet I/O example with:

```sh
nix develop -c cargo run --locked --example native_embedding
```

The example supplies in-memory packet sources and sinks. It sends an IP
packet between two real local runtime peers over TCP without a TUN or root.
This workspace run establishes a baseline for the independent consumer.

### Embedding operations

Choose an enrollment entry point, not a transport event loop:

- For a signed offer, call `runtime::pairing_accept::accept_pairing_offer`
  with the offer, identity-backed request, hostname, MTU, timeout and an
  event callback. Use the verified response. The SDK handles signed
  discovery, dialing and retry. Do not accept an unverified directory
  result or extend its lifetime to cover a failed attempt.
- For a pairing code, use the bootstrap or running runtime's pairing API.
  Fetch [enrollment data](pairing.md#enrollment-replies) with
  `query_pair_enrollment` or `RuntimeControlHandle::pair_enrollment`.
  An embedder receives `EnrollmentArtifacts` with no deployment settings.
  Check the receipt against the intended network and local identity.
  The host chooses storage locations and confirms a durable save before
  acknowledging completion.

Use `membership::offline::install_records_at` with `KnownNetwork` for
authorized updates. Replays and stale records have distinct counts;
conflicting content at the same version rejects the entire batch.
Only select `SeedHistory` for explicitly trusted initial or historical
imports. A failed update is not a reason to retry in seed mode.

Use `Config::compile_route_details` for the effective owner and source,
including members known only by signed records. Do not reconstruct
authority by searching the static peer list. For private state, use
`private_fs::write_private` with `PrivateWrite::CreateNew` or explicit
`Replace`. Both publish a new private file. Sync the containing directory
when the caller requires crash durability.

On a host using stock native routes, open the TUN and call
`NativeTunRoutes::install` in the runtime. Keep the returned guard until
shutdown; dropping it cancels delayed reconciliation. Custom hosts can
still supply their own route controller. Read `RuntimeControlHandle::health`
or `control_socket::query_health` instead of parsing status output.
The host sets alert thresholds and exit codes.

### Call paths to preserve

1. Linux: NixOS instance invokes `p2p-vpn up`; CLI prepares the TUN and
   installs routes; `src/runtime/runner.rs` starts the node, packet planes
   and optional control listener. Dry-run does not open a TUN.
2. Android: `P2pVpnService` establishes one TUN; JNI adopts its fd before
   parsing the request; the supervisor gives each enabled overlay a port.
   Publish inventory before signaling a network change. Keep the TUN and
   healthy overlays running through normal handoff.
3. Browser: `BrowserVpn` validates membership, selects direct WebRTC or
   eligible relay, and waits for exact-connection admission. Preserve both
   browser LAN promotion and peer-initiated preferred-interface replacement.

Browser LAN promotion can use a path probe. For a native peer's preferred
interface change, the replacement must carry an authenticated IP packet
accepted by the native TUN before commit. Keep the old circuit until commit.
The existing circuit stays usable with a pre-extension peer.

### Verify handoff with split artifacts

Build the app CLI with its `webrtc` feature and build the SDK bindings.
Build the `browser_public_pairing_seed` test with `cargo test --no-run`.
Use the resulting seed executable, not the source file.

```sh
bash scripts/test-sdk-browser-handoff.sh \
  "$app_cli" "$pairing_seed" "$app_web" "$sdk_pkg" "$logo"
```

Run this on Linux with user and network namespaces, TUN, Node, and
Playwright with Chromium. Pass a sixth argument pointing at a built
pre-extension app to include the mixed-version test.

The split-artifact test passed with the original app CLI linked to SDK
`ed6beb8d` and the Nix browser SDK from `30994e3b`. With both underlays
healthy, the replacement carried authorized IP at 1.25 seconds, committed,
and retired the old circuit. Fresh HTTP completed at 2.05 seconds.

The pre-extension browser built from `3667cd92` kept serving HTTP on the
original circuit for the 31-second observation. It did not verify a
replacement or commit a handoff. Both cases ran in isolated Linux
namespaces; neither covers Android or a public relay.

### Build browser bindings without the app

On x86-64 Linux, build the bindings with the flake's pinned toolchain:

```sh
nix build .#browser-sdk
```

To build without Nix, use a Rust toolchain with the
`wasm32-unknown-unknown` standard library and a WebAssembly linker. Put the
`wasm-bindgen` CLI version in `Cargo.lock` on `PATH` along with `jq`.

```sh
bash scripts/build-browser-sdk.sh /tmp/browser-sdk
```

The generated JS module exports the WASM bindings and
[`BrowserClient`](../../crates/p2p-vpn-browser/README.md). Serve the module
and WASM together. The package also includes TypeScript declarations and
the client as a separate module. It has no first-party UI or logo.

Supply the permitted companion endpoints and pass the user's choice of
network, code or pinned address to the client. It manages lookup order,
candidate retries, leases, publication and recovery. Supply visibility,
cancellation and real demand; a parked result is not a request to poll.
Use `eligible_incoming_relay_members` for a picker, not as a substitute for
the connection's membership and packet admission checks.

With the browser test dependencies installed, check the output in Chromium:

```sh
P2P_VPN_BROWSER_SDK_DIR=./result \
  node --test crates/p2p-vpn-browser/tests/sdk-artifact.mjs
```

For a manual build, use its output directory instead. The standalone page
loads the module and matches the pairing locator vector. This smoke test
does not exercise a member connection or handoff.

### Verify a standalone browser embedder

On Linux, use a CLI built with `webrtc` and the generated browser SDK
directory. The test requires user, mount, PID, and network namespaces,
`/dev/net/tun`, iproute2, Node.js, and Playwright resolvable from the browser
package (or via `NODE_PATH`). It launches Chrome by default. Set
`P2P_VPN_CHROMIUM` to use an installed Chromium executable instead.

```sh
bash scripts/test-sdk-browser-embedder.sh "$cli" "$sdk_pkg"
```

The [standalone page](../../crates/p2p-vpn-browser/tests/sdk-embedder.js)
imports only the generated SDK module and WASM. The test checks authorized
direct WebRTC and an HTTP round trip through the native TUN. It uses no
first-party web assets and does not cover pairing, relay, or handoff.
For a code-only join, HTTP over a circuit and recovery after a lost path,
run the separate [companion test](../../crates/p2p-vpn-browser/tests/pairing-relay-companion.mjs)
through the SDK's Linux browser harness. Use the split handoff test above
to check candidate payload proof and old-client behavior.

### Test files to keep together

- Keep `tests/protocol_spec.rs` and the internal record-key unit tests
  with `docs/developer/protocol/vectors.json`. Both read it at compile
  time. Run both the library tests and the protocol suite.
- The public provider test hosts a directory in a Linux network
  namespace. Run it separately with
  `cargo test --locked --features test-fixtures --test connection_recovery public_provider_lookup -- --ignored`.
- Keep app tests that invoke the `p2p-vpn` executable with the app.
  This includes `pair_cli.rs`, `tun_namespace.rs`, and `windows_platform.rs`.
- The SDK keeps the native browser fixture and its portable client helpers.
  Run the fixture with `--web-root` pointing at a built app web directory.
  The app owns its UI and the Windows qualification runner.

### Embed the Android JNI library

On x86-64 Linux, build the AAR with `nix build .#android-aar`. Add
`result/libp2p-vpn-android.aar` to the consumer's Gradle dependencies.
The AAR supplies `NativeBridge`, the [Java adapters](android.md#platform-boundary),
R8 rules and native binaries for arm64 and x86-64. It requires Android
API 29 or newer.

The app owns VPN consent, the foreground service, and the system
network callbacks. Validate the request before detaching the TUN
descriptor. A valid descriptor passed to `nativeStartNetworks`
belongs to the SDK even if the request fails.

Publish physical network inventory before signaling recovery with
`nativeNetworkChanged`. Keep profile JSON and SDK state in the app's
private storage.

## Dependency sources

The upstream workspace patches libp2p, Quinn and WebRTC. A consumer does
not inherit a dependency workspace's `[patch]` table. Cargo must resolve
one compatible source for types exchanged inside the SDK.

A standalone experiment built and ran an external Rust application pinned
to a local Git SDK revision. The SDK's facade and transitive core were
relative path dependencies in that revision. The consumer had no patches.
This proves the Cargo mechanism, not the real dependency graph.

The SDK now uses explicit paths for the modified crates and their reverse
dependencies in the original lockfile. The Linux, Android, and WASM
metadata checks found the same versions, feature selections, and edges.
The relative paths keep the SDK's transport graph together under one Git
revision. Fixtures that exchange raw libp2p types with the SDK must use
that same revision for their direct libp2p dependency.

The checksums in `vendor/registry-archives.sha256` record the crates.io
archives added for this graph. Keep their upstream notices. Recompute
the reverse dependency set when the pinned versions or features change.

### Native consumer result

An external Cargo project built the packet I/O example with the Nix
toolchain and a Git dependency on `91262f34`. It ran offline after fetching
the local Git revision. Bob received Alice's packet over direct TCP.
The consumer had no patch table or local path dependencies.

The first external build picked `socket2` 0.5 for Quinn and failed.
Quinn's manifest now requires 0.6.5, which provides the interface binding
methods used by strict Linux routes. The SDK's lockfile already used 0.6.5.

## Acceptance checks

On Linux, use the SDK Git object directory and a full SDK commit ID to
exercise both sides of the extraction boundary:

```sh
bash scripts/test-sdk-native-consumer.sh "$(jj git root)" "$(jj log --no-graph -r @- -T commit_id)"
```

Use a clean Jujutsu workspace with the revision to test at `@-`. The
[fixture](../../tests/native-sdk-consumer/src/main.rs) builds offline from
two archives. Cache the locked dependencies for both revisions first.
Each revision invites the other via signed files, restores the other
revision's identity and checkpoint, and exchanges packets in both
directions over direct TCP and a local circuit relay. Two current SDK
consumers also exchange a live signed offer and response over loopback,
then send packets in both directions. These cases use neither the CLI
nor transport fixture APIs. Run the app's namespace tests separately
to exercise live enrollment with an OS tunnel.

Use the [standalone Android AAR smoke test](../../tests/android-aar/smoke/README.md)
to check JNI loading and profile identity without the first-party app.
The smoke test checks shared TUN planning without starting a tunnel.
Run device handoff separately.
Use the [standalone browser embedder test](#verify-a-standalone-browser-embedder)
to check runtime traffic without the first-party web app.

1. A fresh consumer builds and exercises each adapter from an immutable SDK
   revision or released artifact with no sibling paths or consumer patches.
2. Protocol vectors and mixed-version tests verify identity persistence,
   pairing, membership, and direct and relayed traffic against the baseline.
3. Real Chromium passes payload-before-commit and old-circuit retention
   checks. Android device testing verifies working traffic through a physical
   network change. Test Windows TUN and named-pipe behavior before claiming
   Windows runtime parity.
4. App packages pin the SDK independently and retain a rollback path. Preserve
   the browser app's branch placement and leave deployment separate.
