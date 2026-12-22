# Browser WASM Validation

The [conformance audit](protocol/browser-conformance.md) records which
features have live interoperability evidence. Fixtures are not qualification
for public NAT traversal or unattended background operation.

## Repeatable Linux Tests

The SDK Linux harness builds production bindings and separate test-hook
bindings. It tests Chromium-to-native streams, relay circuits, checkpoint
transfer, and enrollment. Each group runs in isolated Linux namespaces.

```sh
npm ci --prefix crates/p2p-vpn-browser
P2P_VPN_BIN=/absolute/path/to/app/target/debug/p2p-vpn \
  P2P_VPN_CHROMIUM="$(command -v chromium)" bash scripts/test-browser-linux.sh
```

Pass `relay`, `wire`, or `enrollment` to run one group. The `wire` group
needs no app CLI unless you enable the app cases. For other groups, build
the CLI in the app checkout with `cargo build --locked --features webrtc`.

To include the app cases in the mixed incoming-relay, pairing-joiner, and
checkpoint-issuer suites, set `P2P_VPN_APP_ASSETS` to the absolute path of
the built app's web directory. It must contain the app's staged bindings
and logo. The `relay` group also runs companion pairing with that directory.
Run the full host and app UI tests from the app checkout.
Use the [split-artifact harness](extraction.md#verify-handoff-with-split-artifacts)
to test preferred-interface handoff with a specific SDK build.

Use the repository toolchain plus Chromium, iproute2, unprivileged user
namespaces, and `/dev/net/tun`. The checks use isolated fixture traffic, not
real-world IPFS relay availability or Internet NAT traversal.

## Normal Daemon Smoke Test

The app checkout owns the normal daemon smoke test and Linux companion
discovery test. Run them there:

```sh
npm ci --prefix crates/p2p-vpn-browser
bash scripts/test-browser-linux.sh host
```

Set `P2P_VPN_CHROMIUM` to an installed Chromium binary to override the default
Chrome channel. The existing fixture also checks both dials against the r2 ICE
credential rules in the [WebRTC Direct specification](https://github.com/libp2p/specs/blob/master/webrtc/webrtc-direct.md).

## Inbound Wire Checks

Run these checks from the repository root. The native fixture supplies a
disposable authorized peer and checks the browser's actual protocol responses.
It needs a test interface but not a TUN adapter or public discovery.

```sh
bash scripts/build-browser-sdk.sh target/browser-wire-bindings --test-hooks
cargo build --locked -p p2p-vpn-browser --bin browser-receiver-fixture
export P2P_VPN_RECEIVER_FIXTURE="$(realpath target/debug/browser-receiver-fixture)"
export P2P_VPN_RECEIVER_PKG="$(realpath target/browser-wire-bindings)"
npm ci --prefix crates/p2p-vpn-browser
unshare --user --map-root-user --net sh -ec '
  ip link set lo up
  ip link add pv-receiver type dummy
  ip address add 192.0.2.1/24 dev pv-receiver
  ip link set pv-receiver up
  node --test crates/p2p-vpn-browser/tests/receiver.mjs
'
```

Keep test-hook bindings out of production app builds.

## Production Code Pairing

This test runs approval and activation against a native daemon. It checks
legacy activation and distinguishes checkpoint credentials from legacy config.
No public pairing providers are used.

```sh
bash scripts/build-browser-sdk.sh target/browser-pairing-bindings
npm ci --prefix crates/p2p-vpn-browser
export P2P_VPN_BIN=/absolute/path/to/app/target/debug/p2p-vpn
export P2P_VPN_PAIRING_PKG="$(realpath target/browser-pairing-bindings)"
unshare --user --map-root-user --mount --net --pid --fork --kill-child=SIGKILL --mount-proc -- sh -ec '
  ip link set lo up
  ip link add pv-pairing type dummy
  ip address add 192.0.2.1/24 dev pv-pairing
  ip link set pv-pairing up
  node --test crates/p2p-vpn-browser/tests/pairing-joiner.mjs
'
```

## Earlier Windows Qualification

On 2026-11-13, installed Chrome 156.0.8078.82 ran the Rust VPN core and
smoltcp in `wasm32-unknown-unknown`. WebRTC Direct v2 connected it to the native
Windows daemon on the same computer, using the host's Ethernet IPv4 address.
The native daemon used a real Wintun device; its proof HTTP service bound only
`10.203.0.1`, not the browser asset server's loopback address.

The browser used the existing control and packet codecs, signed legacy
membership, route/source authorization, queue framing, and replay checks.
Both test members held signed authority for their explicit test host routes.
No public bootstrap or relay infrastructure was used.

The recorded run is `target/browser-validation-20261113-212224`.
[Machine-readable evidence](browser-wasm-results.json) retains public peer IDs,
unique response nonces, counters, artifact hashes and the changed-source digest.
Generated private test keys are not in the report.

| Gate | Observed result |
| --- | --- |
| Transport and identity | Actual WebRTC and libp2p identity authentication, then authorized VPN capability exchange. |
| Real application delivery | HTTP 200 with a newly generated nonce, carried as TCP/IP inside `/p2p-vpn/packet/1`. |
| Browser packet counters | Each HTTP transaction: 7 sent/accepted IP packets and 4 received IP packets. |
| Native backend evidence | 10 outbound packets through the selected WebRTC stream backend. |
| Negative authorization | Native returned `Rejected(UnauthorizedSource)`; native source-drop counter was 1. |
| Reconnect | Explicit close, fresh WebRTC/VPN session, same browser identity, different nonce and fresh HTTP 200. |
| JavaScript errors | Zero. |
| Cleanup | Native exit code 0; test adapter and narrowly scoped firewall rule removed. |

The page screenshot was visually inspected after the run. This proves local
browser/native interoperability and real OS IP delivery. It does not prove a
two-computer LAN path, Internet/NAT behavior, or browser background operation.

## Verification

From the app checkout, use elevated Windows PowerShell with Rust, Node.js,
and installed Chrome:

```powershell
.\scripts\test-browser.ps1
```

The script builds both peers, obtains the matching checksum-verified official
wasm-bindgen CLI, verifies Wintun, creates a disposable test network, runs the
browser checks, validates native counters, and checks cleanup. Use `-SkipBuild`
to qualify existing artifacts. Evidence uses a new timestamped directory.

Other checks completed:

- `cargo check --locked --tests`, with default native features and with `--features webrtc`.
- Browser library tests: real userspace TCP SYN/checksum, bounded packet input
  and HTTP header-injection rejection, supported DTLS curve selection (3 passed).
- Actual native ICE credential parser tests: v2, v1 compatibility, malformed
  credentials and unknown versions (3 passed via `rustc --test tests/webrtc_ice.rs`).
- `scripts/build-browser.ps1 -TestHooks -NativeFixture`, including package generation.
- PowerShell and JavaScript syntax checks, Rust formatting, and whitespace checks.

Existing compiler dead-code warnings remain. The full historical Rust suite,
Nix/Android builds, and Linux runtime qualification were not run in this milestone.
The Nix source fileset includes the new workspace manifest and vendored sources.

## Findings preserved from failed attempts

| Stage | Finding and correction |
| --- | --- |
| Original browser adapter | Timed out before VPN authorization on current Chrome. The replacement uses the [WebRTC Direct r2 handshake](https://github.com/libp2p/specs/blob/master/webrtc/webrtc-direct.md), preserving browser-generated ICE credentials. |
| Native DTLS | ICE connected, then DTLS failed with `invalid named curve`. Backported supported-group selection from [upstream WebRTC 0.13](https://github.com/webrtc-rs/webrtc/blob/v0.13.0/dtls/src/flight/flight0.rs), with explicit rejection when no supported group exists. |
| Fixture membership | Custom host-route advertisements were rejected until the fixture granted `RouteAuthority`. Production authorization was retained. |
| Windows HTTP policy | IP SYNs reached Wintun but the service did not respond until a temporary, narrowly scoped inbound firewall rule was applied. |
| Listener recovery | Windows UDP reset after disconnect could leave the listener without a receive waker. The receive loop now consumes recoverable errors and polls again. |
| Browser teardown | Reconnect delivered fresh HTTP, but stale DOM handlers invoked released WASM closures. Final shared owners now detach handlers; reset explicitly waits for connection closure. An attempted early data-channel close caused a control timeout and was removed. |
| Build harness | Windows parallel WASM linking stalled; one linker thread completed. PowerShell needed the child process handle retained to report its exit code reliably. |

Raw attempt logs and reports remain under `target`; they are not replaced by the
successful verdict. The three vendored patches have their own `P2P_VPN_PATCH.md`
and original licenses. The browser/native peers remain on libp2p 0.56; existing
locked package versions were retained while adding the required dependencies.

## Scope of the earlier Windows run

The earlier Windows run covered bounded IPv4 HTTP text in the foreground.
It did not test cooperation with the Linux discovery companion, IPv6,
pairing, or checkpoint enrollment.

The browser does not install OS routes or redirect normal browser
navigation. The fixture's disposable credentials do not establish
production key management or onboarding readiness.

The next [split-device LAN harness](https://github.com/hermetic-foundation/p2p-vpn/blob/fb4ef5545f920e475289f4bf1fc7f5066477cdc2/docs/developer/browser-lan-validation.md) exports the browser
client for a second device and checks returned evidence against native logs.
Its local smoke verdict does not extend this record to two physical devices.
