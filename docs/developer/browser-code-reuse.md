# Browser Code Reuse

The browser, native runtime, and Linux companion share the
[protocol](protocol/README.md). This refactor does not change its wire format
or supported profiles.

## What Changed

| Area | Before | After |
| --- | --- | --- |
| WebRTC Direct addresses | Callers repeated checks for numeric IP, UDP port, and certificate hash. | `path::webrtc` parses the prefix. Callers still enforce peer IDs, circuit suffixes, and LAN or public eligibility. |
| Legacy membership pages | The browser and native runtime separately tracked cursors, advertised counts, and restart limits. | `runtime::control::MembershipSnapshotFetch` owns those transitions. Both runtimes use the shared inventory builder. |
| Browser enrollment | Production compiled a convenience method used only by checkpoint tests. | The helper is test-only; production still calls the bound approval path. |
| Outbound member recovery | Resetting the WebRTC session also discarded the browser's retry history. | The SDK client retains one `BrowserMemberRecovery` per member across transport resets. It uses the shared `PeerRecovery` and `MemberLanQueries` to charge attempts, preserve the search through brief flaps, and park the member when the round is exhausted. |

The [browser client](../../crates/p2p-vpn-browser/README.md) implements the
companion calls, including challenge, renewal, replacement and release.
Host code chooses the companion, decides whether to advertise and stores
credentials. The gateway still enforces lease ownership on the server.

## What Stays Separate

| Shared Core | Browser Adapter | Native Or Companion Adapter |
| --- | --- | --- |
| Pairing messages, checks, and response import | Browser identity storage, approval UI, and enrollment recovery | CLI and daemon operations, credentials, and durable receipts |
| Checkpoint verification and membership authorization | Browser sync scheduling and persistence before forwarding | Native sync scheduling, cancellation, and persistence |
| Address and route validation, packet framing, and path ranking | WebRTC event loop, connection-scoped sessions, and in-app packet I/O | TUN, physical route selection, and companion egress enforcement |
| Recovery round, attempt accounting, idle fallback, and wake on demand | Report endpoint hints, execute the selected companion lookup or WebRTC dial, and observe page visibility | Report TUN queue demand, execute native dials, and observe physical network changes |

## Regression Coverage

| Check | Evidence |
| --- | --- |
| Legacy membership | Native paging tests and Chromium tests cover continuation, restart, revocation, and failed persistence. |
| Durable approval | Chromium completed code enrollment after checkpoint sync and recovered a committed approval after losing its reply. |
| Checkpoint recovery | Reopening pending credentials left forwarding disabled. An authenticated removal survived another reopen; no VPN packet reached the peer. |
| Companion routing | Isolated Chromium tests covered relay fallback, default-route switch and return, and IPv6 underlay to an IPv4-only reservation owner. |
| Last usable path lost | The native event test admits a fresh TUN packet after the failed round. In Chromium, `native-app.mjs --recovery` closes the only WebRTC path, serves empty discovery replies, and verifies that discovery and dialing stop. A new request discovers the restarted member and reaches its overlay HTTP service exactly once. |

Keep the existing [browser conformance limits](protocol/browser-conformance.md).
The Chromium IPv6-only underlay results do not qualify hosts with no
non-loopback IPv4, and isolated DHT tests do not qualify public IPFS.
