# Browser SDK

The generated `p2p_vpn_browser.js` exports both the WASM bindings and
`BrowserClient`. Serve it with `p2p_vpn_browser_bg.wasm`. No application
script is needed. The package also ships `browser-client.mjs` and
`browser-client.d.ts` separately. The companion endpoints use same-origin
requests; pass only endpoints the host has enabled.

```js
import * as sdk from './p2p_vpn_browser.js';

await sdk.default();
const client = new sdk.BrowserClient(sdk, {
  pairingLanEndpoint: '/api/pairing/lan',
  pairingEndpoint: '/api/pairing/locator',
  discoveryEndpoint: '/api/discovery',
});

const { candidate: peer } = await client.join({ code, onPending });
try {
  // The host can export pending checkpoint credentials before proceeding.
  await client.connectMember(peer);
  const plan = client.memberPlan(peer);
  // When the last path is lost, call client.recover(peer, 'loss', plan).
  // A null result signals a parked session. Use 'demand' for a new unsent
  // request, or 'network' for a meaningful return while parked.
} finally {
  try {
    await peer.close();
  } finally {
    await client.forgetPeer(peer);
    peer.free();
  }
}
```

Serialize use of a peer. During foreground polling, call `maintain` before
`peer.wait_foreground` and pass along its returned timeout. Supply the same
abort signal to both calls and use the `wake` callback to interrupt the
foreground wait on a new result. On a network change, call `networkChanged`
to invalidate stale preferred LAN candidates. Abort signals stop companion
requests and prevent starting new calls, but a WASM operation already
in flight must finish before the host closes or frees the peer.

Trial dial budgets and transport handoff decisions remain in WASM.
After a failed request or foreground wait, call
`client.memberFailureAction(peer, { incoming })`. Set `incoming` for a local
relay reservation. Only `recover` calls for outbound recovery. On `listen`,
keep the reservation and read `authorized_incoming_members` from the snapshot
for a shared listener. On `keep`, leave the session alone; on `close`, release it.
`recover` neither replays an HTTP request nor treats admission denial as
path loss. The host retains the decision to send a new request, to approve
or retain credentials, to select a relay, and to publish a reservation.

Run the standalone JavaScript checks with `npm run test:client`. The Linux
browser runner also tests code-only joining and overlay traffic over a
real companion relay without loading the application.
