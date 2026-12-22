// Serve the production SDK in a standalone page on the native companion.
// P2P_VPN_PAIRING_SEED: test binary from cargo test --test browser_public_pairing_seed --no-run.
// Set P2P_VPN_BIN, P2P_VPN_RELAY_FIXTURE, P2P_VPN_PAIRING_PKG, and optionally P2P_VPN_CHROMIUM.
// Export P2P_VPN_TEST_NETNS=$(readlink /proc/self/ns/net) before running via:
// unshare --user --map-root-user --mount --net --pid --fork --kill-child=SIGKILL --mount-proc \
//   node --test crates/p2p-vpn-browser/tests/pairing-relay-companion.mjs
import assert from 'node:assert/strict';
import { copyFile, mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { INVITER_VPN, PAYLOAD, assertLeaseActive, startPairingRelay } from './pairing-relay-fixture.mjs';

test('standalone Chromium pairs through the companion and recovers relay HTTP after path loss', {
  timeout: 95_000,
}, t => exercise(t, true));

test('standalone Chromium pairs through an independently verified public relay without a pin', {
  timeout: 95_000,
}, t => exercise(t, false));

async function standaloneAssets(dir) {
  const pkg = process.env.P2P_VPN_PAIRING_PKG;
  assert.ok(pkg, 'set P2P_VPN_PAIRING_PKG to the production SDK');
  const assets = join(dir, 'assets');
  await mkdir(join(assets, 'pkg'), { recursive: true });
  await Promise.all([
    writeFile(join(assets, 'app.html'), '<!doctype html><head><title>Standalone Browser SDK</title></head>'),
    ...['app.js', 'app.css', 'pkg/logo.svg'].map(file => writeFile(join(assets, file), '\n')),
    ...['p2p_vpn_browser.js', 'p2p_vpn_browser_bg.wasm'].map(file =>
      copyFile(join(pkg, file), join(assets, 'pkg', file))),
  ]);
  return assets;
}

async function exercise(t, pinned) {
  const relay = await startPairingRelay(t, pinned, standaloneAssets);
  const { page, url, inviter, dataPort } = relay;
  const loaded = new Set();
  page.on('request', request => loaded.add(new URL(request.url()).pathname));
  try {
    await page.goto(url);
    const opened = await relay.openPairing();
    const connected = page.evaluate(async code => {
      const sdk = await import('/pkg/p2p_vpn_browser.js');
      window.client = new sdk.BrowserClient(sdk, {
        pairingEndpoint: '/api/pairing/locator',
        pairingLanEndpoint: '/api/pairing/lan',
        discoveryEndpoint: '/api/discovery',
      });
      const { candidate } = await window.client.join({
        code, hostname: 'chromium-companion-relay', onPending: () => { window.pending = true; },
      });
      window.peer = candidate;
      return JSON.parse(await window.client.connectMember(candidate));
    }, opened.code).then(session => ({ session }), error => ({ error }));
    await page.waitForFunction(() => window.pending === true, null, { timeout: 25_000 });
    const located = await relay.approve(opened);
    const { session, error: connectError } = await connected;
    if (connectError) throw connectError;
    assert.equal(session.remote_peer_id, inviter);
    assert.equal(session.authorized, true);
    assert.equal(session.transport, 'circuit-relay');
    const handoff = await relay.assertHandoff(located);
    const response = await page.evaluate(({ ip, port }) => window.peer.fetch_http(ip, port, '/'),
      { ip: INVITER_VPN, port: Number(dataPort) });
    assert.ok(response.endsWith(PAYLOAD + '/'), response);
    await assertLeaseActive(handoff);
    let lastHandoff = handoff;
    if (pinned) {
      const input = { ip: INVITER_VPN, port: Number(dataPort) };
      const interrupted = page.evaluate(async ({ ip, port }) => {
        try {
          await window.peer.fetch_http(ip, port, '/interrupted');
          return null;
        } catch (error) {
          return error.message;
        }
      }, input);
      await relay.waitForInterruptedRequest();
      relay.resetInviterRelay();
      assert.ok(await interrupted, 'HTTP on the broken circuit must fail');
      const recovered = await page.evaluate(async ({ ip, port }) => {
        const { client, peer } = window;
        const deadline = performance.now() + 20_000;
        while (!JSON.parse(peer.snapshot()).path_recovery_needed) {
          if (performance.now() >= deadline) throw Error('Expected actual member path loss');
          try {
            await peer.wait_foreground(new AbortController().signal, false, 500);
          } catch (error) {
            // A queued rejection can arrive before the close event; it is not path-loss proof.
            if (!JSON.parse(peer.snapshot()).path_recovery_needed && error.message !== 'Rejected(UnexpectedPayload)') {
              throw error;
            }
          }
        }
        const session = await client.recover(peer, 'demand', client.memberPlan(peer));
        if (!session) throw Error('Fresh HTTP demand did not recover the enrolled peer');
        return { session: JSON.parse(session), response: await peer.fetch_http(ip, port, '/after') };
      }, input);
      assert.equal(recovered.session.authorized, true);
      assert.equal(recovered.session.remote_peer_id, inviter);
      assert.equal(recovered.session.transport, 'circuit-relay');
      assert.match(recovered.response, /^HTTP\/1\.1 200 OK\r\n/);
      assert.ok(recovered.response.endsWith(PAYLOAD + '/after'), recovered.response);
      lastHandoff = (await relay.replies()).filter(reply => reply.path === '/api/relay/handoff').at(-1);
      assert.equal(lastHandoff.code, 200);
      assert.equal(lastHandoff.request.lease_id, handoff.body.relay_lease_id);
      assert.notEqual(lastHandoff.body.relay_lease_id, handoff.body.relay_lease_id);
    }
    assert.ok(!loaded.has('/app.js'));
    await relay.disconnect(lastHandoff, () => page.evaluate(async () => {
      await window.peer.close();
      await window.client.forgetPeer(window.peer);
      window.peer.free();
    }));
  } catch (error) {
    throw await relay.failure(error);
  }
}
