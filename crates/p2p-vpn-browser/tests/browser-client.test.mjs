import assert from 'node:assert/strict';
import { test } from 'node:test';
import { BrowserClient } from '../src/browser-client.mjs';

const relay = '/relay/p2p-circuit/p2p/member';
const replacement = '/new-relay/p2p-circuit/p2p/member';
const oldId = 'A'.repeat(32);
const newId = 'B'.repeat(32);
const json = (body, status = 200) => Response.json(body, { status });

test('only lost outbound paths need recovery, never rejected requests or incoming members', () => {
  const client = new BrowserClient({});
  const peer = {
    snapshot: () => JSON.stringify(state),
    relay_reservation_address: () => reservation,
  };
  let reservation = relay;
  let state = { authorized: true, path_recovery_needed: false };
  assert.equal(client.memberFailureAction(peer), 'keep');
  state.authorized = false;
  assert.equal(client.memberFailureAction(peer), 'close');
  state.path_recovery_needed = true;
  assert.equal(client.memberFailureAction(peer), 'recover');
  assert.equal(client.memberFailureAction(peer, { incoming: true }), 'listen');
  state = { authorized: false, authorized_incoming_members: ['survivor'] };
  assert.equal(client.memberFailureAction(peer, { incoming: true }), 'listen');
  reservation = undefined;
  assert.equal(client.memberFailureAction(peer, { incoming: true }), 'close');
});

test('code enrollment retries candidate misses, hands off the circuit and releases both leases', async () => {
  const events = [];
  class BrowserPairing {
    join_v2(_code, peer, endpoint) {
      events.push(['join', peer, endpoint]);
      if (endpoint !== relay) throw Object.assign(Error('miss'), { name: 'PairingCandidateMiss' });
      return JSON.stringify({ kind: 'legacy', config: {}, dial_address: relay });
    }
    free() {}
  }
  const candidate = {
    async replace_discovered_paths(endpoints, address) {
      assert.deepEqual(JSON.parse(endpoints), []);
      assert.equal(address, replacement);
    },
  };
  const client = new BrowserClient({
    BrowserPairing,
    BrowserVpn: { with_relay: () => candidate },
    pairing_code_v2_global_locator: () => 'locator',
  }, {
    pairingLanEndpoint: '/lan',
    pairingEndpoint: '/locator',
    fetch: async (path, request) => {
      events.push([path, JSON.parse(request.body)]);
      switch (path) {
        case '/lan': return json({ addresses: ['/rtc/p2p/lan'] });
        case '/locator': return json({ addresses: ['/rtc/p2p/lan'], relay_address: relay, relay_lease_id: oldId });
        case '/api/relay/handoff': return json({ relay_address: replacement, relay_lease_id: newId });
        case '/api/relay/release': return json({});
        default: assert.fail(path);
      }
    },
  });
  assert.equal((await client.join({ code: 'code' })).candidate, candidate);
  await client.releasePeer(candidate);
  assert.deepEqual(events, [
    ['/lan', {}],
    ['join', 'lan', '/rtc/p2p/lan'],
    ['/locator', { locator: 'locator' }],
    ['join', 'member', relay],
    ['/api/relay/handoff', { lease_id: oldId, relay_address: relay }],
    ['/api/relay/release', { lease_id: oldId }],
    ['/api/relay/release', { lease_id: newId }],
  ]);
});

test('pairing denial stops before any public lookup', async () => {
  const denied = Error('Denied');
  const client = new BrowserClient({
    BrowserPairing: class {
      join_v2() { throw denied; }
      free() {}
    },
    pairing_code_v2_global_locator: () => 'locator',
  }, {
    pairingLanEndpoint: '/lan',
    pairingEndpoint: '/unexpected',
    fetch: async path => {
      assert.equal(path, '/lan');
      return json({ addresses: ['/rtc/p2p/lan', '/rtc/p2p/other'] });
    },
  });
  await assert.rejects(client.join({ code: 'code' }), error => error === denied);
});

test('one shared recovery lookup action makes one POST even when the companion asks for a new snapshot', async () => {
  let posts = 0;
  const client = new BrowserClient({
    BrowserMemberRecovery: class {
      action = 0;
      next_action() {
        return JSON.stringify(this.action++ ? { kind: 'idle' } : { kind: 'lookupPublic', budgetMs: 1000 });
      }
      demand_ended() {}
    },
  }, {
    discoveryEndpoint: '/discovery',
    fetch: async (path, request) => {
      assert.equal(path, '/discovery');
      assert.deepEqual(JSON.parse(request.body), { lan: false, kademlia: true });
      ++posts;
      return json({ error: 'network_changed' }, 409);
    },
  });
  const peer = { recovery_hints: () => '{"direct":[],"relay":null}' };
  assert.equal(await client.recover(peer, 'demand', '{"lan":false,"kademlia":true}'), null);
  assert.equal(posts, 1);
});

test('a LAN snapshot conflict retries with the same query inside the original deadline', async () => {
  const requests = [];
  const client = new BrowserClient({
    BrowserMemberRecovery: class {
      action = 0;
      next_action() {
        return JSON.stringify(this.action++ ? { kind: 'idle' } : { kind: 'queryLan', budgetMs: 1000 });
      }
    },
  }, {
    discoveryEndpoint: '/discovery',
    fetch: async (_path, request) => {
      requests.push(request);
      return requests.length === 1 ? json({ error: 'network_changed' }, 409) : json({ addresses: [] });
    },
  });
  const peer = { recovery_hints: () => '{"direct":[],"relay":null}' };
  assert.equal(await client.recover(peer, 'loss', '{"lan":true,"kademlia":true}'), null);
  assert.equal(requests.length, 2);
  assert.equal(requests[0].signal, requests[1].signal);
  assert.deepEqual(requests.map(request => JSON.parse(request.body)), [
    { lan: true, kademlia: false }, { lan: true, kademlia: false },
  ]);
});

test('a late preferred LAN reply cannot install stale hints after last-path loss', async () => {
  const reply = Promise.withResolvers();
  const finished = Promise.withResolvers();
  const preferred = [];
  let lookupSignal;
  const client = new BrowserClient({
    BrowserMemberRecovery: class { next_action() { return '{"kind":"idle"}'; } },
  }, {
    discoveryEndpoint: '/discovery',
    fetch: (_path, { signal }) => {
      lookupSignal = signal;
      return reply.promise;
    },
  });
  const peer = {
    snapshot: () => '{"transport":"circuit-relay"}',
    recovery_hints: () => '{"direct":[],"relay":null}',
    set_preferred_member_endpoints: (_generation, endpoints) => preferred.push(JSON.parse(endpoints)),
  };
  const plan = '{"lan":true,"kademlia":true}';
  await client.maintain(peer, { plan, wake: finished.resolve });
  assert.equal(await client.recover(peer, 'loss', plan), null);
  assert.equal(lookupSignal.aborted, false);
  reply.resolve(json({ addresses: ['/ip4/192.0.2.8/udp/5001'], source: 'lan' }));
  await finished.promise;
  await client.maintain(peer, { plan });
  assert.deepEqual(preferred, []);
});

test('fresh demand can move an unsent HTTP request through a recovered path', async () => {
  const endpoint = '/ip4/192.0.2.8/udp/5001';
  const queries = [];
  const client = new BrowserClient({
    BrowserMemberRecovery: class {
      next_action(input) {
        const { demand, lanEndpoints } = JSON.parse(input);
        if (!demand) return '{"kind":"idle"}';
        return JSON.stringify(lanEndpoints.length
          ? { kind: 'dial', endpoint: lanEndpoints[0], route: 'lan', budgetMs: 1000 }
          : { kind: 'queryLan', budgetMs: 1000 });
      }
      path_succeeded() {}
      demand_ended() {}
    },
  }, {
    discoveryEndpoint: '/discovery',
    fetch: async (_path, request) => {
      queries.push(JSON.parse(request.body));
      return json({ addresses: [endpoint], source: 'lan' });
    },
  });
  let usable = false;
  let hits = 0;
  const peer = {
    recovery_hints: () => '{"direct":[],"relay":null}',
    async replace_discovered_paths(addresses, relay) {
      assert.deepEqual(JSON.parse(addresses), [endpoint]);
      assert.equal(relay, undefined);
    },
    async connect_with_budget(ms) {
      assert.ok(ms > 0 && ms <= 1000);
      usable = true;
      return '{"authorized":true}';
    },
    async fetch_http() {
      assert.equal(usable, true);
      ++hits;
      return 'HTTP/1.1 200 OK';
    },
  };
  const plan = '{"lan":true,"kademlia":true}';
  assert.equal(await client.recover(peer, 'loss', plan), null);
  assert.deepEqual(queries, []);
  assert.equal(JSON.parse(await client.recover(peer, 'demand', plan)).authorized, true);
  assert.equal(await peer.fetch_http(), 'HTTP/1.1 200 OK');
  assert.equal(hits, 1);
  assert.deepEqual(queries, [{ lan: true, kademlia: false }]);
});

test('a dial that loses authorization stops the action loop', async () => {
  const denied = Error('Membership rejected');
  const client = new BrowserClient({
    BrowserMemberRecovery: class {
      next_action() {
        return '{"kind":"dial","route":"lan","endpoint":"/ip4/192.0.2.8/udp/5001","budgetMs":1000}';
      }
      demand_ended() {}
    },
  });
  const peer = {
    recovery_hints: () => '{"direct":[],"relay":null}',
    async replace_discovered_paths() {},
    async connect_with_budget() { throw denied; },
    snapshot: () => '{"path_recovery_needed":false}',
  };
  await assert.rejects(client.recover(peer, 'demand'), error => error === denied);
});
