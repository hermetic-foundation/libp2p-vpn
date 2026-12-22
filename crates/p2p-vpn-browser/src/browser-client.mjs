const browserLeaseId = value => typeof value === 'string' && /^[A-Za-z0-9_-]{32}$/.test(value);
const browserClock = () => performance.now();
const browserSignal = (budget, signal) => {
  const timeout = AbortSignal.timeout(Math.max(1, Math.floor(budget)));
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
};

function browserRouteError(operation, status) {
  return Object.assign(new Error(`${operation} failed (HTTP ${status}).`), { status });
}

function browserRouteUnavailable(error) {
  return error instanceof TypeError || error.name === 'TimeoutError'
    || [404, 408, 409, 410, 429, 502, 503, 504].includes(error.status);
}

/** Companion and peer orchestration. Serialize operations on each WASM peer. */
export class BrowserClient {
  #bindings;
  #fetch;
  #discovery;
  #pairing;
  #pairingLan;
  #advertisement;
  #peers = new WeakMap();

  constructor(bindings, { fetch, discoveryEndpoint, pairingEndpoint, pairingLanEndpoint, advertisementEndpoint } = {}) {
    this.#bindings = bindings;
    this.#fetch = fetch ?? globalThis.fetch.bind(globalThis);
    this.#discovery = discoveryEndpoint;
    this.#pairing = pairingEndpoint;
    this.#pairingLan = pairingLanEndpoint;
    this.#advertisement = advertisementEndpoint;
  }

  #state(peer) {
    if (!this.#peers.has(peer)) this.#peers.set(peer, { generation: 0 });
    return this.#peers.get(peer);
  }

  #post(endpoint, body, signal, extra) {
    return this.#fetch(endpoint, {
      method: 'POST', mode: 'same-origin', redirect: 'error', cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body, signal, ...extra,
    });
  }

  async #lookup(plan, endpoint, { allowEmpty = false, budgetMs, signal, retry = true } = {}) {
    const pairing = endpoint === this.#pairing || endpoint === `${this.#pairing}/scoped`;
    const deadline = browserSignal(budgetMs ?? (pairing ? 45_000 : 30_000), signal);
    let response = await this.#post(endpoint, plan, deadline);
    const reason = response.status === 409 && (pairing || endpoint === this.#discovery) ? 'network_changed'
      : response.status === 504 && pairing ? 'discovery_timeout' : undefined;
    if (retry && reason && (await response.json().catch(() => null))?.error === reason) {
      response = await this.#post(endpoint, plan, deadline);
    }
    if (!response.ok) {
      if (endpoint === this.#pairingLan && response.status === 503
          && (await response.json().catch(() => null))?.error === 'lan_discovery_unavailable') {
        return { endpoints: [] };
      }
      throw browserRouteError('Local discovery', response.status);
    }
    const { addresses, source, relay_address: relay, relay_lease_id: lease } = await response.json();
    if (!Array.isArray(addresses) || addresses.some(address => typeof address !== 'string')
        || (relay != null && typeof relay !== 'string')
        || (lease != null && (!relay || !browserLeaseId(lease)))) {
      if (browserLeaseId(lease)) await this.releaseLease({ id: lease });
      throw Error('Local discovery returned invalid endpoints.');
    }
    if (!allowEmpty && !addresses.length && !relay) {
      throw Error('No reachable endpoint found for the authorized peer.');
    }
    return { endpoints: addresses.slice(0, 8), relay, lease, source };
  }

  async releaseLease(lease, { keepalive = true } = {}) {
    if (!lease) return;
    try {
      await this.#post('/api/relay/release', JSON.stringify({ lease_id: lease.id }),
        browserSignal(2000), { credentials: 'omit', keepalive });
    } catch {
      // The companion also expires abandoned leases.
    }
  }

  async #rememberLease(peer, id, address, incoming = false) {
    const state = this.#state(peer);
    const old = state.lease;
    if (id && old?.id === id) return;
    state.lease = id ? { id, address, incoming, renewAt: 0, checkAt: 0 } : undefined;
    await this.releaseLease(old);
  }

  releasePeer(peer) {
    return this.#rememberLease(peer);
  }

  suspend(peer) {
    const state = this.#peers.get(peer);
    if (!state) return;
    this.stopPublication(peer);
    this.#invalidateLan(state);
    state.lanController?.abort();
    state.lanStarted = false;
    return this.releaseLease(state.lease);
  }

  async forgetPeer(peer) {
    if (!peer) return;
    this.stopPublication(peer);
    const state = this.#peers.get(peer);
    this.#peers.delete(peer);
    state?.lanController?.abort();
    state?.recovery?.free();
    await this.releaseLease(state?.lease);
  }

  async #relayControl(action, { id, address }, budgetMs = 8_000, signal) {
    const result = await this.#post(`/api/relay/${action}`,
      JSON.stringify({ lease_id: id, relay_address: address }),
      browserSignal(Math.min(budgetMs, 8_000), signal));
    if (!result.ok) throw browserRouteError(`Relay ${action}`, result.status);
    return result.json();
  }

  async #handoff(lease, budgetMs, signal) {
    const { relay_address: address, relay_lease_id: id } =
      await this.#relayControl('handoff', lease, budgetMs, signal);
    if (typeof address !== 'string' || address === lease.address || !browserLeaseId(id) || id === lease.id) {
      if (browserLeaseId(id) && id !== lease.id) await this.releaseLease({ id });
      throw Error('The companion did not return a fresh relay lease.');
    }
    return { address, id };
  }

  async #renew(lease, signal) {
    lease.renewAt = browserClock() + 10_000;
    const { active } = await this.#relayControl('activate', lease, undefined, signal);
    if (active !== true) throw Error('The companion did not activate the relay.');
    lease.renewAt = browserClock() + 60_000;
  }

  async prepareIngress({ relay, checkpoint = false, signal } = {}) {
    const result = await this.#post('/api/relay/inviter/reservation',
      JSON.stringify(checkpoint ? { checkpoint } : relay ? { relay_peer: relay } : {}),
      browserSignal(18_000, signal), { credentials: 'omit' });
    if (!result.ok) throw Error(checkpoint ? 'Scoped checkpoint relay unavailable.' : 'Scoped relay unavailable');
    const prepared = await result.json();
    if (!browserLeaseId(prepared.relay_lease_id)) throw Error('Invalid scoped relay reply');
    return prepared;
  }

  async importScopedCheckpoint(bundle, passphrase, signal) {
    const prepared = await this.prepareIngress({ checkpoint: true, signal });
    const { relay_lease_id: id, relay_entrance: entrance, native_alias: alias } = prepared;
    try {
      signal?.throwIfAborted();
      const peer = await this.#bindings.BrowserVpn.import_scoped_checkpoint_credentials(
        bundle, passphrase, id, entrance, alias);
      await this.#rememberLease(peer, id, entrance, true);
      return peer;
    } catch (error) {
      await this.releaseLease({ id });
      throw error;
    }
  }

  #newPeer(config, endpoints, relay) {
    const { BrowserVpn } = this.#bindings;
    const peer = relay ? BrowserVpn.with_relay(config, endpoints[0] ?? '', relay)
      : new BrowserVpn(config, endpoints[0]);
    try {
      if (endpoints.length > 1) peer.set_member_endpoints(JSON.stringify(endpoints));
      return peer;
    } catch (error) {
      peer.free();
      throw error;
    }
  }

  explicitPeer(config, address) {
    return address.includes('/p2p-circuit/')
      ? this.#newPeer(config, [], address)
      : this.#newPeer(config, [address]);
  }

  async createMember(config, target, signal) {
    if (!this.#discovery || target.startsWith('/')) {
      return { candidate: this.explicitPeer(config, target) };
    }
    const plan = await this.#bindings.BrowserVpn.authorized_discovery_query(config, target);
    const { endpoints, relay, lease, source } = await this.#lookup(plan, this.#discovery, { signal });
    let candidate;
    try {
      signal?.throwIfAborted();
      candidate = this.#newPeer(config, endpoints, relay);
      if (JSON.parse(candidate.snapshot()).remote_peer_id !== JSON.parse(plan).peer) {
        throw Error('Local discovery returned the wrong peer.');
      }
      await this.#rememberLease(candidate, lease, relay);
      return { candidate, plan, source };
    } catch (error) {
      candidate?.free();
      await this.releaseLease(lease && { id: lease });
      throw error;
    }
  }

  memberPlan(peer) {
    return this.#discovery ? peer.member_discovery_query?.() : undefined;
  }

  memberFailureAction(peer, { incoming = false } = {}) {
    const session = JSON.parse(peer.snapshot());
    if (incoming) {
      if (!peer.relay_reservation_address()) return 'close';
      if (session.authorized_incoming_members || session.path_recovery_needed) return 'listen';
    }
    if (session.path_recovery_needed) return 'recover';
    return session.authorized ? 'keep' : 'close';
  }

  async *#pairingCandidates(address, locator, scoped, signal) {
    if (address) {
      yield { endpoint: address };
      return;
    }
    const attempted = new Set();
    const publicEndpoint = this.#pairing && (scoped ? `${this.#pairing}/scoped` : this.#pairing);
    for (const [endpoint, request] of [
      [this.#pairingLan, '{}'], [publicEndpoint, JSON.stringify({ locator })],
    ]) {
      if (!endpoint) continue;
      const { endpoints, relay, lease } = await this.#lookup(request, endpoint, { allowEmpty: true, signal });
      const candidates = endpoints.slice(0, 3);
      if (relay) candidates.push(relay);
      try {
        for (const target of new Set(candidates)) {
          signal?.throwIfAborted();
          if (attempted.has(target)) continue;
          attempted.add(target);
          yield { endpoint: target, lease: target === relay ? lease : undefined };
        }
      } finally {
        if (lease) await this.releaseLease({ id: lease });
      }
    }
  }

  async join({ code, scoped = false, network, address, hostname, onPending, pairing, signal }) {
    const bindings = this.#bindings;
    const owned = !pairing;
    pairing ??= new bindings.BrowserPairing();
    let lastMiss;
    try {
      const locator = !address && (scoped
        ? bindings.pairing_code_v1_scoped_locator(code, network)
        : bindings.pairing_code_v2_global_locator(code));
      for await (const { endpoint, lease } of this.#pairingCandidates(address, locator, scoped, signal)) {
        signal?.throwIfAborted();
        const peer = /\/p2p\/([^/]+)$/.exec(endpoint)?.[1];
        if (!peer) throw Error('Pairing requires a WebRTC address with a pinned peer ID.');
        let result;
        try {
          result = await (scoped
            ? pairing.join_v1(code, network, peer, endpoint, 300_000, hostname, onPending)
            : pairing.join_v2(code, peer, endpoint, 300_000, hostname, onPending));
        } catch (error) {
          if (address || error.name !== 'PairingCandidateMiss') throw error;
          lastMiss = error;
          continue;
        }
        signal?.throwIfAborted();
        const approved = await this.openApprovedPeer(JSON.parse(result), pairing);
        if (lease) {
          let next;
          try {
            next = await this.#handoff({ id: lease, address: endpoint }, undefined, signal);
            await approved.candidate.replace_discovered_paths('[]', next.address);
            await this.#rememberLease(approved.candidate, next.id, next.address);
          } catch (error) {
            await this.releaseLease(next);
            try {
              await approved.candidate.close();
            } catch {
              // Preserve the handoff error.
            } finally {
              approved.candidate.free();
            }
            throw error;
          }
        }
        return approved;
      }
      throw lastMiss ?? Error('No reachable inviter found.');
    } finally {
      if (owned) pairing.free();
    }
  }

  async openApprovedPeer(artifacts, enrollment) {
    if (artifacts.kind === 'legacy') {
      const configJson = JSON.stringify(artifacts.config);
      return { candidate: this.explicitPeer(configJson, artifacts.dial_address), configJson };
    }
    if (artifacts.kind === 'checkpoint') {
      const activation = enrollment.take_checkpoint_activation();
      if (!activation) throw Error('Approved pairing did not provide checkpoint activation.');
      return {
        candidate: await this.#bindings.BrowserVpn.open_checkpoint_activation(activation),
        checkpointApproval: true,
      };
    }
    throw Error('Unknown pairing artifact.');
  }

  async connectMember(peer, { plan, discover = true, source, signal, onFailure } = {}) {
    signal?.throwIfAborted();
    const state = this.#state(peer);
    let session;
    try {
      session = await peer.connect();
    } catch (error) {
      if (this.memberFailureAction(peer) !== 'recover') throw error;
      const query = plan ?? (discover ? this.memberPlan(peer) : undefined);
      if (!query) throw error;
      session = await this.recover(peer, 'demand', query, { attemptedSource: source, signal, onFailure });
      if (!session) throw error;
      return session;
    }
    this.#recovery(state).path_succeeded();
    if (JSON.parse(session).transport !== 'circuit-relay') await this.releasePeer(peer);
    else if (state.lease && !state.lease.incoming) await this.#renew(state.lease, signal);
    return session;
  }

  #recovery(state) {
    return state.recovery ??= new this.#bindings.BrowserMemberRecovery();
  }

  async recover(peer, trigger, plan, { attemptedSource, signal, onFailure } = {}) {
    const state = this.#state(peer);
    this.#invalidateLan(state);
    const recovery = this.#recovery(state);
    if (trigger === 'network') recovery.network_changed();
    const query = this.#discovery && plan && JSON.parse(plan);
    const known = JSON.parse(peer.recovery_hints());
    const previous = state.lease;
    // Only retain permanent hints across route replacement, never a lease alias.
    const original = state.originalHints ??= { direct: known.direct, relay: previous ? null : known.relay };
    const facts = {
      lan: Boolean(query?.lan) && !attemptedSource,
      publicLookup: Boolean(query?.kademlia) && attemptedSource !== 'public_dht',
      demand: trigger === 'demand',
      leaseRelay: previous?.incoming ? undefined : previous?.address,
      lanEndpoints: [],
      hintedEndpoints: attemptedSource ? [] : [...new Set([...original.direct, ...known.direct])],
      relayEndpoints: original.relay ? [original.relay] : [],
    };
    const offered = new Map();
    let failure;
    try {
      for (;;) {
        signal?.throwIfAborted();
        const action = JSON.parse(recovery.next_action(JSON.stringify(facts)));
        switch (action.kind) {
          case 'idle':
            if (failure) onFailure?.(failure);
            return null;
          case 'queryLan':
          case 'lookupPublic': {
            const lan = action.kind === 'queryLan';
            let hints;
            try {
              hints = await this.#lookup(JSON.stringify({ ...query, lan, kademlia: !lan }),
                this.#discovery, { allowEmpty: true, budgetMs: action.budgetMs, signal, retry: lan });
            } catch (error) {
              if (signal?.aborted || !browserRouteUnavailable(error)) throw error;
              failure = error;
              break;
            }
            if (lan) facts.lanEndpoints = hints.endpoints;
            else facts.hintedEndpoints = [...new Set([...facts.hintedEndpoints, ...hints.endpoints])];
            if (hints.relay) {
              facts.relayEndpoints.push(hints.relay);
              if (hints.lease) {
                const old = offered.get(hints.relay);
                if (old && old !== hints.lease) await this.releaseLease({ id: old });
                offered.set(hints.relay, hints.lease);
              }
            }
            break;
          }
          case 'handoffLease':
            try {
              const { address, id } = await this.#handoff(previous, action.budgetMs, signal);
              facts.relayEndpoints.push(address);
              const old = offered.get(address);
              if (old && old !== id) await this.releaseLease({ id: old });
              offered.set(address, id);
            } catch (error) {
              if (signal?.aborted || !browserRouteUnavailable(error)) throw error;
              failure = error;
            }
            break;
          case 'dial': {
            const deadline = browserClock() + action.budgetMs;
            const relay = action.route === 'relay' ? action.endpoint : undefined;
            await peer.replace_discovered_paths(JSON.stringify(relay ? [] : [action.endpoint]), relay);
            signal?.throwIfAborted();
            let session;
            try {
              const remaining = Math.floor(deadline - browserClock());
              if (remaining < 1) break;
              session = await peer.connect_with_budget(remaining, offered.has(relay));
            } catch (error) {
              if (this.memberFailureAction(peer) !== 'recover') throw error;
              failure = error;
              break;
            }
            const id = offered.get(relay);
            await this.#rememberLease(peer, id, relay);
            if (id) {
              offered.delete(relay);
              await this.#renew(state.lease, signal);
            }
            recovery.path_succeeded();
            return session;
          }
          default:
            throw Error('Unknown member recovery action.');
        }
      }
    } finally {
      if (facts.demand) recovery.demand_ended();
      for (const id of offered.values()) await this.releaseLease({ id });
    }
  }

  #invalidateLan(state) {
    ++state.generation;
    state.lanResult = undefined;
  }

  networkChanged(peer) {
    const state = this.#state(peer);
    this.#invalidateLan(state);
    state.lanStarted = false;
    state.lanResult = { generation: state.generation, endpoints: [], expires: 0 };
  }

  #refreshPreferredLan(peer, state, plan, wake) {
    if (!this.#discovery || !plan || typeof peer.set_preferred_member_endpoints !== 'function') return;
    if (JSON.parse(peer.snapshot()).transport !== 'circuit-relay') {
      state.lanStarted = false;
      return;
    }
    if (state.lanStarted || state.lanController) return;
    const query = JSON.parse(plan);
    if (!query.lan) return;
    state.lanStarted = true;
    const generation = ++state.generation;
    const controller = new AbortController();
    state.lanController = controller;
    void this.#lookup(JSON.stringify({ ...query, kademlia: false }), this.#discovery,
      { allowEmpty: true, signal: controller.signal })
      .then(async result => {
        if (result.lease && state.lease?.id !== result.lease) await this.releaseLease({ id: result.lease });
        return result.source === 'lan' ? result.endpoints : [];
      }).catch(() => []).then(endpoints => {
        if (generation === state.generation) {
          state.lanResult = { generation, endpoints, expires: browserClock() + 5_000 };
        }
      }).finally(() => {
        state.lanController = undefined;
        if (this.#peers.get(peer) === state) wake?.();
      });
  }

  async startPublication(peer) {
    if (!this.#advertisement) throw Error('Relay publication is not configured.');
    this.stopPublication(peer);
    const state = this.#state(peer);
    const publication = { controller: new AbortController(), next: Infinity };
    state.publication = publication;
    try {
      await this.#publish(peer, publication);
    } catch (error) {
      this.stopPublication(peer);
      throw error;
    }
  }

  stopPublication(peer) {
    const state = this.#peers.get(peer);
    state?.publication?.controller.abort();
    if (state) state.publication = undefined;
  }

  async #publish(peer, publication) {
    const signal = publication.controller.signal;
    const request = async (endpoint, body) => {
      const result = await this.#post(endpoint, body, browserSignal(30_000, signal));
      if (!result.ok) throw browserRouteError('Relay publication', result.status);
      return result.json();
    };
    const challenge = await request(this.#advertisement, '{}');
    if (typeof challenge?.address !== 'string') throw Error('Invalid publication challenge.');
    signal.throwIfAborted();
    const proof = await peer.sign_relay_advertisement(challenge.address, JSON.stringify(challenge));
    signal.throwIfAborted();
    const receipt = await request('/api/relay/advertisement/publish', proof);
    if (receipt?.published !== true) throw Error('The companion did not confirm publication.');
    publication.next = browserClock() + 35_000;
  }

  /** Run due maintenance; returns the next deadline in milliseconds relative to now. */
  async maintain(peer, { plan, signal, wake, onPublicationFailure } = {}) {
    signal?.throwIfAborted();
    const state = this.#state(peer);
    const lease = state.lease;
    if (lease?.incoming && browserClock() >= lease.checkAt) {
      await peer.check_checkpoint_ingress();
      lease.checkAt = browserClock() + 1000;
    }
    signal?.throwIfAborted();
    if (state.lanResult) {
      const { generation, endpoints, expires } = state.lanResult;
      state.lanResult = undefined;
      peer.set_preferred_member_endpoints?.(generation, JSON.stringify(browserClock() < expires ? endpoints : []));
    }
    this.#refreshPreferredLan(peer, state, plan, wake);
    let deadline = lease?.incoming ? lease.checkAt : Infinity;
    const publication = state.publication;
    if (publication && browserClock() >= publication.next) {
      try {
        await this.#publish(peer, publication);
      } catch (error) {
        if (state.publication === publication) {
          this.stopPublication(peer);
          onPublicationFailure?.(error);
        }
      }
    }
    if (state.publication) deadline = Math.min(deadline, state.publication.next);
    signal?.throwIfAborted();
    if (lease && !lease.incoming) {
      if (peer.can_release_discovery_relay?.()) {
        void this.releasePeer(peer);
      } else {
        const { transport, authorized } = JSON.parse(peer.snapshot());
        if (transport === 'circuit-relay' && authorized && !lease.refreshing) {
          if (browserClock() >= lease.renewAt) {
            lease.refreshing = this.#renew(lease).catch(() => {}).finally(() => {
              lease.refreshing = undefined;
              if (state.lease === lease) wake?.();
            });
          } else {
            deadline = Math.min(deadline, lease.renewAt);
          }
        }
      }
    }
    return Number.isFinite(deadline) ? Math.max(1, Math.ceil(deadline - browserClock())) : undefined;
  }
}
