//! One retained policy per outbound member. A transport reset does not reset a round.

use std::time::Duration;

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use p2p_vpn::member_recovery::{
    Instant, LanQueryAction, MemberLanQueries, PeerRecovery, RecoveryDemand, RouteClass,
};
use serde::{Deserialize, Serialize};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

#[derive(PartialEq, Eq, Debug)]
enum Candidate {
    Address(Multiaddr),
    // New gateway socket addresses do not earn another handoff for the same relay.
    Handoff(PeerId),
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Facts {
    lan: bool,
    public_lookup: bool,
    demand: bool,
    lease_relay: Option<Relay>,
    lan_endpoints: Vec<Multiaddr>,
    hinted_endpoints: Vec<Multiaddr>,
    relay_endpoints: Vec<Relay>,
}

#[derive(Deserialize)]
#[serde(try_from = "Multiaddr")]
struct Relay {
    address: Multiaddr,
    peer: PeerId,
}

impl TryFrom<Multiaddr> for Relay {
    type Error = &'static str;

    fn try_from(address: Multiaddr) -> Result<Self, Self::Error> {
        let mut entrance = address.clone();
        if matches!(entrance.pop(), Some(Protocol::P2p(_)))
            && entrance.pop() == Some(Protocol::P2pCircuit)
            && let Some(Protocol::P2p(peer)) = entrance.pop()
        {
            Ok(Self { address, peer })
        } else {
            Err("expected a pinned circuit relay address")
        }
    }
}

#[derive(Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum Action<'a> {
    QueryLan {
        budget_ms: u32,
    },
    HandoffLease {
        budget_ms: u32,
    },
    Dial {
        endpoint: &'a Multiaddr,
        route: &'static str,
        budget_ms: u32,
    },
    LookupPublic {
        budget_ms: u32,
    },
    Idle {
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u32>,
    },
}

fn millis_left(now: Instant, until: Instant) -> u32 {
    until
        .saturating_duration_since(now)
        .as_millis()
        .min(u32::MAX.into()) as u32
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct BrowserMemberRecovery {
    peer: PeerRecovery<Candidate, PeerId>,
    lan: MemberLanQueries,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl BrowserMemberRecovery {
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(constructor))]
    pub fn new() -> Self {
        Self {
            peer: PeerRecovery::Ready,
            lan: MemberLanQueries::default(),
        }
    }

    /// Report a usable authorized path, not merely WebRTC transport establishment.
    pub fn path_succeeded(&mut self) {
        self.succeeded_at(Instant::now());
    }

    /// A material network return wakes a parked peer. It never refills a live round.
    pub fn network_changed(&mut self) {
        self.network_changed_at(Instant::now());
    }

    /// The outstanding request was returned unsent; its backoff is no longer needed.
    pub fn demand_ended(&mut self) {
        if self.parked() {
            self.peer
                .observe(Instant::now(), false, RecoveryDemand::None);
        }
    }

    /// Call serially, only when the last usable path is down. Discovery and dial
    /// results are observations, not authority: stop on identity or membership denial.
    #[cfg(target_arch = "wasm32")]
    pub fn next_action(&mut self, facts: &str) -> Result<String, JsError> {
        self.next_json_at(Instant::now(), facts)
            .map_err(|e| JsError::new(&e))
    }
}

impl BrowserMemberRecovery {
    fn succeeded_at(&mut self, now: Instant) {
        self.peer.observe(now, true, RecoveryDemand::None);
    }

    fn network_changed_at(&mut self, now: Instant) {
        if self.parked() {
            self.peer.path_changed(now);
        }
    }

    fn parked(&self) -> bool {
        matches!(self.peer, PeerRecovery::Waiting { .. }) && !self.peer.has_usable_path()
    }

    fn next_json_at(&mut self, now: Instant, input: &str) -> Result<String, String> {
        if input.len() > 64 * 1024 {
            return Err("member recovery facts exceed the byte limit".into());
        }
        let facts: Facts = serde_json::from_str(input).map_err(|e| e.to_string())?;
        if facts
            .lan_endpoints
            .iter()
            .chain(&facts.hinted_endpoints)
            .any(|a| a.iter().any(|p| p == Protocol::P2pCircuit))
        {
            return Err("circuit addresses must be supplied as relayEndpoints".into());
        }
        serde_json::to_string(&self.decide(now, &facts)).map_err(|e| e.to_string())
    }

    fn decide<'a>(&mut self, now: Instant, facts: &'a Facts) -> Action<'a> {
        // A quiet connection can earn stability without any foreground ticks.
        if self.peer.has_usable_path() {
            self.succeeded_at(now);
        }
        let demand = if facts.demand {
            RecoveryDemand::OtherWork
        } else {
            RecoveryDemand::None
        };
        self.peer.observe(now, false, demand);
        if self.peer.searching_at(now) {
            if facts.lan
                && let LanQueryAction::RequestUntil(until) = self.lan.reconcile(
                    now,
                    Duration::from_secs(15),
                    std::iter::once(&mut self.peer),
                )
            {
                return Action::QueryLan {
                    budget_ms: millis_left(now, until),
                };
            }
            let budget_ms = millis_left(now, self.peer.next_deadline().expect("search deadline"));
            let relay_first = self.peer.prefer_relay_next() == Some(true);
            for relay in [relay_first, !relay_first] {
                if relay {
                    if !cfg!(feature = "relay-client") {
                        continue;
                    }
                    for r in &facts.relay_endpoints {
                        if self.peer.record_dial(
                            now,
                            RouteClass::Relay(r.peer),
                            Candidate::Address(r.address.clone()),
                        ) {
                            return Action::Dial {
                                route: "relay",
                                endpoint: &r.address,
                                budget_ms,
                            };
                        }
                    }
                    if let Some(r) = &facts.lease_relay
                        && self.peer.record_dial(
                            now,
                            RouteClass::Relay(r.peer),
                            Candidate::Handoff(r.peer),
                        )
                    {
                        return Action::HandoffLease { budget_ms };
                    }
                } else {
                    for (route, class, addr) in facts
                        .lan_endpoints
                        .iter()
                        .map(|a| ("lan", RouteClass::Lan, a))
                        .chain(
                            facts
                                .hinted_endpoints
                                .iter()
                                .map(|a| ("direct", RouteClass::Direct, a)),
                        )
                    {
                        if self
                            .peer
                            .record_dial(now, class, Candidate::Address(addr.clone()))
                        {
                            return Action::Dial {
                                route,
                                endpoint: addr,
                                budget_ms,
                            };
                        }
                    }
                }
            }
            // The companion has one public lookup operation, not separate DHT query kinds.
            if facts.public_lookup
                && self.peer.lookups_in_round() == 0
                && self.peer.record_lookup(now)
            {
                let until = self.peer.lookup_deadline(now).expect("admitted lookup");
                return Action::LookupPublic {
                    budget_ms: millis_left(now, until),
                };
            }
            self.peer.finish(now, facts.demand);
        }
        Action::Idle {
            retry_after_ms: self
                .peer
                .next_deadline()
                .map(|until| millis_left(now, until)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn next(policy: &mut BrowserMemberRecovery, now: Instant, facts: &Value) -> Value {
        serde_json::from_str(&policy.next_json_at(now, &facts.to_string()).unwrap()).unwrap()
    }

    fn circuit(port: u16, relay: PeerId, member: PeerId) -> String {
        format!("/ip4/127.0.0.1/udp/{port}/webrtc-direct/p2p/{relay}/p2p-circuit/p2p/{member}")
    }

    #[cfg(feature = "relay-client")]
    #[test]
    fn loss_exhausts_alternatives_then_only_fresh_demand_reopens_the_round() {
        let t = Instant::now();
        let mut p = BrowserMemberRecovery::new();
        let relay = PeerId::random();
        let member = PeerId::random();
        let lease = circuit(9000, relay, member);
        let handed_off = circuit(9001, relay, member);
        let lan = "/ip4/192.0.2.1/udp/5001";
        let hint = "/ip4/198.51.100.1/udp/5002";
        let mut facts = json!({"lan":true,"publicLookup":true,"leaseRelay":lease,
            "lanEndpoints":[lan],"hintedEndpoints":[lan,hint]});
        assert_eq!(
            next(&mut p, t, &facts),
            json!({"kind":"queryLan","budgetMs":15000})
        );
        assert_eq!(
            next(&mut p, t, &facts),
            json!({"kind":"dial","route":"lan","endpoint":lan,"budgetMs":75000})
        );
        assert_eq!(next(&mut p, t, &facts)["kind"], "handoffLease");
        facts["relayEndpoints"] = json!([handed_off]);
        facts["leaseRelay"] = json!(handed_off);
        assert_eq!(next(&mut p, t, &facts)["endpoint"], hint);
        assert_eq!(next(&mut p, t, &facts)["endpoint"], handed_off);
        assert_eq!(
            next(&mut p, t, &facts),
            json!({"kind":"lookupPublic","budgetMs":8000})
        );
        let fresh = "/ip4/203.0.113.1/udp/5003";
        facts["hintedEndpoints"] = json!([fresh]);
        assert_eq!(
            next(&mut p, t + Duration::from_secs(72), &facts),
            json!({"kind":"dial","route":"direct","endpoint":fresh,"budgetMs":3000})
        );
        let idle = json!({"kind":"idle"});
        assert_eq!(next(&mut p, t + Duration::from_secs(74), &facts), idle);
        let later = t + Duration::from_secs(600);
        assert_eq!(next(&mut p, later, &facts), idle);
        facts["demand"] = true.into();
        facts["relayEndpoints"] = json!([]);
        assert_eq!(next(&mut p, later, &facts)["kind"], "queryLan");
        assert_eq!(next(&mut p, later, &facts)["endpoint"], lan);
        p.succeeded_at(later);
        // A short replacement resumes the old budget; the LAN query and dial stay spent.
        assert_eq!(
            next(&mut p, later + Duration::from_secs(1), &facts)["kind"],
            "handoffLease"
        );
        p.succeeded_at(later + Duration::from_secs(2));
        assert_eq!(
            next(&mut p, later + Duration::from_secs(92), &facts)["kind"],
            "queryLan"
        );
    }

    #[test]
    fn ending_demand_and_material_network_return_only_change_parked_state() {
        let t = Instant::now();
        let mut p = BrowserMemberRecovery::new();
        let work = json!({"lan":true,"demand":true});
        assert_eq!(next(&mut p, t, &work)["kind"], "queryLan");
        p.network_changed_at(t);
        assert_eq!(
            next(&mut p, t, &work),
            json!({"kind":"idle","retryAfterMs":5000})
        );
        assert_eq!(
            next(&mut p, t + Duration::from_secs(1), &work),
            json!({"kind":"idle","retryAfterMs":4000})
        );
        p.demand_ended();
        assert_eq!(
            next(&mut p, t + Duration::from_secs(1), &work)["kind"],
            "queryLan"
        );
        let quiet = json!({"lan":true});
        assert_eq!(
            next(&mut p, t + Duration::from_secs(2), &quiet),
            json!({"kind":"idle"})
        );
        p.succeeded_at(t + Duration::from_secs(3));
        p.network_changed_at(t + Duration::from_secs(4));
        assert_eq!(
            next(&mut p, t + Duration::from_secs(4), &quiet),
            json!({"kind":"idle"})
        );
        p.network_changed_at(t + Duration::from_secs(4));
        assert_eq!(
            next(&mut p, t + Duration::from_secs(4), &quiet)["kind"],
            "queryLan"
        );
    }

    #[cfg(feature = "relay-client")]
    #[test]
    fn aliases_share_relay_slots_but_distinct_endpoints_are_individually_spent() {
        let mut p = BrowserMemberRecovery::new();
        let t = Instant::now();
        let member = PeerId::random();
        let relays: Vec<_> = (0..11).map(|_| PeerId::random()).collect();
        let mut addresses: Vec<_> = relays.iter().map(|r| circuit(5000, *r, member)).collect();
        let alias = circuit(5001, relays[0], member);
        addresses.push(alias.clone());
        let facts = json!({"relayEndpoints":addresses});
        for addr in &addresses[..10] {
            assert_eq!(next(&mut p, t, &facts)["endpoint"], *addr);
        }
        assert_eq!(next(&mut p, t, &facts)["endpoint"], alias);
        assert_eq!(next(&mut p, t, &facts), json!({"kind":"idle"}));
    }

    #[cfg(not(feature = "relay-client"))]
    #[test]
    fn direct_only_build_ignores_undialable_relays_and_looks_up_fresh_hints() {
        let mut p = BrowserMemberRecovery::new();
        let t = Instant::now();
        let relay = circuit(5000, PeerId::random(), PeerId::random());
        let facts = json!({"relayEndpoints":[relay],"leaseRelay":relay,"publicLookup":true,
            "hintedEndpoints":["/ip4/192.0.2.1/udp/5001"]});
        assert_eq!(next(&mut p, t, &facts)["route"], "direct");
        assert_eq!(next(&mut p, t, &facts)["kind"], "lookupPublic");
        assert_eq!(
            next(&mut p, t + Duration::from_secs(75), &facts),
            json!({"kind":"idle"})
        );
    }
}
