//! Native enrollment from an inviter's signed offer. Code join uses pairing_bootstrap.

use std::{collections::HashSet, fmt, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures::StreamExt as _;
use libp2p::{
    Multiaddr, PeerId as Libp2pPeerId, kad, mdns, multiaddr::Protocol, request_response::Message,
    swarm::SwarmEvent,
};
use tokio::time::Instant;

use crate::{
    config::{
        PUBLIC_IPFS_KADEMLIA_PROTOCOL, RelayResourceConfig, ResourceConfig,
        public_ipfs_bootstrap_peer_configs,
    },
    pairing::{
        PairingError, PairingOffer, PairingRequestOptions, PairingResponse,
        build_named_pairing_request_at, current_unix_seconds,
    },
    peer_address_record,
};

use super::p2p::{
    BehaviourEvent, HostConfig, P2pBuildError, P2pNode, build_node, kademlia_peer_addresses_key,
};

const REQUEST_RETRY_DELAY: Duration = Duration::from_millis(250);

pub struct PairingAcceptOptions {
    pub request: PairingRequestOptions,
    pub requested_hostname: Option<String>,
    pub mtu: u16,
    pub timeout: Duration,
}

#[derive(Debug)]
pub struct PairingAcceptResult {
    /// The SDK has verified this response against the offer and joiner identity.
    pub response: PairingResponse,
    pub diagnostics: PairingAcceptDiagnostics,
}

#[derive(Debug)]
pub enum PairingAcceptError {
    Offer(PairingError),
    Request(PairingError),
    Start(P2pBuildError),
    Response(PairingError),
    Timeout {
        timeout: Duration,
        diagnostics: Box<PairingAcceptDiagnostics>,
    },
}

impl fmt::Display for PairingAcceptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offer(error) => write!(formatter, "invalid pairing offer: {error:?}"),
            Self::Request(error) => write!(formatter, "failed to build pairing request: {error:?}"),
            Self::Start(error) => {
                write!(formatter, "failed to start pairing libp2p node: {error:?}")
            }
            Self::Response(error) => {
                write!(formatter, "failed to verify pairing response: {error:?}")
            }
            Self::Timeout {
                timeout,
                diagnostics,
            } => write!(
                formatter,
                "timed out after {} seconds; pairing diagnostics: {diagnostics}",
                timeout.as_secs_f64()
            ),
        }
    }
}

impl std::error::Error for PairingAcceptError {}

#[derive(Debug)]
pub enum PairingAcceptEvent<'a> {
    RequestRetry(&'a str),
    DialError(&'a str),
    DialStartFailure {
        source: &'static str,
        address: &'a Multiaddr,
        error: &'a str,
    },
}

struct PairingInviter<'a> {
    peer: Libp2pPeerId,
    network: &'a str,
    public_key: Vec<u8>,
}

struct PairingAcceptState<'a> {
    dialed_inviter_addresses: HashSet<Multiaddr>,
    diagnostics: PairingAcceptDiagnostics,
    report: &'a mut (dyn FnMut(PairingAcceptEvent<'_>) + Send),
}

/// Exchanges a pairing request for a verified response without starting a VPN or writing files.
/// Dropping the future cancels the exchange.
#[allow(clippy::too_many_lines)]
pub async fn accept_pairing_offer(
    offer: &PairingOffer,
    options: PairingAcceptOptions,
    mut report: impl FnMut(PairingAcceptEvent<'_>) + Send,
) -> Result<PairingAcceptResult, PairingAcceptError> {
    let now = current_unix_seconds().map_err(PairingAcceptError::Offer)?;
    let identity = options.request.identity.clone();
    let request = build_named_pairing_request_at(
        offer,
        options.request,
        options.requested_hostname.as_deref(),
        now,
    )
    .map_err(PairingAcceptError::Request)?;
    let discovery = pairing_offer_discovery(offer).map_err(PairingAcceptError::Offer)?;
    let inviter_peer = discovery.inviter_peer;
    let inviter = PairingInviter {
        peer: inviter_peer,
        network: &offer.payload.network_name,
        public_key: STANDARD
            .decode(&offer.payload.inviter_public_key)
            .map_err(|error| PairingAcceptError::Offer(error.into()))?,
    };
    let known_peers = discovery
        .inviter_addresses
        .into_iter()
        .map(|address| (inviter_peer, address))
        .collect::<Vec<_>>();
    let offer_dial_addresses = known_peers
        .iter()
        .filter_map(|(_, address)| pairing_dial_address(inviter_peer, address.clone()))
        .collect::<Vec<_>>();
    let mut state = PairingAcceptState {
        diagnostics: PairingAcceptDiagnostics::new(&known_peers, discovery.bootstrap_peers.len()),
        dialed_inviter_addresses: HashSet::new(),
        report: &mut report,
    };
    let mut node = build_node(&HostConfig {
        identity: identity.clone(),
        network_name: offer.payload.network_name.clone(),
        membership_tag: None,
        mtu: options.mtu,
        max_concurrent_control_streams: 16,
        max_concurrent_packet_streams: 16,
        listen_addresses: Vec::new(),
        external_addresses: Vec::new(),
        bootstrap_peers: discovery.bootstrap_peers,
        known_peers,
        relay_reservations: Vec::new(),
        relay_server: false,
        relay_resources: RelayResourceConfig::default(),
        resources: ResourceConfig::default(),
        discovery: offer.payload.discovery.clone(),
    })
    .map_err(PairingAcceptError::Start)?;
    start_pairing_discovery_queries(&mut node, offer, inviter_peer, &mut state.diagnostics);
    dial_pairing_inviter_addresses(
        &mut node,
        inviter_peer,
        offer_dial_addresses.iter().cloned(),
        &mut state,
        PairingDiscoveredAddressSource::Offer,
    );
    state.diagnostics.record_request_attempt();
    let request_id = node
        .swarm
        .behaviour_mut()
        .pairing
        .send_request(&inviter_peer, request.clone());
    let timeout = options.timeout;

    let response = tokio::time::timeout(timeout, async {
        let mut request_id = request_id;
        let mut retry_at = None;
        loop {
            let event = tokio::select! {
                event = node.swarm.select_next_some() => event,
                () = async {
                    if let Some(deadline) = retry_at {
                        tokio::time::sleep_until(deadline).await;
                    }
                }, if retry_at.is_some() => {
                    retry_at = None;
                    redial_pairing_offer_addresses(
                        &mut node,
                        inviter_peer,
                        &offer_dial_addresses,
                        &mut state,
                    );
                    state.diagnostics.record_request_attempt();
                    request_id = node
                        .swarm
                        .behaviour_mut()
                        .pairing
                        .send_request(&inviter_peer, request.clone());
                    continue;
                }
            };
            match event {
                SwarmEvent::Behaviour(BehaviourEvent::Pairing(
                    libp2p::request_response::Event::Message {
                        message:
                            Message::Response {
                                request_id: received_request_id,
                                response,
                            },
                        peer,
                        ..
                    },
                )) if received_request_id == request_id && peer == inviter_peer => return response,
                SwarmEvent::Behaviour(BehaviourEvent::Pairing(
                    libp2p::request_response::Event::OutboundFailure {
                        request_id: failed_request_id,
                        error,
                        ..
                    },
                )) if failed_request_id == request_id => {
                    state.diagnostics.record_outbound_failure(&error);
                    if let Some(error) = &state.diagnostics.last_outbound_failure {
                        (state.report)(PairingAcceptEvent::RequestRetry(error));
                    }
                    retry_at = Some(Instant::now() + REQUEST_RETRY_DELAY);
                }
                SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                    state
                        .diagnostics
                        .record_dial_error(peer_id.as_ref(), &error);
                    if let Some(error) = &state.diagnostics.last_dial_error {
                        (state.report)(PairingAcceptEvent::DialError(error));
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Discovered(peers)))
                    if offer.payload.discovery.mdns =>
                {
                    for (peer, address) in peers {
                        if peer == inviter_peer {
                            dial_pairing_inviter_addresses(
                                &mut node,
                                inviter_peer,
                                std::iter::once(address),
                                &mut state,
                                PairingDiscoveredAddressSource::Mdns,
                            );
                        }
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Kad(event))
                    if offer.payload.discovery.kademlia =>
                {
                    handle_pairing_kademlia_event(&mut node, &inviter, event, &mut state);
                }
                _ => {}
            }
        }
    })
    .await;
    let response = match response {
        Ok(response) => response,
        Err(_) => {
            return Err(PairingAcceptError::Timeout {
                timeout,
                diagnostics: Box::new(state.diagnostics),
            });
        }
    };
    let now = current_unix_seconds().map_err(PairingAcceptError::Response)?;
    response
        .verify_for_offer_at(offer, &identity, now)
        .map_err(PairingAcceptError::Response)?;
    Ok(PairingAcceptResult {
        response,
        diagnostics: state.diagnostics,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PairingDiscoveredAddressSource {
    Offer,
    Mdns,
    KademliaClosestPeer,
    KademliaPeerRecord,
}

impl PairingDiscoveredAddressSource {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Offer => "offer",
            Self::Mdns => "mdns",
            Self::KademliaClosestPeer => "kademlia_closest_peer",
            Self::KademliaPeerRecord => "kademlia_peer_record",
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PairingAcceptDiagnostics {
    pub inviter_address_hints: usize,
    pub relayed_inviter_address_hints: usize,
    pub bootstrap_peers: usize,
    pub discovery_queries: u64,
    pub discovery_query_failures: u64,
    pub discovered_inviter_addresses: u64,
    pub mdns_inviter_addresses: u64,
    pub kademlia_inviter_addresses: u64,
    pub kademlia_provider_results: u64,
    pub ignored_kademlia_providers: u64,
    pub request_attempts: u64,
    pub outbound_failures: u64,
    pub dial_errors: u64,
    pub relayed_dial_start_failures: u64,
    pub last_outbound_failure: Option<String>,
    pub last_dial_error: Option<String>,
    pub last_relayed_dial_error: Option<String>,
    pub last_discovery_failure: Option<String>,
}

impl PairingAcceptDiagnostics {
    fn new(known_peers: &[(Libp2pPeerId, Multiaddr)], bootstrap_peers: usize) -> Self {
        Self {
            inviter_address_hints: known_peers.len(),
            relayed_inviter_address_hints: known_peers
                .iter()
                .filter(|(_, address)| {
                    address
                        .iter()
                        .any(|protocol| matches!(protocol, libp2p::multiaddr::Protocol::P2pCircuit))
                })
                .count(),
            bootstrap_peers,
            ..Self::default()
        }
    }

    fn record_request_attempt(&mut self) {
        self.request_attempts = self.request_attempts.saturating_add(1);
    }

    fn record_discovery_query(&mut self) {
        self.discovery_queries = self.discovery_queries.saturating_add(1);
    }

    fn record_discovery_query_start<T, E: std::fmt::Debug>(&mut self, result: Result<T, E>) {
        match result {
            Ok(_) => self.record_discovery_query(),
            Err(error) => self.record_discovery_query_failure(&error),
        }
    }

    fn record_discovery_query_failure<E: std::fmt::Debug>(&mut self, error: &E) {
        self.discovery_query_failures = self.discovery_query_failures.saturating_add(1);
        self.last_discovery_failure = Some(short_diagnostic_error(error));
    }

    fn record_kademlia_provider_result(&mut self, provider_count: usize) {
        self.kademlia_provider_results = self
            .kademlia_provider_results
            .saturating_add(u64::try_from(provider_count).unwrap_or(u64::MAX));
    }

    fn record_ignored_kademlia_provider(&mut self) {
        self.ignored_kademlia_providers = self.ignored_kademlia_providers.saturating_add(1);
    }

    fn record_discovered_inviter_address(&mut self, source: PairingDiscoveredAddressSource) {
        self.discovered_inviter_addresses = self.discovered_inviter_addresses.saturating_add(1);
        match source {
            PairingDiscoveredAddressSource::Offer => {}
            PairingDiscoveredAddressSource::Mdns => {
                self.mdns_inviter_addresses = self.mdns_inviter_addresses.saturating_add(1);
            }
            PairingDiscoveredAddressSource::KademliaClosestPeer
            | PairingDiscoveredAddressSource::KademliaPeerRecord => {
                self.kademlia_inviter_addresses = self.kademlia_inviter_addresses.saturating_add(1);
            }
        }
    }

    fn record_outbound_failure<E: std::fmt::Debug>(&mut self, error: &E) {
        self.outbound_failures = self.outbound_failures.saturating_add(1);
        self.last_outbound_failure = Some(short_diagnostic_error(error));
    }

    fn record_dial_error<E: std::fmt::Debug>(&mut self, peer_id: Option<&Libp2pPeerId>, error: &E) {
        self.dial_errors = self.dial_errors.saturating_add(1);
        let peer = peer_id.map_or_else(|| "unknown peer".to_owned(), ToString::to_string);
        self.last_dial_error = Some(format!("{peer}: {}", short_diagnostic_error(error)));
    }

    fn record_relayed_dial_start_failure<E: std::fmt::Debug>(&mut self, error: &E) {
        self.relayed_dial_start_failures = self.relayed_dial_start_failures.saturating_add(1);
        self.last_relayed_dial_error = Some(short_diagnostic_error(error));
    }
}

impl fmt::Display for PairingAcceptDiagnostics {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = vec![
            format!("inviter_hints={}", self.inviter_address_hints),
            format!(
                "relayed_inviter_hints={}",
                self.relayed_inviter_address_hints
            ),
            format!("bootstrap_peers={}", self.bootstrap_peers),
            format!("discovery_queries={}", self.discovery_queries),
            format!("discovery_query_failures={}", self.discovery_query_failures),
            format!(
                "discovered_inviter_addresses={}",
                self.discovered_inviter_addresses
            ),
            format!("mdns_inviter_addresses={}", self.mdns_inviter_addresses),
            format!(
                "kademlia_inviter_addresses={}",
                self.kademlia_inviter_addresses
            ),
            format!(
                "kademlia_provider_results={}",
                self.kademlia_provider_results
            ),
            format!(
                "ignored_kademlia_providers={}",
                self.ignored_kademlia_providers
            ),
            format!("request_attempts={}", self.request_attempts),
            format!("outbound_failures={}", self.outbound_failures),
            format!("dial_errors={}", self.dial_errors),
            format!(
                "relayed_dial_start_failures={}",
                self.relayed_dial_start_failures
            ),
        ];
        if let Some(error) = &self.last_outbound_failure {
            parts.push(format!("last_outbound_failure={error}"));
        }
        if let Some(error) = &self.last_dial_error {
            parts.push(format!("last_dial_error={error}"));
        }
        if let Some(error) = &self.last_relayed_dial_error {
            parts.push(format!("last_relayed_dial_error={error}"));
        }
        if let Some(error) = &self.last_discovery_failure {
            parts.push(format!("last_discovery_failure={error}"));
        }

        formatter.write_str(&parts.join(" "))
    }
}

fn start_pairing_discovery_queries(
    node: &mut P2pNode,
    offer: &PairingOffer,
    inviter_peer: Libp2pPeerId,
    diagnostics: &mut PairingAcceptDiagnostics,
) {
    if !offer.payload.discovery.kademlia {
        return;
    }

    if let Some(rendezvous_key) = node.kademlia_rendezvous_key.clone() {
        diagnostics.record_discovery_query_start(
            node.swarm
                .behaviour_mut()
                .kad
                .try_get_providers(rendezvous_key),
        );
    }

    diagnostics.record_discovery_query_start(node.swarm.behaviour_mut().kad.try_get_record(
        kademlia_peer_addresses_key(&offer.payload.network_name, None, inviter_peer),
    ));

    diagnostics.record_discovery_query_start(
        node.swarm
            .behaviour_mut()
            .kad
            .try_get_closest_peers(inviter_peer),
    );

    match node
        .swarm
        .behaviour_mut()
        .kad
        .try_start_query(kad::Behaviour::bootstrap)
    {
        Ok(result) => diagnostics.record_discovery_query_start(result),
        Err(error) => diagnostics.record_discovery_query_failure(&error),
    }
}

fn handle_pairing_kademlia_event(
    node: &mut P2pNode,
    inviter: &PairingInviter<'_>,
    event: kad::Event,
    state: &mut PairingAcceptState<'_>,
) {
    match event {
        kad::Event::OutboundQueryProgressed { result, .. } => {
            handle_pairing_kademlia_query_result(node, inviter, result, state);
        }
        kad::Event::RoutingUpdated {
            peer, addresses, ..
        } if peer == inviter.peer => {
            dial_pairing_inviter_addresses(
                node,
                inviter.peer,
                addresses.into_vec(),
                state,
                PairingDiscoveredAddressSource::KademliaClosestPeer,
            );
        }
        _ => {}
    }
}

fn handle_pairing_kademlia_query_result(
    node: &mut P2pNode,
    inviter: &PairingInviter<'_>,
    result: kad::QueryResult,
    state: &mut PairingAcceptState<'_>,
) {
    let inviter_peer = inviter.peer;
    match result {
        kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders {
            providers,
            ..
        })) => {
            state
                .diagnostics
                .record_kademlia_provider_result(providers.len());
            for provider in providers {
                if provider == inviter_peer {
                    state.diagnostics.record_discovery_query_start(
                        node.swarm
                            .behaviour_mut()
                            .kad
                            .try_get_closest_peers(provider),
                    );
                } else {
                    state.diagnostics.record_ignored_kademlia_provider();
                }
            }
        }
        kad::QueryResult::GetClosestPeers(
            Ok(kad::GetClosestPeersOk { peers, .. })
            | Err(kad::GetClosestPeersError::Timeout { peers, .. }),
        ) => {
            for peer in peers {
                if peer.peer_id == inviter_peer {
                    dial_pairing_inviter_addresses(
                        node,
                        inviter_peer,
                        peer.addrs,
                        state,
                        PairingDiscoveredAddressSource::KademliaClosestPeer,
                    );
                }
            }
        }
        kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FoundRecord(peer_record))) => {
            let now = match current_unix_seconds() {
                Ok(now) => now,
                Err(error) => {
                    state.diagnostics.record_discovery_query_failure(&error);
                    return;
                }
            };
            match peer_address_record::decode_for_pairing(
                inviter.network,
                inviter_peer,
                &inviter.public_key,
                &peer_record.record.value,
                || now,
            ) {
                Ok(addresses) => {
                    dial_pairing_inviter_addresses(
                        node,
                        inviter_peer,
                        addresses,
                        state,
                        PairingDiscoveredAddressSource::KademliaPeerRecord,
                    );
                }
                Err(error) => {
                    state.diagnostics.record_discovery_query_failure(&error);
                }
            }
        }
        kad::QueryResult::GetProviders(Err(error)) => {
            state.diagnostics.record_discovery_query_failure(&error);
        }
        kad::QueryResult::GetRecord(Err(error)) => {
            state.diagnostics.record_discovery_query_failure(&error);
        }
        _ => {}
    }
}

fn dial_pairing_inviter_addresses(
    node: &mut P2pNode,
    inviter_peer: Libp2pPeerId,
    addresses: impl IntoIterator<Item = Multiaddr>,
    state: &mut PairingAcceptState<'_>,
    source: PairingDiscoveredAddressSource,
) {
    for address in addresses {
        let Some(dial_address) = pairing_dial_address(inviter_peer, address) else {
            continue;
        };
        if !state.dialed_inviter_addresses.insert(dial_address.clone()) {
            continue;
        }
        state.diagnostics.record_discovered_inviter_address(source);
        if let Err(error) = node.swarm.dial(dial_address.clone()) {
            if dial_address
                .iter()
                .any(|protocol| matches!(protocol, Protocol::P2pCircuit))
            {
                state.diagnostics.record_relayed_dial_start_failure(&error);
            } else {
                state
                    .diagnostics
                    .record_dial_error(Some(&inviter_peer), &error);
            }
            (state.report)(PairingAcceptEvent::DialStartFailure {
                source: source.as_str(),
                address: &dial_address,
                error: &short_diagnostic_error(&error),
            });
        }
    }
}

fn redial_pairing_offer_addresses(
    node: &mut P2pNode,
    inviter_peer: Libp2pPeerId,
    addresses: &[Multiaddr],
    state: &mut PairingAcceptState<'_>,
) {
    for address in addresses {
        state.dialed_inviter_addresses.remove(address);
    }
    dial_pairing_inviter_addresses(
        node,
        inviter_peer,
        addresses.iter().cloned(),
        state,
        PairingDiscoveredAddressSource::Offer,
    );
}

fn pairing_dial_address(inviter_peer: Libp2pPeerId, address: Multiaddr) -> Option<Multiaddr> {
    let is_relayed = address
        .iter()
        .any(|protocol| matches!(protocol, Protocol::P2pCircuit));
    if is_relayed {
        let mut after_circuit = false;
        let mut target_peer = None;
        for protocol in &address {
            match protocol {
                Protocol::P2pCircuit => after_circuit = true,
                Protocol::P2p(peer) if after_circuit => target_peer = Some(peer),
                _ => {}
            }
        }
        return match target_peer {
            Some(peer) if peer == inviter_peer => Some(address),
            Some(_) => None,
            None => address.with_p2p(inviter_peer).ok(),
        };
    }

    let mut direct_target_peer = None;
    for protocol in &address {
        if let Protocol::P2p(peer) = protocol {
            if direct_target_peer.is_some() {
                return None;
            }
            direct_target_peer = Some(peer);
        }
    }

    if let Some(peer) = direct_target_peer {
        if peer == inviter_peer {
            Some(address)
        } else {
            None
        }
    } else {
        address.with_p2p(inviter_peer).ok()
    }
}

fn short_diagnostic_error<E: std::fmt::Debug>(error: &E) -> String {
    const MAX_LEN: usize = 240;

    let rendered = format!("{error:?}")
        .replace('\n', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if rendered.len() <= MAX_LEN {
        return rendered;
    }

    format!("{}...", rendered.chars().take(MAX_LEN).collect::<String>())
}

#[derive(Debug)]
pub struct PairingOfferDiscovery {
    inviter_peer: Libp2pPeerId,
    pub inviter_addresses: Vec<Multiaddr>,
    pub bootstrap_peers: Vec<(Libp2pPeerId, Multiaddr)>,
}

/// Resolves an offer's discovery hints, including the defaults for compact public offers.
/// This only interprets hints and does not authenticate the offer.
pub fn pairing_offer_discovery(
    offer: &PairingOffer,
) -> Result<PairingOfferDiscovery, PairingError> {
    let inviter_peer = offer.payload.inviter_peer.parse()?;
    let mut inviter_addresses = offer
        .payload
        .inviter_addresses
        .iter()
        .map(|address| address.parse::<Multiaddr>())
        .collect::<Result<Vec<_>, _>>()?;
    for address in &offer.payload.relay_reservations {
        let address = pairing_dial_address(inviter_peer, address.parse()?)
            .ok_or(PairingError::UnexpectedRelayTarget)?;
        inviter_addresses.push(address);
    }
    let bootstrap_peers = if offer.payload.bootstrap_peers.is_empty()
        && offer.payload.discovery.kademlia
        && offer.payload.discovery.kademlia_protocol == PUBLIC_IPFS_KADEMLIA_PROTOCOL
    {
        public_ipfs_bootstrap_peer_configs()
    } else {
        offer.payload.bootstrap_peers.clone()
    };
    let bootstrap_peers = bootstrap_peers
        .iter()
        .map(crate::config::BootstrapPeerConfig::peer_address)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PairingOfferDiscovery {
        inviter_peer,
        inviter_addresses,
        bootstrap_peers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::DiscoveryConfig, identity::NodeIdentity};

    #[test]
    fn pairing_accept_diagnostics_summary_includes_route_context() {
        let inviter = NodeIdentity::generate_ed25519().expect("identity");
        let inviter_peer = inviter.peer_id.parse().expect("peer id");
        let direct_address = "/ip4/127.0.0.1/tcp/1".parse().expect("direct address");
        let relayed_address = "/ip4/127.0.0.1/tcp/1/p2p-circuit"
            .parse()
            .expect("relayed address");
        let mut diagnostics = PairingAcceptDiagnostics::new(
            &[
                (inviter_peer, direct_address),
                (inviter_peer, relayed_address),
            ],
            2,
        );

        diagnostics.record_request_attempt();
        diagnostics.record_outbound_failure(&"no address available");
        diagnostics.record_dial_error(None, &"connection refused");
        diagnostics.record_relayed_dial_start_failure(&"missing relay reservation");

        let summary = diagnostics.to_string();
        assert!(summary.contains("inviter_hints=2"));
        assert!(summary.contains("relayed_inviter_hints=1"));
        assert!(summary.contains("bootstrap_peers=2"));
        assert!(summary.contains("request_attempts=1"));
        assert!(summary.contains("outbound_failures=1"));
        assert!(summary.contains("dial_errors=1"));
        assert!(summary.contains("relayed_dial_start_failures=1"));
        assert!(summary.contains("last_outbound_failure=\"no address available\""));
        assert!(summary.contains("last_dial_error=unknown peer: \"connection refused\""));
    }

    #[test]
    fn pairing_bootstrap_peers_expands_public_ipfs_defaults_for_compact_offer() {
        let inviter = NodeIdentity::generate_ed25519().expect("inviter identity");
        let offer = PairingOffer {
            payload: crate::pairing::PairingOfferPayload {
                version: 1,
                network_name: "lab".to_owned(),
                inviter_public_key: STANDARD
                    .encode(inviter.public_key_protobuf().expect("public key")),
                inviter_peer: inviter.peer_id,
                rendezvous_token: "BwcHBwcHBwcHBwcHBwcHBw".to_owned(),
                issued_at_unix_seconds: 1_000,
                expires_at_unix_seconds: 1_600,
                acceptance_mode: crate::pairing::PairingAcceptanceMode::FileBearer,
                inviter_addresses: Vec::new(),
                bootstrap_peers: Vec::new(),
                relay_reservations: Vec::new(),
                discovery: DiscoveryConfig::default(),
                protocols: crate::pairing::PairingProtocols::default(),
            },
            signature: String::new(),
        };

        let peers = pairing_offer_discovery(&offer)
            .expect("discovery")
            .bootstrap_peers;

        assert_eq!(
            peers.len(),
            crate::config::PUBLIC_IPFS_BOOTSTRAP_PEERS.len()
        );
    }

    #[test]
    fn pairing_dial_address_accepts_direct_and_relayed_inviter_targets() {
        let inviter = NodeIdentity::generate_ed25519().expect("inviter identity");
        let relay = NodeIdentity::generate_ed25519().expect("relay identity");
        let other = NodeIdentity::generate_ed25519().expect("other identity");
        let inviter_peer: Libp2pPeerId = inviter.peer_id.parse().expect("inviter peer");
        let relay_peer: Libp2pPeerId = relay.peer_id.parse().expect("relay peer");
        let other_peer: Libp2pPeerId = other.peer_id.parse().expect("other peer");

        let direct = "/ip4/127.0.0.1/tcp/1".parse().expect("direct address");
        assert_eq!(
            pairing_dial_address(inviter_peer, direct)
                .expect("direct target")
                .to_string(),
            format!("/ip4/127.0.0.1/tcp/1/p2p/{inviter_peer}")
        );

        let relayed_base = format!("/ip4/127.0.0.1/tcp/2/p2p/{relay_peer}/p2p-circuit")
            .parse()
            .expect("relayed base");
        assert_eq!(
            pairing_dial_address(inviter_peer, relayed_base)
                .expect("relayed target")
                .to_string(),
            format!("/ip4/127.0.0.1/tcp/2/p2p/{relay_peer}/p2p-circuit/p2p/{inviter_peer}")
        );

        let wrong_relayed_target =
            format!("/ip4/127.0.0.1/tcp/2/p2p/{relay_peer}/p2p-circuit/p2p/{other_peer}")
                .parse()
                .expect("wrong target");
        assert!(pairing_dial_address(inviter_peer, wrong_relayed_target).is_none());
    }
}
