use super::*;

pub(super) struct Inputs<'a> {
    pub node: &'a P2pNode,
    pub forwarder: &'a Forwarder,
    pub discovered: &'a DiscoveredPeerAddresses,
    pub maintenance: &'a KademliaMaintenance,
    pub auto_relay: &'a AutoRelayState,
    pub readiness: &'a RelayReadiness,
    pub configured_retries: &'a ConfiguredRelayReservationRetries,
    pub epochs: &'a ConnectionEpochs,
    pub connections: &'a HashMap<(Libp2pPeerId, ConnectionId), ConnectedPoint>,
    pub backoff: &'a PublicDiscoveryBackoff,
    pub holdoff: Option<Instant>,
    pub syncs: &'a MembershipRecordSyncs,
    pub snapshots: &'a PeerCapabilities,
    pub local: &'a ControlCapabilities,
    pub queues: &'a PeerQueues,
    pub in_flight: &'a PacketInFlight,
}

pub(super) fn wakes(event: &SwarmEvent<BehaviourEvent>) -> bool {
    match event {
        SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed {
            step,
            ..
        })) => step.last,
        SwarmEvent::Behaviour(
            BehaviourEvent::Identify(_)
            | BehaviourEvent::Control(_)
            | BehaviourEvent::Lifecycle(_)
            | BehaviourEvent::Autonat(autonat::Event::StatusChanged { .. })
            | BehaviourEvent::Mdns(_)
            | BehaviourEvent::Relay(_),
        )
        | SwarmEvent::ConnectionEstablished { .. }
        | SwarmEvent::ConnectionClosed { .. }
        | SwarmEvent::OutgoingConnectionError { .. }
        | SwarmEvent::NewListenAddr { .. }
        | SwarmEvent::ExpiredListenAddr { .. }
        | SwarmEvent::ListenerClosed { .. }
        | SwarmEvent::ListenerError { .. } => true,
        _ => false,
    }
}

pub(super) fn next_deadline(input: &Inputs<'_>, last_drive: Option<Instant>) -> Option<Instant> {
    // A deadline already acted on never becomes a retry clock. If held by an
    // in-flight operation or lack of capacity, its completion wakes the runner.
    let mut next = None;
    let mut arm = |at: Instant| {
        if last_drive.is_none_or(|last| at > last) {
            next = Some(next.map_or(at, |current: Instant| current.min(at)));
        }
    };
    let discovery_not_before = input
        .holdoff
        .into_iter()
        .chain(input.backoff.suppressed_until)
        .max();
    let now = Instant::now();
    for (peer, round) in &input.discovered.member_rounds {
        if round.awaiting_demand(now) {
            continue;
        }
        if let Some(at) = round.next_deadline() {
            arm(at);
        }
        if let Some(at) = round.lan_grace_deadline(now) {
            arm(at);
        }
        if round.has_usable_path() {
            continue;
        }
        for at in input
            .discovered
            .lan_first_recovery_until
            .get(peer)
            .copied()
            .into_iter()
            .chain(input.discovered.recovery_queries.cooldown(*peer))
            .chain(discovery_not_before)
        {
            arm(at);
        }
    }
    for ((peer, _), attempt) in &input.discovered.recovery_dial_attempts {
        if input
            .discovered
            .member_rounds
            .get(peer)
            .is_some_and(|round| !round.has_usable_path() && !round.awaiting_demand(now))
        {
            arm(attempt.retry_after);
        }
    }
    for entry in &input.discovered.addresses {
        arm(entry.last_seen + DISCOVERED_ADDRESS_TTL + Duration::from_nanos(1));
    }
    if let Some(at) = input.discovered.recovery_queries.next_deadline() {
        arm(at);
    }
    if let Some(started) = input.maintenance.started_at {
        arm(started + KADEMLIA_MAINTENANCE_QUERY_TIMEOUT);
    }
    let auto_relay = input.auto_relay;
    if input
        .maintenance
        .incoming
        .source(input.node, auto_relay)
        .is_some()
        && !incoming_recovery::has_usable_path(
            input.node,
            auto_relay,
            input.readiness,
            input.epochs,
            input.connections,
        )
        && let Some(at) = input.maintenance.incoming.next_deadline(
            !auto_relay.candidates.is_empty() || !auto_relay.pending_reservations.is_empty(),
        )
    {
        arm(discovery_not_before.map_or(at, |allowed| at.max(allowed)));
    }
    auto_relay
        .pending_reservations
        .values()
        .for_each(|pending| arm(pending.expires_at));
    if auto_relay.reservation_slots() < auto_relay.policy.max_reservations {
        for (relay, at) in &auto_relay.retry_after {
            if auto_relay
                .candidates
                .iter()
                .any(|(candidate, _)| candidate == relay)
                && !auto_relay.pending_reservations.contains_key(relay)
                && !auto_relay.accepted_reservation_peers.contains(relay)
            {
                arm(*at);
            }
        }
    }
    for address in &input.node.relay_reservation_addresses {
        if let Some(relay) = relayed_address_relay_peer(address)
            && !input.readiness.relay_ready(relay)
            && !input
                .node
                .swarm
                .behaviour()
                .connection_retention
                .relay_handoff_owns_peer(relay)
            && let Some(last) = input.configured_retries.last_attempts.get(address)
        {
            arm(*last + REDIAL_INTERVAL);
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    input
        .node
        .swarm
        .behaviour()
        .connection_retention
        .physical_handoff
        .deadlines()
        .for_each(&mut arm);
    for peer in input.node.swarm.connected_peers() {
        if input.forwarder.is_configured_transport_peer(*peer)
            && let Some(remote) = input.snapshots.get(PeerId::from_libp2p(*peer))
            && remote.supports_membership_record_pages
            && let Some(snapshot) = remote.membership_records_snapshot.as_deref()
            && input.local.membership_records_snapshot.as_deref() != Some(snapshot)
            && let Some(at) = input.syncs.history.scheduled_retry(*peer, snapshot)
        {
            arm(at);
        }
    }
    if input.queues.peers_with_fresh_packets(now).next().is_none()
        && input.in_flight.stats().packets == 0
    {
        idle_infrastructure::grace_deadlines(input.epochs, input.connections).for_each(&mut arm);
    }
    next
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_public_ingress_has_no_redial_deadline_until_lost() {
        let (config, mut node) = super::super::tests::autonat_query_test_node(
            PUBLIC_IPFS_KADEMLIA_PROTOCOL,
            Duration::from_secs(600),
            2,
        );
        let forwarder = Forwarder::from_config(&config).unwrap();
        let mut relay = AutoRelayState::default();
        relay.record_reachability(AutoNatReachability::Public);
        let start = Instant::now();
        let now = start + Duration::from_millis(1);
        let mut maintenance = KademliaMaintenance::new(start);
        let readiness = RelayReadiness::default();
        let mut epochs = ConnectionEpochs::default();
        let connections = HashMap::new();
        let backoff = PublicDiscoveryBackoff::default();
        incoming_recovery::drive(
            &mut node,
            incoming_recovery::RecoveryContext {
                state: &mut relay,
                maintenance: &mut maintenance,
                readiness: &readiness,
                epochs: &mut epochs,
                connections: &connections,
                backoff: &backoff,
                holdoff_until: None,
                metrics: &RuntimeMetrics::default(),
            },
            now,
        );
        let deadline = |relay: &AutoRelayState| {
            next_deadline(
                &Inputs {
                    node: &node,
                    forwarder: &forwarder,
                    discovered: &DiscoveredPeerAddresses::default(),
                    maintenance: &maintenance,
                    auto_relay: relay,
                    readiness: &readiness,
                    configured_retries: &ConfiguredRelayReservationRetries::default(),
                    epochs: &epochs,
                    connections: &connections,
                    backoff: &backoff,
                    holdoff: None,
                    syncs: &MembershipRecordSyncs::default(),
                    snapshots: &PeerCapabilities::default(),
                    local: &ControlCapabilities::local("lab", None, 1280),
                    queues: &PeerQueues::new(4, 4096),
                    in_flight: &PacketInFlight::new(4),
                },
                Some(start),
            )
        };
        assert_eq!(deadline(&relay), None);
        relay.record_reachability(AutoNatReachability::Private);
        assert_eq!(deadline(&relay), Some(now));
    }

    fn with_schedule(run: impl FnOnce(Libp2pPeerId, Inputs<'_>)) {
        let identity = NodeIdentity::generate_ed25519().unwrap();
        let peer = Libp2pPeerId::random();
        let config: Config = serde_json::from_value(serde_json::json!({
            "network": {"name": "lab", "private_key": identity.private_key},
            "peers": [{"id": peer.to_string()}],
        }))
        .unwrap();
        run(
            peer,
            Inputs {
                node: &super::super::tests::membership_sync_test_node(identity),
                forwarder: &Forwarder::from_config(&config).unwrap(),
                discovered: &DiscoveredPeerAddresses::default(),
                maintenance: &KademliaMaintenance::new(Instant::now()),
                auto_relay: &AutoRelayState::default(),
                readiness: &RelayReadiness::default(),
                configured_retries: &ConfiguredRelayReservationRetries::default(),
                epochs: &ConnectionEpochs::default(),
                connections: &HashMap::new(),
                backoff: &PublicDiscoveryBackoff::default(),
                holdoff: None,
                syncs: &MembershipRecordSyncs::default(),
                snapshots: &PeerCapabilities::default(),
                local: &ControlCapabilities::local("lab", None, 1280),
                queues: &PeerQueues::new(4, 4096),
                in_flight: &PacketInFlight::new(4),
            },
        );
    }

    #[tokio::test]
    async fn exhausted_member_has_no_redial_wake_until_demand_returns() {
        with_schedule(|peer, inputs| {
            let deadline = |discovered: &DiscoveredPeerAddresses, last| {
                next_deadline(
                    &Inputs {
                        discovered,
                        ..inputs
                    },
                    Some(last),
                )
            };
            let mut discovered = DiscoveredPeerAddresses::default();
            let now = Instant::now();
            let mut round = peer_recovery::PeerRecovery::start(now);
            let search_deadline = now + Duration::from_secs(75);
            round.observe(search_deadline, false, peer_recovery::RecoveryDemand::None);
            discovered.member_rounds.insert(peer, round);
            let later = search_deadline + Duration::from_secs(600);
            assert_eq!(deadline(&discovered, search_deadline), None);
            assert_eq!(deadline(&discovered, later), None);
            discovered.member_rounds.get_mut(&peer).unwrap().observe(
                later,
                false,
                peer_recovery::RecoveryDemand::OtherWork,
            );
            assert_eq!(
                deadline(&discovered, later),
                Some(later + Duration::from_secs(75))
            );

            let grace = Duration::from_secs(3);
            discovered.member_lan_queries.reconcile(
                later,
                grace,
                discovered.member_rounds.values_mut(),
            );
            assert_eq!(deadline(&discovered, later), Some(later + grace));
            assert_eq!(
                deadline(&discovered, later + grace),
                Some(later + Duration::from_secs(75))
            );
        });
    }

    #[tokio::test]
    async fn expired_packet_only_round_does_not_arm_an_idle_wake() {
        with_schedule(|peer, inputs| {
            let now = Instant::now();
            let started = now - Duration::from_secs(2);
            let mut round = peer_recovery::PeerRecovery::start(started);
            round.finish(started, false);
            round.observe_queued_demand(
                started,
                crate::queue::PacketExpiry::At(started + Duration::from_secs(1)),
            );
            let mut discovered = DiscoveredPeerAddresses::default();
            discovered.member_rounds.insert(peer, round);
            assert_eq!(
                next_deadline(
                    &Inputs {
                        discovered: &discovered,
                        ..inputs
                    },
                    Some(now)
                ),
                None
            );
        });
    }

    #[tokio::test]
    async fn expired_queued_packet_does_not_hide_the_retirement_deadline() {
        with_schedule(|peer, inputs| {
            let now = Instant::now();
            let id = ConnectionId::new_unchecked(1);
            let mut epochs = ConnectionEpochs::default();
            epochs.record_established_at(id, now);
            let connections = HashMap::from([(
                (Libp2pPeerId::random(), id),
                ConnectedPoint::Dialer {
                    address: "/ip4/127.0.0.1/tcp/4001".parse().unwrap(),
                    role_override: libp2p::core::Endpoint::Dialer,
                    port_use: libp2p::core::transport::PortUse::New,
                },
            )]);
            let mut queues = PeerQueues::new(4, 4096);
            queues
                .enqueue(crate::queue::Packet::new_at(
                    PeerId::from_libp2p(peer),
                    1,
                    vec![0x45; 20],
                    now - Duration::from_secs(2),
                ))
                .unwrap();
            let deadline = next_deadline(
                &Inputs {
                    epochs: &epochs,
                    connections: &connections,
                    queues: &queues,
                    ..inputs
                },
                Some(now),
            );
            assert_eq!(deadline, Some(now + Duration::from_secs(60)));
        });
    }
}
