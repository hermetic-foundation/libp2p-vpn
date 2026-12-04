//! Coalesced control updates share the membership page owner's native slots.

use super::*;

mod discovery;
pub(super) use discovery::handle_result as handle_discovery_result;

pub(super) const DELIVERY_WINDOW: Duration = Duration::from_secs(45);
const RETRY_DELAY: Duration = Duration::from_secs(5);
const MAX_ATTEMPTS: u8 = 3;

#[derive(Debug)]
pub(super) enum PendingControlSync {
    Records(Box<PendingMembershipRecordSync>),
    Capabilities {
        peer: Libp2pPeerId,
        connection: Option<ConnectionId>,
        generation: u64,
        deadline: Instant,
        cancellation: futures::future::AbortHandle,
    },
    Retired {
        peer: Libp2pPeerId,
    },
}

impl PendingControlSync {
    pub(super) fn cancel(&self) {
        match self {
            Self::Records(work) => {
                if let Some(cancellation) = &work.cancellation {
                    cancellation.abort();
                }
            }
            Self::Capabilities { cancellation, .. } => cancellation.abort(),
            Self::Retired { .. } => (),
        }
    }
    pub(super) fn peer(&self) -> Libp2pPeerId {
        match self {
            Self::Records(work) => work.peer,
            Self::Capabilities { peer, .. } | Self::Retired { peer } => *peer,
        }
    }

    pub(super) fn records(&self) -> Option<&PendingMembershipRecordSync> {
        if let Self::Records(work) = self {
            Some(work)
        } else {
            None
        }
    }
}

#[derive(Debug)]
struct Round {
    deadline: Instant,
    lan_until: Instant,
    attempts: u8,
    lan_attempted: bool,
    lookup: discovery::LookupState,
}

#[derive(Debug, Default)]
pub(super) struct Recipient {
    acknowledged: u64,
    packet_acknowledged: u64,
    last_delivered: u64,
    exhausted: bool,
    retry_at: Option<Instant>,
    last_connection: Option<ConnectionId>,
    last_requested_demand: Option<crate::runtime::lifecycle::activity::DemandVersion>,
}

#[derive(Debug, Default)]
pub(super) struct CapabilityPublication {
    current: Option<ControlCapabilities>,
    generation: u64,
    packet_generation: u64,
    member_update: Option<(u64, Instant)>,
    exhausted: bool,
    pub peers: HashMap<Libp2pPeerId, Recipient>,
    rounds: HashMap<Libp2pPeerId, Round>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct CapabilityTicket {
    peer: Libp2pPeerId,
    connection: Option<ConnectionId>,
    generation: u64,
    deadline: Instant,
}

pub(super) enum Completion {
    Unowned,
    Discard,
    Failed,
    Reply(CapabilityTicket),
}

fn same_packet_capabilities(left: &ControlCapabilities, right: &ControlCapabilities) -> bool {
    left.network_name == right.network_name
        && left.membership_tag == right.membership_tag
        && left.wire_version == right.wire_version
        && left.packet_protocol == right.packet_protocol
        && left.packet_header_len == right.packet_header_len
        && left.effective_mtu == right.effective_mtu
        && left.supports_quic_datagrams == right.supports_quic_datagrams
        && left.supports_native_quic_datagrams == right.supports_native_quic_datagrams
        && left.supports_owned_udp_packet_plane == right.supports_owned_udp_packet_plane
        && left.supports_owned_quic_packet_plane == right.supports_owned_quic_packet_plane
        && left.supports_bound_owned_quic_packet_plane
            == right.supports_bound_owned_quic_packet_plane
        && left.packet_endpoint_candidates == right.packet_endpoint_candidates
        && left.owned_quic_packet_endpoint_candidates == right.owned_quic_packet_endpoint_candidates
        && left.owned_quic_packet_plane_certificate_der
            == right.owned_quic_packet_plane_certificate_der
}

fn same_member_state(left: &ControlCapabilities, right: &ControlCapabilities) -> bool {
    left.membership_tag == right.membership_tag
        && left.advertised_routes == right.advertised_routes
        && left.member_records == right.member_records
        && left.hostname_records == right.hostname_records
        && left.membership_records_snapshot == right.membership_records_snapshot
        && left.checkpoint == right.checkpoint
        && left.checkpoint_hostname_inventory == right.checkpoint_hostname_inventory
}

impl CapabilityPublication {
    fn observe(&mut self, current: ControlCapabilities, forwarder: &Forwarder) {
        if self.exhausted {
            return;
        }
        if self.current.as_ref() != Some(&current) {
            let Some(next) = self.generation.checked_add(1) else {
                self.exhausted = true;
                log_runtime_event(LogLevel::Warn, "control_delivery_generation_exhausted", &[]);
                return;
            };
            if self
                .current
                .as_ref()
                .is_none_or(|previous| !same_packet_capabilities(previous, &current))
            {
                self.packet_generation = next;
            }
            if self
                .current
                .as_ref()
                .is_some_and(|previous| !same_member_state(previous, &current))
            {
                self.member_update = Some((next, Instant::now() + DELIVERY_WINDOW));
            }
            self.current = Some(current);
            self.generation = next;
            self.rounds.clear();
            for recipient in self.peers.values_mut() {
                recipient.exhausted = false;
            }
        }
        self.retain_authorization(forwarder);
        let limit = MAX_MEMBERSHIP_RECORDS.max(forwarder.config().peers.len());
        for peer in forwarder.control_capability_peers() {
            if self.peers.len() >= limit && !self.peers.contains_key(&peer) {
                continue;
            }
            self.peers.entry(peer).or_default();
        }
    }

    pub(super) fn retain_authorization(&mut self, forwarder: &Forwarder) {
        self.peers
            .retain(|peer, _| forwarder.authorizes_control_capabilities(*peer));
        self.rounds
            .retain(|peer, _| forwarder.authorizes_control_capabilities(*peer));
    }
}

impl MembershipRecordSyncs {
    pub(super) fn member_control_work(&self, peer: Libp2pPeerId, now: Instant) -> bool {
        self.capabilities
            .member_update
            .is_some_and(|(revision, deadline)| {
                now < deadline
                    && self
                        .capabilities
                        .peers
                        .get(&peer)
                        .is_some_and(|recipient| recipient.last_delivered < revision)
            })
    }

    pub(super) fn packet_capabilities_acknowledged(
        &self,
        peer: Libp2pPeerId,
        required: &ControlCapabilities,
        forwarder: &Forwarder,
    ) -> bool {
        !self.capabilities.exhausted
            && self.capabilities.generation != 0
            && self.capabilities.packet_generation != 0
            && self
                .capabilities
                .current
                .as_ref()
                .is_some_and(|current| same_packet_capabilities(current, required))
            && self.capabilities.peers.get(&peer).is_some_and(|recipient| {
                recipient.packet_acknowledged == self.capabilities.packet_generation
            })
            // This borrowed iterator avoids the checkpoint peer-ID allocation in
            // authorizes_control_capabilities.
            && forwarder
                .control_capability_peers()
                .any(|authorized| authorized == peer)
    }

    /// A missing packet ACK needs recovery even at idle. A missing healthy
    /// QUIC path, by itself, does not invalidate an ACK on the control binding.
    pub(super) fn needs_packet_capability_refresh(
        &self,
        peer: Libp2pPeerId,
        required: &ControlCapabilities,
        forwarder: &Forwarder,
        now: Instant,
    ) -> bool {
        !self.packet_capabilities_acknowledged(peer, required, forwarder)
            || forwarder
                .application_demand(PeerId::from_libp2p(peer))
                .and_then(|demand| demand.recent_version(now))
                .is_some_and(|version| {
                    self.capabilities.peers[&peer].last_requested_demand != Some(version)
                })
    }

    #[cfg(test)]
    pub(super) fn with_acknowledged_packet_capabilities_for_test(
        peer: Libp2pPeerId,
        local: ControlCapabilities,
        forwarder: &Forwarder,
    ) -> Self {
        let mut syncs = Self::default();
        syncs.queue_capabilities(local, forwarder);
        let now = Instant::now();
        syncs.acknowledge_capabilities(
            CapabilityTicket {
                peer,
                connection: None,
                generation: syncs.capabilities.generation,
                deadline: now + DELIVERY_WINDOW,
            },
            forwarder,
            true,
            now,
        );
        syncs
    }

    pub(super) fn occupied_slots(&self) -> usize {
        self.pending.len()
            + self
                .capabilities
                .rounds
                .keys()
                .filter(|peer| !self.pending.values().any(|work| work.peer() == **peer))
                .count()
    }

    pub(super) fn queue_capabilities(
        &mut self,
        capabilities: ControlCapabilities,
        forwarder: &Forwarder,
    ) {
        let old = self.capabilities.generation;
        self.capabilities.observe(capabilities, forwarder);
        if old != self.capabilities.generation || self.capabilities.exhausted {
            for (id, work) in &mut self.pending {
                if matches!(work, PendingControlSync::Capabilities { .. }) {
                    let peer = work.peer();
                    work.cancel();
                    *work = PendingControlSync::Retired { peer };
                    if self.active_by_peer.get(&peer) == Some(id) {
                        self.active_by_peer.remove(&peer);
                    }
                }
            }
        }
    }

    pub(super) fn retry_capabilities_after_network_change(&mut self) {
        self.capabilities.rounds.clear();
        for recipient in self.capabilities.peers.values_mut() {
            recipient.exhausted = false;
        }
    }

    pub(super) fn control_connection_available(&mut self, peer: Libp2pPeerId, id: ConnectionId) {
        if let Some(recipient) = self.capabilities.peers.get(&peer)
            && recipient.last_connection.is_none_or(|last| id > last)
        {
            self.retarget_capabilities(peer, Some(id));
        }
    }

    pub(super) fn control_connection_closed(
        &mut self,
        peer: Libp2pPeerId,
        closed: ConnectionId,
        survivor: impl FnOnce() -> Option<ConnectionId>,
    ) {
        if self
            .capabilities
            .peers
            .get(&peer)
            .and_then(|entry| entry.last_connection)
            == Some(closed)
        {
            self.retarget_capabilities(peer, survivor());
        }
    }

    fn retarget_capabilities(&mut self, peer: Libp2pPeerId, connection: Option<ConnectionId>) {
        let recipient = self
            .capabilities
            .peers
            .get_mut(&peer)
            .expect("known recipient");
        recipient.last_connection = connection;
        // A replacement needs its own acknowledgement. Closing the last binding
        // does not make an acknowledged publication dirty and wake a dormant peer.
        if connection.is_some() {
            recipient.acknowledged = 0;
            recipient.packet_acknowledged = 0;
            recipient.exhausted = false;
            recipient.retry_at = None;
            self.capabilities.rounds.remove(&peer);
        }
        if let Some(id) = self.active_by_peer.get(&peer).copied()
            && let Some(work @ PendingControlSync::Capabilities { .. }) = self.pending.get_mut(&id)
        {
            // A replacement uses its own request. Keep the old slot charged
            // until the transport reports the cancelled request's terminal event.
            work.cancel();
            *work = PendingControlSync::Retired { peer };
            self.active_by_peer.remove(&peer);
        }
    }

    pub(super) fn request_capabilities(&mut self, peer: Libp2pPeerId, forwarder: &Forwarder) {
        let demand = forwarder
            .application_demand(PeerId::from_libp2p(peer))
            .filter(|snapshot| snapshot.last_demand.is_some())
            .and_then(|snapshot| snapshot.version);
        if let Some(recipient) = self.capabilities.peers.get_mut(&peer) {
            if demand.is_some() && recipient.last_requested_demand != demand {
                recipient.last_requested_demand = demand;
                recipient.exhausted = false;
                self.capabilities.rounds.remove(&peer);
            }
            recipient.acknowledged = 0;
        }
    }

    pub(super) fn control_delivery_deadline(
        &self,
        peer: Libp2pPeerId,
        forwarder: &Forwarder,
        now: Instant,
    ) -> Option<Instant> {
        self.pending
            .values()
            .filter_map(|work| match work {
                PendingControlSync::Capabilities {
                    peer: expected,
                    generation,
                    deadline,
                    cancellation,
                    ..
                } if *expected == peer
                    && *generation == self.capabilities.generation
                    && forwarder.authorizes_control_capabilities(peer)
                    && !cancellation.is_aborted()
                    && now < *deadline =>
                {
                    Some(*deadline)
                }
                PendingControlSync::Records(work)
                    if work.peer == peer
                        && forwarder.authorizes_membership_sync(peer)
                        && now < work.deadline
                        && work
                            .cancellation
                            .as_ref()
                            .is_some_and(|cancellation| !cancellation.is_aborted()) =>
                {
                    Some(work.deadline)
                }
                _ => None,
            })
            .max()
    }

    pub(super) fn capability_response_may_advertise(
        &self,
        peer: Libp2pPeerId,
        binding: ConnectionId,
        id: request_response::OutboundRequestId,
        forwarder: &Forwarder,
        now: Instant,
    ) -> bool {
        match self.pending.get(&id) {
            Some(PendingControlSync::Capabilities {
                peer: expected,
                connection,
                generation,
                deadline,
                ..
            }) => {
                *expected == peer
                    && connection.is_none_or(|connection| connection == binding)
                    && *generation == self.capabilities.generation
                    && now < *deadline
                    && forwarder.authorizes_control_capabilities(peer)
            }
            Some(_) => false,
            None => true,
        }
    }

    pub(super) fn expire_control_work(&mut self, now: Instant, metrics: &RuntimeMetrics) {
        let expired_pages = self
            .pending
            .iter()
            .filter_map(|(id, work)| {
                work.records()
                    .filter(|work| now >= work.deadline)
                    .map(|_| *id)
            })
            .collect::<Vec<_>>();
        for id in expired_pages {
            let work = self.pending.get_mut(&id).expect("owned expired page");
            let peer = work.peer();
            work.cancel();
            *work = PendingControlSync::Retired { peer };
            if self.active_by_peer.get(&peer) == Some(&id) {
                self.active_by_peer.remove(&peer);
            }
            fail_membership_record_sync_at(self, metrics, peer, "operation_expired", now);
        }
        for (id, work) in &mut self.pending {
            if let PendingControlSync::Capabilities { peer, deadline, .. } = work
                && now >= *deadline
            {
                let peer = *peer;
                work.cancel();
                *work = PendingControlSync::Retired { peer };
                if self.active_by_peer.get(&peer) == Some(id) {
                    self.active_by_peer.remove(&peer);
                }
            }
        }
        let publication = &mut self.capabilities;
        publication.rounds.retain(|peer, round| {
            if now >= round.deadline
                || (round.attempts >= MAX_ATTEMPTS && !self.active_by_peer.contains_key(peer))
            {
                if let Some(recipient) = publication.peers.get_mut(peer) {
                    recipient.exhausted = true;
                }
                log_runtime_event(
                    LogLevel::Info,
                    "control_delivery_round_exhausted",
                    &[("peer", &peer.to_string())],
                );
                false
            } else {
                true
            }
        });
    }

    pub(super) fn next_delivery_deadline(
        &self,
        discovered: &DiscoveredPeerAddresses,
        now: Instant,
    ) -> Option<Instant> {
        self.pending
            .values()
            .filter_map(|work| match work {
                PendingControlSync::Records(work) => Some(work.deadline),
                PendingControlSync::Capabilities { deadline, .. } => Some(*deadline),
                PendingControlSync::Retired { .. } => None,
            })
            .chain(
                self.capabilities
                    .rounds
                    .iter()
                    .flat_map(|(peer, round)| {
                        [
                            Some(round.deadline),
                            (now < round.lan_until).then_some(round.lan_until),
                            (matches!(round.lookup, discovery::LookupState::New)
                                && now >= round.lan_until)
                                .then(|| discovered.recovery_queries.cooldown_ends_at(*peer, now))
                                .flatten(),
                        ]
                    })
                    .flatten(),
            )
            .chain(self.capabilities.peers.values().filter_map(|recipient| {
                (!recipient.exhausted && recipient.acknowledged != self.capabilities.generation)
                    .then_some(recipient.retry_at)
                    .flatten()
                    .filter(|retry| now < *retry)
            }))
            .chain(
                discovered
                    .recovery_queries
                    .control_queries()
                    .map(|(_, owner)| owner.expires_at),
            )
            .min()
    }

    pub(super) fn drive_capabilities(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        forwarder: &Forwarder,
        metrics: &RuntimeMetrics,
        now: Instant,
    ) {
        self.expire_control_work(now, metrics);
        if self.capabilities.exhausted {
            return;
        }
        let generation = self.capabilities.generation;
        if self.capabilities.current.is_none() {
            return;
        }
        if !self
            .capabilities
            .peers
            .values()
            .any(|recipient| !recipient.exhausted && recipient.acknowledged != generation)
        {
            return;
        }
        let mut peers = self.capabilities.peers.keys().copied().collect::<Vec<_>>();
        peers.sort_by_key(|peer| !swarm.behaviour().control.is_connected(peer));
        for peer in peers {
            if !forwarder.authorizes_control_capabilities(peer)
                || self.pending.values().any(|work| work.peer() == peer)
            {
                continue;
            }
            let recipient = &self.capabilities.peers[&peer];
            if recipient.exhausted
                || recipient.acknowledged == generation
                || recipient.retry_at.is_some_and(|retry| now < retry)
            {
                continue;
            }
            if !self.capabilities.rounds.contains_key(&peer)
                && self.occupied_slots() >= MAX_CONCURRENT_MEMBERSHIP_SYNCS
            {
                continue;
            }
            let connected = swarm.behaviour().control.is_connected(&peer);
            let managed_member = self.member_recovery_owned_by_runner
                && forwarder.is_configured_transport_peer(peer);
            let control = &swarm.behaviour().control;
            let preferred = recipient
                .last_connection
                .filter(|binding| control.connection_outbound_enabled(&peer, *binding));
            let pinned = if managed_member {
                let Some(binding) =
                    preferred.or_else(|| control.enabled_outbound_connection(&peer))
                else {
                    continue;
                };
                Some(binding)
            } else {
                preferred
            };
            let recipient = self.capabilities.peers.get_mut(&peer).unwrap();
            let round = self
                .capabilities
                .rounds
                .entry(peer)
                .or_insert_with(|| Round {
                    deadline: now + DELIVERY_WINDOW,
                    lan_until: if connected {
                        now
                    } else {
                        now + PEER_RECOVERY_LAN_FIRST_GRACE
                    },
                    attempts: 0,
                    lan_attempted: false,
                    lookup: discovery::LookupState::default(),
                });
            if !connected && (now < round.lan_until || round.lookup.waiting()) {
                continue;
            }
            let deadline = round.deadline;
            if self.pending.len() >= MAX_CONCURRENT_MEMBERSHIP_SYNCS {
                continue;
            }
            round.attempts += 1;
            recipient.retry_at = Some(now + RETRY_DELAY);
            let request =
                ControlRequest::Capabilities(self.capabilities.current.as_ref().unwrap().clone());
            let control = &mut swarm.behaviour_mut().control;
            let (id, cancellation, connection) = match pinned {
                Some(binding) => match control
                    .send_request_on_connection_cancellable(&peer, binding, request, deadline)
                {
                    Ok((id, cancellation)) => (id, cancellation, pinned),
                    Err(_) if managed_member => continue,
                    Err(request) => {
                        let (id, cancellation) =
                            control.send_request_cancellable(&peer, request, deadline);
                        (id, cancellation, None)
                    }
                },
                None => {
                    let (id, cancellation) =
                        control.send_request_cancellable(&peer, request, deadline);
                    (id, cancellation, None)
                }
            };
            self.pending.insert(
                id,
                PendingControlSync::Capabilities {
                    peer,
                    connection,
                    generation,
                    deadline,
                    cancellation,
                },
            );
            self.active_by_peer.insert(peer, id);
            metrics.record_control_request_sent();
            log_runtime_event(
                LogLevel::Info,
                "control_delivery_requested",
                &[
                    ("peer", &peer.to_string()),
                    ("generation", &generation.to_string()),
                ],
            );
        }
    }

    /// Retire only the authenticated native owner. A stale semantic round keeps
    /// its slot until this terminal event, but can never acknowledge new work.
    pub(super) fn finish_capability_event(
        &mut self,
        event: &request_response::Event<ControlRequest, ControlResponse>,
        forwarder: &Forwarder,
        local: &ControlCapabilities,
        previous_tags: &[String],
        usable: bool,
        now: Instant,
    ) -> Completion {
        let (peer, binding, id, response) = match event {
            request_response::Event::Message {
                peer,
                connection_id,
                message:
                    Message::Response {
                        request_id,
                        response,
                    },
            } => (*peer, *connection_id, *request_id, Some(response)),
            request_response::Event::OutboundFailure {
                peer,
                connection_id,
                request_id,
                ..
            } => (*peer, *connection_id, *request_id, None),
            _ => return Completion::Unowned,
        };
        let Some(work) = self.pending.get(&id) else {
            return Completion::Unowned;
        };
        if work.peer() != peer {
            return Completion::Discard;
        }
        if matches!(work, PendingControlSync::Capabilities { connection: Some(expected), .. } if *expected != binding)
        {
            return Completion::Discard;
        }
        if work.records().is_some() {
            return Completion::Unowned;
        }
        let work = self.pending.remove(&id).unwrap();
        if self.active_by_peer.get(&peer) == Some(&id) {
            self.active_by_peer.remove(&peer);
        }
        let PendingControlSync::Capabilities {
            generation,
            deadline,
            ..
        } = work
        else {
            return Completion::Discard;
        };
        let valid = usable && now < deadline && generation == self.capabilities.generation
            && forwarder.authorizes_control_capabilities(peer)
            && response.is_some_and(|response| matches!(response,
                ControlResponse::CapabilitiesAccepted(capabilities) if crate::runtime::control::validate_capabilities(
                    capabilities, &local.network_name, local.membership_tag.as_deref(), previous_tags,
                ).is_none()));
        if let Some(recipient) = self.capabilities.peers.get_mut(&peer) {
            recipient.retry_at = Some(now + RETRY_DELAY);
        }
        if valid {
            Completion::Reply(CapabilityTicket {
                peer,
                connection: Some(binding),
                generation,
                deadline,
            })
        } else {
            log_runtime_event(
                LogLevel::Info,
                "control_delivery_attempt_failed",
                &[
                    ("peer", &peer.to_string()),
                    ("generation", &generation.to_string()),
                ],
            );
            Completion::Failed
        }
    }

    pub(super) fn acknowledge_capabilities(
        &mut self,
        ticket: CapabilityTicket,
        forwarder: &Forwarder,
        accepted: bool,
        now: Instant,
    ) {
        if accepted
            && now < ticket.deadline
            && ticket.generation == self.capabilities.generation
            && forwarder.authorizes_control_capabilities(ticket.peer)
            && let Some(recipient) = self.capabilities.peers.get_mut(&ticket.peer)
            && recipient
                .last_connection
                .is_none_or(|selected| ticket.connection == Some(selected))
        {
            recipient.acknowledged = ticket.generation;
            recipient.packet_acknowledged = self.capabilities.packet_generation;
            recipient.last_delivered = ticket.generation;
            self.capabilities.rounds.remove(&ticket.peer);
            recipient.retry_at = None;
        }
    }
}

pub(super) fn drive(
    syncs: &mut MembershipRecordSyncs,
    node: &mut P2pNode,
    forwarder: &Forwarder,
    epochs: &mut ConnectionEpochs,
    discovered: &mut DiscoveredPeerAddresses,
    metrics: &RuntimeMetrics,
    now: Instant,
) {
    discovery::reconcile(syncs, &mut node.swarm, forwarder, discovered, metrics, now);
    discovery::drive(syncs, node, forwarder, discovered, metrics, now);
    syncs.drive_capabilities(&mut node.swarm, forwarder, metrics, now);
    if !syncs
        .capabilities
        .rounds
        .values()
        .any(|round| !round.lan_attempted && now < round.lan_until)
    {
        return;
    }
    let local_networks = local_interface_networks("");
    let candidates = node
        .configured_peer_addresses
        .iter()
        .cloned()
        .chain(discovered.redial_candidates_at(now))
        .collect::<Vec<_>>();
    for (peer, round) in &mut syncs.capabilities.rounds {
        if round.lan_attempted
            || now >= round.lan_until
            || now >= round.deadline
            || !forwarder.authorizes_control_capabilities(*peer)
            || (syncs.member_recovery_owned_by_runner
                && forwarder.is_configured_transport_peer(*peer))
            || node.swarm.is_connected(peer)
        {
            continue;
        }
        round.lan_attempted = true;
        start_peer_lan_first_recovery(discovered, *peer, now, "dirty_control_delivery");
        let addresses = candidates
            .iter()
            .filter(|(candidate, address)| {
                candidate == peer
                    && recovery_address_allowed_during_lan_first(
                        *peer,
                        address,
                        &node.configured_peer_addresses,
                        &local_networks,
                    )
            })
            .map(|(_, address)| address.clone())
            .collect::<Vec<_>>();
        if !addresses.is_empty() {
            let _ = dial_known_peer_addresses(
                &mut node.swarm,
                epochs,
                *peer,
                addresses,
                PeerCondition::DisconnectedAndNotDialing,
            );
        }
    }
}

#[cfg(test)]
mod tests;
