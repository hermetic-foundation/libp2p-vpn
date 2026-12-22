use crate::time::{Instant, SystemTime, UNIX_EPOCH};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

#[cfg(not(target_arch = "wasm32"))]
use crate::runtime::p2p::Behaviour;
#[cfg(not(target_arch = "wasm32"))]
use crate::runtime::packet::PacketResponse;
use libp2p::PeerId as Libp2pPeerId;
#[cfg(not(target_arch = "wasm32"))]
use libp2p::{Swarm, request_response};
use rand_core::{OsRng, RngCore as _};

use crate::{
    PeerId, Sequence, SessionId,
    config::{Config, ConfigError, RouteConfig},
    hostname::{
        HostnameRecordError, HostnameRecordMergeStats, MAX_HOSTNAME_RECORD_INTEGER,
        MAX_HOSTNAME_RECORDS, SignedHostnameRecord, effective_hostname_records,
        issue_hostname_record_at, merge_hostname_records,
    },
    identity::NodeIdentity,
    membership::{
        EffectiveMembership, MAX_MEMBERSHIP_RECORDS, MembershipAuditMember, MembershipRecordError,
        MembershipRecordMergeStats, MembershipState, SignedMembershipRecord,
        checkpoint::{
            CheckpointBoundary, CheckpointError, CooperativeMembershipState, MembershipSyncState,
            NetworkAnchor, SnapshotRank,
        },
        effective_membership_at, membership_audit_at, membership_trust_anchors,
        merge_membership_records_at, overlay_membership_trust_path_at,
    },
    queue::{EnqueueError, Packet, PeerQueues},
    route::{IpCidr, Route, RouteError, RouteTable},
    runtime::{
        control::{
            ControlCapabilities, ControlRejectionReason, ControlRoute,
            MAX_CONTROL_MEMBERSHIP_RECORDS,
        },
        lifecycle::activity::{ApplicationDemand, DemandSnapshot, DemandVersion},
        packet::AuthorizedPeers,
    },
    wire::{Frame, FrameError, PayloadType},
};

#[cfg(test)]
#[path = "forward/demand_tests.rs"]
mod demand_tests;

#[derive(Debug)]
pub struct Forwarder {
    local_peer: PeerId,
    config: Config,
    member_records: Vec<SignedMembershipRecord>,
    hostname_records: Vec<SignedHostnameRecord>,
    authorization: ForwardingAuthorization,
    effective_membership: EffectiveMembership,
    checkpoint: Option<CheckpointProjection>,
    membership_refresh_window: MembershipRefreshWindow,
    membership_revision: u64,
    authorization_revision: u64,
    commit_generation: u64,
    membership_effective_refresh_pending: bool,
    replay_windows: HashMap<(PeerId, SessionId), ReplayWindow>,
    replay_session_ttl: Duration,
    max_replay_windows: usize,
    session_id: SessionId,
    next_sequence: Sequence,
    mtu: usize,
    application_demand: ApplicationDemand,
}

#[derive(Debug)]
pub struct ForwarderUpdate {
    config: Config,
    member_records: Vec<SignedMembershipRecord>,
    authorization: ForwardingAuthorization,
    effective_membership: EffectiveMembership,
    checkpoint: Option<CheckpointProjection>,
    base_membership_revision: u64,
    base_authorization_revision: u64,
    base_commit_generation: u64,
    source_network_name: String,
    membership_refresh_window: MembershipRefreshWindow,
    mtu: usize,
}

// The ledger is immutable between commits. Time can only change its projection at
// an issue/expiry boundary; earlier observations must be evaluated again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MembershipRefreshWindow {
    evaluated_at: u64,
    next_transition: Option<u64>,
}

// Public, already authenticated projection data only; never retain the capability
// or a second membership history. The runner owns the authoritative core state.
#[derive(Clone, Debug, Eq, PartialEq)]
struct CheckpointProjection {
    anchor: NetworkAnchor,
    boundary: CheckpointBoundary,
    rank: SnapshotRank,
    sync_state: MembershipSyncState,
    members: EffectiveMembership,
    incarnations: HashMap<PeerId, [u8; 32]>,
    expiries: HashMap<PeerId, u64>,
    audit: Vec<MembershipAuditMember>,
}

impl CheckpointProjection {
    fn from_state(
        state: &CooperativeMembershipState,
        expected_local: PeerId,
        expected_anchor: &NetworkAnchor,
    ) -> Result<Self, ForwardError> {
        let actual_local = PeerId::from_libp2p(state.local_peer().parse()?);
        if expected_local != actual_local {
            return Err(ForwardError::LocalPeerChanged {
                expected: expected_local,
                actual: actual_local,
            });
        }
        let snapshot = &state.snapshot().payload;
        if &snapshot.anchor != expected_anchor {
            return Err(ForwardError::Checkpoint(CheckpointError::WrongAnchor));
        }
        let mut incarnations = HashMap::new();
        let mut expiries = HashMap::new();
        let mut audit = Vec::new();
        for member in &snapshot.members {
            let transport_peer = member.subject.peer_id.parse::<Libp2pPeerId>()?;
            let peer = PeerId::from_libp2p(transport_peer);
            incarnations.insert(peer, member.incarnation);
            if let Some(expiry) = member.expires_at_unix_seconds {
                expiries.insert(peer, expiry);
            }
            audit.push(MembershipAuditMember {
                peer,
                transport_peer,
                state: MembershipState::Active,
                effective_inviter_peer: None,
                original_inviter_peer: None,
                admitted_at_unix_seconds: None,
                original_admitted_at_unix_seconds: None,
                state_changed_at_unix_seconds: 0,
                hostname: state
                    .hostname_claims()
                    .iter()
                    .find(|claim| {
                        claim.payload.subject == member.subject
                            && claim.payload.incarnation == member.incarnation
                    })
                    .map(|claim| claim.payload.hostname.clone()),
            });
        }
        Ok(Self {
            anchor: snapshot.anchor.clone(),
            boundary: snapshot.boundary()?,
            rank: snapshot.rank()?,
            sync_state: state.sync_state(),
            members: state.effective_membership_at(0)?,
            incarnations,
            expiries,
            audit,
        })
    }

    fn active_at(&self, peer: PeerId, now: u64) -> bool {
        self.incarnations.contains_key(&peer)
            && self.expiries.get(&peer).is_none_or(|expiry| now < *expiry)
    }

    fn membership_at(&self, local_peer: PeerId, now: u64) -> EffectiveMembership {
        let mut members = self.members.clone();
        let local_active = self.sync_state == MembershipSyncState::Participating
            && self.active_at(local_peer, now);
        members.retain_members(|member| local_active && self.active_at(member.peer, now));
        members
    }

    fn audit_at(&self, now: u64) -> Vec<MembershipAuditMember> {
        self.audit
            .iter()
            .filter(|member| self.active_at(member.peer, now))
            .cloned()
            .collect()
    }

    fn refresh_window(&self, now: u64) -> MembershipRefreshWindow {
        MembershipRefreshWindow {
            evaluated_at: now,
            next_transition: self
                .expiries
                .values()
                .copied()
                .filter(|expiry| *expiry > now)
                .min(),
        }
    }

    fn sanitize_config(&self, config: &mut Config, now: u64) -> Result<(), ForwardError> {
        config.network.member_records.clear();
        let local_peer = config.local_peer_id()?;
        let membership = self.membership_at(local_peer, now);
        let grants = |peer| {
            membership
                .overlay_members()
                .find(|member| member.peer == peer)
                .map_or_else(Vec::new, |member| member.route_grants.clone())
        };
        let retain_alias = |alias: &mut Option<String>,
                            routes: &[crate::config::RouteConfig]|
         -> Result<(), ForwardError> {
            if let Some(ip) = alias.as_deref() {
                let prefix = crate::config::vpn_ip_host_route(ip)?;
                if !routes.iter().any(|route| {
                    route.metric == 0 && route.prefix().is_ok_and(|grant| grant == prefix)
                }) {
                    *alias = None;
                }
            }
            Ok(())
        };
        // Restore local aliases from signed host grants; static routes cannot supplement authority.
        config.network.routes = grants(local_peer);
        retain_alias(&mut config.network.vpn_ip, &config.network.routes)?;
        let mut peers = Vec::new();
        for mut peer in std::mem::take(&mut config.peers) {
            if self.active_at(peer.peer_id()?, now) {
                peer.routes = grants(peer.peer_id()?);
                retain_alias(&mut peer.vpn_ip, &peer.routes)?;
                peers.push(peer);
            }
        }
        config.peers = peers;
        Ok(())
    }
}

impl MembershipRefreshWindow {
    fn from_records(records: &[SignedMembershipRecord], evaluated_at: u64) -> Self {
        let next_transition = records
            .iter()
            .flat_map(|record| {
                [
                    Some(record.payload.issued_at_unix_seconds),
                    record.payload.expires_at_unix_seconds,
                ]
            })
            .flatten()
            .filter(|time| *time > evaluated_at)
            .min();
        Self {
            evaluated_at,
            next_transition,
        }
    }

    fn contains(self, now: u64) -> bool {
        now >= self.evaluated_at && self.next_transition.is_none_or(|next| now < next)
    }
}

impl ForwarderUpdate {
    pub fn member_records(&self) -> &[SignedMembershipRecord] {
        &self.member_records
    }

    pub(crate) fn config(&self) -> &Config {
        &self.config
    }

    pub(crate) fn configured_transport_peers(&self) -> impl Iterator<Item = Libp2pPeerId> + '_ {
        self.authorization.peers.values().copied()
    }

    pub(crate) fn authorized_routes(&self) -> &[Route] {
        self.authorization.routes.routes()
    }
}

// Replace derived forwarding authority together; retained history is not admission state.
#[derive(Debug, PartialEq, Eq)]
struct ForwardingAuthorization {
    routes: RouteTable,
    peers: HashMap<PeerId, Libp2pPeerId>,
    authorized_peers: AuthorizedPeers,
}

impl ForwardingAuthorization {
    fn from_records(
        config: &Config,
        records: &[SignedMembershipRecord],
        now_unix_seconds: u64,
    ) -> Result<(Self, EffectiveMembership), ConfigError> {
        let membership = effective_membership_at(records, &config.network.name, now_unix_seconds)?;
        let routes = config.compile_routes_with_membership(&membership)?;
        let peers = transport_peers_from_membership(config, &membership)?;
        let authorized_peers = authorized_peers_from_transport_peers(&peers);
        Ok((
            Self {
                routes,
                peers,
                authorized_peers,
            },
            membership,
        ))
    }

    fn from_checkpoint(
        config: &Config,
        membership: &EffectiveMembership,
    ) -> Result<Self, ConfigError> {
        let routes = if membership.authorizes_configured_peer(config.local_peer_id()?) {
            config.compile_routes_with_membership(membership)?
        } else {
            RouteTable::new()
        };
        let peers = transport_peers_from_membership(config, membership)?;
        let authorized_peers = authorized_peers_from_transport_peers(&peers);
        Ok(Self {
            routes,
            peers,
            authorized_peers,
        })
    }
}

const REPLAY_WINDOW_BITS: u64 = 64;
const DEFAULT_REPLAY_SESSION_TTL: Duration = Duration::from_mins(15);
const MAX_REPLAY_WINDOWS: usize = 4096;
pub const MAX_RETAINED_MEMBERSHIP_RECORDS: usize = MAX_MEMBERSHIP_RECORDS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReplayWindow {
    highest: Option<Sequence>,
    seen: u64,
    updated_at: Instant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplayAcceptError {
    Duplicate,
    TooOld,
}

impl ReplayWindow {
    fn new(now: Instant) -> Self {
        Self {
            highest: None,
            seen: 0,
            updated_at: now,
        }
    }

    fn accept(&mut self, sequence: Sequence, now: Instant) -> Result<(), ReplayAcceptError> {
        let Some(highest) = self.highest else {
            self.highest = Some(sequence);
            self.seen = 1;
            self.updated_at = now;
            return Ok(());
        };

        if sequence > highest {
            let shift = sequence - highest;
            self.seen = if shift >= REPLAY_WINDOW_BITS {
                1
            } else {
                (self.seen << shift) | 1
            };
            self.highest = Some(sequence);
            self.updated_at = now;
            return Ok(());
        }

        let offset = highest - sequence;
        if offset >= REPLAY_WINDOW_BITS {
            return Err(ReplayAcceptError::TooOld);
        }
        let bit = 1_u64 << offset;
        if self.seen & bit != 0 {
            return Err(ReplayAcceptError::Duplicate);
        }

        self.seen |= bit;
        self.updated_at = now;
        Ok(())
    }

    fn is_expired(self, now: Instant, ttl: Duration) -> bool {
        now.saturating_duration_since(self.updated_at) > ttl
    }
}

impl Forwarder {
    pub fn from_config(config: &Config) -> Result<Self, ForwardError> {
        Self::from_authority(config.clone(), None, current_unix_seconds_lossy())
    }

    /// Restart with a verified checkpoint without first opening static/ledger
    /// authority. Expected scope must come from protected, pinned credentials.
    pub fn from_checkpoint_config(
        config: &Config,
        state: &CooperativeMembershipState,
        expected_anchor: &NetworkAnchor,
        now_unix_seconds: u64,
    ) -> Result<Self, ForwardError> {
        let checkpoint =
            CheckpointProjection::from_state(state, config.local_peer_id()?, expected_anchor)?;
        Self::from_authority(config.clone(), Some(checkpoint), now_unix_seconds)
    }

    fn from_authority(
        mut config: Config,
        checkpoint: Option<CheckpointProjection>,
        now_unix_seconds: u64,
    ) -> Result<Self, ForwardError> {
        let local_peer = config.local_peer_id()?;
        let (member_records, authorization, effective_membership, membership_refresh_window) =
            if let Some(checkpoint) = &checkpoint {
                checkpoint.sanitize_config(&mut config, now_unix_seconds)?;
                let membership = checkpoint.membership_at(local_peer, now_unix_seconds);
                let authorization = ForwardingAuthorization::from_checkpoint(&config, &membership)?;
                (
                    Vec::new(),
                    authorization,
                    membership,
                    checkpoint.refresh_window(now_unix_seconds),
                )
            } else {
                let records = config.network.member_records.clone();
                let (authorization, membership) =
                    ForwardingAuthorization::from_records(&config, &records, now_unix_seconds)?;
                let refresh = MembershipRefreshWindow::from_records(&records, now_unix_seconds);
                (records, authorization, membership, refresh)
            };

        let mtu = usize::from(config.effective_packet_mtu());
        let application_demand =
            ApplicationDemand::new(authorization.peers.keys().copied(), Instant::now());
        Ok(Self {
            local_peer,
            config,
            membership_refresh_window,
            member_records,
            hostname_records: Vec::new(),
            authorization,
            effective_membership,
            checkpoint,
            membership_revision: 0,
            authorization_revision: 0,
            commit_generation: 0,
            membership_effective_refresh_pending: false,
            replay_windows: HashMap::new(),
            replay_session_ttl: DEFAULT_REPLAY_SESSION_TTL,
            max_replay_windows: MAX_REPLAY_WINDOWS,
            session_id: fresh_session_id(),
            next_sequence: 0,
            mtu,
            application_demand,
        })
    }

    #[must_use]
    pub const fn mtu(&self) -> usize {
        self.mtu
    }

    pub(crate) fn application_demand(&self, peer: PeerId) -> Option<DemandSnapshot> {
        self.application_demand.snapshot(peer)
    }

    pub(crate) fn record_application_demand(&self, peer: PeerId, now: Instant) -> bool {
        self.application_demand.record(peer, now)
    }

    pub(crate) fn grant_data_path_quiet(&self, peer: PeerId, version: DemandVersion) -> bool {
        self.application_demand.grant_quiet(peer, version)
    }

    pub(crate) fn revoke_data_path_quiet(&self, peer: PeerId) {
        self.application_demand.revoke_quiet(peer);
    }

    pub(crate) fn data_path_is_dormant(&self, peer: PeerId) -> bool {
        self.application_demand.is_quiet(peer)
    }

    pub(crate) fn pause_data_path_maintenance(&self, peer: PeerId, version: DemandVersion) -> bool {
        self.application_demand.pause_maintenance(peer, version)
    }

    pub(crate) fn resume_data_path_maintenance(&self, peer: PeerId) {
        self.application_demand.resume_maintenance(peer);
    }

    pub(crate) fn data_path_maintenance_is_paused(&self, peer: PeerId) -> bool {
        self.application_demand.maintenance_is_paused(peer)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn send_tun_packet(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        packet: Vec<u8>,
    ) -> Result<request_response::OutboundRequestId, ForwardError> {
        let packet = self.prepare_tun_packet(packet)?;
        self.send_queued_packet(swarm, &packet)
    }

    pub fn enqueue_tun_packet(
        &mut self,
        queues: &mut PeerQueues,
        packet: Vec<u8>,
    ) -> Result<(), ForwardError> {
        self.enqueue_tun_packet_with_recovery(queues, packet, |_, _| false)
            .map(|_| ())
    }

    pub(crate) fn enqueue_tun_packet_with_recovery(
        &mut self,
        queues: &mut PeerQueues,
        packet: Vec<u8>,
        retain_first: impl FnOnce(&Self, Libp2pPeerId) -> bool,
    ) -> Result<PeerId, ForwardError> {
        let mut packet = self.prepare_tun_packet(packet)?;
        if !queues.peer_has_fresh_packet(packet.peer(), packet.enqueued_at())
            && self
                .transport_peer_for_overlay(packet.peer())
                .is_some_and(|peer| retain_first(self, peer))
        {
            packet.retain_for_first_wake();
        }
        let peer = packet.peer();
        queues.enqueue(packet)?;
        Ok(peer)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn send_queued_packet(
        &self,
        swarm: &mut Swarm<Behaviour>,
        packet: &Packet,
    ) -> Result<request_response::OutboundRequestId, ForwardError> {
        self.send_queued_packet_with_mtu(swarm, packet, self.mtu_u16())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn send_queued_packet_with_mtu(
        &self,
        swarm: &mut Swarm<Behaviour>,
        packet: &Packet,
        peer_mtu: u16,
    ) -> Result<request_response::OutboundRequestId, ForwardError> {
        let peer = self
            .authorization
            .peers
            .get(&packet.peer())
            .ok_or(ForwardError::NoTransportPeer(packet.peer()))?;
        let frame = self.queued_packet_frame_with_mtu(packet, peer_mtu)?;

        Ok(swarm.behaviour_mut().packet.send_request(peer, frame))
    }

    pub fn queued_packet_frame_with_mtu(
        &self,
        packet: &Packet,
        peer_mtu: u16,
    ) -> Result<Frame, ForwardError> {
        if !self.authorization.peers.contains_key(&packet.peer()) {
            return Err(ForwardError::NoTransportPeer(packet.peer()));
        }
        let max = self.mtu.min(usize::from(peer_mtu));
        if packet.payload().len() > max {
            return Err(ForwardError::PacketTooLarge {
                actual: packet.payload().len(),
                max,
            });
        }

        // Queue admission can precede membership or route changes.
        self.authorize_local_source(packet_source(packet.payload())?)?;
        let destination = packet_destination(packet.payload())?;
        let route = self
            .authorization
            .routes
            .resolve(destination)
            .ok_or(ForwardError::NoRoute(destination))?;
        if route.owner != packet.peer() {
            return Err(ForwardError::NoRoute(destination));
        }
        self.packet_frame(packet)
    }

    #[must_use]
    pub fn is_configured_transport_peer(&self, peer: Libp2pPeerId) -> bool {
        self.authorization
            .peers
            .values()
            .any(|configured| *configured == peer)
    }

    pub fn authorizes_membership_sync(&self, peer: Libp2pPeerId) -> bool {
        // Active remote members can retrieve membership records even when local
        // membership is inactive. This exception does not authorize packets.
        self.is_configured_transport_peer(peer)
            || self
                .effective_membership
                .overlay_members()
                .any(|member| member.transport_peer == peer)
    }

    pub fn configured_overlay_peers(&self) -> impl Iterator<Item = PeerId> + '_ {
        self.authorization.peers.keys().copied()
    }

    pub fn configured_transport_peers(&self) -> impl Iterator<Item = Libp2pPeerId> + '_ {
        self.authorization.peers.values().copied()
    }

    /// Checkpoint catch-up may contact verified roster members while packet
    /// forwarding is gated. This view never grants packet or legacy-sync rights.
    pub(crate) fn authorizes_control_capabilities(&self, peer: Libp2pPeerId) -> bool {
        self.checkpoint.as_ref().map_or_else(
            || self.is_configured_transport_peer(peer),
            |checkpoint| {
                let peer = PeerId::from_libp2p(peer);
                peer != self.local_peer && checkpoint.active_at(peer, current_unix_seconds_lossy())
            },
        )
    }

    pub(crate) fn control_capability_peers(&self) -> impl Iterator<Item = Libp2pPeerId> + '_ {
        let now = current_unix_seconds_lossy();
        self.checkpoint
            .iter()
            .flat_map(move |checkpoint| {
                checkpoint
                    .audit
                    .iter()
                    .filter(move |member| {
                        member.peer != self.local_peer && checkpoint.active_at(member.peer, now)
                    })
                    .map(|member| member.transport_peer)
            })
            .chain(
                self.configured_transport_peers()
                    .filter(|_| self.checkpoint.is_none()),
            )
    }

    pub fn merge_membership_records(
        &mut self,
        records: &[SignedMembershipRecord],
        now_unix_seconds: u64,
    ) -> Result<MembershipRecordMergeStats, ForwardError> {
        if self.checkpoint.is_some() {
            if !records.is_empty() {
                return Err(ForwardError::LegacyAuthorityDisabled);
            }
            self.refresh_checkpoint_projection(now_unix_seconds)?;
            return Ok(MembershipRecordMergeStats::default());
        }
        // Exact retained records are already validated; time-dependent authority must still refresh.
        if self.membership_refresh_window.contains(now_unix_seconds)
            && records
                .iter()
                .all(|record| self.member_records.contains(record))
        {
            return Ok(MembershipRecordMergeStats {
                ignored_stale_or_equal: records.len(),
                ..MembershipRecordMergeStats::default()
            });
        }
        let trusted_issuers = self.live_membership_trust_anchors()?;
        self.merge_membership_records_with_trusted_issuers(
            records,
            now_unix_seconds,
            &trusted_issuers,
        )
    }

    fn live_membership_trust_anchors(
        &self,
    ) -> Result<crate::membership::TrustedMembershipIssuers, ForwardError> {
        let mut trusted_issuers =
            membership_trust_anchors(&self.member_records, &self.config.network.name)?;
        let has_explicit_root_record = self
            .member_records
            .iter()
            .any(|record| record.payload.issuer_peer == record.payload.member_peer);
        if trusted_issuers.is_empty() && !has_explicit_root_record {
            trusted_issuers.insert(self.config.local_peer()?);
        }
        Ok(trusted_issuers)
    }

    pub fn prepare_legacy_membership_merge(
        &self,
        records: &[SignedMembershipRecord],
        now_unix_seconds: u64,
    ) -> Result<(ForwarderUpdate, MembershipRecordMergeStats), ForwardError> {
        if self.checkpoint.is_some() {
            return Err(ForwardError::LegacyAuthorityDisabled);
        }
        let mut member_records = self.member_records.clone();
        let stats = merge_membership_records_at(
            &mut member_records,
            records,
            &self.config.network.name,
            now_unix_seconds,
            &self.live_membership_trust_anchors()?,
            MAX_RETAINED_MEMBERSHIP_RECORDS,
        )?;
        let (authorization, effective_membership) =
            ForwardingAuthorization::from_records(&self.config, &member_records, now_unix_seconds)?;
        Ok((
            ForwarderUpdate {
                config: self.config.clone(),
                membership_refresh_window: MembershipRefreshWindow::from_records(
                    &member_records,
                    now_unix_seconds,
                ),
                member_records,
                authorization,
                effective_membership,
                checkpoint: None,
                base_membership_revision: self.membership_revision,
                base_authorization_revision: self.authorization_revision,
                base_commit_generation: self.commit_generation,
                source_network_name: self.config.network.name.clone(),
                mtu: self.mtu,
            },
            stats,
        ))
    }

    pub(crate) fn commit_pairing_membership_merge(&mut self, update: ForwarderUpdate) {
        if self.checkpoint.is_some() {
            return;
        }
        let refresh_pending =
            self.membership_effective_refresh_pending || self.authorization != update.authorization;
        self.commit_reconfigure(update);
        self.membership_effective_refresh_pending = refresh_pending;
    }

    pub(crate) fn restore_persisted_membership_records(
        &mut self,
        records: &[SignedMembershipRecord],
        now_unix_seconds: u64,
    ) -> Result<MembershipRecordMergeStats, ForwardError> {
        if self.checkpoint.is_some() {
            return Err(ForwardError::LegacyAuthorityDisabled);
        }
        let mut anchor_records = self.member_records.clone();
        anchor_records.extend(
            records
                .iter()
                .filter(|record| record.payload.issuer_peer == record.payload.member_peer)
                .cloned(),
        );
        let mut trusted_issuers =
            membership_trust_anchors(&anchor_records, &self.config.network.name)?;
        if trusted_issuers.is_empty() {
            trusted_issuers.insert(self.config.local_peer()?);
        }
        self.merge_membership_records_with_trusted_issuers(
            records,
            now_unix_seconds,
            &trusted_issuers,
        )
    }

    fn merge_membership_records_with_trusted_issuers(
        &mut self,
        records: &[SignedMembershipRecord],
        now_unix_seconds: u64,
        trusted_issuers: &crate::membership::TrustedMembershipIssuers,
    ) -> Result<MembershipRecordMergeStats, ForwardError> {
        if self.checkpoint.is_some() {
            return Err(ForwardError::LegacyAuthorityDisabled);
        }
        let mut member_records = self.member_records.clone();
        let stats = merge_membership_records_at(
            &mut member_records,
            records,
            &self.config.network.name,
            now_unix_seconds,
            trusted_issuers,
            MAX_RETAINED_MEMBERSHIP_RECORDS,
        )?;
        let (authorization, effective_membership) =
            ForwardingAuthorization::from_records(&self.config, &member_records, now_unix_seconds)?;
        let records_changed = member_records != self.member_records;
        let effective_changed = authorization != self.authorization;
        if records_changed || effective_changed || effective_membership != self.effective_membership
        {
            self.membership_revision = self.membership_revision.wrapping_add(1);
        }
        if effective_changed {
            self.authorization_revision = self.authorization_revision.wrapping_add(1);
            for peer in authorization.peers.keys() {
                self.application_demand.revoke_quiet(*peer);
            }
            self.application_demand
                .retain(|peer| authorization.peers.contains_key(&peer));
            self.application_demand
                .admit(authorization.peers.keys().copied());
        }
        self.membership_effective_refresh_pending |= effective_changed;
        self.authorization = authorization;
        self.effective_membership = effective_membership;
        self.membership_refresh_window =
            MembershipRefreshWindow::from_records(&member_records, now_unix_seconds);
        self.member_records = member_records;
        Ok(stats)
    }

    pub fn merge_hostname_records(
        &mut self,
        records: &[SignedHostnameRecord],
    ) -> Result<HostnameRecordMergeStats, ForwardError> {
        if self.checkpoint.is_some() {
            return Err(ForwardError::LegacyAuthorityDisabled);
        }
        let stats = merge_hostname_records(
            &mut self.hostname_records,
            records,
            &self.config.network.name,
            MAX_HOSTNAME_RECORDS,
        )?;
        if stats.accepted > 0 {
            self.membership_revision = self.membership_revision.wrapping_add(1);
        }
        Ok(stats)
    }

    pub fn reconcile_local_hostname_record(
        &mut self,
        identity: &NodeIdentity,
        now_unix_seconds: u64,
    ) -> Result<bool, ForwardError> {
        if self.checkpoint.is_some() {
            return Err(ForwardError::LegacyAuthorityDisabled);
        }
        let local_peer = PeerId::from_libp2p(identity.peer_id.parse()?);
        if local_peer != self.local_peer {
            return Err(ForwardError::LocalPeerChanged {
                expected: self.local_peer,
                actual: local_peer,
            });
        }
        let Some(hostname) = self.config.network.dns.hostname.as_deref() else {
            return Ok(false);
        };
        let current = self
            .hostname_records
            .iter()
            .find(|record| record.payload.peer == identity.peer_id);
        if current.is_some_and(|record| record.payload.hostname == hostname) {
            return Ok(false);
        }
        let sequence = current
            .map_or(0, |record| record.payload.sequence)
            .checked_add(1)
            .filter(|sequence| *sequence <= MAX_HOSTNAME_RECORD_INTEGER)
            .ok_or(ForwardError::HostnameSequenceExhausted)?;
        let record = issue_hostname_record_at(
            identity,
            &self.config.network.name,
            hostname,
            sequence,
            now_unix_seconds,
        )?;
        Ok(self.merge_hostname_records(&[record])?.accepted == 1)
    }

    pub fn prepare_reconfigure(
        &self,
        config: Config,
        now_unix_seconds: u64,
    ) -> Result<ForwarderUpdate, ForwardError> {
        let local_peer = config.local_peer_id()?;
        if local_peer != self.local_peer {
            return Err(ForwardError::LocalPeerChanged {
                expected: self.local_peer,
                actual: local_peer,
            });
        }

        if let Some(checkpoint) = &self.checkpoint {
            return self.prepare_checkpoint_projection(
                config,
                checkpoint.clone(),
                now_unix_seconds,
            );
        }

        let member_records = config.network.member_records.clone();
        let (authorization, effective_membership) =
            ForwardingAuthorization::from_records(&config, &member_records, now_unix_seconds)?;
        let mtu = usize::from(config.effective_packet_mtu());

        Ok(ForwarderUpdate {
            config,
            membership_refresh_window: MembershipRefreshWindow::from_records(
                &member_records,
                now_unix_seconds,
            ),
            member_records,
            authorization,
            effective_membership,
            checkpoint: None,
            base_membership_revision: self.membership_revision,
            base_authorization_revision: self.authorization_revision,
            base_commit_generation: self.commit_generation,
            source_network_name: self.config.network.name.clone(),
            mtu,
        })
    }

    pub fn commit_reconfigure(&mut self, update: ForwarderUpdate) {
        // Compatibility wrapper for legacy callers. Checkpoint integration must
        // use the fallible method to observe stale transaction failures.
        let _ = self.try_commit_reconfigure(update);
    }

    pub fn try_commit_reconfigure(&mut self, update: ForwarderUpdate) -> Result<(), ForwardError> {
        if self.checkpoint.is_some() && update.checkpoint.is_none() {
            return Err(ForwardError::LegacyAuthorityDisabled);
        }
        if self.checkpoint.is_some() || update.checkpoint.is_some() {
            let actual_local = update.config.local_peer_id()?;
            if actual_local != self.local_peer {
                return Err(ForwardError::LocalPeerChanged {
                    expected: self.local_peer,
                    actual: actual_local,
                });
            }
            if update.source_network_name != self.config.network.name {
                return Err(ForwardError::Checkpoint(CheckpointError::WrongAnchor));
            }
            if let (Some(old), Some(new)) = (&self.checkpoint, &update.checkpoint)
                && old.anchor != new.anchor
            {
                return Err(ForwardError::Checkpoint(CheckpointError::WrongAnchor));
            }
        }
        if (self.checkpoint.is_some() || update.checkpoint.is_some())
            && (update.base_membership_revision != self.membership_revision
                || update.base_authorization_revision != self.authorization_revision
                || update.base_commit_generation != self.commit_generation)
        {
            return Err(ForwardError::StalePreparedUpdate);
        }
        let incarnations_changed = self
            .checkpoint
            .as_ref()
            .zip(update.checkpoint.as_ref())
            .is_some_and(|(old, new)| old.incarnations != new.incarnations);
        let authority_changed = self.authorization != update.authorization || incarnations_changed;
        if authority_changed || self.config.network.name != update.config.network.name {
            // Authorization revision retains its routing meaning; scope changes
            // still revoke transport quiet permission independently.
            for peer in update.authorization.peers.keys() {
                self.application_demand.revoke_quiet(*peer);
            }
        }
        if authority_changed {
            self.authorization_revision = self.authorization_revision.wrapping_add(1);
        }
        if self.member_records != update.member_records
            || self.effective_membership != update.effective_membership
            || self.checkpoint != update.checkpoint
        {
            self.membership_revision = self.membership_revision.wrapping_add(1);
        }
        if let Some(checkpoint) = &update.checkpoint {
            let now = update.membership_refresh_window.evaluated_at;
            let local_active = checkpoint.sync_state != MembershipSyncState::Excluded
                && checkpoint.active_at(self.local_peer, now);
            self.replay_windows.retain(|(peer, _), _| {
                local_active
                    && checkpoint.active_at(*peer, now)
                    && self.checkpoint.as_ref().is_none_or(|old| {
                        old.incarnations.get(peer) == checkpoint.incarnations.get(peer)
                    })
            });
            self.hostname_records.clear();
        }
        self.application_demand.retain(|peer| {
            update.authorization.peers.contains_key(&peer)
                && self
                    .checkpoint
                    .as_ref()
                    .zip(update.checkpoint.as_ref())
                    .is_none_or(|(old, new)| {
                        old.incarnations.get(&peer) == new.incarnations.get(&peer)
                    })
        });
        self.application_demand
            .admit(update.authorization.peers.keys().copied());
        self.config = update.config;
        self.member_records = update.member_records;
        self.authorization = update.authorization;
        self.effective_membership = update.effective_membership;
        self.checkpoint = update.checkpoint;
        self.membership_refresh_window = update.membership_refresh_window;
        self.membership_effective_refresh_pending = false;
        self.mtu = update.mtu;
        self.commit_generation = self.commit_generation.wrapping_add(1);
        Ok(())
    }

    pub fn prepare_checkpoint_update(
        &self,
        state: &CooperativeMembershipState,
        expected_anchor: &NetworkAnchor,
        now_unix_seconds: u64,
    ) -> Result<ForwarderUpdate, ForwardError> {
        self.prepare_checkpoint_reconfigure(
            self.config.clone(),
            state,
            expected_anchor,
            now_unix_seconds,
        )
    }

    pub fn prepare_checkpoint_reconfigure(
        &self,
        config: Config,
        state: &CooperativeMembershipState,
        expected_anchor: &NetworkAnchor,
        now_unix_seconds: u64,
    ) -> Result<ForwarderUpdate, ForwardError> {
        let checkpoint = CheckpointProjection::from_state(state, self.local_peer, expected_anchor)?;
        if let Some(old) = &self.checkpoint {
            if checkpoint.anchor != old.anchor {
                return Err(ForwardError::Checkpoint(CheckpointError::WrongAnchor));
            }
            if checkpoint.rank < old.rank {
                return Err(ForwardError::Checkpoint(CheckpointError::StaleSnapshot));
            }
        }
        self.prepare_checkpoint_projection(config, checkpoint, now_unix_seconds)
    }

    fn prepare_checkpoint_projection(
        &self,
        mut config: Config,
        checkpoint: CheckpointProjection,
        now: u64,
    ) -> Result<ForwarderUpdate, ForwardError> {
        let local_peer = config.local_peer_id()?;
        if local_peer != self.local_peer {
            return Err(ForwardError::LocalPeerChanged {
                expected: self.local_peer,
                actual: local_peer,
            });
        }
        checkpoint.sanitize_config(&mut config, now)?;
        let effective_membership = checkpoint.membership_at(self.local_peer, now);
        let authorization =
            ForwardingAuthorization::from_checkpoint(&config, &effective_membership)?;
        Ok(ForwarderUpdate {
            mtu: usize::from(config.effective_packet_mtu()),
            config,
            member_records: Vec::new(),
            effective_membership,
            authorization,
            membership_refresh_window: checkpoint.refresh_window(now),
            checkpoint: Some(checkpoint),
            base_membership_revision: self.membership_revision,
            base_authorization_revision: self.authorization_revision,
            base_commit_generation: self.commit_generation,
            source_network_name: self.config.network.name.clone(),
        })
    }

    pub fn commit_checkpoint_update(
        &mut self,
        update: ForwarderUpdate,
    ) -> Result<(), ForwardError> {
        if update.checkpoint.is_none() {
            return Err(ForwardError::LegacyAuthorityDisabled);
        }
        let incarnations_changed = self
            .checkpoint
            .as_ref()
            .zip(update.checkpoint.as_ref())
            .is_some_and(|(old, new)| old.incarnations != new.incarnations);
        let pending = self.membership_effective_refresh_pending
            || self.authorization != update.authorization
            || incarnations_changed;
        self.try_commit_reconfigure(update)?;
        self.membership_effective_refresh_pending = pending;
        Ok(())
    }

    #[must_use]
    pub fn checkpoint_sync_state(&self) -> Option<MembershipSyncState> {
        self.checkpoint.as_ref().map(|checkpoint| {
            if checkpoint.sync_state == MembershipSyncState::Participating
                && !checkpoint
                    .active_at(self.local_peer, self.membership_refresh_window.evaluated_at)
            {
                MembershipSyncState::Excluded
            } else {
                checkpoint.sync_state
            }
        })
    }

    pub(crate) fn checkpoint_anchor(&self) -> Option<&NetworkAnchor> {
        self.checkpoint
            .as_ref()
            .map(|checkpoint| &checkpoint.anchor)
    }

    pub(crate) fn checkpoint_membership_transition(&self) -> Option<u64> {
        self.checkpoint.as_ref()?;
        self.membership_refresh_window.next_transition
    }

    fn refresh_checkpoint_projection(&mut self, now: u64) -> Result<(), ForwardError> {
        if self.membership_refresh_window.contains(now) {
            return Ok(());
        }
        let checkpoint = self
            .checkpoint
            .as_ref()
            .expect("checkpoint refresh only")
            .clone();
        let update = self.prepare_checkpoint_projection(self.config.clone(), checkpoint, now)?;
        self.commit_checkpoint_update(update)
    }

    pub fn prune_membership_records(
        &mut self,
        now_unix_seconds: u64,
    ) -> Result<MembershipRecordMergeStats, ForwardError> {
        self.merge_membership_records(&[], now_unix_seconds)
    }

    pub(crate) fn refresh_membership_records(
        &mut self,
        now_unix_seconds: u64,
    ) -> Result<(MembershipRecordMergeStats, bool), ForwardError> {
        let stats = if self.membership_refresh_window.contains(now_unix_seconds) {
            MembershipRecordMergeStats::default()
        } else {
            self.prune_membership_records(now_unix_seconds)?
        };
        let effective_changed = self.take_membership_effective_refresh_pending();
        Ok((stats, effective_changed))
    }

    pub(crate) fn membership_audit(
        &self,
    ) -> Result<Vec<MembershipAuditMember>, MembershipRecordError> {
        if let Some(checkpoint) = &self.checkpoint {
            return Ok(checkpoint.audit_at(self.membership_refresh_window.evaluated_at));
        }
        membership_audit_at(
            &self.member_records,
            &self.config.network.name,
            self.membership_refresh_window.evaluated_at,
        )
    }

    pub(crate) fn take_membership_effective_refresh_pending(&mut self) -> bool {
        std::mem::take(&mut self.membership_effective_refresh_pending)
    }

    #[must_use]
    pub fn member_record_count(&self) -> usize {
        self.member_records.len()
    }

    #[must_use]
    pub const fn membership_revision(&self) -> u64 {
        self.membership_revision
    }

    pub(crate) const fn authorization_revision(&self) -> u64 {
        self.authorization_revision
    }

    pub(crate) fn authorized_routes(&self) -> &[Route] {
        self.authorization.routes.routes()
    }

    pub fn effective_membership(&self) -> &EffectiveMembership {
        &self.effective_membership
    }

    #[must_use]
    pub fn member_records(&self) -> &[SignedMembershipRecord] {
        &self.member_records
    }

    /// Include the local admission chain before opportunistic membership hints.
    pub fn advertised_member_records_at(&self, now: u64) -> Vec<SignedMembershipRecord> {
        let local_peer = self.config.local_peer().ok();
        let mut records = local_peer
            .as_deref()
            .and_then(|peer| {
                overlay_membership_trust_path_at(&self.member_records, peer, now)
                    .ok()
                    .flatten()
            })
            .unwrap_or_default();
        if let Some(peer) = local_peer.as_deref()
            && let Some(self_record) = self
                .member_records
                .iter()
                .filter(|record| {
                    record.payload.issuer_peer == peer && record.payload.member_peer == peer
                })
                .max_by_key(|record| {
                    (
                        record.payload.membership_epoch,
                        record.payload.sequence,
                        record.payload.issued_at_unix_seconds,
                        record.payload.revoked,
                        record.signature.as_str(),
                    )
                })
        {
            records.retain(|record| record != self_record);
            records.insert(0, self_record.clone());
        }
        records.truncate(MAX_CONTROL_MEMBERSHIP_RECORDS);
        for record in &self.member_records {
            if records.len() >= MAX_CONTROL_MEMBERSHIP_RECORDS {
                break;
            }
            if !records.contains(record) {
                records.push(record.clone());
            }
        }
        records
    }

    #[must_use]
    pub fn hostname_records(&self) -> &[SignedHostnameRecord] {
        &self.hostname_records
    }

    pub fn effective_hostname_records(&self) -> Result<HashMap<PeerId, String>, ForwardError> {
        if self.checkpoint.is_some() {
            return Ok(self
                .effective_membership
                .overlay_members()
                .filter_map(|member| {
                    member
                        .hostnames
                        .first()
                        .map(|hostname| (member.peer, hostname.clone()))
                })
                .collect());
        }
        Ok(effective_hostname_records(
            &self.hostname_records,
            &self.config.network.name,
        )?)
    }

    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    #[must_use]
    pub fn replay_window_count(&self) -> usize {
        self.replay_windows.len()
    }

    pub fn expire_replay_sessions(&mut self) -> usize {
        self.expire_replay_windows_at(Instant::now())
    }

    #[must_use]
    pub fn transport_peer_for_overlay(&self, peer: PeerId) -> Option<Libp2pPeerId> {
        self.authorization.peers.get(&peer).copied()
    }

    #[must_use]
    pub fn local_advertised_routes(&self) -> Vec<ControlRoute> {
        self.authorization
            .routes
            .routes_for(self.local_peer)
            .map(|route| ControlRoute::new(route.prefix.to_string(), route.metric))
            .collect()
    }

    pub fn local_advertised_route_prefixes(&self) -> impl Iterator<Item = IpCidr> + '_ {
        self.authorization
            .routes
            .routes_for(self.local_peer)
            .map(|route| route.prefix)
    }

    #[must_use]
    pub fn authorizes_advertised_routes(
        &self,
        peer: Libp2pPeerId,
        routes: &[ControlRoute],
    ) -> bool {
        let owner = PeerId::from_libp2p(peer);
        routes.iter().all(|route| {
            let Ok(prefix) = (RouteConfig {
                prefix: route.prefix.clone(),
                metric: route.metric,
            })
            .prefix() else {
                return false;
            };

            self.authorization.routes.authorizes_route(owner, prefix)
        })
    }

    fn packet_frame(&self, packet: &Packet) -> Result<Frame, ForwardError> {
        Ok(Frame::packet(
            packet.session_id().unwrap_or(self.session_id),
            packet.sequence(),
            packet.payload().to_vec(),
        )?)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn send_path_probe_with_mtu(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        peer_mtu: u16,
        payload: &[u8],
    ) -> Result<request_response::OutboundRequestId, ForwardError> {
        let transport_peer = self
            .authorization
            .peers
            .get(&peer)
            .copied()
            .ok_or(ForwardError::NoTransportPeer(peer))?;
        let frame = self.path_probe_frame_with_mtu(peer_mtu, payload)?;

        Ok(swarm
            .behaviour_mut()
            .packet
            .send_request(&transport_peer, frame))
    }

    pub fn path_probe_frame_with_mtu(
        &mut self,
        peer_mtu: u16,
        payload: &[u8],
    ) -> Result<Frame, ForwardError> {
        let max = self.mtu.min(usize::from(peer_mtu));
        if payload.len() > max {
            return Err(ForwardError::PacketTooLarge {
                actual: payload.len(),
                max,
            });
        }

        let (session_id, sequence) = self.take_outbound_sequence();
        let frame = Frame::path_probe(session_id, sequence, payload.to_vec())?;
        Ok(frame)
    }

    fn mtu_u16(&self) -> u16 {
        u16::try_from(self.mtu).unwrap_or(u16::MAX)
    }

    fn prepare_tun_packet(&mut self, packet: Vec<u8>) -> Result<Packet, ForwardError> {
        if packet.len() > self.mtu {
            return Err(ForwardError::PacketTooLarge {
                actual: packet.len(),
                max: self.mtu,
            });
        }

        let source = packet_source(&packet)?;
        self.authorize_local_source(source)?;

        let destination = packet_destination(&packet)?;
        let route = self
            .authorization
            .routes
            .resolve(destination)
            .ok_or(ForwardError::NoRoute(destination))?;
        if !self.authorization.peers.contains_key(&route.owner) {
            return Err(ForwardError::NoTransportPeer(route.owner));
        }
        let (session_id, sequence) = self.take_outbound_sequence();
        let first_wake = self.application_demand.is_quiet(route.owner);
        self.application_demand.record(route.owner, Instant::now());
        let mut packet = Packet::new_for_session(route.owner, session_id, sequence, packet);
        if first_wake {
            packet.retain_for_first_wake();
        }
        Ok(packet)
    }

    fn take_outbound_sequence(&mut self) -> (SessionId, Sequence) {
        let current = (self.session_id, self.next_sequence);
        // The frame epoch and sequence form the packet-plane AEAD nonce.
        if self.next_sequence == Sequence::MAX {
            self.session_id = self.session_id.wrapping_add(1).max(1);
            self.next_sequence = 0;
        } else {
            self.next_sequence += 1;
        }
        current
    }

    fn authorize_local_source(&self, source: IpAddr) -> Result<(), ForwardError> {
        self.authorization
            .routes
            .authorize_source(self.local_peer, source)
            .map_err(|_| ForwardError::UnauthorizedLocalSource { source })
    }

    pub fn accept_inbound_packet<'a>(
        &mut self,
        peer: Libp2pPeerId,
        frame: &'a Frame,
    ) -> Result<&'a [u8], ForwardError> {
        self.validate_inbound_frame_metadata(peer, frame, PayloadType::IpPacket)?;

        let overlay_peer = PeerId::from_libp2p(peer);
        let source = packet_source(&frame.payload)?;
        self.authorization
            .routes
            .authorize_source(overlay_peer, source)?;
        let destination = packet_destination(&frame.payload)?;
        self.authorize_local_destination(destination)?;
        self.accept_sequence(overlay_peer, frame.header.session_id, frame.header.sequence)?;
        self.application_demand.record(overlay_peer, Instant::now());

        Ok(&frame.payload)
    }

    /// Validate a reliable packet stream independently of its transport and packet device.
    pub fn accept_inbound_stream_frame<'a>(
        &mut self,
        peer: Libp2pPeerId,
        frame: &'a Frame,
    ) -> Result<InboundStreamFrame<'a>, ForwardError> {
        match frame.header.payload_type {
            PayloadType::IpPacket => self
                .accept_inbound_stream_packet(peer, frame)
                .map(InboundStreamFrame::IpPacket),
            PayloadType::Keepalive => self
                .accept_inbound_control_frame(peer, frame, PayloadType::Keepalive)
                .map(|()| InboundStreamFrame::Keepalive),
            PayloadType::PathProbe => self
                .accept_inbound_control_frame(peer, frame, PayloadType::PathProbe)
                .map(|()| InboundStreamFrame::PathProbe),
        }
    }

    pub fn accept_inbound_stream_packet<'a>(
        &self,
        peer: Libp2pPeerId,
        frame: &'a Frame,
    ) -> Result<&'a [u8], ForwardError> {
        self.validate_inbound_frame_metadata(peer, frame, PayloadType::IpPacket)?;
        let overlay_peer = PeerId::from_libp2p(peer);
        let source = packet_source(&frame.payload)?;
        self.authorization
            .routes
            .authorize_source(overlay_peer, source)?;
        let destination = packet_destination(&frame.payload)?;
        self.authorize_local_destination(destination)?;
        self.application_demand.record(overlay_peer, Instant::now());
        Ok(&frame.payload)
    }

    pub fn accept_inbound_control_frame(
        &mut self,
        peer: Libp2pPeerId,
        frame: &Frame,
        expected_payload_type: PayloadType,
    ) -> Result<(), ForwardError> {
        self.validate_inbound_frame_metadata(peer, frame, expected_payload_type)?;
        if expected_payload_type == PayloadType::Keepalive && !frame.payload.is_empty() {
            return Err(ForwardError::UnexpectedPayload(PayloadType::Keepalive));
        }
        self.accept_sequence(
            PeerId::from_libp2p(peer),
            frame.header.session_id,
            frame.header.sequence,
        )
    }

    pub fn validate_inbound_packet_plane_control_frame(
        &self,
        peer: Libp2pPeerId,
        frame: &Frame,
        expected_payload_type: PayloadType,
    ) -> Result<(), ForwardError> {
        self.validate_inbound_frame_metadata(peer, frame, expected_payload_type)
    }

    fn validate_inbound_frame_metadata(
        &self,
        peer: Libp2pPeerId,
        frame: &Frame,
        expected_payload_type: PayloadType,
    ) -> Result<(), ForwardError> {
        if !self.authorization.authorized_peers.allows(&peer) {
            return Err(ForwardError::UnauthorizedPeer(peer));
        }
        if frame.header.payload_type != expected_payload_type {
            return Err(ForwardError::UnexpectedPayload(frame.header.payload_type));
        }
        if usize::from(frame.header.payload_len) != frame.payload.len() {
            return Err(ForwardError::PayloadLengthMismatch {
                header: frame.header.payload_len,
                actual: frame.payload.len(),
            });
        }
        if frame.payload.len() > self.mtu {
            return Err(ForwardError::PacketTooLarge {
                actual: frame.payload.len(),
                max: self.mtu,
            });
        }

        Ok(())
    }

    fn accept_sequence(
        &mut self,
        peer: PeerId,
        session_id: SessionId,
        sequence: Sequence,
    ) -> Result<(), ForwardError> {
        self.accept_sequence_at(peer, session_id, sequence, Instant::now())
    }

    fn accept_sequence_at(
        &mut self,
        peer: PeerId,
        session_id: SessionId,
        sequence: Sequence,
        now: Instant,
    ) -> Result<(), ForwardError> {
        self.expire_replay_windows_at(now);
        let key = (peer, session_id);
        if self.replay_windows.len() >= self.max_replay_windows.max(1)
            && !self.replay_windows.contains_key(&key)
        {
            self.prune_oldest_replay_window();
        }

        let window = self
            .replay_windows
            .entry(key)
            .or_insert_with(|| ReplayWindow::new(now));
        window.accept(sequence, now).map_err(|error| match error {
            ReplayAcceptError::Duplicate => ForwardError::ReplayedPacket {
                peer,
                session_id,
                sequence,
            },
            ReplayAcceptError::TooOld => ForwardError::PacketOutsideReplayWindow {
                peer,
                session_id,
                sequence,
            },
        })
    }

    fn expire_replay_windows_at(&mut self, now: Instant) -> usize {
        let before = self.replay_windows.len();
        let ttl = self.replay_session_ttl;
        self.replay_windows
            .retain(|_, window| !window.is_expired(now, ttl));
        before - self.replay_windows.len()
    }

    fn prune_oldest_replay_window(&mut self) {
        let Some(oldest) = self
            .replay_windows
            .iter()
            .min_by_key(|(_, window)| window.updated_at)
            .map(|(key, _)| *key)
        else {
            return;
        };
        self.replay_windows.remove(&oldest);
    }

    fn authorize_local_destination(&self, destination: IpAddr) -> Result<(), ForwardError> {
        self.authorization
            .routes
            .authorize_source(self.local_peer, destination)
            .map_err(|_| ForwardError::UnauthorizedLocalDestination { destination })
    }

    /// Route advertisements cannot grant authority to the transport peer.
    pub fn authorize_peer_capabilities(
        &self,
        peer: Libp2pPeerId,
        capabilities: &ControlCapabilities,
    ) -> Result<(), ControlRejectionReason> {
        if !self.is_configured_transport_peer(peer) {
            return Err(ControlRejectionReason::UnauthorizedPeer);
        }
        if !self.authorizes_advertised_routes(peer, &capabilities.advertised_routes) {
            return Err(ControlRejectionReason::UnauthorizedRouteAdvertisement);
        }
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn send_packet_response(
        swarm: &mut Swarm<Behaviour>,
        channel: request_response::ResponseChannel<PacketResponse>,
        response: PacketResponse,
    ) -> Result<(), PacketResponse> {
        swarm
            .behaviour_mut()
            .packet
            .send_response(channel, response)
    }
}

fn transport_peers_from_membership(
    config: &Config,
    effective: &EffectiveMembership,
) -> Result<HashMap<PeerId, Libp2pPeerId>, ConfigError> {
    let local_peer = config.local_peer_id()?;
    let mut peers = HashMap::new();
    let authorization = effective.authorization_for(local_peer);
    for peer in &config.peers {
        let transport_peer = peer
            .id
            .parse::<Libp2pPeerId>()
            .map_err(ConfigError::Libp2pPeerId)?;
        let overlay_peer = PeerId::from_libp2p(transport_peer);
        if authorization.authorizes_configured_peer(overlay_peer) {
            peers.insert(overlay_peer, transport_peer);
        }
    }
    for member in authorization.overlay_members() {
        if member.peer != local_peer {
            peers.insert(member.peer, member.transport_peer);
        }
    }
    Ok(peers)
}

fn authorized_peers_from_transport_peers(peers: &HashMap<PeerId, Libp2pPeerId>) -> AuthorizedPeers {
    let mut authorized = AuthorizedPeers::default();
    for peer in peers.values() {
        authorized.insert(*peer);
    }
    authorized
}

fn current_unix_seconds_lossy() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

#[must_use]
pub fn session_id_for_peer(peer: PeerId) -> SessionId {
    let bytes = peer.as_bytes();
    let session_id = SessionId::from_be_bytes(bytes[..4].try_into().expect("fixed slice length"));
    session_id.max(1)
}

fn fresh_session_id() -> SessionId {
    loop {
        let id = OsRng.next_u32();
        if id != 0 {
            return id;
        }
    }
}

pub fn packet_source(packet: &[u8]) -> Result<IpAddr, ForwardError> {
    match ip_version(packet)? {
        4 => ipv4_endpoint(packet, 12),
        6 => ipv6_endpoint(packet, 8),
        version => Err(ForwardError::UnsupportedIpVersion(version)),
    }
}

pub fn packet_destination(packet: &[u8]) -> Result<IpAddr, ForwardError> {
    match ip_version(packet)? {
        4 => ipv4_endpoint(packet, 16),
        6 => ipv6_endpoint(packet, 24),
        version => Err(ForwardError::UnsupportedIpVersion(version)),
    }
}

fn ip_version(packet: &[u8]) -> Result<u8, ForwardError> {
    packet
        .first()
        .map(|byte| byte >> 4)
        .ok_or(ForwardError::TruncatedIpPacket {
            actual: 0,
            expected: 1,
        })
}

fn ipv4_endpoint(packet: &[u8], offset: usize) -> Result<IpAddr, ForwardError> {
    let expected = offset + 4;
    if packet.len() < expected {
        return Err(ForwardError::TruncatedIpPacket {
            actual: packet.len(),
            expected,
        });
    }

    Ok(IpAddr::V4(Ipv4Addr::from(
        <[u8; 4]>::try_from(&packet[offset..expected]).expect("fixed slice length"),
    )))
}

fn ipv6_endpoint(packet: &[u8], offset: usize) -> Result<IpAddr, ForwardError> {
    let expected = offset + 16;
    if packet.len() < expected {
        return Err(ForwardError::TruncatedIpPacket {
            actual: packet.len(),
            expected,
        });
    }

    Ok(IpAddr::V6(Ipv6Addr::from(
        <[u8; 16]>::try_from(&packet[offset..expected]).expect("fixed slice length"),
    )))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InboundStreamFrame<'a> {
    IpPacket(&'a [u8]),
    Keepalive,
    PathProbe,
}

#[derive(Debug)]
pub enum ForwardError {
    Config(ConfigError),
    HostnameRecord(HostnameRecordError),
    MembershipRecord(MembershipRecordError),
    Checkpoint(CheckpointError),
    LegacyAuthorityDisabled,
    StalePreparedUpdate,
    Route(RouteError),
    Frame(FrameError),
    Enqueue(EnqueueError),
    NoRoute(IpAddr),
    NoTransportPeer(PeerId),
    LocalPeerChanged {
        expected: PeerId,
        actual: PeerId,
    },
    HostnameSequenceExhausted,
    PacketTooLarge {
        actual: usize,
        max: usize,
    },
    UnauthorizedLocalSource {
        source: IpAddr,
    },
    UnauthorizedLocalDestination {
        destination: IpAddr,
    },
    TruncatedIpPacket {
        actual: usize,
        expected: usize,
    },
    UnsupportedIpVersion(u8),
    UnauthorizedPeer(Libp2pPeerId),
    UnexpectedPayload(PayloadType),
    PayloadLengthMismatch {
        header: u16,
        actual: usize,
    },
    ReplayedPacket {
        peer: PeerId,
        session_id: SessionId,
        sequence: Sequence,
    },
    PacketOutsideReplayWindow {
        peer: PeerId,
        session_id: SessionId,
        sequence: Sequence,
    },
}

impl From<ConfigError> for ForwardError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}

impl From<HostnameRecordError> for ForwardError {
    fn from(error: HostnameRecordError) -> Self {
        Self::HostnameRecord(error)
    }
}

impl From<libp2p::identity::ParseError> for ForwardError {
    fn from(error: libp2p::identity::ParseError) -> Self {
        Self::HostnameRecord(HostnameRecordError::PeerId(error))
    }
}

impl From<MembershipRecordError> for ForwardError {
    fn from(error: MembershipRecordError) -> Self {
        Self::MembershipRecord(error)
    }
}

impl From<CheckpointError> for ForwardError {
    fn from(error: CheckpointError) -> Self {
        Self::Checkpoint(error)
    }
}

impl From<RouteError> for ForwardError {
    fn from(error: RouteError) -> Self {
        Self::Route(error)
    }
}

impl From<FrameError> for ForwardError {
    fn from(error: FrameError) -> Self {
        Self::Frame(error)
    }
}

impl From<EnqueueError> for ForwardError {
    fn from(error: EnqueueError) -> Self {
        Self::Enqueue(error)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use libp2p::identity::Keypair;

    use crate::{
        config::{
            InterfaceConfig, NetworkConfig, PeerConfig, QueueConfig, ResourceConfig, RouteConfig,
        },
        identity::NodeIdentity,
        membership::{
            MembershipRecordIssueOptions, MembershipRecordOptions, MembershipRecordSubject,
            MembershipRole, issue_membership_record_at, issue_membership_record_for_subject_at,
        },
        route::{builtin_ipv4, builtin_ipv6},
        runtime::p2p::{HostConfig, build_node},
        wire::Header,
    };

    use super::*;

    use crate::membership::checkpoint::{
        CheckpointMember, MembershipChange, NetworkCapability, SignedHostnameClaim, SnapshotPolicy,
    };

    fn checkpoint_fixture() -> (
        NodeIdentity,
        NodeIdentity,
        NodeIdentity,
        Config,
        CooperativeMembershipState,
    ) {
        let a = NodeIdentity::generate_ed25519().unwrap();
        let a_peer = a.peer_id.parse().unwrap();
        let b = loop {
            let candidate = NodeIdentity::generate_ed25519().unwrap();
            let overlay = PeerId::from_libp2p(candidate.peer_id.parse().unwrap());
            if builtin_ipv4(overlay) != builtin_ipv4(PeerId::from_libp2p(a_peer)) {
                break candidate;
            }
        };
        let b_peer = b.peer_id.parse().unwrap();
        let c = loop {
            let candidate = NodeIdentity::generate_ed25519().unwrap();
            let overlay = PeerId::from_libp2p(candidate.peer_id.parse().unwrap());
            if [a_peer, b_peer]
                .iter()
                .all(|peer| builtin_ipv4(PeerId::from_libp2p(*peer)) != builtin_ipv4(overlay))
            {
                break candidate;
            }
        };
        let mut config = config_for(b_peer);
        config.network.local_peer = a.peer_id.clone();
        config.peers[0].name = Some("legacy-b".into());
        config.peers[0].vpn_ip = Some("10.42.0.2".into());
        config.peers[0].routes.push(RouteConfig {
            prefix: "10.55.0.0/24".into(),
            metric: 10,
        });
        let mut c_config = config.peers[0].clone();
        c_config.id = c.peer_id.clone();
        c_config.name = Some("legacy-c".into());
        c_config.vpn_ip = None;
        c_config.routes = vec![RouteConfig {
            prefix: "10.56.0.0/24".into(),
            metric: 10,
        }];
        config.peers.push(c_config);
        for member in [&a, &b, &c] {
            config.network.member_records.push(
                issue_membership_record_at(
                    &a,
                    MembershipRecordOptions {
                        network_name: "lab".into(),
                        member: member.clone(),
                        membership_epoch: 1,
                        sequence: 1,
                        roles: vec![MembershipRole::OverlayMember],
                        route_grants: vec![],
                        expires_at_unix_seconds: None,
                    },
                    1_000,
                )
                .unwrap(),
            );
        }
        let capability = checkpoint_capability([7; 32]);
        let state = CooperativeMembershipState::bootstrap_at(
            capability,
            a.peer_id.clone(),
            [&a, &b, &c]
                .into_iter()
                .map(|identity| CheckpointMember::new(identity).unwrap())
                .collect(),
            SnapshotPolicy::default(),
            1_000,
        )
        .unwrap();
        (a, b, c, config, state)
    }

    fn checkpoint_capability(network_id: [u8; 32]) -> NetworkCapability {
        NetworkCapability::from_secret(NetworkAnchor::new(network_id).unwrap(), Some(&[8; 32]))
            .unwrap()
    }

    fn checkpoint_anchor() -> NetworkAnchor {
        NetworkAnchor::new([7; 32]).unwrap()
    }

    fn checkpoint_mutate(
        state: &mut CooperativeMembershipState,
        local: &NodeIdentity,
        change: MembershipChange,
    ) {
        let mutation = state.sign_mutation_at(local, change, 1_000).unwrap();
        state.apply_mutation_at(&mutation, 1_000).unwrap();
    }

    fn checkpoint_name(
        state: &mut CooperativeMembershipState,
        subject: &NodeIdentity,
        sequence: u64,
        hostname: &str,
    ) {
        let incarnation = state
            .snapshot()
            .payload
            .member(&subject.peer_id)
            .unwrap()
            .incarnation;
        let claim = SignedHostnameClaim::issue(
            checkpoint_anchor(),
            subject,
            incarnation,
            sequence,
            hostname,
        )
        .unwrap();
        state.merge_hostname_claims(&[claim]).unwrap();
    }

    #[test]
    fn checkpoint_commit_atomically_erases_legacy_records_removed_metadata_routes_and_replay() {
        let (a, b, c, config, mut state) = checkpoint_fixture();
        let b_peer = b.peer_id.parse().unwrap();
        let c_peer = c.peer_id.parse().unwrap();
        let b_overlay = PeerId::from_libp2p(b_peer);
        let c_overlay = PeerId::from_libp2p(c_peer);
        let mut forwarder = Forwarder::from_config(&config).unwrap();
        let old_name = issue_hostname_record_at(&b, "lab", "legacy-b", 1, 1_000).unwrap();
        forwarder.merge_hostname_records(&[old_name]).unwrap();
        for peer in [b_overlay, c_overlay] {
            forwarder
                .replay_windows
                .insert((peer, 1), ReplayWindow::new(Instant::now()));
        }
        checkpoint_name(&mut state, &c, 1, "current-c");
        checkpoint_mutate(
            &mut state,
            &a,
            MembershipChange::RemoveMember(b.peer_id.clone()),
        );
        let old_revision = forwarder.membership_revision();
        let update = forwarder
            .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
            .unwrap();
        assert!(forwarder.is_configured_transport_peer(b_peer));
        assert_eq!(forwarder.member_record_count(), 3);
        assert_eq!(forwarder.hostname_records().len(), 1);
        assert_eq!(forwarder.replay_window_count(), 2);
        assert_eq!(forwarder.membership_revision(), old_revision);
        assert!(
            !update
                .config()
                .peers
                .iter()
                .any(|peer| peer.id == b.peer_id)
        );
        forwarder.commit_checkpoint_update(update).unwrap();
        assert!(forwarder.member_records().is_empty());
        assert!(forwarder.hostname_records().is_empty());
        assert!(forwarder.config().network.member_records.is_empty());
        assert!(
            !forwarder
                .config()
                .peers
                .iter()
                .any(|peer| peer.id == b.peer_id)
        );
        assert!(!forwarder.is_configured_transport_peer(b_peer));
        assert!(!forwarder.authorizes_membership_sync(b_peer));
        assert!(forwarder.is_configured_transport_peer(c_peer));
        assert!(!forwarder.replay_windows.contains_key(&(b_overlay, 1)));
        assert!(forwarder.replay_windows.contains_key(&(c_overlay, 1)));
        assert!(
            forwarder
                .authorization
                .routes
                .resolve("10.42.0.2".parse().unwrap())
                .is_none()
        );
        assert!(
            forwarder
                .authorization
                .routes
                .resolve("10.55.0.1".parse().unwrap())
                .is_none()
        );
        assert_eq!(
            forwarder
                .effective_hostname_records()
                .unwrap()
                .get(&c_overlay)
                .unwrap(),
            "current-c"
        );
        let audit = forwarder.membership_audit().unwrap();
        assert!(!audit.iter().any(|member| member.transport_peer == b_peer));
        assert!(
            audit
                .iter()
                .all(|member| member.original_inviter_peer.is_none()
                    && member.effective_inviter_peer.is_none())
        );
    }

    #[test]
    fn checkpoint_reload_and_legacy_merges_cannot_restore_removed_members_or_metadata() {
        let (a, b, _, config, mut state) = checkpoint_fixture();
        let b_peer = b.peer_id.parse().unwrap();
        let b_record = config.network.member_records[1].clone();
        let old_name = issue_hostname_record_at(&b, "lab", "legacy-b", 1, 1_000).unwrap();
        let mut forwarder = Forwarder::from_config(&config).unwrap();
        let old_update = forwarder
            .prepare_reconfigure(config.clone(), 1_000)
            .unwrap();
        let (old_pairing_update, _) = forwarder
            .prepare_legacy_membership_merge(&[], 1_000)
            .unwrap();
        checkpoint_mutate(
            &mut state,
            &a,
            MembershipChange::RemoveMember(b.peer_id.clone()),
        );
        let update = forwarder
            .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
            .unwrap();
        forwarder.commit_checkpoint_update(update).unwrap();
        assert!(matches!(
            forwarder.try_commit_reconfigure(old_update),
            Err(ForwardError::LegacyAuthorityDisabled)
        ));
        forwarder.commit_pairing_membership_merge(old_pairing_update);
        assert!(matches!(
            forwarder.merge_membership_records(std::slice::from_ref(&b_record), 1_001),
            Err(ForwardError::LegacyAuthorityDisabled)
        ));
        assert!(matches!(
            forwarder.restore_persisted_membership_records(std::slice::from_ref(&b_record), 1_001),
            Err(ForwardError::LegacyAuthorityDisabled)
        ));
        assert!(matches!(
            forwarder.prepare_legacy_membership_merge(&[b_record], 1_001),
            Err(ForwardError::LegacyAuthorityDisabled)
        ));
        assert!(matches!(
            forwarder.merge_hostname_records(&[old_name]),
            Err(ForwardError::LegacyAuthorityDisabled)
        ));
        let mut reload = config;
        reload.interface.mtu = 1_250;
        let update = forwarder.prepare_reconfigure(reload, 1_001).unwrap();
        forwarder.try_commit_reconfigure(update).unwrap();
        assert!(
            !forwarder
                .config()
                .peers
                .iter()
                .any(|peer| peer.id == b.peer_id)
        );
        assert!(forwarder.member_records().is_empty());
        assert!(!forwarder.is_configured_transport_peer(b_peer));
        forwarder.refresh_membership_records(u64::MAX).unwrap();
        assert!(!forwarder.is_configured_transport_peer(b_peer));
        assert!(forwarder.member_records().is_empty());
    }

    #[test]
    fn checkpoint_preparation_failure_and_stale_commit_preserve_live_authority() {
        let (a, b, _, config, mut state) = checkpoint_fixture();
        let b_peer = b.peer_id.parse().unwrap();
        let mut forwarder = Forwarder::from_config(&config).unwrap();
        let obsolete_update = forwarder
            .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
            .unwrap();
        let mut conflicting_state = state.clone();
        for identity in [&a, &b] {
            let mut member = conflicting_state
                .snapshot()
                .payload
                .member(&identity.peer_id)
                .unwrap()
                .clone();
            member.roles.push(MembershipRole::RouteAuthority);
            member.route_grants.push(RouteConfig {
                prefix: "10.55.0.0/24".into(),
                metric: 10,
            });
            checkpoint_mutate(
                &mut conflicting_state,
                &a,
                MembershipChange::UpsertMember(member),
            );
        }
        assert!(
            forwarder
                .prepare_checkpoint_reconfigure(
                    config.clone(),
                    &conflicting_state,
                    &checkpoint_anchor(),
                    1_000
                )
                .is_err()
        );
        assert!(forwarder.checkpoint.is_none());
        assert_eq!(forwarder.membership_revision(), 0);
        assert!(forwarder.is_configured_transport_peer(b_peer));
        checkpoint_mutate(
            &mut state,
            &a,
            MembershipChange::RemoveMember(b.peer_id.clone()),
        );
        let update = forwarder
            .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
            .unwrap();
        forwarder.commit_checkpoint_update(update).unwrap();
        let revision = forwarder.membership_revision();
        let packet_revision = forwarder.authorization_revision();
        assert!(matches!(
            forwarder.commit_checkpoint_update(obsolete_update),
            Err(ForwardError::StalePreparedUpdate)
        ));
        assert_eq!(forwarder.membership_revision(), revision);
        assert_eq!(forwarder.authorization_revision(), packet_revision);
        assert!(!forwarder.is_configured_transport_peer(b_peer));
    }

    #[test]
    fn checkpoint_install_rejects_wrong_identity_scope_and_older_selected_branch() {
        let (a, b, c, config, mut state) = checkpoint_fixture();
        let mut forwarder = Forwarder::from_config(&config).unwrap();
        let wrong_local = CooperativeMembershipState::bootstrap_at(
            checkpoint_capability([7; 32]),
            b.peer_id.clone(),
            [&a, &b, &c]
                .into_iter()
                .map(|member| CheckpointMember::new(member).unwrap())
                .collect(),
            SnapshotPolicy::default(),
            1_000,
        )
        .unwrap();
        assert!(matches!(
            forwarder.prepare_checkpoint_update(&wrong_local, &checkpoint_anchor(), 1_000),
            Err(ForwardError::LocalPeerChanged { .. })
        ));
        let wrong_network = CooperativeMembershipState::bootstrap_at(
            checkpoint_capability([9; 32]),
            a.peer_id.clone(),
            [&a, &b]
                .into_iter()
                .map(|member| CheckpointMember::new(member).unwrap())
                .collect(),
            SnapshotPolicy::default(),
            1_000,
        )
        .unwrap();
        assert!(matches!(
            forwarder.prepare_checkpoint_update(&wrong_network, &checkpoint_anchor(), 1_000),
            Err(ForwardError::Checkpoint(CheckpointError::WrongAnchor))
        ));
        let old_state = state.clone();
        checkpoint_mutate(
            &mut state,
            &a,
            MembershipChange::RemoveMember(b.peer_id.clone()),
        );
        forwarder
            .commit_checkpoint_update(
                forwarder
                    .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
                    .unwrap(),
            )
            .unwrap();
        assert!(matches!(
            forwarder.prepare_checkpoint_update(&old_state, &checkpoint_anchor(), 1_000),
            Err(ForwardError::Checkpoint(CheckpointError::StaleSnapshot))
        ));
        assert!(matches!(
            forwarder.prepare_checkpoint_update(
                &wrong_network,
                &NetworkAnchor::new([9; 32]).unwrap(),
                1_000
            ),
            Err(ForwardError::Checkpoint(CheckpointError::WrongAnchor))
        ));
    }

    #[test]
    fn checkpoint_commit_rejects_updates_prepared_for_another_forwarder_context() {
        let (a, b, _, config, state) = checkpoint_fixture();
        let original = Forwarder::from_config(&config).unwrap();
        let update = original
            .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
            .unwrap();
        let mut other_config = config.clone();
        other_config.network.local_peer = b.peer_id.clone();
        let mut other_local = Forwarder::from_config(&other_config).unwrap();
        assert!(matches!(
            other_local.commit_checkpoint_update(update),
            Err(ForwardError::LocalPeerChanged { .. })
        ));
        assert!(other_local.checkpoint.is_none());
        let update = original
            .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
            .unwrap();
        other_config.network.local_peer = a.peer_id;
        other_config.network.name = "other-network".into();
        other_config.network.member_records.clear();
        let mut other_network = Forwarder::from_config(&other_config).unwrap();
        assert!(matches!(
            other_network.commit_checkpoint_update(update),
            Err(ForwardError::Checkpoint(CheckpointError::WrongAnchor))
        ));
        assert!(other_network.checkpoint.is_none());
        assert_eq!(other_network.membership_revision(), 0);
    }

    #[test]
    fn checkpoint_config_only_reload_invalidates_older_prepared_updates() {
        let (_, _, _, config, state) = checkpoint_fixture();
        let mut forwarder =
            Forwarder::from_checkpoint_config(&config, &state, &checkpoint_anchor(), 1_000)
                .unwrap();
        let obsolete_update = forwarder
            .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
            .unwrap();
        let mut reload = config;
        reload.interface.mtu = 1_250;
        let revision = forwarder.membership_revision();
        let packet_revision = forwarder.authorization_revision();
        forwarder
            .try_commit_reconfigure(forwarder.prepare_reconfigure(reload, 1_000).unwrap())
            .unwrap();
        assert_eq!(forwarder.membership_revision(), revision);
        assert_eq!(forwarder.authorization_revision(), packet_revision);
        assert_eq!(forwarder.mtu(), 1_250);
        assert!(matches!(
            forwarder.commit_checkpoint_update(obsolete_update),
            Err(ForwardError::StalePreparedUpdate)
        ));
        assert_eq!(forwarder.mtu(), 1_250);
    }

    #[test]
    fn checkpoint_control_capabilities_use_roster_without_restoring_packet_rights() {
        let (a, b, c, config, mut state) = checkpoint_fixture();
        let capability = checkpoint_capability([7; 32]);
        let returning = CooperativeMembershipState::restore(
            capability.clone(),
            a.peer_id.clone(),
            state.retained(),
        )
        .unwrap();
        let mut forwarder =
            Forwarder::from_checkpoint_config(&config, &returning, &checkpoint_anchor(), 1_000)
                .unwrap();
        let b_peer = b.peer_id.parse().unwrap();
        let c_peer = c.peer_id.parse().unwrap();
        let peers = forwarder.control_capability_peers().collect::<Vec<_>>();
        assert_eq!(peers.len(), 2);
        for peer in [b_peer, c_peer] {
            assert!(peers.contains(&peer));
            assert!(forwarder.authorizes_control_capabilities(peer));
            assert!(!forwarder.is_configured_transport_peer(peer));
            assert!(!forwarder.authorizes_membership_sync(peer));
            assert!(
                forwarder
                    .application_demand(PeerId::from_libp2p(peer))
                    .is_none()
            );
        }
        assert!(!forwarder.authorizes_control_capabilities(a.peer_id.parse().unwrap()));
        assert!(!forwarder.authorizes_control_capabilities(Libp2pPeerId::random()));
        assert!(forwarder.authorized_routes().is_empty());

        checkpoint_mutate(&mut state, &a, MembershipChange::RemoveMember(b.peer_id));
        let returning =
            CooperativeMembershipState::restore(capability, a.peer_id, state.retained()).unwrap();
        let update = forwarder
            .prepare_checkpoint_update(&returning, &checkpoint_anchor(), 1_000)
            .unwrap();
        forwarder.commit_checkpoint_update(update).unwrap();
        assert!(!forwarder.authorizes_control_capabilities(b_peer));
        assert_eq!(
            forwarder.control_capability_peers().collect::<Vec<_>>(),
            vec![c_peer]
        );
        assert!(forwarder.authorized_routes().is_empty());
    }

    #[test]
    fn control_capability_roster_filters_expiry_and_preserves_legacy_eligibility() {
        let (a, b, c, config, _) = checkpoint_fixture();
        let legacy = Forwarder::from_config(&config).unwrap();
        assert_eq!(
            legacy.control_capability_peers().count(),
            legacy.configured_transport_peers().count()
        );
        for peer in legacy.configured_transport_peers() {
            assert!(legacy.authorizes_control_capabilities(peer));
        }
        let mut expired = CheckpointMember::new(&b).unwrap();
        expired.expires_at_unix_seconds = Some(1_001);
        let state = CooperativeMembershipState::bootstrap_at(
            checkpoint_capability([7; 32]),
            a.peer_id.clone(),
            vec![
                CheckpointMember::new(&a).unwrap(),
                expired,
                CheckpointMember::new(&c).unwrap(),
            ],
            SnapshotPolicy::default(),
            1_000,
        )
        .unwrap();
        let forwarder =
            Forwarder::from_checkpoint_config(&config, &state, &checkpoint_anchor(), 1_000)
                .unwrap();
        assert!(!forwarder.authorizes_control_capabilities(b.peer_id.parse().unwrap()));
        assert_eq!(
            forwarder.control_capability_peers().collect::<Vec<_>>(),
            vec![c.peer_id.parse().unwrap()]
        );
    }

    #[test]
    fn checkpoint_restart_and_resync_gate_packets_routes_and_legacy_sync_until_completion() {
        let (a, b, c, config, state) = checkpoint_fixture();
        let capability = checkpoint_capability([7; 32]);
        let mut returning =
            CooperativeMembershipState::restore(capability, a.peer_id.clone(), state.retained())
                .unwrap();
        let mut forwarder =
            Forwarder::from_checkpoint_config(&config, &returning, &checkpoint_anchor(), 1_000)
                .unwrap();
        assert_eq!(
            forwarder.checkpoint_sync_state(),
            Some(MembershipSyncState::ResyncRequired)
        );
        assert!(forwarder.authorized_routes().is_empty());
        assert_eq!(forwarder.configured_transport_peers().count(), 0);
        assert!(!forwarder.authorizes_membership_sync(b.peer_id.parse().unwrap()));
        assert!(forwarder.effective_hostname_records().unwrap().is_empty());
        let source = builtin_ipv4(PeerId::from_libp2p(b.peer_id.parse().unwrap()));
        let destination = builtin_ipv4(PeerId::from_libp2p(a.peer_id.parse().unwrap()));
        let frame = Frame::packet(1, 1, ipv4_packet(source, destination)).unwrap();
        assert!(
            forwarder
                .accept_inbound_packet(b.peer_id.parse().unwrap(), &frame)
                .is_err()
        );
        assert!(
            forwarder
                .prepare_tun_packet(ipv4_packet(destination, source))
                .is_err()
        );
        let now = Instant::now();
        returning.begin_resync(now, Duration::from_secs(1)).unwrap();
        let update = forwarder
            .prepare_checkpoint_update(&returning, &checkpoint_anchor(), 1_000)
            .unwrap();
        forwarder.commit_checkpoint_update(update).unwrap();
        assert_eq!(
            forwarder.checkpoint_sync_state(),
            Some(MembershipSyncState::Resyncing)
        );
        forwarder.refresh_membership_records(u64::MAX).unwrap();
        assert!(forwarder.authorized_routes().is_empty());
        returning
            .finish_resync(now + Duration::from_secs(1), 1_000)
            .unwrap();
        forwarder
            .commit_checkpoint_update(
                forwarder
                    .prepare_checkpoint_update(&returning, &checkpoint_anchor(), 1_000)
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(
            forwarder.checkpoint_sync_state(),
            Some(MembershipSyncState::Participating)
        );
        assert!(forwarder.is_configured_transport_peer(b.peer_id.parse().unwrap()));
        assert!(forwarder.is_configured_transport_peer(c.peer_id.parse().unwrap()));
        forwarder
            .accept_inbound_packet(b.peer_id.parse().unwrap(), &frame)
            .unwrap();
    }

    #[test]
    fn checkpoint_signed_local_grants_restore_aliases_after_restart_and_remove_them_on_departure() {
        let (a, _, _, mut config, mut state) = checkpoint_fixture();
        config.network.vpn_ip = Some("10.42.0.1".into());
        let mut member = state.snapshot().payload.member(&a.peer_id).unwrap().clone();
        member.roles.push(MembershipRole::RouteAuthority);
        member.route_grants = vec![
            RouteConfig {
                prefix: "10.42.0.1/32".into(),
                metric: 0,
            },
            RouteConfig {
                prefix: "10.70.0.0/24".into(),
                metric: 7,
            },
            RouteConfig {
                prefix: "fd42::1/128".into(),
                metric: 0,
            },
        ];
        checkpoint_mutate(&mut state, &a, MembershipChange::UpsertMember(member));
        let mut returning = CooperativeMembershipState::restore(
            checkpoint_capability([7; 32]),
            a.peer_id.clone(),
            state.retained(),
        )
        .unwrap();
        let mut forwarder =
            Forwarder::from_checkpoint_config(&config, &returning, &checkpoint_anchor(), 1_000)
                .unwrap();
        assert!(forwarder.config().network.routes.is_empty());
        assert!(forwarder.config().network.vpn_ip.is_none());
        let tun = super::super::tun::TunRuntimeConfig::from_config_with_routes(
            forwarder.config(),
            forwarder.authorized_routes(),
        )
        .unwrap();
        assert!(tun.additional_addresses.is_empty());
        let now = Instant::now();
        returning.begin_resync(now, Duration::from_secs(1)).unwrap();
        returning
            .finish_resync(now + Duration::from_secs(1), 1_000)
            .unwrap();
        forwarder
            .commit_checkpoint_update(
                forwarder
                    .prepare_checkpoint_update(&returning, &checkpoint_anchor(), 1_000)
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(forwarder.config().network.routes.len(), 3);
        let tun = super::super::tun::TunRuntimeConfig::from_config_with_routes(
            forwarder.config(),
            forwarder.authorized_routes(),
        )
        .unwrap();
        assert_eq!(tun.additional_addresses.len(), 2);
        assert!(
            tun.additional_addresses
                .contains(&crate::config::vpn_ip_host_route("10.42.0.1").unwrap())
        );
        assert!(
            tun.additional_addresses
                .contains(&crate::config::vpn_ip_host_route("fd42::1").unwrap())
        );
        checkpoint_mutate(
            &mut returning,
            &a,
            MembershipChange::RemoveMember(a.peer_id.clone()),
        );
        forwarder
            .commit_checkpoint_update(
                forwarder
                    .prepare_checkpoint_update(&returning, &checkpoint_anchor(), 1_000)
                    .unwrap(),
            )
            .unwrap();
        let tun = super::super::tun::TunRuntimeConfig::from_config_with_routes(
            forwarder.config(),
            forwarder.authorized_routes(),
        )
        .unwrap();
        assert!(tun.additional_addresses.is_empty());
        assert!(tun.routes.is_empty());
        assert!(forwarder.config().network.routes.is_empty());
    }

    #[test]
    fn checkpoint_static_routes_and_aliases_cannot_supplement_signed_grants() {
        let (a, b, _, mut config, mut state) = checkpoint_fixture();
        config.network.vpn_ip = Some("10.42.0.1".into());
        config.network.routes.push(RouteConfig {
            prefix: "10.99.0.0/24".into(),
            metric: 0,
        });
        let mut member = state.snapshot().payload.member(&b.peer_id).unwrap().clone();
        member.roles.push(MembershipRole::RouteAuthority);
        member.route_grants = vec![RouteConfig {
            prefix: "10.80.0.0/24".into(),
            metric: 8,
        }];
        checkpoint_mutate(&mut state, &a, MembershipChange::UpsertMember(member));
        let forwarder =
            Forwarder::from_checkpoint_config(&config, &state, &checkpoint_anchor(), 1_000)
                .unwrap();
        assert!(forwarder.config().network.vpn_ip.is_none());
        assert!(forwarder.config().network.routes.is_empty());
        let peer = forwarder
            .config()
            .peers
            .iter()
            .find(|peer| peer.id == b.peer_id)
            .unwrap();
        assert!(peer.vpn_ip.is_none());
        assert_eq!(
            peer.routes,
            state
                .snapshot()
                .payload
                .member(&b.peer_id)
                .unwrap()
                .route_grants
        );
        assert!(forwarder.authorized_routes().iter().any(|route| {
            route.prefix
                == RouteConfig {
                    prefix: "10.80.0.0/24".into(),
                    metric: 8,
                }
                .prefix()
                .unwrap()
        }));
        for address in ["10.42.0.1", "10.42.0.2", "10.55.0.1", "10.99.0.1"] {
            assert!(
                forwarder
                    .authorization
                    .routes
                    .resolve(address.parse().unwrap())
                    .is_none()
            );
        }
    }

    #[test]
    fn checkpoint_alias_configuration_cannot_override_signed_route_metrics() {
        let (a, b, _, mut config, mut state) = checkpoint_fixture();
        config.network.vpn_ip = Some("10.42.0.1".into());
        for (identity, prefix, metric) in [(&a, "10.42.0.1/32", 17), (&b, "10.42.0.2/32", 29)] {
            let mut member = state
                .snapshot()
                .payload
                .member(&identity.peer_id)
                .unwrap()
                .clone();
            member.roles.push(MembershipRole::RouteAuthority);
            member.route_grants = vec![RouteConfig {
                prefix: prefix.into(),
                metric,
            }];
            checkpoint_mutate(&mut state, &a, MembershipChange::UpsertMember(member));
        }
        let forwarder =
            Forwarder::from_checkpoint_config(&config, &state, &checkpoint_anchor(), 1_000)
                .unwrap();
        assert!(forwarder.config().network.vpn_ip.is_none());
        assert!(
            forwarder
                .config()
                .peers
                .iter()
                .find(|peer| peer.id == b.peer_id)
                .unwrap()
                .vpn_ip
                .is_none()
        );
        for (address, metric) in [("10.42.0.1", 17), ("10.42.0.2", 29)] {
            assert_eq!(
                forwarder
                    .authorization
                    .routes
                    .resolve(address.parse().unwrap())
                    .unwrap()
                    .metric,
                metric
            );
        }
        let tun = super::super::tun::TunRuntimeConfig::from_config_with_routes(
            forwarder.config(),
            forwarder.authorized_routes(),
        )
        .unwrap();
        assert!(
            tun.additional_addresses
                .contains(&crate::config::vpn_ip_host_route("10.42.0.1").unwrap())
        );
    }

    #[test]
    fn checkpoint_route_policy_removal_erases_previously_signed_local_aliases() {
        let (a, _, _, config, mut state) = checkpoint_fixture();
        let mut member = state.snapshot().payload.member(&a.peer_id).unwrap().clone();
        member.roles.push(MembershipRole::RouteAuthority);
        member.route_grants = vec![RouteConfig {
            prefix: "10.42.0.1/32".into(),
            metric: 0,
        }];
        checkpoint_mutate(&mut state, &a, MembershipChange::UpsertMember(member));
        let mut forwarder =
            Forwarder::from_checkpoint_config(&config, &state, &checkpoint_anchor(), 1_000)
                .unwrap();
        assert_eq!(forwarder.config().network.routes.len(), 1);
        let mut policy = state.snapshot().payload.policy.clone();
        policy.route_grants_enabled = false;
        checkpoint_mutate(&mut state, &a, MembershipChange::SetPolicy(policy));
        forwarder
            .commit_checkpoint_update(
                forwarder
                    .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
                    .unwrap(),
            )
            .unwrap();
        assert!(forwarder.config().network.routes.is_empty());
        assert!(
            super::super::tun::TunRuntimeConfig::from_config_with_routes(
                forwarder.config(),
                forwarder.authorized_routes(),
            )
            .unwrap()
            .additional_addresses
            .is_empty()
        );
    }

    #[test]
    fn checkpoint_expiry_refresh_uses_sealed_projection_not_empty_legacy_records() {
        let (a, b, c, config, mut state) = checkpoint_fixture();
        checkpoint_name(&mut state, &b, 1, "expiring-b");
        for (identity, expiry) in [(&b, 1_100), (&a, 1_200)] {
            let mut member = state
                .snapshot()
                .payload
                .member(&identity.peer_id)
                .unwrap()
                .clone();
            member.expires_at_unix_seconds = Some(expiry);
            checkpoint_mutate(&mut state, &a, MembershipChange::UpsertMember(member));
        }
        let mut forwarder =
            Forwarder::from_checkpoint_config(&config, &state, &checkpoint_anchor(), 1_000)
                .unwrap();
        let b_peer = b.peer_id.parse().unwrap();
        let c_peer = c.peer_id.parse().unwrap();
        let b_overlay = PeerId::from_libp2p(b_peer);
        forwarder
            .replay_windows
            .insert((b_overlay, 1), ReplayWindow::new(Instant::now()));
        assert_eq!(forwarder.checkpoint_membership_transition(), Some(1_100));
        assert!(!forwarder.refresh_membership_records(1_099).unwrap().1);
        assert!(forwarder.refresh_membership_records(1_100).unwrap().1);
        assert_eq!(forwarder.checkpoint_membership_transition(), Some(1_200));
        assert!(!forwarder.is_configured_transport_peer(b_peer));
        assert!(forwarder.is_configured_transport_peer(c_peer));
        assert!(
            !forwarder
                .effective_hostname_records()
                .unwrap()
                .contains_key(&b_overlay)
        );
        assert!(
            !forwarder
                .membership_audit()
                .unwrap()
                .iter()
                .any(|member| member.transport_peer == b_peer)
        );
        assert!(!forwarder.replay_windows.contains_key(&(b_overlay, 1)));
        assert!(
            !forwarder
                .config()
                .peers
                .iter()
                .any(|peer| peer.id == b.peer_id)
        );
        assert!(forwarder.refresh_membership_records(1_200).unwrap().1);
        assert_eq!(forwarder.checkpoint_membership_transition(), None);
        assert!(forwarder.authorized_routes().is_empty());
        assert_eq!(
            forwarder.checkpoint_sync_state(),
            Some(MembershipSyncState::Excluded)
        );
        assert_eq!(forwarder.configured_transport_peers().count(), 0);
        assert!(!forwarder.authorizes_membership_sync(c_peer));
        assert!(forwarder.member_records().is_empty());
        forwarder.refresh_membership_records(u64::MAX).unwrap();
        assert_eq!(forwarder.configured_transport_peers().count(), 0);
    }

    #[test]
    fn checkpoint_hostname_only_update_changes_inventory_revision_not_packet_authority() {
        let (a, _, c, config, mut state) = checkpoint_fixture();
        checkpoint_name(&mut state, &a, 1, "current-a");
        checkpoint_name(&mut state, &c, 1, "current-c");
        let mut forwarder =
            Forwarder::from_checkpoint_config(&config, &state, &checkpoint_anchor(), 1_000)
                .unwrap();
        let revision = forwarder.membership_revision();
        let packet_revision = forwarder.authorization_revision();
        checkpoint_name(&mut state, &c, 2, "renamed-c");
        let update = forwarder
            .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
            .unwrap();
        forwarder.commit_checkpoint_update(update).unwrap();
        assert_eq!(forwarder.membership_revision(), revision + 1);
        assert_eq!(forwarder.authorization_revision(), packet_revision);
        assert_eq!(
            forwarder
                .effective_hostname_records()
                .unwrap()
                .get(&PeerId::from_libp2p(c.peer_id.parse().unwrap()))
                .unwrap(),
            "renamed-c"
        );
        let audit = forwarder.membership_audit().unwrap();
        assert_eq!(
            audit
                .iter()
                .find(|member| member.transport_peer.to_string() == c.peer_id)
                .unwrap()
                .hostname
                .as_deref(),
            Some("renamed-c")
        );
        assert!(
            audit
                .iter()
                .all(|member| member.original_inviter_peer.is_none()
                    && member.effective_inviter_peer.is_none())
        );
        assert!(forwarder.hostname_records().is_empty());
        assert!(forwarder.member_records().is_empty());
    }

    #[test]
    fn checkpoint_creator_resignation_closes_local_forwarder_without_recording_inviter_lineage() {
        let (a, b, c, config, mut state) = checkpoint_fixture();
        let mut forwarder =
            Forwarder::from_checkpoint_config(&config, &state, &checkpoint_anchor(), 1_000)
                .unwrap();
        checkpoint_mutate(
            &mut state,
            &a,
            MembershipChange::RemoveMember(a.peer_id.clone()),
        );
        let update = forwarder
            .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
            .unwrap();
        forwarder.commit_checkpoint_update(update).unwrap();
        assert_eq!(
            forwarder.checkpoint_sync_state(),
            Some(MembershipSyncState::Excluded)
        );
        assert!(forwarder.authorized_routes().is_empty());
        assert_eq!(forwarder.configured_transport_peers().count(), 0);
        let audit = forwarder.membership_audit().unwrap();
        assert_eq!(audit.len(), 2);
        assert!(audit.iter().all(|member| {
            [b.peer_id.as_str(), c.peer_id.as_str()]
                .contains(&member.transport_peer.to_string().as_str())
        }));
        assert!(
            audit
                .iter()
                .all(|member| member.original_inviter_peer.is_none()
                    && member.effective_inviter_peer.is_none())
        );
        assert!(forwarder.member_records().is_empty());
        assert!(forwarder.effective_hostname_records().unwrap().is_empty());
    }

    #[test]
    fn checkpoint_resync_preserves_survivor_replay_windows_but_readmission_erases_old_sessions() {
        let (a, b, _, config, mut state) = checkpoint_fixture();
        let mut forwarder =
            Forwarder::from_checkpoint_config(&config, &state, &checkpoint_anchor(), 1_000)
                .unwrap();
        let b_overlay = PeerId::from_libp2p(b.peer_id.parse().unwrap());
        forwarder
            .replay_windows
            .insert((b_overlay, 1), ReplayWindow::new(Instant::now()));
        let now = Instant::now();
        state.begin_resync(now, Duration::from_secs(1)).unwrap();
        forwarder
            .commit_checkpoint_update(
                forwarder
                    .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
                    .unwrap(),
            )
            .unwrap();
        assert!(forwarder.replay_windows.contains_key(&(b_overlay, 1)));
        state
            .finish_resync(now + Duration::from_secs(1), 1_000)
            .unwrap();
        forwarder
            .commit_checkpoint_update(
                forwarder
                    .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
                    .unwrap(),
            )
            .unwrap();
        assert!(forwarder.replay_windows.contains_key(&(b_overlay, 1)));
        let packet_revision = forwarder.authorization_revision();
        checkpoint_mutate(
            &mut state,
            &a,
            MembershipChange::RemoveMember(b.peer_id.clone()),
        );
        checkpoint_mutate(
            &mut state,
            &a,
            MembershipChange::UpsertMember(CheckpointMember::new(&b).unwrap()),
        );
        forwarder
            .commit_checkpoint_update(
                forwarder
                    .prepare_checkpoint_update(&state, &checkpoint_anchor(), 1_000)
                    .unwrap(),
            )
            .unwrap();
        assert!(!forwarder.replay_windows.contains_key(&(b_overlay, 1)));
        assert_eq!(forwarder.authorization_revision(), packet_revision + 1);
        assert!(forwarder.take_membership_effective_refresh_pending());
        assert!(forwarder.is_configured_transport_peer(b.peer_id.parse().unwrap()));
    }

    #[test]
    fn fresh_session_ids_do_not_repeat_for_a_fixed_peer() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let config = config_for(remote);
        let ids: std::collections::HashSet<_> = (0..8)
            .map(|_| Forwarder::from_config(&config).unwrap().session_id)
            .collect();
        assert!(!ids.contains(&0));
        assert!(ids.len() > 1, "fresh sessions reused the same identifier");
    }

    #[cfg(target_os = "linux")]
    fn signed_membership_resource_config(count: usize) -> Config {
        use base64::Engine as _;
        assert!([8, 128, MAX_MEMBERSHIP_RECORDS].contains(&count));
        // Deterministic test identities only; never persisted or connected to a network.
        let identity = |index: u64| {
            let mut seed = [0_u8; 32];
            seed[..8].copy_from_slice(&index.to_le_bytes());
            let keypair = Keypair::ed25519_from_bytes(seed).unwrap();
            NodeIdentity::from_private_key(
                &base64::engine::general_purpose::STANDARD
                    .encode(keypair.to_protobuf_encoding().unwrap()),
            )
            .unwrap()
        };
        let root = identity(0);
        let root_peer = root.peer_id.parse().unwrap();
        let mut config = config_for(root_peer);
        config.peers.clear();
        config.network.local_peer = root.peer_id.clone();
        config.network.private_key = Some(root.private_key.clone());
        let mut addresses = std::collections::HashSet::new();
        for index in 0..10_000 {
            let member = identity(index);
            let peer = PeerId::from_libp2p(member.peer_id.parse().unwrap());
            if !addresses.insert(builtin_ipv4(peer)) {
                continue;
            }
            config.network.member_records.push(
                issue_membership_record_at(
                    &root,
                    MembershipRecordOptions {
                        network_name: "lab".to_owned(),
                        member,
                        membership_epoch: 1,
                        sequence: 1,
                        roles: vec![MembershipRole::OverlayMember],
                        route_grants: Vec::new(),
                        expires_at_unix_seconds: None,
                    },
                    1_000,
                )
                .unwrap(),
            );
            if config.network.member_records.len() == count {
                break;
            }
        }
        assert_eq!(config.network.member_records.len(), count);
        config
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "opt-in fresh-process signed membership resource diagnostic"]
    fn measure_forwarder_signed_membership_resources() {
        use base64::Engine as _;
        use sha2::{Digest as _, Sha256};

        let count = std::env::var("P2P_VPN_REVIEW_LEDGER_RECORDS")
            .unwrap_or_else(|_| "128".to_owned())
            .parse::<usize>()
            .unwrap();
        let config = signed_membership_resource_config(count);
        let fingerprint = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(
            serde_json::to_vec(&config.network.member_records).unwrap(),
        ));
        let memory = || {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let kib = |field: &str| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(field))
                    .unwrap()
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
            };
            serde_json::json!({"rss_kib": kib("VmRSS:"), "peak_rss_kib": kib("VmHWM:")})
        };
        let fixture_memory = memory();
        let started = Instant::now();
        let mut forwarder = Forwarder::from_config(&config).unwrap();
        let build_us = started.elapsed().as_micros();
        assert_eq!(forwarder.configured_transport_peers().count(), count - 1);
        let constructed_memory = memory();
        let started = Instant::now();
        for now in 1_001..=1_003 {
            forwarder.refresh_membership_records(now).unwrap();
        }
        let refresh_us = started.elapsed().as_micros();
        let started = Instant::now();
        for _ in 0..3 {
            let stats = forwarder
                .merge_membership_records(&config.network.member_records, 1_003)
                .unwrap();
            assert_eq!(stats.accepted, 0);
            assert_eq!(stats.ignored_stale_or_equal, count);
        }
        let duplicate_merge_us = started.elapsed().as_micros();
        assert_eq!(forwarder.member_records(), config.network.member_records);
        assert_eq!(forwarder.membership_revision(), 0);
        assert_eq!(forwarder.authorization_revision(), 0);
        eprintln!(
            "forwarder_resource_sample {}",
            serde_json::json!({
            "records": count, "ledger_sha256_base64": fingerprint, "refreshes": 3,
                "fixture": fixture_memory, "constructed": constructed_memory,
                "refreshed": memory(), "build_us": build_us, "refresh_us": refresh_us,
                "duplicate_merges": 3, "duplicate_merge_us": duplicate_merge_us,
            })
        );
    }

    #[cfg(all(target_os = "linux", feature = "allocation-review"))]
    #[test]
    #[ignore = "allocation review: run alone in a fresh process with --test-threads=1"]
    fn measure_forwarder_signed_membership_allocations() {
        use crate::allocation_review::{delta, live_bytes, snapshot};
        use base64::Engine as _;
        use sha2::{Digest as _, Sha256};

        let count = std::env::var("P2P_VPN_REVIEW_LEDGER_RECORDS")
            .expect("explicit record count")
            .parse()
            .unwrap();
        let mode = std::env::var("P2P_VPN_REVIEW_LEDGER_EVALUATION")
            .expect("explicit cached or forced evaluation mode");
        assert!(matches!(mode.as_str(), "cached" | "forced"));
        let config = signed_membership_resource_config(count);
        let fingerprint = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(
            serde_json::to_vec(&config.network.member_records).unwrap(),
        ));
        let memory = || {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let kib = |field: &str| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(field))
                    .unwrap()
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
            };
            (kib("VmRSS:"), kib("VmHWM:"))
        };
        // Reserve all observer storage before measuring; serialize only after the final drop.
        let mut cycles = Vec::with_capacity(10);
        for cycle in 1..=10 {
            let rss_before = memory();
            let before = snapshot();
            let started = Instant::now();
            let mut forwarder = Forwarder::from_config(&config).unwrap();
            let build_us = started.elapsed().as_micros();
            let constructed = snapshot();
            let evaluated_at = forwarder.membership_refresh_window.evaluated_at;
            let started = Instant::now();
            for offset in 1..=3 {
                let now = evaluated_at + offset;
                assert!(forwarder.membership_refresh_window.contains(now));
                if mode == "forced" {
                    forwarder.prune_membership_records(now).unwrap();
                } else {
                    forwarder.refresh_membership_records(now).unwrap();
                }
            }
            let refresh_us = started.elapsed().as_micros();
            let refreshed = snapshot();
            assert_eq!(forwarder.configured_transport_peers().count(), count - 1);
            assert_eq!(forwarder.member_records(), config.network.member_records);
            assert_eq!(forwarder.membership_revision(), 0);
            assert_eq!(forwarder.authorization_revision(), 0);
            drop(forwarder);
            let dropped = snapshot();
            cycles.push((
                cycle,
                before,
                constructed,
                refreshed,
                dropped,
                build_us,
                refresh_us,
                rss_before,
                memory(),
            ));
        }
        let initial = cycles[0].1;
        let rows: Vec<_> = cycles.into_iter().map(|(cycle, before, constructed, refreshed,
            dropped, build_us, refresh_us, rss_before, rss_after)| serde_json::json!({
                "cycle": cycle,
                "construct": delta(before, constructed),
                "refresh": delta(constructed, refreshed),
                "drop": delta(refreshed, dropped),
                "whole_cycle": delta(before, dropped),
                "live_bytes_after_drop_from_initial": live_bytes(dropped) - live_bytes(initial),
                "build_us": build_us, "refresh_us": refresh_us,
                "rss_before_kib": rss_before.0, "rss_after_kib": rss_after.0,
                "rss_peak_kib": rss_after.1,
            })).collect();
        eprintln!(
            "forwarder_allocation_sample {}",
            serde_json::json!({
                "schema_version": 1, "records": count, "mode": mode,
                "ledger_sha256_base64": fingerprint, "refreshes_per_cycle": 3,
                "cycles": rows, "allocator": "stats_alloc 0.1.10 wrapping System",
            })
        );
    }

    fn config_for(remote: Libp2pPeerId) -> Config {
        let remote_overlay = PeerId::from_libp2p(remote);
        let local_peer = loop {
            let candidate = Keypair::generate_ed25519().public().to_peer_id();
            let candidate_overlay = PeerId::from_libp2p(candidate);
            if builtin_ipv4(candidate_overlay) != builtin_ipv4(remote_overlay)
                && builtin_ipv6(candidate_overlay) != builtin_ipv6(remote_overlay)
            {
                break candidate.to_string();
            }
        };

        Config {
            network: NetworkConfig {
                dns: crate::dns::DnsConfig::default(),
                name: "lab".to_owned(),
                local_peer,
                private_key: None,
                membership_key: None,
                previous_membership_tags: Vec::new(),
                member_records: Vec::new(),
                vpn_ip: None,
                routes: Vec::new(),
                listen_addresses: Vec::new(),
                external_addresses: Vec::new(),
                bootstrap_peers: Vec::new(),
                discovery: crate::config::DiscoveryConfig::default(),
                relay: crate::config::RelayConfig::default(),
                packet_plane: crate::config::PacketPlaneConfig::default(),
            },
            interface: InterfaceConfig {
                name: "hs0".to_owned(),
                mtu: 1280,
            },
            peers: vec![PeerConfig {
                id: remote.to_string(),
                name: Some("remote".to_owned()),
                ip: None,
                vpn_ip: None,
                addresses: Vec::new(),
                routes: Vec::new(),
            }],
            queue: QueueConfig {
                max_packets_per_peer: 4,
                max_bytes_per_peer: 4096,
                max_packet_age_millis: 1_000,
            },
            resources: ResourceConfig::default(),
        }
    }

    fn record_only_config_for(member: NodeIdentity, roles: Vec<MembershipRole>) -> Config {
        let issuer = NodeIdentity::generate_ed25519().expect("issuer");
        let transport_peer = member.peer_id.parse::<Libp2pPeerId>().expect("member peer");
        let mut config = config_for(transport_peer);
        config.peers.clear();
        config.network.member_records = vec![
            issue_membership_record_at(
                &issuer,
                MembershipRecordOptions {
                    network_name: "lab".to_owned(),
                    member,
                    membership_epoch: 1,
                    sequence: 1,
                    roles,
                    route_grants: Vec::new(),
                    expires_at_unix_seconds: None,
                },
                1_000,
            )
            .expect("member record"),
        ];
        config
    }

    fn local_ipv4(config: &Config) -> Ipv4Addr {
        builtin_ipv4(config.local_peer_id().expect("local peer id"))
    }

    fn local_ipv6(config: &Config) -> Ipv6Addr {
        builtin_ipv6(config.local_peer_id().expect("local peer id"))
    }

    fn ipv4_packet(source: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());
        packet
    }

    fn ipv6_packet(source: Ipv6Addr, destination: Ipv6Addr) -> Vec<u8> {
        let mut packet = vec![0; 40];
        packet[0] = 0x60;
        packet[8..24].copy_from_slice(&source.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        packet
    }

    #[test]
    fn session_id_is_derived_from_local_peer_and_never_zero() {
        assert_eq!(session_id_for_peer(PeerId::from_bytes([0; 32])), 1);
        assert_eq!(
            session_id_for_peer(PeerId::from_bytes([
                0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0
            ])),
            0x1234_5678
        );
    }

    #[test]
    fn packet_endpoints_parse_ipv4_and_ipv6() {
        let source4 = Ipv4Addr::new(100, 64, 1, 2);
        let destination4 = Ipv4Addr::new(100, 64, 3, 4);
        let source6 = Ipv6Addr::LOCALHOST;
        let destination6 = Ipv6Addr::UNSPECIFIED;

        assert_eq!(
            packet_source(&ipv4_packet(source4, destination4)).expect("source"),
            IpAddr::V4(source4)
        );
        assert_eq!(
            packet_destination(&ipv4_packet(source4, destination4)).expect("destination"),
            IpAddr::V4(destination4)
        );
        assert_eq!(
            packet_source(&ipv6_packet(source6, destination6)).expect("source"),
            IpAddr::V6(source6)
        );
        assert_eq!(
            packet_destination(&ipv6_packet(source6, destination6)).expect("destination"),
            IpAddr::V6(destination6)
        );
    }

    #[test]
    fn inbound_packet_must_match_peer_route_ownership() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let packet = ipv4_packet(builtin_ipv4(remote_overlay), local_ipv4(&config));
        let frame = Frame::packet(0, 1, packet).expect("frame");

        assert_eq!(
            forwarder
                .accept_inbound_packet(remote, &frame)
                .expect("packet accepted"),
            frame.payload.as_slice()
        );
    }

    #[test]
    fn local_advertised_routes_include_builtin_host_routes() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let config = config_for(remote);
        let local = config.local_peer_id().expect("local peer");
        let forwarder = Forwarder::from_config(&config).expect("forwarder");

        let advertised = forwarder.local_advertised_routes();
        assert!(advertised.contains(&ControlRoute::new(format!("{}/32", builtin_ipv4(local)), 0)));
        assert!(advertised.contains(&ControlRoute::new(
            format!("{}/128", builtin_ipv6(local)),
            0
        )));
    }

    #[test]
    fn local_hostname_reconciliation_preserves_identity_and_advances_sequence() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let mut config = config_for(remote);
        let identity = NodeIdentity::generate_ed25519().expect("identity");
        config.network.local_peer.clone_from(&identity.peer_id);
        config.network.private_key = Some(identity.private_key.clone());
        config.network.dns.hostname = Some("old-host".to_owned());
        let original_peer = identity.peer_id.clone();
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");

        assert!(
            forwarder
                .reconcile_local_hostname_record(&identity, 1_000)
                .expect("initial claim")
        );
        assert_eq!(forwarder.hostname_records()[0].payload.sequence, 1);
        assert!(
            !forwarder
                .reconcile_local_hostname_record(&identity, 1_001)
                .expect("stable claim")
        );

        forwarder.config.network.dns.hostname = Some("new-host".to_owned());
        assert!(
            forwarder
                .reconcile_local_hostname_record(&identity, 2_000)
                .expect("renamed claim")
        );
        assert_eq!(forwarder.hostname_records().len(), 1);
        assert_eq!(forwarder.hostname_records()[0].payload.hostname, "new-host");
        assert_eq!(forwarder.hostname_records()[0].payload.sequence, 2);
        assert_eq!(forwarder.hostname_records()[0].payload.peer, original_peer);
    }

    #[test]
    fn local_advertised_routes_include_configured_local_prefixes() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let mut config = config_for(remote);
        config.network.routes.push(RouteConfig {
            prefix: "10.41.0.0/24".to_owned(),
            metric: 75,
        });
        let forwarder = Forwarder::from_config(&config).expect("forwarder");

        assert!(
            forwarder
                .local_advertised_routes()
                .contains(&ControlRoute::new("10.41.0.0/24", 75))
        );
    }

    #[test]
    fn outbound_packet_allows_configured_local_route_source() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let mut config = config_for(remote);
        config.network.routes.push(RouteConfig {
            prefix: "10.41.0.0/24".to_owned(),
            metric: 75,
        });
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let packet = ipv4_packet(Ipv4Addr::new(10, 41, 0, 9), builtin_ipv4(remote_overlay));

        let mut queues = PeerQueues::with_packet_ttl(4, 4096, Duration::from_secs(1));
        forwarder
            .enqueue_tun_packet(&mut queues, packet)
            .expect("configured local source accepted");

        assert_eq!(queues.total_stats().queued_packets, 1);
    }

    #[test]
    fn advertised_routes_must_match_configured_peer_ownership() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let mut config = config_for(remote);
        config.peers[0].routes.push(RouteConfig {
            prefix: "10.42.0.0/24".to_owned(),
            metric: 100,
        });
        let forwarder = Forwarder::from_config(&config).expect("forwarder");

        assert!(forwarder.authorizes_advertised_routes(
            remote,
            &[
                ControlRoute::new(format!("{}/32", builtin_ipv4(remote_overlay)), 0),
                ControlRoute::new("10.42.0.0/24", 1),
            ],
        ));
        assert!(
            !forwarder
                .authorizes_advertised_routes(remote, &[ControlRoute::new("10.42.9.0/24", 0)])
        );
        assert!(
            !forwarder
                .authorizes_advertised_routes(remote, &[ControlRoute::new("not-a-prefix", 0)])
        );
    }

    #[test]
    fn advertised_routes_can_match_member_record_route_grants() {
        let issuer = NodeIdentity::generate_ed25519().expect("issuer");
        let member = NodeIdentity::generate_ed25519().expect("member");
        let remote = member.peer_id.parse::<Libp2pPeerId>().expect("member peer");
        let mut config = config_for(remote);
        config.peers.clear();
        config.network.member_records = vec![
            issue_membership_record_at(
                &issuer,
                MembershipRecordOptions {
                    network_name: "lab".to_owned(),
                    member,
                    membership_epoch: 1,
                    sequence: 1,
                    roles: vec![
                        MembershipRole::OverlayMember,
                        MembershipRole::RouteAuthority,
                    ],
                    route_grants: vec![RouteConfig {
                        prefix: "10.42.0.0/24".to_owned(),
                        metric: 100,
                    }],
                    expires_at_unix_seconds: None,
                },
                1_000,
            )
            .expect("member record"),
        ];
        let forwarder = Forwarder::from_config(&config).expect("forwarder");

        assert!(
            forwarder.authorizes_advertised_routes(remote, &[ControlRoute::new("10.42.0.0/24", 1)])
        );
        assert!(
            !forwarder
                .authorizes_advertised_routes(remote, &[ControlRoute::new("10.42.1.0/24", 1)])
        );
    }

    #[test]
    fn merge_membership_records_trusts_local_issuer_for_live_pairing_records() {
        let issuer = NodeIdentity::generate_ed25519().expect("issuer");
        let member = NodeIdentity::generate_ed25519().expect("member");
        let member_peer = member.peer_id.parse::<Libp2pPeerId>().expect("member peer");
        let mut config = config_for(member_peer);
        config.peers.clear();
        config.network.local_peer = issuer.peer_id.clone();
        config.network.private_key = Some(issuer.private_key.clone());
        let incoming = issue_membership_record_at(
            &issuer,
            MembershipRecordOptions {
                network_name: "lab".to_owned(),
                member,
                membership_epoch: 1,
                sequence: 1,
                roles: vec![
                    MembershipRole::OverlayMember,
                    MembershipRole::RouteAuthority,
                ],
                route_grants: vec![RouteConfig {
                    prefix: "10.42.0.0/24".to_owned(),
                    metric: 100,
                }],
                expires_at_unix_seconds: None,
            },
            1_000,
        )
        .expect("live pairing record");
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        assert_eq!(forwarder.membership_revision(), 0);

        let stats = forwarder
            .merge_membership_records(std::slice::from_ref(&incoming), 1_001)
            .expect("merge locally issued record");

        assert_eq!(stats.accepted, 1);
        assert_eq!(forwarder.membership_revision(), 1);
        let stats = forwarder
            .merge_membership_records(&[incoming], 1_001)
            .expect("merge duplicate record");
        assert_eq!(stats.accepted, 0);
        assert_eq!(forwarder.membership_revision(), 1);
        assert!(forwarder.is_configured_transport_peer(member_peer));
        assert!(
            forwarder
                .authorizes_advertised_routes(member_peer, &[ControlRoute::new("10.42.0.0/24", 1)])
        );
    }

    #[test]
    fn membership_refresh_window_matches_full_evaluation_across_time_changes() {
        let issuer = NodeIdentity::generate_ed25519().unwrap();
        let remote = NodeIdentity::generate_ed25519().unwrap();
        let transport = remote.peer_id.parse().unwrap();
        let grant = |member: &NodeIdentity, issued, expires| {
            issue_membership_record_at(
                &issuer,
                MembershipRecordOptions {
                    network_name: "lab".to_owned(),
                    member: member.clone(),
                    membership_epoch: 1,
                    sequence: 1,
                    roles: vec![MembershipRole::OverlayMember],
                    route_grants: Vec::new(),
                    expires_at_unix_seconds: expires,
                },
                issued,
            )
            .unwrap()
        };
        let mut config = config_for(transport);
        config.peers.clear();
        config.network.local_peer = issuer.peer_id.clone();
        config.network.private_key = Some(issuer.private_key.clone());
        config.network.member_records = vec![
            grant(&issuer, 900, Some(1_200)),
            grant(&remote, 1_001, Some(1_100)),
            issue_membership_record_for_subject_at(
                &issuer,
                MembershipRecordIssueOptions {
                    network_name: "lab".to_owned(),
                    member: MembershipRecordSubject::from_identity(&remote).unwrap(),
                    membership_epoch: 1,
                    sequence: 2,
                    revoked: true,
                    roles: Vec::new(),
                    route_grants: Vec::new(),
                    expires_at_unix_seconds: None,
                },
                1_050,
            )
            .unwrap(),
        ];
        let mut forwarder = Forwarder::from_config(&config).unwrap();
        forwarder.commit_reconfigure(
            forwarder
                .prepare_reconfigure(config.clone(), 1_000)
                .unwrap(),
        );
        assert_eq!(
            forwarder.membership_refresh_window.next_transition,
            Some(1_001)
        );
        let mut duplicate_forwarder = Forwarder::from_config(&config).unwrap();
        duplicate_forwarder.commit_reconfigure(
            duplicate_forwarder
                .prepare_reconfigure(config.clone(), 1_000)
                .unwrap(),
        );
        for now in [
            1_000,
            1_001,
            1_050,
            1_099,
            1_100,
            1_100,
            1_200,
            1_300,
            1_099,
            899,
            900,
            1_001,
            u64::MAX,
        ] {
            let before = forwarder.membership_refresh_window;
            let (expected, membership) =
                ForwardingAuthorization::from_records(&config, &config.network.member_records, now)
                    .unwrap();
            let changed = expected != forwarder.authorization;
            let (stats, reported_changed) = forwarder.refresh_membership_records(now).unwrap();
            assert_eq!(stats, MembershipRecordMergeStats::default());
            assert_eq!(reported_changed, changed, "time {now}");
            assert_eq!(forwarder.authorization, expected, "time {now}");
            assert_eq!(forwarder.effective_membership, membership, "time {now}");
            let duplicate_window = duplicate_forwarder.membership_refresh_window;
            let stats = duplicate_forwarder
                .merge_membership_records(&config.network.member_records, now)
                .unwrap();
            assert_eq!(stats.accepted, 0);
            assert_eq!(
                stats.ignored_stale_or_equal,
                config.network.member_records.len()
            );
            assert_eq!(
                duplicate_forwarder.authorization, expected,
                "duplicate time {now}"
            );
            assert_eq!(duplicate_forwarder.effective_membership, membership);
            assert_eq!(
                duplicate_forwarder.take_membership_effective_refresh_pending(),
                changed,
                "duplicate time {now}"
            );
            assert_eq!(
                duplicate_forwarder.membership_refresh_window.evaluated_at,
                if duplicate_window.contains(now) {
                    duplicate_window.evaluated_at
                } else {
                    now
                }
            );
            assert_eq!(forwarder.member_records(), config.network.member_records);
            assert_eq!(
                forwarder.membership_refresh_window.evaluated_at,
                if before.contains(now) {
                    before.evaluated_at
                } else {
                    now
                }
            );
        }
    }

    #[test]
    fn membership_refresh_window_preserves_pending_changes_and_failed_merge_state() {
        let issuer = NodeIdentity::generate_ed25519().unwrap();
        let remote = NodeIdentity::generate_ed25519().unwrap();
        let transport = remote.peer_id.parse().unwrap();
        let mut config = config_for(transport);
        config.peers.clear();
        config.network.local_peer = issuer.peer_id.clone();
        config.network.private_key = Some(issuer.private_key.clone());
        let record = issue_membership_record_at(
            &issuer,
            MembershipRecordOptions {
                network_name: "lab".to_owned(),
                member: remote,
                membership_epoch: 1,
                sequence: 1,
                roles: vec![MembershipRole::OverlayMember],
                route_grants: Vec::new(),
                expires_at_unix_seconds: Some(1_100),
            },
            1_000,
        )
        .unwrap();
        let mut forwarder = Forwarder::from_config(&config).unwrap();
        forwarder
            .merge_membership_records(std::slice::from_ref(&record), 1_000)
            .unwrap();
        let before = forwarder.membership_refresh_window;
        let revision = forwarder.membership_revision();
        let stats = forwarder
            .merge_membership_records(&[record.clone(), record.clone()], 1_050)
            .unwrap();
        assert_eq!(stats.ignored_stale_or_equal, 2);
        assert_eq!(forwarder.membership_refresh_window, before);
        assert_eq!(forwarder.membership_revision(), revision);
        assert!(forwarder.membership_effective_refresh_pending);
        let mut invalid_signature = record.clone();
        invalid_signature.signature.push('!');
        assert!(
            forwarder
                .merge_membership_records(&[invalid_signature], 1_050)
                .is_err()
        );
        let mut invalid = record.clone();
        invalid.payload.sequence += 1;
        assert!(
            forwarder
                .merge_membership_records(&[invalid], 1_099)
                .is_err()
        );
        assert_eq!(forwarder.membership_refresh_window, before);
        assert_eq!(forwarder.membership_revision(), revision);
        assert!(forwarder.refresh_membership_records(1_050).unwrap().1);
        assert!(!forwarder.refresh_membership_records(1_050).unwrap().1);
        assert_eq!(forwarder.membership_refresh_window, before);
        assert!(forwarder.is_configured_transport_peer(transport));
        assert!(forwarder.refresh_membership_records(1_100).unwrap().1);
        assert!(!forwarder.is_configured_transport_peer(transport));

        // Reconfiguration replaces the schedule, even when removing all history.
        forwarder.commit_reconfigure(forwarder.prepare_reconfigure(config, 1_001).unwrap());
        assert_eq!(forwarder.membership_refresh_window.next_transition, None);
        assert_eq!(forwarder.membership_refresh_window.evaluated_at, 1_001);
        assert!(!forwarder.refresh_membership_records(u64::MAX).unwrap().1);
    }

    #[test]
    fn cached_membership_provenance_refresh_does_not_churn_packet_authorization() {
        let issuer = NodeIdentity::generate_ed25519().unwrap();
        let remote = NodeIdentity::generate_ed25519().unwrap();
        let transport = remote.peer_id.parse().unwrap();
        let grant = |member: &NodeIdentity, sequence, issued| {
            issue_membership_record_at(
                &issuer,
                MembershipRecordOptions {
                    network_name: "lab".to_owned(),
                    member: member.clone(),
                    membership_epoch: 1,
                    sequence,
                    roles: vec![MembershipRole::OverlayMember],
                    route_grants: Vec::new(),
                    expires_at_unix_seconds: None,
                },
                issued,
            )
            .unwrap()
        };
        let mut config = config_for(transport);
        config.network.local_peer = issuer.peer_id.clone();
        config.network.private_key = Some(issuer.private_key.clone());
        config.network.member_records = vec![
            grant(&issuer, 1, 900),
            grant(&remote, 1, 900),
            grant(&remote, 2, 1_001),
        ];
        let mut forwarder = Forwarder::from_config(&config).unwrap();
        let packet_revision = forwarder.authorization_revision();
        forwarder.commit_reconfigure(
            forwarder
                .prepare_reconfigure(config.clone(), 1_000)
                .unwrap(),
        );
        assert_eq!(forwarder.membership_revision(), 1);
        let view_revision = forwarder.membership_revision();
        let (_, authority_changed) = forwarder.refresh_membership_records(1_001).unwrap();
        assert!(!authority_changed);
        assert_eq!(forwarder.authorization_revision(), packet_revision);
        assert_eq!(forwarder.membership_revision(), view_revision + 1);
        assert_eq!(forwarder.member_records(), config.network.member_records);
        assert_eq!(
            forwarder
                .effective_membership()
                .overlay_members()
                .find(|member| member.transport_peer == transport)
                .unwrap()
                .sequence,
            2
        );
    }

    #[test]
    fn membership_refresh_activates_retained_future_record_and_advances_revision() {
        let issuer = NodeIdentity::generate_ed25519().expect("issuer");
        let member = NodeIdentity::generate_ed25519().expect("member");
        let member_peer = member.peer_id.parse::<Libp2pPeerId>().expect("member peer");
        let mut config = config_for(member_peer);
        config.peers.clear();
        config.network.local_peer = issuer.peer_id.clone();
        config.network.private_key = Some(issuer.private_key.clone());
        let root = issue_membership_record_at(
            &issuer,
            MembershipRecordOptions {
                network_name: "lab".to_owned(),
                member: issuer.clone(),
                membership_epoch: 1,
                sequence: 1,
                roles: vec![MembershipRole::OverlayMember],
                route_grants: Vec::new(),
                expires_at_unix_seconds: None,
            },
            900,
        )
        .expect("root record");
        let future_grant = issue_membership_record_at(
            &issuer,
            MembershipRecordOptions {
                network_name: "lab".to_owned(),
                member,
                membership_epoch: 1,
                sequence: 1,
                roles: vec![MembershipRole::OverlayMember],
                route_grants: Vec::new(),
                expires_at_unix_seconds: None,
            },
            1_001,
        )
        .expect("future grant");
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");

        forwarder
            .merge_membership_records(&[root], 1_000)
            .expect("root merge");
        forwarder
            .merge_membership_records(&[future_grant], 1_000)
            .expect("future grant merge");
        let retained_revision = forwarder.membership_revision();
        assert!(!forwarder.is_configured_transport_peer(member_peer));

        let (_, effective_changed) = forwarder
            .refresh_membership_records(1_001)
            .expect("membership refresh");

        assert!(effective_changed);
        assert!(forwarder.is_configured_transport_peer(member_peer));
        assert_eq!(
            forwarder.membership_revision(),
            retained_revision.wrapping_add(1)
        );
    }

    #[test]
    fn merge_membership_records_does_not_promote_a_local_delegate_to_root() {
        let root = NodeIdentity::generate_ed25519().expect("root");
        let delegate = NodeIdentity::generate_ed25519().expect("delegate");
        let delegate_peer = delegate
            .peer_id
            .parse::<Libp2pPeerId>()
            .expect("delegate peer");
        let mut config = config_for(delegate_peer);
        config.peers.clear();
        config.network.local_peer = delegate.peer_id.clone();
        config.network.private_key = Some(delegate.private_key.clone());
        config.network.member_records = vec![
            issue_membership_record_at(
                &root,
                MembershipRecordOptions {
                    network_name: "lab".to_owned(),
                    member: root.clone(),
                    membership_epoch: 1,
                    sequence: 1,
                    roles: vec![MembershipRole::OverlayMember],
                    route_grants: Vec::new(),
                    expires_at_unix_seconds: None,
                },
                1_000,
            )
            .expect("root record"),
            issue_membership_record_at(
                &root,
                MembershipRecordOptions {
                    network_name: "lab".to_owned(),
                    member: delegate.clone(),
                    membership_epoch: 1,
                    sequence: 2,
                    roles: vec![MembershipRole::OverlayMember],
                    route_grants: Vec::new(),
                    expires_at_unix_seconds: None,
                },
                1_000,
            )
            .expect("delegate record"),
        ];
        let delegate_self_root = issue_membership_record_at(
            &delegate,
            MembershipRecordOptions {
                network_name: "lab".to_owned(),
                member: delegate.clone(),
                membership_epoch: 1,
                sequence: 3,
                roles: vec![MembershipRole::OverlayMember],
                route_grants: Vec::new(),
                expires_at_unix_seconds: None,
            },
            1_001,
        )
        .expect("delegate self root");
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");

        assert!(matches!(
            forwarder.merge_membership_records(&[delegate_self_root], 1_001),
            Err(ForwardError::MembershipRecord(
                MembershipRecordError::UntrustedIssuer { issuer }
            )) if issuer == delegate.peer_id
        ));
    }

    #[test]
    fn creator_resignation_retains_history_and_delegate_authority() {
        let root = NodeIdentity::generate_ed25519().expect("root");
        let delegate = NodeIdentity::generate_ed25519().expect("delegate");
        let candidate = NodeIdentity::generate_ed25519().expect("candidate");
        let delegate_peer = delegate
            .peer_id
            .parse::<Libp2pPeerId>()
            .expect("delegate peer");
        let mut config = config_for(delegate_peer);
        config.peers.clear();
        config.network.local_peer = delegate.peer_id.clone();
        config.network.private_key = Some(delegate.private_key.clone());
        let root_record = issue_membership_record_at(
            &root,
            MembershipRecordOptions {
                network_name: "lab".to_owned(),
                member: root.clone(),
                membership_epoch: 1,
                sequence: 1,
                roles: vec![MembershipRole::OverlayMember],
                route_grants: Vec::new(),
                expires_at_unix_seconds: None,
            },
            1_000,
        )
        .expect("root record");
        let delegate_record = issue_membership_record_at(
            &root,
            MembershipRecordOptions {
                network_name: "lab".to_owned(),
                member: delegate.clone(),
                membership_epoch: 1,
                sequence: 2,
                roles: vec![MembershipRole::OverlayMember],
                route_grants: Vec::new(),
                expires_at_unix_seconds: None,
            },
            1_000,
        )
        .expect("delegate record");
        let root_revocation = issue_membership_record_for_subject_at(
            &root,
            MembershipRecordIssueOptions {
                network_name: "lab".to_owned(),
                member: MembershipRecordSubject::from_identity(&root).expect("root subject"),
                membership_epoch: 1,
                sequence: 3,
                revoked: true,
                roles: Vec::new(),
                route_grants: Vec::new(),
                expires_at_unix_seconds: None,
            },
            1_100,
        )
        .expect("root revocation");
        config.network.member_records = vec![root_record, delegate_record, root_revocation];
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");

        let stats = forwarder
            .prune_membership_records(1_100)
            .expect("prune revoked trust graph");

        assert_eq!(stats.removed_untrusted, 0);
        assert_eq!(forwarder.member_records().len(), 3);
        assert!(
            forwarder
                .member_records()
                .iter()
                .any(|record| record.payload.revoked)
        );
        let delegated_grant = issue_membership_record_at(
            &delegate,
            MembershipRecordOptions {
                network_name: "lab".to_owned(),
                member: candidate,
                membership_epoch: 1,
                sequence: 4,
                roles: vec![MembershipRole::OverlayMember],
                route_grants: Vec::new(),
                expires_at_unix_seconds: None,
            },
            1_101,
        )
        .expect("delegated grant");
        forwarder
            .merge_membership_records(&[delegated_grant], 1_101)
            .expect("delegate remains authorized");
        assert_eq!(forwarder.member_records().len(), 4);
    }

    #[test]
    fn local_membership_record_is_not_a_transport_peer() {
        let local = NodeIdentity::generate_ed25519().expect("local");
        let local_transport = local
            .peer_id
            .parse::<Libp2pPeerId>()
            .expect("local transport peer");
        let mut config = config_for(Keypair::generate_ed25519().public().to_peer_id());
        config.peers.clear();
        config.network.local_peer = local.peer_id.clone();
        config.network.private_key = Some(local.private_key.clone());
        config.network.member_records = vec![
            issue_membership_record_at(
                &local,
                MembershipRecordOptions {
                    network_name: "lab".to_owned(),
                    member: local.clone(),
                    membership_epoch: 1,
                    sequence: 1,
                    roles: vec![MembershipRole::OverlayMember],
                    route_grants: Vec::new(),
                    expires_at_unix_seconds: None,
                },
                1_000,
            )
            .expect("local member record"),
        ];

        let forwarder = Forwarder::from_config(&config).expect("forwarder");

        assert!(!forwarder.is_configured_transport_peer(local_transport));
        assert_eq!(forwarder.configured_transport_peers().count(), 0);
        assert_eq!(forwarder.local_advertised_routes().len(), 2);
    }

    #[test]
    fn merge_membership_records_routes_packets_to_requested_vpn_ip() {
        let issuer = NodeIdentity::generate_ed25519().expect("issuer");
        let member = NodeIdentity::generate_ed25519().expect("member");
        let member_peer = member.peer_id.parse::<Libp2pPeerId>().expect("member peer");
        let mut config = config_for(member_peer);
        config.peers.clear();
        config.network.local_peer.clear();
        config.network.private_key = Some(issuer.private_key.clone());
        config.network.vpn_ip = Some("10.47.0.1".to_owned());
        let incoming = issue_membership_record_at(
            &issuer,
            MembershipRecordOptions {
                network_name: "lab".to_owned(),
                member,
                membership_epoch: 1,
                sequence: 1,
                roles: vec![
                    MembershipRole::OverlayMember,
                    MembershipRole::RouteAuthority,
                ],
                route_grants: vec![RouteConfig {
                    prefix: "10.47.0.2/32".to_owned(),
                    metric: 0,
                }],
                expires_at_unix_seconds: None,
            },
            1_000,
        )
        .expect("live pairing record");
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");

        let stats = forwarder
            .merge_membership_records(std::slice::from_ref(&incoming), 1_001)
            .expect("merge locally issued record");
        let packet = ipv4_packet(Ipv4Addr::new(10, 47, 0, 1), Ipv4Addr::new(10, 47, 0, 2));
        let prepared = forwarder
            .prepare_tun_packet(packet)
            .expect("packet routes to member requested VPN IP");

        assert_eq!(stats.accepted, 1);
        assert_eq!(prepared.peer(), PeerId::from_libp2p(member_peer));
        config.network.member_records.push(incoming);
        let described = config.compile_route_details().expect("compiled details");
        let resolved = described.resolve("10.47.0.2".parse().unwrap()).unwrap();
        assert_eq!(resolved.route.owner, prepared.peer());
        assert_eq!(resolved.owner.id, member_peer.to_string());
        assert_eq!(resolved.source, crate::route::RouteSource::SignedGrant);
    }

    #[test]
    fn staged_reconfigure_preserves_packet_and_replay_state_until_commit() {
        let original_remote = Keypair::generate_ed25519().public().to_peer_id();
        let added_remote = Keypair::generate_ed25519().public().to_peer_id();
        let mut forwarder =
            Forwarder::from_config(&config_for(original_remote)).expect("forwarder");
        let original_session = forwarder.session_id;
        forwarder.next_sequence = 41;
        forwarder.replay_windows.insert(
            (PeerId::from_libp2p(original_remote), 7),
            ReplayWindow::new(Instant::now()),
        );

        let mut next = forwarder.config().clone();
        next.peers.push(PeerConfig {
            id: added_remote.to_string(),
            name: Some("added".to_owned()),
            ip: None,
            vpn_ip: None,
            addresses: Vec::new(),
            routes: Vec::new(),
        });
        let update = forwarder
            .prepare_reconfigure(next, 1_000)
            .expect("prepare update");

        assert!(!forwarder.is_configured_transport_peer(added_remote));
        assert_eq!(forwarder.session_id, original_session);
        assert_eq!(forwarder.next_sequence, 41);
        assert_eq!(forwarder.replay_window_count(), 1);

        forwarder.commit_reconfigure(update);

        assert!(forwarder.is_configured_transport_peer(added_remote));
        assert_eq!(forwarder.session_id, original_session);
        assert_eq!(forwarder.next_sequence, 41);
        assert_eq!(forwarder.replay_window_count(), 1);
    }

    #[test]
    fn failed_reconfigure_preserves_forwarding_authority_and_revision() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let mut next = config.clone();
        next.peers[0].routes.push(RouteConfig {
            prefix: "invalid-prefix".to_owned(),
            metric: 0,
        });
        assert!(forwarder.prepare_reconfigure(next, 1_000).is_err());
        assert_eq!(forwarder.config(), &config);
        assert_eq!(forwarder.membership_revision(), 0);
        assert_eq!(forwarder.authorization_revision(), 0);
        assert!(forwarder.is_configured_transport_peer(remote));
        let remote_ip = builtin_ipv4(PeerId::from_libp2p(remote));
        assert!(
            forwarder
                .prepare_tun_packet(ipv4_packet(local_ipv4(&config), remote_ip))
                .is_ok()
        );
        let frame =
            Frame::packet(1, 1, ipv4_packet(remote_ip, local_ipv4(&config))).expect("frame");
        assert!(forwarder.accept_inbound_packet(remote, &frame).is_ok());
    }

    #[test]
    fn expiry_replaces_routes_transport_and_packet_authority_together() {
        for expire_local in [false, true] {
            let local = NodeIdentity::generate_ed25519().expect("local");
            let remote = NodeIdentity::generate_ed25519().expect("remote");
            let transport = remote.peer_id.parse::<Libp2pPeerId>().expect("remote peer");
            let remote_ip = builtin_ipv4(PeerId::from_libp2p(transport));
            let mut config = config_for(transport);
            config.network.local_peer = local.peer_id.clone();
            config.network.private_key = Some(local.private_key.clone());
            let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
            for (member, expires) in [(local.clone(), expire_local), (remote, !expire_local)] {
                config.network.member_records.push(
                    issue_membership_record_at(
                        &local,
                        MembershipRecordOptions {
                            network_name: "lab".to_owned(),
                            member,
                            membership_epoch: 1,
                            sequence: 1,
                            roles: vec![MembershipRole::OverlayMember],
                            route_grants: Vec::new(),
                            expires_at_unix_seconds: expires.then_some(1_100),
                        },
                        1_000,
                    )
                    .expect("record"),
                );
            }
            let update = forwarder
                .prepare_reconfigure(config.clone(), 1_099)
                .expect("update");
            forwarder.commit_reconfigure(update);
            let revision = forwarder.membership_revision();
            let authorization_revision = forwarder.authorization_revision();
            let advertised = [ControlRoute::new(format!("{remote_ip}/32"), 0)];
            assert!(forwarder.authorizes_advertised_routes(transport, &advertised));
            let outbound = ipv4_packet(local_ipv4(&config), remote_ip);
            let queued = forwarder
                .prepare_tun_packet(outbound.clone())
                .expect("queued before expiry");
            assert!(
                forwarder
                    .queued_packet_frame_with_mtu(&queued, 1280)
                    .is_ok()
            );
            let frame =
                Frame::packet(1, 1, ipv4_packet(remote_ip, local_ipv4(&config))).expect("frame");
            assert!(forwarder.accept_inbound_packet(transport, &frame).is_ok());

            let (_, changed) = forwarder.refresh_membership_records(1_100).expect("expiry");
            assert!(changed);
            assert_eq!(forwarder.membership_revision(), revision.wrapping_add(1));
            assert_eq!(
                forwarder.authorization_revision(),
                authorization_revision.wrapping_add(1)
            );
            assert_eq!(forwarder.member_records(), config.network.member_records);
            assert!(!forwarder.is_configured_transport_peer(transport));
            assert!(matches!(
                forwarder.queued_packet_frame_with_mtu(&queued, 1280),
                Err(ForwardError::NoTransportPeer(_))
            ));
            assert!(!forwarder.authorizes_advertised_routes(transport, &advertised));
            assert!(matches!(
                forwarder.prepare_tun_packet(outbound),
                Err(ForwardError::NoRoute(_))
            ));
            let frame =
                Frame::packet(1, 2, ipv4_packet(remote_ip, local_ipv4(&config))).expect("frame");
            assert!(
                matches!(forwarder.accept_inbound_packet(transport, &frame), Err(ForwardError::UnauthorizedPeer(peer)) if peer == transport)
            );
            assert!(
                !forwarder
                    .refresh_membership_records(1_100)
                    .expect("stable refresh")
                    .1
            );
            assert_eq!(forwarder.membership_revision(), revision.wrapping_add(1));
            assert_eq!(
                forwarder.authorization_revision(),
                authorization_revision.wrapping_add(1)
            );
        }
    }

    #[test]
    fn queued_packets_revalidate_withdrawn_source_and_destination_routes() {
        for withdraw_source in [true, false] {
            let remote = Keypair::generate_ed25519().public().to_peer_id();
            let mut config = config_for(remote);
            config.network.routes.push(RouteConfig {
                prefix: "192.168.50.0/24".to_owned(),
                metric: 0,
            });
            config.peers[0].routes.push(RouteConfig {
                prefix: "192.168.60.0/24".to_owned(),
                metric: 0,
            });
            let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
            let queued = forwarder
                .prepare_tun_packet(ipv4_packet(
                    "192.168.50.2".parse().unwrap(),
                    "192.168.60.2".parse().unwrap(),
                ))
                .expect("queued");
            assert!(
                forwarder
                    .queued_packet_frame_with_mtu(&queued, 1280)
                    .is_ok()
            );
            if withdraw_source {
                config.network.routes.clear();
            } else {
                config.peers[0].routes.clear();
            }
            let update = forwarder
                .prepare_reconfigure(config, 1_000)
                .expect("withdraw route");
            forwarder.commit_reconfigure(update);
            assert_eq!(forwarder.authorization_revision(), 1);
            assert!(forwarder.is_configured_transport_peer(remote));
            assert!(
                forwarder
                    .queued_packet_frame_with_mtu(&queued, 1280)
                    .is_err(),
                "queueing must not preserve withdrawn route authority"
            );
        }
    }

    #[test]
    fn queued_packet_is_not_sent_to_a_previous_route_owner() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let replacement = Keypair::generate_ed25519().public().to_peer_id();
        let mut config = config_for(remote);
        config.peers[0].routes.push(RouteConfig {
            prefix: "192.168.60.0/24".to_owned(),
            metric: 0,
        });
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let destination = "192.168.60.2".parse().unwrap();
        let queued = forwarder
            .prepare_tun_packet(ipv4_packet(local_ipv4(&config), destination))
            .expect("queued");
        let mut next_owner = config.peers[0].clone();
        next_owner.id = replacement.to_string();
        next_owner.name = Some("replacement".to_owned());
        config.peers[0].routes.clear();
        config.peers.push(next_owner);
        let update = forwarder
            .prepare_reconfigure(config, 1_000)
            .expect("transfer route");
        forwarder.commit_reconfigure(update);
        assert!(forwarder.is_configured_transport_peer(remote));
        assert!(forwarder.is_configured_transport_peer(replacement));
        assert!(
            matches!(forwarder.queued_packet_frame_with_mtu(&queued, 1280),
            Err(ForwardError::NoRoute(target)) if target == IpAddr::V4(destination))
        );
        let source = local_ipv4(forwarder.config());
        assert_eq!(
            forwarder
                .prepare_tun_packet(ipv4_packet(source, destination))
                .expect("new owner route")
                .peer(),
            PeerId::from_libp2p(replacement)
        );
    }

    #[test]
    fn staged_reconfigure_rejects_local_identity_changes() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let forwarder = Forwarder::from_config(&config_for(remote)).expect("forwarder");
        let expected = forwarder.local_peer;
        let mut next = forwarder.config().clone();
        next.network.local_peer = Keypair::generate_ed25519()
            .public()
            .to_peer_id()
            .to_string();

        assert!(matches!(
            forwarder.prepare_reconfigure(next, 1_000),
            Err(ForwardError::LocalPeerChanged { expected: actual_expected, .. })
                if actual_expected == expected
        ));
    }

    #[test]
    fn inbound_packet_accepts_member_record_peer_with_builtin_source() {
        let member = NodeIdentity::generate_ed25519().expect("member");
        let remote = member.peer_id.parse::<Libp2pPeerId>().expect("member peer");
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = record_only_config_for(member, vec![MembershipRole::OverlayMember]);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let packet = ipv4_packet(builtin_ipv4(remote_overlay), local_ipv4(&config));
        let frame = Frame::packet(0, 1, packet).expect("frame");

        assert_eq!(
            forwarder
                .accept_inbound_packet(remote, &frame)
                .expect("packet accepted"),
            frame.payload.as_slice()
        );
    }

    #[test]
    fn inbound_packet_rejects_member_record_without_overlay_member_role() {
        let member = NodeIdentity::generate_ed25519().expect("member");
        let remote = member.peer_id.parse::<Libp2pPeerId>().expect("member peer");
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = record_only_config_for(member, vec![MembershipRole::RouteAuthority]);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let packet = ipv4_packet(builtin_ipv4(remote_overlay), local_ipv4(&config));
        let frame = Frame::packet(0, 1, packet).expect("frame");

        assert!(matches!(
            forwarder.accept_inbound_packet(remote, &frame),
            Err(ForwardError::UnauthorizedPeer(peer)) if peer == remote
        ));
    }

    #[test]
    fn inbound_packet_rejects_source_spoofing() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let mut forwarder = Forwarder::from_config(&config_for(remote)).expect("forwarder");
        let packet = ipv4_packet(Ipv4Addr::new(198, 51, 100, 1), Ipv4Addr::new(100, 64, 9, 9));
        let frame = Frame::packet(0, 1, packet).expect("frame");

        assert!(matches!(
            forwarder.accept_inbound_packet(remote, &frame),
            Err(ForwardError::Route(RouteError::UnauthorizedSource { .. }))
        ));
    }

    #[test]
    fn inbound_packet_must_target_local_overlay_address() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let mut forwarder = Forwarder::from_config(&config_for(remote)).expect("forwarder");
        let packet = ipv4_packet(builtin_ipv4(remote_overlay), Ipv4Addr::new(100, 64, 9, 9));
        let frame = Frame::packet(0, 1, packet).expect("frame");

        assert!(matches!(
            forwarder.accept_inbound_packet(remote, &frame),
            Err(ForwardError::UnauthorizedLocalDestination {
                destination: IpAddr::V4(destination)
            }) if destination == Ipv4Addr::new(100, 64, 9, 9)
        ));
    }

    #[test]
    fn inbound_packet_can_target_configured_local_route() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let mut config = config_for(remote);
        config.network.routes.push(RouteConfig {
            prefix: "10.41.0.0/24".to_owned(),
            metric: 75,
        });
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let packet = ipv4_packet(builtin_ipv4(remote_overlay), Ipv4Addr::new(10, 41, 0, 9));
        let frame = Frame::packet(0, 1, packet).expect("frame");

        assert_eq!(
            forwarder
                .accept_inbound_packet(remote, &frame)
                .expect("packet accepted"),
            frame.payload.as_slice()
        );
    }

    #[test]
    fn inbound_ipv6_packet_can_target_local_overlay_address() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let packet = ipv6_packet(builtin_ipv6(remote_overlay), local_ipv6(&config));
        let frame = Frame::packet(0, 1, packet).expect("frame");

        assert_eq!(
            forwarder
                .accept_inbound_packet(remote, &frame)
                .expect("packet accepted"),
            frame.payload.as_slice()
        );
    }

    #[test]
    fn inbound_packet_rejects_duplicate_sequence_in_session() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let packet = ipv4_packet(builtin_ipv4(remote_overlay), local_ipv4(&config));
        let frame = Frame::packet(7, 42, packet).expect("frame");

        forwarder
            .accept_inbound_packet(remote, &frame)
            .expect("first packet accepted");

        assert!(matches!(
            forwarder.accept_inbound_packet(remote, &frame),
            Err(ForwardError::ReplayedPacket {
                peer,
                session_id: 7,
                sequence: 42
            }) if peer == remote_overlay
        ));
    }

    #[test]
    fn inbound_packet_accepts_out_of_order_sequence_inside_replay_window() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let packet = ipv4_packet(builtin_ipv4(remote_overlay), local_ipv4(&config));
        let later = Frame::packet(7, 42, packet.clone()).expect("later frame");
        let earlier = Frame::packet(7, 41, packet).expect("earlier frame");

        forwarder
            .accept_inbound_packet(remote, &later)
            .expect("later packet accepted");
        forwarder
            .accept_inbound_packet(remote, &earlier)
            .expect("earlier packet accepted");
    }

    #[test]
    fn inbound_packet_rejects_sequence_outside_replay_window() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let packet = ipv4_packet(builtin_ipv4(remote_overlay), local_ipv4(&config));
        let current = Frame::packet(7, 100, packet.clone()).expect("current frame");
        let too_old = Frame::packet(7, 36, packet).expect("old frame");

        forwarder
            .accept_inbound_packet(remote, &current)
            .expect("current packet accepted");

        assert!(matches!(
            forwarder.accept_inbound_packet(remote, &too_old),
            Err(ForwardError::PacketOutsideReplayWindow {
                peer,
                session_id: 7,
                sequence: 36
            }) if peer == remote_overlay
        ));
    }

    #[test]
    fn inbound_stream_or_packet_plane_packet_does_not_use_overlay_replay_window() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let packet = ipv4_packet(builtin_ipv4(remote_overlay), local_ipv4(&config));
        let datagram = Frame::packet(7, 100, packet.clone()).expect("datagram frame");
        let stream = Frame::packet(7, 0, packet).expect("stream frame");

        forwarder
            .accept_inbound_packet(remote, &datagram)
            .expect("datagram packet accepted");

        assert_eq!(
            forwarder
                .accept_inbound_stream_packet(remote, &stream)
                .expect("stream fallback and packet-plane datagrams bypass inner replay"),
            stream.payload.as_slice()
        );
    }

    #[test]
    fn inbound_packet_tracks_replay_windows_per_session() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let packet = ipv4_packet(builtin_ipv4(remote_overlay), local_ipv4(&config));
        let first_session = Frame::packet(7, 42, packet.clone()).expect("first session frame");
        let second_session = Frame::packet(8, 42, packet).expect("second session frame");

        forwarder
            .accept_inbound_packet(remote, &first_session)
            .expect("first session accepted");
        forwarder
            .accept_inbound_packet(remote, &second_session)
            .expect("second session accepted");
    }

    #[test]
    fn replay_window_expires_after_session_ttl() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        forwarder.replay_session_ttl = Duration::from_secs(1);
        let start = Instant::now();

        forwarder
            .accept_sequence_at(remote_overlay, 7, 42, start)
            .expect("sequence accepted");
        assert_eq!(forwarder.replay_window_count(), 1);
        assert!(matches!(
            forwarder.accept_sequence_at(
                remote_overlay,
                7,
                42,
                start + Duration::from_millis(500)
            ),
            Err(ForwardError::ReplayedPacket {
                peer,
                session_id: 7,
                sequence: 42
            }) if peer == remote_overlay
        ));

        assert_eq!(
            forwarder.expire_replay_windows_at(start + Duration::from_secs(2)),
            1
        );
        assert_eq!(forwarder.replay_window_count(), 0);
        forwarder
            .accept_sequence_at(remote_overlay, 7, 42, start + Duration::from_secs(2))
            .expect("expired session starts a fresh replay window");
    }

    #[test]
    fn replay_windows_are_bounded() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        forwarder.max_replay_windows = 1;
        let start = Instant::now();

        forwarder
            .accept_sequence_at(remote_overlay, 7, 42, start)
            .expect("first session accepted");
        forwarder
            .accept_sequence_at(remote_overlay, 8, 42, start + Duration::from_millis(1))
            .expect("second session accepted");

        assert_eq!(forwarder.replay_window_count(), 1);
        forwarder
            .accept_sequence_at(remote_overlay, 7, 42, start + Duration::from_millis(2))
            .expect("oldest evicted session starts fresh");
        assert_eq!(forwarder.replay_window_count(), 1);
    }

    #[test]
    fn replay_windows_share_sequence_space_across_payload_types() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let start = Instant::now();

        forwarder
            .accept_sequence_at(remote_overlay, 7, 16, start)
            .expect("packet sequence accepted");
        forwarder
            .accept_sequence_at(remote_overlay, 7, 128, start + Duration::from_millis(1))
            .expect("probe accepted");

        assert!(matches!(
            forwarder.accept_sequence_at(remote_overlay, 7, 16, start + Duration::from_millis(2)),
            Err(ForwardError::PacketOutsideReplayWindow {
                peer,
                session_id: 7,
                sequence: 16
            }) if peer == remote_overlay
        ));
    }

    #[test]
    fn inbound_keepalive_is_authorized_and_replay_checked() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let mut forwarder = Forwarder::from_config(&config_for(remote)).expect("forwarder");
        let frame = Frame::keepalive(7, 42).expect("frame");

        forwarder
            .accept_inbound_control_frame(remote, &frame, PayloadType::Keepalive)
            .expect("keepalive accepted");

        assert!(matches!(
            forwarder.accept_inbound_control_frame(remote, &frame, PayloadType::Keepalive),
            Err(ForwardError::ReplayedPacket {
                peer,
                session_id: 7,
                sequence: 42
            }) if peer == remote_overlay
        ));
    }

    #[test]
    fn inbound_keepalive_payload_is_rejected_without_consuming_sequence() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let mut forwarder = Forwarder::from_config(&config_for(remote)).expect("forwarder");
        let invalid = Frame::new(PayloadType::Keepalive, 7, 42, vec![1]).expect("frame");
        let valid = Frame::keepalive(7, 42).expect("frame");

        assert!(matches!(
            forwarder.accept_inbound_stream_frame(remote, &invalid),
            Err(ForwardError::UnexpectedPayload(PayloadType::Keepalive))
        ));
        assert!(matches!(
            forwarder.accept_inbound_stream_frame(remote, &valid),
            Ok(InboundStreamFrame::Keepalive)
        ));
    }

    #[test]
    fn inbound_path_probe_is_authorized_and_bounded_by_mtu() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let mut config = config_for(remote);
        config.interface.mtu = 4;
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let accepted = Frame::path_probe(7, 42, vec![1, 2, 3, 4]).expect("probe");
        let rejected = Frame::path_probe(7, 43, vec![1, 2, 3, 4, 5]).expect("probe");

        forwarder
            .accept_inbound_control_frame(remote, &accepted, PayloadType::PathProbe)
            .expect("path probe accepted");

        assert!(matches!(
            forwarder.accept_inbound_control_frame(remote, &rejected, PayloadType::PathProbe),
            Err(ForwardError::PacketTooLarge { actual: 5, max: 4 })
        ));
    }

    #[test]
    fn packet_plane_path_probe_validation_does_not_share_overlay_replay_window() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let start = Instant::now();
        forwarder
            .accept_sequence_at(remote_overlay, 7, 128, start)
            .expect("later packet accepted");
        let probe = Frame::path_probe(7, 1, vec![1, 2, 3, 4]).expect("probe");

        forwarder
            .validate_inbound_packet_plane_control_frame(remote, &probe, PayloadType::PathProbe)
            .expect("outer packet-plane replay protects packet-plane probes");
        assert!(matches!(
            forwarder.accept_inbound_control_frame(remote, &probe, PayloadType::PathProbe),
            Err(ForwardError::PacketOutsideReplayWindow {
                peer,
                session_id: 7,
                sequence: 1,
            }) if peer == remote_overlay
        ));
    }

    #[tokio::test]
    async fn outbound_path_probe_respects_peer_mtu() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let mut node = build_node(&HostConfig {
            identity: crate::identity::NodeIdentity::generate_ed25519().expect("identity"),
            network_name: "lab".to_owned(),
            membership_tag: None,
            mtu: 1280,
            max_concurrent_control_streams: 64,
            max_concurrent_packet_streams: 256,
            listen_addresses: Vec::new(),
            external_addresses: Vec::new(),
            bootstrap_peers: Vec::new(),
            known_peers: Vec::new(),
            relay_reservations: Vec::new(),
            relay_server: false,
            relay_resources: crate::config::RelayResourceConfig::default(),
            resources: crate::config::ResourceConfig::default(),
            discovery: crate::config::DiscoveryConfig::default(),
        })
        .expect("node");

        assert!(matches!(
            forwarder.send_path_probe_with_mtu(
                &mut node.swarm,
                PeerId::from_libp2p(remote),
                4,
                b"probe",
            ),
            Err(ForwardError::PacketTooLarge { actual: 5, max: 4 })
        ));
    }

    #[test]
    fn inbound_control_frame_rejects_unexpected_payload_type() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let mut forwarder = Forwarder::from_config(&config_for(remote)).expect("forwarder");
        let frame = Frame::keepalive(7, 42).expect("frame");

        assert!(matches!(
            forwarder.accept_inbound_control_frame(remote, &frame, PayloadType::PathProbe),
            Err(ForwardError::UnexpectedPayload(PayloadType::Keepalive))
        ));
    }

    #[tokio::test]
    async fn outbound_packet_resolves_destination_to_libp2p_peer() {
        let local_identity = crate::identity::NodeIdentity::generate_ed25519().expect("identity");
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let mut config = config_for(remote);
        config.network.local_peer = local_identity.peer_id.clone();
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let mut node = build_node(&HostConfig {
            identity: local_identity,
            network_name: "lab".to_owned(),
            membership_tag: None,
            mtu: 1280,
            max_concurrent_control_streams: 64,
            max_concurrent_packet_streams: 256,
            listen_addresses: Vec::new(),
            external_addresses: Vec::new(),
            bootstrap_peers: Vec::new(),
            known_peers: Vec::new(),
            relay_reservations: Vec::new(),
            relay_server: false,
            relay_resources: crate::config::RelayResourceConfig::default(),
            resources: crate::config::ResourceConfig::default(),
            discovery: crate::config::DiscoveryConfig::default(),
        })
        .expect("node");
        let packet = ipv4_packet(local_ipv4(&config), builtin_ipv4(remote_overlay));

        let request_id = forwarder
            .send_tun_packet(&mut node.swarm, packet)
            .expect("request id");

        assert_ne!(format!("{request_id:?}"), "");
    }

    #[test]
    fn outbound_packet_can_be_enqueued_before_send() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let mut queues = PeerQueues::new(1, 1280);
        let packet = ipv4_packet(local_ipv4(&config), builtin_ipv4(remote_overlay));

        forwarder
            .enqueue_tun_packet(&mut queues, packet)
            .expect("queued");

        let queued_packet = queues.dequeue().expect("queued packet");
        assert_eq!(queued_packet.peer(), remote_overlay);
        assert_eq!(queued_packet.session_id(), Some(forwarder.session_id));
        assert_eq!(queued_packet.sequence(), 0);
    }

    #[test]
    fn outbound_frame_carries_current_session_and_packet_sequence() {
        let local = PeerId::from_bytes([
            0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0,
        ]);
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let mut config = config_for(remote);
        config.network.local_peer = local.to_string();
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let packet = ipv4_packet(local_ipv4(&config), builtin_ipv4(remote_overlay));
        let mut queues = PeerQueues::new(1, 1280);

        forwarder
            .enqueue_tun_packet(&mut queues, packet)
            .expect("queued");
        let queued_packet = queues.dequeue().expect("queued packet");
        let frame = forwarder.packet_frame(&queued_packet).expect("frame");

        assert_ne!(frame.header.session_id, 0);
        assert_eq!(frame.header.session_id, forwarder.session_id);
        assert_eq!(frame.header.sequence, 0);
        assert_eq!(frame.header.payload_len, 20);
    }

    #[test]
    fn outbound_sequence_wrap_rotates_epoch_without_relabeling_queued_packets() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        forwarder.session_id = 41;
        forwarder.next_sequence = Sequence::MAX;
        let packet = ipv4_packet(local_ipv4(&config), builtin_ipv4(remote_overlay));
        let mut queues = PeerQueues::new(2, 2560);

        forwarder
            .enqueue_tun_packet(&mut queues, packet.clone())
            .expect("last packet in old epoch");
        forwarder
            .enqueue_tun_packet(&mut queues, packet)
            .expect("first packet in new epoch");
        let old_epoch = queues.dequeue().expect("old epoch packet");
        let new_epoch = queues.dequeue().expect("new epoch packet");
        let old_frame = forwarder.packet_frame(&old_epoch).unwrap();
        let new_frame = forwarder.packet_frame(&new_epoch).unwrap();

        assert_eq!(
            (old_frame.header.session_id, old_frame.header.sequence),
            (41, Sequence::MAX)
        );
        assert_eq!(
            (new_frame.header.session_id, new_frame.header.sequence),
            (42, 0)
        );
        assert_eq!((forwarder.session_id, forwarder.next_sequence), (42, 1));
    }

    #[test]
    fn outbound_packet_reports_queue_backpressure() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let config = config_for(remote);
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let mut queues = PeerQueues::new(1, 1280);
        let packet = ipv4_packet(local_ipv4(&config), builtin_ipv4(remote_overlay));

        forwarder
            .enqueue_tun_packet(&mut queues, packet.clone())
            .expect("first packet queued");

        assert!(matches!(
            forwarder.enqueue_tun_packet(&mut queues, packet),
            Err(ForwardError::Enqueue(EnqueueError::QueueFull { .. }))
        ));
    }

    #[tokio::test]
    async fn queued_packet_respects_peer_advertised_mtu() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let local_identity = crate::identity::NodeIdentity::generate_ed25519().expect("identity");
        let mut config = config_for(remote);
        config.network.local_peer = local_identity.peer_id.clone();
        let mut forwarder = Forwarder::from_config(&config).expect("forwarder");
        let mut queues = PeerQueues::new(1, 1280);
        let mut node = build_node(&HostConfig {
            identity: local_identity,
            network_name: "lab".to_owned(),
            membership_tag: None,
            mtu: 1280,
            max_concurrent_control_streams: 64,
            max_concurrent_packet_streams: 256,
            listen_addresses: Vec::new(),
            external_addresses: Vec::new(),
            bootstrap_peers: Vec::new(),
            known_peers: Vec::new(),
            relay_reservations: Vec::new(),
            relay_server: false,
            relay_resources: crate::config::RelayResourceConfig::default(),
            resources: crate::config::ResourceConfig::default(),
            discovery: crate::config::DiscoveryConfig::default(),
        })
        .expect("node");
        let packet = ipv4_packet(local_ipv4(&config), builtin_ipv4(remote_overlay));
        forwarder
            .enqueue_tun_packet(&mut queues, packet)
            .expect("queued");
        let queued_packet = queues.dequeue().expect("queued packet");

        assert!(matches!(
            forwarder.send_queued_packet_with_mtu(&mut node.swarm, &queued_packet, 19),
            Err(ForwardError::PacketTooLarge {
                actual: 20,
                max: 19
            })
        ));
    }

    #[test]
    fn outbound_packet_rejects_local_source_spoofing() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let mut forwarder = Forwarder::from_config(&config_for(remote)).expect("forwarder");
        let mut queues = PeerQueues::new(1, 1280);
        let packet = ipv4_packet(Ipv4Addr::new(198, 51, 100, 1), builtin_ipv4(remote_overlay));

        assert!(matches!(
            forwarder.enqueue_tun_packet(&mut queues, packet),
            Err(ForwardError::UnauthorizedLocalSource {
                source: IpAddr::V4(source)
            }) if source == Ipv4Addr::new(198, 51, 100, 1)
        ));
    }

    #[test]
    fn forwarder_uses_effective_packet_mtu() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let mut config = config_for(remote);
        config.interface.mtu = u16::MAX;
        let forwarder = Forwarder::from_config(&config).expect("forwarder");

        assert_eq!(forwarder.mtu(), usize::from(config.effective_packet_mtu()));
    }

    #[test]
    fn inbound_packet_rejects_payload_length_mismatch() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let mut forwarder = Forwarder::from_config(&config_for(remote)).expect("forwarder");
        let mut frame = Frame::packet(0, 1, vec![0x45; 20]).expect("frame");
        frame.header = Header::new(PayloadType::IpPacket, 0, 1, 19);

        assert!(matches!(
            forwarder.accept_inbound_packet(remote, &frame),
            Err(ForwardError::PayloadLengthMismatch { .. })
        ));
    }

    #[test]
    fn inbound_packet_rejects_unknown_peer() {
        let remote = Keypair::generate_ed25519().public().to_peer_id();
        let other = Keypair::generate_ed25519().public().to_peer_id();
        let remote_overlay = PeerId::from_libp2p(remote);
        let mut forwarder = Forwarder::from_config(&config_for(remote)).expect("forwarder");
        let packet = ipv6_packet(builtin_ipv6(remote_overlay), Ipv6Addr::LOCALHOST);
        let frame = Frame::packet(0, 1, packet).expect("frame");

        assert!(matches!(
            forwarder.accept_inbound_packet(other, &frame),
            Err(ForwardError::UnauthorizedPeer(peer)) if peer == other
        ));
    }
}
