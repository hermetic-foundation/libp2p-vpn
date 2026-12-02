// Copyright 2019 Parity Technologies (UK) Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

mod metadata;
mod peers;
mod pending;
mod retained;

pub use metadata::{QueryInputTooLarge, QueryMetadataLimits, QueryMetadataUsage, QueryStartError};
use pending::{Budget as PendingRpcBudget, PendingRpcs};
pub use pending::{PendingRpcLimits, PendingRpcUsage};
use retained::RetainedPeers;
pub use retained::{QueryLimits, QueryResourceUsage};

use std::{num::NonZeroUsize, task::Context, time::Duration};

use either::Either;
use fnv::FnvHashMap;
use futures::FutureExt;
use futures_timer::Delay;
use libp2p_identity::PeerId;
use libp2p_swarm::ConnectionId;
use peers::{
    closest::{disjoint::ClosestDisjointPeersIter, ClosestPeersIter, ClosestPeersIterConfig},
    fixed::FixedPeersIter,
    PeersIterState,
};
use web_time::Instant;

use crate::{
    behaviour::PeerInfo,
    kbucket::{Key, KeyBytes},
    QueryInfo, ALPHA_VALUE, K_VALUE,
};

/// A `QueryPool` provides an aggregate state machine for driving `Query`s to completion.
///
/// Internally, a `Query` is in turn driven by an underlying `QueryPeerIter`
/// that determines the peer selection strategy, i.e. the order in which the
/// peers involved in the query should be contacted.
pub(crate) struct QueryPool {
    next_id: usize,
    config: QueryConfig,
    queries: FnvHashMap<QueryId, Query>,
    rejected: u64,
    rejected_inputs: u64,
    lifecycle: QueryLifecycleUsage,
    pending_rpc_budget: Option<PendingRpcBudget>,
    deadline: Option<(Instant, Delay)>,
}

/// Synchronous rejection before starting a query in a capacity-limited pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("Kademlia query capacity exhausted")]
pub struct QueryCapacityError;

/// Counts every retained pool entry, including finished-but-not-retired queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryPoolUsage {
    pub retained: usize,
    pub capacity: Option<usize>,
    pub rejected: u64,
}

/// Cumulative phase ownership and request outcomes, including retired queries.
/// Multi-stage operations can admit and retire several phases with the same ID.
/// Completion includes explicit finish; it does not imply application success.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueryLifecycleUsage {
    pub admitted_phases: u64,
    pub retired_phases: u64,
    pub completed_phases: u64,
    pub timed_out_phases: u64,
    pub cancelled_phases: u64,
    pub requests: u64,
    pub successes: u64,
    pub failures: u64,
}

/// All pool-owned peer caches, including finished-but-not-retired phases.
/// Maxima describe currently retained queries, not historical high-water marks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueryResourceSnapshot {
    pub bounded_queries: usize,
    pub candidates: usize,
    pub address_bytes: usize,
    pub max_candidates: usize,
    pub max_address_bytes: usize,
    pub rejected_reports: usize,
}

/// The observable states emitted by [`QueryPool::poll`].
pub(crate) enum QueryPoolState<'a> {
    /// The pool is idle, i.e. there are no queries to process.
    Idle,
    /// At least one query is waiting for results. `Some(request)` indicates
    /// that a new request is now being waited on.
    Waiting(Option<(&'a mut Query, PeerId)>),
    /// A query has finished.
    Finished(Query),
    /// A query has timed out.
    Timeout(Query),
}

impl QueryPool {
    /// Creates a new `QueryPool` with the given configuration.
    pub(crate) fn new(config: QueryConfig) -> Self {
        QueryPool {
            pending_rpc_budget: config.pending_rpc_limits.map(PendingRpcBudget::new),
            next_id: 0,
            config,
            queries: Default::default(),
            rejected: 0,
            rejected_inputs: 0,
            lifecycle: QueryLifecycleUsage::default(),
            deadline: None,
        }
    }

    /// Gets a reference to the `QueryConfig` used by the pool.
    pub(crate) fn config(&self) -> &QueryConfig {
        &self.config
    }

    /// Returns an iterator over the queries in the pool.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Query> {
        self.queries.values()
    }

    /// Counts all retained entries, including finished queries awaiting polling.
    pub(crate) fn size(&self) -> usize {
        self.queries.len()
    }

    pub(crate) fn usage(&self) -> QueryPoolUsage {
        QueryPoolUsage {
            retained: self.queries.len(),
            capacity: self.config.capacity.map(NonZeroUsize::get),
            rejected: self.rejected,
        }
    }

    pub(crate) fn pending_rpc_usage(&self) -> PendingRpcUsage {
        self.pending_rpc_budget
            .as_ref()
            .map_or_else(PendingRpcUsage::default, PendingRpcBudget::usage)
    }

    pub(crate) fn lifecycle_usage(&self) -> QueryLifecycleUsage {
        let mut usage = self.lifecycle;
        for query in self.queries.values() {
            usage.requests = usage
                .requests
                .saturating_add(u64::from(query.stats.requests));
            usage.successes = usage
                .successes
                .saturating_add(u64::from(query.stats.success));
            usage.failures = usage
                .failures
                .saturating_add(u64::from(query.stats.failure));
        }
        usage
    }

    pub(crate) fn resource_snapshot(&self) -> QueryResourceSnapshot {
        let mut snapshot = QueryResourceSnapshot::default();
        for query in self.queries.values() {
            if let Some(usage) = query.peers.addresses.usage() {
                snapshot.bounded_queries += 1;
                snapshot.candidates = snapshot.candidates.saturating_add(usage.candidates);
                snapshot.address_bytes = snapshot.address_bytes.saturating_add(usage.address_bytes);
                snapshot.max_candidates = snapshot.max_candidates.max(usage.candidates);
                snapshot.max_address_bytes = snapshot.max_address_bytes.max(usage.address_bytes);
                snapshot.rejected_reports =
                    snapshot.rejected_reports.saturating_add(usage.rejected);
            }
        }
        snapshot
    }

    pub(crate) fn check_capacity(&mut self) -> Result<(), QueryCapacityError> {
        if self
            .config
            .capacity
            .is_some_and(|capacity| self.queries.len() >= capacity.get())
        {
            self.rejected = self.rejected.saturating_add(1);
            return Err(QueryCapacityError);
        }
        Ok(())
    }

    pub(crate) fn check_input(&mut self, bytes: usize) -> Result<(), QueryInputTooLarge> {
        if let Some(limits) = self.config.metadata_limits {
            if bytes > limits.payload_bytes {
                self.rejected_inputs = self.rejected_inputs.saturating_add(1);
                return Err(QueryInputTooLarge {
                    bytes,
                    limit: limits.payload_bytes,
                });
            }
        }
        Ok(())
    }

    pub(crate) fn metadata_usage(&self) -> QueryMetadataUsage {
        let mut usage = QueryMetadataUsage {
            rejected_inputs: self.rejected_inputs,
            ..Default::default()
        };
        for query in self.queries.values() {
            query.info.add_metadata_usage(&mut usage);
            if let QueryPeerIter::Fixed(iter) = &query.peers.peer_iter {
                usage.fixed_peer_slots += iter.capacity();
            }
        }
        usage
    }

    /// Returns an iterator that allows modifying each query in the pool.
    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = &mut Query> {
        self.queries.values_mut()
    }

    /// Adds a query to the pool that contacts a fixed set of peers.
    pub(crate) fn add_fixed<I>(&mut self, peers: I, info: QueryInfo) -> QueryId
    where
        I: IntoIterator<Item = PeerId>,
    {
        let id = self.next_query_id();
        self.continue_fixed(id, peers, info);
        id
    }

    /// Continues an earlier query with a fixed set of peers, reusing
    /// the given query ID, which must be from a query that finished
    /// earlier.
    pub(crate) fn continue_fixed<I>(&mut self, id: QueryId, peers: I, mut info: QueryInfo)
    where
        I: IntoIterator<Item = PeerId>,
    {
        assert!(!self.queries.contains_key(&id));
        if self.check_capacity().is_err() {
            return;
        }
        if self.check_input(info.input_bytes()).is_err() {
            return;
        }
        if let Some(limits) = self.config.metadata_limits {
            info.normalize_metadata(limits);
        }
        let parallelism = self.config.replication_factor;
        let mut retained = RetainedPeers::new(self.config.limits);
        let peers = peers
            .into_iter()
            .filter(|peer| retained.admit(*peer))
            .take(
                self.config
                    .limits
                    .map_or(usize::MAX, |limits| limits.candidates),
            )
            .collect::<Vec<_>>();
        // In-place collection can preserve the caller's allocation through filter/take.
        let peers = if self.config.limits.is_some() {
            peers.into_boxed_slice().into_vec()
        } else {
            peers
        };
        let peer_iter = QueryPeerIter::Fixed(FixedPeersIter::new(peers, parallelism));
        let query = Query::new(
            id,
            peer_iter,
            info,
            retained,
            self.pending_rpc_budget.clone(),
        );
        self.queries.insert(id, query);
        self.lifecycle.admitted_phases = self.lifecycle.admitted_phases.saturating_add(1);
    }

    /// Adds a query to the pool that iterates towards the closest peers to the target.
    pub(crate) fn add_iter_closest<T, I>(&mut self, target: T, peers: I, info: QueryInfo) -> QueryId
    where
        T: Into<KeyBytes> + Clone,
        I: IntoIterator<Item = Key<PeerId>>,
    {
        let id = self.next_query_id();
        self.continue_iter_closest(id, target, peers, info);
        id
    }

    /// Adds a query to the pool that iterates towards the closest peers to the target.
    pub(crate) fn continue_iter_closest<T, I>(
        &mut self,
        id: QueryId,
        target: T,
        peers: I,
        mut info: QueryInfo,
    ) where
        T: Into<KeyBytes> + Clone,
        I: IntoIterator<Item = Key<PeerId>>,
    {
        assert!(!self.queries.contains_key(&id));
        if self.check_capacity().is_err() {
            return;
        }
        if self.check_input(info.input_bytes()).is_err() {
            return;
        }
        if let Some(limits) = self.config.metadata_limits {
            info.normalize_metadata(limits);
        }
        let num_results = match info {
            QueryInfo::GetClosestPeers {
                num_results: val, ..
            } => val,
            QueryInfo::Bootstrap { .. } => K_VALUE,
            _ => self.config.replication_factor,
        };

        let cfg = ClosestPeersIterConfig {
            num_results,
            parallelism: self.config.parallelism,
            ..ClosestPeersIterConfig::default()
        };

        let mut retained = RetainedPeers::new(self.config.limits);
        let peers = peers
            .into_iter()
            .take(K_VALUE.get())
            .filter(|peer| retained.admit(*peer.preimage()))
            .collect::<Vec<_>>();

        let peer_iter = if self.config.disjoint_query_paths {
            QueryPeerIter::ClosestDisjoint(ClosestDisjointPeersIter::with_config(
                cfg, target, peers,
            ))
        } else {
            QueryPeerIter::Closest(ClosestPeersIter::with_config(cfg, target, peers))
        };

        let query = Query::new(
            id,
            peer_iter,
            info,
            retained,
            self.pending_rpc_budget.clone(),
        );
        self.queries.insert(id, query);
        self.lifecycle.admitted_phases = self.lifecycle.admitted_phases.saturating_add(1);
    }

    pub(crate) fn next_query_id(&mut self) -> QueryId {
        let id = QueryId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    /// Returns a reference to a query with the given ID, if it is in the pool.
    pub(crate) fn get(&self, id: &QueryId) -> Option<&Query> {
        self.queries.get(id)
    }

    /// Returns a mutablereference to a query with the given ID, if it is in the pool.
    pub(crate) fn get_mut(&mut self, id: &QueryId) -> Option<&mut Query> {
        self.queries.get_mut(id)
    }

    fn remove(&mut self, id: &QueryId) -> Option<Query> {
        let query = self.queries.remove(id);
        if let Some(query) = &query {
            self.lifecycle.retired_phases = self.lifecycle.retired_phases.saturating_add(1);
            self.lifecycle.requests = self
                .lifecycle
                .requests
                .saturating_add(u64::from(query.stats.requests));
            self.lifecycle.successes = self
                .lifecycle
                .successes
                .saturating_add(u64::from(query.stats.success));
            self.lifecycle.failures = self
                .lifecycle
                .failures
                .saturating_add(u64::from(query.stats.failure));
        }
        if self.queries.is_empty() {
            self.deadline = None;
        }
        query
    }

    pub(crate) fn cancel(&mut self, id: &QueryId) -> Option<Query> {
        let query = self.remove(id)?;
        self.lifecycle.cancelled_phases = self.lifecycle.cancelled_phases.saturating_add(1);
        Some(query)
    }

    pub(crate) fn referral_dial_lost(&mut self, connection: ConnectionId) {
        for query in self.queries.values_mut() {
            if query.referral_dial.is_some_and(|(id, _)| id == connection) {
                query.referral_dial = None;
            }
        }
    }

    /// Start deadlines and find terminal work even while the behaviour queue is busy.
    pub(crate) fn next_retiring(&mut self, now: Instant) -> Option<QueryId> {
        let mut retiring = None;
        for (&id, query) in &mut self.queries {
            query.stats.start.get_or_insert(now);
            if retiring.is_none()
                && (query.is_finished()
                    || query.deadline(self.config.timeout).is_some_and(|at| now >= at))
            {
                retiring = Some(id);
            }
        }
        retiring
    }

    pub(crate) fn remove_with_end(&mut self, id: &QueryId, now: Instant) -> Option<Query> {
        let mut query = self.remove(id)?;
        if query.is_finished() {
            self.lifecycle.completed_phases = self.lifecycle.completed_phases.saturating_add(1);
        } else {
            self.lifecycle.timed_out_phases = self.lifecycle.timed_out_phases.saturating_add(1);
        }
        query.stats.end = Some(now);
        Some(query)
    }

    /// Polls the pool to advance the queries.
    pub(crate) fn poll(
        &mut self,
        now: Instant,
        cx: &mut Context<'_>,
        mut prefer: Option<impl FnMut(&PeerId) -> bool>,
    ) -> QueryPoolState<'_> {
        let mut finished = None;
        let mut timeout = None;
        let mut waiting = None;

        for (&query_id, query) in self.queries.iter_mut() {
            if query.stats.requests == 0 {
                if let (Some(eligible), QueryPeerIter::Closest(iter)) =
                    (prefer.as_mut(), &mut query.peers.peer_iter)
                {
                    iter.prefer_connected(eligible);
                }
            }
            query.stats.start = query.stats.start.or(Some(now));
            // A supply of new candidates must not let a query outlive its deadline.
            // Explicit completion still takes precedence over timeout delivery.
            if !query.is_finished()
                && query
                    .deadline(self.config.timeout)
                    .is_some_and(|at| now >= at)
            {
                timeout = Some(query_id);
                break;
            }
            if query.referral_dial.is_some_and(|(_, until)| now < until) && !query.is_finished() {
                continue;
            }
            query.referral_dial = None;
            match query.next(now) {
                PeersIterState::Finished => {
                    finished = Some(query_id);
                    break;
                }
                PeersIterState::Waiting(Some(peer_id)) => {
                    let peer = peer_id.into_owned();
                    waiting = Some((query_id, peer));
                    break;
                }
                PeersIterState::Waiting(None) | PeersIterState::WaitingAtCapacity => {}
            }
        }

        if let Some((query_id, peer_id)) = waiting {
            let query = self.queries.get_mut(&query_id).expect("s.a.");
            return QueryPoolState::Waiting(Some((query, peer_id)));
        }

        if let Some(query_id) = finished {
            let query = self.remove_with_end(&query_id, now).expect("s.a.");
            return QueryPoolState::Finished(query);
        }

        if let Some(query_id) = timeout {
            let query = self.remove_with_end(&query_id, now).expect("s.a.");
            return QueryPoolState::Timeout(query);
        }

        if self.queries.is_empty() {
            self.deadline = None;
            QueryPoolState::Idle
        } else {
            // One timer for the pool also retires work whose handler rejection
            // report was dropped. No peer traffic is required to drive expiry.
            let at = self
                .queries
                .values()
                .filter_map(|query| {
                    let deadline = query.deadline(self.config.timeout)?;
                    if let Some((_, until)) = query.referral_dial {
                        return Some(until.min(deadline));
                    }
                    let peer_deadline = if prefer.is_some() || query.deadline_override.is_some() {
                        match &query.peers.peer_iter {
                            QueryPeerIter::Closest(iter) => iter.waiting_deadline(),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    Some(peer_deadline.map_or(deadline, |peer| peer.min(deadline)))
                })
                .min()
                .expect("waiting queries have started");
            let remaining = at.saturating_duration_since(now);
            let (armed_at, timer) = self
                .deadline
                .get_or_insert_with(|| (at, Delay::new(remaining)));
            if *armed_at != at {
                *armed_at = at;
                timer.reset(remaining);
            }
            if timer.poll_unpin(cx).is_ready() {
                // The deadline may have elapsed after `now` was sampled.
                cx.waker().wake_by_ref();
            }
            QueryPoolState::Waiting(None)
        }
    }
}

/// Unique identifier for an active query.
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub struct QueryId(usize);

impl std::fmt::Display for QueryId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The configuration for queries in a `QueryPool`.
#[derive(Debug, Clone)]
pub(crate) struct QueryConfig {
    pub(crate) metadata_limits: Option<QueryMetadataLimits>,
    pub(crate) pending_rpc_limits: Option<PendingRpcLimits>,
    pub(crate) capacity: Option<NonZeroUsize>,
    pub(crate) limits: Option<QueryLimits>,
    /// Timeout of a single query.
    ///
    /// See [`crate::behaviour::Config::set_query_timeout`] for details.
    pub(crate) timeout: Duration,
    /// The replication factor to use.
    ///
    /// See [`crate::behaviour::Config::set_replication_factor`] for details.
    pub(crate) replication_factor: NonZeroUsize,
    /// Allowed level of parallelism for iterative queries.
    ///
    /// See [`crate::behaviour::Config::set_parallelism`] for details.
    pub(crate) parallelism: NonZeroUsize,
    /// Whether to use disjoint paths on iterative lookups.
    ///
    /// See [`crate::behaviour::Config::disjoint_query_paths`] for details.
    pub(crate) disjoint_query_paths: bool,
}

impl Default for QueryConfig {
    fn default() -> Self {
        QueryConfig {
            metadata_limits: None,
            pending_rpc_limits: None,
            capacity: None,
            limits: None,
            timeout: Duration::from_secs(60),
            replication_factor: NonZeroUsize::new(K_VALUE.get()).expect("K_VALUE > 0"),
            parallelism: ALPHA_VALUE,
            disjoint_query_paths: false,
        }
    }
}

/// A query in a `QueryPool`.
pub(crate) struct Query {
    /// The unique ID of the query.
    id: QueryId,
    deadline_override: Option<Instant>,
    referral_dial: Option<(ConnectionId, Instant)>,
    /// The peer iterator that drives the query state.
    pub(crate) peers: QueryPeers,
    /// Execution statistics of the query.
    pub(crate) stats: QueryStats,
    /// The query-specific state.
    pub(crate) info: QueryInfo,
    /// A map of pending requests to peers.
    ///
    /// A request is pending if the targeted peer is not currently connected
    /// and these requests are sent as soon as a connection to the peer is established.
    pub(crate) pending_rpcs: PendingRpcs,
}

/// The peer iterator that drives the query state,
pub(crate) struct QueryPeers {
    /// Addresses of peers discovered during a query.
    pub(crate) addresses: RetainedPeers,
    /// The peer iterator that drives the query state.
    peer_iter: QueryPeerIter,
}

impl QueryPeers {
    /// Consumes the peers iterator, producing a final `Iterator` over the discovered `PeerId`s.
    pub(crate) fn into_peerids_iter(self) -> impl Iterator<Item = PeerId> {
        match self.peer_iter {
            QueryPeerIter::Closest(iter) => Either::Left(Either::Left(iter.into_result())),
            QueryPeerIter::ClosestDisjoint(iter) => Either::Left(Either::Right(iter.into_result())),
            QueryPeerIter::Fixed(iter) => Either::Right(iter.into_result()),
        }
    }

    /// Consumes the peers iterator, producing a final `Iterator` over the discovered `PeerId`s
    /// with their matching `Multiaddr`s.
    pub(crate) fn into_peerinfos_iter(mut self) -> impl Iterator<Item = PeerInfo> {
        match self.peer_iter {
            QueryPeerIter::Closest(iter) => Either::Left(Either::Left(iter.into_result())),
            QueryPeerIter::ClosestDisjoint(iter) => Either::Left(Either::Right(iter.into_result())),
            QueryPeerIter::Fixed(iter) => Either::Right(iter.into_result()),
        }
        .map(move |peer_id| {
            let addrs = self.addresses.remove(&peer_id).unwrap_or_default().to_vec();
            PeerInfo { peer_id, addrs }
        })
    }
}

/// The peer selection strategies that can be used by queries.
enum QueryPeerIter {
    Closest(ClosestPeersIter),
    ClosestDisjoint(ClosestDisjointPeersIter),
    Fixed(FixedPeersIter),
}

impl Query {
    /// Creates a new query without starting it.
    fn new(
        id: QueryId,
        peer_iter: QueryPeerIter,
        info: QueryInfo,
        retained: RetainedPeers,
        pending_rpc_budget: Option<PendingRpcBudget>,
    ) -> Self {
        Query {
            id,
            deadline_override: None,
            referral_dial: None,
            info,
            peers: QueryPeers {
                addresses: retained,
                peer_iter,
            },
            pending_rpcs: PendingRpcs::new(pending_rpc_budget),
            stats: QueryStats::empty(),
        }
    }

    /// Gets the unique ID of the query.
    pub(crate) fn id(&self) -> QueryId {
        self.id
    }

    /// Gets the current execution statistics of the query.
    pub(crate) fn stats(&self) -> &QueryStats {
        &self.stats
    }

    pub(crate) fn has_expired(&self, timeout: Duration) -> bool {
        self.deadline(timeout)
            .is_some_and(|at| Instant::now() >= at)
    }

    fn deadline(&self, timeout: Duration) -> Option<Instant> {
        let default = self.stats.start.map(|start| start + timeout);
        match (default, self.deadline_override) {
            (Some(default), Some(earlier)) => Some(default.min(earlier)),
            (None, deadline) | (deadline, None) => deadline,
        }
    }

    pub(crate) fn bound_iterative_lookup(&mut self, deadline: Instant, contact_timeout: Duration) {
        self.deadline_override = Some(deadline);
        if let QueryPeerIter::Closest(iter) = &mut self.peers.peer_iter {
            iter.set_peer_timeout(contact_timeout);
        }
    }

    pub(crate) fn wait_for_provider_dial(&mut self, id: ConnectionId, contact_timeout: Duration) {
        let now = Instant::now();
        if let Some(latest) = self.deadline_override
            .and_then(|deadline| deadline.checked_sub(contact_timeout))
            .filter(|latest| *latest > now)
        {
            self.referral_dial = Some((id, latest.min(now + contact_timeout)));
        }
    }

    /// Informs the query that the attempt to contact `peer` failed.
    pub(crate) fn on_failure(&mut self, peer: &PeerId) {
        self.pending_rpcs.remove_peer(peer);
        let updated = match &mut self.peers.peer_iter {
            QueryPeerIter::Closest(iter) => iter.on_failure(peer),
            QueryPeerIter::ClosestDisjoint(iter) => iter.on_failure(peer),
            QueryPeerIter::Fixed(iter) => iter.on_failure(peer),
        };
        if updated {
            self.stats.failure += 1;
        }
    }

    /// Informs the query that the attempt to contact `peer` succeeded,
    /// possibly resulting in new peers that should be incorporated into
    /// the query, if applicable.
    pub(crate) fn on_success<I>(&mut self, peer: &PeerId, new_peers: I) -> bool
    where
        I: IntoIterator<Item = PeerId>,
    {
        self.pending_rpcs.remove_peer(peer);
        let updated = match &mut self.peers.peer_iter {
            QueryPeerIter::Closest(iter) => iter.on_success(peer, new_peers),
            QueryPeerIter::ClosestDisjoint(iter) => iter.on_success(peer, new_peers),
            QueryPeerIter::Fixed(iter) => iter.on_success(peer),
        };
        if updated {
            self.stats.success += 1;
        }
        updated
    }

    /// Advances the state of the underlying peer iterator.
    fn next(&mut self, now: Instant) -> PeersIterState<'_> {
        let state = match &mut self.peers.peer_iter {
            QueryPeerIter::Closest(iter) => iter.next(now),
            QueryPeerIter::ClosestDisjoint(iter) => iter.next(now),
            QueryPeerIter::Fixed(iter) => iter.next(),
        };

        if let PeersIterState::Waiting(Some(_)) = state {
            self.stats.requests += 1;
        }

        state
    }

    /// Tries to (gracefully) finish the query prematurely, providing the peers
    /// that are no longer of interest for further progress of the query.
    ///
    /// A query may require that in order to finish gracefully a certain subset
    /// of peers must be contacted. E.g. in the case of disjoint query paths a
    /// query may only finish gracefully if every path contacted a peer whose
    /// response permits termination of the query. The given peers are those for
    /// which this is considered to be the case, i.e. for which a termination
    /// condition is satisfied.
    ///
    /// Returns `true` if the query did indeed finish, `false` otherwise. In the
    /// latter case, a new attempt at finishing the query may be made with new
    /// `peers`.
    ///
    /// A finished query immediately stops yielding new peers to contact and
    /// will be reported by [`QueryPool::poll`] via
    /// [`QueryPoolState::Finished`].
    pub(crate) fn try_finish<'a, I>(&mut self, peers: I) -> bool
    where
        I: IntoIterator<Item = &'a PeerId>,
    {
        match &mut self.peers.peer_iter {
            QueryPeerIter::Closest(iter) => {
                iter.finish();
                true
            }
            QueryPeerIter::ClosestDisjoint(iter) => iter.finish_paths(peers),
            QueryPeerIter::Fixed(iter) => {
                iter.finish();
                true
            }
        }
    }

    /// Finishes the query prematurely.
    ///
    /// A finished query immediately stops yielding new peers to contact and will be
    /// reported by [`QueryPool::poll`] via [`QueryPoolState::Finished`].
    pub(crate) fn finish(&mut self) {
        match &mut self.peers.peer_iter {
            QueryPeerIter::Closest(iter) => iter.finish(),
            QueryPeerIter::ClosestDisjoint(iter) => iter.finish(),
            QueryPeerIter::Fixed(iter) => iter.finish(),
        }
    }

    /// Checks whether the query has finished.
    ///
    /// A finished query is eventually reported by `QueryPool::next()` and
    /// removed from the pool.
    pub(crate) fn is_finished(&self) -> bool {
        match &self.peers.peer_iter {
            QueryPeerIter::Closest(iter) => iter.is_finished(),
            QueryPeerIter::ClosestDisjoint(iter) => iter.is_finished(),
            QueryPeerIter::Fixed(iter) => iter.is_finished(),
        }
    }
}

/// Execution statistics of a query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryStats {
    requests: u32,
    success: u32,
    failure: u32,
    start: Option<Instant>,
    end: Option<Instant>,
}

impl QueryStats {
    pub fn empty() -> Self {
        QueryStats {
            requests: 0,
            success: 0,
            failure: 0,
            start: None,
            end: None,
        }
    }

    /// Gets the total number of requests initiated by the query.
    pub fn num_requests(&self) -> u32 {
        self.requests
    }

    /// Gets the number of successful requests.
    pub fn num_successes(&self) -> u32 {
        self.success
    }

    /// Gets the number of failed requests.
    pub fn num_failures(&self) -> u32 {
        self.failure
    }

    /// Gets the number of pending requests.
    ///
    /// > **Note**: A query can finish while still having pending
    /// > requests, if the termination conditions are already met.
    pub fn num_pending(&self) -> u32 {
        self.requests - (self.success + self.failure)
    }

    /// Gets the duration of the query.
    ///
    /// If the query has not yet finished, the duration is measured from the
    /// start of the query to the current instant.
    ///
    /// If the query did not yet start (i.e. yield the first peer to contact),
    /// `None` is returned.
    pub fn duration(&self) -> Option<Duration> {
        if let Some(s) = self.start {
            if let Some(e) = self.end {
                Some(e - s)
            } else {
                Some(Instant::now() - s)
            }
        } else {
            None
        }
    }

    /// Merges these stats with the given stats of another query,
    /// e.g. to accumulate statistics from a multi-phase query.
    ///
    /// Counters are merged cumulatively while the instants for
    /// start and end of the queries are taken as the minimum and
    /// maximum, respectively.
    pub fn merge(self, other: QueryStats) -> Self {
        QueryStats {
            requests: self.requests + other.requests,
            success: self.success + other.success,
            failure: self.failure + other.failure,
            start: match (self.start, other.start) {
                (Some(a), Some(b)) => Some(std::cmp::min(a, b)),
                (a, b) => a.or(b),
            },
            end: std::cmp::max(self.end, other.end),
        }
    }
}
