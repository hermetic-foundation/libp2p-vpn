use std::{
    collections::HashSet,
    hash::Hash,
    time::{Duration, Instant},
};

use crate::queue::PacketExpiry;

const SEARCH_TIME: Duration = Duration::from_secs(75);
const STABILITY_TIME: Duration = Duration::from_secs(90);
const ACTIVE_BACKOFF: Duration = Duration::from_secs(5);
const RELAY_PEERS_PER_ROUND: usize = 10;
const LOOKUPS_PER_ROUND: u8 = 2;
const LOOKUP_SLOT_TIME: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RouteClass<R> {
    Lan,
    Direct,
    Relay(R),
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum PeerRecovery<C, R> {
    Ready,
    Searching(RecoveryRound<C, R>),
    Waiting {
        usable_since: Option<Instant>,
        demand_retry_at: Option<Instant>,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct RecoveryRound<C, R> {
    deadline: Instant,
    usable_since: Option<Instant>,
    attempted: Vec<(RouteClass<R>, C, Instant)>,
    lookups: u8,
    required_demand: Option<RecoveryDemand>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RecoveryDemand {
    None,
    Packet(PacketExpiry),
    OtherWork,
}

impl RecoveryDemand {
    pub(super) fn pending_at(self, now: Instant) -> bool {
        match self {
            Self::None => false,
            Self::Packet(expiry) => expiry.is_fresh_at(now),
            Self::OtherWork => true,
        }
    }
}

impl<C: Eq, R: Eq + Hash> RecoveryRound<C, R> {
    fn has_untried_candidate(&self, candidate: &C, relay: Option<&R>) -> bool {
        if self
            .attempted
            .iter()
            .any(|(_, tried, _)| tried == candidate)
        {
            return false;
        }
        let Some(relay) = relay else {
            return true;
        };
        let mut tried_relays = HashSet::new();
        for (class, _, _) in &self.attempted {
            if let RouteClass::Relay(tried) = class {
                if tried == relay {
                    return true;
                }
                tried_relays.insert(tried);
            }
        }
        tried_relays.len() < RELAY_PEERS_PER_ROUND
    }
}

impl<C: Eq, R: Eq + Hash> PeerRecovery<C, R> {
    pub(super) fn path_lost(&mut self, now: Instant) -> bool {
        match self {
            Self::Ready => {
                *self = Self::start(now);
                true
            }
            Self::Searching(round) => {
                round.usable_since = None;
                false
            }
            Self::Waiting { usable_since, .. } => {
                *usable_since = None;
                false
            }
        }
    }

    pub(super) fn path_changed(&mut self, now: Instant) {
        match self {
            Self::Ready => {}
            Self::Searching(round) if round.usable_since.is_some() => {}
            Self::Waiting {
                usable_since: Some(_),
                ..
            } => {}
            _ => *self = Self::start(now),
        }
    }

    pub(super) fn stand_down(&mut self) {
        if !matches!(self, Self::Waiting { .. }) {
            *self = Self::Waiting {
                usable_since: None,
                demand_retry_at: None,
            };
        }
    }

    pub(super) fn lan_available(&mut self, now: Instant) {
        if matches!(
            self,
            Self::Waiting {
                usable_since: None,
                ..
            }
        ) {
            *self = Self::start(now);
        }
    }

    pub(super) fn start(now: Instant) -> Self {
        Self::start_with_discovery_after(now, now)
    }

    pub(super) fn start_with_discovery_after(now: Instant, discovery_after: Instant) -> Self {
        Self::start_round(now.max(discovery_after), None)
    }

    fn start_round(start: Instant, required_demand: Option<RecoveryDemand>) -> Self {
        Self::Searching(RecoveryRound {
            deadline: start + SEARCH_TIME,
            usable_since: None,
            attempted: Vec::new(),
            lookups: 0,
            required_demand,
        })
    }

    pub(super) fn observe(&mut self, now: Instant, usable: bool, demand: RecoveryDemand) {
        if !usable && self.required_demand_expired(now) {
            self.finish(now, false);
        }
        match self {
            Self::Ready if !usable => *self = Self::start(now),
            Self::Ready => {}
            Self::Searching(round) => {
                if round.required_demand.is_some() {
                    round.required_demand = Some(demand);
                }
                if usable {
                    let since = *round.usable_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= STABILITY_TIME {
                        *self = Self::Ready;
                    }
                } else {
                    round.usable_since = None;
                    if now >= round.deadline
                        || round
                            .required_demand
                            .is_some_and(|work| !work.pending_at(now))
                    {
                        self.finish(now, demand.pending_at(now));
                    }
                }
            }
            Self::Waiting {
                usable_since,
                demand_retry_at,
            } => {
                if usable {
                    let since = *usable_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= STABILITY_TIME {
                        *self = Self::Ready;
                    }
                } else {
                    *usable_since = None;
                    if !demand.pending_at(now) {
                        *demand_retry_at = None;
                    } else if demand_retry_at.is_none_or(|retry_at| now >= retry_at) {
                        *self = Self::start_round(now, Some(demand));
                    }
                }
            }
        }
    }

    pub(super) fn observe_queued_demand(&mut self, now: Instant, expiry: PacketExpiry) {
        if !matches!(
            self,
            Self::Searching(RecoveryRound {
                required_demand: Some(RecoveryDemand::OtherWork),
                ..
            })
        ) {
            self.observe(now, false, RecoveryDemand::Packet(expiry));
        }
    }

    pub(super) fn finish(&mut self, now: Instant, demand: bool) {
        if matches!(
            self,
            Self::Searching(RecoveryRound {
                usable_since: None,
                ..
            })
        ) {
            *self = Self::Waiting {
                usable_since: None,
                demand_retry_at: demand.then(|| now + ACTIVE_BACKOFF),
            };
        }
    }

    pub(super) fn finish_if_known_routes_exhausted(
        &mut self,
        now: Instant,
        demand: bool,
        attempt_timeout: Duration,
        known: impl IntoIterator<Item = (C, Option<R>)>,
    ) {
        let Self::Searching(round) = self else {
            return;
        };
        if round.usable_since.is_none()
            && round
                .attempted
                .last()
                .is_some_and(|(_, _, last)| now.saturating_duration_since(*last) >= attempt_timeout)
            && !known
                .into_iter()
                .any(|(candidate, relay)| round.has_untried_candidate(&candidate, relay.as_ref()))
        {
            self.finish(now, demand);
        }
    }

    pub(super) fn searching_at(&self, now: Instant) -> bool {
        matches!(self, Self::Searching(round) if now < round.deadline
            && round.usable_since.is_none()
            && round.required_demand.is_none_or(|work| work.pending_at(now)))
    }

    pub(super) fn has_usable_path(&self) -> bool {
        match self {
            Self::Ready => true,
            Self::Searching(round) => round.usable_since.is_some(),
            Self::Waiting { usable_since, .. } => usable_since.is_some(),
        }
    }

    pub(super) fn awaiting_demand(&self, now: Instant) -> bool {
        matches!(
            self,
            Self::Waiting {
                usable_since: None,
                demand_retry_at: None
            }
        ) || self.required_demand_expired(now)
    }

    fn required_demand_expired(&self, now: Instant) -> bool {
        matches!(self, Self::Searching(round) if round.usable_since.is_none()
            && round.required_demand.is_some_and(|demand| !demand.pending_at(now)))
    }

    pub(super) fn prefer_relay_next(&self) -> Option<bool> {
        let Self::Searching(round) = self else {
            return None;
        };
        round
            .attempted
            .last()
            .map(|(class, _, _)| !matches!(class, RouteClass::Relay(_)))
    }

    pub(super) fn can_dial(&self, now: Instant, class: RouteClass<R>, candidate: &C) -> bool {
        let Self::Searching(round) = self else {
            return false;
        };
        let relay = match &class {
            RouteClass::Lan | RouteClass::Direct => None,
            RouteClass::Relay(peer) => Some(peer),
        };
        self.searching_at(now) && round.has_untried_candidate(candidate, relay)
    }

    pub(super) fn record_dial(&mut self, now: Instant, class: RouteClass<R>, candidate: C) -> bool
    where
        R: Copy,
    {
        if !self.can_dial(now, class, &candidate) {
            return false;
        }
        let Self::Searching(round) = self else {
            return false;
        };
        round.attempted.push((class, candidate, now));
        true
    }

    pub(super) fn release_unstarted_dial(&mut self, candidate: &C, at: Instant) {
        if let Self::Searching(round) = self {
            round
                .attempted
                .retain(|(_, endpoint, time)| !(time == &at && endpoint == candidate));
        }
    }

    pub(super) fn can_lookup(&self, now: Instant) -> bool {
        matches!(self, Self::Searching(round) if self.searching_at(now) && round.lookups < LOOKUPS_PER_ROUND)
    }

    pub(super) fn lookups_in_round(&self) -> u8 {
        match self {
            Self::Searching(round) => round.lookups,
            _ => LOOKUPS_PER_ROUND,
        }
    }

    pub(super) fn lookup_deadline(&self, now: Instant) -> Option<Instant> {
        if let Self::Searching(round) = self {
            let slot = round.deadline.min(now + LOOKUP_SLOT_TIME);
            if let Some(RecoveryDemand::Packet(PacketExpiry::At(expiry))) = round.required_demand {
                Some(slot.min(expiry))
            } else {
                Some(slot)
            }
        } else {
            None
        }
    }

    pub(super) fn record_lookup(&mut self, now: Instant) -> bool {
        if !self.can_lookup(now) {
            return false;
        }
        let Self::Searching(round) = self else {
            return false;
        };
        round.lookups += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_packet_stops_queue_only_recovery_even_before_next_event() {
        let now = Instant::now();
        let expiry = now + Duration::from_secs(2);
        let after_expiry = expiry + Duration::from_nanos(1);
        let mut peer = PeerRecovery::Ready;
        assert!(peer.path_lost(now));
        peer.finish(now, false);

        peer.observe_queued_demand(now, PacketExpiry::At(expiry));
        assert_eq!(peer.lookup_deadline(now), Some(expiry));
        assert!(peer.record_dial(now, RouteClass::Relay(1), "previous relay"));
        assert!(peer.can_dial(expiry, RouteClass::Direct, &"known"));
        assert!(peer.can_lookup(expiry));
        assert!(!peer.can_dial(after_expiry, RouteClass::Direct, &"known"));
        assert!(!peer.can_lookup(after_expiry));

        assert!(peer.awaiting_demand(after_expiry));
        peer.observe_queued_demand(
            after_expiry,
            PacketExpiry::At(after_expiry + Duration::from_secs(2)),
        );
        assert!(peer.can_dial(after_expiry, RouteClass::Relay(1), &"previous relay"));
    }

    #[test]
    fn overlapping_queued_demand_extends_the_window_without_resetting_attempts() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let first_expiry = now + Duration::from_secs(2);
        let second_expiry = later + Duration::from_secs(2);
        let mut peer = PeerRecovery::<_, u8>::Ready;
        assert!(peer.path_lost(now));
        peer.finish(now, false);

        peer.observe_queued_demand(now, PacketExpiry::At(first_expiry));
        assert!(peer.record_dial(now, RouteClass::Direct, "known"));
        peer.observe_queued_demand(later, PacketExpiry::At(second_expiry));

        let after_first = first_expiry + Duration::from_nanos(1);
        assert!(peer.can_lookup(after_first));
        assert!(!peer.can_dial(after_first, RouteClass::Direct, &"known"));
        assert!(!peer.can_lookup(second_expiry + Duration::from_nanos(1)));
    }

    #[test]
    fn fifth_lan_and_direct_candidates_can_still_be_tried() {
        let now = Instant::now();
        for class in [RouteClass::<u8>::Lan, RouteClass::Direct] {
            let mut peer = PeerRecovery::start(now);
            for endpoint in 1..=5 {
                assert!(peer.record_dial(now, class, endpoint));
            }
            peer.observe(now, true, RecoveryDemand::None);
            assert!(peer.has_usable_path());
            assert!(!peer.record_dial(now, class, 6));
        }
    }

    #[test]
    fn a_flapping_replacement_neither_refills_nor_extends_the_round() {
        let start = Instant::now();
        let mut peer = PeerRecovery::start(start);
        assert!(peer.record_lookup(start));
        for relay in 1..=10 {
            assert!(peer.record_dial(start, RouteClass::Relay(relay), (relay, 1)));
        }
        let up = start + Duration::from_secs(20);
        peer.observe(up, true, RecoveryDemand::None);
        assert!(!peer.can_dial(up, RouteClass::Direct, &(0, 1)));
        let down = up + Duration::from_secs(23);
        peer.observe(down, false, RecoveryDemand::None);
        assert!(!peer.can_dial(down, RouteClass::Relay(1), &(1, 1)));
        assert!(peer.record_dial(down, RouteClass::Relay(1), (1, 2)));
        assert!(!peer.record_dial(down, RouteClass::Relay(11), (11, 1)));
        assert!(peer.record_dial(down, RouteClass::Lan, (0, 1)));
        assert!(!peer.record_dial(down, RouteClass::Direct, (0, 1)));
        assert!(peer.record_dial(down, RouteClass::Direct, (0, 2)));
        assert!(peer.record_lookup(down));
        assert!(!peer.record_lookup(down));
        let expired = start + Duration::from_secs(75);
        assert!(peer.can_dial(
            expired - Duration::from_millis(1),
            RouteClass::Direct,
            &(0, 3)
        ));
        assert!(!peer.can_dial(expired, RouteClass::Direct, &(0, 3)));
        peer.observe(expired, false, RecoveryDemand::None);
        peer.observe(expired + ACTIVE_BACKOFF, false, RecoveryDemand::None);
        assert!(!peer.can_dial(expired + ACTIVE_BACKOFF, RouteClass::Direct, &(0, 3)));
        peer.observe(expired + ACTIVE_BACKOFF, false, RecoveryDemand::OtherWork);
        assert!(peer.can_dial(expired + ACTIVE_BACKOFF, RouteClass::Relay(11), &(11, 1)));
    }

    #[test]
    fn a_stable_path_can_be_used_before_earning_a_new_round() {
        let start = Instant::now();
        let mut peer = PeerRecovery::<_, u8>::start(start);
        assert!(peer.record_dial(start, RouteClass::Direct, "first"));
        let up = start + SEARCH_TIME - Duration::from_secs(1);
        peer.observe(up, true, RecoveryDemand::None);
        peer.observe(start + SEARCH_TIME, true, RecoveryDemand::None);
        assert!(!peer.searching_at(start + SEARCH_TIME));
        let stable_at = up + STABILITY_TIME;
        peer.observe(stable_at, true, RecoveryDemand::None);
        assert_eq!(peer, PeerRecovery::Ready);
        peer.observe(stable_at, false, RecoveryDemand::None);
        assert!(peer.can_dial(stable_at, RouteClass::Direct, &"first"));
    }

    #[test]
    fn short_incoming_sessions_do_not_rearm_an_exhausted_search() {
        let now = Instant::now();
        let mut peer = PeerRecovery::<(), u8>::start(now);
        peer.finish(now, false);
        let incoming = now + Duration::from_secs(10);
        peer.observe(incoming, true, RecoveryDemand::None);
        let closed = incoming + Duration::from_secs(23);
        peer.observe(closed, false, RecoveryDemand::None);
        assert!(!peer.searching_at(closed));
        peer.observe(closed, false, RecoveryDemand::OtherWork);
        assert!(peer.searching_at(closed));
    }

    #[test]
    fn continuing_demand_only_retries_after_backoff() {
        let now = Instant::now();
        let mut peer = PeerRecovery::<(), u8>::start(now);
        peer.finish(now, true);
        peer.observe(now, false, RecoveryDemand::OtherWork);
        assert!(!peer.searching_at(now));
        let retry = now + ACTIVE_BACKOFF;
        peer.observe(retry, false, RecoveryDemand::OtherWork);
        assert!(peer.searching_at(retry));
    }

    #[test]
    fn deferring_a_relay_endpoint_does_not_refund_a_relay_already_tried() {
        let now = Instant::now();
        let mut peer = PeerRecovery::start(now);
        for relay in 1..=10 {
            assert!(peer.record_dial(now, RouteClass::Relay(relay), (relay, 1)));
        }
        let later = now + Duration::from_secs(1);
        assert!(peer.record_dial(later, RouteClass::Relay(1), (1, 2)));
        peer.release_unstarted_dial(&(1, 1), later);
        peer.release_unstarted_dial(&(1, 2), later);
        assert!(!peer.can_dial(later, RouteClass::Relay(1), &(1, 1)));
        assert!(!peer.can_dial(later, RouteClass::Relay(11), &(11, 1)));
        assert!(peer.record_dial(later, RouteClass::Relay(1), (1, 2)));
        peer.release_unstarted_dial(&(10, 1), now);
        assert!(peer.record_dial(later, RouteClass::Relay(11), (11, 1)));
    }

    #[test]
    fn a_replacement_lost_after_the_search_deadline_enters_fallback() {
        let now = Instant::now();
        let mut peer = PeerRecovery::<(), u8>::start(now);
        peer.observe(now + Duration::from_secs(1), true, RecoveryDemand::None);
        peer.observe(now + SEARCH_TIME, false, RecoveryDemand::None);
        assert!(peer.awaiting_demand(now + SEARCH_TIME));
    }

    #[test]
    fn known_route_exhaustion_does_not_wait_for_discovery_that_cannot_run() {
        let now = Instant::now();
        let mut peer = PeerRecovery::start(now);
        let timeout = Duration::from_secs(10);
        for relay in 1..=10 {
            assert!(peer.record_dial(now, RouteClass::Relay(relay), relay));
        }
        let known = [(1, Some(1)), (11, Some(11))];
        peer.finish_if_known_routes_exhausted(
            now + timeout,
            false,
            timeout,
            known.into_iter().chain([(0, None)]),
        );
        assert!(peer.searching_at(now + timeout));
        peer.finish_if_known_routes_exhausted(
            now + timeout,
            false,
            timeout,
            known.into_iter().chain([(12, Some(1))]),
        );
        assert!(peer.searching_at(now + timeout));
        peer.finish_if_known_routes_exhausted(now + timeout, false, timeout, known);
        let idle = now + timeout + ACTIVE_BACKOFF;
        peer.observe(idle, false, RecoveryDemand::None);
        assert!(peer.awaiting_demand(idle));
        assert!(!peer.can_dial(idle, RouteClass::Relay(1), &12));
        assert!(!peer.can_lookup(idle));
    }

    #[test]
    fn targeted_lookup_has_eight_seconds_or_the_remaining_round_time() {
        let now = Instant::now();
        let mut peer = PeerRecovery::<(), u8>::start(now);
        assert!(peer.record_lookup(now));
        assert_eq!(
            peer.lookup_deadline(now),
            Some(now + Duration::from_secs(8))
        );
        let late = now + Duration::from_secs(74);
        assert!(peer.record_lookup(late));
        assert_eq!(
            peer.lookup_deadline(late),
            Some(now + Duration::from_secs(75))
        );
        assert!(!peer.can_lookup(late));
    }

    #[test]
    fn a_material_path_change_reopens_idle_search_without_disturbing_a_usable_path() {
        let now = Instant::now();
        let mut peer = PeerRecovery::<(), u8>::start(now);
        peer.finish(now, false);
        assert!(!peer.searching_at(now));
        peer.path_changed(now);
        assert!(peer.searching_at(now));
        peer.observe(now, true, RecoveryDemand::None);
        peer.path_changed(now);
        assert!(!peer.searching_at(now));
    }
}
