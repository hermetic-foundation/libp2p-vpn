use std::time::{Duration, Instant};

const SEARCH_TIME: Duration = Duration::from_secs(75);
const STABILITY_TIME: Duration = Duration::from_secs(90);
const ACTIVE_BACKOFF: Duration = Duration::from_secs(5);
const DIALS_PER_CLASS: usize = 4;
const LOOKUPS_PER_ROUND: u8 = 2;
const LOOKUP_SLOT_TIME: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RouteClass {
    Lan,
    Direct,
    Relay,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum PeerRecovery<C> {
    Ready,
    Searching(RecoveryRound<C>),
    Waiting {
        usable_since: Option<Instant>,
        demand_retry_at: Option<Instant>,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct RecoveryRound<C> {
    deadline: Instant,
    usable_since: Option<Instant>,
    attempted: Vec<(RouteClass, C, Instant)>,
    lookups: u8,
}

impl<C: Eq> PeerRecovery<C> {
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
        Self::Searching(RecoveryRound {
            deadline: now.max(discovery_after) + SEARCH_TIME,
            usable_since: None,
            attempted: Vec::new(),
            lookups: 0,
        })
    }

    pub(super) fn observe(&mut self, now: Instant, usable: bool, demand: bool) {
        match self {
            Self::Ready if !usable => *self = Self::start(now),
            Self::Ready => {}
            Self::Searching(round) => {
                if usable {
                    let since = *round.usable_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= STABILITY_TIME {
                        *self = Self::Ready;
                    }
                } else {
                    round.usable_since = None;
                    if now >= round.deadline {
                        self.finish(now, demand);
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
                    if !demand {
                        *demand_retry_at = None;
                    } else if demand_retry_at.is_none_or(|retry_at| now >= retry_at) {
                        *self = Self::start(now);
                    }
                }
            }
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
        known: impl IntoIterator<Item = C>,
    ) {
        let Self::Searching(round) = self else {
            return;
        };
        if round.usable_since.is_none()
            && round
                .attempted
                .last()
                .is_some_and(|(_, _, last)| now.saturating_duration_since(*last) >= attempt_timeout)
            && known.into_iter().all(|candidate| {
                round
                    .attempted
                    .iter()
                    .any(|(_, tried, _)| *tried == candidate)
            })
        {
            self.finish(now, demand);
        }
    }

    pub(super) fn searching_at(&self, now: Instant) -> bool {
        matches!(self, Self::Searching(round) if now < round.deadline && round.usable_since.is_none())
    }

    pub(super) fn has_usable_path(&self) -> bool {
        match self {
            Self::Ready => true,
            Self::Searching(round) => round.usable_since.is_some(),
            Self::Waiting { usable_since, .. } => usable_since.is_some(),
        }
    }

    pub(super) fn awaiting_demand(&self) -> bool {
        matches!(
            self,
            Self::Waiting {
                usable_since: None,
                demand_retry_at: None
            }
        )
    }

    pub(super) fn can_dial(&self, now: Instant, class: RouteClass, candidate: &C) -> bool {
        let Self::Searching(round) = self else {
            return false;
        };
        self.searching_at(now)
            && !round
                .attempted
                .iter()
                .any(|(_, tried, _)| tried == candidate)
            && round
                .attempted
                .iter()
                .filter(|(kind, _, _)| *kind == class)
                .count()
                < DIALS_PER_CLASS
    }

    pub(super) fn record_dial(&mut self, now: Instant, class: RouteClass, candidate: C) -> bool {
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
            Some(round.deadline.min(now + LOOKUP_SLOT_TIME))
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
    fn failed_candidates_do_not_spend_other_route_classes() {
        let now = Instant::now();
        let mut peer = PeerRecovery::start(now);
        assert!(peer.record_dial(now, RouteClass::Lan, "lan"));
        assert!(!peer.record_dial(now, RouteClass::Lan, "lan"));
        for direct in ["direct1", "direct2", "direct3", "direct4"] {
            assert!(peer.record_dial(now, RouteClass::Direct, direct));
        }
        assert!(!peer.record_dial(now, RouteClass::Direct, "another"));
        assert!(peer.record_dial(now, RouteClass::Relay, "relay"));
        assert!(!peer.record_dial(now, RouteClass::Relay, "relay"));
        assert!(peer.record_dial(now, RouteClass::Relay, "different relay"));
    }

    #[test]
    fn a_flapping_replacement_neither_refills_nor_extends_the_round() {
        let start = Instant::now();
        let mut peer = PeerRecovery::start(start);
        assert!(peer.record_dial(start, RouteClass::Relay, "first"));
        assert!(peer.record_lookup(start));
        let up = start + Duration::from_secs(20);
        peer.observe(up, true, false);
        assert!(!peer.can_dial(up, RouteClass::Direct, &"other"));
        let down = up + Duration::from_secs(23);
        peer.observe(down, false, false);
        assert!(!peer.can_dial(down, RouteClass::Relay, &"first"));
        assert!(peer.record_dial(down, RouteClass::Relay, "second"));
        assert!(peer.record_lookup(down));
        assert!(!peer.record_lookup(down));
        let expired = start + SEARCH_TIME;
        peer.observe(expired, false, false);
        peer.observe(expired + ACTIVE_BACKOFF, false, false);
        assert!(!peer.can_dial(expired, RouteClass::Direct, &"other"));
        peer.observe(expired + ACTIVE_BACKOFF, false, true);
        assert!(peer.can_dial(expired + ACTIVE_BACKOFF, RouteClass::Direct, &"other"));
    }

    #[test]
    fn a_stable_path_can_be_used_before_earning_a_new_round() {
        let start = Instant::now();
        let mut peer = PeerRecovery::start(start);
        assert!(peer.record_dial(start, RouteClass::Direct, "first"));
        let up = start + SEARCH_TIME - Duration::from_secs(1);
        peer.observe(up, true, false);
        peer.observe(start + SEARCH_TIME, true, false);
        assert!(!peer.searching_at(start + SEARCH_TIME));
        let stable_at = up + STABILITY_TIME;
        peer.observe(stable_at, true, false);
        assert_eq!(peer, PeerRecovery::Ready);
        peer.observe(stable_at, false, false);
        assert!(peer.can_dial(stable_at, RouteClass::Direct, &"first"));
    }

    #[test]
    fn short_incoming_sessions_do_not_rearm_an_exhausted_search() {
        let now = Instant::now();
        let mut peer = PeerRecovery::<()>::start(now);
        peer.finish(now, false);
        let incoming = now + Duration::from_secs(10);
        peer.observe(incoming, true, false);
        let closed = incoming + Duration::from_secs(23);
        peer.observe(closed, false, false);
        assert!(!peer.searching_at(closed));
        peer.observe(closed, false, true);
        assert!(peer.searching_at(closed));
    }

    #[test]
    fn continuing_demand_only_retries_after_backoff() {
        let now = Instant::now();
        let mut peer = PeerRecovery::<()>::start(now);
        peer.finish(now, true);
        peer.observe(now, false, true);
        assert!(!peer.searching_at(now));
        let retry = now + ACTIVE_BACKOFF;
        peer.observe(retry, false, true);
        assert!(peer.searching_at(retry));
    }

    #[test]
    fn an_attempt_rejected_before_dialing_can_be_dispatched_again() {
        let now = Instant::now();
        let mut peer = PeerRecovery::start(now);
        assert!(peer.record_dial(now, RouteClass::Relay, "first"));
        peer.release_unstarted_dial(&"first", now);
        assert!(peer.record_dial(now, RouteClass::Relay, "first"));
    }

    #[test]
    fn a_replacement_lost_after_the_search_deadline_enters_fallback() {
        let now = Instant::now();
        let mut peer = PeerRecovery::<()>::start(now);
        peer.observe(now + Duration::from_secs(1), true, false);
        peer.observe(now + SEARCH_TIME, false, false);
        assert!(peer.awaiting_demand());
    }

    #[test]
    fn known_route_exhaustion_does_not_wait_for_discovery_that_cannot_run() {
        let now = Instant::now();
        let mut peer = PeerRecovery::start(now);
        let timeout = Duration::from_secs(10);
        assert!(peer.record_dial(now, RouteClass::Relay, "relay"));
        peer.finish_if_known_routes_exhausted(now + timeout, true, timeout, ["relay", "direct"]);
        assert!(peer.searching_at(now + timeout));
        peer.finish_if_known_routes_exhausted(now + timeout, true, timeout, ["relay"]);
        assert!(!peer.searching_at(now + timeout));
        peer.observe(now + timeout + ACTIVE_BACKOFF, false, true);
        assert!(peer.can_dial(now + timeout + ACTIVE_BACKOFF, RouteClass::Relay, &"relay"));
    }

    #[test]
    fn a_material_path_change_reopens_idle_search_without_disturbing_a_usable_path() {
        let now = Instant::now();
        let mut peer = PeerRecovery::<()>::start(now);
        peer.finish(now, false);
        assert!(!peer.searching_at(now));
        peer.path_changed(now);
        assert!(peer.searching_at(now));
        peer.observe(now, true, false);
        peer.path_changed(now);
        assert!(!peer.searching_at(now));
    }
}
