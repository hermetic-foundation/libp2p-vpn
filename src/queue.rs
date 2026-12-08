use crate::time::Instant;
use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};

use crate::{PeerId, Sequence, SessionId};

pub type FlowShard = u8;

const FLOW_SHARDS: FlowShard = 16;
pub(crate) const FIRST_WAKE_PACKET_RETENTION: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Packet {
    peer: PeerId,
    session_id: Option<SessionId>,
    sequence: Sequence,
    flow_shard: FlowShard,
    bytes: Vec<u8>,
    enqueued_at: Instant,
    first_wake: bool,
}

impl Packet {
    #[must_use]
    pub fn new(peer: PeerId, sequence: Sequence, bytes: Vec<u8>) -> Self {
        Self {
            peer,
            session_id: None,
            sequence,
            flow_shard: flow_shard(&bytes),
            bytes,
            enqueued_at: Instant::now(),
            first_wake: false,
        }
    }

    #[must_use]
    pub fn new_at(peer: PeerId, sequence: Sequence, bytes: Vec<u8>, enqueued_at: Instant) -> Self {
        Self {
            peer,
            session_id: None,
            sequence,
            flow_shard: flow_shard(&bytes),
            bytes,
            enqueued_at,
            first_wake: false,
        }
    }

    #[must_use]
    pub(crate) fn new_for_session(
        peer: PeerId,
        session_id: SessionId,
        sequence: Sequence,
        bytes: Vec<u8>,
    ) -> Self {
        Self {
            peer,
            session_id: Some(session_id),
            sequence,
            flow_shard: flow_shard(&bytes),
            bytes,
            enqueued_at: Instant::now(),
            first_wake: false,
        }
    }

    #[must_use]
    pub const fn peer(&self) -> PeerId {
        self.peer
    }

    #[must_use]
    pub const fn sequence(&self) -> Sequence {
        self.sequence
    }

    #[must_use]
    pub(crate) const fn session_id(&self) -> Option<SessionId> {
        self.session_id
    }

    #[must_use]
    pub const fn flow_shard(&self) -> FlowShard {
        self.flow_shard
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn requires_ordered_delivery(&self) -> bool {
        requires_ordered_delivery(&self.bytes)
    }

    #[must_use]
    pub const fn enqueued_at(&self) -> Instant {
        self.enqueued_at
    }

    /// Retain the first packet that wakes a dormant member or joins a pathless
    /// LAN search. Retries never change its original admission time.
    pub(crate) fn retain_for_first_wake(&mut self) {
        self.first_wake = true;
    }

    #[must_use]
    pub fn is_expired(&self, now: Instant, max_age: Duration) -> bool {
        now.saturating_duration_since(self.enqueued_at) > self.effective_ttl(max_age)
    }

    fn effective_ttl(&self, max_age: Duration) -> Duration {
        if self.first_wake {
            max_age.max(FIRST_WAKE_PACKET_RETENTION)
        } else {
            max_age
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QueueStats {
    pub queued_packets: usize,
    pub queued_bytes: usize,
    pub oldest_packet_age_millis: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
    pub expired_packets: u64,
    pub expired_bytes: u64,
}

impl QueueStats {
    #[must_use]
    pub const fn add(self, other: Self) -> Self {
        Self {
            queued_packets: self.queued_packets + other.queued_packets,
            queued_bytes: self.queued_bytes + other.queued_bytes,
            oldest_packet_age_millis: if self.oldest_packet_age_millis
                > other.oldest_packet_age_millis
            {
                self.oldest_packet_age_millis
            } else {
                other.oldest_packet_age_millis
            },
            dropped_packets: self.dropped_packets + other.dropped_packets,
            dropped_bytes: self.dropped_bytes + other.dropped_bytes,
            expired_packets: self.expired_packets + other.expired_packets,
            expired_bytes: self.expired_bytes + other.expired_bytes,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnqueueError {
    PacketTooLarge {
        packet_bytes: usize,
        byte_limit: usize,
    },
    QueueFull {
        packet_bytes: usize,
    },
}

#[derive(Debug)]
pub struct PeerQueue {
    max_packets: usize,
    max_bytes: usize,
    max_packet_age: Duration,
    stats: QueueStats,
    packets: VecDeque<Packet>,
}

impl PeerQueue {
    #[must_use]
    pub fn new(max_packets: usize, max_bytes: usize) -> Self {
        Self::with_packet_ttl(max_packets, max_bytes, Duration::from_secs(1))
    }

    #[must_use]
    pub fn with_packet_ttl(max_packets: usize, max_bytes: usize, max_packet_age: Duration) -> Self {
        Self {
            max_packets,
            max_bytes,
            max_packet_age,
            stats: QueueStats::default(),
            packets: VecDeque::new(),
        }
    }

    pub fn enqueue(&mut self, packet: Packet) -> Result<(), EnqueueError> {
        self.enqueue_at(packet, Instant::now())
    }

    fn enqueue_at(&mut self, packet: Packet, now: Instant) -> Result<(), EnqueueError> {
        let packet_bytes = packet.len();

        if packet_bytes > self.max_bytes {
            self.record_drop(packet_bytes);
            return Err(EnqueueError::PacketTooLarge {
                packet_bytes,
                byte_limit: self.max_bytes,
            });
        }

        if !self.has_capacity_for(packet_bytes) {
            self.drop_expired(now);
            if !self.has_capacity_for(packet_bytes) {
                self.record_drop(packet_bytes);
                return Err(EnqueueError::QueueFull { packet_bytes });
            }
        }

        self.stats.queued_packets += 1;
        self.stats.queued_bytes += packet_bytes;
        self.packets.push_back(packet);
        Ok(())
    }

    pub fn dequeue(&mut self) -> Option<Packet> {
        self.dequeue_ready(|_| true)
    }

    pub fn dequeue_ready(&mut self, is_ready: impl FnMut(&Packet) -> bool) -> Option<Packet> {
        self.dequeue_ready_at(Instant::now(), is_ready)
    }

    fn dequeue_ready_at(
        &mut self,
        now: Instant,
        mut is_ready: impl FnMut(&Packet) -> bool,
    ) -> Option<Packet> {
        let mut expired_before = 0;
        let index = self.packets.iter().position(|packet| {
            if packet.is_expired(now, self.max_packet_age) {
                expired_before += 1;
                false
            } else {
                is_ready(packet)
            }
        });
        if expired_before > 0 {
            self.drop_expired(now);
        }
        let packet = self
            .packets
            .remove(index? - expired_before)
            .expect("packet index came from this queue");
        self.stats.queued_packets -= 1;
        self.stats.queued_bytes -= packet.len();
        Some(packet)
    }

    pub fn drop_expired(&mut self, now: Instant) {
        // A retained wake packet can outlive ordinary packets behind it.
        let mut expired_packets = 0;
        let mut expired_bytes = 0;
        self.packets.retain(|packet| {
            if packet.is_expired(now, self.max_packet_age) {
                expired_packets += 1;
                expired_bytes += packet.len();
                false
            } else {
                true
            }
        });
        self.record_expire(expired_packets, expired_bytes);
    }

    #[must_use]
    pub fn stats(&self) -> QueueStats {
        self.stats_at(Instant::now())
    }

    #[must_use]
    pub fn stats_at(&self, now: Instant) -> QueueStats {
        QueueStats {
            oldest_packet_age_millis: self
                .packets
                .front()
                .map_or(0, |packet| duration_millis(now, packet.enqueued_at())),
            ..self.stats
        }
    }

    fn has_capacity_for(&self, bytes: usize) -> bool {
        self.packets.len() < self.max_packets && bytes <= self.max_bytes - self.stats.queued_bytes
    }

    fn fresh_packets(&self, now: Instant) -> impl Iterator<Item = &Packet> {
        self.packets
            .iter()
            .filter(move |packet| !packet.is_expired(now, self.max_packet_age))
    }

    fn record_drop(&mut self, packet_bytes: usize) {
        self.stats.dropped_packets += 1;
        self.stats.dropped_bytes += u64::try_from(packet_bytes).unwrap_or(u64::MAX);
    }

    fn record_expire(&mut self, packets: usize, bytes: usize) {
        self.stats.queued_packets -= packets;
        self.stats.queued_bytes -= bytes;
        let packets = u64::try_from(packets).unwrap_or(u64::MAX);
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.stats.dropped_packets += packets;
        self.stats.dropped_bytes += bytes;
        self.stats.expired_packets += packets;
        self.stats.expired_bytes += bytes;
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PacketExpiry {
    At(Instant),
    BeyondClockRange,
}

impl PacketExpiry {
    #[must_use]
    pub fn is_fresh_at(self, now: Instant) -> bool {
        match self {
            Self::At(deadline) => now <= deadline,
            Self::BeyondClockRange => true,
        }
    }
}

#[derive(Debug)]
pub struct PeerQueues {
    max_packets_per_peer: usize,
    max_bytes_per_peer: usize,
    max_packet_age: Duration,
    queues: HashMap<PeerId, PeerQueue>,
    ready: VecDeque<PeerId>,
    retired_stats: QueueStats,
    lifetime_expired_packets: u64,
}

impl PeerQueues {
    #[must_use]
    pub fn new(max_packets_per_peer: usize, max_bytes_per_peer: usize) -> Self {
        Self::with_packet_ttl(
            max_packets_per_peer,
            max_bytes_per_peer,
            Duration::from_secs(1),
        )
    }

    #[must_use]
    pub fn with_packet_ttl(
        max_packets_per_peer: usize,
        max_bytes_per_peer: usize,
        max_packet_age: Duration,
    ) -> Self {
        Self {
            max_packets_per_peer,
            max_bytes_per_peer,
            max_packet_age,
            queues: HashMap::new(),
            ready: VecDeque::new(),
            retired_stats: QueueStats::default(),
            lifetime_expired_packets: 0,
        }
    }

    pub fn enqueue(&mut self, packet: Packet) -> Result<(), EnqueueError> {
        self.enqueue_at(packet, Instant::now())
    }

    fn enqueue_at(&mut self, packet: Packet, now: Instant) -> Result<(), EnqueueError> {
        let peer = packet.peer();
        let queue = self.queue_mut(peer);
        let was_empty = queue.packets.is_empty();
        let before = queue.stats.expired_packets;
        let result = queue.enqueue_at(packet, now);
        let expired = queue.stats.expired_packets - before;
        self.lifetime_expired_packets += expired;
        if was_empty && result.is_ok() {
            self.ready.push_back(peer);
        }

        result
    }

    pub fn dequeue(&mut self) -> Option<Packet> {
        self.dequeue_ready(|_| true)
    }

    pub fn dequeue_ready(&mut self, mut is_ready: impl FnMut(PeerId) -> bool) -> Option<Packet> {
        self.dequeue_ready_packet(|peer, _packet| is_ready(peer))
    }

    pub fn dequeue_ready_packet(
        &mut self,
        is_ready: impl FnMut(PeerId, &Packet) -> bool,
    ) -> Option<Packet> {
        self.dequeue_ready_packet_at(Instant::now(), is_ready)
    }

    pub(crate) fn dequeue_ready_packet_at(
        &mut self,
        now: Instant,
        mut is_ready: impl FnMut(PeerId, &Packet) -> bool,
    ) -> Option<Packet> {
        let ready_len = self.ready.len();
        for _ in 0..ready_len {
            let peer = self.ready.pop_front()?;
            let Some(queue) = self.queues.get_mut(&peer) else {
                continue;
            };
            let before = queue.stats.expired_packets;
            let packet = queue.dequeue_ready_at(now, |packet| is_ready(peer, packet));
            self.lifetime_expired_packets += queue.stats.expired_packets - before;
            if !queue.packets.is_empty() {
                self.ready.push_back(peer);
            }
            if packet.is_some() {
                return packet;
            }
        }

        None
    }

    pub fn drop_expired(&mut self, now: Instant) {
        let ready_len = self.ready.len();
        for _ in 0..ready_len {
            let Some(peer) = self.ready.pop_front() else {
                return;
            };
            let Some(queue) = self.queues.get_mut(&peer) else {
                continue;
            };
            let before = queue.stats.expired_packets;
            queue.drop_expired(now);
            self.lifetime_expired_packets += queue.stats.expired_packets - before;
            if !queue.packets.is_empty() {
                self.ready.push_back(peer);
            }
        }
    }

    #[must_use]
    pub fn peer_stats(&self, peer: PeerId) -> QueueStats {
        self.peer_stats_at(peer, Instant::now())
    }

    #[must_use]
    pub fn peer_stats_at(&self, peer: PeerId, now: Instant) -> QueueStats {
        self.queues
            .get(&peer)
            .map_or_else(QueueStats::default, |queue| queue.stats_at(now))
    }

    #[must_use]
    pub fn total_stats(&self) -> QueueStats {
        self.total_stats_at(Instant::now())
    }

    #[must_use]
    pub fn total_stats_at(&self, now: Instant) -> QueueStats {
        self.queues
            .values()
            .fold(self.retired_stats, |total, queue| {
                total.add(queue.stats_at(now))
            })
    }

    pub(crate) const fn expired_packet_count(&self) -> u64 {
        self.lifetime_expired_packets
    }

    pub(crate) fn retain_peers(&mut self, mut retain: impl FnMut(PeerId) -> bool) -> u64 {
        let mut discarded = 0;
        self.queues.retain(|peer, queue| {
            if retain(*peer) {
                return true;
            }
            let stats = queue.stats;
            let packets = u64::try_from(stats.queued_packets).unwrap_or(u64::MAX);
            let bytes = u64::try_from(stats.queued_bytes).unwrap_or(u64::MAX);
            discarded += packets;
            self.retired_stats = self.retired_stats.add(QueueStats {
                dropped_packets: stats.dropped_packets + packets,
                dropped_bytes: stats.dropped_bytes + bytes,
                expired_packets: stats.expired_packets,
                expired_bytes: stats.expired_bytes,
                ..QueueStats::default()
            });
            false
        });
        self.ready.retain(|peer| self.queues.contains_key(peer));
        discarded
    }

    pub fn queued_peers(&self) -> impl Iterator<Item = PeerId> + '_ {
        self.queues
            .iter()
            .filter_map(|(peer, queue)| (!queue.packets.is_empty()).then_some(*peer))
    }

    pub(crate) fn peer_has_fresh_packet(&self, peer: PeerId, now: Instant) -> bool {
        self.peer_has_ready_packet_at(peer, now, |_| true)
    }

    /// Latest inclusive deadline among the peer's packets that are still fresh.
    #[must_use]
    pub fn latest_packet_expiry(&self, peer: PeerId, now: Instant) -> Option<PacketExpiry> {
        let queue = self.queues.get(&peer)?;
        queue
            .fresh_packets(now)
            .map(|packet| {
                packet
                    .enqueued_at()
                    .checked_add(packet.effective_ttl(queue.max_packet_age))
                    .map_or(PacketExpiry::BeyondClockRange, PacketExpiry::At)
            })
            .max()
    }

    pub(crate) fn peers_with_fresh_packets(
        &self,
        now: Instant,
    ) -> impl Iterator<Item = PeerId> + '_ {
        self.ready
            .iter()
            .copied()
            .filter(move |&peer| self.peer_has_fresh_packet(peer, now))
    }

    pub fn peer_has_ready_packet(
        &self,
        peer: PeerId,
        is_ready: impl FnMut(&Packet) -> bool,
    ) -> bool {
        self.peer_has_ready_packet_at(peer, Instant::now(), is_ready)
    }

    pub(crate) fn peer_has_ready_packet_at(
        &self,
        peer: PeerId,
        now: Instant,
        is_ready: impl FnMut(&Packet) -> bool,
    ) -> bool {
        self.queues
            .get(&peer)
            .is_some_and(|queue| queue.fresh_packets(now).any(is_ready))
    }

    fn queue_mut(&mut self, peer: PeerId) -> &mut PeerQueue {
        self.queues.entry(peer).or_insert_with(|| {
            PeerQueue::with_packet_ttl(
                self.max_packets_per_peer,
                self.max_bytes_per_peer,
                self.max_packet_age,
            )
        })
    }
}

fn duration_millis(now: Instant, then: Instant) -> u64 {
    u64::try_from(now.saturating_duration_since(then).as_millis()).unwrap_or(u64::MAX)
}

fn flow_shard(packet: &[u8]) -> FlowShard {
    let hash = match packet.first().map(|byte| byte >> 4) {
        Some(4) => ipv4_flow_hash(packet),
        Some(6) => ipv6_flow_hash(packet),
        _ => fallback_hash(packet),
    };
    u8::try_from(hash % u64::from(FLOW_SHARDS)).expect("flow shard is bounded")
}

fn requires_ordered_delivery(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 10 => packet[9] == 6,
        Some(6) if packet.len() >= 7 => packet[6] == 6,
        _ => true,
    }
}

fn ipv4_flow_hash(packet: &[u8]) -> u64 {
    if packet.len() < 20 {
        return fallback_hash(packet);
    }
    let protocol = packet[9];
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let mut hash = 0xcbf2_9ce4_8422_2325;
    hash_bytes(&mut hash, &packet[12..16]);
    hash_bytes(&mut hash, &packet[16..20]);
    hash_byte(&mut hash, protocol);
    if matches!(protocol, 6 | 17) && packet.len() >= ihl.saturating_add(4) {
        hash_bytes(&mut hash, &packet[ihl..ihl + 4]);
    }
    hash
}

fn ipv6_flow_hash(packet: &[u8]) -> u64 {
    if packet.len() < 40 {
        return fallback_hash(packet);
    }
    let next_header = packet[6];
    let mut hash = 0xcbf2_9ce4_8422_2325;
    hash_bytes(&mut hash, &packet[8..24]);
    hash_bytes(&mut hash, &packet[24..40]);
    hash_byte(&mut hash, next_header);
    if matches!(next_header, 6 | 17) && packet.len() >= 44 {
        hash_bytes(&mut hash, &packet[40..44]);
    }
    hash
}

fn fallback_hash(packet: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325;
    hash_bytes(&mut hash, packet);
    hash
}

fn hash_bytes(hash: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        hash_byte(hash, *byte);
    }
}

fn hash_byte(hash: &mut u64, byte: u8) {
    *hash ^= u64::from(byte);
    *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn peer(seed: u8) -> PeerId {
        PeerId::from_bytes([seed; 32])
    }

    #[test]
    fn first_wake_retention_preserves_capacity_and_expiration_accounting() {
        let now = Instant::now();
        let mut packet = Packet::new_at(peer(1), 1, vec![1; 3], now);
        packet.retain_for_first_wake();
        let mut queue = PeerQueue::with_packet_ttl(1, 3, Duration::from_secs(3));
        queue.enqueue(packet.clone()).unwrap();
        assert!(matches!(
            queue.enqueue(packet),
            Err(EnqueueError::QueueFull { .. })
        ));
        let mut oversized = Packet::new_at(peer(1), 2, vec![2; 4], now);
        oversized.retain_for_first_wake();
        assert!(matches!(
            queue.enqueue(oversized),
            Err(EnqueueError::PacketTooLarge { .. })
        ));
        queue.drop_expired(now + Duration::from_secs(4));
        assert_eq!(queue.stats().queued_packets, 1);
        assert_eq!(queue.stats().queued_bytes, 3);
        queue.drop_expired(now + FIRST_WAKE_PACKET_RETENTION + Duration::from_nanos(1));
        let stats = queue.stats();
        assert_eq!(stats.queued_packets, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert_eq!(stats.expired_packets, 1);
        assert_eq!(stats.expired_bytes, 3);
        assert_eq!(stats.dropped_packets, 3);
        assert_eq!(stats.dropped_bytes, 10);
    }

    #[test]
    fn mixed_retention_removes_expired_interiors_without_reordering() {
        let now = Instant::now();
        let mut queue = PeerQueue::with_packet_ttl(5, 100, Duration::from_secs(3));
        for sequence in 0..5 {
            let mut packet = Packet::new_at(peer(1), sequence, vec![1; 3], now);
            if sequence % 2 == 0 {
                packet.retain_for_first_wake();
            }
            queue.enqueue(packet).unwrap();
        }
        queue.drop_expired(now + Duration::from_secs(4));
        assert_eq!(queue.stats().expired_packets, 2);
        assert_eq!(queue.stats().queued_bytes, 9);
        let retained = std::iter::from_fn(|| queue.dequeue())
            .map(|packet| packet.sequence())
            .collect::<Vec<_>>();
        assert_eq!(retained, [0, 2, 4]);
    }

    fn ipv4_tcp_packet(source_port: u16, destination_port: u16) -> Vec<u8> {
        let mut packet = vec![0; 24];
        packet[0] = 0x45;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[100, 64, 1, 1]);
        packet[16..20].copy_from_slice(&[100, 64, 1, 2]);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet
    }

    #[test]
    fn retired_queues_preserve_totals_without_retaining_peer_storage() {
        let now = Instant::now();
        let mut queues = PeerQueues::with_packet_ttl(2, 10, Duration::from_secs(1));
        queues
            .enqueue(Packet::new_at(peer(1), 1, vec![0; 3], now))
            .unwrap();
        queues.drop_expired(now + Duration::from_secs(2));
        assert!(
            queues
                .enqueue(Packet::new(peer(1), 2, vec![0; 11]))
                .is_err()
        );
        queues.enqueue(Packet::new(peer(1), 3, vec![0; 4])).unwrap();
        queues.enqueue(Packet::new(peer(2), 4, vec![0; 2])).unwrap();
        queues.enqueue(Packet::new(peer(3), 5, vec![0; 1])).unwrap();
        queues.enqueue(Packet::new(peer(2), 6, vec![0; 2])).unwrap();

        assert_eq!(queues.retain_peers(|id| id != peer(1)), 1);
        assert!(!queues.queues.contains_key(&peer(1)));
        assert_eq!(queues.peer_stats(peer(1)), QueueStats::default());
        let totals = queues.total_stats();
        assert_eq!(totals.queued_packets, 3);
        assert_eq!(totals.queued_bytes, 5);
        assert_eq!(totals.dropped_packets, 3);
        assert_eq!(totals.dropped_bytes, 18);
        assert_eq!(totals.expired_packets, 1);
        assert_eq!(totals.expired_bytes, 3);
        assert_eq!(queues.expired_packet_count(), 1);
        assert_eq!(queues.retain_peers(|id| id != peer(1)), 0);
        for expected in [4, 5, 6] {
            assert_eq!(queues.dequeue().unwrap().sequence(), expected);
        }
        assert_eq!(queues.total_stats().oldest_packet_age_millis, 0);

        queues.enqueue(Packet::new(peer(1), 7, vec![0; 5])).unwrap();
        assert_eq!(queues.peer_stats(peer(1)).dropped_packets, 0);
        assert_eq!(queues.retain_peers(|_| false), 1);
        assert!(queues.queues.is_empty());
        assert!(queues.ready.is_empty());
        assert_eq!(queues.total_stats().dropped_packets, 4);
        assert_eq!(queues.total_stats().dropped_bytes, 23);
        assert_eq!(queues.total_stats().expired_packets, 1);
        assert_eq!(queues.expired_packet_count(), 1);
    }

    #[test]
    fn dequeue_discards_two_expired_packets_before_delivering_fresh_packet() {
        let enqueued = Instant::now();
        let ttl = Duration::from_secs(1);
        let now = enqueued + 2 * ttl;
        let id = peer(1);
        let mut queues = PeerQueues::with_packet_ttl(4, 100, ttl);
        for (sequence, size, at) in [(1, 3, enqueued), (2, 4, enqueued), (3, 5, now)] {
            queues
                .enqueue_at(Packet::new_at(id, sequence, vec![0; size], at), at)
                .unwrap();
        }

        let packet = queues
            .dequeue_ready_packet_at(now, |_, packet| {
                assert_eq!(
                    packet.sequence(),
                    3,
                    "the predicate only sees fresh packets"
                );
                packet.requires_ordered_delivery()
            })
            .unwrap();
        assert_eq!(packet.sequence(), 3);
        assert_eq!(queues.dequeue_ready_packet_at(now, |_, _| true), None);
        assert_eq!(
            queues.peer_stats_at(id, now),
            QueueStats {
                dropped_packets: 2,
                dropped_bytes: 7,
                expired_packets: 2,
                expired_bytes: 7,
                ..QueueStats::default()
            }
        );
        assert_eq!(queues.expired_packet_count(), 2);
    }

    #[test]
    fn expired_only_peer_does_not_block_the_ready_ring() {
        let now = Instant::now();
        let ttl = Duration::from_secs(1);
        let expired = now.checked_sub(2 * ttl).unwrap();
        let fresh = now + ttl;
        let mut queues = PeerQueues::with_packet_ttl(4, 100, ttl);
        for (id, sequence, at) in [(1, 1, expired), (2, 2, fresh), (2, 3, fresh), (3, 4, fresh)] {
            queues
                .enqueue_at(Packet::new_at(peer(id), sequence, vec![0], at), now)
                .unwrap();
        }

        assert!(!queues.peer_has_ready_packet(peer(1), |_| true));
        assert_eq!(queues.dequeue().unwrap().sequence(), 2);
        assert_eq!(queues.dequeue().unwrap().sequence(), 4);
        assert_eq!(queues.dequeue().unwrap().sequence(), 3);
        assert_eq!(queues.dequeue(), None);
        assert_eq!(queues.expired_packet_count(), 1);
        assert_eq!(queues.peer_stats_at(peer(1), now).queued_packets, 0);
    }

    #[test]
    fn ready_selection_keeps_blocked_fresh_packets_when_compacting_expiry() {
        let enqueued = Instant::now();
        let ttl = Duration::from_secs(1);
        let now = enqueued + 2 * ttl;
        let id = peer(1);
        let mut queues = PeerQueues::with_packet_ttl(4, 100, ttl);
        let mut blocked = Packet::new_at(id, 1, vec![0], enqueued);
        blocked.retain_for_first_wake();
        queues.enqueue_at(blocked, enqueued).unwrap();
        queues
            .enqueue_at(Packet::new_at(id, 2, vec![0], enqueued), enqueued)
            .unwrap();
        queues
            .enqueue_at(Packet::new_at(id, 3, vec![0], now), now)
            .unwrap();

        let selected = queues
            .dequeue_ready_packet_at(now, |_, packet| packet.sequence() != 1)
            .unwrap();
        assert_eq!(selected.sequence(), 3);
        let retained = queues.dequeue_ready_packet_at(now, |_, _| true).unwrap();
        assert_eq!(retained.sequence(), 1);
        assert_eq!(queues.expired_packet_count(), 1);
    }

    #[test]
    fn enqueue_reclaims_capacity_without_discarding_retained_wake_packet() {
        let enqueued = Instant::now();
        let ttl = Duration::from_secs(1);
        let now = enqueued + 2 * ttl;
        let id = peer(1);
        // Test packet-limited and byte-limited admission independently.
        for (max_packets, max_bytes) in [(2, 100), (4, 6)] {
            let mut queues = PeerQueues::with_packet_ttl(max_packets, max_bytes, ttl);
            let mut wake = Packet::new_at(id, 1, vec![0; 2], enqueued);
            wake.retain_for_first_wake();
            queues.enqueue_at(wake, enqueued).unwrap();
            queues
                .enqueue_at(Packet::new_at(id, 2, vec![0; 3], enqueued), enqueued)
                .unwrap();
            queues
                .enqueue_at(Packet::new_at(peer(2), 3, vec![0], now), now)
                .unwrap();
            queues
                .enqueue_at(Packet::new_at(id, 4, vec![0; 4], now), now)
                .unwrap();
            assert_eq!(
                queues.enqueue_at(Packet::new_at(id, 5, vec![0], now), now),
                Err(EnqueueError::QueueFull { packet_bytes: 1 })
            );

            let stats = queues.peer_stats_at(id, now);
            assert_eq!((stats.queued_packets, stats.queued_bytes), (2, 6));
            assert_eq!((stats.dropped_packets, stats.dropped_bytes), (2, 4));
            assert_eq!((stats.expired_packets, stats.expired_bytes), (1, 3));
            assert_eq!(queues.expired_packet_count(), 1);
            let sequences = std::iter::from_fn(|| queues.dequeue_ready_packet_at(now, |_, _| true))
                .map(|packet| packet.sequence())
                .collect::<Vec<_>>();
            assert_eq!(sequences, [1, 3, 4]);
        }
    }

    #[test]
    fn freshness_queries_follow_packet_lifetimes_without_mutating_storage() {
        let enqueued = Instant::now();
        let ttl = Duration::from_secs(1);
        let mut queues = PeerQueues::with_packet_ttl(4, 100, ttl);
        queues
            .enqueue_at(Packet::new_at(peer(1), 1, vec![0], enqueued), enqueued)
            .unwrap();
        let mut wake = Packet::new_at(peer(2), 2, vec![0; 2], enqueued);
        wake.retain_for_first_wake();
        queues.enqueue_at(wake, enqueued).unwrap();

        assert!(queues.peer_has_fresh_packet(peer(1), enqueued + ttl));
        let ordinary_expired = enqueued + ttl + Duration::from_nanos(1);
        assert!(!queues.peer_has_fresh_packet(peer(1), ordinary_expired));
        assert_eq!(
            queues
                .peers_with_fresh_packets(ordinary_expired)
                .collect::<Vec<_>>(),
            [peer(2)]
        );
        let wake_deadline = enqueued + FIRST_WAKE_PACKET_RETENTION;
        assert!(queues.peer_has_fresh_packet(peer(2), wake_deadline));
        let both_expired = wake_deadline + Duration::from_nanos(1);
        assert_eq!(queues.peers_with_fresh_packets(both_expired).count(), 0);
        assert_eq!(queues.queued_peers().count(), 2);
        assert_eq!(queues.total_stats_at(both_expired).queued_packets, 2);
        assert_eq!(queues.expired_packet_count(), 0);

        assert_eq!(
            queues.dequeue_ready_packet_at(both_expired, |_, _| true),
            None
        );
        assert_eq!(queues.total_stats_at(both_expired).queued_packets, 0);
        assert_eq!(queues.expired_packet_count(), 2);
        assert_eq!(queues.total_stats_at(both_expired).expired_bytes, 3);
    }

    #[test]
    fn latest_packet_expiry_uses_the_latest_inclusive_packet_boundary() {
        let enqueued = Instant::now();
        let ttl = Duration::from_secs(1);
        let later = enqueued + 2 * ttl;
        let wake_deadline = enqueued + FIRST_WAKE_PACKET_RETENTION;
        let id = peer(1);
        let mut queues = PeerQueues::with_packet_ttl(3, 100, ttl);
        let mut wake = Packet::new_at(id, 1, vec![0], enqueued);
        wake.retain_for_first_wake();
        queues.enqueue_at(wake, enqueued).unwrap();
        queues
            .enqueue_at(Packet::new_at(id, 2, vec![0], later), later)
            .unwrap();
        queues
            .enqueue_at(Packet::new_at(peer(2), 3, vec![0], later), later)
            .unwrap();

        assert_eq!(
            queues.latest_packet_expiry(peer(2), later + ttl),
            Some(PacketExpiry::At(later + ttl))
        );
        assert_eq!(
            queues.latest_packet_expiry(id, later),
            Some(PacketExpiry::At(wake_deadline))
        );
        assert_eq!(
            queues.latest_packet_expiry(id, wake_deadline),
            Some(PacketExpiry::At(wake_deadline))
        );
        assert_eq!(
            queues.latest_packet_expiry(id, wake_deadline + Duration::from_nanos(1)),
            None
        );
    }

    #[test]
    fn latest_packet_expiry_distinguishes_overflow_from_no_fresh_packet() {
        let now = Instant::now() + Duration::from_secs(1);
        let id = peer(1);
        let mut queues = PeerQueues::with_packet_ttl(1, 100, Duration::MAX);
        assert_eq!(queues.latest_packet_expiry(id, now), None);
        queues
            .enqueue_at(Packet::new_at(id, 1, vec![0], now), now)
            .unwrap();
        assert_eq!(
            queues.latest_packet_expiry(id, now),
            Some(PacketExpiry::BeyondClockRange)
        );
    }

    #[test]
    fn queue_drops_expired_packets() {
        let now = Instant::now();
        let expired_at = now
            .checked_sub(Duration::from_millis(101))
            .expect("test instant should allow subtraction");
        let mut queue = PeerQueue::with_packet_ttl(4, 4096, Duration::from_millis(100));
        queue
            .enqueue(Packet::new_at(peer(1), 1, vec![1, 2, 3], expired_at))
            .expect("expired packet should initially fit");
        queue
            .enqueue(Packet::new_at(peer(1), 2, vec![4, 5], now))
            .expect("fresh packet should fit");

        queue.drop_expired(now);

        assert_eq!(queue.stats().queued_packets, 1);
        assert_eq!(queue.stats().queued_bytes, 2);
        assert_eq!(queue.stats().dropped_packets, 1);
        assert_eq!(queue.stats().dropped_bytes, 3);
        assert_eq!(queue.stats().expired_packets, 1);
        assert_eq!(queue.stats().expired_bytes, 3);
        assert_eq!(queue.dequeue().expect("fresh packet remains").sequence(), 2);
    }

    #[test]
    fn queue_tracks_queued_bytes_and_packets() {
        let mut queue = PeerQueue::new(2, 10);

        queue
            .enqueue(Packet::new(peer(1), 7, vec![1, 2, 3]))
            .expect("packet should fit");

        assert_eq!(
            queue.stats(),
            QueueStats {
                queued_packets: 1,
                queued_bytes: 3,
                oldest_packet_age_millis: 0,
                dropped_packets: 0,
                dropped_bytes: 0,
                expired_packets: 0,
                expired_bytes: 0
            }
        );

        let packet = queue.dequeue().expect("packet should be queued");
        assert_eq!(packet.sequence(), 7);
        assert_eq!(packet.payload(), &[1, 2, 3]);
        assert_eq!(queue.stats(), QueueStats::default());
    }

    #[test]
    fn packet_ordering_is_required_only_for_tcp() {
        let mut ipv4_tcp = vec![0; 20];
        ipv4_tcp[0] = 0x45;
        ipv4_tcp[9] = 6;
        let mut ipv4_udp = ipv4_tcp.clone();
        ipv4_udp[9] = 17;
        let mut ipv4_icmp = ipv4_tcp.clone();
        ipv4_icmp[9] = 1;
        let mut ipv6_tcp = vec![0; 40];
        ipv6_tcp[0] = 0x60;
        ipv6_tcp[6] = 6;
        let mut ipv6_udp = ipv6_tcp.clone();
        ipv6_udp[6] = 17;

        assert!(Packet::new(peer(1), 1, ipv4_tcp).requires_ordered_delivery());
        assert!(Packet::new(peer(1), 1, ipv6_tcp).requires_ordered_delivery());
        assert!(!Packet::new(peer(1), 1, ipv4_udp).requires_ordered_delivery());
        assert!(!Packet::new(peer(1), 1, ipv4_icmp).requires_ordered_delivery());
        assert!(!Packet::new(peer(1), 1, ipv6_udp).requires_ordered_delivery());
        assert!(Packet::new(peer(1), 1, vec![1, 2, 3]).requires_ordered_delivery());
    }

    #[test]
    fn queue_stats_report_oldest_packet_age() {
        let now = Instant::now();
        let older = now
            .checked_sub(Duration::from_millis(250))
            .expect("test instant should allow subtraction");
        let newer = now
            .checked_sub(Duration::from_millis(75))
            .expect("test instant should allow subtraction");
        let mut queue = PeerQueue::new(4, 4096);

        queue
            .enqueue(Packet::new_at(peer(1), 1, vec![1], older))
            .expect("older packet");
        queue
            .enqueue(Packet::new_at(peer(1), 2, vec![2], newer))
            .expect("newer packet");

        assert_eq!(queue.stats_at(now).oldest_packet_age_millis, 250);
        queue.dequeue().expect("older packet dequeued");
        assert_eq!(queue.stats_at(now).oldest_packet_age_millis, 75);
    }

    #[test]
    fn queue_drops_when_packet_limit_is_reached() {
        let mut queue = PeerQueue::new(1, 10);

        queue
            .enqueue(Packet::new(peer(1), 1, vec![1]))
            .expect("first packet should fit");

        let error = queue
            .enqueue(Packet::new(peer(1), 2, vec![2]))
            .expect_err("second packet should be dropped");

        assert_eq!(error, EnqueueError::QueueFull { packet_bytes: 1 });
        assert_eq!(queue.stats().dropped_packets, 1);
        assert_eq!(queue.stats().expired_packets, 0);
        assert_eq!(queue.dequeue().expect("first packet remains").sequence(), 1);
    }

    #[test]
    fn queue_drops_oversized_packet() {
        let mut queue = PeerQueue::new(10, 3);

        let error = queue
            .enqueue(Packet::new(peer(1), 1, vec![0; 4]))
            .expect_err("oversized packet should be rejected");

        assert_eq!(
            error,
            EnqueueError::PacketTooLarge {
                packet_bytes: 4,
                byte_limit: 3
            }
        );
        assert_eq!(queue.stats().dropped_bytes, 4);
        assert_eq!(queue.stats().expired_bytes, 0);
        assert!(queue.dequeue().is_none());
    }

    #[test]
    fn peer_queues_dequeue_only_ready_peers_without_dropping_blocked_packets() {
        let mut queues = PeerQueues::new(4, 4096);
        queues
            .enqueue(Packet::new(peer(1), 1, vec![1]))
            .expect("peer 1 packet");
        queues
            .enqueue(Packet::new(peer(2), 2, vec![2]))
            .expect("peer 2 packet");

        let packet = queues
            .dequeue_ready(|candidate| candidate == peer(2))
            .expect("ready packet");

        assert_eq!(packet.peer(), peer(2));
        assert_eq!(packet.sequence(), 2);
        assert_eq!(queues.peer_stats(peer(1)).queued_packets, 1);
        assert_eq!(queues.peer_stats(peer(2)).queued_packets, 0);
        assert_eq!(queues.dequeue_ready(|candidate| candidate == peer(2)), None);
        assert_eq!(
            queues
                .dequeue_ready(|candidate| candidate == peer(1))
                .expect("peer 1 remains")
                .sequence(),
            1
        );
    }

    #[test]
    fn packets_hash_same_inner_flow_to_same_shard() {
        let first = Packet::new(peer(1), 1, ipv4_tcp_packet(1234, 443));
        let second = Packet::new(peer(1), 2, ipv4_tcp_packet(1234, 443));
        let different_flow = Packet::new(peer(1), 3, ipv4_tcp_packet(1235, 443));

        assert_eq!(first.flow_shard(), second.flow_shard());
        assert!(
            (0..FLOW_SHARDS).contains(&first.flow_shard()),
            "shard should stay inside the configured shard count"
        );
        assert!(
            (0..FLOW_SHARDS).contains(&different_flow.flow_shard()),
            "shard should stay inside the configured shard count"
        );
    }

    #[test]
    fn peer_queues_can_skip_blocked_flow_shards() {
        let blocked = Packet::new(peer(1), 1, ipv4_tcp_packet(1234, 443));
        let blocked_shard = blocked.flow_shard();
        let ready = (0..u16::MAX)
            .map(|port| Packet::new(peer(1), u64::from(port) + 2, ipv4_tcp_packet(port, 443)))
            .find(|packet| packet.flow_shard() != blocked_shard)
            .expect("test should find a different flow shard");
        let ready_sequence = ready.sequence();

        let mut queues = PeerQueues::new(4, 4096);
        queues.enqueue(blocked).expect("blocked packet");
        queues.enqueue(ready).expect("ready packet");

        let packet = queues
            .dequeue_ready_packet(|_, packet| packet.flow_shard() != blocked_shard)
            .expect("ready shard should bypass blocked shard");

        assert_eq!(packet.sequence(), ready_sequence);
        assert_eq!(queues.peer_stats(peer(1)).queued_packets, 1);
    }

    #[test]
    fn peer_queues_drain_fairly_across_peers() {
        let mut queues = PeerQueues::new(8, 1024);

        queues
            .enqueue(Packet::new(peer(1), 1, vec![1]))
            .expect("enqueue");
        queues
            .enqueue(Packet::new(peer(1), 2, vec![2]))
            .expect("enqueue");
        queues
            .enqueue(Packet::new(peer(2), 3, vec![3]))
            .expect("enqueue");

        assert_eq!(queues.dequeue().expect("packet").sequence(), 1);
        assert_eq!(queues.dequeue().expect("packet").sequence(), 3);
        assert_eq!(queues.dequeue().expect("packet").sequence(), 2);
        assert!(queues.dequeue().is_none());
    }

    #[test]
    fn peer_queues_keep_drop_stats_per_peer_and_total() {
        let mut queues = PeerQueues::new(1, 2);

        queues
            .enqueue(Packet::new(peer(1), 1, vec![1]))
            .expect("enqueue");
        assert_eq!(
            queues.enqueue(Packet::new(peer(1), 2, vec![2])),
            Err(EnqueueError::QueueFull { packet_bytes: 1 })
        );
        assert_eq!(
            queues.enqueue(Packet::new(peer(2), 3, vec![0; 3])),
            Err(EnqueueError::PacketTooLarge {
                packet_bytes: 3,
                byte_limit: 2
            })
        );

        assert_eq!(queues.peer_stats(peer(1)).dropped_packets, 1);
        assert_eq!(queues.peer_stats(peer(2)).dropped_bytes, 3);
        assert_eq!(queues.total_stats().expired_packets, 0);
        assert_eq!(queues.total_stats().queued_packets, 1);
        assert_eq!(queues.total_stats().dropped_packets, 2);
    }

    #[test]
    fn peer_queues_total_stats_report_oldest_age_across_peers() {
        let now = Instant::now();
        let older = now
            .checked_sub(Duration::from_millis(500))
            .expect("test instant should allow subtraction");
        let newer = now
            .checked_sub(Duration::from_millis(125))
            .expect("test instant should allow subtraction");
        let mut queues = PeerQueues::new(4, 4096);

        queues
            .enqueue(Packet::new_at(peer(1), 1, vec![1], older))
            .expect("older packet");
        queues
            .enqueue(Packet::new_at(peer(2), 2, vec![2], newer))
            .expect("newer packet");

        assert_eq!(
            queues.peer_stats_at(peer(2), now).oldest_packet_age_millis,
            125
        );
        assert_eq!(queues.total_stats_at(now).oldest_packet_age_millis, 500);
    }

    #[test]
    fn peer_queues_drop_expired_packets_and_keep_fresh_ready() {
        let now = Instant::now();
        let expired_at = now
            .checked_sub(Duration::from_millis(101))
            .expect("test instant should allow subtraction");
        let mut queues = PeerQueues::with_packet_ttl(4, 4096, Duration::from_millis(100));
        queues
            .enqueue(Packet::new_at(peer(1), 1, vec![1], expired_at))
            .expect("expired packet");
        queues
            .enqueue(Packet::new_at(peer(2), 2, vec![2], now))
            .expect("fresh packet");

        queues.drop_expired(now);

        assert_eq!(queues.peer_stats(peer(1)).queued_packets, 0);
        assert_eq!(queues.peer_stats(peer(1)).dropped_packets, 1);
        assert_eq!(queues.peer_stats(peer(1)).expired_packets, 1);
        assert_eq!(queues.peer_stats(peer(1)).expired_bytes, 1);
        assert_eq!(queues.total_stats().queued_packets, 1);
        assert_eq!(queues.total_stats().expired_packets, 1);
        assert_eq!(
            queues
                .dequeue_ready(|candidate| candidate == peer(2))
                .expect("fresh peer remains")
                .sequence(),
            2
        );
    }

    #[test]
    fn peer_queues_reports_peers_with_pending_packets() {
        let mut queues = PeerQueues::new(4, 4096);
        queues
            .enqueue(Packet::new(peer(1), 1, vec![1]))
            .expect("peer 1 packet");
        queues
            .enqueue(Packet::new(peer(2), 2, vec![2]))
            .expect("peer 2 packet");
        queues
            .dequeue_ready(|candidate| candidate == peer(1))
            .expect("dequeue peer 1");

        let pending_peers = queues.queued_peers().collect::<HashSet<_>>();

        assert_eq!(pending_peers, HashSet::from([peer(2)]));
    }
}
