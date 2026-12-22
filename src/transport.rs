//! Transport addresses and peer identifiers accepted by the SDK.

pub use libp2p::{Multiaddr, PeerId, StreamProtocol, multiaddr::Protocol};

use crate::PathKind;

#[must_use]
pub fn first_peer_id(address: &Multiaddr) -> Option<PeerId> {
    address.iter().find_map(|protocol| match protocol {
        Protocol::P2p(peer) => Some(peer),
        _ => None,
    })
}

#[must_use]
pub fn is_relayed(address: &Multiaddr) -> bool {
    address
        .iter()
        .any(|protocol| matches!(protocol, Protocol::P2pCircuit))
}

/// Classifies a stream address. Circuit relay takes precedence over its
/// underlying transport; negotiated packet-plane paths are not inferred.
#[must_use]
pub fn stream_path_kind(address: &Multiaddr) -> PathKind {
    if is_relayed(address) {
        PathKind::CircuitRelay
    } else if address
        .iter()
        .any(|protocol| matches!(protocol, Protocol::WebRTCDirect | Protocol::WebRTC))
    {
        PathKind::DirectWebRtcStream
    } else if address
        .iter()
        .any(|protocol| matches!(protocol, Protocol::Quic | Protocol::QuicV1))
    {
        PathKind::DirectQuicStream
    } else {
        PathKind::DirectTcpStream
    }
}
