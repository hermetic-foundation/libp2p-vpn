//! Low-level native fixtures for testing protocol and CLI interoperability.

use libp2p::{Multiaddr, kad};

use crate::{
    identity::NodeIdentity,
    peer_address_record::{KademliaPeerAddressRecordError, encode},
};

pub use super::p2p::{
    Behaviour, BehaviourEvent, HostConfig, P2pBuildError, P2pNode, build_node,
    kademlia_pairing_code_v2_key, kademlia_peer_addresses_key, kademlia_rendezvous_key,
};
pub use super::runner::run_node_until_with_packet_io;

/// Build an untagged record using the production peer address codec.
pub fn signed_peer_addresses_record(
    network: &str,
    identity: &NodeIdentity,
    addresses: Vec<Multiaddr>,
    now: u64,
) -> Result<kad::Record, KademliaPeerAddressRecordError> {
    let peer = identity
        .peer_id
        .parse()
        .map_err(|_| KademliaPeerAddressRecordError::InvalidPeerId)?;
    let value = encode(network, None, identity, addresses, now)?;
    Ok(kad::Record::new(
        kademlia_peer_addresses_key(network, None, peer),
        value,
    ))
}
