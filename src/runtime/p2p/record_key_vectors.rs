use super::{kademlia_peer_addresses_key, kademlia_rendezvous_key};

#[derive(serde::Deserialize)]
struct Vectors {
    network: String,
    peer_id: String,
    provider_key: String,
    address_key: String,
}

#[test]
fn discovery_record_key_vectors() {
    let v: Vectors = serde_json::from_str(include_str!(
        "../../../docs/developer/protocol/vectors.json"
    ))
    .unwrap();
    let peer = v.peer_id.parse().unwrap();
    assert_eq!(
        kademlia_rendezvous_key(&v.network, None).as_ref(),
        v.provider_key.as_bytes()
    );
    assert_eq!(
        kademlia_peer_addresses_key(&v.network, None, peer).as_ref(),
        v.address_key.as_bytes()
    );
}
