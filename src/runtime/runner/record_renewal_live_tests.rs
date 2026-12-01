use super::*;
use crate::runtime::pairing_sessions::CODE_PAIRING_LAN_GRACE;
use libp2p::{SwarmBuilder, identity::Keypair, noise, tcp, yamux};

type Directory = Swarm<kad::Behaviour<kad::store::MemoryStore>>;

fn directory(protocol: &str, mode: kad::Mode) -> Directory {
    let protocol = libp2p::StreamProtocol::try_from_owned(protocol.to_owned()).unwrap();
    SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|identity: &Keypair| {
            let peer = identity.public().to_peer_id();
            let mut config = crate::runtime::p2p::controlled_kademlia_config(protocol);
            config
                .set_replication_interval(None)
                .set_publication_interval(None)
                .set_provider_publication_interval(None);
            let mut behaviour =
                kad::Behaviour::with_config(peer, kad::store::MemoryStore::new(peer), config);
            behaviour.set_mode(Some(mode));
            behaviour
        })
        .unwrap()
        .build()
}

async fn listen(directory: &mut Directory) -> Multiaddr {
    directory
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    loop {
        if let SwarmEvent::NewListenAddr { address, .. } = directory.select_next_some().await {
            return address;
        }
    }
}

fn publisher(protocol: &str, identity: &NodeIdentity) -> P2pNode {
    let mut node = build_node(&HostConfig {
        identity: identity.clone(),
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
        discovery: DiscoveryConfig {
            mdns: false,
            autonat: false,
            kademlia_protocol: protocol.to_owned(),
            ..DiscoveryConfig::default()
        },
    })
    .unwrap();
    let peer = node.local_peer_id;
    let config = crate::runtime::p2p::runtime_kademlia_config(
        libp2p::StreamProtocol::try_from_owned(protocol.to_owned()).unwrap(),
        false,
    );
    // Use the production renewal configuration without requiring a WAN route
    // to reach this loopback directory.
    node.swarm.behaviour_mut().kad =
        kad::Behaviour::with_config(peer, kad::store::MemoryStore::new(peer), config);
    node
}

#[tokio::test]
async fn idle_record_renewal_fresh_reader_obtains_new_signed_address() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let protocol = crate::config::PRIVATE_KADEMLIA_PROTOCOL;
        let mut server = directory(protocol, kad::Mode::Server);
        let server_address = listen(&mut server).await;
        let server_peer = *server.local_peer_id();

        let identity = NodeIdentity::generate_ed25519().unwrap();
        let mut publisher = publisher(protocol, &identity);
        publisher.swarm.behaviour_mut().kad.add_address(&server_peer, server_address.clone());
        let original: Multiaddr = "/ip4/192.168.19.8/tcp/4001".parse().unwrap();
        let replacement: Multiaddr = "/ip4/192.168.19.8/tcp/4021".parse().unwrap();
        publisher.swarm.add_external_address(original.clone());
        let key = crate::runtime::p2p::kademlia_peer_addresses_key("lab", None, publisher.local_peer_id);
        let start = Instant::now();
        let wall_start = 1_800_000_000;
        let mut publication = KademliaMaintenance::new(start);
        request_kademlia_address_publication(&mut publication, &publisher.discovery);

        for elapsed in [
            Duration::ZERO,
            KADEMLIA_PEER_ADDRESS_RECORD_REFRESH,
            2 * KADEMLIA_PEER_ADDRESS_RECORD_REFRESH,
        ] {
            let now = start + elapsed;
            if elapsed == 2 * KADEMLIA_PEER_ADDRESS_RECORD_REFRESH {
                publisher.swarm.remove_external_address(&original);
                publisher.swarm.add_external_address(replacement.clone());
                request_kademlia_address_publication(&mut publication, &publisher.discovery);
            }
            drive_kademlia_address_publication_at(
                true,
                &mut publisher.swarm,
                &mut publication,
                "lab",
                None,
                &identity,
                now,
                wall_start + elapsed.as_secs(),
            );
            let (expected, _) = publication.address_publication.expect("a needed publication");
            loop {
                tokio::select! {
                    _ = server.select_next_some() => {},
                    event = publisher.swarm.select_next_some() => {
                        if let SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed {
                            id, result: kad::QueryResult::PutRecord(result), ..
                        })) = event
                            && id == expected
                        {
                            assert_eq!(result.expect("directory accepted signed publication").key, key);
                            assert!(publication.finish_query(id));
                            break;
                        }
                    }
                }
            }
            assert_eq!(
                publication.member_publication_deadline(),
                Some(now + KADEMLIA_PEER_ADDRESS_RECORD_REFRESH),
            );
        }

        let mut reader = directory(protocol, kad::Mode::Client);
        reader.behaviour_mut().add_address(&server_peer, server_address);
        let lookup = reader.behaviour_mut().try_get_record(key.clone()).unwrap();
        let found = loop {
            tokio::select! {
                _ = server.select_next_some() => {},
                event = reader.select_next_some() => {
                    if let SwarmEvent::Behaviour(kad::Event::OutboundQueryProgressed {
                        id, result: kad::QueryResult::GetRecord(result), ..
                    }) = event
                        && id == lookup
                        && let kad::GetRecordOk::FoundRecord(found) = result.expect("fresh reader lookup succeeded")
                    {
                        break found;
                    }
                }
            }
        };
        assert_eq!(found.peer, Some(server_peer));
        assert_eq!(found.record.key, key);
        let refreshed: KademliaPeerAddressRecord = serde_json::from_slice(&found.record.value).unwrap();
        assert_eq!(
            refreshed.payload.sequence,
            wall_start + 2 * KADEMLIA_PEER_ADDRESS_RECORD_REFRESH.as_secs(),
        );
        assert!(refreshed.payload.expires_at_unix_seconds > wall_start + KADEMLIA_PEER_ADDRESS_RECORD_TTL);
        let member = publisher.local_peer_id;
        let resolved = peer_address_record::decode(
            "lab",
            None,
            &[],
            &found.record.value,
            || wall_start + KADEMLIA_PEER_ADDRESS_RECORD_TTL + 1,
            |peer| peer == member,
        )
        .expect("a fresh signed endpoint survives the first record's lifetime");
        assert_eq!(resolved, (member, vec![replacement]));
    })
    .await
    .expect("idle publication and fresh reader");
}

#[tokio::test]
async fn idle_record_renewal_fresh_reader_finds_public_provider_after_renewal() {
    use libp2p::kad::store::RecordStore as _;

    tokio::time::timeout(Duration::from_secs(10), async {
        let protocol = PUBLIC_IPFS_KADEMLIA_PROTOCOL;
        let mut server = directory(protocol, kad::Mode::Server);
        let server_address = listen(&mut server).await;
        let server_peer = *server.local_peer_id();
        let identity = NodeIdentity::generate_ed25519().unwrap();
        let mut publisher = publisher(protocol, &identity);
        let member = publisher.local_peer_id;
        publisher
            .swarm
            .behaviour_mut()
            .kad
            .add_protected_address(&server_peer, server_address.clone());
        let advertised: Multiaddr = "/ip4/11.251.0.254/tcp/42200".parse().unwrap();
        publisher.swarm.add_external_address(advertised);
        let key = crate::runtime::p2p::kademlia_rendezvous_key("lab", None);
        let start = Instant::now();
        let mut publication = KademliaMaintenance::new(start);
        request_kademlia_address_publication(&mut publication, &publisher.discovery);

        for elapsed in [Duration::ZERO, KADEMLIA_MEMBER_PROVIDER_REFRESH] {
            drive_kademlia_address_publication_at(
                true,
                &mut publisher.swarm,
                &mut publication,
                "lab",
                None,
                &identity,
                start + elapsed,
                1_800_000_000 + elapsed.as_secs(),
            );
            let (expected, _) = publication.address_publication.expect("a live provider");
            let mut delivered = false;
            let mut completed = false;
            while !delivered || !completed {
                tokio::select! {
                    event = server.select_next_some() => {
                        if let SwarmEvent::Behaviour(kad::Event::InboundRequest {
                            request: kad::InboundRequest::AddProvider { .. }
                        }) = event {
                            delivered = server.behaviour_mut().store_mut().providers(&key)
                                .iter().any(|record| record.provider == member);
                        }
                    },
                    event = publisher.swarm.select_next_some() => {
                        if let SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed {
                            id, result: kad::QueryResult::StartProviding(result), ..
                        })) = event
                            && id == expected
                        {
                            assert_eq!(result.expect("provider announcement was sent").key, key);
                            assert!(publication.finish_query(id));
                            completed = true;
                        }
                    }
                }
            }
            assert_eq!(
                publication.member_publication_deadline(),
                Some(start + elapsed + KADEMLIA_MEMBER_PROVIDER_REFRESH),
            );

            if elapsed == Duration::ZERO {
                // Simulate eviction at this DHT node. A later lookup cannot pass
                // by reading the original announcement.
                server.behaviour_mut().store_mut().remove_provider(&key, &member);
            }
        }
        drop(publisher);

        let mut reader = directory(protocol, kad::Mode::Client);
        reader.behaviour_mut().add_address(&server_peer, server_address);
        let lookup = reader.behaviour_mut().try_get_providers(key.clone()).unwrap();
        loop {
            tokio::select! {
                _ = server.select_next_some() => {},
                event = reader.select_next_some() => {
                    if let SwarmEvent::Behaviour(kad::Event::OutboundQueryProgressed {
                        id, result: kad::QueryResult::GetProviders(result), step, ..
                    }) = event
                        && id == lookup
                    {
                        if let kad::GetProvidersOk::FoundProviders { providers, .. } =
                            result.expect("fresh reader provider lookup succeeded")
                            && providers.contains(&member)
                        {
                            break;
                        }
                        assert!(!step.last, "reader did not discover the renewed provider");
                    }
                }
            }
        }
    })
    .await
    .expect("idle provider renewal and fresh reader");
}

#[tokio::test]
async fn idle_record_renewal_withdraws_unfinished_invitation_in_both_namespaces() {
    use libp2p::kad::store::RecordStore as _;

    for cancel in [true, false] {
        let identity = NodeIdentity::generate_ed25519().unwrap();
        let mut node = publisher(PUBLIC_IPFS_KADEMLIA_PROTOCOL, &identity);
        let mut pairing = CodePairingSessions::new();
        let now = Instant::now();
        let wall = 1_800_000_000;
        let opened = pairing.open("lab", 600, wall, now).unwrap();
        let advertise = now + CODE_PAIRING_LAN_GRACE;
        let v1 = kademlia_pairing_code_key(pairing.should_start_open_provider(advertise).unwrap());
        let v2 =
            kademlia_pairing_code_v2_key(pairing.should_start_open_provider_v2(advertise).unwrap());
        let metrics = RuntimeMetrics::default();
        drive_open_pairing_provider(&mut node.swarm, &mut pairing, &metrics, advertise);
        drive_open_pairing_provider_v2(&mut node.swarm, &mut pairing, &metrics, advertise);

        for key in [&v1, &v2] {
            assert_eq!(
                node.swarm
                    .behaviour_mut()
                    .kad
                    .store_mut()
                    .providers(key)
                    .len(),
                1
            );
        }
        let finish_at = now + Duration::from_secs(601);
        let actions = if cancel {
            pairing.cancel(&opened.operation_id).unwrap()
        } else {
            pairing.expire(wall + 601, finish_at)
        };
        stop_code_pairing_providers(&mut node.swarm, &actions);
        drive_open_pairing_provider(&mut node.swarm, &mut pairing, &metrics, finish_at);
        drive_open_pairing_provider_v2(&mut node.swarm, &mut pairing, &metrics, finish_at);

        for key in [&v1, &v2] {
            assert!(
                node.swarm
                    .behaviour_mut()
                    .kad
                    .store_mut()
                    .providers(key)
                    .is_empty()
            );
        }
        assert_eq!(node.swarm.behaviour().kad.query_pool_usage().retained, 0);
    }
}
