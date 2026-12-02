//! Loopback protocol evidence, not certification against a deployed Go DHT.

use super::*;
use futures::StreamExt as _;
use libp2p::{kad::store::RecordStore as _, swarm::SwarmEvent};

type TestSwarm = Swarm<kad::Behaviour<kad::store::MemoryStore>>;

fn node(server: bool) -> TestSwarm {
    SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|key: &Keypair| {
            let peer = key.public().to_peer_id();
            let mut config =
                controlled_kademlia_config(StreamProtocol::new(PUBLIC_IPFS_KADEMLIA_PROTOCOL));
            config.set_record_filtering(kad::StoreInserts::FilterBoth);
            let mut kad =
                kad::Behaviour::with_config(peer, kad::store::MemoryStore::new(peer), config);
            kad.set_mode(Some(if server {
                kad::Mode::Server
            } else {
                kad::Mode::Client
            }));
            kad
        })
        .unwrap()
        .build()
}

async fn listen(swarm: &mut TestSwarm) -> Multiaddr {
    swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    loop {
        if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
            swarm.add_external_address(address.clone());
            return address;
        }
    }
}

#[tokio::test]
async fn silent_provider_dial_wakes_the_same_lookup_for_failover() {
    use libp2p::swarm::ToSwarm;
    use std::{future::poll_fn, task::Poll, time::Instant};

    let mut client = node(false);
    let kad = client.behaviour_mut();
    let directory = PeerId::random();
    kad.add_address(&directory, "/ip4/127.0.0.1/tcp/4001".parse().unwrap());
    let id = kad
        .try_get_providers(kad::RecordKey::new(&b"silent"))
        .unwrap();
    let mut query = kad.query_mut(&id).unwrap();
    let interval = Duration::from_millis(200);
    let start = Instant::now();
    query.bound_iterative_lookup(start + Duration::from_secs(5), interval);
    query.wait_for_provider_dial(ConnectionId::new_unchecked(9001), interval);
    let dial = poll_fn(|cx| {
        loop {
            match kad.poll(cx) {
                Poll::Ready(ToSwarm::Dial { opts }) => break Poll::Ready(opts),
                Poll::Pending => break Poll::Pending,
                _ => (),
            }
        }
    });
    let dial = tokio::time::timeout(Duration::from_secs(2), dial)
        .await
        .expect("a silent provider must not consume the whole lookup slot");
    assert!(start.elapsed() >= interval);
    assert_eq!(dial.get_peer_id(), Some(directory));
    assert_eq!(kad.query(&id).unwrap().stats().num_requests(), 1);
}

#[tokio::test]
async fn waiting_on_provider_dial_does_not_block_an_independent_same_key_lookup() {
    let mut server = node(true);
    let mut client = node(false);
    let address = listen(&mut server).await;
    let peer = *server.local_peer_id();
    let key = kad::RecordKey::new(&b"shared rendezvous");
    server
        .behaviour_mut()
        .store_mut()
        .add_provider(kad::ProviderRecord::new(
            key.clone(),
            peer,
            vec![address.clone()],
        ))
        .unwrap();
    let kad = client.behaviour_mut();
    kad.add_address(&peer, address);
    let waiting = kad.try_get_providers(key.clone()).unwrap();
    let mut query = kad.query_mut(&waiting).unwrap();
    let interval = Duration::from_secs(30);
    query.bound_iterative_lookup(std::time::Instant::now() + interval * 2, interval);
    query.wait_for_provider_dial(ConnectionId::new_unchecked(9001), interval);
    let independent = kad.try_get_providers(key).unwrap();
    assert_ne!(waiting, independent);

    let mut served = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                _ = server.select_next_some() => (),
                event = client.select_next_some() => {
                    if let SwarmEvent::Behaviour(kad::Event::OutboundQueryProgressed { id, result, step, .. }) = event {
                        assert_eq!(id, independent);
                        if let kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders { providers, .. })) = result {
                            assert!(providers.contains(&peer));
                            assert_eq!(client.behaviour().query(&waiting).unwrap().stats().num_requests(), 0);
                            assert!(client.behaviour_mut().cancel_query(&waiting));
                            served = true;
                        }
                        if step.last { break; }
                    }
                }
            }
        }
    }).await.expect("the independent query must finish during the referral wait");
    assert!(served);
}

#[tokio::test]
async fn provider_publication_withdraws_relay_aliases_without_losing_direct_address() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut server = node(true);
        let mut publisher = node(false);
        let server_address = listen(&mut server).await;
        let direct = listen(&mut publisher).await;
        let member = *publisher.local_peer_id();
        let relay = PeerId::random();
        let [v4, v6] = ["/ip4/11.251.0.254/tcp/42200", "/ip6/2001:db9::fe/tcp/42200"].map(|addr| {
            format!("{addr}/p2p/{relay}/p2p-circuit/p2p/{member}")
                .parse::<Multiaddr>()
                .unwrap()
        });
        // Keep the old external entry to model a stale swarm address.
        publisher.add_external_address(v4.clone());
        publisher
            .behaviour_mut()
            .add_address(server.local_peer_id(), server_address);
        for (index, live) in [vec![v4.clone(), v6.clone()], vec![v6], vec![]]
            .into_iter()
            .enumerate()
        {
            let key = kad::RecordKey::new(&[u8::try_from(index).unwrap()]);
            let mut entries = live.clone();
            entries.extend(live.first().cloned());
            entries.push(direct.clone());
            publisher
                .behaviour_mut()
                .set_live_provider_relay_addresses(entries);
            publisher
                .behaviour_mut()
                .start_providing(key.clone())
                .unwrap();
            let advertised = loop {
                tokio::select! {
                    _ = publisher.select_next_some() => {},
                    event = server.select_next_some() => {
                        if let SwarmEvent::Behaviour(kad::Event::InboundRequest {
                            request: kad::InboundRequest::AddProvider { record: Some(record) },
                        }) = event {
                            assert_eq!(record.key, key);
                            assert_eq!(record.provider, member);
                            break record.addresses;
                        }
                    }
                }
            };
            let mut expected = live;
            expected.push(direct.clone().with_p2p(member).unwrap());
            assert_eq!(advertised, expected);
        }
    })
    .await
    .expect("provider alias publication fixture exceeded 10 seconds");
}

#[tokio::test]
async fn public_server_rejects_oversized_provider_and_serves_bounded_replacement() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut server = node(true);
        let mut publisher = node(false);
        let mut seeker = node(false);
        let server_address = listen(&mut server).await;
        let publisher_address = listen(&mut publisher).await;
        let server_peer = *server.local_peer_id();
        let publisher_peer = *publisher.local_peer_id();
        publisher.behaviour_mut().add_address(&server_peer, server_address.clone());
        seeker.behaviour_mut().add_address(&server_peer, server_address);

        let tag = crate::config::membership_tag("personal-devices", b"fixture");
        let legacy = kademlia_rendezvous_key("personal-devices", Some(&tag));
        let bounded = kademlia_provider_wire_key(publisher.behaviour(), &legacy);
        assert_eq!(legacy.as_ref().len(), 90);
        assert_eq!(bounded.as_ref().len(), 34);

        for key in [&legacy, &bounded] {
            publisher.behaviour_mut().try_start_providing(key.clone()).unwrap().unwrap();
            loop {
                tokio::select! {
                    _ = publisher.select_next_some() => {},
                    event = server.select_next_some() => {
                        if let SwarmEvent::Behaviour(kad::Event::InboundRequest {
                            request: kad::InboundRequest::AddProvider { record: Some(record) },
                        }) = event {
                            assert_eq!(&record.key, key);
                            assert_eq!(record.provider, publisher_peer);
                            // Mirror Go's provider-key limit at storage admission.
                            if !record.key.as_ref().is_empty() && record.key.as_ref().len() <= 80 {
                                server.behaviour_mut().store_mut().add_provider(record).unwrap();
                            }
                            break;
                        }
                    }
                }
            }
        }
        assert!(server.behaviour_mut().store_mut().providers(&legacy).is_empty());
        assert_eq!(server.behaviour_mut().store_mut().providers(&bounded).len(), 1);

        let lookup = seeker.behaviour_mut().try_get_providers(bounded.clone()).unwrap();
        loop {
            tokio::select! {
                _ = publisher.select_next_some() => {},
                _ = server.select_next_some() => {},
                event = seeker.select_next_some() => {
                    if let SwarmEvent::Behaviour(kad::Event::OutboundQueryProgressed {
                        id,
                        result: kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders { key, providers })),
                        ..
                    }) = event {
                        assert_eq!(id, lookup);
                        assert_eq!(key, bounded);
                        assert!(providers.contains(&publisher_peer));
                        break;
                    }
                }
            }
        }
        let expected_address = publisher_address.with_p2p(publisher_peer).unwrap();
        assert!(server.behaviour_mut().store_mut().providers(&bounded)[0].addresses.contains(&expected_address));
    }).await.expect("provider interoperability fixture exceeded 20 seconds");
}
