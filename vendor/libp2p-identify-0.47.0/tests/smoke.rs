use std::{
    collections::HashSet,
    iter,
    time::{Duration, Instant},
};

use futures::StreamExt;
use libp2p_core::Multiaddr;
use libp2p_identify as identify;
use libp2p_identity::{Keypair, PeerId};
use libp2p_swarm::{
    dial_opts::{DialOpts, PeerCondition},
    dummy, ConnectionId, NetworkBehaviour, StreamUpgradeError, Swarm, SwarmEvent,
};
use libp2p_swarm_test::SwarmExt;
use tracing_subscriber::EnvFilter;

const FAST_INTERVAL: Duration = Duration::from_millis(50);

fn on_demand_swarm() -> Swarm<identify::Behaviour> {
    Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("on-demand-test".to_string(), identity.public())
                .with_interval(FAST_INTERVAL)
                .with_periodic_requests(false),
        )
    })
}

async fn connect_and_identify(
    dialer: &mut Swarm<identify::Behaviour>,
    listener: &mut Swarm<identify::Behaviour>,
    address: Multiaddr,
) -> (ConnectionId, ConnectionId) {
    dialer
        .dial(
            DialOpts::peer_id(*listener.local_peer_id())
                .addresses(vec![address])
                .condition(PeerCondition::Always)
                .build(),
        )
        .unwrap();

    let (dialer_events, listener_events): ([identify::Event; 2], [identify::Event; 2]) =
        libp2p_swarm_test::drive(dialer, listener).await;

    fn exchanged(events: [identify::Event; 2]) -> ConnectionId {
        use identify::Event::{Received, Sent};
        match events {
            [Received { connection_id, .. }, Sent {
                connection_id: reply,
                ..
            }]
            | [Sent {
                connection_id: reply,
                ..
            }, Received { connection_id, .. }] => {
                assert_eq!(connection_id, reply);
                connection_id
            }
            other => panic!("expected the initial Identify exchange, got {other:?}"),
        }
    }

    (exchanged(dialer_events), exchanged(listener_events))
}

async fn assert_identify_quiet<B>(local: &mut Swarm<identify::Behaviour>, remote: &mut Swarm<B>)
where
    B: NetworkBehaviour,
    B::ToSwarm: std::fmt::Debug,
{
    fn assert_quiet<E: std::fmt::Debug>(event: SwarmEvent<E>) {
        assert!(
            !matches!(
                event,
                SwarmEvent::Behaviour(_) | SwarmEvent::ConnectionClosed { .. }
            ),
            "expected the connection to stay open without Identify activity, got {event:?}"
        );
    }

    let wait = tokio::time::sleep(FAST_INTERVAL * 5);
    tokio::pin!(wait);
    loop {
        tokio::select! {
            biased;
            event = local.select_next_some() => assert_quiet(event),
            event = remote.select_next_some() => assert_quiet(event),
            _ = &mut wait => break,
        }
    }
}

#[tokio::test]
async fn initial_exchange_without_periodic_requests_still_accepts_push() {
    let mut dialer = on_demand_swarm();
    let mut listener = on_demand_swarm();
    let (address, _) = listener.listen().await;
    let (dialer_connection, listener_connection) =
        connect_and_identify(&mut dialer, &mut listener, address).await;

    assert_identify_quiet(&mut dialer, &mut listener).await;

    let pushed_address: Multiaddr = "/ip4/192.0.2.1/tcp/4001".parse().unwrap();
    listener.add_external_address(pushed_address.clone());
    listener.behaviour_mut().push([*dialer.local_peer_id()]);

    match libp2p_swarm_test::drive(&mut dialer, &mut listener).await {
        (
            [identify::Event::Received {
                connection_id,
                info,
                ..
            }],
            [identify::Event::Pushed {
                connection_id: pushed,
                ..
            }],
        ) => {
            assert_eq!(connection_id, dialer_connection);
            assert_eq!(pushed, listener_connection);
            assert!(info.listen_addrs.contains(&pushed_address));
        }
        other => panic!("expected a pushed Identify update, got {other:?}"),
    }
}

#[tokio::test]
async fn demand_refresh_reads_current_info_on_the_requested_connection() {
    let mut dialer = on_demand_swarm();
    let mut listener = on_demand_swarm();
    let (address, _) = listener.listen().await;
    let (other_connection, other_response) =
        connect_and_identify(&mut dialer, &mut listener, address.clone()).await;
    let (requested, response) = connect_and_identify(&mut dialer, &mut listener, address).await;
    assert_ne!(requested, other_connection);

    let refreshed_address: Multiaddr = "/ip4/192.0.2.2/tcp/4001".parse().unwrap();
    listener.add_external_address(refreshed_address.clone());
    assert_identify_quiet(&mut dialer, &mut listener).await;

    let peer = *listener.local_peer_id();
    assert!(!dialer.behaviour_mut().request(PeerId::random(), requested));
    assert!(!dialer
        .behaviour_mut()
        .request(peer, ConnectionId::new_unchecked(usize::MAX)));
    for (requested, response) in [(requested, response), (other_connection, other_response)] {
        for _ in 0..32 {
            assert!(dialer.behaviour_mut().request(peer, requested));
        }

        match libp2p_swarm_test::drive(&mut dialer, &mut listener).await {
            (
                [identify::Event::Received {
                    connection_id,
                    info,
                    ..
                }],
                [identify::Event::Sent {
                    connection_id: sent,
                    ..
                }],
            ) => {
                assert_eq!(connection_id, requested);
                assert_eq!(sent, response);
                assert!(info.listen_addrs.contains(&refreshed_address));
            }
            other => panic!("expected a response to an explicit Identify request, got {other:?}"),
        }
        assert_identify_quiet(&mut dialer, &mut listener).await;
    }

    assert!(dialer.close_connection(requested));
    dialer
        .wait(|event| match event {
            SwarmEvent::ConnectionClosed { connection_id, .. } if connection_id == requested => {
                Some(())
            }
            _ => None,
        })
        .await;
    assert!(!dialer.behaviour_mut().request(peer, requested));
    assert!(dialer.behaviour_mut().request(peer, other_connection));
}

#[tokio::test]
async fn failed_initial_request_and_push_do_not_restart_periodic_requests() {
    let mut dialer = on_demand_swarm();
    let mut listener = Swarm::new_ephemeral_tokio(|_| dummy::Behaviour);
    let (address, _) = listener.listen().await;
    let peer = *listener.local_peer_id();
    let opts = DialOpts::peer_id(peer).addresses(vec![address]).build();
    let connection = opts.connection_id();
    dialer.dial(opts).unwrap();

    async fn assert_negotiation_failure(
        dialer: &mut Swarm<identify::Behaviour>,
        listener: &mut Swarm<dummy::Behaviour>,
        connection: ConnectionId,
    ) {
        let ([event], []): ([identify::Event; 1], [std::convert::Infallible; 0]) =
            libp2p_swarm_test::drive(dialer, listener).await;
        assert!(
            matches!(event, identify::Event::Error {
                connection_id,
                error: StreamUpgradeError::NegotiationFailed,
                ..
            } if connection_id == connection),
            "expected refusal of an unsupported Identify upgrade, got {event:?}"
        );
        assert_identify_quiet(dialer, listener).await;
    }

    assert_negotiation_failure(&mut dialer, &mut listener, connection).await;
    dialer.behaviour_mut().push([peer]);
    assert_negotiation_failure(&mut dialer, &mut listener, connection).await;
    assert!(dialer.behaviour_mut().request(peer, connection));
    assert_negotiation_failure(&mut dialer, &mut listener, connection).await;
}

#[tokio::test]
async fn periodic_identify() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();

    let mut swarm1 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("a".to_string(), identity.public())
                .with_agent_version("b".to_string()),
        )
    });
    let swarm1_peer_id = *swarm1.local_peer_id();

    let mut swarm2 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("c".to_string(), identity.public())
                .with_agent_version("d".to_string()),
        )
    });
    let swarm2_peer_id = *swarm2.local_peer_id();

    let (swarm1_memory_listen, swarm1_tcp_listen_addr) =
        swarm1.listen().with_memory_addr_external().await;
    let (swarm2_memory_listen, swarm2_tcp_listen_addr) = swarm2.listen().await;
    swarm2.connect(&mut swarm1).await;

    use identify::Event::{Received, Sent};

    match libp2p_swarm_test::drive(&mut swarm1, &mut swarm2).await {
        (
            [Received { info: s1_info, .. }, Sent { .. }],
            [Received { info: s2_info, .. }, Sent { .. }],
        )
        | (
            [Sent { .. }, Received { info: s1_info, .. }],
            [Sent { .. }, Received { info: s2_info, .. }],
        )
        | (
            [Received { info: s1_info, .. }, Sent { .. }],
            [Sent { .. }, Received { info: s2_info, .. }],
        )
        | (
            [Sent { .. }, Received { info: s1_info, .. }],
            [Received { info: s2_info, .. }, Sent { .. }],
        ) => {
            assert_eq!(s1_info.public_key.to_peer_id(), swarm2_peer_id);
            assert_eq!(s1_info.protocol_version, "c");
            assert_eq!(s1_info.agent_version, "d");
            assert!(!s1_info.protocols.is_empty());
            assert_eq!(s1_info.observed_addr, swarm1_memory_listen);
            assert!(s1_info.listen_addrs.contains(&swarm2_tcp_listen_addr));
            assert!(s1_info.listen_addrs.contains(&swarm2_memory_listen));

            assert_eq!(s2_info.public_key.to_peer_id(), swarm1_peer_id);
            assert_eq!(s2_info.protocol_version, "a");
            assert_eq!(s2_info.agent_version, "b");
            assert!(!s2_info.protocols.is_empty());

            // Cannot assert observed address of dialer because memory transport uses ephemeral,
            // outgoing ports.
            // assert_eq!(
            //     s2_info.observed_addr,
            //     swarm2_memory_listen.with(Protocol::P2p(swarm2_peer_id.into()))
            // );
            assert!(s2_info.listen_addrs.contains(&swarm1_tcp_listen_addr));
            assert!(s2_info.listen_addrs.contains(&swarm1_memory_listen));
        }
        other => panic!("Unexpected events: {other:?}"),
    }
}
#[tokio::test]
async fn only_emits_address_candidate_once_per_connection() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();

    let mut swarm1 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("a".to_string(), identity.public())
                .with_agent_version("b".to_string())
                .with_interval(Duration::from_secs(1)),
        )
    });
    let mut swarm2 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("c".to_string(), identity.public())
                .with_agent_version("d".to_string()),
        )
    });

    swarm2.listen().with_memory_addr_external().await;
    swarm1.connect(&mut swarm2).await;

    tokio::spawn(swarm2.loop_on_next());

    let swarm_events = futures::stream::poll_fn(|cx| swarm1.poll_next_unpin(cx))
        .take(8)
        .collect::<Vec<_>>()
        .await;

    let infos = swarm_events
        .iter()
        .filter_map(|e| match e {
            SwarmEvent::Behaviour(identify::Event::Received { info, .. }) => Some(info.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();

    assert!(
        infos.len() > 1,
        "should exchange identify payload more than once"
    );

    let varying_observed_addresses = infos
        .iter()
        .map(|i| i.observed_addr.clone())
        .collect::<HashSet<_>>();
    assert_eq!(
        varying_observed_addresses.len(),
        1,
        "Observed address should not vary on persistent connection"
    );

    let external_address_candidates = swarm_events
        .iter()
        .filter_map(|e| match e {
            SwarmEvent::NewExternalAddrCandidate { address } => Some(address.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();

    assert_eq!(
        external_address_candidates.len(),
        1,
        "To only have one external address candidate"
    );
    assert_eq!(
        &external_address_candidates[0],
        varying_observed_addresses.iter().next().unwrap()
    );
}

#[tokio::test]
async fn emits_unique_listen_addresses() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();

    let mut swarm1 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("a".to_string(), identity.public())
                .with_agent_version("b".to_string())
                .with_interval(Duration::from_secs(1))
                .with_cache_size(10),
        )
    });
    let mut swarm2 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("c".to_string(), identity.public())
                .with_agent_version("d".to_string()),
        )
    });

    let (swarm2_mem_listen_addr, swarm2_tcp_listen_addr) =
        swarm2.listen().with_memory_addr_external().await;
    let swarm2_peer_id = *swarm2.local_peer_id();
    swarm1.connect(&mut swarm2).await;

    tokio::spawn(swarm2.loop_on_next());

    let swarm_events = futures::stream::poll_fn(|cx| swarm1.poll_next_unpin(cx))
        .take(8)
        .collect::<Vec<_>>()
        .await;

    let infos = swarm_events
        .iter()
        .filter_map(|e| match e {
            SwarmEvent::Behaviour(identify::Event::Received { info, .. }) => Some(info.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();

    assert!(
        infos.len() > 1,
        "should exchange identify payload more than once"
    );

    let listen_addrs = infos
        .iter()
        .map(|i| i.listen_addrs.clone())
        .collect::<Vec<_>>();

    for addrs in listen_addrs {
        assert_eq!(addrs.len(), 2);
        assert!(addrs.contains(&swarm2_mem_listen_addr));
        assert!(addrs.contains(&swarm2_tcp_listen_addr));
    }

    let reported_addrs = swarm_events
        .iter()
        .filter_map(|e| match e {
            SwarmEvent::NewExternalAddrOfPeer { peer_id, address } => {
                Some((*peer_id, address.clone()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();

    assert_eq!(reported_addrs.len(), 2, "To have two addresses of remote");
    assert!(reported_addrs.contains(&(swarm2_peer_id, swarm2_mem_listen_addr)));
    assert!(reported_addrs.contains(&(swarm2_peer_id, swarm2_tcp_listen_addr)));
}

#[tokio::test]
async fn hides_listen_addresses() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();

    let mut swarm1 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("a".to_string(), identity.public())
                .with_agent_version("b".to_string())
                .with_interval(Duration::from_secs(1))
                .with_cache_size(10),
        )
    });
    let mut swarm2 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("c".to_string(), identity.public())
                .with_agent_version("d".to_string())
                .with_hide_listen_addrs(true),
        )
    });

    let (_swarm2_mem_listen_addr, swarm2_tcp_listen_addr) =
        swarm2.listen().with_tcp_addr_external().await;
    let swarm2_peer_id = *swarm2.local_peer_id();
    swarm1.connect(&mut swarm2).await;

    tokio::spawn(swarm2.loop_on_next());

    let swarm_events = futures::stream::poll_fn(|cx| swarm1.poll_next_unpin(cx))
        .take(8)
        .collect::<Vec<_>>()
        .await;

    let infos = swarm_events
        .iter()
        .filter_map(|e| match e {
            SwarmEvent::Behaviour(identify::Event::Received { info, .. }) => Some(info.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();

    assert!(
        infos.len() > 1,
        "should exchange identify payload more than once"
    );

    let listen_addrs = infos
        .iter()
        .map(|i| i.listen_addrs.clone())
        .collect::<Vec<_>>();

    for addrs in listen_addrs {
        assert_eq!(addrs.len(), 1);
        assert!(addrs.contains(&swarm2_tcp_listen_addr));
    }

    let reported_addrs = swarm_events
        .iter()
        .filter_map(|e| match e {
            SwarmEvent::NewExternalAddrOfPeer { peer_id, address } => {
                Some((*peer_id, address.clone()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();

    assert_eq!(reported_addrs.len(), 1, "To have one TCP address of remote");
    assert!(reported_addrs.contains(&(swarm2_peer_id, swarm2_tcp_listen_addr)));
}

#[tokio::test]
async fn identify_push() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();

    let mut swarm1 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(identify::Config::new("a".to_string(), identity.public()))
    });
    let mut swarm2 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("a".to_string(), identity.public())
                .with_agent_version("b".to_string()),
        )
    });

    swarm1.listen().with_memory_addr_external().await;
    swarm2.connect(&mut swarm1).await;

    // First, let the periodic identify do its thing.
    let ([e1, e2], [e3, e4]) = libp2p_swarm_test::drive(&mut swarm1, &mut swarm2).await;

    {
        use identify::Event::{Received, Sent};

        // These can be received in any order, hence assert them here.
        assert!(matches!(e1, Received { .. } | Sent { .. }));
        assert!(matches!(e2, Received { .. } | Sent { .. }));
        assert!(matches!(e3, Received { .. } | Sent { .. }));
        assert!(matches!(e4, Received { .. } | Sent { .. }));
    }

    // Second, actively push.
    swarm2
        .behaviour_mut()
        .push(iter::once(*swarm1.local_peer_id()));

    let swarm1_received_info = match libp2p_swarm_test::drive(&mut swarm1, &mut swarm2).await {
        ([identify::Event::Received { info, .. }], [identify::Event::Pushed { .. }]) => info,
        other => panic!("Unexpected events: {other:?}"),
    };

    assert_eq!(
        swarm1_received_info.public_key.to_peer_id(),
        *swarm2.local_peer_id()
    );
    assert_eq!(swarm1_received_info.protocol_version, "a");
    assert_eq!(swarm1_received_info.agent_version, "b");
    assert!(!swarm1_received_info.protocols.is_empty());
    assert!(swarm1_received_info.listen_addrs.is_empty());
}

#[tokio::test]
async fn discover_peer_after_disconnect() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();

    let mut swarm1 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(identify::Config::new("a".to_string(), identity.public()))
    });
    let mut swarm2 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("a".to_string(), identity.public())
                .with_agent_version("b".to_string()),
        )
    });

    swarm1.listen().with_memory_addr_external().await;
    swarm2.connect(&mut swarm1).await;

    let swarm1_peer_id = *swarm1.local_peer_id();
    tokio::spawn(swarm1.loop_on_next());

    // Wait until we identified.
    swarm2
        .wait(|event| {
            matches!(
                event,
                SwarmEvent::Behaviour(identify::Event::Received { .. })
            )
            .then_some(())
        })
        .await;

    swarm2.disconnect_peer_id(swarm1_peer_id).unwrap();

    // Wait for connection to close.
    swarm2
        .wait(|event| matches!(event, SwarmEvent::ConnectionClosed { .. }).then_some(()))
        .await;

    // We should still be able to dial now!
    swarm2.dial(swarm1_peer_id).unwrap();

    let connected_peer = swarm2
        .wait(|event| match event {
            SwarmEvent::ConnectionEstablished { peer_id, .. } => Some(peer_id),
            _ => None,
        })
        .await;

    assert_eq!(connected_peer, swarm1_peer_id);
}

#[tokio::test]
async fn configured_interval_starts_after_first_identify() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();

    let identify_interval = Duration::from_secs(5);

    let mut swarm1 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("a".to_string(), identity.public())
                .with_interval(identify_interval),
        )
    });
    let mut swarm2 = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("a".to_string(), identity.public())
                .with_agent_version("b".to_string()),
        )
    });

    swarm1.listen().with_memory_addr_external().await;
    swarm2.connect(&mut swarm1).await;

    tokio::spawn(swarm2.loop_on_next());

    let start = Instant::now();

    // Wait until we identified.
    swarm1
        .wait(|event| {
            matches!(event, SwarmEvent::Behaviour(identify::Event::Sent { .. })).then_some(())
        })
        .await;

    let time_to_first_identify = Instant::now().duration_since(start);

    assert!(time_to_first_identify < identify_interval)
}

#[tokio::test]
async fn reject_mismatched_public_key() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();

    let mut honest_swarm = Swarm::new_ephemeral_tokio(|identity| {
        identify::Behaviour::new(
            identify::Config::new("a".to_string(), identity.public())
                .with_interval(Duration::from_secs(1)),
        )
    });
    let mut spoofing_swarm = Swarm::new_ephemeral_tokio(|_unused_identity| {
        let arbitrary_public_key = Keypair::generate_ed25519().public();
        identify::Behaviour::new(
            identify::Config::new("a".to_string(), arbitrary_public_key)
                .with_interval(Duration::from_secs(1)),
        )
    });

    honest_swarm.listen().with_memory_addr_external().await;
    spoofing_swarm.connect(&mut honest_swarm).await;

    spoofing_swarm
        .wait(|event| {
            matches!(event, SwarmEvent::Behaviour(identify::Event::Sent { .. })).then_some(())
        })
        .await;

    let honest_swarm_events = futures::stream::poll_fn(|cx| honest_swarm.poll_next_unpin(cx))
        .take(4)
        .collect::<Vec<_>>()
        .await;

    assert!(
        !honest_swarm_events
            .iter()
            .any(|e| matches!(e, SwarmEvent::Behaviour(identify::Event::Received { .. }))),
        "should emit no received events as received public key won't match remote peer",
    );
}
