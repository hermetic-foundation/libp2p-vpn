use super::*;
use futures::StreamExt;
use libp2p::{
    Multiaddr, PeerId as Remote, StreamProtocol, Swarm, SwarmBuilder, identify, kad,
    kad::store::RecordStore,
    noise,
    swarm::{ConnectionId, NetworkBehaviour, SwarmEvent},
    tcp, yamux,
};
use p2p_vpn::{
    config::PUBLIC_IPFS_KADEMLIA_PROTOCOL,
    runtime::{
        forward::Forwarder,
        packet_plane::PacketPlaneRuntime,
        runner::OverlayMembership,
        test_fixtures::{
            HostConfig, build_node, kademlia_rendezvous_key, run_node_until_with_packet_io,
        },
    },
};
use std::{env, fs, path::PathBuf, process::Command};

#[derive(NetworkBehaviour)]
struct DirectoryProtocols {
    kad: kad::Behaviour<kad::store::MemoryStore>,
    identify: identify::Behaviour,
}
type Directory = Swarm<DirectoryProtocols>;
const IP: &str = "11.252.0.1";

// The isolated namespace has no default physical link. Keep normal iterative
// contact selection, but let its directory connections use local TCP sockets.
struct NamespacePolicy;
impl kad::OutboundDiscoveryPolicy for NamespacePolicy {
    fn start_dial(&self, _: ConnectionId) -> bool {
        true
    }
    fn finish_dial(&self, _: ConnectionId) {}
    fn allows_connection(&self, _: Remote, _: ConnectionId) -> bool {
        true
    }
    fn prefer_connected_contact(&self) -> bool {
        true
    }
}

fn directory() -> Directory {
    SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|key| {
            let id = key.public().to_peer_id();
            let mut config = kad::Config::new(StreamProtocol::new(PUBLIC_IPFS_KADEMLIA_PROTOCOL));
            config
                .set_periodic_bootstrap_interval(None)
                .set_automatic_bootstrap_throttle(None);
            let mut kad = kad::Behaviour::with_config(id, kad::store::MemoryStore::new(id), config);
            kad.set_mode(Some(kad::Mode::Server));
            DirectoryProtocols {
                kad,
                identify: identify::Behaviour::new(identify::Config::new(
                    "directory".into(),
                    key.public(),
                )),
            }
        })
        .unwrap()
        .build()
}

async fn listen(node: &mut Directory) -> Multiaddr {
    node.listen_on(format!("/ip4/{IP}/tcp/0").parse().unwrap())
        .unwrap();
    loop {
        if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
            return address;
        }
    }
}

async fn scenario(stale: bool) {
    let local = NodeIdentity::generate_ed25519().unwrap();
    let key = kademlia_rendezvous_key("windows-recovery-test", None);
    let target = kad::KBucketKey::new(key.clone());
    // Make the standby the next iterative contact, independent of random peer IDs.
    let (remote, member, mut standby) = loop {
        let remote = NodeIdentity::generate_ed25519().unwrap();
        let member: Remote = remote.peer_id.parse().unwrap();
        let standby = directory();
        if target.distance(&kad::KBucketKey::from(*standby.local_peer_id()))
            < target.distance(&kad::KBucketKey::from(member))
        {
            break (remote, member, standby);
        }
    };
    let standby_address = listen(&mut standby).await;
    let mut primary = directory();
    let primary_address = listen(&mut primary).await;
    primary
        .behaviour_mut()
        .kad
        .add_address(standby.local_peer_id(), standby_address);

    let receiver_address = std::net::TcpListener::bind((IP, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let live: Multiaddr = format!("/ip4/{IP}/tcp/{}", receiver_address.port())
        .parse()
        .unwrap();
    let mut receiver = Node::start(config(&remote, &local, receiver_address, vec![]));
    receiver.control.status().await.unwrap();
    let first = if stale {
        format!("/ip4/{IP}/tcp/1").parse().unwrap()
    } else {
        live.clone()
    };
    for (node, hint) in [(&mut primary, first), (&mut standby, live)] {
        node.behaviour_mut()
            .kad
            .store_mut()
            .add_provider(kad::ProviderRecord::new(
                key.clone(),
                member,
                vec![hint.with_p2p(member).unwrap()],
            ))
            .unwrap();
    }

    let mut cfg = config(&local, &remote, free_address(), vec![]);
    cfg.network.discovery.kademlia = true;
    cfg.network.discovery.kademlia_protocol = PUBLIC_IPFS_KADEMLIA_PROTOCOL.to_owned();
    let mtu = cfg.effective_packet_mtu();
    let mut node = build_node(&HostConfig {
        identity: local.clone(),
        network_name: cfg.network.name.clone(),
        mtu,
        membership_tag: None,
        max_concurrent_control_streams: cfg.resources.control_stream_limit(),
        max_concurrent_packet_streams: cfg.resources.packet_stream_limit(),
        listen_addresses: cfg.listen_multiaddrs().unwrap(),
        external_addresses: vec![],
        bootstrap_peers: vec![],
        known_peers: vec![],
        relay_reservations: vec![],
        relay_server: false,
        relay_resources: cfg.network.relay.resources,
        resources: cfg.resources,
        discovery: cfg.network.discovery.clone(),
    })
    .unwrap();
    let kad = &mut node.swarm.behaviour_mut().kad;
    let builtins: Vec<_> = kad
        .kbuckets()
        .flat_map(|bucket| {
            bucket
                .iter()
                .map(|entry| *entry.node.key.preimage())
                .collect::<Vec<_>>()
        })
        .collect();
    for seed in builtins {
        kad.remove_peer(&seed);
    }
    node.swarm
        .behaviour_mut()
        .kad
        .set_outbound_discovery_policy(Arc::new(NamespacePolicy));
    node.swarm
        .behaviour_mut()
        .kad
        .add_protected_address(primary.local_peer_id(), primary_address);
    let (input, packets) = mpsc::channel();
    let (writer, _output) = async_mpsc::unbounded_channel();
    let (stop, stopped) = oneshot::channel();
    let runner = tokio::spawn(run_node_until_with_packet_io(
        node,
        Forwarder::from_config(&cfg).unwrap(),
        OverlayMembership::from_config(&cfg).unwrap(),
        vec![],
        PacketIo::new(
            Reader {
                packets,
                cancel: input.clone(),
            },
            Writer(writer),
        ),
        mtu,
        cfg.queue,
        cfg.resources,
        None,
        None,
        None,
        PacketPlaneRuntime::disabled(),
        None,
        vec![],
        cfg.network.packet_plane.session_ttl(),
        cfg.network.packet_plane.replay_window_limit(),
        cfg.network.relay.auto,
        true,
        None,
        async {
            stopped.await.unwrap();
            ShutdownReason::ControlSocket
        },
    ));
    let payload = packet(builtin_ipv4(cfg.local_peer_id().unwrap()), receiver.ip, 1);
    input.send(Some(payload.clone())).unwrap();
    let mut standby_dials = 0;
    let mut primary_replies = 0;
    let mut standby_replies = 0;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            tokio::select! {
                event = standby.select_next_some() => {
                    match event {
                        SwarmEvent::IncomingConnection { .. } => standby_dials += 1,
                        SwarmEvent::Behaviour(DirectoryProtocolsEvent::Kad(kad::Event::InboundRequest {
                            request: kad::InboundRequest::GetProvider { num_provider_peers: 1, .. }
                        })) => standby_replies += 1,
                        _ => (),
                    }
                }
                event = primary.select_next_some() => {
                    if matches!(event, SwarmEvent::Behaviour(DirectoryProtocolsEvent::Kad(kad::Event::InboundRequest {
                        request: kad::InboundRequest::GetProvider { num_provider_peers: 1, .. }
                    }))) { primary_replies += 1; }
                }
                packet = receiver.output.recv() => {
                    assert_eq!(packet.as_ref(), Some(&payload));
                    break;
                }
            }
        }
    }).await.expect("the single queued packet must arrive");
    // Observe late dials through the entire eight-second lookup slot.
    let settled = tokio::time::sleep(Duration::from_secs(8));
    tokio::pin!(settled);
    loop {
        tokio::select! {
            event = standby.select_next_some() => {
                if matches!(event, SwarmEvent::IncomingConnection { .. }) { standby_dials += 1; }
            }
            _ = primary.select_next_some() => (),
            _ = &mut settled => break,
        }
    }
    stop.send(()).unwrap();
    runner.await.unwrap().unwrap();
    receiver.shutdown.take().unwrap().send(()).unwrap();
    receiver.daemon.await.unwrap().unwrap();
    assert_eq!(primary_replies, 1, "the primary served the target referral");
    assert_eq!(
        standby_replies,
        usize::from(stale),
        "standby provider replies before delivery"
    );
    assert_eq!(
        standby_dials,
        usize::from(stale),
        "outbound TCP dials to the standby directory"
    );
}

#[test]
#[ignore = "requires Linux user/network namespaces and iproute2"]
fn first_packet_uses_standby_only_for_stale_referral() {
    const PARENT: &str = "P2P_VPN_PROVIDER_PARENT_NETNS";
    let netns = fs::read_link("/proc/self/ns/net").unwrap();
    if let Some(parent) = env::var_os(PARENT) {
        assert_ne!(netns, PathBuf::from(parent));
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["address", "add", "11.252.0.1/32", "dev", "lo"],
        ] {
            assert!(Command::new("ip").args(args).status().unwrap().success());
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            scenario(true).await;
            scenario(false).await;
        });
    } else {
        assert!(
            Command::new("unshare")
                .args(["--user", "--map-root-user", "--net", "--"])
                .arg(env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "public_provider_lookup::first_packet_uses_standby_only_for_stale_referral",
                    "--nocapture"
                ])
                .env(PARENT, netns)
                .status()
                .unwrap()
                .success()
        );
    }
}
