use std::{
    io,
    net::{Ipv4Addr, TcpListener},
    time::Duration,
};

use p2p_vpn::{
    config::{Config, PUBLIC_IPFS_KADEMLIA_PROTOCOL},
    identity::NodeIdentity,
    runtime::{
        control_socket::{QueryError, query_status},
        forward::Forwarder,
        p2p::{HostConfig, build_node},
        packet_plane::PacketPlaneRuntime,
        runner::{
            OverlayMembership, ShutdownReason, run_config_until_with_packet_io,
            run_node_until_with_packet_io,
        },
        tun::{PacketIo, PacketRead, PacketWrite},
    },
};
use serde_json::json;
use tokio::{sync::oneshot, time};

struct IdlePacketIo;

impl PacketRead for IdlePacketIo {
    fn read_packet(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

impl PacketWrite for IdlePacketIo {
    fn write_packet(&mut self, _: &[u8]) -> io::Result<usize> {
        panic!("idle runtime wrote an unexpected VPN packet");
    }
}

#[tokio::test]
async fn idle_runtime_does_not_contact_an_explicit_public_directory_seed() {
    assert_idle_seed_is_silent(true).await;
}

#[tokio::test]
async fn explicit_bootstrap_without_discovery_or_reservation_demand_stays_silent() {
    assert_idle_seed_is_silent(false).await;
}

async fn assert_idle_seed_is_silent(kademlia: bool) {
    let seed_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    seed_listener.set_nonblocking(true).unwrap();
    let seed_port = seed_listener.local_addr().unwrap().port();
    let seed = NodeIdentity::generate_ed25519().unwrap();
    let local = NodeIdentity::generate_ed25519().unwrap();
    let config: Config = serde_json::from_value(json!({
        "network": {
            "name": "public-discovery-demand",
            "private_key": local.private_key,
            "listen_addresses": ["/ip4/127.0.0.1/tcp/0"],
            "bootstrap_peers": [{
                "id": seed.peer_id,
                "address": format!("/ip4/127.0.0.1/tcp/{seed_port}")
            }],
            "discovery": {
                "kademlia": kademlia,
                "kademlia_protocol": PUBLIC_IPFS_KADEMLIA_PROTOCOL,
                "kademlia_provider_advertisement": false,
                "mdns": false,
                "autonat": false,
                "dcutr": false
            },
            "relay": { "auto": { "max_reservations": 0 } }
        }
    }))
    .unwrap();
    let socket = std::env::temp_dir().join(format!("p2p-dht-idle-{}.sock", seed_port));
    let control_socket = socket.clone();
    let (stop, stopped) = oneshot::channel();
    let runner = async move {
        let io = PacketIo::new(IdlePacketIo, IdlePacketIo);
        let shutdown = async {
            let _ = stopped.await;
            ShutdownReason::ControlSocket
        };
        if !kademlia {
            return run_config_until_with_packet_io(
                config,
                io,
                None,
                Some(control_socket),
                None,
                shutdown,
            )
            .await;
        }
        let mtu = config.effective_packet_mtu();
        let mut node = build_node(&HostConfig {
            identity: config.identity().unwrap(),
            network_name: config.network.name.clone(),
            membership_tag: None,
            mtu,
            max_concurrent_control_streams: config.resources.control_stream_limit(),
            max_concurrent_packet_streams: config.resources.packet_stream_limit(),
            listen_addresses: config.listen_multiaddrs().unwrap(),
            external_addresses: Vec::new(),
            bootstrap_peers: Vec::new(),
            known_peers: Vec::new(),
            relay_reservations: Vec::new(),
            relay_server: false,
            relay_resources: config.network.relay.resources,
            resources: config.resources,
            discovery: config.network.discovery.clone(),
        })
        .unwrap();
        // Match the SDK's public startup handoff without adding Internet bootstrap addresses.
        node.bootstrap_peer_addresses = config.bootstrap_multiaddrs().unwrap();
        run_node_until_with_packet_io(
            node,
            Forwarder::from_config(&config).unwrap(),
            OverlayMembership::from_config(&config).unwrap(),
            Vec::new(),
            io,
            mtu,
            config.queue,
            config.resources,
            None,
            Some(control_socket),
            None,
            PacketPlaneRuntime::disabled(),
            None,
            Vec::new(),
            config.network.packet_plane.session_ttl(),
            config.network.packet_plane.replay_window_limit(),
            config.network.relay.auto,
            true,
            None, // Start without the LAN-first grace so it cannot mask idle discovery.
            shutdown,
        )
        .await
    };
    tokio::pin!(runner);
    let observe = async {
        let timeout = Duration::from_secs(3);
        let ready = async {
            loop {
                match query_status(&socket, timeout).await {
                    Ok(_) => break,
                    Err(QueryError::Io(error))
                        if matches!(
                            error.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => panic!("idle runtime status unavailable: {error:?}"),
                }
            }
        };
        time::timeout(timeout, ready)
            .await
            .expect("runtime startup");
        // Outlast the baseline's first maintenance (5 s) and redial (10 s) ticks.
        time::sleep(Duration::from_secs(11)).await;
        query_status(&socket, timeout)
            .await
            .expect("idle runtime status")
    };
    let status = tokio::select! {
        result = &mut runner => panic!("runtime exited before observation: {result:?}"),
        status = observe => status,
    };
    stop.send(()).unwrap();
    time::timeout(Duration::from_secs(3), &mut runner)
        .await
        .expect("runtime shutdown")
        .unwrap();

    for counter in [
        "auto_relay_discovery_queries",
        "auto_relay_infrastructure_dial_attempts",
        "kademlia_provider_lookups",
        "kad_primary_query_phases_admitted",
        "redial_attempts",
    ] {
        let value = status.iter().find_map(|line| {
            let (name, value) = line.split_once(' ')?;
            (name == counter).then_some(value)
        });
        assert_eq!(
            value,
            Some("0"),
            "unexpected idle discovery counter {counter}"
        );
    }
    assert_eq!(
        seed_listener
            .accept()
            .expect_err("idle runtime reached the seed")
            .kind(),
        io::ErrorKind::WouldBlock
    );
}
