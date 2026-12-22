use std::{
    env, fs, io,
    net::{Ipv4Addr, TcpListener},
    os::unix::net::UnixDatagram,
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use p2p_vpn::{
    config::{BootstrapPeerConfig, Config, DiscoveryConfig},
    identity::NodeIdentity,
    membership::checkpoint::{
        CheckpointMember, CooperativeMembershipState, NetworkAnchor, NetworkCapability,
        RetainedCheckpointState, SnapshotPolicy,
    },
    membership::{
        MembershipRecordIssueOptions, MembershipRecordSubject, MembershipRole,
        issue_membership_record_for_subject_at,
    },
    pairing::{
        PairingConfigOptions, PairingOffer, PairingRequest, PairingRequestOptions, PairingResponse,
        PairingResponseOptions, build_pairing_request_at, build_pairing_response_at,
        export_pairing_offer, import_pairing_response_config_at,
    },
    private_fs::create_private_file,
    route::builtin_ipv4,
    runtime::{
        control_socket::{query_shutdown, query_status},
        runner::{ShutdownReason, run_config_until_with_packet_io},
        tun::{PacketIo, PacketRead, PacketWrite},
    },
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;

const RPC: Duration = Duration::from_secs(1);

fn load<T: DeserializeOwned>(name: &str) -> T {
    serde_json::from_slice(&fs::read(name).unwrap()).unwrap()
}

fn save(name: &str, value: &impl Serialize) {
    serde_json::to_writer(create_private_file(Path::new(name)).unwrap(), value).unwrap();
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn identity(name: &str) -> NodeIdentity {
    let (peer, key): (String, String) = load(name);
    let identity = NodeIdentity::from_private_key(&key).unwrap();
    assert_eq!(identity.peer_id, peer);
    identity
}

fn ip(identity: &NodeIdentity) -> Ipv4Addr {
    builtin_ipv4(identity.peer_id.parse().unwrap())
}

fn configure(local: &NodeIdentity, listen: &str) -> Config {
    let mut config: Config = serde_json::from_value(json!({
        "network": {
            "name": "standalone-native-acceptance",
            "private_key": local.private_key,
            "listen_addresses": [listen],
        }
    }))
    .unwrap();
    isolate(&mut config);
    config
}

fn isolate(config: &mut Config) {
    config.network.discovery = DiscoveryConfig {
        mdns: false,
        kademlia: false,
        kademlia_provider_advertisement: false,
        dcutr: false,
        autonat: false,
        ..DiscoveryConfig::default()
    };
    config.network.bootstrap_peers.clear();
    config.network.relay.auto.max_reservations = 0;
    config.network.packet_plane.listen.clear();
    config.network.packet_plane.quic_listen.clear();
}

fn capability() -> NetworkCapability {
    NetworkCapability::from_secret(NetworkAnchor::new([1; 32]).unwrap(), Some(&[2; 32])).unwrap()
}

fn pairing_request(identity: NodeIdentity) -> PairingRequestOptions {
    PairingRequestOptions {
        identity,
        requested_vpn_ip: None,
        requested_routes: vec![],
    }
}

fn artifacts(command: &str, args: &[String]) {
    match command {
        "init" => {
            let local = NodeIdentity::generate_ed25519().unwrap();
            save(&args[0], &(&local.peer_id, &local.private_key));
            let state = CooperativeMembershipState::bootstrap_at(
                capability(),
                local.peer_id.clone(),
                vec![CheckpointMember::new(&local).unwrap()],
                SnapshotPolicy::default(),
                now(),
            )
            .unwrap();
            save(&args[1], &state.retained());
        }
        "restore" => {
            let local = identity(&args[0]);
            let bytes = fs::read(&args[1]).unwrap();
            let retained = RetainedCheckpointState::decode(&bytes, &capability()).unwrap();
            let restored =
                CooperativeMembershipState::restore(capability(), local.peer_id.clone(), retained)
                    .unwrap();
            assert!(restored.snapshot().payload.member(&local.peer_id).is_some());
            assert_eq!(serde_json::to_vec(&restored.retained()).unwrap(), bytes);
        }
        "offer" => {
            let config: Config = load("offer-source.json");
            save(
                "offer.json",
                &export_pairing_offer(&config, Default::default()).unwrap(),
            );
        }
        "request" => {
            let offer: PairingOffer = load("offer.json");
            let request =
                build_pairing_request_at(&offer, pairing_request(identity("joiner.id")), now())
                    .unwrap();
            save("request.json", &request);
        }
        "approve" => {
            let mut config: Config = load("offer-source.json");
            let offer: PairingOffer = load("offer.json");
            let request: PairingRequest = load("request.json");
            request.verify_for_offer_at(&offer, now()).unwrap();
            let inviter = identity("inviter.id");
            let joiner = MembershipRecordSubject {
                peer_id: request.payload.joiner_peer,
                public_key: request.payload.joiner_public_key,
            };
            let issued = now();
            config.network.member_records = [
                MembershipRecordSubject::from_identity(&inviter).unwrap(),
                joiner.clone(),
            ]
            .into_iter()
            .map(|member| {
                issue_membership_record_for_subject_at(
                    &inviter,
                    MembershipRecordIssueOptions {
                        network_name: config.network.name.clone(),
                        member,
                        membership_epoch: 1,
                        sequence: 1,
                        revoked: false,
                        roles: vec![MembershipRole::OverlayMember],
                        route_grants: vec![],
                        expires_at_unix_seconds: Some(issued + 120),
                    },
                    issued,
                )
                .unwrap()
            })
            .collect();
            let response = build_pairing_response_at(
                &config,
                &offer,
                PairingResponseOptions {
                    joiner_peer: joiner.peer_id.clone(),
                    assigned_vpn_ip: None,
                    membership_key: None,
                    member_records: config.network.member_records.clone(),
                    expires_in_seconds: 120,
                },
                issued,
            )
            .unwrap();
            save("response.json", &response);
            save("inviter.json", &config);
        }
        "import" => {
            let local = identity("joiner.id");
            let offer: PairingOffer = load("offer.json");
            let response: PairingResponse = load("response.json");
            let mut config = import_pairing_response_config_at(
                &offer,
                &response,
                PairingConfigOptions {
                    identity: local.clone(),
                    interface_name: "unused".into(),
                    mtu: 1280,
                    local_routes: vec![],
                    peer_name: None,
                },
                now(),
            )
            .unwrap();
            assert_eq!(config.local_peer().unwrap(), local.peer_id);
            assert_eq!(config.peers[0].id, identity("inviter.id").peer_id);
            assert!(config.network.member_records.iter().any(|record| {
                record.payload.member_peer == local.peer_id
                    && record.payload.roles == [MembershipRole::OverlayMember]
            }));
            isolate(&mut config);
            config.network.listen_addresses.clear();
            config.network.relay.reservations.clear();
            if args[0] == "relay" {
                config.peers[0]
                    .addresses
                    .retain(|a| a.contains("/p2p-circuit"));
            }
            assert_eq!(config.peers[0].addresses.len(), 1);
            if args[0] == "relay" {
                // The baseline skips circuit addresses in its ordinary startup peer dials.
                config.network.bootstrap_peers.push(BootstrapPeerConfig {
                    id: config.peers[0].id.clone(),
                    address: config.peers[0].addresses[0].clone(),
                });
            }
            save("joiner.json", &config);
        }
        _ => panic!("unknown artifact operation {command}"),
    }
}

struct Incoming(UnixDatagram, PathBuf);

impl PacketRead for Incoming {
    fn read_packet(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buffer)
    }

    fn cancellation(&self) -> Option<Box<dyn FnOnce() + Send>> {
        let path = self.1.clone();
        Some(Box::new(move || {
            let _ = UnixDatagram::unbound().and_then(|socket| socket.send_to(&[], path));
        }))
    }
}

struct Outgoing(UnixDatagram, PathBuf);

impl PacketWrite for Outgoing {
    fn write_packet(&mut self, packet: &[u8]) -> io::Result<usize> {
        self.0.send_to(packet, &self.1)
    }
}

async fn run_peer(name: &str) {
    let config = load(&format!("{name}.json"));
    let input = PathBuf::from(format!("{name}.in"));
    let packet_io = PacketIo::new(
        Incoming(UnixDatagram::bind(&input).unwrap(), input),
        Outgoing(
            UnixDatagram::unbound().unwrap(),
            format!("{name}.out").into(),
        ),
    );
    run_config_until_with_packet_io(
        config,
        packet_io,
        None,
        Some(PathBuf::from(format!("{name}.ctl"))),
        None,
        std::future::pending::<ShutdownReason>(),
    )
    .await
    .unwrap();
}

struct Peer {
    child: Child,
    control: PathBuf,
    packets: UnixDatagram,
    input: PathBuf,
}

impl Peer {
    fn start(executable: &Path, name: &str) -> Self {
        let socket = UnixDatagram::bind(format!("{name}.out")).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        Self {
            child: Command::new(executable)
                .args(["peer", name])
                .spawn()
                .unwrap(),
            control: format!("{name}.ctl").into(),
            packets: socket,
            input: format!("{name}.in").into(),
        }
    }

    async fn counter(&mut self, metric: &str, minimum: u64) {
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                assert!(
                    self.child.try_wait().unwrap().is_none(),
                    "peer exited: {:?}",
                    self.control
                );
                if let Ok(lines) = query_status(&self.control, RPC).await
                    && lines.iter().any(|line| {
                        line.split_once(' ').is_some_and(|(key, value)| {
                            key == metric && value.parse::<u64>().is_ok_and(|n| n >= minimum)
                        })
                    })
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{:?} did not report {metric} >= {minimum}", self.control));
    }

    async fn stop(&mut self) {
        query_shutdown(&self.control, RPC).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    assert!(status.success());
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("peer should shut down cleanly");
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn packet(src: Ipv4Addr, dst: Ipv4Addr) -> [u8; 32] {
    let mut packet = [0; 32];
    packet[..12].copy_from_slice(&[0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0]);
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    packet[20..].copy_from_slice(&[0xa4, 0x11, 0xa4, 0x12, 0, 12, 0, 0, b'v', b'p', b'n', b'!']);
    let sum = packet[..20].chunks_exact(2).fold(0_u32, |sum, word| {
        sum + u32::from(u16::from_be_bytes([word[0], word[1]]))
    });
    let sum = (sum & 0xffff) + (sum >> 16);
    let checksum = !u16::try_from((sum & 0xffff) + (sum >> 16)).unwrap();
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet
}

fn transfer(src: &Peer, dst: &Peer, expected: &[u8]) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut received = [0; 1280];
    loop {
        src.packets.send_to(expected, &src.input).unwrap();
        match dst.packets.recv(&mut received) {
            Ok(len) => {
                assert_eq!(&received[..len], expected);
                return;
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "packet delivery timed out"
                );
            }
            Err(err) => panic!("packet capture failed: {err}"),
        }
    }
}

fn invoke(exe: &Path, args: &[&str]) {
    assert!(
        Command::new(exe).args(args).status().unwrap().success(),
        "{args:?}"
    );
}

async fn exercise(inviter_exe: &Path, joiner_exe: &Path, route: &str) {
    for (writer, reader, name) in [
        (inviter_exe, joiner_exe, "inviter"),
        (joiner_exe, inviter_exe, "joiner"),
    ] {
        let id = format!("{name}.id");
        let checkpoint = format!("{name}.checkpoint");
        loop {
            invoke(writer, &["init", &id, &checkpoint]);
            invoke(reader, &["restore", &id, &checkpoint]);
            if name == "inviter" || ip(&identity(&id)) != ip(&identity("inviter.id")) {
                break;
            }
            fs::remove_file(&id).unwrap();
            fs::remove_file(&checkpoint).unwrap();
        }
    }
    let alice = identity("inviter.id");
    let bob = identity("joiner.id");
    let listeners = [(); 2].map(|()| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let [alice_addr, relay_addr] = listeners.each_ref().map(|listener| {
        format!(
            "/ip4/127.0.0.1/tcp/{}",
            listener.local_addr().unwrap().port()
        )
    });
    // Keep the sockets reserved while creating artifacts; the SDK binds on startup.
    let mut config = configure(&alice, &alice_addr);
    if route == "relay" {
        let bridge = NodeIdentity::generate_ed25519().unwrap();
        let mut relay = configure(&bridge, &relay_addr);
        relay.network.relay.server = true;
        save("bridge.json", &relay);
        config.network.relay.reservations =
            vec![format!("{relay_addr}/p2p/{}/p2p-circuit", bridge.peer_id)];
    }
    save("offer-source.json", &config);
    invoke(inviter_exe, &["offer"]);
    if route == "live" {
        save("inviter.json", &config);
    } else {
        invoke(joiner_exe, &["request"]);
        invoke(inviter_exe, &["approve"]);
        invoke(joiner_exe, &["import", route]);
    }
    drop(listeners);

    let mut bridge = (route == "relay").then(|| Peer::start(inviter_exe, "bridge"));
    if let Some(bridge) = &mut bridge {
        bridge
            .counter("outbound_direct_tcp_stream_fallback_packets", 0)
            .await;
    }
    let mut inviter = Peer::start(inviter_exe, "inviter");
    let metric = if route == "relay" {
        inviter.counter("relay_reservations_accepted", 1).await;
        "outbound_relay_stream_fallback_packets"
    } else {
        inviter
            .counter("outbound_direct_tcp_stream_fallback_packets", 0)
            .await;
        "outbound_direct_tcp_stream_fallback_packets"
    };
    // Only the extracted SDK offers the live client. The baseline still runs
    // the same file exchange, packet I/O and persistence checks.
    #[cfg(feature = "live-offer")]
    if route == "live" {
        use p2p_vpn::runtime::pairing_accept::{PairingAcceptOptions, accept_pairing_offer};
        let accepted = accept_pairing_offer(
            &load("offer.json"),
            PairingAcceptOptions {
                request: pairing_request(bob.clone()),
                requested_hostname: None,
                mtu: 1280,
                timeout: Duration::from_secs(15),
            },
            |_| {},
        )
        .await
        .unwrap();
        save("response.json", &accepted.response);
        invoke(joiner_exe, &["import", route]);
    }
    let mut joiner = Peer::start(joiner_exe, "joiner");
    joiner
        .counter("outbound_direct_tcp_stream_fallback_packets", 0)
        .await;
    transfer(&joiner, &inviter, &packet(ip(&bob), ip(&alice)));
    transfer(&inviter, &joiner, &packet(ip(&alice), ip(&bob)));
    for peer in [&mut joiner, &mut inviter] {
        peer.counter(metric, 1).await;
        peer.stop().await;
    }
    if let Some(bridge) = &mut bridge {
        bridge.stop().await;
    }
    println!(
        "PASS: {route} bidirectional payload, signed pairing, stored identities and checkpoints"
    );
}

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    match args[0].as_str() {
        "peer" | "exercise" => {
            std::thread::Builder::new()
                .stack_size(16 * 1024 * 1024)
                .spawn(move || {
                    tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .thread_stack_size(8 * 1024 * 1024)
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(async {
                            if args[0] == "peer" {
                                run_peer(&args[1]).await;
                            } else {
                                exercise(Path::new(&args[1]), Path::new(&args[2]), &args[3]).await;
                            }
                        });
                })
                .unwrap()
                .join()
                .unwrap();
        }
        command => artifacts(command, &args[1..]),
    }
}
