use super::*;
use p2p_vpn::runtime::control_socket::{query_shutdown, query_status};
use std::{
    env, fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
};

const TEST: &str = "mixed_version::legacy_daemon_replies_to_first_packet_after_idle_fallback";
const LEGACY: &str = "P2P_VPN_LEGACY_PEER";
const PARENT_NETNS: &str = "P2P_VPN_MIXED_RECOVERY_PARENT_NETNS";

struct LegacyPeer {
    process: Child,
    dir: PathBuf,
}

impl Drop for LegacyPeer {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn legacy_peer(exe: &std::path::Path, config: &Config) -> LegacyPeer {
    let dir = env::temp_dir().join(format!("p2p-vpn-mixed-recovery-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::write(dir.join("legacy.json"), serde_json::to_vec(config).unwrap()).unwrap();
    let log = fs::File::create(dir.join("legacy.log")).unwrap();
    let process = Command::new(exe)
        .current_dir(&dir)
        .args([
            "up",
            "--config",
            "legacy.json",
            "--control-socket",
            "legacy.sock",
        ])
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    LegacyPeer { process, dir }
}

fn metric(lines: &[String], name: &str) -> u64 {
    lines
        .iter()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
        .unwrap_or_else(|| panic!("missing metric {name}"))
}

fn echo_request(from: Ipv4Addr, to: Ipv4Addr) -> [u8; 32] {
    fn checksum(bytes: &[u8]) -> [u8; 2] {
        let mut sum = bytes
            .chunks_exact(2)
            .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
            .sum::<u32>();
        while sum > 65535 {
            sum = (sum & 65535) + (sum >> 16);
        }
        (!(sum as u16)).to_be_bytes()
    }
    let mut packet = [0; 32];
    packet[..20].copy_from_slice(&[
        0x45, 0, 0, 32, 0, 0, 0, 0, 64, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    packet[12..16].copy_from_slice(&from.octets());
    packet[16..20].copy_from_slice(&to.octets());
    packet[20..].copy_from_slice(&[8, 0, 0, 0, 0xca, 0xfe, 0, 1, 0x50, 0x32, 0x50, 0x56]);
    let ip = checksum(&packet[..20]);
    let icmp = checksum(&packet[20..]);
    packet[10..12].copy_from_slice(&ip);
    packet[22..24].copy_from_slice(&icmp);
    packet
}

async fn scenario(exe: &std::path::Path) {
    let current_id = NodeIdentity::generate_ed25519().unwrap();
    let current_peer = PeerId::from_libp2p(current_id.peer_id.parse().unwrap());
    let (legacy_id, legacy_ip) = loop {
        let identity = NodeIdentity::generate_ed25519().unwrap();
        let ip = builtin_ipv4(PeerId::from_libp2p(identity.peer_id.parse().unwrap()));
        if ip != builtin_ipv4(current_peer) {
            break (identity, ip);
        }
    };
    let current_listen = free_address();
    let reverse_proxy = Proxy::new(Ipv4Addr::LOCALHOST, current_listen, Link::Down).await;
    let reverse = format!("/ip4/127.0.0.1/tcp/{}", reverse_proxy.address.port());
    let listen = free_address();
    let legacy_config = config(&legacy_id, &current_id, listen, vec![reverse.clone()]);
    let mut old = legacy_peer(exe, &legacy_config);
    let socket = old.dir.join("legacy.sock");
    let proxy = Proxy::new(Ipv4Addr::LOCALHOST, listen, Link::Down).await;
    let other_id = loop {
        let identity = NodeIdentity::generate_ed25519().unwrap();
        let ip = builtin_ipv4(PeerId::from_libp2p(identity.peer_id.parse().unwrap()));
        if ip != builtin_ipv4(current_peer) && ip != legacy_ip {
            break identity;
        }
    };
    let other_listen = free_address();
    let other_proxy = Proxy::new(Ipv4Addr::LOCALHOST, other_listen, Link::Down).await;
    let mut other = Node::start(config(&other_id, &current_id, other_listen, vec![reverse]));
    let mut local_config = config(
        &current_id,
        &legacy_id,
        current_listen,
        vec![format!("/ip4/127.0.0.1/tcp/{}", proxy.address.port())],
    );
    local_config.peers.extend(
        config(
            &current_id,
            &other_id,
            current_listen,
            vec![format!("/ip4/127.0.0.1/tcp/{}", other_proxy.address.port())],
        )
        .peers,
    );
    let mut new = Node::start(local_config);

    let recovery_before = tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            assert!(
                old.process.try_wait().unwrap().is_none(),
                "legacy daemon exited: {}",
                fs::read_to_string(old.dir.join("legacy.log")).unwrap()
            );
            let state = new.control.state().await.unwrap();
            if metric(&state, "app_member_recovery_rounds_idle") == 2
                && query_status(&socket, Duration::from_secs(1)).await.is_ok()
            {
                break metric(&state, "app_member_recovery_candidates_admitted");
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("new peer never exhausted recovery against the unavailable endpoints");
    assert_eq!(
        recovery_before, 2,
        "one known route to each member was attempted before waiting"
    );
    proxy.set(Link::Up);
    other_proxy.set(Link::Up);
    tokio::time::sleep(Duration::from_secs(12)).await;
    let idle = new.control.state().await.unwrap();
    assert_eq!(metric(&idle, "app_member_recovery_rounds_idle"), 2);
    assert_eq!(
        metric(&idle, "app_member_recovery_candidates_admitted"),
        recovery_before
    );
    assert_eq!(
        proxy.accepted.load(Ordering::Relaxed),
        0,
        "reopening the wire alone must not redial"
    );
    assert_eq!(other_proxy.accepted.load(Ordering::Relaxed), 0);

    let first = echo_request(new.ip, legacy_ip);
    let sent_at = Instant::now();
    new.input.send(Some(first.to_vec())).unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(30), new.output.recv())
        .await
        .expect("the first packet did not reach Linux on the legacy peer")
        .expect("TUN capture closed");
    assert_eq!(reply.len(), first.len());
    assert_eq!(reply[9], 1);
    assert_eq!(&reply[12..16], &legacy_ip.octets());
    assert_eq!(&reply[16..20], &new.ip.octets());
    assert_eq!(reply[20], 0, "legacy kernel must return an ICMP echo reply");
    assert_eq!(&reply[24..], &first[24..]);
    let first_echo_rtt = sent_at.elapsed();

    let after = new.control.state().await.unwrap();
    assert_eq!(metric(&after, "app_member_recovery_rounds_idle"), 1);
    assert_eq!(
        metric(&after, "app_member_recovery_candidates_admitted"),
        recovery_before + 1
    );
    let legacy = query_status(&socket, Duration::from_secs(3)).await.unwrap();
    assert!(
        legacy
            .iter()
            .all(|line| !line.starts_with("app_member_recovery_rounds_idle ")),
        "fixture requires a daemon from before bounded member recovery"
    );
    assert!(metric(&legacy, "outbound_direct_tcp_stream_fallback_packets") > 0);
    assert_eq!(other_proxy.accepted.load(Ordering::Relaxed), 0);
    let other_first_packet = packet(new.ip, other.ip, 1);
    new.input.send(Some(other_first_packet.clone())).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(30), other.output.recv())
            .await
            .unwrap()
            .unwrap(),
        other_first_packet
    );
    write_evidence(
        "mixed-version-idle-recovery",
        &serde_json::json!({
            "legacy_executable": exe,
            "waiting_without_redial_seconds": 12,
            "new_recovery_candidates_before": recovery_before,
            "new_recovery_candidates_after": recovery_before + 1,
            "first_echo_round_trip_seconds": first_echo_rtt.as_secs_f64(),
            "other_member_remained_idle_while_legacy_woke": true,
            "other_member_received_its_first_packet": true,
            "legacy_outbound_direct_tcp_payloads": metric(&legacy, "outbound_direct_tcp_stream_fallback_packets"),
        }),
    );
    for mut node in [new, other] {
        node.shutdown.take().unwrap().send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), node.daemon)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    query_shutdown(&socket, Duration::from_secs(3))
        .await
        .unwrap();
    proxy.set(Link::Stop);
    proxy.task.await.unwrap();
    other_proxy.set(Link::Stop);
    other_proxy.task.await.unwrap();
    reverse_proxy.set(Link::Stop);
    reverse_proxy.task.await.unwrap();
}

#[test]
#[ignore = "requires a published Linux CLI, network namespaces, and /dev/net/tun"]
fn legacy_daemon_replies_to_first_packet_after_idle_fallback() {
    let executable = fs::canonicalize(env::var_os(LEGACY).expect(LEGACY)).unwrap();
    let netns = fs::read_link("/proc/self/ns/net").unwrap();
    if let Some(parent) = env::var_os(PARENT_NETNS) {
        assert_ne!(netns, PathBuf::from(parent));
        assert!(
            Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap()
                .success()
        );
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(8 * 1024 * 1024)
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(scenario(&executable));
            })
            .unwrap()
            .join()
            .unwrap();
    } else {
        assert!(
            Command::new("unshare")
                .args(["--user", "--map-root-user", "--net", "--"])
                .arg(env::current_exe().unwrap())
                .args(["--ignored", "--exact", TEST, "--nocapture"])
                .env(PARENT_NETNS, netns)
                .env(LEGACY, executable)
                .status()
                .unwrap()
                .success()
        );
    }
}
