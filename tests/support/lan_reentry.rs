use super::*;

#[path = "mdns_namespace.rs"]
mod mdns_namespace;
use mdns_namespace::{ip, namespace};

#[test]
#[ignore = "isolated Linux links and two SDK runtimes; no Internet or host TUN"]
fn first_packet_after_lan_selection_changes_during_search() {
    if !namespace(
        "lan_reentry::first_packet_after_lan_selection_changes_during_search",
        "60",
    ) {
        return;
    }
    ip(&["link", "set", "lo", "up"]);
    for (interface, peer, address) in [
        ("old-lan", "old-peer", "192.0.2.1/24"),
        ("new-lan", "new-peer", "198.51.100.1/24"),
    ] {
        ip(&[
            "link", "add", interface, "type", "veth", "peer", "name", peer,
        ]);
        ip(&["addr", "add", address, "dev", interface]);
        ip(&["link", "set", peer, "up"]);
        ip(&["link", "set", interface, "up"]);
    }
    ip(&["addr", "add", "198.51.100.2/24", "dev", "new-lan"]);
    ip(&["route", "add", "224.0.0.251/32", "dev", "old-lan"]);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let alice = NodeIdentity::generate_ed25519().unwrap();
            let bob = NodeIdentity::generate_ed25519().unwrap();
            let start = |local, remote, listener: &str| {
                let mut config = config(local, remote, listener.parse().unwrap(), vec![]);
                config.network.discovery.mdns = true;
                Node::start(config)
            };
            let mut a = start(&alice, &bob, "198.51.100.1:0");
            let mut b = start(&bob, &alice, "198.51.100.2:0");
            for node in [&a, &b] {
                assert!(
                    node.control
                        .status()
                        .await
                        .unwrap()
                        .contains(&"connected_overlay_peers 0".into())
                );
            }
            // Neither node advertises a listener on the old LAN. Let the first query expire.
            tokio::time::sleep(Duration::from_secs(17)).await;
            for node in [&a, &b] {
                let status = node.control.status().await.unwrap();
                assert!(status.contains(&"connected_overlay_peers 0".into()));
                assert!(status.contains(&"app_member_recovery_rounds_searching 1".into()));
            }
            ip(&["route", "replace", "224.0.0.251/32", "dev", "new-lan"]);
            let first = packet(a.ip, b.ip, 1);
            a.input.send(Some(first.clone())).unwrap();
            let delivered = tokio::time::timeout(Duration::from_secs(20), b.output.recv()).await;
            if delivered.as_ref().ok().and_then(Option::as_ref) != Some(&first) {
                for (role, node) in [("sender", &a), ("receiver", &b)] {
                    let status = node.control.status().await.unwrap();
                    for line in status.iter().filter(|line| {
                        [
                            "tun_",
                            "queue_",
                            "outbound_",
                            "inbound_",
                            "connected_overlay_peers ",
                        ]
                        .iter()
                        .any(|prefix| line.starts_with(prefix))
                    }) {
                        eprintln!("{role} {line}");
                    }
                    eprintln!("{role} paths: {:?}", node.control.paths().await.unwrap());
                }
            }
            assert_eq!(
                delivered.expect("first packet did not arrive on the new LAN"),
                Some(first)
            );
            for node in [&mut a, &mut b] {
                node.shutdown.take().unwrap().send(()).unwrap();
            }
            for node in [a, b] {
                node.daemon.await.unwrap().unwrap();
            }
        });
}
