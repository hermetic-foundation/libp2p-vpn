use super::*;

#[test]
fn idle_queue_keeps_stale_entries_until_access_and_only_delivers_fresh() {
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(scenario());
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn scenario() {
    let a_id = NodeIdentity::generate_ed25519().unwrap();
    let b_id = NodeIdentity::generate_ed25519().unwrap();
    let a_address = free_address();
    let mut a_config = config(&a_id, &b_id, a_address, Vec::new());
    a_config.queue.max_packet_age_millis = 1_500;
    let a = Node::start(a_config);
    let b_ip = builtin_ipv4(PeerId::from_libp2p(b_id.public_key().unwrap().to_peer_id()));

    let _ = a.control.status().await.unwrap();
    for sequence in 1..=2 {
        a.input.send(Some(packet(a.ip, b_ip, sequence))).unwrap();
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if a.control
                .status()
                .await
                .unwrap()
                .iter()
                .any(|l| l == "queue_queued_packets 2")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("two packets were queued while the remote was unreachable");

    tokio::time::sleep(Duration::from_millis(3_200)).await;
    let idle = a.control.status().await.unwrap();
    assert!(
        idle.iter().any(|l| l == "queue_queued_packets 2"),
        "{idle:?}"
    );
    assert!(idle.iter().any(|l| l == "queue_expired_packets 0"));

    let mut b = Node::start(config(
        &b_id,
        &a_id,
        free_address(),
        vec![format!("/ip4/{}/tcp/{}", a_address.ip(), a_address.port())],
    ));
    let _ = b.control.status().await.unwrap();
    b.input.send(Some(packet(b.ip, a.ip, 1))).unwrap();
    let fresh = packet(a.ip, b.ip, 3);
    a.input.send(Some(fresh.clone())).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), b.output.recv())
            .await
            .expect("fresh packet delivered")
            .expect("remote tunnel stayed open"),
        fresh,
    );
    let sent = a.control.status().await.unwrap();
    assert!(
        sent.iter().any(|l| l == "queue_expired_packets 2"),
        "{sent:?}"
    );
    assert!(
        sent.iter()
            .any(|l| l == "outbound_drop_queue_expired_packets 2")
    );
    assert!(sent.iter().any(|l| l == "queue_queued_packets 0"));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), b.output.recv())
            .await
            .is_err()
    );

    for node in [a, b].iter_mut() {
        node.shutdown.take().unwrap().send(()).unwrap();
        (&mut node.daemon).await.unwrap().unwrap();
    }
}
