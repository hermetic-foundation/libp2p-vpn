use p2p_vpn::{
    PathKind,
    transport::{Multiaddr, stream_path_kind},
};

#[test]
fn transport_addresses_report_the_stream_path_kind() {
    for (address, expected) in [
        ("/ip4/127.0.0.1/tcp/4001", PathKind::DirectTcpStream),
        (
            "/ip4/127.0.0.1/udp/4001/quic-v1",
            PathKind::DirectQuicStream,
        ),
        (
            "/ip4/127.0.0.1/udp/4001/webrtc-direct",
            PathKind::DirectWebRtcStream,
        ),
        (
            "/ip4/127.0.0.1/udp/4001/quic-v1/p2p-circuit",
            PathKind::CircuitRelay,
        ),
    ] {
        let address: Multiaddr = address.parse().unwrap();
        assert_eq!(stream_path_kind(&address), expected, "{address}");
    }
}
