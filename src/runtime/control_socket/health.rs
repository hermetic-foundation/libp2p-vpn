/// State reported by the daemon. A missing or unreadable counter is not a zero.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RuntimeHealth {
    pub daemon_running: bool,
    pub configured_peers: Option<usize>,
    pub validated_peers: Option<usize>,
    pub peers_with_supported_path: Option<usize>,
    pub packet_plane_listeners: Option<usize>,
    pub packet_plane_sessions: Option<usize>,
    pub packet_plane_quic_listeners: Option<usize>,
    pub packet_plane_quic_sessions: Option<usize>,
    pub observed_packet_plane_udp_endpoint_candidates: Option<usize>,
    pub observed_packet_plane_quic_endpoint_candidates: Option<usize>,
    pub relay_infrastructure_peers: Option<usize>,
    pub auto_relay_current_candidates: Option<usize>,
    pub auto_relay_active_reservations: Option<usize>,
}

impl RuntimeHealth {
    // Keep the existing state transport so older daemons and embedders agree.
    pub(super) fn from_state(lines: &[String]) -> Self {
        let mut snapshot = Self::default();
        for line in lines {
            if line == "daemon state: running" {
                snapshot.daemon_running = true;
                continue;
            }
            let Some((key, value)) = line.rsplit_once(' ') else {
                continue;
            };
            let Ok(value) = value.parse() else { continue };
            match key {
                "configured peers:" => snapshot.configured_peers = Some(value),
                "validated peers:" => snapshot.validated_peers = Some(value),
                "peers_with_supported_path" => snapshot.peers_with_supported_path = Some(value),
                "packet_plane_listeners" => snapshot.packet_plane_listeners = Some(value),
                "packet_plane_sessions" => snapshot.packet_plane_sessions = Some(value),
                "packet_plane_quic_listeners" => snapshot.packet_plane_quic_listeners = Some(value),
                "packet_plane_quic_sessions" => snapshot.packet_plane_quic_sessions = Some(value),
                "observed_packet_plane_udp_endpoint_candidates" => {
                    snapshot.observed_packet_plane_udp_endpoint_candidates = Some(value)
                }
                "observed_packet_plane_quic_endpoint_candidates" => {
                    snapshot.observed_packet_plane_quic_endpoint_candidates = Some(value)
                }
                "relay_infrastructure_peers" => snapshot.relay_infrastructure_peers = Some(value),
                "auto_relay_current_candidates" => {
                    snapshot.auto_relay_current_candidates = Some(value)
                }
                "auto_relay_active_reservations" => {
                    snapshot.auto_relay_active_reservations = Some(value)
                }
                _ => {}
            }
        }
        snapshot
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_health_snapshot_parses_state_lines() {
        let lines = vec![
            "daemon state: running".to_owned(),
            "configured peers: 2".to_owned(),
            "validated peers: 1".to_owned(),
            "peers_with_supported_path 1".to_owned(),
            "packet_plane_listeners 1".to_owned(),
            "packet_plane_sessions 1".to_owned(),
            "packet_plane_quic_listeners 1".to_owned(),
            "packet_plane_quic_sessions 1".to_owned(),
            "observed_packet_plane_udp_endpoint_candidates 1".to_owned(),
            "observed_packet_plane_quic_endpoint_candidates 1".to_owned(),
            "relay_infrastructure_peers 1".to_owned(),
            "auto_relay_current_candidates 2".to_owned(),
            "auto_relay_active_reservations 1".to_owned(),
        ];

        assert_eq!(
            RuntimeHealth::from_state(&lines),
            RuntimeHealth {
                daemon_running: true,
                configured_peers: Some(2),
                validated_peers: Some(1),
                peers_with_supported_path: Some(1),
                packet_plane_listeners: Some(1),
                packet_plane_sessions: Some(1),
                packet_plane_quic_listeners: Some(1),
                packet_plane_quic_sessions: Some(1),
                observed_packet_plane_udp_endpoint_candidates: Some(1),
                observed_packet_plane_quic_endpoint_candidates: Some(1),
                relay_infrastructure_peers: Some(1),
                auto_relay_current_candidates: Some(2),
                auto_relay_active_reservations: Some(1),
            }
        );
    }

    #[test]
    fn distinguishes_absent_or_invalid_metrics_from_zero() {
        let snapshot = RuntimeHealth::from_state(&[
            "configured peers: 0".into(),
            "validated peers: unknown".into(),
            "peer other packet_plane_sessions 7".into(),
        ]);
        assert_eq!(snapshot.configured_peers, Some(0));
        assert_eq!(snapshot.validated_peers, None);
        assert_eq!(snapshot.packet_plane_sessions, None);
    }
}
