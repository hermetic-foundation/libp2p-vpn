use super::*;
use crate::identity::NodeIdentity;
use crate::membership::{
    MembershipRecordIssueOptions, MembershipRecordSubject, MembershipRole,
    issue_membership_record_for_subject_at,
};

const NOW: u64 = 1_100;

fn identity() -> NodeIdentity {
    NodeIdentity::generate_ed25519().unwrap()
}

fn record(
    issuer: &NodeIdentity,
    member: &NodeIdentity,
    version: (u64, u64),
    issued: u64,
    revoked: bool,
    expires: Option<u64>,
) -> SignedMembershipRecord {
    issue_membership_record_for_subject_at(
        issuer,
        MembershipRecordIssueOptions {
            network_name: "lab".to_owned(),
            member: MembershipRecordSubject::from_identity(member).unwrap(),
            membership_epoch: version.0,
            sequence: version.1,
            revoked,
            roles: if revoked {
                Vec::new()
            } else {
                vec![MembershipRole::OverlayMember]
            },
            route_grants: Vec::new(),
            expires_at_unix_seconds: expires,
        },
        issued,
    )
    .unwrap()
}

#[test]
fn offline_install_separates_replay_stale_conflict_and_newer_revocation() {
    let root = identity();
    let member = identity();
    let root_record = record(&root, &root, (1, 1), 1_000, false, None);
    let grant = record(&root, &member, (2, 3), 1_001, false, None);
    let newer_revocation = record(&root, &member, (2, 4), 1_002, true, None);
    let same_version_revocation = record(&root, &member, (2, 3), 1_002, true, None);
    let stale = record(&root, &member, (1, 30), 1_000, false, None);
    let mut records = vec![root_record, grant.clone()];
    let stats = install_records_at(
        &mut records,
        &[newer_revocation.clone(), stale, grant.clone()],
        "lab",
        NOW,
        InstallPolicy::KnownNetwork,
    )
    .unwrap();
    assert_eq!(stats.accepted, 1);
    assert_eq!(stats.ignored_stale, 1);
    assert_eq!(stats.ignored_replay, 1);
    assert!(records.contains(&grant));
    assert!(records.contains(&newer_revocation));
    let report = report_at(&records, "lab", NOW).unwrap();
    assert!(
        !report
            .effective
            .overlay_members()
            .any(|peer| { peer.transport_peer.to_string() == member.peer_id })
    );
    assert!(
        report
            .entries
            .iter()
            .any(|entry| entry.status == RecordStatus::Revoked)
    );

    for policy in [InstallPolicy::KnownNetwork, InstallPolicy::SeedHistory] {
        let before = records.clone();
        let fresh = record(&root, &identity(), (1, 1), 1_003, false, None);
        let result = install_records_at(
            &mut records,
            &[fresh, same_version_revocation.clone()],
            "lab",
            NOW,
            policy,
        );
        assert!(matches!(
            result,
            Err(MembershipRecordError::ConflictingRecordVersion { .. })
        ));
        assert_eq!(records, before);
    }
}

#[test]
fn offline_install_checks_versions_already_superseded_within_the_batch() {
    let root = identity();
    let member = identity();
    let mut records = vec![record(&root, &root, (1, 1), 1_000, false, None)];
    let batch = [
        record(&root, &member, (1, 3), 1_003, false, None),
        record(&root, &member, (1, 2), 1_001, false, None),
        record(&root, &member, (1, 2), 1_002, true, None),
    ];
    let before = records.clone();
    for incoming in [batch.to_vec(), batch.into_iter().rev().collect()] {
        assert!(matches!(
            install_records_at(
                &mut records,
                &incoming,
                "lab",
                NOW,
                InstallPolicy::KnownNetwork
            ),
            Err(MembershipRecordError::ConflictingRecordVersion { .. })
        ));
        assert_eq!(records, before);
    }
}

#[test]
fn offline_install_requires_a_higher_epoch_to_readmit_a_revoked_member() {
    let root = identity();
    let member = identity();
    let mut records = vec![
        record(&root, &root, (1, 1), 1_000, false, None),
        record(&root, &member, (1, 2), 1_001, true, None),
    ];
    let is_member = |records: &[SignedMembershipRecord]| {
        report_at(records, "lab", NOW)
            .unwrap()
            .effective
            .overlay_members()
            .any(|peer| peer.transport_peer.to_string() == member.peer_id)
    };
    for (version, readmitted) in [((1, 3), false), ((2, 1), true)] {
        install_records_at(
            &mut records,
            &[record(&root, &member, version, 1_002, false, None)],
            "lab",
            NOW,
            InstallPolicy::KnownNetwork,
        )
        .unwrap();
        assert_eq!(is_member(records.as_slice()), readmitted);
    }
}

#[test]
fn offline_install_requires_explicit_local_history_trust() {
    let root = identity();
    let stranger = identity();
    let root_record = record(&root, &root, (1, 1), 1_000, false, None);
    let stranger_record = record(&stranger, &stranger, (1, 1), 1_000, false, None);
    let mut records = Vec::new();

    let install = |records: &mut Vec<_>, incoming: &[_], policy| {
        install_records_at(records, incoming, "lab", NOW, policy)
    };
    assert!(matches!(
        install(
            &mut records,
            std::slice::from_ref(&root_record),
            InstallPolicy::KnownNetwork
        ),
        Err(MembershipRecordError::UntrustedIssuer { .. })
    ));
    assert!(records.is_empty());
    install(&mut records, &[root_record], InstallPolicy::SeedHistory).unwrap();
    assert!(matches!(
        install(
            &mut records,
            std::slice::from_ref(&stranger_record),
            InstallPolicy::KnownNetwork
        ),
        Err(MembershipRecordError::UntrustedIssuer { .. })
    ));
    assert_eq!(records.len(), 1);
    assert_eq!(
        install(&mut records, &[stranger_record], InstallPolicy::SeedHistory)
            .unwrap()
            .accepted,
        1
    );
}

#[test]
fn offline_install_preserves_historical_authority_after_revocation() {
    let root = identity();
    let delegate = identity();
    let member = identity();
    let mut records = vec![
        record(&root, &root, (1, 1), 1_000, false, None),
        record(&root, &delegate, (1, 1), 1_000, false, None),
        record(&delegate, &member, (1, 1), 1_001, false, None),
    ];
    let revoke = record(&root, &delegate, (1, 2), 1_002, true, None);
    install_records_at(
        &mut records,
        &[revoke],
        "lab",
        NOW,
        InstallPolicy::KnownNetwork,
    )
    .unwrap();
    let report = report_at(&records, "lab", NOW).unwrap();
    assert!(
        report
            .effective
            .overlay_members()
            .any(|peer| { peer.transport_peer.to_string() == member.peer_id })
    );
    assert!(
        !report
            .effective
            .overlay_members()
            .any(|peer| { peer.transport_peer.to_string() == delegate.peer_id })
    );
    assert_eq!(report.trusted_issuers, vec![root.peer_id]);
    assert!(
        report
            .historical_signers
            .contains(&delegate.peer_id.as_str())
    );
}

#[test]
fn offline_install_does_not_turn_a_legacy_delegate_into_a_trust_anchor() {
    let root = identity();
    let delegate = identity();
    let mut records = vec![record(&root, &delegate, (1, 1), 1_000, false, None)];
    let before = records.clone();
    let result = install_records_at(
        &mut records,
        &[record(&delegate, &identity(), (1, 1), 1_001, false, None)],
        "lab",
        NOW,
        InstallPolicy::KnownNetwork,
    );
    assert!(matches!(
        result,
        Err(MembershipRecordError::OfflineTrustAnchorsChanged)
    ));
    assert_eq!(records, before);
}

#[test]
fn offline_history_preserves_distinct_signers_for_the_same_member_and_version() {
    let first = identity();
    let second = identity();
    let member = identity();
    let grant_a = record(&first, &member, (1, 1), 1_000, false, None);
    let grant_b = record(&second, &member, (1, 1), 1_000, false, None);
    let mut records = vec![grant_a.clone()];
    let stats = install_records_at(
        &mut records,
        std::slice::from_ref(&grant_b),
        "lab",
        NOW,
        InstallPolicy::SeedHistory,
    )
    .unwrap();
    assert_eq!(stats.accepted, 1);
    assert_eq!(records, vec![grant_a, grant_b]);
}

#[test]
fn offline_history_keeps_expired_records_without_reporting_expired_roots_as_trusted() {
    let root = identity();
    let grant = record(&root, &root, (1, 1), 1_000, false, Some(1_010));
    let mut records = Vec::new();
    install_records_at(
        &mut records,
        &[grant],
        "lab",
        NOW,
        InstallPolicy::SeedHistory,
    )
    .unwrap();
    let report = report_at(&records, "lab", NOW).unwrap();
    assert_eq!(report.entries[0].status, RecordStatus::Expired);
    assert!(report.trusted_issuers.is_empty());
    assert_eq!(report.historical_signers, vec![root.peer_id.as_str()]);
    assert_eq!(report.effective.overlay_members().count(), 0);
}
