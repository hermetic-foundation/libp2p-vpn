//! Policy for installing and inspecting the signed history in a local configuration.

use std::collections::{BTreeSet, HashMap};

use super::{
    EffectiveMembership, MAX_MEMBERSHIP_RECORDS, MembershipRecordError, SignedMembershipRecord,
    authorize_membership_additions_at, effective_membership_from_evaluation, ensure_record_network,
    evaluate_membership_ledger_at, index_membership_record_version, membership_record_pair,
    membership_record_version, trust_anchors_from_validated_history,
    trusted_issuers_from_evaluation, validate_membership_record_history,
    validate_payload_issue_time, validate_payload_time,
};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallPolicy {
    /// Import operator-approved history, including expired or superseded records and trust roots.
    SeedHistory,
    /// Accept only fresh, authorized updates that do not change the configured trust anchors.
    KnownNetwork,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InstallStats {
    pub accepted: usize,
    pub ignored_stale: usize,
    pub ignored_replay: usize,
}

/// Install a batch atomically. Keep older records so the ledger can reconstruct
/// historical authority and apply revocation and readmission rules.
pub fn install_records_at(
    records: &mut Vec<SignedMembershipRecord>,
    incoming: &[SignedMembershipRecord],
    network_name: &str,
    now_unix_seconds: u64,
    policy: InstallPolicy,
) -> Result<InstallStats, MembershipRecordError> {
    validate_membership_record_history(records, network_name)?;
    if incoming.len() > MAX_MEMBERSHIP_RECORDS {
        return Err(MembershipRecordError::TooManyRecords {
            max: MAX_MEMBERSHIP_RECORDS,
            actual: incoming.len(),
        });
    }

    let mut versions = HashMap::new();
    let mut installed_versions = HashMap::new();
    for record in records.iter() {
        index_membership_record_version(&mut versions, record)?;
        let version = membership_record_version(&record.payload);
        let latest = installed_versions
            .entry(membership_record_pair(&record.payload))
            .or_insert(version);
        *latest = (*latest).max(version);
    }

    let mut stats = InstallStats::default();
    let mut additions = Vec::new();
    for record in incoming {
        ensure_record_network(record, network_name)?;
        record.verify()?;
        if !index_membership_record_version(&mut versions, record)? {
            stats.ignored_replay += 1;
        } else if policy == InstallPolicy::KnownNetwork
            && installed_versions
                .get(&membership_record_pair(&record.payload))
                .is_some_and(|latest| membership_record_version(&record.payload) < *latest)
        {
            stats.ignored_stale += 1;
        } else {
            match policy {
                InstallPolicy::KnownNetwork => {
                    validate_payload_time(&record.payload, now_unix_seconds)?
                }
                InstallPolicy::SeedHistory => {
                    validate_payload_issue_time(&record.payload, now_unix_seconds)?
                }
            }
            additions.push(record);
        }
    }
    if additions.is_empty() {
        return Ok(stats);
    }
    let total = records.len() + additions.len();
    if total > MAX_MEMBERSHIP_RECORDS {
        return Err(MembershipRecordError::TooManyRecords {
            max: MAX_MEMBERSHIP_RECORDS,
            actual: total,
        });
    }

    let mut merged = records.clone();
    merged.extend(additions.into_iter().cloned());
    if policy == InstallPolicy::KnownNetwork {
        let anchors = trust_anchors_from_validated_history(records);
        authorize_membership_additions_at(
            &merged,
            records.len()..total,
            &anchors,
            now_unix_seconds,
        )?;
        if trust_anchors_from_validated_history(&merged) != anchors {
            return Err(MembershipRecordError::OfflineTrustAnchorsChanged);
        }
    }

    stats.accepted = total - records.len();
    *records = merged;
    Ok(stats)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordStatus {
    Pending,
    Active,
    Expired,
    Revoked,
}

#[derive(Debug)]
pub struct RecordEntry<'a> {
    pub record: &'a SignedMembershipRecord,
    /// Status of the signed assertion, independent of whether it wins or is trusted.
    pub status: RecordStatus,
    pub trust_root: bool,
}

#[derive(Debug)]
pub struct MembershipRecordReport<'a> {
    pub entries: Vec<RecordEntry<'a>>,
    pub expired: usize,
    pub historical_signers: Vec<&'a str>,
    pub trusted_issuers: Vec<String>,
    pub effective: EffectiveMembership,
}

pub fn report_at<'a>(
    records: &'a [SignedMembershipRecord],
    network_name: &str,
    now_unix_seconds: u64,
) -> Result<MembershipRecordReport<'a>, MembershipRecordError> {
    let anchors = super::membership_trust_anchors(records, network_name)?;
    let evaluation = evaluate_membership_ledger_at(records, &anchors, now_unix_seconds)?;
    let effective = effective_membership_from_evaluation(records, &evaluation)?;
    let trusted = trusted_issuers_from_evaluation(anchors, &evaluation);

    let mut entries = Vec::with_capacity(records.len());
    let mut historical_signers = BTreeSet::new();
    let mut expired = 0;
    for record in records {
        let payload = &record.payload;
        historical_signers.insert(payload.issuer_peer.as_str());
        let status = if payload.issued_at_unix_seconds > now_unix_seconds {
            RecordStatus::Pending
        } else if payload.revoked {
            RecordStatus::Revoked
        } else if record.is_expired_at(now_unix_seconds) {
            expired += 1;
            RecordStatus::Expired
        } else {
            RecordStatus::Active
        };
        entries.push(RecordEntry {
            record,
            status,
            trust_root: status == RecordStatus::Active
                && payload.member_peer == payload.issuer_peer
                && trusted.contains(&payload.issuer_peer),
        });
    }
    entries.sort_by_key(|entry| {
        let payload = &entry.record.payload;
        (
            payload.member_peer.as_str(),
            membership_record_version(payload),
            payload.issuer_peer.as_str(),
        )
    });
    let mut trusted_issuers = trusted.issuers.into_iter().collect::<Vec<_>>();
    trusted_issuers.sort_unstable();
    Ok(MembershipRecordReport {
        entries,
        expired,
        historical_signers: historical_signers.into_iter().collect(),
        trusted_issuers,
        effective,
    })
}
