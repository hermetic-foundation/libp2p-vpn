use super::{
    PairRpcCompletionArtifacts, PairRpcMembershipRecordPayload, PairRpcNixPlan, PairRpcPeer,
    PairRpcReceipt, PairRpcSignedMembershipRecord,
};
use crate::{
    config::RouteConfig,
    membership::{MembershipRecordPayload, SignedMembershipRecord},
};

/// Completed enrollment without any deployment or rendering requirements.
/// The optional key file is a reference, never the key material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrollmentArtifacts {
    pub receipt: PairRpcReceipt,
    pub assigned_vpn_ip: Option<String>,
    pub additional_local_routes: Vec<RouteConfig>,
    pub peer: PairRpcPeer,
    pub member_records: Vec<SignedMembershipRecord>,
    pub membership_key_file: Option<String>,
}

impl TryFrom<PairRpcCompletionArtifacts> for EnrollmentArtifacts {
    type Error = &'static str;

    fn try_from(value: PairRpcCompletionArtifacts) -> Result<Self, Self::Error> {
        let PairRpcCompletionArtifacts { receipt, nix } = value;
        if nix.network_name != receipt.network_name {
            return Err("pairing artifacts belong to a different network");
        }
        if nix.local_peer != receipt.local_peer {
            return Err("pairing artifacts belong to a different local identity");
        }
        if nix.peer.id != receipt.remote_peer {
            return Err("pairing artifacts contain a mismatched remote identity");
        }
        Ok(Self {
            receipt,
            assigned_vpn_ip: nix.assigned_vpn_ip,
            additional_local_routes: nix.additional_local_routes,
            peer: nix.peer,
            member_records: nix.member_records.into_iter().map(Into::into).collect(),
            membership_key_file: nix.membership_key_file,
        })
    }
}

impl From<EnrollmentArtifacts> for PairRpcCompletionArtifacts {
    fn from(value: EnrollmentArtifacts) -> Self {
        Self {
            nix: PairRpcNixPlan {
                instance_name: default_pairing_instance_name(&value.receipt.network_name),
                network_name: value.receipt.network_name.clone(),
                local_peer: value.receipt.local_peer.clone(),
                assigned_vpn_ip: value.assigned_vpn_ip,
                additional_local_routes: value.additional_local_routes,
                peer: value.peer,
                member_records: value.member_records.into_iter().map(Into::into).collect(),
                membership_key_file: value.membership_key_file,
            },
            receipt: value.receipt,
        }
    }
}

// RPC v1 always encodes revoked, even when false. The signed payload omits it.
impl From<PairRpcSignedMembershipRecord> for SignedMembershipRecord {
    fn from(record: PairRpcSignedMembershipRecord) -> Self {
        let payload = record.payload;
        Self {
            payload: MembershipRecordPayload {
                version: payload.version,
                network_name: payload.network_name,
                member_peer: payload.member_peer,
                member_public_key: payload.member_public_key,
                issuer_peer: payload.issuer_peer,
                issuer_public_key: payload.issuer_public_key,
                membership_epoch: payload.membership_epoch,
                sequence: payload.sequence,
                revoked: payload.revoked,
                hostname: payload.hostname,
                roles: payload.roles,
                route_grants: payload.route_grants,
                issued_at_unix_seconds: payload.issued_at_unix_seconds,
                expires_at_unix_seconds: payload.expires_at_unix_seconds,
            },
            signature: record.signature,
        }
    }
}

impl From<SignedMembershipRecord> for PairRpcSignedMembershipRecord {
    fn from(record: SignedMembershipRecord) -> Self {
        let payload = record.payload;
        Self {
            payload: PairRpcMembershipRecordPayload {
                version: payload.version,
                network_name: payload.network_name,
                member_peer: payload.member_peer,
                member_public_key: payload.member_public_key,
                issuer_peer: payload.issuer_peer,
                issuer_public_key: payload.issuer_public_key,
                membership_epoch: payload.membership_epoch,
                sequence: payload.sequence,
                revoked: payload.revoked,
                hostname: payload.hostname,
                roles: payload.roles,
                route_grants: payload.route_grants,
                issued_at_unix_seconds: payload.issued_at_unix_seconds,
                expires_at_unix_seconds: payload.expires_at_unix_seconds,
            },
            signature: record.signature,
        }
    }
}

/// Compatibility name used in v1 pairing replies. Hosts may override it.
#[must_use]
pub fn default_pairing_instance_name(network_name: &str) -> String {
    let mut normalized = network_name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
                character
            } else {
                '-'
            }
        })
        .collect::<String>();
    if normalized.is_empty() {
        return "vpn".to_owned();
    }
    if !normalized
        .chars()
        .next()
        .is_some_and(|character| character.is_ascii_alphanumeric())
    {
        normalized.insert_str(0, "vpn-");
    }
    normalized
}
