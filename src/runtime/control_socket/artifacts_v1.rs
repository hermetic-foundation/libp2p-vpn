//! The original rpc-v1 artifact encoding. Only unnegotiated callers need this layout.
use super::{
    EnrollmentArtifacts, EnrollmentResponse, PairRpcMembershipRole, PairRpcOutcome, PairRpcPeer,
    PairRpcReceipt, PairRpcResponseEnvelope, PairRpcResult, PairRpcRoute,
};
use crate::membership::{MembershipRecordPayload, SignedMembershipRecord};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PairRpcCompletionArtifacts {
    pub receipt: PairRpcReceipt,
    pub nix: PairRpcNixPlan,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PairRpcNixPlan {
    pub instance_name: String,
    pub network_name: String,
    pub local_peer: String,
    #[serde(default)]
    pub assigned_vpn_ip: Option<String>,
    #[serde(default)]
    pub additional_local_routes: Vec<PairRpcRoute>,
    pub peer: PairRpcPeer,
    #[serde(default)]
    pub member_records: Vec<PairRpcSignedMembershipRecord>,
    #[serde(default)]
    pub membership_key_file: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PairRpcSignedMembershipRecord {
    pub payload: PairRpcMembershipRecordPayload,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PairRpcMembershipRecordPayload {
    pub version: u8,
    pub network_name: String,
    pub member_peer: String,
    pub member_public_key: String,
    pub issuer_peer: String,
    pub issuer_public_key: String,
    pub membership_epoch: u64,
    pub sequence: u64,
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default)]
    pub roles: Vec<PairRpcMembershipRole>,
    #[serde(default)]
    pub route_grants: Vec<PairRpcRoute>,
    pub issued_at_unix_seconds: u64,
    #[serde(default)]
    pub expires_at_unix_seconds: Option<u64>,
}

impl TryFrom<PairRpcResponseEnvelope> for EnrollmentResponse {
    type Error = std::io::Error;

    fn try_from(response: PairRpcResponseEnvelope) -> Result<Self, Self::Error> {
        let value = match response.outcome {
            PairRpcOutcome::Ok {
                result: PairRpcResult::Artifacts(artifacts),
            } => Ok(EnrollmentArtifacts::try_from(*artifacts).map_err(super::invalid_data)?),
            PairRpcOutcome::Error { error } => Err(error),
            _ => return Err(super::invalid_data("expected pairing artifacts")),
        };
        Ok(Self::enrollment(value))
    }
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
        Self {
            receipt,
            assigned_vpn_ip: nix.assigned_vpn_ip,
            additional_local_routes: nix.additional_local_routes,
            peer: nix.peer,
            member_records: nix.member_records.into_iter().map(Into::into).collect(),
            membership_key_file: nix.membership_key_file,
        }
        .checked()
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

/// Frozen instance hint for clients of the original rpc-v1 encoding.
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
