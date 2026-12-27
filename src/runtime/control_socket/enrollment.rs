use super::{PairRpcCompletionArtifacts, PairRpcNixPlan, PairRpcPeer, PairRpcReceipt};
use crate::{config::RouteConfig, membership::SignedMembershipRecord};
use serde::{Deserialize, Serialize};

/// Completed enrollment without any deployment or rendering requirements.
/// The optional key file is a reference, never the key material.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "WireEnrollment")]
pub struct EnrollmentArtifacts {
    pub receipt: PairRpcReceipt,
    pub assigned_vpn_ip: Option<String>,
    pub additional_local_routes: Vec<RouteConfig>,
    pub peer: PairRpcPeer,
    pub member_records: Vec<SignedMembershipRecord>,
    pub membership_key_file: Option<String>,
}

impl EnrollmentArtifacts {
    pub(super) fn checked(self) -> Result<Self, &'static str> {
        if self.peer.id != self.receipt.remote_peer {
            return Err("pairing artifacts contain a mismatched remote identity");
        }
        Ok(self)
    }
}

// Reject replies containing both shapes instead of silently preferring one identity.
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum WireEnrollment {
    Enrollment {
        receipt: PairRpcReceipt,
        assigned_vpn_ip: Option<String>,
        additional_local_routes: Vec<RouteConfig>,
        peer: PairRpcPeer,
        member_records: Vec<SignedMembershipRecord>,
        membership_key_file: Option<String>,
    },
    Original {
        receipt: PairRpcReceipt,
        nix: PairRpcNixPlan,
    },
}

impl TryFrom<WireEnrollment> for EnrollmentArtifacts {
    type Error = &'static str;

    fn try_from(wire: WireEnrollment) -> Result<Self, Self::Error> {
        match wire {
            WireEnrollment::Enrollment {
                receipt,
                assigned_vpn_ip,
                additional_local_routes,
                peer,
                member_records,
                membership_key_file,
            } => Self {
                receipt,
                assigned_vpn_ip,
                additional_local_routes,
                peer,
                member_records,
                membership_key_file,
            }
            .checked(),
            WireEnrollment::Original { receipt, nix } => {
                PairRpcCompletionArtifacts { receipt, nix }.try_into()
            }
        }
    }
}
