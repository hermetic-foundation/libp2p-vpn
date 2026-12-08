//! The browser host uses the same p2p-vpn codecs and authorization core as native peers.
#[cfg(target_arch = "wasm32")]
mod browser;
#[cfg(all(test, not(target_arch = "wasm32"), feature = "relay-client"))]
#[path = "browser/demand.rs"]
mod browser_demand;
#[cfg(target_arch = "wasm32")]
mod browser_file_inviter;
#[cfg(target_arch = "wasm32")]
mod browser_pairing;
#[cfg(any(target_arch = "wasm32", test))]
mod checkpoint;
#[cfg(target_arch = "wasm32")]
mod checkpoint_bundle;
#[cfg(target_arch = "wasm32")]
mod checkpoint_inviter;
#[cfg(all(target_arch = "wasm32", feature = "relay-client"))]
mod code_inviter;
#[cfg(target_arch = "wasm32")]
mod file_inviter_core;
#[cfg(any(target_arch = "wasm32", test))]
mod legacy_approval;
#[cfg(any(target_arch = "wasm32", test))]
mod member_recovery;
#[cfg(any(target_arch = "wasm32", test))]
mod member_sessions;
#[cfg(target_arch = "wasm32")]
mod membership_store;
pub mod net;
#[cfg(target_arch = "wasm32")]
mod pairing_joiner;
#[cfg(all(target_arch = "wasm32", feature = "relay-client"))]
mod relay;
#[cfg(all(target_arch = "wasm32", feature = "relay-client"))]
pub use browser::BrowserCheckpointInvitation;
#[cfg(target_arch = "wasm32")]
pub use browser::BrowserVpn;
#[cfg(target_arch = "wasm32")]
pub use browser_file_inviter::BrowserFileInviter;
#[cfg(target_arch = "wasm32")]
pub use browser_pairing::{
    BrowserCheckpointActivation, BrowserOfflineEnrollment, BrowserPairing,
    CheckpointActivationInputs, pairing_code_v1_scoped_locator, pairing_code_v2_global_locator,
};
#[cfg(all(target_arch = "wasm32", feature = "relay-client"))]
pub use code_inviter::BrowserCodeInviter;
#[cfg(target_arch = "wasm32")]
pub use member_recovery::BrowserMemberRecovery;
