//! Native runtime entry points. Embedders start the runner with a VPN config,
//! not an SDK-owned swarm.
//!
//! ```compile_fail
//! use p2p_vpn::runtime::p2p::build_node;
//! ```

mod address_retention;
pub mod bootstrap_check;
#[cfg(target_os = "linux")]
pub mod browser_host;
#[cfg(target_os = "linux")]
mod browser_lan;
#[cfg(target_os = "linux")]
mod browser_relay_egress;
mod checkpoint_handoff;
mod checkpoint_runtime;
mod connection_retention;
pub mod control;
pub mod control_socket;
pub mod dns;
pub mod forward;
mod kademlia_resources;
pub mod lifecycle;
pub mod membership_migration;
pub mod membership_store;
mod membership_sync_history;
pub(crate) mod p2p;
pub mod packet;
pub mod packet_plane;
pub mod pairing;
pub mod pairing_accept;
pub mod pairing_bootstrap;
pub mod pairing_code;
pub mod pairing_sessions;
pub mod pairing_store;
pub(crate) mod path_probe;
pub mod physical_network;
pub mod pinned_packet_stream;
pub mod preferred_handoff;
#[cfg(feature = "battery-diagnostics")]
mod probe_diagnostics;
#[cfg(test)]
mod public_discovery_demand_tests;
mod recovery_queries;
pub mod remote;
pub mod runner;
pub mod service;
#[cfg(unix)]
mod state_write_cleanup;
#[cfg(windows)]
#[path = "state_write_cleanup_windows.rs"]
mod state_write_cleanup;
pub mod stream;
pub mod stream_admission;
#[cfg(feature = "test-fixtures")]
pub mod test_fixtures;
#[cfg(test)]
mod test_io;
pub mod tun;
