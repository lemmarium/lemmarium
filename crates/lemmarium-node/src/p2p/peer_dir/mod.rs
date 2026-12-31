//! Signed off-chain `NodeId -> iroh::EndpointId` peer directory (`PEER_DIR_ALPN`).
//!
//! Solves dynamic VRF routing in sparse topologies (`K << N` direct peers) without leaking
//! IP addresses into consensus state: every node signs its own `(node_id, endpoint_id, seq, addrs)`
//! record with its consensus `AuthKeypair`, and connected peers exchange verified records over
//! `/lemmarium/peerdir/1` so any Archive, Committee Checker, or Witness can dial dynamically
//! selected remote `NodeId`s on demand.

mod codec;
mod table;
#[cfg(test)]
mod tests;

pub use codec::{
    SignedEndpointRecord, direct_ip_addr_priority, is_valid_software_version,
    prioritize_direct_ip_addrs,
};
pub use table::PeerDirectory;

/// Dedicated transport-layer ALPN for off-chain signed `NodeId -> EndpointId` directory sync.
pub const PEER_DIR_ALPN: &[u8] = b"/lemmarium/peerdir/1";

/// Domain separator for off-chain signed peer endpoint announcements.
pub const DOMAIN_PEER_ADDR_V1: &str = "LMR_PEER_ADDR_V1";

/// Maximum entries retained in the local `PeerDirectory` (anti-OOM bound).
pub const MAX_PEER_DIR_ENTRIES: usize = 4096;

/// Maximum serialized bytes for a single peer-directory sync payload (`256 KiB`).
pub const MAX_PEER_DIR_FRAME_BYTES: usize = 256 * 1024;

/// Maximum direct socket addresses carried per node record.
pub const MAX_DIRECT_ADDRS: usize = 8;

/// Maximum byte length for advisory `software_version` SemVer tag in `SignedEndpointRecord`.
pub const MAX_SOFTWARE_VERSION_LEN: usize = 32;
