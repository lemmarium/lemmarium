//! Real `iroh 1.7.0` QUIC BBRv3 + `iroh-gossip 0.103.0` dual-topic S2d P2P networking layer.

pub mod bbr3;
pub mod committee;
pub mod direct_path;
pub mod handshake;
pub mod node;
pub mod peer_dir;
pub mod peer_score;
pub mod rpc_bridge;
pub mod s2d;
#[cfg(any(test, feature = "test-support"))]
pub mod wan_fault_transport;
pub mod wire;

/// Isolated ALPN for Lane 0 `TopicId_blk` (`0x82 BLOCK_FINALIZED_ANNOUNCE <= 32 KiB`).
pub const GOSSIP_BLK_ALPN: &[u8] = b"/lemmarium/gossip-blk/1";

/// Isolated ALPN for Lane 1 `TopicId_tx` (`0x80 / 0x81 <= 256 KiB`).
pub const GOSSIP_TX_ALPN: &[u8] = b"/lemmarium/gossip-tx/1";
