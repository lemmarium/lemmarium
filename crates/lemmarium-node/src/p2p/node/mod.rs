//! Live async `LiveP2pNode` uniting real `iroh 1.7.0` QUIC BBRv3, dual isolated `iroh-gossip`
//! topics (`TopicId_blk <= 32 KiB` & `TopicId_tx <= 256 KiB`), Stream 0 `0x40 PEER_HELLO`,
//! `BftEngine`, disk `ConsensusWal`, disk `SqliteChainStore`, `S2dAssembler` (`0x82/0x79/0x7A`),
//! `0x74/0x75` block sync fallback, and Lane 0 preemption.

mod archive_da;
mod bft_driver;
mod committee_disputes;
mod driver;
mod inspect;
mod recovery;
mod s2d_sync;
mod startup;
mod types;
mod wire_server;

#[cfg(test)]
mod tests;

pub(super) use archive_da::seal_pending_sectors_off_mutex;
pub(super) use committee_disputes::{
    emit_node_control_now, maybe_emit_auto_heartbeat, submit_tx_envelope_inner,
};
pub use committee_disputes::{LocalHeartbeatTarget, LocalLipSignal};
pub use s2d_sync::SyncOutcome;

pub(in crate::p2p) use types::CommitteeStderrCache;
#[cfg(test)]
pub(in crate::p2p) use types::MAX_COMMITTEE_STDERR_PREVIEWS;
pub(super) use types::{
    MAX_PENDING_LEDGER_TXS, NodeCore, NodeInner, PeerSession, RpcTrackedTx,
};
pub use types::{
    ByzantineMode, DEFAULT_VERIFY_LANES, LiveNodeConfig, LiveP2pNode, MAX_VERIFY_LANES,
    NodeMetrics, NodeMetricsSnapshot, P2pTransportMode,
};
