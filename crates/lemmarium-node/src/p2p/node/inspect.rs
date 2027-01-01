//! Read-only getters, status/metrics snapshots, and local accessors on `LiveP2pNode`.

use std::sync::atomic::Ordering;
#[cfg(any(test, feature = "test-support"))]
use std::time::Duration;
use std::time::Instant;

use iroh::{EndpointAddr, EndpointId};
use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::state_leaves::{
    CaseLeaf, PREFIX_CASE, PREFIX_REJECT, PREFIX_REVOKED, PREFIX_STUB, StubLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{Block, BlockBody, DoubleSignReport, TxHeader};

use crate::bundles::{BundleConfig, BundleStore};
use crate::p2p::peer_score::PeerScoreSummary;

use super::{LiveP2pNode, MAX_PENDING_LEDGER_TXS, NodeMetricsSnapshot};

impl LiveP2pNode {
    pub fn active_chain_hash(&self, height: u64) -> Hash32 {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .active_chain_hash(height)
    }

    pub fn node_id(&self) -> NodeId {
        self.inner.node_id
    }

    /// Obtain a lightweight cloneable handle for the HTTP/WS RPC and Admin servers.
    pub fn handle(&self) -> crate::p2p::rpc_bridge::LiveNodeHandle {
        crate::p2p::rpc_bridge::LiveNodeHandle::new(self.inner.clone())
    }

    /// Update rolling checkpoint bundle serving configuration (`--serve-snapshots`, `--serve-catalog`, `--bundle-interval`).
    pub fn configure_bundles(&self, cfg: BundleConfig) {
        let mut core = self.inner.core.lock().unwrap();
        core.bundles = BundleStore::new(self.inner.data_dir.clone(), cfg);
    }

    pub fn endpoint_id(&self) -> EndpointId {
        self.inner.endpoint_id
    }

    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.inner.endpoint.addr()
    }

    pub fn latest_height(&self) -> u64 {
        self.inner.core.lock().unwrap().store.latest_height()
    }

    pub fn set_max_auto_height(&self, max_h: u64) {
        self.inner.max_auto_height.store(max_h, Ordering::Release);
    }

    pub fn state_roots(&self) -> [Hash32; 4] {
        self.inner.core.lock().unwrap().store.current_roots()
    }

    pub fn get_block(&self, height: u64) -> Option<Block> {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .get_block(height)
            .ok()
            .flatten()
    }

    pub fn s2d_debug_summary(&self) -> String {
        self.inner.core.lock().unwrap().s2d.debug_summary()
    }

    pub fn double_sign_reports(&self) -> Vec<DoubleSignReport> {
        self.inner.core.lock().unwrap().double_signs.clone()
    }

    /// Queue a custom `BlockBody` (e.g. a full `3.86 MiB` `ML-DSA-44` block) to be proposed at `height`.
    pub fn queue_body_for_height(&self, height: u64, body: BlockBody) {
        self.inner
            .core
            .lock()
            .unwrap()
            .queued_bodies
            .insert(height, body);
    }

    pub fn submit_ledger_tx(&self, tx: TxHeader) {
        let mut core = self.inner.core.lock().unwrap();
        let cid = tx.tx_cid();
        if !core.pending_ledger_txs.iter().any(|t| t.tx_cid() == cid)
            && core.pending_ledger_txs.len() < MAX_PENDING_LEDGER_TXS
        {
            core.pending_ledger_txs.push(tx);
        }
    }

    pub fn peer_directory_len(&self) -> usize {
        self.inner.core.lock().unwrap().peer_dir.len()
    }

    pub async fn resolved_endpoint_id(&self, nid: &NodeId) -> Option<EndpointId> {
        self.inner.known_endpoints.read().await.get(nid).copied()
    }

    pub fn roster_lease_until(&self, nid: &NodeId) -> Option<u64> {
        let core = self.inner.core.lock().unwrap();
        let h = core.store.latest_height();
        core.store
            .roster_at(h)
            .and_then(|r| r.get(nid).map(|leaf| leaf.lease_until_block))
    }

    pub fn is_node_revoked(&self, nid: &NodeId) -> bool {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, nid))
            .is_some()
    }

    pub fn has_stub_leaf(&self, tx_cid: &Hash32) -> bool {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, tx_cid))
            .is_some()
    }

    pub fn get_stub_leaf(&self, tx_cid: &Hash32) -> Option<StubLeaf> {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, tx_cid))
            .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
    }

    pub fn get_case_leaf(&self, case_id: &Hash32) -> Option<CaseLeaf> {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_CASE, case_id))
            .and_then(|raw| CaseLeaf::decode_canonical(&raw).ok())
    }

    /// Deterministically preview the VRF committee for `(block_ref, sender, seq_num, foundation, attempt)`.
    pub fn committee_for_tx_preview(
        &self,
        block_ref: u64,
        sender: &lemmarium_crypto::WalletId,
        seq_num: u64,
        foundation: &str,
        attempt: u8,
    ) -> Option<(Vec<NodeId>, usize)> {
        let core = self.inner.core.lock().unwrap();
        let roster = core.store.roster_at(block_ref)?;
        let meta = core.store.block_meta(block_ref)?;
        let params = core.store.params_at(block_ref);
        lemmarium_protocol::executor::select_committee(
            &roster,
            &meta.next_block_seed,
            block_ref,
            sender,
            seq_num,
            foundation,
            attempt,
            self.inner.network,
            &params,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_committee_attempt_timeout_for_test(&self, d: Duration) {
        self.inner
            .committee_attempt_timeout_override_ms
            .store(d.as_millis().max(1) as u64, Ordering::Release);
    }

    pub fn has_reject_leaf(&self, tx_cid: &Hash32) -> bool {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, tx_cid))
            .is_some()
    }

    pub fn stored_manifest_hash(&self, tx_cid: &Hash32) -> Option<Hash32> {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .get_tx_manifest_hash(tx_cid)
    }

    pub fn safety_halt_reason(&self) -> Option<String> {
        self.inner
            .core
            .lock()
            .unwrap()
            .bft
            .safety_halt_reason()
            .map(str::to_string)
    }

    pub fn peer_score_summary(&self) -> PeerScoreSummary {
        self.inner
            .core
            .lock()
            .unwrap()
            .peer_scores
            .summary(Instant::now())
    }

    pub async fn metrics_snapshot(&self) -> NodeMetricsSnapshot {
        let connected_peers = self.inner.peers.read().await.len();
        let (latest_height, roots, peer_scores, safety_halt_reason) = {
            let core = self.inner.core.lock().unwrap();
            (
                core.store.latest_height(),
                core.store.current_roots(),
                core.peer_scores.summary(Instant::now()),
                core.bft.safety_halt_reason().map(str::to_string),
            )
        };
        let m = &self.inner.metrics;
        NodeMetricsSnapshot {
            latest_height,
            state_roots_hex: roots.map(hex::encode),
            handshakes_ok: m.handshakes_ok.load(Ordering::Relaxed),
            handshakes_rejected: m.handshakes_rejected.load(Ordering::Relaxed),
            relay_only_rejected: m.relay_only_rejected.load(Ordering::Relaxed),
            blocks_committed: m.blocks_committed.load(Ordering::Relaxed),
            shards_pushed_ok: m.shards_pushed_ok.load(Ordering::Relaxed),
            shards_rejected_invalid: m.shards_rejected_invalid.load(Ordering::Relaxed),
            shard_pulls_sent: m.shard_pulls_sent.load(Ordering::Relaxed),
            shard_pulls_busy: m.shard_pulls_busy.load(Ordering::Relaxed),
            shard_pulls_not_found: m.shard_pulls_not_found.load(Ordering::Relaxed),
            shard_pulls_timeout: m.shard_pulls_timeout.load(Ordering::Relaxed),
            shard_upload_busy_replies: m.shard_upload_busy_replies.load(Ordering::Relaxed),
            block_fallbacks_0x74: m.block_fallbacks_0x74.load(Ordering::Relaxed),
            double_signs_detected: m.double_signs_detected.load(Ordering::Relaxed),
            gossip_blk_received: m.gossip_blk_received.load(Ordering::Relaxed),
            gossip_blk_lagged: m.gossip_blk_lagged.load(Ordering::Relaxed),
            gossip_tx_received: m.gossip_tx_received.load(Ordering::Relaxed),
            gossip_tx_lagged: m.gossip_tx_lagged.load(Ordering::Relaxed),
            tx_lane0_throttles: m.tx_lane0_throttles.load(Ordering::Relaxed),
            da_pushes_received: m.da_pushes_received.load(Ordering::Relaxed),
            da_receipts_signed: m.da_receipts_signed.load(Ordering::Relaxed),
            da_receipts_received: m.da_receipts_received.load(Ordering::Relaxed),
            archive_audits_sent: m.archive_audits_sent.load(Ordering::Relaxed),
            archive_audits_verified: m.archive_audits_verified.load(Ordering::Relaxed),
            source_pulls_0x72: m.source_pulls_0x72.load(Ordering::Relaxed),
            tx_record_pulls_0x70: m.tx_record_pulls_0x70.load(Ordering::Relaxed),
            invalid_tx_records_rejected: m.invalid_tx_records_rejected.load(Ordering::Relaxed),
            invalid_ledger_txs_rejected: m.invalid_ledger_txs_rejected.load(Ordering::Relaxed),
            invalid_double_signs_rejected: m.invalid_double_signs_rejected.load(Ordering::Relaxed),
            committee_proposes_handled: m.committee_proposes_handled.load(Ordering::Relaxed),
            committee_commits_sent: m.committee_commits_sent.load(Ordering::Relaxed),
            committee_reveals_sent: m.committee_reveals_sent.load(Ordering::Relaxed),
            committee_records_sealed: m.committee_records_sealed.load(Ordering::Relaxed),
            committee_attempt_escalations: m.committee_attempt_escalations.load(Ordering::Relaxed),
            review_votes_received: m.review_votes_received.load(Ordering::Relaxed),
            review_certs_sealed: m.review_certs_sealed.load(Ordering::Relaxed),
            genesis_ready_received: m.genesis_ready_received.load(Ordering::Relaxed),
            heartbeats_sent: m.heartbeats_sent.load(Ordering::Relaxed),
            peer_dir_records_learned: m.peer_dir_records_learned.load(Ordering::Relaxed),
            connected_peers,
            peer_scores,
            safety_halt_reason,
        }
    }
}
