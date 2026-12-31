//! Bridge layer exposing clean, cloneable `LiveNodeHandle` query/submit/event APIs
//! to the Public JSON-RPC 2.0 / WS server (`rpc`) and Isolated Local Admin server (`admin`).

mod queries;
mod tx_submit;

pub(super) use tx_submit::prune_expired_rpc_tracked;

use std::collections::BTreeMap;
use std::sync::Arc;

use iroh::EndpointId;
use lemmarium_crypto::{AuthPubKey, Hash32, NodeId, WalletId};
use lemmarium_protocol::bundles::StubStateStatus;
use lemmarium_protocol::merkle::SmtProof;
use lemmarium_protocol::state_leaves::{
    CaseLeaf, CommitLeaf, GoalLeaf, PayoutPlanLeaf, RouteLeaf, StubLeaf,
};
use lemmarium_protocol::types::{
    BlockBody, BlockHeader, FinalityCert, Lemma, Network, TxExecutionRecord,
};
use tokio::sync::broadcast;

use crate::p2p::node::NodeInner;
use crate::p2p::peer_score::PeerScoreSummary;
use crate::storage::StateLeafMutation;

/// Real-time push events broadcast to WebSocket subscribers (`SPEC-05 §3.5`).
#[derive(Clone, Debug)]
pub enum NodeEvent {
    FinalizedHeader {
        height: u64,
        header_hash: Hash32,
        header: Box<BlockHeader>,
        finality_cert: FinalityCert,
    },
    TxStatus {
        tx_cid: Hash32,
        status: String,
        included_block: Option<u64>,
        da_confirmed: bool,
    },
}

/// Three-stage progressive unknown LIP alert (`SPEC-04 §2.2` & `SPEC-05 §3.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownLipAlert {
    pub lip_id: u32,
    pub stage: &'static str, // "ADVISORY" | "LOCKED_IN" | "UPGRADE_REQUIRED"
    pub support_bps: u16,
    pub activate_at_epoch_opt: Option<u64>,
    pub blocks_remaining_opt: Option<u64>,
}

/// Complete `lmr_getStatus` snapshot (`SPEC-05 §3.1`).
#[derive(Clone, Debug)]
pub struct NodeStatusSnapshot {
    pub ok: bool,
    pub chain_halted: bool,
    pub is_archive: bool,
    pub serve_snapshots: bool,
    pub serve_catalog: bool,
    pub connected_peers: usize,
    pub supported_foundations: Vec<String>,
    pub network: Network,
    pub genesis_hash: Hash32,
    pub chain_context_hash: Hash32,
    pub latest_height: u64,
    pub latest_header_hash: Hash32,
    pub recommended_block_ref: u64,
    pub tx_inclusion_window_blocks: u64,
    pub active_roster_count: usize,
    pub active_archive_count: usize,
    pub enabled_sig_algs: Vec<u8>,
    pub active_foundations: Vec<String>,
    pub base_rate: Lemma,
    pub ema_base_rate: Lemma,
    pub transfer_fee: Lemma,
    pub unknown_lip_alerts: Vec<UnknownLipAlert>,
}

/// Complete `lmr_getAccount` snapshot (`SPEC-05 §3.3`).
#[derive(Clone, Debug)]
pub struct AccountInfoSnapshot {
    pub wallet: WalletId,
    pub balance_lemma: Lemma,
    pub base_seq: u64,
    pub seq_bitmap_u64: u64,
    pub pubkey_cached: bool,
    pub auth_pubkey_opt: Option<AuthPubKey>,
    pub recommended_window_w: u64,
    pub pending_seqs: Vec<u64>,
}

/// Complete `lmr_getGoal` snapshot (`SPEC-05 §3.3`).
#[derive(Clone, Debug)]
pub struct GoalInfoSnapshot {
    pub goal_id: String,
    pub goal_leaf: GoalLeaf,
    pub statement_utf8_opt: Option<String>,
    pub routes: Vec<(Hash32, RouteLeaf)>,
    pub active_commits: Vec<(Hash32, CommitLeaf)>,
    pub blocking_cases: Vec<(Hash32, CaseLeaf)>,
    pub payout_plans: Vec<(Hash32, PayoutPlanLeaf)>,
}

/// 3-way XOR lookup key for `lmr_getStub` (`SPEC-05 §3.3`).
#[derive(Clone, Debug)]
pub enum StubLookupKey {
    TxCid(Hash32),
    ModuleName(String),
    DeclFqn(String),
}

/// Complete `lmr_getStub` snapshot (`SPEC-05 §3.3 & §5`).
#[derive(Clone, Debug)]
pub struct StubInfoSnapshot {
    pub found: bool,
    pub tx_cid_opt: Option<Hash32>,
    pub at_height: u64,
    pub state_status: StubStateStatus,
    pub stub_leaf_opt: Option<StubLeaf>,
    pub stub_lean_utf8_opt: Option<String>,
    pub active_patch_cid_opt: Option<Hash32>,
    pub patch_stub_leaf_opt: Option<StubLeaf>,
    pub da_confirmed_block_opt: Option<u64>,
    pub smt_proof_opt: Option<SmtProof>,
    pub patch_smt_proof_opt: Option<SmtProof>,
    pub da_smt_proof_opt: Option<SmtProof>,
    pub reject_smt_proof_opt: Option<SmtProof>,
    pub lock_smt_proof_opt: Option<SmtProof>,
    pub preconfirm_record_opt: Option<TxExecutionRecord>,
}

/// Complete `lmr_getSource` outcome (`SPEC-05 §3.3`).
#[derive(Clone, Debug)]
pub enum SourceInfoOutcome {
    Hit {
        tx_cid: Hash32,
        blob_index: u16,
        content_role: u8,
        raw_bytes: u32,
        chunk_root: Hash32,
        source_utf8: String,
    },
    Evicted {
        tx_cid: Hash32,
        blob_index: u16,
        content_role: u8,
        raw_bytes: u32,
        chunk_root: Hash32,
    },
    NotFound,
}

/// Complete `lmr_getTx` snapshot (`SPEC-05 §3.2`).
#[derive(Clone, Debug)]
pub struct TxInfoSnapshot {
    pub tx_cid: Hash32,
    pub status: String,
    pub included_block: Option<u64>,
    pub da_confirmed: bool,
    pub da_confirmed_block: Option<u64>,
    pub execution_record_opt: Option<TxExecutionRecord>,
    pub stderr_preview: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockDetailMode {
    Headers,
    Body,
    Results,
    Full,
}

impl BlockDetailMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "headers" => Some(Self::Headers),
            "body" => Some(Self::Body),
            "results" => Some(Self::Results),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// One block entry returned by `lmr_getBlocks` (`SPEC-05 §3.4`).
#[derive(Clone, Debug)]
pub struct BlockPageItem {
    pub height: u64,
    pub header_hash: Hash32,
    pub header: BlockHeader,
    pub finality_cert: FinalityCert,
    pub body_opt: Option<BlockBody>,
    pub executed_records_opt: Option<Vec<TxExecutionRecord>>,
    pub state_deltas_opt: Option<Vec<StateLeafMutation>>,
}

#[derive(Clone, Debug)]
pub struct BlocksRangeSnapshot {
    pub blocks: Vec<BlockPageItem>,
    pub next_height_opt: Option<u64>,
}

/// Structured RPC tx validation / submission error mapped directly to `SPEC-05 §2.3` error codes.
#[derive(Clone, Debug)]
pub enum RpcTxError {
    BadTxOrSource {
        message: String,
        stderr_preview: Option<String>,
    },
    InsufficientFunds {
        required_lemma: Lemma,
        balance_lemma: Lemma,
        message: String,
    },
    ForbiddenNamespace(String),
    SequenceConflict {
        message: String,
        expected_seq: u64,
        expires_at_block: Option<u64>,
    },
    StateConflict(String),
    PayloadTooLarge(String),
    RateLimited(String),
    ChainHalted(String),
}

/// Result of `lmr_preflightTx` (`SPEC-05 §3.2`).
#[derive(Clone, Debug)]
pub struct PreflightResult {
    pub ok: bool,
    pub estimated_fee_lemma: Lemma,
    pub tx_cid_opt: Option<Hash32>,
    pub warnings: Vec<String>,
    pub error_opt: Option<RpcTxError>,
    pub stderr_preview: Option<String>,
}

/// Summary returned by `admin_getNodeInfo` (`SPEC-05 §6`).
#[derive(Clone, Debug)]
pub struct AdminNodeInfo {
    pub node_id: NodeId,
    pub endpoint_id: EndpointId,
    pub network: Network,
    pub latest_height: u64,
    pub is_archive: bool,
    pub serve_snapshots: bool,
    pub serve_catalog: bool,
    pub bundle_interval: u64,
    pub connected_peers: usize,
    pub sealed_sectors: u64,
    pub pack_files: usize,
    pub tail_zst_bytes: u64,
    pub hot_cache_bytes: usize,
    pub staging_bytes: usize,
    pub retained_bundles: BTreeMap<&'static str, Vec<u64>>,
    pub in_roster: bool,
    pub leave_deferred: bool,
    pub lease_until_block: Option<u64>,
    pub earned_bond_lemma: Lemma,
    pub unbond_unlock_block: Option<u64>,
    pub unbond_amount_lemma: Option<Lemma>,
}

/// Default and hard maximum peer count returned by public `lmr_getPeers` (`SPEC-05 §3.1`).
pub const DEFAULT_PUBLIC_PEERS_LIMIT: usize = 256;
pub const MAX_PUBLIC_PEERS_LIMIT: usize = 512;

/// Minimal public peer summary returned by `lmr_getPeers` (`SPEC-05 §3.1`).
/// Deliberately omits direct IP addresses, `EndpointId`, and RTT to avoid public DDoS recon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicPeerInfo {
    pub node_id: NodeId,
    pub role: &'static str, // "archive" | "validator" | "observer"
    pub software_version: Option<String>,
    pub connected: bool,
    pub last_seen_unix_ms: u64,
}

/// Per-peer summary returned by `admin_getPeers` (`SPEC-05 §6`).
#[derive(Clone, Debug)]
pub struct AdminPeerInfo {
    pub node_id: NodeId,
    pub endpoint_id_opt: Option<EndpointId>,
    pub rtt_ms: f64,
    pub is_archive: bool,
    pub software_version_opt: Option<String>,
}

/// Complete point-in-time node telemetry snapshot exported via Prometheus `/metrics`.
#[derive(Clone, Debug)]
pub struct PrometheusMetricsSnapshot {
    pub network: Network,
    pub is_archive: bool,
    pub latest_height: u64,
    pub current_epoch: u64,
    pub chain_halted: bool,
    pub safety_halted: bool,
    pub bft_round: u32,
    pub active_roster_count: usize,
    pub active_archive_count: usize,
    pub unknown_lip_alerts_count: usize,
    pub base_rate_lemma: Lemma,
    pub ema_base_rate_lemma: Lemma,
    pub transfer_fee_lemma: Lemma,
    pub connected_peers: usize,
    pub roster_peer_versions: BTreeMap<String, usize>,
    pub peer_scores: PeerScoreSummary,
    pub pending_ledger_txs: usize,
    pub pending_records: usize,
    pub pending_disputes: usize,
    pub in_flight_verifies: usize,
    pub sealed_sectors: u64,
    pub pack_files: usize,
    pub tail_zst_bytes: u64,
    pub hot_cache_bytes: usize,
    pub staging_bytes: usize,
    pub blocks_committed: u64,
    pub handshakes_ok: u64,
    pub handshakes_rejected: u64,
    pub relay_only_rejected: u64,
    pub shards_pushed_ok: u64,
    pub shards_rejected_invalid: u64,
    pub shard_pulls_sent: u64,
    pub shard_pulls_timeout: u64,
    pub block_fallbacks_0x74: u64,
    pub gossip_blk_received: u64,
    pub gossip_blk_lagged: u64,
    pub gossip_tx_received: u64,
    pub gossip_tx_lagged: u64,
    pub committee_proposes_handled: u64,
    pub committee_records_sealed: u64,
    pub committee_attempt_escalations: u64,
    pub da_pushes_received: u64,
    pub da_receipts_signed: u64,
    pub archive_audits_sent: u64,
    pub archive_audits_verified: u64,
    pub source_pulls_0x72: u64,
    pub double_signs_detected: u64,
    pub heartbeats_sent: u64,
}

/// Cloneable handle connecting `LiveP2pNode` to the Public HTTP/WS RPC and Admin servers.
#[derive(Clone)]
pub struct LiveNodeHandle {
    inner: Arc<NodeInner>,
}

impl LiveNodeHandle {
    pub(super) fn new(inner: Arc<NodeInner>) -> Self {
        Self { inner }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<NodeEvent> {
        self.inner.event_tx.subscribe()
    }

    pub fn subscribe_header_events(&self) -> broadcast::Receiver<NodeEvent> {
        self.inner.header_event_tx.subscribe()
    }
}
