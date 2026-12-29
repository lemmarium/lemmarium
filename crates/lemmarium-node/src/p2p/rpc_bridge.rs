//! Bridge layer exposing clean, cloneable `LiveNodeHandle` query/submit/event APIs
//! to the Public JSON-RPC 2.0 / WS server (`rpc`) and Isolated Local Admin server (`admin`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use iroh::EndpointId;
use lemmarium_crypto::{AuthPubKey, Hash32, NodeId, WalletId, sha256, verify_auth_sig};
use lemmarium_protocol::bundles::{
    PreflightStaticError, StubStateStatus, scan_static_escapes, validate_module_namespace,
    wallet_concurrency_window,
};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::consensus::{consume_window64, resolve_wallet_pubkey};
use lemmarium_protocol::economics::{
    calc_decompose_sincerity, calc_min_goal_escrow, calc_required_challenge_bond,
    calc_required_commit_deposit, calc_storage_rate_per_kib, calc_transfer_fee_lemma,
};
use lemmarium_protocol::executor::{BlockHistoryView, bft_quorum_for_roster};
use lemmarium_protocol::lean_canon::verify_canonical_source;
use lemmarium_protocol::merkle::{SmtProof, chunk_root};
use lemmarium_protocol::state_leaves::{
    CaseLeaf, CommitLeaf, GasSingletonLeaf, GoalLeaf, LipStateLeaf, PREFIX_DA_CONFIRMED,
    PREFIX_LIP_STATE, PREFIX_REJECT, PREFIX_STUB, PREFIX_WALLET, PayoutPlanLeaf, RejectLeaf,
    RouteLeaf, StubLeaf, U64Leaf, WalletLeaf, key_gas_singleton, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchiveSealCommitment, Block, BlockBody, BlockHeader, CommitteeOutcome, FinalityCert, Lemma,
    Network, TxEnvelope, TxExecutionRecord, TxHeader, TxPayloadHead,
};
use tokio::sync::broadcast;

use crate::archive::{SourceLookupOutcome, decode_wire_zstd};
use crate::bundles::{BundleConfig, BundleKind, BundleLookupError, BundleManifest, BundleStore};
use crate::p2p::node::{
    NodeCore, NodeInner, RpcTrackedTx, maybe_seal_new_sectors_and_heartbeat,
    seal_pending_sectors_inner, submit_tx_envelope_inner,
};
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
    Internal(String),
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
}

/// Per-peer summary returned by `admin_getPeers` (`SPEC-05 §6`).
#[derive(Clone, Debug)]
pub struct AdminPeerInfo {
    pub node_id: NodeId,
    pub endpoint_id_opt: Option<EndpointId>,
    pub rtt_ms: f64,
    pub is_archive: bool,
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

    pub fn node_id(&self) -> NodeId {
        self.inner.node_id
    }

    pub fn data_dir(&self) -> Option<PathBuf> {
        self.inner.data_dir.clone()
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<NodeEvent> {
        self.inner.event_tx.subscribe()
    }

    pub fn configure_bundles(&self, cfg: BundleConfig) {
        let mut core = self.inner.core.lock().unwrap();
        core.bundles = BundleStore::new(self.inner.data_dir.clone(), cfg);
    }

    pub fn latest_height(&self) -> u64 {
        self.inner.core.lock().unwrap().store.latest_height()
    }

    pub fn get_header_and_cert(&self, height: u64) -> Option<(BlockHeader, FinalityCert)> {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .get_header_and_cert(height)
            .ok()
            .flatten()
    }

    pub async fn status_snapshot(&self) -> NodeStatusSnapshot {
        let connected_peers = self.inner.peers.read().await.len();
        let core = self.inner.core.lock().unwrap();
        let h = core.store.latest_height();
        let h_next = h + 1;
        let params = core.store.params_at(h_next);
        let meta = core.store.block_meta(h).expect("tip block_meta");
        let roster = core.store.roster_at(h).unwrap_or_default();
        let active_foundations = core.store.active_foundations_at(h_next);
        let supported_foundations = roster
            .get(&self.inner.node_id)
            .map(|l| l.supported_foundations_sorted.clone())
            .unwrap_or_else(|| active_foundations.clone());
        let gas = core
            .store
            .get_leaf(StateTreeId::Gas, &key_gas_singleton())
            .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok());
        let active_archive_count = gas
            .as_ref()
            .map(|g| g.active_archives_sorted.len())
            .unwrap_or_else(|| roster.values().filter(|l| l.is_archive).count());
        let chain_halted = bft_quorum_for_roster(self.inner.network, &params, roster.len())
            .is_none()
            || active_foundations.is_empty();
        let unknown_lip_alerts = compute_unknown_lip_alerts(&core, h, &roster, &params);
        let bundle_cfg = core.bundles.config();

        NodeStatusSnapshot {
            ok: !chain_halted,
            chain_halted,
            is_archive: self.inner.is_archive,
            serve_snapshots: bundle_cfg.serve_snapshots,
            serve_catalog: bundle_cfg.serve_catalog || bundle_cfg.serve_snapshots,
            connected_peers,
            supported_foundations,
            network: self.inner.network,
            genesis_hash: self.inner.genesis_hash,
            chain_context_hash: core.store.active_chain_hash(h_next),
            latest_height: h,
            latest_header_hash: meta.header_hash,
            recommended_block_ref: h,
            tx_inclusion_window_blocks: params.tx_inclusion_window_blocks,
            active_roster_count: roster.len(),
            active_archive_count,
            enabled_sig_algs: params.enabled_sig_algs,
            active_foundations,
            base_rate: meta.next_base_rate,
            ema_base_rate: meta.next_ema_base_rate,
            transfer_fee: meta.next_transfer_fee_lemma,
            unknown_lip_alerts,
        }
    }

    pub fn account_info(&self, wallet: &WalletId) -> AccountInfoSnapshot {
        let mut core = self.inner.core.lock().unwrap();
        prune_expired_rpc_tracked(&mut core, &self.inner.event_tx);
        let h = core.store.latest_height();
        let base_rate = core
            .store
            .block_meta(h)
            .map(|m| m.next_base_rate)
            .unwrap_or(lemmarium_protocol::params::MIN_BASE_RATE_LEMMA);
        let leaf = core
            .store
            .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, wallet))
            .and_then(|raw| WalletLeaf::decode_canonical(&raw).ok())
            .unwrap_or_default();
        let mut pending_seqs: Vec<u64> = core
            .rpc_seq_locks
            .keys()
            .filter(|(w, _)| w == wallet)
            .map(|(_, seq)| *seq)
            .collect();
        pending_seqs.sort_unstable();
        pending_seqs.dedup();
        let recommended_window_w = wallet_concurrency_window(leaf.balance, base_rate);
        AccountInfoSnapshot {
            wallet: *wallet,
            balance_lemma: leaf.balance,
            base_seq: leaf.base_seq,
            seq_bitmap_u64: leaf.bitmap,
            pubkey_cached: leaf.auth_pubkey_opt.is_some(),
            auth_pubkey_opt: leaf.auth_pubkey_opt,
            recommended_window_w,
            pending_seqs,
        }
    }

    pub fn goal_info(&self, goal_id: &str) -> Result<Option<GoalInfoSnapshot>, String> {
        let core = self.inner.core.lock().unwrap();
        let Some((goal_leaf, stmt_raw_opt, routes, active_commits, blocking_cases, payout_plans)) =
            core.store
                .get_goal_details(goal_id)
                .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        let statement_utf8_opt = stmt_raw_opt.and_then(|b| String::from_utf8(b).ok());
        Ok(Some(GoalInfoSnapshot {
            goal_id: goal_id.to_string(),
            goal_leaf,
            statement_utf8_opt,
            routes,
            active_commits,
            blocking_cases,
            payout_plans,
        }))
    }

    pub fn stub_info(
        &self,
        key: StubLookupKey,
        include_stub: bool,
        include_proof: bool,
    ) -> Result<StubInfoSnapshot, String> {
        let core = self.inner.core.lock().unwrap();
        let at_height = core.store.latest_height();

        let resolved_cid_opt = match &key {
            StubLookupKey::TxCid(cid) => Some(*cid),
            StubLookupKey::ModuleName(name) => core.store.resolve_module_lock(name),
            StubLookupKey::DeclFqn(fqn) => core.store.resolve_decl_lock(fqn),
        };

        let Some(tx_cid) = resolved_cid_opt else {
            // Module / decl lock not present on-chain
            let smt_proof_opt = if include_proof {
                match &key {
                    StubLookupKey::ModuleName(name) => Some(core.store.prove_leaf(
                        StateTreeId::Stubs,
                        &lemmarium_protocol::state_leaves::key_str(
                            lemmarium_protocol::state_leaves::PREFIX_MODULE_LOCK,
                            name,
                        ),
                    )),
                    StubLookupKey::DeclFqn(fqn) => Some(core.store.prove_leaf(
                        StateTreeId::Stubs,
                        &lemmarium_protocol::state_leaves::key_str(
                            lemmarium_protocol::state_leaves::PREFIX_DECL_LOCK,
                            fqn,
                        ),
                    )),
                    StubLookupKey::TxCid(_) => None,
                }
            } else {
                None
            };
            return Ok(StubInfoSnapshot {
                found: false,
                tx_cid_opt: None,
                at_height,
                state_status: StubStateStatus::Unknown,
                stub_leaf_opt: None,
                stub_lean_utf8_opt: None,
                active_patch_cid_opt: None,
                patch_stub_leaf_opt: None,
                da_confirmed_block_opt: None,
                smt_proof_opt,
                patch_smt_proof_opt: None,
                da_smt_proof_opt: None,
                preconfirm_record_opt: None,
            });
        };

        let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
        let stub_leaf_opt = core
            .store
            .get_leaf(StateTreeId::Stubs, &stub_key)
            .and_then(|raw| decode_strict_cbor(&raw).ok())
            .and_then(|cv| StubLeaf::from_cbor(&cv).ok());

        let smt_proof_opt = if include_proof {
            Some(core.store.prove_leaf(StateTreeId::Stubs, &stub_key))
        } else {
            None
        };

        let Some(orig_leaf) = stub_leaf_opt else {
            // Not in `0x11` yet: check preconfirmed `0x80` pending_records!
            if let Some(rec) = core.pending_records.get(&tx_cid)
                && rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS
            {
                let stub_utf8 = if include_stub {
                    rec.stub_lean_zstd
                        .as_deref()
                        .and_then(|z| decode_wire_zstd(z, 65_536).ok())
                        .and_then(|b| String::from_utf8(b).ok())
                } else {
                    None
                };
                return Ok(StubInfoSnapshot {
                    found: true,
                    tx_cid_opt: Some(tx_cid),
                    at_height,
                    state_status: StubStateStatus::Preconfirmed,
                    stub_leaf_opt: None,
                    stub_lean_utf8_opt: stub_utf8,
                    active_patch_cid_opt: None,
                    patch_stub_leaf_opt: None,
                    da_confirmed_block_opt: None,
                    smt_proof_opt,
                    patch_smt_proof_opt: None,
                    da_smt_proof_opt: None,
                    preconfirm_record_opt: Some(rec.clone()),
                });
            }
            return Ok(StubInfoSnapshot {
                found: false,
                tx_cid_opt: Some(tx_cid),
                at_height,
                state_status: StubStateStatus::Unknown,
                stub_leaf_opt: None,
                stub_lean_utf8_opt: None,
                active_patch_cid_opt: None,
                patch_stub_leaf_opt: None,
                da_confirmed_block_opt: None,
                smt_proof_opt,
                patch_smt_proof_opt: None,
                da_smt_proof_opt: None,
                preconfirm_record_opt: None,
            });
        };

        let state_status = StubStateStatus::from_stub_leaf(&orig_leaf);
        let active_patch_cid_opt = orig_leaf.active_patch_cid_opt;
        let effective_cid = active_patch_cid_opt.unwrap_or(tx_cid);

        let (patch_stub_leaf_opt, patch_smt_proof_opt) = if let Some(patch_cid) = active_patch_cid_opt
        {
            let pk = key_hash32(PREFIX_STUB, &patch_cid);
            let pleaf = core
                .store
                .get_leaf(StateTreeId::Stubs, &pk)
                .and_then(|raw| decode_strict_cbor(&raw).ok())
                .and_then(|cv| StubLeaf::from_cbor(&cv).ok());
            let pproof = if include_proof {
                Some(core.store.prove_leaf(StateTreeId::Stubs, &pk))
            } else {
                None
            };
            (pleaf, pproof)
        } else {
            (None, None)
        };

        let stub_lean_utf8_opt = if include_stub
            && matches!(state_status, StubStateStatus::Finalized | StubStateStatus::Healed)
        {
            core.store
                .get_active_stub_utf8(&effective_cid)
                .map_err(|e| e.to_string())?
                .and_then(|b| String::from_utf8(b).ok())
        } else {
            None
        };

        let da_key = key_hash32(PREFIX_DA_CONFIRMED, &effective_cid);
        let da_confirmed_block_opt = core
            .store
            .get_leaf(StateTreeId::Stubs, &da_key)
            .and_then(|raw| decode_strict_cbor(&raw).ok())
            .and_then(|cv| U64Leaf::from_cbor(&cv).ok())
            .map(|u| u.0);
        let da_smt_proof_opt = if include_proof && da_confirmed_block_opt.is_some() {
            Some(core.store.prove_leaf(StateTreeId::Stubs, &da_key))
        } else {
            None
        };

        Ok(StubInfoSnapshot {
            found: true,
            tx_cid_opt: Some(tx_cid),
            at_height,
            state_status,
            stub_leaf_opt: Some(orig_leaf),
            stub_lean_utf8_opt,
            active_patch_cid_opt,
            patch_stub_leaf_opt,
            da_confirmed_block_opt,
            smt_proof_opt,
            patch_smt_proof_opt,
            da_smt_proof_opt,
            preconfirm_record_opt: None,
        })
    }

    pub fn source_info(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
    ) -> Result<SourceInfoOutcome, String> {
        let core = self.inner.core.lock().unwrap();
        let item_opt = core
            .store
            .get_archivable_item_by_key(tx_cid, blob_index)
            .map_err(|e| e.to_string())?;
        let known_in_index = item_opt.is_some();

        match core
            .archive
            .serve_want_source(tx_cid, blob_index, known_in_index)
            .map_err(|e| e.to_string())?
        {
            SourceLookupOutcome::Hit(resp) => {
                let raw = match resp.blob_zstd {
                    Some(z) => {
                        let cap = item_opt
                            .as_ref()
                            .map(|i| i.raw_bytes as usize)
                            .unwrap_or(262_144);
                        decode_wire_zstd(&z, cap).map_err(|e| e.to_string())?
                    }
                    None => return Ok(SourceInfoOutcome::NotFound),
                };
                let (content_role, raw_bytes, croot) = if let Some(it) = item_opt {
                    (it.content_role, it.raw_bytes, it.chunk_root)
                } else {
                    (
                        1,
                        raw.len() as u32,
                        chunk_root(&raw).map_err(|e| e.to_string())?,
                    )
                };
                let source_utf8 = String::from_utf8(raw)
                    .map_err(|_| "archived source blob is not valid UTF-8".to_string())?;
                Ok(SourceInfoOutcome::Hit {
                    tx_cid: *tx_cid,
                    blob_index,
                    content_role,
                    raw_bytes,
                    chunk_root: croot,
                    source_utf8,
                })
            }
            SourceLookupOutcome::Evicted(_) => {
                let Some(it) = item_opt else {
                    return Ok(SourceInfoOutcome::NotFound);
                };
                Ok(SourceInfoOutcome::Evicted {
                    tx_cid: *tx_cid,
                    blob_index,
                    content_role: it.content_role,
                    raw_bytes: it.raw_bytes,
                    chunk_root: it.chunk_root,
                })
            }
            SourceLookupOutcome::NotFound => Ok(SourceInfoOutcome::NotFound),
        }
    }

    pub fn tx_info(&self, tx_cid: &Hash32) -> Result<Option<TxInfoSnapshot>, String> {
        let mut core = self.inner.core.lock().unwrap();
        prune_expired_rpc_tracked(&mut core, &self.inner.event_tx);
        let stderr_preview = core
            .rpc_tracked
            .get(tx_cid)
            .and_then(|t| t.stderr_preview.clone());

        // 1. Check committed `0x11` StubLeaf (covers finalized compile txs + revoked/tainted/healed)
        if let Some(raw) = core
            .store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, tx_cid))
            && let Ok(cv) = decode_strict_cbor(&raw)
            && let Ok(leaf) = StubLeaf::from_cbor(&cv)
        {
            let rec_with_h = core
                .store
                .get_tx_record_with_height(tx_cid)
                .map_err(|e| e.to_string())?;
            let (included_block, execution_record_opt) = match rec_with_h {
                Some((h, rec)) => (Some(h), Some(rec)),
                None => (
                    core.store
                        .get_tx_index(tx_cid)
                        .map_err(|e| e.to_string())?
                        .map(|(h, _)| h),
                    None,
                ),
            };
            let effective_cid = leaf.active_patch_cid_opt.unwrap_or(*tx_cid);
            let da_confirmed_block = core
                .store
                .get_leaf(
                    StateTreeId::Stubs,
                    &key_hash32(PREFIX_DA_CONFIRMED, &effective_cid),
                )
                .and_then(|r| decode_strict_cbor(&r).ok())
                .and_then(|c| U64Leaf::from_cbor(&c).ok())
                .map(|u| u.0);
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: StubStateStatus::from_stub_leaf(&leaf).as_str().to_string(),
                included_block,
                da_confirmed: da_confirmed_block.is_some(),
                da_confirmed_block,
                execution_record_opt,
                stderr_preview,
            }));
        }

        // 2. Check committed `0x15` RejectLeaf (`REJECTED` vs `REJECTED_REVOKED` when `reject_kind == 0`)
        if let Some(raw) = core
            .store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, tx_cid))
            && let Ok(cv) = decode_strict_cbor(&raw)
            && let Ok(rleaf) = RejectLeaf::from_cbor(&cv)
        {
            let status = if rleaf.reject_kind == 0 {
                "REJECTED_REVOKED"
            } else {
                "REJECTED"
            };
            let execution_record_opt = core
                .store
                .get_tx_record(tx_cid)
                .map_err(|e| e.to_string())?;
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: status.to_string(),
                included_block: Some(rleaf.included_block),
                da_confirmed: false,
                da_confirmed_block: None,
                execution_record_opt,
                stderr_preview,
            }));
        }

        // 3. Check O(1) `tx_index` (committed direct ledger txs & filed disputes)
        if let Some((inc_h, _)) = core
            .store
            .get_tx_index(tx_cid)
            .map_err(|e| e.to_string())?
        {
            let execution_record_opt = core
                .store
                .get_tx_record(tx_cid)
                .map_err(|e| e.to_string())?;
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: "FINALIZED".to_string(),
                included_block: Some(inc_h),
                da_confirmed: false,
                da_confirmed_block: None,
                execution_record_opt,
                stderr_preview,
            }));
        }

        // 4. Check preconfirmed `0x80` / `0x81` in `pending_records`
        if let Some(rec) = core.pending_records.get(tx_cid) {
            let status = if rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
                "PRECONFIRMED"
            } else {
                "REJECTED_UNINCLUDED"
            };
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: status.to_string(),
                included_block: None,
                da_confirmed: false,
                da_confirmed_block: None,
                execution_record_opt: Some(rec.clone()),
                stderr_preview,
            }));
        }

        // 5. Check in-committee / queued / expired mempools & RPC tracker
        if core.committee_escalations.contains_key(tx_cid) {
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: "IN_COMMITTEE".to_string(),
                included_block: None,
                da_confirmed: false,
                da_confirmed_block: None,
                execution_record_opt: None,
                stderr_preview,
            }));
        }
        if core.pending_ledger_txs.iter().any(|t| &t.tx_cid() == tx_cid)
            || core.pending_disputes.iter().any(|t| &t.tx_cid() == tx_cid)
        {
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: "QUEUED_RPC".to_string(),
                included_block: None,
                da_confirmed: false,
                da_confirmed_block: None,
                execution_record_opt: None,
                stderr_preview,
            }));
        }
        if let Some(tr) = core.rpc_tracked.get(tx_cid) {
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: tr.status.clone(),
                included_block: None,
                da_confirmed: false,
                da_confirmed_block: None,
                execution_record_opt: None,
                stderr_preview: tr.stderr_preview.clone(),
            }));
        }

        Ok(None)
    }

    pub fn blocks_range(
        &self,
        from_height_opt: Option<u64>,
        count: usize,
        detail: BlockDetailMode,
    ) -> Result<BlocksRangeSnapshot, String> {
        let core = self.inner.core.lock().unwrap();
        let latest = core.store.latest_height();
        let start = match from_height_opt {
            Some(h) => h,
            None => latest,
        };
        if start == 0 || start > latest {
            return Ok(BlocksRangeSnapshot {
                blocks: Vec::new(),
                next_height_opt: None,
            });
        }
        let soft_cap_bytes: usize = 4 * 1024 * 1024;
        let first_block_floor_bytes: usize = 8 * 1024 * 1024;
        let mut approx_bytes = 0usize;
        let mut blocks = Vec::new();
        let mut cur = start;

        while blocks.len() < count && cur <= latest {
            let item = match detail {
                BlockDetailMode::Headers => {
                    let Some((header, finality_cert)) = core
                        .store
                        .get_header_and_cert(cur)
                        .map_err(|e| e.to_string())?
                    else {
                        break;
                    };
                    let est = header.encode_canonical().len() + finality_cert.encode_canonical().len();
                    approx_bytes += est;
                    BlockPageItem {
                        height: cur,
                        header_hash: header.header_hash(),
                        header,
                        finality_cert,
                        body_opt: None,
                        executed_records_opt: None,
                        state_deltas_opt: None,
                    }
                }
                BlockDetailMode::Body => {
                    let Some(Block {
                        header,
                        body,
                        finality_cert,
                    }) = core.store.get_block(cur).map_err(|e| e.to_string())?
                    else {
                        break;
                    };
                    let est = header.encode_canonical().len()
                        + body.encode_canonical().len()
                        + finality_cert.encode_canonical().len();
                    if !blocks.is_empty() && approx_bytes + est > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_floor_bytes {
                        return Err("single block exceeds 8 MiB response ceiling".into());
                    }
                    approx_bytes += est;
                    BlockPageItem {
                        height: cur,
                        header_hash: header.header_hash(),
                        header,
                        finality_cert,
                        body_opt: Some(body),
                        executed_records_opt: None,
                        state_deltas_opt: None,
                    }
                }
                BlockDetailMode::Results => {
                    let Some((header, finality_cert)) = core
                        .store
                        .get_header_and_cert(cur)
                        .map_err(|e| e.to_string())?
                    else {
                        break;
                    };
                    let records = core
                        .store
                        .get_block_tx_records(cur)
                        .map_err(|e| e.to_string())?;
                    let deltas = core
                        .store
                        .get_block_state_deltas(cur)
                        .map_err(|e| e.to_string())?;
                    let est: usize = header.encode_canonical().len()
                        + finality_cert.encode_canonical().len()
                        + records
                            .iter()
                            .map(|r| r.encode_canonical().len())
                            .sum::<usize>()
                        + deltas
                            .iter()
                            .map(|(_, k, v)| k.len() + v.as_ref().map_or(0, Vec::len))
                            .sum::<usize>();
                    if !blocks.is_empty() && approx_bytes + est > soft_cap_bytes {
                        break;
                    }
                    approx_bytes += est;
                    BlockPageItem {
                        height: cur,
                        header_hash: header.header_hash(),
                        header,
                        finality_cert,
                        body_opt: None,
                        executed_records_opt: Some(records),
                        state_deltas_opt: Some(deltas),
                    }
                }
                BlockDetailMode::Full => {
                    let Some(Block {
                        header,
                        body,
                        finality_cert,
                    }) = core.store.get_block(cur).map_err(|e| e.to_string())?
                    else {
                        break;
                    };
                    let records = core
                        .store
                        .get_block_tx_records(cur)
                        .map_err(|e| e.to_string())?;
                    let deltas = core
                        .store
                        .get_block_state_deltas(cur)
                        .map_err(|e| e.to_string())?;
                    let est: usize = header.encode_canonical().len()
                        + body.encode_canonical().len()
                        + finality_cert.encode_canonical().len()
                        + records
                            .iter()
                            .map(|r| r.encode_canonical().len())
                            .sum::<usize>()
                        + deltas
                            .iter()
                            .map(|(_, k, v)| k.len() + v.as_ref().map_or(0, Vec::len))
                            .sum::<usize>();
                    if !blocks.is_empty() && approx_bytes + est > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_floor_bytes {
                        return Err("single full block exceeds 8 MiB response ceiling".into());
                    }
                    approx_bytes += est;
                    BlockPageItem {
                        height: cur,
                        header_hash: header.header_hash(),
                        header,
                        finality_cert,
                        body_opt: Some(body),
                        executed_records_opt: Some(records),
                        state_deltas_opt: Some(deltas),
                    }
                }
            };
            blocks.push(item);
            cur += 1;
        }

        let next_height_opt = if from_height_opt.is_some() && cur <= latest && !blocks.is_empty() {
            Some(cur)
        } else {
            None
        };
        Ok(BlocksRangeSnapshot {
            blocks,
            next_height_opt,
        })
    }

    pub fn get_bundle_manifest(
        &self,
        kind: BundleKind,
        height_opt: Option<u64>,
    ) -> Result<BundleManifest, BundleLookupError> {
        let core = self.inner.core.lock().unwrap();
        core.bundles.get_manifest(kind, height_opt)
    }

    pub fn get_bundle_chunk(
        &self,
        kind: BundleKind,
        height: u64,
        index: usize,
    ) -> Result<Vec<u8>, BundleLookupError> {
        let core = self.inner.core.lock().unwrap();
        core.bundles.get_chunk(kind, height, index)
    }

    pub fn export_bundle_now(&self, kind: BundleKind) -> Result<BundleManifest, String> {
        let mut core = self.inner.core.lock().unwrap();
        let NodeCore {
            bundles,
            store,
            archive,
            ..
        } = &mut *core;
        bundles
            .export_bundle(kind, store, Some(archive))
            .map_err(|e| e.to_string())
    }

    pub async fn seal_pending_sectors_now(
        &self,
    ) -> Result<(u64, Option<ArchiveSealCommitment>), String> {
        if !self.inner.is_archive {
            return Err("node is not an archive node".into());
        }
        let res = seal_pending_sectors_inner(&self.inner)?;
        maybe_seal_new_sectors_and_heartbeat(self.inner.clone()).await;
        Ok(res)
    }

    pub async fn admin_node_info(&self) -> AdminNodeInfo {
        let connected_peers = self.inner.peers.read().await.len();
        let core = self.inner.core.lock().unwrap();
        let cfg = core.bundles.config();
        AdminNodeInfo {
            node_id: self.inner.node_id,
            endpoint_id: self.inner.endpoint_id,
            network: self.inner.network,
            latest_height: core.store.latest_height(),
            is_archive: self.inner.is_archive,
            serve_snapshots: cfg.serve_snapshots,
            serve_catalog: cfg.serve_catalog || cfg.serve_snapshots,
            bundle_interval: cfg.bundle_interval,
            connected_peers,
            sealed_sectors: core.archive.sealed_sector_count(),
            pack_files: core.archive.pack_file_count(),
            tail_zst_bytes: core.archive.tail_zst_bytes(),
            hot_cache_bytes: core.archive.hot_cache_bytes(),
            staging_bytes: core.archive.staging_bytes(),
            retained_bundles: core.bundles.retained_summary(),
        }
    }

    pub async fn admin_peers_info(&self) -> Vec<AdminPeerInfo> {
        let peer_ids: Vec<NodeId> = self.inner.peers.read().await.keys().copied().collect();
        let endpoints = self.inner.known_endpoints.read().await;
        let core = self.inner.core.lock().unwrap();
        let mut out = Vec::with_capacity(peer_ids.len());
        for nid in peer_ids {
            out.push(AdminPeerInfo {
                node_id: nid,
                endpoint_id_opt: endpoints.get(&nid).copied(),
                rtt_ms: core.geo.rtt_ms(&nid),
                is_archive: core.archive_peers.contains(&nid),
            });
        }
        out.sort_by_key(|p| p.node_id);
        out
    }

    /// Stateless preflight inspection (`SPEC-05 §3.2 lmr_preflightTx`).
    pub fn preflight_tx(
        &self,
        header: &TxHeader,
        blobs_zstd: &[Vec<u8>],
        allow_unsigned_draft: bool,
    ) -> PreflightResult {
        let mut core = self.inner.core.lock().unwrap();
        prune_expired_rpc_tracked(&mut core, &self.inner.event_tx);
        let mut warnings = Vec::new();
        let tx_cid = header.tx_cid();
        let estimated_fee_lemma = estimate_tx_fee(&core, header);

        match validate_rpc_tx_common(
            &core,
            self.inner.network,
            header,
            blobs_zstd,
            allow_unsigned_draft,
            &mut warnings,
        ) {
            Ok(_) => PreflightResult {
                ok: true,
                estimated_fee_lemma,
                tx_cid_opt: Some(tx_cid),
                warnings,
                error_opt: None,
                stderr_preview: None,
            },
            Err(err) => {
                let stderr_preview = match &err {
                    RpcTxError::BadTxOrSource { stderr_preview, .. } => stderr_preview.clone(),
                    _ => None,
                };
                PreflightResult {
                    ok: false,
                    estimated_fee_lemma,
                    tx_cid_opt: Some(tx_cid),
                    warnings,
                    error_opt: Some(err),
                    stderr_preview,
                }
            }
        }
    }

    /// Strict `SPEC-05 §3.2 lmr_sendTx` admission, `N07` sequence lock & live QUIC broadcast!
    pub async fn submit_rpc_tx(
        &self,
        env: TxEnvelope,
    ) -> Result<(Hash32, &'static str), RpcTxError> {
        let tx_cid = env.header.tx_cid();
        let is_compile = env.header.payload_head.is_compile_tx();

        // Phase 1: Atomic N07 idempotency / conflict / W(w) / full validation under lock
        {
            let mut core = self.inner.core.lock().unwrap();
            prune_expired_rpc_tracked(&mut core, &self.inner.event_tx);
            let h = core.store.latest_height();
            let h_next = h + 1;
            let params_next = core.store.params_at(h_next);
            let roster = core.store.roster_at(h).unwrap_or_default();
            if bft_quorum_for_roster(self.inner.network, &params_next, roster.len()).is_none() {
                return Err(RpcTxError::ChainHalted(
                    "chain halted: insufficient independent roster seats".into(),
                ));
            }

            // Idempotent same-tx_cid resubmit -> ALREADY_KNOWN (`SPEC-05 §3.2`)
            if core.rpc_tracked.contains_key(&tx_cid)
                || core.pending_records.contains_key(&tx_cid)
                || core.pending_ledger_txs.iter().any(|t| t.tx_cid() == tx_cid)
                || core.pending_disputes.iter().any(|t| t.tx_cid() == tx_cid)
                || core.store.get_tx_index(&tx_cid).ok().flatten().is_some()
            {
                return Ok((tx_cid, "ALREADY_KNOWN"));
            }

            let mut warnings = Vec::new();
            validate_rpc_tx_common(
                &core,
                self.inner.network,
                &env.header,
                &env.blobs,
                false,
                &mut warnings,
            )?;

            // Record N07 `(sender, seq_num)` lock until `block_ref + inclusion_window`
            let ref_params = core.store.params_at(env.header.block_ref.max(1));
            let expires_at_block = env
                .header
                .block_ref
                .saturating_add(ref_params.tx_inclusion_window_blocks);
            let init_status = if is_compile {
                "IN_COMMITTEE"
            } else {
                "QUEUED_RPC"
            };
            core.rpc_seq_locks
                .insert((env.header.sender, env.header.seq_num), tx_cid);
            core.rpc_tracked.insert(
                tx_cid,
                RpcTrackedTx {
                    sender: env.header.sender,
                    seq_num: env.header.seq_num,
                    expires_at_block,
                    in_flight_compile: is_compile,
                    status: init_status.to_string(),
                    stderr_preview: None,
                },
            );
            let _ = self.inner.event_tx.send(NodeEvent::TxStatus {
                tx_cid,
                status: init_status.to_string(),
                included_block: None,
                da_confirmed: false,
            });
        }

        // Phase 2: Broadcast over live QUIC network (`0x64` / `0x50` + `0x77`)
        if let Err(err_msg) = submit_tx_envelope_inner(self.inner.clone(), env.clone()).await {
            // Roll back local N07 lock if live dispatch rejected
            let mut core = self.inner.core.lock().unwrap();
            core.rpc_tracked.remove(&tx_cid);
            let sk = (env.header.sender, env.header.seq_num);
            if core.rpc_seq_locks.get(&sk) == Some(&tx_cid) {
                core.rpc_seq_locks.remove(&sk);
            }
            return Err(RpcTxError::BadTxOrSource {
                message: err_msg,
                stderr_preview: None,
            });
        }

        Ok((tx_cid, "QUEUED_RPC"))
    }
}

/// Immediately release any `rpc_seq_locks` & `W(w)` slots whose inclusion window has passed (`SPEC-05 §3.2 N07`).
pub(super) fn prune_expired_rpc_tracked(
    core: &mut NodeCore,
    event_tx: &broadcast::Sender<NodeEvent>,
) {
    let h_next = core.store.latest_height() + 1;
    let mut expired_cids = Vec::new();
    for (&cid, tr) in &mut core.rpc_tracked {
        if matches!(tr.status.as_str(), "QUEUED_RPC" | "IN_COMMITTEE")
            && h_next > tr.expires_at_block
        {
            tr.in_flight_compile = false;
            tr.status = "EXPIRED".to_string();
            expired_cids.push((cid, tr.sender, tr.seq_num));
        }
    }
    for (cid, sender, seq) in expired_cids {
        if core.rpc_seq_locks.get(&(sender, seq)) == Some(&cid) {
            core.rpc_seq_locks.remove(&(sender, seq));
        }
        let _ = event_tx.send(NodeEvent::TxStatus {
            tx_cid: cid,
            status: "EXPIRED".to_string(),
            included_block: None,
            da_confirmed: false,
        });
    }
    // Bound historical tracker map size
    while core.rpc_tracked.len() > 8192 {
        if let Some((&oldest, _)) = core
            .rpc_tracked
            .iter()
            .find(|(_, t)| !matches!(t.status.as_str(), "QUEUED_RPC" | "IN_COMMITTEE"))
        {
            core.rpc_tracked.remove(&oldest);
        } else {
            break;
        }
    }
}

fn compute_unknown_lip_alerts(
    core: &NodeCore,
    h: u64,
    roster: &BTreeMap<NodeId, lemmarium_protocol::state_leaves::RosterNodeLeaf>,
    params: &lemmarium_protocol::params::ProtocolParams,
) -> Vec<UnknownLipAlert> {
    let mut alerts = Vec::new();
    let mut on_chain_lips: BTreeMap<u32, LipStateLeaf> = BTreeMap::new();
    for (k, v) in core
        .store
        .scan_prefix(StateTreeId::Roster, &[PREFIX_LIP_STATE])
    {
        if k.len() == 5
            && let Ok(cv) = decode_strict_cbor(&v)
            && let Ok(lip) = LipStateLeaf::from_cbor(&cv)
        {
            let lid = u32::from_be_bytes(k[1..5].try_into().unwrap());
            on_chain_lips.insert(lid, lip);
        }
    }

    // Count warmed eligible voters (`SPEC-04 §2.2`)
    let mut eligible = 0u128;
    let mut votes: BTreeMap<u32, u128> = BTreeMap::new();
    for leaf in roster.values() {
        if !leaf.leave_deferred
            && (h + 1).saturating_sub(leaf.joined_block) >= params.blocks_per_epoch
        {
            eligible += 1;
            for &lid in &leaf.supported_features_sorted {
                if lid >= 1 {
                    *votes.entry(lid).or_insert(0) += 1;
                }
            }
        }
    }

    // 1. Check on-chain `0x04` LOCKED_IN / ACTIVE unknown LIPs
    for (&lid, state) in &on_chain_lips {
        if core.lips.known.contains_key(&lid) {
            continue;
        }
        let y = *votes.get(&lid).unwrap_or(&0);
        let support_bps = (y * 10_000)
            .checked_div(eligible)
            .map(|v| v.min(10_000) as u16)
            .unwrap_or(0);
        if state.status == LipStateLeaf::STATUS_ACTIVE {
            alerts.push(UnknownLipAlert {
                lip_id: lid,
                stage: "UPGRADE_REQUIRED",
                support_bps,
                activate_at_epoch_opt: Some(state.activate_at_epoch),
                blocks_remaining_opt: Some(0),
            });
        } else if state.status == LipStateLeaf::STATUS_LOCKED_IN {
            let act_h = state
                .activate_at_epoch
                .saturating_mul(params.blocks_per_epoch);
            alerts.push(UnknownLipAlert {
                lip_id: lid,
                stage: "LOCKED_IN",
                support_bps,
                activate_at_epoch_opt: Some(state.activate_at_epoch),
                blocks_remaining_opt: Some(act_h.saturating_sub(h)),
            });
        }
    }

    // 2. Check signaling unknown LIPs reaching >= 25% (`ADVISORY`)
    for (lid, yes) in votes {
        if core.lips.known.contains_key(&lid) || on_chain_lips.contains_key(&lid) {
            continue;
        }
        if let Some(raw_bps) = (yes * 10_000).checked_div(eligible) {
            let bps = raw_bps.min(10_000) as u16;
            if bps >= 2_500 {
                alerts.push(UnknownLipAlert {
                    lip_id: lid,
                    stage: "ADVISORY",
                    support_bps: bps,
                    activate_at_epoch_opt: None,
                    blocks_remaining_opt: None,
                });
            }
        }
    }

    alerts.sort_by_key(|a| a.lip_id);
    alerts
}

fn estimate_tx_fee(core: &NodeCore, header: &TxHeader) -> Lemma {
    let h = core.store.latest_height();
    let params = core.store.params_at(h + 1);
    let meta = core.store.block_meta(h);
    let ref_meta = core.store.block_meta(header.block_ref).or(meta.clone());
    let base_rate = ref_meta
        .as_ref()
        .map(|m| m.next_base_rate)
        .unwrap_or(lemmarium_protocol::params::MIN_BASE_RATE_LEMMA);
    let ema = ref_meta
        .as_ref()
        .map(|m| m.next_ema_base_rate)
        .unwrap_or(lemmarium_protocol::params::MIN_BASE_RATE_LEMMA);
    let transfer_fee = core
        .store
        .get_leaf(StateTreeId::Gas, &key_gas_singleton())
        .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
        .map(|g| calc_transfer_fee_lemma(params.transfer_base_fee_lemma, g.transfer_mult_bps))
        .unwrap_or(params.transfer_base_fee_lemma);

    let storage_fee = |manifest: &[lemmarium_protocol::types::ContentBlobRef]| -> Lemma {
        let total_raw: u64 = manifest.iter().map(|b| b.raw_bytes as u64).sum();
        let kib = total_raw.div_ceil(1024);
        kib.saturating_mul(calc_storage_rate_per_kib(ema, &params))
    };

    match &header.payload_head {
        TxPayloadHead::ProofSubmit {
            compute_units,
            priority_tip_lemma,
            content_manifest,
            ..
        }
        | TxPayloadHead::ProofPatch {
            compute_units,
            priority_tip_lemma,
            content_manifest,
            ..
        } => {
            let cu = *compute_units as u64;
            cu.saturating_mul(base_rate.saturating_add(*priority_tip_lemma))
                .saturating_add(storage_fee(content_manifest))
        }
        TxPayloadHead::GoalCreate {
            compute_units,
            priority_tip_lemma,
            initial_escrow_lemma,
            content_manifest,
            ..
        } => {
            let cu = *compute_units as u64;
            cu.saturating_mul(base_rate.saturating_add(*priority_tip_lemma))
                .saturating_add(storage_fee(content_manifest))
                .saturating_add(*initial_escrow_lemma)
        }
        TxPayloadHead::GoalDecompose {
            compute_units,
            priority_tip_lemma,
            sincerity_deposit_lemma,
            content_manifest,
            ..
        } => {
            let cu = *compute_units as u64;
            cu.saturating_mul(base_rate.saturating_add(*priority_tip_lemma))
                .saturating_add(storage_fee(content_manifest))
                .saturating_add(*sincerity_deposit_lemma)
        }
        TxPayloadHead::QedTransfer { amount_lemma, .. } => {
            amount_lemma.saturating_add(transfer_fee)
        }
        TxPayloadHead::NodeBond { amount_lemma, .. } => amount_lemma.saturating_add(transfer_fee),
        TxPayloadHead::GoalSponsor { amount_lemma, .. } => {
            amount_lemma.saturating_add(transfer_fee)
        }
        TxPayloadHead::GoalCommit {
            goal_id,
            window_blocks,
            ..
        } => {
            let escrow = core
                .store
                .get_leaf(
                    StateTreeId::Goals,
                    &lemmarium_protocol::state_leaves::key_str(
                        lemmarium_protocol::state_leaves::PREFIX_GOAL,
                        goal_id,
                    ),
                )
                .and_then(|raw| GoalLeaf::decode_canonical(&raw).ok())
                .map(|g| g.escrow_lemma)
                .unwrap_or(0);
            let dep = calc_required_commit_deposit(escrow, ema, *window_blocks, &params)
                .map(|(_, _, req)| req)
                .unwrap_or(params.commit_base_deposit_lemma);
            dep.saturating_add(transfer_fee)
        }
        TxPayloadHead::ProofChallenge { target_tx_cid, .. } => {
            let cu = core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, target_tx_cid))
                .and_then(|r| StubLeaf::decode_canonical(&r).ok())
                .map(|l| l.cu_declared)
                .or_else(|| {
                    core.store
                        .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, target_tx_cid))
                        .and_then(|r| RejectLeaf::decode_canonical(&r).ok())
                        .map(|l| l.cu_declared)
                })
                .unwrap_or(1);
            calc_required_challenge_bond(cu, ema, &params).saturating_add(transfer_fee)
        }
        TxPayloadHead::DevnetAirdrop { .. } => 0,
    }
}

/// Complete role-tiered size, canonicalization, static escape, namespace, lock, N07 seq,
/// W(w) concurrency, signature & balance check (`SPEC-05 §3.2`).
fn validate_rpc_tx_common(
    core: &NodeCore,
    expected_network: Network,
    header: &TxHeader,
    blobs_zstd: &[Vec<u8>],
    allow_unsigned_draft: bool,
    warnings: &mut Vec<String>,
) -> Result<(), RpcTxError> {
    let h = core.store.latest_height();
    let h_next = h + 1;
    let params = core.store.params_at(h_next);

    // 1. Network / version / chain_context / 0xF0 production prohibition (`-32003`)
    if matches!(header.payload_head, TxPayloadHead::DevnetAirdrop { .. })
        && expected_network.is_production()
    {
        return Err(RpcTxError::ForbiddenNamespace(
            "0xF0 DEVNET_AIRDROP is forbidden on Mainnet/Testnet".into(),
        ));
    }
    if header.version != 1 {
        return Err(RpcTxError::BadTxOrSource {
            message: "TxHeader version must be 1".into(),
            stderr_preview: None,
        });
    }
    if header.network != expected_network {
        return Err(RpcTxError::BadTxOrSource {
            message: format!(
                "TxHeader network {:?} does not match node network {:?}",
                header.network, expected_network
            ),
            stderr_preview: None,
        });
    }
    let expected_ctx = core.store.active_chain_hash(h_next);
    if header.chain_context_hash != expected_ctx {
        return Err(RpcTxError::BadTxOrSource {
            message: "TxHeader chain_context_hash mismatch".into(),
            stderr_preview: None,
        });
    }

    // 2. Role-tiered size gating (`SPEC-05 §3.2 #2`, `-32013 PAYLOAD_TOO_LARGE`)
    let hdr_bytes = header.encode_canonical().len();
    if hdr_bytes > params.max_tx_header_bytes {
        return Err(RpcTxError::PayloadTooLarge(format!(
            "TxHeader {} B exceeds {} B limit",
            hdr_bytes, params.max_tx_header_bytes
        )));
    }
    let env_est = TxEnvelope {
        header: header.clone(),
        blobs: blobs_zstd.to_vec(),
    }
    .encode_canonical()
    .len();
    if env_est > params.max_tx_envelope_bytes {
        return Err(RpcTxError::PayloadTooLarge(format!(
            "TxEnvelope {} B exceeds {} B limit",
            env_est, params.max_tx_envelope_bytes
        )));
    }

    let manifest = header.payload_head.content_manifest();
    if manifest.len() != blobs_zstd.len() {
        return Err(RpcTxError::BadTxOrSource {
            message: format!(
                "blob count {} does not match content_manifest len {}",
                blobs_zstd.len(),
                manifest.len()
            ),
            stderr_preview: None,
        });
    }

    // Role-tiered per-blob and aggregate limits (explicitly preserving 0x22 96 KiB / 384 KiB ceiling!)
    let mut subgoal_comp_total = 0usize;
    let mut subgoal_raw_total = 0usize;
    let mut decoded_sources: Vec<(u8, String)> = Vec::new();
    for (idx, (bref, zstd_bytes)) in manifest.iter().zip(blobs_zstd.iter()).enumerate() {
        let (max_comp, max_raw): (usize, usize) = match bref.role {
            1 | 3 | 5 | 6 => (65_536, 262_144),
            2 => (8_192, 32_768),
            4 => (32_768, 131_072),
            other => {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("invalid ContentBlobRef role {other} at blob {idx}"),
                    stderr_preview: None,
                });
            }
        };
        if zstd_bytes.len() > max_comp {
            return Err(RpcTxError::PayloadTooLarge(format!(
                "blob[{idx}] (role {}) compressed {} B > {} B",
                bref.role,
                zstd_bytes.len(),
                max_comp
            )));
        }
        if (bref.raw_bytes as usize) > max_raw {
            return Err(RpcTxError::PayloadTooLarge(format!(
                "blob[{idx}] (role {}) declared raw_bytes {} B > {} B",
                bref.role, bref.raw_bytes, max_raw
            )));
        }
        let raw = decode_wire_zstd(zstd_bytes, max_raw).map_err(|e| RpcTxError::BadTxOrSource {
            message: format!("blob[{idx}] invalid wire zstd: {e}"),
            stderr_preview: None,
        })?;
        if raw.len() != bref.raw_bytes as usize {
            return Err(RpcTxError::BadTxOrSource {
                message: format!(
                    "blob[{idx}] raw length {} != declared {}",
                    raw.len(),
                    bref.raw_bytes
                ),
                stderr_preview: None,
            });
        }
        if sha256(&raw) != bref.cid {
            return Err(RpcTxError::BadTxOrSource {
                message: format!("blob[{idx}] SHA256 != content_manifest.cid"),
                stderr_preview: None,
            });
        }
        if chunk_root(&raw).ok() != Some(bref.chunk_root) {
            return Err(RpcTxError::BadTxOrSource {
                message: format!("blob[{idx}] chunk_root mismatch"),
                stderr_preview: None,
            });
        }
        if bref.role == 4 {
            subgoal_comp_total += zstd_bytes.len();
            subgoal_raw_total += raw.len();
            if subgoal_comp_total > 32_768 || subgoal_raw_total > 131_072 {
                return Err(RpcTxError::PayloadTooLarge(format!(
                    "0x22 subgoal blobs total ({subgoal_comp_total} B comp / {subgoal_raw_total} B raw) exceeds 32 KiB / 128 KiB cap"
                )));
            }
        }
        // Canonicalization + static escape scan for Lean source roles (1, 2, 3, 4, 6)
        if matches!(bref.role, 1 | 2 | 3 | 4 | 6) {
            if let Err(ce) = verify_canonical_source(&raw) {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("blob[{idx}] is not SPEC-02 §1 canonical: {ce}"),
                    stderr_preview: Some(format!("canonicalization error: {ce}")),
                });
            }
            let txt = String::from_utf8(raw).map_err(|_| RpcTxError::BadTxOrSource {
                message: format!("blob[{idx}] invalid UTF-8"),
                stderr_preview: None,
            })?;
            if let Err(se) = scan_static_escapes(&txt) {
                let msg = match se {
                    PreflightStaticError::StaticEscape(m)
                    | PreflightStaticError::ForbiddenNamespace(m)
                    | PreflightStaticError::BadNamespaceFormat(m) => m,
                };
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("blob[{idx}] static escape violation: {msg}"),
                    stderr_preview: Some(msg),
                });
            }
            decoded_sources.push((bref.role, txt));
        }
    }

    // 3. Inclusion window check (`block_ref`)
    let ref_params = core.store.params_at(header.block_ref.max(1));
    if header.block_ref > h
        || h_next > header.block_ref.saturating_add(ref_params.tx_inclusion_window_blocks)
    {
        return Err(RpcTxError::BadTxOrSource {
            message: format!(
                "block_ref {} outside inclusion window for next block {} (window {})",
                header.block_ref, h_next, ref_params.tx_inclusion_window_blocks
            ),
            stderr_preview: None,
        });
    }

    // 4. Namespace & `0x12 / 0x13` global lock conflict checks (`-32003` & `-32010`)
    if let TxPayloadHead::ProofSubmit {
        module_name,
        deps_lock,
        ..
    } = &header.payload_head
    {
        match validate_module_namespace(module_name, &header.sender) {
            Ok(()) => {}
            Err(PreflightStaticError::ForbiddenNamespace(m)) => {
                return Err(RpcTxError::ForbiddenNamespace(m));
            }
            Err(PreflightStaticError::BadNamespaceFormat(m))
            | Err(PreflightStaticError::StaticEscape(m)) => {
                return Err(RpcTxError::BadTxOrSource {
                    message: m,
                    stderr_preview: None,
                });
            }
        }
        if core.store.resolve_module_lock(module_name).is_some() {
            return Err(RpcTxError::StateConflict(format!(
                "module_name '{module_name}' is already locked in 0x12"
            )));
        }
        // Check missing deps in `deps_lock`
        for (dep_mod, dep_cid) in deps_lock {
            if core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, dep_cid))
                .is_none()
                && !core.pending_records.contains_key(dep_cid)
            {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!(
                        "missing dependency '{dep_mod}' ({})",
                        hex::encode(&dep_cid[..4])
                    ),
                    stderr_preview: None,
                });
            }
        }
    }
    if let TxPayloadHead::GoalCreate {
        goal_id,
        initial_escrow_lemma,
        ..
    } = &header.payload_head
    {
        if core
            .store
            .get_leaf(
                StateTreeId::Goals,
                &lemmarium_protocol::state_leaves::key_str(
                    lemmarium_protocol::state_leaves::PREFIX_GOAL,
                    goal_id,
                ),
            )
            .is_some()
        {
            return Err(RpcTxError::StateConflict(format!(
                "goal_id '{goal_id}' already exists"
            )));
        }
        let ema = core
            .store
            .block_meta(header.block_ref)
            .map(|m| m.next_ema_base_rate)
            .unwrap_or(lemmarium_protocol::params::MIN_BASE_RATE_LEMMA);
        let min_esc = calc_min_goal_escrow(ema);
        if *initial_escrow_lemma < min_esc {
            return Err(RpcTxError::BadTxOrSource {
                message: format!("initial_escrow_lemma {initial_escrow_lemma} < min {min_esc}"),
                stderr_preview: None,
            });
        }
    }
    if let TxPayloadHead::GoalDecompose {
        parent_goal_id,
        sincerity_deposit_lemma,
        subgoals,
        ..
    } = &header.payload_head
    {
        let parent = core
            .store
            .get_leaf(
                StateTreeId::Goals,
                &lemmarium_protocol::state_leaves::key_str(
                    lemmarium_protocol::state_leaves::PREFIX_GOAL,
                    parent_goal_id,
                ),
            )
            .and_then(|r| GoalLeaf::decode_canonical(&r).ok())
            .ok_or_else(|| {
                RpcTxError::StateConflict(format!("parent goal '{parent_goal_id}' not found"))
            })?;
        if !parent.is_open() {
            return Err(RpcTxError::StateConflict(format!(
                "parent goal '{parent_goal_id}' is not open"
            )));
        }
        for sub in subgoals {
            if core
                .store
                .get_leaf(
                    StateTreeId::Goals,
                    &lemmarium_protocol::state_leaves::key_str(
                        lemmarium_protocol::state_leaves::PREFIX_GOAL,
                        &sub.goal_id,
                    ),
                )
                .is_some()
            {
                return Err(RpcTxError::StateConflict(format!(
                    "subgoal '{}' already exists",
                    sub.goal_id
                )));
            }
        }
        let ema = core
            .store
            .block_meta(header.block_ref)
            .map(|m| m.next_ema_base_rate)
            .unwrap_or(lemmarium_protocol::params::MIN_BASE_RATE_LEMMA);
        let min_sin = calc_decompose_sincerity(ema);
        if *sincerity_deposit_lemma < min_sin {
            return Err(RpcTxError::BadTxOrSource {
                message: format!(
                    "sincerity_deposit_lemma {sincerity_deposit_lemma} < min {min_sin}"
                ),
                stderr_preview: None,
            });
        }
    }

    // 5. Wallet lookup, pubkey/signature check, 64-slot window, N07 seq lock & W(w) cap
    let wallet = core
        .store
        .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &header.sender))
        .and_then(|r| WalletLeaf::decode_canonical(&r).ok())
        .unwrap_or_default();

    let tx_cid = header.tx_cid();
    match resolve_wallet_pubkey(
        &header.sender,
        wallet.auth_pubkey_opt.as_ref(),
        header.sender_pubkey_opt.as_ref(),
    ) {
        Ok(pk) => {
            if let Err(e) = verify_auth_sig(&pk, &tx_cid, &header.sig, &params.enabled_sig_algs) {
                if allow_unsigned_draft {
                    warnings.push("unsigned_or_draft_signature_skipped".to_string());
                } else {
                    return Err(RpcTxError::BadTxOrSource {
                        message: format!("invalid TxHeader signature: {e}"),
                        stderr_preview: None,
                    });
                }
            }
        }
        Err(e) => {
            if allow_unsigned_draft {
                warnings.push(format!("draft_pubkey_warning: {e}"));
            } else {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("wallet pubkey resolution failed: {e}"),
                    stderr_preview: None,
                });
            }
        }
    }

    // 64-slot sliding sequence window check
    if let Err(e) = consume_window64(wallet.base_seq, wallet.bitmap, header.seq_num) {
        return Err(RpcTxError::SequenceConflict {
            message: format!("sequence {} rejected by 64-slot window: {e}", header.seq_num),
            expected_seq: wallet.base_seq + 1,
            expires_at_block: None,
        });
    }

    // N07 in-flight `(sender, seq_num)` conflict check (already pruned for expired entries!)
    if let Some(&other_cid) = core.rpc_seq_locks.get(&(header.sender, header.seq_num))
        && other_cid != tx_cid
    {
        let exp = core
            .rpc_tracked
            .get(&other_cid)
            .map(|t| t.expires_at_block);
        return Err(RpcTxError::SequenceConflict {
            message: format!(
                "seq_num {} is occupied by pending tx {} until block {}",
                header.seq_num,
                hex::encode(&other_cid[..4]),
                exp.unwrap_or(h_next)
            ),
            expected_seq: header.seq_num + 1,
            expires_at_block: exp,
        });
    }

    // Wallet balance & concurrency window W(w) check
    let required_fee = estimate_tx_fee(core, header);
    if required_fee > wallet.balance {
        return Err(RpcTxError::InsufficientFunds {
            required_lemma: required_fee,
            balance_lemma: wallet.balance,
            message: format!(
                "insufficient funds: need {required_fee} lemma, balance {}",
                wallet.balance
            ),
        });
    }

    if header.payload_head.is_compile_tx() {
        let base_rate = core
            .store
            .block_meta(h)
            .map(|m| m.next_base_rate)
            .unwrap_or(lemmarium_protocol::params::MIN_BASE_RATE_LEMMA);
        let w_cap = wallet_concurrency_window(wallet.balance, base_rate) as usize;
        let active_compile_count = core
            .rpc_tracked
            .iter()
            .filter(|(cid, t)| t.sender == header.sender && t.in_flight_compile && **cid != tx_cid)
            .count();
        if active_compile_count >= w_cap {
            return Err(RpcTxError::RateLimited(format!(
                "wallet concurrency window W(w) = {w_cap} saturated ({active_compile_count} in-flight compile txs)"
            )));
        }
    }

    let _ = decoded_sources;
    Ok(())
}
