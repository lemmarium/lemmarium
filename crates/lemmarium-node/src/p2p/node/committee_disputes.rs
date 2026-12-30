//! Fast-path verification committee (`0x50 -> ProofVerifier -> 0x51 -> 0x53 -> 0x80/0x81`),
//! automatic committee `attempt` escalation, dispute review panels (`0x55/0x56`), `0x60 GenesisReady`,
//! `0x31/0x32` node control, off-chain signed `PeerDirectory` sync, and `submit_tx_envelope_inner`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use iroh::endpoint::SendStream;
use iroh::{EndpointAddr, EndpointId, TransportAddr};
use lemmarium_crypto::{AuthSig, Hash32, NodeId, sha256, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor};
use lemmarium_protocol::consensus::{consume_window64, resolve_wallet_pubkey};
use lemmarium_protocol::economics::calc_storage_rate_per_kib;
use lemmarium_protocol::executor::{
    BlockHistoryView, select_committee, select_reviewers, verify_ledger_tx_header_for_pool,
    verify_node_control_envelope, verify_proof_challenge_for_pool, verify_review_cert_for_pool,
    verify_review_vote_for_pool,
};
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::state_leaves::{
    CaseLeaf, GasSingletonLeaf, GoalLeaf, Hash32Leaf, LipStateLeaf, PREFIX_CASE, PREFIX_GOAL,
    PREFIX_MODULE_LOCK, PREFIX_REJECT, PREFIX_STUB, PREFIX_WALLET, StubLeaf, WalletLeaf,
    key_gas_singleton, key_hash32, key_lip, key_str,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchiveSealCommitment, CommitteeCommit, CommitteeOutcome, CommitteePropose, CommitteeReveal,
    DaPushSource, GenesisReady, LedgerTxForward, MAX_BLOB_RAW_BYTES, NodeControl,
    NodeControlEnvelope, NodeHeartbeatUpdate, ReviewCert, ReviewRuling, ReviewVote, StreamStatus,
    TAG_COMMITTEE_COMMIT, TAG_COMMITTEE_CONFIRM, TAG_COMMITTEE_PROPOSE, TAG_COMMITTEE_REJECT,
    TAG_COMMITTEE_REVEAL, TAG_DA_PUSH_SOURCE, TAG_GENESIS_READY, TAG_LEDGER_TX_FORWARD,
    TAG_REVIEW_CERT, TAG_REVIEW_VOTE, TAG_TX_PROOF_SUBMIT, TxEnvelope, TxExecutionRecord, TxHeader,
    TxPayloadHead,
};
use lemmarium_verifier::{DepStubInput, VerifyRequest, VerifyResult};
use tokio::sync::{OwnedSemaphorePermit, watch};

use crate::archive::{DaPushOutcome, decode_wire_zstd};
use crate::p2p::peer_dir::{
    MAX_DIRECT_ADDRS, MAX_PEER_DIR_FRAME_BYTES, PEER_DIR_ALPN, PeerDirectory, SignedEndpointRecord,
};
use crate::p2p::peer_score::PeerScoreTable;
use crate::p2p::wire::{read_status, write_status, write_typed_frame_timeout};
use crate::storage::SqliteChainStore;

use super::archive_da::{
    broadcast_da_receipt_to_witnesses, ingest_committee_record, on_chain_sealed_sectors,
    verify_and_store_da_receipt,
};
use super::bft_driver::{
    ignition_barrier_satisfied, ignition_seed_pubkeys, resolve_effective_pre_roster,
};
use super::wire_server::{
    get_or_connect_peer, insert_known_endpoint_bounded, lookup_roster_pk,
    send_one_way_typed_timeout, snapshot_active_roster_ids,
};
use super::{LiveP2pNode, MAX_PENDING_LEDGER_TXS, NodeCore, NodeInner};

const MAX_PENDING_DISPUTES: usize = 256;
const MAX_PENDING_REVIEW_CERTS: usize = 256;
const MAX_PENDING_REVIEW_VOTE_BUCKETS: usize = MAX_PENDING_REVIEW_CERTS * 4;
const MAX_COMMITTEE_ESCALATIONS: usize = 64;
/// SPEC-01 §3.2 / F-23: valid committee attempts are `0, 1, 2` (`select_committee` rejects `> 2`).
const MAX_COMMITTEE_ATTEMPT: u8 = 2;
const MAX_STATEMENT_BLOB_RAW_BYTES: u32 = 32_768;
const MAX_DECOMPOSE_SUBGOALS_RAW_BYTES: u64 = 128 * 1024;
const MAX_AGGREGATE_ENVELOPE_RAW_BYTES: u64 = 384 * 1024;
const MAX_STUB_LEAN_RAW_BYTES: usize = 65_536;
const MAX_TRANSITIVE_DEPS: usize = 512;

/// Local operator LIP Epoch Feature Gate signaling policy (`#30`, `SPEC-01:291`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalLipSignal {
    pub lip_id: u32,
    /// Inclusive starting epoch when local node begins signaling `lip_id`.
    pub signal_start_epoch: u64,
    /// Inclusive final epoch for signaling `lip_id` (withdrawn automatically once `cur_epoch > signal_expire_epoch`).
    pub signal_expire_epoch: u64,
}

/// Authoritative local desired capability & LIP signaling target for `0x32 NODE_HEARTBEAT`
/// (`#30`, `SPEC-01:289-291`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalHeartbeatTarget {
    pub is_archive: bool,
    pub supported_foundations: Vec<String>,
    pub lip_signals: Vec<LocalLipSignal>,
}

impl LocalHeartbeatTarget {
    pub fn normalized_foundations(&self, fallback: &[String]) -> Vec<String> {
        let mut out: Vec<String> = self
            .supported_foundations
            .iter()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect();
        out.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        out.dedup();
        out.truncate(4);
        if out.is_empty() {
            out = fallback.to_vec();
            out.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.dedup();
            out.truncate(4);
        }
        out
    }

    /// Compute the canonical ascending unique `supported_features` list for `next_h`,
    /// keeping ONLY LIPs whose `[signal_start_epoch, signal_expire_epoch]` voting window covers
    /// `cur_epoch` and that have NOT yet reached on-chain `0x04` `LOCKED_IN`/`ACTIVE` (`SPEC-01:291`).
    pub fn effective_features_at(&self, store: &SqliteChainStore, next_h: u64) -> Vec<u32> {
        let bpe = store.base_params().blocks_per_epoch.max(1);
        let cur_epoch = next_h / bpe;
        let mut feats = Vec::new();
        for sig in &self.lip_signals {
            if sig.lip_id == 0 {
                continue;
            }
            if cur_epoch < sig.signal_start_epoch || cur_epoch > sig.signal_expire_epoch {
                continue;
            }
            let already_locked_or_active = store
                .get_leaf(StateTreeId::Roster, &key_lip(sig.lip_id))
                .and_then(|raw| LipStateLeaf::decode_canonical(&raw).ok())
                .is_some_and(|leaf| {
                    leaf.status == LipStateLeaf::STATUS_LOCKED_IN
                        || leaf.status == LipStateLeaf::STATUS_ACTIVE
                });
            if !already_locked_or_active {
                feats.push(sig.lip_id);
            }
        }
        feats.sort_unstable();
        feats.dedup();
        feats.truncate(32);
        feats
    }
}

/// Confirmation & 2-block re-anchor tracker for in-flight local `0x32 NODE_HEARTBEAT` (`#30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::p2p) struct PendingLocalHeartbeat {
    pub(super) sent_at_height: u64,
    pub(super) is_archive: bool,
    pub(super) supported_foundations: Vec<String>,
    pub(super) supported_features: Vec<u32>,
    pub(super) sealed_sectors: u64,
    pub(super) clear_deferred: bool,
}

impl LiveP2pNode {
    /// Inspect the local operator's desired `0x32 NODE_HEARTBEAT` capability & LIP signal target (`#30`).
    pub fn local_heartbeat_target(&self) -> LocalHeartbeatTarget {
        self.inner
            .core
            .lock()
            .unwrap()
            .local_heartbeat_target
            .clone()
    }

    /// Update the local desired `0x32 NODE_HEARTBEAT` capability & LIP signal target (`#30`).
    pub fn set_local_heartbeat_target(&self, target: LocalHeartbeatTarget) {
        let mut core = self.inner.core.lock().unwrap();
        core.local_heartbeat_target = target;
    }

    /// Toggle local archive capability intent at runtime (`#30`: auto-heartbeat will promptly
    /// emit `0x32(is_archive = false, seal_commitment_opt = None)` even under steady block production!).
    pub fn set_local_archive_intent(&self, is_archive: bool) {
        let mut core = self.inner.core.lock().unwrap();
        core.local_heartbeat_target.is_archive = is_archive;
    }

    /// Update local verified foundations advertised in `0x32 NODE_HEARTBEAT` (`#30`).
    pub fn set_local_supported_foundations(&self, foundations: Vec<String>) {
        let mut core = self.inner.core.lock().unwrap();
        core.local_heartbeat_target.supported_foundations = foundations;
    }

    /// Update local LIP voting-window signaling policies (`#30`, `SPEC-01:291`).
    pub fn set_local_lip_signals(&self, signals: Vec<LocalLipSignal>) {
        let mut core = self.inner.core.lock().unwrap();
        core.local_heartbeat_target.lip_signals = signals;
    }

    /// Submit a complete wallet-signed `TxEnvelope` through the full live P2P network:
    /// - `0x02 PROOF_CHALLENGE`: verifies header + `role = 5` evidence blobs, pushes `0x77` to
    ///   archives & witnesses, queues into `pending_disputes`, and forwards `0x64` to all witnesses!
    /// - Direct ledger tx (`0x10 / 0x11 / 0x21 / 0x23 / 0xF0`): verifies and broadcasts `0x64 LEDGER_TX_FORWARD`
    ///   to all current height `W` witnesses.
    /// - Compiled tx (`0x01 / 0x03 / 0x20 / 0x22`): verifies envelope & blobs, selects committee at `block_ref`,
    ///   dispatches `0x50 COMMITTEE_PROPOSE(attempt = 0)` (with automatic `attempt = 1..=3` expansion
    ///   on timeout!), and pushes `0x77 DA_PUSH_SOURCE` to active Archive peers!
    pub async fn submit_tx_envelope(&self, env: TxEnvelope) -> Result<Hash32, String> {
        submit_tx_envelope_inner(self.inner.clone(), env).await
    }

    /// Manually trigger a signed `0x32 NODE_HEARTBEAT` to all current height witnesses.
    pub async fn submit_node_heartbeat_now(&self) -> Result<(), String> {
        emit_node_control_now(self.inner.clone(), false).await
    }

    /// Manually trigger a signed `0x31 NODE_LEAVE` graceful exit request to all current height witnesses.
    pub async fn submit_node_leave_now(&self) -> Result<(), String> {
        emit_node_control_now(self.inner.clone(), true).await
    }

    /// Trigger an immediate off-chain signed `PeerDirectory` sync with connected peers.
    pub async fn sync_peer_directory_now(&self) {
        sync_peer_directory_with_peers(self.inner.clone(), 8).await;
    }

    /// Deterministically compute the active review panel for `case_id` (`IN_REVIEW`).
    pub fn review_panel_for_case(&self, case_id: &Hash32) -> Vec<NodeId> {
        let core = self.inner.core.lock().unwrap();
        let Some(case_leaf) = core
            .store
            .get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_CASE, case_id))
            .and_then(|raw| CaseLeaf::decode_canonical(&raw).ok())
        else {
            return Vec::new();
        };
        if case_leaf.status != CaseLeaf::STATUS_IN_REVIEW {
            return Vec::new();
        }
        let panel_params = core.store.params_at(case_leaf.panel_height);
        let Some(panel_roster) = core.store.roster_at(case_leaf.panel_height) else {
            return Vec::new();
        };
        let Some(panel_meta) = core.store.block_meta(case_leaf.panel_height) else {
            return Vec::new();
        };
        select_reviewers(
            &panel_roster,
            &panel_meta.next_block_seed,
            case_leaf.panel_height,
            case_id,
            case_leaf.panel_epoch,
            &case_leaf.review_foundation,
            &case_leaf.excluded_nodes_sorted,
            &case_leaf.excluded_wallets_sorted,
            &panel_params,
        )
    }

    /// Sign and broadcast a `0x55 REVIEW_VOTE` for `ruling` to the active review panel & current witnesses;
    /// automatically seals & broadcasts `0x56 REVIEW_CERT` when `>= review_quorum` matching votes are collected!
    pub async fn submit_review_vote(
        &self,
        ruling: ReviewRuling,
    ) -> Result<Option<ReviewCert>, String> {
        let (vote, targets) = {
            let core = self.inner.core.lock().unwrap();
            let panel_ctx = core.store.active_chain_hash(ruling.panel_height);
            let mut vote = ReviewVote {
                ruling,
                reviewer_node_id: self.inner.node_id,
                sig: AuthSig {
                    alg_id: self.inner.auth_keypair.alg_id(),
                    sig_bytes: Vec::new(),
                },
            };
            let dig = vote.sign_digest(self.inner.network, &panel_ctx);
            vote.sig = self
                .inner
                .auth_keypair
                .sign_deterministic(&dig)
                .map_err(|e| e.to_string())?;
            let (panel, _) = verify_review_vote_for_pool(&core.store, &core.store, &vote)
                .map_err(|e| e.to_string())?;
            let mut targets: BTreeSet<NodeId> = panel.into_iter().collect();
            targets.extend(core.bft.cfg.witnesses.iter().copied());
            (vote, targets)
        };

        let maybe_cert = ingest_review_vote(&self.inner, vote.clone())?;
        for t in targets {
            if t == self.inner.node_id {
                continue;
            }
            let node_c = self.inner.clone();
            let vc = vote.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_REVIEW_VOTE,
                        &vc,
                        Duration::from_secs(3),
                    )
                    .await;
                }
            });
        }
        if let Some(ref cert) = maybe_cert {
            broadcast_review_cert_to_witnesses(self.inner.clone(), cert.clone()).await;
        }
        Ok(maybe_cert)
    }

    /// Sign and broadcast `0x60 GENESIS_READY` ignition barrier frame to all connected peers,
    /// returning the current verified `GenesisReady` signer count for `active_chain_hash`.
    pub async fn broadcast_genesis_ready(&self) -> Result<usize, String> {
        broadcast_genesis_ready_inner(&self.inner).await
    }

    pub fn genesis_ready_count(&self, chain_ctx: &Hash32) -> usize {
        self.inner
            .core
            .lock()
            .unwrap()
            .genesis_ready_sigs
            .get(chain_ctx)
            .map_or(0, BTreeMap::len)
    }

    /// Test-only helper: submit a `0x32 NODE_HEARTBEAT` with an explicit `seal_commitment_opt`
    /// (e.g., to simulate a dishonest archive committing a bogus `replica_super_root`!).
    pub async fn submit_custom_seal_heartbeat_for_test(
        &self,
        seal_commitment_opt: Option<ArchiveSealCommitment>,
    ) -> Result<(), String> {
        emit_node_control_with_seal_override(
            self.inner.clone(),
            false,
            Some(seal_commitment_opt),
        )
        .await
    }
}

// ---------------------------------------------------------------------------
// Inbound Wire Stream Handlers (`0x31/0x32`, `0x50/0x51/0x53`, `0x55/0x56`, `0x60`, `0x64`)
// ---------------------------------------------------------------------------

/// Shared `0x60 GENESIS_READY` signer & broadcaster used by both `LiveP2pNode::broadcast_genesis_ready`
/// and the production automatic ignition background loop (`#08`).
pub(super) async fn broadcast_genesis_ready_inner(
    node: &Arc<NodeInner>,
) -> Result<usize, String> {
    let (msg, count) = {
        let mut core = node.core.lock().unwrap();
        let h_next = core.store.latest_height() + 1;
        // F-23: Only allow `0x60` at ignition heights (or recovery heights), signed by an
        // authorized ignition/recovery seed!
        let seeds = ignition_seed_pubkeys(&core.store, h_next)
            .ok_or_else(|| "0x60 GENESIS_READY not permitted at non-ignition height".to_string())?;
        if !seeds.contains_key(&node.node_id) {
            return Err("local node is not an authorized ignition seed".into());
        }
        let ctx = core.store.active_chain_hash(h_next);
        let mut msg = GenesisReady {
            chain_context_hash: ctx,
            seed_node_id: node.node_id,
            sig: AuthSig {
                alg_id: node.auth_keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let dig = msg.sign_digest(node.network);
        msg.sig = node
            .auth_keypair
            .sign_deterministic(&dig)
            .map_err(|e| e.to_string())?;
        let count = {
            let entry = core.genesis_ready_sigs.entry(ctx).or_default();
            entry.insert(node.node_id, msg.clone());
            entry.len()
        };
        // R2A-10: Persist ignition immediately once 100% of seeds have signed!
        let _ = ignition_barrier_satisfied(&core, h_next);
        (msg, count)
    };
    let peers: Vec<NodeId> = node.peers.read().await.keys().copied().collect();
    for p in peers {
        let node_c = node.clone();
        let mc = msg.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, p, None).await {
                let _ = send_one_way_typed_timeout(
                    &conn,
                    TAG_GENESIS_READY,
                    &mc,
                    Duration::from_secs(3),
                )
                .await;
            }
        });
    }
    Ok(count)
}

pub(super) async fn handle_ledger_tx_forward(
    node: &NodeInner,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(fwd) = LedgerTxForward::from_cbor(val) {
        let accepted = {
            let mut core = node.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            let params_h = core.store.params_at(h_next);
            let cid = fwd.tx_header.tx_cid();
            if fwd.tx_header.version != 1
                || fwd.tx_header.encode_canonical().len() > params_h.max_tx_header_bytes
            {
                node.metrics
                    .invalid_ledger_txs_rejected
                    .fetch_add(1, Ordering::Relaxed);
                false
            } else if matches!(
                fwd.tx_header.payload_head,
                TxPayloadHead::ProofChallenge { .. }
            ) {
                if core.pending_disputes.iter().any(|t| t.tx_cid() == cid) {
                    true
                } else if core.pending_disputes.len() >= MAX_PENDING_DISPUTES {
                    false
                } else if verify_proof_challenge_for_pool(
                    &core.store,
                    &core.store,
                    &fwd.tx_header,
                    h_next,
                )
                .is_ok()
                {
                    core.pending_disputes.push(fwd.tx_header);
                    true
                } else {
                    node.metrics
                        .invalid_ledger_txs_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    false
                }
            } else if core.pending_ledger_txs.iter().any(|t| t.tx_cid() == cid) {
                true
            } else if core.pending_ledger_txs.len() >= MAX_PENDING_LEDGER_TXS {
                false
            } else if verify_ledger_tx_header_for_pool(
                &core.store,
                &core.store,
                &fwd.tx_header,
                h_next,
            )
            .is_ok()
            {
                core.pending_ledger_txs.push(fwd.tx_header);
                true
            } else {
                node.metrics
                    .invalid_ledger_txs_rejected
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
        };
        let _ = write_status(
            &mut send,
            if accepted {
                StreamStatus::Ok
            } else {
                StreamStatus::InvalidMsg
            },
        )
        .await;
    } else {
        node.metrics
            .invalid_ledger_txs_rejected
            .fetch_add(1, Ordering::Relaxed);
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

/// Unified deterministic precedence comparator for `NodeControlEnvelope` (`#29`, `SPEC-01:291`):
/// 1. Higher `block_ref` always wins (prevents stale `h-2` from overwriting `h-1`).
/// 2. At equal `block_ref`: `NodeControl::Leave > NodeControl::Heartbeat`.
/// 3. At equal `block_ref` and same control kind: strictly greater canonical CBOR bytes win.
pub(super) fn compare_node_control_precedence(
    a: &NodeControlEnvelope,
    b: &NodeControlEnvelope,
) -> std::cmp::Ordering {
    let kind_rank = |c: &NodeControl| match c {
        NodeControl::Leave => 1u8,
        NodeControl::Heartbeat { .. } => 0u8,
    };
    a.block_ref
        .cmp(&b.block_ref)
        .then_with(|| kind_rank(&a.control).cmp(&kind_rank(&b.control)))
        .then_with(|| a.encode_canonical().cmp(&b.encode_canonical()))
}

/// F-19 & #29: Order-independent monotonic `block_ref` + `NODE_LEAVE >` canonical CBOR byte-order
/// node control admission shared identically by BOTH network (`handle_node_control`) and local
/// (`emit_node_control_*`) entrypoints (`SPEC-01:291`).
pub(super) fn insert_pending_node_control(core: &mut NodeCore, env: NodeControlEnvelope) -> bool {
    if core
        .last_committed_control_ref
        .get(&env.node_id)
        .is_some_and(|&last_ref| env.block_ref <= last_ref)
    {
        return false;
    }
    let existing = core
        .pending_node_leaves
        .get(&env.node_id)
        .or_else(|| core.pending_node_updates.get(&env.node_id).map(|(e, _)| e));

    if let Some(prev) = existing {
        match compare_node_control_precedence(&env, prev) {
            std::cmp::Ordering::Less | std::cmp::Ordering::Equal => return false,
            std::cmp::Ordering::Greater => {}
        }
    }

    match &env.control {
        NodeControl::Leave => {
            core.pending_node_updates.remove(&env.node_id);
            core.pending_node_leaves.insert(env.node_id, env);
            true
        }
        NodeControl::Heartbeat {
            is_archive,
            supported_foundations,
            supported_features,
            seal_commitment_opt,
        } => {
            core.pending_node_leaves.remove(&env.node_id);
            let upd = NodeHeartbeatUpdate {
                node_id: env.node_id,
                is_archive: *is_archive,
                supported_foundations: supported_foundations.clone(),
                supported_features: supported_features.clone(),
                seal_commitment_opt: *seal_commitment_opt,
            };
            core.pending_node_updates.insert(env.node_id, (env, upd));
            true
        }
    }
}

pub(super) async fn handle_node_control(
    node: &NodeInner,
    msg_tag: u8,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(env) = NodeControlEnvelope::from_cbor(val)
        && env.control.tag() == msg_tag
    {
        let accepted = {
            let mut core = node.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            if verify_node_control_envelope(&core.store, &core.store, &env, h_next).is_ok() {
                insert_pending_node_control(&mut core, env)
            } else {
                false
            }
        };
        let _ = write_status(
            &mut send,
            if accepted {
                StreamStatus::Ok
            } else {
                StreamStatus::InvalidMsg
            },
        )
        .await;
    } else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

pub(super) async fn handle_committee_propose_stream(
    node: Arc<NodeInner>,
    prop: CommitteePropose,
    mut send: SendStream,
) {
    // R2A-05: Perform ONLY fast synchronous admission checks on the wire stream so
    // `peer_stream_sem` and inbound byte permits are released immediately! Heavy Zstd,
    // dependency loading, and `verifier.verify` run asynchronously under `committee_queue_sem`.
    match admit_committee_propose_fast(&node, &prop) {
        Ok(CommitteeAdmit::AlreadyDone) => {
            let _ = write_status(&mut send, StreamStatus::Ok).await;
            let _ = send.finish();
        }
        Ok(CommitteeAdmit::Admitted(work)) => {
            let _ = write_status(&mut send, StreamStatus::Ok).await;
            let _ = send.finish();
            tokio::spawn(async move {
                let _ = run_committee_propose_work(node, prop, *work).await;
            });
        }
        Err(status) => {
            let _ = write_status(&mut send, status).await;
            let _ = send.finish();
        }
    }
}

pub(super) async fn handle_committee_commit_stream(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(commit) = CommitteeCommit::from_cbor(val) {
        let ok = handle_committee_commit(node, peer_node_id, commit).await;
        let _ = write_status(
            &mut send,
            if ok {
                StreamStatus::Ok
            } else {
                StreamStatus::InvalidMsg
            },
        )
        .await;
    } else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

pub(super) async fn handle_committee_reveal_stream(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(reveal) = CommitteeReveal::from_cbor(val) {
        let ok = handle_committee_reveal(node, peer_node_id, reveal).await;
        let _ = write_status(
            &mut send,
            if ok {
                StreamStatus::Ok
            } else {
                StreamStatus::InvalidMsg
            },
        )
        .await;
    } else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

pub(super) async fn handle_review_vote_stream(
    node: Arc<NodeInner>,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(vote) = ReviewVote::from_cbor(val) {
        match ingest_review_vote(&node, vote) {
            Ok(maybe_cert) => {
                let _ = write_status(&mut send, StreamStatus::Ok).await;
                let _ = send.finish();
                if let Some(cert) = maybe_cert {
                    broadcast_review_cert_to_witnesses(node, cert).await;
                }
                return;
            }
            Err(_) => {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            }
        }
    } else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

pub(super) async fn handle_review_cert_stream(
    node: &NodeInner,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(cert) = ReviewCert::from_cbor(val) {
        let accepted = {
            let mut core = node.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            let case_id = cert.ruling.case_id;
            // F-20: Verify first so a fresh-epoch cert can replace any stale-epoch cert for `case_id`!
            if verify_review_cert_for_pool(&core.store, &core.store, &cert, h_next).is_err() {
                false
            } else if let Some(existing) = core.pending_review_certs.get(&case_id) {
                if (existing.ruling.panel_height, existing.ruling.panel_epoch)
                    == (cert.ruling.panel_height, cert.ruling.panel_epoch)
                {
                    true
                } else if (cert.ruling.panel_height, cert.ruling.panel_epoch)
                    > (existing.ruling.panel_height, existing.ruling.panel_epoch)
                {
                    let (ph, pe) = (cert.ruling.panel_height, cert.ruling.panel_epoch);
                    core.pending_review_certs.insert(case_id, cert);
                    core.pending_review_votes
                        .retain(|(k_cid, k_ph, k_pe, _), _| {
                            *k_cid != case_id || (*k_ph == ph && *k_pe == pe)
                        });
                    true
                } else {
                    false
                }
            } else if core.pending_review_certs.len() >= MAX_PENDING_REVIEW_CERTS {
                false
            } else {
                core.pending_review_certs.insert(case_id, cert);
                true
            }
        };
        let _ = write_status(
            &mut send,
            if accepted {
                StreamStatus::Ok
            } else {
                StreamStatus::InvalidMsg
            },
        )
        .await;
    } else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

pub(super) async fn handle_genesis_ready_stream(
    node: &NodeInner,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(gr) = GenesisReady::from_cbor(val) {
        let accepted = {
            let mut core = node.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            let params = core.store.params_at(h_next);
            let expected_ctx = core.store.active_chain_hash(h_next);
            // F-23: Resolve signers from `recovery.recovery_seeds` when recovering or `Roster[0]`
            // at genesis ignition, and reject `0x60` at non-ignition heights!
            let pk_opt = ignition_seed_pubkeys(&core.store, h_next)
                .and_then(|seeds| seeds.get(&gr.seed_node_id).cloned());
            if gr.chain_context_hash == expected_ctx
                && let Some(pk) = pk_opt
                && verify_auth_sig(
                    &pk,
                    &gr.sign_digest(node.network),
                    &gr.sig,
                    &params.enabled_sig_algs,
                )
                .is_ok()
            {
                node.metrics
                    .genesis_ready_received
                    .fetch_add(1, Ordering::Relaxed);
                core.genesis_ready_sigs
                    .entry(gr.chain_context_hash)
                    .or_default()
                    .insert(gr.seed_node_id, gr);
                // R2A-10: Persist ignition immediately once 100% of seeds have signed!
                let _ = ignition_barrier_satisfied(&core, h_next);
                true
            } else {
                false
            }
        };
        let _ = write_status(
            &mut send,
            if accepted {
                StreamStatus::Ok
            } else {
                StreamStatus::InvalidMsg
            },
        )
        .await;
    } else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

// ---------------------------------------------------------------------------
// TxEnvelope Verification & Fast-Path Committee (`0x50 -> ProofVerifier -> 0x51 -> 0x53 -> 0x80/0x81`)
// ---------------------------------------------------------------------------

pub(super) fn verify_tx_header_signature_only(
    node: &NodeInner,
    hdr: &TxHeader,
) -> Result<(), String> {
    let core = node.core.lock().unwrap();
    let h_next = core.store.latest_height() + 1;
    let params = core.store.params_at(h_next);
    if hdr.network != node.network {
        return Err("TxHeader network mismatch".into());
    }
    let wallet_leaf = core
        .store
        .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &hdr.sender))
        .and_then(|raw| WalletLeaf::decode_canonical(&raw).ok())
        .unwrap_or_default();
    let pk = resolve_wallet_pubkey(
        &hdr.sender,
        wallet_leaf.auth_pubkey_opt.as_ref(),
        hdr.sender_pubkey_opt.as_ref(),
    )
    .map_err(|_| "wallet pubkey resolution failed".to_string())?;
    let cid = hdr.tx_cid();
    verify_auth_sig(&pk, &cid, &hdr.sig, &params.enabled_sig_algs)
        .map_err(|_| "invalid TxHeader signature".to_string())
}

/// F-07 + P3D-03: Enforce exact `(tx_kind -> blob count & per-index role)`, per-role raw caps
/// (`<= 262_144 B`, `role ∈ {2, 4} <= 32_768 B`, `0x22` subgoal sum `<= 128 KiB`, aggregate
/// `<= 384 KiB`), defensively clamp `max_raw_bytes` BEFORE calling `decode_wire_zstd`, verify
/// `raw_bytes`/`sha256`/`chunk_root`, and return ALL decoded UTF-8 blobs for compile txs!
fn verify_tx_envelope_blobs(env: &TxEnvelope) -> Result<Vec<String>, String> {
    let manifest = env.header.payload_head.content_manifest();
    if env.blobs.len() != manifest.len() {
        return Err("TxEnvelope blobs count != content_manifest len".into());
    }

    // 1. Validate exact `(tx_kind -> blob count & per-index role & per-role raw_bytes cap)`
    let mut aggregate_raw: u64 = 0;
    match &env.header.payload_head {
        TxPayloadHead::ProofSubmit { .. } => {
            if manifest.len() != 1
                || manifest[0].role != 1
                || manifest[0].raw_bytes == 0
                || manifest[0].raw_bytes > MAX_BLOB_RAW_BYTES
            {
                return Err("0x01 requires exactly 1 blob with role=1 and raw_bytes in 1..=262_144".into());
            }
            aggregate_raw = manifest[0].raw_bytes as u64;
        }
        TxPayloadHead::ProofPatch { .. } => {
            if manifest.len() != 1
                || manifest[0].role != 6
                || manifest[0].raw_bytes == 0
                || manifest[0].raw_bytes > MAX_BLOB_RAW_BYTES
            {
                return Err("0x03 requires exactly 1 blob with role=6 and raw_bytes in 1..=262_144".into());
            }
            aggregate_raw = manifest[0].raw_bytes as u64;
        }
        TxPayloadHead::GoalCreate { .. } => {
            if manifest.len() != 1
                || manifest[0].role != 2
                || manifest[0].raw_bytes == 0
                || manifest[0].raw_bytes > MAX_STATEMENT_BLOB_RAW_BYTES
            {
                return Err("0x20 requires exactly 1 blob with role=2 and raw_bytes in 1..=32_768".into());
            }
            aggregate_raw = manifest[0].raw_bytes as u64;
        }
        TxPayloadHead::GoalDecompose { subgoals, .. } => {
            if !(2..=32).contains(&subgoals.len()) {
                return Err("0x22 subgoals count must be in 2..=32".into());
            }
            if manifest.len() != 1 + subgoals.len() {
                return Err("0x22 content_manifest len != 1 + subgoals.len()".into());
            }
            if manifest[0].role != 3
                || manifest[0].raw_bytes == 0
                || manifest[0].raw_bytes > MAX_BLOB_RAW_BYTES
            {
                return Err("0x22 blob[0] requires role=3 and raw_bytes in 1..=262_144".into());
            }
            let mut sub_sum: u64 = 0;
            for b in &manifest[1..] {
                if b.role != 4
                    || b.raw_bytes == 0
                    || b.raw_bytes > MAX_STATEMENT_BLOB_RAW_BYTES
                {
                    return Err("0x22 subgoal blob requires role=4 and raw_bytes in 1..=32_768".into());
                }
                sub_sum = sub_sum.saturating_add(b.raw_bytes as u64);
            }
            if sub_sum > MAX_DECOMPOSE_SUBGOALS_RAW_BYTES {
                return Err("0x22 subgoal blobs exceed 128 KiB raw cap".into());
            }
            aggregate_raw = (manifest[0].raw_bytes as u64).saturating_add(sub_sum);
        }
        TxPayloadHead::ProofChallenge { challenge_kind, .. } => match *challenge_kind {
            1 | 2 => {
                if !manifest.is_empty() {
                    return Err("0x02 challenge_kind 1/2 must have 0 blobs".into());
                }
            }
            3 | 4 => {
                if manifest.len() != 1
                    || manifest[0].role != 5
                    || manifest[0].raw_bytes == 0
                    || manifest[0].raw_bytes > MAX_BLOB_RAW_BYTES
                {
                    return Err("0x02 challenge_kind 3/4 requires 1 blob with role=5 in 1..=262_144".into());
                }
                aggregate_raw = manifest[0].raw_bytes as u64;
            }
            5 => {
                if manifest.is_empty() || manifest.len() > 33 {
                    return Err("0x02 challenge_kind 5 requires 1..=33 evidence blobs".into());
                }
                for b in manifest {
                    if b.role != 5 || b.raw_bytes == 0 || b.raw_bytes > MAX_BLOB_RAW_BYTES {
                        return Err("0x02 challenge_kind 5 blob requires role=5 in 1..=262_144".into());
                    }
                    aggregate_raw = aggregate_raw.saturating_add(b.raw_bytes as u64);
                }
            }
            _ => return Err("0x02 invalid challenge_kind".into()),
        },
        _ => {
            if !manifest.is_empty() {
                return Err("non-blob tx must have empty content_manifest".into());
            }
        }
    }
    if aggregate_raw > MAX_AGGREGATE_ENVELOPE_RAW_BYTES {
        return Err("TxEnvelope aggregate raw_bytes exceeds 384 KiB cap".into());
    }

    // 2. Defensively clamp `max_raw_bytes` per role BEFORE calling `decode_wire_zstd`!
    let is_compile = env.header.payload_head.is_compile_tx();
    let mut decoded_utf8 = Vec::with_capacity(if is_compile { manifest.len() } else { 0 });
    for (idx, (bref, blob_zstd)) in manifest.iter().zip(env.blobs.iter()).enumerate() {
        let role_cap = if matches!(bref.role, 2 | 4) {
            MAX_STATEMENT_BLOB_RAW_BYTES as usize
        } else {
            MAX_BLOB_RAW_BYTES as usize
        };
        let clamped_max = (bref.raw_bytes as usize).min(role_cap);
        let raw = decode_wire_zstd(blob_zstd, clamped_max)
            .map_err(|e| format!("blob {idx} wire Zstd decode failed: {e}"))?;
        if raw.len() != bref.raw_bytes as usize {
            return Err(format!("blob {idx} raw_bytes mismatch"));
        }
        if sha256(&raw) != bref.cid {
            return Err(format!("blob {idx} sha256 cid mismatch"));
        }
        if chunk_root(&raw).ok() != Some(bref.chunk_root) {
            return Err(format!("blob {idx} chunk_root mismatch"));
        }
        if is_compile {
            let text = String::from_utf8(raw)
                .map_err(|_| format!("compile tx blob {idx} is not valid UTF-8"))?;
            decoded_utf8.push(text);
        }
    }
    Ok(decoded_utf8)
}

fn verify_tx_envelope_basic(node: &NodeInner, env: &TxEnvelope) -> Result<Vec<String>, String> {
    verify_tx_header_signature_only(node, &env.header)?;
    verify_tx_envelope_blobs(env)
}

/// Resolve the Lean module name for an on-chain root `0x01` stub `tx_cid` (checks `tx_records`
/// first, then falls back to Tree 1 `PREFIX_MODULE_LOCK` which persists across snapshots!).
fn resolve_stub_module_name(store: &SqliteChainStore, root_cid: &Hash32) -> Option<String> {
    if let Ok(Some(rec)) = store.get_tx_record(root_cid)
        && let TxPayloadHead::ProofSubmit { module_name, .. } = rec.tx_header.payload_head
    {
        return Some(module_name);
    }
    for (k, v) in store.scan_prefix(StateTreeId::Stubs, &[PREFIX_MODULE_LOCK]) {
        if k.len() > 1
            && let Ok(cv) = decode_strict_cbor(&v)
            && let Ok(h) = Hash32Leaf::from_cbor(&cv)
            && h.0 == *root_cid
            && let Ok(name) = String::from_utf8(k[1..].to_vec())
        {
            return Some(name);
        }
    }
    None
}

/// Fetch UTF-8 `Stub.lean` for `cid` from `active_stubs` or `tx_records` (`P3D-02/05/12`).
fn load_stub_lean_utf8(store: &SqliteChainStore, cid: &Hash32) -> Option<String> {
    if let Ok(Some(raw)) = store.get_active_stub_utf8(cid)
        && let Ok(s) = String::from_utf8(raw)
    {
        return Some(s);
    }
    if let Ok(Some(rec)) = store.get_tx_record(cid)
        && let Some(ref z) = rec.stub_lean_zstd
        && let Ok(raw) = decode_wire_zstd(z, MAX_STUB_LEAN_RAW_BYTES)
        && let Ok(s) = String::from_utf8(raw)
    {
        return Some(s);
    }
    None
}

/// Fetch `transitive_axioms` for `active_cid` from `tx_records` OR fallback
/// `SqliteChainStore::get_active_stub_axioms` (Contract #4, `P3D-09/18`).
/// Returns `None` if unavailable locally -> caller MUST abort as Priority-0 `DepsUnavailable`!
fn load_stub_transitive_axioms(store: &SqliteChainStore, active_cid: &Hash32) -> Option<Vec<String>> {
    if let Ok(Some(rec)) = store.get_tx_record(active_cid) {
        return Some(rec.outcome_cert.outcome.transitive_axioms);
    }
    store.get_active_stub_axioms(active_cid)
}

/// Abstract read-only lookup for transitive `DepStubInput` closure collection (`R3D-03`).
trait DepStubSource {
    fn get_stub_leaf(&self, cid: &Hash32) -> Option<StubLeaf>;
    fn resolve_module_name(&self, root_cid: &Hash32) -> Option<String>;
    fn load_stub_lean(&self, cid: &Hash32) -> Option<String>;
    fn load_stub_axioms(&self, cid: &Hash32) -> Option<Vec<String>>;
    fn load_patch_used_dep_cids(&self, patch_cid: &Hash32) -> Vec<Hash32>;
}

impl DepStubSource for SqliteChainStore {
    fn get_stub_leaf(&self, cid: &Hash32) -> Option<StubLeaf> {
        self.get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, cid))
            .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
    }

    fn resolve_module_name(&self, root_cid: &Hash32) -> Option<String> {
        resolve_stub_module_name(self, root_cid)
    }

    fn load_stub_lean(&self, cid: &Hash32) -> Option<String> {
        load_stub_lean_utf8(self, cid)
    }

    fn load_stub_axioms(&self, cid: &Hash32) -> Option<Vec<String>> {
        load_stub_transitive_axioms(self, cid)
    }

    fn load_patch_used_dep_cids(&self, patch_cid: &Hash32) -> Vec<Hash32> {
        if let Some(patch_leaf) = self.get_stub_leaf(patch_cid) {
            patch_leaf.used_dep_cids_sorted
        } else if let Ok(Some(patch_rec)) = self.get_tx_record(patch_cid) {
            patch_rec.outcome_cert.outcome.used_dep_cids
        } else {
            Vec::new()
        }
    }
}

/// Collect the bounded (`<= MAX_TRANSITIVE_DEPS`) transitive dependency stub closure starting
/// from `queue` (`P3D-05/09/18`, `R2D-03b`, `R3D-03`).
fn collect_transitive_dep_stubs_from_queue<S: DepStubSource>(
    store: &S,
    mut queue: VecDeque<(Option<String>, Hash32)>,
    require_healthy: bool,
    allow_root_fallback: bool,
    context_label: &str,
) -> Result<Vec<DepStubInput>, String> {
    let mut out = Vec::new();
    let mut visited: BTreeSet<Hash32> = BTreeSet::new();
    while let Some((mod_opt, root_cid)) = queue.pop_front() {
        if !visited.insert(root_cid) {
            continue;
        }
        if visited.len() > MAX_TRANSITIVE_DEPS {
            return Err(format!(
                "DepsUnavailable: {context_label} transitive dependency closure exceeds cap"
            ));
        }
        let Some(leaf) = store.get_stub_leaf(&root_cid) else {
            return Err(format!(
                "DepsUnavailable: {context_label} upstream StubLeaf missing locally"
            ));
        };
        if require_healthy && !leaf.is_healthy() {
            return Err("0x03 deps_lock references tainted or revoked upstream stub".into());
        }
        let active_cid = leaf.active_patch_cid_opt.unwrap_or(root_cid);
        let module_name = match mod_opt {
            Some(m) => m,
            None => store.resolve_module_name(&root_cid).ok_or_else(|| {
                format!("DepsUnavailable: {context_label} transitive dep module_name missing")
            })?,
        };
        let (resolved_active_cid, stub_lean_utf8) =
            if let Some(s) = store.load_stub_lean(&active_cid) {
                (active_cid, s)
            } else if allow_root_fallback
                && active_cid != root_cid
                && let Some(s) = store.load_stub_lean(&root_cid)
            {
                (root_cid, s)
            } else {
                return Err(format!(
                    "DepsUnavailable: {context_label} upstream Stub.lean missing locally"
                ));
            };
        let transitive_axioms = if allow_root_fallback {
            store
                .load_stub_axioms(&resolved_active_cid)
                .or_else(|| {
                    (resolved_active_cid != root_cid)
                        .then(|| store.load_stub_axioms(&root_cid))
                        .flatten()
                })
                .unwrap_or_default()
        } else {
            store.load_stub_axioms(&resolved_active_cid).ok_or_else(|| {
                format!(
                    "DepsUnavailable: {context_label} upstream transitive_axioms missing locally"
                )
            })?
        };

        // Queue transitive dependencies from root leaf (and active patch if patched)
        for &t_cid in &leaf.used_dep_cids_sorted {
            if !visited.contains(&t_cid) {
                queue.push_back((None, t_cid));
            }
        }
        if resolved_active_cid != root_cid {
            for t_cid in store.load_patch_used_dep_cids(&resolved_active_cid) {
                if !visited.contains(&t_cid) {
                    queue.push_back((None, t_cid));
                }
            }
        }

        out.push(DepStubInput {
            module_name,
            tx_cid: root_cid,
            active_cid: resolved_active_cid,
            stub_lean_utf8,
            transitive_axioms,
        });
    }
    Ok(out)
}

/// Collect the bounded transitive `DepStubInput` closure for a `deps_lock` map (`R3D-03`).
fn collect_transitive_dep_stubs<S: DepStubSource>(
    store: &S,
    seed_deps: &BTreeMap<String, Hash32>,
    require_healthy: bool,
    allow_root_fallback: bool,
) -> Result<Vec<DepStubInput>, String> {
    if seed_deps.is_empty() {
        return Ok(Vec::new());
    }
    let queue: VecDeque<(Option<String>, Hash32)> = seed_deps
        .iter()
        .map(|(dep_mod, &dep_cid)| (Some(dep_mod.clone()), dep_cid))
        .collect();
    let label = if allow_root_fallback {
        "goal dep"
    } else {
        "deps_lock"
    };
    collect_transitive_dep_stubs_from_queue(
        store,
        queue,
        require_healthy,
        allow_root_fallback,
        label,
    )
}

struct ResolvedVerifyInputs {
    dep_stubs: Vec<DepStubInput>,
    goal_close_stmt: Option<String>,
    parent_goal_stmt: Option<String>,
    patch_target_opt: Option<Hash32>,
    root_stub_opt: Option<String>,
    root_dep_stubs: Vec<DepStubInput>,
    goal_dep_stubs: Vec<DepStubInput>,
}

fn select_committee_for_tx(
    store: &SqliteChainStore,
    hdr: &TxHeader,
    attempt: u8,
) -> Result<(Vec<NodeId>, usize), String> {
    let foundation = match &hdr.payload_head {
        TxPayloadHead::ProofSubmit { foundation, .. }
        | TxPayloadHead::ProofPatch { foundation, .. }
        | TxPayloadHead::GoalCreate { foundation, .. }
        | TxPayloadHead::GoalDecompose { foundation, .. } => foundation.as_str(),
        _ => return Err("not a compile tx".into()),
    };
    let roster_ref = store
        .roster_at(hdr.block_ref)
        .ok_or_else(|| "missing Roster[block_ref]".to_string())?;
    let meta_ref = store
        .block_meta(hdr.block_ref)
        .ok_or_else(|| "missing block_meta[block_ref]".to_string())?;
    let params_ref = store.params_at(hdr.block_ref);
    select_committee(
        &roster_ref,
        &meta_ref.next_block_seed,
        hdr.block_ref,
        &hdr.sender,
        hdr.seq_num,
        foundation,
        attempt,
        store.network(),
        &params_ref,
    )
    .ok_or_else(|| "no valid committee for block_ref".to_string())
}

struct AdmittedCommitteeWork {
    _queue_permit: OwnedSemaphorePermit,
    pool: Vec<NodeId>,
    params_ref: ProtocolParams,
    ctx_ref: Hash32,
}

enum CommitteeAdmit {
    AlreadyDone,
    Admitted(Box<AdmittedCommitteeWork>),
}

/// Fast synchronous admission for `0x50 COMMITTEE_PROPOSE` (`F-09`, `R2A-05`):
/// validates `TxHeader`, window, committee membership, 64-slot seq, balance, wallet signature,
/// bounded background queue capacity, `(sender, seq_num)` uniqueness, per-sender session cap,
/// and reserved balance accounting STRICTLY BEFORE Zstd decompression or spawning verification!
fn admit_committee_propose_fast(
    node: &NodeInner,
    prop: &CommitteePropose,
) -> Result<CommitteeAdmit, StreamStatus> {
    let hdr = &prop.tx_envelope.header;
    let tx_cid = hdr.tx_cid();
    let attempt = prop.attempt;
    let block_ref = hdr.block_ref;

    let (pool, required_votes, params_ref, ctx_ref, pk, total_debit) = {
        let core = node.core.lock().unwrap();
        if attempt > MAX_COMMITTEE_ATTEMPT {
            return Err(StreamStatus::InvalidMsg);
        }
        if hdr.version != 1
            || hdr.network != node.network
            || !hdr.payload_head.is_compile_tx()
            || prop.tx_envelope.blobs.len() != hdr.payload_head.content_manifest().len()
        {
            return Err(StreamStatus::InvalidMsg);
        }
        let local_head = core.store.latest_height();
        let h_next = local_head + 1;
        let params_ref = core.store.params_at(block_ref);
        if hdr.encode_canonical().len() > params_ref.max_tx_header_bytes {
            return Err(StreamStatus::InvalidMsg);
        }
        if block_ref > local_head
            || h_next > block_ref.saturating_add(params_ref.tx_inclusion_window_blocks)
        {
            return Err(StreamStatus::InvalidMsg);
        }
        // F-09: Freshness guard on initial `attempt == 0` proposals (`local_head - block_ref <= 2`)
        if attempt == 0 && local_head.saturating_sub(block_ref) > 2 {
            return Err(StreamStatus::InvalidMsg);
        }
        let ctx_ref = core.store.active_chain_hash(block_ref);
        if hdr.chain_context_hash != ctx_ref || ctx_ref != core.store.active_chain_hash(h_next) {
            return Err(StreamStatus::InvalidMsg);
        }
        if core.committee.is_tx_sealed(&tx_cid)
            || core.pending_records.contains_key(&tx_cid)
            || core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &tx_cid))
                .is_some()
            || core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &tx_cid))
                .is_some()
        {
            return Ok(CommitteeAdmit::AlreadyDone);
        }

        let Some(cu_declared) = hdr.payload_head.compute_units_opt() else {
            return Err(StreamStatus::InvalidMsg);
        };
        if cu_declared == 0 || cu_declared > params_ref.max_tx_cu {
            return Err(StreamStatus::InvalidMsg);
        }
        if matches!(hdr.payload_head, TxPayloadHead::GoalCreate { .. }) && cu_declared > 10 {
            return Err(StreamStatus::InvalidMsg);
        }
        let Some(foundation) = hdr.payload_head.foundation_opt() else {
            return Err(StreamStatus::InvalidMsg);
        };
        if !core
            .store
            .active_foundations_at(block_ref)
            .iter()
            .any(|f| f == foundation)
        {
            return Err(StreamStatus::InvalidMsg);
        }

        // Verify local node is actually in the committee pool BEFORE Zstd decompression!
        let Ok((pool, req)) = select_committee_for_tx(&core.store, hdr, attempt) else {
            return Err(StreamStatus::InvalidMsg);
        };
        if !pool.contains(&node.node_id) {
            return Err(StreamStatus::InvalidMsg);
        }

        // 64-slot sequence window + real-time balance check (`>= total_fee + action_principal`)
        let wallet_leaf = core
            .store
            .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &hdr.sender))
            .and_then(|raw| WalletLeaf::decode_canonical(&raw).ok())
            .unwrap_or_default();
        if consume_window64(wallet_leaf.base_seq, wallet_leaf.bitmap, hdr.seq_num).is_err() {
            return Err(StreamStatus::InvalidMsg);
        }

        let Some(meta_ref) = core.store.block_meta(block_ref) else {
            return Err(StreamStatus::InvalidMsg);
        };
        let (priority_tip, action_principal) = match &hdr.payload_head {
            TxPayloadHead::ProofSubmit {
                priority_tip_lemma, ..
            }
            | TxPayloadHead::ProofPatch {
                priority_tip_lemma, ..
            } => (*priority_tip_lemma, 0u64),
            TxPayloadHead::GoalCreate {
                priority_tip_lemma,
                initial_escrow_lemma,
                ..
            } => (*priority_tip_lemma, *initial_escrow_lemma),
            TxPayloadHead::GoalDecompose {
                priority_tip_lemma,
                sincerity_deposit_lemma,
                ..
            } => (*priority_tip_lemma, *sincerity_deposit_lemma),
            _ => return Err(StreamStatus::InvalidMsg),
        };
        let Some(total_raw_bytes) = hdr
            .payload_head
            .content_manifest()
            .iter()
            .try_fold(0u64, |acc, b| acc.checked_add(b.raw_bytes as u64))
        else {
            return Err(StreamStatus::InvalidMsg);
        };
        let Ok(f_base) = u64::try_from((cu_declared as u128) * (meta_ref.next_base_rate as u128))
        else {
            return Err(StreamStatus::InvalidMsg);
        };
        let Ok(f_tip) = u64::try_from((cu_declared as u128) * (priority_tip as u128)) else {
            return Err(StreamStatus::InvalidMsg);
        };
        let stor_rate = calc_storage_rate_per_kib(meta_ref.next_ema_base_rate, &params_ref);
        let f_storage = if total_raw_bytes == 0 {
            0
        } else {
            let Ok(v) =
                u64::try_from((total_raw_bytes.div_ceil(1024) as u128) * (stor_rate as u128))
            else {
                return Err(StreamStatus::InvalidMsg);
            };
            v
        };
        let Some(total_debit) = f_base
            .checked_add(f_tip)
            .and_then(|x| x.checked_add(f_storage))
            .and_then(|x| x.checked_add(action_principal))
        else {
            return Err(StreamStatus::InvalidMsg);
        };
        if wallet_leaf.balance < total_debit {
            return Err(StreamStatus::InvalidMsg);
        }
        let Ok(pk) = resolve_wallet_pubkey(
            &hdr.sender,
            wallet_leaf.auth_pubkey_opt.as_ref(),
            hdr.sender_pubkey_opt.as_ref(),
        ) else {
            return Err(StreamStatus::InvalidMsg);
        };
        (pool, req, params_ref, ctx_ref, pk, total_debit)
    };

    // Verify wallet signature OUTSIDE `node.core` mutex BEFORE admitting a committee session!
    if verify_auth_sig(&pk, &tx_cid, &hdr.sig, &params_ref.enabled_sig_algs).is_err() {
        return Err(StreamStatus::InvalidMsg);
    }

    // Reserve a bounded background committee worker slot BEFORE mutating `CommitteeManager` (`R2A-05`)!
    let queue_permit = node
        .committee_queue_sem
        .clone()
        .try_acquire_owned()
        .map_err(|_| StreamStatus::BusyOrFull)?;

    {
        let mut core = node.core.lock().unwrap();
        if core.committee.is_tx_sealed(&tx_cid)
            || core.pending_records.contains_key(&tx_cid)
            || core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &tx_cid))
                .is_some()
            || core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &tx_cid))
                .is_some()
        {
            return Ok(CommitteeAdmit::AlreadyDone);
        }
        let wallet_balance = core
            .store
            .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &hdr.sender))
            .and_then(|raw| WalletLeaf::decode_canonical(&raw).ok())
            .map_or(0, |w| w.balance);
        let admitted = core.committee.admit_propose_session(
            tx_cid,
            attempt,
            block_ref,
            pool.clone(),
            required_votes,
            hdr.sender,
            hdr.seq_num,
            total_debit,
            wallet_balance,
            prop.tx_envelope.clone(),
        )?;
        if !admitted {
            return Ok(CommitteeAdmit::AlreadyDone);
        }
        // Drain any early `0x51 COMMITTEE_COMMIT` messages that raced ahead of `0x50`!
        let early = core.committee.drain_early_commits(&tx_cid, attempt);
        if !early.is_empty()
            && let Some(roster_ref) = core.store.roster_at(block_ref)
        {
            for cm in early {
                if pool.contains(&cm.checker_node_id)
                    && let Some(leaf) = roster_ref.get(&cm.checker_node_id)
                {
                    let d = cm.sign_digest(node.network, &ctx_ref);
                    if verify_auth_sig(
                        &leaf.auth_pubkey,
                        &d,
                        &cm.sig,
                        &params_ref.enabled_sig_algs,
                    )
                    .is_ok()
                        && let Some(s) = core.committee.get_mut(&tx_cid, attempt)
                    {
                        s.commits.entry(cm.checker_node_id).or_insert(cm);
                    }
                }
            }
        }
    }

    Ok(CommitteeAdmit::Admitted(Box::new(AdmittedCommitteeWork {
        _queue_permit: queue_permit,
        pool,
        params_ref,
        ctx_ref,
    })))
}

async fn handle_committee_propose(
    node: Arc<NodeInner>,
    prop: CommitteePropose,
) -> Result<(), String> {
    match admit_committee_propose_fast(&node, &prop) {
        Ok(CommitteeAdmit::AlreadyDone) => Ok(()),
        Ok(CommitteeAdmit::Admitted(work)) => run_committee_propose_work(node, prop, *work).await,
        Err(st) => Err(format!("0x50 committee admission rejected ({st:?})")),
    }
}

const TX_ALREADY_SEALED_SENTINEL: &str = "__LMR_TX_ALREADY_SEALED__";

/// SPEC-01 §3.2 dynamic per-transaction committee escalation timeout (`attempt_timeout_sec`):
/// `window_sec = tx_inclusion_window_blocks * effective_block_sec`
/// `attempt_timeout_sec = max(3, min(floor(window_sec / 3), max(min(15, floor(window_sec / 3)), floor(effective_block_sec * 3 / 4), ceil(cu_declared * 1.5))))`
///
/// Mainnet V1 (`window_sec = 900s`, `block_duration_sec = 60s`):
/// - `1..=30 CU -> 45s`
/// - `60 CU -> 90s`
/// - `200..=300 CU -> 300s`
pub(crate) fn calc_committee_attempt_timeout_sec(
    params: &ProtocolParams,
    effective_block_sec: u64,
    cu_declared: u16,
) -> u64 {
    let blk_sec = effective_block_sec.max(1);
    let window_sec = params.tx_inclusion_window_blocks.saturating_mul(blk_sec);
    let third_window = window_sec / 3;
    let floor_min_15 = 15u64.min(third_window);
    let three_quarter_blk = blk_sec.saturating_mul(3) / 4;
    let cu_scaled = (u64::from(cu_declared.max(1)).saturating_mul(3)).div_ceil(2);
    let target = floor_min_15.max(three_quarter_blk).max(cu_scaled);
    target.min(third_window).max(3)
}

/// RAII cleanup guard ensuring an entry in `NodeInner::in_flight_verifications` is always removed
/// even if the leader verification task is dropped or cancelled.
struct InFlightVerifyGuard {
    node: Arc<NodeInner>,
    tx_cid: Hash32,
}

impl Drop for InFlightVerifyGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.node.in_flight_verifications.lock() {
            map.remove(&self.tx_cid);
        }
    }
}

enum InFlightVerifyRole {
    Leader {
        tx: watch::Sender<Option<Result<VerifyResult, String>>>,
        _guard: InFlightVerifyGuard,
    },
    Follower(watch::Receiver<Option<Result<VerifyResult, String>>>),
}

async fn run_committee_propose_work(
    node: Arc<NodeInner>,
    prop: CommitteePropose,
    work: AdmittedCommitteeWork,
) -> Result<(), String> {
    let tx_cid = prop.tx_envelope.header.tx_cid();
    let attempt = prop.attempt;
    let res = run_committee_propose_work_inner(node.clone(), prop, &work).await;
    if res.is_err() {
        // R2A-05: Clean up failed session immediately so bad blobs / DepsUnavailable / infra errors
        // never pin `(sender, seq_num)`, per-sender slots, or reserved balance!
        node.core
            .lock()
            .unwrap()
            .committee
            .remove_session(&tx_cid, attempt);
    }
    res
}

async fn run_committee_propose_work_inner(
    node: Arc<NodeInner>,
    prop: CommitteePropose,
    work: &AdmittedCommitteeWork,
) -> Result<(), String> {
    let tx_cid = prop.tx_envelope.header.tx_cid();
    let attempt = prop.attempt;
    let pool = &work.pool;
    let params_ref = &work.params_ref;
    let ctx_ref = work.ctx_ref;

    // F-07 + P3D-03: Decompress & verify ALL blobs (outside `core` mutex!), returning ALL UTF-8 sources!
    let decoded_blobs = verify_tx_envelope_blobs(&prop.tx_envelope)?;
    let source_utf8 = decoded_blobs
        .first()
        .cloned()
        .ok_or_else(|| "missing primary source blob".to_string())?;
    let subgoal_sources_utf8: Vec<String> = if decoded_blobs.len() > 1 {
        decoded_blobs[1..].to_vec()
    } else {
        Vec::new()
    };

    // Cache decoded source blobs in bounded hot cache so this Checker can serve `0x72`,
    // and check for a cached local `VerifyResult` (`SPEC-01 §3.2`, `R2A-05`) so `attempt = 1 / 2`
    // reuses `attempt = 0`'s verification output without re-running `ProofVerifier`!
    let cached_vres = {
        let mut core = node.core.lock().unwrap();
        if core.committee.is_tx_sealed(&tx_cid) || core.pending_records.contains_key(&tx_cid) {
            return Ok(());
        }
        for (idx, text) in decoded_blobs.iter().enumerate() {
            core.archive
                .insert_hot_cache(tx_cid, idx as u16, text.as_bytes().to_vec());
        }
        core.committee.get_cached_verify_result(&tx_cid)
    };

    node.metrics
        .committee_proposes_handled
        .fetch_add(1, Ordering::Relaxed);

    let vres = if let Some(cached) = cached_vres {
        cached
    } else {
        // Singleflight deduplication by `tx_cid`: if an earlier `attempt` on this node is already
        // verifying the exact same `tx_cid`, await its completion instead of consuming a second
        // `verify_sem` lane and spawning a duplicate 8 GiB Lean sandbox!
        let role = {
            let mut inflight = node.in_flight_verifications.lock().unwrap();
            if let Some(rx) = inflight.get(&tx_cid) {
                InFlightVerifyRole::Follower(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                inflight.insert(tx_cid, rx);
                InFlightVerifyRole::Leader {
                    tx,
                    _guard: InFlightVerifyGuard {
                        node: node.clone(),
                        tx_cid,
                    },
                }
            }
        };

        let verify_outcome: Result<VerifyResult, String> = match role {
            InFlightVerifyRole::Follower(mut rx) => {
                let waited = rx
                    .wait_for(|opt| opt.is_some())
                    .await
                    .map_err(|_| "in-flight verification leader dropped".to_string())?;
                waited.as_ref().expect("wait_for ensured Some").clone()
            }
            InFlightVerifyRole::Leader { tx, _guard } => {
                // Re-check `verify_cache` after claiming leadership to close the narrow race window
                // where a prior leader cached & removed `in_flight_verifications` right before us.
                let raced_cache = node
                    .core
                    .lock()
                    .unwrap()
                    .committee
                    .get_cached_verify_result(&tx_cid);
                let outcome = if let Some(cached) = raced_cache {
                    Ok(cached)
                } else {
                    async {
                        // F-07 + P3D-02/03/05/09/12/18 + R2D-03a/b + R3D-03: Collect transitive
                        // `deps_lock` closure, `0x22` parent goal statement + `goal_dep_stubs`,
                        // `0x03` root Stub.lean + `root_dep_stubs`, and `0x01` goal_close statement
                        // + `goal_dep_stubs`. Abort cleanly as Priority-0 `DepsUnavailable` if any
                        // required dependency artifact is missing!
                        let resolved = {
                            let core = node.core.lock().unwrap();
                            if core.committee.is_tx_sealed(&tx_cid)
                                || core.pending_records.contains_key(&tx_cid)
                            {
                                return Err(TX_ALREADY_SEALED_SENTINEL.to_string());
                            }

                            // 0x03 PROOF_PATCH (`R2D-03a/b` & `R2C-13`): allow patching BOTH
                            // `TAINTED` and `REVOKED_UNSOUND` 0x01 roots, forbid self-reference in
                            // `deps_lock`, and collect transitive `root_dep_stubs` for re-projecting
                            // the root's `Stub.lean`!
                            let (patch_target_opt, root_stub_opt, root_dep_stubs) =
                                if let TxPayloadHead::ProofPatch {
                                    target_tx_cid,
                                    deps_lock,
                                    ..
                                } = &prop.tx_envelope.header.payload_head
                                {
                                    if deps_lock.values().any(|c| c == target_tx_cid) {
                                        return Err(
                                            "0x03 deps_lock must not reference target_tx_cid"
                                                .into(),
                                        );
                                    }
                                    let Some(target_leaf) = core
                                        .store
                                        .get_leaf(
                                            StateTreeId::Stubs,
                                            &key_hash32(PREFIX_STUB, target_tx_cid),
                                        )
                                        .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
                                    else {
                                        return Err(
                                            "DepsUnavailable: 0x03 target StubLeaf missing".into(),
                                        );
                                    };
                                    if target_leaf.tx_kind != TAG_TX_PROOF_SUBMIT {
                                        return Err(
                                            "0x03 target root stub must be a 0x01 ProofSubmit stub"
                                                .into(),
                                        );
                                    }
                                    if !matches!(
                                        target_leaf.status,
                                        StubLeaf::STATUS_TAINTED
                                            | StubLeaf::STATUS_REVOKED_UNSOUND
                                    ) {
                                        return Err(
                                            "0x03 target root stub must be TAINTED or REVOKED_UNSOUND"
                                                .into(),
                                        );
                                    }
                                    let root_stub = load_stub_lean_utf8(&core.store, target_tx_cid)
                                        .ok_or_else(|| {
                                            "DepsUnavailable: 0x03 target root Stub.lean missing"
                                                .to_string()
                                        })?;

                                    let root_deps = if target_leaf.used_dep_cids_sorted.is_empty() {
                                        Vec::new()
                                    } else {
                                        let r_queue: VecDeque<(Option<String>, Hash32)> =
                                            target_leaf
                                                .used_dep_cids_sorted
                                                .iter()
                                                .copied()
                                                .map(|cid| (None, cid))
                                                .collect();
                                        collect_transitive_dep_stubs_from_queue(
                                            &core.store,
                                            r_queue,
                                            false,
                                            true,
                                            "0x03 root dep",
                                        )?
                                    };
                                    (Some(*target_tx_cid), Some(root_stub), root_deps)
                                } else {
                                    (None, None, Vec::new())
                                };

                            // Transitive closure of `deps_lock` via `StubLeaf.used_dep_cids_sorted`
                            // (`P3D-05/09/18`)
                            let is_patch = patch_target_opt.is_some();
                            let dep_stubs = if let Some(deps_lock) =
                                prop.tx_envelope.header.payload_head.deps_lock_opt()
                            {
                                collect_transitive_dep_stubs(&core.store, deps_lock, is_patch, false)?
                            } else {
                                Vec::new()
                            };

                            // R3D-03: For `0x01 ProofSubmit { goal_close: Some(gc) }`, resolve BOTH
                            // the goal's statement AND the transitive closure of `GoalLeaf.deps_lock`
                            // into `goal_dep_stubs` (with `require_healthy = false` + root fallback so
                            // even a refutation of a goal importing a tainted stub can compile
                            // `LmrGoalStmt`!).
                            let (goal_close_stmt, goal_close_deps) =
                                if let TxPayloadHead::ProofSubmit {
                                    goal_close: Some(gc),
                                    ..
                                } = &prop.tx_envelope.header.payload_head
                                {
                                    let raw = core
                                        .store
                                        .get_goal_statement_raw(&gc.goal_id)
                                        .ok()
                                        .flatten()
                                        .ok_or_else(|| {
                                            "DepsUnavailable: goal_close statement missing locally"
                                                .to_string()
                                        })?;
                                    let stmt = String::from_utf8(raw).map_err(|_| {
                                        "DepsUnavailable: goal_close statement invalid UTF-8"
                                            .to_string()
                                    })?;
                                    let goal_leaf = core
                                        .store
                                        .get_leaf(
                                            StateTreeId::Goals,
                                            &key_str(PREFIX_GOAL, &gc.goal_id),
                                        )
                                        .and_then(|raw_leaf| {
                                            GoalLeaf::decode_canonical(&raw_leaf).ok()
                                        })
                                        .ok_or_else(|| {
                                            "DepsUnavailable: goal_close GoalLeaf missing locally"
                                                .to_string()
                                        })?;
                                    let g_deps = collect_transitive_dep_stubs(
                                        &core.store,
                                        &goal_leaf.deps_lock,
                                        false,
                                        true,
                                    )?;
                                    (Some(stmt), g_deps)
                                } else {
                                    (None, Vec::new())
                                };

                            // R3D-03: For `0x22 GoalDecompose { parent_goal_id }`, resolve BOTH the
                            // parent goal's statement AND the transitive closure of parent
                            // `GoalLeaf.deps_lock` into `goal_dep_stubs`!
                            let (parent_goal_stmt, parent_goal_deps) =
                                if let TxPayloadHead::GoalDecompose { parent_goal_id, .. } =
                                    &prop.tx_envelope.header.payload_head
                                {
                                    let raw = core
                                        .store
                                        .get_goal_statement_raw(parent_goal_id)
                                        .ok()
                                        .flatten()
                                        .ok_or_else(|| {
                                            "DepsUnavailable: 0x22 parent goal statement missing locally"
                                                .to_string()
                                        })?;
                                    let stmt = String::from_utf8(raw).map_err(|_| {
                                        "DepsUnavailable: 0x22 parent goal statement invalid UTF-8"
                                            .to_string()
                                    })?;
                                    let parent_leaf = core
                                        .store
                                        .get_leaf(
                                            StateTreeId::Goals,
                                            &key_str(PREFIX_GOAL, parent_goal_id),
                                        )
                                        .and_then(|raw_leaf| {
                                            GoalLeaf::decode_canonical(&raw_leaf).ok()
                                        })
                                        .ok_or_else(|| {
                                            "DepsUnavailable: 0x22 parent GoalLeaf missing locally"
                                                .to_string()
                                        })?;
                                    let g_deps = collect_transitive_dep_stubs(
                                        &core.store,
                                        &parent_leaf.deps_lock,
                                        false,
                                        true,
                                    )?;
                                    (Some(stmt), g_deps)
                                } else {
                                    (None, Vec::new())
                                };

                            let goal_dep_stubs = if !goal_close_deps.is_empty() {
                                goal_close_deps
                            } else {
                                parent_goal_deps
                            };

                            ResolvedVerifyInputs {
                                dep_stubs,
                                goal_close_stmt,
                                parent_goal_stmt,
                                patch_target_opt,
                                root_stub_opt,
                                root_dep_stubs,
                                goal_dep_stubs,
                            }
                        };

                        // Run `ProofVerifier::verify` on blocking threadpool gated by `node.verify_sem`
                        // (`F-09`)!
                        let verify_req = VerifyRequest::from_tx(
                            node.network,
                            node.genesis_hash,
                            prop.tx_envelope.header.clone(),
                            source_utf8,
                            node.node_id,
                            params_ref,
                        )
                        .with_context(resolved.dep_stubs, resolved.goal_close_stmt)
                        .with_decompose_context(resolved.parent_goal_stmt, subgoal_sources_utf8)
                        .with_patch_context_opt(resolved.patch_target_opt, resolved.root_stub_opt)
                        .with_patch_root_deps(resolved.root_dep_stubs)
                        .with_goal_deps(resolved.goal_dep_stubs);

                        let verify_permit = node
                            .verify_sem
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|_| "verifier semaphore closed".to_string())?;
                        let verifier = node.verifier.clone();
                        let res = tokio::task::spawn_blocking(move || verifier.verify(&verify_req))
                            .await
                            .map_err(|e| format!("verifier join error: {e}"))?
                            .map_err(|e| format!("verifier infra error (Priority 0): {e}"))?;
                        drop(verify_permit);

                        // R2A-05: Cache local `VerifyResult` per `tx_cid` BEFORE clearing
                        // `in_flight_verifications` so `attempt = 1 / 2` reuses it cleanly!
                        node.core
                            .lock()
                            .unwrap()
                            .committee
                            .cache_verify_result(tx_cid, res.clone());
                        Ok(res)
                    }
                    .await
                };
                let _ = tx.send(Some(outcome.clone()));
                drop(_guard);
                outcome
            }
        };

        match verify_outcome {
            Ok(res) => res,
            Err(e) if e == TX_ALREADY_SEALED_SENTINEL => return Ok(()),
            Err(e) => return Err(e),
        }
    };

    if vres.simulated_delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(vres.simulated_delay_ms)).await;
    }

    let outcome_hash = vres.outcome.outcome_hash();
    // F-08: Use OS CSPRNG for 256-bit committee commit-reveal nonces!
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce)
        .map_err(|e| format!("OS CSPRNG unavailable for 0x51 commit nonce: {e}"))?;
    let commit_hash = CommitteeCommit::calc_commit_hash(&outcome_hash, &nonce, &node.node_id);

    let mut commit = CommitteeCommit {
        tx_cid,
        attempt,
        checker_node_id: node.node_id,
        commit_hash,
        sig: AuthSig {
            alg_id: node.auth_keypair.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let c_dig = commit.sign_digest(node.network, &ctx_ref);
    commit.sig = node
        .auth_keypair
        .sign_deterministic(&c_dig)
        .map_err(|e| e.to_string())?;

    let mut reveal = CommitteeReveal {
        tx_cid,
        attempt,
        outcome: vres.outcome,
        checker_node_id: node.node_id,
        nonce,
        heartbeats_raw: vres.heartbeats_raw,
        sig: AuthSig {
            alg_id: node.auth_keypair.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let r_dig = reveal.sign_digest(node.network, &ctx_ref);
    reveal.sig = node
        .auth_keypair
        .sign_deterministic(&r_dig)
        .map_err(|e| e.to_string())?;

    let verifier_error = vres.error;
    let (reveal_dispatch, sealed_record) = {
        let mut core = node.core.lock().unwrap();
        if !verifier_error.is_empty() {
            core.record_committee_stderr_preview(tx_cid, &verifier_error);
        }
        let Some(sess) = core.committee.get_mut(&tx_cid, attempt) else {
            return Ok(());
        };
        sess.commits.insert(node.node_id, commit.clone());
        sess.reveals.insert(node.node_id, reveal.clone());
        sess.local_reveal = Some(reveal);
        sess.local_stub_raw = vres.stub_lean_raw;
        let rev_disp = sess.take_new_reveal_targets(node.node_id);
        let sealed = sess.try_seal_record();
        (rev_disp, sealed)
    };

    // Broadcast `0x51 COMMITTEE_COMMIT` to all other committee pool members!
    node.metrics
        .committee_commits_sent
        .fetch_add(1, Ordering::Relaxed);
    for &peer in pool {
        if peer == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let cm = commit.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, peer, None).await {
                let _ = send_one_way_typed_timeout(
                    &conn,
                    TAG_COMMITTEE_COMMIT,
                    &cm,
                    Duration::from_secs(3),
                )
                .await;
            }
        });
    }

    if let Some((rev, targets)) = reveal_dispatch {
        dispatch_committee_reveals(node.clone(), rev, targets).await;
    }
    if let Some(rec) = sealed_record {
        publish_sealed_committee_record(node, rec).await;
    }
    Ok(())
}

async fn handle_committee_commit(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    commit: CommitteeCommit,
) -> bool {
    // F-18: Enforce peer identity binding & valid attempt range
    if commit.attempt > MAX_COMMITTEE_ATTEMPT || peer_node_id != commit.checker_node_id {
        return false;
    }
    let (reveal_dispatch, sealed_record) = {
        let mut core = node.core.lock().unwrap();
        if core.committee.is_tx_sealed(&commit.tx_cid) {
            return true;
        }
        let Some(sess) = core.committee.get_mut(&commit.tx_cid, commit.attempt) else {
            // F-18: Verify `commit.sig` against current roster BEFORE buffering in `early_commits`!
            let h_next = core.store.latest_height() + 1;
            let params = core.store.params_at(h_next);
            let ctx = core.store.active_chain_hash(h_next);
            let Some(roster) = resolve_effective_pre_roster(&core.store, h_next) else {
                return false;
            };
            let Some(leaf) = roster.get(&commit.checker_node_id) else {
                return false;
            };
            let digest = commit.sign_digest(node.network, &ctx);
            if verify_auth_sig(&leaf.auth_pubkey, &digest, &commit.sig, &params.enabled_sig_algs)
                .is_err()
            {
                return false;
            }
            return core.committee.buffer_early_commit(commit);
        };
        if !sess.pool.contains(&commit.checker_node_id) {
            return false;
        }
        let block_ref = sess.block_ref;
        let Some(roster_ref) = core.store.roster_at(block_ref) else {
            return false;
        };
        let Some(leaf) = roster_ref.get(&commit.checker_node_id) else {
            return false;
        };
        let params_ref = core.store.params_at(block_ref);
        let ctx_ref = core.store.active_chain_hash(block_ref);
        let digest = commit.sign_digest(node.network, &ctx_ref);
        if verify_auth_sig(
            &leaf.auth_pubkey,
            &digest,
            &commit.sig,
            &params_ref.enabled_sig_algs,
        )
        .is_err()
        {
            return false;
        }
        let checker_id = commit.checker_node_id;
        let expected_ch = commit.commit_hash;
        let sess = core
            .committee
            .get_mut(&commit.tx_cid, commit.attempt)
            .unwrap();
        sess.commits.entry(checker_id).or_insert(commit);
        // Promote verified `early_reveal` once commit-reveal hash binds cleanly!
        if let Some(early_rev) = sess.early_reveals.remove(&checker_id) {
            let outcome_hash = early_rev.outcome.outcome_hash();
            let calc_ch = CommitteeCommit::calc_commit_hash(
                &outcome_hash,
                &early_rev.nonce,
                &early_rev.checker_node_id,
            );
            if calc_ch == expected_ch {
                sess.reveals.entry(checker_id).or_insert(early_rev);
            }
        }
        let rev_disp = sess.take_new_reveal_targets(node.node_id);
        let sealed = sess.try_seal_record();
        (rev_disp, sealed)
    };

    if let Some((rev, targets)) = reveal_dispatch {
        dispatch_committee_reveals(node.clone(), rev, targets).await;
    }
    if let Some(rec) = sealed_record {
        publish_sealed_committee_record(node, rec).await;
    }
    true
}

async fn handle_committee_reveal(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    reveal: CommitteeReveal,
) -> bool {
    // F-18: Enforce peer identity binding & valid attempt range
    if reveal.attempt > MAX_COMMITTEE_ATTEMPT || peer_node_id != reveal.checker_node_id {
        return false;
    }
    let sealed_record = {
        let mut core = node.core.lock().unwrap();
        if core.committee.is_tx_sealed(&reveal.tx_cid) {
            return true;
        }
        let Some(sess) = core.committee.get_mut(&reveal.tx_cid, reveal.attempt) else {
            return false;
        };
        if !sess.pool.contains(&reveal.checker_node_id) {
            return false;
        }
        let block_ref = sess.block_ref;
        let env_hdr_opt = sess.tx_envelope.as_ref().map(|e| e.header.clone());

        // F-18: Verify `CommitteeOutcome` invariants, `verdict_hash`, `heartbeats_raw`, AND
        // `reveal.sig` BEFORE storing into EITHER `early_reveals` OR `reveals`!
        if reveal.outcome.tx_cid != reveal.tx_cid
            || reveal.outcome.block_ref != block_ref
            || reveal.outcome.validate_invariants().is_err()
        {
            return false;
        }
        let Some(roster_ref) = core.store.roster_at(block_ref) else {
            return false;
        };
        let Some(leaf) = roster_ref.get(&reveal.checker_node_id) else {
            return false;
        };
        let params_ref = core.store.params_at(block_ref);
        let ctx_ref = core.store.active_chain_hash(block_ref);
        let Some(ref hdr) = env_hdr_opt else {
            return false;
        };
        let Some(foundation) = hdr.payload_head.foundation_opt() else {
            return false;
        };
        let Some(cu_declared) = hdr.payload_head.compute_units_opt() else {
            return false;
        };
        let expected_vh =
            reveal
                .outcome
                .calc_verdict_hash(node.network, &node.genesis_hash, foundation);
        if reveal.outcome.verdict_hash != expected_vh {
            return false;
        }
        let max_hb_raw = (cu_declared as u64).saturating_mul(params_ref.heartbeats_raw_per_cu);
        if reveal.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS
            && reveal.heartbeats_raw > max_hb_raw
        {
            return false;
        }
        let digest = reveal.sign_digest(node.network, &ctx_ref);
        if verify_auth_sig(
            &leaf.auth_pubkey,
            &digest,
            &reveal.sig,
            &params_ref.enabled_sig_algs,
        )
        .is_err()
        {
            return false;
        }

        let sess = core
            .committee
            .get_mut(&reveal.tx_cid, reveal.attempt)
            .unwrap();
        // Strict commit-reveal binding (`SPEC-01 §3.2`): if verified `0x53` raced ahead of `0x51`
        // over concurrent QUIC streams, stage in bounded `early_reveals` until `0x51` arrives!
        let Some(prior_commit) = sess.commits.get(&reveal.checker_node_id) else {
            if sess.early_reveals.len() < sess.pool.len().min(16) {
                sess.early_reveals
                    .entry(reveal.checker_node_id)
                    .or_insert(reveal);
            }
            return true;
        };
        let outcome_hash = reveal.outcome.outcome_hash();
        let expected_commit_hash = CommitteeCommit::calc_commit_hash(
            &outcome_hash,
            &reveal.nonce,
            &reveal.checker_node_id,
        );
        if prior_commit.commit_hash != expected_commit_hash {
            return false;
        }
        sess.reveals
            .entry(reveal.checker_node_id)
            .or_insert(reveal);
        sess.try_seal_record()
    };

    if let Some(rec) = sealed_record {
        publish_sealed_committee_record(node, rec).await;
    }
    true
}

async fn dispatch_committee_reveals(
    node: Arc<NodeInner>,
    rev: CommitteeReveal,
    targets: Vec<NodeId>,
) {
    node.metrics
        .committee_reveals_sent
        .fetch_add(targets.len() as u64, Ordering::Relaxed);
    for peer in targets {
        let node_c = node.clone();
        let rc = rev.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, peer, None).await {
                let _ = send_one_way_typed_timeout(
                    &conn,
                    TAG_COMMITTEE_REVEAL,
                    &rc,
                    Duration::from_secs(5),
                )
                .await;
            }
        });
    }
}

async fn publish_sealed_committee_record(node: Arc<NodeInner>, rec: TxExecutionRecord) {
    node.metrics
        .committee_records_sealed
        .fetch_add(1, Ordering::Relaxed);
    let tag = if rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
        TAG_COMMITTEE_CONFIRM
    } else {
        TAG_COMMITTEE_REJECT
    };
    let mut raw = Vec::new();
    raw.push(tag);
    raw.extend_from_slice(&rec.encode_canonical());
    ingest_committee_record(node.clone(), rec).await;
    let _ = node.gossip_tx_tx.broadcast(Bytes::from(raw)).await;
}

// ---------------------------------------------------------------------------
// Off-chain Signed PeerDirectory (`/lemmarium/peerdir/1`)
// ---------------------------------------------------------------------------

pub(super) fn dir_seq_meta_key(node_id: &NodeId) -> String {
    format!("dir_seq_{}", hex::encode(node_id))
}

pub(super) fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(1)
        .max(1)
}

/// Union of current BFT height's active witnesses (`core.bft.cfg.witnesses`) and the next
/// height's witnesses whenever resolvable (`#11`, `PeerScoreTable` active-witness protection).
pub(super) fn active_protected_witnesses(core: &NodeCore) -> BTreeSet<NodeId> {
    let mut protected: BTreeSet<NodeId> = core.bft.cfg.witnesses.iter().copied().collect();
    let cur_h = core.bft.cfg.height;
    let next_h = cur_h.saturating_add(1);
    let latest_h = core.store.latest_height();

    if latest_h >= cur_h {
        let next_cfg = super::bft_driver::make_bft_config_for_height(&core.store, next_h);
        if next_cfg.quorum > 0 {
            protected.extend(next_cfg.witnesses);
        }
        let tip_next_h = latest_h.saturating_add(1);
        if tip_next_h != cur_h && tip_next_h != next_h {
            let tip_cfg = super::bft_driver::make_bft_config_for_height(&core.store, tip_next_h);
            if tip_cfg.quorum > 0 {
                protected.extend(tip_cfg.witnesses);
            }
        }
    } else if let Some(fin_hh) = core.bft.finalized_hash
        && let Some(prop) = core.bft.proposals.get(&fin_hh)
        && let Some(pre_roster) = resolve_effective_pre_roster(&core.store, cur_h)
    {
        let next_params = core.store.params_at(next_h);
        let next_witnesses = lemmarium_protocol::executor::select_witnesses(
            &pre_roster,
            &prop.header.next_block_seed,
            next_h,
            &next_params,
        );
        protected.extend(next_witnesses);
    }

    protected
}

/// Merge operator-configured `static_bootstrap_addrs` (placed first so they are never crowded out)
/// with the latest verified dynamic `SignedEndpointRecord` addresses, deduplicated and capped at
/// `MAX_DIRECT_ADDRS` (`#14`).
fn merge_static_and_dynamic_addr(
    ep_id: EndpointId,
    dynamic_addrs: impl IntoIterator<Item = SocketAddr>,
    static_addrs: Option<&BTreeSet<SocketAddr>>,
) -> EndpointAddr {
    let mut merged: Vec<TransportAddr> = Vec::new();
    let mut seen: BTreeSet<SocketAddr> = BTreeSet::new();
    if let Some(s_addrs) = static_addrs {
        for &sa in s_addrs {
            if merged.len() >= MAX_DIRECT_ADDRS {
                break;
            }
            if seen.insert(sa) {
                merged.push(TransportAddr::Ip(sa));
            }
        }
    }
    let dyn_sorted: BTreeSet<SocketAddr> = dynamic_addrs.into_iter().collect();
    for sa in dyn_sorted {
        if merged.len() >= MAX_DIRECT_ADDRS {
            break;
        }
        if seen.insert(sa) {
            merged.push(TransportAddr::Ip(sa));
        }
    }
    EndpointAddr::from_parts(ep_id, merged)
}

fn prune_stale_endpoints_from_lookup(node: &NodeInner, stale_eps: &[EndpointId]) {
    if stale_eps.is_empty() {
        return;
    }
    let Some(lk) = &node.udp_lookup else {
        return;
    };
    let static_snapshot = node.static_bootstrap_addrs.lock().unwrap().clone();
    for &old_ep in stale_eps {
        if old_ep == node.endpoint_id {
            continue;
        }
        if let Some(static_addrs) = static_snapshot.get(&old_ep) {
            let restored =
                merge_static_and_dynamic_addr(old_ep, std::iter::empty(), Some(static_addrs));
            lk.set_endpoint_info(restored);
        } else {
            lk.remove_endpoint_info(old_ep);
        }
    }
}

/// Synchronize all cached active on-chain `Roster` records from `core.peer_dir` into `udp_lookup`
/// via `MemoryLookup::set_endpoint_info` (preserving `static_bootstrap_addrs`), and prune
/// non-roster directory endpoints not pinned in `static_bootstrap_addrs` (`#13`, `#14`).
pub(super) fn refresh_roster_lookup_from_directory(node: &NodeInner) {
    let (roster_ids, roster_addrs, non_roster_eps, roster_nid_eps) = {
        let mut core = node.core.lock().unwrap();
        let roster_ids = core.active_roster_ids();
        let has_lookup = node.udp_lookup.is_some();
        let roster_addrs = if has_lookup {
            core.peer_dir.roster_endpoint_addrs(&roster_ids)
        } else {
            Vec::new()
        };
        let non_roster_eps = if has_lookup {
            core.peer_dir.non_roster_endpoints(&roster_ids)
        } else {
            Vec::new()
        };
        let roster_nid_eps: Vec<(NodeId, EndpointId)> = core
            .peer_dir
            .roster_records(&roster_ids)
            .into_iter()
            .filter_map(|rec| {
                EndpointId::from_bytes(&rec.iroh_endpoint_id)
                    .ok()
                    .map(|ep| (rec.node_id, ep))
            })
            .collect();
        (roster_ids, roster_addrs, non_roster_eps, roster_nid_eps)
    };

    if let Ok(mut known) = node.known_endpoints.try_write() {
        for (nid, ep_id) in roster_nid_eps {
            if known.contains_key(&nid) || known.len() < super::wire_server::MAX_KNOWN_ENDPOINTS {
                known.insert(nid, ep_id);
            } else if let Some(victim) = known.keys().find(|id| !roster_ids.contains(*id)).copied()
            {
                known.remove(&victim);
                known.insert(nid, ep_id);
            }
        }
    }

    let Some(lk) = &node.udp_lookup else {
        return;
    };

    let static_snapshot: BTreeMap<EndpointId, BTreeSet<SocketAddr>> =
        node.static_bootstrap_addrs.lock().unwrap().clone();

    for ep_addr in roster_addrs {
        let merged = merge_static_and_dynamic_addr(
            ep_addr.id,
            ep_addr.ip_addrs().copied(),
            static_snapshot.get(&ep_addr.id),
        );
        lk.set_endpoint_info(merged);
    }

    for ep_id in non_roster_eps {
        if ep_id == node.endpoint_id {
            continue;
        }
        if let Some(static_addrs) = static_snapshot.get(&ep_id) {
            let restored =
                merge_static_and_dynamic_addr(ep_id, std::iter::empty(), Some(static_addrs));
            lk.set_endpoint_info(restored);
        } else {
            lk.remove_endpoint_info(ep_id);
        }
    }
}

/// Refresh and sign our own `SignedEndpointRecord` whenever our direct addresses/endpoint changed,
/// our local record is missing/behind `core.self_dir_seq`, or `force` is set (`#12`).
///
/// Persists `next_seq = core.self_dir_seq.saturating_add(1).max(unix_ms)` into SQLite `meta`
/// strictly BEFORE signing so clock rewinds + port changes can never emit stale sequences.
fn refresh_self_peer_dir_record_locked(
    node: &NodeInner,
    core: &mut NodeCore,
    roster_ids: &BTreeSet<NodeId>,
    force: bool,
) -> (bool, Vec<EndpointId>) {
    let self_addr = node.endpoint.addr();
    let mut cur_addrs: Vec<String> = self_addr
        .ip_addrs()
        .take(MAX_DIRECT_ADDRS)
        .map(|a| a.to_string())
        .collect();
    cur_addrs.sort();
    cur_addrs.dedup();
    let cur_ep_bytes = *self_addr.id.as_bytes();
    let needs_refresh = force
        || core.peer_dir.get(&node.node_id).is_none_or(|r| {
            r.direct_addrs != cur_addrs
                || r.iroh_endpoint_id != cur_ep_bytes
                || r.seq < core.self_dir_seq
        });
    if !needs_refresh {
        return (false, Vec::new());
    }
    let next_seq = core.self_dir_seq.saturating_add(1).max(current_unix_ms());
    let key = dir_seq_meta_key(&node.node_id);
    if let Err(e) = core.store.set_meta_u64(&key, next_seq) {
        eprintln!(
            "[WARN][PEER_DIR] failed to persist self_dir_seq={next_seq} to SQLite meta: {e}"
        );
        return (false, Vec::new());
    }
    core.self_dir_seq = next_seq;
    let self_rec = SignedEndpointRecord::build_signed(
        node.network,
        &node.genesis_hash,
        &node.auth_keypair,
        &self_addr,
        next_seq,
        true,
    );
    let (_, evicted) = core
        .peer_dir
        .insert_verified_with_roster(self_rec, roster_ids);
    (true, evicted)
}

pub(super) async fn ingest_peer_dir_batch(node: &NodeInner, raw: &[u8]) {
    let _ = ingest_peer_dir_batch_inner(node, raw).await;
}

async fn ingest_peer_dir_batch_inner(node: &NodeInner, raw: &[u8]) -> bool {
    let Ok(records) = PeerDirectory::decode_batch(raw) else {
        return false;
    };
    if records.is_empty() {
        return false;
    }

    // Fast pre-filter against already-known `peer_dir` sequence numbers and cached `active_roster_ids`
    // BEFORE decoding pubkeys or verifying signatures: in steady state after directory convergence,
    // 99.9% of incoming records already have `existing.seq >= rec.seq`, avoiding redundant signature
    // verification and full `historical_rosters` SQLite decodes!
    let mut self_candidates: Vec<SignedEndpointRecord> = Vec::new();
    let mut grouped_by_node: BTreeMap<NodeId, Vec<SignedEndpointRecord>> = BTreeMap::new();
    for rec in records {
        if rec.node_id == node.node_id {
            self_candidates.push(rec);
            continue;
        }
        grouped_by_node.entry(rec.node_id).or_default().push(rec);
    }

    let (enabled_algs, roster_ids, cur_self_dir_seq, candidates_to_verify, same_seq_roster_refresh) = {
        let mut core = node.core.lock().unwrap();
        let h_next = core.store.latest_height() + 1;
        let algs = core.store.params_at(h_next).enabled_sig_algs;
        let ids = core.active_roster_ids();
        let cur_seq = core.self_dir_seq;
        let mut to_verify: Vec<(NodeId, Vec<SignedEndpointRecord>)> = Vec::new();
        let mut refresh_ids: Vec<(NodeId, EndpointId, Option<EndpointAddr>)> = Vec::new();
        for (nid, mut cands) in grouped_by_node {
            let existing_seq = core.peer_dir.get(&nid).map(|r| r.seq);
            cands.sort_by_key(|a| std::cmp::Reverse(a.seq));
            let newer: Vec<SignedEndpointRecord> = cands
                .into_iter()
                .take(4)
                .filter(|r| existing_seq.is_none_or(|prev| r.seq > prev))
                .collect();
            if !newer.is_empty() {
                to_verify.push((nid, newer));
            } else if node.udp_lookup.is_some()
                && ids.contains(&nid)
                && let Some(auth_rec) = core.peer_dir.get(&nid)
                && let Ok(auth_ep_id) = EndpointId::from_bytes(&auth_rec.iroh_endpoint_id)
            {
                // #13 & #14: Even for an already-cached same-seq record (no signature re-verify
                // needed!), still allow projecting the authoritative cached Roster record into
                // `MemoryLookup` when missing!
                let auth_addr = core.peer_dir.endpoint_addr_for_roster(&auth_ep_id, &ids);
                refresh_ids.push((nid, auth_ep_id, auth_addr));
            }
        }
        (algs, ids, cur_seq, to_verify, refresh_ids)
    };

    // #12: Check incoming copies of our own record (`rec.node_id == node.node_id`) strictly against
    // our local `auth_keypair.public_key()` ONLY if `rec.seq > cur_self_dir_seq` or `rec.seq == cur_self_dir_seq`
    // with differing addresses/endpoint!
    let self_addr_now = node.endpoint.addr();
    let mut cur_self_addrs: Vec<String> = self_addr_now
        .ip_addrs()
        .take(MAX_DIRECT_ADDRS)
        .map(|a| a.to_string())
        .collect();
    cur_self_addrs.sort();
    cur_self_addrs.dedup();
    let cur_self_ep_bytes = *self_addr_now.id.as_bytes();

    let own_pk = node.auth_keypair.public_key();
    self_candidates.sort_by_key(|a| std::cmp::Reverse(a.seq));
    let mut verified_self_rec: Option<SignedEndpointRecord> = None;
    for rec in self_candidates.into_iter().take(4) {
        if rec.seq < cur_self_dir_seq {
            break;
        }
        if rec.seq == cur_self_dir_seq
            && rec.direct_addrs == cur_self_addrs
            && rec.iroh_endpoint_id == cur_self_ep_bytes
        {
            continue;
        }
        if rec
            .verify(node.network, &node.genesis_hash, &enabled_algs, |_| {
                Some(own_pk.clone())
            })
            .is_ok()
        {
            verified_self_rec = Some(rec);
            break;
        }
    }

    if verified_self_rec.is_none()
        && candidates_to_verify.is_empty()
        && same_seq_roster_refresh.is_empty()
    {
        return false;
    }

    let mut verified_recs: Vec<(SignedEndpointRecord, EndpointId)> = Vec::new();
    for (nid, candidates) in candidates_to_verify {
        let roster_pk = if roster_ids.contains(&nid) {
            lookup_roster_pk(node, &nid)
        } else {
            None
        };
        for rec in candidates {
            if rec
                .verify(node.network, &node.genesis_hash, &enabled_algs, |_| {
                    roster_pk.clone()
                })
                .is_err()
            {
                continue;
            }
            let Ok(ep_id) = EndpointId::from_bytes(&rec.iroh_endpoint_id) else {
                continue;
            };
            verified_recs.push((rec, ep_id));
            break;
        }
    }

    let mut newly_learned: Vec<(NodeId, EndpointId)> = Vec::new();
    let mut roster_known_updates: Vec<(NodeId, EndpointId)> = Vec::new();
    let mut lookup_updates: BTreeMap<EndpointId, EndpointAddr> = BTreeMap::new();
    let mut stale_eps: Vec<EndpointId> = Vec::new();
    let mut self_republished = false;

    for (nid, ep_id, auth_addr_opt) in same_seq_roster_refresh {
        if let Some(lk) = &node.udp_lookup
            && lk.get_endpoint_info(ep_id).is_none()
            && let Some(auth_addr) = auth_addr_opt
        {
            roster_known_updates.push((nid, ep_id));
            lookup_updates.insert(ep_id, auth_addr);
        }
    }

    if verified_self_rec.is_some() || !verified_recs.is_empty() {
        let mut core = node.core.lock().unwrap();
        if let Some(self_rec) = verified_self_rec {
            let equal_seq_addr_conflict = self_rec.seq == core.self_dir_seq
                && self_rec.seq < u64::MAX
                && (self_rec.direct_addrs != cur_self_addrs
                    || self_rec.iroh_endpoint_id != cur_self_ep_bytes);
            if self_rec.seq > core.self_dir_seq || equal_seq_addr_conflict {
                if self_rec.seq > core.self_dir_seq {
                    core.self_dir_seq = self_rec.seq;
                }
                let (republished, ev) =
                    refresh_self_peer_dir_record_locked(node, &mut core, &roster_ids, true);
                stale_eps.extend(ev);
                if republished {
                    self_republished = true;
                } else {
                    let key = dir_seq_meta_key(&node.node_id);
                    let _ = core.store.set_meta_u64(&key, core.self_dir_seq);
                }
            }
        }

        for (rec, ep_id) in verified_recs {
            let nid = rec.node_id;
            let (inserted, evicted_eps) =
                core.peer_dir.insert_verified_with_roster(rec, &roster_ids);
            if inserted {
                newly_learned.push((nid, ep_id));
                stale_eps.extend(evicted_eps);
            }
            if roster_ids.contains(&nid)
                && let Some(auth_rec) = core.peer_dir.get(&nid)
                && let Ok(auth_ep_id) = EndpointId::from_bytes(&auth_rec.iroh_endpoint_id)
            {
                if !inserted {
                    roster_known_updates.push((nid, auth_ep_id));
                }
                if node.udp_lookup.is_some()
                    && let Some(auth_addr) = core
                        .peer_dir
                        .endpoint_addr_for_roster(&auth_ep_id, &roster_ids)
                {
                    lookup_updates.insert(auth_ep_id, auth_addr);
                }
            }
        }
    }

    // R2A-07 & #14: Purge superseded/evicted EndpointIds from `MemoryLookup` BEFORE installing
    // updated authoritative Roster endpoints, while preserving static operator bootstrap addrs!
    prune_stale_endpoints_from_lookup(node, &stale_eps);

    if let Some(lk) = &node.udp_lookup
        && !lookup_updates.is_empty()
    {
        let static_snapshot = node.static_bootstrap_addrs.lock().unwrap().clone();
        for (ep_id, auth_addr) in lookup_updates {
            let merged = merge_static_and_dynamic_addr(
                ep_id,
                auth_addr.ip_addrs().copied(),
                static_snapshot.get(&ep_id),
            );
            lk.set_endpoint_info(merged);
        }
    }

    let learned_any = !newly_learned.is_empty() || !roster_known_updates.is_empty();
    for (nid, ep_id) in newly_learned {
        insert_known_endpoint_bounded(node, nid, ep_id).await;
        node.metrics
            .peer_dir_records_learned
            .fetch_add(1, Ordering::Relaxed);
    }
    for (nid, ep_id) in roster_known_updates {
        insert_known_endpoint_bounded(node, nid, ep_id).await;
    }

    // #13: Only rescan full directory -> MemoryLookup when new entries arrived or lookup exists.
    if node.udp_lookup.is_some() && (learned_any || self_republished) {
        refresh_roster_lookup_from_directory(node);
    }

    self_republished
}

pub(super) fn encode_rotated_peer_dir_batch(
    node: &NodeInner,
    roster_ids: &BTreeSet<NodeId>,
) -> (Vec<u8>, Vec<EndpointId>) {
    let mut core = node.core.lock().unwrap();
    let (_, stale_eps) = refresh_self_peer_dir_record_locked(node, &mut core, roster_ids, false);
    let mut priority_ids: Vec<NodeId> = Vec::new();
    priority_ids.push(node.node_id);
    for w in active_protected_witnesses(&core) {
        if w != node.node_id {
            priority_ids.push(w);
        }
    }
    let NodeCore {
        peer_dir,
        dir_roster_cursor,
        dir_other_cursor,
        ..
    } = &mut *core;
    let batch = peer_dir.encode_batch_rotated(
        roster_ids,
        &priority_ids,
        dir_roster_cursor,
        dir_other_cursor,
        MAX_PEER_DIR_FRAME_BYTES,
    );
    (batch, stale_eps)
}

/// Deterministically select up to `max_peers` connected peers for `/lemmarium/peerdir/1` sync
/// (`#42`, `PeerScoreTable`):
/// - Deduplicates and sorts connected peers by `NodeId` (eliminating fixed `HashMap` prefix bias).
/// - Skips peers in `peer_scores.is_dial_cooled_down` unless they are in `protected_witnesses`.
/// - Rotates the slice start via `*cursor` and advances `*cursor = cursor.wrapping_add(chosen.len())`
///   so every connected peer (including cross-region bridge peers) is covered across rounds.
fn select_rotated_dir_sync_peers(
    connected: &[(NodeId, EndpointId)],
    peer_scores: &PeerScoreTable,
    protected_witnesses: &BTreeSet<NodeId>,
    cursor: &mut usize,
    max_peers: usize,
    now: Instant,
) -> Vec<(NodeId, EndpointId)> {
    if connected.is_empty() || max_peers == 0 {
        return Vec::new();
    }
    let sorted: BTreeMap<NodeId, EndpointId> = connected.iter().copied().collect();
    let eligible: Vec<(NodeId, EndpointId)> = sorted
        .into_iter()
        .filter(|(nid, _)| {
            !peer_scores.is_dial_cooled_down(nid, now) || protected_witnesses.contains(nid)
        })
        .collect();
    if eligible.is_empty() {
        return Vec::new();
    }
    let len = eligible.len();
    let start = *cursor % len;
    let count = max_peers.min(len);
    let mut chosen = Vec::with_capacity(count);
    for offset in 0..count {
        chosen.push(eligible[(start + offset) % len]);
    }
    *cursor = cursor.wrapping_add(chosen.len());
    chosen
}

async fn exchange_peer_dir_once(
    node: &NodeInner,
    ep: EndpointId,
    batch: &[u8],
) -> Option<Vec<u8>> {
    let conn = tokio::time::timeout(
        Duration::from_secs(2),
        node.endpoint.connect(ep, PEER_DIR_ALPN),
    )
    .await
    .ok()?
    .ok()?;
    let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(2), conn.open_bi())
        .await
        .ok()?
        .ok()?;
    tokio::time::timeout(Duration::from_secs(2), send.write_all(batch))
        .await
        .ok()?
        .ok()?;
    let _ = send.finish();
    tokio::time::timeout(
        Duration::from_secs(2),
        recv.read_to_end(MAX_PEER_DIR_FRAME_BYTES),
    )
    .await
    .ok()?
    .ok()
}

pub(super) async fn sync_peer_directory_with_peers(node: Arc<NodeInner>, max_peers: usize) {
    let roster_ids = snapshot_active_roster_ids(&node);
    let (batch, stale_self_eps) = encode_rotated_peer_dir_batch(&node, &roster_ids);
    prune_stale_endpoints_from_lookup(&node, &stale_self_eps);

    let connected: Vec<(NodeId, EndpointId)> = {
        let peers_guard = node.peers.read().await;
        let known_guard = node.known_endpoints.read().await;
        peers_guard
            .iter()
            .filter(|(_, sess)| sess.conn.close_reason().is_none())
            .filter_map(|(nid, _)| known_guard.get(nid).copied().map(|ep| (*nid, ep)))
            .collect()
    };
    let chosen_peers = {
        let mut core = node.core.lock().unwrap();
        let protected = active_protected_witnesses(&core);
        let now = Instant::now();
        let NodeCore {
            peer_scores,
            dir_peer_cursor,
            ..
        } = &mut *core;
        select_rotated_dir_sync_peers(
            &connected,
            peer_scores,
            &protected,
            dir_peer_cursor,
            max_peers,
            now,
        )
    };
    for (_peer_nid, ep) in chosen_peers {
        let node_c = node.clone();
        let batch_c = batch.clone();
        tokio::spawn(async move {
            let Some(reply) = exchange_peer_dir_once(&node_c, ep, &batch_c).await else {
                return;
            };
            let self_republished = ingest_peer_dir_batch_inner(&node_c, &reply).await;
            if self_republished {
                // #12: Immediately push our newly bumped `rec.seq + 1` record back to this peer
                // so it evicts our stale pre-restart address right away!
                let roster_now = snapshot_active_roster_ids(&node_c);
                let (fresh_batch, fresh_stale) =
                    encode_rotated_peer_dir_batch(&node_c, &roster_now);
                prune_stale_endpoints_from_lookup(&node_c, &fresh_stale);
                if let Some(reply2) = exchange_peer_dir_once(&node_c, ep, &fresh_batch).await {
                    let _ = ingest_peer_dir_batch_inner(&node_c, &reply2).await;
                }
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Channel 2 Auto `0x32 NODE_HEARTBEAT` & `0x31 NODE_LEAVE` (`SPEC-01 §2`)
// ---------------------------------------------------------------------------

/// Closed-loop `0x32 NODE_HEARTBEAT` target reconciliation & 2-block re-anchor driver (`#28`, `#30`, `SPEC-01:289-291`):
/// Compares on-chain `Roster[h]` against `core.local_heartbeat_target` on every finalized height:
/// - Lease renewal (`<= h + lease_window / 2`)
/// - Archive capability toggle (`is_archive` on/off) & new sector seal commitment advancement
/// - Verified foundation list updates (`supported_foundations`)
/// - LIP voting window entry, expiry withdrawal, and post-`LOCKED_IN`/`ACTIVE` cleanup (`supported_features`)
/// - `#28` four-seat guard recovery (`leave_deferred && !local_leave_intended`)
///
/// Tracks unfinalized attempts in `core.pending_local_hb`: clears once on-chain `0x01` matches
/// target, and re-anchors + retries after `>= 2` blocks if still unconfirmed (or immediately on a
/// newer height when high-priority lease/withdrawal/archive/clear-deferred intent changed!).
pub(super) async fn maybe_emit_auto_heartbeat(node: Arc<NodeInner>) {
    let should_send = {
        let mut core = node.core.lock().unwrap();
        let h = core.store.latest_height();
        if core.local_leave_intended {
            false
        } else if let Some(roster) = core.store.roster_at(h)
            && let Some(me) = roster.get(&node.node_id)
        {
            let desired_archive = core.local_heartbeat_target.is_archive;
            let desired_foundations = core
                .local_heartbeat_target
                .normalized_foundations(&me.supported_foundations_sorted);
            let desired_features = core
                .local_heartbeat_target
                .effective_features_at(&core.store, h + 1);
            let local_sealed = if desired_archive {
                core.archive
                    .seal_commitment()
                    .map_or(0, |c| c.sealed_sectors)
            } else {
                0
            };
            let onchain_sealed = on_chain_sealed_sectors(&core.store, &node.node_id);

            let lease_window = core.store.params_at(h + 1).lease_expiry_blocks;
            let need_clear_deferred = me.leave_deferred;
            let need_lease =
                !me.leave_deferred && me.lease_until_block <= h.saturating_add(lease_window / 2);
            let need_archive_change = me.is_archive != desired_archive;
            let need_foundations_change = me.supported_foundations_sorted != desired_foundations;
            let need_features_change = me.supported_features_sorted != desired_features;
            let need_seal = desired_archive && !me.leave_deferred && local_sealed > onchain_sealed;

            let any_needed = need_clear_deferred
                || need_lease
                || need_archive_change
                || need_foundations_change
                || need_features_change
                || need_seal;

            if !any_needed {
                core.pending_local_hb = None;
                false
            } else {
                match core.pending_local_hb.as_ref() {
                    None => true,
                    Some(prev) => {
                        let target_changed = prev.is_archive != desired_archive
                            || prev.supported_foundations != desired_foundations
                            || prev.supported_features != desired_features
                            || prev.sealed_sectors != local_sealed
                            || prev.clear_deferred != need_clear_deferred;
                        if h >= prev.sent_at_height.saturating_add(2) {
                            // Unconfirmed after 2 finalized blocks -> re-anchor at `block_ref = h` and retry!
                            true
                        } else if target_changed
                            && (h > prev.sent_at_height || local_sealed > prev.sealed_sectors)
                        {
                            // Desired heartbeat payload changed (e.g. new sealed sector, archive toggle,
                            // LIP window enter/withdrawal, foundation update) on a strictly newer height ->
                            // emit freshly anchored update immediately!
                            true
                        } else {
                            false
                        }
                    }
                }
            }
        } else {
            core.pending_local_hb = None;
            false
        }
    };
    if should_send {
        let _ = emit_node_control_now(node, false).await;
    }
}

pub(in crate::p2p) async fn emit_node_control_now(
    node: Arc<NodeInner>,
    is_leave: bool,
) -> Result<(), String> {
    emit_node_control_with_seal_override(node, is_leave, None).await
}

async fn emit_node_control_with_seal_override(
    node: Arc<NodeInner>,
    is_leave: bool,
    seal_override: Option<Option<ArchiveSealCommitment>>,
) -> Result<(), String> {
    let (env, msg_tag, witnesses) = {
        let mut core = node.core.lock().unwrap();
        let h = core.store.latest_height();
        let roster = core
            .store
            .roster_at(h)
            .ok_or_else(|| "missing Roster[h]".to_string())?;
        let me = roster
            .get(&node.node_id)
            .ok_or_else(|| "local node not in Roster[h]".to_string())?
            .clone();
        let desired_archive = core.local_heartbeat_target.is_archive;
        let desired_foundations = core
            .local_heartbeat_target
            .normalized_foundations(&me.supported_foundations_sorted);
        let desired_features = core
            .local_heartbeat_target
            .effective_features_at(&core.store, h + 1);
        let seal_commitment_opt = match seal_override {
            Some(ov) => ov,
            None => {
                if desired_archive {
                    core.archive.seal_commitment()
                } else {
                    None
                }
            }
        };
        let sealed_sectors_sent = seal_commitment_opt.map_or(0, |c| c.sealed_sectors);
        let control = if is_leave {
            NodeControl::Leave
        } else {
            NodeControl::Heartbeat {
                is_archive: desired_archive,
                supported_foundations: desired_foundations.clone(),
                supported_features: desired_features.clone(),
                seal_commitment_opt,
            }
        };
        let msg_tag = control.tag();
        let ctx = core.store.active_chain_hash(h + 1);
        let mut env = NodeControlEnvelope {
            version: 1,
            node_id: node.node_id,
            block_ref: h,
            control,
            sig: AuthSig {
                alg_id: node.auth_keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let dig = env.sign_digest(node.network, &ctx);
        env.sig = node
            .auth_keypair
            .sign_deterministic(&dig)
            .map_err(|e| e.to_string())?;

        // Also store locally via the unified `#29` comparator so local & network paths agree 100%.
        // #28: Track local graceful leave intent so auto-heartbeat does not undo an explicit
        // operator `0x31 NODE_LEAVE`, while an explicit `0x32 NODE_HEARTBEAT` clears leave intent.
        if is_leave {
            core.local_leave_intended = true;
            core.pending_local_hb = None;
        } else {
            core.local_leave_intended = false;
            core.pending_local_hb = Some(PendingLocalHeartbeat {
                sent_at_height: h,
                is_archive: desired_archive,
                supported_foundations: desired_foundations,
                supported_features: desired_features,
                sealed_sectors: sealed_sectors_sent,
                clear_deferred: me.leave_deferred,
            });
        }
        insert_pending_node_control(&mut core, env.clone());
        (env, msg_tag, core.bft.cfg.witnesses.clone())
    };

    if !is_leave {
        node.metrics.heartbeats_sent.fetch_add(1, Ordering::Relaxed);
    }
    for w in witnesses {
        if w == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let ec = env.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, w, None).await {
                let _ = send_one_way_typed_timeout(&conn, msg_tag, &ec, Duration::from_secs(3))
                    .await;
            }
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Dispute Review Panel (`0x55 -> 0x56`), Committee Escalation, & Tx Submission
// ---------------------------------------------------------------------------

fn ingest_review_vote(node: &NodeInner, vote: ReviewVote) -> Result<Option<ReviewCert>, String> {
    let mut core = node.core.lock().unwrap();
    let (_, quorum) = verify_review_vote_for_pool(&core.store, &core.store, &vote)
        .map_err(|e| e.to_string())?;
    let case_id = vote.ruling.case_id;
    let ph = vote.ruling.panel_height;
    let pe = vote.ruling.panel_epoch;

    // F-20: If a cert already exists for THIS epoch, ignore; if it's stale-epoch, evict it!
    if let Some(existing) = core.pending_review_certs.get(&case_id) {
        if (existing.ruling.panel_height, existing.ruling.panel_epoch) >= (ph, pe) {
            return Ok(None);
        }
        core.pending_review_certs.remove(&case_id);
        core.pending_review_votes
            .retain(|(k_cid, k_ph, k_pe, _), _| *k_cid != case_id || (*k_ph == ph && *k_pe == pe));
    }

    // F-20: Deduplicate `0x55` votes per `(case_id, panel_height, panel_epoch, reviewer_node_id)`
    // across ALL `ruling_hash` buckets so an equivocating reviewer cannot vote in multiple buckets!
    let already_voted_epoch = core.pending_review_votes.iter().any(|((k_cid, k_ph, k_pe, _), bucket)| {
        *k_cid == case_id
            && *k_ph == ph
            && *k_pe == pe
            && bucket.contains_key(&vote.reviewer_node_id)
    });
    if already_voted_epoch {
        return Ok(None);
    }

    node.metrics
        .review_votes_received
        .fetch_add(1, Ordering::Relaxed);
    let key = (case_id, ph, pe, vote.ruling.ruling_hash());
    if !core.pending_review_votes.contains_key(&key)
        && core.pending_review_votes.len() >= MAX_PENDING_REVIEW_VOTE_BUCKETS
    {
        return Ok(None);
    }
    let votes_map = core.pending_review_votes.entry(key).or_default();
    votes_map.insert(vote.reviewer_node_id, (vote.ruling.clone(), vote.sig));
    if votes_map.len() >= quorum {
        // `votes_map` is a `BTreeMap<NodeId, _>`, so iteration is already sorted ascending by `NodeId`.
        let sorted_votes: Vec<(NodeId, AuthSig)> = votes_map
            .iter()
            .map(|(nid, (_, sig))| (*nid, sig.clone()))
            .collect();
        let cert = ReviewCert {
            ruling: vote.ruling,
            votes: sorted_votes,
        };
        if core.pending_review_certs.len() < MAX_PENDING_REVIEW_CERTS {
            core.pending_review_certs.insert(case_id, cert.clone());
        }
        node.metrics
            .review_certs_sealed
            .fetch_add(1, Ordering::Relaxed);
        return Ok(Some(cert));
    }
    Ok(None)
}

async fn broadcast_review_cert_to_witnesses(node: Arc<NodeInner>, cert: ReviewCert) {
    let targets: Vec<NodeId> = {
        let core = node.core.lock().unwrap();
        core.bft.cfg.witnesses.clone()
    };
    for t in targets {
        if t == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let cc = cert.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                let _ =
                    send_one_way_typed_timeout(&conn, TAG_REVIEW_CERT, &cc, Duration::from_secs(5))
                        .await;
            }
        });
    }
}

pub(super) async fn maybe_escalate_committee_attempts(node: Arc<NodeInner>) {
    let override_ms = node
        .committee_attempt_timeout_override_ms
        .load(Ordering::Acquire);
    let dispatches: Vec<(Vec<NodeId>, CommitteePropose)> = {
        let mut core = node.core.lock().unwrap();
        if core.committee_escalations.is_empty() {
            return;
        }
        let h_next = core.store.latest_height() + 1;
        let now = Instant::now();
        let mut to_remove = Vec::new();
        let mut ready = Vec::new();
        let cids: Vec<Hash32> = core.committee_escalations.keys().copied().collect();
        for cid in cids {
            let done = core.committee.is_tx_sealed(&cid)
                || core.pending_records.contains_key(&cid)
                || core
                    .store
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &cid))
                    .is_some()
                || core
                    .store
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &cid))
                    .is_some();
            if done {
                to_remove.push(cid);
                continue;
            }
            let (env_ref, cur_attempt, last_sent) = {
                let entry = &core.committee_escalations[&cid];
                (entry.0.clone(), entry.1, entry.2)
            };
            let params_ref = core.store.params_at(env_ref.header.block_ref.max(1));
            let win = params_ref.tx_inclusion_window_blocks;
            if h_next > env_ref.header.block_ref.saturating_add(win)
                || cur_attempt >= MAX_COMMITTEE_ATTEMPT
            {
                to_remove.push(cid);
                continue;
            }
            let timeout = if override_ms > 0 {
                Duration::from_millis(override_ms)
            } else {
                let effective_blk_sec = if node.network == lemmarium_protocol::types::Network::Devnet
                    && node.block_interval.as_secs() > 0
                {
                    node.block_interval
                        .as_secs()
                        .min(params_ref.block_duration_sec.max(1))
                } else {
                    params_ref.block_duration_sec.max(1)
                };
                let cu = env_ref
                    .header
                    .payload_head
                    .compute_units_opt()
                    .unwrap_or(1);
                Duration::from_secs(calc_committee_attempt_timeout_sec(
                    &params_ref,
                    effective_blk_sec,
                    cu,
                ))
            };
            if last_sent.elapsed() >= timeout {
                let next_attempt = cur_attempt + 1;
                if next_attempt > MAX_COMMITTEE_ATTEMPT {
                    to_remove.push(cid);
                } else if let Ok((pool, _)) =
                    select_committee_for_tx(&core.store, &env_ref.header, next_attempt)
                {
                    if let Some(entry) = core.committee_escalations.get_mut(&cid) {
                        entry.1 = next_attempt;
                        entry.2 = now;
                    }
                    ready.push((
                        pool,
                        CommitteePropose {
                            tx_envelope: env_ref,
                            attempt: next_attempt,
                        },
                    ));
                } else if let Some(entry) = core.committee_escalations.get_mut(&cid) {
                    entry.1 = next_attempt;
                    entry.2 = now;
                }
            }
        }
        for cid in to_remove {
            core.committee_escalations.remove(&cid);
        }
        ready
    };

    for (pool, prop) in dispatches {
        node.metrics
            .committee_attempt_escalations
            .fetch_add(1, Ordering::Relaxed);
        for member in pool {
            if member == node.node_id {
                let node_c = node.clone();
                let prop_c = prop.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_committee_propose(node_c, prop_c).await {
                        eprintln!("WARN: escalated local committee_propose failed: {e}");
                    }
                });
            } else {
                let node_c = node.clone();
                let prop_c = prop.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = get_or_connect_peer(node_c, member, None).await {
                        let _ = send_one_way_typed_timeout(
                            &conn,
                            TAG_COMMITTEE_PROPOSE,
                            &prop_c,
                            Duration::from_secs(5),
                        )
                        .await;
                    }
                });
            }
        }
    }
}

/// Core `TxEnvelope` submission path shared by `LiveP2pNode::submit_tx_envelope` and HTTP RPC `lmr_sendTx`.
pub(in crate::p2p) async fn submit_tx_envelope_inner(
    node: Arc<NodeInner>,
    env: TxEnvelope,
) -> Result<Hash32, String> {
    let tx_cid = env.header.tx_cid();
    if matches!(
        env.header.payload_head,
        TxPayloadHead::ProofChallenge { .. }
    ) {
        verify_tx_envelope_basic(&node, &env)?;
        let (witnesses, active_archives) = {
            let mut core = node.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            verify_proof_challenge_for_pool(&core.store, &core.store, &env.header, h_next)
                .map_err(|e| e.to_string())?;
            if !core.pending_disputes.iter().any(|t| t.tx_cid() == tx_cid)
                && core.pending_disputes.len() < MAX_PENDING_DISPUTES
            {
                core.pending_disputes.push(env.header.clone());
            }
            let archives = core
                .store
                .get_leaf(StateTreeId::Gas, &key_gas_singleton())
                .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
                .map(|g| g.active_archives_sorted)
                .unwrap_or_default();
            (core.bft.cfg.witnesses.clone(), archives)
        };
        let da_push = DaPushSource {
            tx_header: env.header.clone(),
            blobs: env
                .blobs
                .into_iter()
                .enumerate()
                .map(|(i, b)| (i as u16, b))
                .collect(),
        };
        let mut da_targets: BTreeSet<NodeId> = active_archives.into_iter().collect();
        da_targets.extend(witnesses.iter().copied());
        for target in da_targets {
            if target == node.node_id {
                let mut core = node.core.lock().unwrap();
                let h_next = core.store.latest_height() + 1;
                let ctx = core.store.active_chain_hash(h_next);
                let _ = core.archive.ingest_da_push(
                    &da_push,
                    node.network,
                    &ctx,
                    node.node_id,
                    &node.auth_keypair,
                    Instant::now(),
                );
            } else {
                let node_c = node.clone();
                let push_c = da_push.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = get_or_connect_peer(node_c, target, None).await
                        && let Ok((mut send, mut recv)) = conn.open_bi().await
                        && write_typed_frame_timeout(
                            &mut send,
                            TAG_DA_PUSH_SOURCE,
                            &push_c,
                            Duration::from_secs(8),
                        )
                        .await
                        .is_ok()
                    {
                        let _ = send.finish();
                        let _ = read_status(&mut recv, Duration::from_secs(4)).await;
                    }
                });
            }
        }
        let fwd = LedgerTxForward {
            tx_header: env.header,
        };
        for w in witnesses {
            if w == node.node_id {
                continue;
            }
            let node_c = node.clone();
            let fwd_c = fwd.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c, w, None).await {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_LEDGER_TX_FORWARD,
                        &fwd_c,
                        Duration::from_secs(3),
                    )
                    .await;
                }
            });
        }
        return Ok(tx_cid);
    }

    if !env.header.payload_head.is_compile_tx() {
        let witnesses = {
            let mut core = node.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            verify_ledger_tx_header_for_pool(&core.store, &core.store, &env.header, h_next)
                .map_err(|e| e.to_string())?;
            if !core.pending_ledger_txs.iter().any(|t| t.tx_cid() == tx_cid)
                && core.pending_ledger_txs.len() < MAX_PENDING_LEDGER_TXS
            {
                core.pending_ledger_txs.push(env.header.clone());
            }
            core.bft.cfg.witnesses.clone()
        };
        let fwd = LedgerTxForward {
            tx_header: env.header,
        };
        for w in witnesses {
            if w == node.node_id {
                continue;
            }
            let node_c = node.clone();
            let fwd_c = fwd.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c, w, None).await {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_LEDGER_TX_FORWARD,
                        &fwd_c,
                        Duration::from_secs(3),
                    )
                    .await;
                }
            });
        }
        return Ok(tx_cid);
    }

    // Compile tx (`0x01 / 0x03 / 0x20 / 0x22`): verify header + blobs, register for `attempt` escalation,
    // then dispatch `0x50(attempt = 0)` + `0x77`
    verify_tx_envelope_basic(&node, &env)?;
    let (pool, active_archives) = {
        let mut core = node.core.lock().unwrap();
        let (pool, _) = select_committee_for_tx(&core.store, &env.header, 0)?;
        if core.committee_escalations.len() < MAX_COMMITTEE_ESCALATIONS {
            core.committee_escalations
                .insert(tx_cid, (env.clone(), 0, Instant::now()));
        }
        let archives = core
            .store
            .get_leaf(StateTreeId::Gas, &key_gas_singleton())
            .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
            .map(|g| g.active_archives_sorted)
            .unwrap_or_default();
        (pool, archives)
    };

    let prop = CommitteePropose {
        tx_envelope: env.clone(),
        attempt: 0,
    };
    for member in pool {
        if member == node.node_id {
            let node_c = node.clone();
            let prop_c = prop.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_committee_propose(node_c, prop_c).await {
                    eprintln!("WARN: local committee_propose failed: {e}");
                }
            });
        } else {
            let node_c = node.clone();
            let prop_c = prop.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c, member, None).await {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_COMMITTEE_PROPOSE,
                        &prop_c,
                        Duration::from_secs(5),
                    )
                    .await;
                }
            });
        }
    }

    let da_push = DaPushSource {
        tx_header: env.header,
        blobs: env
            .blobs
            .into_iter()
            .enumerate()
            .map(|(i, b)| (i as u16, b))
            .collect(),
    };
    for arch in active_archives {
        if arch == node.node_id {
            let node_c = node.clone();
            let push_c = da_push.clone();
            tokio::spawn(async move {
                let outcome = {
                    let mut core = node_c.core.lock().unwrap();
                    let h_next = core.store.latest_height() + 1;
                    let ctx = core.store.active_chain_hash(h_next);
                    core.archive.ingest_da_push(
                        &push_c,
                        node_c.network,
                        &ctx,
                        node_c.node_id,
                        &node_c.auth_keypair,
                        Instant::now(),
                    )
                };
                if let Ok(DaPushOutcome::SignedReceipt(rcpt)) = outcome {
                    node_c
                        .metrics
                        .da_receipts_signed
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = verify_and_store_da_receipt(&node_c, rcpt.clone());
                    broadcast_da_receipt_to_witnesses(node_c, rcpt).await;
                }
            });
        } else {
            let node_c = node.clone();
            let push_c = da_push.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c.clone(), arch, None).await
                    && let Ok((mut send, mut recv)) = conn.open_bi().await
                    && write_typed_frame_timeout(
                        &mut send,
                        TAG_DA_PUSH_SOURCE,
                        &push_c,
                        Duration::from_secs(8),
                    )
                    .await
                    .is_ok()
                {
                    let _ = send.finish();
                    let _ = read_status(&mut recv, Duration::from_secs(4)).await;
                }
            });
        }
    }
    Ok(tx_cid)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use lemmarium_crypto::Hash32;
    use lemmarium_protocol::state_leaves::StubLeaf;
    use lemmarium_protocol::types::TAG_TX_PROOF_SUBMIT;

    use super::{DepStubSource, MAX_TRANSITIVE_DEPS, collect_transitive_dep_stubs};

    #[derive(Default)]
    struct MockDepStore {
        leaves: BTreeMap<Hash32, StubLeaf>,
        mod_names: BTreeMap<Hash32, String>,
        stub_leans: BTreeMap<Hash32, String>,
        axioms: BTreeMap<Hash32, Vec<String>>,
        patch_deps: BTreeMap<Hash32, Vec<Hash32>>,
    }

    impl DepStubSource for MockDepStore {
        fn get_stub_leaf(&self, cid: &Hash32) -> Option<StubLeaf> {
            self.leaves.get(cid).cloned()
        }

        fn resolve_module_name(&self, root_cid: &Hash32) -> Option<String> {
            self.mod_names.get(root_cid).cloned()
        }

        fn load_stub_lean(&self, cid: &Hash32) -> Option<String> {
            self.stub_leans.get(cid).cloned()
        }

        fn load_stub_axioms(&self, cid: &Hash32) -> Option<Vec<String>> {
            self.axioms.get(cid).cloned()
        }

        fn load_patch_used_dep_cids(&self, patch_cid: &Hash32) -> Vec<Hash32> {
            self.patch_deps.get(patch_cid).cloned().unwrap_or_default()
        }
    }

    fn make_stub_leaf(
        status: u8,
        used_deps: Vec<Hash32>,
        active_patch: Option<Hash32>,
    ) -> StubLeaf {
        StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status,
            foundation: "mathlib-v4.36.0".to_string(),
            stub_cid_opt: Some([0x22; 32]),
            exported_decls_hash: [0x33; 32],
            used_dep_cids_sorted: used_deps,
            taint_reasons_sorted: if status == StubLeaf::STATUS_TAINTED {
                vec![[0xEE; 32]]
            } else {
                Vec::new()
            },
            active_patch_cid_opt: active_patch,
            orig_revoked: false,
            sender: [0x44; 32],
            cu_declared: 1,
            signers_sorted: vec![[0x55; 32]],
        }
    }

    #[test]
    fn r3d03_collect_transitive_dep_stubs_walks_goal_deps_patches_and_tainted_fallback() {
        let cid_a = [0x0A; 32];
        let cid_a_patch = [0x1A; 32];
        let cid_b = [0x0B; 32];
        let cid_c = [0x0C; 32];

        let mut store = MockDepStore::default();
        // Root A (healed via patch A_patch) depends on B; patch A_patch also depends on C (tainted!)
        store.leaves.insert(
            cid_a,
            make_stub_leaf(StubLeaf::STATUS_HEALED, vec![cid_b], Some(cid_a_patch)),
        );
        store.leaves.insert(
            cid_b,
            make_stub_leaf(StubLeaf::STATUS_CONFIRMED, vec![cid_a], None), // cycle back to A
        );
        store.leaves.insert(
            cid_c,
            make_stub_leaf(StubLeaf::STATUS_TAINTED, Vec::new(), None),
        );

        store.mod_names.insert(cid_a, "MathDep.A".into());
        store.mod_names.insert(cid_b, "MathDep.B".into());
        store.mod_names.insert(cid_c, "MathDep.C".into());

        store.stub_leans.insert(cid_a, "def rootA : Prop := True".into());
        store
            .stub_leans
            .insert(cid_a_patch, "def patchedA : Prop := True".into());
        store.stub_leans.insert(cid_b, "def rootB : Prop := True".into());
        store.stub_leans.insert(cid_c, "def taintedC : Prop := True".into());

        store.axioms.insert(cid_a_patch, vec!["propext".into()]);
        store.axioms.insert(cid_b, vec![]);
        store.axioms.insert(cid_c, vec!["Classical.choice".into()]);

        store.patch_deps.insert(cid_a_patch, vec![cid_c]);

        let mut goal_deps_lock = BTreeMap::new();
        goal_deps_lock.insert("MathDep.A".to_string(), cid_a);

        // Goal dependency resolution (`require_healthy = false`, `allow_root_fallback = true`):
        // walks A (patched to A_patch) -> B (cycle safe) + C (from patch_deps, tainted allowed!)
        let collected = collect_transitive_dep_stubs(&store, &goal_deps_lock, false, true)
            .expect("goal transitive closure must succeed even with tainted dep & cycle");
        assert_eq!(collected.len(), 3);
        assert_eq!(collected[0].module_name, "MathDep.A");
        assert_eq!(collected[0].tx_cid, cid_a);
        assert_eq!(collected[0].active_cid, cid_a_patch);
        assert_eq!(collected[0].stub_lean_utf8, "def patchedA : Prop := True");
        assert_eq!(collected[1].module_name, "MathDep.B");
        assert_eq!(collected[2].module_name, "MathDep.C");

        // `require_healthy = true` (0x03 PROOF_PATCH) MUST reject transitive tainted dep C!
        let err = collect_transitive_dep_stubs(&store, &goal_deps_lock, true, false)
            .expect_err("require_healthy must reject tainted transitive dep");
        assert!(err.contains("tainted or revoked"), "unexpected err: {err}");

        // If patch stub is missing locally, goal mode falls back to root A stub, while strict mode fails
        store.stub_leans.remove(&cid_a_patch);
        let fallback = collect_transitive_dep_stubs(&store, &goal_deps_lock, false, true)
            .expect("goal fallback must use root_cid Stub.lean when active_patch stub missing");
        assert_eq!(fallback[0].active_cid, cid_a);
        assert_eq!(fallback[0].stub_lean_utf8, "def rootA : Prop := True");

        let strict_err = collect_transitive_dep_stubs(&store, &goal_deps_lock, false, false)
            .expect_err("strict deps_lock must fail DepsUnavailable when active patch stub missing");
        assert!(strict_err.starts_with("DepsUnavailable:"));
    }

    #[test]
    fn r3d03_collect_transitive_dep_stubs_enforces_max_transitive_deps_cap() {
        let mut store = MockDepStore::default();
        let count = MAX_TRANSITIVE_DEPS + 2;
        for i in 0..count {
            let mut cid = [0u8; 32];
            cid[0..4].copy_from_slice(&(i as u32).to_be_bytes());
            let mut next = Vec::new();
            if i + 1 < count {
                let mut ncid = [0u8; 32];
                ncid[0..4].copy_from_slice(&((i + 1) as u32).to_be_bytes());
                next.push(ncid);
            }
            store
                .leaves
                .insert(cid, make_stub_leaf(StubLeaf::STATUS_CONFIRMED, next, None));
            store.mod_names.insert(cid, format!("Chain.M{i}"));
            store.stub_leans.insert(cid, "def x : Prop := True".into());
            store.axioms.insert(cid, Vec::new());
        }
        let mut seed = BTreeMap::new();
        seed.insert("Chain.M0".to_string(), [0u8; 32]);
        let err = collect_transitive_dep_stubs(&store, &seed, false, true)
            .expect_err("chain exceeding MAX_TRANSITIVE_DEPS must fail closed");
        assert!(err.contains("exceeds cap"), "unexpected err: {err}");
    }

    #[test]
    fn audit_42_rotating_dir_sync_peer_selection_covers_bridge_peer_and_respects_cooldown() {
        use std::collections::BTreeSet;
        use std::time::Instant;

        use iroh::{EndpointId, SecretKey};
        use lemmarium_crypto::NodeId;

        use crate::p2p::peer_score::PeerScoreTable;

        use super::select_rotated_dir_sync_peers;

        // Build 10 connected peers in deterministic NodeId order, with peer 9 as the highest-ID
        // cross-region bridge peer (permanently starved by fixed prefix `take(3)`!).
        let mut connected: Vec<(NodeId, EndpointId)> = Vec::new();
        for i in 0u8..10 {
            let mut nid = [0u8; 32];
            nid[0] = i;
            let ep = SecretKey::from_bytes(&[i.wrapping_add(1); 32]).public();
            connected.push((nid, ep));
        }
        // Shuffle input order to verify deterministic sorting regardless of HashMap iteration order
        connected.reverse();
        let bridge_nid = {
            let mut nid = [0u8; 32];
            nid[0] = 9;
            nid
        };

        let mut scores = PeerScoreTable::new();
        let protected = BTreeSet::new();
        let now = Instant::now();
        let mut cursor = 0usize;

        // 1. All 10 peers healthy, max_peers = 3 -> bridge peer MUST be covered within 4 rounds!
        let mut seen = BTreeSet::new();
        for _ in 0..4 {
            let chosen = select_rotated_dir_sync_peers(
                &connected,
                &scores,
                &protected,
                &mut cursor,
                3,
                now,
            );
            assert_eq!(chosen.len(), 3);
            for (nid, _) in chosen {
                seen.insert(nid);
            }
        }
        assert_eq!(cursor, 12);
        assert_eq!(seen.len(), 10, "all 10 peers must be covered within 4 rounds");
        assert!(seen.contains(&bridge_nid), "cross-region bridge peer must be covered");

        // 2. Cooled-down non-witness peer is skipped, while cooled-down active protected witness
        //    is STILL selected!
        let mut cooled_non_witness = [0u8; 32];
        cooled_non_witness[0] = 2;
        let mut cooled_witness = [0u8; 32];
        cooled_witness[0] = 5;
        for k in 0..3u64 {
            let ts = now + std::time::Duration::from_secs(k * 3);
            scores.record_timeout(cooled_non_witness, true, ts);
            scores.record_timeout(cooled_witness, true, ts);
        }
        let now_after = now + std::time::Duration::from_secs(6);
        assert!(scores.is_dial_cooled_down(&cooled_non_witness, now_after));
        assert!(scores.is_dial_cooled_down(&cooled_witness, now_after));

        let mut protected_set = BTreeSet::new();
        protected_set.insert(cooled_witness);
        let mut cursor2 = 0usize;
        let mut seen_filtered = BTreeSet::new();
        for _ in 0..4 {
            let chosen = select_rotated_dir_sync_peers(
                &connected,
                &scores,
                &protected_set,
                &mut cursor2,
                3,
                now_after,
            );
            for (nid, _) in chosen {
                seen_filtered.insert(nid);
            }
        }
        assert!(
            !seen_filtered.contains(&cooled_non_witness),
            "cooled-down non-witness must be skipped during cooldown"
        );
        assert!(
            seen_filtered.contains(&cooled_witness),
            "cooled-down active protected witness must still be dialed"
        );
        assert!(
            seen_filtered.contains(&bridge_nid),
            "healthy bridge peer must still be covered"
        );
        assert_eq!(seen_filtered.len(), 9);
    }

    #[test]
    fn audit_14_merge_static_and_dynamic_addr_preserves_static_and_caps_at_max_direct_addrs() {
        use std::collections::BTreeSet;
        use std::net::SocketAddr;

        use iroh::SecretKey;

        use crate::p2p::peer_dir::MAX_DIRECT_ADDRS;

        use super::merge_static_and_dynamic_addr;

        let ep = SecretKey::from_bytes(&[0x44; 32]).public();
        let static_sa: SocketAddr = "10.0.0.1:9000".parse().unwrap();
        let mut static_set = BTreeSet::new();
        static_set.insert(static_sa);

        let dynamic: Vec<SocketAddr> = (0..12u16)
            .map(|i| format!("127.0.0.1:{}", 31_000 + i).parse().unwrap())
            .collect();
        let merged = merge_static_and_dynamic_addr(ep, dynamic, Some(&static_set));
        let ips: Vec<SocketAddr> = merged.ip_addrs().copied().collect();
        assert_eq!(ips.len(), MAX_DIRECT_ADDRS);
        assert!(
            ips.contains(&static_sa),
            "static bootstrap address must always be preserved"
        );
    }

    #[test]
    fn spec01_dynamic_committee_attempt_timeout_matches_mainnet_and_short_devnet() {
        use lemmarium_protocol::params::ProtocolParams;

        use super::calc_committee_attempt_timeout_sec;

        // Mainnet V1: `block_duration_sec = 60`, `tx_inclusion_window_blocks = 15`, `window = 900s`
        let mainnet = ProtocolParams::mainnet_v1();
        assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 60, 1), 45);
        assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 60, 30), 45);
        assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 60, 31), 47);
        assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 60, 60), 90);
        assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 60, 200), 300);
        assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 60, 300), 300);

        // Short-block Devnet: `block_interval = 4s`, `tx_inclusion_window_blocks = 15` (`window = 60s`, `third = 20s`)
        assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 4, 1), 15);
        assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 4, 10), 15);
        assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 4, 20), 20);
        assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 4, 300), 20);

        // Long-window heavy Devnet: `block_interval = 5s`, `tx_inclusion_window_blocks = 120` (`window = 600s`, `third = 200s`)
        let mut heavy_dev = ProtocolParams::devnet_v1();
        heavy_dev.tx_inclusion_window_blocks = 120;
        assert_eq!(calc_committee_attempt_timeout_sec(&heavy_dev, 5, 1), 15);
        assert_eq!(calc_committee_attempt_timeout_sec(&heavy_dev, 5, 50), 75);
        assert_eq!(calc_committee_attempt_timeout_sec(&heavy_dev, 5, 100), 150);
        assert_eq!(calc_committee_attempt_timeout_sec(&heavy_dev, 5, 300), 200);

        // Ultra-short Devnet floor clamps cleanly at >= 3s
        let mut tiny = ProtocolParams::devnet_v1();
        tiny.tx_inclusion_window_blocks = 2;
        assert_eq!(calc_committee_attempt_timeout_sec(&tiny, 1, 1), 3);
    }
}
