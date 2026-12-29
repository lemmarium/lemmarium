//! Fast-path verification committee (`0x50 -> ProofVerifier -> 0x51 -> 0x53 -> 0x80/0x81`),
//! automatic committee `attempt` escalation, dispute review panels (`0x55/0x56`), `0x60 GenesisReady`,
//! `0x31/0x32` node control, off-chain signed `PeerDirectory` sync, and `submit_tx_envelope_inner`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::SendStream;
use iroh::{EndpointAddr, EndpointId};
use lemmarium_crypto::{AuthPubKey, AuthSig, Hash32, NodeId, sha256, verify_auth_sig};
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
    CaseLeaf, GasSingletonLeaf, GoalLeaf, Hash32Leaf, PREFIX_CASE, PREFIX_GOAL,
    PREFIX_MODULE_LOCK, PREFIX_REJECT, PREFIX_STUB, PREFIX_WALLET, StubLeaf, WalletLeaf,
    key_gas_singleton, key_hash32, key_str,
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
use lemmarium_verifier::{DepStubInput, VerifyRequest};
use tokio::sync::OwnedSemaphorePermit;

use crate::archive::{DaPushOutcome, decode_wire_zstd};
use crate::p2p::peer_dir::{
    MAX_PEER_DIR_FRAME_BYTES, PEER_DIR_ALPN, PeerDirectory, SignedEndpointRecord,
};
use crate::p2p::wire::{read_status, write_status, write_typed_frame_timeout};
use crate::rpc::error::sanitize_stderr_preview;
use crate::storage::SqliteChainStore;

use super::archive_da::{
    broadcast_da_receipt_to_witnesses, ingest_committee_record, on_chain_sealed_sectors,
    verify_and_store_da_receipt,
};
use super::bft_driver::{
    ignition_barrier_satisfied, ignition_seed_pubkeys, resolve_effective_pre_roster,
};
use super::wire_server::{
    get_or_connect_peer, insert_known_endpoint_bounded, send_one_way_typed_timeout,
    snapshot_active_roster_ids,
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

impl LiveP2pNode {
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

/// F-19: Monotonic `block_ref` node control admission (`NODE_LEAVE > NODE_HEARTBEAT` ONLY at
/// equal `block_ref`; never allow `block_ref = h - 2` to overwrite `block_ref = h - 1`, and
/// reject replays of already-executed `block_ref <= last_committed_control_ref[node_id]`).
fn insert_pending_node_control(
    core: &mut NodeCore,
    env: NodeControlEnvelope,
    allow_same_ref_hb_replace: bool,
) -> bool {
    if !allow_same_ref_hb_replace
        && core
            .last_committed_control_ref
            .get(&env.node_id)
            .is_some_and(|&last_ref| env.block_ref <= last_ref)
    {
        return false;
    }
    let existing_leave_ref = core
        .pending_node_leaves
        .get(&env.node_id)
        .map(|e| e.block_ref);
    let existing_upd_ref = core
        .pending_node_updates
        .get(&env.node_id)
        .map(|(e, _)| e.block_ref);

    match &env.control {
        NodeControl::Leave => {
            if existing_leave_ref.is_some_and(|r| env.block_ref <= r) {
                return false;
            }
            if existing_upd_ref.is_some_and(|r| env.block_ref < r) {
                return false;
            }
            // Equal or newer `block_ref`: `NODE_LEAVE > NODE_HEARTBEAT`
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
            if existing_leave_ref.is_some_and(|r| env.block_ref <= r) {
                return false;
            }
            if !allow_same_ref_hb_replace && existing_upd_ref.is_some_and(|r| env.block_ref <= r) {
                return false;
            }
            if allow_same_ref_hb_replace && existing_upd_ref.is_some_and(|r| env.block_ref < r) {
                return false;
            }
            // Strictly newer `block_ref` supersedes any stale older leave
            if existing_leave_ref.is_some_and(|r| env.block_ref > r) {
                core.pending_node_leaves.remove(&env.node_id);
            }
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
                insert_pending_node_control(&mut core, env, false)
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
        // F-07 + P3D-02/03/05/09/12/18 + R2D-03a/b + R3D-03: Collect transitive `deps_lock`
        // closure, `0x22` parent goal statement + `goal_dep_stubs`, `0x03` root Stub.lean +
        // `root_dep_stubs`, and `0x01` goal_close statement + `goal_dep_stubs`. Abort cleanly as
        // Priority-0 `DepsUnavailable` if any required dependency artifact is missing!
        let resolved = {
            let core = node.core.lock().unwrap();
            if core.committee.is_tx_sealed(&tx_cid) || core.pending_records.contains_key(&tx_cid) {
                return Ok(());
            }

            // 0x03 PROOF_PATCH (`R2D-03a/b` & `R2C-13`): allow patching BOTH `TAINTED` and
            // `REVOKED_UNSOUND` 0x01 roots, forbid self-reference in `deps_lock`, and collect
            // transitive `root_dep_stubs` for re-projecting the root's `Stub.lean`!
            let (patch_target_opt, root_stub_opt, root_dep_stubs) =
                if let TxPayloadHead::ProofPatch {
                    target_tx_cid,
                    deps_lock,
                    ..
                } = &prop.tx_envelope.header.payload_head
                {
                    if deps_lock.values().any(|c| c == target_tx_cid) {
                        return Err("0x03 deps_lock must not reference target_tx_cid".into());
                    }
                    let Some(target_leaf) = core
                        .store
                        .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, target_tx_cid))
                        .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
                    else {
                        return Err("DepsUnavailable: 0x03 target StubLeaf missing".into());
                    };
                    if target_leaf.tx_kind != TAG_TX_PROOF_SUBMIT {
                        return Err("0x03 target root stub must be a 0x01 ProofSubmit stub".into());
                    }
                    if !matches!(
                        target_leaf.status,
                        StubLeaf::STATUS_TAINTED | StubLeaf::STATUS_REVOKED_UNSOUND
                    ) {
                        return Err(
                            "0x03 target root stub must be TAINTED or REVOKED_UNSOUND".into(),
                        );
                    }
                    let root_stub = load_stub_lean_utf8(&core.store, target_tx_cid)
                        .ok_or_else(|| {
                            "DepsUnavailable: 0x03 target root Stub.lean missing".to_string()
                        })?;

                    let root_deps = if target_leaf.used_dep_cids_sorted.is_empty() {
                        Vec::new()
                    } else {
                        let r_queue: VecDeque<(Option<String>, Hash32)> = target_leaf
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

            // Transitive closure of `deps_lock` via `StubLeaf.used_dep_cids_sorted` (`P3D-05/09/18`)
            let is_patch = patch_target_opt.is_some();
            let dep_stubs =
                if let Some(deps_lock) = prop.tx_envelope.header.payload_head.deps_lock_opt() {
                    collect_transitive_dep_stubs(&core.store, deps_lock, is_patch, false)?
                } else {
                    Vec::new()
                };

            // R3D-03: For `0x01 ProofSubmit { goal_close: Some(gc) }`, resolve BOTH the goal's
            // statement AND the transitive closure of `GoalLeaf.deps_lock` into `goal_dep_stubs`
            // (with `require_healthy = false` + root fallback so even a refutation of a goal
            // importing a tainted stub can compile `LmrGoalStmt`!).
            let (goal_close_stmt, goal_close_deps) = if let TxPayloadHead::ProofSubmit {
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
                        "DepsUnavailable: goal_close statement missing locally".to_string()
                    })?;
                let stmt = String::from_utf8(raw).map_err(|_| {
                    "DepsUnavailable: goal_close statement invalid UTF-8".to_string()
                })?;
                let goal_leaf = core
                    .store
                    .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, &gc.goal_id))
                    .and_then(|raw_leaf| GoalLeaf::decode_canonical(&raw_leaf).ok())
                    .ok_or_else(|| {
                        "DepsUnavailable: goal_close GoalLeaf missing locally".to_string()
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

            // R3D-03: For `0x22 GoalDecompose { parent_goal_id }`, resolve BOTH the parent goal's
            // statement AND the transitive closure of parent `GoalLeaf.deps_lock` into `goal_dep_stubs`!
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
                        "DepsUnavailable: 0x22 parent goal statement invalid UTF-8".to_string()
                    })?;
                    let parent_leaf = core
                        .store
                        .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, parent_goal_id))
                        .and_then(|raw_leaf| GoalLeaf::decode_canonical(&raw_leaf).ok())
                        .ok_or_else(|| {
                            "DepsUnavailable: 0x22 parent GoalLeaf missing locally".to_string()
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

        // Run `ProofVerifier::verify` on blocking threadpool gated by `node.verify_sem` (`F-09`)!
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

        // R2A-05: Cache local `VerifyResult` per `tx_cid` so `attempt = 1 / 2` reuses it!
        node.core
            .lock()
            .unwrap()
            .committee
            .cache_verify_result(tx_cid, res.clone());
        res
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
        if !verifier_error.is_empty()
            && let Some(tracked) = core.rpc_tracked.get_mut(&tx_cid)
        {
            tracked.stderr_preview = Some(sanitize_stderr_preview(&verifier_error));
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

pub(super) async fn ingest_peer_dir_batch(node: &NodeInner, raw: &[u8]) {
    let Ok(records) = PeerDirectory::decode_batch(raw) else {
        return;
    };
    // F-15: Snapshot `roster_at(h)` ONCE per batch (instead of per-record SQLite decode under lock!),
    // verify signatures outside the mutex, then batch-insert with on-chain `Roster` priority!
    let (enabled_algs, roster_pks, roster_ids) = {
        let core = node.core.lock().unwrap();
        let h_next = core.store.latest_height() + 1;
        let algs = core.store.params_at(h_next).enabled_sig_algs;
        let roster = resolve_effective_pre_roster(&core.store, h_next).unwrap_or_default();
        let pks: BTreeMap<NodeId, AuthPubKey> = roster
            .into_iter()
            .map(|(nid, leaf)| (nid, leaf.auth_pubkey))
            .collect();
        let ids: BTreeSet<NodeId> = pks.keys().copied().collect();
        (algs, pks, ids)
    };

    // R2A-07: Deduplicate repeated `node_id`s within a single incoming batch (verifying
    // descending by `seq` and keeping only the highest valid record per `node_id`, capped at 4
    // verification attempts per `node_id` so forged high-seq spam cannot shadow valid records!).
    let mut grouped_by_node: BTreeMap<NodeId, Vec<SignedEndpointRecord>> = BTreeMap::new();
    for rec in records {
        if rec.node_id == node.node_id {
            continue;
        }
        grouped_by_node.entry(rec.node_id).or_default().push(rec);
    }

    let mut verified_recs: Vec<(SignedEndpointRecord, EndpointId, Option<EndpointAddr>)> = Vec::new();
    for (_, mut candidates) in grouped_by_node {
        candidates.sort_by_key(|a| std::cmp::Reverse(a.seq));
        for rec in candidates.into_iter().take(4) {
            if rec
                .verify(node.network, &node.genesis_hash, &enabled_algs, |nid| {
                    roster_pks.get(nid).cloned()
                })
                .is_err()
            {
                continue;
            }
            let Ok(ep_id) = EndpointId::from_bytes(&rec.iroh_endpoint_id) else {
                continue;
            };
            let ep_addr = rec.to_endpoint_addr();
            verified_recs.push((rec, ep_id, ep_addr));
            break;
        }
    }

    let mut newly_learned: Vec<(NodeId, EndpointId, Option<EndpointAddr>)> = Vec::new();
    let mut stale_eps: Vec<EndpointId> = Vec::new();
    if !verified_recs.is_empty() {
        let mut core = node.core.lock().unwrap();
        for (rec, ep_id, ep_addr) in verified_recs {
            let nid = rec.node_id;
            let (inserted, evicted_eps) =
                core.peer_dir.insert_verified_with_roster(rec, &roster_ids);
            if inserted {
                newly_learned.push((nid, ep_id, ep_addr));
                stale_eps.extend(evicted_eps);
            }
        }
    }
    // R2A-07: Purge superseded/evicted EndpointIds from `MemoryLookup` BEFORE adding newly
    // learned Roster endpoints so `MemoryLookup` NEVER leaks unboundedly!
    if let Some(lk) = &node.udp_lookup {
        for old_ep in stale_eps {
            lk.remove_endpoint_info(old_ep);
        }
    }
    if !newly_learned.is_empty() {
        for (nid, ep_id, ep_addr) in newly_learned {
            insert_known_endpoint_bounded(node, nid, ep_id).await;
            if roster_ids.contains(&nid)
                && let (Some(lk), Some(addr)) = (&node.udp_lookup, ep_addr)
            {
                lk.add_endpoint_info(addr);
            }
            node.metrics
                .peer_dir_records_learned
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(super) async fn sync_peer_directory_with_peers(node: Arc<NodeInner>, max_peers: usize) {
    let roster_ids = snapshot_active_roster_ids(&node);
    let (batch, stale_self_eps) = {
        let mut core = node.core.lock().unwrap();
        // Only re-sign own endpoint record if addresses actually changed (avoids O(N^2) seq churn!)
        let self_addr = node.endpoint.addr();
        let mut cur_addrs: Vec<String> = self_addr
            .ip_addrs()
            .take(8)
            .map(|a| a.to_string())
            .collect();
        cur_addrs.sort();
        cur_addrs.dedup();
        let needs_refresh = core
            .peer_dir
            .get(&node.node_id)
            .is_none_or(|r| r.direct_addrs != cur_addrs);
        let mut stale_eps = Vec::new();
        if needs_refresh {
            let seq = node.peer_dir_seq.fetch_add(1, Ordering::Relaxed);
            let self_rec = SignedEndpointRecord::build_signed(
                node.network,
                &node.genesis_hash,
                &node.auth_keypair,
                &self_addr,
                seq,
                true,
            );
            let (_, evicted) = core
                .peer_dir
                .insert_verified_with_roster(self_rec, &roster_ids);
            stale_eps = evicted;
        }
        (
            core.peer_dir
                .encode_batch_prioritized(MAX_PEER_DIR_FRAME_BYTES, &roster_ids),
            stale_eps,
        )
    };
    if let Some(lk) = &node.udp_lookup {
        for old_ep in stale_self_eps {
            lk.remove_endpoint_info(old_ep);
        }
    }
    let peer_eps: Vec<EndpointId> = {
        let peers_guard = node.peers.read().await;
        let known_guard = node.known_endpoints.read().await;
        peers_guard
            .keys()
            .filter_map(|nid| known_guard.get(nid).copied())
            .take(max_peers)
            .collect()
    };
    for ep in peer_eps {
        let node_c = node.clone();
        let batch_c = batch.clone();
        tokio::spawn(async move {
            let Ok(Ok(conn)) = tokio::time::timeout(
                Duration::from_secs(2),
                node_c.endpoint.connect(ep, PEER_DIR_ALPN),
            )
            .await
            else {
                return;
            };
            let Ok(Ok((mut send, mut recv))) =
                tokio::time::timeout(Duration::from_secs(2), conn.open_bi()).await
            else {
                return;
            };
            if tokio::time::timeout(Duration::from_secs(2), send.write_all(&batch_c))
                .await
                .is_err()
            {
                return;
            }
            let _ = send.finish();
            if let Ok(Ok(reply)) = tokio::time::timeout(
                Duration::from_secs(2),
                recv.read_to_end(MAX_PEER_DIR_FRAME_BYTES),
            )
            .await
            {
                ingest_peer_dir_batch(&node_c, &reply).await;
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Channel 2 Auto `0x32 NODE_HEARTBEAT` & `0x31 NODE_LEAVE` (`SPEC-01 §2`)
// ---------------------------------------------------------------------------

pub(super) async fn maybe_emit_auto_heartbeat(node: Arc<NodeInner>) {
    let should_send = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height();
        if h <= core.last_heartbeat_sent_height {
            false
        } else if let Some(roster) = core.store.roster_at(h)
            && let Some(me) = roster.get(&node.node_id)
        {
            let lease_window = core.store.params_at(h + 1).lease_expiry_blocks;
            let need_lease =
                !me.leave_deferred && me.lease_until_block <= h.saturating_add(lease_window / 2);
            let need_seal = node.is_archive
                && !me.leave_deferred
                && core.archive.seal_commitment().is_some_and(|c| {
                    c.sealed_sectors > on_chain_sealed_sectors(&core.store, &node.node_id)
                });
            // #28: Four-seat guard recovery — if this node is on-chain `leave_deferred = true`
            // without an intentional local graceful leave, emit `0x32 NODE_HEARTBEAT` to clear
            // `leave_deferred` and restore normal lease/archive/voting eligibility!
            let need_clear_deferred = me.leave_deferred && !core.local_leave_intended;
            need_lease || need_seal || need_clear_deferred
        } else {
            false
        }
    };
    if should_send {
        let _ = emit_node_control_now(node, false).await;
    }
}

pub(super) async fn emit_node_control_now(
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
            .ok_or_else(|| "local node not in Roster[h]".to_string())?;
        let seal_commitment_opt = match seal_override {
            Some(ov) => ov,
            None => {
                if node.is_archive {
                    core.archive.seal_commitment()
                } else {
                    None
                }
            }
        };
        let control = if is_leave {
            NodeControl::Leave
        } else {
            NodeControl::Heartbeat {
                is_archive: node.is_archive,
                supported_foundations: me.supported_foundations_sorted.clone(),
                supported_features: me.supported_features_sorted.clone(),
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

        // Also store locally so if we are the proposer we pack our own control immediately.
        // #28: Track local graceful leave intent so auto-heartbeat does not undo an explicit
        // operator `0x31 NODE_LEAVE`, while an explicit `0x32 NODE_HEARTBEAT` clears leave intent.
        if is_leave {
            core.local_leave_intended = true;
        } else {
            core.local_leave_intended = false;
            core.last_heartbeat_sent_height = h;
        }
        insert_pending_node_control(&mut core, env.clone(), seal_override.is_some());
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
    let timeout = Duration::from_millis(node.committee_attempt_timeout_ms.load(Ordering::Acquire));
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
            let win = core
                .store
                .params_at(env_ref.header.block_ref.max(1))
                .tx_inclusion_window_blocks;
            if h_next > env_ref.header.block_ref.saturating_add(win)
                || cur_attempt >= MAX_COMMITTEE_ATTEMPT
            {
                to_remove.push(cid);
                continue;
            }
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
}
