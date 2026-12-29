//! Fast-path verification committee (`0x50 -> ProofVerifier -> 0x51 -> 0x53 -> 0x80/0x81`),
//! automatic committee `attempt` escalation, dispute review panels (`0x55/0x56`), `0x60 GenesisReady`,
//! `0x31/0x32` node control, off-chain signed `PeerDirectory` sync, and `submit_tx_envelope_inner`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::SendStream;
use iroh::{EndpointAddr, EndpointId};
use lemmarium_crypto::{AuthSig, Hash32, NodeId, sha256, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::consensus::resolve_wallet_pubkey;
use lemmarium_protocol::executor::{
    BlockHistoryView, select_committee, select_reviewers, verify_ledger_tx_header_for_pool,
    verify_node_control_envelope, verify_proof_challenge_for_pool, verify_review_cert_for_pool,
    verify_review_vote_for_pool,
};
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::state_leaves::{
    CaseLeaf, GasSingletonLeaf, PREFIX_CASE, PREFIX_REJECT, PREFIX_STUB, PREFIX_WALLET, StubLeaf,
    WalletLeaf, key_gas_singleton, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchiveSealCommitment, CommitteeCommit, CommitteeOutcome, CommitteePropose, CommitteeReveal,
    DaPushSource, GenesisReady, LedgerTxForward, NodeControl, NodeControlEnvelope,
    NodeHeartbeatUpdate, ReviewCert, ReviewRuling, ReviewVote, StreamStatus, TAG_COMMITTEE_COMMIT,
    TAG_COMMITTEE_CONFIRM, TAG_COMMITTEE_PROPOSE, TAG_COMMITTEE_REJECT, TAG_COMMITTEE_REVEAL,
    TAG_DA_PUSH_SOURCE, TAG_GENESIS_READY, TAG_LEDGER_TX_FORWARD, TAG_REVIEW_CERT, TAG_REVIEW_VOTE,
    TxEnvelope, TxExecutionRecord, TxHeader, TxPayloadHead,
};
use lemmarium_verifier::{DepStubInput, VerifyRequest};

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
use super::wire_server::{get_or_connect_peer, lookup_roster_pk, send_one_way_typed_timeout};
use super::{LiveP2pNode, MAX_PENDING_LEDGER_TXS, NodeInner};

const MAX_PENDING_DISPUTES: usize = 256;
const MAX_PENDING_REVIEW_CERTS: usize = 256;
const MAX_COMMITTEE_ESCALATIONS: usize = 64;
const MAX_COMMITTEE_ATTEMPT: u8 = 3;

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
        let (msg, count) = {
            let mut core = self.inner.core.lock().unwrap();
            let h = core.store.latest_height();
            let ctx = core.store.active_chain_hash(h + 1);
            let mut msg = GenesisReady {
                chain_context_hash: ctx,
                seed_node_id: self.inner.node_id,
                sig: AuthSig {
                    alg_id: self.inner.auth_keypair.alg_id(),
                    sig_bytes: Vec::new(),
                },
            };
            let dig = msg.sign_digest(self.inner.network);
            msg.sig = self
                .inner
                .auth_keypair
                .sign_deterministic(&dig)
                .map_err(|e| e.to_string())?;
            let entry = core.genesis_ready_sigs.entry(ctx).or_default();
            entry.insert(self.inner.node_id, msg.clone());
            (msg, entry.len())
        };
        let peers: Vec<NodeId> = self.inner.peers.read().await.keys().copied().collect();
        for p in peers {
            let node_c = self.inner.clone();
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

pub(super) async fn handle_ledger_tx_forward(
    node: &NodeInner,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(fwd) = LedgerTxForward::from_cbor(val) {
        let accepted = {
            let mut core = node.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            let cid = fwd.tx_header.tx_cid();
            if matches!(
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
            if verify_node_control_envelope(&core.store, &env, h_next).is_ok() {
                match &env.control {
                    NodeControl::Leave => {
                        // SPEC-01 §2.0: NODE_LEAVE > NODE_HEARTBEAT
                        core.pending_node_updates.remove(&env.node_id);
                        core.pending_node_leaves.insert(env.node_id, env);
                    }
                    NodeControl::Heartbeat {
                        is_archive,
                        supported_foundations,
                        supported_features,
                        seal_commitment_opt,
                    } => {
                        if !core.pending_node_leaves.contains_key(&env.node_id) {
                            let upd = NodeHeartbeatUpdate {
                                node_id: env.node_id,
                                is_archive: *is_archive,
                                supported_foundations: supported_foundations.clone(),
                                supported_features: supported_features.clone(),
                                seal_commitment_opt: *seal_commitment_opt,
                            };
                            core.pending_node_updates
                                .insert(env.node_id, (env, upd));
                        }
                    }
                }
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

pub(super) async fn handle_committee_propose_stream(
    node: Arc<NodeInner>,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(prop) = CommitteePropose::from_cbor(val) {
        let _ = write_status(&mut send, StreamStatus::Ok).await;
        let _ = send.finish();
        let _ = handle_committee_propose(node, prop).await;
        return;
    }
    let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    let _ = send.finish();
}

pub(super) async fn handle_committee_commit_stream(
    node: Arc<NodeInner>,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(commit) = CommitteeCommit::from_cbor(val) {
        let ok = handle_committee_commit(node, commit).await;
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
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(reveal) = CommitteeReveal::from_cbor(val) {
        let ok = handle_committee_reveal(node, reveal).await;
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
            if core.pending_review_certs.contains_key(&cert.ruling.case_id) {
                true
            } else if core.pending_review_certs.len() >= MAX_PENDING_REVIEW_CERTS {
                false
            } else if verify_review_cert_for_pool(&core.store, &core.store, &cert, h_next).is_ok() {
                core.pending_review_certs
                    .insert(cert.ruling.case_id, cert);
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
            let pk_opt = core
                .store
                .roster_at(core.store.latest_height())
                .and_then(|r| r.get(&gr.seed_node_id).map(|l| l.auth_pubkey.clone()));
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

fn verify_tx_envelope_basic(node: &NodeInner, env: &TxEnvelope) -> Result<String, String> {
    verify_tx_header_signature_only(node, &env.header)?;
    let manifest = env.header.payload_head.content_manifest();
    if env.blobs.len() != manifest.len() {
        return Err("TxEnvelope blobs count != content_manifest len".into());
    }
    let mut primary_source_utf8 = String::new();
    for (idx, (bref, blob_zstd)) in manifest.iter().zip(env.blobs.iter()).enumerate() {
        let raw = decode_wire_zstd(blob_zstd, bref.raw_bytes as usize)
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
        if idx == 0 {
            primary_source_utf8 =
                String::from_utf8(raw).map_err(|_| "primary source is not UTF-8".to_string())?;
        }
    }
    Ok(primary_source_utf8)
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

async fn handle_committee_propose(
    node: Arc<NodeInner>,
    prop: CommitteePropose,
) -> Result<(), String> {
    let source_utf8 = verify_tx_envelope_basic(&node, &prop.tx_envelope)?;
    let tx_cid = prop.tx_envelope.header.tx_cid();
    let attempt = prop.attempt;
    let block_ref = prop.tx_envelope.header.block_ref;

    let (pool, required_votes, params_ref, ctx_ref, dep_stubs, goal_close_stmt) = {
        let mut core = node.core.lock().unwrap();
        let h_next = core.store.latest_height() + 1;
        let params_ref = core.store.params_at(block_ref);
        if h_next <= block_ref
            || h_next > block_ref.saturating_add(params_ref.tx_inclusion_window_blocks)
        {
            return Err("0x50 outside inclusion window".into());
        }
        let (pool, req) = select_committee_for_tx(&core.store, &prop.tx_envelope.header, attempt)?;
        if !pool.contains(&node.node_id) {
            return Err("local node not in committee pool".into());
        }
        if core.committee.is_tx_sealed(&tx_cid) || core.pending_records.contains_key(&tx_cid) {
            return Ok(());
        }
        // Cache source blobs in bounded hot cache so this Checker can serve `0x72` fallback!
        for (idx, (bref, bz)) in prop
            .tx_envelope
            .header
            .payload_head
            .content_manifest()
            .iter()
            .zip(prop.tx_envelope.blobs.iter())
            .enumerate()
        {
            if let Ok(raw) = decode_wire_zstd(bz, bref.raw_bytes as usize) {
                core.archive.insert_hot_cache(tx_cid, idx as u16, raw);
            }
        }
        let Some(sess) =
            core.committee
                .get_or_create(tx_cid, attempt, block_ref, pool.clone(), req)
        else {
            return Ok(());
        };
        if sess.tx_envelope.is_some() {
            // Already running verification for this `(tx_cid, attempt)`
            return Ok(());
        }
        sess.tx_envelope = Some(prop.tx_envelope.clone());
        let ctx_ref = core.store.active_chain_hash(block_ref);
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
        let mut dep_stubs = Vec::new();
        let deps_lock_opt = match &prop.tx_envelope.header.payload_head {
            TxPayloadHead::ProofSubmit { deps_lock, .. }
            | TxPayloadHead::ProofPatch { deps_lock, .. }
            | TxPayloadHead::GoalCreate { deps_lock, .. }
            | TxPayloadHead::GoalDecompose { deps_lock, .. } => Some(deps_lock),
            _ => None,
        };
        if let Some(deps_lock) = deps_lock_opt {
            for (dep_mod, dep_cid) in deps_lock {
                let leaf_opt = core
                    .store
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, dep_cid))
                    .and_then(|raw| StubLeaf::decode_canonical(&raw).ok());
                let active_cid = match leaf_opt {
                    Some(leaf) => leaf.active_patch_cid_opt.unwrap_or(*dep_cid),
                    None => *dep_cid,
                };
                let dep_axioms = core
                    .store
                    .get_tx_index(&active_cid)
                    .ok()
                    .flatten()
                    .and_then(|(blk_h, _)| core.store.get_block_tx_records(blk_h).ok())
                    .and_then(|recs| {
                        recs.into_iter()
                            .find(|r| r.tx_header.tx_cid() == active_cid)
                            .map(|r| r.outcome_cert.outcome.transitive_axioms)
                    })
                    .unwrap_or_default();
                if let Ok(Some(raw_stub)) = core.store.get_active_stub_utf8(&active_cid)
                    && let Ok(stub_utf8) = String::from_utf8(raw_stub)
                {
                    dep_stubs.push(DepStubInput {
                        module_name: dep_mod.clone(),
                        tx_cid: *dep_cid,
                        stub_lean_utf8: stub_utf8,
                        transitive_axioms: dep_axioms,
                    });
                }
            }
        }
        let goal_close_stmt = if let TxPayloadHead::ProofSubmit {
            goal_close: Some(gc),
            ..
        } = &prop.tx_envelope.header.payload_head
        {
            core.store
                .get_goal_statement_raw(&gc.goal_id)
                .ok()
                .flatten()
                .and_then(|raw| String::from_utf8(raw).ok())
        } else {
            None
        };
        (pool, req, params_ref, ctx_ref, dep_stubs, goal_close_stmt)
    };

    node.metrics
        .committee_proposes_handled
        .fetch_add(1, Ordering::Relaxed);

    // Run `ProofVerifier::verify` on blocking threadpool so Tokio QUIC/BFT loops never block!
    let verify_req = VerifyRequest::from_tx(
        node.network,
        node.genesis_hash,
        prop.tx_envelope.header.clone(),
        source_utf8,
        node.node_id,
        &params_ref,
    )
    .with_context(dep_stubs, goal_close_stmt);
    let verifier = node.verifier.clone();
    let vres = tokio::task::spawn_blocking(move || verifier.verify(&verify_req))
        .await
        .map_err(|e| format!("verifier join error: {e}"))?
        .map_err(|e| format!("verifier infra error (Priority 0): {e}"))?;

    if vres.simulated_delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(vres.simulated_delay_ms)).await;
    }

    let outcome_hash = vres.outcome.outcome_hash();
    let n_ctr = node.nonce_counter.fetch_add(1, Ordering::Relaxed);
    let nonce = sha256(&[&node.node_id[..], &tx_cid[..], &n_ctr.to_be_bytes()].concat());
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
        let Some(sess) =
            core.committee
                .get_or_create(tx_cid, attempt, block_ref, pool.clone(), required_votes)
        else {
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
    for &peer in &pool {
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

async fn handle_committee_commit(node: Arc<NodeInner>, commit: CommitteeCommit) -> bool {
    let (reveal_dispatch, sealed_record) = {
        let mut core = node.core.lock().unwrap();
        if core.committee.is_tx_sealed(&commit.tx_cid) {
            return true;
        }
        let Some(sess) = core.committee.get_mut(&commit.tx_cid, commit.attempt) else {
            // Buffer early `0x51 COMMITTEE_COMMIT` in bounded map until `0x50` arrives!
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
        // If this checker's `0x53 REVEAL` raced ahead of its `0x51 COMMIT` over a concurrent QUIC stream,
        // verify commit-reveal binding & signature now and promote it!
        if let Some(early_rev) = sess.early_reveals.remove(&checker_id) {
            let outcome_hash = early_rev.outcome.outcome_hash();
            let calc_ch = CommitteeCommit::calc_commit_hash(
                &outcome_hash,
                &early_rev.nonce,
                &early_rev.checker_node_id,
            );
            let rev_dig = early_rev.sign_digest(node.network, &ctx_ref);
            if calc_ch == expected_ch
                && verify_auth_sig(
                    &leaf.auth_pubkey,
                    &rev_dig,
                    &early_rev.sig,
                    &params_ref.enabled_sig_algs,
                )
                .is_ok()
            {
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

async fn handle_committee_reveal(node: Arc<NodeInner>, reveal: CommitteeReveal) -> bool {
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
        // Strict commit-reveal binding (`SPEC-01 §3.2`): if `0x53` raced ahead of `0x51` over
        // concurrent QUIC streams, stage in bounded `early_reveals` until `0x51` arrives & binds!
        let Some(prior_commit) = sess.commits.get(&reveal.checker_node_id) else {
            if sess.early_reveals.len() < sess.pool.len() {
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
        let block_ref = sess.block_ref;
        let Some(roster_ref) = core.store.roster_at(block_ref) else {
            return false;
        };
        let Some(leaf) = roster_ref.get(&reveal.checker_node_id) else {
            return false;
        };
        let params_ref = core.store.params_at(block_ref);
        let ctx_ref = core.store.active_chain_hash(block_ref);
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
    let enabled_algs = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height() + 1;
        core.store.params_at(h).enabled_sig_algs
    };
    let mut newly_learned: Vec<(NodeId, EndpointId, Option<EndpointAddr>)> = Vec::new();
    for rec in records {
        if rec.node_id == node.node_id {
            continue;
        }
        if rec
            .verify(node.network, &node.genesis_hash, &enabled_algs, |nid| {
                lookup_roster_pk(node, nid)
            })
            .is_err()
        {
            continue;
        }
        let Ok(ep_id) = EndpointId::from_bytes(&rec.iroh_endpoint_id) else {
            continue;
        };
        let ep_addr = rec.to_endpoint_addr();
        let nid = rec.node_id;
        let inserted = node.core.lock().unwrap().peer_dir.insert_verified(rec);
        if inserted {
            newly_learned.push((nid, ep_id, ep_addr));
        }
    }
    if !newly_learned.is_empty() {
        let mut known = node.known_endpoints.write().await;
        for (nid, ep_id, ep_addr) in newly_learned {
            known.insert(nid, ep_id);
            if let (Some(lk), Some(addr)) = (&node.udp_lookup, ep_addr) {
                lk.add_endpoint_info(addr);
            }
            node.metrics
                .peer_dir_records_learned
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(super) async fn sync_peer_directory_with_peers(node: Arc<NodeInner>, max_peers: usize) {
    let batch = {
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
            core.peer_dir.insert_verified(self_rec);
        }
        core.peer_dir.encode_batch(MAX_PEER_DIR_FRAME_BYTES)
    };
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
            need_lease || need_seal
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

        // Also store locally so if we are the proposer we pack our own control immediately
        match &env.control {
            NodeControl::Leave => {
                core.pending_node_updates.remove(&node.node_id);
                core.pending_node_leaves.insert(node.node_id, env.clone());
            }
            NodeControl::Heartbeat {
                is_archive,
                supported_foundations,
                supported_features,
                seal_commitment_opt,
            } => {
                core.last_heartbeat_sent_height = h;
                if !core.pending_node_leaves.contains_key(&node.node_id) {
                    let upd = NodeHeartbeatUpdate {
                        node_id: node.node_id,
                        is_archive: *is_archive,
                        supported_foundations: supported_foundations.clone(),
                        supported_features: supported_features.clone(),
                        seal_commitment_opt: *seal_commitment_opt,
                    };
                    core.pending_node_updates
                        .insert(node.node_id, (env.clone(), upd));
                }
            }
        }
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
    node.metrics
        .review_votes_received
        .fetch_add(1, Ordering::Relaxed);
    let case_id = vote.ruling.case_id;
    if core.pending_review_certs.contains_key(&case_id) {
        return Ok(None);
    }
    let key = (
        case_id,
        vote.ruling.panel_height,
        vote.ruling.panel_epoch,
        vote.ruling.ruling_hash(),
    );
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
                if let Ok((pool, _)) =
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
                    let _ = handle_committee_propose(node_c, prop_c).await;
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
                let _ = handle_committee_propose(node_c, prop_c).await;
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
