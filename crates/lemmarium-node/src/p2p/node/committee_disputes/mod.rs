//! Fast-path verification committee (`0x50 -> ProofVerifier -> 0x51 -> 0x53 -> 0x80/0x81`),
//! automatic committee `attempt` escalation, dispute review panels (`0x55/0x56`), `0x60 GenesisReady`,
//! `0x31/0x32` node control, off-chain signed `PeerDirectory` sync, and `submit_tx_envelope_inner`.

mod committee;
mod disputes_control;
mod peer_dir_sync;
mod tx_inputs;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use iroh::endpoint::SendStream;
use lemmarium_crypto::{AuthSig, Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::{
    BlockHistoryView, select_reviewers, verify_ledger_tx_header_for_pool,
    verify_proof_challenge_for_pool, verify_review_vote_for_pool,
};
use lemmarium_protocol::state_leaves::{
    CaseLeaf, GasSingletonLeaf, LipStateLeaf, PREFIX_CASE, key_gas_singleton, key_hash32, key_lip,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchiveSealCommitment, CommitteePropose, DaPushSource, GenesisReady, LedgerTxForward,
    ReviewCert, ReviewRuling, ReviewVote, StreamStatus, TAG_COMMITTEE_PROPOSE, TAG_DA_PUSH_SOURCE,
    TAG_GENESIS_READY, TAG_LEDGER_TX_FORWARD, TAG_REVIEW_VOTE, TxEnvelope, TxPayloadHead,
};

use crate::archive::DaPushOutcome;
use crate::p2p::wire::{read_status, write_status, write_typed_frame_timeout};
use crate::storage::SqliteChainStore;

use super::archive_da::{broadcast_da_receipt_to_witnesses, verify_and_store_da_receipt};
use super::bft_driver::{self, ignition_barrier_satisfied, ignition_seed_pubkeys};
use super::wire_server::{self, get_or_connect_peer, send_one_way_typed_timeout};
use super::{LiveP2pNode, MAX_PENDING_LEDGER_TXS, NodeInner};

// Exact re-exports preserving the original `committee_disputes` module surface:
pub(super) use self::committee::{
    handle_committee_commit_stream, handle_committee_propose_stream,
    handle_committee_reveal_stream, maybe_escalate_committee_attempts,
};
pub(super) use self::disputes_control::{
    handle_node_control, handle_review_cert_stream, handle_review_vote_stream,
    maybe_emit_auto_heartbeat,
};
#[cfg(test)]
pub(super) use self::disputes_control::insert_pending_node_control;
pub(in crate::p2p) use self::disputes_control::emit_node_control_now;
pub(super) use self::peer_dir_sync::{
    active_protected_witnesses, current_unix_ms, dir_seq_meta_key, ingest_peer_dir_batch,
    record_observed_direct_addr, refresh_roster_lookup_from_directory,
    sync_peer_directory_with_peers, sync_peer_directory_with_single_peer,
};
#[cfg(test)]
pub(super) use self::peer_dir_sync::encode_rotated_peer_dir_batch;
pub(super) use self::tx_inputs::verify_tx_header_signature_only;

use self::committee::{handle_committee_propose, select_committee_for_tx};
use self::disputes_control::{
    broadcast_review_cert_to_witnesses, emit_node_control_with_seal_override, ingest_review_vote,
};
use self::tx_inputs::verify_tx_envelope_basic;

pub(super) const MAX_PENDING_DISPUTES: usize = 256;
pub(super) const MAX_PENDING_REVIEW_CERTS: usize = 256;
pub(super) const MAX_PENDING_REVIEW_VOTE_BUCKETS: usize = MAX_PENDING_REVIEW_CERTS * 4;
pub(super) const MAX_COMMITTEE_ESCALATIONS: usize = 64;
/// SPEC-01 §3.2 / F-23: valid committee attempts are `0, 1, 2` (`select_committee` rejects `> 2`).
pub(super) const MAX_COMMITTEE_ATTEMPT: u8 = 2;
pub(super) const MAX_STATEMENT_BLOB_RAW_BYTES: u32 = 32_768;
pub(super) const MAX_DECOMPOSE_SUBGOALS_RAW_BYTES: u64 = 128 * 1024;
pub(super) const MAX_AGGREGATE_ENVELOPE_RAW_BYTES: u64 = 384 * 1024;
pub(super) const MAX_STUB_LEAN_RAW_BYTES: usize = 65_536;
pub(super) const MAX_TRANSITIVE_DEPS: usize = 512;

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
    let (all_msgs, seed_ids, count) = {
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
        let (all_msgs, count) = {
            let entry = core.genesis_ready_sigs.entry(ctx).or_default();
            entry.insert(node.node_id, msg);
            let msgs: Vec<GenesisReady> = entry.values().cloned().collect();
            let len = entry.len();
            (msgs, len)
        };
        let seed_ids: BTreeSet<NodeId> = seeds.keys().copied().collect();
        // R2A-10: Persist ignition immediately once 100% of seeds have signed!
        let _ = ignition_barrier_satisfied(&core, h_next);
        (all_msgs, seed_ids, count)
    };
    // Target union of currently connected peers AND any authorized ignition seeds discovered via
    // `/lemmarium/peerdir/1` (`known_endpoints`), enabling single-entrypoint star topologies to
    // converge into a full direct-UDP mesh and collect 100% `0x60 GENESIS_READY` automatically!
    let mut targets: BTreeSet<NodeId> = node.peers.read().await.keys().copied().collect();
    {
        let known = node.known_endpoints.read().await;
        for &sid in &seed_ids {
            if sid != node.node_id && known.contains_key(&sid) {
                targets.insert(sid);
            }
        }
    }
    for p in targets {
        let node_c = node.clone();
        let msgs_c: Vec<GenesisReady> = all_msgs
            .iter()
            .filter(|m| m.seed_node_id != p)
            .cloned()
            .collect();
        if msgs_c.is_empty() {
            continue;
        }
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, p, None).await {
                for mc in msgs_c {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_GENESIS_READY,
                        &mc,
                        Duration::from_secs(3),
                    )
                    .await;
                }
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
                        && crate::p2p::direct_path::ensure_direct_path_before_send(&conn).is_ok()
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
                    && crate::p2p::direct_path::ensure_direct_path_before_send(&conn).is_ok()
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
