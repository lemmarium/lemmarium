//! Fast-path verification committee (`0x50 -> ProofVerifier -> 0x51 -> 0x53 -> 0x80/0x81`) and
//! automatic committee `attempt` escalation (`SPEC-01 §3.2`).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::SendStream;
use lemmarium_crypto::{AuthSig, Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::consensus::{consume_window64, resolve_wallet_pubkey};
use lemmarium_protocol::economics::calc_storage_rate_per_kib;
use lemmarium_protocol::executor::{BlockHistoryView, select_committee};
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::state_leaves::{
    GoalLeaf, PREFIX_GOAL, PREFIX_REJECT, PREFIX_STUB, PREFIX_WALLET, StubLeaf, WalletLeaf,
    key_hash32, key_str,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    CommitteeCommit, CommitteeOutcome, CommitteePropose, CommitteeReveal, StreamStatus,
    TAG_COMMITTEE_COMMIT, TAG_COMMITTEE_CONFIRM, TAG_COMMITTEE_PROPOSE, TAG_COMMITTEE_REJECT,
    TAG_COMMITTEE_REVEAL, TAG_TX_PROOF_SUBMIT, TxExecutionRecord, TxHeader, TxPayloadHead,
};
use lemmarium_verifier::{VerifyRequest, VerifyResult};
use tokio::sync::{OwnedSemaphorePermit, watch};

use crate::p2p::wire::write_status;
use crate::storage::SqliteChainStore;

use super::super::archive_da::ingest_committee_record;
use super::super::bft_driver::resolve_effective_pre_roster;
use super::super::wire_server::{get_or_connect_peer, send_one_way_typed_timeout};
use super::super::NodeInner;
use super::tx_inputs::{
    ResolvedVerifyInputs, collect_transitive_dep_stubs, collect_transitive_dep_stubs_from_queue,
    load_stub_lean_utf8, verify_tx_envelope_blobs,
};
use super::MAX_COMMITTEE_ATTEMPT;

pub(in crate::p2p::node) async fn handle_committee_propose_stream(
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

pub(in crate::p2p::node) async fn handle_committee_commit_stream(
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

pub(in crate::p2p::node) async fn handle_committee_reveal_stream(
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

pub(super) fn select_committee_for_tx(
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

pub(super) async fn handle_committee_propose(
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
        // `verify_sem` lane and spawning a duplicate 6 GiB Lean sandbox!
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

pub(super) async fn handle_committee_commit(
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

pub(super) async fn handle_committee_reveal(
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

pub(super) async fn dispatch_committee_reveals(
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

pub(super) async fn publish_sealed_committee_record(node: Arc<NodeInner>, rec: TxExecutionRecord) {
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

pub(in crate::p2p::node) async fn maybe_escalate_committee_attempts(node: Arc<NodeInner>) {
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
