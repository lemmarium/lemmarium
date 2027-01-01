//! Automatic Dispute Review Panel Worker (`0x02 PROOF_CHALLENGE` -> `0x55 REVIEW_VOTE` -> `0x56 REVIEW_CERT`).
//!
//! Whenever an on-chain `CaseLeaf` enters `STATUS_IN_REVIEW`, every elected reviewer in
//! `select_reviewers(panel_height, case_id, panel_epoch)` independently:
//! 1. Resolves the filing `0x02` `TxHeader` at `case.filed_block` (local SQLite or `0x74` fallback),
//! 2. Resolves the challenged `TxExecutionRecord` (local SQLite or `0x70` fallback, verified
//!    against the on-chain `StubLeaf` / `RejectLeaf`),
//! 3. Fetches required original or `role = 5` evidence blobs (local `ArchiveDaStore` or `0x72`
//!    fallback, verified against `raw_bytes`, `sha256 == cid`, and `chunk_root`),
//! 4. Runs honest local `ProofVerifier::verify` gated by `node.verify_sem` (NEVER consulting
//!    `devnet_fault_pass_marker`!),
//! 5. Signs and broadcasts `0x55 REVIEW_VOTE` (sealing & broadcasting `0x56 REVIEW_CERT` at quorum).
//!
//! Missing blobs / records / infrastructure errors NEVER produce a spurious `DISMISSED` vote
//! (`SPEC-01 §3.2`): they release the in-flight guard and retry cleanly on the next driver tick.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use lemmarium_crypto::{AuthSig, Hash32, sha256};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{BlockHistoryView, select_reviewers};
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::state_leaves::{
    CaseLeaf, GoalLeaf, PREFIX_CASE, PREFIX_GOAL, PREFIX_REJECT, PREFIX_STUB, RejectLeaf, StubLeaf,
    key_hash32, key_str,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    Block, CommitteeOutcome, ContentBlobRef, GoalCloseSpec, ReviewRuling, SourceResponse,
    TxExecutionRecord, TxHeader, TxPayloadHead, WantBlock, WantTxRecord, calc_exported_decls_hash,
};
use lemmarium_verifier::VerifyRequest;

use crate::archive::{ArchiveDaStore, SourceLookupOutcome, SourceLookupPlan, decode_wire_zstd};

use super::super::archive_da::{
    archive_candidate_peers, send_want_source, send_want_tx_records,
    verify_tx_record_auxiliary_zstd,
};
use super::super::s2d_sync::request_blocks_from_peer_inner;
use super::super::wire_server::get_or_connect_peer;
use super::super::NodeInner;
use super::disputes_control::sign_and_broadcast_review_vote;
use super::tx_inputs::{
    ResolvedVerifyInputs, collect_transitive_dep_stubs, collect_transitive_dep_stubs_from_queue,
    load_stub_lean_utf8, resolve_stub_module_name, verify_tx_header_signature_only,
};

type ReviewEpochKey = (Hash32, u64, u32);

/// RAII cleanup guard ensuring `(case_id, panel_height, panel_epoch)` is always removed from
/// `NodeInner::review_in_flight` even on error, cancellation, or panic.
struct ReviewInFlightGuard {
    node: Arc<NodeInner>,
    key: ReviewEpochKey,
}

impl Drop for ReviewInFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.node.review_in_flight.lock() {
            set.remove(&self.key);
        }
    }
}

/// Scan active `STATUS_IN_REVIEW` cases and spawn automatic honest review evaluations for every
/// panel epoch where this node is an elected reviewer and has not yet voted or started review.
pub(in crate::p2p::node) fn maybe_spawn_review_panel_tasks(node: Arc<NodeInner>) {
    if !node.auto_review_disputes.load(Ordering::Acquire) {
        return;
    }

    let mut active_epoch_keys: BTreeSet<ReviewEpochKey> = BTreeSet::new();
    let mut to_spawn: Vec<(Hash32, CaseLeaf)> = Vec::new();

    {
        let core = node.core.lock().unwrap();
        let raw_cases = core.store.scan_prefix(StateTreeId::Goals, &[PREFIX_CASE]);
        for (k, v) in raw_cases {
            if k.len() != 33 {
                continue;
            }
            let mut case_id = [0u8; 32];
            case_id.copy_from_slice(&k[1..33]);
            let Ok(case_leaf) = CaseLeaf::decode_canonical(&v) else {
                continue;
            };
            if case_leaf.status != CaseLeaf::STATUS_IN_REVIEW {
                continue;
            }
            let epoch_key = (case_id, case_leaf.panel_height, case_leaf.panel_epoch);
            active_epoch_keys.insert(epoch_key);

            if core.pending_review_certs.get(&case_id).is_some_and(|cert| {
                cert.ruling.panel_height == case_leaf.panel_height
                    && cert.ruling.panel_epoch == case_leaf.panel_epoch
            }) {
                continue;
            }

            let panel_params = core.store.params_at(case_leaf.panel_height);
            let Some(panel_roster) = core.store.roster_at(case_leaf.panel_height) else {
                continue;
            };
            let Some(panel_meta) = core.store.block_meta(case_leaf.panel_height) else {
                continue;
            };
            let panel = select_reviewers(
                &panel_roster,
                &panel_meta.next_block_seed,
                case_leaf.panel_height,
                &case_id,
                case_leaf.panel_epoch,
                &case_leaf.review_foundation,
                &case_leaf.excluded_nodes_sorted,
                &case_leaf.excluded_wallets_sorted,
                &panel_params,
            );
            if !panel.contains(&node.node_id) {
                continue;
            }

            to_spawn.push((case_id, case_leaf));
        }
    }

    // Prune resolved or superseded review epochs so `review_voted_epochs` stays bounded.
    {
        let mut voted = node.review_voted_epochs.lock().unwrap();
        voted.retain(|k| active_epoch_keys.contains(k));
    }

    for (case_id, case_leaf) in to_spawn {
        let epoch_key = (case_id, case_leaf.panel_height, case_leaf.panel_epoch);
        if node.review_voted_epochs.lock().unwrap().contains(&epoch_key) {
            continue;
        }
        {
            let mut in_flight = node.review_in_flight.lock().unwrap();
            if !in_flight.insert(epoch_key) {
                continue;
            }
        }
        let node_c = node.clone();
        tokio::spawn(async move {
            let _guard = ReviewInFlightGuard {
                node: node_c.clone(),
                key: epoch_key,
            };
            match evaluate_and_vote_case(node_c.clone(), case_id, case_leaf).await {
                Ok((verdict, sealed)) => {
                    node_c
                        .review_voted_epochs
                        .lock()
                        .unwrap()
                        .insert(epoch_key);
                    eprintln!(
                        "[lemmarium-node][review] voted case={} panel_h={} epoch={} verdict={} sealed_cert={}",
                        hex::encode(&case_id[..8]),
                        epoch_key.1,
                        epoch_key.2,
                        verdict,
                        sealed
                    );
                }
                Err(e) => {
                    eprintln!(
                        "[lemmarium-node][review] deferring case={} panel_h={} epoch={}: {e}",
                        hex::encode(&case_id[..8]),
                        epoch_key.1,
                        epoch_key.2,
                    );
                }
            }
        });
    }
}

async fn evaluate_and_vote_case(
    node: Arc<NodeInner>,
    case_id: Hash32,
    case_leaf: CaseLeaf,
) -> Result<(u8, bool), String> {
    // 1. Resolve the filing `0x02 PROOF_CHALLENGE` header at `case_leaf.filed_block`.
    let filing_hdr = resolve_filing_challenge_header(&node, &case_leaf).await?;
    let filing_tx_cid = filing_hdr.tx_cid();
    let TxPayloadHead::ProofChallenge {
        challenge_kind,
        content_manifest: challenge_manifest,
        ..
    } = &filing_hdr.payload_head
    else {
        return Err("resolved filing header is not 0x02 ProofChallenge".into());
    };
    let challenge_kind = *challenge_kind;

    // 2. Evaluate the dispute honestly using `node.verifier` (NEVER consulting fault-injection).
    let (verdict, offending_nodes) = match challenge_kind {
        1 | 2 => {
            let target_rec = resolve_verified_target_record(&node, &case_leaf, false).await?;
            evaluate_reverify_pass(&node, &case_leaf, &target_rec).await?
        }
        5 => {
            let target_rec = resolve_verified_target_record(&node, &case_leaf, true).await?;
            evaluate_false_reject(
                &node,
                &case_leaf,
                &filing_tx_cid,
                challenge_manifest,
                &target_rec,
            )
            .await?
        }
        3 | 4 => {
            evaluate_exploit_witness(
                &node,
                &case_leaf,
                &filing_hdr,
                &filing_tx_cid,
                challenge_kind,
                challenge_manifest,
            )
            .await?
        }
        other => return Err(format!("unsupported 0x02 challenge_kind={other}")),
    };

    // Re-check that the case is still active at the exact same `(panel_height, panel_epoch)`
    // before signing and broadcasting `0x55 REVIEW_VOTE`.
    {
        let core = node.core.lock().unwrap();
        let current = core
            .store
            .get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_CASE, &case_id))
            .and_then(|raw| CaseLeaf::decode_canonical(&raw).ok())
            .ok_or_else(|| "case leaf disappeared before vote broadcast".to_string())?;
        if current.status != CaseLeaf::STATUS_IN_REVIEW
            || current.panel_height != case_leaf.panel_height
            || current.panel_epoch != case_leaf.panel_epoch
        {
            return Err("case status or panel epoch changed before vote broadcast".into());
        }
    }

    let ruling = ReviewRuling {
        case_id,
        panel_height: case_leaf.panel_height,
        panel_epoch: case_leaf.panel_epoch,
        target_tx_cid: case_leaf.target_tx_cid,
        verdict,
        offending_nodes,
    };
    let cert_opt = sign_and_broadcast_review_vote(&node, ruling).await?;
    Ok((verdict, cert_opt.is_some()))
}

async fn resolve_filing_challenge_header(
    node: &Arc<NodeInner>,
    case_leaf: &CaseLeaf,
) -> Result<TxHeader, String> {
    let find_in_block = |blk: &Block| -> Option<TxHeader> {
        blk.body
            .filed_disputes
            .iter()
            .find(|hdr| {
                hdr.sender == case_leaf.challenger
                    && matches!(
                        &hdr.payload_head,
                        TxPayloadHead::ProofChallenge { target_tx_cid, .. }
                            if *target_tx_cid == case_leaf.target_tx_cid
                    )
            })
            .cloned()
    };

    let (local_blk, expected_hdr_hash) = {
        let core = node.core.lock().unwrap();
        let blk = core.store.get_block(case_leaf.filed_block).ok().flatten();
        let hh = core
            .store
            .block_meta(case_leaf.filed_block)
            .map(|m| m.header_hash);
        (blk, hh)
    };
    if let Some(blk) = local_blk
        && let Some(hdr) = find_in_block(&blk)
    {
        return Ok(hdr);
    }

    let peers = archive_candidate_peers(node).await;
    let req = WantBlock {
        from_block: case_leaf.filed_block,
        max_count: 1,
        want_genesis: false,
    };
    for p in peers {
        if p == node.node_id {
            continue;
        }
        let Ok(Ok(resp)) = request_blocks_from_peer_inner(node, p, req.clone()).await else {
            continue;
        };
        let Some(blk) = resp
            .blocks
            .into_iter()
            .find(|b| b.header.block_height == case_leaf.filed_block)
        else {
            continue;
        };
        if blk.body.body_hash() != blk.header.body_hash {
            continue;
        }
        if let Some(exp_hh) = expected_hdr_hash
            && blk.header.header_hash() != exp_hh
        {
            continue;
        }
        if let Some(hdr) = find_in_block(&blk) {
            if expected_hdr_hash.is_none() && verify_tx_header_signature_only(node, &hdr).is_err() {
                continue;
            }
            return Ok(hdr);
        }
    }

    Err(format!(
        "filed_block={} 0x02 TxHeader unavailable locally and from peers",
        case_leaf.filed_block
    ))
}

fn verify_target_record_matches_onchain_leaf(
    node: &NodeInner,
    case_leaf: &CaseLeaf,
    rec: &TxExecutionRecord,
    is_reject_target: bool,
) -> bool {
    if rec.tx_header.tx_cid() != case_leaf.target_tx_cid {
        return false;
    }
    if !verify_tx_record_auxiliary_zstd(rec) {
        return false;
    }
    let mut rec_signers: Vec<_> = rec
        .outcome_cert
        .attestations
        .iter()
        .map(|a| a.checker_node_id)
        .collect();
    rec_signers.sort();
    rec_signers.dedup();

    let core = node.core.lock().unwrap();
    if is_reject_target {
        let Some(rej) = core
            .store
            .get_leaf(
                StateTreeId::Stubs,
                &key_hash32(PREFIX_REJECT, &case_leaf.target_tx_cid),
            )
            .and_then(|raw| RejectLeaf::decode_canonical(&raw).ok())
        else {
            return false;
        };
        rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_REJECT
            && rec.outcome_cert.outcome.reject_kind == rej.reject_kind
            && rec_signers == rej.signers_sorted
    } else {
        let Some(stub) = core
            .store
            .get_leaf(
                StateTreeId::Stubs,
                &key_hash32(PREFIX_STUB, &case_leaf.target_tx_cid),
            )
            .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
        else {
            return false;
        };
        rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS
            && rec.tx_header.payload_head.tag() == stub.tx_kind
            && rec.outcome_cert.outcome.stub_cid == stub.stub_cid_opt
            && calc_exported_decls_hash(&rec.outcome_cert.outcome.exported_decls)
                == stub.exported_decls_hash
            && rec_signers == stub.signers_sorted
    }
}

async fn resolve_verified_target_record(
    node: &Arc<NodeInner>,
    case_leaf: &CaseLeaf,
    is_reject_target: bool,
) -> Result<TxExecutionRecord, String> {
    let local_opt = {
        let core = node.core.lock().unwrap();
        core.store
            .get_tx_record(&case_leaf.target_tx_cid)
            .ok()
            .flatten()
    };
    if let Some(rec) = local_opt
        && verify_target_record_matches_onchain_leaf(node, case_leaf, &rec, is_reject_target)
    {
        return Ok(rec);
    }

    let peers = archive_candidate_peers(node).await;
    let req = WantTxRecord {
        refs: vec![(case_leaf.target_tx_cid, None)],
    };
    for p in peers {
        if p == node.node_id {
            continue;
        }
        let Ok(conn) = get_or_connect_peer(node.clone(), p, None).await else {
            continue;
        };
        let Ok(Ok(resp)) = send_want_tx_records(node, &conn, &req).await else {
            continue;
        };
        for rec in resp.records {
            if verify_target_record_matches_onchain_leaf(node, case_leaf, &rec, is_reject_target) {
                return Ok(rec);
            }
        }
    }

    Err(format!(
        "target TxExecutionRecord {} unavailable locally and from peers",
        hex::encode(&case_leaf.target_tx_cid[..8])
    ))
}

async fn fetch_verified_blob_utf8(
    node: &Arc<NodeInner>,
    tx_cid: Hash32,
    blob_index: u16,
    bref: &ContentBlobRef,
) -> Result<String, String> {
    let check_and_decode = |blob_zstd: &[u8]| -> Option<String> {
        let raw = decode_wire_zstd(blob_zstd, bref.raw_bytes as usize).ok()?;
        if raw.len() != bref.raw_bytes as usize {
            return None;
        }
        if sha256(&raw) != bref.cid {
            return None;
        }
        if chunk_root(&raw).ok() != Some(bref.chunk_root) {
            return None;
        }
        String::from_utf8(raw).ok()
    };

    // 1. Check local ArchiveDaStore (hot cache, staging, tail.zst, sealed sectors) off-mutex.
    let local_plan = {
        let core = node.core.lock().unwrap();
        let known = core
            .store
            .has_archivable_item(&tx_cid, blob_index)
            .unwrap_or(false);
        core.archive
            .prepare_source_lookup_plan(&tx_cid, blob_index, known)
            .ok()
    };
    if let Some(plan @ SourceLookupPlan::Read(_)) = local_plan
        && let Ok(Ok(SourceLookupOutcome::Hit(SourceResponse {
            blob_zstd: Some(z), ..
        }))) = tokio::task::spawn_blocking(move || {
            ArchiveDaStore::execute_source_lookup_plan(tx_cid, blob_index, plan)
        })
        .await
        && let Some(utf8) = check_and_decode(&z)
    {
        return Ok(utf8);
    }

    // 2. Pull via `0x72 WANT_SOURCE` from Archive peers first, then connected peers.
    let peers = archive_candidate_peers(node).await;
    for p in peers {
        if p == node.node_id {
            continue;
        }
        let Ok(conn) = get_or_connect_peer(node.clone(), p, None).await else {
            continue;
        };
        let Ok(Ok(SourceResponse {
            blob_zstd: Some(z), ..
        })) = send_want_source(node, &conn, tx_cid, blob_index).await
        else {
            continue;
        };
        if let Some(utf8) = check_and_decode(&z) {
            // Cache verified source in local bounded hot cache so peers can pull if needed.
            node.core
                .lock()
                .unwrap()
                .archive
                .insert_hot_cache(tx_cid, blob_index, utf8.as_bytes().to_vec());
            return Ok(utf8);
        }
    }

    Err(format!(
        "source blob ({}, idx={blob_index}) unavailable locally and from peers",
        hex::encode(&tx_cid[..8])
    ))
}

async fn fetch_all_manifest_blobs_utf8(
    node: &Arc<NodeInner>,
    tx_cid: Hash32,
    manifest: &[ContentBlobRef],
) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(manifest.len());
    for (idx, bref) in manifest.iter().enumerate() {
        let s = fetch_verified_blob_utf8(node, tx_cid, idx as u16, bref).await?;
        out.push(s);
    }
    Ok(out)
}

/// Build `ResolvedVerifyInputs` for replaying a committed (or rejected) compile transaction during
/// dispute review. Unlike fast-path pre-commit verification, this uses `require_healthy = false`
/// and `allow_root_fallback = true`, and does NOT require a `0x03` target root to still be
/// `TAINTED | REVOKED_UNSOUND` (after `0x03` commits, the root is already `HEALED`).
fn resolve_review_verify_inputs(
    node: &NodeInner,
    target_hdr: &TxHeader,
) -> Result<ResolvedVerifyInputs, String> {
    let core = node.core.lock().unwrap();

    let (patch_target_opt, root_stub_opt, root_dep_stubs) = if let TxPayloadHead::ProofPatch {
        target_tx_cid,
        ..
    } = &target_hdr.payload_head
    {
        let target_leaf = core
            .store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, target_tx_cid))
            .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
            .ok_or_else(|| "DepsUnavailable: 0x03 target StubLeaf missing".to_string())?;
        let root_stub = load_stub_lean_utf8(&core.store, target_tx_cid)
            .ok_or_else(|| "DepsUnavailable: 0x03 target root Stub.lean missing".to_string())?;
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
                "review 0x03 root dep",
            )?
        };
        (Some(*target_tx_cid), Some(root_stub), root_deps)
    } else {
        (None, None, Vec::new())
    };

    let dep_stubs = if let Some(deps_lock) = target_hdr.payload_head.deps_lock_opt() {
        collect_transitive_dep_stubs(&core.store, deps_lock, false, true)?
    } else {
        Vec::new()
    };

    let (goal_close_stmt, goal_close_deps) = if let TxPayloadHead::ProofSubmit {
        goal_close: Some(gc),
        ..
    } = &target_hdr.payload_head
    {
        let raw = core
            .store
            .get_goal_statement_raw(&gc.goal_id)
            .ok()
            .flatten()
            .ok_or_else(|| "DepsUnavailable: goal_close statement missing locally".to_string())?;
        let stmt = String::from_utf8(raw)
            .map_err(|_| "DepsUnavailable: goal_close statement invalid UTF-8".to_string())?;
        let goal_leaf = core
            .store
            .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, &gc.goal_id))
            .and_then(|raw_leaf| GoalLeaf::decode_canonical(&raw_leaf).ok())
            .ok_or_else(|| "DepsUnavailable: goal_close GoalLeaf missing locally".to_string())?;
        let g_deps = collect_transitive_dep_stubs(&core.store, &goal_leaf.deps_lock, false, true)?;
        (Some(stmt), g_deps)
    } else {
        (None, Vec::new())
    };

    let (parent_goal_stmt, parent_goal_deps) = if let TxPayloadHead::GoalDecompose {
        parent_goal_id,
        ..
    } = &target_hdr.payload_head
    {
        let raw = core
            .store
            .get_goal_statement_raw(parent_goal_id)
            .ok()
            .flatten()
            .ok_or_else(|| {
                "DepsUnavailable: 0x22 parent goal statement missing locally".to_string()
            })?;
        let stmt = String::from_utf8(raw)
            .map_err(|_| "DepsUnavailable: 0x22 parent goal statement invalid UTF-8".to_string())?;
        let parent_leaf = core
            .store
            .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, parent_goal_id))
            .and_then(|raw_leaf| GoalLeaf::decode_canonical(&raw_leaf).ok())
            .ok_or_else(|| {
                "DepsUnavailable: 0x22 parent GoalLeaf missing locally".to_string()
            })?;
        let g_deps =
            collect_transitive_dep_stubs(&core.store, &parent_leaf.deps_lock, false, true)?;
        (Some(stmt), g_deps)
    } else {
        (None, Vec::new())
    };

    let goal_dep_stubs = if !goal_close_deps.is_empty() {
        goal_close_deps
    } else {
        parent_goal_deps
    };

    Ok(ResolvedVerifyInputs {
        dep_stubs,
        goal_close_stmt,
        parent_goal_stmt,
        patch_target_opt,
        root_stub_opt,
        root_dep_stubs,
        goal_dep_stubs,
    })
}

async fn run_honest_verifier(
    node: &Arc<NodeInner>,
    verify_req: VerifyRequest,
) -> Result<lemmarium_verifier::VerifyResult, String> {
    let permit = node
        .verify_sem
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| "verifier semaphore closed".to_string())?;
    let verifier = node.verifier.clone();
    let res = tokio::task::spawn_blocking(move || verifier.verify(&verify_req))
        .await
        .map_err(|e| format!("review verifier join error: {e}"))?
        .map_err(|e| format!("review verifier infra error (Priority 0): {e}"))?;
    drop(permit);
    Ok(res)
}

fn outcomes_match_pass(actual: &CommitteeOutcome, recorded: &CommitteeOutcome) -> bool {
    actual.verdict_kind == CommitteeOutcome::VERDICT_PASS
        && recorded.verdict_kind == CommitteeOutcome::VERDICT_PASS
        && actual.verdict_hash == recorded.verdict_hash
        && actual.stub_cid == recorded.stub_cid
        && actual.goal_match == recorded.goal_match
        && actual.matched_decl == recorded.matched_decl
        && actual.used_dep_cids == recorded.used_dep_cids
        && actual.transitive_axioms == recorded.transitive_axioms
        && actual.exported_decls == recorded.exported_decls
}

async fn evaluate_reverify_pass(
    node: &Arc<NodeInner>,
    case_leaf: &CaseLeaf,
    target_rec: &TxExecutionRecord,
) -> Result<(u8, Vec<lemmarium_crypto::NodeId>), String> {
    let target_manifest = target_rec.tx_header.payload_head.content_manifest();
    if target_manifest.is_empty() {
        return Err("target compile tx has empty content_manifest".into());
    }
    let decoded_blobs =
        fetch_all_manifest_blobs_utf8(node, case_leaf.target_tx_cid, target_manifest).await?;
    let source_utf8 = decoded_blobs[0].clone();
    let subgoal_sources_utf8 = decoded_blobs[1..].to_vec();

    let params_ref = {
        let core = node.core.lock().unwrap();
        core.store.params_at(target_rec.tx_header.block_ref)
    };
    let resolved = resolve_review_verify_inputs(node, &target_rec.tx_header)?;

    let verify_req = VerifyRequest::from_tx(
        node.network,
        node.genesis_hash,
        target_rec.tx_header.clone(),
        source_utf8,
        node.node_id,
        &params_ref,
    )
    .with_context(resolved.dep_stubs, resolved.goal_close_stmt)
    .with_decompose_context(resolved.parent_goal_stmt, subgoal_sources_utf8)
    .with_patch_context_opt(resolved.patch_target_opt, resolved.root_stub_opt)
    .with_patch_root_deps(resolved.root_dep_stubs)
    .with_goal_deps(resolved.goal_dep_stubs);

    let vres = run_honest_verifier(node, verify_req).await?;
    if outcomes_match_pass(&vres.outcome, &target_rec.outcome_cert.outcome) {
        // Re-verification confirmed the exact recorded PASS outcome -> DISMISSED (verdict = 3).
        Ok((3, Vec::new()))
    } else {
        // Honest re-verification rejected or diverged from the committee's PASS -> UPHELD_COMMITTEE_LIE (verdict = 1).
        Ok((1, case_leaf.at_risk_nodes_sorted.clone()))
    }
}

async fn evaluate_false_reject(
    node: &Arc<NodeInner>,
    case_leaf: &CaseLeaf,
    filing_tx_cid: &Hash32,
    challenge_manifest: &[ContentBlobRef],
    target_rec: &TxExecutionRecord,
) -> Result<(u8, Vec<lemmarium_crypto::NodeId>), String> {
    let target_manifest = target_rec.tx_header.payload_head.content_manifest();
    if challenge_manifest.len() != target_manifest.len()
        || challenge_manifest
            .iter()
            .zip(target_manifest.iter())
            .any(|(c, t)| c.cid != t.cid || c.raw_bytes != t.raw_bytes || c.chunk_root != t.chunk_root)
    {
        // Evidence blobs do not match the originally rejected transaction's content_manifest -> DISMISSED (3).
        return Ok((3, Vec::new()));
    }

    let decoded_blobs =
        fetch_all_manifest_blobs_utf8(node, *filing_tx_cid, challenge_manifest).await?;
    let source_utf8 = decoded_blobs[0].clone();
    let subgoal_sources_utf8 = decoded_blobs[1..].to_vec();

    let params_ref = {
        let core = node.core.lock().unwrap();
        core.store.params_at(target_rec.tx_header.block_ref)
    };
    let resolved = resolve_review_verify_inputs(node, &target_rec.tx_header)?;

    let verify_req = VerifyRequest::from_tx(
        node.network,
        node.genesis_hash,
        target_rec.tx_header.clone(),
        source_utf8,
        node.node_id,
        &params_ref,
    )
    .with_context(resolved.dep_stubs, resolved.goal_close_stmt)
    .with_decompose_context(resolved.parent_goal_stmt, subgoal_sources_utf8)
    .with_patch_context_opt(resolved.patch_target_opt, resolved.root_stub_opt)
    .with_patch_root_deps(resolved.root_dep_stubs)
    .with_goal_deps(resolved.goal_dep_stubs);

    let vres = run_honest_verifier(node, verify_req).await?;
    if vres.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
        // Honest re-verification proved the rejected tx actually passes -> UPHELD_COMMITTEE_LIE (verdict = 1).
        Ok((1, case_leaf.at_risk_nodes_sorted.clone()))
    } else {
        Ok((3, Vec::new()))
    }
}

fn first_public_theorem_name(source: &str) -> String {
    for line in source.lines() {
        let t = line.trim();
        let rest = t.strip_prefix("public ").map(str::trim).unwrap_or(t);
        let after = rest
            .strip_prefix("theorem ")
            .or_else(|| rest.strip_prefix("lemma "));
        if let Some(after) = after
            && let Some(name) = after
                .split(|c: char| c.is_whitespace() || c == ':' || c == '(' || c == '{' || c == '[')
                .find(|s| !s.is_empty())
        {
            return name.to_string();
        }
    }
    "exploit_false".to_string()
}

async fn evaluate_exploit_witness(
    node: &Arc<NodeInner>,
    case_leaf: &CaseLeaf,
    filing_hdr: &TxHeader,
    filing_tx_cid: &Hash32,
    challenge_kind: u8,
    challenge_manifest: &[ContentBlobRef],
) -> Result<(u8, Vec<lemmarium_crypto::NodeId>), String> {
    if challenge_manifest.len() != 1 {
        return Ok((3, Vec::new()));
    }
    let witness_src =
        fetch_verified_blob_utf8(node, *filing_tx_cid, 0, &challenge_manifest[0]).await?;
    let target_decl = first_public_theorem_name(&witness_src);

    let (params_panel, chain_ctx, deps_lock, dep_stubs) = {
        let core = node.core.lock().unwrap();
        let params_panel = core.store.params_at(case_leaf.panel_height);
        let chain_ctx = core.store.active_chain_hash(case_leaf.panel_height);
        let mut deps_lock = BTreeMap::new();
        let dep_stubs = if challenge_kind == 4 {
            let Some(mod_name) = resolve_stub_module_name(&core.store, &case_leaf.target_tx_cid)
            else {
                return Err(format!(
                    "DepsUnavailable: missing module_name for target stub {}",
                    hex::encode(&case_leaf.target_tx_cid[..8])
                ));
            };
            deps_lock.insert(mod_name, case_leaf.target_tx_cid);
            collect_transitive_dep_stubs(&core.store, &deps_lock, false, true)?
        } else {
            Vec::new()
        };
        (params_panel, chain_ctx, deps_lock, dep_stubs)
    };

    let sender_hex = hex::encode(filing_hdr.sender);
    let synthetic_hdr = TxHeader {
        version: 1,
        network: node.network,
        chain_context_hash: chain_ctx,
        sender: filing_hdr.sender,
        sender_pubkey_opt: filing_hdr.sender_pubkey_opt.clone(),
        seq_num: filing_hdr.seq_num,
        block_ref: case_leaf.panel_height,
        payload_head: TxPayloadHead::ProofSubmit {
            module_name: format!("U_{}.ExploitWitness", &sender_hex[..16]),
            foundation: case_leaf.review_foundation.clone(),
            compute_units: params_panel.max_tx_cu.min(256).max(1),
            priority_tip_lemma: 0,
            deps_lock,
            tags: Vec::new(),
            goal_close: Some(GoalCloseSpec {
                goal_id: "dispute/exploit-false".into(),
                reopen_epoch: 0,
                target_decl,
                commit_salt_opt: None,
            }),
            content_manifest: challenge_manifest.to_vec(),
        },
        sig: AuthSig {
            alg_id: filing_hdr.sig.alg_id,
            sig_bytes: Vec::new(),
        },
    };

    let false_goal_stmt = "module\n@[expose] public def GoalStatement : Prop := False\n".to_string();
    let verify_req = VerifyRequest::from_tx(
        node.network,
        node.genesis_hash,
        synthetic_hdr,
        witness_src,
        node.node_id,
        &params_panel,
    )
    .with_context(dep_stubs, Some(false_goal_stmt));

    let vres = run_honest_verifier(node, verify_req).await?;
    let proved_false = vres.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS
        && vres.outcome.goal_match == CommitteeOutcome::GOAL_MATCH_PROVED;
    let dep_ok = challenge_kind == 3
        || vres.outcome.used_dep_cids.contains(&case_leaf.target_tx_cid);
    if proved_false && dep_ok {
        // Witness genuinely proved `False` -> UPHELD_KERNEL_OR_EXPORT_BUG (verdict = 2, empty offending_nodes).
        Ok((2, Vec::new()))
    } else {
        Ok((3, Vec::new()))
    }
}
