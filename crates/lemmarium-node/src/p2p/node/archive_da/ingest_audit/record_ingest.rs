//! `TopicId_tx` committee record ingestion, cryptographic record verification,
//! DA receipt validation/broadcast, and `manifest_hash` lookup.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use lemmarium_crypto::{Hash32, NodeId, sha256, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, MAX_CBOR_DEPTH, decode_strict_cbor_with_limits};
use lemmarium_protocol::consensus::resolve_wallet_pubkey;
use lemmarium_protocol::executor::{
    BlockHistoryView, select_committee, verify_da_receipt, verify_tx_execution_record_for_pool,
};
use lemmarium_protocol::state_leaves::{PREFIX_WALLET, WalletLeaf, key_hash32};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchivableItem, CommitteeOutcome, ContentBlobRef, DaReceipt, Network, TAG_COMMITTEE_CONFIRM,
    TAG_COMMITTEE_REJECT, TAG_DA_RECEIPT, TxExecutionRecord, TxPayloadHead,
};

use crate::archive::{
    MAX_GOAL_STMT_RAW_BYTES, MAX_WIRE_ZSTD_BYTES, decode_wire_zstd, sign_da_receipt,
};
use crate::p2p::rpc_bridge::NodeEvent;
use crate::p2p::wire::max_wire_cbor_items;
use crate::storage::SqliteChainStore;

use super::super::super::wire_server::{get_or_connect_peer, send_one_way_typed_timeout};
use super::super::super::{NodeCore, NodeInner};
use super::super::{
    MAX_LOCAL_PROMOTED_RECEIPTS, MAX_PENDING_DA_RECEIPTS, MAX_PENDING_RECORDS,
    MAX_STUB_LEAN_RAW_BYTES, MAX_TX_MANIFEST_HASHES,
};
use super::record_sync::{archive_candidate_peers, fetch_and_store_archivable_blob};

pub(in crate::p2p::node) async fn handle_gossip_tx_bytes(node: Arc<NodeInner>, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let tag = bytes[0];
    if tag != TAG_COMMITTEE_CONFIRM && tag != TAG_COMMITTEE_REJECT {
        return;
    }
    let payload = &bytes[1..];
    let Ok(val) = decode_strict_cbor_with_limits(
        payload,
        MAX_CBOR_DEPTH,
        max_wire_cbor_items(payload.len()),
    ) else {
        return;
    };
    let Ok(record) = TxExecutionRecord::from_cbor(&val) else {
        return;
    };
    ingest_committee_record(node, record).await;
}

/// Cryptographically verify `TxExecutionRecord` auxiliary Zstd blobs (`stub_lean_zstd` and
/// `goal_statements_zstd`) strictly against `outcome.stub_cid` and `tx_header.payload_head`
/// `content_manifest` (`I7`). Pure CPU check safe to run pre-lock!
pub(in crate::p2p::node::archive_da) fn verify_tx_record_auxiliary_zstd(
    record: &TxExecutionRecord,
) -> bool {
    let is_pass = record.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS;

    if is_pass {
        if let Some(expected_stub_cid) = record.outcome_cert.outcome.stub_cid {
            let Some(ref z) = record.stub_lean_zstd else {
                return false;
            };
            let Ok(raw) = decode_wire_zstd(z, MAX_STUB_LEAN_RAW_BYTES) else {
                return false;
            };
            if sha256(&raw) != expected_stub_cid {
                return false;
            }
        } else if record.stub_lean_zstd.is_some() {
            return false;
        }
    } else if record.stub_lean_zstd.is_some() {
        return false;
    }

    if !is_pass {
        return record.goal_statements_zstd.is_empty();
    }

    match &record.tx_header.payload_head {
        TxPayloadHead::GoalCreate {
            content_manifest, ..
        } => {
            if content_manifest.len() != 1
                || content_manifest[0].role != 2
                || record.goal_statements_zstd.len() != 1
            {
                return false;
            }
            let bref = &content_manifest[0];
            let z = &record.goal_statements_zstd[0];
            if bref.raw_bytes == 0
                || (bref.raw_bytes as usize) > MAX_GOAL_STMT_RAW_BYTES
                || z.len() > MAX_WIRE_ZSTD_BYTES
            {
                return false;
            }
            let Ok(raw) = decode_wire_zstd(z, bref.raw_bytes as usize) else {
                return false;
            };
            raw.len() == bref.raw_bytes as usize && sha256(&raw) == bref.cid
        }
        TxPayloadHead::GoalDecompose {
            subgoals,
            content_manifest,
            ..
        } => {
            if content_manifest.len() != 1 + subgoals.len()
                || record.goal_statements_zstd.len() != subgoals.len()
            {
                return false;
            }
            let mut total_raw = 0usize;
            for (bref, z) in content_manifest[1..]
                .iter()
                .zip(record.goal_statements_zstd.iter())
            {
                if bref.role != 4
                    || bref.raw_bytes == 0
                    || (bref.raw_bytes as usize) > MAX_GOAL_STMT_RAW_BYTES
                    || z.len() > MAX_WIRE_ZSTD_BYTES
                {
                    return false;
                }
                let Ok(raw) = decode_wire_zstd(z, bref.raw_bytes as usize) else {
                    return false;
                };
                if raw.len() != bref.raw_bytes as usize || sha256(&raw) != bref.cid {
                    return false;
                }
                total_raw = total_raw.saturating_add(raw.len());
                if total_raw > 131_072 {
                    return false;
                }
            }
            true
        }
        _ => record.goal_statements_zstd.is_empty(),
    }
}

pub(in crate::p2p::node) async fn ingest_committee_record(
    node: Arc<NodeInner>,
    record: TxExecutionRecord,
) {
    let tx_cid = record.tx_header.tx_cid();
    let manifest_hash = record.tx_header.manifest_hash();
    let tx_block_ref = record.tx_header.block_ref;
    let is_pass = record.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS;
    let manifest = record.tx_header.payload_head.content_manifest().to_vec();

    // Cryptographic admission gate BEFORE mutating `pending_records` or promoting `0x77` staging (`I7`)!
    if !verify_tx_record_auxiliary_zstd(&record) {
        node.metrics
            .invalid_tx_records_rejected
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let cert_hash = record.outcome_cert.cert_hash();
    let promoted_rcpt = {
        let mut core = node.core.lock().unwrap();
        let h_next = core.store.latest_height() + 1;
        if core.records_by_cert.contains_key(&(tx_cid, cert_hash)) {
            return;
        }
        if verify_tx_execution_record_for_pool(&core.store, &core.store, &record, h_next).is_err() {
            node.metrics
                .invalid_tx_records_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        if core.records_by_cert.len() < MAX_PENDING_RECORDS * 2 {
            core.records_by_cert
                .insert((tx_cid, cert_hash), record.clone());
        }
        // First-seen-immutable (`SPEC-01 §3.2`) for proposer default selection:
        // alternate valid quorum subsets stay cached in `records_by_cert` for BFT verification,
        // without replacing our first-seen record in `pending_records`!
        if core.pending_records.contains_key(&tx_cid) {
            return;
        }
        if core.pending_records.len() >= MAX_PENDING_RECORDS {
            return;
        }
        insert_tx_manifest_hash(&mut core, tx_cid, manifest_hash);
        core.pending_records.insert(tx_cid, record);
        core.committee.mark_tx_sealed(tx_cid);
        let pre_status = if is_pass {
            "PRECONFIRMED"
        } else {
            "REJECTED_UNINCLUDED"
        };
        if let Some(tr) = core.rpc_tracked.get_mut(&tx_cid) {
            // P3C-06: Keep `in_flight_compile = true` until block inclusion / rejection / expiry
            // (`bft_driver.rs` / `tx_submit.rs`) so wallet concurrency window `W(w)` cannot be bypassed!
            tr.status = pre_status.to_string();
        }
        let _ = node.event_tx.send(NodeEvent::TxStatus {
            tx_cid,
            status: pre_status.to_string(),
            included_block: None,
            da_confirmed: false,
        });
        if is_pass {
            let ctx = core.store.active_chain_hash(h_next);
            let win = core.store.params_at(h_next).tx_inclusion_window_blocks;
            core.archive
                .set_chain_tip_params(h_next.saturating_sub(1), win);
            let res = core.archive.on_committee_confirm_arrived(
                tx_cid,
                node.network,
                &ctx,
                node.node_id,
                &node.auth_keypair,
                Instant::now(),
            );
            match res {
                Ok(Some(rcpt)) => {
                    node.metrics
                        .da_receipts_signed
                        .fetch_add(1, Ordering::Relaxed);
                    while core.local_promoted_receipts.len() >= MAX_LOCAL_PROMOTED_RECEIPTS {
                        core.local_promoted_receipts.pop_first();
                    }
                    core.local_promoted_receipts.insert(tx_cid, rcpt.clone());
                    Some(rcpt)
                }
                _ => None,
            }
        } else {
            core.archive.discard_staging(&tx_cid);
            None
        }
    };

    // Wake any `0x77` stream currently waiting in its 2s out-of-order window!
    node.confirm_notify.notify_waiters();

    if let Some(rcpt) = promoted_rcpt {
        let _ = verify_and_store_da_receipt(&node, rcpt.clone());
        broadcast_da_receipt_to_witnesses(node.clone(), rcpt).await;
        return;
    }

    // If this node is an Archive node, received a `PASS` `0x80` via Gossip, and does NOT yet hold
    // the blobs locally (e.g. wasn't a direct `0x77` target), automatically pull via `0x72` from
    // peers and emit `0x78` (`SPEC-01 §3.4` automatic replica convergence)!
    if node.is_archive && is_pass && !manifest.is_empty() {
        let (missing, expire_after_height): (Vec<(u16, ContentBlobRef)>, Option<u64>) = {
            let core = node.core.lock().unwrap();
            let missing = manifest
                .iter()
                .enumerate()
                .filter(|(idx, _)| !core.archive.has_archived_blob(&tx_cid, *idx as u16))
                .map(|(idx, r)| (idx as u16, r.clone()))
                .collect();
            // R3D-04: Uncommitted `0x80` gossip-converged blobs MUST carry `expire_after_height`
            // so `compact_tail_at_height` reclaims them if the tx is never included in a block!
            let win = core.store.params_at(tx_block_ref).tx_inclusion_window_blocks;
            (missing, Some(tx_block_ref.saturating_add(win)))
        };
        if !missing.is_empty() {
            let node_c = node.clone();
            tokio::spawn(async move {
                let candidate_peers = archive_candidate_peers(&node_c).await;
                let mut all_ok = true;
                for (blob_idx, blob_ref) in missing {
                    let item = ArchivableItem {
                        tx_cid,
                        blob_index: blob_idx,
                        content_role: blob_ref.role,
                        raw_bytes: blob_ref.raw_bytes,
                        chunk_root: blob_ref.chunk_root,
                    };
                    if !matches!(
                        fetch_and_store_archivable_blob(
                            &node_c,
                            &candidate_peers,
                            &item,
                            Some(blob_ref.cid),
                            expire_after_height,
                        )
                        .await,
                        Ok(true)
                    ) {
                        all_ok = false;
                        break;
                    }
                }
                if all_ok {
                    let rcpt = {
                        let core = node_c.core.lock().unwrap();
                        let h_next = core.store.latest_height() + 1;
                        let ctx = core.store.active_chain_hash(h_next);
                        sign_da_receipt(
                            tx_cid,
                            manifest_hash,
                            node_c.node_id,
                            &node_c.auth_keypair,
                            node_c.network,
                            &ctx,
                        )
                    };
                    node_c
                        .metrics
                        .da_receipts_signed
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = verify_and_store_da_receipt(&node_c, rcpt.clone());
                    broadcast_da_receipt_to_witnesses(node_c, rcpt).await;
                }
            });
        }
    }
}

pub(in crate::p2p::node) async fn broadcast_da_receipt_to_witnesses(
    node: Arc<NodeInner>,
    rcpt: DaReceipt,
) {
    let targets: Vec<NodeId> = {
        let core = node.core.lock().unwrap();
        core.bft.cfg.witnesses.clone()
    };
    for t in targets {
        if t == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let rc = rcpt.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                let _ =
                    send_one_way_typed_timeout(&conn, TAG_DA_RECEIPT, &rc, Duration::from_secs(3))
                        .await;
            }
        });
    }
}

pub(in crate::p2p::node) fn verify_and_store_da_receipt(node: &NodeInner, rcpt: DaReceipt) -> bool {
    let mut core = node.core.lock().unwrap();
    let h_next = core.store.latest_height() + 1;
    let all_archives: BTreeSet<NodeId> = if let Some(rec) = core.store.recovery_for_block(h_next) {
        rec.recovery_seeds
            .iter()
            .filter(|s| s.is_archive)
            .map(|s| s.node_id())
            .collect()
    } else {
        let Some(roster_prev) = core.store.roster_at(h_next - 1) else {
            return false;
        };
        roster_prev
            .iter()
            .filter(|(_, v)| v.is_archive)
            .map(|(&nid, _)| nid)
            .collect()
    };
    let Some(exp_mh) = lookup_manifest_hash(
        &core.store,
        &core.pending_records,
        &core.tx_manifest_hashes,
        &rcpt.tx_cid,
    ) else {
        return false;
    };
    if verify_da_receipt(&core.store, &core.store, &rcpt, h_next, &exp_mh, &all_archives).is_err() {
        return false;
    }
    if !core.pending_da_receipts.contains_key(&rcpt.tx_cid)
        && core.pending_da_receipts.len() >= MAX_PENDING_DA_RECEIPTS
    {
        return false;
    }
    node.metrics
        .da_receipts_received
        .fetch_add(1, Ordering::Relaxed);
    core.pending_da_receipts
        .entry(rcpt.tx_cid)
        .or_default()
        .insert(rcpt.archive_node_id, rcpt);
    true
}

/// Bounded insertion into `core.tx_manifest_hashes` (`P3D-13` / `P3D-15`).
pub(super) fn insert_tx_manifest_hash(core: &mut NodeCore, tx_cid: Hash32, mh: Hash32) {
    if core.tx_manifest_hashes.contains_key(&tx_cid) {
        return;
    }
    if core.tx_manifest_hashes.len() >= MAX_TX_MANIFEST_HASHES {
        let to_evict: Vec<Hash32> = core
            .tx_manifest_hashes
            .keys()
            .copied()
            .filter(|cid| !core.pending_records.contains_key(cid))
            .take(MAX_TX_MANIFEST_HASHES / 4)
            .collect();
        for cid in to_evict {
            core.tx_manifest_hashes.remove(&cid);
        }
        while core.tx_manifest_hashes.len() >= MAX_TX_MANIFEST_HASHES {
            core.tx_manifest_hashes.pop_first();
        }
    }
    core.tx_manifest_hashes.insert(tx_cid, mh);
}

/// Verify cryptographic validity of a `TxExecutionRecord` returned by `0x71 TX_RECORD_RESPONSE`
/// (`P3D-15` + `F-05`): checks full `verify_tx_execution_record_for_pool` at `h_next`, with a
/// strict historical fallback anchored at `roster_at(rec.tx_header.block_ref)` for `0x74` sync!
pub(super) fn verify_pulled_tx_record(
    store: &SqliteChainStore,
    network: Network,
    rec: &TxExecutionRecord,
) -> bool {
    if !verify_tx_record_auxiliary_zstd(rec) {
        return false;
    }
    let h_next = store.latest_height() + 1;
    if verify_tx_execution_record_for_pool(store, store, rec, h_next).is_ok() {
        return true;
    }
    verify_historical_tx_record_crypto(store, network, rec)
}

fn verify_historical_tx_record_crypto(
    store: &SqliteChainStore,
    network: Network,
    rec: &TxExecutionRecord,
) -> bool {
    let hdr = &rec.tx_header;
    let cert = &rec.outcome_cert;
    let outcome = &cert.outcome;
    if hdr.version != 1 || hdr.network != network || !hdr.payload_head.is_compile_tx() {
        return false;
    }
    let tx_cid = hdr.tx_cid();
    if outcome.tx_cid != tx_cid || outcome.block_ref != hdr.block_ref {
        return false;
    }
    if outcome.validate_invariants().is_err() {
        return false;
    }
    let Some(meta_ref) = store.block_meta(hdr.block_ref) else {
        return false;
    };
    let Some(roster_ref) = store.roster_at(hdr.block_ref) else {
        return false;
    };
    let params_ref = store.params_at(hdr.block_ref);
    let chain_ctx_ref = store.active_chain_hash(hdr.block_ref);
    if hdr.chain_context_hash != chain_ctx_ref
        || hdr.encode_canonical().len() > params_ref.max_tx_header_bytes
    {
        return false;
    }

    // Verify TxHeader wallet signature
    let wallet_leaf = store
        .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &hdr.sender))
        .and_then(|raw| WalletLeaf::decode_canonical(&raw).ok())
        .unwrap_or_default();
    let Ok(wallet_pk) = resolve_wallet_pubkey(
        &hdr.sender,
        wallet_leaf.auth_pubkey_opt.as_ref(),
        hdr.sender_pubkey_opt.as_ref(),
    ) else {
        return false;
    };
    if verify_auth_sig(&wallet_pk, &tx_cid, &hdr.sig, &params_ref.enabled_sig_algs).is_err() {
        return false;
    }

    let (foundation, cu_declared) = match &hdr.payload_head {
        TxPayloadHead::ProofSubmit {
            foundation,
            compute_units,
            ..
        }
        | TxPayloadHead::ProofPatch {
            foundation,
            compute_units,
            ..
        }
        | TxPayloadHead::GoalCreate {
            foundation,
            compute_units,
            ..
        }
        | TxPayloadHead::GoalDecompose {
            foundation,
            compute_units,
            ..
        } => (foundation.as_str(), *compute_units),
        _ => return false,
    };
    if cu_declared == 0 || cu_declared > params_ref.max_tx_cu {
        return false;
    }
    let expected_vh = outcome.calc_verdict_hash(network, &store.genesis_hash(), foundation);
    if outcome.verdict_hash != expected_vh {
        return false;
    }

    let Some((valid_pool, required_votes)) = select_committee(
        &roster_ref,
        &meta_ref.next_block_seed,
        hdr.block_ref,
        &hdr.sender,
        hdr.seq_num,
        foundation,
        cert.attempt,
        network,
        &params_ref,
    ) else {
        return false;
    };
    if cert.attestations.len() < required_votes {
        return false;
    }
    let outcome_hash = outcome.outcome_hash();
    let max_hb_raw = (cu_declared as u64).saturating_mul(params_ref.heartbeats_raw_per_cu);
    let mut prev_checker: Option<NodeId> = None;
    for att in &cert.attestations {
        if let Some(p) = prev_checker
            && p >= att.checker_node_id
        {
            return false;
        }
        prev_checker = Some(att.checker_node_id);
        if !valid_pool.contains(&att.checker_node_id) {
            return false;
        }
        if outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS && att.heartbeats_raw > max_hb_raw
        {
            return false;
        }
        let Some(checker_leaf) = roster_ref.get(&att.checker_node_id) else {
            return false;
        };
        let digest = att.reveal_digest(
            network,
            &chain_ctx_ref,
            &tx_cid,
            cert.attempt,
            &outcome_hash,
        );
        if verify_auth_sig(
            &checker_leaf.auth_pubkey,
            &digest,
            &att.sig,
            &params_ref.enabled_sig_algs,
        )
        .is_err()
        {
            return false;
        }
    }
    true
}

/// Persistent `manifest_hash` lookup across witness restarts:
/// checks in-memory `pending_records` -> disk SQLite `tx_records` -> volatile cache.
pub(in crate::p2p::node) fn lookup_manifest_hash(
    store: &SqliteChainStore,
    pending_records: &BTreeMap<Hash32, TxExecutionRecord>,
    tx_manifest_hashes: &BTreeMap<Hash32, Hash32>,
    tx_cid: &Hash32,
) -> Option<Hash32> {
    if let Some(rec) = pending_records.get(tx_cid) {
        return Some(rec.tx_header.manifest_hash());
    }
    if let Some(mh) = store.get_tx_manifest_hash(tx_cid) {
        return Some(mh);
    }
    tx_manifest_hashes.get(tx_cid).copied()
}
