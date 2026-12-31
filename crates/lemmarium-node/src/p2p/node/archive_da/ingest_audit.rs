//! `TopicId_tx` committee record ingestion, `0x70/0x72` record & source pull helpers,
//! DA receipt validation, and archive audit proof emission/verification.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use iroh::endpoint::Connection;
use lemmarium_crypto::{Hash32, NodeId, sha256, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::consensus::resolve_wallet_pubkey;
use lemmarium_protocol::executor::{
    BlockHistoryView, compute_archive_audit_slice, required_sealed_sectors, select_committee,
    verify_archive_audit_proof, verify_da_receipt, verify_tx_execution_record_for_pool,
};
use lemmarium_protocol::merkle::{CHUNK_SIZE_BYTES, chunk_root};
use lemmarium_protocol::state_leaves::{
    ArchiveSealLeaf, PREFIX_ARCHIVE_SEAL, PREFIX_WALLET, WalletLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchivableItem, ArchiveAuditProof, BlockBody, CommitteeOutcome, ContentBlobRef, DaReceipt,
    Network, SourceResponse, StreamStatus, TAG_ARCHIVE_AUDIT_PROOF, TAG_COMMITTEE_CONFIRM,
    TAG_COMMITTEE_REJECT, TAG_DA_RECEIPT, TAG_SOURCE_RESPONSE, TAG_TX_RECORD_RESPONSE,
    TAG_WANT_SOURCE, TAG_WANT_TX_RECORD, TxExecutionRecord, TxPayloadHead, TxRecordResponse,
    WantSource, WantTxRecord,
};

use crate::archive::{ArchiveDaStore, decode_wire_zstd, sign_da_receipt};
use crate::p2p::rpc_bridge::NodeEvent;
use crate::p2p::wire::{read_status_and_frame, write_typed_frame};
use crate::storage::SqliteChainStore;

use super::super::wire_server::{get_or_connect_peer, send_one_way_typed_timeout};
use super::super::{NodeCore, NodeInner};
use super::backfill_seal::maybe_seal_new_sectors_and_heartbeat;
use super::{
    AtomicFlagGuard, MAX_EMITTED_AUDIT_HEIGHTS, MAX_LOCAL_PROMOTED_RECEIPTS,
    MAX_PENDING_DA_RECEIPTS, MAX_PENDING_RECORDS, MAX_STUB_LEAN_RAW_BYTES, MAX_TX_MANIFEST_HASHES,
};

// ---------------------------------------------------------------------------
// Archive DA, `0x80/0x81` Gossip Ingestion, Audit, & Sector Sealing Helpers
// ---------------------------------------------------------------------------

pub(in crate::p2p::node) fn spawn_post_commit_archive_tasks(node: &Arc<NodeInner>, next_height: u64) {
    if !node.is_archive {
        return;
    }
    let node_a = node.clone();
    tokio::spawn(async move {
        maybe_seal_new_sectors_and_heartbeat(node_a.clone()).await;
        maybe_emit_archive_audit_for_height(node_a, next_height).await;
    });
}

pub(in crate::p2p::node) async fn handle_gossip_tx_bytes(node: Arc<NodeInner>, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let tag = bytes[0];
    if tag != TAG_COMMITTEE_CONFIRM && tag != TAG_COMMITTEE_REJECT {
        return;
    }
    let Ok(record) = TxExecutionRecord::decode_canonical(&bytes[1..]) else {
        return;
    };
    ingest_committee_record(node, record).await;
}

pub(in crate::p2p::node) async fn ingest_committee_record(node: Arc<NodeInner>, record: TxExecutionRecord) {
    let tx_cid = record.tx_header.tx_cid();
    let manifest_hash = record.tx_header.manifest_hash();
    let tx_block_ref = record.tx_header.block_ref;
    let is_pass = record.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS;
    let manifest = record.tx_header.payload_head.content_manifest().to_vec();

    // Cryptographic admission gate BEFORE mutating `pending_records` or promoting `0x77` staging!
    if is_pass
        && let Some(expected_stub_cid) = record.outcome_cert.outcome.stub_cid
    {
        let Some(ref z) = record.stub_lean_zstd else {
            node.metrics
                .invalid_tx_records_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Ok(raw) = decode_wire_zstd(z, MAX_STUB_LEAN_RAW_BYTES) else {
            node.metrics
                .invalid_tx_records_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        if sha256(&raw) != expected_stub_cid {
            node.metrics
                .invalid_tx_records_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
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

pub(in crate::p2p::node) async fn broadcast_da_receipt_to_witnesses(node: Arc<NodeInner>, rcpt: DaReceipt) {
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

pub(super) async fn archive_candidate_peers(node: &NodeInner) -> Vec<NodeId> {
    let mut candidate_peers: Vec<NodeId> = {
        let core = node.core.lock().unwrap();
        core.archive_peers.iter().copied().collect()
    };
    for p in node.peers.read().await.keys().copied() {
        if !candidate_peers.contains(&p) {
            candidate_peers.push(p);
        }
    }
    candidate_peers
}

/// Pull a single missing `ArchivableItem` blob via `0x72 WANT_SOURCE` from `peers` (pivoting cleanly
/// past `0x01 NOT_FOUND` and `blob_zstd = None` evicted hot nodes), verify `raw_bytes`, optional
/// `expected_cid`, and `chunk_root`, and persist into local `ArchiveDaStore` with `expire_after_height`
/// (`None` ONLY for committed `ArchivableList` items; `Some(block_ref + window)` for uncommitted `0x80`
/// gossip-converged items so unincluded orphans are GC'd by `compact_tail_at_height`, `R3D-04`).
pub(super) async fn fetch_and_store_archivable_blob(
    node: &Arc<NodeInner>,
    peers: &[NodeId],
    item: &ArchivableItem,
    expected_cid: Option<Hash32>,
    expire_after_height: Option<u64>,
) -> Result<bool, String> {
    for &p in peers {
        let Ok(conn) = get_or_connect_peer(node.clone(), p, None).await else {
            continue;
        };
        if let Ok(Ok(SourceResponse {
            blob_zstd: Some(z), ..
        })) = send_want_source(node, &conn, item.tx_cid, item.blob_index).await
            && let Ok(raw) = decode_wire_zstd(&z, item.raw_bytes as usize)
            && raw.len() == item.raw_bytes as usize
            && expected_cid.is_none_or(|cid| sha256(&raw) == cid)
            && chunk_root(&raw).ok() == Some(item.chunk_root)
        {
            node.core
                .lock()
                .unwrap()
                .archive
                .store_verified_archivable_blob_with_expiry(item, &raw, expire_after_height)
                .map_err(|e| e.to_string())?;
            return Ok(true);
        }
    }
    Ok(false)
}

pub(in crate::p2p::node) fn on_chain_sealed_sectors(store: &SqliteChainStore, node_id: &NodeId) -> u64 {
    store
        .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ARCHIVE_SEAL, node_id))
        .and_then(|raw| ArchiveSealLeaf::decode_canonical(&raw).ok())
        .map(|l| l.sealed_sectors)
        .unwrap_or(0)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn build_local_audit_proof(
    node: &NodeInner,
    core: &NodeCore,
    audit_height: u64,
) -> Result<Option<ArchiveAuditProof>, String> {
    let prev_h = audit_height.saturating_sub(1);
    let params_h = core.store.params_at(audit_height);
    let arch_len = core.store.archivable_list_len(prev_h);
    let req_sectors = required_sealed_sectors(&core.store, audit_height);
    let committed_sealed_sectors = on_chain_sealed_sectors(&core.store, &node.node_id);
    let Some(prev_meta) = core.store.block_meta(prev_h) else {
        return Err("missing prev block meta".into());
    };
    let ctx = core.store.active_chain_hash(audit_height);
    core.archive
        .build_audit_proof(
            audit_height,
            &prev_meta.next_block_seed,
            arch_len,
            req_sectors,
            committed_sealed_sectors,
            params_h.seal_sector_chunks,
            |idx| core.store.archivable_item_at(prev_h, idx),
            |gc| core.store.archivable_item_by_global_chunk(prev_h, gc),
            node.network,
            &ctx,
            node.node_id,
            &node.auth_keypair,
        )
        .map_err(|e| e.to_string())
}

pub(in crate::p2p::node) async fn maybe_emit_archive_audit_for_height(node: Arc<NodeInner>, audit_height: u64) {
    if !node.is_archive || audit_height == 0 {
        return;
    }
    // R2D-05: Single-flight CAS guard so heavy 1M-leaf Merkle audit builds never pile up and
    // run strictly OUTSIDE `node.core` via `tokio::task::spawn_blocking`!
    if node
        .archive_audit_in_flight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let _audit_guard = AtomicFlagGuard(&node.archive_audit_in_flight);

    let audit_job_opt = {
        let core = node.core.lock().unwrap();
        if core.emitted_audit_heights.contains(&audit_height) {
            return;
        }
        let latest_h = core.store.latest_height();
        if latest_h + 1 != audit_height {
            return;
        }
        let params_h = core.store.params_at(audit_height);
        if !audit_height.is_multiple_of(params_h.archive_audit_interval_blocks) {
            return;
        }
        let arch_len = core.store.archivable_list_len(audit_height - 1);
        if arch_len == 0 {
            return;
        }
        let empty_slashed = BTreeSet::new();
        let slice =
            compute_archive_audit_slice(&core.store, &core.store, audit_height, &empty_slashed);
        if !slice.contains(&node.node_id) {
            return;
        }
        let prev_h = audit_height.saturating_sub(1);
        let req_sectors = required_sealed_sectors(&core.store, audit_height);
        let committed_sealed_sectors = on_chain_sealed_sectors(&core.store, &node.node_id);
        let Some(prev_meta) = core.store.block_meta(prev_h) else {
            return;
        };
        let ctx = core.store.active_chain_hash(audit_height);
        core.archive
            .prepare_audit_proof_job(
                audit_height,
                &prev_meta.next_block_seed,
                arch_len,
                req_sectors,
                committed_sealed_sectors,
                params_h.seal_sector_chunks,
                |idx| core.store.archivable_item_at(prev_h, idx),
                |gc| core.store.archivable_item_by_global_chunk(prev_h, gc),
                node.network,
                &ctx,
                node.node_id,
            )
            .ok()
            .flatten()
    };

    let Some(audit_job) = audit_job_opt else {
        return;
    };

    let node_for_sign = node.clone();
    let proof_res = tokio::task::spawn_blocking(move || {
        ArchiveDaStore::execute_audit_proof_job(audit_job, &node_for_sign.auth_keypair)
    })
    .await;
    let Ok(Ok(proof)) = proof_res else {
        return;
    };

    let maybe_proof_and_targets = {
        let mut core = node.core.lock().unwrap();
        // P3D-14: Record `emitted_audit_heights` ONLY AFTER proof generation succeeds,
        // and only if the height is still current!
        if core.emitted_audit_heights.contains(&audit_height)
            || core.store.latest_height() + 1 != audit_height
        {
            None
        } else {
            while core.emitted_audit_heights.len() >= MAX_EMITTED_AUDIT_HEIGHTS {
                core.emitted_audit_heights.pop_first();
            }
            core.emitted_audit_heights.insert(audit_height);
            let targets = core.bft.cfg.witnesses.clone();
            core.pending_archive_audits
                .entry(audit_height)
                .or_default()
                .insert(node.node_id, proof.clone());
            Some((proof, targets))
        }
    };

    if let Some((proof, targets)) = maybe_proof_and_targets {
        node.metrics
            .archive_audits_sent
            .fetch_add(1, Ordering::Relaxed);
        for t in targets {
            if t == node.node_id {
                continue;
            }
            let node_c = node.clone();
            let pc = proof.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_ARCHIVE_AUDIT_PROOF,
                        &pc,
                        Duration::from_secs(5),
                    )
                    .await;
                }
            });
        }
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

pub(super) fn verify_and_store_archive_audit(node: &NodeInner, proof: ArchiveAuditProof) -> bool {
    let mut core = node.core.lock().unwrap();
    let latest_h = core.store.latest_height();
    let h_next = latest_h + 1;
    if proof.block_height == h_next {
        let empty_slashed = BTreeSet::new();
        let slice =
            compute_archive_audit_slice(&core.store, &core.store, h_next, &empty_slashed);
        if verify_archive_audit_proof(&core.store, &core.store, &proof, h_next, &slice).is_err() {
            return false;
        }
        node.metrics
            .archive_audits_verified
            .fetch_add(1, Ordering::Relaxed);
        core.pending_archive_audits
            .entry(proof.block_height)
            .or_default()
            .insert(proof.archive_node_id, proof);
        true
    } else if proof.block_height == h_next + 1 {
        // P3D-14: Authenticate slightly-ahead (`h_next + 1`) audit proofs against active Archive
        // roster & signature BEFORE buffering, cap to roster size, and never overwrite an
        // already-verified entry!
        if proof.chunk_bytes.is_empty() || proof.chunk_bytes.len() > CHUNK_SIZE_BYTES {
            return false;
        }
        let Some(roster) = core.store.roster_at(latest_h) else {
            return false;
        };
        let Some(arch_leaf) = roster.get(&proof.archive_node_id) else {
            return false;
        };
        if !arch_leaf.is_archive {
            return false;
        }
        let params_ahead = core.store.params_at(proof.block_height);
        if !proof
            .block_height
            .is_multiple_of(params_ahead.archive_audit_interval_blocks)
        {
            return false;
        }
        let ctx_ahead = core.store.active_chain_hash(proof.block_height);
        let digest = proof.sign_digest(node.network, &ctx_ahead);
        if verify_auth_sig(
            &arch_leaf.auth_pubkey,
            &digest,
            &proof.sig,
            &params_ahead.enabled_sig_algs,
        )
        .is_err()
        {
            return false;
        }
        let bucket = core
            .pending_archive_audits
            .entry(proof.block_height)
            .or_default();
        if bucket.contains_key(&proof.archive_node_id) {
            return true;
        }
        if bucket.len() >= roster.len() {
            return false;
        }
        bucket.insert(proof.archive_node_id, proof);
        true
    } else {
        false
    }
}

pub(super) enum FetchedTxRecord {
    InMem(Box<TxExecutionRecord>),
    RawCbor(Vec<u8>),
    Missing,
}

pub(super) struct FetchedTxRecordItem {
    pub(super) tx_cid: Hash32,
    pub(super) cert_hash_opt: Option<Hash32>,
    pub(super) record: FetchedTxRecord,
}

pub(super) fn snapshot_tx_records_for_0x70(
    node: &NodeInner,
    req: &WantTxRecord,
) -> Vec<FetchedTxRecordItem> {
    let core = node.core.lock().unwrap();
    let mut out = Vec::with_capacity(req.refs.len());
    for &(tx_cid, cert_hash_opt) in &req.refs {
        let record = if let Some(ch) = cert_hash_opt
            && let Some(rec) = core.records_by_cert.get(&(tx_cid, ch))
        {
            FetchedTxRecord::InMem(Box::new(rec.clone()))
        } else if let Some(rec) = core.pending_records.get(&tx_cid)
            && cert_hash_opt.is_none_or(|expected| rec.outcome_cert.cert_hash() == expected)
        {
            FetchedTxRecord::InMem(Box::new(rec.clone()))
        } else if let Ok(Some((stored_ch, raw_cbor))) = core.store.get_tx_record_raw_cbor(&tx_cid)
            && cert_hash_opt.is_none_or(|expected| stored_ch == expected)
        {
            FetchedTxRecord::RawCbor(raw_cbor)
        } else {
            FetchedTxRecord::Missing
        };
        out.push(FetchedTxRecordItem {
            tx_cid,
            cert_hash_opt,
            record,
        });
    }
    out
}

pub(super) fn push_cbor_major_len(out: &mut Vec<u8>, major: u8, n: u64) {
    let tag = major << 5;
    if n < 24 {
        out.push(tag | (n as u8));
    } else if n <= u8::MAX as u64 {
        out.push(tag | 24);
        out.push(n as u8);
    } else if n <= u16::MAX as u64 {
        out.push(tag | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= u32::MAX as u64 {
        out.push(tag | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(tag | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

/// Encode a canonical `0x71 TX_RECORD_RESPONSE` completely OUTSIDE `node.core`, splicing already-canonical
/// SQLite `record_cbor` slices directly without decoding/re-encoding (`R2D-05`).
pub(super) fn encode_tx_record_response_off_mutex(fetched: Vec<FetchedTxRecordItem>) -> Vec<u8> {
    let total_refs = fetched.len();
    let mut raw_records: Vec<Vec<u8>> = Vec::new();
    let mut missing: Vec<(Hash32, Option<Hash32>)> = Vec::new();
    let mut total_bytes = 0usize;
    let soft_budget = 7_500_000usize;
    let mut consumed = 0usize;

    for item in fetched {
        match item.record {
            FetchedTxRecord::InMem(rec) => {
                let raw = rec.encode_canonical();
                if consumed > 0 && total_bytes + raw.len() > soft_budget {
                    break;
                }
                total_bytes += raw.len();
                raw_records.push(raw);
                consumed += 1;
            }
            FetchedTxRecord::RawCbor(raw) => {
                if consumed > 0 && total_bytes + raw.len() > soft_budget {
                    break;
                }
                total_bytes += raw.len();
                raw_records.push(raw);
                consumed += 1;
            }
            FetchedTxRecord::Missing => {
                missing.push((item.tx_cid, item.cert_hash_opt));
                consumed += 1;
            }
        }
    }
    let has_more = consumed < total_refs;
    let missing_cbor = encode_cbor(&CborValue::Array(
        missing
            .iter()
            .map(|(cid, ch_opt)| {
                CborValue::Array(vec![
                    CborValue::hash32(cid),
                    CborValue::opt(*ch_opt, |h| CborValue::hash32(&h)),
                ])
            })
            .collect(),
    ));
    let consumed_cbor = encode_cbor(&CborValue::uint(consumed as u64));
    let has_more_cbor = encode_cbor(&CborValue::Bool(has_more));

    let mut out = Vec::with_capacity(
        total_bytes + missing_cbor.len() + consumed_cbor.len() + has_more_cbor.len() + 16,
    );
    push_cbor_major_len(&mut out, 4, 4);
    push_cbor_major_len(&mut out, 4, raw_records.len() as u64);
    for raw in raw_records {
        out.extend_from_slice(&raw);
    }
    out.extend_from_slice(&missing_cbor);
    out.extend_from_slice(&consumed_cbor);
    out.extend_from_slice(&has_more_cbor);
    out
}

pub(super) async fn send_want_tx_records(
    node: &NodeInner,
    conn: &Connection,
    req: &WantTxRecord,
) -> Result<Result<TxRecordResponse, StreamStatus>, String> {
    crate::p2p::direct_path::ensure_direct_path_before_send(conn)?;
    node.metrics
        .tx_record_pulls_0x70
        .fetch_add(1, Ordering::Relaxed);
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    write_typed_frame(&mut send, TAG_WANT_TX_RECORD, req)
        .await
        .map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    match read_status_and_frame(&mut recv, TAG_TX_RECORD_RESPONSE, Duration::from_secs(25))
        .await
        .map_err(|e| e.to_string())?
    {
        Ok((_, val)) => {
            let resp = TxRecordResponse::from_cbor(&val).map_err(|e| e.to_string())?;
            Ok(Ok(resp))
        }
        Err(st) => Ok(Err(st)),
    }
}

pub(super) async fn send_want_source(
    node: &NodeInner,
    conn: &Connection,
    tx_cid: Hash32,
    blob_index: u16,
) -> Result<Result<SourceResponse, StreamStatus>, String> {
    crate::p2p::direct_path::ensure_direct_path_before_send(conn)?;
    node.metrics
        .source_pulls_0x72
        .fetch_add(1, Ordering::Relaxed);
    let req = WantSource { tx_cid, blob_index };
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    write_typed_frame(&mut send, TAG_WANT_SOURCE, &req)
        .await
        .map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    match read_status_and_frame(&mut recv, TAG_SOURCE_RESPONSE, Duration::from_secs(10))
        .await
        .map_err(|e| e.to_string())?
    {
        Ok((_, val)) => {
            let resp = SourceResponse::from_cbor(&val).map_err(|e| e.to_string())?;
            Ok(Ok(resp))
        }
        Err(st) => Ok(Err(st)),
    }
}

pub(super) fn has_record_for_cert(core: &NodeCore, cid: &Hash32, cert_hash: &Hash32) -> bool {
    core.records_by_cert.contains_key(&(*cid, *cert_hash))
        || core
            .pending_records
            .get(cid)
            .is_some_and(|r| r.outcome_cert.cert_hash() == *cert_hash)
        || core
            .store
            .get_tx_record(cid)
            .ok()
            .flatten()
            .is_some_and(|r| r.outcome_cert.cert_hash() == *cert_hash)
}

pub(in crate::p2p::node) fn resolve_records_for_body(
    store: &SqliteChainStore,
    pending_records: &BTreeMap<Hash32, TxExecutionRecord>,
    records_by_cert: &BTreeMap<(Hash32, Hash32), TxExecutionRecord>,
    body: &BlockBody,
) -> BTreeMap<Hash32, TxExecutionRecord> {
    let mut map = BTreeMap::new();
    for &(cid, ch) in &body.executed_tx_refs {
        if let Some(rec) = records_by_cert.get(&(cid, ch)) {
            map.insert(cid, rec.clone());
        } else if let Some(rec) = pending_records.get(&cid)
            && rec.outcome_cert.cert_hash() == ch
        {
            map.insert(cid, rec.clone());
        } else if let Ok(Some(rec)) = store.get_tx_record(&cid)
            && rec.outcome_cert.cert_hash() == ch
        {
            map.insert(cid, rec);
        }
    }
    map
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
    let h_next = store.latest_height() + 1;
    if verify_tx_execution_record_for_pool(store, store, rec, h_next).is_ok() {
        return true;
    }
    verify_historical_tx_record_crypto(store, network, rec)
}

pub(super) fn verify_historical_tx_record_crypto(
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

/// Pull any `TxExecutionRecord`s referenced by `refs` (matching exact `(tx_cid, cert_hash)`!)
/// via paginated `0x70 WANT_TX_RECORD` / `0x71 TX_RECORD_RESPONSE` (`SPEC-03 §2.4`),
/// strictly filtering to requested `(cid, ch)` pairs and verifying every record cryptographically
/// BEFORE inserting into bounded mempool caches (`P3D-15` + `F-05`).
pub(in crate::p2p::node) async fn ensure_missing_tx_records(
    node: Arc<NodeInner>,
    refs: &[(Hash32, Hash32)],
    preferred_peers: Vec<NodeId>,
) {
    let mut remaining: Vec<(Hash32, Option<Hash32>)> = {
        let core = node.core.lock().unwrap();
        refs.iter()
            .filter(|(cid, ch)| !has_record_for_cert(&core, cid, ch))
            .map(|&(cid, ch)| (cid, Some(ch)))
            .collect()
    };
    if remaining.is_empty() {
        return;
    }
    let mut peers = preferred_peers;
    for p in node.peers.read().await.keys().copied() {
        if !peers.contains(&p) {
            peers.push(p);
        }
    }
    for &p in &peers {
        if remaining.is_empty() {
            break;
        }
        let Ok(conn) = get_or_connect_peer(node.clone(), p, None).await else {
            continue;
        };
        let mut cursor = 0usize;
        while cursor < remaining.len() {
            let end = (cursor + 64).min(remaining.len());
            let batch = remaining[cursor..end].to_vec();
            let requested_set: BTreeSet<(Hash32, Hash32)> = batch
                .iter()
                .filter_map(|&(cid, ch_opt)| ch_opt.map(|ch| (cid, ch)))
                .collect();
            let req = WantTxRecord { refs: batch };
            let Ok(Ok(resp)) = send_want_tx_records(&node, &conn, &req).await else {
                break;
            };
            if resp.consumed_count == 0 || (resp.consumed_count as usize) > req.refs.len() {
                break; // anti-zero-progress guard (`SPEC-03 §2.4`)
            }
            // Pre-filter to active requested `(cid, ch)` pairs and verify `stub_lean_zstd` hash
            // OUTSIDE the global `node.core` Mutex!
            let mut prechecked: Vec<(Hash32, Hash32, TxExecutionRecord)> = Vec::new();
            for rec in resp.records {
                let cid = rec.tx_header.tx_cid();
                let ch = rec.outcome_cert.cert_hash();
                if !requested_set.contains(&(cid, ch)) {
                    node.metrics
                        .invalid_tx_records_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS
                    && let Some(expected_stub_cid) = rec.outcome_cert.outcome.stub_cid
                {
                    let stub_ok = rec
                        .stub_lean_zstd
                        .as_deref()
                        .and_then(|z| decode_wire_zstd(z, MAX_STUB_LEAN_RAW_BYTES).ok())
                        .is_some_and(|raw| sha256(&raw) == expected_stub_cid);
                    if !stub_ok {
                        node.metrics
                            .invalid_tx_records_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
                prechecked.push((cid, ch, rec));
            }
            if !prechecked.is_empty() {
                let mut core = node.core.lock().unwrap();
                for (cid, ch, rec) in prechecked {
                    if has_record_for_cert(&core, &cid, &ch) {
                        continue;
                    }
                    if !verify_pulled_tx_record(&core.store, node.network, &rec) {
                        node.metrics
                            .invalid_tx_records_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let mh = rec.tx_header.manifest_hash();
                    insert_tx_manifest_hash(&mut core, cid, mh);
                    if core.records_by_cert.len() < MAX_PENDING_RECORDS * 2 {
                        core.records_by_cert.insert((cid, ch), rec.clone());
                    }
                    if !core.pending_records.contains_key(&cid)
                        && core.pending_records.len() < MAX_PENDING_RECORDS
                    {
                        core.pending_records.insert(cid, rec);
                    }
                }
            }
            cursor += resp.consumed_count as usize;
        }
        remaining.retain(|(cid, ch_opt)| {
            let core = node.core.lock().unwrap();
            let Some(ch) = ch_opt else {
                return false;
            };
            !has_record_for_cert(&core, cid, ch)
        });
    }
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
