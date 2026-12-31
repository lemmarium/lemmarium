//! `0x70 WANT_TX_RECORD` / `0x72 WANT_SOURCE` sync helpers, off-mutex `0x71` response
//! encoding, body record resolution, and post-commit archive task spawning.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use iroh::endpoint::Connection;
use lemmarium_crypto::{Hash32, NodeId, sha256};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::types::{
    ArchivableItem, BlockBody, CommitteeOutcome, SourceResponse, StreamStatus, TAG_SOURCE_RESPONSE,
    TAG_TX_RECORD_RESPONSE, TAG_WANT_SOURCE, TAG_WANT_TX_RECORD, TxExecutionRecord,
    TxRecordResponse, WantSource, WantTxRecord,
};

use crate::archive::decode_wire_zstd;
use crate::p2p::wire::{read_status_and_frame, write_typed_frame};
use crate::storage::SqliteChainStore;

use super::super::super::wire_server::get_or_connect_peer;
use super::super::super::{NodeCore, NodeInner};
use super::super::backfill_seal::maybe_seal_new_sectors_and_heartbeat;
use super::super::{MAX_PENDING_RECORDS, MAX_STUB_LEAN_RAW_BYTES};
use super::audit::maybe_emit_archive_audit_for_height;
use super::record_ingest::{insert_tx_manifest_hash, verify_pulled_tx_record};

pub(in crate::p2p::node) fn spawn_post_commit_archive_tasks(
    node: &Arc<NodeInner>,
    next_height: u64,
) {
    if !node.is_archive {
        return;
    }
    let node_a = node.clone();
    tokio::spawn(async move {
        maybe_seal_new_sectors_and_heartbeat(node_a.clone()).await;
        maybe_emit_archive_audit_for_height(node_a, next_height).await;
    });
}

pub(in crate::p2p::node::archive_da) async fn archive_candidate_peers(
    node: &NodeInner,
) -> Vec<NodeId> {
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
pub(in crate::p2p::node::archive_da) async fn fetch_and_store_archivable_blob(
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

pub(in crate::p2p::node::archive_da) enum FetchedTxRecord {
    InMem(Box<TxExecutionRecord>),
    RawCbor(Vec<u8>),
    Missing,
}

pub(in crate::p2p::node::archive_da) struct FetchedTxRecordItem {
    pub(in crate::p2p::node::archive_da) tx_cid: Hash32,
    pub(in crate::p2p::node::archive_da) cert_hash_opt: Option<Hash32>,
    pub(in crate::p2p::node::archive_da) record: FetchedTxRecord,
}

pub(in crate::p2p::node::archive_da) fn snapshot_tx_records_for_0x70(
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

fn push_cbor_major_len(out: &mut Vec<u8>, major: u8, n: u64) {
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
pub(in crate::p2p::node::archive_da) fn encode_tx_record_response_off_mutex(
    fetched: Vec<FetchedTxRecordItem>,
) -> Vec<u8> {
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

async fn send_want_tx_records(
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

pub(in crate::p2p::node::archive_da) async fn send_want_source(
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

fn has_record_for_cert(core: &NodeCore, cid: &Hash32, cert_hash: &Hash32) -> bool {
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
