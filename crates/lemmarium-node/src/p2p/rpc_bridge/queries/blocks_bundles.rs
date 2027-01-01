//! Historical source lookup (`lmr_getSource`), paginated block range queries (`lmr_getBlocks`),
//! rolling checkpoint bundle manifest/chunk serving, and JSON response size estimators (`R2C-08`).

use lemmarium_crypto::Hash32;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::state_leaves::PREFIX_GAS_SINGLETON;
use lemmarium_protocol::types::{Block, BlockBody, BlockHeader, FinalityCert, TxExecutionRecord};

use crate::archive::{ArchiveDaStore, SourceLookupPlan, decode_wire_zstd};
use crate::bundles::{BundleKind, BundleLookupError, BundleManifest};
use crate::p2p::node::NodeCore;
use crate::storage::StateLeafMutation;

use super::super::{
    BlockDetailMode, BlockPageItem, BlocksRangeSnapshot, LiveNodeHandle, SourceInfoOutcome,
};

impl LiveNodeHandle {
    pub fn source_info(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
    ) -> Result<SourceInfoOutcome, String> {
        // C1: Hold `node.core` ONLY to fetch the archivable index row and immutable read plan;
        // run Sloth-256 decryption, Zstd decode, `chunk_root`, and UTF-8 validation off-lock!
        let (item_opt, plan) = {
            let core = self.inner.core.lock().unwrap();
            let item_opt = core
                .store
                .get_archivable_item_by_key(tx_cid, blob_index)
                .map_err(|e| e.to_string())?;
            let known_in_index = item_opt.is_some();
            let plan = core
                .archive
                .prepare_source_lookup_plan(tx_cid, blob_index, known_in_index)
                .map_err(|e| e.to_string())?;
            (item_opt, plan)
        };

        match plan {
            SourceLookupPlan::Read(read_plan) => {
                let raw = ArchiveDaStore::execute_blob_read_plan(&read_plan)
                    .map_err(|e| e.to_string())?;
                let cap = item_opt
                    .as_ref()
                    .map(|i| i.raw_bytes as usize)
                    .unwrap_or(262_144);
                if raw.len() > cap {
                    return Err(format!(
                        "archived source blob {} B exceeds expected {} B cap",
                        raw.len(),
                        cap
                    ));
                }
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
            SourceLookupPlan::Evicted => {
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
            SourceLookupPlan::NotFound => Ok(SourceInfoOutcome::NotFound),
        }
    }

    /// Offload `lmr_getSource` SQLite lookup + off-lock Sloth-256 / Zstd / UTF-8 decoding onto a
    /// Tokio blocking thread (`C1`).
    pub async fn source_info_async(
        &self,
        tx_cid: Hash32,
        blob_index: u16,
    ) -> Result<SourceInfoOutcome, String> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.source_info(&tx_cid, blob_index))
            .await
            .map_err(|e| format!("source_info blocking task failed: {e}"))?
    }

    pub fn blocks_range(
        &self,
        from_height_opt: Option<u64>,
        count: usize,
        detail: BlockDetailMode,
    ) -> Result<BlocksRangeSnapshot, String> {
        if count == 0 {
            return Err("count must be >= 1".into());
        }
        let effective_count = match detail {
            BlockDetailMode::Headers => count.min(128),
            BlockDetailMode::Body | BlockDetailMode::Results | BlockDetailMode::Full => {
                count.min(64)
            }
        };
        let latest = self.inner.core.lock().unwrap().store.latest_height();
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
        let first_block_ceiling_bytes: usize = 16 * 1024 * 1024;
        let mut approx_bytes = 0usize;
        let mut blocks = Vec::new();
        let mut cur = start;

        // C1: Acquire `node.core` ONLY per height to extract stored block/record/delta rows,
        // releasing the lock BEFORE Zstd stub/goal decompression, hashing, and size estimation!
        while blocks.len() < effective_count && cur <= latest {
            let item = match detail {
                BlockDetailMode::Headers => {
                    let Some((header, finality_cert)) = self
                        .inner
                        .core
                        .lock()
                        .unwrap()
                        .store
                        .get_header_and_cert(cur)
                        .map_err(|e| e.to_string())?
                    else {
                        break;
                    };
                    let est = estimate_header_and_cert_json_bytes(&header, &finality_cert);
                    if !blocks.is_empty() && approx_bytes.saturating_add(est) > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_ceiling_bytes {
                        return Err("single block header exceeds 16 MiB response ceiling".into());
                    }
                    approx_bytes = approx_bytes.saturating_add(est);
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
                    }) = self
                        .inner
                        .core
                        .lock()
                        .unwrap()
                        .store
                        .get_block(cur)
                        .map_err(|e| e.to_string())?
                    else {
                        break;
                    };
                    let est = estimate_header_and_cert_json_bytes(&header, &finality_cert)
                        .saturating_add(estimate_body_json_bytes(&body));
                    if !blocks.is_empty() && approx_bytes.saturating_add(est) > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_ceiling_bytes {
                        return Err("single block exceeds 16 MiB response ceiling".into());
                    }
                    approx_bytes = approx_bytes.saturating_add(est);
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
                    let (header, finality_cert, records, deltas) = {
                        let core = self.inner.core.lock().unwrap();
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
                        (header, finality_cert, records, deltas)
                    };
                    let est: usize = estimate_header_and_cert_json_bytes(&header, &finality_cert)
                        .saturating_add(
                            records
                                .iter()
                                .map(estimate_tx_record_json_bytes)
                                .fold(0usize, usize::saturating_add),
                        )
                        .saturating_add(estimate_state_deltas_json_bytes(&deltas));
                    if !blocks.is_empty() && approx_bytes.saturating_add(est) > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_ceiling_bytes {
                        return Err("single block results exceeds 16 MiB response ceiling".into());
                    }
                    approx_bytes = approx_bytes.saturating_add(est);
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
                    let (header, body, finality_cert, records, deltas) = {
                        let core = self.inner.core.lock().unwrap();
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
                        (header, body, finality_cert, records, deltas)
                    };
                    let est: usize = estimate_header_and_cert_json_bytes(&header, &finality_cert)
                        .saturating_add(estimate_body_json_bytes(&body))
                        .saturating_add(
                            records
                                .iter()
                                .map(estimate_tx_record_json_bytes)
                                .fold(0usize, usize::saturating_add),
                        )
                        .saturating_add(estimate_state_deltas_json_bytes(&deltas));
                    if !blocks.is_empty() && approx_bytes.saturating_add(est) > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_ceiling_bytes {
                        return Err("single full block exceeds 16 MiB response ceiling".into());
                    }
                    approx_bytes = approx_bytes.saturating_add(est);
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

    /// Offload SQLite/decompression `blocks_range` work onto a Tokio blocking thread (`R2C-08`)
    /// so async RPC workers and `tokio::time::timeout` never stall under global `core` mutex load.
    pub async fn blocks_range_async(
        &self,
        from_height_opt: Option<u64>,
        count: usize,
        detail: BlockDetailMode,
    ) -> Result<BlocksRangeSnapshot, String> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.blocks_range(from_height_opt, count, detail))
            .await
            .map_err(|e| format!("blocks_range blocking task failed: {e}"))?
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

    /// Offload disk-backed rolling bundle chunk reads onto a Tokio blocking thread (`R2C-08`).
    pub async fn get_bundle_chunk_async(
        &self,
        kind: BundleKind,
        height: u64,
        index: usize,
    ) -> Result<Vec<u8>, BundleLookupError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.get_bundle_chunk(kind, height, index))
            .await
            .map_err(|e| {
                BundleLookupError::Io(format!("get_bundle_chunk blocking task failed: {e}"))
            })?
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
}

fn json_escaped_str_len(bytes: &[u8]) -> usize {
    let mut len = 2usize; // enclosing quotes
    for &b in bytes {
        len = len.saturating_add(match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
            0x00..=0x1f => 6,
            _ => 1,
        });
    }
    len
}

fn estimate_header_and_cert_json_bytes(header: &BlockHeader, fc: &FinalityCert) -> usize {
    header
        .encode_canonical()
        .len()
        .saturating_mul(2)
        .saturating_add(512)
        .saturating_add(
            fc.encode_canonical()
                .len()
                .saturating_mul(2)
                .saturating_add(fc.precommits.len().saturating_mul(64))
                .saturating_add(64),
        )
}

fn estimate_body_json_bytes(body: &BlockBody) -> usize {
    body.encode_canonical()
        .len()
        .saturating_mul(2)
        .saturating_add(256)
        .saturating_add(body.ledger_txs.len().saturating_mul(256))
        .saturating_add(body.filed_disputes.len().saturating_mul(256))
        .saturating_add(body.executed_tx_refs.len().saturating_mul(48))
        .saturating_add(body.resolved_disputes.len().saturating_mul(160))
        .saturating_add(body.double_sign_slashes.len().saturating_mul(256))
        .saturating_add(body.node_updates.len().saturating_mul(128))
        .saturating_add(body.dropped_nodes.len().saturating_mul(48))
}

/// Estimate JSON size of a `TxExecutionRecord` (`R2C-08`), accounting for `2×` hex expansion on
/// binary hashes/signatures AND actual Zstd-decompressed UTF-8 sizes of `stub_lean_zstd` and
/// `goal_statements_zstd` (mirroring `rpc::codec::tx_execution_record_to_json`).
pub(super) fn estimate_tx_record_json_bytes(rec: &TxExecutionRecord) -> usize {
    let header_and_cert = rec
        .tx_header
        .encode_canonical()
        .len()
        .saturating_mul(2)
        .saturating_add(rec.outcome_cert.encode_canonical().len().saturating_mul(2))
        .saturating_add(512)
        .saturating_add(rec.outcome_cert.attestations.len().saturating_mul(96));

    let stub_json = rec
        .stub_lean_zstd
        .as_deref()
        .and_then(|z| decode_wire_zstd(z, 65_536).ok())
        .map_or(4, |b| json_escaped_str_len(&b));

    let goals_json: usize = rec
        .goal_statements_zstd
        .iter()
        .filter_map(|z| decode_wire_zstd(z, 131_072).ok())
        .map(|b| json_escaped_str_len(&b).saturating_add(1))
        .fold(0usize, usize::saturating_add);

    header_and_cert
        .saturating_add(stub_json)
        .saturating_add(goals_json)
}

/// Estimate JSON size of 4-tree state leaf deltas (`R2C-08`), accounting for `2×` hex encoding
/// of binary keys and CBOR leaf values plus JSON object overhead.
pub(super) fn estimate_state_deltas_json_bytes(deltas: &[StateLeafMutation]) -> usize {
    let mut total = 160usize;
    for (_, k, v_opt) in deltas {
        let key_hex = k.len().saturating_mul(2);
        let val_hex = v_opt.as_ref().map_or(4, |v| v.len().saturating_mul(2));
        total = total
            .saturating_add(key_hex)
            .saturating_add(val_hex)
            .saturating_add(64);
        if k.as_slice() == [PREFIX_GAS_SINGLETON]
            && let Some(raw) = v_opt
        {
            total = total
                .saturating_add(raw.len().saturating_mul(2))
                .saturating_add(256);
        }
    }
    total
}
