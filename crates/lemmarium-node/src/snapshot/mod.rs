//! Trusted Checkpoint State Snapshot Exporter & Verifying Importer (`SPEC-03 §4.1`).

pub mod fetch;

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{Hash32, sha256};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::snapshot::{
    ActiveCaseBlob, MAX_SNAPSHOT_CHUNK_BYTES, SNAPSHOT_VERSION_V1, SnapshotAnchorHeader,
    SnapshotAuxiliaryPayloads, SnapshotLookbackWindow, SnapshotStateTrees, StateSnapshotManifest,
    StateSnapshotPayload, split_snapshot_chunks, verify_snapshot_payload,
};
use lemmarium_protocol::state_leaves::{CaseLeaf, GoalLeaf, PREFIX_CASE, PREFIX_GOAL};
use lemmarium_protocol::state_view::StateTreeId;

use crate::archive::ArchiveDaStore;
use crate::storage::{SqliteChainStore, StorageError};

pub const DEFAULT_LOOKBACK_BLOCKS: u64 = 30; // covers [max(1, H_cp - 30) ..= H_cp] = 31 headers

/// Export a complete `SPEC-03 §4.1` checkpoint snapshot at the store's current tip `H_cp`.
///
/// Returns `(manifest, chunks)` where `chunks.len() == manifest.chunk_hashes.len()` and every
/// `chunks[i]` is bounded by `chunk_size_bytes` (`<= 1 MiB`) and matches `manifest.chunk_hashes[i]`.
pub fn export_checkpoint_snapshot(
    store: &SqliteChainStore,
    archive_store: Option<&ArchiveDaStore>,
    chunk_size_bytes: u32,
) -> Result<(StateSnapshotManifest, Vec<Vec<u8>>), StorageError> {
    let h_cp = store.latest_height();
    let chunk_size = chunk_size_bytes.clamp(1, MAX_SNAPSHOT_CHUNK_BYTES);
    let state_roots = store.current_roots();

    // 1. Anchor header (`H_cp == 0` Genesis vs `H_cp > 0` [BlockHeader, FinalityCert] + recoveries)
    let (block_header_hash, anchor_header) = if h_cp == 0 {
        let meta0 = store
            .block_meta(0)
            .ok_or_else(|| StorageError::Protocol("missing genesis meta".into()))?;
        (
            meta0.header_hash,
            SnapshotAnchorHeader::Genesis {
                genesis_hash: store.genesis_hash(),
                genesis_state_hash: meta0.header_hash,
            },
        )
    } else {
        let (hdr, fc) = store
            .get_header_and_cert(h_cp)?
            .ok_or_else(|| StorageError::Protocol("missing anchor header/cert".into()))?;
        let hh = hdr.header_hash();
        let recovery_bundle = store
            .get_recoveries_sorted()
            .into_iter()
            .filter(|r| r.halt_block < h_cp)
            .collect();
        (
            hh,
            SnapshotAnchorHeader::Block {
                header: hdr,
                finality_cert: fc,
                recovery_bundle,
            },
        )
    };

    // 2. All 4 state trees (strictly ascending deduplicated by `key_bytes`)
    let state_trees = SnapshotStateTrees {
        trees: [
            store.get_all_tree_leaves(StateTreeId::Roster)?,
            store.get_all_tree_leaves(StateTreeId::Stubs)?,
            store.get_all_tree_leaves(StateTreeId::Goals)?,
            store.get_all_tree_leaves(StateTreeId::Gas)?,
        ],
    };

    // 3. `certified_lookback_window`: strictly contiguous headers ending at `H_cp` + ONLY anchored
    //    roster heights covering `[H_cp - (tx_inclusion_window_blocks - 1) ..= H_cp]`, `H_cp - 1`,
    //    and every active `STATUS_IN_REVIEW` `0x24` case's `panel_height` (`P3D-19`, `R2B-04`, `R2D-08`)!
    let mut headers_sorted = Vec::new();
    let mut needed_roster_heights: BTreeSet<u64> = BTreeSet::new();
    let mut required_roster_heights: BTreeSet<u64> = BTreeSet::new();
    let params_cp = store.params_at(h_cp);
    let window_start = h_cp.saturating_sub(params_cp.tx_inclusion_window_blocks.saturating_sub(1));
    for rh in window_start..=h_cp {
        required_roster_heights.insert(rh);
    }
    if h_cp >= 1 {
        required_roster_heights.insert(h_cp - 1);
    }

    let mut active_filed_blocks: BTreeSet<u64> = BTreeSet::new();
    let mut min_in_review_panel_h: Option<u64> = None;
    for (k, raw) in &state_trees.trees[2] {
        if k.len() == 33
            && k[0] == PREFIX_CASE
            && let Ok(cv) = decode_strict_cbor(raw)
            && let Ok(case) = CaseLeaf::from_cbor(&cv)
        {
            if case.is_active() {
                active_filed_blocks.insert(case.filed_block);
            }
            if case.status == CaseLeaf::STATUS_IN_REVIEW {
                required_roster_heights.insert(case.panel_height);
                if case.panel_height == 0 {
                    needed_roster_heights.insert(0);
                } else {
                    min_in_review_panel_h = Some(
                        min_in_review_panel_h
                            .map_or(case.panel_height, |cur| cur.min(case.panel_height)),
                    );
                }
            }
        }
    }

    let lookback_span = DEFAULT_LOOKBACK_BLOCKS.max(params_cp.tx_inclusion_window_blocks);
    if h_cp > 0 {
        let mut from_h = h_cp
            .saturating_sub(lookback_span)
            .max(1)
            .min(window_start.max(1))
            .min(h_cp.saturating_sub(1).max(1));
        if let Some(panel_h) = min_in_review_panel_h
            && panel_h < from_h
        {
            from_h = panel_h;
        }
        // Walk backwards from `h_cp` down to `from_h`, stopping at any gap so `headers_sorted` is
        // guaranteed contiguous ending at `h_cp`.
        let mut h = h_cp;
        while let Some(pair) = store.get_header_and_cert(h)? {
            headers_sorted.push(pair);
            if h <= from_h {
                break;
            }
            h -= 1;
        }
        headers_sorted.reverse();

        needed_roster_heights.insert(h_cp);
        if window_start == 0 {
            needed_roster_heights.insert(0);
        }
        for (hdr, _) in &headers_sorted {
            needed_roster_heights.insert(hdr.block_height);
            if hdr.block_height == 1 {
                needed_roster_heights.insert(0);
            }
        }
        for &rh in &required_roster_heights {
            if rh >= 1
                && !headers_sorted
                    .iter()
                    .any(|(hdr, _)| hdr.block_height == rh)
            {
                return Err(StorageError::Protocol(format!(
                    "missing required lookback header at height {rh} for checkpoint {h_cp}"
                )));
            }
        }
    } else {
        needed_roster_heights.insert(0);
    }

    let mut rosters_sorted = Vec::new();
    for rh in needed_roster_heights {
        if rh == h_cp {
            rosters_sorted.push((rh, state_trees.trees[0].clone()));
        } else if let Some(leaves) = store.get_raw_tree0_snapshot(rh)? {
            rosters_sorted.push((rh, leaves));
        } else if required_roster_heights.contains(&rh) {
            return Err(StorageError::Protocol(format!(
                "missing required lookback roster snapshot at height {rh} for checkpoint {h_cp}"
            )));
        }
    }

    // 4. `active_auxiliary_payloads`: MUST cover EVERY `OPEN | REOPENED | PENDING_SUPERSEDE` goal
    // 4. Collect raw goal statement bytes for all open/reopened/pending-supersede goals in Tree 2 (`P3D-19`)
    let _ = archive_store;
    let mut open_goal_statements: Vec<(String, Vec<u8>)> = Vec::new();
    for (k, raw) in &state_trees.trees[2] {
        if k.len() <= 1 || k[0] != PREFIX_GOAL {
            continue;
        }
        let cv = decode_strict_cbor(raw).map_err(|e| StorageError::Protocol(e.to_string()))?;
        let gl = GoalLeaf::from_cbor(&cv).map_err(|e| StorageError::Protocol(e.to_string()))?;
        if !matches!(
            gl.status,
            GoalLeaf::STATUS_OPEN | GoalLeaf::STATUS_REOPENED | GoalLeaf::STATUS_PENDING_SUPERSEDE
        ) {
            continue;
        }
        let gid = String::from_utf8_lossy(&k[1..]).into_owned();
        let stmt_bytes = store
            .get_goal_statement_raw(&gid)?
            .filter(|raw_stmt| sha256(raw_stmt) == gl.statement_cid)
            .ok_or_else(|| {
                StorageError::Protocol(format!("missing statement bytes for open goal '{gid}'"))
            })?;
        open_goal_statements.push((gid, stmt_bytes));
    }
    open_goal_statements.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    open_goal_statements.dedup_by(|a, b| a.0 == b.0);

    // 5. Full `ArchivableList[H_cp]` metadata index with exact `included_height` (`SPEC-03 §4.1 rc17`:
    //    hot witnesses MUST receive exact heights so `S_required(H_cp + 1 .. H_cp + seal_grace_blocks)` matches!)
    let archivable_metadata_index = store.get_archivable_items_with_height_through(h_cp)?;

    // 5b. Populate `active_case_evidence` for all active `0x24` disputes whose `role == 5` challenge
    //     blobs are present in `archivable_metadata_index` at `case.filed_block` and readable from
    //     `archive_store` (`R2D-08`, strictly matching `verify_snapshot_payload`).
    let mut active_case_evidence: Vec<(Hash32, Vec<ActiveCaseBlob>)> = Vec::new();
    if !active_filed_blocks.is_empty()
        && let Some(arch) = archive_store
    {
        let mut by_tx: BTreeMap<Hash32, BTreeMap<u16, Vec<u8>>> = BTreeMap::new();
        for (inc_h, item) in &archivable_metadata_index {
            if item.content_role == 5
                && active_filed_blocks.contains(inc_h)
                && let Ok(Some(raw)) = arch.read_raw_blob_any_tier(&item.tx_cid, item.blob_index)
                && !raw.is_empty()
                && raw.len() == item.raw_bytes as usize
                && chunk_root(&raw).ok() == Some(item.chunk_root)
            {
                by_tx
                    .entry(item.tx_cid)
                    .or_default()
                    .insert(item.blob_index, raw);
            }
        }
        for (tx_cid, blobs_map) in by_tx {
            if !blobs_map.is_empty() && blobs_map.len() <= 33 {
                active_case_evidence.push((tx_cid, blobs_map.into_iter().collect()));
            }
        }
    }

    let payload = StateSnapshotPayload {
        anchor_header,
        state_trees,
        certified_lookback_window: SnapshotLookbackWindow {
            headers_sorted,
            rosters_sorted,
        },
        active_auxiliary_payloads: SnapshotAuxiliaryPayloads {
            open_goal_statements,
            active_case_evidence,
        },
        archivable_metadata_index,
    };

    let payload_cbor = payload.encode_canonical();
    let (chunks, chunk_hashes) = split_snapshot_chunks(&payload_cbor, chunk_size);
    let manifest = StateSnapshotManifest {
        version: SNAPSHOT_VERSION_V1,
        network: store.network(),
        genesis_hash: store.genesis_hash(),
        height: h_cp,
        block_header_hash,
        state_roots,
        chunk_size_bytes: chunk_size,
        total_payload_bytes: payload_cbor.len() as u64,
        chunk_hashes,
    };
    Ok((manifest, chunks))
}

/// Strictly verify and atomically import a checkpoint snapshot into `store` (`SPEC-03 §4.1`).
///
/// Rejects ANY 1-bit mismatch in the manifest, chunks, 4 JMT roots, lookback header chain,
/// `FinalityCert` Q(W) signatures, or roster roots BEFORE modifying SQLite!
pub fn import_checkpoint_snapshot(
    store: &mut SqliteChainStore,
    manifest: &StateSnapshotManifest,
    expected_manifest_sha256: &Hash32,
    chunks: &[Vec<u8>],
) -> Result<(), StorageError> {
    import_checkpoint_snapshot_with_archive(
        store,
        None,
        manifest,
        expected_manifest_sha256,
        chunks,
    )
}

/// Strictly verify and atomically import a checkpoint snapshot into `store`, also seeding any
/// verified `active_case_evidence` blobs into `archive_store` when provided (`R2D-08`).
///
/// Enforces monotonic height against `store.latest_height()` (`min_floor_height = 0`).
pub fn import_checkpoint_snapshot_with_archive(
    store: &mut SqliteChainStore,
    archive_store: Option<&mut ArchiveDaStore>,
    manifest: &StateSnapshotManifest,
    expected_manifest_sha256: &Hash32,
    chunks: &[Vec<u8>],
) -> Result<(), StorageError> {
    import_checkpoint_snapshot_with_floor(
        store,
        archive_store,
        manifest,
        expected_manifest_sha256,
        chunks,
        0,
    )
}

/// Strictly verify and atomically import a checkpoint snapshot into `store` with an explicit
/// monotonic floor `min_floor_height` (enforcing `manifest.height >= store.latest_height().max(min_floor_height)`),
/// preserving local full block/auxiliary state as an idempotent no-op at equal matching height,
/// rejecting conflicting hashes at equal height, and seeding any verified `active_case_evidence`
/// blobs into `archive_store` when provided (`SPEC-03 §4.1`, `R2D-08`).
pub fn import_checkpoint_snapshot_with_floor(
    store: &mut SqliteChainStore,
    archive_store: Option<&mut ArchiveDaStore>,
    manifest: &StateSnapshotManifest,
    expected_manifest_sha256: &Hash32,
    chunks: &[Vec<u8>],
    min_floor_height: u64,
) -> Result<(), StorageError> {
    let payload = verify_snapshot_payload(
        manifest,
        expected_manifest_sha256,
        store.network(),
        &store.genesis_hash(),
        &store.genesis_seed(),
        &store.genesis_roster_root(),
        chunks,
        store.base_params(),
        store.lips(),
    )
    .map_err(|e| StorageError::Protocol(format!("snapshot verification failed: {e}")))?;

    store.import_verified_snapshot_with_floor(manifest, &payload, min_floor_height)?;

    if let Some(arch) = archive_store {
        seed_verified_case_evidence(
            store,
            arch,
            &payload.active_auxiliary_payloads.active_case_evidence,
        );
    }
    Ok(())
}

/// Seed `ArchiveDaStore` ONLY for `active_case_evidence` entries matching a committed
/// `role == 5` `ArchivableItem` with verified `raw_bytes` and `chunk_root` (`R3B-02`).
fn seed_verified_case_evidence(
    store: &SqliteChainStore,
    arch: &mut ArchiveDaStore,
    active_case_evidence: &[(Hash32, Vec<ActiveCaseBlob>)],
) {
    for (ev_id, blobs) in active_case_evidence {
        for (bidx, raw) in blobs {
            if let Ok(Some(item)) = store.get_archivable_item_by_key(ev_id, *bidx)
                && item.content_role == 5
                && raw.len() == item.raw_bytes as usize
                && chunk_root(raw).ok() == Some(item.chunk_root)
            {
                if arch.is_archive() {
                    let _ = arch.store_verified_archivable_blob(&item, raw);
                } else {
                    arch.insert_hot_cache(*ev_id, *bidx, raw.clone());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
