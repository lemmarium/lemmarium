//! Trusted Checkpoint State Snapshot Exporter & Verifying Importer (`SPEC-03 §4.1`).

use std::collections::BTreeSet;

use lemmarium_crypto::Hash32;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::snapshot::{
    MAX_SNAPSHOT_CHUNK_BYTES, SNAPSHOT_VERSION_V1, SnapshotAnchorHeader, SnapshotAuxiliaryPayloads,
    SnapshotLookbackWindow, SnapshotStateTrees, StateSnapshotManifest, StateSnapshotPayload,
    split_snapshot_chunks, verify_snapshot_payload,
};
use lemmarium_protocol::state_leaves::{CaseLeaf, GoalLeaf, PREFIX_CASE, PREFIX_GOAL};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::cbor::decode_strict_cbor;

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
        (
            hh,
            SnapshotAnchorHeader::Block {
                header: hdr,
                finality_cert: fc,
                recovery_bundle: store.get_recoveries_sorted(),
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

    // 3. `certified_lookback_window`: contiguous `[max(1, H_cp - 30)..=H_cp]` headers + required rosters
    let mut headers_sorted = Vec::new();
    let mut needed_roster_heights: BTreeSet<u64> = BTreeSet::new();
    let params_cp = store.params_at(h_cp.max(1));
    let lookback_span = DEFAULT_LOOKBACK_BLOCKS.max(params_cp.tx_inclusion_window_blocks);

    if h_cp > 0 {
        let from_h = h_cp.saturating_sub(lookback_span).max(1);
        for h in from_h..=h_cp {
            if let Some(pair) = store.get_header_and_cert(h)? {
                headers_sorted.push(pair);
                needed_roster_heights.insert(h.saturating_sub(1));
                needed_roster_heights.insert(h);
            }
        }
    } else {
        needed_roster_heights.insert(0);
    }

    // Include any active `0x24` case `panel_height` in `rosters_sorted` (`SPEC-03 §4.1`)
    for (_, raw) in store.scan_prefix(StateTreeId::Goals, &[PREFIX_CASE]) {
        if let Ok(cv) = decode_strict_cbor(&raw)
            && let Ok(case) = CaseLeaf::from_cbor(&cv)
            && case.status == CaseLeaf::STATUS_IN_REVIEW
            && case.panel_height > 0
        {
            needed_roster_heights.insert(case.panel_height);
        }
    }

    let mut rosters_sorted = Vec::new();
    for rh in needed_roster_heights {
        if let Some(leaves) = store.get_raw_tree0_snapshot(rh)? {
            rosters_sorted.push((rh, leaves));
        }
    }

    // 4. `active_auxiliary_payloads`: open goal statements (prefer full-node `open_goal_statements` table,
    //    falling back to `ArchiveDaStore` if needed)
    let mut open_goal_statements = store.get_all_open_goal_statements_sorted()?;
    if open_goal_statements.is_empty()
        && let Some(arch) = archive_store
    {
        let archivable = store.get_archivable_items_through(h_cp)?;
        for (k, raw) in store.scan_prefix(StateTreeId::Goals, &[PREFIX_GOAL]) {
            if k.len() <= 1 {
                continue;
            }
            if let Ok(cv) = decode_strict_cbor(&raw)
                && let Ok(gl) = GoalLeaf::from_cbor(&cv)
                && matches!(
                    gl.status,
                    GoalLeaf::STATUS_OPEN | GoalLeaf::STATUS_REOPENED | GoalLeaf::STATUS_PENDING_SUPERSEDE
                )
            {
                let gid = String::from_utf8_lossy(&k[1..]).into_owned();
                for item in archivable
                    .iter()
                    .filter(|it| it.content_role == 2 || it.content_role == 4)
                {
                    if let Ok(Some(stmt_raw)) =
                        arch.read_raw_blob_any_tier(&item.tx_cid, item.blob_index)
                        && lemmarium_crypto::sha256(&stmt_raw) == gl.statement_cid
                    {
                        open_goal_statements.push((gid.clone(), stmt_raw));
                        break;
                    }
                }
            }
        }
        open_goal_statements.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        open_goal_statements.dedup_by(|a, b| a.0 == b.0);
    }

    // 5. Full `ArchivableList[H_cp]` metadata index with exact `included_height` (`SPEC-03 §4.1 rc17`:
    //    hot witnesses MUST receive exact heights so `S_required(H_cp + 1 .. H_cp + seal_grace_blocks)` matches!)
    let archivable_metadata_index = store.get_archivable_items_with_height_through(h_cp)?;

    let payload = StateSnapshotPayload {
        anchor_header,
        state_trees,
        certified_lookback_window: SnapshotLookbackWindow {
            headers_sorted,
            rosters_sorted,
        },
        active_auxiliary_payloads: SnapshotAuxiliaryPayloads {
            open_goal_statements,
            active_case_evidence: Vec::new(),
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
    let payload = verify_snapshot_payload(
        manifest,
        expected_manifest_sha256,
        store.network(),
        &store.genesis_hash(),
        &store.genesis_seed(),
        chunks,
        store.base_params(),
        store.lips(),
    )
    .map_err(|e| StorageError::Protocol(format!("snapshot verification failed: {e}")))?;

    store.import_verified_snapshot(manifest, &payload)
}
