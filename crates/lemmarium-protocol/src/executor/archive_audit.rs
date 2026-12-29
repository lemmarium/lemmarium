//! Phase 6a deterministic Archive audit slicing, sealed PoRep frontier (`S_required`),
//! `0x76 ARCHIVE_AUDIT_PROOF` verification, and `0x78 DA_RECEIPT` verification (`SPEC-01 §3.4 & §6.1`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use lemmarium_crypto::{Hash32, NodeId, verify_auth_sig};

use crate::cbor::CanonicalCbor;
use crate::merkle::{CHUNK_SIZE_BYTES, verify_chunk_merkle_proof};
use crate::seal::{
    MAX_SEALED_SECTORS, SEAL_NODES_PER_CHUNK, calc_sealed_audit_draw, drg_parents, seal_mask,
    sector_node_leaf_hash, sloth256_decode, super_sector_leaf_hash, verify_flat_merkle_proof,
    xor32,
};
use crate::state_leaves::{
    ArchiveSealLeaf, GasSingletonLeaf, PREFIX_ARCHIVE_SEAL, RosterNodeLeaf, key_gas_singleton,
    key_hash32,
};
use crate::state_view::{BlockError, StateTreeId, StateView};
use crate::types::{
    ArchiveAuditProof, DaReceipt, calc_archive_audit_draw, calc_archive_audit_item_index,
};

use super::BlockHistoryView;
use super::selection::resolve_effective_pre_roster;

pub(super) fn slice_archive_audit_roster(
    roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    slashed_phase2: &BTreeSet<NodeId>,
    audit_cursor: u32,
    max_archive_audits_per_block: usize,
) -> (Vec<NodeId>, u32) {
    let pre_archives: Vec<NodeId> = roster
        .iter()
        .filter(|(nid, v)| v.is_archive && !slashed_phase2.contains(*nid))
        .map(|(&nid, _)| nid)
        .collect();
    if pre_archives.is_empty() {
        return (Vec::new(), 0);
    }
    let start = (audit_cursor as usize) % pre_archives.len();
    let end = pre_archives
        .len()
        .min(start + max_archive_audits_per_block);
    let slice = pre_archives[start..end].to_vec();
    let next_cursor = ((start + slice.len()) % pre_archives.len()) as u32;
    (slice, next_cursor)
}

/// Deterministic Phase 6a `audit_slice` for `height` (`SPEC-01 §6.1`).
/// Returns empty on non-audit blocks (`height % archive_audit_interval_blocks != 0`).
pub fn compute_archive_audit_slice(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    height: u64,
    slashed_phase2: &BTreeSet<NodeId>,
) -> Vec<NodeId> {
    if height == 0 {
        return Vec::new();
    }
    let params_h = history.params_at(height);
    if !height.is_multiple_of(params_h.archive_audit_interval_blocks) {
        return Vec::new();
    }
    let Ok(roster_prev) = resolve_effective_pre_roster(base_view, history, height, &params_h) else {
        return Vec::new();
    };
    let gas_cursor = if history.recovery_for_block(height).is_some() {
        0
    } else {
        base_view
            .get_leaf(StateTreeId::Gas, &key_gas_singleton())
            .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
            .map(|g| g.audit_cursor)
            .unwrap_or(0)
    };
    slice_archive_audit_roster(
        &roster_prev,
        slashed_phase2,
        gas_cursor,
        params_h.max_archive_audits_per_block,
    )
    .0
}

/// Mandatory sealed Sector frontier `S_required(h)` at audit height `h` (`SPEC-01 §3.4 rc17`):
/// `0` while `h <= 1 + seal_grace_blocks`; else `floor(C_total(h - 1 - seal_grace_blocks) / seal_sector_chunks)`.
pub fn required_sealed_sectors(history: &dyn BlockHistoryView, height: u64) -> u64 {
    if height == 0 {
        return 0;
    }
    let params_h = history.params_at(height);
    let grace = params_h.seal_grace_blocks;
    if height <= 1u64.saturating_add(grace) {
        return 0;
    }
    let ref_h = height - 1 - grace;
    let total_chunks = history.archivable_total_chunks(ref_h);
    total_chunks / (params_h.seal_sector_chunks.max(1) as u64)
}

/// Verify a single `0x76 ARCHIVE_AUDIT_PROOF` against `ArchivableList[h - 1]`, `Roster[h - 1]`,
/// and (when `S_required(h) >= 1`) the per-node `0x07` DRG + Sloth-256 PoRep commitment (`SPEC-01 §3.4 rc17`).
pub fn verify_archive_audit_proof(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    proof: &ArchiveAuditProof,
    expected_height: u64,
    audit_slice: &[NodeId],
) -> Result<(), BlockError> {
    if proof.block_height != expected_height || expected_height == 0 {
        return Err(BlockError::ProtocolRule("0x76 block_height mismatch"));
    }
    if proof.chunk_bytes.is_empty() || proof.chunk_bytes.len() > CHUNK_SIZE_BYTES {
        return Err(BlockError::ProtocolRule(
            "0x76 chunk_bytes length out of bounds (1..=4096)",
        ));
    }
    if !audit_slice.contains(&proof.archive_node_id) {
        return Err(BlockError::ProtocolRule("0x76 archive_node_id not in audit_slice"));
    }
    let prev_meta = history
        .block_meta(expected_height - 1)
        .ok_or(BlockError::ProtocolRule("0x76 missing prev block_meta"))?;
    let params_h = history.params_at(expected_height);
    let roster_prev = resolve_effective_pre_roster(base_view, history, expected_height, &params_h)?;
    let arch_leaf = roster_prev
        .get(&proof.archive_node_id)
        .ok_or(BlockError::ProtocolRule("0x76 archive_node_id not in roster"))?;
    let arch_len = history.archivable_list_len(expected_height - 1);
    if arch_len == 0 {
        return Err(BlockError::ProtocolRule("0x76 empty ArchivableList[h-1]"));
    }

    let req_sectors = required_sealed_sectors(history, expected_height);
    let (item, expected_chunk_idx) = if req_sectors == 0 {
        // Mode 0: Tail Plaintext Audit (`seal_proof_opt` MUST be `None`)
        if proof.seal_proof_opt.is_some() {
            return Err(BlockError::ProtocolRule(
                "0x76 unexpected seal_proof_opt when S_required == 0",
            ));
        }
        let item_idx = calc_archive_audit_item_index(
            &prev_meta.next_block_seed,
            &proof.archive_node_id,
            arch_len,
        )
        .ok_or(BlockError::ProtocolRule("0x76 empty ArchivableList[h-1]"))?;
        let item = history
            .archivable_item_at(expected_height - 1, item_idx)
            .ok_or(BlockError::ProtocolRule("0x76 missing ArchivableList item"))?;
        let (_, expected_chunk_idx) = calc_archive_audit_draw(
            &prev_meta.next_block_seed,
            &proof.archive_node_id,
            arch_len,
            item.raw_bytes,
        )
        .ok_or(BlockError::ProtocolRule("0x76 invalid draw"))?;
        (item, expected_chunk_idx)
    } else {
        // Mode 1: Mandatory Zero-ZK DRG + Sloth-256 Sealed PoRep (`rc17`)
        let Some(ref sp) = proof.seal_proof_opt else {
            return Err(BlockError::ProtocolRule(
                "0x76 missing mandatory SealAuditProof while S_required >= 1",
            ));
        };
        let seal_leaf = base_view
            .get_leaf(
                StateTreeId::Roster,
                &key_hash32(PREFIX_ARCHIVE_SEAL, &proof.archive_node_id),
            )
            .and_then(|raw| ArchiveSealLeaf::decode_canonical(&raw).ok())
            .ok_or(BlockError::ProtocolRule(
                "0x76 archive missing 0x07 ArchiveSealLeaf commitment",
            ))?;
        if seal_leaf.sealed_sectors == 0 || seal_leaf.sealed_sectors > MAX_SEALED_SECTORS {
            return Err(BlockError::ProtocolRule(
                "0x76 archive sealed_sectors out of bounds (1..=2^24)",
            ));
        }
        if seal_leaf.sealed_sectors < req_sectors {
            return Err(BlockError::ProtocolRule(
                "0x76 archive sealed_sectors < S_required(h)",
            ));
        }
        let sealed_sectors_usize = usize::try_from(seal_leaf.sealed_sectors)
            .map_err(|_| BlockError::ProtocolRule("0x76 sealed_sectors exceeds usize"))?;
        let (exp_sector_id, exp_node_index) = calc_sealed_audit_draw(
            &prev_meta.next_block_seed,
            &proof.archive_node_id,
            req_sectors,
            params_h.seal_sector_chunks,
        )
        .ok_or(BlockError::ProtocolRule("0x76 invalid sealed draw"))?;
        if sp.sector_id != exp_sector_id || sp.node_index != exp_node_index {
            return Err(BlockError::ProtocolRule("0x76 seal draw sector/node mismatch"));
        }
        let sector_id_usize = usize::try_from(sp.sector_id)
            .map_err(|_| BlockError::ProtocolRule("0x76 sector_id exceeds usize"))?;
        let global_chunk = exp_sector_id
            .checked_mul(params_h.seal_sector_chunks as u64)
            .and_then(|v| v.checked_add((exp_node_index / SEAL_NODES_PER_CHUNK) as u64))
            .ok_or(BlockError::ProtocolRule("0x76 global_chunk overflow"))?;
        let (item, expected_chunk_idx) = history
            .archivable_item_by_global_chunk(expected_height - 1, global_chunk)
            .ok_or(BlockError::ProtocolRule(
                "0x76 missing ArchivableList item for global_chunk",
            ))?;

        // 1. Verify `sector_root` inside `0x07.replica_super_root`
        let super_leaf = super_sector_leaf_hash(sp.sector_id, &sp.sector_root);
        if !verify_flat_merkle_proof(
            &seal_leaf.replica_super_root,
            sealed_sectors_usize,
            sector_id_usize,
            &super_leaf,
            &sp.sector_super_proof,
        ) {
            return Err(BlockError::ProtocolRule(
                "0x76 sector_root super-root Merkle proof invalid",
            ));
        }

        // 2. Verify `X_k` and all DRG parents inside `sector_root`
        let sector_nodes_u64 = (params_h.seal_sector_chunks as u64)
            .checked_mul(SEAL_NODES_PER_CHUNK as u64)
            .ok_or(BlockError::ProtocolRule("0x76 sector_nodes overflow"))?;
        let sector_nodes = usize::try_from(sector_nodes_u64)
            .map_err(|_| BlockError::ProtocolRule("0x76 sector_nodes exceeds usize"))?;
        let node_index_usize = usize::try_from(sp.node_index)
            .map_err(|_| BlockError::ProtocolRule("0x76 node_index exceeds usize"))?;
        let node_leaf = sector_node_leaf_hash(sp.node_index, &sp.sealed_node);
        if !verify_flat_merkle_proof(
            &sp.sector_root,
            sector_nodes,
            node_index_usize,
            &node_leaf,
            &sp.sealed_node_proof,
        ) {
            return Err(BlockError::ProtocolRule(
                "0x76 sealed_node Merkle proof invalid",
            ));
        }
        let expected_parents = drg_parents(sp.sector_id, sp.node_index);
        if sp.parent_nodes.len() != expected_parents.len() {
            return Err(BlockError::ProtocolRule("0x76 parent_nodes count mismatch"));
        }
        let mut parent_vals = Vec::with_capacity(expected_parents.len());
        for (&p_idx, (p_val, p_proof)) in expected_parents.iter().zip(sp.parent_nodes.iter()) {
            let p_idx_usize = usize::try_from(p_idx)
                .map_err(|_| BlockError::ProtocolRule("0x76 parent index exceeds usize"))?;
            let p_leaf = sector_node_leaf_hash(p_idx, p_val);
            if !verify_flat_merkle_proof(
                &sp.sector_root,
                sector_nodes,
                p_idx_usize,
                &p_leaf,
                p_proof,
            ) {
                return Err(BlockError::ProtocolRule(
                    "0x76 DRG parent Merkle proof invalid",
                ));
            }
            parent_vals.push(*p_val);
        }

        // 3. Fast `~3 µs` Sloth-256 decode check against right-zero-padded `chunk_bytes` slice!
        let mut padded_chunk = [0u8; CHUNK_SIZE_BYTES];
        padded_chunk[..proof.chunk_bytes.len()].copy_from_slice(&proof.chunk_bytes);
        let sub_off = ((sp.node_index % SEAL_NODES_PER_CHUNK) as usize) * 32;
        let raw_k: Hash32 = padded_chunk[sub_off..sub_off + 32].try_into().unwrap();
        let mask_k = seal_mask(&proof.archive_node_id, sp.sector_id, sp.node_index, &parent_vals);
        let expected_pre = xor32(&raw_k, &mask_k);
        let decoded_pre = sloth256_decode(&sp.sealed_node, params_h.seal_sloth_rounds);
        if decoded_pre != expected_pre {
            return Err(BlockError::ProtocolRule(
                "0x76 Sloth-256 DRG sealing relation invalid (fake seal or stolen replica!)",
            ));
        }

        (item, expected_chunk_idx)
    };

    if proof.target_tx_cid != item.tx_cid
        || proof.blob_index != item.blob_index
        || proof.content_role != item.content_role
        || proof.chunk_index != expected_chunk_idx
    {
        return Err(BlockError::ProtocolRule("0x76 draw target mismatch"));
    }
    if !verify_chunk_merkle_proof(
        &item.chunk_root,
        item.raw_bytes,
        proof.chunk_index,
        &proof.chunk_bytes,
        &proof.merkle_proof,
    ) {
        return Err(BlockError::ProtocolRule("0x76 chunk Merkle proof invalid"));
    }
    let ctx = history.active_chain_hash(expected_height);
    let digest = proof.sign_digest(history.network(), &ctx);
    verify_auth_sig(
        &arch_leaf.auth_pubkey,
        &digest,
        &proof.sig,
        &params_h.enabled_sig_algs,
    )
    .map_err(|_| BlockError::ProtocolRule("0x76 signature invalid"))?;
    Ok(())
}

/// Verify a single `0x78 DA_RECEIPT` signature against effective pre-roster at `height` and mandatory `expected_manifest_hash`.
pub fn verify_da_receipt(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    receipt: &DaReceipt,
    height: u64,
    expected_manifest_hash: &Hash32,
    valid_archives: &BTreeSet<NodeId>,
) -> Result<(), BlockError> {
    if height == 0 {
        return Err(BlockError::ProtocolRule("0x78 height == 0"));
    }
    if !valid_archives.contains(&receipt.archive_node_id) {
        return Err(BlockError::ProtocolRule(
            "0x78 signer not in valid_archives",
        ));
    }
    if &receipt.manifest_hash != expected_manifest_hash {
        return Err(BlockError::ProtocolRule("0x78 manifest_hash mismatch"));
    }
    let params_h = history.params_at(height);
    let roster_prev = resolve_effective_pre_roster(base_view, history, height, &params_h)?;
    let arch_leaf = roster_prev
        .get(&receipt.archive_node_id)
        .ok_or(BlockError::ProtocolRule("0x78 signer missing from roster"))?;
    let ctx = history.active_chain_hash(height);
    let digest = receipt.sign_digest(history.network(), &ctx);
    verify_auth_sig(
        &arch_leaf.auth_pubkey,
        &digest,
        &receipt.sig,
        &params_h.enabled_sig_algs,
    )
    .map_err(|_| BlockError::ProtocolRule("0x78 signature invalid"))?;
    Ok(())
}
