//! Archive storage-audit proof generation, emission, and verification (`0x76 ARCHIVE_AUDIT_PROOF`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use lemmarium_crypto::{NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{
    BlockHistoryView, compute_archive_audit_slice, required_sealed_sectors,
    verify_archive_audit_proof,
};
use lemmarium_protocol::merkle::CHUNK_SIZE_BYTES;
use lemmarium_protocol::state_leaves::{ArchiveSealLeaf, PREFIX_ARCHIVE_SEAL, key_hash32};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{ArchiveAuditProof, TAG_ARCHIVE_AUDIT_PROOF};

use crate::archive::ArchiveDaStore;
use crate::storage::SqliteChainStore;

use super::super::super::wire_server::{get_or_connect_peer, send_one_way_typed_timeout};
#[cfg(any(test, feature = "test-support"))]
use super::super::super::NodeCore;
use super::super::super::NodeInner;
use super::super::{AtomicFlagGuard, MAX_EMITTED_AUDIT_HEIGHTS};

pub(in crate::p2p::node) fn on_chain_sealed_sectors(
    store: &SqliteChainStore,
    node_id: &NodeId,
) -> u64 {
    store
        .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ARCHIVE_SEAL, node_id))
        .and_then(|raw| ArchiveSealLeaf::decode_canonical(&raw).ok())
        .map(|l| l.sealed_sectors)
        .unwrap_or(0)
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::p2p::node::archive_da) fn build_local_audit_proof(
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

pub(in crate::p2p::node) async fn maybe_emit_archive_audit_for_height(
    node: Arc<NodeInner>,
    audit_height: u64,
) {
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

pub(in crate::p2p::node::archive_da) fn verify_and_store_archive_audit(
    node: &NodeInner,
    proof: ArchiveAuditProof,
) -> bool {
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
