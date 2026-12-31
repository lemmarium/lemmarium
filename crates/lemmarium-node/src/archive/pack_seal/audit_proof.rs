//! Dual-mode `0x76 ARCHIVE_AUDIT_PROOF` off-mutex job snapshotting and Merkle/PoRep proof generation
//! (`SPEC-01 §3.4 rc17`).

use lemmarium_crypto::{AuthKeypair, AuthSig, Hash32, NodeId};
use lemmarium_protocol::merkle::chunk_merkle_proof;
use lemmarium_protocol::seal::{
    SEAL_NODES_PER_CHUNK, calc_sealed_audit_draw, compute_replica_super_root_and_proof,
    drg_parents, flat_merkle_root, flat_merkle_root_and_proof, sector_node_leaf_hash,
};
use lemmarium_protocol::types::{
    ArchivableItem, ArchiveAuditProof, Network, SealAuditProof, calc_archive_audit_draw,
    calc_archive_audit_item_index,
};

use super::read_plan::read_full_sealed_sector_nodes_from_source;
use super::super::{ArchiveDaStore, ArchiveError};
use super::{PendingAuditMode, PendingAuditProofJob};

impl ArchiveDaStore {
    /// Snapshot immutable metadata for building a `0x76 ARCHIVE_AUDIT_PROOF` strictly OUTSIDE
    /// `node.core` (`tokio::task::spawn_blocking`, `R2D-05`), performing ZERO 32 MiB sector reads,
    /// ZERO 1M-leaf Merkle rebuilds, and ZERO Sloth-256 decryption under lock!
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_audit_proof_job<FItem, FChunk>(
        &self,
        audit_height: u64,
        prev_block_seed: &Hash32,
        archivable_len: u64,
        required_sectors: u64,
        committed_sealed_sectors: u64,
        seal_sector_chunks: u32,
        lookup_item: FItem,
        lookup_global_chunk: FChunk,
        network: Network,
        chain_context_hash: &Hash32,
        my_node_id: NodeId,
    ) -> Result<Option<PendingAuditProofJob>, ArchiveError>
    where
        FItem: FnOnce(u64) -> Option<ArchivableItem>,
        FChunk: FnOnce(u64) -> Option<(ArchivableItem, u32)>,
    {
        if !self.is_archive || archivable_len == 0 {
            return Ok(None);
        }

        let (item, chunk_idx, mode) = if required_sectors == 0 {
            // Mode 0: Tail Plaintext Audit
            let Some(item_idx) =
                calc_archive_audit_item_index(prev_block_seed, &my_node_id, archivable_len)
            else {
                return Ok(None);
            };
            let Some(item) = lookup_item(item_idx) else {
                return Ok(None);
            };
            let Some((_, chunk_idx)) =
                calc_archive_audit_draw(prev_block_seed, &my_node_id, archivable_len, item.raw_bytes)
            else {
                return Ok(None);
            };
            (item, chunk_idx, PendingAuditMode::Mode0Tail)
        } else {
            // Mode 1: Mandatory DRG + Sloth-256 Sealed PoRep
            if committed_sealed_sectors < required_sectors
                || self.sealed_sector_count() < committed_sealed_sectors
            {
                return Err(ArchiveError::InsufficientSealedSectors);
            }
            let Some((sector_id, node_index)) = calc_sealed_audit_draw(
                prev_block_seed,
                &my_node_id,
                required_sectors,
                seal_sector_chunks,
            ) else {
                return Ok(None);
            };
            let global_chunk = sector_id * (seal_sector_chunks as u64)
                + (node_index / SEAL_NODES_PER_CHUNK) as u64;
            let Some((item, local_chunk_idx)) = lookup_global_chunk(global_chunk) else {
                return Ok(None);
            };

            let sector_roots = self.load_sector_roots_prefix(Some(committed_sealed_sectors))?;
            if (sector_roots.len() as u64) != committed_sealed_sectors {
                return Err(ArchiveError::InsufficientSealedSectors);
            }
            let meta = self
                .lookup_sealed_sector(sector_id)?
                .ok_or(ArchiveError::InsufficientSealedSectors)?;
            if meta.sector_chunks != seal_sector_chunks || meta.node_id != my_node_id {
                return Err(ArchiveError::IntegrityMismatch(
                    "sealed sector metadata mismatch",
                ));
            }
            let sector_source = Box::new(self.make_sealed_sector_read_source(&meta)?);
            (
                item,
                local_chunk_idx,
                PendingAuditMode::Mode1Sealed {
                    sector_id,
                    node_index,
                    sector_roots,
                    sector_source,
                },
            )
        };

        let Some(blob_plan) =
            self.prepare_archived_blob_read_plan(&item.tx_cid, item.blob_index, false)?
        else {
            return Err(ArchiveError::MissingBlob);
        };

        Ok(Some(PendingAuditProofJob {
            audit_height,
            network,
            chain_context_hash: *chain_context_hash,
            my_node_id,
            item,
            chunk_idx,
            blob_plan,
            mode,
        }))
    }

    /// Execute disk reads, 1M-leaf Merkle rebuild, Sloth-256 decode, chunk Merkle proof, and
    /// signature generation for a `PendingAuditProofJob` strictly OUTSIDE `node.core` (`R2D-05`)!
    pub fn execute_audit_proof_job(
        job: PendingAuditProofJob,
        my_keypair: &AuthKeypair,
    ) -> Result<ArchiveAuditProof, ArchiveError> {
        let seal_proof_opt = match job.mode {
            PendingAuditMode::Mode0Tail => None,
            PendingAuditMode::Mode1Sealed {
                sector_id,
                node_index,
                sector_roots,
                sector_source,
            } => {
                let (_, sector_super_proof) =
                    compute_replica_super_root_and_proof(&sector_roots, sector_id)
                        .ok_or(ArchiveError::InsufficientSealedSectors)?;
                let sealed_nodes = read_full_sealed_sector_nodes_from_source(&sector_source)?;
                let leaves: Vec<Hash32> = sealed_nodes
                    .iter()
                    .enumerate()
                    .map(|(k, n)| sector_node_leaf_hash(k as u32, n))
                    .collect();
                let disk_root = flat_merkle_root(&leaves);
                if disk_root != sector_source.sector_root {
                    return Err(ArchiveError::IntegrityMismatch(
                        "sealed sector root mismatch (disk bit-rot detected!)",
                    ));
                }
                let (_, sealed_node_proof) =
                    flat_merkle_root_and_proof(&leaves, node_index as usize)
                        .ok_or(ArchiveError::IntegrityMismatch("sealed_node_proof failed"))?;
                let p_indices = drg_parents(sector_id, node_index);
                let mut parent_nodes = Vec::with_capacity(p_indices.len());
                for p_idx in p_indices {
                    let (_, p_proof) = flat_merkle_root_and_proof(&leaves, p_idx as usize)
                        .ok_or(ArchiveError::IntegrityMismatch("parent_node_proof failed"))?;
                    parent_nodes.push((sealed_nodes[p_idx as usize], p_proof));
                }
                Some(SealAuditProof {
                    sector_id,
                    sector_root: sector_source.sector_root,
                    sector_super_proof,
                    node_index,
                    sealed_node: sealed_nodes[node_index as usize],
                    sealed_node_proof,
                    parent_nodes,
                })
            }
        };

        let raw = Self::execute_blob_read_plan(&job.blob_plan)?;
        let (chunk_bytes, merkle_proof) = chunk_merkle_proof(&raw, job.chunk_idx)
            .map_err(|_| ArchiveError::IntegrityMismatch("chunk_merkle_proof failed"))?;
        let mut proof = ArchiveAuditProof {
            block_height: job.audit_height,
            archive_node_id: job.my_node_id,
            target_tx_cid: job.item.tx_cid,
            blob_index: job.item.blob_index,
            content_role: job.item.content_role,
            chunk_index: job.chunk_idx,
            chunk_bytes,
            merkle_proof,
            seal_proof_opt,
            sig: AuthSig {
                alg_id: my_keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let digest = proof.sign_digest(job.network, &job.chain_context_hash);
        proof.sig = my_keypair
            .sign_deterministic(&digest)
            .expect("sign audit proof");
        Ok(proof)
    }

    /// Deterministically build a signed `0x76 ARCHIVE_AUDIT_PROOF` for `audit_height` (`SPEC-01 §3.4 rc17`):
    /// - Mode 0 (`required_sectors == 0`): Tail Plaintext Audit (`seal_proof_opt = None`).
    /// - Mode 1 (`required_sectors >= 1`): Mandatory Zero-ZK DRG + Sloth-256 Sealed PoRep (`SealAuditProof`),
    ///   bound to `committed_sealed_sectors` (the archive's on-chain `0x07` `sealed_sectors`).
    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::too_many_arguments)]
    pub fn build_audit_proof<FItem, FChunk>(
        &self,
        audit_height: u64,
        prev_block_seed: &Hash32,
        archivable_len: u64,
        required_sectors: u64,
        committed_sealed_sectors: u64,
        seal_sector_chunks: u32,
        lookup_item: FItem,
        lookup_global_chunk: FChunk,
        network: Network,
        chain_context_hash: &Hash32,
        my_node_id: NodeId,
        my_keypair: &AuthKeypair,
    ) -> Result<Option<ArchiveAuditProof>, ArchiveError>
    where
        FItem: FnOnce(u64) -> Option<ArchivableItem>,
        FChunk: FnOnce(u64) -> Option<(ArchivableItem, u32)>,
    {
        let Some(job) = self.prepare_audit_proof_job(
            audit_height,
            prev_block_seed,
            archivable_len,
            required_sectors,
            committed_sealed_sectors,
            seal_sector_chunks,
            lookup_item,
            lookup_global_chunk,
            network,
            chain_context_hash,
            my_node_id,
        )?
        else {
            return Ok(None);
        };
        Self::execute_audit_proof_job(job, my_keypair).map(Some)
    }
}
