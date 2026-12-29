//! Trusted Checkpoint State Snapshot Schema & Zero-Trust Verification (`SPEC-03 §4.1`).
//!
//! Pure `#![no_std] + alloc`, deterministic Canonical CBOR encoding & cryptographic validation:
//! - Verifies `SHA256(CanonicalCBOR(StateSnapshotManifest)) == expected_manifest_sha256`
//! - Verifies exact chunk count, chunk boundaries (`1..=1_048_576`), and per-chunk `SHA256`
//! - Recomputes all 4 256-bit Binary JMT roots from `state_trees`
//! - Verifies contiguous `certified_lookback_window` (`BlockHeader` chain, `FinalityCert` Q(W)
//!   signatures against `rosters_sorted`, and `roster_merkle_root` per height)
//! - Verifies `active_auxiliary_payloads` `open_goal_statements` hashes against `0x21` leaves

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lemmarium_crypto::{Hash32, NodeId, sha256, verify_auth_sig};

use crate::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor};
use crate::consensus::production_bft_quorum;
use crate::executor::{LipRegistry, select_witnesses};
use crate::merkle::JmtTree;
use crate::params::ProtocolParams;
use crate::state_leaves::{
    GoalLeaf, LipStateLeaf, PREFIX_GOAL, PREFIX_LIP_STATE, PREFIX_ROSTER_NODE, RosterNodeLeaf,
};
use crate::types::{
    ArchivableItem, BlockHeader, FinalityCert, Network, RecoveryTuple, Vote,
};

pub const SNAPSHOT_VERSION_V1: u8 = 1;
pub const MAX_SNAPSHOT_CHUNK_BYTES: u32 = 1_048_576;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    ManifestHashMismatch,
    InvalidChunkCount { expected: usize, actual: usize },
    InvalidChunkSize { index: usize, expected: usize, actual: usize },
    ChunkHashMismatch(usize),
    Cbor(CborError),
    AnchorMismatch(&'static str),
    StateRootMismatch { tree_idx: usize },
    LookbackWindowInvalid(&'static str),
    FinalityCertInvalid { height: u64 },
    RosterRootMismatch { height: u64 },
    AuxiliaryHashMismatch(&'static str),
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for SnapshotError {}

impl From<CborError> for SnapshotError {
    fn from(e: CborError) -> Self {
        Self::Cbor(e)
    }
}

/// `StateSnapshotManifest` (`SPEC-03 §4.1`, 9-element Canonical CBOR array).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateSnapshotManifest {
    pub version: u8,
    pub network: Network,
    pub genesis_hash: Hash32,
    pub height: u64,
    pub block_header_hash: Hash32,
    pub state_roots: [Hash32; 4],
    pub chunk_size_bytes: u32,
    pub total_payload_bytes: u64,
    pub chunk_hashes: Vec<Hash32>,
}

impl StateSnapshotManifest {
    pub fn manifest_sha256(&self) -> Hash32 {
        sha256(&self.encode_canonical())
    }
}

impl CanonicalCbor for StateSnapshotManifest {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.version as u64),
            CborValue::uint(self.network as u8 as u64),
            CborValue::hash32(&self.genesis_hash),
            CborValue::uint(self.height),
            CborValue::hash32(&self.block_header_hash),
            CborValue::Array(self.state_roots.iter().map(CborValue::hash32).collect()),
            CborValue::uint(self.chunk_size_bytes as u64),
            CborValue::uint(self.total_payload_bytes),
            CborValue::Array(self.chunk_hashes.iter().map(CborValue::hash32).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(9)?;
        let version = a[0].as_u8()?;
        if version != SNAPSHOT_VERSION_V1 {
            return Err(CborError::InvalidVariant(version as u64));
        }
        let network = Network::try_from(a[1].as_u8()?)?;
        let roots_arr = a[5].as_array_exact(4)?;
        let state_roots = [
            roots_arr[0].as_hash32()?,
            roots_arr[1].as_hash32()?,
            roots_arr[2].as_hash32()?,
            roots_arr[3].as_hash32()?,
        ];
        let chunk_size_bytes = a[6].as_u32()?;
        if chunk_size_bytes == 0 || chunk_size_bytes > MAX_SNAPSHOT_CHUNK_BYTES {
            return Err(CborError::ConstraintViolation(
                "chunk_size_bytes must be 1..=1_048_576",
            ));
        }
        let total_payload_bytes = a[7].as_u64()?;
        if total_payload_bytes == 0 {
            return Err(CborError::ConstraintViolation(
                "total_payload_bytes must be >= 1",
            ));
        }
        let mut chunk_hashes = Vec::new();
        for ch in a[8].as_array()? {
            chunk_hashes.push(ch.as_hash32()?);
        }
        let expected_chunks = total_payload_bytes.div_ceil(chunk_size_bytes as u64) as usize;
        if chunk_hashes.len() != expected_chunks {
            return Err(CborError::ConstraintViolation(
                "chunk_hashes len != ceil(total_payload_bytes / chunk_size_bytes)",
            ));
        }
        Ok(Self {
            version,
            network,
            genesis_hash: a[2].as_hash32()?,
            height: a[3].as_u64()?,
            block_header_hash: a[4].as_hash32()?,
            state_roots,
            chunk_size_bytes,
            total_payload_bytes,
            chunk_hashes,
        })
    }
}

/// Canonical `(key_bytes, val_cbor)` leaf entry for JMT snapshots.
pub type RawKvLeaf = (Vec<u8>, Vec<u8>);

/// Indexed auxiliary evidence blob `(blob_index, raw_bytes)`.
pub type ActiveCaseBlob = (u16, Vec<u8>);

/// Anchor header for `StateSnapshotPayload` (`[0, genesis_hash, genesis_state_hash]` or
/// `[1, [BlockHeader, FinalityCert], recovery_bundle]`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SnapshotAnchorHeader {
    Genesis {
        genesis_hash: Hash32,
        genesis_state_hash: Hash32,
    },
    Block {
        header: BlockHeader,
        finality_cert: FinalityCert,
        recovery_bundle: Vec<RecoveryTuple>,
    },
}

impl CanonicalCbor for SnapshotAnchorHeader {
    fn to_cbor(&self) -> CborValue {
        match self {
            Self::Genesis {
                genesis_hash,
                genesis_state_hash,
            } => CborValue::Array(vec![
                CborValue::uint(0),
                CborValue::hash32(genesis_hash),
                CborValue::hash32(genesis_state_hash),
            ]),
            Self::Block {
                header,
                finality_cert,
                recovery_bundle,
            } => CborValue::Array(vec![
                CborValue::uint(1),
                CborValue::Array(vec![header.to_cbor(), finality_cert.to_cbor()]),
                CborValue::Array(
                    recovery_bundle
                        .iter()
                        .map(CanonicalCbor::to_cbor)
                        .collect(),
                ),
            ]),
        }
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(3)?;
        match a[0].as_u8()? {
            0 => Ok(Self::Genesis {
                genesis_hash: a[1].as_hash32()?,
                genesis_state_hash: a[2].as_hash32()?,
            }),
            1 => {
                let pair = a[1].as_array_exact(2)?;
                let mut recovery_bundle = Vec::new();
                for r in a[2].as_array()? {
                    recovery_bundle.push(RecoveryTuple::from_cbor(r)?);
                }
                Ok(Self::Block {
                    header: BlockHeader::from_cbor(&pair[0])?,
                    finality_cert: FinalityCert::from_cbor(&pair[1])?,
                    recovery_bundle,
                })
            }
            other => Err(CborError::InvalidVariant(other as u64)),
        }
    }
}

/// Strictly ascending deduplicated `(key_bytes, val_cbor)` leaves for all 4 JMT trees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotStateTrees {
    pub trees: [Vec<RawKvLeaf>; 4],
}

pub(crate) fn encode_kv_list(entries: &[RawKvLeaf]) -> CborValue {
    CborValue::Array(
        entries
            .iter()
            .map(|(k, v)| CborValue::Array(vec![CborValue::bytes(k.clone()), CborValue::bytes(v.clone())]))
            .collect(),
    )
}

pub(crate) fn decode_kv_list_strict(v: &CborValue) -> Result<Vec<RawKvLeaf>, CborError> {
    let arr = v.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let pair = item.as_array_exact(2)?;
        let k = pair[0].as_bytes()?.to_vec();
        let val = pair[1].as_bytes()?.to_vec();
        if let Some((prev_k, _)) = out.last()
            && prev_k >= &k
        {
            return Err(CborError::ConstraintViolation(
                "tree leaves not strictly ascending by key_bytes",
            ));
        }
        out.push((k, val));
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ChunkAssemblyError {
    InvalidChunkCount { expected: usize, actual: usize },
    InvalidChunkSize { index: usize, expected: usize, actual: usize },
    ChunkHashMismatch(usize),
}

pub(crate) fn verify_and_assemble_chunks(
    chunk_size_bytes: u32,
    total_payload_bytes: u64,
    chunk_hashes: &[Hash32],
    chunks: &[Vec<u8>],
) -> Result<Vec<u8>, ChunkAssemblyError> {
    if chunks.len() != chunk_hashes.len() {
        return Err(ChunkAssemblyError::InvalidChunkCount {
            expected: chunk_hashes.len(),
            actual: chunks.len(),
        });
    }
    let total_len =
        usize::try_from(total_payload_bytes).map_err(|_| ChunkAssemblyError::InvalidChunkSize {
            index: 0,
            expected: usize::MAX,
            actual: 0,
        })?;
    let chunk_size = chunk_size_bytes as usize;
    let actual_total: usize = chunks
        .iter()
        .map(Vec::len)
        .fold(0usize, usize::saturating_add);
    let mut assembled = Vec::with_capacity(total_len.min(actual_total));
    let last_idx = chunks.len().saturating_sub(1);
    for (idx, ch) in chunks.iter().enumerate() {
        let expected_len = if idx < last_idx {
            chunk_size
        } else {
            total_len
                .checked_sub(idx.saturating_mul(chunk_size))
                .ok_or(ChunkAssemblyError::InvalidChunkSize {
                    index: idx,
                    expected: 0,
                    actual: ch.len(),
                })?
        };
        if ch.len() != expected_len {
            return Err(ChunkAssemblyError::InvalidChunkSize {
                index: idx,
                expected: expected_len,
                actual: ch.len(),
            });
        }
        if sha256(ch) != chunk_hashes[idx] {
            return Err(ChunkAssemblyError::ChunkHashMismatch(idx));
        }
        assembled.extend_from_slice(ch);
    }
    Ok(assembled)
}

fn map_chunk_err(e: ChunkAssemblyError) -> SnapshotError {
    match e {
        ChunkAssemblyError::InvalidChunkCount { expected, actual } => {
            SnapshotError::InvalidChunkCount { expected, actual }
        }
        ChunkAssemblyError::InvalidChunkSize {
            index,
            expected,
            actual,
        } => SnapshotError::InvalidChunkSize {
            index,
            expected,
            actual,
        },
        ChunkAssemblyError::ChunkHashMismatch(idx) => SnapshotError::ChunkHashMismatch(idx),
    }
}

impl CanonicalCbor for SnapshotStateTrees {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(self.trees.iter().map(|t| encode_kv_list(t)).collect())
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        Ok(Self {
            trees: [
                decode_kv_list_strict(&a[0])?,
                decode_kv_list_strict(&a[1])?,
                decode_kv_list_strict(&a[2])?,
                decode_kv_list_strict(&a[3])?,
            ],
        })
    }
}

/// `certified_lookback_window = [headers_sorted, rosters_sorted]` (`SPEC-03 §4.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotLookbackWindow {
    pub headers_sorted: Vec<(BlockHeader, FinalityCert)>,
    /// `(height, full_tree0_leaves_sorted)` so `JmtTree(leaves).root() == BlockHeader[h].roster_merkle_root`.
    pub rosters_sorted: Vec<(u64, Vec<RawKvLeaf>)>,
}

impl CanonicalCbor for SnapshotLookbackWindow {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Array(
                self.headers_sorted
                    .iter()
                    .map(|(h, fc)| CborValue::Array(vec![h.to_cbor(), fc.to_cbor()]))
                    .collect(),
            ),
            CborValue::Array(
                self.rosters_sorted
                    .iter()
                    .map(|(h, leaves)| CborValue::Array(vec![CborValue::uint(*h), encode_kv_list(leaves)]))
                    .collect(),
            ),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let mut headers_sorted: Vec<(BlockHeader, FinalityCert)> = Vec::new();
        for item in a[0].as_array()? {
            let p = item.as_array_exact(2)?;
            let hdr = BlockHeader::from_cbor(&p[0])?;
            let fc = FinalityCert::from_cbor(&p[1])?;
            if let Some((prev, _)) = headers_sorted.last()
                && prev.block_height >= hdr.block_height
            {
                return Err(CborError::ConstraintViolation(
                    "headers_sorted not strictly ascending",
                ));
            }
            headers_sorted.push((hdr, fc));
        }
        let mut rosters_sorted = Vec::new();
        for item in a[1].as_array()? {
            let p = item.as_array_exact(2)?;
            let h = p[0].as_u64()?;
            if let Some((prev_h, _)) = rosters_sorted.last()
                && *prev_h >= h
            {
                return Err(CborError::ConstraintViolation(
                    "rosters_sorted not strictly ascending",
                ));
            }
            let leaves = decode_kv_list_strict(&p[1])?;
            rosters_sorted.push((h, leaves));
        }
        Ok(Self {
            headers_sorted,
            rosters_sorted,
        })
    }
}

/// `active_auxiliary_payloads = [open_goal_statements, active_case_evidence]` (`SPEC-03 §4.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotAuxiliaryPayloads {
    pub open_goal_statements: Vec<(String, Vec<u8>)>,
    pub active_case_evidence: Vec<(Hash32, Vec<ActiveCaseBlob>)>,
}

impl CanonicalCbor for SnapshotAuxiliaryPayloads {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Array(
                self.open_goal_statements
                    .iter()
                    .map(|(gid, raw)| {
                        CborValue::Array(vec![
                            CborValue::text(gid.clone()),
                            CborValue::bytes(raw.clone()),
                        ])
                    })
                    .collect(),
            ),
            CborValue::Array(
                self.active_case_evidence
                    .iter()
                    .map(|(cid, blobs)| {
                        CborValue::Array(vec![
                            CborValue::hash32(cid),
                            CborValue::Array(
                                blobs
                                    .iter()
                                    .map(|(idx, raw)| {
                                        CborValue::Array(vec![
                                            CborValue::uint(*idx as u64),
                                            CborValue::bytes(raw.clone()),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let mut open_goal_statements: Vec<(String, Vec<u8>)> = Vec::new();
        for item in a[0].as_array()? {
            let p = item.as_array_exact(2)?;
            let gid = String::from(p[0].as_str()?);
            if let Some((prev, _)) = open_goal_statements.last()
                && prev.as_bytes() >= gid.as_bytes()
            {
                return Err(CborError::ConstraintViolation(
                    "open_goal_statements not strictly ascending",
                ));
            }
            open_goal_statements.push((gid, p[1].as_bytes()?.to_vec()));
        }
        let mut active_case_evidence = Vec::new();
        for item in a[1].as_array()? {
            let p = item.as_array_exact(2)?;
            let cid = p[0].as_hash32()?;
            if let Some((prev, _)) = active_case_evidence.last()
                && *prev >= cid
            {
                return Err(CborError::ConstraintViolation(
                    "active_case_evidence not strictly ascending",
                ));
            }
            let mut blobs = Vec::new();
            for b in p[1].as_array()? {
                let bp = b.as_array_exact(2)?;
                blobs.push((bp[0].as_u16()?, bp[1].as_bytes()?.to_vec()));
            }
            active_case_evidence.push((cid, blobs));
        }
        Ok(Self {
            open_goal_statements,
            active_case_evidence,
        })
    }
}

/// Complete 5-element Canonical CBOR `StateSnapshotPayload` (`SPEC-03 §4.1 rc17`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateSnapshotPayload {
    pub anchor_header: SnapshotAnchorHeader,
    pub state_trees: SnapshotStateTrees,
    pub certified_lookback_window: SnapshotLookbackWindow,
    pub active_auxiliary_payloads: SnapshotAuxiliaryPayloads,
    /// `(included_height, ArchivableItem)` in exact canonical append order (`included_height`
    /// non-decreasing and `<= H_cp`), preserving exact `seal_grace_blocks` cutoff alignment!
    pub archivable_metadata_index: Vec<(u64, ArchivableItem)>,
}

impl CanonicalCbor for StateSnapshotPayload {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.anchor_header.to_cbor(),
            self.state_trees.to_cbor(),
            self.certified_lookback_window.to_cbor(),
            self.active_auxiliary_payloads.to_cbor(),
            CborValue::Array(
                self.archivable_metadata_index
                    .iter()
                    .map(|(h, item)| CborValue::Array(vec![CborValue::uint(*h), item.to_cbor()]))
                    .collect(),
            ),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(5)?;
        let mut archivable_metadata_index: Vec<(u64, ArchivableItem)> = Vec::new();
        for it in a[4].as_array()? {
            let pair = it.as_array_exact(2)?;
            let inc_h = pair[0].as_u64()?;
            if let Some((prev_h, _)) = archivable_metadata_index.last()
                && *prev_h > inc_h
            {
                return Err(CborError::ConstraintViolation(
                    "archivable_metadata_index included_height not non-decreasing",
                ));
            }
            archivable_metadata_index.push((inc_h, ArchivableItem::from_cbor(&pair[1])?));
        }
        Ok(Self {
            anchor_header: SnapshotAnchorHeader::from_cbor(&a[0])?,
            state_trees: SnapshotStateTrees::from_cbor(&a[1])?,
            certified_lookback_window: SnapshotLookbackWindow::from_cbor(&a[2])?,
            active_auxiliary_payloads: SnapshotAuxiliaryPayloads::from_cbor(&a[3])?,
            archivable_metadata_index,
        })
    }
}

/// Split canonical payload bytes into exact `SPEC-03 §4.1` chunks and compute `chunk_hashes`.
pub fn split_snapshot_chunks(payload_cbor: &[u8], chunk_size_bytes: u32) -> (Vec<Vec<u8>>, Vec<Hash32>) {
    let cs = (chunk_size_bytes as usize).clamp(1, MAX_SNAPSHOT_CHUNK_BYTES as usize);
    let mut chunks = Vec::new();
    let mut hashes = Vec::new();
    for ch in payload_cbor.chunks(cs) {
        hashes.push(sha256(ch));
        chunks.push(ch.to_vec());
    }
    (chunks, hashes)
}

fn active_chain_hash_at(genesis_hash: &Hash32, recoveries: &[RecoveryTuple], height: u64) -> Hash32 {
    let mut cur = *genesis_hash;
    for rec in recoveries {
        if height > rec.halt_block {
            cur = rec.recovery_hash();
        }
    }
    cur
}

fn parse_roster_nodes(leaves: &[(Vec<u8>, Vec<u8>)]) -> Result<BTreeMap<NodeId, RosterNodeLeaf>, SnapshotError> {
    let mut map = BTreeMap::new();
    for (k, v) in leaves {
        if k.len() == 33 && k[0] == PREFIX_ROSTER_NODE {
            let mut nid = [0u8; 32];
            nid.copy_from_slice(&k[1..33]);
            let cv = decode_strict_cbor(v)?;
            let leaf = RosterNodeLeaf::from_cbor(&cv)?;
            map.insert(nid, leaf);
        }
    }
    Ok(map)
}

fn params_from_roster_tree(
    base_params: &ProtocolParams,
    lips: &LipRegistry,
    tree0_leaves: &[(Vec<u8>, Vec<u8>)],
) -> ProtocolParams {
    let mut p = base_params.clone();
    for (k, v) in tree0_leaves {
        if k.len() == 5
            && k[0] == PREFIX_LIP_STATE
            && let Ok(cv) = decode_strict_cbor(v)
            && let Ok(lip) = LipStateLeaf::from_cbor(&cv)
            && lip.status == LipStateLeaf::STATUS_ACTIVE
        {
            let lid = u32::from_be_bytes(k[1..5].try_into().unwrap());
            if let Some(ov) = lips.known.get(&lid) {
                ov.apply_to(&mut p);
            }
        }
    }
    p
}

/// Strictly verify a downloaded checkpoint snapshot against an operator-trusted
/// `(expected_manifest_sha256, genesis_hash, genesis_seed)` anchor (`SPEC-03 §4.1`).
///
/// Any 1-bit mismatch in the manifest, chunks, 4 JMT state roots, contiguous lookback block chain,
/// `FinalityCert` Q(W) signatures, historical roster roots, or open-goal statements immediately
/// rejects the entire snapshot!
#[allow(clippy::too_many_arguments)]
pub fn verify_snapshot_payload(
    manifest: &StateSnapshotManifest,
    expected_manifest_sha256: &Hash32,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
    genesis_seed: &Hash32,
    chunks: &[Vec<u8>],
    base_params: &ProtocolParams,
    lips: &LipRegistry,
) -> Result<StateSnapshotPayload, SnapshotError> {
    // 1. Verify trusted manifest anchor hash & chain identity
    if &manifest.manifest_sha256() != expected_manifest_sha256 {
        return Err(SnapshotError::ManifestHashMismatch);
    }
    if manifest.network != expected_network || &manifest.genesis_hash != expected_genesis_hash {
        return Err(SnapshotError::AnchorMismatch("network or genesis_hash mismatch"));
    }

    // 2. Verify chunk count, exact chunk sizes, and per-chunk SHA-256
    let raw_payload = verify_and_assemble_chunks(
        manifest.chunk_size_bytes,
        manifest.total_payload_bytes,
        &manifest.chunk_hashes,
        chunks,
    )
    .map_err(map_chunk_err)?;

    // 3. Strict Canonical CBOR decode of 5-element StateSnapshotPayload
    let payload = StateSnapshotPayload::decode_canonical(&raw_payload)?;

    // 4. Recompute all 4 256-bit Binary JMT roots from `state_trees`
    for (tree_idx, leaves) in payload.state_trees.trees.iter().enumerate() {
        let mut jmt = JmtTree::new();
        for (k, v) in leaves {
            jmt.insert_raw(k, v);
        }
        if jmt.root() != manifest.state_roots[tree_idx] {
            return Err(SnapshotError::StateRootMismatch { tree_idx });
        }
    }

    // 5. Verify anchor header matches manifest height, header_hash, and 4 state roots
    let recoveries: &[RecoveryTuple] = match &payload.anchor_header {
        SnapshotAnchorHeader::Genesis {
            genesis_hash,
            genesis_state_hash,
        } => {
            if manifest.height != 0
                || genesis_hash != expected_genesis_hash
                || genesis_state_hash != &manifest.block_header_hash
            {
                return Err(SnapshotError::AnchorMismatch("genesis anchor mismatch"));
            }
            &[]
        }
        SnapshotAnchorHeader::Block {
            header,
            finality_cert,
            recovery_bundle,
        } => {
            if manifest.height == 0 || header.block_height != manifest.height {
                return Err(SnapshotError::AnchorMismatch("block anchor height mismatch"));
            }
            if &header.genesis_hash != expected_genesis_hash
                || header.header_hash() != manifest.block_header_hash
            {
                return Err(SnapshotError::AnchorMismatch("block header_hash mismatch"));
            }
            let hdr_roots = [
                header.roster_merkle_root,
                header.stubs_merkle_root,
                header.goals_state_merkle_root,
                header.gas_state_merkle_root,
            ];
            if hdr_roots != manifest.state_roots {
                return Err(SnapshotError::AnchorMismatch("anchor state roots mismatch"));
            }
            // Anchor header must match the last entry in `certified_lookback_window.headers_sorted`
            let Some((last_hdr, last_fc)) = payload.certified_lookback_window.headers_sorted.last()
            else {
                return Err(SnapshotError::LookbackWindowInvalid(
                    "empty headers_sorted for H_cp > 0",
                ));
            };
            if last_hdr != header || last_fc != finality_cert {
                return Err(SnapshotError::LookbackWindowInvalid(
                    "last lookback header does not match anchor_header",
                ));
            }
            recovery_bundle.as_slice()
        }
    };

    // 6. Verify `certified_lookback_window` contiguous hash chain, roster roots, and FinalityCert Q(W)
    let roster_leaves_by_h: BTreeMap<u64, &Vec<RawKvLeaf>> = payload
        .certified_lookback_window
        .rosters_sorted
        .iter()
        .map(|(h, leaves)| (*h, leaves))
        .collect();
    let headers_by_h: BTreeMap<u64, &(BlockHeader, FinalityCert)> = payload
        .certified_lookback_window
        .headers_sorted
        .iter()
        .map(|pair| (pair.0.block_height, pair))
        .collect();

    // Verify contiguous block heights and `prev_block_hash` back-links
    for w in payload.certified_lookback_window.headers_sorted.windows(2) {
        let (prev_hdr, _) = &w[0];
        let (cur_hdr, _) = &w[1];
        if cur_hdr.block_height != prev_hdr.block_height + 1 {
            return Err(SnapshotError::LookbackWindowInvalid(
                "non-contiguous heights in headers_sorted",
            ));
        }
        if cur_hdr.prev_block_hash != prev_hdr.header_hash() {
            return Err(SnapshotError::LookbackWindowInvalid(
                "broken prev_block_hash chain in headers_sorted",
            ));
        }
    }

    // Verify every roster snapshot root against its corresponding `BlockHeader.roster_merkle_root`
    for (&h, leaves) in &roster_leaves_by_h {
        let mut jmt = JmtTree::new();
        for (k, v) in *leaves {
            jmt.insert_raw(k, v);
        }
        if let Some((hdr, _)) = headers_by_h.get(&h)
            && jmt.root() != hdr.roster_merkle_root
        {
            return Err(SnapshotError::RosterRootMismatch { height: h });
        }
    }

    // Verify FinalityCert Q(W) witness signatures for every header whose `h - 1` roster & seed are present
    for (hdr, fc) in &payload.certified_lookback_window.headers_sorted {
        let h = hdr.block_height;
        let prev_seed = if h == 1 {
            Some(*genesis_seed)
        } else {
            headers_by_h.get(&(h - 1)).map(|(ph, _)| ph.next_block_seed)
        };
        if let (Some(prev_leaves), Some(seed)) = (roster_leaves_by_h.get(&(h - 1)), prev_seed) {
            let roster_prev = parse_roster_nodes(prev_leaves)?;
            let params_h = params_from_roster_tree(base_params, lips, prev_leaves);
            let witnesses = select_witnesses(&roster_prev, &seed, h, &params_h);
            let quorum = if manifest.network.is_production() {
                production_bft_quorum(witnesses.len())
                    .ok_or(SnapshotError::FinalityCertInvalid { height: h })?
            } else {
                (2 * witnesses.len()) / 3 + 1
            };
            let hh = hdr.header_hash();
            let ctx = active_chain_hash_at(expected_genesis_hash, recoveries, h);
            let mut valid_signers = BTreeSet::new();
            for (nid, sig) in &fc.precommits {
                if !witnesses.contains(nid) {
                    return Err(SnapshotError::FinalityCertInvalid { height: h });
                }
                let Some(leaf) = roster_prev.get(nid) else {
                    return Err(SnapshotError::FinalityCertInvalid { height: h });
                };
                let vote = Vote {
                    block_height: h,
                    round: fc.round,
                    header_hash_opt: Some(hh),
                    witness_id: *nid,
                    sig: sig.clone(),
                };
                let digest = vote.precommit_digest(manifest.network, &ctx);
                verify_auth_sig(&leaf.auth_pubkey, &digest, sig, &params_h.enabled_sig_algs)
                    .map_err(|_| SnapshotError::FinalityCertInvalid { height: h })?;
                if !valid_signers.insert(*nid) {
                    return Err(SnapshotError::FinalityCertInvalid { height: h });
                }
            }
            if valid_signers.len() < quorum {
                return Err(SnapshotError::FinalityCertInvalid { height: h });
            }
        }
    }

    // 7. Verify `active_auxiliary_payloads.open_goal_statements` match `0x21.statement_cid`
    let mut goal_cids: BTreeMap<Vec<u8>, Hash32> = BTreeMap::new();
    for (k, v) in &payload.state_trees.trees[2] {
        if !k.is_empty()
            && k[0] == PREFIX_GOAL
            && let Ok(cv) = decode_strict_cbor(v)
            && let Ok(gl) = GoalLeaf::from_cbor(&cv)
        {
            goal_cids.insert(k[1..].to_vec(), gl.statement_cid);
        }
    }
    for (gid, raw_stmt) in &payload.active_auxiliary_payloads.open_goal_statements {
        let Some(expected_cid) = goal_cids.get(gid.as_bytes()) else {
            return Err(SnapshotError::AuxiliaryHashMismatch(
                "open_goal_statement references unknown goal_id",
            ));
        };
        if &sha256(raw_stmt) != expected_cid {
            return Err(SnapshotError::AuxiliaryHashMismatch(
                "open_goal_statement SHA256 != 0x21.statement_cid",
            ));
        }
    }

    // 8. Verify every `archivable_metadata_index` entry has `included_height <= manifest.height`
    for &(inc_h, _) in &payload.archivable_metadata_index {
        if inc_h > manifest.height {
            return Err(SnapshotError::LookbackWindowInvalid(
                "archivable_metadata_index included_height > H_cp",
            ));
        }
    }

    Ok(payload)
}
