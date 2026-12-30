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

use lemmarium_crypto::{Hash32, NodeId, sha256, validate_seed_pubkey, verify_auth_sig};

use crate::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor, encode_cbor};
use crate::executor::{LipRegistry, bft_quorum_for_roster, select_witnesses};
use crate::merkle::{JmtTree, chunk_root};
use crate::params::ProtocolParams;
use crate::state_leaves::{
    CaseLeaf, GoalLeaf, LipStateLeaf, PREFIX_CASE, PREFIX_GOAL, PREFIX_LIP_STATE, PREFIX_REVOKED,
    PREFIX_ROSTER_NODE, PREFIX_UNBOND, RosterNodeLeaf, UnbondLeaf,
};
use crate::types::{
    ArchivableItem, BlockHeader, FinalityCert, MAX_BLOB_RAW_BYTES, MAX_CHALLENGE_TOTAL_RAW_BYTES,
    Network, RecoveryTuple, Vote,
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
        let expected_chunks = total_payload_bytes.div_ceil(chunk_size_bytes as u64);
        if (chunk_hashes.len() as u64) != expected_chunks {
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
            let raw_blobs = p[1].as_array()?;
            if raw_blobs.is_empty() || raw_blobs.len() > 33 {
                return Err(CborError::ConstraintViolation(
                    "active_case_evidence entry must have 1..=33 blobs",
                ));
            }
            let mut blobs: Vec<ActiveCaseBlob> = Vec::with_capacity(raw_blobs.len());
            for b in raw_blobs {
                let bp = b.as_array_exact(2)?;
                let bidx = bp[0].as_u16()?;
                if let Some((prev_idx, _)) = blobs.last()
                    && *prev_idx >= bidx
                {
                    return Err(CborError::ConstraintViolation(
                        "active_case_evidence blob_index not strictly ascending",
                    ));
                }
                let raw = bp[1].as_bytes()?.to_vec();
                if raw.is_empty() || raw.len() > MAX_BLOB_RAW_BYTES as usize {
                    return Err(CborError::ConstraintViolation(
                        "active_case_evidence blob raw_bytes must be 1..=262_144",
                    ));
                }
                blobs.push((bidx, raw));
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
    block_height: u64,
    network: Network,
) -> Result<ProtocolParams, SnapshotError> {
    let mut p = base_params.clone();
    let mut active_lips: Vec<u32> = Vec::new();
    let mut locked_lips: Vec<(u32, u64)> = Vec::new();
    for (k, v) in tree0_leaves {
        if k.len() == 5 && k[0] == PREFIX_LIP_STATE {
            let cv = decode_strict_cbor(v)?;
            let lip = LipStateLeaf::from_cbor(&cv)?;
            let lid = u32::from_be_bytes(k[1..5].try_into().unwrap());
            match lip.status {
                LipStateLeaf::STATUS_ACTIVE => active_lips.push(lid),
                LipStateLeaf::STATUS_LOCKED_IN => locked_lips.push((lid, lip.activate_at_epoch)),
                _ => {
                    return Err(SnapshotError::LookbackWindowInvalid(
                        "invalid 0x04 LIP status in snapshot roster",
                    ));
                }
            }
        }
    }
    active_lips.sort_unstable();
    for lid in active_lips {
        let ov = lips.known.get(&lid).ok_or(SnapshotError::LookbackWindowInvalid(
            "unknown STATUS_ACTIVE LIP in snapshot roster (fail-closed upgrade required)",
        ))?;
        ov.apply_to(&mut p);
    }
    if block_height > 0 && p.blocks_per_epoch > 0 && block_height.is_multiple_of(p.blocks_per_epoch)
    {
        let epoch_h = block_height / p.blocks_per_epoch;
        locked_lips.sort_by_key(|(id, _)| *id);
        for (lid, act_epoch) in locked_lips {
            if act_epoch == epoch_h {
                let ov = lips.known.get(&lid).ok_or(SnapshotError::LookbackWindowInvalid(
                    "unknown activating STATUS_LOCKED_IN LIP in snapshot roster",
                ))?;
                ov.apply_to(&mut p);
            }
        }
    }
    p.validate_invariants(network)
        .map_err(SnapshotError::LookbackWindowInvalid)?;
    Ok(p)
}

fn project_recovery_roster_for_snapshot(
    recovery: &RecoveryTuple,
    prev_roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    prev_leaves: &[RawKvLeaf],
    params: &ProtocolParams,
) -> Result<BTreeMap<NodeId, RosterNodeLeaf>, SnapshotError> {
    if recovery.recovery_seeds.len() < 4 {
        return Err(SnapshotError::LookbackWindowInvalid(
            "recovery_bundle entry has < 4 seeds",
        ));
    }
    let mut revoked_ids: BTreeSet<NodeId> = BTreeSet::new();
    let mut unbonds: BTreeMap<NodeId, UnbondLeaf> = BTreeMap::new();
    for (k, v) in prev_leaves {
        if k.len() == 33 && k[0] == PREFIX_REVOKED {
            let mut nid = [0u8; 32];
            nid.copy_from_slice(&k[1..33]);
            revoked_ids.insert(nid);
        } else if k.len() == 33 && k[0] == PREFIX_UNBOND {
            let mut nid = [0u8; 32];
            nid.copy_from_slice(&k[1..33]);
            let cv = decode_strict_cbor(v)?;
            let ub = UnbondLeaf::from_cbor(&cv)?;
            unbonds.insert(nid, ub);
        }
    }
    let mut prev_nid: Option<NodeId> = None;
    let mut seen_seed_pks = BTreeSet::new();
    let mut view = BTreeMap::new();
    for s in &recovery.recovery_seeds {
        s.auth_pubkey
            .validate_shape()
            .map_err(|_| SnapshotError::LookbackWindowInvalid("recovery seed invalid auth_pubkey"))?;
        if !params.enabled_sig_algs.contains(&s.auth_pubkey.alg_id) {
            return Err(SnapshotError::LookbackWindowInvalid(
                "recovery seed uses disabled sig_alg",
            ));
        }
        validate_seed_pubkey(&s.seed_pubkey, &params.enabled_seed_algs).map_err(|_| {
            SnapshotError::LookbackWindowInvalid("recovery seed has invalid seed_pubkey")
        })?;
        let nid = s.node_id();
        if let Some(p) = prev_nid
            && p >= nid
        {
            return Err(SnapshotError::LookbackWindowInvalid(
                "recovery_seeds not strictly ascending by node_id",
            ));
        }
        prev_nid = Some(nid);
        if !seen_seed_pks.insert(s.seed_pubkey.clone()) {
            return Err(SnapshotError::LookbackWindowInvalid(
                "duplicate seed_pubkey in recovery_bundle",
            ));
        }
        if revoked_ids.contains(&nid) {
            return Err(SnapshotError::LookbackWindowInvalid(
                "revoked node in recovery_bundle",
            ));
        }
        if let Some(old) = prev_roster.get(&nid)
            && old.reward_wallet != s.reward_wallet
        {
            return Err(SnapshotError::LookbackWindowInvalid(
                "recovery seed reward_wallet mismatch with 0x01 roster leaf",
            ));
        }
        if let Some(ub) = unbonds.get(&nid)
            && ub.reward_wallet != s.reward_wallet
        {
            return Err(SnapshotError::LookbackWindowInvalid(
                "recovery returning seed reward_wallet mismatch with 0x02 unbond leaf",
            ));
        }
        let joined_block = prev_roster
            .get(&nid)
            .map(|old| old.joined_block)
            .unwrap_or(recovery.halt_block);
        view.insert(
            nid,
            RosterNodeLeaf {
                auth_pubkey: s.auth_pubkey.clone(),
                seed_pubkey: s.seed_pubkey.clone(),
                reward_wallet: s.reward_wallet,
                is_archive: s.is_archive,
                joined_block,
                lease_until_block: recovery
                    .halt_block
                    .saturating_add(params.lease_expiry_blocks),
                kernel_stack: String::from("lean-cpp-4.36.0"),
                supported_foundations_sorted: Vec::new(),
                supported_features_sorted: Vec::new(),
                leave_deferred: false,
            },
        );
    }
    Ok(view)
}

/// Strictly verify a downloaded checkpoint snapshot against an operator-trusted
/// `(expected_manifest_sha256, genesis_hash, genesis_seed, expected_genesis_roster_root)` anchor
/// (`SPEC-03 §4.1`).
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
    expected_genesis_roster_root: &Hash32,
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
                || &manifest.state_roots[0] != expected_genesis_roster_root
            {
                return Err(SnapshotError::AnchorMismatch("genesis anchor mismatch"));
            }
            let expected_gsh = sha256(&encode_cbor(&CborValue::Array(vec![
                CborValue::text("LMR_GENESIS_STATE_V1"),
                CborValue::hash32(expected_genesis_hash),
                CborValue::hash32(&manifest.state_roots[0]),
                CborValue::hash32(&manifest.state_roots[1]),
                CborValue::hash32(&manifest.state_roots[2]),
                CborValue::hash32(&manifest.state_roots[3]),
            ])));
            if genesis_state_hash != &expected_gsh {
                return Err(SnapshotError::AnchorMismatch(
                    "genesis_state_hash does not match recomputed State[0] roots",
                ));
            }
            if !payload.certified_lookback_window.headers_sorted.is_empty() {
                return Err(SnapshotError::LookbackWindowInvalid(
                    "headers_sorted must be empty for H_cp == 0",
                ));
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
            // Lookback completeness: at least `H_cp - 1..=H_cp` when `H_cp >= 2`, and `[1]` when `H_cp == 1`
            if manifest.height == 1 {
                if payload.certified_lookback_window.headers_sorted.len() != 1
                    || payload.certified_lookback_window.headers_sorted[0]
                        .0
                        .block_height
                        != 1
                {
                    return Err(SnapshotError::LookbackWindowInvalid(
                        "H_cp == 1 requires headers_sorted == [1]",
                    ));
                }
            } else if payload.certified_lookback_window.headers_sorted.len() < 2 {
                return Err(SnapshotError::LookbackWindowInvalid(
                    "H_cp >= 2 requires headers_sorted to cover at least H_cp - 1..=H_cp",
                ));
            }
            recovery_bundle.as_slice()
        }
    };

    // 6. Fail-closed LIP parameter validation at `H_cp`, lookback coverage, contiguous hash chain,
    //    recovery_bundle linkage, anchored roster roots, and FinalityCert Q(W) (`R2B-04`)
    let params_cp = params_from_roster_tree(
        base_params,
        lips,
        &payload.state_trees.trees[0],
        manifest.height,
        manifest.network,
    )?;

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

    // Collect required lookback heights:
    // `[H_cp - (tx_inclusion_window_blocks - 1) ..= H_cp]`, `H_cp - 1` (if `H_cp >= 1`),
    // and every active `STATUS_IN_REVIEW` `0x24` case's `panel_height` (`R2B-04`).
    let mut required_roster_heights: BTreeSet<u64> = BTreeSet::new();
    let window_start = manifest
        .height
        .saturating_sub(params_cp.tx_inclusion_window_blocks.saturating_sub(1));
    for rh in window_start..=manifest.height {
        required_roster_heights.insert(rh);
    }
    if manifest.height >= 1 {
        required_roster_heights.insert(manifest.height - 1);
    }
    let mut active_filed_blocks: BTreeSet<u64> = BTreeSet::new();
    for (k, v) in &payload.state_trees.trees[2] {
        if k.len() == 33 && k[0] == PREFIX_CASE {
            let cv = decode_strict_cbor(v)?;
            let cl = CaseLeaf::from_cbor(&cv)?;
            if cl.is_active() {
                active_filed_blocks.insert(cl.filed_block);
            }
            if cl.status == CaseLeaf::STATUS_IN_REVIEW {
                if cl.panel_height > manifest.height {
                    return Err(SnapshotError::LookbackWindowInvalid(
                        "active STATUS_IN_REVIEW case panel_height > H_cp",
                    ));
                }
                required_roster_heights.insert(cl.panel_height);
            }
        }
    }
    for &rh in &required_roster_heights {
        if !roster_leaves_by_h.contains_key(&rh) {
            return Err(SnapshotError::LookbackWindowInvalid(
                "rosters_sorted missing required inclusion-window or active case panel_height",
            ));
        }
        if rh >= 1 && !headers_by_h.contains_key(&rh) {
            return Err(SnapshotError::LookbackWindowInvalid(
                "headers_sorted missing required inclusion-window or active case panel_height",
            ));
        }
    }

    // Validate every header's genesis_hash & height range
    for (hdr, _) in &payload.certified_lookback_window.headers_sorted {
        if &hdr.genesis_hash != expected_genesis_hash
            || hdr.block_height == 0
            || hdr.block_height > manifest.height
        {
            return Err(SnapshotError::LookbackWindowInvalid(
                "lookback header has invalid genesis_hash or height",
            ));
        }
    }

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

    // Verify `recovery_bundle` strict ascending halt_block, network, and chain-context linkage
    let mut expected_prev_chain = *expected_genesis_hash;
    let mut prev_halt: Option<u64> = None;
    for rec in recoveries {
        if rec.version != 1 || rec.network != expected_network {
            return Err(SnapshotError::LookbackWindowInvalid(
                "recovery_bundle version or network mismatch",
            ));
        }
        if rec.halt_block >= manifest.height {
            return Err(SnapshotError::LookbackWindowInvalid(
                "recovery_bundle halt_block >= H_cp",
            ));
        }
        if let Some(ph) = prev_halt
            && ph >= rec.halt_block
        {
            return Err(SnapshotError::LookbackWindowInvalid(
                "recovery_bundle halt_block not strictly ascending",
            ));
        }
        prev_halt = Some(rec.halt_block);
        if rec.prev_chain_hash != expected_prev_chain {
            return Err(SnapshotError::LookbackWindowInvalid(
                "recovery_bundle prev_chain_hash linkage broken",
            ));
        }
        if let Some((halt_hdr, _)) = headers_by_h.get(&rec.halt_block)
            && rec.halt_block_hash != halt_hdr.header_hash()
        {
            return Err(SnapshotError::LookbackWindowInvalid(
                "recovery_bundle halt_block_hash mismatch with lookback header",
            ));
        }
        if rec.halt_block == 0
            && let Some((h1_hdr, _)) = headers_by_h.get(&1)
            && rec.halt_block_hash != h1_hdr.prev_block_hash
        {
            return Err(SnapshotError::LookbackWindowInvalid(
                "recovery_bundle halt_block=0 hash mismatch with Block 1 prev_block_hash",
            ));
        }
        expected_prev_chain = rec.recovery_hash();
    }

    // Require `rosters_sorted` to contain `H_cp` matching `state_trees[0]`, and reject ANY
    // unanchored out-of-window `(h, leaves)` entry!
    let Some(cp_roster_leaves) = roster_leaves_by_h.get(&manifest.height) else {
        return Err(SnapshotError::LookbackWindowInvalid(
            "rosters_sorted missing H_cp roster snapshot",
        ));
    };
    if *cp_roster_leaves != &payload.state_trees.trees[0] {
        return Err(SnapshotError::RosterRootMismatch {
            height: manifest.height,
        });
    }
    for (&h, leaves) in &roster_leaves_by_h {
        let mut jmt = JmtTree::new();
        for (k, v) in *leaves {
            jmt.insert_raw(k, v);
        }
        let root = jmt.root();
        if h == manifest.height {
            if root != manifest.state_roots[0] {
                return Err(SnapshotError::RosterRootMismatch { height: h });
            }
        } else if let Some((hdr, _)) = headers_by_h.get(&h) {
            if root != hdr.roster_merkle_root {
                return Err(SnapshotError::RosterRootMismatch { height: h });
            }
        } else if h == 0 {
            if &root != expected_genesis_roster_root {
                return Err(SnapshotError::RosterRootMismatch { height: 0 });
            }
        } else {
            return Err(SnapshotError::LookbackWindowInvalid(
                "unanchored roster snapshot outside verified header chain",
            ));
        }
    }

    // Verify FinalityCert Q(W) witness signatures whenever BOTH `prev_seed` and `h - 1` roster
    // are present (allowing compact SPEC-03 §4.1 windows where older hash-chained headers predate
    // the 15-block roster window), while remaining fail-closed on `verified_anchor_fc` for `H_cp`!
    let mut verified_anchor_fc = false;
    for (hdr, fc) in &payload.certified_lookback_window.headers_sorted {
        let h = hdr.block_height;
        if hdr.orig_round > fc.round {
            return Err(SnapshotError::FinalityCertInvalid { height: h });
        }
        for w in fc.precommits.windows(2) {
            if w[0].0 >= w[1].0 {
                return Err(SnapshotError::FinalityCertInvalid { height: h });
            }
        }
        let prev_seed = if h == 1 {
            Some(*genesis_seed)
        } else {
            headers_by_h.get(&(h - 1)).map(|(ph, _)| ph.next_block_seed)
        };
        if let Some(seed) = prev_seed
            && let Some(prev_leaves) = roster_leaves_by_h.get(&(h - 1))
        {
            let roster_prev_raw = parse_roster_nodes(prev_leaves)?;
            let params_h =
                params_from_roster_tree(base_params, lips, prev_leaves, h, manifest.network)?;
            let effective_roster_prev = if let Some(rec) =
                recoveries.iter().find(|r| r.halt_block.saturating_add(1) == h)
            {
                project_recovery_roster_for_snapshot(rec, &roster_prev_raw, prev_leaves, &params_h)?
            } else {
                roster_prev_raw
            };
            let witnesses = select_witnesses(&effective_roster_prev, &seed, h, &params_h);
            let quorum = bft_quorum_for_roster(manifest.network, &params_h, witnesses.len())
                .ok_or(SnapshotError::FinalityCertInvalid { height: h })?;
            let hh = hdr.header_hash();
            let ctx = active_chain_hash_at(expected_genesis_hash, recoveries, h);
            let mut valid_signers = BTreeSet::new();
            for (nid, sig) in &fc.precommits {
                if !witnesses.contains(nid) {
                    return Err(SnapshotError::FinalityCertInvalid { height: h });
                }
                let Some(leaf) = effective_roster_prev.get(nid) else {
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
            if h == manifest.height {
                verified_anchor_fc = true;
            }
        }
    }
    if manifest.height >= 1 && !verified_anchor_fc {
        return Err(SnapshotError::FinalityCertInvalid {
            height: manifest.height,
        });
    }

    // 7. Verify `active_auxiliary_payloads.open_goal_statements` covers EVERY
    //    `OPEN | REOPENED | PENDING_SUPERSEDE` goal in Tree 2 and matches `0x21.statement_cid`
    let mut open_goal_cids: BTreeMap<Vec<u8>, Hash32> = BTreeMap::new();
    for (k, v) in &payload.state_trees.trees[2] {
        if k.len() > 1 && k[0] == PREFIX_GOAL {
            let cv = decode_strict_cbor(v)?;
            let gl = GoalLeaf::from_cbor(&cv)?;
            if matches!(
                gl.status,
                GoalLeaf::STATUS_OPEN
                    | GoalLeaf::STATUS_REOPENED
                    | GoalLeaf::STATUS_PENDING_SUPERSEDE
            ) {
                open_goal_cids.insert(k[1..].to_vec(), gl.statement_cid);
            }
        }
    }
    for (gid, raw_stmt) in &payload.active_auxiliary_payloads.open_goal_statements {
        let Some(expected_cid) = open_goal_cids.get(gid.as_bytes()) else {
            return Err(SnapshotError::AuxiliaryHashMismatch(
                "open_goal_statement references non-open or unknown goal_id",
            ));
        };
        if &sha256(raw_stmt) != expected_cid {
            return Err(SnapshotError::AuxiliaryHashMismatch(
                "open_goal_statement SHA256 != 0x21.statement_cid",
            ));
        }
    }
    if payload.active_auxiliary_payloads.open_goal_statements.len() != open_goal_cids.len() {
        return Err(SnapshotError::AuxiliaryHashMismatch(
            "open_goal_statements missing one or more OPEN/REOPENED/PENDING_SUPERSEDE goals",
        ));
    }

    // 8. Verify every `archivable_metadata_index` entry has `included_height <= manifest.height`
    //    and valid `raw_bytes` (`1..=262_144`)
    for (inc_h, item) in &payload.archivable_metadata_index {
        if *inc_h > manifest.height {
            return Err(SnapshotError::LookbackWindowInvalid(
                "archivable_metadata_index included_height > H_cp",
            ));
        }
        if item.raw_bytes == 0 || item.raw_bytes > MAX_BLOB_RAW_BYTES {
            return Err(SnapshotError::LookbackWindowInvalid(
                "archivable_metadata_index item.raw_bytes out of bounds",
            ));
        }
    }

    // 9. Verify `active_auxiliary_payloads.active_case_evidence` when non-empty (`R2D-08` / `R3B-02`):
    //    EVERY entry MUST match a `role == 5` `archivable_metadata_index` entry at an active `0x24`
    //    case's `filed_block`, pass exact `raw_bytes` + `chunk_root` verification, and obey the
    //    `MAX_CHALLENGE_TOTAL_RAW_BYTES` (384 KiB) per-challenge budget.
    if !payload
        .active_auxiliary_payloads
        .active_case_evidence
        .is_empty()
    {
        if active_filed_blocks.is_empty() {
            return Err(SnapshotError::AuxiliaryHashMismatch(
                "active_case_evidence present while no active 0x24 cases exist",
            ));
        }
        let mut role5_archivable: BTreeMap<(Hash32, u16), &ArchivableItem> = BTreeMap::new();
        let mut role5_tx_cids: BTreeSet<Hash32> = BTreeSet::new();
        for (inc_h, item) in &payload.archivable_metadata_index {
            if item.content_role == 5 && active_filed_blocks.contains(inc_h) {
                role5_archivable.insert((item.tx_cid, item.blob_index), item);
                role5_tx_cids.insert(item.tx_cid);
            }
        }
        let mut prev_ev_id: Option<Hash32> = None;
        for (ev_id, blobs) in &payload.active_auxiliary_payloads.active_case_evidence {
            if let Some(p) = prev_ev_id
                && p >= *ev_id
            {
                return Err(SnapshotError::AuxiliaryHashMismatch(
                    "active_case_evidence keys not strictly ascending",
                ));
            }
            prev_ev_id = Some(*ev_id);
            if blobs.is_empty() || blobs.len() > 33 {
                return Err(SnapshotError::AuxiliaryHashMismatch(
                    "active_case_evidence entry must have 1..=33 blobs",
                ));
            }
            if !role5_tx_cids.contains(ev_id) {
                return Err(SnapshotError::AuxiliaryHashMismatch(
                    "active_case_evidence key does not match any active role=5 challenge tx_cid",
                ));
            }
            let mut prev_bidx: Option<u16> = None;
            let mut total_raw_bytes: u64 = 0;
            for (bidx, raw) in blobs {
                if let Some(pb) = prev_bidx
                    && pb >= *bidx
                {
                    return Err(SnapshotError::AuxiliaryHashMismatch(
                        "active_case_evidence blob_index not strictly ascending",
                    ));
                }
                prev_bidx = Some(*bidx);
                if raw.is_empty() || raw.len() > MAX_BLOB_RAW_BYTES as usize {
                    return Err(SnapshotError::AuxiliaryHashMismatch(
                        "active_case_evidence blob raw_bytes out of bounds",
                    ));
                }
                let Some(item) = role5_archivable.get(&(*ev_id, *bidx)) else {
                    return Err(SnapshotError::AuxiliaryHashMismatch(
                        "active_case_evidence blob_index missing from role=5 archivable_metadata_index",
                    ));
                };
                if raw.len() != item.raw_bytes as usize
                    || chunk_root(raw).ok() != Some(item.chunk_root)
                {
                    return Err(SnapshotError::AuxiliaryHashMismatch(
                        "active_case_evidence blob size or chunk_root mismatch",
                    ));
                }
                total_raw_bytes = total_raw_bytes.saturating_add(raw.len() as u64);
                if total_raw_bytes > MAX_CHALLENGE_TOTAL_RAW_BYTES {
                    return Err(SnapshotError::AuxiliaryHashMismatch(
                        "active_case_evidence total raw_bytes per challenge exceeds 384 KiB",
                    ));
                }
            }
        }
    }

    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::LipParamOverride;
    use crate::merkle::merkle_root;
    use crate::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed};
    use crate::state_leaves::{MemStateStore, key_lip};
    use crate::state_view::{StateTreeId, StateView};
    use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519};

    fn make_single_node_genesis(
        stmt: &[u8],
    ) -> (
        AuthKeypair,
        BlsSecretKey,
        ProtocolParams,
        GenesisConfig,
        MemStateStore,
        crate::params::GenesisStateRoots,
    ) {
        let mut params = ProtocolParams::devnet_v1();
        params.allow_single_node_bootstrap = true;
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x41; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0x42; 32], b"").unwrap();
        let g_entry = GenesisGoalEntry {
            goal_id: "g0".into(),
            title: "Goal 0".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 1_000_000_000,
            statement_raw_bytes: stmt.to_vec(),
        };
        let enc = g_entry.encode_canonical();
        let groot = merkle_root(&[(b"g0".as_slice(), enc.as_slice())]);
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x11; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x22; 32],
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0x33; 32],
                is_archive: true,
            }],
            genesis_goals_merkle_root: groot,
            devnet_overrides: None,
        };
        let (store, roots0) = MemStateStore::from_genesis(&genesis, &[g_entry], &params).unwrap();
        (kp, bls, params, genesis, store, roots0)
    }

    fn sign_header_fc(
        hdr: &BlockHeader,
        round: u32,
        kp: &AuthKeypair,
        net: Network,
        ctx: &Hash32,
    ) -> FinalityCert {
        let nid = kp.public_key().derive_node_id();
        let hh = hdr.header_hash();
        let vote = Vote {
            block_height: hdr.block_height,
            round,
            header_hash_opt: Some(hh),
            witness_id: nid,
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let dig = vote.precommit_digest(net, ctx);
        let sig = kp.sign_deterministic(&dig).unwrap();
        FinalityCert {
            round,
            precommits: vec![(nid, sig)],
        }
    }

    #[test]
    fn snapshot_verifier_enforces_lookback_completeness_anchor_lip_and_aux_rules() {
        let stmt = b"def Goal0 : Prop := True\n";
        let (kp, bls, params, genesis, store, roots0) = make_single_node_genesis(stmt);
        let gh = genesis.genesis_hash();
        let nid = kp.public_key().derive_node_id();
        let trees0: [Vec<RawKvLeaf>; 4] = [
            store.scan_prefix(StateTreeId::Roster, &[]),
            store.scan_prefix(StateTreeId::Stubs, &[]),
            store.scan_prefix(StateTreeId::Goals, &[]),
            store.scan_prefix(StateTreeId::Gas, &[]),
        ];

        // 1. Valid H_cp = 0 Genesis snapshot passes, forged genesis_state_hash rejected!
        let mut payload0 = StateSnapshotPayload {
            anchor_header: SnapshotAnchorHeader::Genesis {
                genesis_hash: gh,
                genesis_state_hash: roots0.genesis_state_hash,
            },
            state_trees: SnapshotStateTrees {
                trees: trees0.clone(),
            },
            certified_lookback_window: SnapshotLookbackWindow {
                headers_sorted: vec![],
                rosters_sorted: vec![(0, trees0[0].clone())],
            },
            active_auxiliary_payloads: SnapshotAuxiliaryPayloads {
                open_goal_statements: vec![("g0".into(), stmt.to_vec())],
                active_case_evidence: vec![],
            },
            archivable_metadata_index: vec![],
        };
        let verify_with = |p: &StateSnapshotPayload,
                           h: u64,
                           bhh: Hash32,
                           roots: [Hash32; 4],
                           lips: &LipRegistry| {
            let raw = p.encode_canonical();
            let (chunks, hashes) = split_snapshot_chunks(&raw, 65_536);
            let man = StateSnapshotManifest {
                version: SNAPSHOT_VERSION_V1,
                network: Network::Devnet,
                genesis_hash: gh,
                height: h,
                block_header_hash: bhh,
                state_roots: roots,
                chunk_size_bytes: 65_536,
                total_payload_bytes: raw.len() as u64,
                chunk_hashes: hashes,
            };
            let msha = man.manifest_sha256();
            verify_snapshot_payload(
                &man,
                &msha,
                Network::Devnet,
                &gh,
                &genesis.genesis_seed,
                &roots0.roster_merkle_root_0,
                &chunks,
                &params,
                lips,
            )
        };
        let r0_arr = [
            roots0.roster_merkle_root_0,
            roots0.stubs_merkle_root_0,
            roots0.goals_merkle_root_0,
            roots0.gas_merkle_root_0,
        ];
        verify_with(&payload0, 0, roots0.genesis_state_hash, r0_arr, &LipRegistry::new()).unwrap();

        // Missing open_goal_statement MUST fail!
        let mut missing_stmt = payload0.clone();
        missing_stmt.active_auxiliary_payloads.open_goal_statements.clear();
        assert!(matches!(
            verify_with(&missing_stmt, 0, roots0.genesis_state_hash, r0_arr, &LipRegistry::new()),
            Err(SnapshotError::AuxiliaryHashMismatch(_))
        ));

        // Forged genesis_state_hash MUST fail!
        let forged_gsh = [0xEE; 32];
        payload0.anchor_header = SnapshotAnchorHeader::Genesis {
            genesis_hash: gh,
            genesis_state_hash: forged_gsh,
        };
        assert!(matches!(
            verify_with(&payload0, 0, forged_gsh, r0_arr, &LipRegistry::new()),
            Err(SnapshotError::AnchorMismatch(_))
        ));

        // 2. Build valid 2-block chain (H=1, H=2) with same state roots
        let hdr1 = BlockHeader {
            genesis_hash: gh,
            block_height: 1,
            prev_block_hash: roots0.genesis_state_hash,
            orig_proposer_id: nid,
            orig_round: 0,
            timestamp_utc: 1_700_000_060,
            body_hash: sha256(b"b1"),
            proposer_bls_reveal: bls.sign_pop(b"s1"),
            roster_merkle_root: r0_arr[0],
            stubs_merkle_root: r0_arr[1],
            goals_state_merkle_root: r0_arr[2],
            gas_state_merkle_root: r0_arr[3],
            next_block_seed: sha256(b"seed1"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc1 = sign_header_fc(&hdr1, 0, &kp, Network::Devnet, &gh);
        let hdr2 = BlockHeader {
            genesis_hash: gh,
            block_height: 2,
            prev_block_hash: hdr1.header_hash(),
            orig_proposer_id: nid,
            orig_round: 1,
            timestamp_utc: 1_700_000_120,
            body_hash: sha256(b"b2"),
            proposer_bls_reveal: bls.sign_pop(b"s2"),
            roster_merkle_root: r0_arr[0],
            stubs_merkle_root: r0_arr[1],
            goals_state_merkle_root: r0_arr[2],
            gas_state_merkle_root: r0_arr[3],
            next_block_seed: sha256(b"seed2"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc2 = sign_header_fc(&hdr2, 1, &kp, Network::Devnet, &gh);

        let valid_h2 = StateSnapshotPayload {
            anchor_header: SnapshotAnchorHeader::Block {
                header: hdr2.clone(),
                finality_cert: fc2.clone(),
                recovery_bundle: vec![],
            },
            state_trees: SnapshotStateTrees {
                trees: trees0.clone(),
            },
            certified_lookback_window: SnapshotLookbackWindow {
                headers_sorted: vec![(hdr1.clone(), fc1.clone()), (hdr2.clone(), fc2.clone())],
                rosters_sorted: vec![
                    (0, trees0[0].clone()),
                    (1, trees0[0].clone()),
                    (2, trees0[0].clone()),
                ],
            },
            active_auxiliary_payloads: SnapshotAuxiliaryPayloads {
                open_goal_statements: vec![("g0".into(), stmt.to_vec())],
                active_case_evidence: vec![],
            },
            archivable_metadata_index: vec![],
        };
        verify_with(&valid_h2, 2, hdr2.header_hash(), r0_arr, &LipRegistry::new()).unwrap();

        // Incomplete lookback window (only H=2 without H=1) MUST fail!
        let mut incomplete = valid_h2.clone();
        incomplete.certified_lookback_window.headers_sorted = vec![(hdr2.clone(), fc2.clone())];
        assert!(matches!(
            verify_with(&incomplete, 2, hdr2.header_hash(), r0_arr, &LipRegistry::new()),
            Err(SnapshotError::LookbackWindowInvalid(_))
        ));

        // Unanchored out-of-window roster entry at height 99 MUST fail!
        let mut unanchored = valid_h2.clone();
        unanchored
            .certified_lookback_window
            .rosters_sorted
            .push((99, trees0[0].clone()));
        assert!(matches!(
            verify_with(&unanchored, 2, hdr2.header_hash(), r0_arr, &LipRegistry::new()),
            Err(SnapshotError::LookbackWindowInvalid(_))
        ));

        // orig_round > fc.round MUST fail!
        let bad_fc2 = sign_header_fc(&hdr2, 0, &kp, Network::Devnet, &gh);
        let mut bad_round = valid_h2.clone();
        bad_round.anchor_header = SnapshotAnchorHeader::Block {
            header: hdr2.clone(),
            finality_cert: bad_fc2.clone(),
            recovery_bundle: vec![],
        };
        bad_round.certified_lookback_window.headers_sorted[1].1 = bad_fc2;
        assert_eq!(
            verify_with(&bad_round, 2, hdr2.header_hash(), r0_arr, &LipRegistry::new()),
            Err(SnapshotError::FinalityCertInvalid { height: 2 })
        );

        // Zero raw_bytes in archivable_metadata_index MUST fail (P3D-19)!
        let mut zero_arch = valid_h2.clone();
        zero_arch.archivable_metadata_index.push((
            1,
            ArchivableItem {
                tx_cid: [1u8; 32],
                blob_index: 0,
                content_role: 1,
                raw_bytes: 0,
                chunk_root: [2u8; 32],
            },
        ));
        assert!(matches!(
            verify_with(&zero_arch, 2, hdr2.header_hash(), r0_arr, &LipRegistry::new()),
            Err(SnapshotError::LookbackWindowInvalid(_))
        ));

        // Unknown active LIP in tree 0 MUST fail closed!
        let mut lip_leaves = trees0[0].clone();
        lip_leaves.push((
            key_lip(999),
            LipStateLeaf {
                status: LipStateLeaf::STATUS_ACTIVE,
                activate_at_epoch: 0,
            }
            .encode_canonical(),
        ));
        lip_leaves.sort_by(|a, b| a.0.cmp(&b.0));
        assert!(params_from_roster_tree(&params, &LipRegistry::new(), &lip_leaves, 2, Network::Devnet).is_err());

        // Known active LIP succeeds!
        let mut reg = LipRegistry::new();
        reg.register(999, LipParamOverride::default());
        assert!(params_from_roster_tree(&params, &reg, &lip_leaves, 2, Network::Devnet).is_ok());
    }

    #[test]
    fn r2b_04_and_r2d_08_checkpoint_h35_31_headers_15_rosters_active_case_and_evidence() {
        use crate::state_leaves::key_hash32;
        use crate::types::calc_case_id;

        let stmt = b"def Goal0 : Prop := True\n";
        let (kp, bls, params, genesis, store, roots0) = make_single_node_genesis(stmt);
        let gh = genesis.genesis_hash();
        let nid = kp.public_key().derive_node_id();
        let trees0: [Vec<RawKvLeaf>; 4] = [
            store.scan_prefix(StateTreeId::Roster, &[]),
            store.scan_prefix(StateTreeId::Stubs, &[]),
            store.scan_prefix(StateTreeId::Goals, &[]),
            store.scan_prefix(StateTreeId::Gas, &[]),
        ];
        let r0_arr = [
            roots0.roster_merkle_root_0,
            roots0.stubs_merkle_root_0,
            roots0.goals_merkle_root_0,
            roots0.gas_merkle_root_0,
        ];

        // Build contiguous 35-block chain (H=1..=35) with constant state roots
        let mut all_hdrs: Vec<(BlockHeader, FinalityCert)> = Vec::new();
        let mut prev_hash = roots0.genesis_state_hash;
        for h in 1..=35u64 {
            let hdr = BlockHeader {
                genesis_hash: gh,
                block_height: h,
                prev_block_hash: prev_hash,
                orig_proposer_id: nid,
                orig_round: 0,
                timestamp_utc: 1_700_000_000 + h * 60,
                body_hash: sha256(&h.to_be_bytes()),
                proposer_bls_reveal: bls.sign_pop(&h.to_be_bytes()),
                roster_merkle_root: r0_arr[0],
                stubs_merkle_root: r0_arr[1],
                goals_state_merkle_root: r0_arr[2],
                gas_state_merkle_root: r0_arr[3],
                next_block_seed: sha256(&[b's', h as u8]),
                next_base_rate: 1_000_000,
                next_ema_base_rate: 1_000_000,
                next_transfer_fee_lemma: 2_000_000,
            };
            let fc = sign_header_fc(&hdr, 0, &kp, Network::Devnet, &gh);
            prev_hash = hdr.header_hash();
            all_hdrs.push((hdr, fc));
        }

        let verify_cp = |p: &StateSnapshotPayload, h: u64, bhh: Hash32, roots: [Hash32; 4]| {
            let raw = p.encode_canonical();
            let (chunks, hashes) = split_snapshot_chunks(&raw, 65_536);
            let man = StateSnapshotManifest {
                version: SNAPSHOT_VERSION_V1,
                network: Network::Devnet,
                genesis_hash: gh,
                height: h,
                block_header_hash: bhh,
                state_roots: roots,
                chunk_size_bytes: 65_536,
                total_payload_bytes: raw.len() as u64,
                chunk_hashes: hashes,
            };
            let msha = man.manifest_sha256();
            verify_snapshot_payload(
                &man,
                &msha,
                Network::Devnet,
                &gh,
                &genesis.genesis_seed,
                &roots0.roster_merkle_root_0,
                &chunks,
                &params,
                &LipRegistry::new(),
            )
        };

        // 1. SPEC-03 §4.1 compact checkpoint at H_cp = 35: 31 headers [5..=35] + 15 rosters [21..=35] MUST PASS!
        let headers_31: Vec<(BlockHeader, FinalityCert)> = all_hdrs[4..35].to_vec();
        assert_eq!(headers_31.len(), 31);
        let rosters_15: Vec<(u64, Vec<RawKvLeaf>)> =
            (21..=35u64).map(|h| (h, trees0[0].clone())).collect();
        assert_eq!(rosters_15.len(), 15);
        let (hdr35, fc35) = headers_31.last().unwrap().clone();
        let cp35 = StateSnapshotPayload {
            anchor_header: SnapshotAnchorHeader::Block {
                header: hdr35.clone(),
                finality_cert: fc35,
                recovery_bundle: vec![],
            },
            state_trees: SnapshotStateTrees {
                trees: trees0.clone(),
            },
            certified_lookback_window: SnapshotLookbackWindow {
                headers_sorted: headers_31.clone(),
                rosters_sorted: rosters_15.clone(),
            },
            active_auxiliary_payloads: SnapshotAuxiliaryPayloads {
                open_goal_statements: vec![("g0".into(), stmt.to_vec())],
                active_case_evidence: vec![],
            },
            archivable_metadata_index: vec![],
        };
        verify_cp(&cp35, 35, hdr35.header_hash(), r0_arr).unwrap();

        // 2. Dropping roster 21 (leaving only 14 rosters [22..=35]) MUST fail inclusion-window check!
        let mut short_rosters = cp35.clone();
        short_rosters.certified_lookback_window.rosters_sorted.remove(0);
        assert!(matches!(
            verify_cp(&short_rosters, 35, hdr35.header_hash(), r0_arr),
            Err(SnapshotError::LookbackWindowInvalid(_))
        ));

        // 3. Active STATUS_IN_REVIEW 0x24 case at panel_height = 10 (filed_block = 9)
        let target_cid = sha256(b"disputed-stub");
        let case_id = calc_case_id(&target_cid, 0);
        let case_leaf = CaseLeaf {
            target_tx_cid: target_cid,
            case_nonce: 0,
            filed_block: 9,
            panel_height: 10,
            panel_epoch: 0,
            review_foundation: "mathlib-v4.36.0".into(),
            challenger: [0x55; 32],
            payout_wallet: [0x55; 32],
            at_risk_nodes_sorted: vec![nid],
            excluded_nodes_sorted: vec![nid],
            excluded_wallets_sorted: vec![[0x55; 32]],
            bond_lemma: 10_000_000_000,
            status: CaseLeaf::STATUS_IN_REVIEW,
        };
        let mut trees_with_case = trees0.clone();
        trees_with_case[2].push((key_hash32(PREFIX_CASE, &case_id), case_leaf.encode_canonical()));
        trees_with_case[2].sort_by(|a, b| a.0.cmp(&b.0));
        let mut jmt2 = JmtTree::new();
        for (k, v) in &trees_with_case[2] {
            jmt2.insert_raw(k, v);
        }
        let roots_case = [r0_arr[0], r0_arr[1], jmt2.root(), r0_arr[3]];
        let mut hdr35_case = hdr35.clone();
        hdr35_case.goals_state_merkle_root = roots_case[2];
        let fc35_case = sign_header_fc(&hdr35_case, 0, &kp, Network::Devnet, &gh);
        let mut headers_31_case = headers_31;
        *headers_31_case.last_mut().unwrap() = (hdr35_case.clone(), fc35_case.clone());

        // Missing panel_height = 10 roster MUST fail!
        let mut cp_missing_panel = StateSnapshotPayload {
            anchor_header: SnapshotAnchorHeader::Block {
                header: hdr35_case.clone(),
                finality_cert: fc35_case.clone(),
                recovery_bundle: vec![],
            },
            state_trees: SnapshotStateTrees {
                trees: trees_with_case.clone(),
            },
            certified_lookback_window: SnapshotLookbackWindow {
                headers_sorted: headers_31_case.clone(),
                rosters_sorted: rosters_15.clone(),
            },
            active_auxiliary_payloads: SnapshotAuxiliaryPayloads {
                open_goal_statements: vec![("g0".into(), stmt.to_vec())],
                active_case_evidence: vec![],
            },
            archivable_metadata_index: vec![],
        };
        assert!(matches!(
            verify_cp(&cp_missing_panel, 35, hdr35_case.header_hash(), roots_case),
            Err(SnapshotError::LookbackWindowInvalid(_))
        ));

        // Including panel_height = 10 roster succeeds!
        let mut rosters_with_panel = vec![(10u64, trees0[0].clone())];
        rosters_with_panel.extend(rosters_15);
        cp_missing_panel.certified_lookback_window.rosters_sorted = rosters_with_panel;
        verify_cp(&cp_missing_panel, 35, hdr35_case.header_hash(), roots_case).unwrap();

        // 4. R2D-08: active_case_evidence keyed by role=5 challenge tx_cid verifies chunk_root,
        //    and rejects tampered bytes or unknown tx_cid!
        let chal_tx_cid = sha256(b"challenge-0x02-tx");
        let ev_bytes = b"theorem counterexample : False := by decide\n".to_vec();
        let ev_item = ArchivableItem {
            tx_cid: chal_tx_cid,
            blob_index: 0,
            content_role: 5,
            raw_bytes: ev_bytes.len() as u32,
            chunk_root: chunk_root(&ev_bytes).unwrap(),
        };
        let mut cp_ev = cp_missing_panel.clone();
        cp_ev.archivable_metadata_index.push((9, ev_item));
        cp_ev.active_auxiliary_payloads.active_case_evidence =
            vec![(chal_tx_cid, vec![(0, ev_bytes.clone())])];
        verify_cp(&cp_ev, 35, hdr35_case.header_hash(), roots_case).unwrap();

        // Tamper 1 byte -> AuxiliaryHashMismatch!
        let mut cp_ev_tamper = cp_ev.clone();
        cp_ev_tamper.active_auxiliary_payloads.active_case_evidence[0].1[0].1[0] ^= 0xFF;
        assert!(matches!(
            verify_cp(&cp_ev_tamper, 35, hdr35_case.header_hash(), roots_case),
            Err(SnapshotError::AuxiliaryHashMismatch(_))
        ));

        // Unknown evidence id -> AuxiliaryHashMismatch!
        let mut cp_ev_unknown = cp_ev;
        cp_ev_unknown.active_auxiliary_payloads.active_case_evidence =
            vec![(sha256(b"unknown-case"), vec![(0, ev_bytes)])];
        assert!(matches!(
            verify_cp(&cp_ev_unknown, 35, hdr35_case.header_hash(), roots_case),
            Err(SnapshotError::AuxiliaryHashMismatch(_))
        ));
    }

    #[test]
    fn r2b_08_snapshot_manifest_u32_truncation_and_recovery_projection_hardening() {
        use crate::state_leaves::{U64Leaf, key_hash32};

        // 1. wasm32 u32 truncation guard on StateSnapshotManifest::from_cbor
        let chunk_size: u32 = 1_024;
        let forged_total = ((u32::MAX as u64) + 2) * (chunk_size as u64);
        let forged_man = StateSnapshotManifest {
            version: SNAPSHOT_VERSION_V1,
            network: Network::Devnet,
            genesis_hash: [1u8; 32],
            height: 1,
            block_header_hash: [2u8; 32],
            state_roots: [[3u8; 32]; 4],
            chunk_size_bytes: chunk_size,
            total_payload_bytes: forged_total,
            chunk_hashes: vec![[9u8; 32]],
        };
        assert!(StateSnapshotManifest::decode_canonical(&forged_man.encode_canonical()).is_err());

        // 2. Hardened project_recovery_roster_for_snapshot rejects revoked nodes, hijacked 0x01/0x02 wallets, and bad BLS keys
        let params = ProtocolParams::devnet_v1();
        let mut seeds = Vec::new();
        for i in 0..4u8 {
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[i + 1; 32]).unwrap();
            let bls = BlsSecretKey::keygen_ietf(&[i + 11; 32], b"rec").unwrap();
            seeds.push(GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0xA0 + i; 32],
                is_archive: true,
            });
        }
        seeds.sort_by_key(GenesisSeed::node_id);
        let rec = RecoveryTuple {
            version: 1,
            network: Network::Devnet,
            prev_chain_hash: [1u8; 32],
            halt_block: 5,
            halt_block_hash: [2u8; 32],
            recovery_seeds: seeds.clone(),
        };
        let empty_roster = BTreeMap::new();
        assert!(project_recovery_roster_for_snapshot(&rec, &empty_roster, &[], &params).is_ok());

        // Revoked node (0x03) in prev_leaves MUST be rejected!
        let revoked_nid = seeds[0].node_id();
        let revoked_leaves = vec![(
            key_hash32(PREFIX_REVOKED, &revoked_nid),
            U64Leaf(3).encode_canonical(),
        )];
        assert!(
            project_recovery_roster_for_snapshot(&rec, &empty_roster, &revoked_leaves, &params)
                .is_err()
        );

        // Hijacked 0x02 unbond reward_wallet in prev_leaves MUST be rejected!
        let unbond_leaves = vec![(
            key_hash32(PREFIX_UNBOND, &revoked_nid),
            UnbondLeaf {
                reward_wallet: [0xFF; 32],
                bond_lemma: 1_000,
                unlock_block: 20,
                auth_pubkey: seeds[0].auth_pubkey.clone(),
            }
            .encode_canonical(),
        )];
        assert!(
            project_recovery_roster_for_snapshot(&rec, &empty_roster, &unbond_leaves, &params)
                .is_err()
        );
    }

    #[test]
    fn r3b_02_active_case_evidence_rejects_case_id_bypass_and_384kib_cap() {
        use crate::state_leaves::key_hash32;
        use crate::types::calc_case_id;

        let stmt = b"def Goal0 : Prop := True\n";
        let (kp, bls, params, genesis, store, roots0) = make_single_node_genesis(stmt);
        let gh = genesis.genesis_hash();
        let nid = kp.public_key().derive_node_id();
        let trees0: [Vec<RawKvLeaf>; 4] = [
            store.scan_prefix(StateTreeId::Roster, &[]),
            store.scan_prefix(StateTreeId::Stubs, &[]),
            store.scan_prefix(StateTreeId::Goals, &[]),
            store.scan_prefix(StateTreeId::Gas, &[]),
        ];
        let r0_arr = [
            roots0.roster_merkle_root_0,
            roots0.stubs_merkle_root_0,
            roots0.goals_merkle_root_0,
            roots0.gas_merkle_root_0,
        ];

        // Active STATUS_IN_REVIEW 0x24 case filed at block 1, panel_height = 2
        let target_cid = sha256(b"r3b02-target-stub");
        let case_id = calc_case_id(&target_cid, 0);
        let case_leaf = CaseLeaf {
            target_tx_cid: target_cid,
            case_nonce: 0,
            filed_block: 1,
            panel_height: 2,
            panel_epoch: 0,
            review_foundation: "mathlib-v4.36.0".into(),
            challenger: [0x66; 32],
            payout_wallet: [0x66; 32],
            at_risk_nodes_sorted: vec![nid],
            excluded_nodes_sorted: vec![nid],
            excluded_wallets_sorted: vec![[0x66; 32]],
            bond_lemma: 10_000_000_000,
            status: CaseLeaf::STATUS_IN_REVIEW,
        };
        let mut trees_with_case = trees0.clone();
        trees_with_case[2].push((key_hash32(PREFIX_CASE, &case_id), case_leaf.encode_canonical()));
        trees_with_case[2].sort_by(|a, b| a.0.cmp(&b.0));
        let mut jmt2 = JmtTree::new();
        for (k, v) in &trees_with_case[2] {
            jmt2.insert_raw(k, v);
        }
        let roots_case = [r0_arr[0], r0_arr[1], jmt2.root(), r0_arr[3]];

        let hdr1 = BlockHeader {
            genesis_hash: gh,
            block_height: 1,
            prev_block_hash: roots0.genesis_state_hash,
            orig_proposer_id: nid,
            orig_round: 0,
            timestamp_utc: 1_700_000_060,
            body_hash: sha256(b"r3b02-b1"),
            proposer_bls_reveal: bls.sign_pop(b"r3b02-s1"),
            roster_merkle_root: r0_arr[0],
            stubs_merkle_root: r0_arr[1],
            goals_state_merkle_root: r0_arr[2],
            gas_state_merkle_root: r0_arr[3],
            next_block_seed: sha256(b"r3b02-seed1"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc1 = sign_header_fc(&hdr1, 0, &kp, Network::Devnet, &gh);
        let hdr2 = BlockHeader {
            genesis_hash: gh,
            block_height: 2,
            prev_block_hash: hdr1.header_hash(),
            orig_proposer_id: nid,
            orig_round: 0,
            timestamp_utc: 1_700_000_120,
            body_hash: sha256(b"r3b02-b2"),
            proposer_bls_reveal: bls.sign_pop(b"r3b02-s2"),
            roster_merkle_root: roots_case[0],
            stubs_merkle_root: roots_case[1],
            goals_state_merkle_root: roots_case[2],
            gas_state_merkle_root: roots_case[3],
            next_block_seed: sha256(b"r3b02-seed2"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc2 = sign_header_fc(&hdr2, 0, &kp, Network::Devnet, &gh);

        let base_cp = StateSnapshotPayload {
            anchor_header: SnapshotAnchorHeader::Block {
                header: hdr2.clone(),
                finality_cert: fc2.clone(),
                recovery_bundle: vec![],
            },
            state_trees: SnapshotStateTrees {
                trees: trees_with_case,
            },
            certified_lookback_window: SnapshotLookbackWindow {
                headers_sorted: vec![(hdr1, fc1), (hdr2.clone(), fc2)],
                rosters_sorted: vec![
                    (0, trees0[0].clone()),
                    (1, trees0[0].clone()),
                    (2, trees0[0].clone()),
                ],
            },
            active_auxiliary_payloads: SnapshotAuxiliaryPayloads {
                open_goal_statements: vec![("g0".into(), stmt.to_vec())],
                active_case_evidence: vec![],
            },
            archivable_metadata_index: vec![],
        };

        let verify_cp = |p: &StateSnapshotPayload| {
            let raw = p.encode_canonical();
            let (chunks, hashes) = split_snapshot_chunks(&raw, 65_536);
            let man = StateSnapshotManifest {
                version: SNAPSHOT_VERSION_V1,
                network: Network::Devnet,
                genesis_hash: gh,
                height: 2,
                block_header_hash: hdr2.header_hash(),
                state_roots: roots_case,
                chunk_size_bytes: 65_536,
                total_payload_bytes: raw.len() as u64,
                chunk_hashes: hashes,
            };
            let msha = man.manifest_sha256();
            verify_snapshot_payload(
                &man,
                &msha,
                Network::Devnet,
                &gh,
                &genesis.genesis_seed,
                &roots0.roster_merkle_root_0,
                &chunks,
                &params,
                &LipRegistry::new(),
            )
        };

        // 1. Keying active_case_evidence by an active 0x24 case_id (not matching any role=5
        //    archivable item) MUST be REJECTED (closes R3B-02 unverified bypass)!
        let mut cp_case_id_bypass = base_cp.clone();
        cp_case_id_bypass.active_auxiliary_payloads.active_case_evidence =
            vec![(case_id, vec![(0, b"unverified garbage bytes".to_vec())])];
        assert!(matches!(
            verify_cp(&cp_case_id_bypass),
            Err(SnapshotError::AuxiliaryHashMismatch(_))
        ));

        // 2. Valid role=5 challenge evidence totaling exact 384 KiB (256 KiB + 128 KiB) PASSES!
        let chal_tx_cid = sha256(b"r3b02-challenge-tx");
        let blob_256k = vec![0xA5u8; MAX_BLOB_RAW_BYTES as usize];
        let blob_128k = vec![0x5Au8; (MAX_CHALLENGE_TOTAL_RAW_BYTES as usize) - (MAX_BLOB_RAW_BYTES as usize)];
        let item0 = ArchivableItem {
            tx_cid: chal_tx_cid,
            blob_index: 0,
            content_role: 5,
            raw_bytes: blob_256k.len() as u32,
            chunk_root: chunk_root(&blob_256k).unwrap(),
        };
        let item1_exact = ArchivableItem {
            tx_cid: chal_tx_cid,
            blob_index: 1,
            content_role: 5,
            raw_bytes: blob_128k.len() as u32,
            chunk_root: chunk_root(&blob_128k).unwrap(),
        };
        let mut cp_exact_384k = base_cp.clone();
        cp_exact_384k.archivable_metadata_index = vec![(1, item0.clone()), (1, item1_exact)];
        cp_exact_384k.active_auxiliary_payloads.active_case_evidence = vec![(
            chal_tx_cid,
            vec![(0, blob_256k.clone()), (1, blob_128k)],
        )];
        verify_cp(&cp_exact_384k).unwrap();

        // 3. Challenge evidence totaling 384 KiB + 1 byte (each blob individually <= 256 KiB and
        //    matching archivable_metadata_index) MUST be REJECTED!
        let blob_128k_plus_1 =
            vec![0x5Bu8; (MAX_CHALLENGE_TOTAL_RAW_BYTES as usize) - (MAX_BLOB_RAW_BYTES as usize) + 1];
        let item1_over = ArchivableItem {
            tx_cid: chal_tx_cid,
            blob_index: 1,
            content_role: 5,
            raw_bytes: blob_128k_plus_1.len() as u32,
            chunk_root: chunk_root(&blob_128k_plus_1).unwrap(),
        };
        let mut cp_over_384k = base_cp.clone();
        cp_over_384k.archivable_metadata_index = vec![(1, item0), (1, item1_over)];
        cp_over_384k.active_auxiliary_payloads.active_case_evidence = vec![(
            chal_tx_cid,
            vec![(0, blob_256k), (1, blob_128k_plus_1)],
        )];
        assert!(matches!(
            verify_cp(&cp_over_384k),
            Err(SnapshotError::AuxiliaryHashMismatch(_))
        ));

        // 4. Non-role=5 archivable item at active filed_block MUST be REJECTED!
        let non_role5_tx = sha256(b"r3b02-non-role5");
        let small_raw = b"theorem x : True := trivial\n".to_vec();
        let non_role5_item = ArchivableItem {
            tx_cid: non_role5_tx,
            blob_index: 0,
            content_role: 1,
            raw_bytes: small_raw.len() as u32,
            chunk_root: chunk_root(&small_raw).unwrap(),
        };
        let mut cp_non_role5 = base_cp.clone();
        cp_non_role5.archivable_metadata_index = vec![(1, non_role5_item)];
        cp_non_role5.active_auxiliary_payloads.active_case_evidence =
            vec![(non_role5_tx, vec![(0, small_raw.clone())])];
        assert!(matches!(
            verify_cp(&cp_non_role5),
            Err(SnapshotError::AuxiliaryHashMismatch(_))
        ));

        // 5. Role=5 archivable item at a block height NOT matching any active case's filed_block MUST be REJECTED!
        let wrong_h_item = ArchivableItem {
            tx_cid: non_role5_tx,
            blob_index: 0,
            content_role: 5,
            raw_bytes: small_raw.len() as u32,
            chunk_root: chunk_root(&small_raw).unwrap(),
        };
        let mut cp_wrong_h = base_cp;
        cp_wrong_h.archivable_metadata_index = vec![(2, wrong_h_item)];
        cp_wrong_h.active_auxiliary_payloads.active_case_evidence =
            vec![(non_role5_tx, vec![(0, small_raw)])];
        assert!(matches!(
            verify_cp(&cp_wrong_h),
            Err(SnapshotError::AuxiliaryHashMismatch(_))
        ));
    }
}
