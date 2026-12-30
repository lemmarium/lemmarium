//! Parallel cold-start catalog bundles (`GoalBundle` & `StubBundle`, `SPEC-05 §4.2`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lemmarium_crypto::{Hash32, sha256};

use crate::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor};
use crate::merkle::JmtTree;
use crate::snapshot::{
    ChunkAssemblyError, MAX_SNAPSHOT_CHUNK_BYTES, RawKvLeaf, SNAPSHOT_VERSION_V1,
    decode_kv_list_strict, encode_kv_list, verify_and_assemble_chunks,
};
use crate::state_leaves::{GoalLeaf, PREFIX_GOAL, PREFIX_STUB, StubLeaf};
use crate::types::{Network, TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT};

// ---------------------------------------------------------------------------
// 2. Parallel Cold-Start Catalog Bundles (`GoalBundle` & `StubBundle`, `SPEC-05 §4.2`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleError {
    InvalidChunkCount { expected: usize, actual: usize },
    InvalidChunkSize { index: usize, expected: usize, actual: usize },
    ChunkHashMismatch(usize),
    DecompressionFailed(String),
    Cbor(CborError),
    AnchorMismatch(&'static str),
    MerkleRootMismatch(&'static str),
    ContentHashMismatch(&'static str),
    CountMismatch(&'static str),
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for BundleError {}

impl From<CborError> for BundleError {
    fn from(e: CborError) -> Self {
        Self::Cbor(e)
    }
}

fn map_chunk_err(e: ChunkAssemblyError) -> BundleError {
    match e {
        ChunkAssemblyError::InvalidChunkCount { expected, actual } => {
            BundleError::InvalidChunkCount { expected, actual }
        }
        ChunkAssemblyError::InvalidChunkSize {
            index,
            expected,
            actual,
        } => BundleError::InvalidChunkSize {
            index,
            expected,
            actual,
        },
        ChunkAssemblyError::ChunkHashMismatch(idx) => BundleError::ChunkHashMismatch(idx),
    }
}

/// 11-element Canonical CBOR `GoalBundleManifest` (`SPEC-05 §4.2 #1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoalBundleManifest {
    pub version: u8,
    pub network: Network,
    pub genesis_hash: Hash32,
    pub height: u64,
    pub block_header_hash: Hash32,
    pub goals_state_merkle_root: Hash32,
    pub goal_count: u64,
    pub open_goal_count: u64,
    pub chunk_size_bytes: u32,
    pub total_payload_bytes: u64,
    pub chunk_hashes: Vec<Hash32>,
}

impl GoalBundleManifest {
    pub fn manifest_sha256(&self) -> Hash32 {
        sha256(&self.encode_canonical())
    }
}

impl CanonicalCbor for GoalBundleManifest {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.version as u64),
            CborValue::uint(self.network as u8 as u64),
            CborValue::hash32(&self.genesis_hash),
            CborValue::uint(self.height),
            CborValue::hash32(&self.block_header_hash),
            CborValue::hash32(&self.goals_state_merkle_root),
            CborValue::uint(self.goal_count),
            CborValue::uint(self.open_goal_count),
            CborValue::uint(self.chunk_size_bytes as u64),
            CborValue::uint(self.total_payload_bytes),
            CborValue::Array(self.chunk_hashes.iter().map(CborValue::hash32).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(11)?;
        let version = a[0].as_u8()?;
        if version != SNAPSHOT_VERSION_V1 {
            return Err(CborError::InvalidVariant(version as u64));
        }
        let network = Network::try_from(a[1].as_u8()?)?;
        let chunk_size_bytes = a[8].as_u32()?;
        if chunk_size_bytes == 0 || chunk_size_bytes > MAX_SNAPSHOT_CHUNK_BYTES {
            return Err(CborError::ConstraintViolation(
                "GoalBundleManifest chunk_size_bytes must be 1..=1_048_576",
            ));
        }
        let total_payload_bytes = a[9].as_u64()?;
        if total_payload_bytes == 0 {
            return Err(CborError::ConstraintViolation(
                "GoalBundleManifest total_payload_bytes must be >= 1",
            ));
        }
        let mut chunk_hashes = Vec::new();
        for ch in a[10].as_array()? {
            chunk_hashes.push(ch.as_hash32()?);
        }
        let expected_chunks = total_payload_bytes.div_ceil(chunk_size_bytes as u64);
        if (chunk_hashes.len() as u64) != expected_chunks {
            return Err(CborError::ConstraintViolation(
                "GoalBundleManifest chunk_hashes len mismatch",
            ));
        }
        Ok(Self {
            version,
            network,
            genesis_hash: a[2].as_hash32()?,
            height: a[3].as_u64()?,
            block_header_hash: a[4].as_hash32()?,
            goals_state_merkle_root: a[5].as_hash32()?,
            goal_count: a[6].as_u64()?,
            open_goal_count: a[7].as_u64()?,
            chunk_size_bytes,
            total_payload_bytes,
            chunk_hashes,
        })
    }
}

/// 2-element Canonical CBOR `GoalBundlePayload` (Zstd-compressed before chunking, `SPEC-05 §4.2 #1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoalBundlePayload {
    pub tree2_leaves_sorted: Vec<RawKvLeaf>,
    pub open_goal_statements_sorted: Vec<(String, Vec<u8>)>,
}

impl CanonicalCbor for GoalBundlePayload {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            encode_kv_list(&self.tree2_leaves_sorted),
            CborValue::Array(
                self.open_goal_statements_sorted
                    .iter()
                    .map(|(gid, raw)| {
                        CborValue::Array(vec![
                            CborValue::text(gid.clone()),
                            CborValue::bytes(raw.clone()),
                        ])
                    })
                    .collect(),
            ),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let tree2_leaves_sorted = decode_kv_list_strict(&a[0])?;
        let mut open_goal_statements_sorted: Vec<(String, Vec<u8>)> = Vec::new();
        for item in a[1].as_array()? {
            let p = item.as_array_exact(2)?;
            let gid = String::from(p[0].as_str()?);
            if let Some((prev, _)) = open_goal_statements_sorted.last()
                && prev.as_bytes() >= gid.as_bytes()
            {
                return Err(CborError::ConstraintViolation(
                    "open_goal_statements_sorted not strictly ascending",
                ));
            }
            open_goal_statements_sorted.push((gid, p[1].as_bytes()?.to_vec()));
        }
        Ok(Self {
            tree2_leaves_sorted,
            open_goal_statements_sorted,
        })
    }
}

/// Zero-trust client verification of a downloaded `GoalBundle` (`SPEC-05 §4.2 #1`).
///
/// Rejects any untrusted mirror that alters 1 lemma of escrow, drops an open goal,
/// or serves a mismatched statement!
#[allow(clippy::too_many_arguments)]
pub fn verify_goal_bundle<FDecomp>(
    manifest: &GoalBundleManifest,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
    expected_height: u64,
    expected_header_hash: &Hash32,
    expected_goals_root: &Hash32,
    chunks: &[Vec<u8>],
    decompress_zstd: FDecomp,
) -> Result<GoalBundlePayload, BundleError>
where
    FDecomp: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
{
    if manifest.network != expected_network
        || &manifest.genesis_hash != expected_genesis_hash
        || manifest.height != expected_height
        || &manifest.block_header_hash != expected_header_hash
        || &manifest.goals_state_merkle_root != expected_goals_root
    {
        return Err(BundleError::AnchorMismatch(
            "GoalBundleManifest does not match trusted BlockHeader",
        ));
    }

    let compressed = verify_and_assemble_chunks(
        manifest.chunk_size_bytes,
        manifest.total_payload_bytes,
        &manifest.chunk_hashes,
        chunks,
    )
    .map_err(map_chunk_err)?;
    let raw_cbor = decompress_zstd(&compressed).map_err(BundleError::DecompressionFailed)?;
    let payload = GoalBundlePayload::decode_canonical(&raw_cbor)?;

    // Recompute exact 256-bit JMT root for Tree 2
    let mut jmt = JmtTree::new();
    let mut goal_count = 0u64;
    let mut open_goals: BTreeMap<Vec<u8>, Hash32> = BTreeMap::new();
    for (k, v) in &payload.tree2_leaves_sorted {
        jmt.insert_raw(k, v);
        if k.len() > 1 && k[0] == PREFIX_GOAL {
            goal_count += 1;
            let cv = decode_strict_cbor(v)?;
            let gl = GoalLeaf::from_cbor(&cv)?;
            if matches!(
                gl.status,
                GoalLeaf::STATUS_OPEN
                    | GoalLeaf::STATUS_REOPENED
                    | GoalLeaf::STATUS_PENDING_SUPERSEDE
            ) {
                open_goals.insert(k[1..].to_vec(), gl.statement_cid);
            }
        }
    }
    if &jmt.root() != expected_goals_root {
        return Err(BundleError::MerkleRootMismatch(
            "GoalBundle Tree 2 JMT root != goals_state_merkle_root",
        ));
    }
    if goal_count != manifest.goal_count || (open_goals.len() as u64) != manifest.open_goal_count {
        return Err(BundleError::CountMismatch(
            "GoalBundleManifest goal_count / open_goal_count mismatch",
        ));
    }

    // Every OPEN / REOPENED / PENDING_SUPERSEDE goal must have a verified statement_cid match
    let mut seen_open = 0usize;
    for (gid, stmt_raw) in &payload.open_goal_statements_sorted {
        let Some(expected_cid) = open_goals.get(gid.as_bytes()) else {
            return Err(BundleError::ContentHashMismatch(
                "GoalBundle statement references non-open or unknown goal_id",
            ));
        };
        if &sha256(stmt_raw) != expected_cid {
            return Err(BundleError::ContentHashMismatch(
                "GoalBundle SHA256(statement) != 0x21.statement_cid",
            ));
        }
        seen_open += 1;
    }
    if seen_open != open_goals.len() {
        return Err(BundleError::ContentHashMismatch(
            "GoalBundle missing one or more open goal statements",
        ));
    }

    Ok(payload)
}

/// 10-element Canonical CBOR `StubBundleManifest` (`SPEC-05 §4.2 #2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubBundleManifest {
    pub version: u8,
    pub network: Network,
    pub genesis_hash: Hash32,
    pub height: u64,
    pub block_header_hash: Hash32,
    pub stubs_merkle_root: Hash32,
    pub active_stub_count: u64,
    pub chunk_size_bytes: u32,
    pub total_payload_bytes: u64,
    pub chunk_hashes: Vec<Hash32>,
}

impl StubBundleManifest {
    pub fn manifest_sha256(&self) -> Hash32 {
        sha256(&self.encode_canonical())
    }
}

impl CanonicalCbor for StubBundleManifest {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.version as u64),
            CborValue::uint(self.network as u8 as u64),
            CborValue::hash32(&self.genesis_hash),
            CborValue::uint(self.height),
            CborValue::hash32(&self.block_header_hash),
            CborValue::hash32(&self.stubs_merkle_root),
            CborValue::uint(self.active_stub_count),
            CborValue::uint(self.chunk_size_bytes as u64),
            CborValue::uint(self.total_payload_bytes),
            CborValue::Array(self.chunk_hashes.iter().map(CborValue::hash32).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(10)?;
        let version = a[0].as_u8()?;
        if version != SNAPSHOT_VERSION_V1 {
            return Err(CborError::InvalidVariant(version as u64));
        }
        let network = Network::try_from(a[1].as_u8()?)?;
        let chunk_size_bytes = a[7].as_u32()?;
        if chunk_size_bytes == 0 || chunk_size_bytes > MAX_SNAPSHOT_CHUNK_BYTES {
            return Err(CborError::ConstraintViolation(
                "StubBundleManifest chunk_size_bytes must be 1..=1_048_576",
            ));
        }
        let total_payload_bytes = a[8].as_u64()?;
        if total_payload_bytes == 0 {
            return Err(CborError::ConstraintViolation(
                "StubBundleManifest total_payload_bytes must be >= 1",
            ));
        }
        let mut chunk_hashes = Vec::new();
        for ch in a[9].as_array()? {
            chunk_hashes.push(ch.as_hash32()?);
        }
        let expected_chunks = total_payload_bytes.div_ceil(chunk_size_bytes as u64);
        if (chunk_hashes.len() as u64) != expected_chunks {
            return Err(CborError::ConstraintViolation(
                "StubBundleManifest chunk_hashes len mismatch",
            ));
        }
        Ok(Self {
            version,
            network,
            genesis_hash: a[2].as_hash32()?,
            height: a[3].as_u64()?,
            block_header_hash: a[4].as_hash32()?,
            stubs_merkle_root: a[5].as_hash32()?,
            active_stub_count: a[6].as_u64()?,
            chunk_size_bytes,
            total_payload_bytes,
            chunk_hashes,
        })
    }
}

/// 3-element Canonical CBOR `StubBundlePayload` (Zstd-compressed before chunking, `SPEC-05 §4.2 #2`, `R2D-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubBundlePayload {
    pub tree1_leaves_sorted: Vec<RawKvLeaf>,
    pub active_stubs_sorted: Vec<(Hash32, Vec<u8>)>,
    pub active_stub_axioms_sorted: Vec<(Hash32, Vec<String>)>,
}

impl CanonicalCbor for StubBundlePayload {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            encode_kv_list(&self.tree1_leaves_sorted),
            CborValue::Array(
                self.active_stubs_sorted
                    .iter()
                    .map(|(cid, stub_utf8)| {
                        CborValue::Array(vec![
                            CborValue::hash32(cid),
                            CborValue::bytes(stub_utf8.clone()),
                        ])
                    })
                    .collect(),
            ),
            CborValue::Array(
                self.active_stub_axioms_sorted
                    .iter()
                    .map(|(cid, axioms)| {
                        CborValue::Array(vec![
                            CborValue::hash32(cid),
                            CborValue::Array(
                                axioms
                                    .iter()
                                    .cloned()
                                    .map(CborValue::Text)
                                    .collect(),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(3)?;
        let tree1_leaves_sorted = decode_kv_list_strict(&a[0])?;
        let mut active_stubs_sorted: Vec<(Hash32, Vec<u8>)> = Vec::new();
        for item in a[1].as_array()? {
            let p = item.as_array_exact(2)?;
            let cid = p[0].as_hash32()?;
            if let Some((prev, _)) = active_stubs_sorted.last()
                && *prev >= cid
            {
                return Err(CborError::ConstraintViolation(
                    "active_stubs_sorted not strictly ascending by tx_cid",
                ));
            }
            active_stubs_sorted.push((cid, p[1].as_bytes()?.to_vec()));
        }
        let mut active_stub_axioms_sorted: Vec<(Hash32, Vec<String>)> = Vec::new();
        for item in a[2].as_array()? {
            let p = item.as_array_exact(2)?;
            let cid = p[0].as_hash32()?;
            if let Some((prev, _)) = active_stub_axioms_sorted.last()
                && *prev >= cid
            {
                return Err(CborError::ConstraintViolation(
                    "active_stub_axioms_sorted not strictly ascending by tx_cid",
                ));
            }
            let ax_arr = p[1].as_array()?;
            if ax_arr.len() > 16 {
                return Err(CborError::ConstraintViolation(
                    "active_stub_axioms entry exceeds 16 axioms",
                ));
            }
            let mut axioms: Vec<String> = Vec::with_capacity(ax_arr.len());
            for ax_v in ax_arr {
                let ax = ax_v.as_str()?;
                if ax.is_empty() || ax.len() > 128 {
                    return Err(CborError::ConstraintViolation(
                        "active_stub_axioms name must be 1..=128 B",
                    ));
                }
                if let Some(prev_ax) = axioms.last()
                    && prev_ax.as_bytes() >= ax.as_bytes()
                {
                    return Err(CborError::ConstraintViolation(
                        "active_stub_axioms names not strictly ascending deduplicated",
                    ));
                }
                axioms.push(ax.to_string());
            }
            active_stub_axioms_sorted.push((cid, axioms));
        }
        Ok(Self {
            tree1_leaves_sorted,
            active_stubs_sorted,
            active_stub_axioms_sorted,
        })
    }
}

/// Zero-trust client verification of a downloaded `StubBundle` (`SPEC-05 §4.2 #2`).
///
/// Recomputes `JmtTree(tree1_leaves_sorted).root() == stubs_merkle_root` and verifies EVERY
/// active un-superseded `0x11` stub body matches `SHA256(stub_lean) == 0x11[tx_cid].stub_cid_opt`.
#[allow(clippy::too_many_arguments)]
pub fn verify_stub_bundle<FDecomp>(
    manifest: &StubBundleManifest,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
    expected_height: u64,
    expected_header_hash: &Hash32,
    expected_stubs_root: &Hash32,
    chunks: &[Vec<u8>],
    decompress_zstd: FDecomp,
) -> Result<StubBundlePayload, BundleError>
where
    FDecomp: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
{
    if manifest.network != expected_network
        || &manifest.genesis_hash != expected_genesis_hash
        || manifest.height != expected_height
        || &manifest.block_header_hash != expected_header_hash
        || &manifest.stubs_merkle_root != expected_stubs_root
    {
        return Err(BundleError::AnchorMismatch(
            "StubBundleManifest does not match trusted BlockHeader",
        ));
    }

    let compressed = verify_and_assemble_chunks(
        manifest.chunk_size_bytes,
        manifest.total_payload_bytes,
        &manifest.chunk_hashes,
        chunks,
    )
    .map_err(map_chunk_err)?;
    let raw_cbor = decompress_zstd(&compressed).map_err(BundleError::DecompressionFailed)?;
    let payload = StubBundlePayload::decode_canonical(&raw_cbor)?;

    // Two-pass collection: decode all 0x11 leaves and identify which 0x03 patches are actively
    // referenced by healthy 0x01 roots (excluding superseded historical 0x03 patches).
    let mut jmt = JmtTree::new();
    let mut stubs: BTreeMap<Hash32, StubLeaf> = BTreeMap::new();
    let mut referenced_patches: BTreeSet<Hash32> = BTreeSet::new();
    for (k, v) in &payload.tree1_leaves_sorted {
        jmt.insert_raw(k, v);
        if k.len() == 33 && k[0] == PREFIX_STUB {
            let mut cid = [0u8; 32];
            cid.copy_from_slice(&k[1..33]);
            let cv = decode_strict_cbor(v)?;
            let leaf = StubLeaf::from_cbor(&cv)?;
            if leaf.tx_kind == TAG_TX_PROOF_SUBMIT
                && leaf.is_healthy()
                && let Some(patch_cid) = leaf.active_patch_cid_opt
            {
                referenced_patches.insert(patch_cid);
            }
            stubs.insert(cid, leaf);
        }
    }
    let mut required_stub_cids: BTreeMap<Hash32, Hash32> = BTreeMap::new();
    for (cid, leaf) in &stubs {
        if !leaf.is_healthy() || leaf.active_patch_cid_opt.is_some() {
            continue;
        }
        let Some(scid) = leaf.stub_cid_opt else {
            continue;
        };
        match leaf.tx_kind {
            TAG_TX_PROOF_SUBMIT => {
                required_stub_cids.insert(*cid, scid);
            }
            TAG_TX_PROOF_PATCH if referenced_patches.contains(cid) => {
                required_stub_cids.insert(*cid, scid);
            }
            _ => {}
        }
    }
    if &jmt.root() != expected_stubs_root {
        return Err(BundleError::MerkleRootMismatch(
            "StubBundle Tree 1 JMT root != stubs_merkle_root",
        ));
    }
    if (required_stub_cids.len() as u64) != manifest.active_stub_count {
        return Err(BundleError::CountMismatch(
            "StubBundleManifest active_stub_count mismatch",
        ));
    }

    let mut seen_active = 0usize;
    for (cid, stub_utf8) in &payload.active_stubs_sorted {
        let Some(expected_scid) = required_stub_cids.get(cid) else {
            return Err(BundleError::ContentHashMismatch(
                "StubBundle contains stub for inactive/superseded/unknown tx_cid",
            ));
        };
        if &sha256(stub_utf8) != expected_scid {
            return Err(BundleError::ContentHashMismatch(
                "StubBundle SHA256(stub_lean) != 0x11.stub_cid_opt",
            ));
        }
        seen_active += 1;
    }
    if seen_active != required_stub_cids.len() {
        return Err(BundleError::ContentHashMismatch(
            "StubBundle missing one or more active Stub.lean payloads",
        ));
    }
    if payload.active_stub_axioms_sorted.len() != payload.active_stubs_sorted.len()
        || payload
            .active_stub_axioms_sorted
            .iter()
            .zip(payload.active_stubs_sorted.iter())
            .any(|((ax_cid, _), (st_cid, _))| ax_cid != st_cid)
    {
        return Err(BundleError::CountMismatch(
            "StubBundle active_stub_axioms_sorted keys must match active_stubs_sorted 1-to-1",
        ));
    }

    Ok(payload)
}
