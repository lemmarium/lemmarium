//! `SPEC-05 §4.2 & §5`: Zero-Trust `GoalBundle` / `StubBundle` Catalog Schemas,
//! Wallet Concurrency Window `W(w)`, Static Source/Namespace Preflight Rules,
//! and Pure `#![no_std]` Light-Client 256-bit JMT Stub Verification.
//!
//! Strictly `#![no_std] + alloc`, zero async, zero IO, zero RNG, `wasm32-unknown-unknown` clean!

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lemmarium_crypto::{Hash32, NodeId, WalletId, sha256, verify_auth_sig};

use crate::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor};
use crate::executor::select_committee;
use crate::lean_canon::{MAX_INTERP_DEPTH, is_ident_cont};
use crate::merkle::{JmtTree, SmtProof, jmt_verify_inclusion, jmt_verify_non_existence};
use crate::params::ProtocolParams;
use crate::snapshot::{
    ChunkAssemblyError, MAX_SNAPSHOT_CHUNK_BYTES, RawKvLeaf, SNAPSHOT_VERSION_V1,
    decode_kv_list_strict, encode_kv_list, verify_and_assemble_chunks,
};
use crate::state_leaves::{
    GoalLeaf, PREFIX_DA_CONFIRMED, PREFIX_GOAL, PREFIX_REJECT, PREFIX_STUB, RosterNodeLeaf,
    StubLeaf, U64Leaf, key_hash32,
};
use crate::types::{
    BlockHeader, CommitteeOutcome, Lemma, Network, TAG_TX_GOAL_CREATE, TAG_TX_GOAL_DECOMPOSE,
    TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, TxExecutionRecord, is_valid_lean_module_name,
};

// ---------------------------------------------------------------------------
// 1. Wallet Concurrency Window `W(w)` (`LEMMARIUM-WHITEPAPER §10.7`, `SPEC-05 §3.3`)
// ---------------------------------------------------------------------------

/// Local pending compile concurrency cap `W(w) = min(16, max(1, floor(balance / (60 * base_rate))))`.
#[inline]
pub fn wallet_concurrency_window(balance_lemma: Lemma, block_base_rate: Lemma) -> u64 {
    let denom = 60u128.saturating_mul(block_base_rate.max(1) as u128);
    let slots = (balance_lemma as u128) / denom;
    (slots.clamp(1, 16)) as u64
}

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

// ---------------------------------------------------------------------------
// 3. Light-Client Stub Freshness & 256-bit JMT Verification (`SPEC-05 §5`)
// ---------------------------------------------------------------------------

/// Strict priority state classification (`SPEC-05 §5`, `N02`):
/// `REVOKED > TAINTED > HEALED > FINALIZED > PRECONFIRMED > UNKNOWN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StubStateStatus {
    Revoked,
    Tainted,
    Healed,
    Finalized,
    Preconfirmed,
    Unknown,
}

impl StubStateStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "REVOKED",
            Self::Tainted => "TAINTED",
            Self::Healed => "HEALED",
            Self::Finalized => "FINALIZED",
            Self::Preconfirmed => "PRECONFIRMED",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn from_stub_leaf(leaf: &StubLeaf) -> Self {
        if leaf.status == StubLeaf::STATUS_REVOKED_UNSOUND {
            Self::Revoked
        } else if leaf.status == StubLeaf::STATUS_TAINTED || !leaf.taint_reasons_sorted.is_empty() {
            Self::Tainted
        } else if leaf.status == StubLeaf::STATUS_HEALED {
            Self::Healed
        } else {
            Self::Finalized
        }
    }
}

/// Freshness indicator mandated by `SPEC-05 §5 (N02)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FreshnessStatus {
    Fresh,
    StaleHeader { reason: String },
    UnconfirmedFreshness { at_height: u64 },
}

/// Evaluate `SPEC-05 §5` freshness rule against local clock and optional independent peer tip.
pub fn check_header_freshness(
    header: &BlockHeader,
    now_utc: u64,
    block_duration_sec: u64,
    independent_peer_tip_opt: Option<u64>,
) -> FreshnessStatus {
    if let Some(peer_tip) = independent_peer_tip_opt
        && peer_tip > header.block_height.saturating_add(10)
    {
        return FreshnessStatus::StaleHeader {
            reason: alloc::format!(
                "STALE_HEADER: local H_tip {} lags independent peer tip {} by > 10 blocks",
                header.block_height,
                peer_tip
            ),
        };
    }
    let max_age = 10u64.saturating_mul(block_duration_sec.max(1));
    if header.timestamp_utc > 0 && now_utc > header.timestamp_utc.saturating_add(max_age) {
        return FreshnessStatus::StaleHeader {
            reason: alloc::format!(
                "STALE_HEADER: Block #{} timestamp {} lags local wall clock {} by > {}s",
                header.block_height,
                header.timestamp_utc,
                now_utc,
                max_age
            ),
        };
    }
    if independent_peer_tip_opt.is_none() {
        return FreshnessStatus::UnconfirmedFreshness {
            at_height: header.block_height,
        };
    }
    FreshnessStatus::Fresh
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LightStubVerifyError {
    MissingSmtProof,
    InvalidInclusionProof(&'static str),
    InvalidNonExistenceProof,
    StatusMismatch {
        claimed: StubStateStatus,
        derived: StubStateStatus,
    },
    UnexpectedNonNullStubForGoalTx,
    MissingStubBody,
    StubHashMismatch,
    MissingPatchProofOrLeaf,
    InvalidPatchLeaf(&'static str),
    InvalidDaProof,
    InvalidPreconfirmCert(&'static str),
}

impl fmt::Display for LightStubVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for LightStubVerifyError {}

/// Complete untrusted RPC payload passed into `verify_light_stub_response`.
pub struct LightStubResponse<'a> {
    pub tx_cid: Hash32,
    pub claimed_status: StubStateStatus,
    pub stub_leaf_opt: Option<&'a StubLeaf>,
    pub stub_lean_utf8_opt: Option<&'a [u8]>,
    pub active_patch_cid_opt: Option<Hash32>,
    pub patch_stub_leaf_opt: Option<&'a StubLeaf>,
    pub da_confirmed_block_opt: Option<u64>,
    pub smt_proof_opt: Option<&'a SmtProof>,
    pub patch_smt_proof_opt: Option<&'a SmtProof>,
    pub da_smt_proof_opt: Option<&'a SmtProof>,
    /// Mandatory `0x15 || tx_cid` non-existence proof when verifying a `PRECONFIRMED` (`0x80`) stub.
    pub reject_smt_proof_opt: Option<&'a SmtProof>,
    pub preconfirm_record_opt: Option<&'a TxExecutionRecord>,
}

/// Optional anchor context required ONLY when verifying a `PRECONFIRMED` (`0x80`) stub.
pub struct PreconfirmAnchor<'a> {
    pub network: Network,
    pub genesis_hash: Hash32,
    pub chain_context_hash: Hash32,
    pub block_ref: u64,
    pub roster_at_ref: &'a BTreeMap<NodeId, RosterNodeLeaf>,
    pub seed_at_ref: Hash32,
    pub params_at_ref: &'a ProtocolParams,
}

/// Zero-trust verified light-client outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedLightStub {
    pub tx_cid: Hash32,
    pub effective_cid: Hash32,
    pub status: StubStateStatus,
    pub at_height: u64,
    pub da_confirmed_block_opt: Option<u64>,
}

/// Execute complete `SPEC-05 §5` light-client JMT + patch-chain + DA + `0x80` preconfirm verification!
pub fn verify_light_stub_response(
    trusted_header: &BlockHeader,
    resp: &LightStubResponse<'_>,
    verify_stub_body: bool,
    preconfirm_anchor: Option<&PreconfirmAnchor<'_>>,
) -> Result<VerifiedLightStub, LightStubVerifyError> {
    let stubs_root = &trusted_header.stubs_merkle_root;
    let orig_key = key_hash32(PREFIX_STUB, &resp.tx_cid);

    match resp.stub_leaf_opt {
        None => {
            // Must verify non-existence in `stubs_merkle_root` via 2-branch `SmtProof`!
            let smt = resp
                .smt_proof_opt
                .ok_or(LightStubVerifyError::MissingSmtProof)?;
            if !jmt_verify_non_existence(stubs_root, &orig_key, smt) {
                return Err(LightStubVerifyError::InvalidNonExistenceProof);
            }
            if let Some(rec) = resp.preconfirm_record_opt {
                if resp.claimed_status != StubStateStatus::Preconfirmed {
                    return Err(LightStubVerifyError::StatusMismatch {
                        claimed: resp.claimed_status,
                        derived: StubStateStatus::Preconfirmed,
                    });
                }
                // Must also prove non-existence of `0x15 || tx_cid` (cannot preconfirm an already-rejected tx!)
                let rej_smt = resp
                    .reject_smt_proof_opt
                    .ok_or(LightStubVerifyError::MissingSmtProof)?;
                let rej_key = key_hash32(PREFIX_REJECT, &resp.tx_cid);
                if !jmt_verify_non_existence(stubs_root, &rej_key, rej_smt) {
                    return Err(LightStubVerifyError::InvalidNonExistenceProof);
                }
                let anchor = preconfirm_anchor.ok_or(
                    LightStubVerifyError::InvalidPreconfirmCert("missing Roster[H_ref] anchor"),
                )?;
                verify_preconfirm_0x80_record(trusted_header, rec, &resp.tx_cid, anchor)?;
                if verify_stub_body
                    && let Some(expected_scid) = rec.outcome_cert.outcome.stub_cid
                {
                    let body = resp
                        .stub_lean_utf8_opt
                        .ok_or(LightStubVerifyError::MissingStubBody)?;
                    if sha256(body) != expected_scid {
                        return Err(LightStubVerifyError::StubHashMismatch);
                    }
                }
                Ok(VerifiedLightStub {
                    tx_cid: resp.tx_cid,
                    effective_cid: resp.tx_cid,
                    status: StubStateStatus::Preconfirmed,
                    at_height: trusted_header.block_height,
                    da_confirmed_block_opt: None,
                })
            } else {
                if resp.claimed_status != StubStateStatus::Unknown {
                    return Err(LightStubVerifyError::StatusMismatch {
                        claimed: resp.claimed_status,
                        derived: StubStateStatus::Unknown,
                    });
                }
                Ok(VerifiedLightStub {
                    tx_cid: resp.tx_cid,
                    effective_cid: resp.tx_cid,
                    status: StubStateStatus::Unknown,
                    at_height: trusted_header.block_height,
                    da_confirmed_block_opt: None,
                })
            }
        }
        Some(orig_leaf) => {
            // 1. Verify inclusion of `0x11 || orig_cid` in `trusted_header.stubs_merkle_root`
            let smt = resp
                .smt_proof_opt
                .ok_or(LightStubVerifyError::MissingSmtProof)?;
            let orig_cbor = orig_leaf.encode_canonical();
            if !jmt_verify_inclusion(stubs_root, &orig_key, &orig_cbor, smt) {
                return Err(LightStubVerifyError::InvalidInclusionProof(
                    "0x11 orig stub proof failed",
                ));
            }
            if !matches!(
                orig_leaf.status,
                StubLeaf::STATUS_CONFIRMED
                    | StubLeaf::STATUS_TAINTED
                    | StubLeaf::STATUS_REVOKED_UNSOUND
                    | StubLeaf::STATUS_HEALED
            ) {
                return Err(LightStubVerifyError::InvalidInclusionProof(
                    "0x11 orig leaf has invalid status discriminant",
                ));
            }
            if !matches!(
                orig_leaf.tx_kind,
                TAG_TX_PROOF_SUBMIT
                    | TAG_TX_PROOF_PATCH
                    | TAG_TX_GOAL_CREATE
                    | TAG_TX_GOAL_DECOMPOSE
            ) {
                return Err(LightStubVerifyError::InvalidInclusionProof(
                    "0x11 orig leaf has unknown tx_kind",
                ));
            }
            let derived = StubStateStatus::from_stub_leaf(orig_leaf);
            if resp.claimed_status != derived {
                return Err(LightStubVerifyError::StatusMismatch {
                    claimed: resp.claimed_status,
                    derived,
                });
            }
            if derived == StubStateStatus::Revoked && orig_leaf.active_patch_cid_opt.is_some() {
                return Err(LightStubVerifyError::InvalidPatchLeaf(
                    "REVOKED leaf cannot carry active_patch_cid_opt",
                ));
            }
            if matches!(derived, StubStateStatus::Revoked | StubStateStatus::Tainted)
                && resp.stub_lean_utf8_opt.is_some()
            {
                return Err(LightStubVerifyError::InvalidPatchLeaf(
                    "REVOKED or TAINTED response must not carry stub_lean_utf8_opt",
                ));
            }
            if derived == StubStateStatus::Revoked && resp.active_patch_cid_opt.is_some() {
                return Err(LightStubVerifyError::InvalidPatchLeaf(
                    "REVOKED response carries unexpected active_patch_cid_opt",
                ));
            }

            let mut effective_cid = resp.tx_cid;
            if derived == StubStateStatus::Tainted {
                if let Some(patch_cid) = orig_leaf.active_patch_cid_opt {
                    if orig_leaf.tx_kind != TAG_TX_PROOF_SUBMIT {
                        return Err(LightStubVerifyError::InvalidPatchLeaf(
                            "non-0x01 TAINTED leaf has active_patch_cid_opt",
                        ));
                    }
                    if resp.active_patch_cid_opt.is_some()
                        && resp.active_patch_cid_opt != Some(patch_cid)
                    {
                        return Err(LightStubVerifyError::InvalidPatchLeaf(
                            "TAINTED response active_patch_cid_opt mismatch",
                        ));
                    }
                    effective_cid = patch_cid;
                } else if resp.active_patch_cid_opt.is_some() {
                    return Err(LightStubVerifyError::InvalidPatchLeaf(
                        "unpatched TAINTED response carries unexpected active_patch_cid_opt",
                    ));
                }
            }

            // 2. Branch by tx_kind and patch pointer (`SPEC-05 §5`)
            if matches!(derived, StubStateStatus::Finalized | StubStateStatus::Healed) {
                if (derived == StubStateStatus::Healed) != orig_leaf.active_patch_cid_opt.is_some() {
                    return Err(LightStubVerifyError::InvalidPatchLeaf(
                        "active_patch_cid_opt must be Some iff status is HEALED",
                    ));
                }
                if derived == StubStateStatus::Finalized && resp.active_patch_cid_opt.is_some() {
                    return Err(LightStubVerifyError::InvalidPatchLeaf(
                        "non-HEALED response carries unexpected active_patch_cid_opt",
                    ));
                }
                match orig_leaf.tx_kind {
                    TAG_TX_GOAL_CREATE | TAG_TX_GOAL_DECOMPOSE => {
                        if orig_leaf.stub_cid_opt.is_some()
                            || orig_leaf.active_patch_cid_opt.is_some()
                            || resp.stub_lean_utf8_opt.is_some()
                        {
                            return Err(LightStubVerifyError::UnexpectedNonNullStubForGoalTx);
                        }
                    }
                    TAG_TX_PROOF_SUBMIT | TAG_TX_PROOF_PATCH => {
                        if let Some(patch_cid) = orig_leaf.active_patch_cid_opt {
                            if orig_leaf.tx_kind != TAG_TX_PROOF_SUBMIT {
                                return Err(LightStubVerifyError::InvalidPatchLeaf(
                                    "non-0x01 leaf has active_patch_cid_opt",
                                ));
                            }
                            if resp.active_patch_cid_opt != Some(patch_cid) {
                                return Err(LightStubVerifyError::InvalidPatchLeaf(
                                    "response active_patch_cid_opt mismatch",
                                ));
                            }
                            let patch_leaf = resp
                                .patch_stub_leaf_opt
                                .ok_or(LightStubVerifyError::MissingPatchProofOrLeaf)?;
                            let patch_proof = resp
                                .patch_smt_proof_opt
                                .ok_or(LightStubVerifyError::MissingPatchProofOrLeaf)?;
                            let patch_key = key_hash32(PREFIX_STUB, &patch_cid);
                            if !jmt_verify_inclusion(
                                stubs_root,
                                &patch_key,
                                &patch_leaf.encode_canonical(),
                                patch_proof,
                            ) {
                                return Err(LightStubVerifyError::InvalidInclusionProof(
                                    "0x11 patch stub proof failed",
                                ));
                            }
                            if patch_leaf.tx_kind != TAG_TX_PROOF_PATCH
                                || patch_leaf.active_patch_cid_opt.is_some()
                                || patch_leaf.orig_revoked
                                || patch_leaf.status != StubLeaf::STATUS_CONFIRMED
                                || !patch_leaf.taint_reasons_sorted.is_empty()
                                || patch_leaf.exported_decls_hash != orig_leaf.exported_decls_hash
                            {
                                return Err(LightStubVerifyError::InvalidPatchLeaf(
                                    "patch leaf invalid tx_kind, unhealthy, or exported_decls_hash mismatch",
                                ));
                            }
                            if verify_stub_body {
                                let expected_scid = patch_leaf
                                    .stub_cid_opt
                                    .ok_or(LightStubVerifyError::MissingStubBody)?;
                                let body = resp
                                    .stub_lean_utf8_opt
                                    .ok_or(LightStubVerifyError::MissingStubBody)?;
                                if sha256(body) != expected_scid {
                                    return Err(LightStubVerifyError::StubHashMismatch);
                                }
                            }
                            effective_cid = patch_cid;
                        } else if verify_stub_body {
                            let expected_scid = orig_leaf
                                .stub_cid_opt
                                .ok_or(LightStubVerifyError::MissingStubBody)?;
                            let body = resp
                                .stub_lean_utf8_opt
                                .ok_or(LightStubVerifyError::MissingStubBody)?;
                            if sha256(body) != expected_scid {
                                return Err(LightStubVerifyError::StubHashMismatch);
                            }
                        }
                    }
                    _ => unreachable!(),
                }
            }

            // 3. Optional `0x14 || active_cid` DA confirmation proof verification (fail-closed!)
            let verified_da = if let Some(da_block) = resp.da_confirmed_block_opt {
                let da_proof = resp
                    .da_smt_proof_opt
                    .ok_or(LightStubVerifyError::InvalidDaProof)?;
                let da_key = key_hash32(PREFIX_DA_CONFIRMED, &effective_cid);
                let da_val = U64Leaf(da_block).encode_canonical();
                if !jmt_verify_inclusion(stubs_root, &da_key, &da_val, da_proof) {
                    return Err(LightStubVerifyError::InvalidDaProof);
                }
                Some(da_block)
            } else {
                None
            };

            Ok(VerifiedLightStub {
                tx_cid: resp.tx_cid,
                effective_cid,
                status: derived,
                at_height: trusted_header.block_height,
                da_confirmed_block_opt: verified_da,
            })
        }
    }
}

fn verify_preconfirm_0x80_record(
    trusted_header: &BlockHeader,
    rec: &TxExecutionRecord,
    expected_tx_cid: &Hash32,
    anchor: &PreconfirmAnchor<'_>,
) -> Result<(), LightStubVerifyError> {
    if anchor.genesis_hash != trusted_header.genesis_hash {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "anchor genesis_hash mismatch with trusted BlockHeader",
        ));
    }
    if rec.tx_header.network != anchor.network
        || rec.tx_header.chain_context_hash != anchor.chain_context_hash
    {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "tx_header network or chain_context_hash mismatch",
        ));
    }
    if anchor.block_ref != rec.tx_header.block_ref
        || rec.outcome_cert.outcome.block_ref != rec.tx_header.block_ref
    {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "block_ref mismatch between anchor, tx_header, and outcome",
        ));
    }
    if trusted_header.block_height < anchor.block_ref
        || trusted_header.block_height
            > anchor
                .block_ref
                .saturating_add(anchor.params_at_ref.tx_inclusion_window_blocks)
    {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "preconfirm tx outside inclusion window at trusted BlockHeader height",
        ));
    }
    let cid = rec.tx_header.tx_cid();
    if &cid != expected_tx_cid
        || &rec.outcome_cert.outcome.tx_cid != expected_tx_cid
        || rec.outcome_cert.outcome.verdict_kind != CommitteeOutcome::VERDICT_PASS
    {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "tx_cid or PASS verdict mismatch",
        ));
    }
    rec.outcome_cert
        .outcome
        .validate_invariants()
        .map_err(|_| LightStubVerifyError::InvalidPreconfirmCert("invalid outcome invariants"))?;
    if let Some(ref pk) = rec.tx_header.sender_pubkey_opt {
        if pk.derive_wallet_id() != rec.tx_header.sender {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "tx_header sender_pubkey_opt does not derive sender",
            ));
        }
        verify_auth_sig(
            pk,
            &cid,
            &rec.tx_header.sig,
            &anchor.params_at_ref.enabled_sig_algs,
        )
        .map_err(|_| LightStubVerifyError::InvalidPreconfirmCert("invalid tx_header signature"))?;
    }
    let (foundation, cu_declared, expects_stub) = match &rec.tx_header.payload_head {
        crate::types::TxPayloadHead::ProofSubmit {
            foundation,
            compute_units,
            ..
        }
        | crate::types::TxPayloadHead::ProofPatch {
            foundation,
            compute_units,
            ..
        } => (foundation.as_str(), *compute_units, true),
        crate::types::TxPayloadHead::GoalCreate {
            foundation,
            compute_units,
            ..
        }
        | crate::types::TxPayloadHead::GoalDecompose {
            foundation,
            compute_units,
            ..
        } => (foundation.as_str(), *compute_units, false),
        _ => {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "non-compile tx in preconfirm record",
            ));
        }
    };
    if cu_declared == 0 || cu_declared > anchor.params_at_ref.max_tx_cu {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "cu_declared out of bounds",
        ));
    }
    if expects_stub {
        if rec.outcome_cert.outcome.stub_cid.is_none() {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "0x01/0x03 PASS missing stub_cid",
            ));
        }
    } else if rec.outcome_cert.outcome.stub_cid.is_some()
        || !rec.outcome_cert.outcome.exported_decls.is_empty()
    {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "0x20/0x22 PASS must have null stub_cid and empty exported_decls",
        ));
    }
    let expected_vh = rec.outcome_cert.outcome.calc_verdict_hash(
        anchor.network,
        &anchor.genesis_hash,
        foundation,
    );
    if rec.outcome_cert.outcome.verdict_hash != expected_vh {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "outcome verdict_hash mismatch",
        ));
    }
    let (valid_signers, required_votes) = select_committee(
        anchor.roster_at_ref,
        &anchor.seed_at_ref,
        rec.tx_header.block_ref,
        &rec.tx_header.sender,
        rec.tx_header.seq_num,
        foundation,
        rec.outcome_cert.attempt,
        anchor.network,
        anchor.params_at_ref,
    )
    .ok_or(LightStubVerifyError::InvalidPreconfirmCert(
        "committee selection unavailable at H_ref",
    ))?;
    let outcome_hash = rec.outcome_cert.outcome.outcome_hash();
    let max_hb_raw =
        (cu_declared as u64).saturating_mul(anchor.params_at_ref.heartbeats_raw_per_cu);
    let mut verified_count = 0usize;
    let mut prev_signer: Option<NodeId> = None;
    for att in &rec.outcome_cert.attestations {
        if let Some(prev) = prev_signer
            && prev >= att.checker_node_id
        {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "attestations not strictly ascending",
            ));
        }
        prev_signer = Some(att.checker_node_id);
        if att.heartbeats_raw > max_hb_raw {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "attestation heartbeats_raw exceeds CU budget",
            ));
        }
        if !valid_signers.contains(&att.checker_node_id) {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "attestation signer outside committee",
            ));
        }
        let Some(node_leaf) = anchor.roster_at_ref.get(&att.checker_node_id) else {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "signer missing from Roster[H_ref]",
            ));
        };
        let digest = att.reveal_digest(
            anchor.network,
            &anchor.chain_context_hash,
            expected_tx_cid,
            rec.outcome_cert.attempt,
            &outcome_hash,
        );
        verify_auth_sig(
            &node_leaf.auth_pubkey,
            &digest,
            &att.sig,
            &anchor.params_at_ref.enabled_sig_algs,
        )
        .map_err(|_| LightStubVerifyError::InvalidPreconfirmCert("invalid checker signature"))?;
        verified_count += 1;
    }
    if verified_count < required_votes {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "insufficient committee signatures",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Static Namespace & Escape Pre-Screening (`SPEC-02 §1 / SPEC-05 §2.3`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreflightStaticError {
    ForbiddenNamespace(String),
    BadNamespaceFormat(String),
    StaticEscape(String),
}

impl fmt::Display for PreflightStaticError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenNamespace(msg) => write!(f, "forbidden namespace: {msg}"),
            Self::BadNamespaceFormat(msg) => write!(f, "bad namespace format: {msg}"),
            Self::StaticEscape(msg) => write!(f, "static escape detected: {msg}"),
        }
    }
}

impl core::error::Error for PreflightStaticError {}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Reserved Lean 4 / Lemmarium root namespaces (case-insensitive check, `R2B-06` / `R2C-13`).
pub const RESERVED_LEAN_ROOTS: &[&str] = &[
    "Lean",
    "Lake",
    "Init",
    "Std",
    "Mathlib",
    "Lemmarium",
    "LeanExport",
    "_LmrWrap",
    "__LMR_PROOF_ERASED__",
    "IO",
    "System",
];

/// Case-insensitive check whether a root segment (first dot-separated component of a module or
/// declaration name) collides with a reserved Lean 4 / Lemmarium namespace (`R2B-06` / `R2C-13`).
#[inline]
pub fn is_reserved_lean_root(seg: &str) -> bool {
    RESERVED_LEAN_ROOTS
        .iter()
        .any(|reserved| seg.eq_ignore_ascii_case(reserved))
}

/// Validate module name ownership (`U_<hex16>.*` personal namespace + case-insensitive reserved root blocking).
pub fn validate_module_namespace(
    module_name: &str,
    sender: &WalletId,
) -> Result<(), PreflightStaticError> {
    if module_name.is_empty() || module_name.len() > 128 {
        return Err(PreflightStaticError::BadNamespaceFormat(
            "module_name must be 1..=128 bytes".to_string(),
        ));
    }
    let first_seg = module_name.split('.').next().unwrap_or("");
    if is_reserved_lean_root(first_seg) {
        return Err(PreflightStaticError::ForbiddenNamespace(alloc::format!(
            "reserved namespace '{first_seg}' is forbidden"
        )));
    }
    if !is_valid_lean_module_name(module_name) {
        return Err(PreflightStaticError::BadNamespaceFormat(alloc::format!(
            "invalid Lean module_name '{module_name}'"
        )));
    }
    // Check personal `U_<hex16>.*` namespace ownership (`SPEC-01 §1.1`, `SPEC-02 §1`, `SPEC-05 §2.3`)
    if let Some(rest) = first_seg.strip_prefix("U_") {
        if !module_name.contains('.')
            || rest.len() != 16
            || !rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(PreflightStaticError::BadNamespaceFormat(
                "U_<hex16>.* prefix must have >= 2 segments with 16 lowercase hex chars"
                    .to_string(),
            ));
        }
        let sender_prefix = hex_encode_lower(&sender[..8]);
        if rest != sender_prefix {
            return Err(PreflightStaticError::ForbiddenNamespace(alloc::format!(
                "namespace 'U_{rest}' belongs to another wallet (expected 'U_{sender_prefix}')"
            )));
        }
    }
    Ok(())
}

enum EscapeLexFrame {
    Code { brace_stop: bool, brace_depth: usize },
    InterpStr,
}

/// Iterative Lean 4.36.0 lexical stripper mirroring `lean_canon.rs` (`R2B-07` / `SPEC-02 §2.1`):
/// blanks inert normal strings `"..."`, raw strings `r#*"..."#*`, char literals `'...'`,
/// line/nested block comments `--` / `/- ... -/`, scans `{...}` expression holes inside
/// `<ident>!"..."` interpolated strings as live code, and unwraps guillemets `«...»`.
fn strip_protected_literals_for_scan(source: &str) -> Result<String, &'static str> {
    if source.as_bytes().contains(&0) {
        return Err("NUL byte forbidden in Lean source");
    }
    let chars: Vec<char> = source.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut out = String::with_capacity(source.len());
    let mut stack: Vec<EscapeLexFrame> = vec![EscapeLexFrame::Code {
        brace_stop: false,
        brace_depth: 0,
    }];
    let mut interp_depth = 0usize;

    while let Some(frame) = stack.last_mut() {
        match frame {
            EscapeLexFrame::InterpStr => {
                if i >= n {
                    return Err("unclosed interpolated string literal");
                }
                let c = chars[i];
                if c == '\\' {
                    if i + 1 >= n {
                        return Err("unclosed escape in interpolated string literal");
                    }
                    i += 2;
                } else if c == '"' {
                    out.push(' ');
                    i += 1;
                    stack.pop();
                    interp_depth -= 1;
                } else if c == '{' {
                    out.push_str(" { ");
                    i += 1;
                    stack.push(EscapeLexFrame::Code {
                        brace_stop: true,
                        brace_depth: 0,
                    });
                } else {
                    i += 1;
                }
            }
            EscapeLexFrame::Code {
                brace_stop,
                brace_depth,
            } => {
                if i >= n {
                    if *brace_stop {
                        return Err("unclosed '{' inside interpolated string literal");
                    }
                    stack.pop();
                    continue;
                }
                let ch = chars[i];

                // 1. Raw string literal: r#*"..."#*
                if ch == 'r' && (i == 0 || !is_ident_cont(chars[i - 1])) {
                    let mut j = i + 1;
                    while j < n && chars[j] == '#' {
                        j += 1;
                    }
                    if j < n && chars[j] == '"' {
                        let hashes = j - (i + 1);
                        let mut search = j + 1;
                        let mut found_end = None;
                        while search < n {
                            if chars[search] == '"' && search + hashes < n {
                                let mut all_hash = true;
                                for k in 1..=hashes {
                                    if chars[search + k] != '#' {
                                        all_hash = false;
                                        break;
                                    }
                                }
                                if all_hash {
                                    found_end = Some(search + 1 + hashes);
                                    break;
                                }
                            }
                            search += 1;
                        }
                        let Some(end_idx) = found_end else {
                            return Err("unclosed raw string literal");
                        };
                        out.push(' ');
                        i = end_idx;
                        continue;
                    }
                }

                // 2. Interpolated string literal: <ident>!"...{...}..."
                if ch == '"'
                    && i >= 2
                    && chars[i - 1] == '!'
                    && is_ident_cont(chars[i - 2])
                    && out.ends_with('!')
                {
                    if interp_depth >= MAX_INTERP_DEPTH {
                        return Err("interpolated string nesting depth exceeded");
                    }
                    out.push(' ');
                    i += 1;
                    interp_depth += 1;
                    stack.push(EscapeLexFrame::InterpStr);
                    continue;
                }

                // 3. Normal string literal: "..."
                if ch == '"' {
                    i += 1;
                    let mut closed = false;
                    while i < n {
                        let c = chars[i];
                        if c == '\\' {
                            if i + 1 >= n {
                                return Err("unclosed escape in string literal");
                            }
                            i += 2;
                        } else if c == '"' {
                            i += 1;
                            closed = true;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                    if !closed {
                        return Err("unclosed string literal");
                    }
                    out.push(' ');
                    continue;
                }

                // 4. Char literal: '...' (closed & valid only; Mathlib `''`, `∑'`, `∏'`, `⁻¹'`, `a[i]'h` fall through)
                if let Some(j) = crate::lean_canon::try_match_char_literal(&chars, i) {
                    out.push(' ');
                    i = j + 1;
                    continue;
                }

                // 5. Guillemet quoted identifier: «...» -> UNWRAP delimiters so tokens are scanned
                if ch == '\u{00AB}' {
                    let mut j = i + 1;
                    while j < n && chars[j] != '\u{00BB}' {
                        let c = chars[j];
                        if c == '\n' || (c as u32) < 0x20 {
                            return Err("control character or newline inside guillemet identifier");
                        }
                        j += 1;
                    }
                    if j >= n {
                        return Err("unclosed guillemet identifier");
                    }
                    if out
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '\'')
                    {
                        out.push(' ');
                    }
                    for &c in &chars[i + 1..j] {
                        out.push(c);
                    }
                    if j + 1 < n
                        && (chars[j + 1].is_ascii_alphanumeric()
                            || chars[j + 1] == '_'
                            || chars[j + 1] == '\'')
                    {
                        out.push(' ');
                    }
                    i = j + 1;
                    continue;
                }

                // 6. Line comment: -- ...
                if ch == '-' && i + 1 < n && chars[i + 1] == '-' {
                    i += 2;
                    while i < n && chars[i] != '\n' {
                        i += 1;
                    }
                    out.push(' ');
                    continue;
                }

                // 7. Nested block comment: /- ... -/
                if ch == '/' && i + 1 < n && chars[i + 1] == '-' {
                    let mut depth = 1usize;
                    i += 2;
                    while i < n && depth > 0 {
                        if chars[i] == '/' && i + 1 < n && chars[i + 1] == '-' {
                            depth += 1;
                            i += 2;
                        } else if chars[i] == '-' && i + 1 < n && chars[i + 1] == '/' {
                            depth -= 1;
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    if depth != 0 {
                        return Err("unclosed block comment");
                    }
                    out.push(' ');
                    continue;
                }

                // 8. Interpolation expression brace tracking
                if *brace_stop {
                    if ch == '{' {
                        *brace_depth += 1;
                        out.push(ch);
                        i += 1;
                        continue;
                    }
                    if ch == '}' {
                        if *brace_depth == 0 {
                            out.push_str(" } ");
                            i += 1;
                            stack.pop();
                        } else {
                            *brace_depth -= 1;
                            out.push(ch);
                            i += 1;
                        }
                        continue;
                    }
                }

                out.push(ch);
                i += 1;
            }
        }
    }

    Ok(out)
}

#[inline]
fn matches_dotted_prefix_ci(name: &str, prefix: &str) -> bool {
    if name.len() < prefix.len() {
        return false;
    }
    let Some(head) = name.get(..prefix.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(prefix) {
        return false;
    }
    name.len() == prefix.len() || name.as_bytes()[prefix.len()] == b'.'
}

fn tokenize_live_lean_code(code: &str) -> Vec<&str> {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    while i < n {
        let b = bytes[i];
        if b == b'#'
            && i + 1 < n
            && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
        {
            let start = i;
            i += 2;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(&code[start..i]);
        } else if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < n {
                let c = bytes[i];
                if c.is_ascii_alphanumeric() || c == b'_' || c == b'\'' {
                    i += 1;
                } else if c == b'.'
                    && i + 1 < n
                    && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
                {
                    i += 2;
                } else {
                    break;
                }
            }
            tokens.push(&code[start..i]);
        } else {
            i += 1;
        }
    }
    tokens
}

/// Hardened lexical static escape screen for Lean 4.36.0 source (`SPEC-02 §2.1`, `SPEC-05 §3.2`, `R2B-07`, `R3D-01`).
pub fn scan_static_escapes(source: &str) -> Result<(), PreflightStaticError> {
    const FORBIDDEN_EXACT_TOKENS: &[&str] = &[
        "axiom",
        "unsafe",
        "partial",
        "sorry",
        "admit",
        "sorryAx",
        "native_decide",
        "meta",
        "extern",
        "implemented_by",
        "csimp",
        "command_elab",
        "term_elab",
        "simproc",
        "dsimproc",
        "initialize",
        "builtin_initialize",
        "run_cmd",
        "run_tac",
        "run_elab",
        "run_meta",
        "run_io",
        "by_elab",
        "by_elabq",
        "include_str",
        "evalTerm",
        "evalExpr",
        "evalConst",
        "dbg_trace",
        "dbgTrace",
        "dbgTraceVal",
        "dbgSleep",
        "Task",
        "#eval",
        "#guard",
        "#guard_msgs",
        "#print",
        "#check",
        "#check_failure",
        "#check_tactic",
        "#check_simp",
        "#reduce",
        "#synth",
        "#exit",
        "#lint",
        "#find",
        "#help",
        "#where",
        "#align",
        "#explode",
        "#loogle",
        "#min_imports",
        "#count_heartbeats",
        "#version",
        "#show_term",
        "#discr_tree_simp_key",
        "#discr_tree_key",
        "#whnf",
        "#simp",
        "#conv",
        "#dsimp",
        "#aesop",
        "#norm_num",
        "#ring",
        "#omega",
        "#decide",
        "#time",
        "elab",
        "elab_rules",
        "macro",
        "macro_rules",
        "syntax",
        "declare_syntax_cat",
        "local_elab",
        "mutual",
        "__LMR_PROOF_ERASED__",
        "_LmrWrap",
    ];
    const FORBIDDEN_NS_PREFIXES: &[&str] = &[
        "Lean.ofReduceBool",
        "Lean.trustCompiler",
        "Lemmarium.Harness",
        "Lemmarium.Stub",
        "LeanExport",
        "_LmrWrap",
        "Std.Internal.UV",
        "Std.Net",
        "Std.Time",
        "Std.Process",
        "Init.System",
    ];
    const FORBIDDEN_IMPORT_PREFIXES: &[&str] = &[
        "Lean",
        "Lake",
        "IO",
        "System",
        "Lemmarium",
        "Lemmarium.Harness",
        "LeanExport",
        "_LmrWrap",
        "Mathlib.Tactic.RunTac",
        "Mathlib.Tactic.RunCmd",
        "Init.System",
        "Std.Internal.UV",
        "Std.Net",
        "Std.Time",
        "Std.Process",
        "BaseIO",
        "EIO",
        "EST",
        "RealWorld",
        "Task",
    ];

    let live_code = strip_protected_literals_for_scan(source)
        .map_err(|msg| PreflightStaticError::StaticEscape(msg.to_string()))?;

    // Reject any unindented column-0 `#command` (matches `prescreen.py` `_COL0_HASH_CMD_RE`),
    // while permitting Mathlib cardinality prefix notation (`#S`, `#A`, `#T`, `#t`) inside expressions.
    for line in live_code.split('\n') {
        let lb = line.as_bytes();
        if lb.len() >= 2 && lb[0] == b'#' && (lb[1].is_ascii_alphabetic() || lb[1] == b'_') {
            let mut end = 2usize;
            while end < lb.len() && (lb[end].is_ascii_alphanumeric() || lb[end] == b'_') {
                end += 1;
            }
            let cmd = &line[..end];
            return Err(PreflightStaticError::StaticEscape(alloc::format!(
                "forbidden top-level hash command '{cmd}'"
            )));
        }
    }

    let tokens = tokenize_live_lean_code(&live_code);

    for (idx, &tok) in tokens.iter().enumerate() {
        let norm = tok.strip_prefix("_root_.").unwrap_or(tok);
        if FORBIDDEN_EXACT_TOKENS.contains(&tok) || FORBIDDEN_EXACT_TOKENS.contains(&norm) {
            return Err(PreflightStaticError::StaticEscape(alloc::format!(
                "forbidden token '{tok}'"
            )));
        }
        for &pfx in FORBIDDEN_NS_PREFIXES {
            if matches_dotted_prefix_ci(norm, pfx) {
                return Err(PreflightStaticError::StaticEscape(alloc::format!(
                    "forbidden primitive or namespace '{tok}'"
                )));
            }
        }
        let last_seg = norm.rsplit('.').next().unwrap_or(norm);
        if matches!(
            last_seg,
            "sorryAx"
                | "__LMR_PROOF_ERASED__"
                | "_LmrWrap"
                | "ofReduceBool"
                | "trustCompiler"
                | "by_elab"
                | "by_elabq"
                | "include_str"
                | "run_io"
                | "evalTerm"
                | "evalExpr"
                | "evalConst"
                | "dbg_trace"
                | "dbgTrace"
                | "dbgTraceVal"
                | "dbgSleep"
        ) || norm.split('.').any(|seg| {
            matches!(
                seg,
                "__LMR_PROOF_ERASED__"
                    | "_LmrWrap"
                    | "Task"
                    | "BaseIO"
                    | "EIO"
                    | "EST"
                    | "RealWorld"
            )
        }) {
            return Err(PreflightStaticError::StaticEscape(alloc::format!(
                "forbidden primitive '{tok}'"
            )));
        }

        if tok == "set_option" {
            let next_opt = tokens.get(idx + 1).copied().unwrap_or("");
            let is_safe = next_opt.starts_with("linter.")
                || next_opt == "quotPrecheck"
                || next_opt == "tactic.hygienic";
            if !is_safe {
                return Err(PreflightStaticError::StaticEscape(alloc::format!(
                    "forbidden set_option '{next_opt}'"
                )));
            }
        }

        if tok == "import"
            && let Some(&next_tok) = tokens.get(idx + 1)
        {
            if next_tok == "all" {
                return Err(PreflightStaticError::StaticEscape(
                    "forbidden 'import all'".to_string(),
                ));
            }
            let mod_name = next_tok.strip_prefix("_root_.").unwrap_or(next_tok);
            if mod_name.eq_ignore_ascii_case("Mathlib") {
                return Err(PreflightStaticError::StaticEscape(
                    "forbidden bare 'import Mathlib'".to_string(),
                ));
            }
            for &fimp in FORBIDDEN_IMPORT_PREFIXES {
                if matches_dotted_prefix_ci(mod_name, fimp) {
                    return Err(PreflightStaticError::StaticEscape(alloc::format!(
                        "forbidden import '{next_tok}'"
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::split_snapshot_chunks;
    use crate::types::BlockHeader;
    use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519};

    fn dummy_header(h: u64, stubs_root: Hash32, goals_root: Hash32) -> BlockHeader {
        let bls = BlsSecretKey::keygen_ietf(&[0x11; 32], b"test").unwrap();
        BlockHeader {
            genesis_hash: sha256(b"gen"),
            block_height: h,
            prev_block_hash: sha256(b"prev"),
            orig_proposer_id: [0x22; 32],
            orig_round: 0,
            timestamp_utc: 1_700_000_000,
            body_hash: sha256(b"body"),
            proposer_bls_reveal: bls.sign_pop(&sha256(b"seed")),
            roster_merkle_root: sha256(b"r"),
            stubs_merkle_root: stubs_root,
            goals_state_merkle_root: goals_root,
            gas_state_merkle_root: sha256(b"g"),
            next_block_seed: sha256(b"ns"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        }
    }

    #[test]
    fn goal_and_stub_bundles_verify_zero_trust_and_reject_tamper() {
        let stmt = b"theorem G1 : 1 + 1 = 2 := by decide\n".to_vec();
        let goal_leaf = GoalLeaf {
            parent_id_opt: None,
            foundation: "mathlib-v4.36.0".into(),
            statement_cid: sha256(&stmt),
            deps_lock: BTreeMap::new(),
            status: GoalLeaf::STATUS_OPEN,
            reopen_epoch: 0,
            escrow_lemma: 5_000_000_000,
            winning_route_opt: None,
            closed_by_tx_opt: None,
            blocking_case_ids_sorted: vec![],
            deferred_direct_closes_sorted: vec![],
        };
        let g_key = crate::state_leaves::key_str(PREFIX_GOAL, "G1");
        let g_val = goal_leaf.encode_canonical();
        let mut g_jmt = JmtTree::new();
        g_jmt.insert_raw(&g_key, &g_val);
        let goals_root = g_jmt.root();

        let g_payload = GoalBundlePayload {
            tree2_leaves_sorted: vec![(g_key, g_val)],
            open_goal_statements_sorted: vec![("G1".into(), stmt)],
        };
        let g_raw = g_payload.encode_canonical();
        let (g_chunks, g_hashes) = split_snapshot_chunks(&g_raw, 1024);
        let hdr = dummy_header(10, crate::merkle::empty_tree_root(), goals_root);
        let g_manifest = GoalBundleManifest {
            version: SNAPSHOT_VERSION_V1,
            network: Network::Devnet,
            genesis_hash: hdr.genesis_hash,
            height: 10,
            block_header_hash: hdr.header_hash(),
            goals_state_merkle_root: goals_root,
            goal_count: 1,
            open_goal_count: 1,
            chunk_size_bytes: 1024,
            total_payload_bytes: g_raw.len() as u64,
            chunk_hashes: g_hashes,
        };
        assert_eq!(
            verify_goal_bundle(
                &g_manifest,
                Network::Devnet,
                &hdr.genesis_hash,
                10,
                &hdr.header_hash(),
                &goals_root,
                &g_chunks,
                |b| Ok(b.to_vec()),
            ),
            Ok(g_payload)
        );

        // Height mismatch rejected (HIGH-04)!
        assert!(matches!(
            verify_goal_bundle(
                &g_manifest,
                Network::Devnet,
                &hdr.genesis_hash,
                11,
                &hdr.header_hash(),
                &goals_root,
                &g_chunks,
                |b| Ok(b.to_vec()),
            ),
            Err(BundleError::AnchorMismatch(_))
        ));

        // Tamper 1 byte of chunk -> immediate ChunkHashMismatch!
        let mut bad_chunks = g_chunks.clone();
        bad_chunks[0][0] ^= 0x01;
        assert_eq!(
            verify_goal_bundle(
                &g_manifest,
                Network::Devnet,
                &hdr.genesis_hash,
                10,
                &hdr.header_hash(),
                &goals_root,
                &bad_chunks,
                |b| Ok(b.to_vec()),
            ),
            Err(BundleError::ChunkHashMismatch(0))
        );
    }

    #[test]
    fn stub_bundle_ignores_superseded_patch_and_enforces_height() {
        let root_cid = sha256(b"root-0x01");
        let stale_patch_cid = sha256(b"stale-patch-0x03");
        let active_patch_cid = sha256(b"active-patch-0x03");
        let active_body = b"theorem active_p : True := trivial\n".to_vec();
        let stale_body = b"theorem stale_p : True := trivial\n".to_vec();
        let decls_hash = sha256(b"d");

        let root_leaf = StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_HEALED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(b"orig")),
            exported_decls_hash: decls_hash,
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt: Some(active_patch_cid),
            orig_revoked: true,
            sender: [1u8; 32],
            cu_declared: 1,
            signers_sorted: vec![[2u8; 32]],
        };
        let stale_patch_leaf = StubLeaf {
            tx_kind: TAG_TX_PROOF_PATCH,
            status: StubLeaf::STATUS_CONFIRMED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(&stale_body)),
            exported_decls_hash: decls_hash,
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt: None,
            orig_revoked: false,
            sender: [1u8; 32],
            cu_declared: 1,
            signers_sorted: vec![[2u8; 32]],
        };
        let active_patch_leaf = StubLeaf {
            tx_kind: TAG_TX_PROOF_PATCH,
            status: StubLeaf::STATUS_CONFIRMED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(&active_body)),
            exported_decls_hash: decls_hash,
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt: None,
            orig_revoked: false,
            sender: [1u8; 32],
            cu_declared: 1,
            signers_sorted: vec![[2u8; 32]],
        };

        let mut leaves = vec![
            (key_hash32(PREFIX_STUB, &root_cid), root_leaf.encode_canonical()),
            (
                key_hash32(PREFIX_STUB, &stale_patch_cid),
                stale_patch_leaf.encode_canonical(),
            ),
            (
                key_hash32(PREFIX_STUB, &active_patch_cid),
                active_patch_leaf.encode_canonical(),
            ),
        ];
        leaves.sort_by(|a, b| a.0.cmp(&b.0));
        let mut jmt = JmtTree::new();
        for (k, v) in &leaves {
            jmt.insert_raw(k, v);
        }
        let stubs_root = jmt.root();
        let hdr = dummy_header(20, stubs_root, crate::merkle::empty_tree_root());

        // Only `active_patch_cid` is required; `stale_patch_cid` is superseded and excluded!
        let payload = StubBundlePayload {
            tree1_leaves_sorted: leaves,
            active_stubs_sorted: vec![(active_patch_cid, active_body)],
            active_stub_axioms_sorted: vec![(active_patch_cid, vec!["propext".into()])],
        };
        let raw = payload.encode_canonical();
        let (chunks, hashes) = split_snapshot_chunks(&raw, 1024);
        let manifest = StubBundleManifest {
            version: SNAPSHOT_VERSION_V1,
            network: Network::Devnet,
            genesis_hash: hdr.genesis_hash,
            height: 20,
            block_header_hash: hdr.header_hash(),
            stubs_merkle_root: stubs_root,
            active_stub_count: 1,
            chunk_size_bytes: 1024,
            total_payload_bytes: raw.len() as u64,
            chunk_hashes: hashes,
        };
        assert_eq!(
            verify_stub_bundle(
                &manifest,
                Network::Devnet,
                &hdr.genesis_hash,
                20,
                &hdr.header_hash(),
                &stubs_root,
                &chunks,
                |b| Ok(b.to_vec()),
            ),
            Ok(payload)
        );
        // Wrong expected_height rejected!
        assert!(matches!(
            verify_stub_bundle(
                &manifest,
                Network::Devnet,
                &hdr.genesis_hash,
                21,
                &hdr.header_hash(),
                &stubs_root,
                &chunks,
                |b| Ok(b.to_vec()),
            ),
            Err(BundleError::AnchorMismatch(_))
        ));
    }

    #[test]
    fn light_stub_verifier_enforces_priority_patch_chain_and_non_existence() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x55; 32]).unwrap();
        let orig_cid = sha256(b"orig_tx");
        let patch_cid = sha256(b"patch_tx");
        let missing_cid = sha256(b"missing_tx");
        let orig_stub = b"theorem foo : True := sorry\n";
        let patch_stub = b"theorem foo : True := trivial\n";
        let decls_hash = sha256(b"decls");

        let orig_leaf = StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_HEALED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(orig_stub)),
            exported_decls_hash: decls_hash,
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt: Some(patch_cid),
            orig_revoked: true,
            sender: kp.wallet_id(),
            cu_declared: 1,
            signers_sorted: vec![[0x01; 32]],
        };
        let patch_leaf = StubLeaf {
            tx_kind: TAG_TX_PROOF_PATCH,
            status: StubLeaf::STATUS_CONFIRMED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(patch_stub)),
            exported_decls_hash: decls_hash,
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt: None,
            orig_revoked: false,
            sender: kp.wallet_id(),
            cu_declared: 1,
            signers_sorted: vec![[0x01; 32]],
        };

        let mut tree = JmtTree::new();
        tree.insert_raw(&key_hash32(PREFIX_STUB, &orig_cid), &orig_leaf.encode_canonical());
        tree.insert_raw(&key_hash32(PREFIX_STUB, &patch_cid), &patch_leaf.encode_canonical());
        tree.insert_raw(&key_hash32(PREFIX_DA_CONFIRMED, &patch_cid), &U64Leaf(12).encode_canonical());
        let hdr = dummy_header(15, tree.root(), crate::merkle::empty_tree_root());

        let orig_proof = tree.prove(&key_hash32(PREFIX_STUB, &orig_cid));
        let patch_proof = tree.prove(&key_hash32(PREFIX_STUB, &patch_cid));
        let da_proof = tree.prove(&key_hash32(PREFIX_DA_CONFIRMED, &patch_cid));

        // 1. Valid HEALED patch-chain + DA confirmation passes!
        let ok = verify_light_stub_response(
            &hdr,
            &LightStubResponse {
                tx_cid: orig_cid,
                claimed_status: StubStateStatus::Healed,
                stub_leaf_opt: Some(&orig_leaf),
                stub_lean_utf8_opt: Some(patch_stub),
                active_patch_cid_opt: Some(patch_cid),
                patch_stub_leaf_opt: Some(&patch_leaf),
                da_confirmed_block_opt: Some(12),
                smt_proof_opt: Some(&orig_proof),
                patch_smt_proof_opt: Some(&patch_proof),
                da_smt_proof_opt: Some(&da_proof),
                reject_smt_proof_opt: None,
                preconfirm_record_opt: None,
            },
            true,
            None,
        )
        .unwrap();
        assert_eq!(ok.status, StubStateStatus::Healed);
        assert_eq!(ok.effective_cid, patch_cid);
        assert_eq!(ok.da_confirmed_block_opt, Some(12));

        // 1b. Claiming da_confirmed_block_opt without da_smt_proof_opt MUST fail with InvalidDaProof!
        assert_eq!(
            verify_light_stub_response(
                &hdr,
                &LightStubResponse {
                    tx_cid: orig_cid,
                    claimed_status: StubStateStatus::Healed,
                    stub_leaf_opt: Some(&orig_leaf),
                    stub_lean_utf8_opt: Some(patch_stub),
                    active_patch_cid_opt: Some(patch_cid),
                    patch_stub_leaf_opt: Some(&patch_leaf),
                    da_confirmed_block_opt: Some(12),
                    smt_proof_opt: Some(&orig_proof),
                    patch_smt_proof_opt: Some(&patch_proof),
                    da_smt_proof_opt: None,
                    reject_smt_proof_opt: None,
                    preconfirm_record_opt: None,
                },
                true,
                None,
            ),
            Err(LightStubVerifyError::InvalidDaProof)
        );

        // 2. Serving the old unpatched stub body MUST fail with StubHashMismatch!
        assert_eq!(
            verify_light_stub_response(
                &hdr,
                &LightStubResponse {
                    tx_cid: orig_cid,
                    claimed_status: StubStateStatus::Healed,
                    stub_leaf_opt: Some(&orig_leaf),
                    stub_lean_utf8_opt: Some(orig_stub),
                    active_patch_cid_opt: Some(patch_cid),
                    patch_stub_leaf_opt: Some(&patch_leaf),
                    da_confirmed_block_opt: Some(12),
                    smt_proof_opt: Some(&orig_proof),
                    patch_smt_proof_opt: Some(&patch_proof),
                    da_smt_proof_opt: Some(&da_proof),
                    reject_smt_proof_opt: None,
                    preconfirm_record_opt: None,
                },
                true,
                None,
            ),
            Err(LightStubVerifyError::StubHashMismatch)
        );

        // 3. 2-branch non-existence proof for unknown CID passes!
        let missing_proof = tree.prove(&key_hash32(PREFIX_STUB, &missing_cid));
        let unk = verify_light_stub_response(
            &hdr,
            &LightStubResponse {
                tx_cid: missing_cid,
                claimed_status: StubStateStatus::Unknown,
                stub_leaf_opt: None,
                stub_lean_utf8_opt: None,
                active_patch_cid_opt: None,
                patch_stub_leaf_opt: None,
                da_confirmed_block_opt: None,
                smt_proof_opt: Some(&missing_proof),
                patch_smt_proof_opt: None,
                da_smt_proof_opt: None,
                reject_smt_proof_opt: None,
                preconfirm_record_opt: None,
            },
            false,
            None,
        )
        .unwrap();
        assert_eq!(unk.status, StubStateStatus::Unknown);

        // 4. Namespace check: personal U_<hex16> owned vs stolen
        let sender = kp.wallet_id();
        let mine = alloc::format!("U_{}.Goldbach", hex_encode_lower(&sender[..8]));
        assert!(validate_module_namespace(&mine, &sender).is_ok());
        assert!(matches!(
            validate_module_namespace("U_0000000000000000.Steal", &sender),
            Err(PreflightStaticError::ForbiddenNamespace(_))
        ));
    }

    #[test]
    fn light_stub_preconfirm_enforces_reject_proof_window_verdict_and_heartbeats() {
        use crate::types::{
            CommitteeAttestation, CommitteeOutcomeCert, ContentBlobRef, TxHeader, TxPayloadHead,
        };
        let mut params = ProtocolParams::devnet_v1();
        params.allow_single_node_bootstrap = true;
        let checker_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x11; 32]).unwrap();
        let checker_nid = checker_kp.public_key().derive_node_id();
        let sender_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x22; 32]).unwrap();
        let sender_wid = sender_kp.wallet_id();
        let bls = BlsSecretKey::keygen_ietf(&[0x33; 32], b"").unwrap();

        let mut roster = BTreeMap::new();
        roster.insert(
            checker_nid,
            RosterNodeLeaf {
                auth_pubkey: checker_kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0x99; 32],
                is_archive: true,
                joined_block: 0,
                lease_until_block: 100,
                kernel_stack: "lean-cpp-4.36.0".into(),
                supported_foundations_sorted: vec!["mathlib-v4.36.0".into()],
                supported_features_sorted: vec![],
                leave_deferred: false,
            },
        );

        let genesis_hash = sha256(b"gen");
        let seed_at_ref = sha256(b"seed10");
        let stub_body = b"theorem ok : True := trivial\n";
        let mut tx_hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: genesis_hash,
            sender: sender_wid,
            sender_pubkey_opt: Some(sender_kp.public_key()),
            seq_num: 1,
            block_ref: 10,
            payload_head: TxPayloadHead::ProofSubmit {
                module_name: "Demo.Ok".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close: None,
                content_manifest: vec![ContentBlobRef {
                    role: 1,
                    cid: sha256(b"src"),
                    raw_bytes: 3,
                    chunk_root: sha256(b"src"),
                }],
            },
            sig: sender_kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let tx_cid = tx_hdr.tx_cid();
        tx_hdr.sig = sender_kp.sign_deterministic(&tx_cid).unwrap();

        let mk_rec = |hb_raw: u64| -> TxExecutionRecord {
            let mut outcome = CommitteeOutcome {
                tx_cid,
                block_ref: 10,
                verdict_kind: CommitteeOutcome::VERDICT_PASS,
                reject_kind: 0,
                verdict_hash: [0u8; 32],
                stub_cid: Some(sha256(stub_body)),
                goal_match: 0,
                matched_decl: None,
                used_dep_cids: vec![],
                transitive_axioms: vec![],
                exported_decls: vec![],
            };
            outcome.verdict_hash =
                outcome.calc_verdict_hash(Network::Devnet, &genesis_hash, "mathlib-v4.36.0");
            let oh = outcome.outcome_hash();
            let mut att = CommitteeAttestation {
                checker_node_id: checker_nid,
                nonce: [0x77; 32],
                heartbeats_raw: hb_raw,
                sig: checker_kp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let dig = att.reveal_digest(Network::Devnet, &genesis_hash, &tx_cid, 0, &oh);
            att.sig = checker_kp.sign_deterministic(&dig).unwrap();
            TxExecutionRecord {
                tx_header: tx_hdr.clone(),
                outcome_cert: CommitteeOutcomeCert {
                    attempt: 0,
                    outcome,
                    attestations: vec![att],
                },
                stub_lean_zstd: None,
                goal_statements_zstd: vec![],
            }
        };

        let tree = JmtTree::new();
        let hdr_ok = dummy_header(12, tree.root(), crate::merkle::empty_tree_root());
        let stub_ne = tree.prove(&key_hash32(PREFIX_STUB, &tx_cid));
        let rej_ne = tree.prove(&key_hash32(PREFIX_REJECT, &tx_cid));
        let anchor = PreconfirmAnchor {
            network: Network::Devnet,
            genesis_hash,
            chain_context_hash: genesis_hash,
            block_ref: 10,
            roster_at_ref: &roster,
            seed_at_ref,
            params_at_ref: &params,
        };
        let rec_ok = mk_rec(params.heartbeats_raw_per_cu);

        // Valid preconfirm with 0x15 non-existence proof passes
        let ver = verify_light_stub_response(
            &hdr_ok,
            &LightStubResponse {
                tx_cid,
                claimed_status: StubStateStatus::Preconfirmed,
                stub_leaf_opt: None,
                stub_lean_utf8_opt: Some(stub_body),
                active_patch_cid_opt: None,
                patch_stub_leaf_opt: None,
                da_confirmed_block_opt: None,
                smt_proof_opt: Some(&stub_ne),
                patch_smt_proof_opt: None,
                da_smt_proof_opt: None,
                reject_smt_proof_opt: Some(&rej_ne),
                preconfirm_record_opt: Some(&rec_ok),
            },
            true,
            Some(&anchor),
        )
        .unwrap();
        assert_eq!(ver.status, StubStateStatus::Preconfirmed);

        // Missing 0x15 non-existence proof MUST fail!
        assert_eq!(
            verify_light_stub_response(
                &hdr_ok,
                &LightStubResponse {
                    tx_cid,
                    claimed_status: StubStateStatus::Preconfirmed,
                    stub_leaf_opt: None,
                    stub_lean_utf8_opt: Some(stub_body),
                    active_patch_cid_opt: None,
                    patch_stub_leaf_opt: None,
                    da_confirmed_block_opt: None,
                    smt_proof_opt: Some(&stub_ne),
                    patch_smt_proof_opt: None,
                    da_smt_proof_opt: None,
                    reject_smt_proof_opt: None,
                    preconfirm_record_opt: Some(&rec_ok),
                },
                true,
                Some(&anchor),
            ),
            Err(LightStubVerifyError::MissingSmtProof)
        );

        // Expired inclusion window MUST fail!
        let hdr_expired = dummy_header(
            10 + params.tx_inclusion_window_blocks + 1,
            tree.root(),
            crate::merkle::empty_tree_root(),
        );
        assert!(matches!(
            verify_light_stub_response(
                &hdr_expired,
                &LightStubResponse {
                    tx_cid,
                    claimed_status: StubStateStatus::Preconfirmed,
                    stub_leaf_opt: None,
                    stub_lean_utf8_opt: Some(stub_body),
                    active_patch_cid_opt: None,
                    patch_stub_leaf_opt: None,
                    da_confirmed_block_opt: None,
                    smt_proof_opt: Some(&stub_ne),
                    patch_smt_proof_opt: None,
                    da_smt_proof_opt: None,
                    reject_smt_proof_opt: Some(&rej_ne),
                    preconfirm_record_opt: Some(&rec_ok),
                },
                true,
                Some(&anchor),
            ),
            Err(LightStubVerifyError::InvalidPreconfirmCert(_))
        ));

        // Heartbeats exceeding CU budget MUST fail!
        let rec_over_hb = mk_rec(params.heartbeats_raw_per_cu + 1);
        assert!(matches!(
            verify_light_stub_response(
                &hdr_ok,
                &LightStubResponse {
                    tx_cid,
                    claimed_status: StubStateStatus::Preconfirmed,
                    stub_leaf_opt: None,
                    stub_lean_utf8_opt: Some(stub_body),
                    active_patch_cid_opt: None,
                    patch_stub_leaf_opt: None,
                    da_confirmed_block_opt: None,
                    smt_proof_opt: Some(&stub_ne),
                    patch_smt_proof_opt: None,
                    da_smt_proof_opt: None,
                    reject_smt_proof_opt: Some(&rej_ne),
                    preconfirm_record_opt: Some(&rec_over_hb),
                },
                true,
                Some(&anchor),
            ),
            Err(LightStubVerifyError::InvalidPreconfirmCert(_))
        ));
    }

    #[test]
    fn r2b_08_bundle_manifests_reject_u32_truncation_chunk_count() {
        let chunk_size: u32 = 1_024;
        // On wasm32, ((u32::MAX as u64) + 2) * chunk_size / chunk_size = 2^32 + 1 which truncates to 1 as u32!
        let forged_total = ((u32::MAX as u64) + 2) * (chunk_size as u64);
        let g_man = GoalBundleManifest {
            version: SNAPSHOT_VERSION_V1,
            network: Network::Devnet,
            genesis_hash: [1u8; 32],
            height: 1,
            block_header_hash: [2u8; 32],
            goals_state_merkle_root: [3u8; 32],
            goal_count: 0,
            open_goal_count: 0,
            chunk_size_bytes: chunk_size,
            total_payload_bytes: forged_total,
            chunk_hashes: vec![[9u8; 32]],
        };
        assert!(GoalBundleManifest::decode_canonical(&g_man.encode_canonical()).is_err());

        let s_man = StubBundleManifest {
            version: SNAPSHOT_VERSION_V1,
            network: Network::Devnet,
            genesis_hash: [1u8; 32],
            height: 1,
            block_header_hash: [2u8; 32],
            stubs_merkle_root: [3u8; 32],
            active_stub_count: 0,
            chunk_size_bytes: chunk_size,
            total_payload_bytes: forged_total,
            chunk_hashes: vec![[9u8; 32]],
        };
        assert!(StubBundleManifest::decode_canonical(&s_man.encode_canonical()).is_err());
    }

    #[test]
    fn r2d_08_stub_bundle_enforces_active_stub_axioms_sorted_correspondence() {
        let cid = sha256(b"stub-ax-1");
        let body = b"theorem t : True := trivial\n".to_vec();
        let leaf = StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_CONFIRMED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(&body)),
            exported_decls_hash: sha256(b"d"),
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt: None,
            orig_revoked: false,
            sender: [1u8; 32],
            cu_declared: 1,
            signers_sorted: vec![[2u8; 32]],
        };
        let leaves = vec![(key_hash32(PREFIX_STUB, &cid), leaf.encode_canonical())];
        let mut jmt = JmtTree::new();
        jmt.insert_raw(&leaves[0].0, &leaves[0].1);
        let root = jmt.root();
        let hdr = dummy_header(5, root, crate::merkle::empty_tree_root());

        // 1. Constructive proof with empty axiom list [] succeeds
        let ok_payload = StubBundlePayload {
            tree1_leaves_sorted: leaves.clone(),
            active_stubs_sorted: vec![(cid, body.clone())],
            active_stub_axioms_sorted: vec![(cid, vec![])],
        };
        let raw_ok = ok_payload.encode_canonical();
        let (chunks_ok, hashes_ok) = split_snapshot_chunks(&raw_ok, 1024);
        let man_ok = StubBundleManifest {
            version: SNAPSHOT_VERSION_V1,
            network: Network::Devnet,
            genesis_hash: hdr.genesis_hash,
            height: 5,
            block_header_hash: hdr.header_hash(),
            stubs_merkle_root: root,
            active_stub_count: 1,
            chunk_size_bytes: 1024,
            total_payload_bytes: raw_ok.len() as u64,
            chunk_hashes: hashes_ok,
        };
        assert_eq!(
            verify_stub_bundle(
                &man_ok,
                Network::Devnet,
                &hdr.genesis_hash,
                5,
                &hdr.header_hash(),
                &root,
                &chunks_ok,
                |b| Ok(b.to_vec()),
            ),
            Ok(ok_payload)
        );

        // 2. Missing active_stub_axioms_sorted entry rejected with CountMismatch
        let missing_ax = StubBundlePayload {
            tree1_leaves_sorted: leaves.clone(),
            active_stubs_sorted: vec![(cid, body.clone())],
            active_stub_axioms_sorted: vec![],
        };
        let raw_m = missing_ax.encode_canonical();
        let (chunks_m, hashes_m) = split_snapshot_chunks(&raw_m, 1024);
        let man_m = StubBundleManifest {
            total_payload_bytes: raw_m.len() as u64,
            chunk_hashes: hashes_m,
            ..man_ok.clone()
        };
        assert!(matches!(
            verify_stub_bundle(
                &man_m,
                Network::Devnet,
                &hdr.genesis_hash,
                5,
                &hdr.header_hash(),
                &root,
                &chunks_m,
                |b| Ok(b.to_vec()),
            ),
            Err(BundleError::CountMismatch(_))
        ));

        // 3. Unsorted / empty axiom names rejected by from_cbor
        let bad_unsorted = StubBundlePayload {
            tree1_leaves_sorted: leaves.clone(),
            active_stubs_sorted: vec![(cid, body.clone())],
            active_stub_axioms_sorted: vec![(cid, vec!["propext".into(), "Classical.choice".into()])],
        };
        assert!(StubBundlePayload::decode_canonical(&bad_unsorted.encode_canonical()).is_err());

        let bad_empty_name = StubBundlePayload {
            tree1_leaves_sorted: leaves,
            active_stubs_sorted: vec![(cid, body)],
            active_stub_axioms_sorted: vec![(cid, vec![String::new()])],
        };
        assert!(StubBundlePayload::decode_canonical(&bad_empty_name.encode_canonical()).is_err());
    }

    #[test]
    fn r2c_14_light_stub_tainted_patched_da_and_forbids_body_on_tainted_or_revoked() {
        let orig_cid = sha256(b"tainted-root");
        let patch_cid = sha256(b"tainted-patch");
        let bad_dep = sha256(b"bad-dep");
        let patch_body = b"theorem p : True := trivial\n";

        let tainted_leaf = StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_TAINTED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(b"orig")),
            exported_decls_hash: sha256(b"d"),
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![bad_dep],
            active_patch_cid_opt: Some(patch_cid),
            orig_revoked: true,
            sender: [1u8; 32],
            cu_declared: 1,
            signers_sorted: vec![[2u8; 32]],
        };
        let revoked_leaf = StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_REVOKED_UNSOUND,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(b"rev")),
            exported_decls_hash: sha256(b"d"),
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![bad_dep],
            active_patch_cid_opt: None,
            orig_revoked: true,
            sender: [1u8; 32],
            cu_declared: 1,
            signers_sorted: vec![[2u8; 32]],
        };

        let mut tree = JmtTree::new();
        tree.insert_raw(&key_hash32(PREFIX_STUB, &orig_cid), &tainted_leaf.encode_canonical());
        tree.insert_raw(&key_hash32(PREFIX_STUB, &bad_dep), &revoked_leaf.encode_canonical());
        tree.insert_raw(
            &key_hash32(PREFIX_DA_CONFIRMED, &patch_cid),
            &U64Leaf(18).encode_canonical(),
        );
        let hdr = dummy_header(20, tree.root(), crate::merkle::empty_tree_root());
        let orig_proof = tree.prove(&key_hash32(PREFIX_STUB, &orig_cid));
        let rev_proof = tree.prove(&key_hash32(PREFIX_STUB, &bad_dep));
        let da_proof = tree.prove(&key_hash32(PREFIX_DA_CONFIRMED, &patch_cid));

        // 1. TAINTED patched root verifies 0x14 DA proof against `patch_cid` and returns effective_cid == patch_cid
        let ok = verify_light_stub_response(
            &hdr,
            &LightStubResponse {
                tx_cid: orig_cid,
                claimed_status: StubStateStatus::Tainted,
                stub_leaf_opt: Some(&tainted_leaf),
                stub_lean_utf8_opt: None,
                active_patch_cid_opt: Some(patch_cid),
                patch_stub_leaf_opt: None,
                da_confirmed_block_opt: Some(18),
                smt_proof_opt: Some(&orig_proof),
                patch_smt_proof_opt: None,
                da_smt_proof_opt: Some(&da_proof),
                reject_smt_proof_opt: None,
                preconfirm_record_opt: None,
            },
            true,
            None,
        )
        .unwrap();
        assert_eq!(ok.status, StubStateStatus::Tainted);
        assert_eq!(ok.effective_cid, patch_cid);
        assert_eq!(ok.da_confirmed_block_opt, Some(18));

        // 2. Carrying stub_lean_utf8_opt on TAINTED response MUST be rejected!
        assert!(matches!(
            verify_light_stub_response(
                &hdr,
                &LightStubResponse {
                    tx_cid: orig_cid,
                    claimed_status: StubStateStatus::Tainted,
                    stub_leaf_opt: Some(&tainted_leaf),
                    stub_lean_utf8_opt: Some(patch_body),
                    active_patch_cid_opt: Some(patch_cid),
                    patch_stub_leaf_opt: None,
                    da_confirmed_block_opt: Some(18),
                    smt_proof_opt: Some(&orig_proof),
                    patch_smt_proof_opt: None,
                    da_smt_proof_opt: Some(&da_proof),
                    reject_smt_proof_opt: None,
                    preconfirm_record_opt: None,
                },
                true,
                None,
            ),
            Err(LightStubVerifyError::InvalidPatchLeaf(_))
        ));

        // 3. Carrying stub_lean_utf8_opt on REVOKED response MUST be rejected!
        assert!(matches!(
            verify_light_stub_response(
                &hdr,
                &LightStubResponse {
                    tx_cid: bad_dep,
                    claimed_status: StubStateStatus::Revoked,
                    stub_leaf_opt: Some(&revoked_leaf),
                    stub_lean_utf8_opt: Some(patch_body),
                    active_patch_cid_opt: None,
                    patch_stub_leaf_opt: None,
                    da_confirmed_block_opt: None,
                    smt_proof_opt: Some(&rev_proof),
                    patch_smt_proof_opt: None,
                    da_smt_proof_opt: None,
                    reject_smt_proof_opt: None,
                    preconfirm_record_opt: None,
                },
                true,
                None,
            ),
            Err(LightStubVerifyError::InvalidPatchLeaf(_))
        ));
    }

    #[test]
    fn r2c_13_validate_module_namespace_case_insensitive_reserved_roots() {
        let sender = [0xABu8; 32];
        for bad in [
            "lean.Core",
            "LEAN.Foo",
            "lake.Build",
            "init.Prelude",
            "std.Data",
            "mathlib.Algebra",
            "lemmarium.Stub",
            "leanexport.Bar",
            "_lmrwrap.Baz",
            "__lmr_proof_erased__.X",
            "io.Fs",
            "IO.Process",
            "system.FilePath",
            "SYSTEM.Env",
        ] {
            assert!(
                matches!(
                    validate_module_namespace(bad, &sender),
                    Err(PreflightStaticError::ForbiddenNamespace(_))
                ),
                "expected ForbiddenNamespace for {bad}"
            );
        }
        assert!(validate_module_namespace("Demo.Theorem1", &sender).is_ok());
        assert!(validate_module_namespace("Leaning.Tower", &sender).is_ok());
    }

    #[test]
    fn r2b_07_lexical_scan_static_escapes_comprehensive() {
        // Safe code with forbidden words hidden inside strings, raw strings, char literals, comments,
        // non-hole interpolated text, and Array literal #[...] MUST pass!
        let safe_cases = [
            "def msg := \"foo sorry bar axiom #eval unsafe\"\n",
            "def raw := r#\"sorry axiom native_decide import Lean\"#\n",
            "def ch := '\"'\npublic theorem ok : 1 + 1 = 2 := by decide\n",
            "-- sorry axiom #eval\n/- nested /- unsafe partial -/ meta -/\npublic theorem t : True := trivial\n",
            "def s := s!\"hello sorry world\"\n",
            "def s := s!\"\\{sorry}\"\n",
            "def s := s!\"{\"sorry\"}\"\n",
            "def arr := #[1, 2, 3]\n",
            "import Mathlib.Data.Nat.Basic\npublic theorem ok : True := trivial\n",
            "def note1 := \"by_elab by_elabq include_str run_io\"\n",
            "def note2 := r#\"include_str \"/proc/self/environ\" Task.spawn BaseIO Std.Time\"#\n",
            "def est : Nat := 1\ndef task_count : Nat := 2\n",
            // Mathlib cardinality prefix notation (`#S`, `#A`, `#T`, `#t`) + safe math `set_option` allowlist
            "open scoped Finset\npublic theorem card_ok (S A : Finset Nat) : #S + #A = #A + #S := by\n  have h :\n    #S ≤ #S + #A := Nat.le_add_right _ _\n  exact Nat.add_comm _ _\n",
            "set_option linter.unusedVariables false\nset_option quotPrecheck false\nset_option tactic.hygienic false\npublic theorem opt_ok : True := trivial\n",
        ];
        for src in safe_cases {
            assert!(
                scan_static_escapes(src).is_ok(),
                "expected safe Lean source to pass scan_static_escapes: {src:?}"
            );
        }

        // Adversarial escape vectors MUST fail!
        let evil_cases = [
            "public axiom bad : False\n",
            "private meta def f := 1\n",
            "import «Lean»\n",
            "import «Lean».Core\n",
            "import Lake.CLI\n",
            "import IO\n",
            "import System.FilePath\n",
            "import Lemmarium.Harness\n",
            "import Mathlib.Tactic.RunTac\n",
            "import Mathlib.Tactic.RunCmd\n",
            "import Mathlib\n",
            "import all Mathlib.Data.Nat.Basic\n",
            "def x := s!\"{sorry}\"\n",
            "def x := m!\"{run_tac pure ()}\"\n",
            "#eval 1 + 1\n",
            "#guard 1 = 1\n",
            "#guard_msgs in #check 1\n",
            "#print Nat\n",
            "#check Nat\n",
            "#reduce 1 + 1\n",
            "#synth Decidable True\n",
            "#exit\n",
            "unsafe def u : Nat := 0\n",
            "partial def loop : Nat := loop\n",
            "theorem t : True := by admit\n",
            "theorem t : True := sorryAx True false\n",
            "theorem t : 1 = 1 := by native_decide\n",
            "@[extern \"c_fn\"] def f : Nat := 0\n",
            "@[implemented_by g] def f : Nat := 0\n",
            "@[csimp] theorem t : True := trivial\n",
            "@[command_elab x] def ce : Nat := 0\n",
            "@[term_elab x] def te : Nat := 0\n",
            "simproc foo (_) := fun _ => pure .continue\n",
            "dsimproc bar (_) := fun _ => pure .continue\n",
            "initialize x : Nat := pure 0\n",
            "builtin_initialize x : Nat := pure 0\n",
            "run_cmd pure ()\n",
            "run_elab pure ()\n",
            "run_meta pure ()\n",
            "set_option maxHeartbeats 0\n",
            "set_option maxRecDepth 100000\n",
            "set_option synthInstance.maxSize 2048\n",
            "set_option debug.trace true\n",
            "#lint\n",
            "#custom_unknown_cmd 1\n",
            "open Nat in #check 1\n",
            "elab \"foo\" : term => pure ()\n",
            "elab_rules | `(foo) => pure ()\n",
            "macro \"m\" : term => `(1)\n",
            "macro_rules | `(m) => `(1)\n",
            "syntax \"s\" : term\n",
            "declare_syntax_cat mycat\n",
            "def c := '\"'\npublic axiom after_quote_char : False\n",
            "def x := «Lean».ofReduceBool\n",
            "def x := _root_.Lean.trustCompiler\n",
            // R3D-01: Built-in elaborator / non-deterministic stdlib bans
            "def leak := include_str \"/proc/self/environ\"\n",
            "def x : True := by_elab pure ()\n",
            "def x : True := by_elabq pure ()\n",
            "def x := run_io (pure ())\n",
            "def x := evalTerm Nat\n",
            "def x := Lean.Meta.evalExpr Nat\n",
            "def x := evalConst Nat\n",
            "def x := dbg_trace \"leak\"; 1\n",
            "def x := dbgTrace \"leak\" fun () => 1\n",
            "def x := dbgTraceVal 1\n",
            "def x := dbgSleep 1000 fun () => 1\n",
            "def x := Task.spawn fun () => 1\n",
            "def x : Task Nat := Task.pure 1\n",
            "def x : BaseIO Unit := pure ()\n",
            "def x : EIO Empty Unit := pure ()\n",
            "def x : EST Empty Unit Unit := pure ()\n",
            "def x := IO.RealWorld\n",
            "import Std.Time\n",
            "import Std.Time.Timestamp\n",
            "import Std.Net\n",
            "import Std.Process\n",
            "import Std.Internal.UV\n",
            "import Init.System\n",
            "import BaseIO\n",
            "import EIO\n",
            "import EST\n",
            "import RealWorld\n",
            "def now := Std.Time.Timestamp.now\n",
            "def sock := Std.Net.Socket\n",
            "def uv := Std.Internal.UV.Loop\n",
            "def proc := Std.Process.output\n",
            "def sys := Init.System.FilePath\n",
        ];
        for src in evil_cases {
            assert!(
                matches!(scan_static_escapes(src), Err(PreflightStaticError::StaticEscape(_))),
                "expected StaticEscape rejection for: {src:?}"
            );
        }
    }
}
