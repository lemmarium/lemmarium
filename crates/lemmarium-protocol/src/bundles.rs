//! `SPEC-05 §4.2 & §5`: Zero-Trust `GoalBundle` / `StubBundle` Catalog Schemas,
//! Wallet Concurrency Window `W(w)`, Static Source/Namespace Preflight Rules,
//! and Pure `#![no_std]` Light-Client 256-bit JMT Stub Verification.
//!
//! Strictly `#![no_std] + alloc`, zero async, zero IO, zero RNG, `wasm32-unknown-unknown` clean!

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lemmarium_crypto::{Hash32, NodeId, WalletId, sha256, verify_auth_sig};

use crate::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor};
use crate::executor::select_committee;
use crate::merkle::{JmtTree, SmtProof, jmt_verify_inclusion, jmt_verify_non_existence};
use crate::params::ProtocolParams;
use crate::snapshot::{MAX_SNAPSHOT_CHUNK_BYTES, RawKvLeaf, SNAPSHOT_VERSION_V1};
use crate::state_leaves::{
    GoalLeaf, PREFIX_DA_CONFIRMED, PREFIX_GOAL, PREFIX_STUB, RosterNodeLeaf, StubLeaf, U64Leaf,
    key_hash32,
};
use crate::types::{
    BlockHeader, CommitteeOutcome, Lemma, Network, TAG_TX_GOAL_CREATE, TAG_TX_GOAL_DECOMPOSE,
    TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, TxExecutionRecord,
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

fn encode_kv_list(entries: &[RawKvLeaf]) -> CborValue {
    CborValue::Array(
        entries
            .iter()
            .map(|(k, v)| {
                CborValue::Array(vec![
                    CborValue::bytes(k.clone()),
                    CborValue::bytes(v.clone()),
                ])
            })
            .collect(),
    )
}

fn decode_kv_list_strict(v: &CborValue) -> Result<Vec<RawKvLeaf>, CborError> {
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
                "bundle tree leaves not strictly ascending by key_bytes",
            ));
        }
        out.push((k, val));
    }
    Ok(out)
}

fn verify_and_assemble_chunks(
    chunk_size_bytes: u32,
    total_payload_bytes: u64,
    chunk_hashes: &[Hash32],
    chunks: &[Vec<u8>],
) -> Result<Vec<u8>, BundleError> {
    if chunks.len() != chunk_hashes.len() {
        return Err(BundleError::InvalidChunkCount {
            expected: chunk_hashes.len(),
            actual: chunks.len(),
        });
    }
    let mut assembled = Vec::with_capacity(total_payload_bytes as usize);
    let last_idx = chunks.len().saturating_sub(1);
    for (idx, ch) in chunks.iter().enumerate() {
        let expected_len = if idx < last_idx {
            chunk_size_bytes as usize
        } else {
            (total_payload_bytes as usize)
                .checked_sub(idx.saturating_mul(chunk_size_bytes as usize))
                .ok_or(BundleError::InvalidChunkSize {
                    index: idx,
                    expected: 0,
                    actual: ch.len(),
                })?
        };
        if ch.len() != expected_len {
            return Err(BundleError::InvalidChunkSize {
                index: idx,
                expected: expected_len,
                actual: ch.len(),
            });
        }
        if sha256(ch) != chunk_hashes[idx] {
            return Err(BundleError::ChunkHashMismatch(idx));
        }
        assembled.extend_from_slice(ch);
    }
    Ok(assembled)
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
        let expected_chunks = total_payload_bytes.div_ceil(chunk_size_bytes as u64) as usize;
        if chunk_hashes.len() != expected_chunks {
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
pub fn verify_goal_bundle<FDecomp>(
    manifest: &GoalBundleManifest,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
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
    )?;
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
        let expected_chunks = total_payload_bytes.div_ceil(chunk_size_bytes as u64) as usize;
        if chunk_hashes.len() != expected_chunks {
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

/// 2-element Canonical CBOR `StubBundlePayload` (Zstd-compressed before chunking, `SPEC-05 §4.2 #2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubBundlePayload {
    pub tree1_leaves_sorted: Vec<RawKvLeaf>,
    pub active_stubs_sorted: Vec<(Hash32, Vec<u8>)>,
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
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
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
        Ok(Self {
            tree1_leaves_sorted,
            active_stubs_sorted,
        })
    }
}

/// Zero-trust client verification of a downloaded `StubBundle` (`SPEC-05 §4.2 #2`).
///
/// Recomputes `JmtTree(tree1_leaves_sorted).root() == stubs_merkle_root` and verifies EVERY
/// active un-superseded `0x11` stub body matches `SHA256(stub_lean) == 0x11[tx_cid].stub_cid_opt`.
pub fn verify_stub_bundle<FDecomp>(
    manifest: &StubBundleManifest,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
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
    )?;
    let raw_cbor = decompress_zstd(&compressed).map_err(BundleError::DecompressionFailed)?;
    let payload = StubBundlePayload::decode_canonical(&raw_cbor)?;

    let mut jmt = JmtTree::new();
    let mut required_stub_cids: BTreeMap<Hash32, Hash32> = BTreeMap::new();
    for (k, v) in &payload.tree1_leaves_sorted {
        jmt.insert_raw(k, v);
        if k.len() == 33 && k[0] == PREFIX_STUB {
            let mut cid = [0u8; 32];
            cid.copy_from_slice(&k[1..33]);
            let cv = decode_strict_cbor(v)?;
            let leaf = StubLeaf::from_cbor(&cv)?;
            // Active non-null stub that is not revoked and not superseded by an active patch
            if matches!(leaf.status, StubLeaf::STATUS_CONFIRMED | StubLeaf::STATUS_HEALED)
                && leaf.active_patch_cid_opt.is_none()
                && let Some(scid) = leaf.stub_cid_opt
            {
                required_stub_cids.insert(cid, scid);
            }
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
    pub preconfirm_record_opt: Option<&'a TxExecutionRecord>,
}

/// Optional anchor context required ONLY when verifying a `PRECONFIRMED` (`0x80`) stub.
pub struct PreconfirmAnchor<'a> {
    pub network: Network,
    pub chain_context_hash: Hash32,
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
                let anchor = preconfirm_anchor.ok_or(
                    LightStubVerifyError::InvalidPreconfirmCert("missing Roster[H_ref] anchor"),
                )?;
                verify_preconfirm_0x80_record(rec, &resp.tx_cid, anchor)?;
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
            let derived = StubStateStatus::from_stub_leaf(orig_leaf);
            if resp.claimed_status != derived {
                return Err(LightStubVerifyError::StatusMismatch {
                    claimed: resp.claimed_status,
                    derived,
                });
            }

            let mut effective_cid = resp.tx_cid;

            // 2. Branch by tx_kind and patch pointer (`SPEC-05 §5`)
            if matches!(derived, StubStateStatus::Finalized | StubStateStatus::Healed) {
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
                            if patch_leaf.status != StubLeaf::STATUS_CONFIRMED
                                || !patch_leaf.taint_reasons_sorted.is_empty()
                                || patch_leaf.exported_decls_hash != orig_leaf.exported_decls_hash
                            {
                                return Err(LightStubVerifyError::InvalidPatchLeaf(
                                    "patch leaf unhealthy or exported_decls_hash mismatch",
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
                    _ => {}
                }
            }

            // 3. Optional `0x14 || active_cid` DA confirmation proof verification
            let verified_da = if let Some(da_block) = resp.da_confirmed_block_opt {
                if let Some(da_proof) = resp.da_smt_proof_opt {
                    let da_key = key_hash32(PREFIX_DA_CONFIRMED, &effective_cid);
                    let da_val = U64Leaf(da_block).encode_canonical();
                    if !jmt_verify_inclusion(stubs_root, &da_key, &da_val, da_proof) {
                        return Err(LightStubVerifyError::InvalidDaProof);
                    }
                    Some(da_block)
                } else {
                    None
                }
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
    rec: &TxExecutionRecord,
    expected_tx_cid: &Hash32,
    anchor: &PreconfirmAnchor<'_>,
) -> Result<(), LightStubVerifyError> {
    let cid = rec.tx_header.tx_cid();
    if &cid != expected_tx_cid
        || &rec.outcome_cert.outcome.tx_cid != expected_tx_cid
        || rec.outcome_cert.outcome.verdict_kind != CommitteeOutcome::VERDICT_PASS
    {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "tx_cid or PASS verdict mismatch",
        ));
    }
    let foundation = match &rec.tx_header.payload_head {
        crate::types::TxPayloadHead::ProofSubmit { foundation, .. }
        | crate::types::TxPayloadHead::ProofPatch { foundation, .. }
        | crate::types::TxPayloadHead::GoalCreate { foundation, .. }
        | crate::types::TxPayloadHead::GoalDecompose { foundation, .. } => foundation.as_str(),
        _ => {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "non-compile tx in preconfirm record",
            ));
        }
    };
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

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Validate module name ownership (`U_<hex16>.*` personal namespace + reserved prefix blocking).
pub fn validate_module_namespace(
    module_name: &str,
    sender: &WalletId,
) -> Result<(), PreflightStaticError> {
    if module_name.is_empty() || module_name.len() > 128 {
        return Err(PreflightStaticError::BadNamespaceFormat(
            "module_name must be 1..=128 bytes".to_string(),
        ));
    }
    for reserved in [
        "Lemmarium.Stub",
        "Lemmarium.Harness",
        "_LmrWrap",
        "__LMR_PROOF_ERASED__",
    ] {
        if module_name == reserved || module_name.starts_with(&alloc::format!("{reserved}.")) {
            return Err(PreflightStaticError::ForbiddenNamespace(alloc::format!(
                "reserved namespace '{reserved}' is forbidden"
            )));
        }
    }
    for seg in module_name.split('.') {
        if seg.is_empty()
            || !seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '\'')
        {
            return Err(PreflightStaticError::BadNamespaceFormat(alloc::format!(
                "invalid module_name segment '{seg}'"
            )));
        }
    }
    // Check personal `U_<hex16>.*` namespace ownership (`SPEC-02 §1`, `SPEC-05 §2.3 -32003`)
    let first_seg = module_name.split('.').next().unwrap_or("");
    if let Some(rest) = first_seg.strip_prefix("U_") {
        if rest.len() != 16 || !rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(PreflightStaticError::BadNamespaceFormat(
                "U_<hex16> prefix must be exactly 16 lowercase hex chars".to_string(),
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

/// Fast static escape screen for Lean 4 source (`SPEC-02 §1`, `SPEC-05 §3.2`).
pub fn scan_static_escapes(source: &str) -> Result<(), PreflightStaticError> {
    const FORBIDDEN_TOKENS: &[&str] = &[
        "Lean.ofReduceBool",
        "Lean.trustCompiler",
        "@[extern",
        "@[implemented_by",
        "@[csimp",
        "__LMR_PROOF_ERASED__",
        "_LmrWrap",
        "Lemmarium.Harness",
    ];
    for pat in FORBIDDEN_TOKENS {
        if source.contains(pat) {
            return Err(PreflightStaticError::StaticEscape(alloc::format!(
                "forbidden static primitive '{pat}'"
            )));
        }
    }
    for line in source.lines() {
        let t = line.trim();
        if t.starts_with("axiom ")
            || t.starts_with("unsafe ")
            || t.starts_with("import Lemmarium.Harness")
            || t == "sorry"
            || t.ends_with(" sorry")
            || t.contains(" sorry ")
            || t.contains(":= sorry")
        {
            return Err(PreflightStaticError::StaticEscape(alloc::format!(
                "forbidden keyword on line: {t}"
            )));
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
                &hdr.header_hash(),
                &goals_root,
                &g_chunks,
                |b| Ok(b.to_vec()),
            ),
            Ok(g_payload)
        );

        // Tamper 1 byte of chunk -> immediate ChunkHashMismatch!
        let mut bad_chunks = g_chunks.clone();
        bad_chunks[0][0] ^= 0x01;
        assert_eq!(
            verify_goal_bundle(
                &g_manifest,
                Network::Devnet,
                &hdr.genesis_hash,
                &hdr.header_hash(),
                &goals_root,
                &bad_chunks,
                |b| Ok(b.to_vec()),
            ),
            Err(BundleError::ChunkHashMismatch(0))
        );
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
                preconfirm_record_opt: None,
            },
            true,
            None,
        )
        .unwrap();
        assert_eq!(ok.status, StubStateStatus::Healed);
        assert_eq!(ok.effective_cid, patch_cid);
        assert_eq!(ok.da_confirmed_block_opt, Some(12));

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
}
