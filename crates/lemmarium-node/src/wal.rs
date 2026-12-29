//! Crash-safe external Sign-Before-WAL (`SPEC-01 §3.3` & `SPEC-03 §3.2`).
//!
//! Every `PREVOTE` / `PRECOMMIT` (both `Some(H)` and `NIL`), own `BLOCK_PROPOSE`, monotonic
//! `PrevoteQC` lock update, and pending `FinalityCert` MUST be durably `fsync`ed (`File::sync_all`)
//! to this WAL before any signature is emitted onto the network. WAL truncation (`height <= H_db`)
//! is strictly executed ONLY AFTER SQLite `BEGIN IMMEDIATE ... COMMIT` succeeds, while preserving
//! `WalContext` and monotonic `max_signed_height`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use lemmarium_crypto::{Hash32, NodeId, sha256};
use lemmarium_protocol::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor, encode_cbor};
use lemmarium_protocol::types::{BlockPropose, FinalityCert, Network, PrevoteQc, Vote};

pub const WAL_STEP_PROPOSE: u8 = 0;
pub const WAL_STEP_PREVOTE: u8 = 1;
pub const WAL_STEP_PRECOMMIT: u8 = 2;
/// Hard ceiling on a single WAL frame payload (`16 MiB`, plenty for 8 MiB `0x61` + QC).
pub const MAX_WAL_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// WAL v2 frame header layout:
/// `magic[4] = b"LWAL" || seq_be[8] || len_be[4] || hdr_tag[8] || payload[len] || body_mac[32]`
const WAL_FRAME_MAGIC: [u8; 4] = *b"LWAL";
const WAL_HDR_LEN: usize = 24;
const WAL_BODY_MAC_LEN: usize = 32;
const WAL_HDR_DOMAIN: &[u8] = b"LMR_WAL_HDR_V2";
const WAL_BODY_DOMAIN: &[u8] = b"LMR_WAL_BODY_V2";

/// Atomic durable HWM sidecar layout (`<wal>.hwm`):
/// `magic[4] = b"LHWM" || committed_bytes_be[8] || committed_seq_be[8] || mac[32]`
const WAL_HWM_MAGIC: [u8; 4] = *b"LHWM";
const WAL_HWM_LEN: usize = 52;
const WAL_HWM_DOMAIN: &[u8] = b"LMR_WAL_HWM_V2";

#[inline]
fn atomic_tmp_path(path: &Path) -> PathBuf {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    PathBuf::from(tmp_os)
}

#[inline]
fn hwm_path(path: &Path) -> PathBuf {
    let mut hwm_os = path.as_os_str().to_os_string();
    hwm_os.push(".hwm");
    PathBuf::from(hwm_os)
}

#[inline]
fn compute_wal_hdr_tag(magic: &[u8; 4], seq: u64, len: u32) -> [u8; 8] {
    let mut preimage = Vec::with_capacity(WAL_HDR_DOMAIN.len() + 16);
    preimage.extend_from_slice(WAL_HDR_DOMAIN);
    preimage.extend_from_slice(magic);
    preimage.extend_from_slice(&seq.to_be_bytes());
    preimage.extend_from_slice(&len.to_be_bytes());
    let digest = sha256(&preimage);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest[..8]);
    tag
}

#[inline]
fn compute_wal_body_mac(seq: u64, len: u32, payload: &[u8]) -> Hash32 {
    let mut preimage = Vec::with_capacity(WAL_BODY_DOMAIN.len() + 12 + payload.len());
    preimage.extend_from_slice(WAL_BODY_DOMAIN);
    preimage.extend_from_slice(&seq.to_be_bytes());
    preimage.extend_from_slice(&len.to_be_bytes());
    preimage.extend_from_slice(payload);
    sha256(&preimage)
}

#[inline]
fn compute_hwm_mac(magic: &[u8; 4], committed_bytes: u64, committed_seq: u64) -> Hash32 {
    let mut preimage = Vec::with_capacity(WAL_HWM_DOMAIN.len() + 20);
    preimage.extend_from_slice(WAL_HWM_DOMAIN);
    preimage.extend_from_slice(magic);
    preimage.extend_from_slice(&committed_bytes.to_be_bytes());
    preimage.extend_from_slice(&committed_seq.to_be_bytes());
    sha256(&preimage)
}

#[inline]
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            let dir = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            let d = File::open(dir)?;
            d.sync_all()?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Windows- and POSIX-safe atomic file replacement: writes `<path>.tmp`, flushes via
/// `File::sync_all`, replaces `path` cleanly (retrying transient Windows sharing locks without
/// swallowing errors), and `fsync`s the parent directory on POSIX.
pub fn atomic_write_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = atomic_tmp_path(path);
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    #[cfg(windows)]
    {
        if fs::rename(&tmp, path).is_ok() {
            return Ok(());
        }
        let mut last_err = None;
        for attempt in 0..5u32 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            }
            match fs::rename(&tmp, path) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| std::io::Error::other("atomic rename failed")))
    }
    #[cfg(not(windows))]
    {
        fs::rename(&tmp, path)?;
        sync_parent_dir(path)?;
        Ok(())
    }
}

/// Cryptographic domain & node identity binding persisted inside `ConsensusWal`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalContext {
    pub network: Network,
    pub genesis_hash: Hash32,
    pub chain_context_hash: Hash32,
    pub node_id: NodeId,
}

impl CanonicalCbor for WalContext {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.network as u8 as u64),
            CborValue::hash32(&self.genesis_hash),
            CborValue::hash32(&self.chain_context_hash),
            CborValue::hash32(&self.node_id),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        Ok(Self {
            network: Network::try_from(a[0].as_u8()?)?,
            genesis_hash: a[1].as_hash32()?,
            chain_context_hash: a[2].as_hash32()?,
            node_id: a[3].as_hash32()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalError {
    DoubleSignPrevented {
        height: u64,
        round: u32,
        step: u8,
        existing: Option<Hash32>,
        attempted: Option<Hash32>,
    },
    LockDowngradePrevented {
        height: u64,
        existing_round: u32,
        attempted_round: u32,
    },
    EquivocatingQcSafetyHalt {
        height: u64,
        round: u32,
        existing_hash: Hash32,
        conflicting_hash: Hash32,
    },
    ContextMismatch {
        expected: Box<WalContext>,
        found: Box<WalContext>,
    },
    Io(String),
    CorruptWal(String),
}

impl fmt::Display for WalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for WalError {}

/// Persisted vote entry guaranteeing exact idempotent re-send & zero double-sign across restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalVoteEntry {
    pub height: u64,
    pub round: u32,
    pub step: u8, // 1 = PREVOTE, 2 = PRECOMMIT
    pub voted_hash_opt: Option<Hash32>,
    pub vote_cbor: Vec<u8>,
}

/// Persisted monotonic lock state including full original `0x61 BLOCK_PROPOSE` frame bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalLockEntry {
    pub height: u64,
    pub locked_round: u32,
    pub locked_hash: Hash32,
    pub locked_qc: PrevoteQc,
    pub locked_propose_cbor: Vec<u8>,
}

impl WalLockEntry {
    pub fn decode_propose(&self) -> Result<BlockPropose, CborError> {
        BlockPropose::decode_canonical(&self.locked_propose_cbor)
    }
}

/// Persisted own `0x61 BLOCK_PROPOSE` entry guaranteeing a proposer never builds a 2nd conflicting
/// candidate for `(height, round)` after crash-restart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalProposalEntry {
    pub height: u64,
    pub round: u32,
    pub proposal_hash: Hash32,
    pub propose_cbor: Vec<u8>,
}

impl WalProposalEntry {
    pub fn decode_propose(&self) -> Result<BlockPropose, CborError> {
        BlockPropose::decode_canonical(&self.propose_cbor)
    }
}

/// Persisted pending `FinalityCert` captured when `>= Q(W)` non-nil precommits arrive before the
/// matching block payload, surviving restart so the witness stops signing further votes at `height`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalPendingFinalityEntry {
    pub height: u64,
    pub round: u32,
    pub header_hash: Hash32,
    pub finality_cert: FinalityCert,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum WalRecord {
    Vote(WalVoteEntry),
    Lock(WalLockEntry),
    Context(WalContext),
    Proposal(WalProposalEntry),
    PendingFinality(WalPendingFinalityEntry),
    MaxSignedHeight(u64),
}

impl CanonicalCbor for WalRecord {
    fn to_cbor(&self) -> CborValue {
        match self {
            Self::Vote(v) => CborValue::Array(vec![
                CborValue::uint(1),
                CborValue::uint(v.height),
                CborValue::uint(v.round as u64),
                CborValue::uint(v.step as u64),
                CborValue::opt(v.voted_hash_opt, |h| CborValue::hash32(&h)),
                CborValue::bytes(v.vote_cbor.clone()),
            ]),
            Self::Lock(l) => CborValue::Array(vec![
                CborValue::uint(2),
                CborValue::uint(l.height),
                CborValue::uint(l.locked_round as u64),
                CborValue::hash32(&l.locked_hash),
                l.locked_qc.to_cbor(),
                CborValue::bytes(l.locked_propose_cbor.clone()),
            ]),
            Self::Context(c) => CborValue::Array(vec![CborValue::uint(3), c.to_cbor()]),
            Self::Proposal(p) => CborValue::Array(vec![
                CborValue::uint(4),
                CborValue::uint(p.height),
                CborValue::uint(p.round as u64),
                CborValue::hash32(&p.proposal_hash),
                CborValue::bytes(p.propose_cbor.clone()),
            ]),
            Self::PendingFinality(pf) => CborValue::Array(vec![
                CborValue::uint(5),
                CborValue::uint(pf.height),
                CborValue::uint(pf.round as u64),
                CborValue::hash32(&pf.header_hash),
                pf.finality_cert.to_cbor(),
            ]),
            Self::MaxSignedHeight(h) => {
                CborValue::Array(vec![CborValue::uint(6), CborValue::uint(*h)])
            }
        }
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array()?;
        if a.is_empty() {
            return Err(CborError::ConstraintViolation("empty WalRecord"));
        }
        match a[0].as_u8()? {
            1 => {
                let a = v.as_array_exact(6)?;
                Ok(Self::Vote(WalVoteEntry {
                    height: a[1].as_u64()?,
                    round: a[2].as_u32()?,
                    step: a[3].as_u8()?,
                    voted_hash_opt: a[4].as_opt(CborValue::as_hash32)?,
                    vote_cbor: a[5].as_bytes()?.to_vec(),
                }))
            }
            2 => {
                let a = v.as_array_exact(6)?;
                Ok(Self::Lock(WalLockEntry {
                    height: a[1].as_u64()?,
                    locked_round: a[2].as_u32()?,
                    locked_hash: a[3].as_hash32()?,
                    locked_qc: PrevoteQc::from_cbor(&a[4])?,
                    locked_propose_cbor: a[5].as_bytes()?.to_vec(),
                }))
            }
            3 => {
                let a = v.as_array_exact(2)?;
                Ok(Self::Context(WalContext::from_cbor(&a[1])?))
            }
            4 => {
                let a = v.as_array_exact(5)?;
                Ok(Self::Proposal(WalProposalEntry {
                    height: a[1].as_u64()?,
                    round: a[2].as_u32()?,
                    proposal_hash: a[3].as_hash32()?,
                    propose_cbor: a[4].as_bytes()?.to_vec(),
                }))
            }
            5 => {
                let a = v.as_array_exact(5)?;
                Ok(Self::PendingFinality(WalPendingFinalityEntry {
                    height: a[1].as_u64()?,
                    round: a[2].as_u32()?,
                    header_hash: a[3].as_hash32()?,
                    finality_cert: FinalityCert::from_cbor(&a[4])?,
                }))
            }
            6 => {
                let a = v.as_array_exact(2)?;
                Ok(Self::MaxSignedHeight(a[1].as_u64()?))
            }
            other => Err(CborError::InvalidVariant(other as u64)),
        }
    }
}

/// External crash-safe sign-before-WAL (supports both real `fsync`ed disk file and pure in-memory mode).
#[derive(Clone, Debug)]
pub struct ConsensusWal {
    path: Option<PathBuf>,
    context: Option<WalContext>,
    votes: BTreeMap<(u64, u32, u8), WalVoteEntry>,
    locks: BTreeMap<u64, WalLockEntry>,
    proposals: BTreeMap<(u64, u32), WalProposalEntry>,
    pending_finality: BTreeMap<u64, WalPendingFinalityEntry>,
    max_signed_height: u64,
    next_seq: u64,
    committed_bytes: u64,
    committed_seq: u64,
}

impl ConsensusWal {
    /// Create a pure in-memory WAL (for ultra-fast SimNet tests without temp files).
    pub fn in_memory() -> Self {
        Self {
            path: None,
            context: None,
            votes: BTreeMap::new(),
            locks: BTreeMap::new(),
            proposals: BTreeMap::new(),
            pending_finality: BTreeMap::new(),
            max_signed_height: 0,
            next_seq: 1,
            committed_bytes: 0,
            committed_seq: 0,
        }
    }

    /// Create a pure in-memory WAL bound to a specific `(network, genesis_hash, chain_context_hash, node_id)`.
    pub fn in_memory_bound(ctx: WalContext) -> Self {
        let mut wal = Self::in_memory();
        wal.context = Some(ctx);
        wal
    }

    /// Open (or create) a durable `fsync`-backed WAL file on disk and recover all records
    /// strictly above `db_committed_height` (`SPEC-03 §3.2` crash-between-steps reconciliation!).
    pub fn open_and_recover(
        path: impl AsRef<Path>,
        db_committed_height: u64,
    ) -> Result<Self, WalError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| WalError::Io(e.to_string()))?;
        }
        let mut wal = Self {
            path: Some(path.clone()),
            context: None,
            votes: BTreeMap::new(),
            locks: BTreeMap::new(),
            proposals: BTreeMap::new(),
            pending_finality: BTreeMap::new(),
            max_signed_height: 0,
            next_seq: 1,
            committed_bytes: 0,
            committed_seq: 0,
        };
        // Crash recovery for atomic rename window: if main file was removed before rename,
        // promote exact `<path>.tmp` (matching `atomic_write_file`) seamlessly!
        let tmp = atomic_tmp_path(&path);
        if !path.exists() && tmp.exists() {
            fs::rename(&tmp, &path).map_err(|e| WalError::Io(e.to_string()))?;
            sync_parent_dir(&path).map_err(|e| WalError::Io(e.to_string()))?;
        }

        // Load durable committed HWM sidecar (`<wal>.hwm`), failing closed on corruption.
        let hwm_opt = Self::read_hwm(&path)?;
        let (hwm_bytes, hwm_seq) = hwm_opt.unwrap_or((0, 0));

        if !path.exists() {
            if hwm_bytes > 0 || hwm_seq > 0 {
                return Err(WalError::CorruptWal(format!(
                    "WAL file missing while committed HWM requires ({hwm_bytes} bytes, seq {hwm_seq})"
                )));
            }
            return Ok(wal);
        }

        let mut raw = Vec::new();
        File::open(&path)
            .map_err(|e| WalError::Io(e.to_string()))?
            .read_to_end(&mut raw)
            .map_err(|e| WalError::Io(e.to_string()))?;

        let mut off = 0usize;
        let mut last_seq = 0u64;
        let mut expected_seq = 1u64;
        let mut had_stale_or_partial = false;

        while off < raw.len() {
            let rem = raw.len() - off;
            if rem < WAL_HDR_LEN {
                // Partial header tail: NEVER allow truncation below committed HWM!
                if (off as u64) < hwm_bytes || last_seq < hwm_seq {
                    return Err(WalError::CorruptWal(format!(
                        "WAL truncated before committed HWM at offset {off} < {hwm_bytes}"
                    )));
                }
                // Even past HWM, any non-matching magic prefix indicates corruption, not clean tail tear.
                let prefix_len = rem.min(WAL_FRAME_MAGIC.len());
                if raw[off..off + prefix_len] != WAL_FRAME_MAGIC[..prefix_len] {
                    return Err(WalError::CorruptWal(
                        "corrupt WAL frame magic prefix in partial tail".into(),
                    ));
                }
                had_stale_or_partial = true;
                break;
            }

            // ALWAYS authenticate `magic` and `hdr_tag` BEFORE any length-based truncation checks!
            let magic: [u8; 4] = raw[off..off + 4].try_into().unwrap();
            if magic != WAL_FRAME_MAGIC {
                return Err(WalError::CorruptWal(
                    "invalid WAL v2 frame magic".into(),
                ));
            }
            let seq = u64::from_be_bytes(raw[off + 4..off + 12].try_into().unwrap());
            let len_u32 = u32::from_be_bytes(raw[off + 12..off + 16].try_into().unwrap());
            let hdr_tag: [u8; 8] = raw[off + 16..off + 24].try_into().unwrap();
            let expected_hdr_tag = compute_wal_hdr_tag(&magic, seq, len_u32);
            if hdr_tag != expected_hdr_tag {
                return Err(WalError::CorruptWal(
                    "WAL v2 frame header MAC mismatch".into(),
                ));
            }
            if seq != expected_seq {
                return Err(WalError::CorruptWal(format!(
                    "non-sequential WAL frame seq {seq}, expected {expected_seq}"
                )));
            }
            let len = len_u32 as usize;
            if len == 0 || len > MAX_WAL_FRAME_BYTES {
                return Err(WalError::CorruptWal(format!(
                    "invalid WAL frame length {len}"
                )));
            }

            let frame_total = WAL_HDR_LEN
                .checked_add(len)
                .and_then(|n| n.checked_add(WAL_BODY_MAC_LEN))
                .ok_or_else(|| WalError::CorruptWal("WAL frame length overflow".into()))?;
            if rem < frame_total {
                // Header tag is valid, frame torn mid-body/mac: ONLY allowed strictly at/past committed HWM!
                if (off as u64) < hwm_bytes || last_seq < hwm_seq {
                    return Err(WalError::CorruptWal(format!(
                        "WAL frame truncated before committed HWM at offset {off} < {hwm_bytes}"
                    )));
                }
                had_stale_or_partial = true;
                break;
            }

            let payload = &raw[off + WAL_HDR_LEN..off + WAL_HDR_LEN + len];
            let expected_mac: Hash32 = raw
                [off + WAL_HDR_LEN + len..off + frame_total]
                .try_into()
                .unwrap();
            if compute_wal_body_mac(seq, len_u32, payload) != expected_mac {
                return Err(WalError::CorruptWal(
                    "WAL v2 frame body MAC mismatch".into(),
                ));
            }
            off += frame_total;
            last_seq = seq;
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or_else(|| WalError::CorruptWal("WAL sequence overflow".into()))?;

            let cval =
                decode_strict_cbor(payload).map_err(|e| WalError::CorruptWal(e.to_string()))?;
            let rec =
                WalRecord::from_cbor(&cval).map_err(|e| WalError::CorruptWal(e.to_string()))?;
            match rec {
                WalRecord::Vote(v) => {
                    if !matches!(v.step, WAL_STEP_PREVOTE | WAL_STEP_PRECOMMIT) {
                        return Err(WalError::CorruptWal(format!(
                            "invalid WAL vote step {}",
                            v.step
                        )));
                    }
                    let decoded_vote = Vote::decode_canonical(&v.vote_cbor)
                        .map_err(|e| WalError::CorruptWal(format!("corrupt WAL vote CBOR: {e}")))?;
                    if decoded_vote.block_height != v.height
                        || decoded_vote.round != v.round
                        || decoded_vote.header_hash_opt != v.voted_hash_opt
                    {
                        return Err(WalError::CorruptWal(
                            "WAL vote metadata mismatches embedded Vote CBOR".into(),
                        ));
                    }
                    wal.max_signed_height = wal.max_signed_height.max(v.height);
                    if v.height <= db_committed_height {
                        had_stale_or_partial = true;
                    } else if let Some(existing) = wal.votes.get(&(v.height, v.round, v.step)) {
                        if existing.voted_hash_opt != v.voted_hash_opt {
                            return Err(WalError::CorruptWal(
                                "conflicting WAL votes for same (height, round, step)".into(),
                            ));
                        }
                        had_stale_or_partial = true;
                    } else {
                        wal.votes.insert((v.height, v.round, v.step), v);
                    }
                }
                WalRecord::Lock(l) => {
                    if l.locked_qc.locked_round != l.locked_round
                        || l.locked_qc.header_hash != l.locked_hash
                    {
                        return Err(WalError::CorruptWal(
                            "WAL lock metadata mismatches embedded PrevoteQc".into(),
                        ));
                    }
                    wal.max_signed_height = wal.max_signed_height.max(l.height);
                    if l.height <= db_committed_height {
                        had_stale_or_partial = true;
                    } else {
                        if let Some(existing) = wal.locks.get(&l.height) {
                            if l.locked_round < existing.locked_round {
                                return Err(WalError::CorruptWal(
                                    "non-monotonic WAL lock round downgrade on replay".into(),
                                ));
                            }
                            if l.locked_round == existing.locked_round
                                && l.locked_hash != existing.locked_hash
                            {
                                return Err(WalError::CorruptWal(
                                    "conflicting WAL lock hash at equal round on replay".into(),
                                ));
                            }
                        }
                        wal.locks.insert(l.height, l);
                    }
                }
                WalRecord::Context(ctx) => {
                    if let Some(existing) = wal.context {
                        if existing != ctx {
                            return Err(WalError::CorruptWal(
                                "conflicting WAL context records on replay".into(),
                            ));
                        }
                        had_stale_or_partial = true;
                    } else {
                        wal.context = Some(ctx);
                    }
                }
                WalRecord::Proposal(p) => {
                    let decoded_prop = p.decode_propose().map_err(|e| {
                        WalError::CorruptWal(format!("corrupt WAL proposal CBOR: {e}"))
                    })?;
                    if decoded_prop.block_height != p.height
                        || decoded_prop.header.block_height != p.height
                        || decoded_prop.round != p.round
                        || decoded_prop.header.header_hash() != p.proposal_hash
                    {
                        return Err(WalError::CorruptWal(
                            "WAL proposal metadata mismatches embedded BlockPropose CBOR".into(),
                        ));
                    }
                    wal.max_signed_height = wal.max_signed_height.max(p.height);
                    if p.height <= db_committed_height {
                        had_stale_or_partial = true;
                    } else if let Some(existing) = wal.proposals.get(&(p.height, p.round)) {
                        if existing.proposal_hash != p.proposal_hash {
                            return Err(WalError::CorruptWal(
                                "conflicting WAL proposals for same (height, round)".into(),
                            ));
                        }
                        had_stale_or_partial = true;
                    } else {
                        wal.proposals.insert((p.height, p.round), p);
                    }
                }
                WalRecord::PendingFinality(pf) => {
                    if pf.finality_cert.round != pf.round {
                        return Err(WalError::CorruptWal(
                            "WAL pending finality round mismatches embedded FinalityCert".into(),
                        ));
                    }
                    wal.max_signed_height = wal.max_signed_height.max(pf.height);
                    if pf.height <= db_committed_height {
                        had_stale_or_partial = true;
                    } else if let Some(existing) = wal.pending_finality.get(&pf.height) {
                        if existing.header_hash != pf.header_hash {
                            return Err(WalError::CorruptWal(
                                "conflicting WAL pending finality hash at same height".into(),
                            ));
                        }
                        if pf.finality_cert.precommits.len()
                            > existing.finality_cert.precommits.len()
                        {
                            wal.pending_finality.insert(pf.height, pf);
                        }
                        had_stale_or_partial = true;
                    } else {
                        wal.pending_finality.insert(pf.height, pf);
                    }
                }
                WalRecord::MaxSignedHeight(h) => {
                    wal.max_signed_height = wal.max_signed_height.max(h);
                }
            }
        }

        // Reject silent truncation of already-fsynced records even when cut cleanly on a frame boundary!
        if (off as u64) < hwm_bytes || last_seq < hwm_seq {
            return Err(WalError::CorruptWal(format!(
                "WAL truncated below committed HWM: recovered ({off} bytes, seq {last_seq}) < HWM ({hwm_bytes} bytes, seq {hwm_seq})"
            )));
        }

        wal.next_seq = expected_seq;
        wal.committed_bytes = off as u64;
        wal.committed_seq = last_seq;

        if had_stale_or_partial {
            wal.rewrite_full_atomic()?;
        } else if (off as u64) > hwm_bytes || last_seq > hwm_seq {
            Self::write_hwm_atomic(&path, off as u64, last_seq)?;
        }
        Ok(wal)
    }

    /// Open (or create) a durable WAL bound strictly to `ctx` (`network, genesis_hash, chain_context_hash, node_id`).
    /// Fails closed with `WalError::ContextMismatch` if the WAL on disk belongs to a different domain or identity.
    pub fn open_and_recover_bound(
        path: impl AsRef<Path>,
        db_committed_height: u64,
        ctx: WalContext,
    ) -> Result<Self, WalError> {
        let mut wal = Self::open_and_recover(path, db_committed_height)?;
        wal.bind_context(ctx)?;
        Ok(wal)
    }

    /// Bind this WAL to `ctx` if unbound, or verify an existing binding matches `ctx`.
    pub fn bind_context(&mut self, ctx: WalContext) -> Result<(), WalError> {
        if let Some(existing) = self.context {
            if existing != ctx {
                return Err(WalError::ContextMismatch {
                    expected: Box::new(ctx),
                    found: Box::new(existing),
                });
            }
            return Ok(());
        }
        self.append_record_durable(&WalRecord::Context(ctx))?;
        self.context = Some(ctx);
        Ok(())
    }

    pub fn context(&self) -> Option<&WalContext> {
        self.context.as_ref()
    }

    /// Highest consensus height ever signed/recorded by this WAL (survives `truncate_committed_through`).
    pub fn max_signed_height(&self) -> u64 {
        self.max_signed_height
    }

    /// Cleanly archive/replace an old-domain WAL on authorized social recovery so the node can
    /// start signing under `new_ctx` above `new_committed_height` without mixing domains.
    pub fn rotate_domain_for_recovery(
        &mut self,
        new_ctx: WalContext,
        new_committed_height: u64,
    ) -> Result<(), WalError> {
        if let Some(path) = self.path.clone()
            && path.exists()
        {
            let old_bytes = fs::read(&path).map_err(|e| WalError::Io(e.to_string()))?;
            let tag = match self.context {
                Some(old_ctx) => {
                    let h = sha256(&encode_cbor(&old_ctx.to_cbor()));
                    hex::encode(&h[..8])
                }
                None => "unbound".to_string(),
            };
            let mut archive_path = {
                let mut os = path.as_os_str().to_os_string();
                os.push(format!(".archived.{tag}"));
                PathBuf::from(os)
            };
            let mut suffix = 1u32;
            while archive_path.exists() {
                let mut os = path.as_os_str().to_os_string();
                os.push(format!(".archived.{tag}.{suffix}"));
                archive_path = PathBuf::from(os);
                suffix = suffix.saturating_add(1);
            }
            atomic_write_file(&archive_path, &old_bytes)
                .map_err(|e| WalError::Io(e.to_string()))?;
        }

        let empty_votes = BTreeMap::new();
        let empty_locks = BTreeMap::new();
        let empty_proposals = BTreeMap::new();
        let empty_pending = BTreeMap::new();
        let (new_bytes, new_seq) = Self::write_snapshot_atomic(
            self.path.as_deref(),
            Some(new_ctx),
            &empty_votes,
            &empty_locks,
            &empty_proposals,
            &empty_pending,
            new_committed_height,
            self.committed_bytes,
            self.committed_seq,
        )?;

        self.context = Some(new_ctx);
        self.votes = empty_votes;
        self.locks = empty_locks;
        self.proposals = empty_proposals;
        self.pending_finality = empty_pending;
        self.max_signed_height = new_committed_height;
        self.committed_bytes = new_bytes;
        self.committed_seq = new_seq;
        self.next_seq = new_seq.saturating_add(1);
        Ok(())
    }

    pub fn get_vote(&self, height: u64, round: u32, step: u8) -> Option<&WalVoteEntry> {
        self.votes.get(&(height, round, step))
    }

    pub fn get_lock(&self, height: u64) -> Option<&WalLockEntry> {
        self.locks.get(&height)
    }

    pub fn get_proposal(&self, height: u64, round: u32) -> Option<&WalProposalEntry> {
        self.proposals.get(&(height, round))
    }

    pub fn proposals_for_height(&self, height: u64) -> Vec<&WalProposalEntry> {
        self.proposals
            .iter()
            .filter(|((h, _), _)| *h == height)
            .map(|(_, p)| p)
            .collect()
    }

    pub fn get_pending_finality(&self, height: u64) -> Option<&WalPendingFinalityEntry> {
        self.pending_finality.get(&height)
    }

    pub fn signed_votes_for_height(&self, height: u64) -> Vec<&WalVoteEntry> {
        self.votes
            .iter()
            .filter(|((h, _, _), _)| *h == height)
            .map(|(_, v)| v)
            .collect()
    }

    /// Persist our own signed `0x61 BLOCK_PROPOSE` BEFORE broadcast so a crash-restart in the
    /// same `(height, round)` replays ONLY this exact proposal and never emits a 2nd candidate.
    pub fn record_proposal(&mut self, propose: &BlockPropose) -> Result<BlockPropose, WalError> {
        let height = propose.block_height;
        let round = propose.round;
        let proposal_hash = propose.header.header_hash();
        if let Some(existing) = self.proposals.get(&(height, round)) {
            if existing.proposal_hash == proposal_hash {
                return existing
                    .decode_propose()
                    .map_err(|e| WalError::CorruptWal(e.to_string()));
            }
            return Err(WalError::DoubleSignPrevented {
                height,
                round,
                step: WAL_STEP_PROPOSE,
                existing: Some(existing.proposal_hash),
                attempted: Some(proposal_hash),
            });
        }
        let entry = WalProposalEntry {
            height,
            round,
            proposal_hash,
            propose_cbor: propose.encode_canonical(),
        };
        self.append_record_durable(&WalRecord::Proposal(entry.clone()))?;
        self.proposals.insert((height, round), entry);
        self.max_signed_height = self.max_signed_height.max(height);
        Ok(propose.clone())
    }

    /// Durably persist a `>= Q(W)` pending `FinalityCert` collected before block payload arrival.
    pub fn record_pending_finality(
        &mut self,
        height: u64,
        round: u32,
        header_hash: Hash32,
        finality_cert: FinalityCert,
    ) -> Result<bool, WalError> {
        if finality_cert.round != round {
            return Err(WalError::CorruptWal(
                "pending finality round mismatches FinalityCert.round".into(),
            ));
        }
        if let Some(existing) = self.pending_finality.get(&height) {
            if existing.header_hash != header_hash {
                return Err(WalError::EquivocatingQcSafetyHalt {
                    height,
                    round,
                    existing_hash: existing.header_hash,
                    conflicting_hash: header_hash,
                });
            }
            if finality_cert.precommits.len() <= existing.finality_cert.precommits.len() {
                return Ok(false);
            }
        }
        let entry = WalPendingFinalityEntry {
            height,
            round,
            header_hash,
            finality_cert,
        };
        self.append_record_durable(&WalRecord::PendingFinality(entry.clone()))?;
        self.pending_finality.insert(height, entry);
        self.max_signed_height = self.max_signed_height.max(height);
        Ok(true)
    }

    /// Sign-Before-WAL guard:
    /// - If `(height, round, step)` was already signed for the SAME `voted_hash_opt`, returns the
    ///   exact previously persisted `Vote` (safe idempotent re-send on crash recovery!).
    /// - If `(height, round, step)` was already signed for a DIFFERENT `voted_hash_opt` (including
    ///   `Some(H)` vs `NIL`), strictly rejects with `WalError::DoubleSignPrevented`!
    /// - Otherwise calls `sign_fn()` to produce the `Vote`, durably appends & `fsync`s to WAL,
    ///   and returns the `Vote`.
    pub fn record_vote_before_send<F>(
        &mut self,
        height: u64,
        round: u32,
        step: u8,
        voted_hash_opt: Option<Hash32>,
        sign_fn: F,
    ) -> Result<Vote, WalError>
    where
        F: FnOnce() -> Vote,
    {
        if !matches!(step, WAL_STEP_PREVOTE | WAL_STEP_PRECOMMIT) {
            return Err(WalError::CorruptWal(format!("invalid WAL step {step}")));
        }
        if let Some(existing) = self.votes.get(&(height, round, step)) {
            if existing.voted_hash_opt == voted_hash_opt {
                return Vote::decode_canonical(&existing.vote_cbor)
                    .map_err(|e| WalError::CorruptWal(e.to_string()));
            }
            return Err(WalError::DoubleSignPrevented {
                height,
                round,
                step,
                existing: existing.voted_hash_opt,
                attempted: voted_hash_opt,
            });
        }

        let vote = sign_fn();
        let entry = WalVoteEntry {
            height,
            round,
            step,
            voted_hash_opt,
            vote_cbor: vote.encode_canonical(),
        };
        self.append_record_durable(&WalRecord::Vote(entry.clone()))?;
        self.votes.insert((height, round, step), entry);
        self.max_signed_height = self.max_signed_height.max(height);
        Ok(vote)
    }

    /// Monotonically update the lock for `height` (`locked_round` must never decrease!).
    pub fn update_lock_monotonic(
        &mut self,
        height: u64,
        locked_round: u32,
        locked_hash: Hash32,
        locked_qc: PrevoteQc,
        locked_propose_cbor: Vec<u8>,
    ) -> Result<bool, WalError> {
        if let Some(existing) = self.locks.get(&height) {
            if locked_round < existing.locked_round {
                return Err(WalError::LockDowngradePrevented {
                    height,
                    existing_round: existing.locked_round,
                    attempted_round: locked_round,
                });
            }
            if locked_round == existing.locked_round {
                if existing.locked_hash != locked_hash {
                    return Err(WalError::EquivocatingQcSafetyHalt {
                        height,
                        round: locked_round,
                        existing_hash: existing.locked_hash,
                        conflicting_hash: locked_hash,
                    });
                }
                return Ok(false);
            }
        }
        let entry = WalLockEntry {
            height,
            locked_round,
            locked_hash,
            locked_qc,
            locked_propose_cbor,
        };
        self.append_record_durable(&WalRecord::Lock(entry.clone()))?;
        self.locks.insert(height, entry);
        self.max_signed_height = self.max_signed_height.max(height);
        Ok(true)
    }

    /// Step 2 of `SPEC-03 §3.2`: idempotently purge all WAL records with `height <= committed_height`.
    /// Persists the filtered snapshot atomically FIRST (preserving `context` and `max_signed_height`);
    /// mutates in-memory state ONLY after durable disk replacement succeeds (`F-04`).
    pub fn truncate_committed_through(&mut self, committed_height: u64) -> Result<(), WalError> {
        let next_votes: BTreeMap<(u64, u32, u8), WalVoteEntry> = self
            .votes
            .iter()
            .filter(|((h, _, _), _)| *h > committed_height)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let next_locks: BTreeMap<u64, WalLockEntry> = self
            .locks
            .iter()
            .filter(|(h, _)| **h > committed_height)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let next_proposals: BTreeMap<(u64, u32), WalProposalEntry> = self
            .proposals
            .iter()
            .filter(|((h, _), _)| *h > committed_height)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let next_pending_finality: BTreeMap<u64, WalPendingFinalityEntry> = self
            .pending_finality
            .iter()
            .filter(|(h, _)| **h > committed_height)
            .map(|(k, v)| (*k, v.clone()))
            .collect();

        let (new_bytes, new_seq) = Self::write_snapshot_atomic(
            self.path.as_deref(),
            self.context,
            &next_votes,
            &next_locks,
            &next_proposals,
            &next_pending_finality,
            self.max_signed_height,
            self.committed_bytes,
            self.committed_seq,
        )?;
        self.votes = next_votes;
        self.locks = next_locks;
        self.proposals = next_proposals;
        self.pending_finality = next_pending_finality;
        self.committed_bytes = new_bytes;
        self.committed_seq = new_seq;
        self.next_seq = new_seq.saturating_add(1);
        Ok(())
    }

    fn read_hwm(path: &Path) -> Result<Option<(u64, u64)>, WalError> {
        let hp = hwm_path(path);
        let hp_tmp = atomic_tmp_path(&hp);
        if !hp.exists() && hp_tmp.exists() {
            fs::rename(&hp_tmp, &hp).map_err(|e| WalError::Io(e.to_string()))?;
            sync_parent_dir(&hp).map_err(|e| WalError::Io(e.to_string()))?;
        }
        if !hp.exists() {
            return Ok(None);
        }
        let mut raw = Vec::new();
        File::open(&hp)
            .map_err(|e| WalError::Io(e.to_string()))?
            .read_to_end(&mut raw)
            .map_err(|e| WalError::Io(e.to_string()))?;
        if raw.len() != WAL_HWM_LEN {
            return Err(WalError::CorruptWal(format!(
                "corrupt WAL HWM file length {}",
                raw.len()
            )));
        }
        let magic: [u8; 4] = raw[0..4].try_into().unwrap();
        if magic != WAL_HWM_MAGIC {
            return Err(WalError::CorruptWal("invalid WAL HWM magic".into()));
        }
        let committed_bytes = u64::from_be_bytes(raw[4..12].try_into().unwrap());
        let committed_seq = u64::from_be_bytes(raw[12..20].try_into().unwrap());
        let mac: Hash32 = raw[20..52].try_into().unwrap();
        if compute_hwm_mac(&magic, committed_bytes, committed_seq) != mac {
            return Err(WalError::CorruptWal("WAL HWM MAC mismatch".into()));
        }
        Ok(Some((committed_bytes, committed_seq)))
    }

    fn write_hwm_atomic(
        path: &Path,
        committed_bytes: u64,
        committed_seq: u64,
    ) -> Result<(), WalError> {
        let mut buf = [0u8; WAL_HWM_LEN];
        buf[0..4].copy_from_slice(&WAL_HWM_MAGIC);
        buf[4..12].copy_from_slice(&committed_bytes.to_be_bytes());
        buf[12..20].copy_from_slice(&committed_seq.to_be_bytes());
        let mac = compute_hwm_mac(&WAL_HWM_MAGIC, committed_bytes, committed_seq);
        buf[20..52].copy_from_slice(&mac);
        atomic_write_file(&hwm_path(path), &buf).map_err(|e| WalError::Io(e.to_string()))
    }

    fn write_framed_record(w: &mut impl Write, seq: u64, rec: &WalRecord) -> Result<(), WalError> {
        let payload = encode_cbor(&rec.to_cbor());
        if payload.is_empty() || payload.len() > MAX_WAL_FRAME_BYTES {
            return Err(WalError::CorruptWal(
                "WAL record exceeds MAX_WAL_FRAME_BYTES".into(),
            ));
        }
        let len_u32 = payload.len() as u32;
        let hdr_tag = compute_wal_hdr_tag(&WAL_FRAME_MAGIC, seq, len_u32);
        let body_mac = compute_wal_body_mac(seq, len_u32, &payload);
        w.write_all(&WAL_FRAME_MAGIC)
            .map_err(|e| WalError::Io(e.to_string()))?;
        w.write_all(&seq.to_be_bytes())
            .map_err(|e| WalError::Io(e.to_string()))?;
        w.write_all(&len_u32.to_be_bytes())
            .map_err(|e| WalError::Io(e.to_string()))?;
        w.write_all(&hdr_tag)
            .map_err(|e| WalError::Io(e.to_string()))?;
        w.write_all(&payload)
            .map_err(|e| WalError::Io(e.to_string()))?;
        w.write_all(&body_mac)
            .map_err(|e| WalError::Io(e.to_string()))?;
        Ok(())
    }

    fn append_record_durable(&mut self, rec: &WalRecord) -> Result<(), WalError> {
        let seq = self.next_seq;
        let Some(path) = self.path.clone() else {
            self.next_seq = seq.saturating_add(1);
            self.committed_seq = seq;
            return Ok(());
        };
        let mut frame = Vec::new();
        Self::write_framed_record(&mut frame, seq, rec)?;

        let existed = path.exists();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| WalError::Io(e.to_string()))?;
        let orig_len = f
            .metadata()
            .map_err(|e| WalError::Io(e.to_string()))?
            .len();
        if let Err(e) = f.write_all(&frame).and_then(|()| f.sync_all()) {
            let _ = f.set_len(orig_len);
            let _ = f.sync_all();
            return Err(WalError::Io(e.to_string()));
        }
        if !existed {
            sync_parent_dir(&path).map_err(|e| WalError::Io(e.to_string()))?;
        }
        let new_bytes = orig_len.saturating_add(frame.len() as u64);
        Self::write_hwm_atomic(&path, new_bytes, seq)?;
        self.next_seq = seq.saturating_add(1);
        self.committed_bytes = new_bytes;
        self.committed_seq = seq;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn write_snapshot_atomic(
        path_opt: Option<&Path>,
        context: Option<WalContext>,
        votes: &BTreeMap<(u64, u32, u8), WalVoteEntry>,
        locks: &BTreeMap<u64, WalLockEntry>,
        proposals: &BTreeMap<(u64, u32), WalProposalEntry>,
        pending_finality: &BTreeMap<u64, WalPendingFinalityEntry>,
        max_signed_height: u64,
        prev_committed_bytes: u64,
        prev_committed_seq: u64,
    ) -> Result<(u64, u64), WalError> {
        let mut buf = Vec::new();
        let mut seq = 0u64;

        let max_rec_height = votes
            .keys()
            .map(|(h, _, _)| *h)
            .chain(locks.keys().copied())
            .chain(proposals.keys().map(|(h, _)| *h))
            .chain(pending_finality.keys().copied())
            .max()
            .unwrap_or(0);

        if let Some(ctx) = context {
            seq += 1;
            Self::write_framed_record(&mut buf, seq, &WalRecord::Context(ctx))?;
        }
        // Only emit an explicit `MaxSignedHeight` record when remaining records do not already
        // carry `max_signed_height` (e.g. after `truncate_committed_through` purged them).
        if max_signed_height > max_rec_height {
            seq += 1;
            Self::write_framed_record(
                &mut buf,
                seq,
                &WalRecord::MaxSignedHeight(max_signed_height),
            )?;
        }
        for l in locks.values() {
            seq += 1;
            Self::write_framed_record(&mut buf, seq, &WalRecord::Lock(l.clone()))?;
        }
        for p in proposals.values() {
            seq += 1;
            Self::write_framed_record(&mut buf, seq, &WalRecord::Proposal(p.clone()))?;
        }
        for v in votes.values() {
            seq += 1;
            Self::write_framed_record(&mut buf, seq, &WalRecord::Vote(v.clone()))?;
        }
        for pf in pending_finality.values() {
            seq += 1;
            Self::write_framed_record(&mut buf, seq, &WalRecord::PendingFinality(pf.clone()))?;
        }

        let new_bytes = buf.len() as u64;
        let new_seq = seq;
        let Some(path) = path_opt else {
            return Ok((new_bytes, new_seq));
        };

        // Min-first HWM update protocol:
        // If shrinking either bytes or seq, lower `.hwm` to `min(prev, new)` BEFORE replacing
        // `<wal>` so a crash in either window leaves `<wal> >= .hwm`. On rename error, restore
        // the prior `.hwm` best-effort so in-memory & disk state stay consistent.
        let prev_hwm = Self::read_hwm(path).ok().flatten();
        let (eff_prev_bytes, eff_prev_seq) =
            prev_hwm.unwrap_or((prev_committed_bytes, prev_committed_seq));
        let min_bytes = eff_prev_bytes.min(new_bytes);
        let min_seq = eff_prev_seq.min(new_seq);
        let shrinking = new_bytes < eff_prev_bytes || new_seq < eff_prev_seq;

        if shrinking {
            Self::write_hwm_atomic(path, min_bytes, min_seq)?;
        }
        if let Err(e) = atomic_write_file(path, &buf) {
            if shrinking {
                if let Some((ob, os)) = prev_hwm {
                    let _ = Self::write_hwm_atomic(path, ob, os);
                } else {
                    let _ = fs::remove_file(hwm_path(path));
                }
            }
            return Err(WalError::Io(e.to_string()));
        }
        if !shrinking || new_bytes != min_bytes || new_seq != min_seq {
            Self::write_hwm_atomic(path, new_bytes, new_seq)?;
        }
        Ok((new_bytes, new_seq))
    }

    fn rewrite_full_atomic(&mut self) -> Result<(), WalError> {
        let (new_bytes, new_seq) = Self::write_snapshot_atomic(
            self.path.as_deref(),
            self.context,
            &self.votes,
            &self.locks,
            &self.proposals,
            &self.pending_finality,
            self.max_signed_height,
            self.committed_bytes,
            self.committed_seq,
        )?;
        self.committed_bytes = new_bytes;
        self.committed_seq = new_seq;
        self.next_seq = new_seq.saturating_add(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{
        AuthKeypair, AuthSig, BLS12_381_SIG_LEN, SEED_ALG_BLS12_381, SIG_ALG_ED25519, SeedReveal,
    };
    use lemmarium_protocol::types::{BlockBody, BlockHeader, ProposeEvidence};

    fn make_vote(kp: &AuthKeypair, h: u64, r: u32, hh: Option<Hash32>) -> Vote {
        let nid = kp.public_key().derive_node_id();
        Vote {
            block_height: h,
            round: r,
            header_hash_opt: hh,
            witness_id: nid,
            sig: kp.sign_deterministic(&[r as u8; 32]).unwrap(),
        }
    }

    fn make_propose(kp: &AuthKeypair, h: u64, r: u32, ts: u64) -> BlockPropose {
        let nid = kp.public_key().derive_node_id();
        let body = BlockBody::default();
        let header = BlockHeader {
            genesis_hash: sha256(b"wal-gen"),
            block_height: h,
            prev_block_hash: sha256(b"wal-prev"),
            orig_proposer_id: nid,
            orig_round: r,
            timestamp_utc: ts,
            body_hash: body.body_hash(),
            proposer_bls_reveal: SeedReveal {
                seed_alg_id: SEED_ALG_BLS12_381,
                sig_bytes: vec![0u8; BLS12_381_SIG_LEN],
            },
            roster_merkle_root: [0u8; 32],
            stubs_merkle_root: [0u8; 32],
            goals_state_merkle_root: [0u8; 32],
            gas_state_merkle_root: [0u8; 32],
            next_block_seed: sha256(&ts.to_be_bytes()),
            next_base_rate: 1,
            next_ema_base_rate: 1,
            next_transfer_fee_lemma: 1,
        };
        let mut prop = BlockPropose {
            block_height: h,
            round: r,
            sender_id: nid,
            header,
            body,
            locked_qc: None,
            evidence: ProposeEvidence::default(),
            sig: AuthSig {
                alg_id: kp.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let dig = prop.sign_digest(Network::Devnet, &sha256(b"wal-ctx"));
        prop.sig = kp.sign_deterministic(&dig).unwrap();
        prop
    }

    fn append_raw_record(path: &Path, seq: u64, rec: &WalRecord) {
        let mut frame = Vec::new();
        ConsensusWal::write_framed_record(&mut frame, seq, rec).unwrap();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        f.write_all(&frame).unwrap();
        f.sync_all().unwrap();
    }

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let mut rand_b = [0u8; 8];
        let _ = getrandom::fill(&mut rand_b);
        let dir = std::env::temp_dir().join(format!("lmr_wal_{tag}_{}", hex::encode(rand_b)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn wal_replay_rejects_invalid_step_conflicting_votes_and_lock_downgrade() {
        let dir = unique_tmp_dir("replay_inv");
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x31; 32]).unwrap();
        let h1 = sha256(b"h1");
        let h2 = sha256(b"h2");

        // 1. Invalid step (3) -> CorruptWal
        let p_step = dir.join("bad_step.wal");
        let v1 = make_vote(&kp, 2, 0, Some(h1));
        append_raw_record(
            &p_step,
            1,
            &WalRecord::Vote(WalVoteEntry {
                height: 2,
                round: 0,
                step: 3,
                voted_hash_opt: Some(h1),
                vote_cbor: v1.encode_canonical(),
            }),
        );
        assert!(matches!(
            ConsensusWal::open_and_recover(&p_step, 1),
            Err(WalError::CorruptWal(_))
        ));

        // 2. Conflicting votes for same (h, r, step) -> CorruptWal
        let p_conf = dir.join("conf_vote.wal");
        let v2 = make_vote(&kp, 2, 0, Some(h2));
        append_raw_record(
            &p_conf,
            1,
            &WalRecord::Vote(WalVoteEntry {
                height: 2,
                round: 0,
                step: WAL_STEP_PREVOTE,
                voted_hash_opt: Some(h1),
                vote_cbor: v1.encode_canonical(),
            }),
        );
        append_raw_record(
            &p_conf,
            2,
            &WalRecord::Vote(WalVoteEntry {
                height: 2,
                round: 0,
                step: WAL_STEP_PREVOTE,
                voted_hash_opt: Some(h2),
                vote_cbor: v2.encode_canonical(),
            }),
        );
        assert!(matches!(
            ConsensusWal::open_and_recover(&p_conf, 1),
            Err(WalError::CorruptWal(_))
        ));

        // 3. Lock round downgrade on replay -> CorruptWal
        let p_lock = dir.join("lock_down.wal");
        append_raw_record(
            &p_lock,
            1,
            &WalRecord::Lock(WalLockEntry {
                height: 2,
                locked_round: 2,
                locked_hash: h1,
                locked_qc: PrevoteQc {
                    locked_round: 2,
                    header_hash: h1,
                    votes: vec![],
                },
                locked_propose_cbor: vec![0x80],
            }),
        );
        append_raw_record(
            &p_lock,
            2,
            &WalRecord::Lock(WalLockEntry {
                height: 2,
                locked_round: 1,
                locked_hash: h2,
                locked_qc: PrevoteQc {
                    locked_round: 1,
                    header_hash: h2,
                    votes: vec![],
                },
                locked_propose_cbor: vec![0x80],
            }),
        );
        assert!(matches!(
            ConsensusWal::open_and_recover(&p_lock, 1),
            Err(WalError::CorruptWal(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_tmp_recovery_matches_non_wal_filename_and_truncate_is_atomic() {
        let dir = unique_tmp_dir("tmp_match");
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x32; 32]).unwrap();
        let h1 = sha256(b"h1");
        let p = dir.join("consensus.dat");
        let tmp = atomic_tmp_path(&p);
        let v1 = make_vote(&kp, 3, 0, Some(h1));
        append_raw_record(
            &tmp,
            1,
            &WalRecord::Vote(WalVoteEntry {
                height: 3,
                round: 0,
                step: WAL_STEP_PREVOTE,
                voted_hash_opt: Some(h1),
                vote_cbor: v1.encode_canonical(),
            }),
        );
        assert!(!p.exists() && tmp.exists());
        let mut wal = ConsensusWal::open_and_recover(&p, 0).unwrap();
        assert!(p.exists());
        assert!(wal.get_vote(3, 0, WAL_STEP_PREVOTE).is_some());

        // Simulate failed truncate rewrite by pointing WAL path to a directory: in-memory state must remain intact!
        let bad_dir = dir.join("blocked_dir");
        fs::create_dir_all(&bad_dir).unwrap();
        wal.path = Some(bad_dir);
        assert!(wal.truncate_committed_through(3).is_err());
        assert!(
            wal.get_vote(3, 0, WAL_STEP_PREVOTE).is_some(),
            "failed WAL truncate must NOT drop in-memory votes"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    /// Audit #05: Full single-bit flip sweep across EVERY single bit of EVERY byte of a
    /// persisted single-vote WAL file (magic, seq, len, hdr_tag, payload, body_mac) MUST return
    /// `Err(WalError::CorruptWal)` — even without `.hwm`! Plus HWM must reject truncation below
    /// already-fsynced records while permitting genuine torn tails past HWM.
    #[test]
    fn wal_v2_full_bitflip_sweep_and_hwm_truncation_guard_audit_05() {
        let dir = unique_tmp_dir("audit05_bitflip");
        let wal_path = dir.join("single_vote.wal");
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x41; 32]).unwrap();
        let h1 = sha256(b"audit05-h1");

        {
            let mut wal = ConsensusWal::open_and_recover(&wal_path, 0).unwrap();
            let v = make_vote(&kp, 7, 1, Some(h1));
            wal.record_vote_before_send(7, 1, WAL_STEP_PREVOTE, Some(h1), || v)
                .unwrap();
        }
        let raw = fs::read(&wal_path).unwrap();
        assert!(raw.len() > WAL_HDR_LEN + WAL_BODY_MAC_LEN);
        assert!(hwm_path(&wal_path).exists());

        // 1. Flip EVERY single bit of EVERY single byte (WITHOUT `.hwm`!) -> MUST be CorruptWal!
        let flip_path = dir.join("flip_probe.wal");
        for byte_idx in 0..raw.len() {
            for bit in 0..8u8 {
                let mut mutated = raw.clone();
                mutated[byte_idx] ^= 1u8 << bit;
                fs::write(&flip_path, &mutated).unwrap();
                let res = ConsensusWal::open_and_recover(&flip_path, 0);
                assert!(
                    matches!(res, Err(WalError::CorruptWal(_))),
                    "single-bit flip at byte {byte_idx}/{} bit {bit} was NOT rejected as CorruptWal: {res:?}",
                    raw.len()
                );
            }
        }

        // 2. With `.hwm` intact, ANY truncation below committed HWM (including to 0 bytes or mid-body)
        // MUST fail closed with `CorruptWal` instead of silently forgetting the fsynced vote!
        for cut in [0usize, 1, 4, 16, 24, 30, raw.len() - 1] {
            let cut_wal = dir.join(format!("hwm_cut_{cut}.wal"));
            fs::write(&cut_wal, &raw[..cut]).unwrap();
            fs::copy(hwm_path(&wal_path), hwm_path(&cut_wal)).unwrap();
            assert!(
                matches!(
                    ConsensusWal::open_and_recover(&cut_wal, 0),
                    Err(WalError::CorruptWal(_))
                ),
                "truncation to {cut} below HWM {} must return CorruptWal",
                raw.len()
            );
        }

        // 3. Genuine torn tail strictly PAST committed HWM (e.g. crash mid-write of 2nd vote)
        // MUST recover record 1 cleanly!
        let mut two_rec = raw.clone();
        let v2 = make_vote(&kp, 7, 1, Some(h1));
        let mut frame2 = Vec::new();
        ConsensusWal::write_framed_record(
            &mut frame2,
            2,
            &WalRecord::Vote(WalVoteEntry {
                height: 7,
                round: 1,
                step: WAL_STEP_PRECOMMIT,
                voted_hash_opt: Some(h1),
                vote_cbor: v2.encode_canonical(),
            }),
        )
        .unwrap();
        // Append partial prefix of frame 2 (both < 24 header tear and > 24 body tear)
        for partial in [1usize, 3, 10, 24, 32, frame2.len() - 1] {
            let tail_wal = dir.join(format!("tail_{partial}.wal"));
            let mut bytes = two_rec.clone();
            bytes.extend_from_slice(&frame2[..partial]);
            fs::write(&tail_wal, &bytes).unwrap();
            fs::copy(hwm_path(&wal_path), hwm_path(&tail_wal)).unwrap();
            let rec = ConsensusWal::open_and_recover(&tail_wal, 0)
                .unwrap_or_else(|e| panic!("torn tail {partial} past HWM failed: {e}"));
            assert!(rec.get_vote(7, 1, WAL_STEP_PREVOTE).is_some());
            assert!(rec.get_vote(7, 1, WAL_STEP_PRECOMMIT).is_none());
        }

        // 4. `max_signed_height` MUST survive `truncate_committed_through` and reopen from disk!
        {
            let mut wal = ConsensusWal::open_and_recover(&wal_path, 0).unwrap();
            assert_eq!(wal.max_signed_height(), 7);
            wal.truncate_committed_through(7).unwrap();
            assert_eq!(wal.max_signed_height(), 7);
            assert!(wal.get_vote(7, 1, WAL_STEP_PREVOTE).is_none());
        }
        let reopened = ConsensusWal::open_and_recover(&wal_path, 7).unwrap();
        assert_eq!(reopened.max_signed_height(), 7);

        two_rec.clear();
        let _ = fs::remove_dir_all(&dir);
    }

    /// Audit #21: WAL domain & node identity binding + authorized social-recovery domain rotation.
    #[test]
    fn wal_context_binding_mismatch_and_recovery_rotation_audit_21() {
        let dir = unique_tmp_dir("audit21_ctx");
        let wal_path = dir.join("bound.wal");
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x42; 32]).unwrap();
        let nid = kp.public_key().derive_node_id();
        let ctx_a = WalContext {
            network: Network::Mainnet,
            genesis_hash: sha256(b"gen-a"),
            chain_context_hash: sha256(b"ctx-a"),
            node_id: nid,
        };
        let ctx_wrong_net = WalContext {
            network: Network::Testnet,
            ..ctx_a
        };
        let ctx_wrong_node = WalContext {
            node_id: [0xEE; 32],
            ..ctx_a
        };
        let ctx_recovery = WalContext {
            chain_context_hash: sha256(b"ctx-recovery-1"),
            ..ctx_a
        };

        {
            let mut wal = ConsensusWal::open_and_recover_bound(&wal_path, 0, ctx_a).unwrap();
            assert_eq!(wal.context(), Some(&ctx_a));
            let h1 = sha256(b"b10");
            wal.record_vote_before_send(10, 0, WAL_STEP_PREVOTE, Some(h1), || {
                make_vote(&kp, 10, 0, Some(h1))
            })
            .unwrap();
            // Truncating all heights preserves bound context + max_signed_height
            wal.truncate_committed_through(10).unwrap();
            assert_eq!(wal.context(), Some(&ctx_a));
            assert_eq!(wal.max_signed_height(), 10);
        }

        // Reopening with wrong network or wrong node_id MUST fail with ContextMismatch!
        assert!(matches!(
            ConsensusWal::open_and_recover_bound(&wal_path, 10, ctx_wrong_net),
            Err(WalError::ContextMismatch { .. })
        ));
        assert!(matches!(
            ConsensusWal::open_and_recover_bound(&wal_path, 10, ctx_wrong_node),
            Err(WalError::ContextMismatch { .. })
        ));

        // Authorized social recovery rotation cleanly archives old WAL and binds new domain!
        let mut wal = ConsensusWal::open_and_recover_bound(&wal_path, 10, ctx_a).unwrap();
        let h11 = sha256(b"b11-old-domain");
        wal.record_vote_before_send(11, 0, WAL_STEP_PREVOTE, Some(h11), || {
            make_vote(&kp, 11, 0, Some(h11))
        })
        .unwrap();
        wal.rotate_domain_for_recovery(ctx_recovery, 10).unwrap();
        assert_eq!(wal.context(), Some(&ctx_recovery));
        assert_eq!(wal.max_signed_height(), 10);
        assert!(wal.get_vote(11, 0, WAL_STEP_PREVOTE).is_none());

        // Reopening under new recovery context succeeds while old context is rejected!
        assert!(matches!(
            ConsensusWal::open_and_recover_bound(&wal_path, 10, ctx_a),
            Err(WalError::ContextMismatch { .. })
        ));
        let reopened = ConsensusWal::open_and_recover_bound(&wal_path, 10, ctx_recovery).unwrap();
        assert_eq!(reopened.context(), Some(&ctx_recovery));
        assert_eq!(reopened.max_signed_height(), 10);

        let _ = fs::remove_dir_all(&dir);
    }

    /// Audit #35 & #36: Own-proposal persistence (no conflicting 2nd proposal) and pending finality persistence.
    #[test]
    fn wal_persists_own_proposal_and_pending_finality_across_restart_audit_35_36() {
        let dir = unique_tmp_dir("audit35_36");
        let wal_path = dir.join("prop_pf.wal");
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x43; 32]).unwrap();
        let prop1 = make_propose(&kp, 12, 0, 1_700_000_000);
        let prop2 = make_propose(&kp, 12, 0, 1_700_000_005);
        assert_ne!(prop1.header.header_hash(), prop2.header.header_hash());

        let hh_pf = sha256(b"pending-fin-h");
        let fc = FinalityCert {
            round: 2,
            precommits: vec![(
                kp.public_key().derive_node_id(),
                kp.sign_deterministic(&hh_pf).unwrap(),
            )],
        };

        {
            let mut wal = ConsensusWal::open_and_recover(&wal_path, 11).unwrap();
            let saved = wal.record_proposal(&prop1).unwrap();
            assert_eq!(saved.header.header_hash(), prop1.header.header_hash());
            // Idempotent re-record of same proposal succeeds
            assert!(wal.record_proposal(&prop1).is_ok());
            // Conflicting 2nd proposal at same (h, r) rejected!
            assert!(matches!(
                wal.record_proposal(&prop2),
                Err(WalError::DoubleSignPrevented {
                    height: 12,
                    round: 0,
                    step: WAL_STEP_PROPOSE,
                    ..
                })
            ));

            assert!(wal.record_pending_finality(12, 2, hh_pf, fc.clone()).unwrap());
            // Idempotent re-record returns Ok(false)
            assert!(!wal.record_pending_finality(12, 2, hh_pf, fc.clone()).unwrap());
            // Conflicting pending finality hash triggers EquivocatingQcSafetyHalt!
            assert!(matches!(
                wal.record_pending_finality(12, 2, sha256(b"other-fin"), fc.clone()),
                Err(WalError::EquivocatingQcSafetyHalt { .. })
            ));
        }

        // Reopen from disk and verify both proposal and pending finality survived!
        let mut reopened = ConsensusWal::open_and_recover(&wal_path, 11).unwrap();
        let p_rec = reopened.get_proposal(12, 0).expect("proposal persisted");
        assert_eq!(p_rec.proposal_hash, prop1.header.header_hash());
        assert_eq!(
            p_rec.decode_propose().unwrap().header.timestamp_utc,
            1_700_000_000
        );
        let pf_rec = reopened
            .get_pending_finality(12)
            .expect("pending finality persisted");
        assert_eq!(pf_rec.round, 2);
        assert_eq!(pf_rec.header_hash, hh_pf);
        assert_eq!(pf_rec.finality_cert, fc);
        assert_eq!(reopened.max_signed_height(), 12);

        // Truncation through 12 cleans records while preserving max_signed_height == 12
        reopened.truncate_committed_through(12).unwrap();
        assert!(reopened.get_proposal(12, 0).is_none());
        assert!(reopened.get_pending_finality(12).is_none());
        assert_eq!(reopened.max_signed_height(), 12);

        let _ = fs::remove_dir_all(&dir);
    }
}
