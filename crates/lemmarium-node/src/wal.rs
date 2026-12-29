//! Crash-safe external Sign-Before-WAL (`SPEC-01 §3.3` & `SPEC-03 §3.2`).
//!
//! Every `PREVOTE` / `PRECOMMIT` (both `Some(H)` and `NIL`) and every monotonic `PrevoteQC` lock
//! update MUST be durably `fsync`ed (`File::sync_all`) to this WAL before any signature is emitted
//! onto the network. WAL truncation (`height <= H_db`) is strictly executed ONLY AFTER SQLite
//! `BEGIN IMMEDIATE ... COMMIT` succeeds.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use lemmarium_crypto::{Hash32, sha256};
use lemmarium_protocol::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor, encode_cbor};
use lemmarium_protocol::types::{BlockPropose, PrevoteQc, Vote};

pub const WAL_STEP_PREVOTE: u8 = 1;
pub const WAL_STEP_PRECOMMIT: u8 = 2;
/// Hard ceiling on a single WAL frame payload (`16 MiB`, plenty for 8 MiB `0x61` + QC).
pub const MAX_WAL_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Windows-safe atomic file replacement: writes `<path>.tmp`, flushes via `File::sync_all`,
/// removes any existing destination on Windows (where `fs::rename` fails over an existing file),
/// and renames `<path>.tmp` into `path`.
pub fn atomic_write_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp = PathBuf::from(tmp_os);
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(windows)]
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path)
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

#[derive(Clone, Debug, PartialEq, Eq)]
enum WalRecord {
    Vote(WalVoteEntry),
    Lock(WalLockEntry),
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
            other => Err(CborError::InvalidVariant(other as u64)),
        }
    }
}

/// External crash-safe sign-before-WAL (supports both real `fsync`ed disk file and pure in-memory mode).
#[derive(Clone, Debug)]
pub struct ConsensusWal {
    path: Option<PathBuf>,
    votes: BTreeMap<(u64, u32, u8), WalVoteEntry>,
    locks: BTreeMap<u64, WalLockEntry>,
}

impl ConsensusWal {
    /// Create a pure in-memory WAL (for ultra-fast SimNet tests without temp files).
    pub fn in_memory() -> Self {
        Self {
            path: None,
            votes: BTreeMap::new(),
            locks: BTreeMap::new(),
        }
    }

    /// Open (or create) a durable `fsync`-backed WAL file on disk and recover all records
    /// strictly above `db_committed_height` (`SPEC-03 §3.2` crash-between-steps reconciliation!).
    pub fn open_and_recover(path: impl AsRef<Path>, db_committed_height: u64) -> Result<Self, WalError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| WalError::Io(e.to_string()))?;
        }
        let mut wal = Self {
            path: Some(path.clone()),
            votes: BTreeMap::new(),
            locks: BTreeMap::new(),
        };
        // Crash recovery for Windows atomic rename window: if main file was removed before rename,
        // promote `.wal.tmp` seamlessly!
        let tmp = path.with_extension("wal.tmp");
        if !path.exists() && tmp.exists() {
            fs::rename(&tmp, &path).map_err(|e| WalError::Io(e.to_string()))?;
        }
        if path.exists() {
            let mut raw = Vec::new();
            File::open(&path)
                .map_err(|e| WalError::Io(e.to_string()))?
                .read_to_end(&mut raw)
                .map_err(|e| WalError::Io(e.to_string()))?;

            let mut off = 0usize;
            let mut had_stale_or_partial = false;
            while off < raw.len() {
                // Frame layout: u32_be(len) || sha256(payload)[32] || payload[len]
                if raw.len() - off < 36 {
                    // Partial crash-tail header: safely stop replay at last intact record
                    had_stale_or_partial = true;
                    break;
                }
                let len = u32::from_be_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
                let expected_hash: Hash32 = raw[off + 4..off + 36].try_into().unwrap();
                off += 36;
                if len == 0 || len > MAX_WAL_FRAME_BYTES {
                    return Err(WalError::CorruptWal(format!("invalid WAL frame length {len}")));
                }
                if raw.len() - off < len {
                    // Truncated crash-tail payload: safely stop replay at last intact record
                    had_stale_or_partial = true;
                    break;
                }
                let frame = &raw[off..off + len];
                off += len;
                if sha256(frame) != expected_hash {
                    return Err(WalError::CorruptWal("WAL frame SHA-256 checksum mismatch".into()));
                }
                let cval = decode_strict_cbor(frame)
                    .map_err(|e| WalError::CorruptWal(e.to_string()))?;
                let rec = WalRecord::from_cbor(&cval)
                    .map_err(|e| WalError::CorruptWal(e.to_string()))?;
                match rec {
                    WalRecord::Vote(v) => {
                        if v.height <= db_committed_height {
                            had_stale_or_partial = true;
                        } else {
                            wal.votes.insert((v.height, v.round, v.step), v);
                        }
                    }
                    WalRecord::Lock(l) => {
                        if l.height <= db_committed_height {
                            had_stale_or_partial = true;
                        } else {
                            wal.locks.insert(l.height, l);
                        }
                    }
                }
            }
            if had_stale_or_partial {
                wal.rewrite_full_atomic()?;
            }
        }
        Ok(wal)
    }

    pub fn get_vote(&self, height: u64, round: u32, step: u8) -> Option<&WalVoteEntry> {
        self.votes.get(&(height, round, step))
    }

    pub fn get_lock(&self, height: u64) -> Option<&WalLockEntry> {
        self.locks.get(&height)
    }

    pub fn signed_votes_for_height(&self, height: u64) -> Vec<&WalVoteEntry> {
        self.votes
            .iter()
            .filter(|((h, _, _), _)| *h == height)
            .map(|(_, v)| v)
            .collect()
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
        Ok(true)
    }

    /// Step 2 of `SPEC-03 §3.2`: idempotently purge all WAL records with `height <= committed_height`.
    /// MUST ONLY be called AFTER SQLite `BEGIN IMMEDIATE ... COMMIT` succeeds!
    pub fn truncate_committed_through(&mut self, committed_height: u64) -> Result<(), WalError> {
        self.votes.retain(|(h, _, _), _| *h > committed_height);
        self.locks.retain(|h, _| *h > committed_height);
        self.rewrite_full_atomic()
    }

    fn write_framed_record(w: &mut impl Write, rec: &WalRecord) -> Result<(), WalError> {
        let payload = encode_cbor(&rec.to_cbor());
        if payload.is_empty() || payload.len() > MAX_WAL_FRAME_BYTES {
            return Err(WalError::CorruptWal("WAL record exceeds MAX_WAL_FRAME_BYTES".into()));
        }
        let digest = sha256(&payload);
        w.write_all(&(payload.len() as u32).to_be_bytes())
            .map_err(|e| WalError::Io(e.to_string()))?;
        w.write_all(&digest)
            .map_err(|e| WalError::Io(e.to_string()))?;
        w.write_all(&payload)
            .map_err(|e| WalError::Io(e.to_string()))?;
        Ok(())
    }

    fn append_record_durable(&self, rec: &WalRecord) -> Result<(), WalError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| WalError::Io(e.to_string()))?;
        Self::write_framed_record(&mut f, rec)?;
        f.sync_all().map_err(|e| WalError::Io(e.to_string()))?;
        Ok(())
    }

    fn rewrite_full_atomic(&self) -> Result<(), WalError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let mut buf = Vec::new();
        for l in self.locks.values() {
            Self::write_framed_record(&mut buf, &WalRecord::Lock(l.clone()))?;
        }
        for v in self.votes.values() {
            Self::write_framed_record(&mut buf, &WalRecord::Vote(v.clone()))?;
        }
        atomic_write_file(path, &buf).map_err(|e| WalError::Io(e.to_string()))
    }
}
