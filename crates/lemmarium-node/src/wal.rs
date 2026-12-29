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

#[inline]
fn atomic_tmp_path(path: &Path) -> PathBuf {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    PathBuf::from(tmp_os)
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
        // Crash recovery for atomic rename window: if main file was removed before rename,
        // promote exact `<path>.tmp` (matching `atomic_write_file`) seamlessly!
        let tmp = atomic_tmp_path(&path);
        if !path.exists() && tmp.exists() {
            fs::rename(&tmp, &path).map_err(|e| WalError::Io(e.to_string()))?;
            sync_parent_dir(&path).map_err(|e| WalError::Io(e.to_string()))?;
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
    /// Persists the filtered snapshot atomically FIRST; mutates in-memory state ONLY after durable
    /// disk replacement succeeds (`F-04`).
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
        Self::write_snapshot_atomic(self.path.as_deref(), &next_votes, &next_locks)?;
        self.votes = next_votes;
        self.locks = next_locks;
        Ok(())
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
        let mut frame = Vec::new();
        Self::write_framed_record(&mut frame, rec)?;

        let existed = path.exists();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| WalError::Io(e.to_string()))?;
        let orig_len = f.metadata().map_err(|e| WalError::Io(e.to_string()))?.len();
        if let Err(e) = f.write_all(&frame).and_then(|()| f.sync_all()) {
            let _ = f.set_len(orig_len);
            let _ = f.sync_all();
            return Err(WalError::Io(e.to_string()));
        }
        if !existed {
            sync_parent_dir(path).map_err(|e| WalError::Io(e.to_string()))?;
        }
        Ok(())
    }

    fn write_snapshot_atomic(
        path_opt: Option<&Path>,
        votes: &BTreeMap<(u64, u32, u8), WalVoteEntry>,
        locks: &BTreeMap<u64, WalLockEntry>,
    ) -> Result<(), WalError> {
        let Some(path) = path_opt else {
            return Ok(());
        };
        let mut buf = Vec::new();
        for l in locks.values() {
            Self::write_framed_record(&mut buf, &WalRecord::Lock(l.clone()))?;
        }
        for v in votes.values() {
            Self::write_framed_record(&mut buf, &WalRecord::Vote(v.clone()))?;
        }
        atomic_write_file(path, &buf).map_err(|e| WalError::Io(e.to_string()))
    }

    fn rewrite_full_atomic(&self) -> Result<(), WalError> {
        Self::write_snapshot_atomic(self.path.as_deref(), &self.votes, &self.locks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{AuthKeypair, SIG_ALG_ED25519};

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

    fn append_raw_record(path: &Path, rec: &WalRecord) {
        let mut frame = Vec::new();
        ConsensusWal::write_framed_record(&mut frame, rec).unwrap();
        let mut f = OpenOptions::new().create(true).append(true).open(path).unwrap();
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
}
