//! `ConsensusWal` constructors, atomic `.tmp` promotion, HWM enforcement, and fail-closed replay.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use lemmarium_common::fs_utils::{atomic_tmp_path, sync_parent_dir};
use lemmarium_crypto::Hash32;
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::types::Vote;

use super::frame_io::{compute_wal_body_mac, compute_wal_hdr_tag};
use super::{
    ConsensusWal, MAX_WAL_FRAME_BYTES, MAX_WAL_TOTAL_BYTES, WAL_BODY_MAC_LEN, WAL_FRAME_MAGIC,
    WAL_HDR_LEN, WAL_STEP_PRECOMMIT, WAL_STEP_PREVOTE, WalContext, WalError, WalRecord,
};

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

    fn validate_wal_tmp_frames(raw: &[u8]) -> bool {
        if raw.is_empty() || (raw.len() as u64) > MAX_WAL_TOTAL_BYTES {
            return false;
        }
        let mut off = 0usize;
        let mut expected_seq = 1u64;
        while off < raw.len() {
            let rem = raw.len() - off;
            if rem < WAL_HDR_LEN {
                return false;
            }
            let magic: [u8; 4] = raw[off..off + 4].try_into().unwrap();
            if magic != WAL_FRAME_MAGIC {
                return false;
            }
            let seq = u64::from_be_bytes(raw[off + 4..off + 12].try_into().unwrap());
            let len_u32 = u32::from_be_bytes(raw[off + 12..off + 16].try_into().unwrap());
            let hdr_tag: [u8; 8] = raw[off + 16..off + 24].try_into().unwrap();
            if hdr_tag != compute_wal_hdr_tag(&magic, seq, len_u32) || seq != expected_seq {
                return false;
            }
            let len = len_u32 as usize;
            if len == 0 || len > MAX_WAL_FRAME_BYTES {
                return false;
            }
            let Some(frame_total) = WAL_HDR_LEN
                .checked_add(len)
                .and_then(|n| n.checked_add(WAL_BODY_MAC_LEN))
            else {
                return false;
            };
            if rem < frame_total {
                return false;
            }
            let payload = &raw[off + WAL_HDR_LEN..off + WAL_HDR_LEN + len];
            let expected_mac: Hash32 = raw[off + WAL_HDR_LEN + len..off + frame_total]
                .try_into()
                .unwrap();
            if compute_wal_body_mac(seq, len_u32, payload) != expected_mac {
                return false;
            }
            off += frame_total;
            let Some(next_seq) = expected_seq.checked_add(1) else {
                return false;
            };
            expected_seq = next_seq;
        }
        true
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
        // Load durable committed HWM sidecar (`<wal>.hwm`), validating `.hwm.tmp` safely (`N2`).
        let hwm_opt = Self::read_hwm(&path)?;
        let (hwm_bytes, hwm_seq) = hwm_opt.unwrap_or((0, 0));

        // Crash recovery for atomic rename window: validate exact `<path>.tmp` BEFORE promoting (`N2`)!
        let tmp = atomic_tmp_path(&path);
        if !path.exists() && tmp.exists() {
            let tmp_within_cap = fs::metadata(&tmp)
                .map(|m| m.len() <= MAX_WAL_TOTAL_BYTES)
                .unwrap_or(false);
            let tmp_valid = tmp_within_cap
                && fs::read(&tmp)
                    .ok()
                    .is_some_and(|b| Self::validate_wal_tmp_frames(&b));
            if tmp_valid {
                fs::rename(&tmp, &path).map_err(|e| WalError::Io(e.to_string()))?;
                sync_parent_dir(&path).map_err(|e| WalError::Io(e.to_string()))?;
            } else if hwm_bytes > 0 || hwm_seq > 0 {
                return Err(WalError::CorruptWal(format!(
                    "WAL temp file corrupt/truncated while committed HWM requires ({hwm_bytes} bytes, seq {hwm_seq})"
                )));
            } else {
                let _ = fs::remove_file(&tmp);
                let _ = sync_parent_dir(&path);
            }
        }

        if !path.exists() {
            if hwm_bytes > 0 || hwm_seq > 0 {
                return Err(WalError::CorruptWal(format!(
                    "WAL file missing while committed HWM requires ({hwm_bytes} bytes, seq {hwm_seq})"
                )));
            }
            return Ok(wal);
        }

        let mut file = File::open(&path).map_err(|e| WalError::Io(e.to_string()))?;
        let file_len = file
            .metadata()
            .map_err(|e| WalError::Io(e.to_string()))?
            .len();
        if file_len > MAX_WAL_TOTAL_BYTES {
            return Err(WalError::CapacityExceeded {
                current_bytes: file_len,
                attempted_bytes: file_len,
                limit_bytes: MAX_WAL_TOTAL_BYTES,
            });
        }
        let mut raw = Vec::new();
        file.read_to_end(&mut raw)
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
}
