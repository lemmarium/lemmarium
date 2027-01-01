//! Low-level WAL v2 frame encoding, authenticated header/body MAC helpers,
//! durable HWM sidecar I/O, and atomic snapshot rewrite primitives.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use lemmarium_common::fs_utils::{atomic_tmp_path, atomic_write_file, sync_parent_dir};
use lemmarium_crypto::{Hash32, sha256};
use lemmarium_protocol::cbor::{CanonicalCbor, encode_cbor};

use super::{
    ConsensusWal, MAX_WAL_FRAME_BYTES, MAX_WAL_TOTAL_BYTES, WAL_BODY_DOMAIN, WAL_FRAME_MAGIC,
    WAL_HDR_DOMAIN, WAL_HWM_DOMAIN, WAL_HWM_LEN, WAL_HWM_MAGIC, WalContext, WalError, WalLockEntry,
    WalPendingFinalityEntry, WalProposalEntry, WalRecord, WalVoteEntry,
};

#[inline]
pub(super) fn hwm_path(path: &Path) -> PathBuf {
    let mut hwm_os = path.as_os_str().to_os_string();
    hwm_os.push(".hwm");
    PathBuf::from(hwm_os)
}

#[inline]
pub(super) fn compute_wal_hdr_tag(magic: &[u8; 4], seq: u64, len: u32) -> [u8; 8] {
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
pub(super) fn compute_wal_body_mac(seq: u64, len: u32, payload: &[u8]) -> Hash32 {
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

impl ConsensusWal {
    fn parse_hwm_bytes(raw: &[u8]) -> Result<(u64, u64), WalError> {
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
        Ok((committed_bytes, committed_seq))
    }

    pub(super) fn read_hwm(path: &Path) -> Result<Option<(u64, u64)>, WalError> {
        let hp = hwm_path(path);
        let hp_tmp = atomic_tmp_path(&hp);
        if !hp.exists() && hp_tmp.exists() {
            // N2: Validate `.hwm.tmp` length, magic, and MAC BEFORE promoting it!
            // If power loss truncated `.hwm.tmp`, remove it and fall back cleanly to WAL replay.
            let tmp_valid = fs::read(&hp_tmp)
                .ok()
                .and_then(|raw| Self::parse_hwm_bytes(&raw).ok())
                .is_some();
            if tmp_valid {
                fs::rename(&hp_tmp, &hp).map_err(|e| WalError::Io(e.to_string()))?;
                sync_parent_dir(&hp).map_err(|e| WalError::Io(e.to_string()))?;
            } else {
                let _ = fs::remove_file(&hp_tmp);
                let _ = sync_parent_dir(&hp);
            }
        }
        if !hp.exists() {
            return Ok(None);
        }
        let mut raw = Vec::new();
        File::open(&hp)
            .map_err(|e| WalError::Io(e.to_string()))?
            .read_to_end(&mut raw)
            .map_err(|e| WalError::Io(e.to_string()))?;
        Ok(Some(Self::parse_hwm_bytes(&raw)?))
    }

    pub(super) fn write_hwm_atomic(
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

    pub(super) fn write_framed_record(
        w: &mut impl Write,
        seq: u64,
        rec: &WalRecord,
    ) -> Result<(), WalError> {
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

    pub(super) fn append_record_durable(&mut self, rec: &WalRecord) -> Result<(), WalError> {
        let seq = self.next_seq;
        let mut frame = Vec::new();
        Self::write_framed_record(&mut frame, seq, rec)?;
        let frame_len = frame.len() as u64;
        let Some(path) = self.path.clone() else {
            let new_bytes = self.committed_bytes.saturating_add(frame_len);
            if new_bytes > MAX_WAL_TOTAL_BYTES {
                return Err(WalError::CapacityExceeded {
                    current_bytes: self.committed_bytes,
                    attempted_bytes: frame_len,
                    limit_bytes: MAX_WAL_TOTAL_BYTES,
                });
            }
            self.next_seq = seq.saturating_add(1);
            self.committed_bytes = new_bytes;
            self.committed_seq = seq;
            return Ok(());
        };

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
        let new_bytes = orig_len.saturating_add(frame_len);
        if new_bytes > MAX_WAL_TOTAL_BYTES {
            return Err(WalError::CapacityExceeded {
                current_bytes: orig_len,
                attempted_bytes: frame_len,
                limit_bytes: MAX_WAL_TOTAL_BYTES,
            });
        }
        if let Err(e) = f.write_all(&frame).and_then(|()| f.sync_all()) {
            let _ = f.set_len(orig_len);
            let _ = f.sync_all();
            return Err(WalError::Io(e.to_string()));
        }
        if !existed {
            sync_parent_dir(&path).map_err(|e| WalError::Io(e.to_string()))?;
        }
        Self::write_hwm_atomic(&path, new_bytes, seq)?;
        self.next_seq = seq.saturating_add(1);
        self.committed_bytes = new_bytes;
        self.committed_seq = seq;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn write_snapshot_atomic(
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
        if new_bytes > MAX_WAL_TOTAL_BYTES {
            return Err(WalError::CapacityExceeded {
                current_bytes: prev_committed_bytes,
                attempted_bytes: new_bytes,
                limit_bytes: MAX_WAL_TOTAL_BYTES,
            });
        }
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

    pub(super) fn rewrite_full_atomic(&mut self) -> Result<(), WalError> {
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
