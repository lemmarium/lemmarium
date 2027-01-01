//! Crash-safe external Sign-Before-WAL (`SPEC-01 §3.3` & `SPEC-03 §3.2`).
//!
//! Every `PREVOTE` / `PRECOMMIT` (both `Some(H)` and `NIL`), own `BLOCK_PROPOSE`, monotonic
//! `PrevoteQC` lock update, and pending `FinalityCert` MUST be durably `fsync`ed (`File::sync_all`)
//! to this WAL before any signature is emitted onto the network. WAL truncation (`height <= H_db`)
//! is strictly executed ONLY AFTER SQLite `BEGIN IMMEDIATE ... COMMIT` succeeds, while preserving
//! `WalContext` and monotonic `max_signed_height`.

mod frame_io;
mod ops;
mod recovery;

pub use lemmarium_common::fs_utils::atomic_write_file;

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::cbor::{CanonicalCbor, CborError, CborValue};
use lemmarium_protocol::types::{BlockPropose, FinalityCert, Network, PrevoteQc};

pub const WAL_STEP_PROPOSE: u8 = 0;
pub const WAL_STEP_PREVOTE: u8 = 1;
pub const WAL_STEP_PRECOMMIT: u8 = 2;
/// Hard ceiling on a single WAL frame payload (`16 MiB`, plenty for 8 MiB `0x61` + QC).
pub const MAX_WAL_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Hard ceiling on total WAL size (`64 MiB`), failing closed with `WalError::CapacityExceeded` (`I5`).
pub const MAX_WAL_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Soft WAL byte threshold (`4 MiB`) triggering automatic compaction of superseded NIL votes (`I5`).
pub const WAL_SOFT_COMPACT_BYTES: u64 = 4 * 1024 * 1024;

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
    CapacityExceeded {
        current_bytes: u64,
        attempted_bytes: u64,
        limit_bytes: u64,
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

#[cfg(test)]
mod tests;
