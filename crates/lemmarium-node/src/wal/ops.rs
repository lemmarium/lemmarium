//! Runtime `ConsensusWal` operations: context binding/rotation, query accessors,
//! Sign-Before-WAL vote/proposal/lock/pending-finality recording, and post-commit truncation.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use lemmarium_common::fs_utils::atomic_write_file;
use lemmarium_crypto::{Hash32, sha256};
use lemmarium_protocol::cbor::{CanonicalCbor, encode_cbor};
use lemmarium_protocol::types::{BlockPropose, FinalityCert, PrevoteQc, Vote};

use super::{
    ConsensusWal, WAL_SOFT_COMPACT_BYTES, WAL_STEP_PRECOMMIT, WAL_STEP_PREVOTE, WAL_STEP_PROPOSE,
    WalContext, WalError, WalLockEntry, WalPendingFinalityEntry, WalProposalEntry, WalRecord,
    WalVoteEntry,
};

impl ConsensusWal {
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

    /// Total framed WAL bytes currently committed (tracked both on disk and in memory).
    pub fn committed_bytes(&self) -> u64 {
        self.committed_bytes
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
        if self.committed_bytes >= WAL_SOFT_COMPACT_BYTES {
            let _ = self.compact_superseded_nil_votes(height, round.saturating_sub(16));
        }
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
        if self.committed_bytes >= WAL_SOFT_COMPACT_BYTES {
            let _ = self.compact_superseded_nil_votes(height, round.saturating_sub(16));
        }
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
        if self.committed_bytes >= WAL_SOFT_COMPACT_BYTES {
            let _ = self.compact_superseded_nil_votes(height, round.saturating_sub(16));
        }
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
        if self.committed_bytes >= WAL_SOFT_COMPACT_BYTES {
            let _ = self.compact_superseded_nil_votes(height, locked_round.saturating_sub(16));
        }
        self.append_record_durable(&WalRecord::Lock(entry.clone()))?;
        self.locks.insert(height, entry);
        self.max_signed_height = self.max_signed_height.max(height);
        Ok(true)
    }

    /// Compact superseded uncommitted `NIL` votes at `height` strictly below `keep_round` (`I5`),
    /// preserving all other heights, locked proposals/rounds, pending finality, own proposals,
    /// non-NIL (`Some(H)`) equivocation-relevant votes, and the highest signed round at `height`.
    ///
    /// Rewrites the WAL atomically ONLY if at least one superseded NIL vote is removed, and
    /// mutates in-memory state ONLY after durable disk replacement succeeds.
    pub fn compact_superseded_nil_votes(
        &mut self,
        height: u64,
        keep_round: u32,
    ) -> Result<usize, WalError> {
        let locked_round = self.locks.get(&height).map(|l| l.locked_round);
        let highest_vote_round = self
            .votes
            .keys()
            .filter(|(h, _, _)| *h == height)
            .map(|(_, r, _)| *r)
            .max();
        let effective_keep = highest_vote_round.map_or(keep_round, |hr| keep_round.min(hr));
        let is_removable = |&(h, r, _): &(u64, u32, u8), v: &WalVoteEntry| -> bool {
            h == height
                && r < effective_keep
                && v.voted_hash_opt.is_none()
                && locked_round != Some(r)
        };
        if !self.votes.iter().any(|(k, v)| is_removable(k, v)) {
            return Ok(0);
        }

        let next_votes: BTreeMap<(u64, u32, u8), WalVoteEntry> = self
            .votes
            .iter()
            .filter(|&(k, v)| !is_removable(k, v))
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let removed = self.votes.len().saturating_sub(next_votes.len());

        let (new_bytes, new_seq) = Self::write_snapshot_atomic(
            self.path.as_deref(),
            self.context,
            &next_votes,
            &self.locks,
            &self.proposals,
            &self.pending_finality,
            self.max_signed_height,
            self.committed_bytes,
            self.committed_seq,
        )?;
        self.votes = next_votes;
        self.committed_bytes = new_bytes;
        self.committed_seq = new_seq;
        self.next_seq = new_seq.saturating_add(1);
        Ok(removed)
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
}
