//! Fast-path committee state machine (`0x50 COMMITTEE_PROPOSE` -> `0x51 COMMITTEE_COMMIT`
//! -> `0x53 COMMITTEE_REVEAL` -> `0x80 COMMITTEE_CONFIRM` / `0x81 COMMITTEE_REJECT`, `SPEC-01 §3.2`).
//!
//! Enforces:
//! - Strict two-step decentralized commit-reveal with `LMR_COMMITTEE_COMMIT_V1` binding
//! - Anti-freerider unicast: `0x53` is ONLY sent to committee peers that already submitted a valid `0x51`
//! - First-seen-immutable certificate sealing once `>= required_votes` identical `outcome_hash` reveals arrive
//! - Bounded active session cap (`MAX_ACTIVE_COMMITTEE_SESSIONS`) + height-window pruning.

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{Hash32, NodeId, sha256};
use lemmarium_protocol::types::{
    CommitteeAttestation, CommitteeCommit, CommitteeOutcome, CommitteeOutcomeCert, CommitteeReveal,
    TxEnvelope, TxExecutionRecord, TxPayloadHead,
};

use crate::archive::encode_wire_zstd;

/// Maximum concurrent in-flight committee sessions held in memory.
pub const MAX_ACTIVE_COMMITTEE_SESSIONS: usize = 1024;
/// Maximum buffered early `0x51 COMMITTEE_COMMIT` entries arriving before `0x50`.
pub const MAX_EARLY_COMMIT_SESSIONS: usize = 512;

#[derive(Clone, Debug)]
pub struct CommitteeSession {
    pub tx_cid: Hash32,
    pub attempt: u8,
    pub block_ref: u64,
    pub pool: Vec<NodeId>,
    pub required_votes: usize,
    pub tx_envelope: Option<TxEnvelope>,
    pub submitter_peer: Option<NodeId>,
    pub commits: BTreeMap<NodeId, CommitteeCommit>,
    pub reveals: BTreeMap<NodeId, CommitteeReveal>,
    /// Bounded buffer for `0x53 COMMITTEE_REVEAL` racing ahead of the same checker's `0x51` over concurrent QUIC streams.
    pub early_reveals: BTreeMap<NodeId, CommitteeReveal>,
    pub local_commit: Option<CommitteeCommit>,
    pub local_reveal: Option<CommitteeReveal>,
    pub local_stub_raw: Option<Vec<u8>>,
    pub revealed_to: BTreeSet<NodeId>,
    pub sealed: bool,
}

impl CommitteeSession {
    pub fn new(
        tx_cid: Hash32,
        attempt: u8,
        block_ref: u64,
        pool: Vec<NodeId>,
        required_votes: usize,
    ) -> Self {
        Self {
            tx_cid,
            attempt,
            block_ref,
            pool,
            required_votes,
            tx_envelope: None,
            submitter_peer: None,
            commits: BTreeMap::new(),
            reveals: BTreeMap::new(),
            early_reveals: BTreeMap::new(),
            local_commit: None,
            local_reveal: None,
            local_stub_raw: None,
            revealed_to: BTreeSet::new(),
            sealed: false,
        }
    }

    /// Collect any newly-eligible peers to receive our `0x53 COMMITTEE_REVEAL` once
    /// `commits.len() >= required_votes` AND our own `local_reveal` is ready.
    /// Anti-freerider rule (`SPEC-01 §3.2`): ONLY unicast to peers that already sent a valid `0x51`.
    pub fn take_new_reveal_targets(&mut self, my_node_id: NodeId) -> Option<(CommitteeReveal, Vec<NodeId>)> {
        let local_rev = self.local_reveal.as_ref()?;
        if self.commits.len() < self.required_votes {
            return None;
        }
        let mut targets = Vec::new();
        for &peer in self.commits.keys() {
            if peer != my_node_id && self.revealed_to.insert(peer) {
                targets.push(peer);
            }
        }
        if targets.is_empty() {
            None
        } else {
            Some((local_rev.clone(), targets))
        }
    }

    /// Attempt to seal a canonical `TxExecutionRecord` if `>= required_votes` matching
    /// `outcome_hash` reveals have been collected.
    pub fn try_seal_record(&mut self) -> Option<TxExecutionRecord> {
        if self.sealed {
            return None;
        }
        let env = self.tx_envelope.as_ref()?;
        let mut by_outcome: BTreeMap<Hash32, Vec<&CommitteeReveal>> = BTreeMap::new();
        for rev in self.reveals.values() {
            by_outcome.entry(rev.outcome.outcome_hash()).or_default().push(rev);
        }
        let (_, quorum_reveals) = by_outcome
            .into_iter()
            .find(|(_, list)| list.len() >= self.required_votes)?;

        let outcome = quorum_reveals[0].outcome.clone();
        let mut attestations: Vec<CommitteeAttestation> = quorum_reveals
            .into_iter()
            .map(CommitteeReveal::to_attestation)
            .collect();
        attestations.sort_by_key(|a| a.checker_node_id);

        // Build `stub_lean_zstd` and `goal_statements_zstd` according to tx action & verdict
        let stub_lean_zstd = if outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
            if let Some(expected_stub_cid) = outcome.stub_cid {
                let raw = self.local_stub_raw.as_ref()?;
                if sha256(raw) != expected_stub_cid {
                    return None;
                }
                Some(encode_wire_zstd(raw).ok()?)
            } else {
                None
            }
        } else {
            None
        };

        let goal_statements_zstd = if outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
            match &env.header.payload_head {
                TxPayloadHead::GoalCreate { content_manifest, .. }
                | TxPayloadHead::GoalDecompose { content_manifest, .. } => {
                    let mut out = Vec::new();
                    for (idx, b) in content_manifest.iter().enumerate() {
                        if (b.role == 2 || b.role == 4)
                            && let Some(blob) = env.blobs.get(idx)
                        {
                            out.push(blob.clone());
                        }
                    }
                    out
                }
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };

        self.sealed = true;
        Some(TxExecutionRecord {
            tx_header: env.header.clone(),
            outcome_cert: CommitteeOutcomeCert {
                attempt: self.attempt,
                outcome,
                attestations,
            },
            stub_lean_zstd,
            goal_statements_zstd,
        })
    }
}

/// Bounded manager for all active fast-path committee sessions on a node.
#[derive(Default)]
pub struct CommitteeManager {
    sessions: BTreeMap<(Hash32, u8), CommitteeSession>,
    /// Bounded buffer for `0x51 COMMITTEE_COMMIT` messages that race ahead of `0x50`.
    early_commits: BTreeMap<(Hash32, u8), BTreeMap<NodeId, CommitteeCommit>>,
    /// Tracks which `tx_cid`s already sealed a certificate (first-seen-immutable!).
    sealed_txs: BTreeSet<Hash32>,
}

impl CommitteeManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_tx_sealed(&self, tx_cid: &Hash32) -> bool {
        self.sealed_txs.contains(tx_cid)
    }

    pub fn mark_tx_sealed(&mut self, tx_cid: Hash32) {
        self.sealed_txs.insert(tx_cid);
        self.sessions.retain(|(cid, _), _| cid != &tx_cid);
        self.early_commits.retain(|(cid, _), _| cid != &tx_cid);
    }

    pub fn buffer_early_commit(&mut self, commit: CommitteeCommit) -> bool {
        if self.sealed_txs.contains(&commit.tx_cid) {
            return false;
        }
        let key = (commit.tx_cid, commit.attempt);
        if !self.early_commits.contains_key(&key)
            && self.early_commits.len() >= MAX_EARLY_COMMIT_SESSIONS
        {
            return false;
        }
        let entry = self.early_commits.entry(key).or_default();
        if entry.len() >= 16 && !entry.contains_key(&commit.checker_node_id) {
            return false;
        }
        entry.entry(commit.checker_node_id).or_insert(commit);
        true
    }

    pub fn drain_early_commits(&mut self, tx_cid: &Hash32, attempt: u8) -> Vec<CommitteeCommit> {
        self.early_commits
            .remove(&(*tx_cid, attempt))
            .map(|m| m.into_values().collect())
            .unwrap_or_default()
    }

    pub fn get_or_create(
        &mut self,
        tx_cid: Hash32,
        attempt: u8,
        block_ref: u64,
        pool: Vec<NodeId>,
        required_votes: usize,
    ) -> Option<&mut CommitteeSession> {
        if self.sealed_txs.contains(&tx_cid) {
            return None;
        }
        let key = (tx_cid, attempt);
        if !self.sessions.contains_key(&key) {
            if self.sessions.len() >= MAX_ACTIVE_COMMITTEE_SESSIONS {
                return None;
            }
            self.sessions.insert(
                key,
                CommitteeSession::new(tx_cid, attempt, block_ref, pool, required_votes),
            );
        }
        self.sessions.get_mut(&key)
    }

    pub fn get_mut(&mut self, tx_cid: &Hash32, attempt: u8) -> Option<&mut CommitteeSession> {
        self.sessions.get_mut(&(*tx_cid, attempt))
    }

    pub fn prune_expired(&mut self, latest_height: u64, inclusion_window: u64) {
        self.sessions.retain(|_, s| {
            !s.sealed && latest_height <= s.block_ref.saturating_add(inclusion_window)
        });
        if self.early_commits.len() > MAX_EARLY_COMMIT_SESSIONS / 2 {
            self.early_commits.clear();
        }
        if self.sealed_txs.len() > 8192 {
            self.sealed_txs.clear();
        }
    }
}
