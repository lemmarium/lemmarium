//! Fast-path committee state machine (`0x50 COMMITTEE_PROPOSE` -> `0x51 COMMITTEE_COMMIT`
//! -> `0x53 COMMITTEE_REVEAL` -> `0x80 COMMITTEE_CONFIRM` / `0x81 COMMITTEE_REJECT`, `SPEC-01 §3.2`).
//!
//! Enforces:
//! - Strict two-step decentralized commit-reveal with `LMR_COMMITTEE_COMMIT_V1` binding
//! - Anti-freerider unicast: `0x53` is ONLY sent to committee peers that already submitted a valid `0x51`
//! - First-seen-immutable certificate sealing once `>= required_votes` identical `outcome_hash` reveals arrive
//! - Bounded active session cap (`MAX_ACTIVE_COMMITTEE_SESSIONS`) + height-window pruning.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use lemmarium_crypto::{Hash32, NodeId, WalletId, sha256};
use lemmarium_protocol::types::{
    CommitteeAttestation, CommitteeCommit, CommitteeOutcome, CommitteeOutcomeCert, CommitteeReveal,
    StreamStatus, TxEnvelope, TxExecutionRecord, TxPayloadHead,
};
use lemmarium_verifier::VerifyResult;

use crate::archive::{STUB_ZSTD_LEVEL, encode_wire_zstd_with_level};

/// Maximum concurrent in-flight committee sessions held in memory.
pub const MAX_ACTIVE_COMMITTEE_SESSIONS: usize = 1024;
/// Maximum concurrent distinct active compile txs admitted per sender wallet (`R2A-05`).
pub const MAX_ACTIVE_SESSIONS_PER_SENDER: usize = 4;
/// Maximum buffered early `0x51 COMMITTEE_COMMIT` entries arriving before `0x50`.
pub const MAX_EARLY_COMMIT_SESSIONS: usize = 512;
/// Maximum recently-sealed `tx_cid`s remembered in FIFO order (`F-18`: never `.clear()` wipe!).
pub const MAX_SEALED_TXS: usize = 8192;
/// Maximum cached local `VerifyResult` entries per `tx_cid` in FIFO order (`SPEC-01 §3.2`, `R2A-05`)
/// so `attempt = 1 / 2` reuses `attempt = 0`'s verification result without re-running `ProofVerifier`.
pub const MAX_CACHED_VERIFY_RESULTS: usize = 256;

#[derive(Clone, Debug)]
pub struct CommitteeSession {
    pub tx_cid: Hash32,
    pub attempt: u8,
    pub block_ref: u64,
    pub pool: Vec<NodeId>,
    pub required_votes: usize,
    pub sender: Option<WalletId>,
    pub seq_num: u64,
    pub reserved_debit: u64,
    pub tx_envelope: Option<TxEnvelope>,
    pub commits: BTreeMap<NodeId, CommitteeCommit>,
    pub reveals: BTreeMap<NodeId, CommitteeReveal>,
    /// Bounded buffer for `0x53 COMMITTEE_REVEAL` racing ahead of the same checker's `0x51` over concurrent QUIC streams.
    pub early_reveals: BTreeMap<NodeId, CommitteeReveal>,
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
            sender: None,
            seq_num: 0,
            reserved_debit: 0,
            tx_envelope: None,
            commits: BTreeMap::new(),
            reveals: BTreeMap::new(),
            early_reveals: BTreeMap::new(),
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
        // `self.reveals` is a `BTreeMap<NodeId, _>`, so `quorum_reveals` is already sorted ascending by `checker_node_id`.
        let attestations: Vec<CommitteeAttestation> = quorum_reveals
            .into_iter()
            .map(CommitteeReveal::to_attestation)
            .collect();

        // Build `stub_lean_zstd` and `goal_statements_zstd` according to tx action & verdict
        let stub_lean_zstd = if outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
            if let Some(expected_stub_cid) = outcome.stub_cid {
                let raw = self.local_stub_raw.as_ref()?;
                if sha256(raw) != expected_stub_cid {
                    return None;
                }
                // TODO §6: Network-resident `0x80` stub compresses once at `level = 9`
                // (single-frame, no-dict, `window_log = 19`) for permanent full-node SQLite savings.
                Some(encode_wire_zstd_with_level(raw, STUB_ZSTD_LEVEL).ok()?)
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
    early_commit_order: VecDeque<(Hash32, u8)>,
    /// Tracks which `tx_cid`s already sealed a certificate (first-seen-immutable, FIFO bounded).
    sealed_txs: BTreeSet<Hash32>,
    sealed_order: VecDeque<Hash32>,
    /// Bounded FIFO cache of local `VerifyResult` per `tx_cid` (`SPEC-01 §3.2`, `R2A-05`).
    verify_cache: BTreeMap<Hash32, VerifyResult>,
    verify_cache_order: VecDeque<Hash32>,
}

impl CommitteeManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_tx_sealed(&self, tx_cid: &Hash32) -> bool {
        self.sealed_txs.contains(tx_cid)
    }

    pub fn mark_tx_sealed(&mut self, tx_cid: Hash32) {
        if self.sealed_txs.insert(tx_cid) {
            self.sealed_order.push_back(tx_cid);
            while self.sealed_txs.len() > MAX_SEALED_TXS {
                if let Some(oldest) = self.sealed_order.pop_front() {
                    self.sealed_txs.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        self.sessions.retain(|(cid, _), _| cid != &tx_cid);
        self.early_commits.retain(|(cid, _), _| cid != &tx_cid);
        self.early_commit_order.retain(|(cid, _)| cid != &tx_cid);
        if self.verify_cache.remove(&tx_cid).is_some() {
            self.verify_cache_order.retain(|cid| cid != &tx_cid);
        }
    }

    /// Store a local `VerifyResult` in the bounded FIFO cache so `attempt = 1 / 2` reuses
    /// `attempt = 0`'s verification output without re-running `ProofVerifier` (`SPEC-01 §3.2`, `R2A-05`).
    pub fn cache_verify_result(&mut self, tx_cid: Hash32, result: VerifyResult) {
        if !self.verify_cache.contains_key(&tx_cid) {
            while self.verify_cache.len() >= MAX_CACHED_VERIFY_RESULTS {
                if let Some(oldest) = self.verify_cache_order.pop_front() {
                    self.verify_cache.remove(&oldest);
                } else {
                    break;
                }
            }
            self.verify_cache_order.push_back(tx_cid);
        }
        self.verify_cache.insert(tx_cid, result);
    }

    pub fn get_cached_verify_result(&self, tx_cid: &Hash32) -> Option<VerifyResult> {
        self.verify_cache.get(tx_cid).cloned()
    }

    /// Enforce `R2A-05` per-sender committee admission invariants across active sessions:
    /// 1. Strict `(sender, seq_num)` uniqueness (rejects any 2nd distinct `tx_cid` sharing `(sender, seq_num)`).
    /// 2. Per-sender concurrent active compile tx cap (`<= MAX_ACTIVE_SESSIONS_PER_SENDER`).
    /// 3. Reserved balance accounting (`reserved_debit + total_debit <= wallet_balance`).
    ///
    /// Same `tx_cid` across escalated `attempt = 0 -> 1 -> 2` reuses its existing slot & debit reservation.
    pub fn check_sender_admission(
        &self,
        tx_cid: &Hash32,
        sender: &WalletId,
        seq_num: u64,
        total_debit: u64,
        wallet_balance: u64,
    ) -> Result<(), StreamStatus> {
        let mut other_cids: BTreeMap<Hash32, u64> = BTreeMap::new();
        for sess in self.sessions.values() {
            if sess.sealed || sess.sender.as_ref() != Some(sender) {
                continue;
            }
            if &sess.tx_cid == tx_cid {
                continue;
            }
            if sess.seq_num == seq_num {
                return Err(StreamStatus::InvalidMsg);
            }
            other_cids
                .entry(sess.tx_cid)
                .and_modify(|d| *d = (*d).max(sess.reserved_debit))
                .or_insert(sess.reserved_debit);
        }
        if other_cids.len() >= MAX_ACTIVE_SESSIONS_PER_SENDER {
            return Err(StreamStatus::BusyOrFull);
        }
        let mut reserved: u64 = 0;
        for &debit in other_cids.values() {
            reserved = reserved.checked_add(debit).ok_or(StreamStatus::InvalidMsg)?;
        }
        let needed = reserved
            .checked_add(total_debit)
            .ok_or(StreamStatus::InvalidMsg)?;
        if needed > wallet_balance {
            return Err(StreamStatus::InvalidMsg);
        }
        Ok(())
    }

    /// Atomically enforce `R2A-05` sender invariants and admit `(tx_cid, attempt)` with its
    /// `TxEnvelope` into `sessions`. Returns:
    /// - `Ok(true)` if newly admitted for execution
    /// - `Ok(false)` if already sealed or already running for `(tx_cid, attempt)`
    /// - `Err(status)` on policy/capacity rejection.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_propose_session(
        &mut self,
        tx_cid: Hash32,
        attempt: u8,
        block_ref: u64,
        pool: Vec<NodeId>,
        required_votes: usize,
        sender: WalletId,
        seq_num: u64,
        reserved_debit: u64,
        wallet_balance: u64,
        tx_envelope: TxEnvelope,
    ) -> Result<bool, StreamStatus> {
        if self.sealed_txs.contains(&tx_cid) {
            return Ok(false);
        }
        let key = (tx_cid, attempt);
        if let Some(existing) = self.sessions.get(&key)
            && existing.tx_envelope.is_some()
        {
            return Ok(false);
        }
        self.check_sender_admission(&tx_cid, &sender, seq_num, reserved_debit, wallet_balance)?;
        if !self.sessions.contains_key(&key) {
            if self.sessions.len() >= MAX_ACTIVE_COMMITTEE_SESSIONS {
                return Err(StreamStatus::BusyOrFull);
            }
            self.sessions.insert(
                key,
                CommitteeSession::new(tx_cid, attempt, block_ref, pool, required_votes),
            );
        }
        if let Some(sess) = self.sessions.get_mut(&key) {
            sess.sender = Some(sender);
            sess.seq_num = seq_num;
            sess.reserved_debit = reserved_debit;
            sess.tx_envelope = Some(tx_envelope);
        }
        Ok(true)
    }

    /// Remove a failed/aborted session `(tx_cid, attempt)` so it does not pin `(sender, seq_num)`
    /// or reserved balance after blob/dep/infra rejection (`R2A-05`).
    pub fn remove_session(&mut self, tx_cid: &Hash32, attempt: u8) {
        self.sessions.remove(&(*tx_cid, attempt));
    }

    /// Evict active committee sessions superseded by any finalized `(sender, seq_num)` (`R2A-05`).
    pub fn prune_finalized_sender_seqs(&mut self, finalized: &BTreeSet<(WalletId, u64)>) {
        if finalized.is_empty() {
            return;
        }
        self.sessions.retain(|_, s| {
            !s.sender
                .is_some_and(|sender| finalized.contains(&(sender, s.seq_num)))
        });
    }

    pub fn buffer_early_commit(&mut self, commit: CommitteeCommit) -> bool {
        if self.sealed_txs.contains(&commit.tx_cid) {
            return false;
        }
        let key = (commit.tx_cid, commit.attempt);
        if !self.early_commits.contains_key(&key) {
            while self.early_commits.len() >= MAX_EARLY_COMMIT_SESSIONS {
                if let Some(oldest) = self.early_commit_order.pop_front() {
                    self.early_commits.remove(&oldest);
                } else {
                    break;
                }
            }
            self.early_commit_order.push_back(key);
        }
        let entry = self.early_commits.entry(key).or_default();
        if entry.len() >= 16 && !entry.contains_key(&commit.checker_node_id) {
            return false;
        }
        entry.entry(commit.checker_node_id).or_insert(commit);
        true
    }

    pub fn drain_early_commits(&mut self, tx_cid: &Hash32, attempt: u8) -> Vec<CommitteeCommit> {
        let key = (*tx_cid, attempt);
        self.early_commit_order.retain(|k| k != &key);
        self.early_commits
            .remove(&key)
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
        // F-18: Never wipe `sealed_txs` or `early_commits` wholesale! Trim oldest FIFO entries only.
        while self.early_commits.len() > MAX_EARLY_COMMIT_SESSIONS / 2 {
            if let Some(oldest) = self.early_commit_order.pop_front() {
                self.early_commits.remove(&oldest);
            } else {
                break;
            }
        }
        while self.sealed_txs.len() > MAX_SEALED_TXS {
            if let Some(oldest) = self.sealed_order.pop_front() {
                self.sealed_txs.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{AuthSig, SIG_ALG_ED25519};

    fn dummy_sig() -> AuthSig {
        AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: vec![0u8; 64],
        }
    }

    #[test]
    fn committee_sealed_txs_uses_fifo_eviction_not_clear_wipe() {
        let mut mgr = CommitteeManager::new();
        for i in 0u32..(MAX_SEALED_TXS as u32 + 5) {
            mgr.mark_tx_sealed(sha256(&i.to_be_bytes()));
        }
        assert_eq!(mgr.sealed_txs.len(), MAX_SEALED_TXS);
        // Oldest 5 evicted, newest retained
        for i in 0u32..5 {
            assert!(!mgr.is_tx_sealed(&sha256(&i.to_be_bytes())));
        }
        let newest = sha256(&(MAX_SEALED_TXS as u32 + 4).to_be_bytes());
        assert!(mgr.is_tx_sealed(&newest));

        // prune_expired MUST preserve recently sealed txs (no wholesale `.clear()`)
        mgr.prune_expired(100, 10);
        assert!(mgr.is_tx_sealed(&newest));
        assert_eq!(mgr.sealed_txs.len(), MAX_SEALED_TXS);
    }

    #[test]
    fn committee_early_commits_bounded_fifo_and_anti_freerider_targets() {
        let mut mgr = CommitteeManager::new();
        let peer_a = [0x01; 32];
        let peer_b = [0x02; 32];
        let peer_c = [0x03; 32];

        for i in 0u32..(MAX_EARLY_COMMIT_SESSIONS as u32 + 3) {
            let cid = sha256(&i.to_be_bytes());
            assert!(mgr.buffer_early_commit(CommitteeCommit {
                tx_cid: cid,
                attempt: 0,
                checker_node_id: peer_a,
                commit_hash: [0xAA; 32],
                sig: dummy_sig(),
            }));
        }
        assert_eq!(mgr.early_commits.len(), MAX_EARLY_COMMIT_SESSIONS);
        // Oldest 3 evicted via FIFO
        assert!(mgr.drain_early_commits(&sha256(&0u32.to_be_bytes()), 0).is_empty());
        // Newest preserved
        let last_cid = sha256(&(MAX_EARLY_COMMIT_SESSIONS as u32 + 2).to_be_bytes());
        assert_eq!(mgr.drain_early_commits(&last_cid, 0).len(), 1);

        // Anti-freerider: take_new_reveal_targets returns ONLY peers that submitted a valid commit
        let mut sess = CommitteeSession::new(last_cid, 0, 1, vec![peer_a, peer_b, peer_c], 2);
        sess.local_reveal = Some(CommitteeReveal {
            tx_cid: last_cid,
            attempt: 0,
            checker_node_id: peer_a,
            outcome: CommitteeOutcome {
                tx_cid: last_cid,
                block_ref: 1,
                verdict_kind: CommitteeOutcome::VERDICT_PASS,
                reject_kind: 0,
                verdict_hash: [0x11; 32],
                stub_cid: None,
                goal_match: 0,
                matched_decl: None,
                used_dep_cids: Vec::new(),
                transitive_axioms: Vec::new(),
                exported_decls: Vec::new(),
            },
            nonce: [0x22; 32],
            heartbeats_raw: 100,
            sig: dummy_sig(),
        });
        sess.commits.insert(
            peer_a,
            CommitteeCommit {
                tx_cid: last_cid,
                attempt: 0,
                checker_node_id: peer_a,
                commit_hash: [0x33; 32],
                sig: dummy_sig(),
            },
        );
        // Below required_votes (2) -> None
        assert!(sess.take_new_reveal_targets(peer_a).is_none());

        // Peer B commits -> quorum reached -> ONLY peer_b gets reveal (peer_c is freerider!)
        sess.commits.insert(
            peer_b,
            CommitteeCommit {
                tx_cid: last_cid,
                attempt: 0,
                checker_node_id: peer_b,
                commit_hash: [0x44; 32],
                sig: dummy_sig(),
            },
        );
        let (_, targets) = sess.take_new_reveal_targets(peer_a).unwrap();
        assert_eq!(targets, vec![peer_b]);
        // Second call without new committers returns None
        assert!(sess.take_new_reveal_targets(peer_a).is_none());
    }

    #[test]
    fn committee_sender_seq_uniqueness_cap_balance_and_verify_cache_r2a05() {
        use lemmarium_protocol::types::{Network, TxHeader};

        let make_env = |sender: WalletId, seq_num: u64, salt: u8| -> TxEnvelope {
            TxEnvelope {
                header: TxHeader {
                    version: 1,
                    network: Network::Devnet,
                    chain_context_hash: [salt; 32],
                    sender,
                    sender_pubkey_opt: None,
                    seq_num,
                    block_ref: 1,
                    payload_head: TxPayloadHead::DevnetAirdrop { recipient: [0u8; 32] },
                    sig: dummy_sig(),
                },
                blobs: Vec::new(),
            }
        };

        let mut mgr = CommitteeManager::new();
        let sender_a: WalletId = [0xA1; 32];
        let sender_b: WalletId = [0xB2; 32];
        let pool = vec![[0x01; 32], [0x02; 32], [0x03; 32]];

        // 1. Admit tx1 for (sender_a, seq=1) with debit 300 against balance 1000
        let cid1 = sha256(b"tx1");
        assert_eq!(
            mgr.admit_propose_session(
                cid1,
                0,
                1,
                pool.clone(),
                2,
                sender_a,
                1,
                300,
                1000,
                make_env(sender_a, 1, 1),
            ),
            Ok(true)
        );
        // Duplicate same (cid1, attempt=0) is idempotent Ok(false)
        assert_eq!(
            mgr.admit_propose_session(
                cid1,
                0,
                1,
                pool.clone(),
                2,
                sender_a,
                1,
                300,
                1000,
                make_env(sender_a, 1, 1),
            ),
            Ok(false)
        );
        // 2. Second distinct tx_cid sharing (sender_a, seq=1) MUST be rejected!
        let cid1_dup_seq = sha256(b"tx1-competing");
        assert_eq!(
            mgr.admit_propose_session(
                cid1_dup_seq,
                0,
                1,
                pool.clone(),
                2,
                sender_a,
                1,
                100,
                1000,
                make_env(sender_a, 1, 2),
            ),
            Err(StreamStatus::InvalidMsg)
        );
        // 3. Escalating SAME cid1 to attempt=1 succeeds without double-charging balance or cap!
        assert_eq!(
            mgr.admit_propose_session(
                cid1,
                1,
                1,
                pool.clone(),
                2,
                sender_a,
                1,
                300,
                1000,
                make_env(sender_a, 1, 1),
            ),
            Ok(true)
        );
        // 4. Admit 3 more distinct txs (seq=2, 3, 4; debit 100 each => total 600 <= 1000) -> fills cap of 4
        for seq in 2..=4u64 {
            let cid = sha256(&seq.to_be_bytes());
            assert_eq!(
                mgr.admit_propose_session(
                    cid,
                    0,
                    1,
                    pool.clone(),
                    2,
                    sender_a,
                    seq,
                    100,
                    1000,
                    make_env(sender_a, seq, seq as u8),
                ),
                Ok(true)
            );
        }
        // 5th distinct tx for sender_a rejected by per-sender cap (4) with BusyOrFull
        assert_eq!(
            mgr.admit_propose_session(
                sha256(b"tx5"),
                0,
                1,
                pool.clone(),
                2,
                sender_a,
                5,
                100,
                1000,
                make_env(sender_a, 5, 5),
            ),
            Err(StreamStatus::BusyOrFull)
        );

        // 5. Reserved balance accounting across distinct txs for sender_b (balance 500)
        let b1 = sha256(b"b1");
        let b2 = sha256(b"b2");
        assert_eq!(
            mgr.admit_propose_session(
                b1,
                0,
                1,
                pool.clone(),
                2,
                sender_b,
                1,
                300,
                500,
                make_env(sender_b, 1, 10),
            ),
            Ok(true)
        );
        assert_eq!(
            mgr.admit_propose_session(
                b2,
                0,
                1,
                pool.clone(),
                2,
                sender_b,
                2,
                250,
                500,
                make_env(sender_b, 2, 11),
            ),
            Err(StreamStatus::InvalidMsg)
        );
        // Removing b1 immediately releases its reserved balance & seq slot
        mgr.remove_session(&b1, 0);
        assert_eq!(
            mgr.admit_propose_session(
                b2,
                0,
                1,
                pool,
                2,
                sender_b,
                2,
                250,
                500,
                make_env(sender_b, 2, 11),
            ),
            Ok(true)
        );

        // 6. prune_finalized_sender_seqs evicts finalized (sender, seq) sessions
        let mut fin = BTreeSet::new();
        fin.insert((sender_b, 2));
        mgr.prune_finalized_sender_seqs(&fin);
        assert!(mgr.get_mut(&b2, 0).is_none());

        // 7. VerifyResult FIFO cache bounds at MAX_CACHED_VERIFY_RESULTS and evicts on mark_tx_sealed
        let make_vres = |cid: Hash32| VerifyResult {
            schema_version: "harness-protocol-v1",
            export_profile: 0,
            outcome: CommitteeOutcome {
                tx_cid: cid,
                block_ref: 1,
                verdict_kind: CommitteeOutcome::VERDICT_PASS,
                reject_kind: 0,
                verdict_hash: [0x11; 32],
                stub_cid: None,
                goal_match: 0,
                matched_decl: None,
                used_dep_cids: Vec::new(),
                transitive_axioms: Vec::new(),
                exported_decls: Vec::new(),
            },
            heartbeats_raw: 100,
            stub_lean_raw: None,
            simulated_delay_ms: 0,
            error: String::new(),
        };
        for i in 0u32..(MAX_CACHED_VERIFY_RESULTS as u32 + 3) {
            let cid = sha256(&[b"vres-".as_slice(), i.to_be_bytes().as_slice()].concat());
            mgr.cache_verify_result(cid, make_vres(cid));
        }
        assert_eq!(mgr.verify_cache.len(), MAX_CACHED_VERIFY_RESULTS);
        let first_evicted = sha256(&[b"vres-".as_slice(), 0u32.to_be_bytes().as_slice()].concat());
        assert!(mgr.get_cached_verify_result(&first_evicted).is_none());
        let newest = sha256(
            &[
                b"vres-".as_slice(),
                (MAX_CACHED_VERIFY_RESULTS as u32 + 2)
                    .to_be_bytes()
                    .as_slice(),
            ]
            .concat(),
        );
        assert!(mgr.get_cached_verify_result(&newest).is_some());
        mgr.mark_tx_sealed(newest);
        assert!(mgr.get_cached_verify_result(&newest).is_none());
    }
}
