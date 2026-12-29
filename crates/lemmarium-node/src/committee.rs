//! Fast-path Verification Committee runner integrating `ProofVerifier` (`SPEC-01 §3.2`, `T-4`).
//!
//! Supports deterministic `3 -> 5 -> 7` expansion (`attempt = 0, 1, 2`) with single-attempt
//! signature grouping, Commit-Reveal anti-freeloading, and first-valid-cert non-replacement.

use std::collections::BTreeMap;

use lemmarium_crypto::{AuthKeypair, Hash32, NodeId, sha256};
use lemmarium_protocol::executor::select_committee;
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::state_leaves::RosterNodeLeaf;
use lemmarium_protocol::types::{
    CommitteeAttestation, CommitteeOutcome, CommitteeOutcomeCert, Network, TxExecutionRecord,
    TxHeader, TxPayloadHead, calc_committee_commit_hash,
};
use lemmarium_verifier::{ProofVerifier, VerifyRequest};

/// Result of running a compile-tx verification across the deterministic committee pool.
#[derive(Clone, Debug)]
pub struct CommitteeRunOutcome {
    pub attempt_used: u8,
    pub pool_at_attempt: Vec<NodeId>,
    pub record: TxExecutionRecord,
    pub total_virtual_ms: u64,
    pub commit_hashes: BTreeMap<NodeId, Hash32>,
}

/// Execute fast-path committee verification over `attempt = 0..=2` using any `ProofVerifier`.
/// Honest fast checkers from earlier attempts are strictly retained and reuse their cached
/// verification result without recompiling (`SPEC-01 §3.2` & `T-4`).
#[allow(clippy::too_many_arguments)]
pub fn run_committee_verification(
    verifier: &dyn ProofVerifier,
    network: Network,
    genesis_hash: Hash32,
    chain_ctx_ref: Hash32,
    roster_ref: &BTreeMap<NodeId, RosterNodeLeaf>,
    seed_ref: &Hash32,
    params_ref: &ProtocolParams,
    node_keys: &BTreeMap<NodeId, &AuthKeypair>,
    tx_header: TxHeader,
    source_utf8: String,
    goal_statements_raw: Vec<Vec<u8>>,
    offline_nodes: &[NodeId],
    attempt_timeout_ms: u64,
) -> Option<CommitteeRunOutcome> {
    let foundation = match &tx_header.payload_head {
        TxPayloadHead::ProofSubmit { foundation, .. }
        | TxPayloadHead::ProofPatch { foundation, .. }
        | TxPayloadHead::GoalCreate { foundation, .. }
        | TxPayloadHead::GoalDecompose { foundation, .. } => foundation.as_str(),
        _ => return None,
    };
    let tx_cid = tx_header.tx_cid();

type CachedEval = (CommitteeOutcome, u64, Option<Vec<u8>>, u64);
type OutcomeBucket = (CommitteeOutcome, Option<Vec<u8>>, Vec<(NodeId, u64, u64)>);

    // Cache per-checker verification results across attempts 0 -> 1 -> 2 (zero redundant compile!)
    let mut cached_eval: BTreeMap<NodeId, CachedEval> = BTreeMap::new();
    let mut total_virtual_ms = 0u64;

    for attempt in 0u8..=2 {
        let (pool, req_k) = select_committee(
            roster_ref,
            seed_ref,
            tx_header.block_ref,
            &tx_header.sender,
            tx_header.seq_num,
            foundation,
            attempt,
            network,
            params_ref,
        )?;

        // Group matching outcomes within THIS attempt only (never mix votes across attempts!)
        let mut by_outcome: BTreeMap<Hash32, OutcomeBucket> = BTreeMap::new();
        let mut commit_hashes = BTreeMap::new();

        for &nid in &pool {
            if offline_nodes.contains(&nid) {
                continue;
            }
            let entry = if let Some(c) = cached_eval.get(&nid) {
                c.clone()
            } else {
                let req = VerifyRequest::from_tx(
                    network,
                    genesis_hash,
                    tx_header.clone(),
                    source_utf8.clone(),
                    nid,
                    params_ref,
                );
                let Ok(res) = verifier.verify(&req) else {
                    // Priority-0 infra error -> does not vote
                    continue;
                };
                let tup = (
                    res.outcome,
                    res.heartbeats_raw,
                    res.stub_lean_raw,
                    res.simulated_delay_ms,
                );
                cached_eval.insert(nid, tup.clone());
                tup
            };

            let (outcome, hb_raw, stub_opt, delay_ms) = entry;
            if delay_ms > attempt_timeout_ms && attempt < 2 {
                // Checker timed out this attempt window
                continue;
            }
            let oh = outcome.outcome_hash();
            let nonce = sha256(&[tx_cid.as_slice(), nid.as_slice(), &[attempt]].concat());
            let ch = calc_committee_commit_hash(&oh, &nonce, &nid);
            commit_hashes.insert(nid, ch);

            let slot = by_outcome
                .entry(oh)
                .or_insert_with(|| (outcome, stub_opt, Vec::new()));
            slot.2.push((nid, hb_raw, delay_ms));
        }

        // First outcome reaching `>= req_k` seals immediately!
        for (oh, (outcome, stub_opt, mut voters)) in by_outcome {
            if voters.len() >= req_k {
                voters.sort_by_key(|(nid, _, _)| *nid);
                let max_delay = voters.iter().map(|(_, _, d)| *d).max().unwrap_or(0);
                total_virtual_ms += max_delay;

                let mut attestations = Vec::with_capacity(voters.len());
                for (nid, hb_raw, _) in voters {
                    let kp = node_keys.get(&nid)?;
                    let nonce = sha256(&[tx_cid.as_slice(), nid.as_slice(), &[attempt]].concat());
                    let mut att = CommitteeAttestation {
                        checker_node_id: nid,
                        nonce,
                        heartbeats_raw: hb_raw,
                        sig: kp.sign_deterministic(&[0u8; 32]).ok()?,
                    };
                    let dig = att.reveal_digest(network, &chain_ctx_ref, &tx_cid, attempt, &oh);
                    att.sig = kp.sign_deterministic(&dig).ok()?;
                    attestations.push(att);
                }

                let is_pass = outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS;
                let stub_lean_zstd = if is_pass {
                    match stub_opt {
                        Some(raw) => Some(crate::archive::encode_wire_zstd(&raw).ok()?),
                        None => None,
                    }
                } else {
                    None
                };
                let goal_statements_zstd = if is_pass {
                    goal_statements_raw
                        .iter()
                        .map(|raw| crate::archive::encode_wire_zstd(raw).ok())
                        .collect::<Option<Vec<_>>>()?
                } else {
                    Vec::new()
                };
                let record = TxExecutionRecord {
                    tx_header,
                    outcome_cert: CommitteeOutcomeCert {
                        attempt,
                        outcome,
                        attestations,
                    },
                    stub_lean_zstd,
                    goal_statements_zstd,
                };
                return Some(CommitteeRunOutcome {
                    attempt_used: attempt,
                    pool_at_attempt: pool,
                    record,
                    total_virtual_ms,
                    commit_hashes,
                });
            }
        }
        total_virtual_ms += attempt_timeout_ms;
    }

    None
}
