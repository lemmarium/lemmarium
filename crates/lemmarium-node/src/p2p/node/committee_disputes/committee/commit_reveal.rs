//! Inbound `0x51 COMMITTEE_COMMIT` / `0x53 COMMITTEE_REVEAL` stream handlers,
//! commit-reveal binding, quorum outcome certificate assembly, and `0x80/0x81` gossip publication.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use iroh::endpoint::SendStream;
use lemmarium_crypto::{NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::types::{
    CommitteeCommit, CommitteeOutcome, CommitteeReveal, StreamStatus, TAG_COMMITTEE_CONFIRM,
    TAG_COMMITTEE_REJECT, TAG_COMMITTEE_REVEAL, TxExecutionRecord,
};

use crate::p2p::wire::write_status;

use super::super::super::archive_da::ingest_committee_record;
use super::super::super::bft_driver::resolve_effective_pre_roster;
use super::super::super::wire_server::{get_or_connect_peer, send_one_way_typed_timeout};
use super::super::super::NodeInner;
use super::super::MAX_COMMITTEE_ATTEMPT;

pub(in crate::p2p::node) async fn handle_committee_commit_stream(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(commit) = CommitteeCommit::from_cbor(val) {
        let ok = handle_committee_commit(node, peer_node_id, commit).await;
        let _ = write_status(
            &mut send,
            if ok {
                StreamStatus::Ok
            } else {
                StreamStatus::InvalidMsg
            },
        )
        .await;
    } else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

pub(in crate::p2p::node) async fn handle_committee_reveal_stream(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(reveal) = CommitteeReveal::from_cbor(val) {
        let ok = handle_committee_reveal(node, peer_node_id, reveal).await;
        let _ = write_status(
            &mut send,
            if ok {
                StreamStatus::Ok
            } else {
                StreamStatus::InvalidMsg
            },
        )
        .await;
    } else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

async fn handle_committee_commit(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    commit: CommitteeCommit,
) -> bool {
    // F-18: Enforce peer identity binding & valid attempt range
    if commit.attempt > MAX_COMMITTEE_ATTEMPT || peer_node_id != commit.checker_node_id {
        return false;
    }
    let (reveal_dispatch, sealed_record) = {
        let mut core = node.core.lock().unwrap();
        if core.committee.is_tx_sealed(&commit.tx_cid) {
            return true;
        }
        let Some(sess) = core.committee.get_mut(&commit.tx_cid, commit.attempt) else {
            // F-18: Verify `commit.sig` against current roster BEFORE buffering in `early_commits`!
            let h_next = core.store.latest_height() + 1;
            let params = core.store.params_at(h_next);
            let ctx = core.store.active_chain_hash(h_next);
            let Some(roster) = resolve_effective_pre_roster(&core.store, h_next) else {
                return false;
            };
            let Some(leaf) = roster.get(&commit.checker_node_id) else {
                return false;
            };
            let digest = commit.sign_digest(node.network, &ctx);
            if verify_auth_sig(&leaf.auth_pubkey, &digest, &commit.sig, &params.enabled_sig_algs)
                .is_err()
            {
                return false;
            }
            return core.committee.buffer_early_commit(commit);
        };
        if !sess.pool.contains(&commit.checker_node_id) {
            return false;
        }
        let block_ref = sess.block_ref;
        let Some(roster_ref) = core.store.roster_at(block_ref) else {
            return false;
        };
        let Some(leaf) = roster_ref.get(&commit.checker_node_id) else {
            return false;
        };
        let params_ref = core.store.params_at(block_ref);
        let ctx_ref = core.store.active_chain_hash(block_ref);
        let digest = commit.sign_digest(node.network, &ctx_ref);
        if verify_auth_sig(
            &leaf.auth_pubkey,
            &digest,
            &commit.sig,
            &params_ref.enabled_sig_algs,
        )
        .is_err()
        {
            return false;
        }
        let checker_id = commit.checker_node_id;
        let expected_ch = commit.commit_hash;
        let sess = core
            .committee
            .get_mut(&commit.tx_cid, commit.attempt)
            .unwrap();
        sess.commits.entry(checker_id).or_insert(commit);
        // Promote verified `early_reveal` once commit-reveal hash binds cleanly!
        if let Some(early_rev) = sess.early_reveals.remove(&checker_id) {
            let outcome_hash = early_rev.outcome.outcome_hash();
            let calc_ch = CommitteeCommit::calc_commit_hash(
                &outcome_hash,
                &early_rev.nonce,
                &early_rev.checker_node_id,
            );
            if calc_ch == expected_ch {
                sess.reveals.entry(checker_id).or_insert(early_rev);
            }
        }
        let rev_disp = sess.take_new_reveal_targets(node.node_id);
        let sealed = sess.try_seal_record();
        (rev_disp, sealed)
    };

    if let Some((rev, targets)) = reveal_dispatch {
        dispatch_committee_reveals(node.clone(), rev, targets).await;
    }
    if let Some(rec) = sealed_record {
        publish_sealed_committee_record(node, rec).await;
    }
    true
}

async fn handle_committee_reveal(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    reveal: CommitteeReveal,
) -> bool {
    // F-18: Enforce peer identity binding & valid attempt range
    if reveal.attempt > MAX_COMMITTEE_ATTEMPT || peer_node_id != reveal.checker_node_id {
        return false;
    }
    let sealed_record = {
        let mut core = node.core.lock().unwrap();
        if core.committee.is_tx_sealed(&reveal.tx_cid) {
            return true;
        }
        let Some(sess) = core.committee.get_mut(&reveal.tx_cid, reveal.attempt) else {
            return false;
        };
        if !sess.pool.contains(&reveal.checker_node_id) {
            return false;
        }
        let block_ref = sess.block_ref;
        let env_hdr_opt = sess.tx_envelope.as_ref().map(|e| e.header.clone());

        // F-18: Verify `CommitteeOutcome` invariants, `verdict_hash`, `heartbeats_raw`, AND
        // `reveal.sig` BEFORE storing into EITHER `early_reveals` OR `reveals`!
        if reveal.outcome.tx_cid != reveal.tx_cid
            || reveal.outcome.block_ref != block_ref
            || reveal.outcome.validate_invariants().is_err()
        {
            return false;
        }
        let Some(roster_ref) = core.store.roster_at(block_ref) else {
            return false;
        };
        let Some(leaf) = roster_ref.get(&reveal.checker_node_id) else {
            return false;
        };
        let params_ref = core.store.params_at(block_ref);
        let ctx_ref = core.store.active_chain_hash(block_ref);
        let Some(ref hdr) = env_hdr_opt else {
            return false;
        };
        let Some(foundation) = hdr.payload_head.foundation_opt() else {
            return false;
        };
        let Some(cu_declared) = hdr.payload_head.compute_units_opt() else {
            return false;
        };
        let expected_vh =
            reveal
                .outcome
                .calc_verdict_hash(node.network, &node.genesis_hash, foundation);
        if reveal.outcome.verdict_hash != expected_vh {
            return false;
        }
        let max_hb_raw = (cu_declared as u64).saturating_mul(params_ref.heartbeats_raw_per_cu);
        if reveal.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS
            && reveal.heartbeats_raw > max_hb_raw
        {
            return false;
        }
        let digest = reveal.sign_digest(node.network, &ctx_ref);
        if verify_auth_sig(
            &leaf.auth_pubkey,
            &digest,
            &reveal.sig,
            &params_ref.enabled_sig_algs,
        )
        .is_err()
        {
            return false;
        }

        let sess = core
            .committee
            .get_mut(&reveal.tx_cid, reveal.attempt)
            .unwrap();
        // Strict commit-reveal binding (`SPEC-01 §3.2`): if verified `0x53` raced ahead of `0x51`
        // over concurrent QUIC streams, stage in bounded `early_reveals` until `0x51` arrives!
        let Some(prior_commit) = sess.commits.get(&reveal.checker_node_id) else {
            if sess.early_reveals.len() < sess.pool.len().min(16) {
                sess.early_reveals
                    .entry(reveal.checker_node_id)
                    .or_insert(reveal);
            }
            return true;
        };
        let outcome_hash = reveal.outcome.outcome_hash();
        let expected_commit_hash = CommitteeCommit::calc_commit_hash(
            &outcome_hash,
            &reveal.nonce,
            &reveal.checker_node_id,
        );
        if prior_commit.commit_hash != expected_commit_hash {
            return false;
        }
        sess.reveals
            .entry(reveal.checker_node_id)
            .or_insert(reveal);
        sess.try_seal_record()
    };

    if let Some(rec) = sealed_record {
        publish_sealed_committee_record(node, rec).await;
    }
    true
}

pub(super) async fn dispatch_committee_reveals(
    node: Arc<NodeInner>,
    rev: CommitteeReveal,
    targets: Vec<NodeId>,
) {
    node.metrics
        .committee_reveals_sent
        .fetch_add(targets.len() as u64, Ordering::Relaxed);
    for peer in targets {
        let node_c = node.clone();
        let rc = rev.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, peer, None).await {
                let _ = send_one_way_typed_timeout(
                    &conn,
                    TAG_COMMITTEE_REVEAL,
                    &rc,
                    Duration::from_secs(5),
                )
                .await;
            }
        });
    }
}

pub(super) async fn publish_sealed_committee_record(node: Arc<NodeInner>, rec: TxExecutionRecord) {
    node.metrics
        .committee_records_sealed
        .fetch_add(1, Ordering::Relaxed);
    let tag = if rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
        TAG_COMMITTEE_CONFIRM
    } else {
        TAG_COMMITTEE_REJECT
    };
    let mut raw = Vec::new();
    raw.push(tag);
    raw.extend_from_slice(&rec.encode_canonical());
    ingest_committee_record(node.clone(), rec).await;
    let _ = node.gossip_tx_tx.broadcast(Bytes::from(raw)).await;
}
