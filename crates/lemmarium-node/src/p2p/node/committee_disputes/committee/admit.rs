//! Fast synchronous admission and committee selection for `0x50 COMMITTEE_PROPOSE` (`SPEC-01 §3.2`).

use std::sync::Arc;

use iroh::endpoint::SendStream;
use lemmarium_crypto::{Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::consensus::{consume_window64, resolve_wallet_pubkey};
use lemmarium_protocol::economics::calc_storage_rate_per_kib;
use lemmarium_protocol::executor::{BlockHistoryView, select_committee};
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::state_leaves::{
    PREFIX_REJECT, PREFIX_STUB, PREFIX_WALLET, WalletLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{CommitteePropose, StreamStatus, TxHeader, TxPayloadHead};
use tokio::sync::OwnedSemaphorePermit;

use crate::p2p::wire::write_status;
use crate::storage::SqliteChainStore;

use super::super::super::NodeInner;
use super::super::MAX_COMMITTEE_ATTEMPT;
use super::verify_exec::run_committee_propose_work;

pub(in crate::p2p::node) async fn handle_committee_propose_stream(
    node: Arc<NodeInner>,
    prop: CommitteePropose,
    mut send: SendStream,
) {
    // R2A-05: Perform ONLY fast synchronous admission checks on the wire stream so
    // `peer_stream_sem` and inbound byte permits are released immediately! Heavy Zstd,
    // dependency loading, and `verifier.verify` run asynchronously under `committee_queue_sem`.
    match admit_committee_propose_fast(&node, &prop) {
        Ok(CommitteeAdmit::AlreadyDone) => {
            let _ = write_status(&mut send, StreamStatus::Ok).await;
            let _ = send.finish();
        }
        Ok(CommitteeAdmit::Admitted(work)) => {
            let _ = write_status(&mut send, StreamStatus::Ok).await;
            let _ = send.finish();
            tokio::spawn(async move {
                let _ = run_committee_propose_work(node, prop, *work).await;
            });
        }
        Err(status) => {
            let _ = write_status(&mut send, status).await;
            let _ = send.finish();
        }
    }
}

pub(in crate::p2p::node::committee_disputes) fn select_committee_for_tx(
    store: &SqliteChainStore,
    hdr: &TxHeader,
    attempt: u8,
) -> Result<(Vec<NodeId>, usize), String> {
    let foundation = match &hdr.payload_head {
        TxPayloadHead::ProofSubmit { foundation, .. }
        | TxPayloadHead::ProofPatch { foundation, .. }
        | TxPayloadHead::GoalCreate { foundation, .. }
        | TxPayloadHead::GoalDecompose { foundation, .. } => foundation.as_str(),
        _ => return Err("not a compile tx".into()),
    };
    let roster_ref = store
        .roster_at(hdr.block_ref)
        .ok_or_else(|| "missing Roster[block_ref]".to_string())?;
    let meta_ref = store
        .block_meta(hdr.block_ref)
        .ok_or_else(|| "missing block_meta[block_ref]".to_string())?;
    let params_ref = store.params_at(hdr.block_ref);
    select_committee(
        &roster_ref,
        &meta_ref.next_block_seed,
        hdr.block_ref,
        &hdr.sender,
        hdr.seq_num,
        foundation,
        attempt,
        store.network(),
        &params_ref,
    )
    .ok_or_else(|| "no valid committee for block_ref".to_string())
}

pub(super) struct AdmittedCommitteeWork {
    pub(super) _queue_permit: OwnedSemaphorePermit,
    pub(super) pool: Vec<NodeId>,
    pub(super) params_ref: ProtocolParams,
    pub(super) ctx_ref: Hash32,
}

enum CommitteeAdmit {
    AlreadyDone,
    Admitted(Box<AdmittedCommitteeWork>),
}

/// Fast synchronous admission for `0x50 COMMITTEE_PROPOSE` (`F-09`, `R2A-05`):
/// validates `TxHeader`, window, committee membership, 64-slot seq, balance, wallet signature,
/// bounded background queue capacity, `(sender, seq_num)` uniqueness, per-sender session cap,
/// and reserved balance accounting STRICTLY BEFORE Zstd decompression or spawning verification!
fn admit_committee_propose_fast(
    node: &NodeInner,
    prop: &CommitteePropose,
) -> Result<CommitteeAdmit, StreamStatus> {
    let hdr = &prop.tx_envelope.header;
    let tx_cid = hdr.tx_cid();
    let attempt = prop.attempt;
    let block_ref = hdr.block_ref;

    let (pool, required_votes, params_ref, ctx_ref, pk, total_debit) = {
        let core = node.core.lock().unwrap();
        if attempt > MAX_COMMITTEE_ATTEMPT {
            return Err(StreamStatus::InvalidMsg);
        }
        if hdr.version != 1
            || hdr.network != node.network
            || !hdr.payload_head.is_compile_tx()
            || prop.tx_envelope.blobs.len() != hdr.payload_head.content_manifest().len()
        {
            return Err(StreamStatus::InvalidMsg);
        }
        let local_head = core.store.latest_height();
        let h_next = local_head + 1;
        let params_ref = core.store.params_at(block_ref);
        if hdr.encode_canonical().len() > params_ref.max_tx_header_bytes {
            return Err(StreamStatus::InvalidMsg);
        }
        if block_ref > local_head
            || h_next > block_ref.saturating_add(params_ref.tx_inclusion_window_blocks)
        {
            return Err(StreamStatus::InvalidMsg);
        }
        // F-09: Freshness guard on initial `attempt == 0` proposals (`local_head - block_ref <= 2`)
        if attempt == 0 && local_head.saturating_sub(block_ref) > 2 {
            return Err(StreamStatus::InvalidMsg);
        }
        let ctx_ref = core.store.active_chain_hash(block_ref);
        if hdr.chain_context_hash != ctx_ref || ctx_ref != core.store.active_chain_hash(h_next) {
            return Err(StreamStatus::InvalidMsg);
        }
        if core.committee.is_tx_sealed(&tx_cid)
            || core.pending_records.contains_key(&tx_cid)
            || core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &tx_cid))
                .is_some()
            || core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &tx_cid))
                .is_some()
        {
            return Ok(CommitteeAdmit::AlreadyDone);
        }

        let Some(cu_declared) = hdr.payload_head.compute_units_opt() else {
            return Err(StreamStatus::InvalidMsg);
        };
        if cu_declared == 0 || cu_declared > params_ref.max_tx_cu {
            return Err(StreamStatus::InvalidMsg);
        }
        if matches!(hdr.payload_head, TxPayloadHead::GoalCreate { .. }) && cu_declared > 10 {
            return Err(StreamStatus::InvalidMsg);
        }
        let Some(foundation) = hdr.payload_head.foundation_opt() else {
            return Err(StreamStatus::InvalidMsg);
        };
        if !core
            .store
            .active_foundations_at(block_ref)
            .iter()
            .any(|f| f == foundation)
        {
            return Err(StreamStatus::InvalidMsg);
        }

        // Verify local node is actually in the committee pool BEFORE Zstd decompression!
        let Ok((pool, req)) = select_committee_for_tx(&core.store, hdr, attempt) else {
            return Err(StreamStatus::InvalidMsg);
        };
        if !pool.contains(&node.node_id) {
            return Err(StreamStatus::InvalidMsg);
        }

        // 64-slot sequence window + real-time balance check (`>= total_fee + action_principal`)
        let wallet_leaf = core
            .store
            .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &hdr.sender))
            .and_then(|raw| WalletLeaf::decode_canonical(&raw).ok())
            .unwrap_or_default();
        if consume_window64(wallet_leaf.base_seq, wallet_leaf.bitmap, hdr.seq_num).is_err() {
            return Err(StreamStatus::InvalidMsg);
        }

        let Some(meta_ref) = core.store.block_meta(block_ref) else {
            return Err(StreamStatus::InvalidMsg);
        };
        let (priority_tip, action_principal) = match &hdr.payload_head {
            TxPayloadHead::ProofSubmit {
                priority_tip_lemma, ..
            }
            | TxPayloadHead::ProofPatch {
                priority_tip_lemma, ..
            } => (*priority_tip_lemma, 0u64),
            TxPayloadHead::GoalCreate {
                priority_tip_lemma,
                initial_escrow_lemma,
                ..
            } => (*priority_tip_lemma, *initial_escrow_lemma),
            TxPayloadHead::GoalDecompose {
                priority_tip_lemma,
                sincerity_deposit_lemma,
                ..
            } => (*priority_tip_lemma, *sincerity_deposit_lemma),
            _ => return Err(StreamStatus::InvalidMsg),
        };
        let Some(total_raw_bytes) = hdr
            .payload_head
            .content_manifest()
            .iter()
            .try_fold(0u64, |acc, b| acc.checked_add(b.raw_bytes as u64))
        else {
            return Err(StreamStatus::InvalidMsg);
        };
        let Ok(f_base) = u64::try_from((cu_declared as u128) * (meta_ref.next_base_rate as u128))
        else {
            return Err(StreamStatus::InvalidMsg);
        };
        let Ok(f_tip) = u64::try_from((cu_declared as u128) * (priority_tip as u128)) else {
            return Err(StreamStatus::InvalidMsg);
        };
        let stor_rate = calc_storage_rate_per_kib(meta_ref.next_ema_base_rate, &params_ref);
        let f_storage = if total_raw_bytes == 0 {
            0
        } else {
            let Ok(v) =
                u64::try_from((total_raw_bytes.div_ceil(1024) as u128) * (stor_rate as u128))
            else {
                return Err(StreamStatus::InvalidMsg);
            };
            v
        };
        let Some(total_debit) = f_base
            .checked_add(f_tip)
            .and_then(|x| x.checked_add(f_storage))
            .and_then(|x| x.checked_add(action_principal))
        else {
            return Err(StreamStatus::InvalidMsg);
        };
        if wallet_leaf.balance < total_debit {
            return Err(StreamStatus::InvalidMsg);
        }
        let Ok(pk) = resolve_wallet_pubkey(
            &hdr.sender,
            wallet_leaf.auth_pubkey_opt.as_ref(),
            hdr.sender_pubkey_opt.as_ref(),
        ) else {
            return Err(StreamStatus::InvalidMsg);
        };
        (pool, req, params_ref, ctx_ref, pk, total_debit)
    };

    // Verify wallet signature OUTSIDE `node.core` mutex BEFORE admitting a committee session!
    if verify_auth_sig(&pk, &tx_cid, &hdr.sig, &params_ref.enabled_sig_algs).is_err() {
        return Err(StreamStatus::InvalidMsg);
    }

    // Reserve a bounded background committee worker slot BEFORE mutating `CommitteeManager` (`R2A-05`)!
    let queue_permit = node
        .committee_queue_sem
        .clone()
        .try_acquire_owned()
        .map_err(|_| StreamStatus::BusyOrFull)?;

    {
        let mut core = node.core.lock().unwrap();
        if core.committee.is_tx_sealed(&tx_cid)
            || core.pending_records.contains_key(&tx_cid)
            || core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &tx_cid))
                .is_some()
            || core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &tx_cid))
                .is_some()
        {
            return Ok(CommitteeAdmit::AlreadyDone);
        }
        let wallet_balance = core
            .store
            .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &hdr.sender))
            .and_then(|raw| WalletLeaf::decode_canonical(&raw).ok())
            .map_or(0, |w| w.balance);
        let admitted = core.committee.admit_propose_session(
            tx_cid,
            attempt,
            block_ref,
            pool.clone(),
            required_votes,
            hdr.sender,
            hdr.seq_num,
            total_debit,
            wallet_balance,
            prop.tx_envelope.clone(),
        )?;
        if !admitted {
            return Ok(CommitteeAdmit::AlreadyDone);
        }
        // Drain any early `0x51 COMMITTEE_COMMIT` messages that raced ahead of `0x50`!
        let early = core.committee.drain_early_commits(&tx_cid, attempt);
        if !early.is_empty()
            && let Some(roster_ref) = core.store.roster_at(block_ref)
        {
            for cm in early {
                if pool.contains(&cm.checker_node_id)
                    && let Some(leaf) = roster_ref.get(&cm.checker_node_id)
                {
                    let d = cm.sign_digest(node.network, &ctx_ref);
                    if verify_auth_sig(
                        &leaf.auth_pubkey,
                        &d,
                        &cm.sig,
                        &params_ref.enabled_sig_algs,
                    )
                    .is_ok()
                        && let Some(s) = core.committee.get_mut(&tx_cid, attempt)
                    {
                        s.commits.entry(cm.checker_node_id).or_insert(cm);
                    }
                }
            }
        }
    }

    Ok(CommitteeAdmit::Admitted(Box::new(AdmittedCommitteeWork {
        _queue_permit: queue_permit,
        pool,
        params_ref,
        ctx_ref,
    })))
}

pub(in crate::p2p::node::committee_disputes) async fn handle_committee_propose(
    node: Arc<NodeInner>,
    prop: CommitteePropose,
) -> Result<(), String> {
    match admit_committee_propose_fast(&node, &prop) {
        Ok(CommitteeAdmit::AlreadyDone) => Ok(()),
        Ok(CommitteeAdmit::Admitted(work)) => run_committee_propose_work(node, prop, *work).await,
        Err(st) => Err(format!("0x50 committee admission rejected ({st:?})")),
    }
}
