//! RPC transaction fee estimation, in-flight reserved balance tracking (`P3C-06`),
//! and unsigned ledger draft economic precondition checks.

use std::collections::BTreeMap;
use std::sync::{Mutex as StdMutex, OnceLock};

use lemmarium_crypto::{Hash32, WalletId};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::economics::{
    calc_min_goal_escrow, calc_required_challenge_bond, calc_required_commit_deposit,
    calc_storage_rate_per_kib, calc_transfer_fee_lemma,
};
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::params::MIN_BASE_RATE_LEMMA;
use lemmarium_protocol::state_leaves::{
    GasSingletonLeaf, GoalLeaf, PREFIX_GOAL, PREFIX_REJECT, PREFIX_STUB, RejectLeaf, StubLeaf,
    key_gas_singleton, key_hash32, key_str,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{Lemma, TxHeader, TxPayloadHead};

use crate::p2p::node::NodeCore;

use super::super::RpcTxError;

type ReservedFeesTable = BTreeMap<usize, BTreeMap<Hash32, (WalletId, Lemma)>>;

/// Per-`NodeCore` reserved balance ledger for active in-flight `rpc_tracked` transactions (`P3C-06`),
/// preventing concurrent RPC submissions from double-spending a single wallet balance.
static RESERVED_FEES: OnceLock<StdMutex<ReservedFeesTable>> = OnceLock::new();

fn reserved_fees_table() -> &'static StdMutex<ReservedFeesTable> {
    RESERVED_FEES.get_or_init(|| StdMutex::new(BTreeMap::new()))
}

fn core_table_key(core: &NodeCore) -> usize {
    std::ptr::from_ref(core).addr()
}

pub(super) fn is_active_rpc_status(status: &str) -> bool {
    matches!(
        status,
        "QUEUED_RPC" | "IN_COMMITTEE" | "PRECONFIRMED" | "REJECTED_UNINCLUDED"
    )
}

pub(super) fn record_reserved_fee(
    core: &NodeCore,
    tx_cid: Hash32,
    sender: WalletId,
    reserved_lemma: Lemma,
) {
    if reserved_lemma == 0 {
        return;
    }
    let key = core_table_key(core);
    let mut table = reserved_fees_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    table
        .entry(key)
        .or_default()
        .insert(tx_cid, (sender, reserved_lemma));
}

pub(super) fn remove_reserved_fee(core: &NodeCore, tx_cid: &Hash32) {
    let key = core_table_key(core);
    let mut table = reserved_fees_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(per_core) = table.get_mut(&key) {
        per_core.remove(tx_cid);
        if per_core.is_empty() {
            table.remove(&key);
        }
    }
}

pub(super) fn reconcile_reserved_fees(core: &NodeCore) {
    let key = core_table_key(core);
    let mut table = reserved_fees_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(per_core) = table.get_mut(&key) {
        per_core.retain(|cid, _| {
            core.rpc_tracked
                .get(cid)
                .is_some_and(|tr| is_active_rpc_status(&tr.status))
        });
        if per_core.is_empty() {
            table.remove(&key);
        }
    }
}

pub(super) fn wallet_reserved_fees(
    core: &NodeCore,
    sender: &WalletId,
    exclude_tx_cid: Option<&Hash32>,
) -> Lemma {
    let key = core_table_key(core);
    let table = reserved_fees_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(per_core) = table.get(&key) else {
        return 0;
    };
    let mut total: Lemma = 0;
    for (cid, (w, amt)) in per_core {
        if w != sender || exclude_tx_cid == Some(cid) {
            continue;
        }
        if core
            .rpc_tracked
            .get(cid)
            .is_some_and(|tr| is_active_rpc_status(&tr.status))
        {
            total = total.saturating_add(*amt);
        }
    }
    total
}

pub(super) fn estimate_tx_fee(core: &NodeCore, header: &TxHeader) -> Lemma {
    let h = core.store.latest_height();
    let is_compile = header.payload_head.is_compile_tx();
    let params = if is_compile {
        core.store.params_at(header.block_ref)
    } else {
        core.store.params_at(h + 1)
    };
    let meta = core.store.block_meta(h);
    let ref_meta = if is_compile {
        core.store.block_meta(header.block_ref).or(meta.clone())
    } else {
        meta.clone()
    };
    let base_rate = ref_meta
        .as_ref()
        .map(|m| m.next_base_rate)
        .unwrap_or(MIN_BASE_RATE_LEMMA);
    let ema = ref_meta
        .as_ref()
        .map(|m| m.next_ema_base_rate)
        .unwrap_or(MIN_BASE_RATE_LEMMA);
    let transfer_fee = core
        .store
        .get_leaf(StateTreeId::Gas, &key_gas_singleton())
        .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
        .map(|g| calc_transfer_fee_lemma(params.transfer_base_fee_lemma, g.transfer_mult_bps))
        .unwrap_or(params.transfer_base_fee_lemma);

    let storage_fee = |manifest: &[lemmarium_protocol::types::ContentBlobRef]| -> Lemma {
        let total_raw: u64 = manifest.iter().map(|b| b.raw_bytes as u64).sum();
        if total_raw == 0 {
            return 0;
        }
        let kib = total_raw.div_ceil(1024);
        kib.saturating_mul(calc_storage_rate_per_kib(ema, &params))
    };

    match &header.payload_head {
        TxPayloadHead::ProofSubmit {
            compute_units,
            priority_tip_lemma,
            content_manifest,
            ..
        }
        | TxPayloadHead::ProofPatch {
            compute_units,
            priority_tip_lemma,
            content_manifest,
            ..
        } => {
            let cu = *compute_units as u64;
            cu.saturating_mul(base_rate.saturating_add(*priority_tip_lemma))
                .saturating_add(storage_fee(content_manifest))
        }
        TxPayloadHead::GoalCreate {
            compute_units,
            priority_tip_lemma,
            initial_escrow_lemma,
            content_manifest,
            ..
        } => {
            let cu = *compute_units as u64;
            cu.saturating_mul(base_rate.saturating_add(*priority_tip_lemma))
                .saturating_add(storage_fee(content_manifest))
                .saturating_add(*initial_escrow_lemma)
        }
        TxPayloadHead::GoalDecompose {
            compute_units,
            priority_tip_lemma,
            sincerity_deposit_lemma,
            content_manifest,
            ..
        } => {
            let cu = *compute_units as u64;
            cu.saturating_mul(base_rate.saturating_add(*priority_tip_lemma))
                .saturating_add(storage_fee(content_manifest))
                .saturating_add(*sincerity_deposit_lemma)
        }
        TxPayloadHead::QedTransfer { amount_lemma, .. } => {
            amount_lemma.saturating_add(transfer_fee)
        }
        TxPayloadHead::NodeBond { amount_lemma, .. } => amount_lemma.saturating_add(transfer_fee),
        TxPayloadHead::GoalSponsor { amount_lemma, .. } => {
            amount_lemma.saturating_add(transfer_fee)
        }
        TxPayloadHead::GoalCommit {
            goal_id,
            window_blocks,
            ..
        } => {
            let escrow = core
                .store
                .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
                .and_then(|raw| GoalLeaf::decode_canonical(&raw).ok())
                .map(|g| g.escrow_lemma)
                .unwrap_or(0);
            let dep = calc_required_commit_deposit(escrow, ema, *window_blocks, &params)
                .map(|(_, _, req)| req)
                .unwrap_or(params.commit_base_deposit_lemma);
            dep.saturating_add(transfer_fee)
        }
        TxPayloadHead::ProofChallenge { target_tx_cid, .. } => {
            let cu = core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, target_tx_cid))
                .and_then(|r| StubLeaf::decode_canonical(&r).ok())
                .map(|l| l.cu_declared)
                .or_else(|| {
                    core.store
                        .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, target_tx_cid))
                        .and_then(|r| RejectLeaf::decode_canonical(&r).ok())
                        .map(|l| l.cu_declared)
                })
                .unwrap_or(1);
            calc_required_challenge_bond(cu, ema, &params).saturating_add(transfer_fee)
        }
        TxPayloadHead::DevnetAirdrop { .. } => 0,
    }
}

/// Non-signature economic & state precondition checks used ONLY for unsigned `lmr_preflightTx`
/// drafts of direct ledger / dispute transactions (`0x02/0x10/0x11/0x21/0x23`).
pub(super) fn validate_unsigned_ledger_draft_preconditions(
    core: &NodeCore,
    header: &TxHeader,
    h_next: u64,
) -> Result<(), RpcTxError> {
    let params_h = core.store.params_at(h_next);
    let gas_prev = core
        .store
        .get_leaf(StateTreeId::Gas, &key_gas_singleton())
        .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok());
    let current_transfer_fee = gas_prev
        .as_ref()
        .map(|g| calc_transfer_fee_lemma(params_h.transfer_base_fee_lemma, g.transfer_mult_bps))
        .unwrap_or(params_h.transfer_base_fee_lemma);
    let ema_prev = gas_prev
        .as_ref()
        .map(|g| g.ema_base_rate)
        .unwrap_or(MIN_BASE_RATE_LEMMA);

    match &header.payload_head {
        TxPayloadHead::QedTransfer {
            to_wallet,
            amount_lemma,
            max_fee_lemma,
            ..
        } => {
            if *to_wallet == header.sender || *amount_lemma == 0 {
                return Err(RpcTxError::BadTxOrSource {
                    message: "invalid 0x10 transfer target or zero amount".into(),
                    stderr_preview: None,
                });
            }
            if *max_fee_lemma < current_transfer_fee {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!(
                        "0x10 max_fee_lemma {max_fee_lemma} < current_transfer_fee {current_transfer_fee}"
                    ),
                    stderr_preview: None,
                });
            }
        }
        TxPayloadHead::NodeBond {
            amount_lemma,
            max_fee_lemma,
            register_opt,
            ..
        } => {
            if *max_fee_lemma < current_transfer_fee {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x11 max_fee_lemma < current_transfer_fee".into(),
                    stderr_preview: None,
                });
            }
            if register_opt.is_some() && *amount_lemma != params_h.earned_bond_floor_lemma {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x11 register amount must equal earned_bond_floor_lemma".into(),
                    stderr_preview: None,
                });
            }
            if register_opt.is_none() && *amount_lemma == 0 {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x11 top-up amount must be > 0".into(),
                    stderr_preview: None,
                });
            }
        }
        TxPayloadHead::GoalSponsor {
            goal_id,
            amount_lemma,
            max_fee_lemma,
        } => {
            if *max_fee_lemma < current_transfer_fee {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x21 max_fee_lemma < current_transfer_fee".into(),
                    stderr_preview: None,
                });
            }
            if *amount_lemma < calc_min_goal_escrow(ema_prev) {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x21 sponsor amount below minimum".into(),
                    stderr_preview: None,
                });
            }
            let g = core
                .store
                .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
                .and_then(|r| GoalLeaf::decode_canonical(&r).ok())
                .ok_or_else(|| RpcTxError::StateConflict("0x21 target goal missing".into()))?;
            if !g.is_open() {
                return Err(RpcTxError::StateConflict(
                    "0x21 target goal not open".into(),
                ));
            }
        }
        TxPayloadHead::GoalCommit {
            goal_id,
            reopen_epoch,
            window_blocks,
            max_deposit_lemma,
            max_fee_lemma,
            ..
        } => {
            if *max_fee_lemma < current_transfer_fee {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x23 max_fee_lemma < current_transfer_fee".into(),
                    stderr_preview: None,
                });
            }
            let g = core
                .store
                .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
                .and_then(|r| GoalLeaf::decode_canonical(&r).ok())
                .ok_or_else(|| RpcTxError::StateConflict("0x23 target goal missing".into()))?;
            if !g.is_open() || g.reopen_epoch != *reopen_epoch {
                return Err(RpcTxError::StateConflict(
                    "0x23 target goal closed or reopen_epoch mismatch".into(),
                ));
            }
            let (_, _, req) =
                calc_required_commit_deposit(g.escrow_lemma, ema_prev, *window_blocks, &params_h)
                    .map_err(|_| RpcTxError::BadTxOrSource {
                        message: "0x23 window_blocks out of range".into(),
                        stderr_preview: None,
                    })?;
            if *max_deposit_lemma < req {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("0x23 max_deposit_lemma {max_deposit_lemma} < required {req}"),
                    stderr_preview: None,
                });
            }
        }
        TxPayloadHead::ProofChallenge {
            target_tx_cid,
            challenge_kind,
            max_bond_lemma,
            ..
        } => {
            let cu = match *challenge_kind {
                1..=4 => {
                    let stub = core
                        .store
                        .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, target_tx_cid))
                        .and_then(|r| StubLeaf::decode_canonical(&r).ok())
                        .ok_or_else(|| {
                            RpcTxError::StateConflict("0x02 target stub missing in 0x11".into())
                        })?;
                    stub.cu_declared
                }
                5 => {
                    let rej = core
                        .store
                        .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, target_tx_cid))
                        .and_then(|r| RejectLeaf::decode_canonical(&r).ok())
                        .ok_or_else(|| {
                            RpcTxError::StateConflict("0x02 kind=5 target missing in 0x15".into())
                        })?;
                    rej.cu_declared
                }
                _ => {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "invalid 0x02 challenge_kind".into(),
                        stderr_preview: None,
                    });
                }
            };
            let req_bond = calc_required_challenge_bond(cu, ema_prev, &params_h);
            if *max_bond_lemma < req_bond {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("0x02 max_bond_lemma {max_bond_lemma} < required {req_bond}"),
                    stderr_preview: None,
                });
            }
        }
        _ => {}
    }
    Ok(())
}
