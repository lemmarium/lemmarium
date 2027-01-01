//! Tendermint-Lite BFT driver: height configuration, candidate block proposal construction,
//! proposal/vote/double-sign stream handlers, `BftAction` dispatch, and atomic block commit.

mod commit;
mod dispatch;
mod ignition;
mod propose;
mod votes;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::time::Duration;

use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::executor::{BlockHistoryView, bft_quorum_for_roster, select_witnesses};
use lemmarium_protocol::types::Network;

use crate::bft::{BftAction, BftEngine, BftHeightConfig};
use crate::storage::SqliteChainStore;
use crate::wal::{ConsensusWal, WalContext, WalError};

use super::committee_disputes;
use super::{NodeCore, NodeInner};

// Exact re-exports preserving the original `bft_driver` module surface:
pub(super) use self::commit::{
    apply_post_commit_block_in_memory, finalize_and_commit_block, finalize_post_commit_tail,
    post_commit_after_core_unlock_batch,
};
pub(super) use self::dispatch::dispatch_bft_actions;
pub(super) use self::ignition::{
    build_self_genesis_ready_if_seed, handle_genesis_ready, ignition_barrier_satisfied,
    ignition_seed_pubkeys, is_ignition_height, local_genesis_ready_for_peer,
    resolve_effective_pre_roster,
};
pub(super) use self::propose::{handle_block_propose, handle_want_proposal};
pub(super) use self::votes::{
    handle_bft_vote, handle_double_sign_report, run_bft_auto_produce_tick,
};

#[cfg(test)]
use self::votes::{collect_prior_round_prevotes_for_relay, evaluate_round_clock};

pub(super) const MAX_PENDING_DOUBLE_SIGNS: usize = 256;
pub(super) const MAX_DROPPED_NODES_PER_BLOCK: usize = 2_048;
/// SPEC-01 §3.3 fresh `0x61 BLOCK_PROPOSE` byte budget (`8 MiB - 16 KiB` repropose reserve).
pub(super) const MAX_FRESH_PROPOSE_FRAME_BYTES: usize = 8_372_224;
pub(super) const MAX_TX_MANIFEST_HASHES_CACHE: usize = 8_192;
pub(super) const MAX_LOCAL_PROMOTED_RECEIPTS_CACHE: usize = 1_024;
pub(super) const MAX_EMITTED_AUDIT_HEIGHTS_CACHE: usize = 256;
/// Maximum verified prior-round prevotes relayed to connected witnesses on round advance (`#38`).
pub(super) const MAX_RELAY_PREVOTES_ON_ROUND_ADVANCE: usize = 32;
/// Retry interval for pending-finality `0x65` + `0x74` block pulls (`#36`, `#37`).
pub(super) const PENDING_FINALITY_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// Fail-closed consensus WAL error handler (`F-04`, `#20`): NEVER `.unwrap_or_default()` on
/// `WalError`, and ALWAYS record the concrete diagnostic reason on `BftEngine`!
pub(super) fn handle_bft_wal_result(
    bft: &mut BftEngine,
    res: Result<Vec<BftAction>, WalError>,
) -> Vec<BftAction> {
    match res {
        Ok(acts) => acts,
        Err(e) => {
            let reason = format!("consensus WAL failure: {e}");
            eprintln!(
                "[CRITICAL][SAFETY_HALT] height={} reason={reason}",
                bft.cfg.height
            );
            bft.set_safety_halt(reason);
            vec![BftAction::SafetyHalt("consensus WAL failure")]
        }
    }
}

/// Rotate the consensus WAL domain on an authorized recovery transition height (`halt_block + 1 == next_h`)
/// whenever `core.wal.context()` belongs to the pre-recovery chain context (`#21`).
pub(super) fn rotate_wal_for_recovery_if_needed(
    store: &SqliteChainStore,
    wal: &mut ConsensusWal,
    network: Network,
    genesis_hash: Hash32,
    node_id: NodeId,
    next_h: u64,
) -> Result<bool, WalError> {
    let next_ctx_hash = store.active_chain_hash(next_h);
    let is_recovery_transition = store
        .get_recoveries_sorted()
        .iter()
        .any(|r| r.halt_block.saturating_add(1) == next_h);
    if is_recovery_transition
        && wal
            .context()
            .is_some_and(|c| c.chain_context_hash != next_ctx_hash)
    {
        let new_ctx = WalContext {
            network,
            genesis_hash,
            chain_context_hash: next_ctx_hash,
            node_id,
        };
        wal.rotate_domain_for_recovery(new_ctx, next_h.saturating_sub(1))?;
        return Ok(true);
    }
    Ok(false)
}

/// Rebuild `core.bft` for `next_h`, rotating the WAL domain on authorized recovery transitions (`#21`).
pub(in crate::p2p::node) fn rebuild_bft_engine_for_height(node: &NodeInner, core: &mut NodeCore, next_h: u64) {
    let wal_rotate_err = {
        let NodeCore { store, wal, .. } = &mut *core;
        rotate_wal_for_recovery_if_needed(
            store,
            wal,
            node.network,
            node.genesis_hash,
            node.node_id,
            next_h,
        )
        .err()
    };
    if let Some(ref e) = wal_rotate_err {
        eprintln!(
            "[CRITICAL][WAL_ROTATE] failed to rotate WAL domain for recovery at h={next_h}: {e}"
        );
    }
    let next_cfg = make_bft_config_for_height(&core.store, next_h);
    core.bft = BftEngine::new(node.node_id, next_cfg, &core.wal);
    if let Some(e) = wal_rotate_err {
        core.bft.set_safety_halt(format!(
            "recovery WAL domain rotation failed at h={next_h}: {e}"
        ));
    }
}

/// Build `BftHeightConfig` for `height` using recovery-aware effective pre-roster and
/// `bft_quorum_for_roster` (`F-13`). NEVER panics on missing/empty/`< 4` production roster:
/// returns `quorum = 0` so `BftEngine::new` cleanly enters `BftStep::SafetyHalted`.
pub(in crate::p2p::node) fn make_bft_config_for_height(store: &SqliteChainStore, height: u64) -> BftHeightConfig {
    let params = store.params_at(height);
    let halted_cfg = BftHeightConfig {
        network: store.network(),
        chain_context_hash: store.active_chain_hash(height),
        height,
        witnesses: Vec::new(),
        witness_pubkeys: BTreeMap::new(),
        quorum: 0,
        enabled_sig_algs: params.enabled_sig_algs.clone(),
    };
    let Some(roster) = resolve_effective_pre_roster(store, height) else {
        return halted_cfg;
    };
    let Some(prev_meta) = height.checked_sub(1).and_then(|h_prev| store.block_meta(h_prev)) else {
        return halted_cfg;
    };
    let witnesses = select_witnesses(&roster, &prev_meta.next_block_seed, height, &params);
    let Some(quorum) = bft_quorum_for_roster(store.network(), &params, witnesses.len()) else {
        return halted_cfg;
    };
    let witness_pubkeys = witnesses
        .iter()
        .filter_map(|id| roster.get(id).map(|leaf| (*id, leaf.auth_pubkey.clone())))
        .collect();
    BftHeightConfig {
        network: store.network(),
        chain_context_hash: store.active_chain_hash(height),
        height,
        witnesses,
        witness_pubkeys,
        quorum,
        enabled_sig_algs: params.enabled_sig_algs,
    }
}
