//! Social-recovery tuple validation, runtime bundle registration, and startup WAL domain rotation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

use lemmarium_crypto::{Hash32, NodeId, validate_seed_pubkey};
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::types::{Network, RecoveryTuple};

use crate::storage::SqliteChainStore;
use crate::wal::{ConsensusWal, WalContext};

use super::{LiveP2pNode, bft_driver, committee_disputes};

impl LiveP2pNode {
    /// Register a single validated `RecoveryTuple` at runtime (`#09`):
    /// - If `recovery.halt_block == latest_height`: activates immediately, rotates WAL domain,
    ///   clears old-domain mempool/BFT state, rebuilds `BftEngine` for `halt_block + 1` under
    ///   `recovery_hash` & `recovery_view`, and self-signs `0x60 GENESIS_READY` if production seed.
    /// - If `recovery.halt_block > latest_height`: validates chain linkage and queues into
    ///   `planned_recoveries` to activate automatically once `halt_block` commits during sync.
    pub fn register_recovery(&self, recovery: RecoveryTuple) -> Result<(), String> {
        self.register_recovery_bundle(vec![recovery])
    }

    /// Register an ordered chain of `RecoveryTuple`s at runtime (`#09`, `SPEC-01:401`).
    pub fn register_recovery_bundle(&self, bundle: Vec<RecoveryTuple>) -> Result<(), String> {
        if bundle.is_empty() {
            return Ok(());
        }
        let mut activated_at_tip = false;
        {
            let mut core = self.inner.core.lock().unwrap();
            let h_db = core.store.latest_height();
            let h_next = h_db + 1;
            let pre_ctx = core.store.active_chain_hash(h_next);
            let mut combined: Vec<RecoveryTuple> =
                core.planned_recoveries.values().cloned().collect();
            for rec in bundle {
                if !combined.iter().any(|existing| existing == &rec) {
                    combined.push(rec);
                }
            }
            let new_planned = apply_initial_recoveries(&mut core.store, combined)?;
            core.planned_recoveries = new_planned;
            let post_ctx = core.store.active_chain_hash(h_next);
            if post_ctx != pre_ctx {
                activated_at_tip = true;
                core.cached_roster_key = None;
                core.pending_ledger_txs.clear();
                core.pending_records.clear();
                core.records_by_cert.clear();
                core.pending_disputes.clear();
                core.pending_node_updates.clear();
                core.pending_node_leaves.clear();
                core.committee_escalations.clear();
                core.proposed_rounds.clear();
                core.pending_local_hb = None;
                if let Some(eff_roster) =
                    bft_driver::resolve_effective_pre_roster(&core.store, h_next)
                {
                    core.archive_peers = eff_roster
                        .iter()
                        .filter_map(|(&nid, leaf)| leaf.is_archive.then_some(nid))
                        .collect();
                    let roster_ids: BTreeSet<NodeId> = eff_roster.keys().copied().collect();
                    core.peer_scores.sync_roster(&roster_ids);
                }
                if let Some((ctx, gr)) = bft_driver::build_self_genesis_ready_if_seed(
                    self.inner.network,
                    &self.inner.auth_keypair,
                    self.inner.node_id,
                    &core.store,
                    h_next,
                )? {
                    core.genesis_ready_sigs
                        .entry(ctx)
                        .or_default()
                        .insert(self.inner.node_id, gr);
                }
                bft_driver::rebuild_bft_engine_for_height(&self.inner, &mut core, h_next);
                core.last_block_committed_at = Instant::now();
                core.round_started_at = Instant::now();
            }
        }
        if activated_at_tip {
            committee_disputes::refresh_roster_lookup_from_directory(&self.inner);
        }
        Ok(())
    }
}

/// Validate and apply an ordered chain of social-recovery tuples (`--recovery` / `--recovery-bundle`)
/// against `store` (`#09`, `#22`):
/// - Rejects any retroactive insertion below `latest_height` unless identically already registered.
/// - Enforces strict ascending `halt_block`, chained `prev_chain_hash` starting from `genesis_hash`,
///   and per-seed cryptographic/shape invariants (`min_seeds >= 4` on production, `>= 1` on devnet).
/// - Registers any recovery with `halt_block == latest_height` immediately into SQLite `recoveries`
///   and returns validated future recoveries (`halt_block > latest_height`) for `planned_recoveries`.
pub(super) fn apply_initial_recoveries(
    store: &mut SqliteChainStore,
    recoveries: Vec<RecoveryTuple>,
) -> Result<BTreeMap<u64, RecoveryTuple>, String> {
    if recoveries.is_empty() {
        return Ok(BTreeMap::new());
    }
    let existing: BTreeMap<u64, RecoveryTuple> = store
        .get_recoveries_sorted()
        .into_iter()
        .map(|r| (r.halt_block, r))
        .collect();
    let tip = store.latest_height();
    let network = store.network();
    let base_params = store.base_params().clone();
    let min_seeds = 4usize;

    let mut merged = existing.clone();
    for rec in recoveries {
        if let Some(prev) = merged.get(&rec.halt_block) {
            if prev == &rec {
                continue;
            }
            return Err(format!(
                "conflicting social recovery tuple at halt_block={}",
                rec.halt_block
            ));
        }
        if rec.halt_block < tip {
            return Err(format!(
                "cannot register social recovery retroactively below latest_height: halt_block={} < latest_height={tip}",
                rec.halt_block
            ));
        }
        if rec.version != 1 {
            return Err(format!(
                "invalid recovery version: expected 1, got {}",
                rec.version
            ));
        }
        if rec.network != network {
            return Err(format!(
                "recovery network mismatch: expected {network:?}, got {:?}",
                rec.network
            ));
        }
        if rec.halt_block > i64::MAX as u64 {
            return Err("recovery halt_block exceeds i64::MAX".into());
        }
        if rec.recovery_seeds.len() < min_seeds {
            return Err(format!(
                "recovery_seeds count {} below minimum {min_seeds} for {network:?}",
                rec.recovery_seeds.len()
            ));
        }
        let mut prev_nid: Option<NodeId> = None;
        let mut seen_seed_pks = BTreeSet::new();
        for s in &rec.recovery_seeds {
            s.auth_pubkey
                .validate_shape()
                .map_err(|_| "recovery seed has invalid auth_pubkey shape".to_string())?;
            if !base_params.enabled_sig_algs.contains(&s.auth_pubkey.alg_id) {
                return Err("recovery seed uses disabled auth sig_alg".into());
            }
            validate_seed_pubkey(&s.seed_pubkey, &base_params.enabled_seed_algs)
                .map_err(|_| "recovery seed has invalid seed_pubkey".to_string())?;
            let nid = s.node_id();
            if let Some(prev) = prev_nid
                && prev >= nid
            {
                return Err("recovery_seeds must be strictly ascending with unique node_id".into());
            }
            prev_nid = Some(nid);
            if !seen_seed_pks.insert(s.seed_pubkey.clone()) {
                return Err("duplicate seed_pubkey in recovery_seeds".into());
            }
        }
        merged.insert(rec.halt_block, rec);
    }

    // Verify strict end-to-end `prev_chain_hash` linkage from `genesis_hash` across all recoveries
    let mut expected_prev = store.genesis_hash();
    for (&hb, rec) in &merged {
        if rec.prev_chain_hash != expected_prev {
            return Err(format!(
                "recovery at halt_block={hb} prev_chain_hash does not chain from prior context"
            ));
        }
        expected_prev = rec.recovery_hash();
    }

    let mut planned = BTreeMap::new();
    for (hb, rec) in merged {
        if existing.contains_key(&hb) {
            continue;
        }
        if hb == tip {
            store.register_recovery(rec).map_err(|e| e.to_string())?;
        } else {
            planned.insert(hb, rec);
        }
    }
    Ok(planned)
}

/// Open disk `ConsensusWal` at startup, atomically rotating away any unfinalized pre-recovery
/// domain votes ONLY when transitioning across an authorized social recovery at `h_db` (`#09`, `#21`).
#[allow(clippy::too_many_arguments)]
pub(super) fn open_wal_with_recovery_rotation(
    wal_path: &Path,
    h_db: u64,
    network: Network,
    genesis_hash: Hash32,
    node_id: NodeId,
    pre_ctx: Hash32,
    new_wal_ctx: WalContext,
    active_recovery_prev_ctx: Option<Hash32>,
) -> Result<ConsensusWal, String> {
    let rotate_from = |old_ctx_hash: Hash32| -> Result<ConsensusWal, String> {
        let old_ctx = WalContext {
            network,
            genesis_hash,
            chain_context_hash: old_ctx_hash,
            node_id,
        };
        let mut wal = ConsensusWal::open_and_recover_bound(wal_path, h_db, old_ctx)
            .map_err(|e| format!("pre-recovery consensus WAL open/recover failed: {e}"))?;
        wal.rotate_domain_for_recovery(new_wal_ctx, h_db)
            .map_err(|e| format!("recovery WAL domain rotation failed: {e}"))?;
        Ok(wal)
    };

    if pre_ctx != new_wal_ctx.chain_context_hash && wal_path.exists() {
        if let Ok(wal) = rotate_from(pre_ctx) {
            return Ok(wal);
        }
    }

    match ConsensusWal::open_and_recover_bound(wal_path, h_db, new_wal_ctx) {
        Ok(wal) => Ok(wal),
        Err(ref e @ crate::wal::WalError::ContextMismatch { ref found, .. }) => {
            if let Some(prev_ctx) = active_recovery_prev_ctx
                && found.network == network
                && found.genesis_hash == genesis_hash
                && found.node_id == node_id
                && found.chain_context_hash == prev_ctx
            {
                rotate_from(prev_ctx)
            } else {
                Err(format!("consensus WAL open/recover failed: {e}"))
            }
        }
        Err(e) => Err(format!("consensus WAL open/recover failed: {e}")),
    }
}
