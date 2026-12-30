//! Complete deterministic 8-phase Lemmarium block state machine (`SPEC-01 §6.1`)
//! + pure deterministic candidate block builder (`build_candidate_block`).
//!
//! Zero `async`, zero `tokio`, zero IO, zero wall clock, zero RNG — `#![no_std] + alloc`
//! and `wasm32-unknown-unknown` clean!

mod archive_audit;
mod compile_tx;
mod disputes;
pub mod goals;
mod pool_verify;
mod selection;

pub use self::archive_audit::{
    compute_archive_audit_slice, required_sealed_sectors, verify_archive_audit_proof,
    verify_da_receipt,
};
pub use self::pool_verify::{
    verify_double_sign_report_for_pool, verify_ledger_tx_header_for_pool,
    verify_node_control_envelope, verify_proof_challenge_for_pool, verify_propose_evidence,
    verify_review_cert_for_pool, verify_review_vote_for_pool, verify_tx_execution_record_for_pool,
};
pub use self::selection::{
    bft_quorum_for_roster, bls_seed_reveal_digest, build_recovery_view, select_committee,
    select_reviewers, select_witnesses,
};

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use lemmarium_crypto::{
    Hash32, NodeId, SeedReveal, WalletId, validate_seed_pubkey, verify_auth_sig,
    verify_seed_reveal,
};

use crate::LEMMA_PER_QED;
use crate::cbor::{CanonicalCbor, decode_strict_cbor};
use crate::consensus::{
    blind_tally_epoch_end, consume_window64, reconcile_phase6_bond, resolve_wallet_pubkey,
    select_archive_reward_recipients,
};
use crate::economics::{
    bucket_mature_block, calc_channel_a_capacity, calc_ema_epoch_end, calc_min_goal_escrow,
    calc_next_base_rate, calc_next_transfer_mult_bps, calc_transfer_fee_lemma, distribute_divmod,
    route_node_reward,
};
use crate::params::ProtocolParams;
use crate::seal::MAX_SEALED_SECTORS;
use crate::state_leaves::{
    ArchiveSealLeaf, GasSingletonLeaf, GoalLeaf, LipStateLeaf, PREFIX_ARCHIVE_SEAL, PREFIX_GOAL,
    PREFIX_LIP_STATE, PREFIX_REVOKED, PREFIX_ROSTER_NODE, PREFIX_STUB, PREFIX_UNBOND,
    RosterNodeLeaf, UnbondLeaf, WalletLeaf, WorkingState, compute_total_assets, key_gas_singleton,
    key_hash32, key_lip, key_str,
};
use crate::state_view::{BlockError, StateDelta, StateTreeId, StateView};
use crate::types::{
    ArchivableItem, BlockBody, BlockHeader, CommitteeOutcome, DOMAIN_BLS_POP_V1,
    DOMAIN_NODE_REG_V1, Lemma, Network, NodeHeartbeatUpdate, RecoveryTuple, TAG_TX_DEVNET_AIRDROP,
    TAG_TX_GOAL_COMMIT, TxExecutionRecord, TxHeader, TxPayloadHead, UnixSec, calc_next_block_seed,
    sign_digest,
};

use self::archive_audit::slice_archive_audit_roster;
use self::compile_tx::{apply_phase4_da_confirmations, execute_phase4_compile_tx};
use self::disputes::{
    advance_review_panels_phase65, validate_and_apply_double_sign,
    validate_and_apply_filed_dispute, validate_and_apply_review_cert,
};
use self::goals::{execute_phase5a, execute_phase5b_goal_commit};

// ---------------------------------------------------------------------------
// Historical Anchor & LIP Registry Abstractions (100% pure synchronous)
// ---------------------------------------------------------------------------

/// Minimal historical block header metadata needed by `apply_block`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalBlockMeta {
    pub header_hash: Hash32,
    pub timestamp_utc: UnixSec,
    pub next_block_seed: Hash32,
    pub next_base_rate: Lemma,
    pub next_ema_base_rate: Lemma,
    pub next_transfer_fee_lemma: Lemma,
}

/// Pure synchronous historical view supplied by SQLite or in-memory chain history.
pub trait BlockHistoryView {
    fn network(&self) -> Network;
    fn genesis_hash(&self) -> Hash32;
    fn active_chain_hash(&self, height: u64) -> Hash32;
    fn block_meta(&self, height: u64) -> Option<HistoricalBlockMeta>;
    fn roster_at(&self, height: u64) -> Option<BTreeMap<NodeId, RosterNodeLeaf>>;
    fn archivable_list_len(&self, height: u64) -> u64;
    /// Retrieve the deterministic `index`-th item (0-indexed) in `ArchivableList[height]`.
    fn archivable_item_at(&self, _height: u64, _index: u64) -> Option<ArchivableItem> {
        None
    }
    /// Total cumulative `4 KiB` chunk slots across `ArchivableList[height]` (`rc17`).
    fn archivable_total_chunks(&self, _height: u64) -> u64 {
        0
    }
    /// Resolve `global_chunk_idx` (`0 .. archivable_total_chunks(height)`) to `(item, local_chunk_idx)` (`rc17`).
    fn archivable_item_by_global_chunk(
        &self,
        _height: u64,
        _global_chunk_idx: u64,
    ) -> Option<(ArchivableItem, u32)> {
        None
    }
    fn recovery_for_block(&self, height: u64) -> Option<&RecoveryTuple>;
    fn params_at(&self, height: u64) -> ProtocolParams;
    fn active_foundations_at(&self, height: u64) -> Vec<String>;
}

/// Track-2 LIP parameter override set (`SPEC-01 §6.1 Phase 1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LipParamOverride {
    pub earned_bond_floor_lemma: Option<Lemma>,
    pub earned_bond_ratio_bps: Option<u16>,
    pub transfer_base_fee_lemma: Option<Lemma>,
    pub storage_min_rate_per_kib_lemma: Option<Lemma>,
    pub tx_inclusion_window_blocks: Option<u64>,
    pub review_panel_size: Option<usize>,
    pub review_quorum: Option<usize>,
    pub panel_timeout_blocks: Option<u64>,
    pub committee_size_m: Option<usize>,
    pub committee_quorum_k: Option<usize>,
    pub steady_witness_count: Option<usize>,
    pub export_profile: Option<u8>,
    pub archive_da_reward_sample_k: Option<usize>,
    pub max_archive_audits_per_block: Option<usize>,
    pub da_required_copies: Option<usize>,
    pub reward_bucket_blocks: Option<u64>,
    pub wall_clock_slack_bps: Option<u16>,
    /// `rc17`: sealing grace window (LIP-tunable; `seal_sector_chunks` & `seal_sloth_rounds` are immutable!).
    pub seal_grace_blocks: Option<u64>,
}

impl LipParamOverride {
    pub fn apply_to(&self, p: &mut ProtocolParams) {
        if let Some(v) = self.earned_bond_floor_lemma {
            p.earned_bond_floor_lemma = v;
        }
        if let Some(v) = self.earned_bond_ratio_bps {
            p.earned_bond_ratio_bps = v;
        }
        if let Some(v) = self.transfer_base_fee_lemma {
            p.transfer_base_fee_lemma = v;
        }
        if let Some(v) = self.storage_min_rate_per_kib_lemma {
            p.storage_min_rate_per_kib_lemma = v;
        }
        if let Some(v) = self.tx_inclusion_window_blocks {
            p.tx_inclusion_window_blocks = v;
        }
        if let Some(v) = self.review_panel_size {
            p.review_panel_size = v;
        }
        if let Some(v) = self.review_quorum {
            p.review_quorum = v;
        }
        if let Some(v) = self.panel_timeout_blocks {
            p.panel_timeout_blocks = v;
        }
        if let Some(v) = self.committee_size_m {
            p.committee_size_m = v;
        }
        if let Some(v) = self.committee_quorum_k {
            p.committee_quorum_k = v;
        }
        if let Some(v) = self.steady_witness_count {
            p.steady_witness_count = v;
        }
        if let Some(v) = self.export_profile {
            p.export_profile = v;
        }
        if let Some(v) = self.archive_da_reward_sample_k {
            p.archive_da_reward_sample_k = v;
        }
        if let Some(v) = self.max_archive_audits_per_block {
            p.max_archive_audits_per_block = v;
        }
        if let Some(v) = self.da_required_copies {
            p.da_required_copies = v;
        }
        if let Some(v) = self.reward_bucket_blocks {
            p.reward_bucket_blocks = v;
        }
        if let Some(v) = self.wall_clock_slack_bps {
            p.wall_clock_slack_bps = v;
        }
        if let Some(v) = self.seal_grace_blocks {
            p.seal_grace_blocks = v;
        }
    }
}

/// Client binary registry of known LIPs (`Fail-Closed` on unknown LIP at activation Epoch!).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LipRegistry {
    pub known: BTreeMap<u32, LipParamOverride>,
}

impl LipRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, lip_id: u32, ov: LipParamOverride) {
        self.known.insert(lip_id, ov);
    }
}

// ---------------------------------------------------------------------------
// Shared Core State Helpers (`credit_node_reward`, wallet verify, state loaders)
// ---------------------------------------------------------------------------

/// Single protocol-wide node labor reward routing subroutine (`SPEC-01 §6 / A01 / M03`).
pub fn credit_node_reward(
    state: &mut WorkingState<'_>,
    node_id: &NodeId,
    origin_reward_wallet: &WalletId,
    reward: Lemma,
    h: u64,
    params: &ProtocolParams,
    burned: &mut Lemma,
) {
    if reward == 0 {
        return;
    }
    // Branch 1: revoked (0x03) or leave_deferred -> 100% burn
    if state
        .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, node_id))
        .is_some()
    {
        *burned = burned.saturating_add(reward);
        return;
    }
    if let Some(node_leaf) = state.get_typed::<RosterNodeLeaf>(
        StateTreeId::Roster,
        &key_hash32(PREFIX_ROSTER_NODE, node_id),
    ) {
        if node_leaf.leave_deferred {
            *burned = burned.saturating_add(reward);
            return;
        }
        // Branch 2: normal active node -> split to 0x32 bond + bucketed 0x33 unmatured queue
        let cur_bond = state.get_earned_bond(node_id);
        let (to_bond, to_queue) = route_node_reward(
            cur_bond,
            reward,
            params.earned_bond_floor_lemma,
            params.earned_bond_ratio_bps,
        );
        if to_bond > 0 {
            state.set_earned_bond(node_id, cur_bond + to_bond);
        }
        if to_queue > 0 {
            let mature_blk =
                bucket_mature_block(h, params.blocks_per_epoch, params.reward_bucket_blocks);
            state.add_unmatured_reward(mature_blk, node_id, origin_reward_wallet, to_queue);
        }
        return;
    }

    // Branch 3: normally exited node -> merge into matching 0x02 or direct credit to 0x31
    let ub_key = key_hash32(PREFIX_UNBOND, node_id);
    if let Some(mut ub) = state.get_typed::<UnbondLeaf>(StateTreeId::Roster, &ub_key)
        && &ub.reward_wallet == origin_reward_wallet
    {
        ub.bond_lemma = ub.bond_lemma.saturating_add(reward);
        state.put_typed(StateTreeId::Roster, ub_key, &ub);
        return;
    }
    let mut w = state.get_wallet(origin_reward_wallet);
    w.balance = w.balance.saturating_add(reward);
    state.put_wallet(origin_reward_wallet, &w);
}

/// Shared direct-ledger fee split: 50% of `min(fee, transfer_base_fee)` to proposer,
/// remainder (50% base + 100% surge) burned (`SPEC-01 §6.1`).
pub(super) fn route_direct_ledger_fee(
    state: &mut WorkingState<'_>,
    current_transfer_fee: Lemma,
    orig_proposer_id: &NodeId,
    proposer_wallet: &WalletId,
    h: u64,
    params_h: &ProtocolParams,
    burned: &mut Lemma,
) {
    let base_portion = current_transfer_fee.min(params_h.transfer_base_fee_lemma);
    let proposer_cut = base_portion / 2;
    let burn_cut = current_transfer_fee - proposer_cut;
    *burned = burned.saturating_add(burn_cut);
    credit_node_reward(
        state,
        orig_proposer_id,
        proposer_wallet,
        proposer_cut,
        h,
        params_h,
        burned,
    );
}

/// Validate `SPEC-01 §1.4b` / `§2.2` node capability lists (strict bounds & strict ascending order).
pub(super) fn validate_node_capabilities(
    foundations: &[String],
    features: &[u32],
) -> Result<(), BlockError> {
    if foundations.is_empty() || foundations.len() > 4 {
        return Err(BlockError::ProtocolRule(
            "supported_foundations must contain 1..=4 items",
        ));
    }
    for f in foundations {
        if f.is_empty() || f.len() > 32 {
            return Err(BlockError::ProtocolRule(
                "supported_foundations entry must be 1..=32 B",
            ));
        }
    }
    for w in foundations.windows(2) {
        if w[0].as_bytes() >= w[1].as_bytes() {
            return Err(BlockError::ProtocolRule(
                "supported_foundations not strictly ascending deduplicated",
            ));
        }
    }
    if features.len() > 32 {
        return Err(BlockError::ProtocolRule("supported_features exceeds 32 items"));
    }
    for (idx, &fid) in features.iter().enumerate() {
        if fid == 0 {
            return Err(BlockError::ProtocolRule("supported_features contains lip_id == 0"));
        }
        if idx > 0 && features[idx - 1] >= fid {
            return Err(BlockError::ProtocolRule(
                "supported_features not strictly ascending deduplicated",
            ));
        }
    }
    Ok(())
}

/// Validate `SPEC-01 §1.4b` `kernel_stack` string length (`1..=64 B`).
pub(super) fn validate_kernel_stack(kernel_stack: &str) -> Result<(), BlockError> {
    if kernel_stack.is_empty() || kernel_stack.len() > 64 {
        return Err(BlockError::ProtocolRule("kernel_stack must be 1..=64 B"));
    }
    Ok(())
}

pub(crate) fn verify_and_consume_wallet_tx(
    state: &mut WorkingState<'_>,
    history: &dyn BlockHistoryView,
    hdr: &TxHeader,
    h: u64,
    inclusion_window: u64,
    params: &ProtocolParams,
) -> Result<WalletLeaf, BlockError> {
    if hdr.version != 1 {
        return Err(BlockError::ProtocolRule("TxHeader version != 1"));
    }
    if hdr.encode_canonical().len() > params.max_tx_header_bytes {
        return Err(BlockError::ProtocolRule("TxHeader exceeds max_tx_header_bytes"));
    }
    let expected_network = history.network();
    let expected_chain_ctx = history.active_chain_hash(h);
    if hdr.network != expected_network || hdr.chain_context_hash != expected_chain_ctx {
        return Err(BlockError::ProtocolRule("TxHeader network/chain_context_hash mismatch"));
    }
    if history.active_chain_hash(hdr.block_ref) != expected_chain_ctx {
        return Err(BlockError::ProtocolRule(
            "TxHeader block_ref crosses social recovery boundary",
        ));
    }
    if h <= hdr.block_ref || h > hdr.block_ref.saturating_add(inclusion_window) {
        return Err(BlockError::ProtocolRule("TxHeader outside inclusion window"));
    }
    if !params.enabled_sig_algs.contains(&hdr.sig.alg_id) {
        return Err(BlockError::ProtocolRule("TxHeader uses disabled sig_alg"));
    }

    let mut wallet = state.get_wallet(&hdr.sender);
    let pk = resolve_wallet_pubkey(
        &hdr.sender,
        wallet.auth_pubkey_opt.as_ref(),
        hdr.sender_pubkey_opt.as_ref(),
    )
    .map_err(|_| BlockError::InvalidSignature("wallet pubkey resolution failed"))?;

    let cid = hdr.tx_cid();
    verify_auth_sig(&pk, &cid, &hdr.sig, &params.enabled_sig_algs)
        .map_err(|_| BlockError::InvalidSignature("TxHeader wallet signature"))?;

    let (new_base, new_bitmap) = consume_window64(wallet.base_seq, wallet.bitmap, hdr.seq_num)
        .map_err(|_| BlockError::ProtocolRule("sequence out of 64-slot window or duplicate"))?;
    wallet.base_seq = new_base;
    wallet.bitmap = new_bitmap;
    if wallet.auth_pubkey_opt.is_none() {
        wallet.auth_pubkey_opt = Some(pk);
    }
    Ok(wallet)
}

pub(super) fn load_hash32_leaves<T: CanonicalCbor>(
    view: &dyn StateView,
    tree: StateTreeId,
    prefix: u8,
) -> BTreeMap<Hash32, T> {
    let mut map = BTreeMap::new();
    for (k, raw) in view.scan_prefix(tree, &[prefix]) {
        if k.len() == 33
            && let Ok(v) = decode_strict_cbor(&raw)
            && let Ok(leaf) = T::from_cbor(&v)
        {
            let mut id = [0u8; 32];
            id.copy_from_slice(&k[1..33]);
            map.insert(id, leaf);
        }
    }
    map
}

pub(crate) fn load_roster_map(view: &dyn StateView) -> BTreeMap<NodeId, RosterNodeLeaf> {
    load_hash32_leaves(view, StateTreeId::Roster, PREFIX_ROSTER_NODE)
}

pub(crate) fn load_unbond_map(view: &dyn StateView) -> BTreeMap<NodeId, UnbondLeaf> {
    load_hash32_leaves(view, StateTreeId::Roster, PREFIX_UNBOND)
}

// ---------------------------------------------------------------------------
// Complete 8-Phase Deterministic Block State Machine (`apply_block`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockApplyResult {
    pub delta: StateDelta,
    pub new_archivable_items: Vec<ArchivableItem>,
    pub minted_lemma: Lemma,
    pub burned_lemma: Lemma,
    pub effective_params: ProtocolParams,
    pub audit_slice: Vec<NodeId>,
    pub next_block_seed: Hash32,
    pub next_base_rate: Lemma,
    pub next_ema_base_rate: Lemma,
    pub next_transfer_fee_lemma: Lemma,
}

/// Core 8-phase execution body shared by both `apply_block` (strict validation against `header`)
/// and `build_candidate_block` (computes the exact `BlockHeader` fields).
#[allow(clippy::too_many_arguments)]
fn execute_phases_0_through_8(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    lips: &LipRegistry,
    h: u64,
    orig_proposer_id: &NodeId,
    orig_round: u32,
    timestamp_utc: UnixSec,
    proposer_bls_reveal: &SeedReveal,
    body: &BlockBody,
    records: &BTreeMap<Hash32, TxExecutionRecord>,
) -> Result<BlockApplyResult, BlockError> {
    if h == 0 {
        return Err(BlockError::ProtocolRule("cannot apply block height 0"));
    }
    let network = history.network();
    let prev_meta = history
        .block_meta(h - 1)
        .ok_or(BlockError::ProtocolRule("missing parent block metadata"))?;
    let chain_ctx = history.active_chain_hash(h);

    // Timestamp bounds & monotonicity (SPEC-01 §4.2, R2A-01)
    if timestamp_utc > i64::MAX as u64 {
        return Err(BlockError::ProtocolRule("timestamp_utc exceeds i64::MAX"));
    }
    if h == 1 {
        if timestamp_utc < 1_700_000_000 {
            return Err(BlockError::NonMonotonicTimestamp);
        }
    } else if timestamp_utc <= prev_meta.timestamp_utc {
        return Err(BlockError::NonMonotonicTimestamp);
    }

    // Load pre-block state snapshots (`S[h-1]`)
    let pre_assets = compute_total_assets(base_view);
    let pre_roster_raw = load_roster_map(base_view);
    let pre_unbonds = load_unbond_map(base_view);
    let gas_prev = base_view
        .get_leaf(StateTreeId::Gas, &key_gas_singleton())
        .and_then(|raw| decode_strict_cbor(&raw).ok())
        .and_then(|v| GasSingletonLeaf::from_cbor(&v).ok())
        .ok_or(BlockError::ProtocolRule("missing 0x30 gas singleton"))?;

    let mut state = WorkingState::new(base_view);
    let mut minted: Lemma = 0;
    let mut burned: Lemma = 0;
    let mut block_storage_fees_pool: Lemma = 0;

    // =========================================================================
    // PHASE 0 (Recovery) & PHASE 1 (Epoch Boundary LIP Activation + B05 Net Cap)
    // =========================================================================
    let mut params_h = history.params_at(h - 1);
    let old_cap = params_h.earned_bond_floor_lemma;
    let mut phase0_capped_nodes = BTreeSet::new();

    // Pre-compute Epoch-boundary LIPs to know `eff_cap` before Phase 0 returning-seed capping
    let epoch_h = h / params_h.blocks_per_epoch;
    let is_epoch_start = h.is_multiple_of(params_h.blocks_per_epoch);
    let mut activating_lips: Vec<(u32, LipParamOverride)> = Vec::new();
    if is_epoch_start {
        for (k, raw) in base_view.scan_prefix(StateTreeId::Roster, &[PREFIX_LIP_STATE]) {
            if k.len() == 5
                && let Ok(v) = decode_strict_cbor(&raw)
                && let Ok(lip) = LipStateLeaf::from_cbor(&v)
                && lip.status == LipStateLeaf::STATUS_LOCKED_IN
                && lip.activate_at_epoch == epoch_h
            {
                let lip_id = u32::from_be_bytes(k[1..5].try_into().unwrap());
                // Fail-Closed on unknown LIP at activation boundary!
                let ov = lips
                    .known
                    .get(&lip_id)
                    .ok_or(BlockError::UnknownLipUpgradeRequired { lip_id })?
                    .clone();
                activating_lips.push((lip_id, ov));
            }
        }
        activating_lips.sort_by_key(|(id, _)| *id);
        for (_, ov) in &activating_lips {
            ov.apply_to(&mut params_h);
        }
        params_h
            .validate_invariants(network)
            .map_err(BlockError::ProtocolRule)?;
    }

    // Effective pre-block roster: `recovery_view(halt_block, recovery.toml)` if Phase 0, else `Roster[h-1]`
    let effective_pre_roster = if let Some(recovery) = history.recovery_for_block(h) {
        if recovery.halt_block + 1 != h {
            return Err(BlockError::ProtocolRule("recovery halt_block + 1 != h"));
        }
        if recovery.network != network || recovery.halt_block_hash != prev_meta.header_hash {
            return Err(BlockError::ProtocolRule("recovery network or halt_block_hash mismatch"));
        }
        if recovery.prev_chain_hash != history.active_chain_hash(recovery.halt_block) {
            return Err(BlockError::ProtocolRule("recovery prev_chain_hash mismatch"));
        }
        if !body.executed_tx_refs.is_empty()
            || !body.ledger_txs.is_empty()
            || !body.filed_disputes.is_empty()
            || !body.resolved_disputes.is_empty()
        {
            return Err(BlockError::ProtocolRule(
                "Block #(H+1) recovery transition must contain empty user transactions",
            ));
        }
        let active_foundations = history.active_foundations_at(recovery.halt_block);
        let rec_view = build_recovery_view(
            base_view,
            recovery,
            &pre_roster_raw,
            &active_foundations,
            &params_h,
        )?;

        let eff_cap = params_h.earned_bond_floor_lemma;
        let eff_d = params_h.blocks_per_epoch;
        let eff_w = params_h.effective_reward_bucket_blocks();

        // Migrate disappeared old 0x01 nodes -> 0x02 (preserving all 0x33 untouched) and clear stale 0x07 seals!
        for (old_nid, old_leaf) in &pre_roster_raw {
            if !rec_view.contains_key(old_nid) {
                state.delete(StateTreeId::Roster, key_hash32(PREFIX_ROSTER_NODE, old_nid));
                state.delete(StateTreeId::Roster, key_hash32(PREFIX_ARCHIVE_SEAL, old_nid));
                let bond = state.get_earned_bond(old_nid);
                if bond > 0 {
                    state.set_earned_bond(old_nid, 0);
                    state.put_typed(
                        StateTreeId::Roster,
                        key_hash32(PREFIX_UNBOND, old_nid),
                        &UnbondLeaf {
                            reward_wallet: old_leaf.reward_wallet,
                            bond_lemma: bond,
                            unlock_block: h + eff_d,
                            auth_pubkey: old_leaf.auth_pubkey.clone(),
                        },
                    );
                }
            }
        }
        // Write recovery seeds into 0x01, clear 0x07 for non-archives, and migrate returning seeds' 0x02 -> 0x32 (cap) + 0x33 (excess)
        for (nid, new_leaf) in &rec_view {
            state.put_typed(
                StateTreeId::Roster,
                key_hash32(PREFIX_ROSTER_NODE, nid),
                new_leaf,
            );
            if !new_leaf.is_archive {
                state.delete(StateTreeId::Roster, key_hash32(PREFIX_ARCHIVE_SEAL, nid));
            }
            let ub_key = key_hash32(PREFIX_UNBOND, nid);
            if let Some(ub) = state.get_typed::<UnbondLeaf>(StateTreeId::Roster, &ub_key) {
                state.delete(StateTreeId::Roster, ub_key);
                let cur_bond = state.get_earned_bond(nid);
                let total_b = cur_bond.saturating_add(ub.bond_lemma);
                let keep = total_b.min(eff_cap);
                let excess = total_b.saturating_sub(eff_cap);
                state.set_earned_bond(nid, keep);
                if excess > 0 {
                    let mb = bucket_mature_block(h, eff_d, eff_w);
                    state.add_unmatured_reward(mb, nid, &new_leaf.reward_wallet, excess);
                }
                phase0_capped_nodes.insert(*nid);
            }
        }
        // Reset 0x30 active_archives_sorted & audit_cursor = 0
        let mut gas_rec = gas_prev.clone();
        gas_rec.active_archives_sorted = rec_view
            .iter()
            .filter(|(_, v)| v.is_archive)
            .map(|(&nid, _)| nid)
            .collect();
        gas_rec.audit_cursor = 0;
        state.put_typed(StateTreeId::Gas, key_gas_singleton(), &gas_rec);

        rec_view
    } else {
        pre_roster_raw.clone()
    };

    // Validate proposer seat, BLS reveal, and compute `next_block_seed`
    let witnesses = select_witnesses(&effective_pre_roster, &prev_meta.next_block_seed, h, &params_h);
    bft_quorum_for_roster(network, &params_h, witnesses.len())
        .ok_or(BlockError::ProtocolRule("insufficient witness seats for BFT quorum"))?;
    let expected_proposer = witnesses[(orig_round as usize) % witnesses.len()];
    if &expected_proposer != orig_proposer_id {
        return Err(BlockError::ProtocolRule(
            "orig_proposer_id != witnesses[orig_round % W]",
        ));
    }
    let proposer_leaf = effective_pre_roster
        .get(orig_proposer_id)
        .ok_or(BlockError::ProtocolRule("orig_proposer_id missing in pre-roster"))?;
    let proposer_wallet = proposer_leaf.reward_wallet;

    if !params_h.enabled_seed_algs.contains(&proposer_bls_reveal.seed_alg_id) {
        return Err(BlockError::InvalidBlsReveal);
    }
    let bls_digest = bls_seed_reveal_digest(network, &chain_ctx, h, &prev_meta.next_block_seed);
    verify_seed_reveal(
        &proposer_leaf.seed_pubkey,
        &bls_digest,
        proposer_bls_reveal,
        &params_h.enabled_seed_algs,
    )
        .map_err(|_| BlockError::InvalidBlsReveal)?;
    let next_block_seed = calc_next_block_seed(&prev_meta.next_block_seed, proposer_bls_reveal);

    // Body size & quota guards
    let body_cbor_len = body.encode_canonical().len();
    if body_cbor_len > params_h.max_block_body_bytes {
        return Err(BlockError::BodyExceedsLimit {
            actual: body_cbor_len,
            max: params_h.max_block_body_bytes,
        });
    }
    if body.filed_disputes.len() > params_h.max_disputes_per_block
        || body.resolved_disputes.len() > params_h.max_disputes_per_block
        || body.double_sign_slashes.len() > params_h.max_disputes_per_block
        || body.ledger_txs.len() > params_h.max_ledger_txs_per_block
        || body.executed_tx_refs.len() > params_h.max_executed_txs_per_block
        || body.node_updates.len() > params_h.max_node_updates_per_block
        || body.dropped_nodes.len() > 2_048
    {
        return Err(BlockError::ProtocolRule("block body list exceeds quota"));
    }

    // Apply Phase 1 LIP state transitions (`2 -> 3 ACTIVE`) & B05 single net bond-cap down-migration
    if is_epoch_start {
        for (lip_id, _) in &activating_lips {
            state.put_typed(
                StateTreeId::Roster,
                key_lip(*lip_id),
                &LipStateLeaf {
                    status: LipStateLeaf::STATUS_ACTIVE,
                    activate_at_epoch: epoch_h,
                },
            );
        }
        let final_cap = params_h.earned_bond_floor_lemma;
        if final_cap < old_cap {
            let final_d = params_h.blocks_per_epoch;
            let final_w = params_h.effective_reward_bucket_blocks();
            let mature_blk = bucket_mature_block(h, final_d, final_w);
            let cur_roster = load_roster_map(&state);
            for (nid, leaf) in cur_roster {
                if phase0_capped_nodes.contains(&nid) {
                    continue;
                }
                let b = state.get_earned_bond(&nid);
                if b > final_cap {
                    let excess = b - final_cap;
                    state.set_earned_bond(&nid, final_cap);
                    state.add_unmatured_reward(mature_blk, &nid, &leaf.reward_wallet, excess);
                }
            }
        }
    }

    // L-3 fix: compute this block's single authoritative transfer fee AFTER Phase 1 LIP activation!
    let current_transfer_fee =
        calc_transfer_fee_lemma(params_h.transfer_base_fee_lemma, gas_prev.transfer_mult_bps);
    let ema_prev = gas_prev.ema_base_rate;

    // =========================================================================
    // PHASE 2: Double-Sign Slashes (`0x66`), Resolved Disputes (`0x56`), Filed Disputes (`0x02`)
    // =========================================================================
    let mut slashed_phase2: BTreeSet<NodeId> = BTreeSet::new();

    // 2a. `double_sign_slashes` (0x66)
    for report in &body.double_sign_slashes {
        validate_and_apply_double_sign(
            &mut state,
            history,
            report,
            &effective_pre_roster,
            &pre_unbonds,
            h,
            &params_h,
            &mut burned,
            &mut slashed_phase2,
        )?;
    }

    // 2b. `resolved_disputes` (0x56 ReviewCert)
    for cert in &body.resolved_disputes {
        validate_and_apply_review_cert(
            &mut state,
            history,
            cert,
            h,
            &params_h,
            &mut burned,
            &mut slashed_phase2,
        )?;
    }

    // 2c. `filed_disputes` (0x02 PROOF_CHALLENGE)
    let mut new_archivable_disputes: Vec<ArchivableItem> = Vec::new();
    for hdr in &body.filed_disputes {
        validate_and_apply_filed_dispute(
            &mut state,
            history,
            hdr,
            h,
            current_transfer_fee,
            ema_prev,
            orig_proposer_id,
            &proposer_wallet,
            &effective_pre_roster,
            &pre_unbonds,
            &params_h,
            &mut burned,
            &mut new_archivable_disputes,
        )?;
    }

    // =========================================================================
    // PHASE 3: Regular Direct Ledger Txs (`ledger_txs` front partition: 0x10/0x11/0x21/0xF0)
    // =========================================================================
    // Validate strict partition invariant: NO non-0x23 may appear after any 0x23!
    let mut seen_commit = false;
    let mut front_end_idx = body.ledger_txs.len();
    for (i, tx) in body.ledger_txs.iter().enumerate() {
        let is_commit = tx.payload_head.tag() == TAG_TX_GOAL_COMMIT;
        if is_commit {
            if !seen_commit {
                front_end_idx = i;
                seen_commit = true;
            }
        } else if seen_commit {
            return Err(BlockError::InvalidLedgerPartitionOrder);
        }
    }

    let mut phase3_joined_nodes: Vec<(NodeId, RosterNodeLeaf)> = Vec::new();
    let mut phase3_join_ids = BTreeSet::new();
    let mut airdrop_recipients_this_block: BTreeSet<WalletId> = BTreeSet::new();
    let mut u_tr_count: u64 = 0;
    let mut paid_ledger_cbor_bytes: u64 = 0;

    for tx in &body.ledger_txs[..front_end_idx] {
        let tag = tx.payload_head.tag();
        if tag == TAG_TX_DEVNET_AIRDROP {
            if network.is_production() {
                return Err(BlockError::ProductionDevnetAirdropForbidden);
            }
            let TxPayloadHead::DevnetAirdrop { recipient } = &tx.payload_head else {
                unreachable!();
            };
            if !airdrop_recipients_this_block.insert(*recipient) {
                return Err(BlockError::ProtocolRule(
                    "duplicate 0xF0 DevnetAirdrop for same recipient in block",
                ));
            }
            let sender_w = verify_and_consume_wallet_tx(
                &mut state,
                history,
                tx,
                h,
                params_h.tx_inclusion_window_blocks,
                &params_h,
            )?;
            state.put_wallet(&tx.sender, &sender_w);
            let mut rec_w = state.get_wallet(recipient);
            rec_w.balance = rec_w.balance.saturating_add(LEMMA_PER_QED);
            state.put_wallet(recipient, &rec_w);
            minted = minted.saturating_add(LEMMA_PER_QED);
            continue;
        }

        // Paid direct ledger tx (0x10 / 0x11 / 0x21)
        u_tr_count += 1;
        paid_ledger_cbor_bytes += tx.encode_canonical().len() as u64;

        let mut sender_w = verify_and_consume_wallet_tx(
            &mut state,
            history,
            tx,
            h,
            params_h.tx_inclusion_window_blocks,
            &params_h,
        )?;

        match &tx.payload_head {
            TxPayloadHead::QedTransfer {
                to_wallet,
                amount_lemma,
                max_fee_lemma,
                ..
            } => {
                if *to_wallet == tx.sender || *amount_lemma == 0 {
                    return Err(BlockError::ProtocolRule("invalid 0x10 transfer target or zero amount"));
                }
                if *max_fee_lemma < current_transfer_fee {
                    return Err(BlockError::ProtocolRule("0x10 max_fee_lemma < current_transfer_fee"));
                }
                let debit = current_transfer_fee
                    .checked_add(*amount_lemma)
                    .ok_or(BlockError::ProtocolRule("0x10 debit overflow"))?;
                if sender_w.balance < debit {
                    return Err(BlockError::ProtocolRule("insufficient balance for 0x10"));
                }
                sender_w.balance -= debit;
                state.put_wallet(&tx.sender, &sender_w);
                let mut dst = state.get_wallet(to_wallet);
                dst.balance = dst.balance.saturating_add(*amount_lemma);
                state.put_wallet(to_wallet, &dst);
            }
            TxPayloadHead::NodeBond {
                node_id,
                amount_lemma,
                max_fee_lemma,
                register_opt,
            } => {
                if *max_fee_lemma < current_transfer_fee {
                    return Err(BlockError::ProtocolRule("0x11 max_fee_lemma < current_transfer_fee"));
                }
                let debit = current_transfer_fee
                    .checked_add(*amount_lemma)
                    .ok_or(BlockError::ProtocolRule("0x11 debit overflow"))?;
                if sender_w.balance < debit {
                    return Err(BlockError::ProtocolRule("insufficient balance for 0x11"));
                }

                if let Some(spec) = register_opt {
                    if phase3_joined_nodes.len() >= params_h.max_joins_per_block {
                        return Err(BlockError::ProtocolRule("0x11 max_joins_per_block exceeded"));
                    }
                    if *amount_lemma != params_h.earned_bond_floor_lemma {
                        return Err(BlockError::ProtocolRule(
                            "0x11 register amount must equal earned_bond_floor_lemma",
                        ));
                    }
                    if spec.auth_pubkey.derive_node_id() != *node_id {
                        return Err(BlockError::ProtocolRule("0x11 auth_pubkey != node_id"));
                    }
                    if state
                        .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ROSTER_NODE, node_id))
                        .is_some()
                        || state
                            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_UNBOND, node_id))
                            .is_some()
                        || state
                            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, node_id))
                            .is_some()
                        || phase3_join_ids.contains(node_id)
                    {
                        return Err(BlockError::ProtocolRule(
                            "0x11 register node_id already active/unbonding/revoked",
                        ));
                    }
                    validate_kernel_stack(&spec.kernel_stack)?;
                    validate_node_capabilities(
                        &spec.supported_foundations_sorted,
                        &spec.supported_features_sorted,
                    )?;
                    validate_seed_pubkey(&spec.seed_pubkey, &params_h.enabled_seed_algs)
                        .map_err(|_| BlockError::ProtocolRule("0x11 invalid seed_pubkey"))?;
                    // Verify unique seed_pubkey across current 0x01 and phase3 joins
                    let existing_roster = load_roster_map(&state);
                    if existing_roster
                        .values()
                        .any(|r| r.seed_pubkey == spec.seed_pubkey)
                        || phase3_joined_nodes
                            .iter()
                            .any(|(_, r)| r.seed_pubkey == spec.seed_pubkey)
                    {
                        return Err(BlockError::ProtocolRule("0x11 duplicate seed_pubkey"));
                    }
                    // Verify LMR_NODE_REG_V1 & LMR_BLS_POP_V1
                    let reg_digest = sign_digest(
                        DOMAIN_NODE_REG_V1,
                        network,
                        &chain_ctx,
                        spec.node_reg_unsigned_body(&tx.sender, node_id),
                    );
                    verify_auth_sig(
                        &spec.auth_pubkey,
                        &reg_digest,
                        &spec.node_sig,
                        &params_h.enabled_sig_algs,
                    )
                        .map_err(|_| BlockError::InvalidSignature("0x11 LMR_NODE_REG_V1"))?;
                    let pop_digest = sign_digest(
                        DOMAIN_BLS_POP_V1,
                        network,
                        &chain_ctx,
                        spec.bls_pop_unsigned_body(node_id),
                    );
                    verify_seed_reveal(
                        &spec.seed_pubkey,
                        &pop_digest,
                        &spec.seed_pop_sig,
                        &params_h.enabled_seed_algs,
                    )
                        .map_err(|_| BlockError::InvalidSignature("0x11 LMR_BLS_POP_V1"))?;

                    phase3_join_ids.insert(*node_id);
                    phase3_joined_nodes.push((
                        *node_id,
                        RosterNodeLeaf {
                            auth_pubkey: spec.auth_pubkey.clone(),
                            seed_pubkey: spec.seed_pubkey.clone(),
                            reward_wallet: spec.reward_wallet,
                            is_archive: spec.is_archive,
                            joined_block: h,
                            lease_until_block: h + params_h.lease_expiry_blocks,
                            kernel_stack: spec.kernel_stack.clone(),
                            supported_foundations_sorted: spec.supported_foundations_sorted.clone(),
                            supported_features_sorted: spec.supported_features_sorted.clone(),
                            leave_deferred: false,
                        },
                    ));
                } else {
                    // Incremental bond top-up
                    if state
                        .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ROSTER_NODE, node_id))
                        .is_none()
                        || slashed_phase2.contains(node_id)
                    {
                        return Err(BlockError::ProtocolRule("0x11 top-up target not active"));
                    }
                    let cur = state.get_earned_bond(node_id);
                    let next_bond = cur
                        .checked_add(*amount_lemma)
                        .ok_or(BlockError::ProtocolRule("0x11 top-up overflow"))?;
                    if *amount_lemma == 0 || next_bond > params_h.earned_bond_floor_lemma {
                        return Err(BlockError::ProtocolRule("0x11 top-up out of range"));
                    }
                }

                sender_w.balance -= debit;
                state.put_wallet(&tx.sender, &sender_w);
                if *amount_lemma > 0 {
                    let cur = state.get_earned_bond(node_id);
                    let next_bond = cur
                        .checked_add(*amount_lemma)
                        .ok_or(BlockError::ProtocolRule("0x32 bond overflow"))?;
                    state.set_earned_bond(node_id, next_bond);
                }
            }
            TxPayloadHead::GoalSponsor {
                goal_id,
                amount_lemma,
                max_fee_lemma,
            } => {
                if *max_fee_lemma < current_transfer_fee {
                    return Err(BlockError::ProtocolRule("0x21 max_fee_lemma < current_transfer_fee"));
                }
                let min_s = calc_min_goal_escrow(ema_prev);
                if *amount_lemma < min_s {
                    return Err(BlockError::ProtocolRule("0x21 sponsor amount below minimum"));
                }
                let mut g = state
                    .get_typed::<GoalLeaf>(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
                    .ok_or(BlockError::ProtocolRule("0x21 target goal missing"))?;
                if !g.is_open() {
                    return Err(BlockError::ProtocolRule("0x21 target goal not open"));
                }
                let debit = current_transfer_fee
                    .checked_add(*amount_lemma)
                    .ok_or(BlockError::ProtocolRule("0x21 debit overflow"))?;
                if sender_w.balance < debit {
                    return Err(BlockError::ProtocolRule("insufficient balance for 0x21"));
                }
                sender_w.balance -= debit;
                state.put_wallet(&tx.sender, &sender_w);
                g.escrow_lemma = g.escrow_lemma.saturating_add(*amount_lemma);
                state.put_typed(StateTreeId::Goals, key_str(PREFIX_GOAL, goal_id), &g);
            }
            _ => {
                return Err(BlockError::ProtocolRule(
                    "unexpected tx action in ledger_txs front partition",
                ));
            }
        }

        // Direct ledger fee split (per-tx credit_node_reward!)
        route_direct_ledger_fee(
            &mut state,
            current_transfer_fee,
            orig_proposer_id,
            &proposer_wallet,
            h,
            &params_h,
            &mut burned,
        );
    }

    // =========================================================================
    // PHASE 4: Compile Txs (`executed_tx_refs`) + End-of-Phase-4 DA Confirmations
    // =========================================================================
    let mut phase4_checkers = BTreeSet::new();
    let mut new_archivable_pass: Vec<ArchivableItem> = Vec::new();
    let mut total_used_cu: u64 = 0;

    for (idx, (tx_cid, cert_hash)) in body.executed_tx_refs.iter().enumerate() {
        let rec = records
            .get(tx_cid)
            .ok_or(BlockError::ProtocolRule("missing TxExecutionRecord for executed_tx_ref"))?;
        let cu = execute_phase4_compile_tx(
            &mut state,
            history,
            rec,
            tx_cid,
            cert_hash,
            idx as u32,
            h,
            orig_proposer_id,
            &proposer_wallet,
            &params_h,
            &mut block_storage_fees_pool,
            &mut burned,
            &mut phase4_checkers,
            &mut new_archivable_pass,
        )?;
        total_used_cu = total_used_cu.saturating_add(cu);
    }

    // End of Phase 4: validate `da_confirmed_txs` against `active_archives[h-1] \ slashed_phase2`
    let gas_cur_for_da = state
        .get_typed::<GasSingletonLeaf>(StateTreeId::Gas, &key_gas_singleton())
        .unwrap();
    let valid_archives_count = gas_cur_for_da
        .active_archives_sorted
        .iter()
        .filter(|nid| !slashed_phase2.contains(*nid))
        .count();
    apply_phase4_da_confirmations(
        &mut state,
        &body.da_confirmed_txs,
        valid_archives_count,
        h,
        &params_h,
    )?;

    // =========================================================================
    // PHASE 5a (Forfeit, Bottom-Up Closure, Payouts, <=h Releases) & PHASE 5b (0x23)
    // =========================================================================
    execute_phase5a(&mut state, &effective_pre_roster, &pre_unbonds, h, &params_h)?;

    for (rel_idx, tx) in body.ledger_txs[front_end_idx..].iter().enumerate() {
        u_tr_count += 1;
        paid_ledger_cbor_bytes += tx.encode_canonical().len() as u64;
        execute_phase5b_goal_commit(
            &mut state,
            base_view,
            history,
            tx,
            (front_end_idx + rel_idx) as u32,
            h,
            current_transfer_fee,
            ema_prev,
            orig_proposer_id,
            &proposer_wallet,
            &params_h,
            &mut burned,
        )?;
    }

    // =========================================================================
    // PHASE 6: Archive Audit Slice (6a), Lease Renewal (6b), 4-Seat Guard (6c), Blind LIP (6d)
    // =========================================================================
    let gas_pre_p6 = state
        .get_typed::<GasSingletonLeaf>(StateTreeId::Gas, &key_gas_singleton())
        .unwrap();

    // 6a: Pre-block archive audit slice (`Roster[h-1] \ slashed_phase2`)
    let is_audit_block = h.is_multiple_of(params_h.archive_audit_interval_blocks);
    let (audit_slice, next_audit_cursor) = if is_audit_block {
        let (slice, next_cursor) = slice_archive_audit_roster(
            &effective_pre_roster,
            &slashed_phase2,
            gas_pre_p6.audit_cursor,
            params_h.max_archive_audits_per_block,
        );
        if slice.is_empty() {
            if !body.passed_archive_nodes.is_empty() {
                return Err(BlockError::ProtocolRule(
                    "passed_archive_nodes must be empty when pre_archives is empty",
                ));
            }
            (slice, next_cursor)
        } else {
            // Validate `passed_archive_nodes` strictly ascending subset of `audit_slice`
            for w in body.passed_archive_nodes.windows(2) {
                if w[0] >= w[1] {
                    return Err(BlockError::ProtocolRule(
                        "passed_archive_nodes not strictly ascending",
                    ));
                }
            }
            for nid in &body.passed_archive_nodes {
                if !slice.contains(nid) {
                    return Err(BlockError::ProtocolRule(
                        "passed_archive_nodes member outside audit_slice",
                    ));
                }
            }
            if history.archivable_list_len(h - 1) == 0 && body.passed_archive_nodes != slice {
                return Err(BlockError::ProtocolRule(
                    "empty ArchivableList[h-1] requires passed_archive_nodes == audit_slice",
                ));
            }
            (slice, next_cursor)
        }
    } else {
        if !body.passed_archive_nodes.is_empty() {
            return Err(BlockError::ProtocolRule(
                "passed_archive_nodes must be empty on non-audit block",
            ));
        }
        (Vec::new(), gas_pre_p6.audit_cursor)
    };

    // Validate `node_updates` & `dropped_nodes` strict ascending order, roster membership,
    // capabilities (MEDIUM-01), and drop reason semantics (CRITICAL-01)
    let mut cur_roster = load_roster_map(&state);
    for w in body.node_updates.windows(2) {
        if w[0].node_id >= w[1].node_id {
            return Err(BlockError::ProtocolRule("node_updates not strictly ascending"));
        }
    }
    for upd in &body.node_updates {
        if phase3_join_ids.contains(&upd.node_id) {
            return Err(BlockError::ProtocolRule(
                "node_updates must not contain same-block 0x11 joined node",
            ));
        }
        validate_node_capabilities(&upd.supported_foundations, &upd.supported_features)?;
        if !upd.is_archive && upd.seal_commitment_opt.is_some() {
            return Err(BlockError::ProtocolRule(
                "node_updates non-archive must have seal_commitment_opt == None",
            ));
        }
        if let Some(comm) = upd.seal_commitment_opt
            && (comm.sealed_sectors == 0 || comm.sealed_sectors > MAX_SEALED_SECTORS)
        {
            return Err(BlockError::ProtocolRule(
                "node_updates seal_commitment sealed_sectors out of bounds (1..=2^24)",
            ));
        }
    }
    for w in body.dropped_nodes.windows(2) {
        if w[0].0 >= w[1].0 {
            return Err(BlockError::ProtocolRule("dropped_nodes not strictly ascending"));
        }
    }
    let mut graceful_leave_ids: BTreeSet<NodeId> = BTreeSet::new();
    for &(nid, reason) in &body.dropped_nodes {
        if !matches!(reason, 1 | 2) {
            return Err(BlockError::ProtocolRule(
                "dropped_nodes reason must be 1 (GRACEFUL_LEAVE) or 2 (LEASE_EXPIRED)",
            ));
        }
        if phase3_join_ids.contains(&nid) {
            return Err(BlockError::ProtocolRule(
                "dropped_nodes must not contain same-block 0x11 joined node",
            ));
        }
        if !cur_roster.contains_key(&nid) {
            return Err(BlockError::ProtocolRule(
                "dropped_nodes member missing from active roster",
            ));
        }
        if reason == 1 {
            graceful_leave_ids.insert(nid);
        }
    }
    let dropped_id_set: BTreeSet<NodeId> = body.dropped_nodes.iter().map(|(id, _)| *id).collect();
    let updates_by_id: BTreeMap<NodeId, &NodeHeartbeatUpdate> = body
        .node_updates
        .iter()
        .map(|u| (u.node_id, u))
        .collect();

    // 6b: Deterministic lease renewal & attribute updates (`NODE_LEAVE (reason == 1) > NODE_HEARTBEAT`)
    // Only `GRACEFUL_LEAVE` (`reason == 1`) suppresses renewals; `LEASE_EXPIRED` (`reason == 2`)
    // is strictly verified AFTER Phase 6b renewals!
    let mut renew_set = BTreeSet::new();
    renew_set.insert(*orig_proposer_id);
    renew_set.extend(phase4_checkers.iter().copied());
    renew_set.extend(body.passed_archive_nodes.iter().copied());
    renew_set.extend(updates_by_id.keys().copied());

    for (nid, leaf) in cur_roster.iter_mut() {
        let mut changed = false;
        if renew_set.contains(nid) && !graceful_leave_ids.contains(nid) {
            leaf.lease_until_block = h + params_h.lease_expiry_blocks;
            changed = true;
        }
        if let Some(upd) = updates_by_id.get(nid)
            && !graceful_leave_ids.contains(nid)
        {
            leaf.is_archive = upd.is_archive;
            leaf.supported_foundations_sorted = upd.supported_foundations.clone();
            leaf.supported_features_sorted = upd.supported_features.clone();
            // Heartbeat clears `leave_deferred` when not leaving!
            leaf.leave_deferred = false;
            changed = true;
            // `rc17`: write or clear `0x07 || node_id` ArchiveSealLeaf
            if upd.is_archive {
                if let Some(comm) = upd.seal_commitment_opt {
                    state.put_typed(
                        StateTreeId::Roster,
                        key_hash32(PREFIX_ARCHIVE_SEAL, nid),
                        &ArchiveSealLeaf {
                            sealed_sectors: comm.sealed_sectors,
                            replica_super_root: comm.replica_super_root,
                        },
                    );
                }
            } else {
                state.delete(StateTreeId::Roster, key_hash32(PREFIX_ARCHIVE_SEAL, nid));
            }
        }
        if changed {
            state.put_typed(StateTreeId::Roster, key_hash32(PREFIX_ROSTER_NODE, nid), leaf);
        }
    }

    // CRITICAL-01: Validate every `LEASE_EXPIRED` (`reason == 2`) drop AFTER Phase 6b renewals!
    for &(nid, reason) in &body.dropped_nodes {
        if reason == 2 {
            if updates_by_id.contains_key(&nid) {
                return Err(BlockError::ProtocolRule(
                    "LEASE_EXPIRED node also present in node_updates",
                ));
            }
            let leaf = cur_roster.get(&nid).ok_or(BlockError::ProtocolRule(
                "dropped_nodes member missing from active roster",
            ))?;
            if leaf.lease_until_block >= h {
                return Err(BlockError::ProtocolRule(
                    "LEASE_EXPIRED node lease has not expired after Phase 6b renewals",
                ));
            }
        }
    }

    // 6c: Scheme A2 4-seat safety guard + Phase 3 node admission
    let mut cand_drops_set: BTreeSet<NodeId> = dropped_id_set.clone();
    for (&nid, leaf) in &cur_roster {
        if leaf.lease_until_block < h || leaf.leave_deferred {
            cand_drops_set.insert(nid);
        }
    }
    let active_ids: Vec<NodeId> = cur_roster.keys().copied().collect();
    let cand_drops: Vec<NodeId> = cand_drops_set.into_iter().collect();
    let join_ids_vec: Vec<NodeId> = phase3_joined_nodes.iter().map(|(id, _)| *id).collect();
    let min_seats = if network.is_production() || !params_h.allow_single_node_bootstrap {
        4
    } else {
        1
    };

    let (final_active_ids, deferred_ids) =
        reconcile_phase6_bond(&active_ids, &cand_drops, &join_ids_vec, min_seats);
    let final_active_set: BTreeSet<NodeId> = final_active_ids.iter().copied().collect();
    let deferred_set: BTreeSet<NodeId> = deferred_ids.iter().copied().collect();

    for (nid, mut leaf) in cur_roster {
        if !final_active_set.contains(&nid) {
            // Officially leave 0x01: move 0x32 -> 0x02 (retaining 0x33 as-is!) and delete 0x07 seal leaf
            state.delete(StateTreeId::Roster, key_hash32(PREFIX_ROSTER_NODE, &nid));
            state.delete(StateTreeId::Roster, key_hash32(PREFIX_ARCHIVE_SEAL, &nid));
            let bond = state.get_earned_bond(&nid);
            if bond > 0 {
                state.set_earned_bond(&nid, 0);
                state.put_typed(
                    StateTreeId::Roster,
                    key_hash32(PREFIX_UNBOND, &nid),
                    &UnbondLeaf {
                        reward_wallet: leaf.reward_wallet,
                        bond_lemma: bond,
                        unlock_block: h.saturating_add(params_h.blocks_per_epoch),
                        auth_pubkey: leaf.auth_pubkey.clone(),
                    },
                );
            }
        } else if deferred_set.contains(&nid) && !leaf.leave_deferred {
            leaf.leave_deferred = true;
            state.put_typed(
                StateTreeId::Roster,
                key_hash32(PREFIX_ROSTER_NODE, &nid),
                &leaf,
            );
        }
    }
    for (nid, leaf) in phase3_joined_nodes {
        state.put_typed(
            StateTreeId::Roster,
            key_hash32(PREFIX_ROSTER_NODE, &nid),
            &leaf,
        );
    }

    let roster_after_phase6 = load_roster_map(&state);

    // 6d: Blind Epoch-end `0x04` LIP tally (`(h + 1) % blocks_per_epoch == 0`)
    let is_epoch_end = (h + 1).is_multiple_of(params_h.blocks_per_epoch);
    if is_epoch_end {
        let mut existing_0x04 = BTreeMap::new();
        for (k, raw) in state.scan_prefix(StateTreeId::Roster, &[PREFIX_LIP_STATE]) {
            if k.len() == 5
                && let Ok(v) = decode_strict_cbor(&raw)
                && let Ok(lip) = LipStateLeaf::from_cbor(&v)
            {
                let id = u32::from_be_bytes(k[1..5].try_into().unwrap());
                existing_0x04.insert(id, (lip.status, lip.activate_at_epoch));
            }
        }
        let warmed_signals: Vec<Vec<u32>> = roster_after_phase6
            .values()
            .filter(|v| {
                !v.leave_deferred && (h + 1).saturating_sub(v.joined_block) >= params_h.blocks_per_epoch
            })
            .map(|v| v.supported_features_sorted.clone())
            .collect();
        let newly_locked = blind_tally_epoch_end(
            &warmed_signals,
            &existing_0x04,
            h / params_h.blocks_per_epoch,
            params_h.feature_lockin_threshold_bps,
            params_h.feature_grace_epochs,
        );
        for (lip_id, (status, activate_at_epoch)) in newly_locked {
            state.put_typed(
                StateTreeId::Roster,
                key_lip(lip_id),
                &LipStateLeaf {
                    status,
                    activate_at_epoch,
                },
            );
        }
    }

    // =========================================================================
    // PHASE 6.5: Monotonic `panel_epoch` Review Panel Seating & Timeout Re-draw
    // =========================================================================
    advance_review_panels_phase65(&mut state, history, &roster_after_phase6, h, &params_h);

    // =========================================================================
    // PHASE 7: Archive Reward Pool (filter leave_deferred!), Storage Fees, Dual-Channel Pricing
    // =========================================================================
    let mut final_archives_set: BTreeSet<NodeId> = gas_pre_p6
        .active_archives_sorted
        .iter()
        .copied()
        .filter(|nid| {
            roster_after_phase6
                .get(nid)
                .is_some_and(|v| v.is_archive)
        })
        .collect();
    if is_audit_block {
        let passed_set: BTreeSet<NodeId> = body.passed_archive_nodes.iter().copied().collect();
        for nid in &audit_slice {
            if passed_set.contains(nid)
                && roster_after_phase6
                    .get(nid)
                    .is_some_and(|v| v.is_archive)
            {
                final_archives_set.insert(*nid);
            } else {
                final_archives_set.remove(nid);
            }
        }
    }
    // Filter out `leave_deferred == true` BEFORE checking emptiness (`C12`)!
    let final_active_archives: Vec<NodeId> = final_archives_set
        .into_iter()
        .filter(|nid| {
            roster_after_phase6
                .get(nid)
                .is_some_and(|v| !v.leave_deferred)
        })
        .collect();

    if final_active_archives.is_empty() {
        burned = burned.saturating_add(block_storage_fees_pool);
        block_storage_fees_pool = 0;
    } else {
        let burn_storage = block_storage_fees_pool.div_ceil(2);
        let arch_storage = block_storage_fees_pool - burn_storage;
        burned = burned.saturating_add(burn_storage);
        block_storage_fees_pool = 0;

        let da_mint = params_h.archive_da_stipend_lemma;
        minted = minted.saturating_add(da_mint);

        let recipients = select_archive_reward_recipients(
            &final_active_archives,
            &next_block_seed,
            h,
            params_h.archive_da_reward_sample_k,
        )
        .map_err(|_| BlockError::ProtocolRule("invalid archive_da_reward_sample_k"))?;
        let shares = distribute_divmod(da_mint + arch_storage, recipients.len());
        for (nid, share) in recipients.iter().zip(shares) {
            if let Some(leaf) = roster_after_phase6.get(nid) {
                credit_node_reward(
                    &mut state,
                    nid,
                    &leaf.reward_wallet,
                    share,
                    h,
                    &params_h,
                    &mut burned,
                );
            }
        }
    }
    debug_assert_eq!(block_storage_fees_pool, 0);

    // Channel A EIP-1559 compute base rate
    let cap_cu = calc_channel_a_capacity(
        roster_after_phase6.len(),
        params_h.nominal_lanes_per_node,
        params_h.committee_size_m,
    );
    let next_base_rate = calc_next_base_rate(gas_prev.base_rate, cap_cu, total_used_cu);

    // 1-Epoch EMA upward ratchet
    let sum_new = (gas_prev.epoch_rate_sum as u128) + (gas_prev.base_rate as u128);
    let cnt_new = (gas_prev.epoch_rate_blocks as u64) + 1;
    let (next_ema_base_rate, next_epoch_sum, next_epoch_blocks) = if is_epoch_end {
        let ema = calc_ema_epoch_end(gas_prev.ema_base_rate, sum_new, cnt_new)
            .map_err(|_| BlockError::ProtocolRule("ema zero block count"))?;
        (ema, 0u64, 0u32)
    } else {
        let sum_u64 = u64::try_from(sum_new)
            .map_err(|_| BlockError::ProtocolRule("epoch_rate_sum overflow"))?;
        let cnt_u32 = u32::try_from(cnt_new)
            .map_err(|_| BlockError::ProtocolRule("epoch_rate_blocks overflow"))?;
        (gas_prev.ema_base_rate, sum_u64, cnt_u32)
    };

    // Channel B Option A byte-aware transfer fee multiplier
    let next_mult_bps = calc_next_transfer_mult_bps(
        gas_prev.transfer_mult_bps,
        u_tr_count,
        params_h.transfer_target_per_block as u64,
        paid_ledger_cbor_bytes,
    );
    let next_transfer_fee_lemma =
        calc_transfer_fee_lemma(params_h.transfer_base_fee_lemma, next_mult_bps);

    // =========================================================================
    // PHASE 8: Supply Accounting, Exact 1-Lemma Conservation Assertion & 4 JMT Roots
    // =========================================================================
    let total_minted_new = gas_prev.total_minted.saturating_add(minted);
    let total_burned_new = gas_prev.total_burned.saturating_add(burned);
    let net_supply: i128 = (minted as i128) - (burned as i128);
    let new_total_supply_i128 = (gas_prev.total_supply as i128) + net_supply;
    if new_total_supply_i128 < 0 || new_total_supply_i128 > (u64::MAX as i128) {
        return Err(BlockError::ConservationViolation {
            delta_assets: 0,
            net_supply,
        });
    }
    let new_total_supply = new_total_supply_i128 as Lemma;

    let gas_next = GasSingletonLeaf {
        base_rate: next_base_rate,
        ema_base_rate: next_ema_base_rate,
        epoch_rate_sum: next_epoch_sum,
        epoch_rate_blocks: next_epoch_blocks,
        transfer_mult_bps: next_mult_bps,
        total_supply: new_total_supply,
        total_minted: total_minted_new,
        total_burned: total_burned_new,
        audit_cursor: next_audit_cursor,
        active_archives_sorted: final_active_archives,
    };
    state.put_typed(StateTreeId::Gas, key_gas_singleton(), &gas_next);

    // Global 1-lemma conservation check: `Δ(total_assets) == minted[h] - burned[h]`
    let post_assets = compute_total_assets(&state);
    let delta_assets = (post_assets as i128) - (pre_assets as i128);
    if delta_assets != net_supply || post_assets != (new_total_supply as u128) {
        return Err(BlockError::ConservationViolation {
            delta_assets,
            net_supply,
        });
    }

    let delta = state.finalize_delta();
    let mut new_archivable_items = new_archivable_pass;
    new_archivable_items.extend(new_archivable_disputes);

    Ok(BlockApplyResult {
        delta,
        new_archivable_items,
        minted_lemma: minted,
        burned_lemma: burned,
        effective_params: params_h,
        audit_slice,
        next_block_seed,
        next_base_rate,
        next_ema_base_rate,
        next_transfer_fee_lemma,
    })
}

/// Strictly validate and apply `(BlockHeader, BlockBody, records)` onto `base_view` (`SPEC-01 §6.1`).
pub fn apply_block(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    lips: &LipRegistry,
    header: &BlockHeader,
    body: &BlockBody,
    records: &BTreeMap<Hash32, TxExecutionRecord>,
) -> Result<BlockApplyResult, BlockError> {
    let prev_meta = history
        .block_meta(header.block_height.saturating_sub(1))
        .ok_or(BlockError::PrevBlockHashMismatch)?;
    if header.genesis_hash != history.genesis_hash() {
        return Err(BlockError::ProtocolRule("BlockHeader genesis_hash mismatch"));
    }
    if header.prev_block_hash != prev_meta.header_hash {
        return Err(BlockError::PrevBlockHashMismatch);
    }
    if body.body_hash() != header.body_hash {
        return Err(BlockError::BodyHashMismatch);
    }

    let res = execute_phases_0_through_8(
        base_view,
        history,
        lips,
        header.block_height,
        &header.orig_proposer_id,
        header.orig_round,
        header.timestamp_utc,
        &header.proposer_bls_reveal,
        body,
        records,
    )?;

    // Header size guard against effective params_h
    let header_len = header.encode_canonical().len();
    if header_len > res.effective_params.max_block_header_bytes {
        return Err(BlockError::HeaderExceedsLimit {
            actual: header_len,
            max: res.effective_params.max_block_header_bytes,
        });
    }

    // Verify derived header caches & all 4 JMT roots
    if header.next_block_seed != res.next_block_seed {
        return Err(BlockError::HeaderCacheMismatch("next_block_seed"));
    }
    if header.next_base_rate != res.next_base_rate {
        return Err(BlockError::HeaderCacheMismatch("next_base_rate"));
    }
    if header.next_ema_base_rate != res.next_ema_base_rate {
        return Err(BlockError::HeaderCacheMismatch("next_ema_base_rate"));
    }
    if header.next_transfer_fee_lemma != res.next_transfer_fee_lemma {
        return Err(BlockError::HeaderCacheMismatch("next_transfer_fee_lemma"));
    }
    if header.roster_merkle_root != res.delta.new_roots[StateTreeId::Roster as usize] {
        return Err(BlockError::StateRootMismatch {
            tree: StateTreeId::Roster,
        });
    }
    if header.stubs_merkle_root != res.delta.new_roots[StateTreeId::Stubs as usize] {
        return Err(BlockError::StateRootMismatch {
            tree: StateTreeId::Stubs,
        });
    }
    if header.goals_state_merkle_root != res.delta.new_roots[StateTreeId::Goals as usize] {
        return Err(BlockError::StateRootMismatch {
            tree: StateTreeId::Goals,
        });
    }
    if header.gas_state_merkle_root != res.delta.new_roots[StateTreeId::Gas as usize] {
        return Err(BlockError::StateRootMismatch {
            tree: StateTreeId::Gas,
        });
    }

    Ok(res)
}

/// Pure deterministic proposer candidate block builder: executes Phases 0–8 over `body`
/// (with optional T-1 pre-filtering of stale compile txs invalidated by Phase 2 rulings)
/// and produces an exact, valid `(BlockHeader, BlockBody, BlockApplyResult)`.
#[allow(clippy::too_many_arguments)]
pub fn build_candidate_block(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    lips: &LipRegistry,
    block_height: u64,
    orig_proposer_id: NodeId,
    orig_round: u32,
    timestamp_utc: UnixSec,
    proposer_bls_reveal: SeedReveal,
    mut body: BlockBody,
    records: &BTreeMap<Hash32, TxExecutionRecord>,
    filter_invalid_compile_txs: bool,
) -> Result<(BlockHeader, BlockBody, BlockApplyResult), BlockError> {
    let has_back_commits = body
        .ledger_txs
        .iter()
        .any(|tx| tx.payload_head.tag() == TAG_TX_GOAL_COMMIT);
    if filter_invalid_compile_txs && (!body.executed_tx_refs.is_empty() || has_back_commits) {
        // Isolate Phase 0..3 (front non-0x23 ledger_txs only), dry-run Phase 4 compile txs sequentially,
        // filter da_confirmed_txs against pre-existing 0x11 leaves + accepted PASS compile txs, and
        // finally dry-run Phase 5b `0x23 GOAL_COMMIT`s sequentially so Phase 4 goal-closing proofs
        // take precedence over incompatible same-block `0x23`s (R2B-02 / SPEC-01 §1.8)!
        let all_ledger_txs = core::mem::take(&mut body.ledger_txs);
        let (back_commit_txs, front_ledger_txs): (Vec<TxHeader>, Vec<TxHeader>) = all_ledger_txs
            .into_iter()
            .partition(|tx| tx.payload_head.tag() == TAG_TX_GOAL_COMMIT);

        let mut accepted_refs = Vec::new();
        let mut candidate_body = body.clone();
        candidate_body.ledger_txs = front_ledger_txs;
        candidate_body.executed_tx_refs.clear();
        candidate_body.da_confirmed_txs.clear();

        for (tx_cid, cert_hash) in &body.executed_tx_refs {
            let mut trial = candidate_body.clone();
            trial.executed_tx_refs.push((*tx_cid, *cert_hash));
            if execute_phases_0_through_8(
                base_view,
                history,
                lips,
                block_height,
                &orig_proposer_id,
                orig_round,
                timestamp_utc,
                &proposer_bls_reveal,
                &trial,
                records,
            )
            .is_ok()
            {
                candidate_body.executed_tx_refs.push((*tx_cid, *cert_hash));
                accepted_refs.push((*tx_cid, *cert_hash));
            }
        }

        // Filter `da_confirmed_txs` to only CIDs that already have a `0x11` leaf in `base_view`
        // OR are accepted PASS outcomes (`verdict_kind == VERDICT_PASS`) in `executed_tx_refs`.
        let accepted_pass_set: BTreeSet<Hash32> = accepted_refs
            .iter()
            .filter(|(c, _)| {
                records.get(c).is_some_and(|rec| {
                    rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS
                })
            })
            .map(|(c, _)| *c)
            .collect();
        let mut filtered_da = body.da_confirmed_txs;
        filtered_da.retain(|cid| {
            accepted_pass_set.contains(cid)
                || base_view
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, cid))
                    .is_some()
        });
        filtered_da.sort();
        filtered_da.dedup();
        candidate_body.da_confirmed_txs = filtered_da;

        // Sequentially dry-run Phase 5b `0x23 GOAL_COMMIT`s after Phase 4/5a so any commit
        // invalidated by same-block goal closures is cleanly evicted with zero fee/seq consumption.
        for commit_tx in back_commit_txs {
            let mut trial = candidate_body.clone();
            trial.ledger_txs.push(commit_tx.clone());
            if execute_phases_0_through_8(
                base_view,
                history,
                lips,
                block_height,
                &orig_proposer_id,
                orig_round,
                timestamp_utc,
                &proposer_bls_reveal,
                &trial,
                records,
            )
            .is_ok()
            {
                candidate_body.ledger_txs.push(commit_tx);
            }
        }

        body = candidate_body;
    }

    let prev_meta = history
        .block_meta(block_height.saturating_sub(1))
        .ok_or(BlockError::PrevBlockHashMismatch)?;
    let res = execute_phases_0_through_8(
        base_view,
        history,
        lips,
        block_height,
        &orig_proposer_id,
        orig_round,
        timestamp_utc,
        &proposer_bls_reveal,
        &body,
        records,
    )?;

    let header = BlockHeader {
        genesis_hash: history.genesis_hash(),
        block_height,
        prev_block_hash: prev_meta.header_hash,
        orig_proposer_id,
        orig_round,
        timestamp_utc,
        body_hash: body.body_hash(),
        proposer_bls_reveal,
        roster_merkle_root: res.delta.new_roots[StateTreeId::Roster as usize],
        stubs_merkle_root: res.delta.new_roots[StateTreeId::Stubs as usize],
        goals_state_merkle_root: res.delta.new_roots[StateTreeId::Goals as usize],
        gas_state_merkle_root: res.delta.new_roots[StateTreeId::Gas as usize],
        next_block_seed: res.next_block_seed,
        next_base_rate: res.next_base_rate,
        next_ema_base_rate: res.next_ema_base_rate,
        next_transfer_fee_lemma: res.next_transfer_fee_lemma,
    };

    Ok((header, body, res))
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;
    use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519, sha256};

    use crate::merkle::merkle_root;
    use crate::params::{EXPORT_PROFILE_PROP_ONLY, GenesisConfig, GenesisSeed};
    use crate::settlement::{calc_close_route_event_id, calc_plan_id, calc_route_id};
    use crate::state_leaves::{
        CaseLeaf, CommitLeaf, DirectCloseRef, MemStateStore, PREFIX_CASE, PREFIX_COMMIT,
        PREFIX_PAYOUT_PLAN, PREFIX_REJECT, PREFIX_ROUTE, PREFIX_WALLET, PayoutPlanLeaf,
        RejectLeaf, RouteLeaf, StubLeaf,
    };
    use crate::types::{
        ArchiveAuditProof, ArchiveSealCommitment, CommitteeAttestation, CommitteeOutcomeCert,
        ContentBlobRef, DaReceipt, DoubleSignReport, ExportedDecl, GoalCloseSpec, ProposeEvidence,
        ReviewCert, ReviewRuling, SubgoalHeadSpec, TAG_TX_GOAL_DECOMPOSE,
        TAG_TX_PROOF_SUBMIT, Vote, calc_case_id, calc_exported_decls_hash, calc_goal_commit_hash,
    };

    struct TestHistory {
        net: Network,
        gh: Hash32,
        chain_hashes: BTreeMap<u64, Hash32>,
        metas: BTreeMap<u64, HistoricalBlockMeta>,
        rosters: BTreeMap<u64, BTreeMap<NodeId, RosterNodeLeaf>>,
        recoveries: BTreeMap<u64, RecoveryTuple>,
        params: ProtocolParams,
        foundations: Vec<String>,
    }

    impl BlockHistoryView for TestHistory {
        fn network(&self) -> Network {
            self.net
        }
        fn genesis_hash(&self) -> Hash32 {
            self.gh
        }
        fn active_chain_hash(&self, height: u64) -> Hash32 {
            self.chain_hashes.get(&height).copied().unwrap_or(self.gh)
        }
        fn block_meta(&self, height: u64) -> Option<HistoricalBlockMeta> {
            self.metas.get(&height).cloned()
        }
        fn roster_at(&self, height: u64) -> Option<BTreeMap<NodeId, RosterNodeLeaf>> {
            self.rosters.get(&height).cloned()
        }
        fn archivable_list_len(&self, _height: u64) -> u64 {
            0
        }
        fn recovery_for_block(&self, height: u64) -> Option<&RecoveryTuple> {
            self.recoveries.get(&height)
        }
        fn params_at(&self, _height: u64) -> ProtocolParams {
            self.params.clone()
        }
        fn active_foundations_at(&self, _height: u64) -> Vec<String> {
            self.foundations.clone()
        }
    }

    struct NodeCreds {
        kp: AuthKeypair,
        bls: BlsSecretKey,
        nid: NodeId,
        wallet: WalletId,
    }

    fn setup_cluster(
        n: usize,
        net: Network,
    ) -> (Vec<NodeCreds>, MemStateStore, TestHistory, ProtocolParams) {
        let mut params = if net == Network::Devnet {
            ProtocolParams::devnet_v1()
        } else {
            ProtocolParams::mainnet_v1()
        };
        if n < 4 && net == Network::Devnet {
            params.allow_single_node_bootstrap = true;
        }
        let mut creds = Vec::new();
        let mut seeds = Vec::new();
        for i in 0..n {
            let mut s1 = [0u8; 32];
            s1[0] = (i + 1) as u8;
            s1[1] = 0xA5;
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &s1).unwrap();
            let mut s2 = [0u8; 32];
            s2[0] = (i + 1) as u8;
            s2[1] = 0x5A;
            let bls = BlsSecretKey::keygen_ietf(&s2, b"").unwrap();
            let nid = kp.public_key().derive_node_id();
            let wallet = sha256(&[0xEE, i as u8]);
            seeds.push(GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: wallet,
                is_archive: true,
            });
            creds.push(NodeCreds {
                kp,
                bls,
                nid,
                wallet,
            });
        }
        seeds.sort_by_key(GenesisSeed::node_id);
        creds.sort_by_key(|c| c.nid);

        let genesis = GenesisConfig {
            version: 1,
            network: net,
            genesis_seed: [0x11; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x22; 32],
            genesis_seeds: seeds,
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: None,
        };
        let (store, roots0) = MemStateStore::from_genesis(&genesis, &[], &params).unwrap();
        let gh = genesis.genesis_hash();
        let r0 = load_roster_map(&store);
        let mut metas = BTreeMap::new();
        metas.insert(
            0,
            HistoricalBlockMeta {
                header_hash: roots0.genesis_state_hash,
                timestamp_utc: 0,
                next_block_seed: [0x11; 32],
                next_base_rate: 1_000_000,
                next_ema_base_rate: 1_000_000,
                next_transfer_fee_lemma: 2_000_000,
            },
        );
        let mut rosters = BTreeMap::new();
        rosters.insert(0, r0);
        let hist = TestHistory {
            net,
            gh,
            chain_hashes: BTreeMap::new(),
            metas,
            rosters,
            recoveries: BTreeMap::new(),
            params: params.clone(),
            foundations: vec!["mathlib-v4.36.0".into()],
        };
        (creds, store, hist, params)
    }

    fn fund_wallet(store: &mut MemStateStore, kp: &AuthKeypair, balance: Lemma) -> WalletId {
        let pk = kp.public_key();
        let wid = pk.derive_wallet_id();
        let mut gas = GasSingletonLeaf::decode_canonical(
            &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
        )
        .unwrap();
        gas.total_supply += balance;
        store.put(StateTreeId::Gas, key_gas_singleton(), gas.encode_canonical());
        store.put(
            StateTreeId::Gas,
            key_hash32(crate::state_leaves::PREFIX_WALLET, &wid),
            WalletLeaf {
                balance,
                base_seq: 0,
                bitmap: 0,
                auth_pubkey_opt: Some(pk),
            }
            .encode_canonical(),
        );
        wid
    }

    fn sign_tx(
        kp: &AuthKeypair,
        net: Network,
        ctx: Hash32,
        seq: u64,
        block_ref: u64,
        payload_head: TxPayloadHead,
    ) -> TxHeader {
        let mut hdr = TxHeader {
            version: 1,
            network: net,
            chain_context_hash: ctx,
            sender: kp.wallet_id(),
            sender_pubkey_opt: None,
            seq_num: seq,
            block_ref,
            payload_head,
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let cid = hdr.tx_cid();
        hdr.sig = kp.sign_deterministic(&cid).unwrap();
        hdr
    }

    fn proposer_for_h1<'a>(
        creds: &'a [NodeCreds],
        hist: &TestHistory,
        params: &ProtocolParams,
    ) -> &'a NodeCreds {
        let w = select_witnesses(&hist.rosters[&0], &[0x11; 32], 1, params);
        creds.iter().find(|c| c.nid == w[0]).unwrap()
    }

    fn make_compile_record(
        hdr: TxHeader,
        outcome: CommitteeOutcome,
        hb_raw: u64,
        creds: &[NodeCreds],
        hist: &TestHistory,
        params: &ProtocolParams,
    ) -> (Hash32, Hash32, TxExecutionRecord) {
        let tx_cid = hdr.tx_cid();
        let foundation = hdr.payload_head.foundation_opt().unwrap();
        let (pool, req) = select_committee(
            &hist.rosters[&hdr.block_ref],
            &hist.metas[&hdr.block_ref].next_block_seed,
            hdr.block_ref,
            &hdr.sender,
            hdr.seq_num,
            foundation,
            0,
            hist.net,
            params,
        )
        .unwrap();
        let mut chosen: Vec<NodeId> = pool.into_iter().take(req).collect();
        chosen.sort();
        let oh = outcome.outcome_hash();
        let ctx = hist.active_chain_hash(hdr.block_ref);
        let mut atts = Vec::new();
        for nid in chosen {
            let c = creds.iter().find(|x| x.nid == nid).unwrap();
            let mut att = CommitteeAttestation {
                checker_node_id: nid,
                nonce: sha256(&nid),
                heartbeats_raw: hb_raw,
                sig: c.kp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let dig = att.reveal_digest(hist.net, &ctx, &tx_cid, 0, &oh);
            att.sig = c.kp.sign_deterministic(&dig).unwrap();
            atts.push(att);
        }
        let cert = CommitteeOutcomeCert {
            attempt: 0,
            outcome,
            attestations: atts,
        };
        let cert_hash = cert.cert_hash();
        let rec = TxExecutionRecord {
            tx_header: hdr,
            outcome_cert: cert,
            stub_lean_zstd: None,
            goal_statements_zstd: vec![],
        };
        (tx_cid, cert_hash, rec)
    }

    #[test]
    fn critical_01_dropped_nodes_validates_reason_and_lease_expiry_after_phase6b() {
        let (creds, mut store, hist, params) = setup_cluster(5, Network::Devnet);
        let prop = proposer_for_h1(&creds, &hist, &params);
        let victim = creds.iter().find(|c| c.nid != prop.nid).unwrap();
        let reveal = prop
            .bls
            .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));

        // 1. Bogus reason = 99 MUST be rejected!
        let mut body_bad_reason = BlockBody::default();
        body_bad_reason.dropped_nodes.push((victim.nid, 99));
        assert!(
            build_candidate_block(
                &store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                1_700_000_060,
                reveal.clone(),
                body_bad_reason.clone(),
                &BTreeMap::new(),
                false,
            )
            .is_err()
        );

        // Mirror in verify_propose_evidence also rejects reason = 99!
        let (ok_hdr, _, _) = build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal.clone(),
            BlockBody::default(),
            &BTreeMap::new(),
            false,
        )
        .unwrap();
        assert!(
            verify_propose_evidence(
                &store,
                &hist,
                &ok_hdr,
                &body_bad_reason,
                &ProposeEvidence::default(),
                |_| None,
            )
            .is_err()
        );

        // 2. reason = 2 (LEASE_EXPIRED) on non-expired victim (lease_until_block = 30 >= 1) MUST be rejected!
        let mut body_fake_exp = BlockBody::default();
        body_fake_exp.dropped_nodes.push((victim.nid, 2));
        assert!(
            build_candidate_block(
                &store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                1_700_000_060,
                reveal.clone(),
                body_fake_exp.clone(),
                &BTreeMap::new(),
                false,
            )
            .is_err()
        );

        // 3. Expire victim's lease to 0 (< h=1): if victim sends a heartbeat in node_updates,
        //    Phase 6b renews lease BEFORE checking LEASE_EXPIRED -> reason=2 MUST be rejected!
        let mut v_leaf = RosterNodeLeaf::decode_canonical(
            &store
                .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ROSTER_NODE, &victim.nid))
                .unwrap(),
        )
        .unwrap();
        v_leaf.lease_until_block = 0;
        store.put(
            StateTreeId::Roster,
            key_hash32(PREFIX_ROSTER_NODE, &victim.nid),
            v_leaf.encode_canonical(),
        );
        let mut body_renewed_exp = body_fake_exp.clone();
        body_renewed_exp.node_updates.push(NodeHeartbeatUpdate {
            node_id: victim.nid,
            is_archive: true,
            supported_foundations: vec!["mathlib-v4.36.0".into()],
            supported_features: vec![],
            seal_commitment_opt: None,
        });
        assert!(
            build_candidate_block(
                &store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                1_700_000_060,
                reveal.clone(),
                body_renewed_exp,
                &BTreeMap::new(),
                false,
            )
            .is_err()
        );

        // 4. Without renewal, expired victim with reason=2 IS cleanly accepted!
        assert!(
            build_candidate_block(
                &store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                1_700_000_060,
                reveal,
                body_fake_exp,
                &BTreeMap::new(),
                false,
            )
            .is_ok()
        );
    }

    #[test]
    fn critical_02_03_and_high_08_proof_challenge_foundation_manifest_and_orig_revoked() {
        let (creds, mut store, hist, params) = setup_cluster(5, Network::Devnet);
        let prop = proposer_for_h1(&creds, &hist, &params);
        let challenger = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x77; 32]).unwrap();
        fund_wallet(&mut store, &challenger, 50 * LEMMA_PER_QED);

        let target_cid = sha256(b"stub-target");
        let stub = StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_CONFIRMED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(b"stub")),
            exported_decls_hash: sha256(b"d"),
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt: None,
            orig_revoked: false,
            sender: [0x12; 32],
            cu_declared: 1,
            signers_sorted: vec![creds[0].nid],
        };
        store.put(
            StateTreeId::Stubs,
            key_hash32(PREFIX_STUB, &target_cid),
            stub.encode_canonical(),
        );

        let reveal = prop
            .bls
            .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));
        let try_dispute = |store: &MemStateStore, kind: u8, found: &str, manifest: Vec<ContentBlobRef>| {
            let tx = sign_tx(
                &challenger,
                Network::Devnet,
                hist.gh,
                1,
                0,
                TxPayloadHead::ProofChallenge {
                    challenge_kind: kind,
                    target_tx_cid: target_cid,
                    foundation: found.into(),
                    max_bond_lemma: 20 * LEMMA_PER_QED,
                    max_fee_lemma: 10_000_000,
                    content_manifest: manifest,
                },
            );
            let mut body = BlockBody::default();
            body.filed_disputes.push(tx);
            build_candidate_block(
                store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                1_700_000_060,
                reveal.clone(),
                body,
                &BTreeMap::new(),
                false,
            )
        };

        // CRITICAL-02: Kind 1 with bogus foundation rejected
        assert!(try_dispute(&store, 1, "bogus-foundation", vec![]).is_err());
        // CRITICAL-03: Kind 1 with non-empty manifest rejected
        assert!(
            try_dispute(
                &store,
                1,
                "mathlib-v4.36.0",
                vec![ContentBlobRef {
                    role: 5,
                    cid: [1u8; 32],
                    raw_bytes: 10,
                    chunk_root: [2u8; 32],
                }]
            )
            .is_err()
        );
        // CRITICAL-03: Kind 3 with raw_bytes = u32::MAX rejected
        assert!(
            try_dispute(
                &store,
                3,
                "mathlib-v4.36.0",
                vec![ContentBlobRef {
                    role: 5,
                    cid: [1u8; 32],
                    raw_bytes: u32::MAX,
                    chunk_root: [2u8; 32],
                }]
            )
            .is_err()
        );
        // CRITICAL-02: Kind 3 with inactive foundation rejected
        assert!(
            try_dispute(
                &store,
                3,
                "inactive-v9",
                vec![ContentBlobRef {
                    role: 5,
                    cid: [1u8; 32],
                    raw_bytes: 128,
                    chunk_root: [2u8; 32],
                }]
            )
            .is_err()
        );
        // Valid Kind 1 passes!
        assert!(try_dispute(&store, 1, "mathlib-v4.36.0", vec![]).is_ok());

        // HIGH-08 part 1: HEALED root with `orig_revoked = true` MUST reject re-challenge!
        let mut healed_stub = stub;
        healed_stub.status = StubLeaf::STATUS_HEALED;
        healed_stub.orig_revoked = true;
        healed_stub.active_patch_cid_opt = Some(sha256(b"patch1"));
        store.put(
            StateTreeId::Stubs,
            key_hash32(PREFIX_STUB, &target_cid),
            healed_stub.encode_canonical(),
        );
        assert!(try_dispute(&store, 1, "mathlib-v4.36.0", vec![]).is_err());

        // CRITICAL-02/03: Kind 5 on 0x15 rejects inactive foundation & > 384 KiB manifest, accepts valid!
        let rej_cid = sha256(b"rej-target");
        store.put(
            StateTreeId::Stubs,
            key_hash32(PREFIX_REJECT, &rej_cid),
            RejectLeaf {
                included_block: 1,
                reject_kind: 2,
                cu_declared: 1,
                signers_sorted: vec![creds[0].nid],
            }
            .encode_canonical(),
        );
        let mk_k5 = |found: &str, blobs: Vec<ContentBlobRef>| {
            let tx = sign_tx(
                &challenger,
                Network::Devnet,
                hist.gh,
                1,
                0,
                TxPayloadHead::ProofChallenge {
                    challenge_kind: 5,
                    target_tx_cid: rej_cid,
                    foundation: found.into(),
                    max_bond_lemma: 20 * LEMMA_PER_QED,
                    max_fee_lemma: 10_000_000,
                    content_manifest: blobs,
                },
            );
            let mut body = BlockBody::default();
            body.filed_disputes.push(tx);
            build_candidate_block(
                &store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                1_700_000_060,
                reveal.clone(),
                body,
                &BTreeMap::new(),
                false,
            )
        };
        assert!(
            mk_k5(
                "bogus-found",
                vec![ContentBlobRef {
                    role: 5,
                    cid: [1u8; 32],
                    raw_bytes: 100,
                    chunk_root: [2u8; 32],
                }]
            )
            .is_err()
        );
        assert!(
            mk_k5(
                "mathlib-v4.36.0",
                vec![
                    ContentBlobRef {
                        role: 5,
                        cid: [1u8; 32],
                        raw_bytes: 262_144,
                        chunk_root: [2u8; 32],
                    },
                    ContentBlobRef {
                        role: 5,
                        cid: [3u8; 32],
                        raw_bytes: 262_144,
                        chunk_root: [4u8; 32],
                    },
                ]
            )
            .is_err()
        );
        assert!(
            mk_k5(
                "mathlib-v4.36.0",
                vec![ContentBlobRef {
                    role: 5,
                    cid: [1u8; 32],
                    raw_bytes: 100,
                    chunk_root: [2u8; 32],
                }]
            )
            .is_ok()
        );
    }

    #[test]
    fn critical_04_and_high_08_revocation_reopens_parent_after_child_and_clears_blocking_cases() {
        let mut store = MemStateStore::new();
        let bad_stub_cid = sha256(b"bad-child-proof");
        let bridge_cid = sha256(b"bridge-tx");
        let route_id = calc_route_id(&bridge_cid);
        let case_id = sha256(b"case-1");
        let other_case_id = sha256(b"case-stale");

        store.put(
            StateTreeId::Stubs,
            key_hash32(PREFIX_STUB, &bad_stub_cid),
            StubLeaf {
                tx_kind: TAG_TX_PROOF_SUBMIT,
                status: StubLeaf::STATUS_REVOKED_UNSOUND,
                foundation: "mathlib-v4.36.0".into(),
                stub_cid_opt: Some(sha256(b"s")),
                exported_decls_hash: sha256(b"d"),
                used_dep_cids_sorted: vec![],
                taint_reasons_sorted: vec![bad_stub_cid],
                active_patch_cid_opt: None,
                orig_revoked: true,
                sender: [0x11; 32],
                cu_declared: 1,
                signers_sorted: vec![[0x22; 32]],
            }
            .encode_canonical(),
        );
        store.put(
            StateTreeId::Stubs,
            key_hash32(PREFIX_STUB, &bridge_cid),
            StubLeaf {
                tx_kind: TAG_TX_GOAL_DECOMPOSE,
                status: StubLeaf::STATUS_CONFIRMED,
                foundation: "mathlib-v4.36.0".into(),
                stub_cid_opt: None,
                exported_decls_hash: calc_exported_decls_hash(&[]),
                used_dep_cids_sorted: vec![],
                taint_reasons_sorted: vec![],
                active_patch_cid_opt: None,
                orig_revoked: false,
                sender: [0x33; 32],
                cu_declared: 1,
                signers_sorted: vec![[0x22; 32]],
            }
            .encode_canonical(),
        );

        // Child "A_child" sorts alphabetically BEFORE parent "Z_parent"!
        let child_leaf = GoalLeaf {
            parent_id_opt: Some("Z_parent".into()),
            foundation: "mathlib-v4.36.0".into(),
            statement_cid: [1u8; 32],
            deps_lock: BTreeMap::new(),
            status: GoalLeaf::STATUS_PROVED,
            reopen_epoch: 0,
            escrow_lemma: 0,
            winning_route_opt: None,
            closed_by_tx_opt: Some(bad_stub_cid),
            blocking_case_ids_sorted: vec![other_case_id],
            deferred_direct_closes_sorted: vec![],
        };
        let parent_leaf = GoalLeaf {
            parent_id_opt: None,
            foundation: "mathlib-v4.36.0".into(),
            statement_cid: [2u8; 32],
            deps_lock: BTreeMap::new(),
            status: GoalLeaf::STATUS_PROVED,
            reopen_epoch: 0,
            escrow_lemma: 5 * LEMMA_PER_QED,
            winning_route_opt: Some(route_id),
            closed_by_tx_opt: None,
            blocking_case_ids_sorted: vec![case_id, other_case_id],
            deferred_direct_closes_sorted: vec![],
        };
        let route_leaf = RouteLeaf {
            parent_id: "Z_parent".into(),
            bridge_tx_cid: bridge_cid,
            bridge_author: [0x33; 32],
            bridge_weight_bps: 2_000,
            subgoals: vec![("A_child".into(), 8_000)],
            status: RouteLeaf::STATUS_WON,
            first_ready_block_opt: None,
        };
        let close_ev = calc_close_route_event_id(&route_id);
        let plan_id = calc_plan_id("Z_parent", 0, &close_ev);
        let plan_leaf = PayoutPlanLeaf {
            goal_id: "Z_parent".into(),
            reopen_epoch: 0,
            close_event_id: close_ev,
            closed_block: 10,
            delay_blocks: 10,
            unlock_block_opt: Some(20),
            combined_escrow_lemma: 5 * LEMMA_PER_QED,
            core_tx_cids_sorted: vec![bridge_cid],
            roll_up_subgoals_sorted: vec![],
            payout_tier: PayoutPlanLeaf::TIER_MEDIUM,
        };

        store.put(
            StateTreeId::Goals,
            key_str(PREFIX_GOAL, "A_child"),
            child_leaf.encode_canonical(),
        );
        store.put(
            StateTreeId::Goals,
            key_str(PREFIX_GOAL, "Z_parent"),
            parent_leaf.encode_canonical(),
        );
        store.put(
            StateTreeId::Goals,
            key_hash32(PREFIX_ROUTE, &route_id),
            route_leaf.encode_canonical(),
        );
        store.put(
            StateTreeId::Goals,
            key_hash32(PREFIX_PAYOUT_PLAN, &plan_id),
            plan_leaf.encode_canonical(),
        );

        let mut ws = WorkingState::new(&store);
        let mut bad = BTreeSet::new();
        bad.insert(bad_stub_cid);
        goals::apply_upheld_revocation_to_goals(&mut ws, &bad_stub_cid, &bad, &case_id);

        // BOTH "A_child" AND "Z_parent" must be reopened/cancelled and have empty blocking_case_ids_sorted!
        let post_child = ws
            .get_typed::<GoalLeaf>(StateTreeId::Goals, &key_str(PREFIX_GOAL, "A_child"))
            .unwrap();
        let post_parent = ws
            .get_typed::<GoalLeaf>(StateTreeId::Goals, &key_str(PREFIX_GOAL, "Z_parent"))
            .unwrap();
        assert_eq!(post_child.status, GoalLeaf::STATUS_REOPENED);
        assert!(post_child.blocking_case_ids_sorted.is_empty());
        assert_eq!(post_parent.status, GoalLeaf::STATUS_OPEN);
        assert!(post_parent.winning_route_opt.is_none());
        assert!(post_parent.blocking_case_ids_sorted.is_empty());
        assert!(
            ws.get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_PAYOUT_PLAN, &plan_id))
                .is_none()
        );

        // CRITICAL-04 part 2: if a non-zero payout plan ever encounters an unclosed leaf (neither
        // `closed_by_tx_opt` nor `winning_route_opt`), `distribute_winner_only` MUST fail explicitly
        // with `Err(BlockError::ProtocolRule(_))` instead of silently dropping escrow and halting later.
        let mut corrupt_store = MemStateStore::default();
        corrupt_store.put(
            StateTreeId::Goals,
            key_str(PREFIX_GOAL, "BrokenGoal"),
            GoalLeaf {
                parent_id_opt: None,
                foundation: "mathlib-v4.36.0".into(),
                statement_cid: [9u8; 32],
                deps_lock: BTreeMap::new(),
                status: GoalLeaf::STATUS_PROVED,
                reopen_epoch: 0,
                escrow_lemma: 5 * LEMMA_PER_QED,
                winning_route_opt: None,
                closed_by_tx_opt: None,
                blocking_case_ids_sorted: vec![],
                deferred_direct_closes_sorted: vec![],
            }
            .encode_canonical(),
        );
        let broken_ev = sha256(b"broken_ev");
        let broken_plan_id = calc_plan_id("BrokenGoal", 0, &broken_ev);
        corrupt_store.put(
            StateTreeId::Goals,
            key_hash32(PREFIX_PAYOUT_PLAN, &broken_plan_id),
            PayoutPlanLeaf {
                goal_id: "BrokenGoal".into(),
                reopen_epoch: 0,
                close_event_id: broken_ev,
                closed_block: 1,
                delay_blocks: 0,
                unlock_block_opt: Some(1),
                combined_escrow_lemma: 5 * LEMMA_PER_QED,
                core_tx_cids_sorted: vec![],
                roll_up_subgoals_sorted: vec![],
                payout_tier: PayoutPlanLeaf::TIER_INSTANT,
            }
            .encode_canonical(),
        );
        let mut corrupt_ws = WorkingState::new(&corrupt_store);
        let err = goals::execute_phase5a(
            &mut corrupt_ws,
            &BTreeMap::new(),
            &BTreeMap::new(),
            1,
            &ProtocolParams::devnet_v1(),
        )
        .unwrap_err();
        assert!(matches!(err, BlockError::ProtocolRule(_)), "got {err:?}");
    }

    #[test]
    fn critical_05_compile_tx_preconditions_enforced() {
        let (creds, mut store, hist, params) = setup_cluster(4, Network::Devnet);
        let prop = proposer_for_h1(&creds, &hist, &params);
        let author = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x66; 32]).unwrap();
        fund_wallet(&mut store, &author, 50 * LEMMA_PER_QED);

        // Insert a healthy goal "G1" so we can test goal_close preconditions
        store.put(
            StateTreeId::Goals,
            key_str(PREFIX_GOAL, "G1"),
            GoalLeaf {
                parent_id_opt: None,
                foundation: "mathlib-v4.36.0".into(),
                statement_cid: sha256(b"stmt"),
                deps_lock: BTreeMap::new(),
                status: GoalLeaf::STATUS_OPEN,
                reopen_epoch: 0,
                escrow_lemma: 2 * LEMMA_PER_QED,
                winning_route_opt: None,
                closed_by_tx_opt: None,
                blocking_case_ids_sorted: vec![],
                deferred_direct_closes_sorted: vec![],
            }
            .encode_canonical(),
        );
        let mut gas = GasSingletonLeaf::decode_canonical(
            &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
        )
        .unwrap();
        gas.total_supply += 2 * LEMMA_PER_QED;
        store.put(StateTreeId::Gas, key_gas_singleton(), gas.encode_canonical());

        let reveal = prop
            .bls
            .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));
        let run_one = |store: &MemStateStore,
                       hdr: TxHeader,
                       mut outcome: CommitteeOutcome,
                       hb_raw: u64| {
            let found = hdr.payload_head.foundation_opt().unwrap().to_string();
            outcome.tx_cid = hdr.tx_cid();
            outcome.verdict_hash = outcome.calc_verdict_hash(Network::Devnet, &hist.gh, &found);
            let (cid, ch, rec) = make_compile_record(hdr, outcome, hb_raw, &creds, &hist, &params);
            let mut recs = BTreeMap::new();
            recs.insert(cid, rec);
            let mut body = BlockBody::default();
            body.executed_tx_refs.push((cid, ch));
            build_candidate_block(
                store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                1_700_000_060,
                reveal.clone(),
                body,
                &recs,
                false,
            )
        };

        let ok_manifest = vec![ContentBlobRef {
            role: 1,
            cid: sha256(b"src"),
            raw_bytes: 16,
            chunk_root: sha256(b"src"),
        }];
        let base_hdr = sign_tx(
            &author,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::ProofSubmit {
                module_name: "Demo.Thm".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close: Some(GoalCloseSpec {
                    goal_id: "G1".into(),
                    reopen_epoch: 0,
                    target_decl: "Demo.thm1".into(),
                    commit_salt_opt: None,
                }),
                content_manifest: ok_manifest.clone(),
            },
        );
        let ok_outcome = CommitteeOutcome {
            tx_cid: [0u8; 32],
            block_ref: 0,
            verdict_kind: CommitteeOutcome::VERDICT_PASS,
            reject_kind: 0,
            verdict_hash: [0u8; 32],
            stub_cid: Some(sha256(b"stub")),
            goal_match: CommitteeOutcome::GOAL_MATCH_PROVED,
            matched_decl: Some("Demo.thm1".into()),
            used_dep_cids: vec![],
            transitive_axioms: vec!["propext".into()],
            exported_decls: vec![ExportedDecl {
                name: "Demo.thm1".into(),
                kind: 1,
                type_hash: [9u8; 32],
            }],
        };

        // 1. Valid goal_close passes!
        assert!(run_one(&store, base_hdr.clone(), ok_outcome.clone(), 1_000).is_ok());

        // 2. Exceeding heartbeats_raw budget on PASS rejected!
        assert!(
            run_one(
                &store,
                base_hdr.clone(),
                ok_outcome.clone(),
                params.heartbeats_raw_per_cu + 1
            )
            .is_err()
        );

        // 3. used_dep_cids not in deps_lock rejected!
        let mut bad_used = ok_outcome.clone();
        bad_used.used_dep_cids = vec![sha256(b"unlisted-dep")];
        assert!(run_one(&store, base_hdr.clone(), bad_used, 1_000).is_err());

        // 4. goal_close target_decl has kind=2 (def, not theorem kind=1) -> rejected (P3D-04)!
        let mut bad_kind = ok_outcome.clone();
        bad_kind.exported_decls[0].kind = 2;
        assert!(run_one(&store, base_hdr.clone(), bad_kind, 1_000).is_err());

        // 5. Non-whitelisted axiom on PASS -> rejected!
        let mut bad_ax = ok_outcome.clone();
        bad_ax.transitive_axioms = vec!["sorryAx".into()];
        assert!(run_one(&store, base_hdr.clone(), bad_ax, 1_000).is_err());

        // 6. Exported decl stealing another wallet's U_* prefix -> rejected!
        let mut steal_decl = ok_outcome;
        steal_decl.exported_decls.push(ExportedDecl {
            name: "U_0000000000000000.Stolen".into(),
            kind: 1,
            type_hash: [8u8; 32],
        });
        assert!(run_one(&store, base_hdr, steal_decl, 1_000).is_err());

        // 7. 0x20 GoalCreate with cu=11 (> 10) or non-null stub_cid -> rejected (P3D-10)!
        let gc_hdr_bad_cu = sign_tx(
            &author,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::GoalCreate {
                goal_id: "G2".into(),
                title: "Title".into(),
                foundation: "mathlib-v4.36.0".into(),
                deps_lock: BTreeMap::new(),
                compute_units: 11,
                priority_tip_lemma: 0,
                initial_escrow_lemma: 2 * LEMMA_PER_QED,
                content_manifest: vec![ContentBlobRef {
                    role: 2,
                    cid: sha256(b"g2"),
                    raw_bytes: 32,
                    chunk_root: sha256(b"g2"),
                }],
            },
        );
        let gc_outcome = CommitteeOutcome {
            tx_cid: [0u8; 32],
            block_ref: 0,
            verdict_kind: CommitteeOutcome::VERDICT_PASS,
            reject_kind: 0,
            verdict_hash: [0u8; 32],
            stub_cid: None,
            goal_match: 0,
            matched_decl: None,
            used_dep_cids: vec![],
            transitive_axioms: vec![],
            exported_decls: vec![],
        };
        assert!(run_one(&store, gc_hdr_bad_cu, gc_outcome.clone(), 1_000).is_err());

        // 8. 0x22 GoalDecompose with 1 subgoal (< 2) rejected!
        let dec_1sub = sign_tx(
            &author,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::GoalDecompose {
                parent_goal_id: "G1".into(),
                foundation: "mathlib-v4.36.0".into(),
                bridge_weight_bps: 5_000,
                subgoals: vec![SubgoalHeadSpec {
                    goal_id: "G1_a".into(),
                    weight_bps: 5_000,
                }],
                sincerity_deposit_lemma: 5 * LEMMA_PER_QED,
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                content_manifest: vec![
                    ContentBlobRef {
                        role: 3,
                        cid: sha256(b"br"),
                        raw_bytes: 16,
                        chunk_root: sha256(b"br"),
                    },
                    ContentBlobRef {
                        role: 4,
                        cid: sha256(b"s1"),
                        raw_bytes: 16,
                        chunk_root: sha256(b"s1"),
                    },
                ],
            },
        );
        assert!(run_one(&store, dec_1sub, gc_outcome, 1_000).is_err());
    }

    #[test]
    fn high_01_recovery_boundary_and_phase0_seal_cleanup() {
        let (creds, mut store, mut hist, params) = setup_cluster(5, Network::Devnet);
        let old_node = &creds[4];
        let demoted_node = &creds[0];
        // Write 0x07 ArchiveSealLeaf for both old_node (will disappear) and demoted_node (is_archive -> false)
        let seal_leaf = ArchiveSealLeaf {
            sealed_sectors: 1,
            replica_super_root: [0xAB; 32],
        };
        store.put(
            StateTreeId::Roster,
            key_hash32(PREFIX_ARCHIVE_SEAL, &old_node.nid),
            seal_leaf.encode_canonical(),
        );
        store.put(
            StateTreeId::Roster,
            key_hash32(PREFIX_ARCHIVE_SEAL, &demoted_node.nid),
            seal_leaf.encode_canonical(),
        );

        let rec_seeds: Vec<GenesisSeed> = creds[0..4]
            .iter()
            .enumerate()
            .map(|(i, c)| GenesisSeed {
                auth_pubkey: c.kp.public_key(),
                seed_pubkey: c.bls.public_key(),
                reward_wallet: c.wallet,
                is_archive: i != 0, // demote creds[0] from archive to non-archive
            })
            .collect();
        let rec = RecoveryTuple {
            version: 1,
            network: Network::Devnet,
            prev_chain_hash: hist.gh,
            halt_block: 0,
            halt_block_hash: hist.metas[&0].header_hash,
            recovery_seeds: rec_seeds,
        };
        let rec_hash = rec.recovery_hash();

        // Hijacked reward_wallet for an existing 0x01 node MUST be rejected by build_recovery_view!
        let mut hijacked = rec.clone();
        hijacked.recovery_seeds[1].reward_wallet = [0xFF; 32];
        assert!(
            build_recovery_view(
                &store,
                &hijacked,
                &hist.rosters[&0],
                &hist.foundations,
                &params,
            )
            .is_err()
        );

        // Apply valid Phase 0 recovery at h = 1
        hist.recoveries.insert(1, rec.clone());
        hist.chain_hashes.insert(0, hist.gh);
        hist.chain_hashes.insert(1, rec_hash);
        let rec_view =
            build_recovery_view(&store, &rec, &hist.rosters[&0], &hist.foundations, &params)
                .unwrap();
        let w = select_witnesses(&rec_view, &[0x11; 32], 1, &params);
        let prop = creds.iter().find(|c| c.nid == w[0]).unwrap();
        let reveal = prop
            .bls
            .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &rec_hash, 1, &[0x11; 32]));
        let (_, _, res) = build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal,
            BlockBody::default(),
            &BTreeMap::new(),
            false,
        )
        .unwrap();
        store.apply_delta(&res.delta);
        // Both stale 0x07 leaves MUST be deleted!
        assert!(
            store
                .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ARCHIVE_SEAL, &old_node.nid))
                .is_none()
        );
        assert!(
            store
                .get_leaf(
                    StateTreeId::Roster,
                    &key_hash32(PREFIX_ARCHIVE_SEAL, &demoted_node.nid)
                )
                .is_none()
        );

        // Tx anchored at block_ref=0 (pre-recovery chain_hash) MUST be rejected at h=1 (post-recovery)!
        let sender = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x88; 32]).unwrap();
        fund_wallet(&mut store, &sender, 10 * LEMMA_PER_QED);
        let stale_tx = sign_tx(
            &sender,
            Network::Devnet,
            rec_hash,
            1,
            0,
            TxPayloadHead::QedTransfer {
                to_wallet: [0x99; 32],
                amount_lemma: LEMMA_PER_QED,
                max_fee_lemma: 10_000_000,
                memo_opt: None,
            },
        );
        assert!(verify_ledger_tx_header_for_pool(&store, &hist, &stale_tx, 1).is_err());
    }

    #[test]
    fn high_02_unhealthy_earlier_revealed_commit_does_not_block_phase4_goal_close() {
        let (creds, mut store, hist, params) = setup_cluster(4, Network::Devnet);
        let prop = proposer_for_h1(&creds, &hist, &params);
        let author = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x51; 32]).unwrap();
        fund_wallet(&mut store, &author, 50 * LEMMA_PER_QED);

        let revoked_stub_cid = sha256(b"earlier-revoked-reveal");
        store.put(
            StateTreeId::Stubs,
            key_hash32(PREFIX_STUB, &revoked_stub_cid),
            StubLeaf {
                tx_kind: TAG_TX_PROOF_SUBMIT,
                status: StubLeaf::STATUS_REVOKED_UNSOUND,
                foundation: "mathlib-v4.36.0".into(),
                stub_cid_opt: Some(sha256(b"bad")),
                exported_decls_hash: sha256(b"d"),
                used_dep_cids_sorted: vec![],
                taint_reasons_sorted: vec![revoked_stub_cid],
                active_patch_cid_opt: None,
                orig_revoked: true,
                sender: [0x44; 32],
                cu_declared: 1,
                signers_sorted: vec![creds[0].nid],
            }
            .encode_canonical(),
        );
        store.put(
            StateTreeId::Goals,
            key_str(PREFIX_GOAL, "G_race"),
            GoalLeaf {
                parent_id_opt: None,
                foundation: "mathlib-v4.36.0".into(),
                statement_cid: sha256(b"s"),
                deps_lock: BTreeMap::new(),
                status: GoalLeaf::STATUS_OPEN,
                reopen_epoch: 0,
                escrow_lemma: 2 * LEMMA_PER_QED,
                winning_route_opt: None,
                closed_by_tx_opt: None,
                blocking_case_ids_sorted: vec![],
                deferred_direct_closes_sorted: vec![],
            }
            .encode_canonical(),
        );
        let mut gas = GasSingletonLeaf::decode_canonical(
            &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
        )
        .unwrap();
        gas.total_supply += 2 * LEMMA_PER_QED;
        store.put(StateTreeId::Gas, key_gas_singleton(), gas.encode_canonical());

        // Earlier commit at block 0, ALREADY revealed by `revoked_stub_cid` (now REVOKED_UNSOUND!)
        let commit_cid = sha256(b"commit-0");
        store.put(
            StateTreeId::Goals,
            key_hash32(PREFIX_COMMIT, &commit_cid),
            CommitLeaf {
                goal_id: "G_race".into(),
                reopen_epoch: 0,
                sender: [0x44; 32],
                commit_hash: sha256(b"ch"),
                deposit_lemma: 0,
                committed_block: 0,
                block_ledger_index: 0,
                expires_block: 10,
                revealed_by_opt: Some(DirectCloseRef {
                    included_block: 0,
                    exec_idx: 0,
                    tx_cid: revoked_stub_cid,
                    goal_match: CommitteeOutcome::GOAL_MATCH_PROVED,
                }),
            }
            .encode_canonical(),
        );

        let hdr = sign_tx(
            &author,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::ProofSubmit {
                module_name: "Clean.Win".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close: Some(GoalCloseSpec {
                    goal_id: "G_race".into(),
                    reopen_epoch: 0,
                    target_decl: "Clean.win".into(),
                    commit_salt_opt: None,
                }),
                content_manifest: vec![ContentBlobRef {
                    role: 1,
                    cid: sha256(b"src"),
                    raw_bytes: 12,
                    chunk_root: sha256(b"src"),
                }],
            },
        );
        let mut outcome = CommitteeOutcome {
            tx_cid: hdr.tx_cid(),
            block_ref: 0,
            verdict_kind: CommitteeOutcome::VERDICT_PASS,
            reject_kind: 0,
            verdict_hash: [0u8; 32],
            stub_cid: Some(sha256(b"stub")),
            goal_match: CommitteeOutcome::GOAL_MATCH_PROVED,
            matched_decl: Some("Clean.win".into()),
            used_dep_cids: vec![],
            transitive_axioms: vec![],
            exported_decls: vec![ExportedDecl {
                name: "Clean.win".into(),
                kind: 1,
                type_hash: [7u8; 32],
            }],
        };
        outcome.verdict_hash =
            outcome.calc_verdict_hash(Network::Devnet, &hist.gh, "mathlib-v4.36.0");
        let (cid, ch, rec) = make_compile_record(hdr, outcome, 1_000, &creds, &hist, &params);
        let mut recs = BTreeMap::new();
        recs.insert(cid, rec);
        let mut body = BlockBody::default();
        body.executed_tx_refs.push((cid, ch));
        let reveal = prop
            .bls
            .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));
        let (_, _, res) = build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal,
            body,
            &recs,
            false,
        )
        .unwrap();
        store.apply_delta(&res.delta);
        let g = GoalLeaf::decode_canonical(
            &store
                .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, "G_race"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(g.status, GoalLeaf::STATUS_PROVED);
        assert_eq!(g.closed_by_tx_opt, Some(cid));
    }

    #[test]
    fn high_06_and_medium_01_02_03_05_and_low_01_hardening_regressions() {
        let (creds, mut store, hist, params) = setup_cluster(5, Network::Devnet);
        let prop = proposer_for_h1(&creds, &hist, &params);
        let broke = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x31; 32]).unwrap();
        let rich = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x32; 32]).unwrap();
        fund_wallet(&mut store, &rich, 50 * LEMMA_PER_QED);

        // F-01 / HIGH-06: zero-balance 0x10 rejected by verify_ledger_tx_header_for_pool
        let mut zero_bal_tx = sign_tx(
            &broke,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::QedTransfer {
                to_wallet: rich.wallet_id(),
                amount_lemma: 1_000,
                max_fee_lemma: 10_000_000,
                memo_opt: None,
            },
        );
        zero_bal_tx.sender_pubkey_opt = Some(broke.public_key());
        let cid = zero_bal_tx.tx_cid();
        zero_bal_tx.sig = broke.sign_deterministic(&cid).unwrap();
        assert!(verify_ledger_tx_header_for_pool(&store, &hist, &zero_bal_tx, 1).is_err());

        // Self-transfer / low max_fee rejected; funded valid 0x10 accepted!
        let self_tx = sign_tx(
            &rich,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::QedTransfer {
                to_wallet: rich.wallet_id(),
                amount_lemma: 1_000,
                max_fee_lemma: 10_000_000,
                memo_opt: None,
            },
        );
        assert!(verify_ledger_tx_header_for_pool(&store, &hist, &self_tx, 1).is_err());
        let ok_tx = sign_tx(
            &rich,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::QedTransfer {
                to_wallet: [0x99; 32],
                amount_lemma: 1_000,
                max_fee_lemma: 10_000_000,
                memo_opt: None,
            },
        );
        assert!(verify_ledger_tx_header_for_pool(&store, &hist, &ok_tx, 1).is_ok());

        // HIGH-06: verify_propose_evidence rejects DA receipt from node slashed via resolved_disputes (verdict=1)
        // AND fails closed when manifest_hash_lookup returns None!
        let reveal = prop
            .bls
            .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));
        let (ok_hdr, _, _) = build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal.clone(),
            BlockBody::default(),
            &BTreeMap::new(),
            false,
        )
        .unwrap();
        let da_tx = sha256(b"da-tx");
        let mh = sha256(b"mh");
        let mut da_body = BlockBody::default();
        da_body.da_confirmed_txs.push(da_tx);
        da_body.resolved_disputes.push(ReviewCert {
            ruling: ReviewRuling {
                case_id: [1u8; 32],
                panel_height: 0,
                panel_epoch: 0,
                target_tx_cid: [2u8; 32],
                verdict: 1,
                offending_nodes: vec![creds[0].nid],
            },
            votes: vec![],
        });
        let mk_rcpt = |c: &NodeCreds| {
            let mut r = DaReceipt {
                tx_cid: da_tx,
                manifest_hash: mh,
                archive_node_id: c.nid,
                sig: c.kp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let d = r.sign_digest(Network::Devnet, &hist.gh);
            r.sig = c.kp.sign_deterministic(&d).unwrap();
            r
        };
        let ev_slashed = ProposeEvidence {
            node_controls: vec![],
            archive_audits: vec![],
            da_receipts: vec![mk_rcpt(&creds[0]), mk_rcpt(&creds[1])],
        };
        // creds[0] is slashed by verdict=1 ruling -> only 1 valid receipt (< 2 required)!
        assert!(
            verify_propose_evidence(&store, &hist, &ok_hdr, &da_body, &ev_slashed, |_| Some(mh))
                .is_err()
        );
        // Even with 2 healthy archives, manifest_hash_lookup returning None MUST fail closed!
        let ev_ok = ProposeEvidence {
            node_controls: vec![],
            archive_audits: vec![],
            da_receipts: vec![mk_rcpt(&creds[1]), mk_rcpt(&creds[2])],
        };
        assert!(verify_propose_evidence(&store, &hist, &ok_hdr, &da_body, &ev_ok, |_| None).is_err());
        assert!(
            verify_propose_evidence(&store, &hist, &ok_hdr, &da_body, &ev_ok, |_| Some(mh)).is_ok()
        );

        // MEDIUM-01: unsorted supported_foundations in body.node_updates rejected!
        let mut unsort_body = BlockBody::default();
        unsort_body.node_updates.push(NodeHeartbeatUpdate {
            node_id: creds[1].nid,
            is_archive: true,
            supported_foundations: vec!["z-found".into(), "a-found".into()],
            supported_features: vec![],
            seal_commitment_opt: None,
        });
        assert!(
            build_candidate_block(
                &store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                1_700_000_060,
                reveal.clone(),
                unsort_body,
                &BTreeMap::new(),
                false,
            )
            .is_err()
        );

        // MEDIUM-02: ReviewCert verdict=2/3 with non-empty offending_nodes rejected!
        let case_id = calc_case_id(&sha256(b"t"), 0);
        store.put(
            StateTreeId::Goals,
            key_hash32(PREFIX_CASE, &case_id),
            CaseLeaf {
                target_tx_cid: sha256(b"t"),
                case_nonce: 0,
                filed_block: 0,
                panel_height: 0,
                panel_epoch: 0,
                review_foundation: "mathlib-v4.36.0".into(),
                challenger: [0x11; 32],
                payout_wallet: [0x11; 32],
                at_risk_nodes_sorted: vec![],
                excluded_nodes_sorted: vec![],
                excluded_wallets_sorted: vec![],
                bond_lemma: 10 * LEMMA_PER_QED,
                status: CaseLeaf::STATUS_IN_REVIEW,
            }
            .encode_canonical(),
        );
        let ruling_bad = ReviewRuling {
            case_id,
            panel_height: 0,
            panel_epoch: 0,
            target_tx_cid: sha256(b"t"),
            verdict: 3,
            offending_nodes: vec![creds[0].nid],
        };
        let panel = select_reviewers(
            &hist.rosters[&0],
            &[0x11; 32],
            0,
            &case_id,
            0,
            "mathlib-v4.36.0",
            &[],
            &[],
            &params,
        );
        let mut votes = Vec::new();
        let mut voters = panel;
        voters.sort();
        for nid in voters.into_iter().take(params.review_quorum) {
            let c = creds.iter().find(|x| x.nid == nid).unwrap();
            let dig = ruling_bad.vote_digest(Network::Devnet, &hist.gh, &nid);
            votes.push((nid, c.kp.sign_deterministic(&dig).unwrap()));
        }
        let cert_bad = ReviewCert {
            ruling: ruling_bad,
            votes,
        };
        assert!(verify_review_cert_for_pool(&store, &hist, &cert_bad, 1).is_err());

        // MEDIUM-03: self-whistleblower rejected in 0x66!
        let self_ds = DoubleSignReport {
            witness_id: creds[0].nid,
            block_height: 1,
            round: 0,
            step: 1,
            vote_a: Vote {
                block_height: 1,
                round: 0,
                header_hash_opt: Some([1u8; 32]),
                witness_id: creds[0].nid,
                sig: creds[0].kp.sign_deterministic(&[0u8; 32]).unwrap(),
            },
            vote_b: Vote {
                block_height: 1,
                round: 0,
                header_hash_opt: Some([2u8; 32]),
                witness_id: creds[0].nid,
                sig: creds[0].kp.sign_deterministic(&[0u8; 32]).unwrap(),
            },
            whistleblower_node_id: creds[0].nid,
            whistleblower_sig: creds[0].kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        assert!(verify_double_sign_report_for_pool(&store, &hist, &self_ds, 1).is_err());

        // MEDIUM-05: oversized chunk_bytes (> 4096) in ArchiveAuditProof fails cleanly without panic!
        let oversized_audit = ArchiveAuditProof {
            block_height: 1,
            archive_node_id: creds[0].nid,
            target_tx_cid: [1u8; 32],
            blob_index: 0,
            content_role: 1,
            chunk_index: 0,
            chunk_bytes: vec![0xAA; 5_000],
            merkle_proof: vec![],
            seal_proof_opt: None,
            sig: creds[0].kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        assert!(
            verify_archive_audit_proof(&store, &hist, &oversized_audit, 1, &[creds[0].nid])
                .is_err()
        );
        // sealed_sectors > 2^24 in node_updates rejected!
        let mut bad_seal_body = BlockBody::default();
        bad_seal_body.node_updates.push(NodeHeartbeatUpdate {
            node_id: creds[1].nid,
            is_archive: true,
            supported_foundations: vec!["mathlib-v4.36.0".into()],
            supported_features: vec![],
            seal_commitment_opt: Some(ArchiveSealCommitment {
                sealed_sectors: MAX_SEALED_SECTORS + 1,
                replica_super_root: [0x11; 32],
            }),
        });
        assert!(
            build_candidate_block(
                &store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                1_700_000_060,
                reveal.clone(),
                bad_seal_body,
                &BTreeMap::new(),
                false,
            )
            .is_err()
        );

        // LOW-01: duplicate DevnetAirdrop for same recipient in same block rejected!
        let a1 = sign_tx(
            &rich,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::DevnetAirdrop {
                recipient: [0xAB; 32],
            },
        );
        let a2 = sign_tx(
            &rich,
            Network::Devnet,
            hist.gh,
            2,
            0,
            TxPayloadHead::DevnetAirdrop {
                recipient: [0xAB; 32],
            },
        );
        let mut dup_air_body = BlockBody::default();
        dup_air_body.ledger_txs.push(a1);
        dup_air_body.ledger_txs.push(a2);
        assert!(
            build_candidate_block(
                &store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                1_700_000_060,
                reveal,
                dup_air_body,
                &BTreeMap::new(),
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn r2a_01_timestamp_utc_exceeding_i64_max_rejected() {
        let (creds, store, hist, params) = setup_cluster(4, Network::Devnet);
        let prop = proposer_for_h1(&creds, &hist, &params);
        let reveal = prop
            .bls
            .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));

        for bad_ts in [u64::MAX, (i64::MAX as u64) + 1] {
            assert_eq!(
                build_candidate_block(
                    &store,
                    &hist,
                    &LipRegistry::new(),
                    1,
                    prop.nid,
                    0,
                    bad_ts,
                    reveal.clone(),
                    BlockBody::default(),
                    &BTreeMap::new(),
                    false,
                ),
                Err(BlockError::ProtocolRule("timestamp_utc exceeds i64::MAX"))
            );
        }

        // Exact i64::MAX boundary is accepted
        assert!(
            build_candidate_block(
                &store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                i64::MAX as u64,
                reveal,
                BlockBody::default(),
                &BTreeMap::new(),
                false,
            )
            .is_ok()
        );
    }

    #[test]
    fn r2b_02_build_candidate_block_keeps_goal_closing_0x01_and_evicts_conflicting_0x23() {
        let (creds, mut store, hist, params) = setup_cluster(4, Network::Devnet);
        let prop = proposer_for_h1(&creds, &hist, &params);
        let author = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xA1; 32]).unwrap();
        let committer = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xA2; 32]).unwrap();
        fund_wallet(&mut store, &author, 50 * LEMMA_PER_QED);
        let committer_wid = fund_wallet(&mut store, &committer, 50 * LEMMA_PER_QED);

        for gid in ["G_r2b02", "G_other"] {
            store.put(
                StateTreeId::Goals,
                key_str(PREFIX_GOAL, gid),
                GoalLeaf {
                    parent_id_opt: None,
                    foundation: "mathlib-v4.36.0".into(),
                    statement_cid: sha256(gid.as_bytes()),
                    deps_lock: BTreeMap::new(),
                    status: GoalLeaf::STATUS_OPEN,
                    reopen_epoch: 0,
                    escrow_lemma: 2 * LEMMA_PER_QED,
                    winning_route_opt: None,
                    closed_by_tx_opt: None,
                    blocking_case_ids_sorted: vec![],
                    deferred_direct_closes_sorted: vec![],
                }
                .encode_canonical(),
            );
        }
        let mut gas = GasSingletonLeaf::decode_canonical(
            &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
        )
        .unwrap();
        gas.total_supply += 4 * LEMMA_PER_QED;
        store.put(StateTreeId::Gas, key_gas_singleton(), gas.encode_canonical());

        // Phase 4 0x01 closing G_r2b02
        let proof_hdr = sign_tx(
            &author,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::ProofSubmit {
                module_name: "Demo.CloseG".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close: Some(GoalCloseSpec {
                    goal_id: "G_r2b02".into(),
                    reopen_epoch: 0,
                    target_decl: "Demo.close_g".into(),
                    commit_salt_opt: None,
                }),
                content_manifest: vec![ContentBlobRef {
                    role: 1,
                    cid: sha256(b"proof-src"),
                    raw_bytes: 32,
                    chunk_root: sha256(b"proof-src"),
                }],
            },
        );
        let mut proof_out = CommitteeOutcome {
            tx_cid: proof_hdr.tx_cid(),
            block_ref: 0,
            verdict_kind: CommitteeOutcome::VERDICT_PASS,
            reject_kind: 0,
            verdict_hash: [0u8; 32],
            stub_cid: Some(sha256(b"proof-stub")),
            goal_match: CommitteeOutcome::GOAL_MATCH_PROVED,
            matched_decl: Some("Demo.close_g".into()),
            used_dep_cids: vec![],
            transitive_axioms: vec!["propext".into()],
            exported_decls: vec![ExportedDecl {
                name: "Demo.close_g".into(),
                kind: 1,
                type_hash: [7u8; 32],
            }],
        };
        proof_out.verdict_hash =
            proof_out.calc_verdict_hash(Network::Devnet, &hist.gh, "mathlib-v4.36.0");
        let (proof_cid, proof_ch, proof_rec) =
            make_compile_record(proof_hdr, proof_out, 1_000, &creds, &hist, &params);

        // Also include a REJECT compile tx whose CID must be stripped from da_confirmed_txs
        let rej_hdr = sign_tx(
            &author,
            Network::Devnet,
            hist.gh,
            2,
            0,
            TxPayloadHead::ProofSubmit {
                module_name: "Demo.RejG".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close: None,
                content_manifest: vec![ContentBlobRef {
                    role: 1,
                    cid: sha256(b"rej-src"),
                    raw_bytes: 32,
                    chunk_root: sha256(b"rej-src"),
                }],
            },
        );
        let mut rej_out = CommitteeOutcome {
            tx_cid: rej_hdr.tx_cid(),
            block_ref: 0,
            verdict_kind: CommitteeOutcome::VERDICT_REJECT,
            reject_kind: CommitteeOutcome::REJECT_TYPE_ERROR,
            verdict_hash: [0u8; 32],
            stub_cid: None,
            goal_match: 0,
            matched_decl: None,
            used_dep_cids: vec![],
            transitive_axioms: vec![],
            exported_decls: vec![],
        };
        rej_out.verdict_hash =
            rej_out.calc_verdict_hash(Network::Devnet, &hist.gh, "mathlib-v4.36.0");
        let (rej_cid, rej_ch, rej_rec) =
            make_compile_record(rej_hdr, rej_out, 1_000, &creds, &hist, &params);

        // Conflicting 0x23 targeting G_r2b02 (MUST be evicted) + compatible 0x23 targeting G_other (MUST stay)
        let commit_conflict = sign_tx(
            &committer,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::GoalCommit {
                goal_id: "G_r2b02".into(),
                reopen_epoch: 0,
                commit_hash: sha256(b"c-conflict"),
                window_blocks: params.goal_commit_window_blocks,
                max_deposit_lemma: 20 * LEMMA_PER_QED,
                max_fee_lemma: 10_000_000,
            },
        );
        let commit_ok = sign_tx(
            &committer,
            Network::Devnet,
            hist.gh,
            2,
            0,
            TxPayloadHead::GoalCommit {
                goal_id: "G_other".into(),
                reopen_epoch: 0,
                commit_hash: sha256(b"c-ok"),
                window_blocks: params.goal_commit_window_blocks,
                max_deposit_lemma: 20 * LEMMA_PER_QED,
                max_fee_lemma: 10_000_000,
            },
        );

        let mut recs = BTreeMap::new();
        recs.insert(proof_cid, proof_rec);
        recs.insert(rej_cid, rej_rec);

        let mut da_list = vec![proof_cid, rej_cid];
        da_list.sort();

        let mut body = BlockBody::default();
        body.ledger_txs.push(commit_conflict);
        body.ledger_txs.push(commit_ok.clone());
        body.executed_tx_refs.push((proof_cid, proof_ch));
        body.executed_tx_refs.push((rej_cid, rej_ch));
        body.da_confirmed_txs = da_list;

        let reveal = prop
            .bls
            .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));
        let (hdr, built_body, res) = build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal,
            body,
            &recs,
            true,
        )
        .unwrap();

        // Must KEEP both executed_tx_refs (including goal-closing 0x01), retain ONLY PASS cid in da_confirmed_txs,
        // EVICT conflicting 0x23 on G_r2b02, and KEEP valid 0x23 on G_other!
        assert_eq!(
            built_body.executed_tx_refs,
            vec![(proof_cid, proof_ch), (rej_cid, rej_ch)]
        );
        assert_eq!(built_body.da_confirmed_txs, vec![proof_cid]);
        assert_eq!(built_body.ledger_txs, vec![commit_ok]);
        apply_block(&store, &hist, &LipRegistry::new(), &hdr, &built_body, &recs).unwrap();

        store.apply_delta(&res.delta);
        let g_closed = GoalLeaf::decode_canonical(
            &store
                .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, "G_r2b02"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(g_closed.status, GoalLeaf::STATUS_PROVED);
        assert_eq!(g_closed.closed_by_tx_opt, Some(proof_cid));

        // Evicted 0x23 (seq=1) must NOT consume committer's seq=1 slot (only seq=2 bit is set!)
        let comm_w = WalletLeaf::decode_canonical(
            &store
                .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &committer_wid))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(comm_w.base_seq, 0);
        assert_eq!(comm_w.bitmap, 0b10);
    }

    #[test]
    fn r2b_03_same_height_double_sign_uses_phase1_activated_params_h() {
        let (creds, mut store, mut hist, mut params) = setup_cluster(5, Network::Devnet);
        params.steady_witness_count = 4;
        params.blocks_per_epoch = 10;
        params.reward_bucket_blocks = 10;
        params.archive_audit_interval_blocks = 7; // keep h=10 non-audit
        hist.params = params.clone();

        let seed9 = sha256(b"seed-at-9");
        hist.metas.insert(
            9,
            HistoricalBlockMeta {
                header_hash: sha256(b"hdr-9"),
                timestamp_utc: 1_700_000_540,
                next_block_seed: seed9,
                next_base_rate: 1_000_000,
                next_ema_base_rate: 1_000_000,
                next_transfer_fee_lemma: 2_000_000,
            },
        );
        hist.rosters.insert(9, hist.rosters[&0].clone());

        // Lock in LIP 42 activating at epoch 1 (h = 10), raising steady_witness_count from 4 -> 5.
        // `hist.params_at(10)` still returns stale pre-LIP steady_witness_count = 4!
        store.put(
            StateTreeId::Roster,
            key_lip(42),
            LipStateLeaf {
                status: LipStateLeaf::STATUS_LOCKED_IN,
                activate_at_epoch: 1,
            }
            .encode_canonical(),
        );
        let mut lips = LipRegistry::new();
        lips.register(
            42,
            LipParamOverride {
                steady_witness_count: Some(5),
                ..Default::default()
            },
        );

        let pre_w = select_witnesses(&hist.rosters[&9], &seed9, 10, &params);
        let mut post_params = params.clone();
        post_params.steady_witness_count = 5;
        let post_w = select_witnesses(&hist.rosters[&9], &seed9, 10, &post_params);
        assert_eq!(pre_w.len(), 4);
        assert_eq!(post_w.len(), 5);

        let w5_nid = post_w
            .iter()
            .copied()
            .find(|n| !pre_w.contains(n))
            .expect("5th witness newly added by LIP 42");
        let w5 = creds.iter().find(|c| c.nid == w5_nid).unwrap();
        let prop = creds.iter().find(|c| c.nid == post_w[0]).unwrap();
        let wb = creds.iter().find(|c| c.nid == post_w[1]).unwrap();

        let mut vote_a = Vote {
            block_height: 10,
            round: 0,
            header_hash_opt: Some([0x11; 32]),
            witness_id: w5.nid,
            sig: w5.kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let dig_a = vote_a.prevote_digest(Network::Devnet, &hist.gh);
        vote_a.sig = w5.kp.sign_deterministic(&dig_a).unwrap();

        let mut vote_b = Vote {
            block_height: 10,
            round: 0,
            header_hash_opt: Some([0x22; 32]),
            witness_id: w5.nid,
            sig: w5.kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let dig_b = vote_b.prevote_digest(Network::Devnet, &hist.gh);
        vote_b.sig = w5.kp.sign_deterministic(&dig_b).unwrap();

        let mut report = DoubleSignReport {
            witness_id: w5.nid,
            block_height: 10,
            round: 0,
            step: 1,
            vote_a,
            vote_b,
            whistleblower_node_id: wb.nid,
            whistleblower_sig: wb.kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let wb_dig = report.whistleblower_digest(Network::Devnet, &hist.gh);
        report.whistleblower_sig = wb.kp.sign_deterministic(&wb_dig).unwrap();

        let mut body = BlockBody::default();
        body.double_sign_slashes.push(report);
        let reveal = prop
            .bls
            .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 10, &seed9));

        let (_, _, res) = build_candidate_block(
            &store,
            &hist,
            &lips,
            10,
            prop.nid,
            0,
            1_700_000_600,
            reveal,
            body,
            &BTreeMap::new(),
            false,
        )
        .unwrap();
        store.apply_delta(&res.delta);
        assert!(
            store
                .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, &w5.nid))
                .is_some()
        );
    }

    #[test]
    fn r2b_05_goal_close_reveal_matches_pre_recovery_commit_using_genesis_hash() {
        let (creds, mut store, mut hist, params) = setup_cluster(4, Network::Devnet);
        let author = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xB5; 32]).unwrap();
        let author_wid = fund_wallet(&mut store, &author, 50 * LEMMA_PER_QED);

        // Social recovery changed active_chain_hash at h >= 1 to rec_hash != genesis_hash!
        let rec_hash = sha256(b"post-recovery-chain-hash");
        let seed1 = sha256(b"seed-post-rec-1");
        hist.chain_hashes.insert(0, hist.gh);
        hist.chain_hashes.insert(1, rec_hash);
        hist.chain_hashes.insert(2, rec_hash);
        hist.metas.insert(
            1,
            HistoricalBlockMeta {
                header_hash: sha256(b"hdr-1"),
                timestamp_utc: 1_700_000_060,
                next_block_seed: seed1,
                next_base_rate: 1_000_000,
                next_ema_base_rate: 1_000_000,
                next_transfer_fee_lemma: 2_000_000,
            },
        );
        hist.rosters.insert(1, hist.rosters[&0].clone());

        let src_cid = sha256(b"reveal-src-bytes");
        let salt = sha256(b"commit-salt-r2b05");
        let commit_hash = calc_goal_commit_hash(
            Network::Devnet,
            &hist.gh,
            &author_wid,
            "G_rec",
            0,
            &src_cid,
            &salt,
        );
        let commit_cid = sha256(b"pre-recovery-commit-tx");

        store.put(
            StateTreeId::Goals,
            key_str(PREFIX_GOAL, "G_rec"),
            GoalLeaf {
                parent_id_opt: None,
                foundation: "mathlib-v4.36.0".into(),
                statement_cid: sha256(b"stmt-rec"),
                deps_lock: BTreeMap::new(),
                status: GoalLeaf::STATUS_OPEN,
                reopen_epoch: 0,
                escrow_lemma: 2 * LEMMA_PER_QED,
                winning_route_opt: None,
                closed_by_tx_opt: None,
                blocking_case_ids_sorted: vec![],
                deferred_direct_closes_sorted: vec![],
            }
            .encode_canonical(),
        );
        store.put(
            StateTreeId::Goals,
            key_hash32(PREFIX_COMMIT, &commit_cid),
            CommitLeaf {
                goal_id: "G_rec".into(),
                reopen_epoch: 0,
                sender: author_wid,
                commit_hash,
                deposit_lemma: 10 * LEMMA_PER_QED,
                committed_block: 0,
                block_ledger_index: 0,
                expires_block: 20,
                revealed_by_opt: None,
            }
            .encode_canonical(),
        );
        let mut gas = GasSingletonLeaf::decode_canonical(
            &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
        )
        .unwrap();
        gas.total_supply += 12 * LEMMA_PER_QED;
        store.put(StateTreeId::Gas, key_gas_singleton(), gas.encode_canonical());

        // Reveal 0x01 post-recovery (chain_context_hash = rec_hash, block_ref = 1)
        let hdr = sign_tx(
            &author,
            Network::Devnet,
            rec_hash,
            1,
            1,
            TxPayloadHead::ProofSubmit {
                module_name: "Demo.RecReveal".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close: Some(GoalCloseSpec {
                    goal_id: "G_rec".into(),
                    reopen_epoch: 0,
                    target_decl: "Demo.rec_thm".into(),
                    commit_salt_opt: Some(salt),
                }),
                content_manifest: vec![ContentBlobRef {
                    role: 1,
                    cid: src_cid,
                    raw_bytes: 32,
                    chunk_root: src_cid,
                }],
            },
        );
        let mut outcome = CommitteeOutcome {
            tx_cid: hdr.tx_cid(),
            block_ref: 1,
            verdict_kind: CommitteeOutcome::VERDICT_PASS,
            reject_kind: 0,
            verdict_hash: [0u8; 32],
            stub_cid: Some(sha256(b"rec-stub")),
            goal_match: CommitteeOutcome::GOAL_MATCH_PROVED,
            matched_decl: Some("Demo.rec_thm".into()),
            used_dep_cids: vec![],
            transitive_axioms: vec!["propext".into()],
            exported_decls: vec![ExportedDecl {
                name: "Demo.rec_thm".into(),
                kind: 1,
                type_hash: [5u8; 32],
            }],
        };
        outcome.verdict_hash =
            outcome.calc_verdict_hash(Network::Devnet, &hist.gh, "mathlib-v4.36.0");
        let (tx_cid, ch, rec) = make_compile_record(hdr, outcome, 1_000, &creds, &hist, &params);
        let mut recs = BTreeMap::new();
        recs.insert(tx_cid, rec);

        let w2 = select_witnesses(&hist.rosters[&1], &seed1, 2, &params);
        let prop = creds.iter().find(|c| c.nid == w2[0]).unwrap();
        let reveal = prop
            .bls
            .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &rec_hash, 2, &seed1));
        let mut body = BlockBody::default();
        body.executed_tx_refs.push((tx_cid, ch));

        let (_, _, res) = build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            2,
            prop.nid,
            0,
            1_700_000_120,
            reveal,
            body,
            &recs,
            false,
        )
        .unwrap();
        store.apply_delta(&res.delta);

        // Goal MUST close immediately (commit matched!) and 10 QED commit deposit refunded to author!
        let g = GoalLeaf::decode_canonical(
            &store
                .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, "G_rec"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(g.status, GoalLeaf::STATUS_PROVED);
        assert_eq!(g.closed_by_tx_opt, Some(tx_cid));
        assert!(
            store
                .get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_COMMIT, &commit_cid))
                .is_none()
        );
        let post_w = WalletLeaf::decode_canonical(
            &store
                .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &author_wid))
                .unwrap(),
        )
        .unwrap();
        // Initial 50 QED + 10 QED commit deposit refund + 2 QED instant payout - tiny compile fee > 60 QED!
        assert!(post_w.balance > 60 * LEMMA_PER_QED);
    }

    #[test]
    fn r2b_06_prop_only_reserved_decl_and_reject_heartbeat_exceeded() {
        let (creds, mut store, mut hist, mut params) = setup_cluster(4, Network::Devnet);
        params.export_profile = EXPORT_PROFILE_PROP_ONLY;
        hist.params = params.clone();
        let prop = proposer_for_h1(&creds, &hist, &params);
        let author = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xC6; 32]).unwrap();
        fund_wallet(&mut store, &author, 50 * LEMMA_PER_QED);
        let reveal = prop
            .bls
            .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));

        let run_one = |store: &MemStateStore,
                       hdr: TxHeader,
                       mut outcome: CommitteeOutcome,
                       hb_raw: u64| {
            let found = hdr.payload_head.foundation_opt().unwrap().to_string();
            outcome.tx_cid = hdr.tx_cid();
            outcome.verdict_hash = outcome.calc_verdict_hash(Network::Devnet, &hist.gh, &found);
            let (cid, ch, rec) = make_compile_record(hdr, outcome, hb_raw, &creds, &hist, &params);
            let pool_res = verify_tx_execution_record_for_pool(store, &hist, &rec, 1);
            let mut recs = BTreeMap::new();
            recs.insert(cid, rec);
            let mut body = BlockBody::default();
            body.executed_tx_refs.push((cid, ch));
            let blk_res = build_candidate_block(
                store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                1_700_000_060,
                reveal.clone(),
                body,
                &recs,
                false,
            );
            (pool_res, blk_res)
        };

        let ok_manifest = vec![ContentBlobRef {
            role: 1,
            cid: sha256(b"src-r2b06"),
            raw_bytes: 16,
            chunk_root: sha256(b"src-r2b06"),
        }];
        let base_hdr = sign_tx(
            &author,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::ProofSubmit {
                module_name: "Demo.PropOnly".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close: None,
                content_manifest: ok_manifest.clone(),
            },
        );
        let thm_decl = ExportedDecl {
            name: "Demo.thm_ok".into(),
            kind: 1,
            type_hash: [3u8; 32],
        };
        let base_pass = CommitteeOutcome {
            tx_cid: [0u8; 32],
            block_ref: 0,
            verdict_kind: CommitteeOutcome::VERDICT_PASS,
            reject_kind: 0,
            verdict_hash: [0u8; 32],
            stub_cid: Some(sha256(b"stub-r2b06")),
            goal_match: 0,
            matched_decl: None,
            used_dep_cids: vec![],
            transitive_axioms: vec!["propext".into()],
            exported_decls: vec![thm_decl.clone()],
        };

        // 1. PROP_ONLY accepts non-empty theorem-only (kind=1) exported_decls
        let (pr, br) = run_one(&store, base_hdr.clone(), base_pass.clone(), 1_000);
        assert!(pr.is_ok() && br.is_ok());

        // 2. PROP_ONLY rejects empty exported_decls on 0x01 PASS
        let mut empty_decls = base_pass.clone();
        empty_decls.exported_decls.clear();
        let (pr, br) = run_one(&store, base_hdr.clone(), empty_decls, 1_000);
        assert!(pr.is_err() && br.is_err());

        // 3. PROP_ONLY rejects non-theorem (kind=2) exported_decls on 0x01 PASS
        let mut def_decl = base_pass.clone();
        def_decl.exported_decls[0].kind = 2;
        let (pr, br) = run_one(&store, base_hdr.clone(), def_decl, 1_000);
        assert!(pr.is_err() && br.is_err());

        // 4. Case-insensitive reserved root namespaces in 0x01 exported_decls rejected!
        for bad_name in ["lean.Sneak", "IO.Sneak", "system.Leak", "MATHLIB.Fake"] {
            let mut bad_decl = base_pass.clone();
            bad_decl.exported_decls[0].name = bad_name.into();
            let (pr, br) = run_one(&store, base_hdr.clone(), bad_decl, 1_000);
            assert!(pr.is_err() && br.is_err(), "expected rejection for {bad_name}");
        }

        // 5. Case-insensitive reserved root in deps_lock rejected!
        let mut bad_deps = BTreeMap::new();
        bad_deps.insert("lean.Dep".into(), sha256(b"dep"));
        let bad_dep_hdr = sign_tx(
            &author,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::ProofSubmit {
                module_name: "Demo.BadDep".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: bad_deps,
                tags: vec![],
                goal_close: None,
                content_manifest: ok_manifest,
            },
        );
        let (pr, br) = run_one(&store, bad_dep_hdr, base_pass.clone(), 1_000);
        assert!(pr.is_err() && br.is_err());

        // 6. PROP_ONLY also enforced on 0x03 ProofPatch (rejects empty / kind=2, accepts kind=1)
        let target_cid = sha256(b"revoked-root-r2b06");
        store.put(
            StateTreeId::Stubs,
            key_hash32(PREFIX_STUB, &target_cid),
            StubLeaf {
                tx_kind: TAG_TX_PROOF_SUBMIT,
                status: StubLeaf::STATUS_REVOKED_UNSOUND,
                foundation: "mathlib-v4.36.0".into(),
                stub_cid_opt: Some(sha256(b"old-stub")),
                exported_decls_hash: calc_exported_decls_hash(&[thm_decl]),
                used_dep_cids_sorted: vec![],
                taint_reasons_sorted: vec![target_cid],
                active_patch_cid_opt: None,
                orig_revoked: true,
                sender: author.wallet_id(),
                cu_declared: 1,
                signers_sorted: vec![creds[0].nid],
            }
            .encode_canonical(),
        );
        let patch_hdr = sign_tx(
            &author,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::ProofPatch {
                target_tx_cid: target_cid,
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                content_manifest: vec![ContentBlobRef {
                    role: 6,
                    cid: sha256(b"patch-src"),
                    raw_bytes: 16,
                    chunk_root: sha256(b"patch-src"),
                }],
            },
        );
        let (pr, br) = run_one(&store, patch_hdr.clone(), base_pass.clone(), 1_000);
        assert!(pr.is_ok() && br.is_ok());
        let mut patch_def = base_pass;
        patch_def.exported_decls[0].kind = 2;
        let (pr, br) = run_one(&store, patch_hdr, patch_def, 1_000);
        assert!(pr.is_err() && br.is_err());

        // 7. REJECT_HEARTBEAT_EXCEEDED requires att.heartbeats_raw > max_hb_raw in BOTH pool_verify & compile_tx!
        let hb_rej = CommitteeOutcome {
            tx_cid: [0u8; 32],
            block_ref: 0,
            verdict_kind: CommitteeOutcome::VERDICT_REJECT,
            reject_kind: CommitteeOutcome::REJECT_HEARTBEAT_EXCEEDED,
            verdict_hash: [0u8; 32],
            stub_cid: None,
            goal_match: 0,
            matched_decl: None,
            used_dep_cids: vec![],
            transitive_axioms: vec![],
            exported_decls: vec![],
        };
        let (pr0, br0) = run_one(&store, base_hdr.clone(), hb_rej.clone(), 0);
        assert!(pr0.is_err() && br0.is_err());
        let (preq, breq) = run_one(
            &store,
            base_hdr.clone(),
            hb_rej.clone(),
            params.heartbeats_raw_per_cu,
        );
        assert!(preq.is_err() && breq.is_err());
        let (prok, brok) = run_one(
            &store,
            base_hdr,
            hb_rej,
            params.heartbeats_raw_per_cu + 1,
        );
        assert!(prok.is_ok() && brok.is_ok());
    }
}
