//! Complete deterministic 8-phase Lemmarium block state machine (`SPEC-01 §6.1`)
//! + pure deterministic candidate block builder (`build_candidate_block`).
//!
//! Zero `async`, zero `tokio`, zero IO, zero wall clock, zero RNG — `#![no_std] + alloc`
//! and `wasm32-unknown-unknown` clean!

pub mod goals;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use lemmarium_crypto::{
    Hash32, NodeId, SeedReveal, WalletId, verify_auth_sig, verify_seed_reveal,
};

use crate::LEMMA_PER_QED;
use crate::cbor::{CanonicalCbor, CborValue, decode_strict_cbor};
use crate::consensus::{
    VrfCandidate, blind_tally_epoch_end, consume_window64, double_sign_header_lt,
    dynamic_proposer_pause, production_bft_quorum, reconcile_phase6_bond, resolve_wallet_pubkey,
    select_archive_reward_recipients, select_vrf_top_k_nodes,
};
use crate::economics::{
    bucket_mature_block, calc_channel_a_capacity, calc_dismissed_challenge_split,
    calc_ema_epoch_end, calc_min_goal_escrow, calc_next_base_rate, calc_next_transfer_mult_bps,
    calc_required_challenge_bond, calc_slash_split, calc_transfer_fee_lemma, distribute_divmod,
    route_node_reward,
};
use crate::merkle::{CHUNK_SIZE_BYTES, verify_chunk_merkle_proof};
use crate::params::{MIN_EARNED_BOND_FLOOR_LEMMA, ProtocolParams};
use crate::seal::{
    SEAL_NODES_PER_CHUNK, calc_sealed_audit_draw, drg_parents, seal_mask, sector_node_leaf_hash,
    sloth256_decode, super_sector_leaf_hash, verify_flat_merkle_proof, xor32,
};
use crate::state_leaves::{
    ArchiveSealLeaf, CaseLeaf, GasSingletonLeaf, GoalLeaf, LipStateLeaf, PREFIX_ARCHIVE_SEAL,
    PREFIX_CASE, PREFIX_DOUBLE_SIGN_FACT, PREFIX_GOAL, PREFIX_LIP_STATE, PREFIX_REJECT,
    PREFIX_REVOKED, PREFIX_ROSTER_NODE, PREFIX_STUB, PREFIX_UNBOND, PREFIX_UNMATURED_REWARD,
    RejectLeaf, RosterNodeLeaf, StubLeaf, U64Leaf, UnbondLeaf, WalletLeaf, WorkingState,
    compute_total_assets, key_gas_singleton, key_hash32, key_lip, key_str,
    parse_unmatured_reward_key,
};
use crate::state_view::{BlockError, StateDelta, StateTreeId, StateView};
use crate::types::{
    ArchivableItem, ArchiveAuditProof, BlockBody, BlockHeader, DOMAIN_BLS_POP_V1,
    DOMAIN_BLS_SEED_V1, DOMAIN_NODE_REG_V1, DaReceipt, DoubleSignReport, Lemma, Network,
    NodeHeartbeatUpdate, ProposeEvidence, RecoveryTuple, ReviewCert, ReviewVote,
    TAG_TX_DEVNET_AIRDROP, TAG_TX_GOAL_COMMIT, TAG_TX_GOAL_DECOMPOSE, TAG_TX_PROOF_CHALLENGE,
    TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, TxExecutionRecord, TxHeader, TxPayloadHead, UnixSec,
    calc_archive_audit_draw, calc_archive_audit_item_index, calc_case_id,
    calc_double_sign_fact_hash, calc_next_block_seed, sign_digest,
};

use self::goals::{
    apply_phase4_da_confirmations, apply_upheld_revocation_to_goals, execute_phase4_compile_tx,
    execute_phase5a, execute_phase5b_goal_commit, load_all_cases, propagate_blocking_case,
    recompute_stub_dag, remove_blocking_case,
};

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
// Deterministic Roster Selection & Recovery View (`SPEC-01 §3.3 & §6.3`)
// ---------------------------------------------------------------------------

/// `LMR_BLS_SEED_V1` signing digest for `BlockHeader.proposer_bls_reveal`.
pub fn bls_seed_reveal_digest(
    network: Network,
    chain_context_hash: &Hash32,
    block_height: u64,
    prev_block_seed: &Hash32,
) -> Hash32 {
    sign_digest(
        DOMAIN_BLS_SEED_V1,
        network,
        chain_context_hash,
        CborValue::Array(vec![
            CborValue::uint(block_height),
            CborValue::hash32(prev_block_seed),
        ]),
    )
}

/// Quorum `Q(W)` respecting production 4-seat floor vs Devnet `allow_single_node_bootstrap`.
pub fn bft_quorum_for_roster(
    network: Network,
    params: &ProtocolParams,
    w: usize,
) -> Option<usize> {
    if network.is_production() || !params.allow_single_node_bootstrap {
        return production_bft_quorum(w);
    }
    match w {
        0 => None,
        1 => Some(1),
        2 => Some(2),
        3 => Some(2),
        _ => production_bft_quorum(w),
    }
}

/// `select_witnesses(Roster[h-1], block_seed[h-1], h)` (`SPEC-01 §6.3 #2`).
pub fn select_witnesses(
    roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    prev_block_seed: &Hash32,
    block_height: u64,
    params: &ProtocolParams,
) -> Vec<NodeId> {
    let candidates: Vec<VrfCandidate<NodeId>> = roster
        .iter()
        .map(|(&nid, leaf)| {
            let warmed = block_height.saturating_sub(leaf.joined_block) >= params.blocks_per_epoch;
            VrfCandidate {
                id: nid,
                tier_priority: if warmed { 0 } else { 1 },
                sub_tier: if warmed { 0 } else { leaf.joined_block },
            }
        })
        .collect();
    select_vrf_top_k_nodes(
        &candidates,
        "LMR_SEL_WITNESS_V1",
        CborValue::Array(vec![
            CborValue::uint(block_height),
            CborValue::hash32(prev_block_seed),
        ]),
        params.steady_witness_count,
    )
}

/// `select_committee(Roster[H], block_seed[H], sender, seq_num, foundation, attempt)` (`SPEC-01 §6.3 #3`).
/// Returns `Some((valid_signers_for_attempt, required_votes))` or `None` if insufficient eligible nodes.
#[allow(clippy::too_many_arguments)]
pub fn select_committee(
    roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    seed_at_ref: &Hash32,
    block_ref: u64,
    sender: &WalletId,
    seq_num: u64,
    foundation: &str,
    attempt: u8,
    network: Network,
    params: &ProtocolParams,
) -> Option<(Vec<NodeId>, usize)> {
    if attempt > 2 {
        return None;
    }
    let w_seats = roster.len();
    if w_seats == 0 {
        return None;
    }
    let allow_self = network == Network::Devnet && params.allow_single_node_bootstrap && w_seats == 1;
    let duty = select_witnesses(roster, seed_at_ref, block_ref + 1, params);
    let duty3: Vec<NodeId> = duty.into_iter().take(3).collect();

    let base_elig: Vec<NodeId> = roster
        .iter()
        .filter(|(_, v)| {
            v.supported_foundations_sorted.iter().any(|f| f == foundation)
                && (allow_self || &v.reward_wallet != sender)
        })
        .map(|(&nid, _)| nid)
        .collect();

    let avail_excl_3 = base_elig.iter().filter(|n| !duty3.contains(*n)).count();
    let avail_excl_1 = base_elig
        .iter()
        .filter(|n| duty3.first().copied() != Some(**n))
        .count();
    let paused = dynamic_proposer_pause(
        w_seats,
        &duty3,
        avail_excl_3,
        avail_excl_1,
        params.committee_size_m,
    );

    let candidates: Vec<VrfCandidate<NodeId>> = base_elig
        .into_iter()
        .filter(|n| !paused.contains(n))
        .map(|id| VrfCandidate {
            id,
            tier_priority: 0,
            sub_tier: 0,
        })
        .collect();

    let ranked = select_vrf_top_k_nodes(
        &candidates,
        "LMR_SEL_COMM_V1",
        CborValue::Array(vec![
            CborValue::hash32(seed_at_ref),
            CborValue::hash32(sender),
            CborValue::uint(seq_num),
            CborValue::text(foundation),
        ]),
        params.committee_size_m + 4,
    );

    let required_votes = if network.is_production() || !params.allow_single_node_bootstrap || w_seats >= 4 {
        if ranked.len() < params.committee_quorum_k {
            return None;
        }
        params.committee_quorum_k
    } else {
        match w_seats {
            3 => {
                if ranked.len() < 2 {
                    return None;
                }
                2
            }
            2 => {
                if ranked.is_empty() {
                    return None;
                }
                if ranked.len() >= 2 { 2 } else { 1 }
            }
            1 => {
                if ranked.is_empty() {
                    return None;
                }
                1
            }
            _ => unreachable!(),
        }
    };

    let m_base = params.committee_size_m.min(ranked.len());
    let pool_len = ranked.len().min(m_base + 2 * (attempt as usize));
    Some((ranked[..pool_len].to_vec(), required_votes))
}

/// `select_reviewers(Roster[panel_height], block_seed[panel_height], case_id, panel_epoch, ...)` (`SPEC-01 §6.3 #4`).
#[allow(clippy::too_many_arguments)]
pub fn select_reviewers(
    roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    seed_at_panel: &Hash32,
    panel_height: u64,
    case_id: &Hash32,
    panel_epoch: u32,
    review_foundation: &str,
    excluded_nodes: &[NodeId],
    excluded_wallets: &[WalletId],
    params_panel: &ProtocolParams,
) -> Vec<NodeId> {
    let candidates: Vec<VrfCandidate<NodeId>> = roster
        .iter()
        .filter(|(nid, v)| {
            !v.leave_deferred
                && v.supported_foundations_sorted
                    .iter()
                    .any(|f| f == review_foundation)
                && !excluded_nodes.contains(*nid)
                && !excluded_wallets.contains(&v.reward_wallet)
        })
        .map(|(&nid, v)| {
            let warmed =
                panel_height.saturating_sub(v.joined_block) >= params_panel.blocks_per_epoch;
            VrfCandidate {
                id: nid,
                tier_priority: if warmed { 0 } else { 1 },
                sub_tier: if warmed { 0 } else { v.joined_block },
            }
        })
        .collect();
    if candidates.len() < params_panel.review_panel_size {
        return Vec::new();
    }
    select_vrf_top_k_nodes(
        &candidates,
        "LMR_SEL_REVIEW_V1",
        CborValue::Array(vec![
            CborValue::hash32(seed_at_panel),
            CborValue::hash32(case_id),
            CborValue::uint(panel_epoch as u64),
        ]),
        params_panel.review_panel_size,
    )
}

/// Read-only `recovery_view(H, recovery.toml)` projecting `recovery_seeds` into 10-slot `0x01` leaves
/// without ever mutating `State[H]` (`SPEC-01 §3.3 / C13 / A07`).
pub fn build_recovery_view(
    base_view: &dyn StateView,
    recovery: &RecoveryTuple,
    prev_roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    active_foundations: &[String],
    params: &ProtocolParams,
) -> Result<BTreeMap<NodeId, RosterNodeLeaf>, BlockError> {
    if recovery.recovery_seeds.len() < 4 {
        return Err(BlockError::ProtocolRule("recovery_seeds.len() < 4"));
    }
    let mut prev_nid: Option<NodeId> = None;
    let mut seen_seed_pks = BTreeSet::new();
    let mut view = BTreeMap::new();

    for s in &recovery.recovery_seeds {
        let nid = s.node_id();
        if let Some(p) = prev_nid
            && p >= nid
        {
            return Err(BlockError::ProtocolRule(
                "recovery_seeds not strictly ascending by node_id",
            ));
        }
        prev_nid = Some(nid);
        if !seen_seed_pks.insert(s.seed_pubkey.pk_bytes.clone()) {
            return Err(BlockError::ProtocolRule("duplicate seed_pubkey in recovery.toml"));
        }
        if base_view
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, &nid))
            .is_some()
        {
            return Err(BlockError::ProtocolRule("revoked node in recovery_seeds"));
        }
        // A07 strict 0x02 ownership check: returning seed must preserve exact reward_wallet!
        if let Some(raw_ub) =
            base_view.get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_UNBOND, &nid))
            && let Ok(v) = decode_strict_cbor(&raw_ub)
            && let Ok(ub) = UnbondLeaf::from_cbor(&v)
            && ub.reward_wallet != s.reward_wallet
        {
            return Err(BlockError::ProtocolRule(
                "recovery returning seed reward_wallet mismatch with 0x02",
            ));
        }
        let joined_block = prev_roster
            .get(&nid)
            .map(|old| old.joined_block)
            .unwrap_or(recovery.halt_block);
        let mut foundations = active_foundations.to_vec();
        foundations.sort();
        foundations.dedup();
        view.insert(
            nid,
            RosterNodeLeaf {
                auth_pubkey: s.auth_pubkey.clone(),
                seed_pubkey: s.seed_pubkey.clone(),
                reward_wallet: s.reward_wallet,
                is_archive: s.is_archive,
                joined_block,
                lease_until_block: recovery.halt_block.saturating_add(params.lease_expiry_blocks),
                kernel_stack: "lean-cpp-4.36.0".to_string(),
                supported_foundations_sorted: foundations,
                supported_features_sorted: Vec::new(),
                leave_deferred: false,
            },
        );
    }
    Ok(view)
}

// ---------------------------------------------------------------------------
// Shared Core State Helpers (`credit_node_reward`, wallet verify, slash)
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

pub(crate) fn verify_and_consume_wallet_tx(
    state: &mut WorkingState<'_>,
    hdr: &TxHeader,
    expected_network: Network,
    expected_chain_ctx: &Hash32,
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
    if hdr.network != expected_network || &hdr.chain_context_hash != expected_chain_ctx {
        return Err(BlockError::ProtocolRule("TxHeader network/chain_context_hash mismatch"));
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

/// Sweep all remaining `0x32` earned bond, `0x02` unbonding escrow, and `0x33` unmatured rewards
/// for `node_id`, remove from `0x01`, and permanently record `0x03 || node_id -> [h]` (preserving first revoked_block).
pub(crate) fn slash_node_balances(state: &mut WorkingState<'_>, node_id: &NodeId, h: u64) -> Lemma {
    let mut slashed: Lemma = 0;

    let bond = state.get_earned_bond(node_id);
    if bond > 0 {
        slashed = slashed.saturating_add(bond);
        state.set_earned_bond(node_id, 0);
    }

    let ub_key = key_hash32(PREFIX_UNBOND, node_id);
    if let Some(ub) = state.get_typed::<UnbondLeaf>(StateTreeId::Roster, &ub_key) {
        slashed = slashed.saturating_add(ub.bond_lemma);
        state.delete(StateTreeId::Roster, ub_key);
    }

    let unmatured = state.scan_prefix(StateTreeId::Gas, &[PREFIX_UNMATURED_REWARD]);
    for (k, raw) in unmatured {
        if let Some((_, nid, _)) = parse_unmatured_reward_key(&k)
            && &nid == node_id
        {
            if let Ok(v) = decode_strict_cbor(&raw)
                && let Ok(amt) = U64Leaf::from_cbor(&v)
            {
                slashed = slashed.saturating_add(amt.0);
            }
            state.delete(StateTreeId::Gas, k);
        }
    }

    state.delete(StateTreeId::Roster, key_hash32(PREFIX_ROSTER_NODE, node_id));
    state.delete(StateTreeId::Roster, key_hash32(PREFIX_ARCHIVE_SEAL, node_id));
    let rev_key = key_hash32(PREFIX_REVOKED, node_id);
    if state.get_leaf(StateTreeId::Roster, &rev_key).is_none() {
        state.put_typed(StateTreeId::Roster, rev_key, &U64Leaf(h));
    }
    slashed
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

    // Timestamp monotonicity (SPEC-01 §4.2)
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
        if network.is_production() && params_h.earned_bond_floor_lemma < MIN_EARNED_BOND_FLOOR_LEMMA
        {
            return Err(BlockError::ProtocolRule(
                "LIP attempted to lower earned_bond_floor below 25 QED production floor",
            ));
        }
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

        // Migrate disappeared old 0x01 nodes -> 0x02 (preserving all 0x33 untouched)
        for (old_nid, old_leaf) in &pre_roster_raw {
            if !rec_view.contains_key(old_nid) {
                state.delete(StateTreeId::Roster, key_hash32(PREFIX_ROSTER_NODE, old_nid));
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
        // Write recovery seeds into 0x01 and migrate returning seeds' 0x02 -> 0x32 (cap) + 0x33 (excess)
        for (nid, new_leaf) in &rec_view {
            state.put_typed(
                StateTreeId::Roster,
                key_hash32(PREFIX_ROSTER_NODE, nid),
                new_leaf,
            );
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
            hdr,
            network,
            &chain_ctx,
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
            let sender_w = verify_and_consume_wallet_tx(
                &mut state,
                tx,
                network,
                &chain_ctx,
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
            tx,
            network,
            &chain_ctx,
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

                    let mut founds = spec.supported_foundations_sorted.clone();
                    founds.sort();
                    founds.dedup();
                    let mut feats = spec.supported_features_sorted.clone();
                    feats.sort();
                    feats.dedup();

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
                            supported_foundations_sorted: founds,
                            supported_features_sorted: feats,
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
            tx,
            (front_end_idx + rel_idx) as u32,
            network,
            &chain_ctx,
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

    // Validate `node_updates` & `dropped_nodes` strict ascending order & disjoint from phase3 joins
    for w in body.node_updates.windows(2) {
        if w[0].node_id >= w[1].node_id {
            return Err(BlockError::ProtocolRule("node_updates not strictly ascending"));
        }
    }
    for w in body.dropped_nodes.windows(2) {
        if w[0].0 >= w[1].0 {
            return Err(BlockError::ProtocolRule("dropped_nodes not strictly ascending"));
        }
    }
    let dropped_id_set: BTreeSet<NodeId> = body.dropped_nodes.iter().map(|(id, _)| *id).collect();
    let updates_by_id: BTreeMap<NodeId, &NodeHeartbeatUpdate> = body
        .node_updates
        .iter()
        .map(|u| (u.node_id, u))
        .collect();
    for nid in updates_by_id.keys() {
        if phase3_join_ids.contains(nid) {
            return Err(BlockError::ProtocolRule(
                "node_updates must not contain same-block 0x11 joined node",
            ));
        }
    }

    // 6b: Deterministic lease renewal & attribute updates (`NODE_LEAVE > NODE_HEARTBEAT`)
    let mut renew_set = BTreeSet::new();
    renew_set.insert(*orig_proposer_id);
    renew_set.extend(phase4_checkers.iter().copied());
    renew_set.extend(body.passed_archive_nodes.iter().copied());
    renew_set.extend(updates_by_id.keys().copied());

    let mut cur_roster = load_roster_map(&state);
    for (nid, leaf) in cur_roster.iter_mut() {
        let mut changed = false;
        if renew_set.contains(nid) && !dropped_id_set.contains(nid) {
            leaf.lease_until_block = h + params_h.lease_expiry_blocks;
            changed = true;
        }
        if let Some(upd) = updates_by_id.get(nid)
            && !dropped_id_set.contains(nid)
        {
            let mut founds = upd.supported_foundations.clone();
            founds.sort();
            founds.dedup();
            let mut feats = upd.supported_features.clone();
            feats.sort();
            feats.dedup();
            leaf.is_archive = upd.is_archive;
            leaf.supported_foundations_sorted = founds;
            leaf.supported_features_sorted = feats;
            // Heartbeat clears `leave_deferred` when not leaving!
            leaf.leave_deferred = false;
            changed = true;
            // `rc17`: write or clear `0x07 || node_id` ArchiveSealLeaf
            if upd.is_archive {
                if let Some(comm) = upd.seal_commitment_opt {
                    if comm.sealed_sectors == 0 {
                        return Err(BlockError::ProtocolRule("0x32 sealed_sectors == 0"));
                    }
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
    let cases_all = load_all_cases(&state);
    for (case_id, mut c) in cases_all {
        if !c.is_active() {
            continue;
        }
        let eligible_rev_count = roster_after_phase6
            .iter()
            .filter(|(nid, v)| {
                !v.leave_deferred
                    && v.supported_foundations_sorted
                        .iter()
                        .any(|f| f == &c.review_foundation)
                    && !c.excluded_nodes_sorted.contains(*nid)
                    && !c.excluded_wallets_sorted.contains(&v.reward_wallet)
            })
            .count();

        if c.status == CaseLeaf::STATUS_PENDING_PANEL {
            if eligible_rev_count >= params_h.review_panel_size {
                if c.panel_height > 0 {
                    c.panel_epoch = c.panel_epoch.saturating_add(1);
                } else {
                    c.panel_epoch = 0;
                }
                c.panel_height = h;
                c.status = CaseLeaf::STATUS_IN_REVIEW;
                state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_CASE, &case_id), &c);
            }
        } else if c.status == CaseLeaf::STATUS_IN_REVIEW {
            let panel_params = if c.panel_height == h {
                params_h.clone()
            } else {
                history.params_at(c.panel_height)
            };
            if h >= c.panel_height.saturating_add(panel_params.panel_timeout_blocks) {
                if eligible_rev_count >= params_h.review_panel_size {
                    c.panel_epoch = c.panel_epoch.saturating_add(1);
                    c.panel_height = h;
                } else {
                    c.status = CaseLeaf::STATUS_PENDING_PANEL;
                    // Keep panel_height (>0) and panel_epoch intact!
                }
                state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_CASE, &case_id), &c);
            }
        }
    }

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

fn slice_archive_audit_roster(
    roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    slashed_phase2: &BTreeSet<NodeId>,
    audit_cursor: u32,
    max_archive_audits_per_block: usize,
) -> (Vec<NodeId>, u32) {
    let pre_archives: Vec<NodeId> = roster
        .iter()
        .filter(|(nid, v)| v.is_archive && !slashed_phase2.contains(*nid))
        .map(|(&nid, _)| nid)
        .collect();
    if pre_archives.is_empty() {
        return (Vec::new(), 0);
    }
    let start = (audit_cursor as usize) % pre_archives.len();
    let end = pre_archives
        .len()
        .min(start + max_archive_audits_per_block);
    let slice = pre_archives[start..end].to_vec();
    let next_cursor = ((start + slice.len()) % pre_archives.len()) as u32;
    (slice, next_cursor)
}

/// Deterministic Phase 6a `audit_slice` for `height` (`SPEC-01 §6.1`).
/// Returns empty on non-audit blocks (`height % archive_audit_interval_blocks != 0`).
pub fn compute_archive_audit_slice(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    height: u64,
    slashed_phase2: &BTreeSet<NodeId>,
) -> Vec<NodeId> {
    if height == 0 {
        return Vec::new();
    }
    let params_h = history.params_at(height);
    if !height.is_multiple_of(params_h.archive_audit_interval_blocks) {
        return Vec::new();
    }
    let Some(roster_prev) = history.roster_at(height - 1) else {
        return Vec::new();
    };
    let gas_cursor = base_view
        .get_leaf(StateTreeId::Gas, &key_gas_singleton())
        .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
        .map(|g| g.audit_cursor)
        .unwrap_or(0);
    slice_archive_audit_roster(
        &roster_prev,
        slashed_phase2,
        gas_cursor,
        params_h.max_archive_audits_per_block,
    )
    .0
}

/// Mandatory sealed Sector frontier `S_required(h)` at audit height `h` (`SPEC-01 §3.4 rc17`):
/// `0` while `h <= 1 + seal_grace_blocks`; else `floor(C_total(h - 1 - seal_grace_blocks) / seal_sector_chunks)`.
pub fn required_sealed_sectors(history: &dyn BlockHistoryView, height: u64) -> u64 {
    if height == 0 {
        return 0;
    }
    let params_h = history.params_at(height);
    let grace = params_h.seal_grace_blocks;
    if height <= 1u64.saturating_add(grace) {
        return 0;
    }
    let ref_h = height - 1 - grace;
    let total_chunks = history.archivable_total_chunks(ref_h);
    total_chunks / (params_h.seal_sector_chunks.max(1) as u64)
}

/// Verify a single `0x76 ARCHIVE_AUDIT_PROOF` against `ArchivableList[h - 1]`, `Roster[h - 1]`,
/// and (when `S_required(h) >= 1`) the per-node `0x07` DRG + Sloth-256 PoRep commitment (`SPEC-01 §3.4 rc17`).
pub fn verify_archive_audit_proof(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    proof: &ArchiveAuditProof,
    expected_height: u64,
    audit_slice: &[NodeId],
) -> Result<(), BlockError> {
    if proof.block_height != expected_height || expected_height == 0 {
        return Err(BlockError::ProtocolRule("0x76 block_height mismatch"));
    }
    if !audit_slice.contains(&proof.archive_node_id) {
        return Err(BlockError::ProtocolRule("0x76 archive_node_id not in audit_slice"));
    }
    let prev_meta = history
        .block_meta(expected_height - 1)
        .ok_or(BlockError::ProtocolRule("0x76 missing prev block_meta"))?;
    let roster_prev = history
        .roster_at(expected_height - 1)
        .ok_or(BlockError::ProtocolRule("0x76 missing prev roster"))?;
    let arch_leaf = roster_prev
        .get(&proof.archive_node_id)
        .ok_or(BlockError::ProtocolRule("0x76 archive_node_id not in roster"))?;
    let params_h = history.params_at(expected_height);
    let arch_len = history.archivable_list_len(expected_height - 1);
    if arch_len == 0 {
        return Err(BlockError::ProtocolRule("0x76 empty ArchivableList[h-1]"));
    }

    let req_sectors = required_sealed_sectors(history, expected_height);
    let (item, expected_chunk_idx) = if req_sectors == 0 {
        // Mode 0: Tail Plaintext Audit (`seal_proof_opt` MUST be `None`)
        if proof.seal_proof_opt.is_some() {
            return Err(BlockError::ProtocolRule(
                "0x76 unexpected seal_proof_opt when S_required == 0",
            ));
        }
        let item_idx = calc_archive_audit_item_index(
            &prev_meta.next_block_seed,
            &proof.archive_node_id,
            arch_len,
        )
        .ok_or(BlockError::ProtocolRule("0x76 empty ArchivableList[h-1]"))?;
        let item = history
            .archivable_item_at(expected_height - 1, item_idx)
            .ok_or(BlockError::ProtocolRule("0x76 missing ArchivableList item"))?;
        let (_, expected_chunk_idx) = calc_archive_audit_draw(
            &prev_meta.next_block_seed,
            &proof.archive_node_id,
            arch_len,
            item.raw_bytes,
        )
        .ok_or(BlockError::ProtocolRule("0x76 invalid draw"))?;
        (item, expected_chunk_idx)
    } else {
        // Mode 1: Mandatory Zero-ZK DRG + Sloth-256 Sealed PoRep (`rc17`)
        let Some(ref sp) = proof.seal_proof_opt else {
            return Err(BlockError::ProtocolRule(
                "0x76 missing mandatory SealAuditProof while S_required >= 1",
            ));
        };
        let seal_leaf = base_view
            .get_leaf(
                StateTreeId::Roster,
                &key_hash32(PREFIX_ARCHIVE_SEAL, &proof.archive_node_id),
            )
            .and_then(|raw| ArchiveSealLeaf::decode_canonical(&raw).ok())
            .ok_or(BlockError::ProtocolRule(
                "0x76 archive missing 0x07 ArchiveSealLeaf commitment",
            ))?;
        if seal_leaf.sealed_sectors < req_sectors {
            return Err(BlockError::ProtocolRule(
                "0x76 archive sealed_sectors < S_required(h)",
            ));
        }
        let (exp_sector_id, exp_node_index) = calc_sealed_audit_draw(
            &prev_meta.next_block_seed,
            &proof.archive_node_id,
            req_sectors,
            params_h.seal_sector_chunks,
        )
        .ok_or(BlockError::ProtocolRule("0x76 invalid sealed draw"))?;
        if sp.sector_id != exp_sector_id || sp.node_index != exp_node_index {
            return Err(BlockError::ProtocolRule("0x76 seal draw sector/node mismatch"));
        }
        let global_chunk = exp_sector_id * (params_h.seal_sector_chunks as u64)
            + (exp_node_index / SEAL_NODES_PER_CHUNK) as u64;
        let (item, expected_chunk_idx) = history
            .archivable_item_by_global_chunk(expected_height - 1, global_chunk)
            .ok_or(BlockError::ProtocolRule(
                "0x76 missing ArchivableList item for global_chunk",
            ))?;

        // 1. Verify `sector_root` inside `0x07.replica_super_root`
        let super_leaf = super_sector_leaf_hash(sp.sector_id, &sp.sector_root);
        if !verify_flat_merkle_proof(
            &seal_leaf.replica_super_root,
            seal_leaf.sealed_sectors as usize,
            sp.sector_id as usize,
            &super_leaf,
            &sp.sector_super_proof,
        ) {
            return Err(BlockError::ProtocolRule(
                "0x76 sector_root super-root Merkle proof invalid",
            ));
        }

        // 2. Verify `X_k` and all DRG parents inside `sector_root`
        let sector_nodes = (params_h.seal_sector_chunks as usize) * (SEAL_NODES_PER_CHUNK as usize);
        let node_leaf = sector_node_leaf_hash(sp.node_index, &sp.sealed_node);
        if !verify_flat_merkle_proof(
            &sp.sector_root,
            sector_nodes,
            sp.node_index as usize,
            &node_leaf,
            &sp.sealed_node_proof,
        ) {
            return Err(BlockError::ProtocolRule(
                "0x76 sealed_node Merkle proof invalid",
            ));
        }
        let expected_parents = drg_parents(sp.sector_id, sp.node_index);
        if sp.parent_nodes.len() != expected_parents.len() {
            return Err(BlockError::ProtocolRule("0x76 parent_nodes count mismatch"));
        }
        let mut parent_vals = Vec::with_capacity(expected_parents.len());
        for (&p_idx, (p_val, p_proof)) in expected_parents.iter().zip(sp.parent_nodes.iter()) {
            let p_leaf = sector_node_leaf_hash(p_idx, p_val);
            if !verify_flat_merkle_proof(
                &sp.sector_root,
                sector_nodes,
                p_idx as usize,
                &p_leaf,
                p_proof,
            ) {
                return Err(BlockError::ProtocolRule(
                    "0x76 DRG parent Merkle proof invalid",
                ));
            }
            parent_vals.push(*p_val);
        }

        // 3. Fast `~3 µs` Sloth-256 decode check against right-zero-padded `chunk_bytes` slice!
        let mut padded_chunk = [0u8; CHUNK_SIZE_BYTES];
        padded_chunk[..proof.chunk_bytes.len()].copy_from_slice(&proof.chunk_bytes);
        let sub_off = ((sp.node_index % SEAL_NODES_PER_CHUNK) as usize) * 32;
        let raw_k: Hash32 = padded_chunk[sub_off..sub_off + 32].try_into().unwrap();
        let mask_k = seal_mask(&proof.archive_node_id, sp.sector_id, sp.node_index, &parent_vals);
        let expected_pre = xor32(&raw_k, &mask_k);
        let decoded_pre = sloth256_decode(&sp.sealed_node, params_h.seal_sloth_rounds);
        if decoded_pre != expected_pre {
            return Err(BlockError::ProtocolRule(
                "0x76 Sloth-256 DRG sealing relation invalid (fake seal or stolen replica!)",
            ));
        }

        (item, expected_chunk_idx)
    };

    if proof.target_tx_cid != item.tx_cid
        || proof.blob_index != item.blob_index
        || proof.content_role != item.content_role
        || proof.chunk_index != expected_chunk_idx
    {
        return Err(BlockError::ProtocolRule("0x76 draw target mismatch"));
    }
    if !verify_chunk_merkle_proof(
        &item.chunk_root,
        item.raw_bytes,
        proof.chunk_index,
        &proof.chunk_bytes,
        &proof.merkle_proof,
    ) {
        return Err(BlockError::ProtocolRule("0x76 chunk Merkle proof invalid"));
    }
    let ctx = history.active_chain_hash(expected_height);
    let digest = proof.sign_digest(history.network(), &ctx);
    verify_auth_sig(
        &arch_leaf.auth_pubkey,
        &digest,
        &proof.sig,
        &params_h.enabled_sig_algs,
    )
    .map_err(|_| BlockError::ProtocolRule("0x76 signature invalid"))?;
    Ok(())
}

/// Verify a single `0x78 DA_RECEIPT` signature against `Roster[h - 1]` and expected `manifest_hash`.
pub fn verify_da_receipt(
    history: &dyn BlockHistoryView,
    receipt: &DaReceipt,
    height: u64,
    expected_manifest_hash: Option<&Hash32>,
    valid_archives: &BTreeSet<NodeId>,
) -> Result<(), BlockError> {
    if height == 0 {
        return Err(BlockError::ProtocolRule("0x78 height == 0"));
    }
    if !valid_archives.contains(&receipt.archive_node_id) {
        return Err(BlockError::ProtocolRule(
            "0x78 signer not in valid_archives",
        ));
    }
    if let Some(exp_mh) = expected_manifest_hash
        && &receipt.manifest_hash != exp_mh
    {
        return Err(BlockError::ProtocolRule("0x78 manifest_hash mismatch"));
    }
    let roster_prev = history
        .roster_at(height - 1)
        .ok_or(BlockError::ProtocolRule("0x78 missing prev roster"))?;
    let arch_leaf = roster_prev
        .get(&receipt.archive_node_id)
        .ok_or(BlockError::ProtocolRule("0x78 signer missing from roster"))?;
    let params_h = history.params_at(height);
    let ctx = history.active_chain_hash(height);
    let digest = receipt.sign_digest(history.network(), &ctx);
    verify_auth_sig(
        &arch_leaf.auth_pubkey,
        &digest,
        &receipt.sig,
        &params_h.enabled_sig_algs,
    )
    .map_err(|_| BlockError::ProtocolRule("0x78 signature invalid"))?;
    Ok(())
}

/// Verify fresh proposal `ProposeEvidence` (`SPEC-01 §3.3 & §6.1`) — MUST be called on every
/// `0x61 BLOCK_PROPOSE` with `locked_qc == None`!
///
/// Enforces:
/// 1. Every `tx_cid` in `body.da_confirmed_txs` is backed by `>= min(da_required_copies, M_arch)`
///    distinct valid `0x78 DA_RECEIPT`s from `active_archives[h-1] \ slashed_phase2`.
/// 2. On audit blocks with `ArchivableList[h-1].len() > 0`, every `nid` in
///    `body.passed_archive_nodes` is backed by a valid `0x76 ARCHIVE_AUDIT_PROOF` in `evidence`.
pub fn verify_propose_evidence<F>(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    header: &BlockHeader,
    body: &BlockBody,
    evidence: &ProposeEvidence,
    manifest_hash_lookup: F,
) -> Result<(), BlockError>
where
    F: Fn(&Hash32) -> Option<Hash32>,
{
    let h = header.block_height;
    let params_h = history.params_at(h);

    // Derive Phase 2 slashed set (double signs in this proposal)
    let mut slashed_phase2: BTreeSet<NodeId> = BTreeSet::new();
    for ds in &body.double_sign_slashes {
        slashed_phase2.insert(ds.witness_id);
    }

    // 1. Verify `body.da_confirmed_txs` backed by `>= min(r, M_arch)` distinct valid `0x78` receipts
    if !body.da_confirmed_txs.is_empty() {
        let gas_prev = base_view
            .get_leaf(StateTreeId::Gas, &key_gas_singleton())
            .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
            .ok_or(BlockError::ProtocolRule("missing gas singleton"))?;
        let valid_archives: BTreeSet<NodeId> = gas_prev
            .active_archives_sorted
            .iter()
            .copied()
            .filter(|nid| !slashed_phase2.contains(nid))
            .collect();
        if valid_archives.is_empty() {
            return Err(BlockError::ProtocolRule(
                "da_confirmed_txs non-empty while M_arch == 0",
            ));
        }
        let required = params_h.da_required_copies.min(valid_archives.len());
        let mut by_tx: BTreeMap<Hash32, BTreeSet<NodeId>> = BTreeMap::new();
        for rcpt in &evidence.da_receipts {
            if !body.da_confirmed_txs.contains(&rcpt.tx_cid) {
                continue;
            }
            let exp_mh = manifest_hash_lookup(&rcpt.tx_cid);
            verify_da_receipt(history, rcpt, h, exp_mh.as_ref(), &valid_archives)?;
            by_tx
                .entry(rcpt.tx_cid)
                .or_default()
                .insert(rcpt.archive_node_id);
        }
        for cid in &body.da_confirmed_txs {
            let count = by_tx.get(cid).map_or(0, BTreeSet::len);
            if count < required {
                return Err(BlockError::ProtocolRule(
                    "da_confirmed_tx lacks required distinct valid 0x78 DaReceipts",
                ));
            }
        }
    }

    // 2. Verify `body.passed_archive_nodes` backed by valid `0x76` proofs when `ArchivableList[h-1] > 0`
    if h.is_multiple_of(params_h.archive_audit_interval_blocks)
        && history.archivable_list_len(h - 1) > 0
        && !body.passed_archive_nodes.is_empty()
    {
        let audit_slice = compute_archive_audit_slice(base_view, history, h, &slashed_phase2);
        let mut proven: BTreeSet<NodeId> = BTreeSet::new();
        for proof in &evidence.archive_audits {
            if !body.passed_archive_nodes.contains(&proof.archive_node_id) {
                continue;
            }
            verify_archive_audit_proof(base_view, history, proof, h, &audit_slice)?;
            proven.insert(proof.archive_node_id);
        }
        for nid in &body.passed_archive_nodes {
            if !proven.contains(nid) {
                return Err(BlockError::ProtocolRule(
                    "passed_archive_nodes member missing valid 0x76 ArchiveAuditProof in ProposeEvidence",
                ));
            }
        }
    }

    // 3. Verify `body.node_updates` and non-deferred `GRACEFUL_LEAVE` (`reason == 1`) in
    //    `body.dropped_nodes` are backed by valid `0x32/0x31` `NodeControlEnvelope`s in `evidence.node_controls`.
    if !body.node_updates.is_empty() || body.dropped_nodes.iter().any(|&(_, r)| r == 1) {
        let mut verified_hb: BTreeMap<NodeId, &crate::types::NodeControl> = BTreeMap::new();
        let mut verified_leave: BTreeSet<NodeId> = BTreeSet::new();
        for env in &evidence.node_controls {
            verify_node_control_envelope(history, env, h)?;
            match &env.control {
                crate::types::NodeControl::Heartbeat { .. } => {
                    verified_hb.insert(env.node_id, &env.control);
                }
                crate::types::NodeControl::Leave => {
                    verified_leave.insert(env.node_id);
                }
            }
        }
        for upd in &body.node_updates {
            let Some(crate::types::NodeControl::Heartbeat {
                is_archive,
                supported_foundations,
                supported_features,
                seal_commitment_opt,
            }) = verified_hb.get(&upd.node_id)
            else {
                return Err(BlockError::ProtocolRule(
                    "body.node_updates entry missing valid 0x32 NodeControlEnvelope in ProposeEvidence",
                ));
            };
            if *is_archive != upd.is_archive
                || supported_foundations != &upd.supported_foundations
                || supported_features != &upd.supported_features
                || seal_commitment_opt != &upd.seal_commitment_opt
            {
                return Err(BlockError::ProtocolRule(
                    "body.node_updates payload mismatches 0x32 NodeControlEnvelope",
                ));
            }
        }
        let roster_prev = history
            .roster_at(h.saturating_sub(1))
            .ok_or(BlockError::ProtocolRule("missing prev roster for dropped_nodes check"))?;
        for &(nid, reason) in &body.dropped_nodes {
            if reason == 1 {
                let already_deferred = roster_prev
                    .get(&nid)
                    .is_some_and(|leaf| leaf.leave_deferred);
                if !already_deferred && !verified_leave.contains(&nid) {
                    return Err(BlockError::ProtocolRule(
                        "GRACEFUL_LEAVE in body.dropped_nodes missing valid 0x31 NodeControlEnvelope",
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Standalone cryptographic admission check for `0x80 COMMITTEE_CONFIRM` / `0x81 COMMITTEE_REJECT`
/// `TxExecutionRecord`s BEFORE entering node mempools or triggering Archive DA promotion (`SPEC-01 §3.2`).
pub fn verify_tx_execution_record_for_pool(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    record: &TxExecutionRecord,
    h_next: u64,
) -> Result<(), BlockError> {
    if h_next == 0 {
        return Err(BlockError::ProtocolRule("h_next == 0"));
    }
    let hdr = &record.tx_header;
    let cert = &record.outcome_cert;
    let outcome = &cert.outcome;
    if !hdr.payload_head.is_compile_tx() {
        return Err(BlockError::ProtocolRule("non-compile tx in TxExecutionRecord"));
    }
    let tx_cid = hdr.tx_cid();
    if outcome.tx_cid != tx_cid || outcome.block_ref != hdr.block_ref {
        return Err(BlockError::ProtocolRule("TxExecutionRecord outcome tx_cid/block_ref mismatch"));
    }
    outcome
        .validate_invariants()
        .map_err(|_| BlockError::ProtocolRule("invalid CommitteeOutcome invariants"))?;

    let params_ref = history.params_at(hdr.block_ref);
    if h_next <= hdr.block_ref
        || h_next > hdr.block_ref.saturating_add(params_ref.tx_inclusion_window_blocks)
    {
        return Err(BlockError::ProtocolRule("TxExecutionRecord outside inclusion window"));
    }
    let meta_ref = history
        .block_meta(hdr.block_ref)
        .ok_or(BlockError::ProtocolRule("missing block_ref metadata"))?;
    let roster_ref = history
        .roster_at(hdr.block_ref)
        .ok_or(BlockError::ProtocolRule("missing block_ref roster"))?;
    let chain_ctx_ref = history.active_chain_hash(hdr.block_ref);
    let network = history.network();

    // Verify TxHeader wallet signature (without mutating state)
    let mut scratch = WorkingState::new(base_view);
    let _ = verify_and_consume_wallet_tx(
        &mut scratch,
        hdr,
        network,
        &chain_ctx_ref,
        h_next,
        params_ref.tx_inclusion_window_blocks,
        &params_ref,
    )?;

    let (foundation, cu_declared) = match &hdr.payload_head {
        TxPayloadHead::ProofSubmit {
            foundation,
            compute_units,
            ..
        }
        | TxPayloadHead::ProofPatch {
            foundation,
            compute_units,
            ..
        }
        | TxPayloadHead::GoalCreate {
            foundation,
            compute_units,
            ..
        }
        | TxPayloadHead::GoalDecompose {
            foundation,
            compute_units,
            ..
        } => (foundation.as_str(), *compute_units),
        _ => unreachable!(),
    };
    if cu_declared == 0 || cu_declared > params_ref.max_tx_cu {
        return Err(BlockError::ProtocolRule("compile tx cu_declared out of bounds"));
    }
    let expected_vh = outcome.calc_verdict_hash(network, &history.genesis_hash(), foundation);
    if outcome.verdict_hash != expected_vh {
        return Err(BlockError::ProtocolRule("TxExecutionRecord verdict_hash mismatch"));
    }

    let (valid_pool, required_votes) = select_committee(
        &roster_ref,
        &meta_ref.next_block_seed,
        hdr.block_ref,
        &hdr.sender,
        hdr.seq_num,
        foundation,
        cert.attempt,
        network,
        &params_ref,
    )
    .ok_or(BlockError::ProtocolRule("no valid committee at block_ref"))?;

    if cert.attestations.len() < required_votes {
        return Err(BlockError::ProtocolRule("TxExecutionRecord insufficient attestations"));
    }
    let outcome_hash = outcome.outcome_hash();
    let max_hb_raw = (cu_declared as u64).saturating_mul(params_ref.heartbeats_raw_per_cu);
    let mut prev_checker: Option<NodeId> = None;
    for att in &cert.attestations {
        if let Some(p) = prev_checker
            && p >= att.checker_node_id
        {
            return Err(BlockError::ProtocolRule("attestations not strictly ascending"));
        }
        prev_checker = Some(att.checker_node_id);
        if !valid_pool.contains(&att.checker_node_id) {
            return Err(BlockError::ProtocolRule("attestation signer not in committee pool"));
        }
        if outcome.verdict_kind == crate::types::CommitteeOutcome::VERDICT_PASS
            && att.heartbeats_raw > max_hb_raw
        {
            return Err(BlockError::ProtocolRule("PASS attestation heartbeats_raw > budget"));
        }
        let checker_leaf = roster_ref
            .get(&att.checker_node_id)
            .ok_or(BlockError::ProtocolRule("attestation signer missing from roster"))?;
        let digest = att.reveal_digest(network, &chain_ctx_ref, &tx_cid, cert.attempt, &outcome_hash);
        verify_auth_sig(
            &checker_leaf.auth_pubkey,
            &digest,
            &att.sig,
            &params_ref.enabled_sig_algs,
        )
        .map_err(|_| BlockError::InvalidSignature("TxExecutionRecord attestation sig"))?;
    }
    Ok(())
}

/// Standalone cryptographic admission check for `0x64 LEDGER_TX_FORWARD` (`0x10/0x11/0x21/0x23/0xF0`).
pub fn verify_ledger_tx_header_for_pool(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    tx: &TxHeader,
    h_next: u64,
) -> Result<(), BlockError> {
    if h_next == 0 {
        return Err(BlockError::ProtocolRule("h_next == 0"));
    }
    let tag = tx.payload_head.tag();
    if !matches!(
        tag,
        TAG_TX_PROOF_CHALLENGE
            | crate::types::TAG_TX_QED_TRANSFER
            | crate::types::TAG_TX_NODE_BOND
            | crate::types::TAG_TX_GOAL_SPONSOR
            | TAG_TX_GOAL_COMMIT
            | TAG_TX_DEVNET_AIRDROP
    ) {
        return Err(BlockError::ProtocolRule("non-ledger tx in 0x64"));
    }
    if tag == TAG_TX_PROOF_CHALLENGE {
        return verify_proof_challenge_for_pool(base_view, history, tx, h_next);
    }
    if tag == TAG_TX_DEVNET_AIRDROP && history.network().is_production() {
        return Err(BlockError::ProductionDevnetAirdropForbidden);
    }
    let params_h = history.params_at(h_next);
    let chain_ctx = history.active_chain_hash(h_next);
    let mut scratch = WorkingState::new(base_view);
    let _ = verify_and_consume_wallet_tx(
        &mut scratch,
        tx,
        history.network(),
        &chain_ctx,
        h_next,
        params_h.tx_inclusion_window_blocks,
        &params_h,
    )?;
    Ok(())
}

/// Standalone cryptographic admission check for `0x02 PROOF_CHALLENGE` before queuing into `filed_disputes`.
pub fn verify_proof_challenge_for_pool(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    tx: &TxHeader,
    h_next: u64,
) -> Result<(), BlockError> {
    if h_next == 0 {
        return Err(BlockError::ProtocolRule("h_next == 0"));
    }
    let prev_meta = history
        .block_meta(h_next - 1)
        .ok_or(BlockError::ProtocolRule("0x02 missing prev_meta"))?;
    let mut scratch = WorkingState::new(base_view);
    let pre_roster = load_roster_map(base_view);
    let pre_unbonds = load_unbond_map(base_view);
    let params_h = history.params_at(h_next);
    let chain_ctx = history.active_chain_hash(h_next);
    let dummy_proposer = pre_roster
        .keys()
        .next()
        .copied()
        .unwrap_or([0u8; 32]);
    let dummy_wallet = pre_roster
        .values()
        .next()
        .map(|l| l.reward_wallet)
        .unwrap_or([0u8; 32]);
    let mut burned = 0u64;
    let mut new_arch = Vec::new();
    validate_and_apply_filed_dispute(
        &mut scratch,
        tx,
        history.network(),
        &chain_ctx,
        h_next,
        prev_meta.next_transfer_fee_lemma,
        prev_meta.next_ema_base_rate,
        &dummy_proposer,
        &dummy_wallet,
        &pre_roster,
        &pre_unbonds,
        &params_h,
        &mut burned,
        &mut new_arch,
    )
}

/// Standalone cryptographic verification for `0x55 REVIEW_VOTE` (`SPEC-01 §3.2`).
/// Returns `(selected_panel_nodes, required_review_quorum)` for the case's frozen `panel_height`.
pub fn verify_review_vote_for_pool(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    vote: &ReviewVote,
) -> Result<(Vec<NodeId>, usize), BlockError> {
    let ruling = &vote.ruling;
    let case_key = key_hash32(PREFIX_CASE, &ruling.case_id);
    let case_leaf = base_view
        .get_leaf(StateTreeId::Goals, &case_key)
        .and_then(|raw| CaseLeaf::decode_canonical(&raw).ok())
        .ok_or(BlockError::ProtocolRule("0x55 target case missing"))?;
    if case_leaf.status != CaseLeaf::STATUS_IN_REVIEW {
        return Err(BlockError::ProtocolRule("0x55 case not IN_REVIEW"));
    }
    if ruling.panel_height != case_leaf.panel_height
        || ruling.panel_epoch != case_leaf.panel_epoch
        || ruling.target_tx_cid != case_leaf.target_tx_cid
    {
        return Err(BlockError::ProtocolRule(
            "0x55 ruling panel_height/panel_epoch/target mismatch",
        ));
    }
    match ruling.verdict {
        1 => {
            if ruling.offending_nodes.is_empty() {
                return Err(BlockError::ProtocolRule(
                    "0x55 UPHELD_COMMITTEE_LIE requires non-empty offending_nodes",
                ));
            }
            for w in ruling.offending_nodes.windows(2) {
                if w[0] >= w[1] {
                    return Err(BlockError::ProtocolRule(
                        "0x55 offending_nodes not strictly ascending",
                    ));
                }
            }
            for off in &ruling.offending_nodes {
                if !case_leaf.at_risk_nodes_sorted.contains(off) {
                    return Err(BlockError::ProtocolRule(
                        "0x55 offending_node not in at_risk_nodes_sorted",
                    ));
                }
            }
        }
        2 | 3 => {
            if !ruling.offending_nodes.is_empty() {
                return Err(BlockError::ProtocolRule(
                    "0x55 verdict 2/3 must have empty offending_nodes",
                ));
            }
        }
        _ => return Err(BlockError::ProtocolRule("0x55 invalid verdict")),
    }
    let panel_params = history.params_at(case_leaf.panel_height);
    let panel_roster = history
        .roster_at(case_leaf.panel_height)
        .ok_or(BlockError::ProtocolRule("0x55 missing roster at panel_height"))?;
    let panel_meta = history
        .block_meta(case_leaf.panel_height)
        .ok_or(BlockError::ProtocolRule("0x55 missing meta at panel_height"))?;
    let panel = select_reviewers(
        &panel_roster,
        &panel_meta.next_block_seed,
        case_leaf.panel_height,
        &ruling.case_id,
        case_leaf.panel_epoch,
        &case_leaf.review_foundation,
        &case_leaf.excluded_nodes_sorted,
        &case_leaf.excluded_wallets_sorted,
        &panel_params,
    );
    if !panel.contains(&vote.reviewer_node_id) {
        return Err(BlockError::ProtocolRule(
            "0x55 voter not in selected review panel",
        ));
    }
    let reviewer_leaf = panel_roster
        .get(&vote.reviewer_node_id)
        .ok_or(BlockError::ProtocolRule("0x55 reviewer missing in panel_roster"))?;
    let panel_ctx = history.active_chain_hash(case_leaf.panel_height);
    let digest = vote.sign_digest(history.network(), &panel_ctx);
    verify_auth_sig(
        &reviewer_leaf.auth_pubkey,
        &digest,
        &vote.sig,
        &panel_params.enabled_sig_algs,
    )
    .map_err(|_| BlockError::InvalidSignature("0x55 review vote sig"))?;
    Ok((panel, panel_params.review_quorum))
}

/// Standalone cryptographic admission check for `0x56 REVIEW_CERT` before queuing into `resolved_disputes`.
pub fn verify_review_cert_for_pool(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    cert: &ReviewCert,
    h_next: u64,
) -> Result<(), BlockError> {
    if h_next == 0 {
        return Err(BlockError::ProtocolRule("h_next == 0"));
    }
    let mut scratch = WorkingState::new(base_view);
    let params_h = history.params_at(h_next);
    let mut burned = 0u64;
    let mut slashed = BTreeSet::new();
    validate_and_apply_review_cert(
        &mut scratch,
        history,
        cert,
        h_next,
        &params_h,
        &mut burned,
        &mut slashed,
    )
}

/// Standalone cryptographic admission check for `0x66 DOUBLE_SIGN_REPORT` before queuing into mempool.
pub fn verify_double_sign_report_for_pool(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    report: &DoubleSignReport,
    h_next: u64,
) -> Result<(), BlockError> {
    if h_next == 0 || report.block_height == 0 || report.block_height > h_next {
        return Err(BlockError::ProtocolRule("0x66 invalid block_height"));
    }
    let mut scratch = WorkingState::new(base_view);
    let pre_roster = load_roster_map(base_view);
    let pre_unbonds = load_unbond_map(base_view);
    let params_h = history.params_at(h_next);
    let mut burned = 0u64;
    let mut slashed = BTreeSet::new();
    validate_and_apply_double_sign(
        &mut scratch,
        history,
        report,
        &pre_roster,
        &pre_unbonds,
        h_next,
        &params_h,
        &mut burned,
        &mut slashed,
    )
}

/// Standalone cryptographic verification of `0x31 NODE_LEAVE` / `0x32 NODE_HEARTBEAT` (`SPEC-01 §2`).
pub fn verify_node_control_envelope(
    history: &dyn BlockHistoryView,
    env: &crate::types::NodeControlEnvelope,
    h_next: u64,
) -> Result<(), BlockError> {
    if h_next == 0 || env.version != 1 {
        return Err(BlockError::ProtocolRule("invalid NodeControlEnvelope version/height"));
    }
    // SPEC-01 §2.0: `h ∈ [block_ref + 1, block_ref + 2]`
    if h_next < env.block_ref.saturating_add(1) || h_next > env.block_ref.saturating_add(2) {
        return Err(BlockError::ProtocolRule("NodeControlEnvelope block_ref out of [h-2, h-1]"));
    }
    let roster_prev = history
        .roster_at(h_next - 1)
        .ok_or(BlockError::ProtocolRule("missing prev roster for NodeControlEnvelope"))?;
    let leaf = roster_prev
        .get(&env.node_id)
        .ok_or(BlockError::ProtocolRule("NodeControlEnvelope signer not in Roster[h-1]"))?;
    if let crate::types::NodeControl::Heartbeat {
        is_archive,
        supported_foundations,
        supported_features,
        seal_commitment_opt,
    } = &env.control
    {
        if !*is_archive && seal_commitment_opt.is_some() {
            return Err(BlockError::ProtocolRule(
                "0x32 non-archive must have seal_commitment_opt == None",
            ));
        }
        if let Some(c) = seal_commitment_opt
            && c.sealed_sectors == 0
        {
            return Err(BlockError::ProtocolRule("0x32 sealed_sectors == 0"));
        }
        if supported_foundations.is_empty() || supported_foundations.len() > 4 {
            return Err(BlockError::ProtocolRule("0x32 supported_foundations must be 1..=4"));
        }
        for w in supported_foundations.windows(2) {
            if w[0] >= w[1] {
                return Err(BlockError::ProtocolRule(
                    "0x32 supported_foundations not strictly ascending",
                ));
            }
        }
        if supported_features.len() > 32 {
            return Err(BlockError::ProtocolRule("0x32 supported_features > 32"));
        }
        for (idx, &fid) in supported_features.iter().enumerate() {
            if fid == 0 {
                return Err(BlockError::ProtocolRule("0x32 lip_id == 0"));
            }
            if idx > 0 && supported_features[idx - 1] >= fid {
                return Err(BlockError::ProtocolRule(
                    "0x32 supported_features not strictly ascending",
                ));
            }
        }
    }
    let params_h = history.params_at(h_next);
    let ctx = history.active_chain_hash(h_next);
    let digest = env.sign_digest(history.network(), &ctx);
    verify_auth_sig(&leaf.auth_pubkey, &digest, &env.sig, &params_h.enabled_sig_algs)
        .map_err(|_| BlockError::InvalidSignature("0x31/0x32 NodeControlEnvelope sig"))?;
    Ok(())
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
    if filter_invalid_compile_txs && !body.executed_tx_refs.is_empty() {
        // Isolate Phase 0..3 first, then dry-run compile txs sequentially so any PASS invalidated
        // by Phase 2 revocations or earlier conflicting txs is cleanly dropped with 0 fee/seq/DA/CU (T-1)!
        let mut accepted_refs = Vec::new();
        let mut candidate_body = body.clone();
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
        // Filter `da_confirmed_txs` to only CIDs that actually exist in 0x11 (pre-existing or accepted)
        let accepted_set: BTreeSet<Hash32> = accepted_refs.iter().map(|(c, _)| *c).collect();
        body.executed_tx_refs = accepted_refs;
        body.da_confirmed_txs.retain(|cid| {
            accepted_set.contains(cid)
                || base_view
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, cid))
                    .is_some()
        });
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

// ---------------------------------------------------------------------------
// Phase 2 Helper Implementations (`0x66`, `0x56`, `0x02`)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn validate_and_apply_double_sign(
    state: &mut WorkingState<'_>,
    history: &dyn BlockHistoryView,
    report: &DoubleSignReport,
    pre_roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    pre_unbonds: &BTreeMap<NodeId, UnbondLeaf>,
    h: u64,
    params_h: &ProtocolParams,
    burned: &mut Lemma,
    slashed_phase2: &mut BTreeSet<NodeId>,
) -> Result<(), BlockError> {
    if report.block_height == 0 || report.block_height > h {
        return Err(BlockError::ProtocolRule("0x66 block_height out of range"));
    }
    // Check idempotency key `0x06 || fact_hash`
    let fact_hash = calc_double_sign_fact_hash(
        &report.witness_id,
        report.block_height,
        report.round,
        report.step,
    );
    let fact_key = key_hash32(PREFIX_DOUBLE_SIGN_FACT, &fact_hash);
    if state.get_leaf(StateTreeId::Roster, &fact_key).is_some() {
        return Err(BlockError::ProtocolRule("duplicate 0x66 double-sign fact"));
    }

    // Verify canonical ordering `vote_a.header_hash < vote_b.header_hash` (`F1`)
    if report.vote_a.block_height != report.block_height
        || report.vote_b.block_height != report.block_height
        || report.vote_a.round != report.round
        || report.vote_b.round != report.round
        || report.vote_a.witness_id != report.witness_id
        || report.vote_b.witness_id != report.witness_id
    {
        return Err(BlockError::ProtocolRule("0x66 vote fields mismatch report"));
    }
    if !double_sign_header_lt(&report.vote_a.header_hash_opt, &report.vote_b.header_hash_opt) {
        return Err(BlockError::ProtocolRule("0x66 votes not in canonical CBOR order"));
    }

    // Verify witness_id was in `select_witnesses(block_height)`
    let bh_prev = report.block_height - 1;
    let hist_roster = history
        .roster_at(bh_prev)
        .ok_or(BlockError::ProtocolRule("missing roster for 0x66 block_height - 1"))?;
    let hist_meta = history
        .block_meta(bh_prev)
        .ok_or(BlockError::ProtocolRule("missing meta for 0x66 block_height - 1"))?;
    let hist_params = history.params_at(report.block_height);
    let witnesses = select_witnesses(
        &hist_roster,
        &hist_meta.next_block_seed,
        report.block_height,
        &hist_params,
    );
    if !witnesses.contains(&report.witness_id) {
        return Err(BlockError::ProtocolRule("0x66 witness_id not in witnesses(block_height)"));
    }

    // Lookup witness pubkey (0x01 -> 0x02 -> hist_roster)
    let witness_pk = pre_roster
        .get(&report.witness_id)
        .map(|r| r.auth_pubkey.clone())
        .or_else(|| pre_unbonds.get(&report.witness_id).map(|u| u.auth_pubkey.clone()))
        .or_else(|| hist_roster.get(&report.witness_id).map(|r| r.auth_pubkey.clone()))
        .ok_or(BlockError::ProtocolRule("0x66 witness pubkey not found"))?;

    let network = history.network();
    let vote_ctx = history.active_chain_hash(report.block_height);
    let (da, db) = match report.step {
        1 => (
            report.vote_a.prevote_digest(network, &vote_ctx),
            report.vote_b.prevote_digest(network, &vote_ctx),
        ),
        2 => (
            report.vote_a.precommit_digest(network, &vote_ctx),
            report.vote_b.precommit_digest(network, &vote_ctx),
        ),
        _ => return Err(BlockError::ProtocolRule("0x66 invalid step")),
    };
    verify_auth_sig(
        &witness_pk,
        &da,
        &report.vote_a.sig,
        &hist_params.enabled_sig_algs,
    )
        .map_err(|_| BlockError::InvalidSignature("0x66 vote_a sig"))?;
    verify_auth_sig(
        &witness_pk,
        &db,
        &report.vote_b.sig,
        &hist_params.enabled_sig_algs,
    )
        .map_err(|_| BlockError::InvalidSignature("0x66 vote_b sig"))?;

    // Verify whistleblower signature & resolve reward wallet (`Roster[h-1] -> 0x02[h-1] -> Roster[bh-1]`)
    let (wb_pk, wb_wallet) = pre_roster
        .get(&report.whistleblower_node_id)
        .map(|r| (r.auth_pubkey.clone(), r.reward_wallet))
        .or_else(|| {
            pre_unbonds
                .get(&report.whistleblower_node_id)
                .map(|u| (u.auth_pubkey.clone(), u.reward_wallet))
        })
        .or_else(|| {
            hist_roster
                .get(&report.whistleblower_node_id)
                .map(|r| (r.auth_pubkey.clone(), r.reward_wallet))
        })
        .ok_or(BlockError::ProtocolRule("0x66 whistleblower node not found"))?;

    let wb_ctx = history.active_chain_hash(h);
    let wb_digest = report.whistleblower_digest(network, &wb_ctx);
    verify_auth_sig(
        &wb_pk,
        &wb_digest,
        &report.whistleblower_sig,
        &params_h.enabled_sig_algs,
    )
        .map_err(|_| BlockError::InvalidSignature("0x66 whistleblower sig"))?;

    // Record idempotency key, slash all balances, 50% bounty -> whistleblower_wallet, remainder burned
    state.put_typed(StateTreeId::Roster, fact_key, &U64Leaf(h));
    let slashed = slash_node_balances(state, &report.witness_id, h);
    slashed_phase2.insert(report.witness_id);

    let (bounty, burn_amt) = calc_slash_split(slashed);
    *burned = burned.saturating_add(burn_amt);
    if bounty > 0 {
        let mut w = state.get_wallet(&wb_wallet);
        w.balance = w.balance.saturating_add(bounty);
        state.put_wallet(&wb_wallet, &w);
    }
    Ok(())
}

fn validate_and_apply_review_cert(
    state: &mut WorkingState<'_>,
    history: &dyn BlockHistoryView,
    cert: &ReviewCert,
    h: u64,
    params_h: &ProtocolParams,
    burned: &mut Lemma,
    slashed_phase2: &mut BTreeSet<NodeId>,
) -> Result<(), BlockError> {
    let ruling = &cert.ruling;
    let case_key = key_hash32(PREFIX_CASE, &ruling.case_id);
    let mut case_leaf = state
        .get_typed::<CaseLeaf>(StateTreeId::Goals, &case_key)
        .ok_or(BlockError::ProtocolRule("0x56 target case missing"))?;

    if case_leaf.status != CaseLeaf::STATUS_IN_REVIEW {
        return Err(BlockError::ProtocolRule("0x56 case not IN_REVIEW"));
    }
    if ruling.panel_height != case_leaf.panel_height
        || ruling.panel_epoch != case_leaf.panel_epoch
        || ruling.target_tx_cid != case_leaf.target_tx_cid
    {
        return Err(BlockError::ProtocolRule(
            "0x56 ruling panel_height/panel_epoch/target mismatch",
        ));
    }

    // L-3: active panel parameters frozen at `case.panel_height`!
    let panel_params = history.params_at(case_leaf.panel_height);
    let panel_roster = history
        .roster_at(case_leaf.panel_height)
        .ok_or(BlockError::ProtocolRule("missing roster at panel_height"))?;
    let panel_meta = history
        .block_meta(case_leaf.panel_height)
        .ok_or(BlockError::ProtocolRule("missing meta at panel_height"))?;
    let panel = select_reviewers(
        &panel_roster,
        &panel_meta.next_block_seed,
        case_leaf.panel_height,
        &ruling.case_id,
        case_leaf.panel_epoch,
        &case_leaf.review_foundation,
        &case_leaf.excluded_nodes_sorted,
        &case_leaf.excluded_wallets_sorted,
        &panel_params,
    );
    if cert.votes.len() < panel_params.review_quorum {
        return Err(BlockError::ProtocolRule("0x56 insufficient review votes"));
    }

    let network = history.network();
    let panel_ctx = history.active_chain_hash(case_leaf.panel_height);
    let mut prev_nid: Option<NodeId> = None;
    let mut voter_wallets: Vec<(NodeId, WalletId)> = Vec::with_capacity(cert.votes.len());

    for (nid, sig) in &cert.votes {
        if let Some(p) = prev_nid
            && p >= *nid
        {
            return Err(BlockError::ProtocolRule("0x56 votes not strictly ascending"));
        }
        prev_nid = Some(*nid);
        if !panel.contains(nid) {
            return Err(BlockError::ProtocolRule("0x56 voter not in selected review panel"));
        }
        let reviewer_leaf = panel_roster
            .get(nid)
            .ok_or(BlockError::ProtocolRule("0x56 reviewer missing in panel_roster"))?;
        let digest = ruling.vote_digest(network, &panel_ctx, nid);
        verify_auth_sig(
            &reviewer_leaf.auth_pubkey,
            &digest,
            sig,
            &panel_params.enabled_sig_algs,
        )
            .map_err(|_| BlockError::InvalidSignature("0x56 review vote sig"))?;
        voter_wallets.push((*nid, reviewer_leaf.reward_wallet));
    }

    let bond = case_leaf.bond_lemma;
    case_leaf.bond_lemma = 0;

    match ruling.verdict {
        1 | 2 => {
            // 1 = UPHELD_COMMITTEE_LIE, 2 = UPHELD_KERNEL_OR_EXPORT_BUG
            if ruling.verdict == 1 {
                if ruling.offending_nodes.is_empty() {
                    return Err(BlockError::ProtocolRule(
                        "UPHELD_COMMITTEE_LIE requires non-empty offending_nodes",
                    ));
                }
                for w in ruling.offending_nodes.windows(2) {
                    if w[0] >= w[1] {
                        return Err(BlockError::ProtocolRule(
                            "offending_nodes not strictly ascending",
                        ));
                    }
                }
                for off in &ruling.offending_nodes {
                    if !case_leaf.at_risk_nodes_sorted.contains(off) {
                        return Err(BlockError::ProtocolRule(
                            "offending_node not in case.at_risk_nodes_sorted",
                        ));
                    }
                }
                let mut total_slashed: Lemma = 0;
                for off in &ruling.offending_nodes {
                    total_slashed =
                        total_slashed.saturating_add(slash_node_balances(state, off, h));
                    slashed_phase2.insert(*off);
                }
                let (bounty, burn_amt) = calc_slash_split(total_slashed);
                *burned = burned.saturating_add(burn_amt);
                if bounty > 0 {
                    let mut pw = state.get_wallet(&case_leaf.payout_wallet);
                    pw.balance = pw.balance.saturating_add(bounty);
                    state.put_wallet(&case_leaf.payout_wallet, &pw);
                }
                case_leaf.status = CaseLeaf::STATUS_UPHELD_LIE;
            } else {
                case_leaf.status = CaseLeaf::STATUS_UPHELD_BUG;
            }
            state.put_typed(StateTreeId::Goals, case_key, &case_leaf);

            // Refund challenge bond in full to challenger
            if bond > 0 {
                let mut ch_w = state.get_wallet(&case_leaf.challenger);
                ch_w.balance = ch_w.balance.saturating_add(bond);
                state.put_wallet(&case_leaf.challenger, &ch_w);
            }

            // Apply upheld effect to either 0x15 (FALSE_REJECT_PROOF) or 0x11 (confirmed stub)
            let rej_key = key_hash32(PREFIX_REJECT, &case_leaf.target_tx_cid);
            if let Some(mut rej) = state.get_typed::<RejectLeaf>(StateTreeId::Stubs, &rej_key) {
                rej.reject_kind = 0; // REVOKED_FALSE_REJECT
                state.put_typed(StateTreeId::Stubs, rej_key, &rej);
            } else {
                let stub_key = key_hash32(PREFIX_STUB, &case_leaf.target_tx_cid);
                if let Some(mut target_stub) =
                    state.get_typed::<StubLeaf>(StateTreeId::Stubs, &stub_key)
                {
                    target_stub.orig_revoked = true;
                    target_stub.status = StubLeaf::STATUS_REVOKED_UNSOUND;
                    let is_patch = target_stub.tx_kind == TAG_TX_PROOF_PATCH;
                    state.put_typed(StateTreeId::Stubs, stub_key, &target_stub);

                    // C03: if revoking a patch, only clear `active_patch_cid_opt` on roots still pointing to THIS patch!
                    if is_patch {
                        let all_stubs = goals::load_all_stubs(state);
                        for (root_cid, mut root) in all_stubs {
                            if root.active_patch_cid_opt == Some(case_leaf.target_tx_cid) {
                                root.active_patch_cid_opt = None;
                                state.put_typed(
                                    StateTreeId::Stubs,
                                    key_hash32(PREFIX_STUB, &root_cid),
                                    &root,
                                );
                            }
                        }
                    }
                    let bad_stubs = recompute_stub_dag(state);
                    apply_upheld_revocation_to_goals(
                        state,
                        &case_leaf.target_tx_cid,
                        &bad_stubs,
                        &ruling.case_id,
                    );
                }
            }
        }
        3 => {
            // DISMISSED
            case_leaf.status = CaseLeaf::STATUS_DISMISSED;
            state.put_typed(StateTreeId::Goals, case_key, &case_leaf);
            remove_blocking_case(state, &ruling.case_id);
            let (rev_pool, burn_amt) = calc_dismissed_challenge_split(bond);
            *burned = burned.saturating_add(burn_amt);
            let shares = distribute_divmod(rev_pool, voter_wallets.len());
            for ((nid, rw), share) in voter_wallets.iter().zip(shares) {
                credit_node_reward(state, nid, rw, share, h, params_h, burned);
            }
        }
        _ => return Err(BlockError::ProtocolRule("invalid 0x56 ruling verdict")),
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_and_apply_filed_dispute(
    state: &mut WorkingState<'_>,
    hdr: &TxHeader,
    network: Network,
    chain_ctx: &Hash32,
    h: u64,
    current_transfer_fee: Lemma,
    ema_prev: Lemma,
    orig_proposer_id: &NodeId,
    proposer_wallet: &WalletId,
    pre_roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    pre_unbonds: &BTreeMap<NodeId, UnbondLeaf>,
    params_h: &ProtocolParams,
    burned: &mut Lemma,
    new_archivable_disputes: &mut Vec<ArchivableItem>,
) -> Result<(), BlockError> {
    let TxPayloadHead::ProofChallenge {
        challenge_kind,
        target_tx_cid,
        foundation,
        max_bond_lemma,
        max_fee_lemma,
        content_manifest,
    } = &hdr.payload_head
    else {
        return Err(BlockError::ProtocolRule("non-0x02 tx in filed_disputes"));
    };

    if *max_fee_lemma < current_transfer_fee {
        return Err(BlockError::ProtocolRule("0x02 max_fee_lemma < current_transfer_fee"));
    }

    // Ensure at most 1 active pending/in-review case per target_tx_cid & compute monotonic case_nonce
    let existing_cases = load_all_cases(state);
    let mut case_nonce: u32 = 0;
    for c in existing_cases.values() {
        if &c.target_tx_cid == target_tx_cid {
            if c.is_active() {
                return Err(BlockError::ProtocolRule(
                    "target_tx_cid already has an active dispute case",
                ));
            }
            case_nonce = case_nonce.max(c.case_nonce + 1);
        }
    }

    // Self-contained lookup from S[h-1] (0x11 for kinds 1..=4, 0x15 for kind 5)
    let (target_cu, at_risk_nodes_sorted, is_stub_target) = match *challenge_kind {
        1..=4 => {
            let stub = state
                .get_typed::<StubLeaf>(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, target_tx_cid))
                .ok_or(BlockError::ProtocolRule("0x02 target stub missing in 0x11"))?;
            if !matches!(
                stub.tx_kind,
                TAG_TX_PROOF_SUBMIT | TAG_TX_PROOF_PATCH | TAG_TX_GOAL_DECOMPOSE
            ) {
                return Err(BlockError::ProtocolRule("0x02 target tx_kind not challengeable"));
            }
            if stub.status == StubLeaf::STATUS_REVOKED_UNSOUND {
                return Err(BlockError::ProtocolRule("0x02 target already REVOKED_UNSOUND"));
            }
            (stub.cu_declared, stub.signers_sorted, true)
        }
        5 => {
            let rej = state
                .get_typed::<RejectLeaf>(
                    StateTreeId::Stubs,
                    &key_hash32(PREFIX_REJECT, target_tx_cid),
                )
                .ok_or(BlockError::ProtocolRule("0x02 kind=5 target missing in 0x15"))?;
            if !(1..=5).contains(&rej.reject_kind) {
                return Err(BlockError::ProtocolRule(
                    "0x02 kind=5 only valid for reject_kind 1..=5",
                ));
            }
            (rej.cu_declared, rej.signers_sorted, false)
        }
        _ => return Err(BlockError::ProtocolRule("invalid 0x02 challenge_kind")),
    };

    let required_bond = calc_required_challenge_bond(target_cu, ema_prev, params_h);
    if *max_bond_lemma < required_bond {
        return Err(BlockError::ProtocolRule("0x02 max_bond_lemma < required_bond"));
    }

    // Verify sig, consume 64-slot window, debit fee + bond
    let mut wallet = verify_and_consume_wallet_tx(
        state,
        hdr,
        network,
        chain_ctx,
        h,
        params_h.tx_inclusion_window_blocks,
        params_h,
    )?;
    let total_debit = current_transfer_fee
        .checked_add(required_bond)
        .ok_or(BlockError::ProtocolRule("0x02 debit overflow"))?;
    if wallet.balance < total_debit {
        return Err(BlockError::ProtocolRule("insufficient balance for 0x02 challenge"));
    }
    wallet.balance -= total_debit;
    state.put_wallet(&hdr.sender, &wallet);

    // Fee routing (does NOT count toward U_tr!)
    route_direct_ledger_fee(
        state,
        current_transfer_fee,
        orig_proposer_id,
        proposer_wallet,
        h,
        params_h,
        burned,
    );

    // Build excluded_wallets_sorted from signers in Roster[h-1] U 0x02[h-1] + challenger
    let mut excl_wallets = BTreeSet::new();
    excl_wallets.insert(hdr.sender);
    for nid in &at_risk_nodes_sorted {
        if let Some(r) = pre_roster.get(nid) {
            excl_wallets.insert(r.reward_wallet);
        }
        if let Some(u) = pre_unbonds.get(nid) {
            excl_wallets.insert(u.reward_wallet);
        }
    }

    let case_id = calc_case_id(target_tx_cid, case_nonce);
    let case_leaf = CaseLeaf {
        target_tx_cid: *target_tx_cid,
        case_nonce,
        filed_block: h,
        panel_height: 0,
        panel_epoch: 0,
        review_foundation: foundation.clone(),
        challenger: hdr.sender,
        payout_wallet: hdr.sender,
        at_risk_nodes_sorted: at_risk_nodes_sorted.clone(),
        excluded_nodes_sorted: at_risk_nodes_sorted,
        excluded_wallets_sorted: excl_wallets.into_iter().collect(),
        bond_lemma: required_bond,
        status: CaseLeaf::STATUS_PENDING_PANEL,
    };
    state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_CASE, &case_id), &case_leaf);

    if is_stub_target {
        propagate_blocking_case(state, target_tx_cid, &case_id);
    }

    // Append role=5 evidence blobs to ArchivableList[h]
    let tx_cid = hdr.tx_cid();
    for (idx, b) in content_manifest.iter().enumerate() {
        if b.role == 5 {
            new_archivable_disputes.push(ArchivableItem {
                tx_cid,
                blob_index: idx as u16,
                content_role: b.role,
                raw_bytes: b.raw_bytes,
                chunk_root: b.chunk_root,
            });
        }
    }
    Ok(())
}
