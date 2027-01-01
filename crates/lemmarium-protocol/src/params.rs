//! `ProtocolParams::MAINNET_V1`, `Genesis` (7-slot production / 7-or-8-slot Devnet),
//! and deterministic `State[0]` initialization (`SPEC-01 §5.1`).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lemmarium_crypto::{
    AuthPubKey, DEFAULT_ENABLED_SEED_ALGS, DEFAULT_ENABLED_SIG_ALGS, Hash32, NodeId, SeedPubKey,
    WalletId, sha256, validate_seed_pubkey,
};

use crate::LEMMA_PER_QED;
use crate::cbor::{CanonicalCbor, CborError, CborValue, encode_cbor};
use crate::fec::{MAX_BLOCK_BODY_BYTES, MAX_INLINE_BLOCK_BODY_BYTES};
use crate::merkle::{jmt_root, merkle_root};
use crate::types::{Lemma, Network};

pub const MIN_BASE_RATE_LEMMA: Lemma = 1_000_000; // 0.001 QED/CU permanent floor
pub const MAX_BASE_RATE_LEMMA: Lemma = 100 * LEMMA_PER_QED; // 100 QED/CU ceiling
pub const MIN_EARNED_BOND_FLOOR_LEMMA: Lemma = 25 * LEMMA_PER_QED; // Production immutable floor
pub const EXPORT_PROFILE_PROP_ONLY: u8 = 0;
pub const EXPORT_PROFILE_SLIM_ROUTE_C: u8 = 1;
pub const MAX_GOAL_DEPTH: u8 = 16;

/// Maximum canonical CBOR byte length of `GenesisConfig` (`128 KiB`, `SPEC-01:706`).
pub const MAX_GENESIS_CBOR_BYTES: usize = 128 * 1024;
/// Maximum compressed byte length of `genesis-goals.cbor.zst` (`1 MiB`, `SPEC-01:707`).
pub const MAX_GENESIS_GOALS_ZSTD_BYTES: usize = 1024 * 1024;
/// Maximum decompressed canonical CBOR byte length of `genesis-goals.cbor.zst` (`16 MiB`, `SPEC-01:707`).
pub const MAX_GENESIS_GOALS_RAW_BYTES: usize = 16 * 1024 * 1024;
/// Minimum escrow per `GenesisGoalEntry` (`1 QED = 1_000_000_000 lemma`, `SPEC-01:707`).
pub const MIN_GENESIS_GOAL_ESCROW_LEMMA: Lemma = LEMMA_PER_QED;
/// Minimum raw Lean statement length per `GenesisGoalEntry` (`1 B`, `SPEC-01:707`).
pub const MIN_GENESIS_GOAL_STATEMENT_BYTES: usize = 1;
/// Maximum raw Lean statement length per `GenesisGoalEntry` (`32 KiB`, `SPEC-01:707`).
pub const MAX_GENESIS_GOAL_STATEMENT_BYTES: usize = 32_768;
/// Maximum `blocks_per_epoch` permitted in `DevnetOverrides` (`100_000_000`, `SPEC-01:706`).
pub const MAX_DEVNET_BLOCKS_PER_EPOCH: u64 = 100_000_000;
/// Maximum `36 * goal_commit_window_blocks` span permitted in `DevnetOverrides` (`100_000`, `SPEC-01:706`).
pub const MAX_DEVNET_COMMIT_WINDOW_SPAN: u64 = 100_000;

/// Full client-embedded protocol parameter set (`SPEC-01 §5.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolParams {
    pub allow_single_node_bootstrap: bool,
    pub min_genesis_nodes: usize,
    pub steady_witness_count: usize,
    pub committee_size_m: usize,
    pub committee_quorum_k: usize,
    pub review_panel_size: usize,
    pub review_quorum: usize,
    pub nominal_lanes_per_node: usize,
    pub block_duration_sec: u64,
    pub tx_inclusion_window_blocks: u64,
    pub blocks_per_epoch: u64,
    pub lease_expiry_blocks: u64,
    pub medium_goal_delay_blocks: u64,
    pub flagship_delay_blocks: u64,
    pub goal_commit_window_blocks: u64,
    pub commit_base_deposit_lemma: Lemma,
    pub commit_per_block_deposit_lemma: Lemma,
    pub commit_base_ppm: u64,
    pub commit_per_block_ppm: u64,
    pub challenge_min_bond_lemma: Lemma,
    pub challenge_cu_multiplier: u64,
    pub storage_min_rate_per_kib_lemma: Lemma,
    pub transfer_base_fee_lemma: Lemma,
    pub feature_lockin_threshold_bps: u16,
    pub feature_grace_epochs: u64,
    pub earned_bond_floor_lemma: Lemma,
    pub earned_bond_ratio_bps: u16,
    pub reward_bucket_blocks: u64,
    pub max_tx_cu: u16,
    pub wall_clock_min_sec: u64,
    pub wall_clock_base_ms_per_cu: u64,
    pub wall_clock_slack_bps: u16,
    pub archive_audit_interval_blocks: u64,
    pub seal_sector_chunks: u32,
    pub seal_sloth_rounds: u16,
    pub seal_grace_blocks: u64,
    pub heartbeats_raw_per_cu: u64,
    pub max_lane_rss_mib: u32,
    pub max_top_level_decls: usize,
    pub export_profile: u8,
    pub enabled_sig_algs: Vec<u8>,
    pub enabled_seed_algs: Vec<u8>,
    pub max_block_header_bytes: usize,
    pub max_block_body_bytes: usize,
    pub max_block_finalized_bytes: usize,
    pub max_block_announce_gossip_bytes: usize,
    pub max_inline_block_body_bytes: usize,
    pub max_propose_frame_bytes: usize,
    pub repropose_reserve_bytes: usize,
    pub max_tx_header_bytes: usize,
    pub max_tx_envelope_bytes: usize,
    pub max_confirm_frame_bytes: usize,
    pub max_reject_frame_bytes: usize,
    pub max_review_cert_bytes: usize,
    pub max_executed_txs_per_block: usize,
    pub max_ledger_txs_per_block: usize,
    pub transfer_target_per_block: usize,
    pub max_joins_per_block: usize,
    pub max_node_updates_per_block: usize,
    pub max_archive_audits_per_block: usize,
    pub max_da_receipts_per_block: usize,
    pub max_disputes_per_block: usize,
    pub da_required_copies: usize,
    pub archive_da_stipend_lemma: Lemma,
    pub archive_da_reward_sample_k: usize,
    pub panel_timeout_blocks: u64,
}

impl ProtocolParams {
    /// Official Mainnet & Testnet V1 protocol parameters (`SPEC-01 §5.1 v1.0.0-rc17`).
    pub fn mainnet_v1() -> Self {
        Self {
            allow_single_node_bootstrap: false,
            min_genesis_nodes: 4,
            steady_witness_count: 5,
            committee_size_m: 3,
            committee_quorum_k: 2,
            review_panel_size: 5,
            review_quorum: 4,
            nominal_lanes_per_node: 2,
            block_duration_sec: 60,
            tx_inclusion_window_blocks: 15,
            blocks_per_epoch: 1_440,
            lease_expiry_blocks: 30,
            medium_goal_delay_blocks: 10,
            flagship_delay_blocks: 60,
            goal_commit_window_blocks: 10,
            commit_base_deposit_lemma: 10 * LEMMA_PER_QED,
            commit_per_block_deposit_lemma: 400_000_000,
            commit_base_ppm: 500,
            commit_per_block_ppm: 10,
            challenge_min_bond_lemma: 10 * LEMMA_PER_QED,
            challenge_cu_multiplier: 14,
            storage_min_rate_per_kib_lemma: 500_000,
            transfer_base_fee_lemma: 2_000_000,
            feature_lockin_threshold_bps: 8_000,
            feature_grace_epochs: 3,
            earned_bond_floor_lemma: MIN_EARNED_BOND_FLOOR_LEMMA,
            earned_bond_ratio_bps: 5_000,
            reward_bucket_blocks: 60,
            max_tx_cu: 300,
            wall_clock_min_sec: 120,
            wall_clock_base_ms_per_cu: 2_041,
            wall_clock_slack_bps: 2_000,
            archive_audit_interval_blocks: 5,
            seal_sector_chunks: 8_192, // 32 MiB = 1,048,576 × 32 B DRG nodes (`rc17`)
            seal_sloth_rounds: 20,     // ~140s seal / ~0.5s decode / ~3µs verify (`rc17`)
            seal_grace_blocks: 10,     // 10-block sealing grace window (`rc17`)
            heartbeats_raw_per_cu: 20_000_000,
            max_lane_rss_mib: 6_144,
            max_top_level_decls: 128,
            export_profile: EXPORT_PROFILE_PROP_ONLY,
            enabled_sig_algs: DEFAULT_ENABLED_SIG_ALGS.to_vec(),
            enabled_seed_algs: DEFAULT_ENABLED_SEED_ALGS.to_vec(),
            max_block_header_bytes: 512,
            max_block_body_bytes: MAX_BLOCK_BODY_BYTES,
            max_block_finalized_bytes: 4 * 1024 * 1024,
            max_block_announce_gossip_bytes: 32 * 1024,
            max_inline_block_body_bytes: MAX_INLINE_BLOCK_BODY_BYTES,
            max_propose_frame_bytes: 8 * 1024 * 1024,
            repropose_reserve_bytes: 16 * 1024,
            max_tx_header_bytes: 16 * 1024,
            max_tx_envelope_bytes: 128 * 1024,
            max_confirm_frame_bytes: 256 * 1024,
            max_reject_frame_bytes: 64 * 1024,
            max_review_cert_bytes: 32 * 1024,
            max_executed_txs_per_block: 512,
            max_ledger_txs_per_block: 2_048,
            transfer_target_per_block: 1_024,
            max_joins_per_block: 16,
            max_node_updates_per_block: 512,
            max_archive_audits_per_block: 256,
            max_da_receipts_per_block: 512,
            max_disputes_per_block: 64,
            da_required_copies: 2,
            archive_da_stipend_lemma: LEMMA_PER_QED,
            archive_da_reward_sample_k: 16,
            panel_timeout_blocks: 30,
        }
    }

    /// Devnet V1 defaults: strictly aligned with Mainnet V1 (`export_profile = 0 [PROP_ONLY]`,
    /// `seal_grace_blocks = 10`, `block_duration_sec = 60`, `earned_bond_floor_lemma = 25 QED`,
    /// etc.), differing ONLY in the shorter 1-hour epoch (`blocks_per_epoch = 60`).
    /// Single-node bootstrap or custom test cadence is opted into explicitly via genesis
    /// `devnet_overrides`.
    pub fn devnet_v1() -> Self {
        let mut p = Self::mainnet_v1();
        p.blocks_per_epoch = 60;
        p
    }

    #[inline]
    pub const fn max_commit_window_blocks(&self) -> u64 {
        36 * self.goal_commit_window_blocks
    }

    #[inline]
    pub const fn effective_reward_bucket_blocks(&self) -> u64 {
        if self.reward_bucket_blocks < self.blocks_per_epoch {
            self.reward_bucket_blocks
        } else {
            self.blocks_per_epoch
        }
    }

    /// Validate protocol parameter safety invariants (`SPEC-01 §5.1`, Phase 1 LIP activation).
    pub fn validate_invariants(&self, network: Network) -> Result<(), &'static str> {
        if self.blocks_per_epoch == 0 {
            return Err("blocks_per_epoch must be >= 1");
        }
        if self.tx_inclusion_window_blocks < 1 {
            return Err("tx_inclusion_window_blocks must be >= 1");
        }
        if self.reward_bucket_blocks < 1 || self.reward_bucket_blocks > self.blocks_per_epoch {
            return Err("reward_bucket_blocks must be in 1..=blocks_per_epoch");
        }
        if !(1_000..=10_000).contains(&self.earned_bond_ratio_bps) {
            return Err("earned_bond_ratio_bps must be in 1_000..=10_000");
        }
        if !(1..=1_024).contains(&self.archive_da_reward_sample_k) {
            return Err("archive_da_reward_sample_k must be in 1..=1_024");
        }
        if !(500..=10_000).contains(&self.wall_clock_slack_bps) {
            return Err("wall_clock_slack_bps must be in 500..=10_000");
        }
        if self.review_quorum < 1 || self.review_panel_size < self.review_quorum {
            return Err("review_panel_size must be >= review_quorum >= 1");
        }
        if self.committee_quorum_k < 1 || self.committee_size_m < self.committee_quorum_k {
            return Err("committee_size_m must be >= committee_quorum_k >= 1");
        }
        if self.archive_audit_interval_blocks == 0 {
            return Err("archive_audit_interval_blocks must be >= 1");
        }
        if self.max_archive_audits_per_block == 0 {
            return Err("max_archive_audits_per_block must be >= 1");
        }
        if self.da_required_copies == 0 {
            return Err("da_required_copies must be >= 1");
        }
        if self.panel_timeout_blocks == 0 {
            return Err("panel_timeout_blocks must be >= 1");
        }
        if self.export_profile > EXPORT_PROFILE_SLIM_ROUTE_C {
            return Err("invalid export_profile");
        }
        if network.is_production() {
            if self.earned_bond_floor_lemma < MIN_EARNED_BOND_FLOOR_LEMMA {
                return Err("earned_bond_floor_lemma below 25 QED production floor");
            }
            if self.committee_quorum_k < 2 {
                return Err("production committee_quorum_k must be >= 2");
            }
            if self.steady_witness_count < 4 {
                return Err("production steady_witness_count must be >= 4");
            }
        } else if self.steady_witness_count == 0 {
            return Err("steady_witness_count must be >= 1");
        }
        Ok(())
    }
}

/// 4-slot Genesis Seed (`[auth_pubkey, seed_pubkey, reward_wallet, is_archive]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisSeed {
    pub auth_pubkey: AuthPubKey,
    pub seed_pubkey: SeedPubKey,
    pub reward_wallet: WalletId,
    pub is_archive: bool,
}

impl GenesisSeed {
    pub fn node_id(&self) -> NodeId {
        self.auth_pubkey.derive_node_id()
    }
}

impl CanonicalCbor for GenesisSeed {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.auth_pubkey.to_cbor(),
            self.seed_pubkey.to_cbor(),
            CborValue::hash32(&self.reward_wallet),
            CborValue::Bool(self.is_archive),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        Ok(Self {
            auth_pubkey: AuthPubKey::from_cbor(&a[0])?,
            seed_pubkey: SeedPubKey::from_cbor(&a[1])?,
            reward_wallet: a[2].as_hash32()?,
            is_archive: a[3].as_bool()?,
        })
    }
}

/// 6-slot Genesis Goal entry inside `genesis-goals.cbor.zst`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisGoalEntry {
    pub goal_id: String,
    pub title: String,
    pub foundation: String,
    pub deps_lock: BTreeMap<String, Hash32>,
    pub escrow_lemma: Lemma,
    pub statement_raw_bytes: Vec<u8>,
}

impl CanonicalCbor for GenesisGoalEntry {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::text(self.goal_id.clone()),
            CborValue::text(self.title.clone()),
            CborValue::text(self.foundation.clone()),
            CborValue::from_deps_lock(&self.deps_lock),
            CborValue::uint(self.escrow_lemma),
            CborValue::bytes(self.statement_raw_bytes.clone()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(6)?;
        let mut deps_lock = BTreeMap::new();
        for (k, val) in a[3].as_map()? {
            deps_lock.insert(k.as_str()?.to_string(), val.as_hash32()?);
        }
        Ok(Self {
            goal_id: a[0].as_str()?.to_string(),
            title: a[1].as_str()?.to_string(),
            foundation: a[2].as_str()?.to_string(),
            deps_lock,
            escrow_lemma: a[4].as_u64()?,
            statement_raw_bytes: a[5].as_bytes()?.to_vec(),
        })
    }
}

/// Optional 11-slot Devnet-only protocol parameter overrides carried in the 8th CBOR slot of
/// `GenesisConfig` (`SPEC-01:706`, `#27`).
///
/// Strictly forbidden on `Mainnet` and `Testnet`. An all-`None` override tuple is invalid and
/// MUST be omitted (using the 7-slot form instead).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevnetOverrides {
    pub allow_single_node_bootstrap: Option<bool>,
    pub block_duration_sec: Option<u64>,
    pub blocks_per_epoch: Option<u64>,
    pub lease_expiry_blocks: Option<u64>,
    pub medium_goal_delay_blocks: Option<u64>,
    pub flagship_delay_blocks: Option<u64>,
    pub goal_commit_window_blocks: Option<u64>,
    pub feature_lockin_threshold_bps: Option<u16>,
    pub feature_grace_epochs: Option<u64>,
    pub earned_bond_floor_lemma: Option<Lemma>,
    pub max_tx_cu: Option<u16>,
}

impl DevnetOverrides {
    /// Returns `true` iff all 11 optional fields are `None` (invalid 8th slot per `SPEC-01:706`).
    pub fn is_all_none(&self) -> bool {
        self.allow_single_node_bootstrap.is_none()
            && self.block_duration_sec.is_none()
            && self.blocks_per_epoch.is_none()
            && self.lease_expiry_blocks.is_none()
            && self.medium_goal_delay_blocks.is_none()
            && self.flagship_delay_blocks.is_none()
            && self.goal_commit_window_blocks.is_none()
            && self.feature_lockin_threshold_bps.is_none()
            && self.feature_grace_epochs.is_none()
            && self.earned_bond_floor_lemma.is_none()
            && self.max_tx_cu.is_none()
    }

    /// Validate all `SPEC-01:706` numeric bounds and non-emptiness against `base_params`.
    pub fn validate(&self, base_params: &ProtocolParams) -> Result<(), GenesisError> {
        if self.is_all_none() {
            return Err(GenesisError::AllNullDevnetOverrides);
        }
        if let Some(v) = self.block_duration_sec
            && v < 1
        {
            return Err(GenesisError::InvalidDevnetOverrides);
        }
        if let Some(v) = self.blocks_per_epoch
            && !(1..=MAX_DEVNET_BLOCKS_PER_EPOCH).contains(&v)
        {
            return Err(GenesisError::InvalidDevnetOverrides);
        }
        if let Some(v) = self.lease_expiry_blocks
            && v < 1
        {
            return Err(GenesisError::InvalidDevnetOverrides);
        }
        if let Some(w) = self.goal_commit_window_blocks {
            if w < 1 {
                return Err(GenesisError::InvalidDevnetOverrides);
            }
            if 36u128.saturating_mul(w as u128) > MAX_DEVNET_COMMIT_WINDOW_SPAN as u128 {
                return Err(GenesisError::InvalidDevnetOverrides);
            }
            let max_deposit = (base_params.commit_base_deposit_lemma as u128)
                .saturating_add(
                    35u128
                        .saturating_mul(w as u128)
                        .saturating_mul(base_params.commit_per_block_deposit_lemma as u128),
                );
            if max_deposit > u64::MAX as u128 {
                return Err(GenesisError::InvalidDevnetOverrides);
            }
        }
        if let Some(bps) = self.feature_lockin_threshold_bps
            && !(1..=10_000).contains(&bps)
        {
            return Err(GenesisError::InvalidDevnetOverrides);
        }
        if let Some(cu) = self.max_tx_cu
            && cu < 1
        {
            return Err(GenesisError::InvalidDevnetOverrides);
        }
        Ok(())
    }

    /// Apply validated Devnet overrides onto `params` (updating `min_genesis_nodes` and
    /// `reward_bucket_blocks` per `SPEC-01:714,740`).
    pub fn apply_to(&self, params: &mut ProtocolParams) -> Result<(), GenesisError> {
        self.validate(params)?;
        if let Some(v) = self.allow_single_node_bootstrap {
            params.allow_single_node_bootstrap = v;
        }
        if let Some(v) = self.block_duration_sec {
            params.block_duration_sec = v;
        }
        if let Some(v) = self.blocks_per_epoch {
            params.blocks_per_epoch = v;
        }
        if let Some(v) = self.lease_expiry_blocks {
            params.lease_expiry_blocks = v;
        }
        if let Some(v) = self.medium_goal_delay_blocks {
            params.medium_goal_delay_blocks = v;
        }
        if let Some(v) = self.flagship_delay_blocks {
            params.flagship_delay_blocks = v;
        }
        if let Some(v) = self.goal_commit_window_blocks {
            params.goal_commit_window_blocks = v;
        }
        if let Some(v) = self.feature_lockin_threshold_bps {
            params.feature_lockin_threshold_bps = v;
        }
        if let Some(v) = self.feature_grace_epochs {
            params.feature_grace_epochs = v;
        }
        if let Some(v) = self.earned_bond_floor_lemma {
            params.earned_bond_floor_lemma = v;
        }
        if let Some(v) = self.max_tx_cu {
            params.max_tx_cu = v;
        }
        params.min_genesis_nodes = if params.allow_single_node_bootstrap {
            1
        } else {
            4
        };
        params.reward_bucket_blocks = if params.blocks_per_epoch < 60 { 1 } else { 60 };
        Ok(())
    }
}

impl CanonicalCbor for DevnetOverrides {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::opt(self.allow_single_node_bootstrap.as_ref(), |&b| {
                CborValue::Bool(b)
            }),
            CborValue::opt(self.block_duration_sec.as_ref(), |&v| CborValue::uint(v)),
            CborValue::opt(self.blocks_per_epoch.as_ref(), |&v| CborValue::uint(v)),
            CborValue::opt(self.lease_expiry_blocks.as_ref(), |&v| CborValue::uint(v)),
            CborValue::opt(self.medium_goal_delay_blocks.as_ref(), |&v| {
                CborValue::uint(v)
            }),
            CborValue::opt(self.flagship_delay_blocks.as_ref(), |&v| {
                CborValue::uint(v)
            }),
            CborValue::opt(self.goal_commit_window_blocks.as_ref(), |&v| {
                CborValue::uint(v)
            }),
            CborValue::opt(self.feature_lockin_threshold_bps.as_ref(), |&v| {
                CborValue::uint(v as u64)
            }),
            CborValue::opt(self.feature_grace_epochs.as_ref(), |&v| CborValue::uint(v)),
            CborValue::opt(self.earned_bond_floor_lemma.as_ref(), |&v| {
                CborValue::uint(v)
            }),
            CborValue::opt(self.max_tx_cu.as_ref(), |&v| CborValue::uint(v as u64)),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(11)?;
        let ov = Self {
            allow_single_node_bootstrap: a[0].as_opt(CborValue::as_bool)?,
            block_duration_sec: a[1].as_opt(CborValue::as_u64)?,
            blocks_per_epoch: a[2].as_opt(CborValue::as_u64)?,
            lease_expiry_blocks: a[3].as_opt(CborValue::as_u64)?,
            medium_goal_delay_blocks: a[4].as_opt(CborValue::as_u64)?,
            flagship_delay_blocks: a[5].as_opt(CborValue::as_u64)?,
            goal_commit_window_blocks: a[6].as_opt(CborValue::as_u64)?,
            feature_lockin_threshold_bps: a[7].as_opt(CborValue::as_u16)?,
            feature_grace_epochs: a[8].as_opt(CborValue::as_u64)?,
            earned_bond_floor_lemma: a[9].as_opt(CborValue::as_u64)?,
            max_tx_cu: a[10].as_opt(CborValue::as_u16)?,
        };
        if ov.is_all_none() {
            return Err(CborError::ConstraintViolation(
                "all-null devnet_overrides tuple forbidden (omit 8th slot)",
            ));
        }
        ov.validate(&ProtocolParams::devnet_v1()).map_err(|_| {
            CborError::ConstraintViolation("devnet_overrides out of SPEC-01:706 bounds")
        })?;
        Ok(ov)
    }
}

/// 7-slot production / 7-or-8-slot Devnet Genesis config (`SPEC-01 §5.1`, `#27`, `#40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisConfig {
    pub version: u8,
    pub network: Network,
    pub genesis_seed: Hash32,
    pub initial_foundation: String,
    pub mathlib_manifest_sha256: Hash32,
    pub genesis_seeds: Vec<GenesisSeed>,
    pub genesis_goals_merkle_root: Hash32,
    /// Optional 8th CBOR slot (`DevnetOverrides`) — ONLY permitted on `Network::Devnet`.
    pub devnet_overrides: Option<DevnetOverrides>,
}

impl GenesisConfig {
    pub fn genesis_hash(&self) -> Hash32 {
        sha256(&self.encode_canonical())
    }

    /// Strictly decode canonical CBOR genesis bytes enforcing the `128 KiB` hard ceiling
    /// (`MAX_GENESIS_CBOR_BYTES`, `SPEC-01:706`, `#40`) BEFORE parsing!
    pub fn decode_canonical_checked(raw: &[u8]) -> Result<Self, CborError> {
        if raw.len() > MAX_GENESIS_CBOR_BYTES {
            return Err(CborError::ConstraintViolation(
                "genesis_cbor exceeds 128 KiB limit",
            ));
        }
        Self::decode_canonical(raw)
    }

    /// Validate structural, size, network, and `DevnetOverrides` invariants (`SPEC-01:706`, `#27`, `#40`).
    pub fn validate(&self) -> Result<(), GenesisError> {
        if self.version != 1 {
            return Err(GenesisError::InvalidVersion);
        }
        if self.initial_foundation.is_empty() {
            return Err(GenesisError::InvalidFoundation);
        }
        if self.encode_canonical().len() > MAX_GENESIS_CBOR_BYTES {
            return Err(GenesisError::GenesisTooLarge);
        }
        if self.network.is_production() {
            if self.devnet_overrides.is_some() {
                return Err(GenesisError::DevnetOverridesForbiddenOnProduction);
            }
            if self.genesis_seeds.len() < 4 {
                return Err(GenesisError::InsufficientProductionSeeds);
            }
        } else {
            if let Some(ref ov) = self.devnet_overrides {
                ov.validate(&ProtocolParams::devnet_v1())?;
                if ov.allow_single_node_bootstrap == Some(false) && self.genesis_seeds.len() < 4 {
                    return Err(GenesisError::InsufficientProductionSeeds);
                }
            }
            if self.genesis_seeds.is_empty() {
                return Err(GenesisError::InsufficientProductionSeeds);
            }
        }
        Ok(())
    }

    /// Deterministically derive effective `ProtocolParams` from this `GenesisConfig` (`SPEC-01 §5.1`, `#27`).
    ///
    /// - `Mainnet` / `Testnet`: returns `ProtocolParams::mainnet_v1()` (rejecting any `devnet_overrides`).
    /// - `Devnet`: starts from `ProtocolParams::devnet_v1()`, applies validated `devnet_overrides` (if any),
    ///   aligns `min_genesis_nodes` & `reward_bucket_blocks`, and verifies `validate_invariants`.
    pub fn derive_protocol_params(&self) -> Result<ProtocolParams, GenesisError> {
        self.validate()?;
        let mut params = match self.network {
            Network::Mainnet | Network::Testnet => ProtocolParams::mainnet_v1(),
            Network::Devnet => ProtocolParams::devnet_v1(),
        };
        if let Some(ref ov) = self.devnet_overrides {
            ov.apply_to(&mut params)?;
        } else if self.network == Network::Devnet {
            params.reward_bucket_blocks = if params.blocks_per_epoch < 60 { 1 } else { 60 };
        }
        params
            .validate_invariants(self.network)
            .map_err(|_| GenesisError::InvalidDevnetOverrides)?;
        Ok(params)
    }

    /// Validate both `GenesisConfig` and its companion `genesis_goals` slice using the unified
    /// `SPEC-01:706-707` limits (`#40`), returning the checked total initial escrow supply.
    pub fn validate_with_goals(&self, goals: &[GenesisGoalEntry]) -> Result<Lemma, GenesisError> {
        self.validate()?;
        validate_genesis_goals(goals, &self.genesis_goals_merkle_root)
    }
}

/// Validate a companion `genesis_goals` list against `SPEC-01:707` (`#40`):
/// - Each entry has non-empty `goal_id` & `foundation`, `escrow_lemma >= 1 QED`, and
///   `1 <= statement_raw_bytes.len() <= 32_768 B`.
/// - Entries are strictly sorted ascending by `goal_id` UTF-8 bytes with no duplicates.
/// - Checked sum of `escrow_lemma` fits in `u64`.
/// - Flat Merkle root over `(goal_id_utf8, CanonicalCBOR(entry))` equals `expected_merkle_root`.
pub fn validate_genesis_goals(
    goals: &[GenesisGoalEntry],
    expected_merkle_root: &Hash32,
) -> Result<Lemma, GenesisError> {
    for w in goals.windows(2) {
        if w[0].goal_id.as_bytes() >= w[1].goal_id.as_bytes() {
            return Err(GenesisError::GoalsNotSortedOrDuplicate);
        }
    }
    let mut initial_supply: Lemma = 0;
    let mut goal_entries_encoded: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(goals.len());
    for g in goals {
        if g.goal_id.is_empty() || g.foundation.is_empty() {
            return Err(GenesisError::InvalidGoalEntry);
        }
        if g.escrow_lemma < MIN_GENESIS_GOAL_ESCROW_LEMMA {
            return Err(GenesisError::GoalEscrowBelowMinimum);
        }
        if !(MIN_GENESIS_GOAL_STATEMENT_BYTES..=MAX_GENESIS_GOAL_STATEMENT_BYTES)
            .contains(&g.statement_raw_bytes.len())
        {
            return Err(GenesisError::GoalStatementSizeInvalid);
        }
        initial_supply = initial_supply
            .checked_add(g.escrow_lemma)
            .ok_or(GenesisError::SupplyOverflow)?;
        goal_entries_encoded.push((g.goal_id.as_bytes().to_vec(), g.encode_canonical()));
    }
    let goal_refs: Vec<(&[u8], &[u8])> = goal_entries_encoded
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    if merkle_root(&goal_refs) != *expected_merkle_root {
        return Err(GenesisError::GoalsRootMismatch);
    }
    Ok(initial_supply)
}

impl CanonicalCbor for GenesisConfig {
    fn to_cbor(&self) -> CborValue {
        let mut items = vec![
            CborValue::uint(self.version as u64),
            CborValue::uint(self.network as u8 as u64),
            CborValue::hash32(&self.genesis_seed),
            CborValue::text(self.initial_foundation.clone()),
            CborValue::hash32(&self.mathlib_manifest_sha256),
            CborValue::Array(self.genesis_seeds.iter().map(CanonicalCbor::to_cbor).collect()),
            CborValue::hash32(&self.genesis_goals_merkle_root),
        ];
        if let Some(ref ov) = self.devnet_overrides {
            items.push(ov.to_cbor());
        }
        CborValue::Array(items)
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array()?;
        if a.len() != 7 && a.len() != 8 {
            return Err(CborError::ConstraintViolation(
                "GenesisConfig CBOR array must have 7 or 8 elements",
            ));
        }
        let version = a[0].as_u8()?;
        if version != 1 {
            return Err(CborError::ConstraintViolation("Genesis version != 1"));
        }
        let network = Network::try_from(a[1].as_u8()?)?;
        let devnet_overrides = if a.len() == 8 {
            if network.is_production() {
                return Err(CborError::ConstraintViolation(
                    "8th slot devnet_overrides forbidden on Mainnet/Testnet",
                ));
            }
            Some(DevnetOverrides::from_cbor(&a[7])?)
        } else {
            None
        };
        let genesis_seeds: Vec<GenesisSeed> = a[5]
            .as_array()?
            .iter()
            .map(GenesisSeed::from_cbor)
            .collect::<Result<_, _>>()?;
        if network.is_production() && genesis_seeds.len() < 4 {
            return Err(CborError::ConstraintViolation(
                "production genesis requires >= 4 seeds",
            ));
        }
        let cfg = Self {
            version,
            network,
            genesis_seed: a[2].as_hash32()?,
            initial_foundation: a[3].as_str()?.to_string(),
            mathlib_manifest_sha256: a[4].as_hash32()?,
            genesis_seeds,
            genesis_goals_merkle_root: a[6].as_hash32()?,
            devnet_overrides,
        };
        if cfg.encode_canonical().len() > MAX_GENESIS_CBOR_BYTES {
            return Err(CborError::ConstraintViolation(
                "genesis_cbor exceeds 128 KiB limit",
            ));
        }
        Ok(cfg)
    }
}

/// Exact `State[0]` computed from `GenesisConfig` + companion `genesis_goals` (`SPEC-01 §5.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisStateRoots {
    pub genesis_hash: Hash32,
    pub genesis_goals_merkle_root: Hash32,
    pub roster_merkle_root_0: Hash32,
    pub stubs_merkle_root_0: Hash32,
    pub goals_merkle_root_0: Hash32,
    pub gas_merkle_root_0: Hash32,
    pub genesis_state_hash: Hash32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenesisError {
    InvalidVersion,
    InvalidFoundation,
    GenesisTooLarge,
    DevnetOverridesForbiddenOnProduction,
    AllNullDevnetOverrides,
    InvalidDevnetOverrides,
    SeedsNotSortedOrDuplicate,
    DuplicateSeedPubKey,
    InvalidAuthPubKey,
    InvalidSeedPubKey,
    GoalsNotSortedOrDuplicate,
    GoalsRootMismatch,
    InvalidGoalEntry,
    GoalEscrowBelowMinimum,
    GoalStatementSizeInvalid,
    InsufficientProductionSeeds,
    SupplyOverflow,
}

impl fmt::Display for GenesisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for GenesisError {}

/// Deterministically build `State[0]` 256-bit JMT state roots and `genesis_state_hash`,
/// strictly validating every genesis seed's auth/BLS public keys and checked supply addition.
pub fn compute_genesis_state_roots(
    genesis: &GenesisConfig,
    goals: &[GenesisGoalEntry],
    params: &ProtocolParams,
) -> Result<GenesisStateRoots, GenesisError> {
    compute_genesis_state_roots_inner(genesis, goals, params, true)
}

/// Schema-only variant skipping BLS G1 curve subgroup verification (ONLY for synthetic locked
/// golden CBOR/JMT test vectors that use placeholder 48-byte seed keys).
#[doc(hidden)]
pub fn compute_genesis_state_roots_unchecked_keys(
    genesis: &GenesisConfig,
    goals: &[GenesisGoalEntry],
    params: &ProtocolParams,
) -> Result<GenesisStateRoots, GenesisError> {
    compute_genesis_state_roots_inner(genesis, goals, params, false)
}

fn compute_genesis_state_roots_inner(
    genesis: &GenesisConfig,
    goals: &[GenesisGoalEntry],
    params: &ProtocolParams,
    validate_keys: bool,
) -> Result<GenesisStateRoots, GenesisError> {
    genesis.validate()?;
    if genesis.network.is_production() && genesis.genesis_seeds.len() < params.min_genesis_nodes {
        return Err(GenesisError::InsufficientProductionSeeds);
    }

    // Verify seeds strictly sorted ascending by derived node_id, unique seed_pubkey, and valid keys
    let seed_ids: Vec<NodeId> = genesis.genesis_seeds.iter().map(GenesisSeed::node_id).collect();
    for w in seed_ids.windows(2) {
        if w[0] >= w[1] {
            return Err(GenesisError::SeedsNotSortedOrDuplicate);
        }
    }
    for s in &genesis.genesis_seeds {
        s.auth_pubkey
            .validate_shape()
            .map_err(|_| GenesisError::InvalidAuthPubKey)?;
        if !params.enabled_sig_algs.contains(&s.auth_pubkey.alg_id) {
            return Err(GenesisError::InvalidAuthPubKey);
        }
        if validate_keys {
            validate_seed_pubkey(&s.seed_pubkey, &params.enabled_seed_algs)
                .map_err(|_| GenesisError::InvalidSeedPubKey)?;
        }
    }
    for i in 0..genesis.genesis_seeds.len() {
        for j in (i + 1)..genesis.genesis_seeds.len() {
            if genesis.genesis_seeds[i].seed_pubkey == genesis.genesis_seeds[j].seed_pubkey {
                return Err(GenesisError::DuplicateSeedPubKey);
            }
        }
    }

    // #40: Unified SPEC-01:707 validation for genesis goals (sorting, 1 QED floor, 1..=32 KiB
    // statement bounds, checked total supply, and Merkle root match).
    let initial_supply = validate_genesis_goals(goals, &genesis.genesis_goals_merkle_root)?;

    let genesis_hash = genesis.genesis_hash();

    // 1. Roster tree (0x01 || node_id -> 10-slot leaf)
    let mut roster_kv: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(genesis.genesis_seeds.len());
    let mut active_archives: Vec<NodeId> = Vec::new();
    for (s, &nid) in genesis.genesis_seeds.iter().zip(seed_ids.iter()) {
        let mut key = Vec::with_capacity(33);
        key.push(0x01);
        key.extend_from_slice(&nid);
        let val = encode_cbor(&CborValue::Array(vec![
            s.auth_pubkey.to_cbor(),
            s.seed_pubkey.to_cbor(),
            CborValue::hash32(&s.reward_wallet),
            CborValue::Bool(s.is_archive),
            CborValue::uint(0),
            CborValue::uint(params.lease_expiry_blocks),
            CborValue::text("lean-cpp-4.36.0"),
            CborValue::Array(vec![CborValue::text(genesis.initial_foundation.clone())]),
            CborValue::Array(vec![]),
            CborValue::Bool(false),
        ]));
        roster_kv.push((key, val));
        if s.is_archive {
            active_archives.push(nid);
        }
    }
    let roster_refs: Vec<(&[u8], &[u8])> = roster_kv
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let roster_merkle_root_0 = jmt_root(&roster_refs).expect("unique seed node_ids");

    // 2. Stubs tree (empty)
    let stubs_merkle_root_0 = jmt_root(&[]).expect("empty jmt");

    // 3. Goals tree (0x21 || goal_id_utf8 -> 11-slot leaf)
    let mut goals_kv: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(goals.len());
    for g in goals {
        let mut key = Vec::with_capacity(1 + g.goal_id.len());
        key.push(0x21);
        key.extend_from_slice(g.goal_id.as_bytes());
        let stmt_cid = sha256(&g.statement_raw_bytes);
        let val = encode_cbor(&CborValue::Array(vec![
            CborValue::Null,
            CborValue::text(g.foundation.clone()),
            CborValue::hash32(&stmt_cid),
            CborValue::from_deps_lock(&g.deps_lock),
            CborValue::uint(1), // OPEN
            CborValue::uint(0), // reopen_epoch
            CborValue::uint(g.escrow_lemma),
            CborValue::Null,
            CborValue::Null,
            CborValue::Array(vec![]),
            CborValue::Array(vec![]),
        ]));
        goals_kv.push((key, val));
    }
    let goals_refs: Vec<(&[u8], &[u8])> = goals_kv
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let goals_merkle_root_0 = jmt_root(&goals_refs).expect("unique goal_ids");

    // 4. Gas tree (0x30 -> 10-slot singleton)
    let gas_singleton_0 = encode_cbor(&CborValue::Array(vec![
        CborValue::uint(MIN_BASE_RATE_LEMMA),
        CborValue::uint(MIN_BASE_RATE_LEMMA),
        CborValue::uint(0),
        CborValue::uint(0),
        CborValue::uint(10_000),
        CborValue::uint(initial_supply),
        CborValue::uint(0),
        CborValue::uint(0),
        CborValue::uint(0),
        CborValue::Array(active_archives.iter().map(CborValue::hash32).collect()),
    ]));
    let gas_merkle_root_0 = jmt_root(&[(&[0x30u8][..], gas_singleton_0.as_slice())]).expect("0x30");

    let genesis_state_hash = sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_GENESIS_STATE_V1"),
        CborValue::hash32(&genesis_hash),
        CborValue::hash32(&roster_merkle_root_0),
        CborValue::hash32(&stubs_merkle_root_0),
        CborValue::hash32(&goals_merkle_root_0),
        CborValue::hash32(&gas_merkle_root_0),
    ])));

    Ok(GenesisStateRoots {
        genesis_hash,
        genesis_goals_merkle_root: genesis.genesis_goals_merkle_root,
        roster_merkle_root_0,
        stubs_merkle_root_0,
        goals_merkle_root_0,
        gas_merkle_root_0,
        genesis_state_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519};

    #[test]
    fn params_validate_invariants_enforces_production_floors() {
        let base = ProtocolParams::mainnet_v1();
        assert!(base.validate_invariants(Network::Mainnet).is_ok());
        assert!(base.validate_invariants(Network::Devnet).is_ok());

        let mut p = base.clone();
        p.committee_quorum_k = 1;
        assert!(p.validate_invariants(Network::Mainnet).is_err());

        let mut p = base.clone();
        p.steady_witness_count = 3;
        assert!(p.validate_invariants(Network::Mainnet).is_err());

        let mut p = base.clone();
        p.earned_bond_ratio_bps = 500;
        assert!(p.validate_invariants(Network::Mainnet).is_err());

        let mut p = base.clone();
        p.archive_da_reward_sample_k = 0;
        assert!(p.validate_invariants(Network::Mainnet).is_err());

        let mut p = base.clone();
        p.wall_clock_slack_bps = 100;
        assert!(p.validate_invariants(Network::Mainnet).is_err());

        let mut p = base.clone();
        p.reward_bucket_blocks = p.blocks_per_epoch + 1;
        assert!(p.validate_invariants(Network::Mainnet).is_err());

        let mut p = base.clone();
        p.tx_inclusion_window_blocks = 0;
        assert!(p.validate_invariants(Network::Mainnet).is_err());

        let mut p = base.clone();
        p.review_panel_size = 3;
        p.review_quorum = 4;
        assert!(p.validate_invariants(Network::Mainnet).is_err());

        let mut p = base.clone();
        p.committee_size_m = 2;
        p.committee_quorum_k = 3;
        assert!(p.validate_invariants(Network::Mainnet).is_err());
    }

    #[test]
    fn compute_genesis_rejects_invalid_bls_key_and_supply_overflow() {
        let params = ProtocolParams::devnet_v1();
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x11; 32]).unwrap();
        let bad_seed = GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: SeedPubKey::new(1, vec![0xB1; 48]).unwrap(),
            reward_wallet: [0x22; 32],
            is_archive: true,
        };
        let bad_gen = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x01; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x02; 32],
            genesis_seeds: vec![bad_seed],
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: None,
        };
        assert_eq!(
            compute_genesis_state_roots(&bad_gen, &[], &params),
            Err(GenesisError::InvalidSeedPubKey)
        );

        let bls = BlsSecretKey::keygen_ietf(&[0x33; 32], b"").unwrap();
        let good_seed = GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x22; 32],
            is_archive: true,
        };
        let g1 = GenesisGoalEntry {
            goal_id: "g1".into(),
            title: "t1".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: u64::MAX,
            statement_raw_bytes: b"a\n".to_vec(),
        };
        let g2 = GenesisGoalEntry {
            goal_id: "g2".into(),
            title: "t2".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: MIN_GENESIS_GOAL_ESCROW_LEMMA,
            statement_raw_bytes: b"b\n".to_vec(),
        };
        let e1 = g1.encode_canonical();
        let e2 = g2.encode_canonical();
        let groot = merkle_root(&[(b"g1".as_slice(), e1.as_slice()), (b"g2".as_slice(), e2.as_slice())]);
        let ov_gen = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x01; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x02; 32],
            genesis_seeds: vec![good_seed],
            genesis_goals_merkle_root: groot,
            devnet_overrides: None,
        };
        assert_eq!(
            compute_genesis_state_roots(&ov_gen, &[g1, g2], &params),
            Err(GenesisError::SupplyOverflow)
        );
    }

    #[test]
    fn audit_27_devnet_overrides_8th_slot_roundtrip_bounds_and_production_rejection() {
        let mut seeds = Vec::new();
        for i in 0..4u8 {
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[i + 10; 32]).unwrap();
            let bls = BlsSecretKey::keygen_ietf(&[i + 40; 32], b"devnet-ov").unwrap();
            seeds.push(GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [i + 1; 32],
                is_archive: true,
            });
        }
        seeds.sort_by_key(GenesisSeed::node_id);

        // 7-slot Devnet roundtrip
        let gen7 = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x77; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x88; 32],
            genesis_seeds: seeds.clone(),
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: None,
        };
        let raw7 = gen7.encode_canonical();
        assert_eq!(GenesisConfig::decode_canonical_checked(&raw7).unwrap(), gen7);
        let p7 = gen7.derive_protocol_params().unwrap();
        assert_eq!(p7, ProtocolParams::devnet_v1());
        assert_eq!(p7.block_duration_sec, 60);
        assert_eq!(p7.blocks_per_epoch, 60);
        assert_eq!(p7.export_profile, EXPORT_PROFILE_PROP_ONLY);
        assert_eq!(p7.seal_grace_blocks, 10);
        assert_eq!(p7.earned_bond_floor_lemma, MIN_EARNED_BOND_FLOOR_LEMMA);
        assert!(!p7.allow_single_node_bootstrap);
        // Verify Devnet base differs from Mainnet/Testnet ONLY in `blocks_per_epoch` (60 vs 1440)
        let mut expected_devnet_from_mainnet = ProtocolParams::mainnet_v1();
        expected_devnet_from_mainnet.blocks_per_epoch = 60;
        assert_eq!(p7, expected_devnet_from_mainnet);

        // Verify Testnet and Mainnet derive 100% identical Mainnet V1 params (60s block, 1440 blocks/epoch)
        for prod in [Network::Mainnet, Network::Testnet] {
            let g_prod = GenesisConfig {
                network: prod,
                ..gen7.clone()
            };
            let p_prod = g_prod.derive_protocol_params().unwrap();
            assert_eq!(p_prod, ProtocolParams::mainnet_v1());
            assert_eq!(p_prod.block_duration_sec, 60);
            assert_eq!(p_prod.blocks_per_epoch, 1_440);
        }

        // 8-slot Devnet roundtrip & derived params (including reward_bucket_blocks = 1 when epoch < 60)
        let ov = DevnetOverrides {
            allow_single_node_bootstrap: Some(true),
            block_duration_sec: Some(55),
            blocks_per_epoch: Some(12),
            lease_expiry_blocks: Some(5),
            medium_goal_delay_blocks: Some(2),
            flagship_delay_blocks: Some(3),
            goal_commit_window_blocks: Some(4),
            feature_lockin_threshold_bps: Some(7_500),
            feature_grace_epochs: Some(1),
            earned_bond_floor_lemma: Some(0),
            max_tx_cu: Some(120),
        };
        let gen8 = GenesisConfig {
            devnet_overrides: Some(ov.clone()),
            ..gen7.clone()
        };
        let raw8 = gen8.encode_canonical();
        assert_eq!(GenesisConfig::decode_canonical_checked(&raw8).unwrap(), gen8);
        let p8 = gen8.derive_protocol_params().unwrap();
        assert!(p8.allow_single_node_bootstrap);
        assert_eq!(p8.min_genesis_nodes, 1);
        assert_eq!(p8.block_duration_sec, 55);
        assert_eq!(p8.blocks_per_epoch, 12);
        assert_eq!(p8.reward_bucket_blocks, 1);
        assert_eq!(p8.lease_expiry_blocks, 5);
        assert_eq!(p8.medium_goal_delay_blocks, 2);
        assert_eq!(p8.flagship_delay_blocks, 3);
        assert_eq!(p8.goal_commit_window_blocks, 4);
        assert_eq!(p8.feature_lockin_threshold_bps, 7_500);
        assert_eq!(p8.feature_grace_epochs, 1);
        assert_eq!(p8.earned_bond_floor_lemma, 0);
        assert_eq!(p8.max_tx_cu, 120);

        // Production networks (Mainnet & Testnet) MUST reject 8-slot CBOR and validate()
        for prod in [Network::Mainnet, Network::Testnet] {
            let bad_prod = GenesisConfig {
                network: prod,
                devnet_overrides: Some(ov.clone()),
                ..gen7.clone()
            };
            assert_eq!(
                bad_prod.validate(),
                Err(GenesisError::DevnetOverridesForbiddenOnProduction)
            );
            let bad_raw = bad_prod.encode_canonical();
            assert!(GenesisConfig::decode_canonical_checked(&bad_raw).is_err());
        }

        // All-None 8th slot MUST be rejected both in validate() and CBOR decode
        let all_none = GenesisConfig {
            devnet_overrides: Some(DevnetOverrides::default()),
            ..gen7.clone()
        };
        assert_eq!(all_none.validate(), Err(GenesisError::AllNullDevnetOverrides));
        assert!(GenesisConfig::decode_canonical_checked(&all_none.encode_canonical()).is_err());

        // SPEC-01:706 boundary rejections
        let bad_cases = [
            DevnetOverrides {
                block_duration_sec: Some(0),
                ..Default::default()
            },
            DevnetOverrides {
                blocks_per_epoch: Some(0),
                ..Default::default()
            },
            DevnetOverrides {
                blocks_per_epoch: Some(MAX_DEVNET_BLOCKS_PER_EPOCH + 1),
                ..Default::default()
            },
            DevnetOverrides {
                lease_expiry_blocks: Some(0),
                ..Default::default()
            },
            DevnetOverrides {
                goal_commit_window_blocks: Some(0),
                ..Default::default()
            },
            DevnetOverrides {
                goal_commit_window_blocks: Some(2_778), // 36 * 2778 = 100_008 > 100_000
                ..Default::default()
            },
            DevnetOverrides {
                feature_lockin_threshold_bps: Some(0),
                ..Default::default()
            },
            DevnetOverrides {
                feature_lockin_threshold_bps: Some(10_001),
                ..Default::default()
            },
            DevnetOverrides {
                max_tx_cu: Some(0),
                ..Default::default()
            },
        ];
        for bad_ov in bad_cases {
            let g = GenesisConfig {
                devnet_overrides: Some(bad_ov),
                ..gen7.clone()
            };
            assert_eq!(g.validate(), Err(GenesisError::InvalidDevnetOverrides));
            assert!(GenesisConfig::decode_canonical_checked(&g.encode_canonical()).is_err());
        }
        // Boundary valid: 2_777 * 36 = 99_972 <= 100_000
        let ok_edge = GenesisConfig {
            devnet_overrides: Some(DevnetOverrides {
                goal_commit_window_blocks: Some(2_777),
                blocks_per_epoch: Some(MAX_DEVNET_BLOCKS_PER_EPOCH),
                feature_lockin_threshold_bps: Some(10_000),
                ..Default::default()
            }),
            ..gen7
        };
        assert!(ok_edge.derive_protocol_params().is_ok());
    }

    #[test]
    fn audit_40_unified_genesis_cbor_and_goal_boundaries() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x55; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0x66; 32], b"audit40").unwrap();
        let seed = GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x11; 32],
            is_archive: true,
        };
        let make_goal = |escrow: u64, stmt_len: usize| -> (GenesisConfig, Vec<GenesisGoalEntry>) {
            let g = GenesisGoalEntry {
                goal_id: "g-boundary".into(),
                title: "Boundary".into(),
                foundation: "mathlib-v4.36.0".into(),
                deps_lock: BTreeMap::new(),
                escrow_lemma: escrow,
                statement_raw_bytes: vec![b'x'; stmt_len],
            };
            let enc = g.encode_canonical();
            let root = merkle_root(&[(g.goal_id.as_bytes(), enc.as_slice())]);
            let cfg = GenesisConfig {
                version: 1,
                network: Network::Devnet,
                genesis_seed: [0xAA; 32],
                initial_foundation: "mathlib-v4.36.0".into(),
                mathlib_manifest_sha256: [0xBB; 32],
                genesis_seeds: vec![seed.clone()],
                genesis_goals_merkle_root: root,
                devnet_overrides: None,
            };
            (cfg, vec![g])
        };

        // Exact lower & upper valid boundaries
        let (cfg_min, goals_min) = make_goal(MIN_GENESIS_GOAL_ESCROW_LEMMA, 1);
        assert_eq!(cfg_min.validate_with_goals(&goals_min), Ok(LEMMA_PER_QED));
        let (cfg_max, goals_max) =
            make_goal(MIN_GENESIS_GOAL_ESCROW_LEMMA, MAX_GENESIS_GOAL_STATEMENT_BYTES);
        assert_eq!(cfg_max.validate_with_goals(&goals_max), Ok(LEMMA_PER_QED));

        // 1 unit below/above boundaries MUST fail identically across validate_with_goals & compute_genesis_state_roots
        let params = ProtocolParams::devnet_v1();
        let (cfg_low_escrow, goals_low_escrow) = make_goal(MIN_GENESIS_GOAL_ESCROW_LEMMA - 1, 1);
        assert_eq!(
            cfg_low_escrow.validate_with_goals(&goals_low_escrow),
            Err(GenesisError::GoalEscrowBelowMinimum)
        );
        assert_eq!(
            compute_genesis_state_roots(&cfg_low_escrow, &goals_low_escrow, &params),
            Err(GenesisError::GoalEscrowBelowMinimum)
        );

        let (cfg_empty_stmt, goals_empty_stmt) = make_goal(MIN_GENESIS_GOAL_ESCROW_LEMMA, 0);
        assert_eq!(
            cfg_empty_stmt.validate_with_goals(&goals_empty_stmt),
            Err(GenesisError::GoalStatementSizeInvalid)
        );
        let (cfg_big_stmt, goals_big_stmt) =
            make_goal(MIN_GENESIS_GOAL_ESCROW_LEMMA, MAX_GENESIS_GOAL_STATEMENT_BYTES + 1);
        assert_eq!(
            cfg_big_stmt.validate_with_goals(&goals_big_stmt),
            Err(GenesisError::GoalStatementSizeInvalid)
        );

        // Genesis CBOR > 128 KiB MUST be rejected in both validate() and decode_canonical_checked()
        let oversized = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0xAA; 32],
            initial_foundation: "a".repeat(MAX_GENESIS_CBOR_BYTES),
            mathlib_manifest_sha256: [0xBB; 32],
            genesis_seeds: vec![seed],
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: None,
        };
        let oversized_raw = oversized.encode_canonical();
        assert!(oversized_raw.len() > MAX_GENESIS_CBOR_BYTES);
        assert_eq!(oversized.validate(), Err(GenesisError::GenesisTooLarge));
        assert!(GenesisConfig::decode_canonical_checked(&oversized_raw).is_err());
        assert!(GenesisConfig::decode_canonical(&oversized_raw).is_err());
    }
}
