//! Exact `SPEC-01 §6.4` typed codecs, composite keys, in-memory `MemStateStore`,
//! copy-on-write `WorkingState` overlay, 4-tree 256-bit JMT root calculation, and
//! global asset conservation accounting (`#![no_std] + alloc`).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use lemmarium_crypto::{AuthPubKey, Hash32, NodeId, SeedPubKey, WalletId, sha256};

use crate::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor};
use crate::merkle::{JmtTree, SmtProof, jmt_root};
use crate::params::{
    GenesisConfig, GenesisError, GenesisGoalEntry, MIN_BASE_RATE_LEMMA, ProtocolParams,
    compute_genesis_state_roots,
};
use crate::state_view::{StateDelta, StateTreeId, StateView};
use crate::types::{Bps, Lemma};

// ---------------------------------------------------------------------------
// State Leaf Key Prefixes & Builders (`SPEC-01 §6.4`)
// ---------------------------------------------------------------------------

// Roster tree (`roster_merkle_root`)
pub const PREFIX_ROSTER_NODE: u8 = 0x01;
pub const PREFIX_UNBOND: u8 = 0x02;
pub const PREFIX_REVOKED: u8 = 0x03;
pub const PREFIX_LIP_STATE: u8 = 0x04;
pub const PREFIX_DOUBLE_SIGN_FACT: u8 = 0x06;
pub const PREFIX_ARCHIVE_SEAL: u8 = 0x07;

// Stubs tree (`stubs_merkle_root`)
pub const PREFIX_STUB: u8 = 0x11;
pub const PREFIX_MODULE_LOCK: u8 = 0x12;
pub const PREFIX_DECL_LOCK: u8 = 0x13;
pub const PREFIX_DA_CONFIRMED: u8 = 0x14;
pub const PREFIX_REJECT: u8 = 0x15;

// Goals tree (`goals_state_merkle_root`)
pub const PREFIX_GOAL: u8 = 0x21;
pub const PREFIX_ROUTE: u8 = 0x22;
pub const PREFIX_COMMIT: u8 = 0x23;
pub const PREFIX_CASE: u8 = 0x24;
pub const PREFIX_PAYOUT_PLAN: u8 = 0x25;

// Gas tree (`gas_state_merkle_root`)
pub const PREFIX_GAS_SINGLETON: u8 = 0x30;
pub const PREFIX_WALLET: u8 = 0x31;
pub const PREFIX_EARNED_BOND: u8 = 0x32;
pub const PREFIX_UNMATURED_REWARD: u8 = 0x33;

#[inline]
pub fn key_hash32(prefix: u8, id: &Hash32) -> Vec<u8> {
    let mut k = Vec::with_capacity(33);
    k.push(prefix);
    k.extend_from_slice(id);
    k
}

#[inline]
pub fn key_str(prefix: u8, s: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + s.len());
    k.push(prefix);
    k.extend_from_slice(s.as_bytes());
    k
}

#[inline]
pub fn key_lip(lip_id: u32) -> Vec<u8> {
    let mut k = Vec::with_capacity(5);
    k.push(PREFIX_LIP_STATE);
    k.extend_from_slice(&lip_id.to_be_bytes());
    k
}

#[inline]
pub fn key_gas_singleton() -> Vec<u8> {
    vec![PREFIX_GAS_SINGLETON]
}

/// 73-byte key `0x33 || u64_be(mature_blk) || node_id || reward_wallet`.
#[inline]
pub fn key_unmatured_reward(mature_blk: u64, node_id: &NodeId, reward_wallet: &WalletId) -> Vec<u8> {
    let mut k = Vec::with_capacity(73);
    k.push(PREFIX_UNMATURED_REWARD);
    k.extend_from_slice(&mature_blk.to_be_bytes());
    k.extend_from_slice(node_id);
    k.extend_from_slice(reward_wallet);
    k
}

/// Parse a 73-byte `0x33` key back into `(mature_blk, node_id, reward_wallet)`.
pub fn parse_unmatured_reward_key(key: &[u8]) -> Option<(u64, NodeId, WalletId)> {
    if key.len() != 73 || key[0] != PREFIX_UNMATURED_REWARD {
        return None;
    }
    let mature_blk = u64::from_be_bytes(key[1..9].try_into().ok()?);
    let mut node_id = [0u8; 32];
    node_id.copy_from_slice(&key[9..41]);
    let mut reward_wallet = [0u8; 32];
    reward_wallet.copy_from_slice(&key[41..73]);
    Some((mature_blk, node_id, reward_wallet))
}

// ---------------------------------------------------------------------------
// Tree 1: Roster Leaves (`0x01`, `0x02`, `0x03`, `0x04`, `0x06`)
// ---------------------------------------------------------------------------

/// 10-slot `0x01 || node_id` active roster leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterNodeLeaf {
    pub auth_pubkey: AuthPubKey,
    pub seed_pubkey: SeedPubKey,
    pub reward_wallet: WalletId,
    pub is_archive: bool,
    pub joined_block: u64,
    pub lease_until_block: u64,
    pub kernel_stack: String,
    pub supported_foundations_sorted: Vec<String>,
    pub supported_features_sorted: Vec<u32>,
    pub leave_deferred: bool,
}

impl CanonicalCbor for RosterNodeLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.auth_pubkey.to_cbor(),
            self.seed_pubkey.to_cbor(),
            CborValue::hash32(&self.reward_wallet),
            CborValue::Bool(self.is_archive),
            CborValue::uint(self.joined_block),
            CborValue::uint(self.lease_until_block),
            CborValue::text(self.kernel_stack.clone()),
            CborValue::Array(
                self.supported_foundations_sorted
                    .iter()
                    .cloned()
                    .map(CborValue::Text)
                    .collect(),
            ),
            CborValue::Array(
                self.supported_features_sorted
                    .iter()
                    .map(|&x| CborValue::uint(x as u64))
                    .collect(),
            ),
            CborValue::Bool(self.leave_deferred),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(10)?;
        Ok(Self {
            auth_pubkey: AuthPubKey::from_cbor(&a[0])?,
            seed_pubkey: SeedPubKey::from_cbor(&a[1])?,
            reward_wallet: a[2].as_hash32()?,
            is_archive: a[3].as_bool()?,
            joined_block: a[4].as_u64()?,
            lease_until_block: a[5].as_u64()?,
            kernel_stack: a[6].as_str()?.to_string(),
            supported_foundations_sorted: a[7]
                .as_array()?
                .iter()
                .map(|x| Ok(x.as_str()?.to_string()))
                .collect::<Result<_, CborError>>()?,
            supported_features_sorted: a[8]
                .as_array()?
                .iter()
                .map(CborValue::as_u32)
                .collect::<Result<_, CborError>>()?,
            leave_deferred: a[9].as_bool()?,
        })
    }
}

/// 2-slot `0x07 || node_id` per-node Archive DRG+Sloth seal commitment (`SPEC-01 §6.4 rc17`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveSealLeaf {
    pub sealed_sectors: u64,
    pub replica_super_root: Hash32,
}

impl CanonicalCbor for ArchiveSealLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.sealed_sectors),
            CborValue::hash32(&self.replica_super_root),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let sealed_sectors = a[0].as_u64()?;
        if sealed_sectors == 0 {
            return Err(CborError::ConstraintViolation("0x07 sealed_sectors must be >= 1"));
        }
        Ok(Self {
            sealed_sectors,
            replica_super_root: a[1].as_hash32()?,
        })
    }
}

/// 4-slot `0x02 || node_id` unbonding escrow leaf (includes `auth_pubkey` for offline `0x66`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnbondLeaf {
    pub reward_wallet: WalletId,
    pub bond_lemma: Lemma,
    pub unlock_block: u64,
    pub auth_pubkey: AuthPubKey,
}

impl CanonicalCbor for UnbondLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.reward_wallet),
            CborValue::uint(self.bond_lemma),
            CborValue::uint(self.unlock_block),
            self.auth_pubkey.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        Ok(Self {
            reward_wallet: a[0].as_hash32()?,
            bond_lemma: a[1].as_u64()?,
            unlock_block: a[2].as_u64()?,
            auth_pubkey: AuthPubKey::from_cbor(&a[3])?,
        })
    }
}

/// 2-slot `0x04 || u32_be(lip_id)` blind-tally LIP state (`2=LOCKED_IN | 3=ACTIVE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LipStateLeaf {
    pub status: u8,
    pub activate_at_epoch: u64,
}

impl LipStateLeaf {
    pub const STATUS_LOCKED_IN: u8 = 2;
    pub const STATUS_ACTIVE: u8 = 3;
}

impl CanonicalCbor for LipStateLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.status as u64),
            CborValue::uint(self.activate_at_epoch),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let status = a[0].as_u8()?;
        if !matches!(status, 2 | 3) {
            return Err(CborError::InvalidVariant(status as u64));
        }
        Ok(Self {
            status,
            activate_at_epoch: a[1].as_u64()?,
        })
    }
}

// ---------------------------------------------------------------------------
// Tree 2: Stubs Leaves (`0x11`, `0x12`, `0x13`, `0x14`, `0x15`)
// ---------------------------------------------------------------------------

/// 12-slot self-contained `0x11 || tx_cid` confirmed compile-tx leaf (`SPEC-01 §6.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubLeaf {
    pub tx_kind: u8,
    pub status: u8,
    pub foundation: String,
    pub stub_cid_opt: Option<Hash32>,
    pub exported_decls_hash: Hash32,
    pub used_dep_cids_sorted: Vec<Hash32>,
    pub taint_reasons_sorted: Vec<Hash32>,
    pub active_patch_cid_opt: Option<Hash32>,
    pub orig_revoked: bool,
    pub sender: WalletId,
    pub cu_declared: u16,
    pub signers_sorted: Vec<NodeId>,
}

impl StubLeaf {
    pub const STATUS_CONFIRMED: u8 = 1;
    pub const STATUS_TAINTED: u8 = 2;
    pub const STATUS_REVOKED_UNSOUND: u8 = 3;
    pub const STATUS_HEALED: u8 = 4;

    pub fn is_healthy(&self) -> bool {
        matches!(self.status, Self::STATUS_CONFIRMED | Self::STATUS_HEALED)
            && self.taint_reasons_sorted.is_empty()
    }
}

impl CanonicalCbor for StubLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.tx_kind as u64),
            CborValue::uint(self.status as u64),
            CborValue::text(self.foundation.clone()),
            CborValue::opt(self.stub_cid_opt, |h| CborValue::hash32(&h)),
            CborValue::hash32(&self.exported_decls_hash),
            CborValue::Array(self.used_dep_cids_sorted.iter().map(CborValue::hash32).collect()),
            CborValue::Array(self.taint_reasons_sorted.iter().map(CborValue::hash32).collect()),
            CborValue::opt(self.active_patch_cid_opt, |h| CborValue::hash32(&h)),
            CborValue::Bool(self.orig_revoked),
            CborValue::hash32(&self.sender),
            CborValue::uint(self.cu_declared as u64),
            CborValue::Array(self.signers_sorted.iter().map(CborValue::hash32).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(12)?;
        Ok(Self {
            tx_kind: a[0].as_u8()?,
            status: a[1].as_u8()?,
            foundation: a[2].as_str()?.to_string(),
            stub_cid_opt: a[3].as_opt(CborValue::as_hash32)?,
            exported_decls_hash: a[4].as_hash32()?,
            used_dep_cids_sorted: a[5]
                .as_array()?
                .iter()
                .map(CborValue::as_hash32)
                .collect::<Result<_, _>>()?,
            taint_reasons_sorted: a[6]
                .as_array()?
                .iter()
                .map(CborValue::as_hash32)
                .collect::<Result<_, _>>()?,
            active_patch_cid_opt: a[7].as_opt(CborValue::as_hash32)?,
            orig_revoked: a[8].as_bool()?,
            sender: a[9].as_hash32()?,
            cu_declared: a[10].as_u16()?,
            signers_sorted: a[11]
                .as_array()?
                .iter()
                .map(CborValue::as_hash32)
                .collect::<Result<_, _>>()?,
        })
    }
}

/// 4-slot self-contained `0x15 || tx_cid` paid-rejection leaf (`reject_kind=0` after false-reject uphold).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectLeaf {
    pub included_block: u64,
    pub reject_kind: u8,
    pub cu_declared: u16,
    pub signers_sorted: Vec<NodeId>,
}

impl CanonicalCbor for RejectLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.included_block),
            CborValue::uint(self.reject_kind as u64),
            CborValue::uint(self.cu_declared as u64),
            CborValue::Array(self.signers_sorted.iter().map(CborValue::hash32).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        Ok(Self {
            included_block: a[0].as_u64()?,
            reject_kind: a[1].as_u8()?,
            cu_declared: a[2].as_u16()?,
            signers_sorted: a[3]
                .as_array()?
                .iter()
                .map(CborValue::as_hash32)
                .collect::<Result<_, _>>()?,
        })
    }
}

// ---------------------------------------------------------------------------
// Tree 3: Goals Leaves (`0x21`, `0x22`, `0x23`, `0x24`, `0x25`)
// ---------------------------------------------------------------------------

/// 4-slot deferred direct close entry `[included_block, exec_idx, tx_cid, goal_match (1|2)]`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DirectCloseRef {
    pub included_block: u64,
    pub exec_idx: u32,
    pub tx_cid: Hash32,
    pub goal_match: u8,
}

impl CanonicalCbor for DirectCloseRef {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.included_block),
            CborValue::uint(self.exec_idx as u64),
            CborValue::hash32(&self.tx_cid),
            CborValue::uint(self.goal_match as u64),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        Ok(Self {
            included_block: a[0].as_u64()?,
            exec_idx: a[1].as_u32()?,
            tx_cid: a[2].as_hash32()?,
            goal_match: a[3].as_u8()?,
        })
    }
}

/// 11-slot `0x21 || goal_id_utf8` goal state leaf (`SPEC-01 §6.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoalLeaf {
    pub parent_id_opt: Option<String>,
    pub foundation: String,
    pub statement_cid: Hash32,
    pub deps_lock: BTreeMap<String, Hash32>,
    pub status: u8,
    pub reopen_epoch: u32,
    pub escrow_lemma: Lemma,
    pub winning_route_opt: Option<Hash32>,
    pub closed_by_tx_opt: Option<Hash32>,
    pub blocking_case_ids_sorted: Vec<Hash32>,
    pub deferred_direct_closes_sorted: Vec<DirectCloseRef>,
}

impl GoalLeaf {
    pub const STATUS_OPEN: u8 = 1;
    pub const STATUS_PENDING_SUPERSEDE: u8 = 2;
    pub const STATUS_PROVED: u8 = 4;
    pub const STATUS_REFUTED: u8 = 5;
    pub const STATUS_REOPENED: u8 = 6;
    pub const STATUS_SUPERSEDED: u8 = 7;

    pub fn is_open(&self) -> bool {
        matches!(self.status, Self::STATUS_OPEN | Self::STATUS_REOPENED)
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.status, Self::STATUS_PROVED | Self::STATUS_REFUTED)
    }
}

impl CanonicalCbor for GoalLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::opt(self.parent_id_opt.as_deref(), CborValue::text),
            CborValue::text(self.foundation.clone()),
            CborValue::hash32(&self.statement_cid),
            CborValue::from_deps_lock(&self.deps_lock),
            CborValue::uint(self.status as u64),
            CborValue::uint(self.reopen_epoch as u64),
            CborValue::uint(self.escrow_lemma),
            CborValue::opt(self.winning_route_opt, |h| CborValue::hash32(&h)),
            CborValue::opt(self.closed_by_tx_opt, |h| CborValue::hash32(&h)),
            CborValue::Array(
                self.blocking_case_ids_sorted
                    .iter()
                    .map(CborValue::hash32)
                    .collect(),
            ),
            CborValue::Array(
                self.deferred_direct_closes_sorted
                    .iter()
                    .map(CanonicalCbor::to_cbor)
                    .collect(),
            ),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(11)?;
        let mut deps_lock = BTreeMap::new();
        for (k, val) in a[3].as_map()? {
            deps_lock.insert(k.as_str()?.to_string(), val.as_hash32()?);
        }
        Ok(Self {
            parent_id_opt: a[0].as_opt(|x| Ok(x.as_str()?.to_string()))?,
            foundation: a[1].as_str()?.to_string(),
            statement_cid: a[2].as_hash32()?,
            deps_lock,
            status: a[4].as_u8()?,
            reopen_epoch: a[5].as_u32()?,
            escrow_lemma: a[6].as_u64()?,
            winning_route_opt: a[7].as_opt(CborValue::as_hash32)?,
            closed_by_tx_opt: a[8].as_opt(CborValue::as_hash32)?,
            blocking_case_ids_sorted: a[9]
                .as_array()?
                .iter()
                .map(CborValue::as_hash32)
                .collect::<Result<_, _>>()?,
            deferred_direct_closes_sorted: a[10]
                .as_array()?
                .iter()
                .map(DirectCloseRef::from_cbor)
                .collect::<Result<_, _>>()?,
        })
    }
}

/// 7-slot `0x22 || route_id` decomposition route leaf (`SPEC-01 §6.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteLeaf {
    pub parent_id: String,
    pub bridge_tx_cid: Hash32,
    pub bridge_author: WalletId,
    pub bridge_weight_bps: Bps,
    pub subgoals: Vec<(String, Bps)>,
    pub status: u8,
    pub first_ready_block_opt: Option<u64>,
}

impl RouteLeaf {
    pub const STATUS_ACTIVE: u8 = 1;
    pub const STATUS_WON: u8 = 2;
    pub const STATUS_DEAD: u8 = 3;
    pub const STATUS_REFUTED_SUBGOAL: u8 = 4;
}

impl CanonicalCbor for RouteLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::text(self.parent_id.clone()),
            CborValue::hash32(&self.bridge_tx_cid),
            CborValue::hash32(&self.bridge_author),
            CborValue::uint(self.bridge_weight_bps as u64),
            CborValue::Array(
                self.subgoals
                    .iter()
                    .map(|(gid, w)| {
                        CborValue::Array(vec![
                            CborValue::text(gid.clone()),
                            CborValue::uint(*w as u64),
                        ])
                    })
                    .collect(),
            ),
            CborValue::uint(self.status as u64),
            CborValue::opt(self.first_ready_block_opt, CborValue::uint),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(7)?;
        let subgoals = a[4]
            .as_array()?
            .iter()
            .map(|row| {
                let p = row.as_array_exact(2)?;
                Ok((p[0].as_str()?.to_string(), p[1].as_u16()?))
            })
            .collect::<Result<Vec<_>, CborError>>()?;
        Ok(Self {
            parent_id: a[0].as_str()?.to_string(),
            bridge_tx_cid: a[1].as_hash32()?,
            bridge_author: a[2].as_hash32()?,
            bridge_weight_bps: a[3].as_u16()?,
            subgoals,
            status: a[5].as_u8()?,
            first_ready_block_opt: a[6].as_opt(CborValue::as_u64)?,
        })
    }
}

/// 9-slot `0x23 || commit_tx_cid` active blind goal commitment leaf (`SPEC-01 §6.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitLeaf {
    pub goal_id: String,
    pub reopen_epoch: u32,
    pub sender: WalletId,
    pub commit_hash: Hash32,
    pub deposit_lemma: Lemma,
    pub committed_block: u64,
    pub block_ledger_index: u32,
    pub expires_block: u64,
    pub revealed_by_opt: Option<DirectCloseRef>,
}

impl CanonicalCbor for CommitLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::text(self.goal_id.clone()),
            CborValue::uint(self.reopen_epoch as u64),
            CborValue::hash32(&self.sender),
            CborValue::hash32(&self.commit_hash),
            CborValue::uint(self.deposit_lemma),
            CborValue::uint(self.committed_block),
            CborValue::uint(self.block_ledger_index as u64),
            CborValue::uint(self.expires_block),
            CborValue::opt(self.revealed_by_opt.as_ref(), CanonicalCbor::to_cbor),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(9)?;
        Ok(Self {
            goal_id: a[0].as_str()?.to_string(),
            reopen_epoch: a[1].as_u32()?,
            sender: a[2].as_hash32()?,
            commit_hash: a[3].as_hash32()?,
            deposit_lemma: a[4].as_u64()?,
            committed_block: a[5].as_u64()?,
            block_ledger_index: a[6].as_u32()?,
            expires_block: a[7].as_u64()?,
            revealed_by_opt: a[8].as_opt(DirectCloseRef::from_cbor)?,
        })
    }
}

/// 13-slot `0x24 || case_id` dispute case leaf (`SPEC-01 §6.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseLeaf {
    pub target_tx_cid: Hash32,
    pub case_nonce: u32,
    pub filed_block: u64,
    pub panel_height: u64,
    pub panel_epoch: u32,
    pub review_foundation: String,
    pub challenger: WalletId,
    pub payout_wallet: WalletId,
    pub at_risk_nodes_sorted: Vec<NodeId>,
    pub excluded_nodes_sorted: Vec<NodeId>,
    pub excluded_wallets_sorted: Vec<WalletId>,
    pub bond_lemma: Lemma,
    pub status: u8,
}

impl CaseLeaf {
    pub const STATUS_PENDING_PANEL: u8 = 1;
    pub const STATUS_IN_REVIEW: u8 = 2;
    pub const STATUS_UPHELD_LIE: u8 = 3;
    pub const STATUS_UPHELD_BUG: u8 = 4;
    pub const STATUS_DISMISSED: u8 = 5;

    pub fn is_active(&self) -> bool {
        matches!(self.status, Self::STATUS_PENDING_PANEL | Self::STATUS_IN_REVIEW)
    }
}

impl CanonicalCbor for CaseLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.target_tx_cid),
            CborValue::uint(self.case_nonce as u64),
            CborValue::uint(self.filed_block),
            CborValue::uint(self.panel_height),
            CborValue::uint(self.panel_epoch as u64),
            CborValue::text(self.review_foundation.clone()),
            CborValue::hash32(&self.challenger),
            CborValue::hash32(&self.payout_wallet),
            CborValue::Array(self.at_risk_nodes_sorted.iter().map(CborValue::hash32).collect()),
            CborValue::Array(self.excluded_nodes_sorted.iter().map(CborValue::hash32).collect()),
            CborValue::Array(
                self.excluded_wallets_sorted
                    .iter()
                    .map(CborValue::hash32)
                    .collect(),
            ),
            CborValue::uint(self.bond_lemma),
            CborValue::uint(self.status as u64),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(13)?;
        Ok(Self {
            target_tx_cid: a[0].as_hash32()?,
            case_nonce: a[1].as_u32()?,
            filed_block: a[2].as_u64()?,
            panel_height: a[3].as_u64()?,
            panel_epoch: a[4].as_u32()?,
            review_foundation: a[5].as_str()?.to_string(),
            challenger: a[6].as_hash32()?,
            payout_wallet: a[7].as_hash32()?,
            at_risk_nodes_sorted: a[8]
                .as_array()?
                .iter()
                .map(CborValue::as_hash32)
                .collect::<Result<_, _>>()?,
            excluded_nodes_sorted: a[9]
                .as_array()?
                .iter()
                .map(CborValue::as_hash32)
                .collect::<Result<_, _>>()?,
            excluded_wallets_sorted: a[10]
                .as_array()?
                .iter()
                .map(CborValue::as_hash32)
                .collect::<Result<_, _>>()?,
            bond_lemma: a[11].as_u64()?,
            status: a[12].as_u8()?,
        })
    }
}

/// 10-slot `0x25 || plan_id` active unpaid payout plan leaf (`SPEC-01 §6.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayoutPlanLeaf {
    pub goal_id: String,
    pub reopen_epoch: u32,
    pub close_event_id: Hash32,
    pub closed_block: u64,
    pub delay_blocks: u64,
    pub unlock_block_opt: Option<u64>,
    pub combined_escrow_lemma: Lemma,
    pub core_tx_cids_sorted: Vec<Hash32>,
    pub roll_up_subgoals_sorted: Vec<String>,
    pub payout_tier: u8,
}

impl PayoutPlanLeaf {
    pub const TIER_INSTANT: u8 = 0;
    pub const TIER_MEDIUM: u8 = 1;
    pub const TIER_FLAGSHIP: u8 = 2;
}

impl CanonicalCbor for PayoutPlanLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::text(self.goal_id.clone()),
            CborValue::uint(self.reopen_epoch as u64),
            CborValue::hash32(&self.close_event_id),
            CborValue::uint(self.closed_block),
            CborValue::uint(self.delay_blocks),
            CborValue::opt(self.unlock_block_opt, CborValue::uint),
            CborValue::uint(self.combined_escrow_lemma),
            CborValue::Array(self.core_tx_cids_sorted.iter().map(CborValue::hash32).collect()),
            CborValue::Array(
                self.roll_up_subgoals_sorted
                    .iter()
                    .cloned()
                    .map(CborValue::Text)
                    .collect(),
            ),
            CborValue::uint(self.payout_tier as u64),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(10)?;
        let payout_tier = a[9].as_u8()?;
        if payout_tier > 2 {
            return Err(CborError::InvalidVariant(payout_tier as u64));
        }
        Ok(Self {
            goal_id: a[0].as_str()?.to_string(),
            reopen_epoch: a[1].as_u32()?,
            close_event_id: a[2].as_hash32()?,
            closed_block: a[3].as_u64()?,
            delay_blocks: a[4].as_u64()?,
            unlock_block_opt: a[5].as_opt(CborValue::as_u64)?,
            combined_escrow_lemma: a[6].as_u64()?,
            core_tx_cids_sorted: a[7]
                .as_array()?
                .iter()
                .map(CborValue::as_hash32)
                .collect::<Result<_, _>>()?,
            roll_up_subgoals_sorted: a[8]
                .as_array()?
                .iter()
                .map(|x| Ok(x.as_str()?.to_string()))
                .collect::<Result<_, CborError>>()?,
            payout_tier,
        })
    }
}

// ---------------------------------------------------------------------------
// Tree 4: Gas Leaves (`0x30`, `0x31`, `0x32`, `0x33`)
// ---------------------------------------------------------------------------

/// 10-slot `0x30` economic & archive singleton (`SPEC-01 §6.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GasSingletonLeaf {
    pub base_rate: Lemma,
    pub ema_base_rate: Lemma,
    pub epoch_rate_sum: u64,
    pub epoch_rate_blocks: u32,
    pub transfer_mult_bps: u32,
    pub total_supply: Lemma,
    pub total_minted: Lemma,
    pub total_burned: Lemma,
    pub audit_cursor: u32,
    pub active_archives_sorted: Vec<NodeId>,
}

impl CanonicalCbor for GasSingletonLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.base_rate),
            CborValue::uint(self.ema_base_rate),
            CborValue::uint(self.epoch_rate_sum),
            CborValue::uint(self.epoch_rate_blocks as u64),
            CborValue::uint(self.transfer_mult_bps as u64),
            CborValue::uint(self.total_supply),
            CborValue::uint(self.total_minted),
            CborValue::uint(self.total_burned),
            CborValue::uint(self.audit_cursor as u64),
            CborValue::Array(self.active_archives_sorted.iter().map(CborValue::hash32).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(10)?;
        Ok(Self {
            base_rate: a[0].as_u64()?,
            ema_base_rate: a[1].as_u64()?,
            epoch_rate_sum: a[2].as_u64()?,
            epoch_rate_blocks: a[3].as_u32()?,
            transfer_mult_bps: a[4].as_u32()?,
            total_supply: a[5].as_u64()?,
            total_minted: a[6].as_u64()?,
            total_burned: a[7].as_u64()?,
            audit_cursor: a[8].as_u32()?,
            active_archives_sorted: a[9]
                .as_array()?
                .iter()
                .map(CborValue::as_hash32)
                .collect::<Result<_, _>>()?,
        })
    }
}

/// 4-slot `0x31 || wallet_id` account leaf (`[0, 0, 0, None]` must be omitted!).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletLeaf {
    pub balance: Lemma,
    pub base_seq: u64,
    pub bitmap: u64,
    pub auth_pubkey_opt: Option<AuthPubKey>,
}

impl WalletLeaf {
    #[inline]
    pub fn is_empty_default(&self) -> bool {
        self.balance == 0
            && self.base_seq == 0
            && self.bitmap == 0
            && self.auth_pubkey_opt.is_none()
    }
}

impl CanonicalCbor for WalletLeaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.balance),
            CborValue::uint(self.base_seq),
            CborValue::uint(self.bitmap),
            CborValue::opt(self.auth_pubkey_opt.as_ref(), CanonicalCbor::to_cbor),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        Ok(Self {
            balance: a[0].as_u64()?,
            base_seq: a[1].as_u64()?,
            bitmap: a[2].as_u64()?,
            auth_pubkey_opt: a[3].as_opt(AuthPubKey::from_cbor)?,
        })
    }
}

/// Helper for 1-slot `u64` leaves (`0x03`, `0x06`, `0x14`, `0x32`, `0x33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U64Leaf(pub u64);

impl CanonicalCbor for U64Leaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![CborValue::uint(self.0)])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(1)?;
        Ok(Self(a[0].as_u64()?))
    }
}

/// Helper for 1-slot `Hash32` leaves (`0x12`, `0x13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hash32Leaf(pub Hash32);

impl CanonicalCbor for Hash32Leaf {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![CborValue::hash32(&self.0)])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(1)?;
        Ok(Self(a[0].as_hash32()?))
    }
}

// ---------------------------------------------------------------------------
// In-Memory `MemStateStore` & Copy-On-Write `WorkingState` Overlay
// ---------------------------------------------------------------------------

/// Pure in-memory 4-tree state store implementing `StateView` (`SimNet`, tests, WASM).
/// Maintains synchronized incremental `JmtTree` caches for `O(k log N)` root updates & `O(log N)` proofs.
#[derive(Clone, Debug, Default)]
pub struct MemStateStore {
    trees: [BTreeMap<Vec<u8>, Vec<u8>>; 4],
    jmt_trees: [JmtTree; 4],
}

impl PartialEq for MemStateStore {
    fn eq(&self, other: &Self) -> bool {
        self.trees == other.trees
    }
}

impl Eq for MemStateStore {}

impl MemStateStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn trees(&self) -> &[BTreeMap<Vec<u8>, Vec<u8>>; 4] {
        &self.trees
    }

    pub fn prove_leaf(&self, tree: StateTreeId, key_bytes: &[u8]) -> SmtProof {
        self.jmt_trees[tree as usize].prove(key_bytes)
    }

    /// Initialize exact `State[0]` from `GenesisConfig`, `GenesisGoalEntry`s, and `ProtocolParams`.
    pub fn from_genesis(
        genesis: &GenesisConfig,
        goals: &[GenesisGoalEntry],
        params: &ProtocolParams,
    ) -> Result<(Self, crate::params::GenesisStateRoots), GenesisError> {
        let roots = compute_genesis_state_roots(genesis, goals, params)?;
        let mut store = Self::new();
        let mut active_archives = Vec::new();
        for s in &genesis.genesis_seeds {
            let nid = s.node_id();
            let leaf = RosterNodeLeaf {
                auth_pubkey: s.auth_pubkey.clone(),
                seed_pubkey: s.seed_pubkey.clone(),
                reward_wallet: s.reward_wallet,
                is_archive: s.is_archive,
                joined_block: 0,
                lease_until_block: params.lease_expiry_blocks,
                kernel_stack: "lean-cpp-4.36.0".to_string(),
                supported_foundations_sorted: vec![genesis.initial_foundation.clone()],
                supported_features_sorted: Vec::new(),
                leave_deferred: false,
            };
            store.put(StateTreeId::Roster, key_hash32(PREFIX_ROSTER_NODE, &nid), leaf.encode_canonical());
            if s.is_archive {
                active_archives.push(nid);
            }
        }
        let mut initial_supply = 0u64;
        for g in goals {
            initial_supply = initial_supply.saturating_add(g.escrow_lemma);
            let leaf = GoalLeaf {
                parent_id_opt: None,
                foundation: g.foundation.clone(),
                statement_cid: sha256(&g.statement_raw_bytes),
                deps_lock: g.deps_lock.clone(),
                status: GoalLeaf::STATUS_OPEN,
                reopen_epoch: 0,
                escrow_lemma: g.escrow_lemma,
                winning_route_opt: None,
                closed_by_tx_opt: None,
                blocking_case_ids_sorted: Vec::new(),
                deferred_direct_closes_sorted: Vec::new(),
            };
            store.put(StateTreeId::Goals, key_str(PREFIX_GOAL, &g.goal_id), leaf.encode_canonical());
        }
        let gas = GasSingletonLeaf {
            base_rate: MIN_BASE_RATE_LEMMA,
            ema_base_rate: MIN_BASE_RATE_LEMMA,
            epoch_rate_sum: 0,
            epoch_rate_blocks: 0,
            transfer_mult_bps: 10_000,
            total_supply: initial_supply,
            total_minted: 0,
            total_burned: 0,
            audit_cursor: 0,
            active_archives_sorted: active_archives,
        };
        store.put(StateTreeId::Gas, key_gas_singleton(), gas.encode_canonical());
        debug_assert_eq!(
            store.compute_roots(),
            [
                roots.roster_merkle_root_0,
                roots.stubs_merkle_root_0,
                roots.goals_merkle_root_0,
                roots.gas_merkle_root_0,
            ]
        );
        Ok((store, roots))
    }

    pub fn put(&mut self, tree: StateTreeId, key: Vec<u8>, val_cbor: Vec<u8>) {
        self.jmt_trees[tree as usize].insert_raw(&key, &val_cbor);
        self.trees[tree as usize].insert(key, val_cbor);
    }

    pub fn delete(&mut self, tree: StateTreeId, key: &[u8]) {
        if self.trees[tree as usize].remove(key).is_some() {
            self.jmt_trees[tree as usize].remove_raw(key);
        }
    }

    pub fn apply_delta(&mut self, delta: &StateDelta) {
        for ((tree, key), val_opt) in &delta.mutations {
            match val_opt {
                Some(v) => {
                    self.jmt_trees[*tree as usize].insert_raw(key, v);
                    self.trees[*tree as usize].insert(key.clone(), v.clone());
                }
                None => {
                    if self.trees[*tree as usize].remove(key).is_some() {
                        self.jmt_trees[*tree as usize].remove_raw(key);
                    }
                }
            }
        }
    }

    pub fn compute_roots(&self) -> [Hash32; 4] {
        [
            self.jmt_trees[0].root(),
            self.jmt_trees[1].root(),
            self.jmt_trees[2].root(),
            self.jmt_trees[3].root(),
        ]
    }

    pub fn total_assets(&self) -> u128 {
        compute_total_assets(self)
    }

    pub fn get_typed<T: CanonicalCbor>(&self, tree: StateTreeId, key: &[u8]) -> Option<T> {
        let raw = self.get_leaf(tree, key)?;
        let val = decode_strict_cbor(&raw).ok()?;
        T::from_cbor(&val).ok()
    }
}

impl StateView for MemStateStore {
    fn get_leaf(&self, tree: StateTreeId, key_bytes: &[u8]) -> Option<Vec<u8>> {
        self.trees[tree as usize].get(key_bytes).cloned()
    }

    fn scan_prefix(&self, tree: StateTreeId, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.trees[tree as usize]
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    fn compute_updated_root(
        &self,
        tree: StateTreeId,
        mutations: &[(&[u8], Option<&[u8]>)],
    ) -> Option<Hash32> {
        Some(self.jmt_trees[tree as usize].preview_root_with_mutations(mutations))
    }
}

/// Copy-on-write deterministic overlay over any `&dyn StateView`.
pub struct WorkingState<'a> {
    base: &'a dyn StateView,
    mutations: BTreeMap<(StateTreeId, Vec<u8>), Option<Vec<u8>>>,
}

impl<'a> WorkingState<'a> {
    pub fn new(base: &'a dyn StateView) -> Self {
        Self {
            base,
            mutations: BTreeMap::new(),
        }
    }

    pub fn put_raw(&mut self, tree: StateTreeId, key: Vec<u8>, val_cbor: Vec<u8>) {
        self.mutations.insert((tree, key), Some(val_cbor));
    }

    pub fn put_typed<T: CanonicalCbor>(&mut self, tree: StateTreeId, key: Vec<u8>, val: &T) {
        self.put_raw(tree, key, val.encode_canonical());
    }

    pub fn delete(&mut self, tree: StateTreeId, key: Vec<u8>) {
        self.mutations.insert((tree, key), None);
    }

    pub fn get_typed<T: CanonicalCbor>(&self, tree: StateTreeId, key: &[u8]) -> Option<T> {
        let raw = self.get_leaf(tree, key)?;
        let v = decode_strict_cbor(&raw).ok()?;
        T::from_cbor(&v).ok()
    }

    pub fn get_wallet(&self, wallet_id: &WalletId) -> WalletLeaf {
        self.get_typed(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, wallet_id))
            .unwrap_or_default()
    }

    pub fn put_wallet(&mut self, wallet_id: &WalletId, leaf: &WalletLeaf) {
        let key = key_hash32(PREFIX_WALLET, wallet_id);
        if leaf.is_empty_default() {
            self.delete(StateTreeId::Gas, key);
        } else {
            self.put_typed(StateTreeId::Gas, key, leaf);
        }
    }

    pub fn get_earned_bond(&self, node_id: &NodeId) -> Lemma {
        self.get_typed::<U64Leaf>(StateTreeId::Gas, &key_hash32(PREFIX_EARNED_BOND, node_id))
            .map(|x| x.0)
            .unwrap_or(0)
    }

    pub fn set_earned_bond(&mut self, node_id: &NodeId, amount: Lemma) {
        let key = key_hash32(PREFIX_EARNED_BOND, node_id);
        if amount == 0 {
            self.delete(StateTreeId::Gas, key);
        } else {
            self.put_typed(StateTreeId::Gas, key, &U64Leaf(amount));
        }
    }

    pub fn add_unmatured_reward(
        &mut self,
        mature_blk: u64,
        node_id: &NodeId,
        reward_wallet: &WalletId,
        delta: Lemma,
    ) {
        if delta == 0 {
            return;
        }
        let key = key_unmatured_reward(mature_blk, node_id, reward_wallet);
        let cur = self
            .get_typed::<U64Leaf>(StateTreeId::Gas, &key)
            .map(|x| x.0)
            .unwrap_or(0);
        self.put_typed(StateTreeId::Gas, key, &U64Leaf(cur.saturating_add(delta)));
    }

    /// Compute the 4 updated 256-bit JMT roots and materialize the final `StateDelta`.
    /// Uses `O(k log N)` incremental root preview when supported by `self.base`, falling back to
    /// stateless `jmt_root` for minimal `StateView` implementations.
    pub fn finalize_delta(self) -> StateDelta {
        let mut new_roots = [[0u8; 32]; 4];
        for (idx, tree) in [
            StateTreeId::Roster,
            StateTreeId::Stubs,
            StateTreeId::Goals,
            StateTreeId::Gas,
        ]
        .into_iter()
        .enumerate()
        {
            let tree_muts: Vec<(&[u8], Option<&[u8]>)> = self
                .mutations
                .iter()
                .filter(|((t, _), _)| *t == tree)
                .map(|((_, k), v)| (k.as_slice(), v.as_deref()))
                .collect();
            if let Some(root) = self.base.compute_updated_root(tree, &tree_muts) {
                new_roots[idx] = root;
            } else {
                let entries = self.scan_prefix(tree, &[]);
                let refs: Vec<(&[u8], &[u8])> = entries
                    .iter()
                    .map(|(k, v)| (k.as_slice(), v.as_slice()))
                    .collect();
                new_roots[idx] = jmt_root(&refs).expect("unique state keys");
            }
        }
        StateDelta {
            mutations: self.mutations,
            new_roots,
        }
    }
}

impl StateView for WorkingState<'_> {
    fn get_leaf(&self, tree: StateTreeId, key_bytes: &[u8]) -> Option<Vec<u8>> {
        if let Some(m) = self.mutations.get(&(tree, key_bytes.to_vec())) {
            return m.clone();
        }
        self.base.get_leaf(tree, key_bytes)
    }

    fn scan_prefix(&self, tree: StateTreeId, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> = self
            .base
            .scan_prefix(tree, prefix)
            .into_iter()
            .collect();
        for ((t, k), v_opt) in &self.mutations {
            if *t == tree && k.starts_with(prefix) {
                match v_opt {
                    Some(v) => {
                        merged.insert(k.clone(), v.clone());
                    }
                    None => {
                        merged.remove(k);
                    }
                }
            }
        }
        merged.into_iter().collect()
    }
}

/// Exact mutually-exclusive global asset sum (`SPEC-01 §6.1 Phase 8`):
/// `0x31.balance + 0x21.escrow + 0x32.bond + 0x02.bond + 0x33.unmatured + 0x23.deposit + 0x24.bond`.
/// (Never double-counts `0x25.combined_escrow_lemma`, which is already held inside `0x21.escrow_lemma`!)
pub fn compute_total_assets(view: &dyn StateView) -> u128 {
    let mut sum = 0u128;
    for (_, raw) in view.scan_prefix(StateTreeId::Gas, &[PREFIX_WALLET]) {
        if let Ok(v) = decode_strict_cbor(&raw)
            && let Ok(w) = WalletLeaf::from_cbor(&v)
        {
            sum += w.balance as u128;
        }
    }
    for (_, raw) in view.scan_prefix(StateTreeId::Goals, &[PREFIX_GOAL]) {
        if let Ok(v) = decode_strict_cbor(&raw)
            && let Ok(g) = GoalLeaf::from_cbor(&v)
        {
            sum += g.escrow_lemma as u128;
        }
    }
    for (_, raw) in view.scan_prefix(StateTreeId::Gas, &[PREFIX_EARNED_BOND]) {
        if let Ok(v) = decode_strict_cbor(&raw)
            && let Ok(b) = U64Leaf::from_cbor(&v)
        {
            sum += b.0 as u128;
        }
    }
    for (_, raw) in view.scan_prefix(StateTreeId::Roster, &[PREFIX_UNBOND]) {
        if let Ok(v) = decode_strict_cbor(&raw)
            && let Ok(u) = UnbondLeaf::from_cbor(&v)
        {
            sum += u.bond_lemma as u128;
        }
    }
    for (_, raw) in view.scan_prefix(StateTreeId::Gas, &[PREFIX_UNMATURED_REWARD]) {
        if let Ok(v) = decode_strict_cbor(&raw)
            && let Ok(r) = U64Leaf::from_cbor(&v)
        {
            sum += r.0 as u128;
        }
    }
    for (_, raw) in view.scan_prefix(StateTreeId::Goals, &[PREFIX_COMMIT]) {
        if let Ok(v) = decode_strict_cbor(&raw)
            && let Ok(c) = CommitLeaf::from_cbor(&v)
        {
            sum += c.deposit_lemma as u128;
        }
    }
    for (_, raw) in view.scan_prefix(StateTreeId::Goals, &[PREFIX_CASE]) {
        if let Ok(v) = decode_strict_cbor(&raw)
            && let Ok(c) = CaseLeaf::from_cbor(&v)
        {
            sum += c.bond_lemma as u128;
        }
    }
    sum
}
