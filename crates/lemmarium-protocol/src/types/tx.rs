//! Channel-1 transaction types, `TxHeader`, `TxPayloadHead`, `TxEnvelope`,
//! `ExportedDecl`, `CommitteeOutcome`, `CommitteeOutcomeCert`, and `TxExecutionRecord`.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use lemmarium_crypto::{
    AuthPubKey, AuthSig, Hash32, NodeId, SeedPubKey, SeedReveal, WalletId, sha256,
};

use crate::cbor::{CanonicalCbor, CborError, CborValue, encode_cbor};

use super::{
    Bps, DOMAIN_REVEAL_V1, DOMAIN_TX_HEADER_V1, Lemma, Network, TAG_TX_DEVNET_AIRDROP,
    TAG_TX_GOAL_COMMIT, TAG_TX_GOAL_CREATE, TAG_TX_GOAL_DECOMPOSE, TAG_TX_GOAL_SPONSOR,
    TAG_TX_NODE_BOND, TAG_TX_PROOF_CHALLENGE, TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT,
    TAG_TX_QED_TRANSFER, decode_deps_lock, decode_vec_hash32, decode_vec_string, decode_vec_u32,
    sign_digest,
};

/// Global hard maximum uncompressed size (`256 KiB`) for any single `ContentBlobRef` (`SPEC-01 §0.5`).
pub const MAX_BLOB_RAW_BYTES: u32 = 262_144;

/// Hard maximum total uncompressed evidence bytes (`384 KiB`) across all `role == 5` blobs
/// in a single `0x02 PROOF_CHALLENGE` (`SPEC-01 §1.2`, `disputes.rs` & `snapshot.rs`).
pub const MAX_CHALLENGE_TOTAL_RAW_BYTES: u64 = 384 * 1024;

/// Validate a canonical ASCII Lean 4 declaration identifier (`1..=256` ASCII bytes, dot-separated
/// segments matching `[A-Za-z_][A-Za-z0-9_']*`, forbidding whitespace/quotes/newlines/slashes/`..`).
pub fn is_valid_lean_ident(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 || !s.is_ascii() {
        return false;
    }
    for seg in s.split('.') {
        let bytes = seg.as_bytes();
        if bytes.is_empty() {
            return false;
        }
        if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
            return false;
        }
        if !bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'\'')
        {
            return false;
        }
    }
    true
}

/// Validate a canonical ASCII Lean 4 module name (`1..=128` ASCII bytes, dot-separated segments
/// matching `[A-Za-z][A-Za-z0-9_]*`, rejecting reserved root segments case-insensitively).
pub fn is_valid_lean_module_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 || !s.is_ascii() {
        return false;
    }
    let mut first = true;
    for seg in s.split('.') {
        let bytes = seg.as_bytes();
        if bytes.is_empty() {
            return false;
        }
        if first {
            if crate::bundles::is_reserved_lean_root(seg) {
                return false;
            }
            first = false;
        }
        if !bytes[0].is_ascii_alphabetic() {
            return false;
        }
        if !bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return false;
        }
    }
    true
}

/// `LMR_GOAL_COMMIT_V1` blind commitment hash (`SPEC-01 §1.8`, bound to `genesis_hash`).
pub fn calc_goal_commit_hash(
    network: Network,
    genesis_hash: &Hash32,
    sender: &WalletId,
    goal_id: &str,
    reopen_epoch: u32,
    source_cid: &Hash32,
    commit_salt: &Hash32,
) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_GOAL_COMMIT_V1"),
        CborValue::uint(network as u8 as u64),
        CborValue::hash32(genesis_hash),
        CborValue::hash32(sender),
        CborValue::text(goal_id),
        CborValue::uint(reopen_epoch as u64),
        CborValue::hash32(source_cid),
        CborValue::hash32(commit_salt),
    ])))
}

/// `LMR_COMMITTEE_COMMIT_V1` blind checker commitment hash (`SPEC-01 §3.2`).
pub fn calc_committee_commit_hash(
    outcome_hash: &Hash32,
    nonce: &Hash32,
    checker_node_id: &NodeId,
) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_COMMITTEE_COMMIT_V1"),
        CborValue::hash32(outcome_hash),
        CborValue::hash32(nonce),
        CborValue::hash32(checker_node_id),
    ])))
}

// ---------------------------------------------------------------------------
// ContentBlobRef & Channel 1 Transaction Types (9-slot TxHeader + 10 Actions)
// ---------------------------------------------------------------------------

/// `ContentBlobRef = [role: u8, cid: Hash32, raw_bytes: u32, chunk_root: Hash32]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentBlobRef {
    pub role: u8,
    pub cid: Hash32,
    pub raw_bytes: u32,
    pub chunk_root: Hash32,
}

impl CanonicalCbor for ContentBlobRef {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.role as u64),
            CborValue::hash32(&self.cid),
            CborValue::uint(self.raw_bytes as u64),
            CborValue::hash32(&self.chunk_root),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        let role = a[0].as_u8()?;
        if !(1..=6).contains(&role) {
            return Err(CborError::InvalidVariant(role as u64));
        }
        let raw_bytes = a[2].as_u32()?;
        if raw_bytes == 0 || raw_bytes > MAX_BLOB_RAW_BYTES {
            return Err(CborError::ConstraintViolation(
                "ContentBlobRef raw_bytes must be 1..=262_144",
            ));
        }
        Ok(Self {
            role,
            cid: a[1].as_hash32()?,
            raw_bytes,
            chunk_root: a[3].as_hash32()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoalCloseSpec {
    pub goal_id: String,
    pub reopen_epoch: u32,
    pub target_decl: String,
    pub commit_salt_opt: Option<Hash32>,
}

impl CanonicalCbor for GoalCloseSpec {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::text(self.goal_id.clone()),
            CborValue::uint(self.reopen_epoch as u64),
            CborValue::text(self.target_decl.clone()),
            CborValue::opt(self.commit_salt_opt, |h| CborValue::hash32(&h)),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        let target_decl = a[2].as_str()?.to_string();
        if !is_valid_lean_ident(&target_decl) {
            return Err(CborError::ConstraintViolation(
                "GoalCloseSpec target_decl is not a valid Lean identifier",
            ));
        }
        Ok(Self {
            goal_id: a[0].as_str()?.to_string(),
            reopen_epoch: a[1].as_u32()?,
            target_decl,
            commit_salt_opt: a[3].as_opt(CborValue::as_hash32)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubgoalHeadSpec {
    pub goal_id: String,
    pub weight_bps: Bps,
}

impl CanonicalCbor for SubgoalHeadSpec {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::text(self.goal_id.clone()),
            CborValue::uint(self.weight_bps as u64),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let weight_bps = a[1].as_u16()?;
        if weight_bps > 10_000 {
            return Err(CborError::ConstraintViolation("weight_bps > 10_000"));
        }
        Ok(Self {
            goal_id: a[0].as_str()?.to_string(),
            weight_bps,
        })
    }
}

/// 9-slot `NodeRegisterSpec` inside `0x11 NODE_BOND` (`SPEC-01 §1.4b`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeRegisterSpec {
    pub auth_pubkey: AuthPubKey,
    pub seed_pubkey: SeedPubKey,
    pub seed_pop_sig: SeedReveal,
    pub reward_wallet: WalletId,
    pub is_archive: bool,
    pub kernel_stack: String,
    pub supported_foundations_sorted: Vec<String>,
    pub supported_features_sorted: Vec<u32>,
    pub node_sig: AuthSig,
}

impl NodeRegisterSpec {
    /// 9-slot unsigned projection for `LMR_NODE_REG_V1`.
    pub fn node_reg_unsigned_body(&self, sender: &WalletId, node_id: &NodeId) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(sender),
            CborValue::hash32(node_id),
            self.auth_pubkey.to_cbor(),
            self.seed_pubkey.to_cbor(),
            CborValue::hash32(&self.reward_wallet),
            CborValue::Bool(self.is_archive),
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
        ])
    }

    /// 2-slot unsigned projection for `LMR_BLS_POP_V1`.
    pub fn bls_pop_unsigned_body(&self, node_id: &NodeId) -> CborValue {
        CborValue::Array(vec![CborValue::hash32(node_id), self.seed_pubkey.to_cbor()])
    }
}

impl CanonicalCbor for NodeRegisterSpec {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.auth_pubkey.to_cbor(),
            self.seed_pubkey.to_cbor(),
            self.seed_pop_sig.to_cbor(),
            CborValue::hash32(&self.reward_wallet),
            CborValue::Bool(self.is_archive),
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
            self.node_sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(9)?;
        Ok(Self {
            auth_pubkey: AuthPubKey::from_cbor(&a[0])?,
            seed_pubkey: SeedPubKey::from_cbor(&a[1])?,
            seed_pop_sig: SeedReveal::from_cbor(&a[2])?,
            reward_wallet: a[3].as_hash32()?,
            is_archive: a[4].as_bool()?,
            kernel_stack: a[5].as_str()?.to_string(),
            supported_foundations_sorted: decode_vec_string(&a[6])?,
            supported_features_sorted: decode_vec_u32(&a[7])?,
            node_sig: AuthSig::from_cbor(&a[8])?,
        })
    }
}

/// All 10 Channel-1 transaction payload head variants (`SPEC-01 §1.1..§1.9`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxPayloadHead {
    ProofSubmit {
        module_name: String,
        foundation: String,
        compute_units: u16,
        priority_tip_lemma: Lemma,
        deps_lock: BTreeMap<String, Hash32>,
        tags: Vec<String>,
        goal_close: Option<GoalCloseSpec>,
        content_manifest: Vec<ContentBlobRef>,
    },
    ProofChallenge {
        challenge_kind: u8,
        target_tx_cid: Hash32,
        foundation: String,
        max_bond_lemma: Lemma,
        max_fee_lemma: Lemma,
        content_manifest: Vec<ContentBlobRef>,
    },
    ProofPatch {
        target_tx_cid: Hash32,
        foundation: String,
        compute_units: u16,
        priority_tip_lemma: Lemma,
        deps_lock: BTreeMap<String, Hash32>,
        content_manifest: Vec<ContentBlobRef>,
    },
    QedTransfer {
        to_wallet: WalletId,
        amount_lemma: Lemma,
        max_fee_lemma: Lemma,
        memo_opt: Option<u64>,
    },
    NodeBond {
        node_id: NodeId,
        amount_lemma: Lemma,
        max_fee_lemma: Lemma,
        register_opt: Option<NodeRegisterSpec>,
    },
    GoalCreate {
        goal_id: String,
        title: String,
        foundation: String,
        deps_lock: BTreeMap<String, Hash32>,
        compute_units: u16,
        priority_tip_lemma: Lemma,
        initial_escrow_lemma: Lemma,
        content_manifest: Vec<ContentBlobRef>,
    },
    GoalSponsor {
        goal_id: String,
        amount_lemma: Lemma,
        max_fee_lemma: Lemma,
    },
    GoalDecompose {
        parent_goal_id: String,
        foundation: String,
        bridge_weight_bps: Bps,
        subgoals: Vec<SubgoalHeadSpec>,
        sincerity_deposit_lemma: Lemma,
        compute_units: u16,
        priority_tip_lemma: Lemma,
        deps_lock: BTreeMap<String, Hash32>,
        content_manifest: Vec<ContentBlobRef>,
    },
    GoalCommit {
        goal_id: String,
        reopen_epoch: u32,
        commit_hash: Hash32,
        window_blocks: u64,
        max_deposit_lemma: Lemma,
        max_fee_lemma: Lemma,
    },
    DevnetAirdrop {
        recipient: WalletId,
    },
}

impl TxPayloadHead {
    pub const fn tag(&self) -> u8 {
        match self {
            Self::ProofSubmit { .. } => TAG_TX_PROOF_SUBMIT,
            Self::ProofChallenge { .. } => TAG_TX_PROOF_CHALLENGE,
            Self::ProofPatch { .. } => TAG_TX_PROOF_PATCH,
            Self::QedTransfer { .. } => TAG_TX_QED_TRANSFER,
            Self::NodeBond { .. } => TAG_TX_NODE_BOND,
            Self::GoalCreate { .. } => TAG_TX_GOAL_CREATE,
            Self::GoalSponsor { .. } => TAG_TX_GOAL_SPONSOR,
            Self::GoalDecompose { .. } => TAG_TX_GOAL_DECOMPOSE,
            Self::GoalCommit { .. } => TAG_TX_GOAL_COMMIT,
            Self::DevnetAirdrop { .. } => TAG_TX_DEVNET_AIRDROP,
        }
    }

    pub fn content_manifest(&self) -> &[ContentBlobRef] {
        match self {
            Self::ProofSubmit { content_manifest, .. }
            | Self::ProofChallenge { content_manifest, .. }
            | Self::ProofPatch { content_manifest, .. }
            | Self::GoalCreate { content_manifest, .. }
            | Self::GoalDecompose { content_manifest, .. } => content_manifest,
            Self::QedTransfer { .. }
            | Self::NodeBond { .. }
            | Self::GoalSponsor { .. }
            | Self::GoalCommit { .. }
            | Self::DevnetAirdrop { .. } => &[],
        }
    }

    pub const fn is_compile_tx(&self) -> bool {
        matches!(
            self,
            Self::ProofSubmit { .. }
                | Self::ProofPatch { .. }
                | Self::GoalCreate { .. }
                | Self::GoalDecompose { .. }
        )
    }

    pub fn foundation_opt(&self) -> Option<&str> {
        match self {
            Self::ProofSubmit { foundation, .. }
            | Self::ProofChallenge { foundation, .. }
            | Self::ProofPatch { foundation, .. }
            | Self::GoalCreate { foundation, .. }
            | Self::GoalDecompose { foundation, .. } => Some(foundation.as_str()),
            Self::QedTransfer { .. }
            | Self::NodeBond { .. }
            | Self::GoalSponsor { .. }
            | Self::GoalCommit { .. }
            | Self::DevnetAirdrop { .. } => None,
        }
    }

    pub const fn compute_units_opt(&self) -> Option<u16> {
        match self {
            Self::ProofSubmit { compute_units, .. }
            | Self::ProofPatch { compute_units, .. }
            | Self::GoalCreate { compute_units, .. }
            | Self::GoalDecompose { compute_units, .. } => Some(*compute_units),
            Self::ProofChallenge { .. }
            | Self::QedTransfer { .. }
            | Self::NodeBond { .. }
            | Self::GoalSponsor { .. }
            | Self::GoalCommit { .. }
            | Self::DevnetAirdrop { .. } => None,
        }
    }

    pub fn deps_lock_opt(&self) -> Option<&BTreeMap<String, Hash32>> {
        match self {
            Self::ProofSubmit { deps_lock, .. }
            | Self::ProofPatch { deps_lock, .. }
            | Self::GoalCreate { deps_lock, .. }
            | Self::GoalDecompose { deps_lock, .. } => Some(deps_lock),
            Self::ProofChallenge { .. }
            | Self::QedTransfer { .. }
            | Self::NodeBond { .. }
            | Self::GoalSponsor { .. }
            | Self::GoalCommit { .. }
            | Self::DevnetAirdrop { .. } => None,
        }
    }
}

impl CanonicalCbor for TxPayloadHead {
    fn to_cbor(&self) -> CborValue {
        let inner = match self {
            Self::ProofSubmit {
                module_name,
                foundation,
                compute_units,
                priority_tip_lemma,
                deps_lock,
                tags,
                goal_close,
                content_manifest,
            } => CborValue::Array(vec![
                CborValue::text(module_name.clone()),
                CborValue::text(foundation.clone()),
                CborValue::uint(*compute_units as u64),
                CborValue::uint(*priority_tip_lemma),
                CborValue::from_deps_lock(deps_lock),
                CborValue::Array(tags.iter().cloned().map(CborValue::Text).collect()),
                CborValue::opt(goal_close.as_ref(), CanonicalCbor::to_cbor),
                CborValue::Array(content_manifest.iter().map(CanonicalCbor::to_cbor).collect()),
            ]),
            Self::ProofChallenge {
                challenge_kind,
                target_tx_cid,
                foundation,
                max_bond_lemma,
                max_fee_lemma,
                content_manifest,
            } => CborValue::Array(vec![
                CborValue::uint(*challenge_kind as u64),
                CborValue::hash32(target_tx_cid),
                CborValue::text(foundation.clone()),
                CborValue::uint(*max_bond_lemma),
                CborValue::uint(*max_fee_lemma),
                CborValue::Array(content_manifest.iter().map(CanonicalCbor::to_cbor).collect()),
            ]),
            Self::ProofPatch {
                target_tx_cid,
                foundation,
                compute_units,
                priority_tip_lemma,
                deps_lock,
                content_manifest,
            } => CborValue::Array(vec![
                CborValue::hash32(target_tx_cid),
                CborValue::text(foundation.clone()),
                CborValue::uint(*compute_units as u64),
                CborValue::uint(*priority_tip_lemma),
                CborValue::from_deps_lock(deps_lock),
                CborValue::Array(content_manifest.iter().map(CanonicalCbor::to_cbor).collect()),
            ]),
            Self::QedTransfer {
                to_wallet,
                amount_lemma,
                max_fee_lemma,
                memo_opt,
            } => CborValue::Array(vec![
                CborValue::hash32(to_wallet),
                CborValue::uint(*amount_lemma),
                CborValue::uint(*max_fee_lemma),
                CborValue::opt(*memo_opt, CborValue::uint),
            ]),
            Self::NodeBond {
                node_id,
                amount_lemma,
                max_fee_lemma,
                register_opt,
            } => CborValue::Array(vec![
                CborValue::hash32(node_id),
                CborValue::uint(*amount_lemma),
                CborValue::uint(*max_fee_lemma),
                CborValue::opt(register_opt.as_ref(), CanonicalCbor::to_cbor),
            ]),
            Self::GoalCreate {
                goal_id,
                title,
                foundation,
                deps_lock,
                compute_units,
                priority_tip_lemma,
                initial_escrow_lemma,
                content_manifest,
            } => CborValue::Array(vec![
                CborValue::text(goal_id.clone()),
                CborValue::text(title.clone()),
                CborValue::text(foundation.clone()),
                CborValue::from_deps_lock(deps_lock),
                CborValue::uint(*compute_units as u64),
                CborValue::uint(*priority_tip_lemma),
                CborValue::uint(*initial_escrow_lemma),
                CborValue::Array(content_manifest.iter().map(CanonicalCbor::to_cbor).collect()),
            ]),
            Self::GoalSponsor {
                goal_id,
                amount_lemma,
                max_fee_lemma,
            } => CborValue::Array(vec![
                CborValue::text(goal_id.clone()),
                CborValue::uint(*amount_lemma),
                CborValue::uint(*max_fee_lemma),
            ]),
            Self::GoalDecompose {
                parent_goal_id,
                foundation,
                bridge_weight_bps,
                subgoals,
                sincerity_deposit_lemma,
                compute_units,
                priority_tip_lemma,
                deps_lock,
                content_manifest,
            } => CborValue::Array(vec![
                CborValue::text(parent_goal_id.clone()),
                CborValue::text(foundation.clone()),
                CborValue::uint(*bridge_weight_bps as u64),
                CborValue::Array(subgoals.iter().map(CanonicalCbor::to_cbor).collect()),
                CborValue::uint(*sincerity_deposit_lemma),
                CborValue::uint(*compute_units as u64),
                CborValue::uint(*priority_tip_lemma),
                CborValue::from_deps_lock(deps_lock),
                CborValue::Array(content_manifest.iter().map(CanonicalCbor::to_cbor).collect()),
            ]),
            Self::GoalCommit {
                goal_id,
                reopen_epoch,
                commit_hash,
                window_blocks,
                max_deposit_lemma,
                max_fee_lemma,
            } => CborValue::Array(vec![
                CborValue::text(goal_id.clone()),
                CborValue::uint(*reopen_epoch as u64),
                CborValue::hash32(commit_hash),
                CborValue::uint(*window_blocks),
                CborValue::uint(*max_deposit_lemma),
                CborValue::uint(*max_fee_lemma),
            ]),
            Self::DevnetAirdrop { recipient } => CborValue::Array(vec![CborValue::hash32(recipient)]),
        };
        CborValue::Array(vec![CborValue::uint(self.tag() as u64), inner])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let pair = v.as_array_exact(2)?;
        let tag = pair[0].as_u8()?;
        let body = &pair[1];
        match tag {
            TAG_TX_PROOF_SUBMIT => {
                let a = body.as_array_exact(8)?;
                let module_name = a[0].as_str()?.to_string();
                if !is_valid_lean_module_name(&module_name) {
                    return Err(CborError::ConstraintViolation(
                        "0x01 module_name is not a valid Lean module name",
                    ));
                }
                Ok(Self::ProofSubmit {
                    module_name,
                    foundation: a[1].as_str()?.to_string(),
                    compute_units: a[2].as_u16()?,
                    priority_tip_lemma: a[3].as_u64()?,
                    deps_lock: decode_deps_lock(&a[4])?,
                    tags: decode_vec_string(&a[5])?,
                    goal_close: a[6].as_opt(GoalCloseSpec::from_cbor)?,
                    content_manifest: a[7]
                        .as_array()?
                        .iter()
                        .map(ContentBlobRef::from_cbor)
                        .collect::<Result<_, _>>()?,
                })
            }
            TAG_TX_PROOF_CHALLENGE => {
                let a = body.as_array_exact(6)?;
                Ok(Self::ProofChallenge {
                    challenge_kind: a[0].as_u8()?,
                    target_tx_cid: a[1].as_hash32()?,
                    foundation: a[2].as_str()?.to_string(),
                    max_bond_lemma: a[3].as_u64()?,
                    max_fee_lemma: a[4].as_u64()?,
                    content_manifest: a[5]
                        .as_array()?
                        .iter()
                        .map(ContentBlobRef::from_cbor)
                        .collect::<Result<_, _>>()?,
                })
            }
            TAG_TX_PROOF_PATCH => {
                let a = body.as_array_exact(6)?;
                Ok(Self::ProofPatch {
                    target_tx_cid: a[0].as_hash32()?,
                    foundation: a[1].as_str()?.to_string(),
                    compute_units: a[2].as_u16()?,
                    priority_tip_lemma: a[3].as_u64()?,
                    deps_lock: decode_deps_lock(&a[4])?,
                    content_manifest: a[5]
                        .as_array()?
                        .iter()
                        .map(ContentBlobRef::from_cbor)
                        .collect::<Result<_, _>>()?,
                })
            }
            TAG_TX_QED_TRANSFER => {
                let a = body.as_array_exact(4)?;
                Ok(Self::QedTransfer {
                    to_wallet: a[0].as_hash32()?,
                    amount_lemma: a[1].as_u64()?,
                    max_fee_lemma: a[2].as_u64()?,
                    memo_opt: a[3].as_opt(CborValue::as_u64)?,
                })
            }
            TAG_TX_NODE_BOND => {
                let a = body.as_array_exact(4)?;
                Ok(Self::NodeBond {
                    node_id: a[0].as_hash32()?,
                    amount_lemma: a[1].as_u64()?,
                    max_fee_lemma: a[2].as_u64()?,
                    register_opt: a[3].as_opt(NodeRegisterSpec::from_cbor)?,
                })
            }
            TAG_TX_GOAL_CREATE => {
                let a = body.as_array_exact(8)?;
                Ok(Self::GoalCreate {
                    goal_id: a[0].as_str()?.to_string(),
                    title: a[1].as_str()?.to_string(),
                    foundation: a[2].as_str()?.to_string(),
                    deps_lock: decode_deps_lock(&a[3])?,
                    compute_units: a[4].as_u16()?,
                    priority_tip_lemma: a[5].as_u64()?,
                    initial_escrow_lemma: a[6].as_u64()?,
                    content_manifest: a[7]
                        .as_array()?
                        .iter()
                        .map(ContentBlobRef::from_cbor)
                        .collect::<Result<_, _>>()?,
                })
            }
            TAG_TX_GOAL_SPONSOR => {
                let a = body.as_array_exact(3)?;
                Ok(Self::GoalSponsor {
                    goal_id: a[0].as_str()?.to_string(),
                    amount_lemma: a[1].as_u64()?,
                    max_fee_lemma: a[2].as_u64()?,
                })
            }
            TAG_TX_GOAL_DECOMPOSE => {
                let a = body.as_array_exact(9)?;
                Ok(Self::GoalDecompose {
                    parent_goal_id: a[0].as_str()?.to_string(),
                    foundation: a[1].as_str()?.to_string(),
                    bridge_weight_bps: a[2].as_u16()?,
                    subgoals: a[3]
                        .as_array()?
                        .iter()
                        .map(SubgoalHeadSpec::from_cbor)
                        .collect::<Result<_, _>>()?,
                    sincerity_deposit_lemma: a[4].as_u64()?,
                    compute_units: a[5].as_u16()?,
                    priority_tip_lemma: a[6].as_u64()?,
                    deps_lock: decode_deps_lock(&a[7])?,
                    content_manifest: a[8]
                        .as_array()?
                        .iter()
                        .map(ContentBlobRef::from_cbor)
                        .collect::<Result<_, _>>()?,
                })
            }
            TAG_TX_GOAL_COMMIT => {
                let a = body.as_array_exact(6)?;
                Ok(Self::GoalCommit {
                    goal_id: a[0].as_str()?.to_string(),
                    reopen_epoch: a[1].as_u32()?,
                    commit_hash: a[2].as_hash32()?,
                    window_blocks: a[3].as_u64()?,
                    max_deposit_lemma: a[4].as_u64()?,
                    max_fee_lemma: a[5].as_u64()?,
                })
            }
            TAG_TX_DEVNET_AIRDROP => {
                let a = body.as_array_exact(1)?;
                Ok(Self::DevnetAirdrop {
                    recipient: a[0].as_hash32()?,
                })
            }
            other => Err(CborError::InvalidVariant(other as u64)),
        }
    }
}

/// 9-slot wallet-signed separable `TxHeader` (`SPEC-01 §1.0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxHeader {
    pub version: u8,
    pub network: Network,
    pub chain_context_hash: Hash32,
    pub sender: WalletId,
    pub sender_pubkey_opt: Option<AuthPubKey>,
    pub seq_num: u64,
    pub block_ref: u64,
    pub payload_head: TxPayloadHead,
    pub sig: AuthSig,
}

impl TxHeader {
    /// 6-slot unsigned projection for `LMR_TX_HEADER_V1` (`tx_cid == SignDigest`).
    pub fn unsigned_body(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.version as u64),
            CborValue::hash32(&self.sender),
            CborValue::opt(self.sender_pubkey_opt.as_ref(), CanonicalCbor::to_cbor),
            CborValue::uint(self.seq_num),
            CborValue::uint(self.block_ref),
            self.payload_head.to_cbor(),
        ])
    }

    /// Unique transaction identifier (`tx_cid == SignDigest("LMR_TX_HEADER_V1", ...)`).
    pub fn tx_cid(&self) -> Hash32 {
        sign_digest(
            DOMAIN_TX_HEADER_V1,
            self.network,
            &self.chain_context_hash,
            self.unsigned_body(),
        )
    }

    /// `manifest_hash = SHA256(CanonicalCBOR(tx_header.content_manifest))` (`SPEC-01 §0.4 / §3.4`).
    pub fn manifest_hash(&self) -> Hash32 {
        sha256(&encode_cbor(&CborValue::Array(
            self.payload_head
                .content_manifest()
                .iter()
                .map(CanonicalCbor::to_cbor)
                .collect(),
        )))
    }
}

impl CanonicalCbor for TxHeader {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.version as u64),
            CborValue::uint(self.network as u8 as u64),
            CborValue::hash32(&self.chain_context_hash),
            CborValue::hash32(&self.sender),
            CborValue::opt(self.sender_pubkey_opt.as_ref(), CanonicalCbor::to_cbor),
            CborValue::uint(self.seq_num),
            CborValue::uint(self.block_ref),
            self.payload_head.to_cbor(),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(9)?;
        let version = a[0].as_u8()?;
        if version != 1 {
            return Err(CborError::ConstraintViolation("TxHeader version != 1"));
        }
        let network = Network::try_from(a[1].as_u8()?)?;
        let payload_head = TxPayloadHead::from_cbor(&a[7])?;
        if network.is_production() && payload_head.tag() == TAG_TX_DEVNET_AIRDROP {
            return Err(CborError::ConstraintViolation(
                "0xF0 DevnetAirdrop forbidden on production network",
            ));
        }
        Ok(Self {
            version,
            network,
            chain_context_hash: a[2].as_hash32()?,
            sender: a[3].as_hash32()?,
            sender_pubkey_opt: a[4].as_opt(AuthPubKey::from_cbor)?,
            seq_num: a[5].as_u64()?,
            block_ref: a[6].as_u64()?,
            payload_head,
            sig: AuthSig::from_cbor(&a[8])?,
        })
    }
}

/// `[header, blobs]` submission package (`<= 128 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxEnvelope {
    pub header: TxHeader,
    pub blobs: Vec<Vec<u8>>,
}

impl CanonicalCbor for TxEnvelope {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.header.to_cbor(),
            CborValue::Array(self.blobs.iter().cloned().map(CborValue::Bytes).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let blobs = a[1]
            .as_array()?
            .iter()
            .map(|b| Ok(b.as_bytes()?.to_vec()))
            .collect::<Result<Vec<_>, CborError>>()?;
        Ok(Self {
            header: TxHeader::from_cbor(&a[0])?,
            blobs,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportedDecl {
    pub name: String,
    pub kind: u8,
    pub type_hash: Hash32,
}

impl CanonicalCbor for ExportedDecl {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::text(self.name.clone()),
            CborValue::uint(self.kind as u64),
            CborValue::hash32(&self.type_hash),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(3)?;
        let name = a[0].as_str()?.to_string();
        if name.is_empty() || name.len() > 128 {
            return Err(CborError::ConstraintViolation(
                "ExportedDecl name must be 1..=128 B",
            ));
        }
        let kind = a[1].as_u8()?;
        if !(1..=5).contains(&kind) {
            return Err(CborError::InvalidVariant(kind as u64));
        }
        Ok(Self {
            name,
            kind,
            type_hash: a[2].as_hash32()?,
        })
    }
}

/// Unified `exported_decls_hash = SHA256(CanonicalCBOR(exported_decls))` (`SPEC-01 §6.1 / A02`).
pub fn calc_exported_decls_hash(decls: &[ExportedDecl]) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(
        decls.iter().map(CanonicalCbor::to_cbor).collect(),
    )))
}

/// 6-element `LMR_STUB_IFACE_V3` / `LMR_STUB_IFACE_RAW_V3` empty baseline (`SPEC-02 v1.0.0-rc12`).
pub fn empty_stub_iface_v3_cbor(raw: bool) -> Vec<u8> {
    let tag = if raw {
        "LMR_STUB_IFACE_RAW_V3"
    } else {
        "LMR_STUB_IFACE_V3"
    };
    encode_cbor(&CborValue::Array(vec![
        CborValue::text(tag),
        CborValue::Array(vec![]),
        CborValue::Array(vec![]),
        CborValue::Array(vec![]),
        CborValue::Array(vec![]),
        CborValue::Array(vec![]),
    ]))
}

/// 11-slot `CommitteeOutcome` (`SPEC-01 §3.2`, `<= 32 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeOutcome {
    pub tx_cid: Hash32,
    pub block_ref: u64,
    pub verdict_kind: u8,
    pub reject_kind: u8,
    pub verdict_hash: Hash32,
    pub stub_cid: Option<Hash32>,
    pub goal_match: u8,
    pub matched_decl: Option<String>,
    pub used_dep_cids: Vec<Hash32>,
    pub transitive_axioms: Vec<String>,
    pub exported_decls: Vec<ExportedDecl>,
}

impl CommitteeOutcome {
    pub const VERDICT_PASS: u8 = 1;
    pub const VERDICT_REJECT: u8 = 2;

    pub const REJECT_NONE: u8 = 0;
    pub const REJECT_HEARTBEAT_EXCEEDED: u8 = 1;
    pub const REJECT_TYPE_ERROR: u8 = 2;
    pub const REJECT_AXIOM_VIOLATION: u8 = 3;
    pub const REJECT_SYNTAX_OR_CANONICAL: u8 = 4;
    pub const REJECT_INVALID_GOAL_OR_BRIDGE: u8 = 5;
    pub const REJECT_RESOURCE_LIMIT_EXCEEDED: u8 = 6;

    pub const GOAL_MATCH_NONE: u8 = 0;
    pub const GOAL_MATCH_PROVED: u8 = 1;
    pub const GOAL_MATCH_REFUTED: u8 = 2;

    pub fn outcome_hash(&self) -> Hash32 {
        sha256(&self.encode_canonical())
    }

    /// `SHA256(CanonicalCBOR(["LMR_VERDICT_V1", network, genesis_hash, foundation, tx_cid, used_dep_cids, exported_decls, transitive_axioms, stub_cid_opt, goal_match, matched_decl_opt, verdict_kind, reject_kind]))`.
    pub fn calc_verdict_hash(
        &self,
        network: Network,
        genesis_hash: &Hash32,
        foundation: &str,
    ) -> Hash32 {
        sha256(&encode_cbor(&CborValue::Array(vec![
            CborValue::text("LMR_VERDICT_V1"),
            CborValue::uint(network as u8 as u64),
            CborValue::hash32(genesis_hash),
            CborValue::text(foundation),
            CborValue::hash32(&self.tx_cid),
            CborValue::Array(self.used_dep_cids.iter().map(CborValue::hash32).collect()),
            CborValue::Array(self.exported_decls.iter().map(CanonicalCbor::to_cbor).collect()),
            CborValue::Array(
                self.transitive_axioms
                    .iter()
                    .cloned()
                    .map(CborValue::Text)
                    .collect(),
            ),
            CborValue::opt(self.stub_cid, |h| CborValue::hash32(&h)),
            CborValue::uint(self.goal_match as u64),
            CborValue::opt(self.matched_decl.as_deref(), CborValue::text),
            CborValue::uint(self.verdict_kind as u64),
            CborValue::uint(self.reject_kind as u64),
        ])))
    }

    pub fn validate_invariants(&self) -> Result<(), CborError> {
        if self.used_dep_cids.len() > 128 {
            return Err(CborError::ConstraintViolation("used_dep_cids > 128"));
        }
        for w in self.used_dep_cids.windows(2) {
            if w[0] >= w[1] {
                return Err(CborError::ConstraintViolation(
                    "used_dep_cids not strictly ascending deduplicated",
                ));
            }
        }
        if self.transitive_axioms.len() > 16 {
            return Err(CborError::ConstraintViolation("transitive_axioms > 16"));
        }
        if self
            .transitive_axioms
            .iter()
            .any(|s| s.is_empty() || s.len() > 128)
        {
            return Err(CborError::ConstraintViolation("axiom name must be 1..=128 B"));
        }
        for w in self.transitive_axioms.windows(2) {
            if w[0].as_bytes() >= w[1].as_bytes() {
                return Err(CborError::ConstraintViolation(
                    "transitive_axioms not strictly ascending deduplicated",
                ));
            }
        }
        if self.exported_decls.len() > 128 {
            return Err(CborError::ConstraintViolation("exported_decls > 128"));
        }
        for decl in &self.exported_decls {
            if decl.name.is_empty() || decl.name.len() > 128 {
                return Err(CborError::ConstraintViolation(
                    "exported_decl name must be 1..=128 B",
                ));
            }
            if !(1..=5).contains(&decl.kind) {
                return Err(CborError::InvalidVariant(decl.kind as u64));
            }
        }
        for w in self.exported_decls.windows(2) {
            if w[0].name.as_bytes() >= w[1].name.as_bytes() {
                return Err(CborError::ConstraintViolation(
                    "exported_decls not strictly ascending deduplicated by name",
                ));
            }
        }
        if self.goal_match > 2 {
            return Err(CborError::InvalidVariant(self.goal_match as u64));
        }
        match self.verdict_kind {
            Self::VERDICT_PASS => {
                if self.reject_kind != Self::REJECT_NONE {
                    return Err(CborError::ConstraintViolation("PASS with non-zero reject_kind"));
                }
                if (self.goal_match != 0) != self.matched_decl.is_some() {
                    return Err(CborError::ConstraintViolation("goal_match/matched_decl mismatch"));
                }
            }
            Self::VERDICT_REJECT => {
                if !(1..=6).contains(&self.reject_kind) {
                    return Err(CborError::InvalidVariant(self.reject_kind as u64));
                }
                if self.stub_cid.is_some()
                    || self.goal_match != 0
                    || self.matched_decl.is_some()
                    || !self.used_dep_cids.is_empty()
                    || !self.exported_decls.is_empty()
                {
                    return Err(CborError::ConstraintViolation("REJECT with non-empty PASS fields"));
                }
                if self.reject_kind != Self::REJECT_AXIOM_VIOLATION
                    && !self.transitive_axioms.is_empty()
                {
                    return Err(CborError::ConstraintViolation(
                        "non-axiom REJECT with transitive_axioms",
                    ));
                }
            }
            other => return Err(CborError::InvalidVariant(other as u64)),
        }
        Ok(())
    }
}

impl CanonicalCbor for CommitteeOutcome {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.tx_cid),
            CborValue::uint(self.block_ref),
            CborValue::uint(self.verdict_kind as u64),
            CborValue::uint(self.reject_kind as u64),
            CborValue::hash32(&self.verdict_hash),
            CborValue::opt(self.stub_cid, |h| CborValue::hash32(&h)),
            CborValue::uint(self.goal_match as u64),
            CborValue::opt(self.matched_decl.as_deref(), CborValue::text),
            CborValue::Array(self.used_dep_cids.iter().map(CborValue::hash32).collect()),
            CborValue::Array(
                self.transitive_axioms
                    .iter()
                    .cloned()
                    .map(CborValue::Text)
                    .collect(),
            ),
            CborValue::Array(self.exported_decls.iter().map(CanonicalCbor::to_cbor).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(11)?;
        let out = Self {
            tx_cid: a[0].as_hash32()?,
            block_ref: a[1].as_u64()?,
            verdict_kind: a[2].as_u8()?,
            reject_kind: a[3].as_u8()?,
            verdict_hash: a[4].as_hash32()?,
            stub_cid: a[5].as_opt(CborValue::as_hash32)?,
            goal_match: a[6].as_u8()?,
            matched_decl: a[7].as_opt(|x| Ok(x.as_str()?.to_string()))?,
            used_dep_cids: decode_vec_hash32(&a[8])?,
            transitive_axioms: decode_vec_string(&a[9])?,
            exported_decls: a[10]
                .as_array()?
                .iter()
                .map(ExportedDecl::from_cbor)
                .collect::<Result<_, _>>()?,
        };
        out.validate_invariants()?;
        Ok(out)
    }
}

pub(super) fn committee_reveal_digest(
    network: Network,
    chain_context_hash: &Hash32,
    tx_cid: &Hash32,
    attempt: u8,
    outcome_hash: &Hash32,
    checker: (&NodeId, &Hash32, u64),
) -> Hash32 {
    sign_digest(
        DOMAIN_REVEAL_V1,
        network,
        chain_context_hash,
        CborValue::Array(vec![
            CborValue::hash32(tx_cid),
            CborValue::uint(attempt as u64),
            CborValue::hash32(outcome_hash),
            CborValue::hash32(checker.0),
            CborValue::hash32(checker.1),
            CborValue::uint(checker.2),
        ]),
    )
}

/// 4-slot `CommitteeAttestation` (`SPEC-01 §4.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeAttestation {
    pub checker_node_id: NodeId,
    pub nonce: Hash32,
    pub heartbeats_raw: u64,
    pub sig: AuthSig,
}

impl CommitteeAttestation {
    /// `LMR_REVEAL_V1` signing digest over `[tx_cid, attempt, outcome_hash, checker_node_id, nonce, heartbeats_raw]`.
    pub fn reveal_digest(
        &self,
        network: Network,
        chain_context_hash: &Hash32,
        tx_cid: &Hash32,
        attempt: u8,
        outcome_hash: &Hash32,
    ) -> Hash32 {
        committee_reveal_digest(
            network,
            chain_context_hash,
            tx_cid,
            attempt,
            outcome_hash,
            (&self.checker_node_id, &self.nonce, self.heartbeats_raw),
        )
    }
}

impl CanonicalCbor for CommitteeAttestation {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.checker_node_id),
            CborValue::hash32(&self.nonce),
            CborValue::uint(self.heartbeats_raw),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        Ok(Self {
            checker_node_id: a[0].as_hash32()?,
            nonce: a[1].as_hash32()?,
            heartbeats_raw: a[2].as_u64()?,
            sig: AuthSig::from_cbor(&a[3])?,
        })
    }
}

/// 3-slot `CommitteeOutcomeCert` (`SPEC-01 §4.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeOutcomeCert {
    pub attempt: u8,
    pub outcome: CommitteeOutcome,
    pub attestations: Vec<CommitteeAttestation>,
}

impl CommitteeOutcomeCert {
    pub fn cert_hash(&self) -> Hash32 {
        sha256(&self.encode_canonical())
    }
}

impl CanonicalCbor for CommitteeOutcomeCert {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.attempt as u64),
            self.outcome.to_cbor(),
            CborValue::Array(self.attestations.iter().map(CanonicalCbor::to_cbor).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(3)?;
        let attempt = a[0].as_u8()?;
        if attempt > 2 {
            return Err(CborError::InvalidVariant(attempt as u64));
        }
        Ok(Self {
            attempt,
            outcome: CommitteeOutcome::from_cbor(&a[1])?,
            attestations: a[2]
                .as_array()?
                .iter()
                .map(CommitteeAttestation::from_cbor)
                .collect::<Result<_, _>>()?,
        })
    }
}

/// 4-slot `TxExecutionRecord` (`0x80 COMMITTEE_CONFIRM` / `0x81 COMMITTEE_REJECT` / `0x71`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxExecutionRecord {
    pub tx_header: TxHeader,
    pub outcome_cert: CommitteeOutcomeCert,
    pub stub_lean_zstd: Option<Vec<u8>>,
    pub goal_statements_zstd: Vec<Vec<u8>>,
}

impl CanonicalCbor for TxExecutionRecord {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.tx_header.to_cbor(),
            self.outcome_cert.to_cbor(),
            CborValue::opt(self.stub_lean_zstd.as_deref(), CborValue::bytes),
            CborValue::Array(
                self.goal_statements_zstd
                    .iter()
                    .cloned()
                    .map(CborValue::Bytes)
                    .collect(),
            ),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        let goal_statements_zstd = a[3]
            .as_array()?
            .iter()
            .map(|b| Ok(b.as_bytes()?.to_vec()))
            .collect::<Result<Vec<_>, CborError>>()?;
        Ok(Self {
            tx_header: TxHeader::from_cbor(&a[0])?,
            outcome_cert: CommitteeOutcomeCert::from_cbor(&a[1])?,
            stub_lean_zstd: a[2].as_opt(|b| Ok(b.as_bytes()?.to_vec()))?,
            goal_statements_zstd,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::SIG_ALG_ED25519;

    #[test]
    fn lean_ident_and_module_name_validators() {
        assert!(is_valid_lean_ident("Foo.bar_1'"));
        assert!(is_valid_lean_ident("_helper"));
        assert!(!is_valid_lean_ident(""));
        assert!(!is_valid_lean_ident("A..B"));
        assert!(!is_valid_lean_ident(".A"));
        assert!(!is_valid_lean_ident("A."));
        assert!(!is_valid_lean_ident("1abc"));
        assert!(!is_valid_lean_ident("Foo bar"));
        assert!(!is_valid_lean_ident("Foo\nbar"));
        assert!(!is_valid_lean_ident("Foo\"bar"));
        assert!(!is_valid_lean_ident("Foo/bar"));
        assert!(!is_valid_lean_ident(&"a".repeat(257)));

        assert!(is_valid_lean_module_name("MyMod.Sub_1"));
        assert!(is_valid_lean_module_name("U_0123456789abcdef.Goldbach"));
        assert!(!is_valid_lean_module_name(""));
        assert!(!is_valid_lean_module_name("_LmrWrap.Foo"));
        assert!(!is_valid_lean_module_name("Lean.Core"));
        assert!(!is_valid_lean_module_name("Lake"));
        assert!(!is_valid_lean_module_name("Init.Prelude"));
        assert!(!is_valid_lean_module_name("Std.Data"));
        assert!(!is_valid_lean_module_name("Mathlib.Data.Nat"));
        assert!(!is_valid_lean_module_name("Lemmarium.Stub"));
        assert!(!is_valid_lean_module_name("LeanExport.Foo"));
        assert!(!is_valid_lean_module_name("lean.Core"));
        assert!(!is_valid_lean_module_name("IO.Fs"));
        assert!(!is_valid_lean_module_name("io.Fs"));
        assert!(!is_valid_lean_module_name("System.Env"));
        assert!(!is_valid_lean_module_name("system.Env"));
        assert!(!is_valid_lean_module_name("A..B"));
        assert!(!is_valid_lean_module_name("Mod'Quote"));
        assert!(!is_valid_lean_module_name(&"A".repeat(129)));
    }

    #[test]
    fn content_blob_ref_cap_and_production_airdrop_decode_rejected() {
        let big = ContentBlobRef {
            role: 5,
            cid: [1u8; 32],
            raw_bytes: u32::MAX,
            chunk_root: [2u8; 32],
        };
        assert!(ContentBlobRef::decode_canonical(&big.encode_canonical()).is_err());
        let over = ContentBlobRef {
            role: 1,
            cid: [1u8; 32],
            raw_bytes: MAX_BLOB_RAW_BYTES + 1,
            chunk_root: [2u8; 32],
        };
        assert!(ContentBlobRef::decode_canonical(&over.encode_canonical()).is_err());
        let ok = ContentBlobRef {
            role: 5,
            cid: [1u8; 32],
            raw_bytes: MAX_BLOB_RAW_BYTES,
            chunk_root: [2u8; 32],
        };
        assert_eq!(ContentBlobRef::decode_canonical(&ok.encode_canonical()).unwrap(), ok);

        // Production network 0xF0 DevnetAirdrop rejected at TxHeader::from_cbor
        let prod_airdrop = TxHeader {
            version: 1,
            network: Network::Mainnet,
            chain_context_hash: [0u8; 32],
            sender: [1u8; 32],
            sender_pubkey_opt: None,
            seq_num: 1,
            block_ref: 0,
            payload_head: TxPayloadHead::DevnetAirdrop { recipient: [2u8; 32] },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        };
        assert!(TxHeader::decode_canonical(&prod_airdrop.encode_canonical()).is_err());
        let mut dev_airdrop = prod_airdrop;
        dev_airdrop.network = Network::Devnet;
        assert!(TxHeader::decode_canonical(&dev_airdrop.encode_canonical()).is_ok());
    }

    #[test]
    fn committee_outcome_enforces_strict_ordering_and_decl_bounds() {
        let base = CommitteeOutcome {
            tx_cid: [1u8; 32],
            block_ref: 1,
            verdict_kind: CommitteeOutcome::VERDICT_PASS,
            reject_kind: 0,
            verdict_hash: [2u8; 32],
            stub_cid: Some([3u8; 32]),
            goal_match: 0,
            matched_decl: None,
            used_dep_cids: vec![[1u8; 32], [2u8; 32]],
            transitive_axioms: vec!["Classical.choice".into(), "propext".into()],
            exported_decls: vec![
                ExportedDecl { name: "A.one".into(), kind: 1, type_hash: [4u8; 32] },
                ExportedDecl { name: "B.two".into(), kind: 2, type_hash: [5u8; 32] },
            ],
        };
        assert!(base.validate_invariants().is_ok());

        let mut dup_dep = base.clone();
        dup_dep.used_dep_cids = vec![[2u8; 32], [2u8; 32]];
        assert!(dup_dep.validate_invariants().is_err());

        let mut unsort_ax = base.clone();
        unsort_ax.transitive_axioms = vec!["propext".into(), "Classical.choice".into()];
        assert!(unsort_ax.validate_invariants().is_err());

        let mut unsort_decl = base.clone();
        unsort_decl.exported_decls.reverse();
        assert!(unsort_decl.validate_invariants().is_err());

        let mut bad_kind = base;
        bad_kind.exported_decls[0].kind = 6;
        assert!(bad_kind.validate_invariants().is_err());
    }
}
