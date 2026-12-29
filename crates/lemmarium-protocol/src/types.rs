//! Complete Lemmarium v1.0.0-rc17 wire & consensus types, 39 protocol tags,
//! 17 signature domains, `BlockHeader` (16-field) / `BlockBody` (9-field) / `Block` (3-field),
//! `0x82 / 0x79 / 0x7A` S2d frames, and strict length-prefixed `WireFrame` framing.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lemmarium_crypto::{
    AuthPubKey, AuthSig, Hash32, NodeId, SeedPubKey, SeedReveal, WalletId, sha256,
};

use crate::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor, encode_cbor};
use crate::merkle::CHUNK_SIZE_BYTES;
use crate::params::GenesisSeed;

/// Token unit (`u64`, `1 QED = 1_000_000_000 lemma`).
pub type Lemma = u64;
/// Basis points (`0..=10_000`).
pub type Bps = u16;
/// UTC Unix timestamp in seconds.
pub type UnixSec = u64;

// ---------------------------------------------------------------------------
// 39 Protocol Tags (`SPEC-01 §1..§4`)
// ---------------------------------------------------------------------------

// Channel 1: 10 TX Action Tags
pub const TAG_TX_PROOF_SUBMIT: u8 = 0x01;
pub const TAG_TX_PROOF_CHALLENGE: u8 = 0x02;
pub const TAG_TX_PROOF_PATCH: u8 = 0x03;
pub const TAG_TX_QED_TRANSFER: u8 = 0x10;
pub const TAG_TX_NODE_BOND: u8 = 0x11;
pub const TAG_TX_GOAL_CREATE: u8 = 0x20;
pub const TAG_TX_GOAL_SPONSOR: u8 = 0x21;
pub const TAG_TX_GOAL_DECOMPOSE: u8 = 0x22;
pub const TAG_TX_GOAL_COMMIT: u8 = 0x23;
pub const TAG_TX_DEVNET_AIRDROP: u8 = 0xF0;

// Channel 2: 2 Node Control Frame Tags
pub const TAG_NODE_LEAVE: u8 = 0x31;
pub const TAG_NODE_HEARTBEAT: u8 = 0x32;

// Channel 3: 1 Handshake + 5 Committee/Review + 7 BFT + 11 Sync/DA/Audit/S2d = 24 Frame Tags
pub const TAG_PEER_HELLO: u8 = 0x40;
pub const TAG_COMMITTEE_PROPOSE: u8 = 0x50;
pub const TAG_COMMITTEE_COMMIT: u8 = 0x51;
pub const TAG_COMMITTEE_REVEAL: u8 = 0x53;
pub const TAG_REVIEW_VOTE: u8 = 0x55;
pub const TAG_REVIEW_CERT: u8 = 0x56;
pub const TAG_GENESIS_READY: u8 = 0x60;
pub const TAG_BLOCK_PROPOSE: u8 = 0x61;
pub const TAG_BLOCK_PREVOTE: u8 = 0x62;
pub const TAG_BLOCK_PRECOMMIT: u8 = 0x63;
pub const TAG_LEDGER_TX_FORWARD: u8 = 0x64;
pub const TAG_WANT_PROPOSAL: u8 = 0x65;
pub const TAG_DOUBLE_SIGN_REPORT: u8 = 0x66;
pub const TAG_WANT_TX_RECORD: u8 = 0x70;
pub const TAG_TX_RECORD_RESPONSE: u8 = 0x71;
pub const TAG_WANT_SOURCE: u8 = 0x72;
pub const TAG_SOURCE_RESPONSE: u8 = 0x73;
pub const TAG_WANT_BLOCK: u8 = 0x74;
pub const TAG_BLOCK_RESPONSE: u8 = 0x75;
pub const TAG_ARCHIVE_AUDIT_PROOF: u8 = 0x76;
pub const TAG_DA_PUSH_SOURCE: u8 = 0x77;
pub const TAG_DA_RECEIPT: u8 = 0x78;
pub const TAG_BLOCK_SHARD_PUSH: u8 = 0x79;
pub const TAG_BLOCK_SHARD_SYNC: u8 = 0x7A;

// Channel 4: 3 Gossip Broadcast Frame Tags
pub const TAG_COMMITTEE_CONFIRM: u8 = 0x80;
pub const TAG_COMMITTEE_REJECT: u8 = 0x81;
pub const TAG_BLOCK_FINALIZED_ANNOUNCE: u8 = 0x82;

pub const PROTOCOL_VERSION_V1: u16 = 1;
pub const WIRE_ALPN: &[u8] = b"/lemmarium/wire/1";
pub const GOSSIP_TX_MAX_MESSAGE_BYTES: usize = 256 * 1024 + 1024; // 263,168 B
pub const GOSSIP_BLK_MAX_MESSAGE_BYTES: usize = 32 * 1024 + 1024; // 33,792 B
pub const GOSSIP_MIN_SUBSCRIPTION_CAPACITY: usize = 2048;

pub const ALL_TX_ACTION_TAGS: [u8; 10] = [
    TAG_TX_PROOF_SUBMIT,
    TAG_TX_PROOF_CHALLENGE,
    TAG_TX_PROOF_PATCH,
    TAG_TX_QED_TRANSFER,
    TAG_TX_NODE_BOND,
    TAG_TX_GOAL_CREATE,
    TAG_TX_GOAL_SPONSOR,
    TAG_TX_GOAL_DECOMPOSE,
    TAG_TX_GOAL_COMMIT,
    TAG_TX_DEVNET_AIRDROP,
];

pub const ALL_WIRE_FRAME_TAGS: [u8; 29] = [
    TAG_NODE_LEAVE,
    TAG_NODE_HEARTBEAT,
    TAG_PEER_HELLO,
    TAG_COMMITTEE_PROPOSE,
    TAG_COMMITTEE_COMMIT,
    TAG_COMMITTEE_REVEAL,
    TAG_REVIEW_VOTE,
    TAG_REVIEW_CERT,
    TAG_GENESIS_READY,
    TAG_BLOCK_PROPOSE,
    TAG_BLOCK_PREVOTE,
    TAG_BLOCK_PRECOMMIT,
    TAG_LEDGER_TX_FORWARD,
    TAG_WANT_PROPOSAL,
    TAG_DOUBLE_SIGN_REPORT,
    TAG_WANT_TX_RECORD,
    TAG_TX_RECORD_RESPONSE,
    TAG_WANT_SOURCE,
    TAG_SOURCE_RESPONSE,
    TAG_WANT_BLOCK,
    TAG_BLOCK_RESPONSE,
    TAG_ARCHIVE_AUDIT_PROOF,
    TAG_DA_PUSH_SOURCE,
    TAG_DA_RECEIPT,
    TAG_BLOCK_SHARD_PUSH,
    TAG_BLOCK_SHARD_SYNC,
    TAG_COMMITTEE_CONFIRM,
    TAG_COMMITTEE_REJECT,
    TAG_BLOCK_FINALIZED_ANNOUNCE,
];

pub const TOTAL_PROTOCOL_TAGS: usize = ALL_TX_ACTION_TAGS.len() + ALL_WIRE_FRAME_TAGS.len();

/// Unified 1-byte stream transport status codes (`SPEC-01 §0.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamStatus {
    Ok = 0x00,
    NotFound = 0x01,
    InvalidMsg = 0x02,
    BusyOrFull = 0x03,
    VersionOrChainMismatch = 0x04,
}

impl TryFrom<u8> for StreamStatus {
    type Error = CborError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Ok),
            0x01 => Ok(Self::NotFound),
            0x02 => Ok(Self::InvalidMsg),
            0x03 => Ok(Self::BusyOrFull),
            0x04 => Ok(Self::VersionOrChainMismatch),
            other => Err(CborError::InvalidVariant(other as u64)),
        }
    }
}

/// Hard per-tag `MAX_FRAME_BYTES` (`body_len = 1 + len(cbor_payload)`) per `SPEC-01 §0.3..§4`.
pub const fn max_frame_bytes(msg_tag: u8) -> Option<usize> {
    const K: usize = 1024;
    const M: usize = 1024 * 1024;
    match msg_tag {
        TAG_NODE_LEAVE | TAG_NODE_HEARTBEAT => Some(16 * K),
        TAG_PEER_HELLO => Some(8 * K),
        TAG_COMMITTEE_PROPOSE => Some(256 * K),
        TAG_COMMITTEE_COMMIT => Some(8 * K),
        TAG_COMMITTEE_REVEAL => Some(64 * K),
        TAG_REVIEW_VOTE => Some(8 * K),
        TAG_REVIEW_CERT => Some(32 * K),
        TAG_GENESIS_READY | TAG_BLOCK_PREVOTE | TAG_BLOCK_PRECOMMIT => Some(8 * K),
        TAG_BLOCK_PROPOSE => Some(8 * M),
        TAG_LEDGER_TX_FORWARD => Some(16 * K + 16), // 16,400 B (A3 fix)
        TAG_WANT_PROPOSAL => Some(K),
        TAG_DOUBLE_SIGN_REPORT => Some(16 * K),
        TAG_WANT_TX_RECORD
        | TAG_TX_RECORD_RESPONSE
        | TAG_WANT_SOURCE
        | TAG_SOURCE_RESPONSE
        | TAG_WANT_BLOCK
        | TAG_BLOCK_RESPONSE => Some(8 * M),
        TAG_ARCHIVE_AUDIT_PROOF => Some(16 * K),
        TAG_DA_PUSH_SOURCE => Some(256 * K),
        TAG_DA_RECEIPT => Some(8 * K),
        TAG_BLOCK_SHARD_PUSH => Some(320 * K),
        TAG_BLOCK_SHARD_SYNC => Some(K), // request cap; response is Frame(0x79) <= 320 KiB
        TAG_COMMITTEE_CONFIRM => Some(256 * K),
        TAG_COMMITTEE_REJECT => Some(64 * K),
        TAG_BLOCK_FINALIZED_ANNOUNCE => Some(32 * K),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 17 Signature Domains (`SPEC-01 §0.4`) & Gossip Topic IDs
// ---------------------------------------------------------------------------

pub const DOMAIN_TX_HEADER_V1: &str = "LMR_TX_HEADER_V1";
pub const DOMAIN_NODE_REG_V1: &str = "LMR_NODE_REG_V1";
pub const DOMAIN_BLS_POP_V1: &str = "LMR_BLS_POP_V1";
pub const DOMAIN_PEER_HELLO_V1: &str = "LMR_PEER_HELLO_V1";
pub const DOMAIN_NODE_CTRL_V1: &str = "LMR_NODE_CTRL_V1";
pub const DOMAIN_COMMIT_V1: &str = "LMR_COMMIT_V1";
pub const DOMAIN_REVEAL_V1: &str = "LMR_REVEAL_V1";
pub const DOMAIN_REVIEW_VOTE_V1: &str = "LMR_REVIEW_VOTE_V1";
pub const DOMAIN_WHISTLEBLOWER_V1: &str = "LMR_WHISTLEBLOWER_V1";
pub const DOMAIN_GENESIS_READY_V1: &str = "LMR_GENESIS_READY_V1";
pub const DOMAIN_BLOCK_PROPOSE_V1: &str = "LMR_BLOCK_PROPOSE_V1";
pub const DOMAIN_PREVOTE_V1: &str = "LMR_PREVOTE_V1";
pub const DOMAIN_PRECOMMIT_V1: &str = "LMR_PRECOMMIT_V1";
pub const DOMAIN_BLS_SEED_V1: &str = "LMR_BLS_SEED_V1";
pub const DOMAIN_DA_RECEIPT_V1: &str = "LMR_DA_RECEIPT_V1";
pub const DOMAIN_AUDIT_PROOF_V1: &str = "LMR_AUDIT_PROOF_V1";
pub const DOMAIN_BLOCK_ANNOUNCE_V1: &str = "LMR_BLOCK_ANNOUNCE_V1";

pub const ALL_SIGNATURE_DOMAINS: [&str; 17] = [
    DOMAIN_TX_HEADER_V1,
    DOMAIN_NODE_REG_V1,
    DOMAIN_BLS_POP_V1,
    DOMAIN_PEER_HELLO_V1,
    DOMAIN_NODE_CTRL_V1,
    DOMAIN_COMMIT_V1,
    DOMAIN_REVEAL_V1,
    DOMAIN_REVIEW_VOTE_V1,
    DOMAIN_WHISTLEBLOWER_V1,
    DOMAIN_GENESIS_READY_V1,
    DOMAIN_BLOCK_PROPOSE_V1,
    DOMAIN_PREVOTE_V1,
    DOMAIN_PRECOMMIT_V1,
    DOMAIN_BLS_SEED_V1,
    DOMAIN_DA_RECEIPT_V1,
    DOMAIN_AUDIT_PROOF_V1,
    DOMAIN_BLOCK_ANNOUNCE_V1,
];

pub const TOTAL_SIGNATURE_DOMAINS: usize = ALL_SIGNATURE_DOMAINS.len();

/// Network enum (`1 = MAINNET`, `2 = TESTNET`, `3 = DEVNET`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Network {
    Mainnet = 1,
    Testnet = 2,
    Devnet = 3,
}

impl Network {
    #[inline]
    pub const fn is_production(self) -> bool {
        matches!(self, Self::Mainnet | Self::Testnet)
    }
}

impl TryFrom<u8> for Network {
    type Error = CborError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::Mainnet),
            2 => Ok(Self::Testnet),
            3 => Ok(Self::Devnet),
            other => Err(CborError::InvalidVariant(other as u64)),
        }
    }
}

/// Unified domain-separated signing digest (`SPEC-01 §0.4`):
/// `SHA256(CanonicalCBOR([domain_tag, network, chain_context_hash, unsigned_body]))`.
pub fn sign_digest(
    domain_tag: &str,
    network: Network,
    chain_context_hash: &Hash32,
    unsigned_body: CborValue,
) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text(domain_tag),
        CborValue::uint(network as u8 as u64),
        CborValue::hash32(chain_context_hash),
        unsigned_body,
    ])))
}

fn gossip_topic_id(domain: &str, network: Network, genesis_hash: &Hash32) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text(domain),
        CborValue::uint(network as u8 as u64),
        CborValue::hash32(genesis_hash),
    ])))
}

/// S2d isolated `TopicId_tx = SHA256(CanonicalCBOR(["LMR_GOSSIP_TX_V1", network, genesis_hash]))`.
pub fn gossip_tx_topic_id(network: Network, genesis_hash: &Hash32) -> Hash32 {
    gossip_topic_id("LMR_GOSSIP_TX_V1", network, genesis_hash)
}

/// S2d isolated `TopicId_blk = SHA256(CanonicalCBOR(["LMR_GOSSIP_BLK_V1", network, genesis_hash]))`.
pub fn gossip_blk_topic_id(network: Network, genesis_hash: &Hash32) -> Hash32 {
    gossip_topic_id("LMR_GOSSIP_BLK_V1", network, genesis_hash)
}

/// `next_block_seed = SHA256(CanonicalCBOR(["LMR_NEXT_SEED_V1", prev_block_seed, proposer_bls_reveal]))`.
pub fn calc_next_block_seed(prev_block_seed: &Hash32, reveal: &SeedReveal) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_NEXT_SEED_V1"),
        CborValue::hash32(prev_block_seed),
        reveal.to_cbor(),
    ])))
}

/// `case_id = SHA256(CanonicalCBOR(["LMR_CASE_V1", target_tx_cid, case_nonce]))`.
pub fn calc_case_id(target_tx_cid: &Hash32, case_nonce: u32) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_CASE_V1"),
        CborValue::hash32(target_tx_cid),
        CborValue::uint(case_nonce as u64),
    ])))
}

/// `LMR_GOAL_COMMIT_V1` blind commitment hash (`SPEC-01 §1.8`).
pub fn calc_goal_commit_hash(
    network: Network,
    chain_context_hash: &Hash32,
    sender: &WalletId,
    goal_id: &str,
    reopen_epoch: u32,
    source_cid: &Hash32,
    commit_salt: &Hash32,
) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_GOAL_COMMIT_V1"),
        CborValue::uint(network as u8 as u64),
        CborValue::hash32(chain_context_hash),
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

/// `0x06` double-sign idempotency key hash: `SHA256(CanonicalCBOR([witness_id, block_height, round, step]))`.
pub fn calc_double_sign_fact_hash(
    witness_id: &NodeId,
    block_height: u64,
    round: u32,
    step: u8,
) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::hash32(witness_id),
        CborValue::uint(block_height),
        CborValue::uint(round as u64),
        CborValue::uint(step as u64),
    ])))
}

// ---------------------------------------------------------------------------
// CanonicalCbor impls for lemmarium-crypto tagged key/sig wrappers
// ---------------------------------------------------------------------------

impl CanonicalCbor for AuthPubKey {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.alg_id as u64),
            CborValue::bytes(self.pk_bytes.clone()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let alg_id = a[0].as_u8()?;
        let pk_bytes = a[1].as_bytes()?.to_vec();
        let pk = Self { alg_id, pk_bytes };
        pk.validate_shape()
            .map_err(|_| CborError::ConstraintViolation("invalid AuthPubKey shape"))?;
        Ok(pk)
    }
}

impl CanonicalCbor for AuthSig {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.alg_id as u64),
            CborValue::bytes(self.sig_bytes.clone()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let alg_id = a[0].as_u8()?;
        let sig_bytes = a[1].as_bytes()?.to_vec();
        let sig = Self { alg_id, sig_bytes };
        sig.validate_shape()
            .map_err(|_| CborError::ConstraintViolation("invalid AuthSig shape"))?;
        Ok(sig)
    }
}

impl CanonicalCbor for SeedPubKey {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.seed_alg_id as u64),
            CborValue::bytes(self.pk_bytes.clone()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let seed_alg_id = a[0].as_u8()?;
        let pk_bytes = a[1].as_bytes()?.to_vec();
        let pk = Self {
            seed_alg_id,
            pk_bytes,
        };
        pk.validate_shape()
            .map_err(|_| CborError::ConstraintViolation("invalid SeedPubKey shape"))?;
        Ok(pk)
    }
}

impl CanonicalCbor for SeedReveal {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.seed_alg_id as u64),
            CborValue::bytes(self.sig_bytes.clone()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let seed_alg_id = a[0].as_u8()?;
        let sig_bytes = a[1].as_bytes()?.to_vec();
        let r = Self {
            seed_alg_id,
            sig_bytes,
        };
        r.validate_shape()
            .map_err(|_| CborError::ConstraintViolation("invalid SeedReveal shape"))?;
        Ok(r)
    }
}

fn decode_deps_lock(v: &CborValue) -> Result<BTreeMap<String, Hash32>, CborError> {
    let pairs = v.as_map()?;
    let mut map = BTreeMap::new();
    for (k, val) in pairs {
        let ks = k.as_str()?.to_string();
        let h = val.as_hash32()?;
        map.insert(ks, h);
    }
    Ok(map)
}

fn decode_vec_hash32(v: &CborValue) -> Result<Vec<Hash32>, CborError> {
    v.as_array()?.iter().map(CborValue::as_hash32).collect()
}

fn decode_vec_string(v: &CborValue) -> Result<Vec<String>, CborError> {
    v.as_array()?
        .iter()
        .map(|x| Ok(x.as_str()?.to_string()))
        .collect()
}

fn decode_vec_u32(v: &CborValue) -> Result<Vec<u32>, CborError> {
    v.as_array()?.iter().map(CborValue::as_u32).collect()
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
        if raw_bytes == 0 {
            return Err(CborError::ConstraintViolation("ContentBlobRef raw_bytes == 0"));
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
        Ok(Self {
            goal_id: a[0].as_str()?.to_string(),
            reopen_epoch: a[1].as_u32()?,
            target_decl: a[2].as_str()?.to_string(),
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
                Ok(Self::ProofSubmit {
                    module_name: a[0].as_str()?.to_string(),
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
        Ok(Self {
            version,
            network: Network::try_from(a[1].as_u8()?)?,
            chain_context_hash: a[2].as_hash32()?,
            sender: a[3].as_hash32()?,
            sender_pubkey_opt: a[4].as_opt(AuthPubKey::from_cbor)?,
            seq_num: a[5].as_u64()?,
            block_ref: a[6].as_u64()?,
            payload_head: TxPayloadHead::from_cbor(&a[7])?,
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

// ---------------------------------------------------------------------------
// Channel 2: Node Control (`0x31 NODE_LEAVE`, `0x32 NODE_HEARTBEAT`) & `0x40 PEER_HELLO`
// ---------------------------------------------------------------------------

/// 2-slot per-node Archive DRG+Sloth seal commitment (`[sealed_sectors, replica_super_root]`, `rc17`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveSealCommitment {
    pub sealed_sectors: u64,
    pub replica_super_root: Hash32,
}

impl CanonicalCbor for ArchiveSealCommitment {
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
            return Err(CborError::ConstraintViolation("seal_commitment sealed_sectors == 0"));
        }
        Ok(Self {
            sealed_sectors,
            replica_super_root: a[1].as_hash32()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeControl {
    Leave,
    Heartbeat {
        is_archive: bool,
        supported_foundations: Vec<String>,
        supported_features: Vec<u32>,
        seal_commitment_opt: Option<ArchiveSealCommitment>,
    },
}

impl NodeControl {
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Leave => TAG_NODE_LEAVE,
            Self::Heartbeat { .. } => TAG_NODE_HEARTBEAT,
        }
    }
}

impl CanonicalCbor for NodeControl {
    fn to_cbor(&self) -> CborValue {
        match self {
            Self::Leave => {
                CborValue::Array(vec![CborValue::uint(TAG_NODE_LEAVE as u64), CborValue::Array(vec![])])
            }
            Self::Heartbeat {
                is_archive,
                supported_foundations,
                supported_features,
                seal_commitment_opt,
            } => CborValue::Array(vec![
                CborValue::uint(TAG_NODE_HEARTBEAT as u64),
                CborValue::Array(vec![
                    CborValue::Bool(*is_archive),
                    CborValue::Array(
                        supported_foundations
                            .iter()
                            .cloned()
                            .map(CborValue::Text)
                            .collect(),
                    ),
                    CborValue::Array(
                        supported_features
                            .iter()
                            .map(|&x| CborValue::uint(x as u64))
                            .collect(),
                    ),
                    CborValue::opt(seal_commitment_opt.as_ref(), CanonicalCbor::to_cbor),
                ]),
            ]),
        }
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let pair = v.as_array_exact(2)?;
        match pair[0].as_u8()? {
            TAG_NODE_LEAVE => {
                pair[1].as_array_exact(0)?;
                Ok(Self::Leave)
            }
            TAG_NODE_HEARTBEAT => {
                let a = pair[1].as_array_exact(4)?;
                let is_archive = a[0].as_bool()?;
                let seal_commitment_opt = a[3].as_opt(ArchiveSealCommitment::from_cbor)?;
                if !is_archive && seal_commitment_opt.is_some() {
                    return Err(CborError::ConstraintViolation(
                        "0x32 non-archive must have seal_commitment_opt == null",
                    ));
                }
                Ok(Self::Heartbeat {
                    is_archive,
                    supported_foundations: decode_vec_string(&a[1])?,
                    supported_features: decode_vec_u32(&a[2])?,
                    seal_commitment_opt,
                })
            }
            other => Err(CborError::InvalidVariant(other as u64)),
        }
    }
}

/// 5-slot signed node control envelope (`0x31 NODE_LEAVE` / `0x32 NODE_HEARTBEAT`, `SPEC-01 §2.0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeControlEnvelope {
    pub version: u8,
    pub node_id: NodeId,
    pub block_ref: u64,
    pub control: NodeControl,
    pub sig: AuthSig,
}

impl NodeControlEnvelope {
    /// `LMR_NODE_CTRL_V1` signing digest over `[version, node_id, block_ref, control]`.
    pub fn sign_digest(&self, network: Network, chain_context_hash: &Hash32) -> Hash32 {
        sign_digest(
            DOMAIN_NODE_CTRL_V1,
            network,
            chain_context_hash,
            CborValue::Array(vec![
                CborValue::uint(self.version as u64),
                CborValue::hash32(&self.node_id),
                CborValue::uint(self.block_ref),
                self.control.to_cbor(),
            ]),
        )
    }
}

impl CanonicalCbor for NodeControlEnvelope {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.version as u64),
            CborValue::hash32(&self.node_id),
            CborValue::uint(self.block_ref),
            self.control.to_cbor(),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(5)?;
        let version = a[0].as_u8()?;
        if version != 1 {
            return Err(CborError::ConstraintViolation("NodeControlEnvelope version != 1"));
        }
        Ok(Self {
            version,
            node_id: a[1].as_hash32()?,
            block_ref: a[2].as_u64()?,
            control: NodeControl::from_cbor(&a[3])?,
            sig: AuthSig::from_cbor(&a[4])?,
        })
    }
}

/// 2-slot `0x50 COMMITTEE_PROPOSE` (`SPEC-01 §3.2`, `<= 256 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteePropose {
    pub tx_envelope: TxEnvelope,
    pub attempt: u8,
}

impl CanonicalCbor for CommitteePropose {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.tx_envelope.to_cbor(),
            CborValue::uint(self.attempt as u64),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let attempt = a[1].as_u8()?;
        if attempt > 2 {
            return Err(CborError::InvalidVariant(attempt as u64));
        }
        Ok(Self {
            tx_envelope: TxEnvelope::from_cbor(&a[0])?,
            attempt,
        })
    }
}

/// 5-slot `0x51 COMMITTEE_COMMIT` (`SPEC-01 §3.2`, `<= 8 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeCommit {
    pub tx_cid: Hash32,
    pub attempt: u8,
    pub checker_node_id: NodeId,
    pub commit_hash: Hash32,
    pub sig: AuthSig,
}

impl CommitteeCommit {
    /// `SHA256(CanonicalCBOR(["LMR_COMMITTEE_COMMIT_V1", outcome_hash, nonce, checker_node_id]))`.
    pub fn calc_commit_hash(
        outcome_hash: &Hash32,
        nonce: &Hash32,
        checker_node_id: &NodeId,
    ) -> Hash32 {
        calc_committee_commit_hash(outcome_hash, nonce, checker_node_id)
    }

    /// `LMR_COMMIT_V1` signing digest over `[tx_cid, attempt, checker_node_id, commit_hash]`.
    pub fn sign_digest(&self, network: Network, chain_context_hash: &Hash32) -> Hash32 {
        sign_digest(
            DOMAIN_COMMIT_V1,
            network,
            chain_context_hash,
            CborValue::Array(vec![
                CborValue::hash32(&self.tx_cid),
                CborValue::uint(self.attempt as u64),
                CborValue::hash32(&self.checker_node_id),
                CborValue::hash32(&self.commit_hash),
            ]),
        )
    }
}

impl CanonicalCbor for CommitteeCommit {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.tx_cid),
            CborValue::uint(self.attempt as u64),
            CborValue::hash32(&self.checker_node_id),
            CborValue::hash32(&self.commit_hash),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(5)?;
        let attempt = a[1].as_u8()?;
        if attempt > 2 {
            return Err(CborError::InvalidVariant(attempt as u64));
        }
        Ok(Self {
            tx_cid: a[0].as_hash32()?,
            attempt,
            checker_node_id: a[2].as_hash32()?,
            commit_hash: a[3].as_hash32()?,
            sig: AuthSig::from_cbor(&a[4])?,
        })
    }
}

/// 7-slot `0x53 COMMITTEE_REVEAL` (`SPEC-01 §3.2`, `<= 64 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeReveal {
    pub tx_cid: Hash32,
    pub attempt: u8,
    pub outcome: CommitteeOutcome,
    pub checker_node_id: NodeId,
    pub nonce: Hash32,
    pub heartbeats_raw: u64,
    pub sig: AuthSig,
}

fn committee_reveal_digest(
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

impl CommitteeReveal {
    /// `LMR_REVEAL_V1` signing digest over `[tx_cid, attempt, outcome_hash, checker_node_id, nonce, heartbeats_raw]`.
    pub fn sign_digest(&self, network: Network, chain_context_hash: &Hash32) -> Hash32 {
        let outcome_hash = self.outcome.outcome_hash();
        committee_reveal_digest(
            network,
            chain_context_hash,
            &self.tx_cid,
            self.attempt,
            &outcome_hash,
            (&self.checker_node_id, &self.nonce, self.heartbeats_raw),
        )
    }

    pub fn to_attestation(&self) -> CommitteeAttestation {
        CommitteeAttestation {
            checker_node_id: self.checker_node_id,
            nonce: self.nonce,
            heartbeats_raw: self.heartbeats_raw,
            sig: self.sig.clone(),
        }
    }
}

impl CanonicalCbor for CommitteeReveal {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.tx_cid),
            CborValue::uint(self.attempt as u64),
            self.outcome.to_cbor(),
            CborValue::hash32(&self.checker_node_id),
            CborValue::hash32(&self.nonce),
            CborValue::uint(self.heartbeats_raw),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(7)?;
        let attempt = a[1].as_u8()?;
        if attempt > 2 {
            return Err(CborError::InvalidVariant(attempt as u64));
        }
        Ok(Self {
            tx_cid: a[0].as_hash32()?,
            attempt,
            outcome: CommitteeOutcome::from_cbor(&a[2])?,
            checker_node_id: a[3].as_hash32()?,
            nonce: a[4].as_hash32()?,
            heartbeats_raw: a[5].as_u64()?,
            sig: AuthSig::from_cbor(&a[6])?,
        })
    }
}

/// 12-slot `0x40 PEER_HELLO` binding `iroh::EndpointId` to `NodeId` (`SPEC-01 §3.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerHello {
    pub protocol_version: u16,
    pub network: Network,
    pub genesis_hash: Hash32,
    pub latest_block: u64,
    pub latest_block_hash: Hash32,
    pub is_archive: bool,
    pub observed_peer_addr: Option<String>,
    pub node_id: NodeId,
    pub iroh_endpoint_id: Hash32,
    pub auth_pubkey_opt: Option<AuthPubKey>,
    pub handshake_nonce: Hash32,
    pub handshake_sig: AuthSig,
}

impl PeerHello {
    pub fn sign_digest(&self) -> Hash32 {
        sign_digest(
            DOMAIN_PEER_HELLO_V1,
            self.network,
            &self.genesis_hash,
            CborValue::Array(vec![
                CborValue::hash32(&self.node_id),
                CborValue::hash32(&self.iroh_endpoint_id),
                CborValue::hash32(&self.handshake_nonce),
            ]),
        )
    }
}

impl CanonicalCbor for PeerHello {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.protocol_version as u64),
            CborValue::uint(self.network as u8 as u64),
            CborValue::hash32(&self.genesis_hash),
            CborValue::uint(self.latest_block),
            CborValue::hash32(&self.latest_block_hash),
            CborValue::Bool(self.is_archive),
            CborValue::opt(self.observed_peer_addr.as_deref(), CborValue::text),
            CborValue::hash32(&self.node_id),
            CborValue::hash32(&self.iroh_endpoint_id),
            CborValue::opt(self.auth_pubkey_opt.as_ref(), CanonicalCbor::to_cbor),
            CborValue::hash32(&self.handshake_nonce),
            self.handshake_sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(12)?;
        Ok(Self {
            protocol_version: a[0].as_u16()?,
            network: Network::try_from(a[1].as_u8()?)?,
            genesis_hash: a[2].as_hash32()?,
            latest_block: a[3].as_u64()?,
            latest_block_hash: a[4].as_hash32()?,
            is_archive: a[5].as_bool()?,
            observed_peer_addr: a[6].as_opt(|x| Ok(x.as_str()?.to_string()))?,
            node_id: a[7].as_hash32()?,
            iroh_endpoint_id: a[8].as_hash32()?,
            auth_pubkey_opt: a[9].as_opt(AuthPubKey::from_cbor)?,
            handshake_nonce: a[10].as_hash32()?,
            handshake_sig: AuthSig::from_cbor(&a[11])?,
        })
    }
}

// ---------------------------------------------------------------------------
// Channel 3 & 4: Committee, Review, BFT Votes, BlockHeader, BlockBody, Block, S2d
// ---------------------------------------------------------------------------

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
        Ok(Self {
            name: a[0].as_str()?.to_string(),
            kind: a[1].as_u8()?,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewRuling {
    pub case_id: Hash32,
    pub panel_height: u64,
    pub panel_epoch: u32,
    pub target_tx_cid: Hash32,
    pub verdict: u8,
    pub offending_nodes: Vec<NodeId>,
}

impl ReviewRuling {
    pub fn ruling_hash(&self) -> Hash32 {
        sha256(&self.encode_canonical())
    }

    pub fn vote_digest(
        &self,
        network: Network,
        chain_context_hash: &Hash32,
        reviewer_node_id: &NodeId,
    ) -> Hash32 {
        let rh = self.ruling_hash();
        sign_digest(
            DOMAIN_REVIEW_VOTE_V1,
            network,
            chain_context_hash,
            CborValue::Array(vec![CborValue::hash32(&rh), CborValue::hash32(reviewer_node_id)]),
        )
    }
}

impl CanonicalCbor for ReviewRuling {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.case_id),
            CborValue::uint(self.panel_height),
            CborValue::uint(self.panel_epoch as u64),
            CborValue::hash32(&self.target_tx_cid),
            CborValue::uint(self.verdict as u64),
            CborValue::Array(self.offending_nodes.iter().map(CborValue::hash32).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(6)?;
        Ok(Self {
            case_id: a[0].as_hash32()?,
            panel_height: a[1].as_u64()?,
            panel_epoch: a[2].as_u32()?,
            target_tx_cid: a[3].as_hash32()?,
            verdict: a[4].as_u8()?,
            offending_nodes: decode_vec_hash32(&a[5])?,
        })
    }
}

/// 3-slot `0x55 REVIEW_VOTE` (`SPEC-01 §3.2`, `<= 8 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewVote {
    pub ruling: ReviewRuling,
    pub reviewer_node_id: NodeId,
    pub sig: AuthSig,
}

impl ReviewVote {
    pub fn sign_digest(&self, network: Network, chain_context_hash: &Hash32) -> Hash32 {
        self.ruling
            .vote_digest(network, chain_context_hash, &self.reviewer_node_id)
    }
}

impl CanonicalCbor for ReviewVote {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.ruling.to_cbor(),
            CborValue::hash32(&self.reviewer_node_id),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(3)?;
        Ok(Self {
            ruling: ReviewRuling::from_cbor(&a[0])?,
            reviewer_node_id: a[1].as_hash32()?,
            sig: AuthSig::from_cbor(&a[2])?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewCert {
    pub ruling: ReviewRuling,
    pub votes: Vec<(NodeId, AuthSig)>,
}

impl CanonicalCbor for ReviewCert {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.ruling.to_cbor(),
            CborValue::Array(
                self.votes
                    .iter()
                    .map(|(nid, sig)| CborValue::Array(vec![CborValue::hash32(nid), sig.to_cbor()]))
                    .collect(),
            ),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let votes = a[1]
            .as_array()?
            .iter()
            .map(|row| {
                let p = row.as_array_exact(2)?;
                Ok((p[0].as_hash32()?, AuthSig::from_cbor(&p[1])?))
            })
            .collect::<Result<Vec<_>, CborError>>()?;
        Ok(Self {
            ruling: ReviewRuling::from_cbor(&a[0])?,
            votes,
        })
    }
}

/// 5-slot BFT vote (`0x62 BLOCK_PREVOTE` / `0x63 BLOCK_PRECOMMIT`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub block_height: u64,
    pub round: u32,
    pub header_hash_opt: Option<Hash32>,
    pub witness_id: NodeId,
    pub sig: AuthSig,
}

impl Vote {
    fn vote_digest(
        &self,
        domain: &str,
        network: Network,
        chain_context_hash: &Hash32,
    ) -> Hash32 {
        sign_digest(
            domain,
            network,
            chain_context_hash,
            CborValue::Array(vec![
                CborValue::uint(self.block_height),
                CborValue::uint(self.round as u64),
                CborValue::opt(self.header_hash_opt, |h| CborValue::hash32(&h)),
                CborValue::hash32(&self.witness_id),
            ]),
        )
    }

    pub fn prevote_digest(&self, network: Network, chain_context_hash: &Hash32) -> Hash32 {
        self.vote_digest(DOMAIN_PREVOTE_V1, network, chain_context_hash)
    }

    pub fn precommit_digest(&self, network: Network, chain_context_hash: &Hash32) -> Hash32 {
        self.vote_digest(DOMAIN_PRECOMMIT_V1, network, chain_context_hash)
    }
}

impl CanonicalCbor for Vote {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.block_height),
            CborValue::uint(self.round as u64),
            CborValue::opt(self.header_hash_opt, |h| CborValue::hash32(&h)),
            CborValue::hash32(&self.witness_id),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(5)?;
        Ok(Self {
            block_height: a[0].as_u64()?,
            round: a[1].as_u32()?,
            header_hash_opt: a[2].as_opt(CborValue::as_hash32)?,
            witness_id: a[3].as_hash32()?,
            sig: AuthSig::from_cbor(&a[4])?,
        })
    }
}

/// `0x65 WANT_PROPOSAL` (`[block_height, round, header_hash]`, `<= 1 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WantProposal {
    pub block_height: u64,
    pub round: u32,
    pub header_hash: Hash32,
}

impl CanonicalCbor for WantProposal {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.block_height),
            CborValue::uint(self.round as u64),
            CborValue::hash32(&self.header_hash),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(3)?;
        Ok(Self {
            block_height: a[0].as_u64()?,
            round: a[1].as_u32()?,
            header_hash: a[2].as_hash32()?,
        })
    }
}

/// `0x66 DOUBLE_SIGN_REPORT` (8-slot, `<= 16 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleSignReport {
    pub witness_id: NodeId,
    pub block_height: u64,
    pub round: u32,
    pub step: u8,
    pub vote_a: Vote,
    pub vote_b: Vote,
    pub whistleblower_node_id: NodeId,
    pub whistleblower_sig: AuthSig,
}

impl DoubleSignReport {
    pub fn whistleblower_digest(&self, network: Network, chain_context_hash: &Hash32) -> Hash32 {
        sign_digest(
            DOMAIN_WHISTLEBLOWER_V1,
            network,
            chain_context_hash,
            CborValue::Array(vec![
                CborValue::hash32(&self.witness_id),
                CborValue::uint(self.block_height),
                CborValue::uint(self.round as u64),
                CborValue::uint(self.step as u64),
                CborValue::hash32(&self.whistleblower_node_id),
            ]),
        )
    }
}

impl CanonicalCbor for DoubleSignReport {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.witness_id),
            CborValue::uint(self.block_height),
            CborValue::uint(self.round as u64),
            CborValue::uint(self.step as u64),
            self.vote_a.to_cbor(),
            self.vote_b.to_cbor(),
            CborValue::hash32(&self.whistleblower_node_id),
            self.whistleblower_sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(8)?;
        let step = a[3].as_u8()?;
        if !matches!(step, 1 | 2) {
            return Err(CborError::InvalidVariant(step as u64));
        }
        Ok(Self {
            witness_id: a[0].as_hash32()?,
            block_height: a[1].as_u64()?,
            round: a[2].as_u32()?,
            step,
            vote_a: Vote::from_cbor(&a[4])?,
            vote_b: Vote::from_cbor(&a[5])?,
            whistleblower_node_id: a[6].as_hash32()?,
            whistleblower_sig: AuthSig::from_cbor(&a[7])?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrevoteQc {
    pub locked_round: u32,
    pub header_hash: Hash32,
    pub votes: Vec<(NodeId, AuthSig)>,
}

impl CanonicalCbor for PrevoteQc {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.locked_round as u64),
            CborValue::hash32(&self.header_hash),
            CborValue::Array(
                self.votes
                    .iter()
                    .map(|(nid, sig)| CborValue::Array(vec![CborValue::hash32(nid), sig.to_cbor()]))
                    .collect(),
            ),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(3)?;
        let votes = a[2]
            .as_array()?
            .iter()
            .map(|row| {
                let p = row.as_array_exact(2)?;
                Ok((p[0].as_hash32()?, AuthSig::from_cbor(&p[1])?))
            })
            .collect::<Result<Vec<_>, CborError>>()?;
        Ok(Self {
            locked_round: a[0].as_u32()?,
            header_hash: a[1].as_hash32()?,
            votes,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalityCert {
    pub round: u32,
    pub precommits: Vec<(NodeId, AuthSig)>,
}

impl CanonicalCbor for FinalityCert {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.round as u64),
            CborValue::Array(
                self.precommits
                    .iter()
                    .map(|(nid, sig)| CborValue::Array(vec![CborValue::hash32(nid), sig.to_cbor()]))
                    .collect(),
            ),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let precommits = a[1]
            .as_array()?
            .iter()
            .map(|row| {
                let p = row.as_array_exact(2)?;
                Ok((p[0].as_hash32()?, AuthSig::from_cbor(&p[1])?))
            })
            .collect::<Result<Vec<_>, CborError>>()?;
        Ok(Self {
            round: a[0].as_u32()?,
            precommits,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeHeartbeatUpdate {
    pub node_id: NodeId,
    pub is_archive: bool,
    pub supported_foundations: Vec<String>,
    pub supported_features: Vec<u32>,
    pub seal_commitment_opt: Option<ArchiveSealCommitment>,
}

impl CanonicalCbor for NodeHeartbeatUpdate {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.node_id),
            CborValue::Bool(self.is_archive),
            CborValue::Array(
                self.supported_foundations
                    .iter()
                    .cloned()
                    .map(CborValue::Text)
                    .collect(),
            ),
            CborValue::Array(
                self.supported_features
                    .iter()
                    .map(|&x| CborValue::uint(x as u64))
                    .collect(),
            ),
            CborValue::opt(self.seal_commitment_opt.as_ref(), CanonicalCbor::to_cbor),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(5)?;
        let is_archive = a[1].as_bool()?;
        let seal_commitment_opt = a[4].as_opt(ArchiveSealCommitment::from_cbor)?;
        if !is_archive && seal_commitment_opt.is_some() {
            return Err(CborError::ConstraintViolation(
                "NodeHeartbeatUpdate non-archive must have seal_commitment_opt == null",
            ));
        }
        Ok(Self {
            node_id: a[0].as_hash32()?,
            is_archive,
            supported_foundations: decode_vec_string(&a[2])?,
            supported_features: decode_vec_u32(&a[3])?,
            seal_commitment_opt,
        })
    }
}

/// Immutable fixed-size 16-field `BlockHeader` (`SPEC-01 §4.2`, `v1.0.0-rc17`, `<= 512 B`, worst `457 B`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub genesis_hash: Hash32,
    pub block_height: u64,
    pub prev_block_hash: Hash32,
    pub orig_proposer_id: NodeId,
    pub orig_round: u32,
    pub timestamp_utc: UnixSec,
    pub body_hash: Hash32,
    pub proposer_bls_reveal: SeedReveal,
    pub roster_merkle_root: Hash32,
    pub stubs_merkle_root: Hash32,
    pub goals_state_merkle_root: Hash32,
    pub gas_state_merkle_root: Hash32,
    pub next_block_seed: Hash32,
    pub next_base_rate: Lemma,
    pub next_ema_base_rate: Lemma,
    pub next_transfer_fee_lemma: Lemma,
}

impl BlockHeader {
    /// Unique block hash `header_hash = SHA256(CanonicalCBOR(header))`.
    pub fn header_hash(&self) -> Hash32 {
        sha256(&self.encode_canonical())
    }

    /// `LMR_BLOCK_PROPOSE_V1` signing digest for a proposal carrying this header.
    pub fn propose_digest(
        &self,
        network: Network,
        chain_context_hash: &Hash32,
        round: u32,
        sender_id: &NodeId,
        locked_qc_hash_opt: Option<Hash32>,
    ) -> Hash32 {
        let hh = self.header_hash();
        sign_digest(
            DOMAIN_BLOCK_PROPOSE_V1,
            network,
            chain_context_hash,
            CborValue::Array(vec![
                CborValue::uint(self.block_height),
                CborValue::uint(round as u64),
                CborValue::hash32(sender_id),
                CborValue::hash32(&hh),
                CborValue::opt(locked_qc_hash_opt, |h| CborValue::hash32(&h)),
            ]),
        )
    }
}

impl CanonicalCbor for BlockHeader {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.genesis_hash),
            CborValue::uint(self.block_height),
            CborValue::hash32(&self.prev_block_hash),
            CborValue::hash32(&self.orig_proposer_id),
            CborValue::uint(self.orig_round as u64),
            CborValue::uint(self.timestamp_utc),
            CborValue::hash32(&self.body_hash),
            self.proposer_bls_reveal.to_cbor(),
            CborValue::hash32(&self.roster_merkle_root),
            CborValue::hash32(&self.stubs_merkle_root),
            CborValue::hash32(&self.goals_state_merkle_root),
            CborValue::hash32(&self.gas_state_merkle_root),
            CborValue::hash32(&self.next_block_seed),
            CborValue::uint(self.next_base_rate),
            CborValue::uint(self.next_ema_base_rate),
            CborValue::uint(self.next_transfer_fee_lemma),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(16)?;
        Ok(Self {
            genesis_hash: a[0].as_hash32()?,
            block_height: a[1].as_u64()?,
            prev_block_hash: a[2].as_hash32()?,
            orig_proposer_id: a[3].as_hash32()?,
            orig_round: a[4].as_u32()?,
            timestamp_utc: a[5].as_u64()?,
            body_hash: a[6].as_hash32()?,
            proposer_bls_reveal: SeedReveal::from_cbor(&a[7])?,
            roster_merkle_root: a[8].as_hash32()?,
            stubs_merkle_root: a[9].as_hash32()?,
            goals_state_merkle_root: a[10].as_hash32()?,
            gas_state_merkle_root: a[11].as_hash32()?,
            next_block_seed: a[12].as_hash32()?,
            next_base_rate: a[13].as_u64()?,
            next_ema_base_rate: a[14].as_u64()?,
            next_transfer_fee_lemma: a[15].as_u64()?,
        })
    }
}

/// Immutable 9-field `BlockBody` (`SPEC-01 §4.2`, `v1.0.0-rc17`, `<= 4,177,408 B`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockBody {
    pub filed_disputes: Vec<TxHeader>,
    pub resolved_disputes: Vec<ReviewCert>,
    pub double_sign_slashes: Vec<DoubleSignReport>,
    pub ledger_txs: Vec<TxHeader>,
    pub executed_tx_refs: Vec<(Hash32, Hash32)>,
    pub da_confirmed_txs: Vec<Hash32>,
    pub node_updates: Vec<NodeHeartbeatUpdate>,
    pub dropped_nodes: Vec<(NodeId, u8)>,
    pub passed_archive_nodes: Vec<NodeId>,
}

impl BlockBody {
    pub fn body_hash(&self) -> Hash32 {
        sha256(&self.encode_canonical())
    }
}

impl CanonicalCbor for BlockBody {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Array(self.filed_disputes.iter().map(CanonicalCbor::to_cbor).collect()),
            CborValue::Array(self.resolved_disputes.iter().map(CanonicalCbor::to_cbor).collect()),
            CborValue::Array(self.double_sign_slashes.iter().map(CanonicalCbor::to_cbor).collect()),
            CborValue::Array(self.ledger_txs.iter().map(CanonicalCbor::to_cbor).collect()),
            CborValue::Array(
                self.executed_tx_refs
                    .iter()
                    .map(|(cid, ch)| CborValue::Array(vec![CborValue::hash32(cid), CborValue::hash32(ch)]))
                    .collect(),
            ),
            CborValue::Array(self.da_confirmed_txs.iter().map(CborValue::hash32).collect()),
            CborValue::Array(self.node_updates.iter().map(CanonicalCbor::to_cbor).collect()),
            CborValue::Array(
                self.dropped_nodes
                    .iter()
                    .map(|(nid, r)| CborValue::Array(vec![CborValue::hash32(nid), CborValue::uint(*r as u64)]))
                    .collect(),
            ),
            CborValue::Array(self.passed_archive_nodes.iter().map(CborValue::hash32).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(9)?;
        let executed_tx_refs = a[4]
            .as_array()?
            .iter()
            .map(|pair| {
                let p = pair.as_array_exact(2)?;
                Ok((p[0].as_hash32()?, p[1].as_hash32()?))
            })
            .collect::<Result<Vec<_>, CborError>>()?;
        let dropped_nodes = a[7]
            .as_array()?
            .iter()
            .map(|pair| {
                let p = pair.as_array_exact(2)?;
                Ok((p[0].as_hash32()?, p[1].as_u8()?))
            })
            .collect::<Result<Vec<_>, CborError>>()?;
        Ok(Self {
            filed_disputes: a[0]
                .as_array()?
                .iter()
                .map(TxHeader::from_cbor)
                .collect::<Result<_, _>>()?,
            resolved_disputes: a[1]
                .as_array()?
                .iter()
                .map(ReviewCert::from_cbor)
                .collect::<Result<_, _>>()?,
            double_sign_slashes: a[2]
                .as_array()?
                .iter()
                .map(DoubleSignReport::from_cbor)
                .collect::<Result<_, _>>()?,
            ledger_txs: a[3]
                .as_array()?
                .iter()
                .map(TxHeader::from_cbor)
                .collect::<Result<_, _>>()?,
            executed_tx_refs,
            da_confirmed_txs: decode_vec_hash32(&a[5])?,
            node_updates: a[6]
                .as_array()?
                .iter()
                .map(NodeHeartbeatUpdate::from_cbor)
                .collect::<Result<_, _>>()?,
            dropped_nodes,
            passed_archive_nodes: decode_vec_hash32(&a[8])?,
        })
    }
}

/// 3-field persisted / historical-sync finalized `Block = [header, body, finality_cert]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub body: BlockBody,
    pub finality_cert: FinalityCert,
}

impl CanonicalCbor for Block {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.header.to_cbor(),
            self.body.to_cbor(),
            self.finality_cert.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(3)?;
        Ok(Self {
            header: BlockHeader::from_cbor(&a[0])?,
            body: BlockBody::from_cbor(&a[1])?,
            finality_cert: FinalityCert::from_cbor(&a[2])?,
        })
    }
}

/// 8-field `0x82 BLOCK_FINALIZED_ANNOUNCE` (`SPEC-01 §4.2`, `TopicId_blk <= 32 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockFinalizedAnnounce {
    pub header: BlockHeader,
    pub body_cbor_len: u32,
    pub fec_scheme: u8,
    pub shard_hashes: Vec<Hash32>,
    pub finality_cert: FinalityCert,
    pub announce_signer_id: NodeId,
    pub announce_sig: AuthSig,
    pub inline_body_opt: Option<Vec<u8>>,
}

impl BlockFinalizedAnnounce {
    /// `LMR_BLOCK_ANNOUNCE_V1` signing digest over `[block_height, header_hash, body_cbor_len, fec_scheme, shard_hashes]`.
    pub fn announce_digest(&self, network: Network, chain_context_hash: &Hash32) -> Hash32 {
        let hh = self.header.header_hash();
        sign_digest(
            DOMAIN_BLOCK_ANNOUNCE_V1,
            network,
            chain_context_hash,
            CborValue::Array(vec![
                CborValue::uint(self.header.block_height),
                CborValue::hash32(&hh),
                CborValue::uint(self.body_cbor_len as u64),
                CborValue::uint(self.fec_scheme as u64),
                CborValue::Array(self.shard_hashes.iter().map(CborValue::hash32).collect()),
            ]),
        )
    }

    /// `shard_set_id = SHA256(CanonicalCBOR([body_cbor_len, fec_scheme, shard_hashes]))` (`SPEC-01 §3.4`).
    pub fn shard_set_id(&self) -> Hash32 {
        sha256(&encode_cbor(&CborValue::Array(vec![
            CborValue::uint(self.body_cbor_len as u64),
            CborValue::uint(self.fec_scheme as u64),
            CborValue::Array(self.shard_hashes.iter().map(CborValue::hash32).collect()),
        ])))
    }
}

impl CanonicalCbor for BlockFinalizedAnnounce {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.header.to_cbor(),
            CborValue::uint(self.body_cbor_len as u64),
            CborValue::uint(self.fec_scheme as u64),
            CborValue::Array(self.shard_hashes.iter().map(CborValue::hash32).collect()),
            self.finality_cert.to_cbor(),
            CborValue::hash32(&self.announce_signer_id),
            self.announce_sig.to_cbor(),
            CborValue::opt(self.inline_body_opt.as_deref(), CborValue::bytes),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(8)?;
        Ok(Self {
            header: BlockHeader::from_cbor(&a[0])?,
            body_cbor_len: a[1].as_u32()?,
            fec_scheme: a[2].as_u8()?,
            shard_hashes: decode_vec_hash32(&a[3])?,
            finality_cert: FinalityCert::from_cbor(&a[4])?,
            announce_signer_id: a[5].as_hash32()?,
            announce_sig: AuthSig::from_cbor(&a[6])?,
            inline_body_opt: a[7].as_opt(|x| Ok(x.as_bytes()?.to_vec()))?,
        })
    }
}

/// 5-field `0x79 BLOCK_SHARD_PUSH` (`SPEC-01 §3.4`, `<= 320 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockShardPush {
    pub block_height: u64,
    pub header_hash: Hash32,
    pub shard_index: u8,
    pub shard_bytes: Vec<u8>,
    pub announce_opt: Option<BlockFinalizedAnnounce>,
}

impl CanonicalCbor for BlockShardPush {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.block_height),
            CborValue::hash32(&self.header_hash),
            CborValue::uint(self.shard_index as u64),
            CborValue::bytes(self.shard_bytes.clone()),
            CborValue::opt(self.announce_opt.as_ref(), CanonicalCbor::to_cbor),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(5)?;
        Ok(Self {
            block_height: a[0].as_u64()?,
            header_hash: a[1].as_hash32()?,
            shard_index: a[2].as_u8()?,
            shard_bytes: a[3].as_bytes()?.to_vec(),
            announce_opt: a[4].as_opt(BlockFinalizedAnnounce::from_cbor)?,
        })
    }
}

/// `0x7A BLOCK_SHARD_SYNC` (`mode=1 HAVE` | `mode=2 WANT_SHARD`, `<= 1 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockShardSync {
    Have {
        block_height: u64,
        header_hash: Hash32,
        have_bitmask: u32,
    },
    WantShard {
        block_height: u64,
        header_hash: Hash32,
        shard_index: u8,
    },
}

impl CanonicalCbor for BlockShardSync {
    fn to_cbor(&self) -> CborValue {
        match self {
            Self::Have {
                block_height,
                header_hash,
                have_bitmask,
            } => CborValue::Array(vec![
                CborValue::uint(1),
                CborValue::uint(*block_height),
                CborValue::hash32(header_hash),
                CborValue::uint(*have_bitmask as u64),
            ]),
            Self::WantShard {
                block_height,
                header_hash,
                shard_index,
            } => CborValue::Array(vec![
                CborValue::uint(2),
                CborValue::uint(*block_height),
                CborValue::hash32(header_hash),
                CborValue::uint(*shard_index as u64),
            ]),
        }
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        match a[0].as_u8()? {
            1 => Ok(Self::Have {
                block_height: a[1].as_u64()?,
                header_hash: a[2].as_hash32()?,
                have_bitmask: a[3].as_u32()?,
            }),
            2 => Ok(Self::WantShard {
                block_height: a[1].as_u64()?,
                header_hash: a[2].as_hash32()?,
                shard_index: a[3].as_u8()?,
            }),
            other => Err(CborError::InvalidVariant(other as u64)),
        }
    }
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
        if self.transitive_axioms.len() > 16 {
            return Err(CborError::ConstraintViolation("transitive_axioms > 16"));
        }
        if self.transitive_axioms.iter().any(|s| s.len() > 128) {
            return Err(CborError::ConstraintViolation("axiom name > 128 B"));
        }
        if self.exported_decls.len() > 128 {
            return Err(CborError::ConstraintViolation("exported_decls > 128"));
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

/// 7-slot Zero-ZK DRG + Sloth-256 PoRep audit attachment (`SPEC-01 §3.4 rc17`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealAuditProof {
    pub sector_id: u64,
    pub node_index: u32,
    pub sector_root: Hash32,
    pub sector_super_proof: Vec<Hash32>,
    pub sealed_node: Hash32,
    pub sealed_node_proof: Vec<Hash32>,
    /// Empty when `node_index == 0`; 4 items `[X_{p_j}, merkle_proof_{p_j}]` for `[p0..p3]` when `node_index >= 1`.
    pub parent_nodes: Vec<(Hash32, Vec<Hash32>)>,
}

impl CanonicalCbor for SealAuditProof {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.sector_id),
            CborValue::uint(self.node_index as u64),
            CborValue::hash32(&self.sector_root),
            CborValue::Array(self.sector_super_proof.iter().map(CborValue::hash32).collect()),
            CborValue::hash32(&self.sealed_node),
            CborValue::Array(self.sealed_node_proof.iter().map(CborValue::hash32).collect()),
            CborValue::Array(
                self.parent_nodes
                    .iter()
                    .map(|(val, prf)| {
                        CborValue::Array(vec![
                            CborValue::hash32(val),
                            CborValue::Array(prf.iter().map(CborValue::hash32).collect()),
                        ])
                    })
                    .collect(),
            ),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(7)?;
        let node_index = a[1].as_u32()?;
        let sector_super_proof = decode_vec_hash32(&a[3])?;
        if sector_super_proof.len() > 24 {
            return Err(CborError::ConstraintViolation("sector_super_proof > 24"));
        }
        let sealed_node_proof = decode_vec_hash32(&a[5])?;
        if sealed_node_proof.len() > 24 {
            return Err(CborError::ConstraintViolation("sealed_node_proof > 24"));
        }
        let mut parent_nodes = Vec::new();
        for item in a[6].as_array()? {
            let pair = item.as_array_exact(2)?;
            let val = pair[0].as_hash32()?;
            let prf = decode_vec_hash32(&pair[1])?;
            if prf.len() > 24 {
                return Err(CborError::ConstraintViolation("parent merkle_proof > 24"));
            }
            parent_nodes.push((val, prf));
        }
        if (node_index == 0 && !parent_nodes.is_empty())
            || (node_index >= 1 && parent_nodes.len() != 4)
        {
            return Err(CborError::ConstraintViolation("SealAuditProof parent_nodes count mismatch"));
        }
        Ok(Self {
            sector_id: a[0].as_u64()?,
            node_index,
            sector_root: a[2].as_hash32()?,
            sector_super_proof,
            sealed_node: a[4].as_hash32()?,
            sealed_node_proof,
            parent_nodes,
        })
    }
}

/// 10-slot `0x76 ARCHIVE_AUDIT_PROOF` (`SPEC-01 §3.4 rc17`, `<= 16 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveAuditProof {
    pub block_height: u64,
    pub archive_node_id: NodeId,
    pub target_tx_cid: Hash32,
    pub blob_index: u16,
    pub content_role: u8,
    pub chunk_index: u32,
    pub chunk_bytes: Vec<u8>,
    pub merkle_proof: Vec<Hash32>,
    pub seal_proof_opt: Option<SealAuditProof>,
    pub sig: AuthSig,
}

impl ArchiveAuditProof {
    /// `LMR_AUDIT_PROOF_V1` signing digest over 8-tuple
    /// `[block_height, archive_node_id, target_tx_cid, blob_index, content_role, chunk_index, chunk_hash, seal_proof_hash_opt]`
    /// (`SPEC-01 §0.4 rc17`).
    pub fn sign_digest(&self, network: Network, chain_context_hash: &Hash32) -> Hash32 {
        let chunk_hash = sha256(&self.chunk_bytes);
        let seal_hash_opt = self
            .seal_proof_opt
            .as_ref()
            .map(|sp| sha256(&sp.encode_canonical()));
        sign_digest(
            DOMAIN_AUDIT_PROOF_V1,
            network,
            chain_context_hash,
            CborValue::Array(vec![
                CborValue::uint(self.block_height),
                CborValue::hash32(&self.archive_node_id),
                CborValue::hash32(&self.target_tx_cid),
                CborValue::uint(self.blob_index as u64),
                CborValue::uint(self.content_role as u64),
                CborValue::uint(self.chunk_index as u64),
                CborValue::hash32(&chunk_hash),
                CborValue::opt(seal_hash_opt, |h| CborValue::hash32(&h)),
            ]),
        )
    }
}

impl CanonicalCbor for ArchiveAuditProof {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.block_height),
            CborValue::hash32(&self.archive_node_id),
            CborValue::hash32(&self.target_tx_cid),
            CborValue::uint(self.blob_index as u64),
            CborValue::uint(self.content_role as u64),
            CborValue::uint(self.chunk_index as u64),
            CborValue::bytes(self.chunk_bytes.clone()),
            CborValue::Array(self.merkle_proof.iter().map(CborValue::hash32).collect()),
            CborValue::opt(self.seal_proof_opt.as_ref(), CanonicalCbor::to_cbor),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(10)?;
        let chunk_bytes = a[6].as_bytes()?.to_vec();
        if chunk_bytes.is_empty() || chunk_bytes.len() > CHUNK_SIZE_BYTES {
            return Err(CborError::ConstraintViolation("audit chunk_bytes length"));
        }
        let merkle_proof = decode_vec_hash32(&a[7])?;
        if merkle_proof.len() > 6 {
            return Err(CborError::ConstraintViolation("audit merkle_proof > 6"));
        }
        Ok(Self {
            block_height: a[0].as_u64()?,
            archive_node_id: a[1].as_hash32()?,
            target_tx_cid: a[2].as_hash32()?,
            blob_index: a[3].as_u16()?,
            content_role: a[4].as_u8()?,
            chunk_index: a[5].as_u32()?,
            chunk_bytes,
            merkle_proof,
            seal_proof_opt: a[8].as_opt(SealAuditProof::from_cbor)?,
            sig: AuthSig::from_cbor(&a[9])?,
        })
    }
}

/// 4-slot `0x78 DA_RECEIPT` (`SPEC-01 §3.4`, `<= 8 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaReceipt {
    pub tx_cid: Hash32,
    pub manifest_hash: Hash32,
    pub archive_node_id: NodeId,
    pub sig: AuthSig,
}

impl DaReceipt {
    pub fn sign_digest(&self, network: Network, chain_context_hash: &Hash32) -> Hash32 {
        sign_digest(
            DOMAIN_DA_RECEIPT_V1,
            network,
            chain_context_hash,
            CborValue::Array(vec![
                CborValue::hash32(&self.tx_cid),
                CborValue::hash32(&self.manifest_hash),
                CborValue::hash32(&self.archive_node_id),
            ]),
        )
    }
}

impl CanonicalCbor for DaReceipt {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.tx_cid),
            CborValue::hash32(&self.manifest_hash),
            CborValue::hash32(&self.archive_node_id),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        Ok(Self {
            tx_cid: a[0].as_hash32()?,
            manifest_hash: a[1].as_hash32()?,
            archive_node_id: a[2].as_hash32()?,
            sig: AuthSig::from_cbor(&a[3])?,
        })
    }
}

/// 3-slot `ProposeEvidence` carried inside `0x61 BLOCK_PROPOSE` (`SPEC-01 §3.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProposeEvidence {
    pub node_controls: Vec<NodeControlEnvelope>,
    pub archive_audits: Vec<ArchiveAuditProof>,
    pub da_receipts: Vec<DaReceipt>,
}

impl CanonicalCbor for ProposeEvidence {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Array(self.node_controls.iter().map(CanonicalCbor::to_cbor).collect()),
            CborValue::Array(self.archive_audits.iter().map(CanonicalCbor::to_cbor).collect()),
            CborValue::Array(self.da_receipts.iter().map(CanonicalCbor::to_cbor).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(3)?;
        Ok(Self {
            node_controls: a[0]
                .as_array()?
                .iter()
                .map(NodeControlEnvelope::from_cbor)
                .collect::<Result<_, _>>()?,
            archive_audits: a[1]
                .as_array()?
                .iter()
                .map(ArchiveAuditProof::from_cbor)
                .collect::<Result<_, _>>()?,
            da_receipts: a[2]
                .as_array()?
                .iter()
                .map(DaReceipt::from_cbor)
                .collect::<Result<_, _>>()?,
        })
    }
}

/// 8-slot `0x61 BLOCK_PROPOSE` (`SPEC-01 §3.3`, `<= 8 MiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockPropose {
    pub block_height: u64,
    pub round: u32,
    pub sender_id: NodeId,
    pub header: BlockHeader,
    pub body: BlockBody,
    pub locked_qc: Option<PrevoteQc>,
    pub evidence: ProposeEvidence,
    pub sig: AuthSig,
}

impl BlockPropose {
    pub fn sign_digest(&self, network: Network, chain_context_hash: &Hash32) -> Hash32 {
        let qc_hash = self
            .locked_qc
            .as_ref()
            .map(|qc| sha256(&qc.encode_canonical()));
        self.header.propose_digest(
            network,
            chain_context_hash,
            self.round,
            &self.sender_id,
            qc_hash,
        )
    }
}

impl CanonicalCbor for BlockPropose {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.block_height),
            CborValue::uint(self.round as u64),
            CborValue::hash32(&self.sender_id),
            self.header.to_cbor(),
            self.body.to_cbor(),
            CborValue::opt(self.locked_qc.as_ref(), CanonicalCbor::to_cbor),
            self.evidence.to_cbor(),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(8)?;
        Ok(Self {
            block_height: a[0].as_u64()?,
            round: a[1].as_u32()?,
            sender_id: a[2].as_hash32()?,
            header: BlockHeader::from_cbor(&a[3])?,
            body: BlockBody::from_cbor(&a[4])?,
            locked_qc: a[5].as_opt(PrevoteQc::from_cbor)?,
            evidence: ProposeEvidence::from_cbor(&a[6])?,
            sig: AuthSig::from_cbor(&a[7])?,
        })
    }
}

/// 3-slot `0x60 GENESIS_READY` (`SPEC-01 §3.3`, `<= 8 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisReady {
    pub chain_context_hash: Hash32,
    pub seed_node_id: NodeId,
    pub sig: AuthSig,
}

impl GenesisReady {
    pub fn sign_digest(&self, network: Network) -> Hash32 {
        sign_digest(
            DOMAIN_GENESIS_READY_V1,
            network,
            &self.chain_context_hash,
            CborValue::Array(vec![CborValue::hash32(&self.seed_node_id)]),
        )
    }
}

impl CanonicalCbor for GenesisReady {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.chain_context_hash),
            CborValue::hash32(&self.seed_node_id),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(3)?;
        Ok(Self {
            chain_context_hash: a[0].as_hash32()?,
            seed_node_id: a[1].as_hash32()?,
            sig: AuthSig::from_cbor(&a[2])?,
        })
    }
}

/// 6-slot public social-recovery `recovery.toml` tuple (`SPEC-01 §3.3 & §6.1 Phase 0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryTuple {
    pub version: u8,
    pub network: Network,
    pub prev_chain_hash: Hash32,
    pub halt_block: u64,
    pub halt_block_hash: Hash32,
    pub recovery_seeds: Vec<GenesisSeed>,
}

impl RecoveryTuple {
    /// `recovery_hash = SHA256(CanonicalCBOR(["LMR_RECOVERY_V1", recovery_tuple]))`.
    pub fn recovery_hash(&self) -> Hash32 {
        sha256(&encode_cbor(&CborValue::Array(vec![
            CborValue::text("LMR_RECOVERY_V1"),
            self.to_cbor(),
        ])))
    }
}

impl CanonicalCbor for RecoveryTuple {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.version as u64),
            CborValue::uint(self.network as u8 as u64),
            CborValue::hash32(&self.prev_chain_hash),
            CborValue::uint(self.halt_block),
            CborValue::hash32(&self.halt_block_hash),
            CborValue::Array(self.recovery_seeds.iter().map(CanonicalCbor::to_cbor).collect()),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(6)?;
        let version = a[0].as_u8()?;
        if version != 1 {
            return Err(CborError::ConstraintViolation("RecoveryTuple version != 1"));
        }
        Ok(Self {
            version,
            network: Network::try_from(a[1].as_u8()?)?,
            prev_chain_hash: a[2].as_hash32()?,
            halt_block: a[3].as_u64()?,
            halt_block_hash: a[4].as_hash32()?,
            recovery_seeds: a[5]
                .as_array()?
                .iter()
                .map(GenesisSeed::from_cbor)
                .collect::<Result<_, _>>()?,
        })
    }
}

/// 5-slot `ArchivableList` deterministic metadata item (`SPEC-03 §2.3 & §4.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchivableItem {
    pub tx_cid: Hash32,
    pub blob_index: u16,
    pub content_role: u8,
    pub raw_bytes: u32,
    pub chunk_root: Hash32,
}

impl CanonicalCbor for ArchivableItem {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.tx_cid),
            CborValue::uint(self.blob_index as u64),
            CborValue::uint(self.content_role as u64),
            CborValue::uint(self.raw_bytes as u64),
            CborValue::hash32(&self.chunk_root),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(5)?;
        Ok(Self {
            tx_cid: a[0].as_hash32()?,
            blob_index: a[1].as_u16()?,
            content_role: a[2].as_u8()?,
            raw_bytes: a[3].as_u32()?,
            chunk_root: a[4].as_hash32()?,
        })
    }
}

/// Shared `LMR_AUDIT_DRAW_V1` digest used by both plaintext (`0x76`) and sealed PoRep audits.
pub(crate) fn archive_audit_draw_hash(
    prev_block_seed: &Hash32,
    archive_node_id: &NodeId,
) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_AUDIT_DRAW_V1"),
        CborValue::hash32(prev_block_seed),
        CborValue::hash32(archive_node_id),
    ])))
}

/// Deterministic `0x76 ARCHIVE_AUDIT_PROOF` target item index in `ArchivableList[h - 1]` (`SPEC-01 §3.4`).
pub fn calc_archive_audit_item_index(
    prev_block_seed: &Hash32,
    archive_node_id: &NodeId,
    archivable_len: u64,
) -> Option<u64> {
    if archivable_len == 0 {
        return None;
    }
    let d = archive_audit_draw_hash(prev_block_seed, archive_node_id);
    Some(u64::from_be_bytes(d[0..8].try_into().unwrap()) % archivable_len)
}

/// Deterministic `0x76 ARCHIVE_AUDIT_PROOF` draw (`SPEC-01 §3.4`).
pub fn calc_archive_audit_draw(
    prev_block_seed: &Hash32,
    archive_node_id: &NodeId,
    archivable_len: u64,
    item_raw_bytes: u32,
) -> Option<(u64, u32)> {
    if archivable_len == 0 || item_raw_bytes == 0 {
        return None;
    }
    let d = archive_audit_draw_hash(prev_block_seed, archive_node_id);
    let item_idx = u64::from_be_bytes(d[0..8].try_into().unwrap()) % archivable_len;
    let num_chunks = (item_raw_bytes as u64).div_ceil(CHUNK_SIZE_BYTES as u64);
    let chunk_idx = (u64::from_be_bytes(d[8..16].try_into().unwrap()) % num_chunks) as u32;
    Some((item_idx, chunk_idx))
}

// ---------------------------------------------------------------------------
// Sync & Forwarding Wire Payloads (`0x64`, `0x70..0x75`, `0x77`)
// ---------------------------------------------------------------------------

/// `0x64 LEDGER_TX_FORWARD` (`SPEC-01 §3.3`, `<= 16,400 B`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerTxForward {
    pub tx_header: TxHeader,
}

impl CanonicalCbor for LedgerTxForward {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![self.tx_header.to_cbor()])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(1)?;
        Ok(Self {
            tx_header: TxHeader::from_cbor(&a[0])?,
        })
    }
}

/// `0x70 WANT_TX_RECORD` (`SPEC-01 §3.4`, `1..=64` refs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WantTxRecord {
    pub refs: Vec<(Hash32, Option<Hash32>)>,
}

impl CanonicalCbor for WantTxRecord {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![CborValue::Array(
            self.refs
                .iter()
                .map(|(cid, ch_opt)| {
                    CborValue::Array(vec![
                        CborValue::hash32(cid),
                        CborValue::opt(*ch_opt, |h| CborValue::hash32(&h)),
                    ])
                })
                .collect(),
        )])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(1)?;
        let items = a[0].as_array()?;
        if items.is_empty() || items.len() > 64 {
            return Err(CborError::ConstraintViolation("0x70 refs len must be 1..=64"));
        }
        let mut refs = Vec::with_capacity(items.len());
        for it in items {
            let p = it.as_array_exact(2)?;
            refs.push((p[0].as_hash32()?, p[1].as_opt(CborValue::as_hash32)?));
        }
        Ok(Self { refs })
    }
}

/// `0x71 TX_RECORD_RESPONSE` (`SPEC-01 §3.4`, `<= 8 MiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxRecordResponse {
    pub records: Vec<TxExecutionRecord>,
    pub missing: Vec<(Hash32, Option<Hash32>)>,
    pub consumed_count: u16,
    pub has_more: bool,
}

impl CanonicalCbor for TxRecordResponse {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Array(self.records.iter().map(CanonicalCbor::to_cbor).collect()),
            CborValue::Array(
                self.missing
                    .iter()
                    .map(|(cid, ch_opt)| {
                        CborValue::Array(vec![
                            CborValue::hash32(cid),
                            CborValue::opt(*ch_opt, |h| CborValue::hash32(&h)),
                        ])
                    })
                    .collect(),
            ),
            CborValue::uint(self.consumed_count as u64),
            CborValue::Bool(self.has_more),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        let mut records = Vec::new();
        for r in a[0].as_array()? {
            records.push(TxExecutionRecord::from_cbor(r)?);
        }
        let mut missing = Vec::new();
        for m in a[1].as_array()? {
            let p = m.as_array_exact(2)?;
            missing.push((p[0].as_hash32()?, p[1].as_opt(CborValue::as_hash32)?));
        }
        Ok(Self {
            records,
            missing,
            consumed_count: a[2].as_u16()?,
            has_more: a[3].as_bool()?,
        })
    }
}

/// `0x72 WANT_SOURCE` (`SPEC-01 §3.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WantSource {
    pub tx_cid: Hash32,
    pub blob_index: u16,
}

impl CanonicalCbor for WantSource {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.tx_cid),
            CborValue::uint(self.blob_index as u64),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        Ok(Self {
            tx_cid: a[0].as_hash32()?,
            blob_index: a[1].as_u16()?,
        })
    }
}

/// `0x73 SOURCE_RESPONSE` (`SPEC-01 §3.4`, `blob_zstd <= 262,656 B`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceResponse {
    pub tx_cid: Hash32,
    pub blob_index: u16,
    pub blob_zstd: Option<Vec<u8>>,
}

impl CanonicalCbor for SourceResponse {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.tx_cid),
            CborValue::uint(self.blob_index as u64),
            CborValue::opt(self.blob_zstd.as_deref(), CborValue::bytes),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(3)?;
        let blob_zstd = a[2].as_opt(|x| {
            let b = x.as_bytes()?;
            if b.len() > 262_656 {
                return Err(CborError::ConstraintViolation("0x73 blob_zstd > 262,656 B"));
            }
            Ok(b.to_vec())
        })?;
        Ok(Self {
            tx_cid: a[0].as_hash32()?,
            blob_index: a[1].as_u16()?,
            blob_zstd,
        })
    }
}

/// `0x74 WANT_BLOCK` (`SPEC-01 §3.4`, `max_count ∈ 1..=100`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WantBlock {
    pub from_block: u64,
    pub max_count: u16,
    pub want_genesis: bool,
}

impl CanonicalCbor for WantBlock {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::uint(self.from_block),
            CborValue::uint(self.max_count as u64),
            CborValue::Bool(self.want_genesis),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(3)?;
        let max_count = a[1].as_u16()?;
        if max_count == 0 || max_count > 100 {
            return Err(CborError::ConstraintViolation("0x74 max_count must be 1..=100"));
        }
        Ok(Self {
            from_block: a[0].as_u64()?,
            max_count,
            want_genesis: a[2].as_bool()?,
        })
    }
}

/// `0x75 BLOCK_RESPONSE` (`SPEC-01 §3.4`, `<= 8 MiB`, `N02` genesis-only page rule).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockResponse {
    pub genesis_cbor: Option<Vec<u8>>,
    pub genesis_goals_zstd: Option<Vec<u8>>,
    pub blocks: Vec<Block>,
    pub has_more: bool,
}

impl CanonicalCbor for BlockResponse {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::opt(self.genesis_cbor.as_deref(), CborValue::bytes),
            CborValue::opt(self.genesis_goals_zstd.as_deref(), CborValue::bytes),
            CborValue::Array(self.blocks.iter().map(CanonicalCbor::to_cbor).collect()),
            CborValue::Bool(self.has_more),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(4)?;
        let genesis_cbor = a[0].as_opt(|x| {
            let b = x.as_bytes()?;
            if b.len() > 128 * 1024 {
                return Err(CborError::ConstraintViolation("0x75 genesis_cbor > 128 KiB"));
            }
            Ok(b.to_vec())
        })?;
        let genesis_goals_zstd = a[1].as_opt(|x| {
            let b = x.as_bytes()?;
            if b.len() > 1024 * 1024 {
                return Err(CborError::ConstraintViolation("0x75 genesis_goals_zstd > 1 MiB"));
            }
            Ok(b.to_vec())
        })?;
        let mut blocks = Vec::new();
        for blk in a[2].as_array()? {
            blocks.push(Block::from_cbor(blk)?);
        }
        Ok(Self {
            genesis_cbor,
            genesis_goals_zstd,
            blocks,
            has_more: a[3].as_bool()?,
        })
    }
}

/// `0x77 DA_PUSH_SOURCE` (`SPEC-01 §3.4`, `<= 256 KiB`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaPushSource {
    pub tx_header: TxHeader,
    pub blobs: Vec<(u16, Vec<u8>)>,
}

impl CanonicalCbor for DaPushSource {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            self.tx_header.to_cbor(),
            CborValue::Array(
                self.blobs
                    .iter()
                    .map(|(idx, bytes)| {
                        CborValue::Array(vec![
                            CborValue::uint(*idx as u64),
                            CborValue::bytes(bytes.clone()),
                        ])
                    })
                    .collect(),
            ),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(2)?;
        let mut blobs = Vec::new();
        for b in a[1].as_array()? {
            let p = b.as_array_exact(2)?;
            blobs.push((p[0].as_u16()?, p[1].as_bytes()?.to_vec()));
        }
        Ok(Self {
            tx_header: TxHeader::from_cbor(&a[0])?,
            blobs,
        })
    }
}

// ---------------------------------------------------------------------------
// WireFrame: u32_be(body_len) || u8(msg_tag) || CanonicalCBOR(payload)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameError {
    TruncatedHeader,
    EmptyBody,
    UnknownTag(u8),
    ExceedsMaxFrameBytes { tag: u8, len: usize, max: usize },
    TruncatedBody { expected: usize, actual: usize },
    TrailingFrameBytes(usize),
    Cbor(CborError),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => write!(f, "wire frame truncated (< 4-byte length prefix)"),
            Self::EmptyBody => write!(f, "wire frame body_len == 0"),
            Self::UnknownTag(t) => write!(f, "unknown wire frame tag 0x{t:02x}"),
            Self::ExceedsMaxFrameBytes { tag, len, max } => {
                write!(f, "frame 0x{tag:02x} body_len {len} exceeds MAX_FRAME_BYTES {max}")
            }
            Self::TruncatedBody { expected, actual } => {
                write!(f, "frame body truncated: expected {expected} bytes, got {actual}")
            }
            Self::TrailingFrameBytes(n) => write!(f, "trailing bytes after wire frame: {n}"),
            Self::Cbor(e) => write!(f, "frame CBOR error: {e}"),
        }
    }
}

impl core::error::Error for FrameError {}

/// Framed `/lemmarium/wire/1` packet: `u32_be(body_len) || u8(msg_tag) || CanonicalCBOR(payload)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireFrame {
    pub msg_tag: u8,
    pub payload_cbor: Vec<u8>,
}

impl WireFrame {
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let max = max_frame_bytes(self.msg_tag).ok_or(FrameError::UnknownTag(self.msg_tag))?;
        let body_len = 1usize
            .checked_add(self.payload_cbor.len())
            .ok_or(FrameError::ExceedsMaxFrameBytes {
                tag: self.msg_tag,
                len: usize::MAX,
                max,
            })?;
        if body_len > max {
            return Err(FrameError::ExceedsMaxFrameBytes {
                tag: self.msg_tag,
                len: body_len,
                max,
            });
        }
        let mut out = Vec::with_capacity(4 + body_len);
        out.extend_from_slice(&(body_len as u32).to_be_bytes());
        out.push(self.msg_tag);
        out.extend_from_slice(&self.payload_cbor);
        Ok(out)
    }

    /// Decode a complete wire frame, enforcing per-tag `MAX_FRAME_BYTES` and strict CBOR.
    pub fn decode(raw: &[u8]) -> Result<(Self, CborValue), FrameError> {
        if raw.len() < 4 {
            return Err(FrameError::TruncatedHeader);
        }
        let body_len = u32::from_be_bytes(raw[0..4].try_into().unwrap()) as usize;
        if body_len == 0 {
            return Err(FrameError::EmptyBody);
        }
        if raw.len() < 5 {
            return Err(FrameError::TruncatedBody {
                expected: body_len,
                actual: raw.len() - 4,
            });
        }
        let msg_tag = raw[4];
        let max = max_frame_bytes(msg_tag).ok_or(FrameError::UnknownTag(msg_tag))?;
        if body_len > max {
            return Err(FrameError::ExceedsMaxFrameBytes {
                tag: msg_tag,
                len: body_len,
                max,
            });
        }
        let actual_body = raw.len() - 4;
        if actual_body < body_len {
            return Err(FrameError::TruncatedBody {
                expected: body_len,
                actual: actual_body,
            });
        }
        if actual_body > body_len {
            return Err(FrameError::TrailingFrameBytes(actual_body - body_len));
        }
        let payload_cbor = raw[5..4 + body_len].to_vec();
        let val = decode_strict_cbor(&payload_cbor).map_err(FrameError::Cbor)?;
        Ok((Self { msg_tag, payload_cbor }, val))
    }
}
