//! Complete Lemmarium v1.0.0-rc17 wire & consensus types, 39 protocol tags,
//! 17 signature domains, `BlockHeader` (16-field) / `BlockBody` (9-field) / `Block` (3-field),
//! `0x82 / 0x79 / 0x7A` S2d frames, and strict length-prefixed `WireFrame` framing.

mod block;
mod tx;
mod wire;

pub use self::block::{
    Block, BlockBody, BlockFinalizedAnnounce, BlockHeader, BlockPropose, BlockResponse,
    BlockShardPush, BlockShardSync, DoubleSignReport, FinalityCert, PrevoteQc, ProposeEvidence,
    RecoveryTuple, Vote, WantBlock, calc_double_sign_fact_hash, calc_next_block_seed,
};
pub use self::tx::{
    CommitteeAttestation, CommitteeOutcome, CommitteeOutcomeCert, ContentBlobRef, ExportedDecl,
    GoalCloseSpec, MAX_BLOB_RAW_BYTES, MAX_CHALLENGE_TOTAL_RAW_BYTES, NodeRegisterSpec,
    SubgoalHeadSpec, TxEnvelope, TxExecutionRecord, TxHeader, TxPayloadHead,
    calc_committee_commit_hash, calc_exported_decls_hash, calc_goal_commit_hash,
    empty_stub_iface_v3_cbor, is_valid_lean_ident, is_valid_lean_module_name,
};
pub use self::wire::{
    ArchivableItem, ArchiveAuditProof, ArchiveSealCommitment, CommitteeCommit, CommitteePropose,
    CommitteeReveal, DaPushSource, DaReceipt, FrameError, GenesisReady, LedgerTxForward,
    NodeControl, NodeControlEnvelope, NodeHeartbeatUpdate, PeerHello, ReviewCert, ReviewRuling,
    ReviewVote, SealAuditProof, SourceResponse, StreamStatus, TxRecordResponse, WantProposal,
    WantSource, WantTxRecord, WireFrame, calc_archive_audit_draw, calc_archive_audit_item_index,
    calc_case_id, max_frame_bytes,
};
pub(crate) use self::wire::archive_audit_draw_hash;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use lemmarium_crypto::{AuthPubKey, AuthSig, Hash32, SeedPubKey, SeedReveal, sha256};

use crate::cbor::{CanonicalCbor, CborError, CborValue, encode_cbor};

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

// ---------------------------------------------------------------------------
// Shared CBOR Decode Helpers
// ---------------------------------------------------------------------------

pub(super) fn decode_deps_lock(v: &CborValue) -> Result<BTreeMap<String, Hash32>, CborError> {
    let pairs = v.as_map()?;
    let mut map = BTreeMap::new();
    for (k, val) in pairs {
        let ks = k.as_str()?.to_string();
        if !is_valid_lean_module_name(&ks) {
            return Err(CborError::ConstraintViolation(
                "deps_lock key is not a valid Lean module name",
            ));
        }
        let h = val.as_hash32()?;
        map.insert(ks, h);
    }
    Ok(map)
}

pub(super) fn decode_vec_hash32(v: &CborValue) -> Result<Vec<Hash32>, CborError> {
    v.as_array()?.iter().map(CborValue::as_hash32).collect()
}

pub(super) fn decode_vec_string(v: &CborValue) -> Result<Vec<String>, CborError> {
    v.as_array()?
        .iter()
        .map(|x| Ok(x.as_str()?.to_string()))
        .collect()
}

pub(super) fn decode_vec_u32(v: &CborValue) -> Result<Vec<u32>, CborError> {
    v.as_array()?.iter().map(CborValue::as_u32).collect()
}
