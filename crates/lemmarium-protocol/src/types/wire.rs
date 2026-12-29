//! Wire framing (`WireFrame`, `StreamStatus`, `max_frame_bytes`), node control,
//! handshake (`0x40`), committee/review frames (`0x50..0x56`), archive audit & DA (`0x76..0x78`),
//! and peer sync messages (`0x60`, `0x64`, `0x65`, `0x70..0x73`).

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lemmarium_crypto::{AuthPubKey, AuthSig, Hash32, NodeId, sha256};

use crate::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor, encode_cbor};
use crate::merkle::CHUNK_SIZE_BYTES;

use super::tx::committee_reveal_digest;
use super::{
    CommitteeAttestation, CommitteeOutcome, DOMAIN_AUDIT_PROOF_V1, DOMAIN_COMMIT_V1,
    DOMAIN_DA_RECEIPT_V1, DOMAIN_GENESIS_READY_V1, DOMAIN_NODE_CTRL_V1, DOMAIN_PEER_HELLO_V1,
    DOMAIN_REVIEW_VOTE_V1, Network, TAG_ARCHIVE_AUDIT_PROOF, TAG_BLOCK_FINALIZED_ANNOUNCE,
    TAG_BLOCK_PRECOMMIT, TAG_BLOCK_PREVOTE, TAG_BLOCK_PROPOSE, TAG_BLOCK_RESPONSE,
    TAG_BLOCK_SHARD_PUSH, TAG_BLOCK_SHARD_SYNC, TAG_COMMITTEE_COMMIT, TAG_COMMITTEE_CONFIRM,
    TAG_COMMITTEE_PROPOSE, TAG_COMMITTEE_REJECT, TAG_COMMITTEE_REVEAL, TAG_DA_PUSH_SOURCE,
    TAG_DA_RECEIPT, TAG_DOUBLE_SIGN_REPORT, TAG_GENESIS_READY, TAG_LEDGER_TX_FORWARD,
    TAG_NODE_HEARTBEAT, TAG_NODE_LEAVE, TAG_PEER_HELLO, TAG_REVIEW_CERT, TAG_REVIEW_VOTE,
    TAG_SOURCE_RESPONSE, TAG_TX_RECORD_RESPONSE, TAG_WANT_BLOCK, TAG_WANT_PROPOSAL,
    TAG_WANT_SOURCE, TAG_WANT_TX_RECORD, TxEnvelope, TxExecutionRecord, TxHeader,
    calc_committee_commit_hash, decode_vec_hash32, decode_vec_string, decode_vec_u32, sign_digest,
};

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

/// `case_id = SHA256(CanonicalCBOR(["LMR_CASE_V1", target_tx_cid, case_nonce]))`.
pub fn calc_case_id(target_tx_cid: &Hash32, case_nonce: u32) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_CASE_V1"),
        CborValue::hash32(target_tx_cid),
        CborValue::uint(case_nonce as u64),
    ])))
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
        if sealed_sectors == 0 || sealed_sectors > crate::seal::MAX_SEALED_SECTORS {
            return Err(CborError::ConstraintViolation(
                "seal_commitment sealed_sectors must be 1..=2^24",
            ));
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
            CborValue::Array(vec![
                CborValue::hash32(&self.case_id),
                CborValue::hash32(reviewer_node_id),
                CborValue::hash32(&rh),
            ]),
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
// Sync & Forwarding Wire Payloads (`0x64`, `0x70..0x73`, `0x77`)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_vote_digest_matches_spec01_section_0_4() {
        let ruling = ReviewRuling {
            case_id: [0x11; 32],
            panel_height: 42,
            panel_epoch: 1,
            target_tx_cid: [0x22; 32],
            verdict: 1,
            offending_nodes: vec![[0x33; 32]],
        };
        let reviewer = [0x44; 32];
        let ctx = [0x55; 32];
        let expected = sign_digest(
            DOMAIN_REVIEW_VOTE_V1,
            Network::Mainnet,
            &ctx,
            CborValue::Array(vec![
                CborValue::hash32(&ruling.case_id),
                CborValue::hash32(&reviewer),
                CborValue::hash32(&ruling.ruling_hash()),
            ]),
        );
        assert_eq!(ruling.vote_digest(Network::Mainnet, &ctx, &reviewer), expected);
    }
}
