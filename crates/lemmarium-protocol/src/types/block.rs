//! BFT consensus, block structure (`BlockHeader`, `BlockBody`, `Block`), S2d sharding
//! (`0x82 / 0x79 / 0x7A`), `ProposeEvidence`, `BlockPropose`, `RecoveryTuple`, and block sync.

use alloc::vec;
use alloc::vec::Vec;

use lemmarium_crypto::{AuthSig, Hash32, NodeId, SeedReveal, sha256};

use crate::cbor::{CanonicalCbor, CborError, CborValue, encode_cbor};
use crate::params::GenesisSeed;

use super::{
    ArchiveAuditProof, DOMAIN_BLOCK_ANNOUNCE_V1, DOMAIN_BLOCK_PROPOSE_V1, DOMAIN_PRECOMMIT_V1,
    DOMAIN_PREVOTE_V1, DOMAIN_WHISTLEBLOWER_V1, DaReceipt, Lemma, Network, NodeControlEnvelope,
    NodeHeartbeatUpdate, ReviewCert, TxHeader, UnixSec, decode_vec_hash32, sign_digest,
};

/// `next_block_seed = SHA256(CanonicalCBOR(["LMR_NEXT_SEED_V1", prev_block_seed, proposer_bls_reveal]))`.
pub fn calc_next_block_seed(prev_block_seed: &Hash32, reveal: &SeedReveal) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_NEXT_SEED_V1"),
        CborValue::hash32(prev_block_seed),
        reveal.to_cbor(),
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
            if b.len() > crate::params::MAX_GENESIS_CBOR_BYTES {
                return Err(CborError::ConstraintViolation("0x75 genesis_cbor > 128 KiB"));
            }
            Ok(b.to_vec())
        })?;
        let genesis_goals_zstd = a[1].as_opt(|x| {
            let b = x.as_bytes()?;
            if b.len() > crate::params::MAX_GENESIS_GOALS_ZSTD_BYTES {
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
