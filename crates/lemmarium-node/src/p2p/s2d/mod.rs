//! S2d Global WAN Block Dissemination Engine (`SPEC-01 §3.4 & §4.2`).
//!
//! Implements:
//! - Deterministic `16+4` Cauchy RS-FEC striped seeding + `<= 2 KiB` inline fast-path (`0x82`)
//! - Strict verify-before-store-before-forward (`FinalityCert` + `LMR_BLOCK_ANNOUNCE_V1` + shard SHA-256)
//! - Bounded dual-`shard_set_id` isolation (`MAX_SHARD_SETS_PER_BLOCK = 2`) defending against `f = 1`
//!   Byzantine shard-list poisoning
//! - Per-peer `0x7A(HAVE)` bitmask tracking + rarest-first `0x7A(WANT_SHARD)` pull scheduler
//! - Local Geo-RTT `75% / 25%` neighbor selector (`SPEC-01 §3.1`, `SPEC-03 §1`)

mod assembler;
mod geo_rtt;
mod scheduler;
#[cfg(test)]
mod tests;

pub use assembler::S2dAssembler;
pub use geo_rtt::GeoRttSelector;

use std::collections::BTreeMap;
use std::time::Duration;

use lemmarium_crypto::{AuthKeypair, AuthPubKey, AuthSig, Hash32, NodeId, sha256, verify_auth_sig};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::fec::{
    FecParams, MAX_INLINE_BLOCK_BODY_BYTES, s2d_fec_params, s2d_rs_encode,
};
use lemmarium_protocol::types::{Block, BlockFinalizedAnnounce, Network, Vote};

pub const MAX_SHARD_SETS_PER_BLOCK: usize = 2;
pub const MAX_PEER_HAVE_PER_BLOCK: usize = 256;
pub const MAX_GEO_RTT_ENTRIES: usize = 4096;
pub const MAX_SHARD_UPLOAD_SLOTS: usize = 8;
pub const MAX_SHARD_UPLOAD_PER_PEER: usize = 1;
pub const MAX_SHARD_PUSH_CONCURRENCY: usize = 8;
pub const MAX_INFLIGHT_PULLS_PER_NODE: usize = 6;
pub const SHARD_PULL_INTERVAL: Duration = Duration::from_millis(100);
pub const BLOCK_FALLBACK_TIMEOUT: Duration = Duration::from_millis(6_000);
pub const BLOCK_HARD_FALLBACK_TIMEOUT: Duration = Duration::from_millis(15_000);
pub const BLOCK_FALLBACK_RETRY_COOLDOWN: Duration = Duration::from_secs(4);
pub const FALLBACK_IN_FLIGHT_STALE_TIMEOUT: Duration = Duration::from_secs(30);
pub const RECENT_SERVABLE_HEIGHTS: u64 = 8;

/// Compute the bitmask with the lowest `total` shard bits set (clamped at 32 bits).
#[inline]
pub(crate) fn full_shard_bitmask(total: usize) -> u32 {
    if total >= 32 {
        u32::MAX
    } else {
        (1u32 << total) - 1
    }
}

/// Build a signed `0x82 BLOCK_FINALIZED_ANNOUNCE` + all `k + r` systematic RS-FEC shards.
pub fn build_announce_and_shards(
    block: &Block,
    signer_id: NodeId,
    signer_kp: &AuthKeypair,
    network: Network,
    chain_context_hash: &Hash32,
) -> Result<(BlockFinalizedAnnounce, Vec<Vec<u8>>), String> {
    let body_raw = block.body.encode_canonical();
    let (fec, shards) = s2d_rs_encode(&body_raw).map_err(|e| e.to_string())?;
    let shard_hashes: Vec<Hash32> = shards.iter().map(|s| sha256(s)).collect();
    let inline_body_opt = if body_raw.len() <= MAX_INLINE_BLOCK_BODY_BYTES {
        Some(body_raw.clone())
    } else {
        None
    };
    let mut ann = BlockFinalizedAnnounce {
        header: block.header.clone(),
        body_cbor_len: body_raw.len() as u32,
        fec_scheme: fec.fec_scheme,
        shard_hashes,
        finality_cert: block.finality_cert.clone(),
        announce_signer_id: signer_id,
        announce_sig: AuthSig {
            alg_id: signer_kp.alg_id(),
            sig_bytes: Vec::new(),
        },
        inline_body_opt,
    };
    let dig = ann.announce_digest(network, chain_context_hash);
    ann.announce_sig = signer_kp.sign_deterministic(&dig).expect("sign");
    Ok((ann, shards))
}

/// Strictly verify `0x82 BLOCK_FINALIZED_ANNOUNCE` before storing or pulling any shard (`SPEC-01 §0.4 & §3.4`).
pub fn verify_announce(
    ann: &BlockFinalizedAnnounce,
    network: Network,
    chain_context_hash: &Hash32,
    witnesses: &[NodeId],
    witness_pks: &BTreeMap<NodeId, AuthPubKey>,
    quorum: usize,
    enabled_sig_algs: &[u8],
) -> Result<FecParams, &'static str> {
    if ann.header.orig_round > ann.finality_cert.round {
        return Err("orig_round > finality_cert.round");
    }
    if ann.finality_cert.precommits.len() < quorum {
        return Err("FinalityCert precommits < quorum");
    }
    let hh = ann.header.header_hash();
    let mut prev: Option<NodeId> = None;
    for (nid, sig) in &ann.finality_cert.precommits {
        if let Some(p) = prev
            && p >= *nid
        {
            return Err("FinalityCert precommits not strictly sorted");
        }
        prev = Some(*nid);
        if !witnesses.contains(nid) {
            return Err("FinalityCert signer not in witnesses(h)");
        }
        let Some(pk) = witness_pks.get(nid) else {
            return Err("missing witness pubkey");
        };
        let dummy = Vote {
            block_height: ann.header.block_height,
            round: ann.finality_cert.round,
            header_hash_opt: Some(hh),
            witness_id: *nid,
            sig: sig.clone(),
        };
        let dig = dummy.precommit_digest(network, chain_context_hash);
        if verify_auth_sig(pk, &dig, sig, enabled_sig_algs).is_err() {
            return Err("invalid FinalityCert precommit sig");
        }
    }

    // Verify anti-poisoning `LMR_BLOCK_ANNOUNCE_V1` signature from `announce_signer_id ∈ witnesses(h)`
    if !witnesses.contains(&ann.announce_signer_id) {
        return Err("announce_signer_id not in witnesses(h)");
    }
    let Some(ann_pk) = witness_pks.get(&ann.announce_signer_id) else {
        return Err("missing announce signer pubkey");
    };
    let ann_dig = ann.announce_digest(network, chain_context_hash);
    if verify_auth_sig(ann_pk, &ann_dig, &ann.announce_sig, enabled_sig_algs).is_err() {
        return Err("invalid LMR_BLOCK_ANNOUNCE_V1 sig");
    }

    let fec = s2d_fec_params(ann.body_cbor_len as usize).map_err(|_| "invalid body_cbor_len")?;
    if ann.fec_scheme != fec.fec_scheme {
        return Err("fec_scheme mismatch");
    }
    if ann.shard_hashes.len() != fec.total_shards() {
        return Err("shard_hashes count mismatch");
    }
    if let Some(inline) = &ann.inline_body_opt {
        if inline.len() > MAX_INLINE_BLOCK_BODY_BYTES || inline.len() != ann.body_cbor_len as usize {
            return Err("invalid inline_body_opt length");
        }
        if sha256(inline) != ann.header.body_hash {
            return Err("inline_body_opt body_hash mismatch");
        }
    }
    Ok(fec)
}

#[derive(Debug)]
pub enum AnnounceOutcome {
    AlreadyCompleted,
    /// Small block (`<= 2 KiB`) reconstructed immediately via `inline_body_opt` (0 extra hops!).
    ReconstructedInline {
        block: Box<Block>,
        all_shards: Vec<Vec<u8>>,
    },
    Registered,
    /// Rejected because 2 distinct witness shard sets are already buffered (`f = 1` cap).
    ShardSetCapReached,
}

#[derive(Debug)]
pub enum ShardIngestOutcome {
    Duplicate,
    StoredNew {
        shard_index: u8,
        have_bitmask: u32,
    },
    Reconstructed {
        block: Box<Block>,
        have_bitmask: u32,
    },
}

/// Full-shard `0x7A(HAVE)` notification returned when a pending S2d block assembly is
/// upgraded to completed servable shards (e.g. from a `0x74 WANT_BLOCK` fallback commit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardBitmapNotify {
    pub block_height: u64,
    pub header_hash: Hash32,
    pub have_bitmask: u32,
}
