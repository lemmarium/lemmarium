//! `BlockHeader`, `BlockBody`, `FinalityCert`, `Vote`, `ReviewCert`, and `ArchiveSealCommitment` JSON codecs.

use lemmarium_protocol::types::{
    ArchiveSealCommitment, BlockBody, BlockHeader, DoubleSignReport, FinalityCert,
    NodeHeartbeatUpdate, ReviewCert, ReviewRuling, Vote,
};
use serde_json::{Value, json};

use crate::rpc::error::RpcError;
use crate::rpc::strict_json::{
    deny_unknown_keys, parse_hash32_hex, parse_u32_int, parse_u64_dec_str, req_field,
};

use super::{
    auth_sig_to_json, hex32, parse_seed_reveal, seed_reveal_to_json, tx_header_to_json, u64_str,
};

pub fn block_header_to_json(h: &BlockHeader) -> Value {
    json!({
        "genesis_hash": hex32(&h.genesis_hash),
        "block_height": u64_str(h.block_height),
        "prev_block_hash": hex32(&h.prev_block_hash),
        "orig_proposer_id": hex32(&h.orig_proposer_id),
        "orig_round": h.orig_round,
        "timestamp_utc": u64_str(h.timestamp_utc),
        "body_hash": hex32(&h.body_hash),
        "proposer_bls_reveal": seed_reveal_to_json(&h.proposer_bls_reveal),
        "roster_merkle_root": hex32(&h.roster_merkle_root),
        "stubs_merkle_root": hex32(&h.stubs_merkle_root),
        "goals_state_merkle_root": hex32(&h.goals_state_merkle_root),
        "gas_state_merkle_root": hex32(&h.gas_state_merkle_root),
        "next_block_seed": hex32(&h.next_block_seed),
        "next_base_rate": u64_str(h.next_base_rate),
        "next_ema_base_rate": u64_str(h.next_ema_base_rate),
        "next_transfer_fee_lemma": u64_str(h.next_transfer_fee_lemma),
    })
}

pub fn parse_block_header(val: &Value) -> Result<BlockHeader, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("BlockHeader must be a JSON object"))?;
    deny_unknown_keys(
        obj,
        &[
            "genesis_hash",
            "block_height",
            "prev_block_hash",
            "orig_proposer_id",
            "orig_round",
            "timestamp_utc",
            "body_hash",
            "proposer_bls_reveal",
            "roster_merkle_root",
            "stubs_merkle_root",
            "goals_state_merkle_root",
            "gas_state_merkle_root",
            "next_block_seed",
            "next_base_rate",
            "next_ema_base_rate",
            "next_transfer_fee_lemma",
        ],
    )?;
    Ok(BlockHeader {
        genesis_hash: parse_hash32_hex(req_field(obj, "genesis_hash")?, "genesis_hash")?,
        block_height: parse_u64_dec_str(req_field(obj, "block_height")?, "block_height")?,
        prev_block_hash: parse_hash32_hex(req_field(obj, "prev_block_hash")?, "prev_block_hash")?,
        orig_proposer_id: parse_hash32_hex(
            req_field(obj, "orig_proposer_id")?,
            "orig_proposer_id",
        )?,
        orig_round: parse_u32_int(req_field(obj, "orig_round")?, "orig_round")?,
        timestamp_utc: parse_u64_dec_str(req_field(obj, "timestamp_utc")?, "timestamp_utc")?,
        body_hash: parse_hash32_hex(req_field(obj, "body_hash")?, "body_hash")?,
        proposer_bls_reveal: parse_seed_reveal(
            req_field(obj, "proposer_bls_reveal")?,
            "proposer_bls_reveal",
        )?,
        roster_merkle_root: parse_hash32_hex(
            req_field(obj, "roster_merkle_root")?,
            "roster_merkle_root",
        )?,
        stubs_merkle_root: parse_hash32_hex(
            req_field(obj, "stubs_merkle_root")?,
            "stubs_merkle_root",
        )?,
        goals_state_merkle_root: parse_hash32_hex(
            req_field(obj, "goals_state_merkle_root")?,
            "goals_state_merkle_root",
        )?,
        gas_state_merkle_root: parse_hash32_hex(
            req_field(obj, "gas_state_merkle_root")?,
            "gas_state_merkle_root",
        )?,
        next_block_seed: parse_hash32_hex(req_field(obj, "next_block_seed")?, "next_block_seed")?,
        next_base_rate: parse_u64_dec_str(req_field(obj, "next_base_rate")?, "next_base_rate")?,
        next_ema_base_rate: parse_u64_dec_str(
            req_field(obj, "next_ema_base_rate")?,
            "next_ema_base_rate",
        )?,
        next_transfer_fee_lemma: parse_u64_dec_str(
            req_field(obj, "next_transfer_fee_lemma")?,
            "next_transfer_fee_lemma",
        )?,
    })
}

pub fn finality_cert_to_json(fc: &FinalityCert) -> Value {
    json!({
        "round": fc.round,
        "precommits": fc.precommits.iter().map(|(nid, sig)| json!({
            "witness_id": hex32(nid),
            "sig": auth_sig_to_json(sig),
        })).collect::<Vec<_>>(),
    })
}

pub fn vote_to_json(v: &Vote) -> Value {
    json!({
        "block_height": u64_str(v.block_height),
        "round": v.round,
        "header_hash_opt": v.header_hash_opt.as_ref().map(hex32),
        "witness_id": hex32(&v.witness_id),
        "sig": auth_sig_to_json(&v.sig),
    })
}

pub fn review_ruling_to_json(r: &ReviewRuling) -> Value {
    json!({
        "case_id": hex32(&r.case_id),
        "panel_height": u64_str(r.panel_height),
        "panel_epoch": r.panel_epoch,
        "target_tx_cid": hex32(&r.target_tx_cid),
        "verdict": r.verdict,
        "offending_nodes": r.offending_nodes.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn review_cert_to_json(rc: &ReviewCert) -> Value {
    json!({
        "ruling": review_ruling_to_json(&rc.ruling),
        "votes": rc.votes.iter().map(|(nid, sig)| json!({
            "reviewer_node_id": hex32(nid),
            "sig": auth_sig_to_json(sig),
        })).collect::<Vec<_>>(),
    })
}

pub fn double_sign_report_to_json(ds: &DoubleSignReport) -> Value {
    json!({
        "witness_id": hex32(&ds.witness_id),
        "block_height": u64_str(ds.block_height),
        "round": ds.round,
        "step": ds.step,
        "vote_a": vote_to_json(&ds.vote_a),
        "vote_b": vote_to_json(&ds.vote_b),
        "whistleblower_node_id": hex32(&ds.whistleblower_node_id),
        "whistleblower_sig": auth_sig_to_json(&ds.whistleblower_sig),
    })
}

pub fn seal_commitment_to_json(sc: &ArchiveSealCommitment) -> Value {
    json!({
        "sealed_sectors": u64_str(sc.sealed_sectors),
        "replica_super_root": hex32(&sc.replica_super_root),
    })
}

pub fn node_heartbeat_update_to_json(u: &NodeHeartbeatUpdate) -> Value {
    json!({
        "node_id": hex32(&u.node_id),
        "is_archive": u.is_archive,
        "supported_foundations": u.supported_foundations,
        "supported_features": u.supported_features,
        "seal_commitment_opt": u.seal_commitment_opt.as_ref().map(seal_commitment_to_json),
    })
}

pub fn block_body_to_json(b: &BlockBody) -> Value {
    json!({
        "filed_disputes": b.filed_disputes.iter().map(tx_header_to_json).collect::<Vec<_>>(),
        "resolved_disputes": b.resolved_disputes.iter().map(review_cert_to_json).collect::<Vec<_>>(),
        "double_sign_slashes": b.double_sign_slashes.iter().map(double_sign_report_to_json).collect::<Vec<_>>(),
        "ledger_txs": b.ledger_txs.iter().map(tx_header_to_json).collect::<Vec<_>>(),
        "executed_tx_refs": b.executed_tx_refs.iter().map(|(cid, ch)| json!({
            "tx_cid": hex32(cid),
            "cert_hash": hex32(ch),
        })).collect::<Vec<_>>(),
        "da_confirmed_txs": b.da_confirmed_txs.iter().map(hex32).collect::<Vec<_>>(),
        "node_updates": b.node_updates.iter().map(node_heartbeat_update_to_json).collect::<Vec<_>>(),
        "dropped_nodes": b.dropped_nodes.iter().map(|(nid, r)| json!({
            "node_id": hex32(nid),
            "reason": r,
        })).collect::<Vec<_>>(),
        "passed_archive_nodes": b.passed_archive_nodes.iter().map(hex32).collect::<Vec<_>>(),
    })
}
