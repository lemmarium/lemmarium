//! `SPEC-05 §2.2` Strict Named-JSON Codecs for all Lemmarium Protocol Structures.
//!
//! Conventions enforced 100%:
//! - `u64` / `Lemma` / `UnixSec` -> canonical decimal string without leading zeros
//! - `Hash32` / `WalletId` / `NodeId` / raw bytes -> lowercase hex without `0x`
//! - `AuthPubKey` / `AuthSig` / `SeedPubKey` / `SeedReveal` -> `{"alg_id": u8, "bytes_hex": "..."}`
//! - `TxPayloadHead` -> internally-tagged `{"type": "<snake_case>", ...}`
//! - `Option<T>` -> explicit JSON `null` when `None`

mod block;
mod state;
mod tx;

pub use block::{
    block_body_to_json, block_header_to_json, double_sign_report_to_json, finality_cert_to_json,
    node_heartbeat_update_to_json, parse_block_header, review_cert_to_json, review_ruling_to_json,
    seal_commitment_to_json, vote_to_json,
};
pub use state::{
    bundle_manifest_to_json, case_leaf_to_json, commit_leaf_to_json, direct_close_ref_to_json,
    gas_singleton_to_json, goal_bundle_manifest_to_json, goal_leaf_to_json,
    parse_goal_bundle_manifest, parse_smt_proof, parse_state_snapshot_manifest,
    parse_stub_bundle_manifest, parse_stub_leaf, payout_plan_leaf_to_json, route_leaf_to_json,
    smt_proof_to_json, state_deltas_to_json, state_snapshot_manifest_to_json,
    stub_bundle_manifest_to_json, stub_leaf_to_json,
};
pub use tx::{
    committee_attestation_to_json, committee_outcome_cert_to_json, committee_outcome_to_json,
    content_blob_ref_to_json, exported_decl_to_json, node_register_spec_to_json,
    parse_content_blob_ref, parse_node_register_spec, parse_tx_header, parse_tx_payload_head,
    tx_execution_record_to_json, tx_header_to_json, tx_payload_head_to_json,
};

use std::collections::BTreeMap;

use lemmarium_crypto::{AuthPubKey, AuthSig, Hash32, SeedPubKey, SeedReveal};
use lemmarium_protocol::types::Network;
use serde_json::{Map, Value, json};

use crate::rpc::error::RpcError;
use crate::rpc::strict_json::{
    deny_unknown_keys, parse_hex_lower_bytes, parse_u8_int, req_field,
};

#[inline]
pub fn hex32(h: &Hash32) -> String {
    hex::encode(h)
}

#[inline]
pub fn u64_str(n: u64) -> String {
    n.to_string()
}

pub fn network_to_str(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Devnet => "devnet",
    }
}

pub fn parse_network(val: &Value, field: &str) -> Result<Network, RpcError> {
    if let Some(s) = val.as_str() {
        match s {
            "mainnet" | "MAINNET" => Ok(Network::Mainnet),
            "testnet" | "TESTNET" => Ok(Network::Testnet),
            "devnet" | "DEVNET" => Ok(Network::Devnet),
            _ => Err(RpcError::invalid_params(format!(
                "invalid network string '{s}' in '{field}'"
            ))),
        }
    } else if let Some(n) = val.as_u64() {
        let id = u8::try_from(n).map_err(|_| {
            RpcError::invalid_params(format!("invalid network id {n} in '{field}'"))
        })?;
        Network::try_from(id)
            .map_err(|_| RpcError::invalid_params(format!("invalid network id {n} in '{field}'")))
    } else {
        Err(RpcError::invalid_params(format!(
            "field '{field}' must be network name or id (1|2|3)"
        )))
    }
}

// ---------------------------------------------------------------------------
// Crypto-agile tagged objects (`{"alg_id": u8, "bytes_hex": "..."}`)
// ---------------------------------------------------------------------------

fn tagged_bytes_to_json(alg_id: u8, bytes: &[u8]) -> Value {
    json!({ "alg_id": alg_id, "bytes_hex": hex::encode(bytes) })
}

fn parse_tagged_bytes(val: &Value, field: &str) -> Result<(u8, Vec<u8>), RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params(format!("'{field}' must be an object")))?;
    deny_unknown_keys(obj, &["alg_id", "bytes_hex"])?;
    let alg_id = parse_u8_int(req_field(obj, "alg_id")?, "alg_id")?;
    let bytes = parse_hex_lower_bytes(req_field(obj, "bytes_hex")?, "bytes_hex")?;
    Ok((alg_id, bytes))
}

pub fn auth_pubkey_to_json(pk: &AuthPubKey) -> Value {
    tagged_bytes_to_json(pk.alg_id, &pk.pk_bytes)
}

pub fn parse_auth_pubkey(val: &Value, field: &str) -> Result<AuthPubKey, RpcError> {
    let (alg_id, pk_bytes) = parse_tagged_bytes(val, field)?;
    AuthPubKey::new(alg_id, pk_bytes)
        .map_err(|e| RpcError::invalid_params(format!("invalid '{field}': {e}")))
}

pub fn auth_sig_to_json(sig: &AuthSig) -> Value {
    tagged_bytes_to_json(sig.alg_id, &sig.sig_bytes)
}

pub fn parse_auth_sig(val: &Value, field: &str) -> Result<AuthSig, RpcError> {
    let (alg_id, sig_bytes) = parse_tagged_bytes(val, field)?;
    AuthSig::new(alg_id, sig_bytes)
        .map_err(|e| RpcError::invalid_params(format!("invalid '{field}': {e}")))
}

pub fn seed_pubkey_to_json(pk: &SeedPubKey) -> Value {
    tagged_bytes_to_json(pk.seed_alg_id, &pk.pk_bytes)
}

pub fn parse_seed_pubkey(val: &Value, field: &str) -> Result<SeedPubKey, RpcError> {
    let (seed_alg_id, pk_bytes) = parse_tagged_bytes(val, field)?;
    SeedPubKey::new(seed_alg_id, pk_bytes)
        .map_err(|e| RpcError::invalid_params(format!("invalid '{field}': {e}")))
}

pub fn seed_reveal_to_json(r: &SeedReveal) -> Value {
    tagged_bytes_to_json(r.seed_alg_id, &r.sig_bytes)
}

pub fn parse_seed_reveal(val: &Value, field: &str) -> Result<SeedReveal, RpcError> {
    let (seed_alg_id, sig_bytes) = parse_tagged_bytes(val, field)?;
    SeedReveal::new(seed_alg_id, sig_bytes)
        .map_err(|e| RpcError::invalid_params(format!("invalid '{field}': {e}")))
}

fn deps_lock_to_json(deps: &BTreeMap<String, Hash32>) -> Value {
    let mut m = Map::new();
    for (k, v) in deps {
        m.insert(k.clone(), Value::String(hex32(v)));
    }
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_network_rejects_u8_truncation_and_invalid_values() {
        assert_eq!(parse_network(&json!(1), "network").unwrap(), Network::Mainnet);
        assert_eq!(parse_network(&json!(2), "network").unwrap(), Network::Testnet);
        assert_eq!(parse_network(&json!(3), "network").unwrap(), Network::Devnet);
        assert_eq!(
            parse_network(&json!("mainnet"), "network").unwrap(),
            Network::Mainnet
        );
        assert_eq!(
            parse_network(&json!("devnet"), "network").unwrap(),
            Network::Devnet
        );

        // P3C-11: 257 % 256 == 1 must NOT silently truncate to Network::Mainnet!
        assert!(parse_network(&json!(257), "network").is_err());
        assert!(parse_network(&json!(258), "network").is_err());
        assert!(parse_network(&json!(259), "network").is_err());
        assert!(parse_network(&json!(0), "network").is_err());
        assert!(parse_network(&json!(4), "network").is_err());
        assert!(parse_network(&json!(u64::MAX), "network").is_err());
        assert!(parse_network(&json!("unknown"), "network").is_err());
    }
}
