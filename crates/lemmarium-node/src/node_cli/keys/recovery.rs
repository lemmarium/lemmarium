//! `SPEC-04 §4.2` `recovery.toml` and `SPEC-01 §3.3` canonical CBOR `recovery_bundle.cbor` loading (`#09`).

use std::collections::BTreeSet;
use std::path::Path;

use lemmarium_crypto::{AuthPubKey, Hash32, NodeId, SeedPubKey};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::params::GenesisSeed;
use lemmarium_protocol::types::RecoveryTuple;

use super::toml_mini::{TomlValue, parse_toml_document};
use super::{
    parse_hex_bytes, parse_network_str, parse_network_u64, parse_prefixed_hash32,
    read_file_bounded,
};

const MAX_RECOVERY_TOML_BYTES: usize = 512 * 1024;
const MAX_RECOVERY_BUNDLE_CBOR_BYTES: usize = 4 * 1024 * 1024;

/// Load a `SPEC-04 §4.2` 6-field social-recovery `recovery.toml` file (`#09`).
pub(crate) fn load_recovery_toml(path: &Path) -> Result<RecoveryTuple, String> {
    let raw_bytes = read_file_bounded(path, MAX_RECOVERY_TOML_BYTES, "recovery.toml")?;
    let raw = std::str::from_utf8(&raw_bytes)
        .map_err(|e| format!("recovery.toml {} is not valid UTF-8: {e}", path.display()))?;
    parse_recovery_toml(raw)
}

fn parse_recovery_toml(raw: &str) -> Result<RecoveryTuple, String> {
    let doc = parse_toml_document(raw)?;
    const ALLOWED: &[&str] = &[
        "version",
        "network",
        "prev_chain_hash",
        "halt_block",
        "halt_block_hash",
        "recovery_seeds",
    ];
    for k in doc.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            return Err(format!("unknown key '{k}' in recovery.toml"));
        }
    }
    let version = doc
        .get("version")
        .ok_or_else(|| "recovery.toml missing 'version'".to_string())?
        .as_u64("version")?;
    if version != 1 {
        return Err(format!(
            "unsupported recovery.toml version {version} (expected 1)"
        ));
    }
    let network = match doc.get("network") {
        Some(TomlValue::Int(n)) => parse_network_u64(*n, "recovery.network")?,
        Some(TomlValue::Str(s)) => parse_network_str(s, "recovery.network")?,
        _ => return Err("recovery.toml missing 'network'".into()),
    };
    let prev_chain_hash = parse_prefixed_hash32(
        doc.get("prev_chain_hash")
            .ok_or_else(|| "recovery.toml missing 'prev_chain_hash'".to_string())?
            .as_str("prev_chain_hash")?,
        "prev_chain_hash",
    )?;
    let halt_block = doc
        .get("halt_block")
        .ok_or_else(|| "recovery.toml missing 'halt_block'".to_string())?
        .as_u64("halt_block")?;
    let halt_block_hash = parse_prefixed_hash32(
        doc.get("halt_block_hash")
            .ok_or_else(|| "recovery.toml missing 'halt_block_hash'".to_string())?
            .as_str("halt_block_hash")?,
        "halt_block_hash",
    )?;
    let seeds_arr = doc
        .get("recovery_seeds")
        .ok_or_else(|| "recovery.toml missing 'recovery_seeds'".to_string())?
        .as_array("recovery_seeds")?;
    let mut recovery_seeds = Vec::with_capacity(seeds_arr.len());
    for (idx, item) in seeds_arr.iter().enumerate() {
        let tbl = item.as_table(&format!("recovery_seeds[{idx}]"))?;
        const SEED_KEYS: &[&str] = &["auth_pubkey", "seed_pubkey", "reward_wallet", "is_archive"];
        for k in tbl.keys() {
            if !SEED_KEYS.contains(&k.as_str()) {
                return Err(format!("unknown key '{k}' in recovery_seeds[{idx}]"));
            }
        }
        let auth_arr = tbl
            .get("auth_pubkey")
            .ok_or_else(|| format!("recovery_seeds[{idx}] missing 'auth_pubkey'"))?
            .as_array(&format!("recovery_seeds[{idx}].auth_pubkey"))?;
        if auth_arr.len() != 2 {
            return Err(format!(
                "recovery_seeds[{idx}].auth_pubkey must be [alg_id, hex]"
            ));
        }
        let auth_alg = u8::try_from(auth_arr[0].as_u64("auth_pubkey[0]")?)
            .map_err(|_| "auth_pubkey[0] out of u8 range".to_string())?;
        let auth_bytes = parse_hex_bytes(
            auth_arr[1].as_str("auth_pubkey[1]")?,
            &format!("recovery_seeds[{idx}].auth_pubkey[1]"),
        )?;

        let seed_arr = tbl
            .get("seed_pubkey")
            .ok_or_else(|| format!("recovery_seeds[{idx}] missing 'seed_pubkey'"))?
            .as_array(&format!("recovery_seeds[{idx}].seed_pubkey"))?;
        if seed_arr.len() != 2 {
            return Err(format!(
                "recovery_seeds[{idx}].seed_pubkey must be [alg_id, hex]"
            ));
        }
        let seed_alg = u8::try_from(seed_arr[0].as_u64("seed_pubkey[0]")?)
            .map_err(|_| "seed_pubkey[0] out of u8 range".to_string())?;
        let seed_bytes = parse_hex_bytes(
            seed_arr[1].as_str("seed_pubkey[1]")?,
            &format!("recovery_seeds[{idx}].seed_pubkey[1]"),
        )?;

        let reward_wallet = parse_prefixed_hash32(
            tbl.get("reward_wallet")
                .ok_or_else(|| format!("recovery_seeds[{idx}] missing 'reward_wallet'"))?
                .as_str(&format!("recovery_seeds[{idx}].reward_wallet"))?,
            &format!("recovery_seeds[{idx}].reward_wallet"),
        )?;
        let is_archive = tbl
            .get("is_archive")
            .ok_or_else(|| format!("recovery_seeds[{idx}] missing 'is_archive'"))?
            .as_bool(&format!("recovery_seeds[{idx}].is_archive"))?;

        recovery_seeds.push(GenesisSeed {
            auth_pubkey: AuthPubKey {
                alg_id: auth_alg,
                pk_bytes: auth_bytes,
            },
            seed_pubkey: SeedPubKey {
                seed_alg_id: seed_alg,
                pk_bytes: seed_bytes,
            },
            reward_wallet,
            is_archive,
        });
    }

    let rec = RecoveryTuple {
        version: 1,
        network,
        prev_chain_hash,
        halt_block,
        halt_block_hash,
        recovery_seeds,
    };
    validate_recovery_tuple_basic(&rec)?;
    Ok(rec)
}

/// Load a `SPEC-01 §3.3` canonical CBOR `recovery_bundle.cbor` (`Vec<RecoveryTuple>`) (`#09`).
pub(crate) fn load_recovery_bundle(path: &Path) -> Result<Vec<RecoveryTuple>, String> {
    let raw = read_file_bounded(path, MAX_RECOVERY_BUNDLE_CBOR_BYTES, "recovery_bundle.cbor")?;
    let cv = decode_strict_cbor(&raw)
        .map_err(|e| format!("invalid recovery_bundle.cbor {}: {e:?}", path.display()))?;
    let arr = cv
        .as_array()
        .map_err(|_| "recovery_bundle.cbor root must be a CBOR array".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    let mut prev_hb: Option<u64> = None;
    let mut prev_rec_hash: Option<Hash32> = None;
    for (idx, item) in arr.iter().enumerate() {
        let rec = RecoveryTuple::from_cbor(item)
            .map_err(|e| format!("invalid RecoveryTuple[{idx}] in recovery_bundle.cbor: {e:?}"))?;
        validate_recovery_tuple_basic(&rec)?;
        if let Some(last_hb) = prev_hb
            && rec.halt_block <= last_hb
        {
            return Err(format!(
                "recovery_bundle.cbor halt_block {} is not strictly ascending after {last_hb}",
                rec.halt_block
            ));
        }
        if let Some(exp_prev) = prev_rec_hash
            && rec.prev_chain_hash != exp_prev
        {
            return Err(format!(
                "recovery_bundle.cbor[{idx}] prev_chain_hash does not link to previous recovery_hash"
            ));
        }
        prev_hb = Some(rec.halt_block);
        prev_rec_hash = Some(rec.recovery_hash());
        out.push(rec);
    }
    Ok(out)
}

fn validate_recovery_tuple_basic(rec: &RecoveryTuple) -> Result<(), String> {
    if rec.version != 1 {
        return Err(format!("invalid recovery version {}", rec.version));
    }
    let min_seeds = 4usize;
    if rec.recovery_seeds.len() < min_seeds {
        return Err(format!(
            "recovery_seeds count {} below minimum {min_seeds} for {:?}",
            rec.recovery_seeds.len(),
            rec.network
        ));
    }
    let mut prev_nid: Option<NodeId> = None;
    let mut seen_seed_pks = BTreeSet::new();
    for s in &rec.recovery_seeds {
        s.auth_pubkey
            .validate_shape()
            .map_err(|_| "recovery seed has invalid auth_pubkey shape".to_string())?;
        let nid = s.node_id();
        if let Some(prev) = prev_nid
            && prev >= nid
        {
            return Err("recovery_seeds must be strictly ascending with unique node_id".into());
        }
        prev_nid = Some(nid);
        if !seen_seed_pks.insert(s.seed_pubkey.clone()) {
            return Err("duplicate seed_pubkey in recovery_seeds".into());
        }
    }
    Ok(())
}
