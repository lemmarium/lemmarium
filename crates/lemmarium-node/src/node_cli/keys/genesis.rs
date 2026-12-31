//! Genesis JSON/CBOR loading (`SPEC-01 §5.1`, `#10`, `#27`, `#40`) and `genesis-goals.cbor.zst` decoding.

use std::fs;
use std::io::Read;
use std::path::Path;

use lemmarium_crypto::{AuthPubKey, SeedPubKey};
use lemmarium_node::archive::{MAX_GENESIS_GOALS_ZSTD_BYTES, decode_genesis_goals_zstd};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor};
use lemmarium_protocol::params::{
    DevnetOverrides, GenesisConfig, GenesisGoalEntry, GenesisSeed, MAX_GENESIS_CBOR_BYTES,
};
use serde::Deserialize;
use serde_json::Value as JsonValue;

use super::{
    parse_hex_bytes, parse_network_str, parse_network_u64, parse_prefixed_hash32,
    read_file_bounded,
};

const MAX_GENESIS_JSON_BYTES: usize = 1024 * 1024;

/// Load a `GenesisConfig` from EITHER `SPEC-01 §5.1` `genesis.json` OR canonical CBOR `genesis.cbor`,
/// enforcing the unified `SPEC-01:706` validator (`<= 128 KiB` CBOR, strict production rejection of
/// ANY `devnet_overrides` key/slot, ascending unique `node_id`, unique `seed_pubkey`, etc.) (`#10`, `#27`, `#40`).
pub(crate) fn load_genesis_file(path: &Path) -> Result<GenesisConfig, String> {
    let is_json_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let raw = read_file_bounded(path, MAX_GENESIS_JSON_BYTES, "genesis")?;
    let first_non_ws = raw.iter().copied().find(|b| !b.is_ascii_whitespace());
    if is_json_ext || first_non_ws == Some(b'{') {
        let text = std::str::from_utf8(&raw)
            .map_err(|e| format!("genesis JSON {} is not valid UTF-8: {e}", path.display()))?;
        return parse_genesis_json(text);
    }
    if raw.len() > MAX_GENESIS_CBOR_BYTES {
        return Err(format!(
            "genesis CBOR {} exceeds maximum size of {} bytes",
            path.display(),
            MAX_GENESIS_CBOR_BYTES
        ));
    }
    GenesisConfig::decode_canonical_checked(&raw)
        .map_err(|e| format!("invalid canonical CBOR genesis {}: {e:?}", path.display()))
}

pub(super) fn parse_genesis_json(text: &str) -> Result<GenesisConfig, String> {
    let root: JsonValue =
        serde_json::from_str(text).map_err(|e| format!("invalid genesis JSON: {e}"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| "genesis JSON root must be an object".to_string())?;
    const ALLOWED_KEYS: &[&str] = &[
        "version",
        "network",
        "genesis_seed",
        "initial_foundation",
        "mathlib_manifest_sha256",
        "genesis_seeds",
        "genesis_goals_merkle_root",
        "devnet_overrides",
    ];
    for k in obj.keys() {
        if !ALLOWED_KEYS.contains(&k.as_str()) {
            return Err(format!("unknown key '{k}' in genesis JSON"));
        }
    }

    let version = obj
        .get("version")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| "genesis JSON missing integer 'version'".to_string())?;
    if version != 1 {
        return Err(format!("unsupported genesis version {version} (expected 1)"));
    }

    let network = match obj.get("network") {
        Some(JsonValue::Number(n)) => parse_network_u64(
            n.as_u64()
                .ok_or_else(|| "genesis.network must be integer 1|2|3".to_string())?,
            "genesis.network",
        )?,
        Some(JsonValue::String(s)) => parse_network_str(s, "genesis.network")?,
        _ => return Err("genesis JSON missing 'network'".into()),
    };

    // SPEC-01:706: Production decoder MUST reject ANY `"devnet_overrides"` key in JSON (even `null`)!
    if network.is_production() && obj.contains_key("devnet_overrides") {
        return Err(
            "SECURITY VIOLATION: devnet_overrides key is strictly forbidden in Mainnet/Testnet genesis.json"
                .into(),
        );
    }

    let genesis_seed = parse_prefixed_hash32(
        obj.get("genesis_seed")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "genesis JSON missing string 'genesis_seed'".to_string())?,
        "genesis_seed",
    )?;
    let initial_foundation = obj
        .get("initial_foundation")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "genesis JSON missing string 'initial_foundation'".to_string())?
        .to_string();
    let mathlib_manifest_sha256 = parse_prefixed_hash32(
        obj.get("mathlib_manifest_sha256")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "genesis JSON missing string 'mathlib_manifest_sha256'".to_string())?,
        "mathlib_manifest_sha256",
    )?;
    let genesis_goals_merkle_root = parse_prefixed_hash32(
        obj.get("genesis_goals_merkle_root")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "genesis JSON missing string 'genesis_goals_merkle_root'".to_string())?,
        "genesis_goals_merkle_root",
    )?;

    let seeds_arr = obj
        .get("genesis_seeds")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "genesis JSON missing array 'genesis_seeds'".to_string())?;
    let mut genesis_seeds = Vec::with_capacity(seeds_arr.len());
    for (idx, item) in seeds_arr.iter().enumerate() {
        genesis_seeds.push(parse_seed_json(item, &format!("genesis_seeds[{idx}]"))?);
    }

    let devnet_overrides = match obj.get("devnet_overrides") {
        None | Some(JsonValue::Null) => None,
        Some(v) => Some(parse_devnet_overrides_json(v)?),
    };

    let genesis = GenesisConfig {
        version: 1,
        network,
        genesis_seed,
        initial_foundation,
        mathlib_manifest_sha256,
        genesis_seeds,
        genesis_goals_merkle_root,
        devnet_overrides,
    };
    genesis
        .validate()
        .map_err(|e| format!("genesis JSON validation failed: {e:?}"))?;
    Ok(genesis)
}

fn parse_seed_json(val: &JsonValue, ctx: &str) -> Result<GenesisSeed, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| format!("{ctx} must be a JSON object"))?;
    const ALLOWED: &[&str] = &["auth_pubkey", "seed_pubkey", "reward_wallet", "is_archive"];
    for k in obj.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            return Err(format!("unknown key '{k}' in {ctx}"));
        }
    }
    let auth_arr = obj
        .get("auth_pubkey")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| format!("{ctx}.auth_pubkey must be [alg_id, hex_string]"))?;
    if auth_arr.len() != 2 {
        return Err(format!("{ctx}.auth_pubkey must have exactly 2 elements"));
    }
    let auth_alg = u8::try_from(
        auth_arr[0]
            .as_u64()
            .ok_or_else(|| format!("{ctx}.auth_pubkey[0] must be u8 alg_id"))?,
    )
    .map_err(|_| format!("{ctx}.auth_pubkey[0] out of u8 range"))?;
    let auth_bytes = parse_hex_bytes(
        auth_arr[1]
            .as_str()
            .ok_or_else(|| format!("{ctx}.auth_pubkey[1] must be hex string"))?,
        &format!("{ctx}.auth_pubkey[1]"),
    )?;

    let seed_arr = obj
        .get("seed_pubkey")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| format!("{ctx}.seed_pubkey must be [alg_id, hex_string]"))?;
    if seed_arr.len() != 2 {
        return Err(format!("{ctx}.seed_pubkey must have exactly 2 elements"));
    }
    let seed_alg = u8::try_from(
        seed_arr[0]
            .as_u64()
            .ok_or_else(|| format!("{ctx}.seed_pubkey[0] must be u8 alg_id"))?,
    )
    .map_err(|_| format!("{ctx}.seed_pubkey[0] out of u8 range"))?;
    let seed_bytes = parse_hex_bytes(
        seed_arr[1]
            .as_str()
            .ok_or_else(|| format!("{ctx}.seed_pubkey[1] must be hex string"))?,
        &format!("{ctx}.seed_pubkey[1]"),
    )?;

    let reward_wallet = parse_prefixed_hash32(
        obj.get("reward_wallet")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("{ctx}.reward_wallet must be hex string"))?,
        &format!("{ctx}.reward_wallet"),
    )?;
    let is_archive = obj
        .get("is_archive")
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| format!("{ctx}.is_archive must be boolean"))?;

    Ok(GenesisSeed {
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
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DevnetOverridesJson {
    #[serde(default)]
    allow_single_node_bootstrap: Option<bool>,
    #[serde(default)]
    block_duration_sec: Option<u64>,
    #[serde(default)]
    blocks_per_epoch: Option<u64>,
    #[serde(default)]
    lease_expiry_blocks: Option<u64>,
    #[serde(default)]
    medium_goal_delay_blocks: Option<u64>,
    #[serde(default)]
    flagship_delay_blocks: Option<u64>,
    #[serde(default)]
    goal_commit_window_blocks: Option<u64>,
    #[serde(default)]
    feature_lockin_threshold_bps: Option<u16>,
    #[serde(default)]
    feature_grace_epochs: Option<u64>,
    #[serde(default)]
    earned_bond_floor_lemma: Option<u64>,
    #[serde(default)]
    max_tx_cu: Option<u16>,
}

fn parse_devnet_overrides_json(val: &JsonValue) -> Result<DevnetOverrides, String> {
    let parsed: DevnetOverridesJson = serde_json::from_value(val.clone())
        .map_err(|e| format!("invalid genesis.devnet_overrides: {e}"))?;
    Ok(DevnetOverrides {
        allow_single_node_bootstrap: parsed.allow_single_node_bootstrap,
        block_duration_sec: parsed.block_duration_sec,
        blocks_per_epoch: parsed.blocks_per_epoch,
        lease_expiry_blocks: parsed.lease_expiry_blocks,
        medium_goal_delay_blocks: parsed.medium_goal_delay_blocks,
        flagship_delay_blocks: parsed.flagship_delay_blocks,
        goal_commit_window_blocks: parsed.goal_commit_window_blocks,
        feature_lockin_threshold_bps: parsed.feature_lockin_threshold_bps,
        feature_grace_epochs: parsed.feature_grace_epochs,
        earned_bond_floor_lemma: parsed.earned_bond_floor_lemma,
        max_tx_cu: parsed.max_tx_cu,
    })
}

pub(crate) fn load_genesis_goals_file(path: &Path) -> Result<Vec<GenesisGoalEntry>, String> {
    let file =
        fs::File::open(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let mut compressed = Vec::new();
    file.take((MAX_GENESIS_GOALS_ZSTD_BYTES as u64).saturating_add(1))
        .read_to_end(&mut compressed)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if compressed.len() > MAX_GENESIS_GOALS_ZSTD_BYTES {
        return Err(format!(
            "genesis goals file {} exceeds maximum compressed size of {} bytes",
            path.display(),
            MAX_GENESIS_GOALS_ZSTD_BYTES
        ));
    }
    let raw = decode_genesis_goals_zstd(&compressed)
        .map_err(|e| format!("failed to decompress {}: {e}", path.display()))?;
    let cv = decode_strict_cbor(&raw).map_err(|e| format!("invalid genesis goals CBOR: {e:?}"))?;
    let CborValue::Array(items) = cv else {
        return Err("genesis-goals CBOR root must be an array".into());
    };
    items
        .iter()
        .map(|item| GenesisGoalEntry::from_cbor(item).map_err(|e| format!("{e:?}")))
        .collect()
}
