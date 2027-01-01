//! Persistent node key loading/generation, `genesis.json` / `genesis.cbor` loading (`#10`, `#27`, `#40`),
//! `genesis-goals.cbor.zst` decoding, `bootstrap.toml` loading (`#10`), and
//! `recovery.toml` / `recovery_bundle.cbor` social-recovery loading (`#09`).

mod bootstrap;
mod genesis;
mod recovery;
#[cfg(test)]
mod tests;
mod toml_mini;

use std::fs;
use std::io::Read;
use std::path::Path;

use iroh::SecretKey;
use lemmarium_common::node_keys::{
    derive_node_keys_from_master_seed, load_node_key_file_restricted,
    write_node_key_file_restricted,
};
use lemmarium_crypto::{AuthKeypair, BlsSecretKey, Hash32, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44};
use crate::admin::zeroize_bytes;
use crate::rpc::strict_json::parse_hash32_str;
use lemmarium_protocol::types::Network;

use super::KeyAlgArg;

pub use self::bootstrap::{
    BootstrapConfig, load_bootstrap_config, load_bootstrap_config_syntax_only,
    validate_bootstrap_addr_str,
};
pub use self::genesis::{load_genesis_file, load_genesis_goals_file};
pub use self::recovery::{load_recovery_bundle, load_recovery_toml};
pub use self::toml_mini::{TomlValue, parse_toml_document};

pub fn load_or_create_node_keys(
    data_dir: &Path,
    alg: KeyAlgArg,
) -> Result<(AuthKeypair, BlsSecretKey, SecretKey), String> {
    let key_path = data_dir.join("keys").join("node.key.json");
    if fs::symlink_metadata(&key_path).is_ok() {
        let loaded = load_node_key_file_restricted(&key_path)?;
        let iroh_sk = SecretKey::from_bytes(loaded.iroh_seed.as_bytes());
        let derived_endpoint_id = iroh_sk.public().to_string();
        if derived_endpoint_id != loaded.endpoint_id {
            return Err(format!(
                "corrupted {}: endpoint_id mismatch",
                key_path.display()
            ));
        }
        return Ok((loaded.auth, loaded.bls, iroh_sk));
    }

    let alg_id = match alg {
        KeyAlgArg::Mldsa44 => SIG_ALG_ML_DSA_44,
        KeyAlgArg::Ed25519 => SIG_ALG_ED25519,
    };
    let mut master_seed = [0u8; 32];
    if let Err(e) = getrandom::fill(&mut master_seed) {
        zeroize_bytes(&mut master_seed);
        return Err(format!("OS CSPRNG failed: {e}"));
    }

    let derived_res = derive_node_keys_from_master_seed(&master_seed, alg_id);
    let (auth, bls, mut iroh_seed) = match derived_res {
        Ok(triple) => triple,
        Err(e) => {
            zeroize_bytes(&mut master_seed);
            return Err(e);
        }
    };
    let iroh_sk = SecretKey::from_bytes(&iroh_seed);
    zeroize_bytes(&mut iroh_seed);

    let node_id_hex = hex::encode(auth.public_key().derive_node_id());
    let endpoint_id = iroh_sk.public().to_string();
    let write_res =
        write_node_key_file_restricted(&key_path, alg_id, &master_seed, &node_id_hex, &endpoint_id);
    zeroize_bytes(&mut master_seed);
    write_res?;
    Ok((auth, bls, iroh_sk))
}

pub fn read_file_bounded(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    let file =
        fs::File::open(path).map_err(|e| format!("failed to read {label} {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {label} {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

pub fn parse_prefixed_hash32(raw: &str, field: &str) -> Result<Hash32, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    parse_hash32_str(stripped, field)
}

pub fn parse_hex_bytes(raw: &str, field: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    hex::decode(stripped).map_err(|e| format!("invalid hex in {field}: {e}"))
}

pub fn parse_network_str(s: &str, field: &str) -> Result<Network, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" => Ok(Network::Mainnet),
        "testnet" => Ok(Network::Testnet),
        "devnet" => Ok(Network::Devnet),
        other => Err(format!(
            "invalid {field} '{other}' (expected mainnet|testnet|devnet or 1|2|3)"
        )),
    }
}

pub fn parse_network_u64(v: u64, field: &str) -> Result<Network, String> {
    match v {
        1 => Ok(Network::Mainnet),
        2 => Ok(Network::Testnet),
        3 => Ok(Network::Devnet),
        other => Err(format!("invalid {field} {other} (expected 1|2|3)")),
    }
}
