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
use lemmarium_crypto::{AuthKeypair, BlsSecretKey, Hash32, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44};
use lemmarium_node::admin::{
    verify_restricted_file_permissions, write_restricted_file, zeroize_bytes,
};
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_protocol::types::Network;
use serde::{Deserialize, Serialize};

use super::KeyAlgArg;

pub(crate) use self::bootstrap::{
    BootstrapConfig, load_bootstrap_config, load_bootstrap_config_syntax_only,
    validate_bootstrap_addr_str,
};
pub(crate) use self::genesis::{load_genesis_file, load_genesis_goals_file};
pub(crate) use self::recovery::{load_recovery_bundle, load_recovery_toml};
pub(crate) use self::toml_mini::{TomlValue, parse_toml_document};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct NodeKeyFile {
    version: u8,
    alg: String,
    alg_id: u8,
    auth_seed_hex: String,
    bls_seed_hex: String,
    iroh_seed_hex: String,
    node_id: String,
    endpoint_id: String,
}

impl Drop for NodeKeyFile {
    fn drop(&mut self) {
        let mut a = std::mem::take(&mut self.auth_seed_hex).into_bytes();
        let mut b = std::mem::take(&mut self.bls_seed_hex).into_bytes();
        let mut c = std::mem::take(&mut self.iroh_seed_hex).into_bytes();
        zeroize_bytes(&mut a);
        zeroize_bytes(&mut b);
        zeroize_bytes(&mut c);
    }
}

pub(crate) fn load_or_create_node_keys(
    data_dir: &Path,
    alg: KeyAlgArg,
) -> Result<(AuthKeypair, BlsSecretKey, SecretKey), String> {
    let key_path = data_dir.join("keys").join("node.key.json");
    if fs::symlink_metadata(&key_path).is_ok() {
        verify_restricted_file_permissions(&key_path)?;
        let mut raw_bytes = fs::read(&key_path)
            .map_err(|e| format!("failed to read {}: {e}", key_path.display()))?;
        let kf_res: Result<NodeKeyFile, String> = serde_json::from_slice(&raw_bytes)
            .map_err(|e| format!("invalid {}: {e}", key_path.display()));
        zeroize_bytes(&mut raw_bytes);
        let kf = kf_res?;

        if kf.version != 1 {
            return Err(format!(
                "unsupported {} version {} (expected 1)",
                key_path.display(),
                kf.version
            ));
        }
        let expected_alg = match kf.alg_id {
            SIG_ALG_ML_DSA_44 => "mldsa44",
            SIG_ALG_ED25519 => "ed25519",
            other => {
                return Err(format!(
                    "corrupted {}: unsupported alg_id {other}",
                    key_path.display()
                ));
            }
        };
        if kf.alg != expected_alg {
            return Err(format!(
                "corrupted {}: alg '{}' does not match alg_id {}",
                key_path.display(),
                kf.alg,
                kf.alg_id
            ));
        }

        let mut auth_seed = parse_hash32_str(kf.auth_seed_hex.trim(), "auth_seed_hex")?;
        let mut bls_seed = match parse_hash32_str(kf.bls_seed_hex.trim(), "bls_seed_hex") {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut auth_seed);
                return Err(e);
            }
        };
        let mut iroh_seed = match parse_hash32_str(kf.iroh_seed_hex.trim(), "iroh_seed_hex") {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut auth_seed);
                zeroize_bytes(&mut bls_seed);
                return Err(e);
            }
        };

        let auth_res = AuthKeypair::from_seed(kf.alg_id, &auth_seed).map_err(|e| e.to_string());
        let bls_res = BlsSecretKey::keygen_ietf(&bls_seed, b"lemmarium-node-bls")
            .map_err(|e| e.to_string());
        let iroh_sk = SecretKey::from_bytes(&iroh_seed);

        zeroize_bytes(&mut auth_seed);
        zeroize_bytes(&mut bls_seed);
        zeroize_bytes(&mut iroh_seed);

        let auth = auth_res?;
        let bls = bls_res?;

        let derived_nid = hex::encode(auth.public_key().derive_node_id());
        if derived_nid != kf.node_id {
            return Err(format!(
                "corrupted {}: node_id mismatch",
                key_path.display()
            ));
        }
        let derived_endpoint_id = iroh_sk.public().to_string();
        if derived_endpoint_id != kf.endpoint_id {
            return Err(format!(
                "corrupted {}: endpoint_id mismatch",
                key_path.display()
            ));
        }
        return Ok((auth, bls, iroh_sk));
    }

    let (alg_id, alg_name) = match alg {
        KeyAlgArg::Mldsa44 => (SIG_ALG_ML_DSA_44, "mldsa44"),
        KeyAlgArg::Ed25519 => (SIG_ALG_ED25519, "ed25519"),
    };
    let mut auth_seed = [0u8; 32];
    let mut bls_seed = [0u8; 32];
    let mut iroh_seed = [0u8; 32];
    if let Err(e) = getrandom::fill(&mut auth_seed)
        .and_then(|()| getrandom::fill(&mut bls_seed))
        .and_then(|()| getrandom::fill(&mut iroh_seed))
    {
        zeroize_bytes(&mut auth_seed);
        zeroize_bytes(&mut bls_seed);
        zeroize_bytes(&mut iroh_seed);
        return Err(format!("OS CSPRNG failed: {e}"));
    }

    let auth_res = AuthKeypair::from_seed(alg_id, &auth_seed).map_err(|e| e.to_string());
    let bls_res =
        BlsSecretKey::keygen_ietf(&bls_seed, b"lemmarium-node-bls").map_err(|e| e.to_string());
    let iroh_sk = SecretKey::from_bytes(&iroh_seed);

    let kf_res = match (auth_res, bls_res) {
        (Ok(auth), Ok(bls)) => {
            let kf = NodeKeyFile {
                version: 1,
                alg: alg_name.to_string(),
                alg_id,
                auth_seed_hex: hex::encode(auth_seed),
                bls_seed_hex: hex::encode(bls_seed),
                iroh_seed_hex: hex::encode(iroh_seed),
                node_id: hex::encode(auth.public_key().derive_node_id()),
                endpoint_id: iroh_sk.public().to_string(),
            };
            Ok((auth, bls, kf))
        }
        (Err(e), _) | (_, Err(e)) => Err(e),
    };
    zeroize_bytes(&mut auth_seed);
    zeroize_bytes(&mut bls_seed);
    zeroize_bytes(&mut iroh_seed);

    let (auth, bls, kf) = kf_res?;
    let mut json = serde_json::to_vec_pretty(&kf).map_err(|e| e.to_string())?;
    let write_res = write_restricted_file(&key_path, &json);
    zeroize_bytes(&mut json);
    write_res?;
    Ok((auth, bls, iroh_sk))
}

pub(crate) fn read_file_bounded(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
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

pub(crate) fn parse_prefixed_hash32(raw: &str, field: &str) -> Result<Hash32, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    parse_hash32_str(stripped, field)
}

pub(crate) fn parse_hex_bytes(raw: &str, field: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    hex::decode(stripped).map_err(|e| format!("invalid hex in {field}: {e}"))
}

pub(crate) fn parse_network_str(s: &str, field: &str) -> Result<Network, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" => Ok(Network::Mainnet),
        "testnet" => Ok(Network::Testnet),
        "devnet" => Ok(Network::Devnet),
        other => Err(format!(
            "invalid {field} '{other}' (expected mainnet|testnet|devnet or 1|2|3)"
        )),
    }
}

pub(crate) fn parse_network_u64(v: u64, field: &str) -> Result<Network, String> {
    match v {
        1 => Ok(Network::Mainnet),
        2 => Ok(Network::Testnet),
        3 => Ok(Network::Devnet),
        other => Err(format!("invalid {field} {other} (expected 1|2|3)")),
    }
}
