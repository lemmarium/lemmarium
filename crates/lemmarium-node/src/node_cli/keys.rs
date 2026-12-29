//! Persistent node key loading/generation, genesis goals decoding, and bootstrap peer loading.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;

use iroh::address_lookup::memory::MemoryLookup;
use iroh::{EndpointAddr, EndpointId, SecretKey, TransportAddr};
use lemmarium_crypto::{
    AuthKeypair, BlsSecretKey, NodeId, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44,
};
use lemmarium_node::admin::{
    verify_restricted_file_permissions, write_restricted_file, zeroize_bytes,
};
use lemmarium_node::archive::decode_wire_zstd;
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor};
use lemmarium_protocol::params::GenesisGoalEntry;
use serde::{Deserialize, Serialize};

use super::KeyAlgArg;

const MAX_GENESIS_GOALS_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;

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

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct BootstrapPeerEntry {
    node_id: String,
    endpoint_id: String,
    addr: SocketAddr,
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

pub(crate) fn load_genesis_goals_file(path: &Path) -> Result<Vec<GenesisGoalEntry>, String> {
    let compressed =
        fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let raw = decode_wire_zstd(&compressed, MAX_GENESIS_GOALS_DECOMPRESSED_BYTES)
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

pub(crate) fn load_bootstrap_peers(
    path: &Path,
) -> Result<(Vec<(NodeId, EndpointId)>, MemoryLookup), String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read bootstrap {}: {e}", path.display()))?;
    let entries: Vec<BootstrapPeerEntry> = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid bootstrap JSON {}: {e}", path.display()))?;
    let lookup = MemoryLookup::new();
    let mut peers = Vec::with_capacity(entries.len());
    for entry in entries {
        let nid = parse_hash32_str(entry.node_id.trim(), "bootstrap.node_id")?;
        let ep_id: EndpointId = entry
            .endpoint_id
            .parse()
            .map_err(|e| format!("invalid bootstrap endpoint_id '{}': {e}", entry.endpoint_id))?;
        lookup.add_endpoint_info(EndpointAddr::from_parts(
            ep_id,
            [TransportAddr::Ip(entry.addr)],
        ));
        peers.push((nid, ep_id));
    }
    Ok((peers, lookup))
}
