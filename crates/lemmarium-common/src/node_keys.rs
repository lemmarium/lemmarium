//! Single-seed deterministic node keystore (`node.key.json`) shared by `lemmarium-node` and `lemmarium-cli`.
//!
//! Stores a single 32-byte master `seed_hex` (`0600`, non-symlink) and derives the three
//! algorithm-isolated node sub-keys via domain-separated SHA-256 KDF:
//! - `auth` (`ML-DSA-44` or `Ed25519` consensus identity -> `node_id`):
//!   `SHA256("lemmarium/node-key/v1/auth" || alg_id || master_seed)`
//! - `bls`  (`BLS12-381` RFC 9380 unique RANDAO seed key):
//!   `SHA256("lemmarium/node-key/v1/bls"  || master_seed)` -> `BlsSecretKey::keygen_ietf(..., b"lemmarium-node-bls")`
//! - `iroh` (`Ed25519` QUIC transport identity -> `endpoint_id`):
//!   `SHA256("lemmarium/node-key/v1/iroh" || master_seed)`

use std::fmt;
use std::fs;
use std::path::Path;

use lemmarium_crypto::{
    AuthKeypair, BlsSecretKey, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, sha256,
};
use serde_json::{Value, json};

use crate::fs_utils::{
    verify_restricted_file_permissions, write_restricted_file, zeroize_bytes,
};
use crate::strict_json::{deny_unknown_keys, parse_hash32_str, parse_strict_json};

pub const NODE_KEY_FILE_VERSION: u8 = 1;

const DOMAIN_NODE_AUTH: &[u8] = b"lemmarium/node-key/v1/auth";
const DOMAIN_NODE_BLS: &[u8] = b"lemmarium/node-key/v1/bls";
const DOMAIN_NODE_IROH: &[u8] = b"lemmarium/node-key/v1/iroh";
const BLS_KEYGEN_INFO: &[u8] = b"lemmarium-node-bls";

const ALLOWED_NODE_KEY_FIELDS: &[&str] = &["version", "alg", "seed_hex", "node_id", "endpoint_id"];

/// Domain-separated 32-byte sub-seeds derived from a single 32-byte master node seed.
/// All buffers are zeroized on drop.
pub struct DerivedNodeSeeds {
    pub auth_seed: [u8; 32],
    pub bls_seed: [u8; 32],
    pub iroh_seed: [u8; 32],
}

impl fmt::Debug for DerivedNodeSeeds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedNodeSeeds")
            .field("auth_seed", &"<redacted>")
            .field("bls_seed", &"<redacted>")
            .field("iroh_seed", &"<redacted>")
            .finish()
    }
}

impl Drop for DerivedNodeSeeds {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.auth_seed);
        zeroize_bytes(&mut self.bls_seed);
        zeroize_bytes(&mut self.iroh_seed);
    }
}

/// 32-byte secret seed wrapper that redacts debug output and zeroizes on drop.
pub struct ZeroizingSeed32([u8; 32]);

impl ZeroizingSeed32 {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for ZeroizingSeed32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for ZeroizingSeed32 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Verified node keystore loaded from `node.key.json`.
/// `iroh_seed` is automatically zeroized when dropped.
pub struct LoadedNodeKeyFile {
    pub alg_id: u8,
    pub auth: AuthKeypair,
    pub bls: BlsSecretKey,
    pub iroh_seed: ZeroizingSeed32,
    pub endpoint_id: String,
}

impl fmt::Debug for LoadedNodeKeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedNodeKeyFile")
            .field("alg_id", &self.alg_id)
            .field("node_id", &hex::encode(self.auth.public_key().derive_node_id()))
            .field("endpoint_id", &self.endpoint_id)
            .field("iroh_seed", &self.iroh_seed)
            .finish()
    }
}

pub fn parse_node_key_alg(alg: &str) -> Result<u8, String> {
    match alg {
        "mldsa44" => Ok(SIG_ALG_ML_DSA_44),
        "ed25519" => Ok(SIG_ALG_ED25519),
        other => Err(format!(
            "unsupported node key alg '{other}' (expected 'mldsa44' or 'ed25519')"
        )),
    }
}

pub fn node_key_alg_name(alg_id: u8) -> Result<&'static str, String> {
    match alg_id {
        SIG_ALG_ML_DSA_44 => Ok("mldsa44"),
        SIG_ALG_ED25519 => Ok("ed25519"),
        other => Err(format!("unsupported node key alg_id {other}")),
    }
}

/// Deterministically derive domain-separated `(auth_seed, bls_seed, iroh_seed)` from a single
/// 32-byte master seed and `alg_id`.
pub fn derive_node_subseeds(master_seed: &[u8; 32], alg_id: u8) -> DerivedNodeSeeds {
    let mut auth_in = Vec::with_capacity(DOMAIN_NODE_AUTH.len() + 1 + 32);
    auth_in.extend_from_slice(DOMAIN_NODE_AUTH);
    auth_in.push(alg_id);
    auth_in.extend_from_slice(master_seed);
    let auth_seed = sha256(&auth_in);
    zeroize_bytes(&mut auth_in);

    let mut bls_in = Vec::with_capacity(DOMAIN_NODE_BLS.len() + 32);
    bls_in.extend_from_slice(DOMAIN_NODE_BLS);
    bls_in.extend_from_slice(master_seed);
    let bls_seed = sha256(&bls_in);
    zeroize_bytes(&mut bls_in);

    let mut iroh_in = Vec::with_capacity(DOMAIN_NODE_IROH.len() + 32);
    iroh_in.extend_from_slice(DOMAIN_NODE_IROH);
    iroh_in.extend_from_slice(master_seed);
    let iroh_seed = sha256(&iroh_in);
    zeroize_bytes(&mut iroh_in);

    DerivedNodeSeeds {
        auth_seed,
        bls_seed,
        iroh_seed,
    }
}

/// Derive `(AuthKeypair, BlsSecretKey, iroh_seed)` from a single 32-byte master seed.
/// Intermediate auth and BLS seed buffers are zeroized before returning.
pub fn derive_node_keys_from_master_seed(
    master_seed: &[u8; 32],
    alg_id: u8,
) -> Result<(AuthKeypair, BlsSecretKey, [u8; 32]), String> {
    let _ = node_key_alg_name(alg_id)?;
    let seeds = derive_node_subseeds(master_seed, alg_id);
    let auth = AuthKeypair::from_seed(alg_id, &seeds.auth_seed).map_err(|e| e.to_string())?;
    let bls =
        BlsSecretKey::keygen_ietf(&seeds.bls_seed, BLS_KEYGEN_INFO).map_err(|e| e.to_string())?;
    let iroh_seed = seeds.iroh_seed;
    // `seeds` drops here and zeroizes all three sub-seed buffers.
    Ok((auth, bls, iroh_seed))
}

fn zeroize_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    zeroize_bytes(&mut bytes);
}

/// Load and validate a restricted single-seed `node.key.json` (`0600`, non-symlink).
///
/// Enforces strict JSON (no duplicate keys, no unknown/legacy fields), verifies `version == 1`,
/// derives `(AuthKeypair, BlsSecretKey, iroh_seed)`, verifies `node_id` matches the derived
/// consensus identity, and zeroizes all raw/seed buffers before returning.
pub fn load_node_key_file_restricted(path: &Path) -> Result<LoadedNodeKeyFile, String> {
    verify_restricted_file_permissions(path)?;
    let mut raw = fs::read(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let parsed_res = parse_strict_json(&raw)
        .map_err(|e| format!("invalid {}: {}", path.display(), e.message));
    zeroize_bytes(&mut raw);

    let mut val = parsed_res?;
    let map = val
        .as_object_mut()
        .ok_or_else(|| format!("invalid {}: root must be a JSON object", path.display()))?;

    // Extract & zeroize `seed_hex` early so even error paths leave no secret string behind.
    let mut seed_hex_str = match map.remove("seed_hex") {
        Some(Value::String(s)) => s,
        Some(_) => {
            return Err(format!(
                "invalid {}: field 'seed_hex' must be a string",
                path.display()
            ));
        }
        None => {
            return Err(format!(
                "invalid {}: missing required field 'seed_hex' (single-seed keystore format)",
                path.display()
            ));
        }
    };

    let validate_meta = (|| -> Result<(u8, String, String), String> {
        deny_unknown_keys(map, ALLOWED_NODE_KEY_FIELDS)
            .map_err(|e| format!("invalid {}: {}", path.display(), e.message))?;

        let version = map
            .get("version")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("invalid {}: missing integer 'version'", path.display()))?;
        if version != u64::from(NODE_KEY_FILE_VERSION) {
            return Err(format!(
                "unsupported {} version {} (expected {})",
                path.display(),
                version,
                NODE_KEY_FILE_VERSION
            ));
        }

        let alg_str = map
            .get("alg")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("invalid {}: missing string 'alg'", path.display()))?;
        let alg_id = parse_node_key_alg(alg_str)
            .map_err(|e| format!("corrupted {}: {e}", path.display()))?;

        let node_id = map
            .get("node_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("invalid {}: missing string 'node_id'", path.display()))?
            .to_string();

        let endpoint_id = map
            .get("endpoint_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("invalid {}: missing string 'endpoint_id'", path.display()))?
            .to_string();

        Ok((alg_id, node_id, endpoint_id))
    })();

    let (alg_id, expected_node_id, endpoint_id) = match validate_meta {
        Ok(m) => m,
        Err(e) => {
            zeroize_string(&mut seed_hex_str);
            return Err(e);
        }
    };

    let master_seed_res = parse_hash32_str(seed_hex_str.trim(), "seed_hex");
    zeroize_string(&mut seed_hex_str);
    let mut master_seed = master_seed_res
        .map_err(|e| format!("corrupted {}: {e}", path.display()))?;

    let derived_res = derive_node_keys_from_master_seed(&master_seed, alg_id);
    zeroize_bytes(&mut master_seed);
    let (auth, bls, mut iroh_seed) = derived_res?;

    let derived_nid = hex::encode(auth.public_key().derive_node_id());
    if derived_nid != expected_node_id {
        zeroize_bytes(&mut iroh_seed);
        return Err(format!("corrupted {}: node_id mismatch", path.display()));
    }

    Ok(LoadedNodeKeyFile {
        alg_id,
        auth,
        bls,
        iroh_seed: ZeroizingSeed32(iroh_seed),
        endpoint_id,
    })
}

/// Write a canonical single-seed `node.key.json` atomically with restricted `0600` permissions,
/// zeroizing the serialized JSON buffer immediately after writing.
pub fn write_node_key_file_restricted(
    path: &Path,
    alg_id: u8,
    master_seed: &[u8; 32],
    node_id_hex: &str,
    endpoint_id: &str,
) -> Result<(), String> {
    let alg_name = node_key_alg_name(alg_id)?;
    let mut seed_hex = hex::encode(master_seed);
    let doc = json!({
        "version": NODE_KEY_FILE_VERSION,
        "alg": alg_name,
        "seed_hex": seed_hex,
        "node_id": node_id_hex,
        "endpoint_id": endpoint_id,
    });
    zeroize_string(&mut seed_hex);
    let mut json_bytes = serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?;
    json_bytes.push(b'\n');
    let write_res = write_restricted_file(path, &json_bytes);
    zeroize_bytes(&mut json_bytes);
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_key_path(tag: &str) -> std::path::PathBuf {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_common_node_keys_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("node.key.json")
    }

    #[test]
    fn subseed_derivation_is_domain_and_alg_separated() {
        let master = [0x42u8; 32];
        let mldsa = derive_node_subseeds(&master, SIG_ALG_ML_DSA_44);
        let ed = derive_node_subseeds(&master, SIG_ALG_ED25519);

        assert_ne!(mldsa.auth_seed, master);
        assert_ne!(mldsa.bls_seed, master);
        assert_ne!(mldsa.iroh_seed, master);
        assert_ne!(mldsa.auth_seed, mldsa.bls_seed);
        assert_ne!(mldsa.auth_seed, mldsa.iroh_seed);
        assert_ne!(mldsa.bls_seed, mldsa.iroh_seed);

        // Changing signature algorithm changes auth_seed without altering BLS/iroh seeds
        assert_ne!(mldsa.auth_seed, ed.auth_seed);
        assert_eq!(mldsa.bls_seed, ed.bls_seed);
        assert_eq!(mldsa.iroh_seed, ed.iroh_seed);
    }

    #[test]
    fn single_seed_keystore_roundtrips_and_rejects_tampering_or_legacy_fields() {
        for alg_id in [SIG_ALG_ML_DSA_44, SIG_ALG_ED25519] {
            let path = temp_key_path(&format!("rt_{alg_id}"));
            let master = [0x7Au8; 32];
            let (auth, bls, iroh_seed) =
                derive_node_keys_from_master_seed(&master, alg_id).unwrap();
            let nid = hex::encode(auth.public_key().derive_node_id());
            let fake_ep = hex::encode([0xEEu8; 32]);

            write_node_key_file_restricted(&path, alg_id, &master, &nid, &fake_ep).unwrap();

            let raw_text = fs::read_to_string(&path).unwrap();
            assert!(raw_text.contains("\"seed_hex\""));
            assert!(!raw_text.contains("auth_seed_hex"));
            assert!(!raw_text.contains("bls_seed_hex"));
            assert!(!raw_text.contains("iroh_seed_hex"));
            assert!(!raw_text.contains("alg_id"));

            let loaded = load_node_key_file_restricted(&path).unwrap();
            assert_eq!(loaded.alg_id, alg_id);
            assert_eq!(loaded.auth.public_key(), auth.public_key());
            assert_eq!(loaded.bls.public_key(), bls.public_key());
            assert_eq!(loaded.iroh_seed.as_bytes(), &iroh_seed);
            assert_eq!(loaded.endpoint_id, fake_ep);

            // Tampered node_id must fail closed
            let bad = raw_text.replace(&nid, &hex::encode([0x00u8; 32]));
            write_restricted_file(&path, bad.as_bytes()).unwrap();
            let err = load_node_key_file_restricted(&path).unwrap_err();
            assert!(err.contains("node_id mismatch"), "{err}");

            // Legacy 3-seed format must fail closed
            let legacy = json!({
                "version": 1,
                "alg": "mldsa44",
                "alg_id": 2,
                "auth_seed_hex": hex::encode([1u8; 32]),
                "bls_seed_hex": hex::encode([2u8; 32]),
                "iroh_seed_hex": hex::encode([3u8; 32]),
                "node_id": nid,
                "endpoint_id": fake_ep,
            });
            write_restricted_file(&path, serde_json::to_vec_pretty(&legacy).unwrap().as_slice())
                .unwrap();
            let err = load_node_key_file_restricted(&path).unwrap_err();
            assert!(err.contains("missing required field 'seed_hex'"), "{err}");

            let _ = fs::remove_dir_all(path.parent().unwrap());
        }
    }
}
