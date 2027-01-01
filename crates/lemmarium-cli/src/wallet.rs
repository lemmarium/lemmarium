//! Local offline wallet keystore & `TxHeader` signer (`SPEC-01 §1.0`, `SPEC-05 §3.2`, `R2C-10`).

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use lemmarium_crypto::{
    AuthKeypair, AuthSig, Hash32, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, WalletId,
};
use lemmarium_common::fs_utils::{
    verify_restricted_file_permissions, write_restricted_file, zeroize_bytes,
};
use lemmarium_common::strict_json::parse_hash32_str;
use lemmarium_protocol::types::{Network, TxHeader, TxPayloadHead};
use serde::{Deserialize, Serialize};

/// Safe zeroization of a heap-allocated secret `String` (zero `unsafe`, `R2C-10`).
pub(crate) fn zeroize_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    zeroize_bytes(&mut bytes);
}

/// Default operator/user wallet keystore location:
/// `$LEMMARIUM_WALLET` -> `~/.lemmarium/config.json` (`defaults.wallet`) -> `$HOME/.lemmarium/wallet.json`.
pub(crate) fn default_wallet_path() -> PathBuf {
    if let Ok(env_p) = std::env::var("LEMMARIUM_WALLET")
        && !env_p.trim().is_empty()
    {
        return PathBuf::from(env_p.trim());
    }
    if let Ok(defaults) = crate::config::resolve_cli_defaults()
        && let Some(w) = defaults.wallet
    {
        return w;
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    match home {
        Some(h) => h.join(".lemmarium").join("wallet.json"),
        None => PathBuf::from("wallet.json"),
    }
}

/// Resolve an explicit `--key` / `--out` path or fall back to `default_wallet_path()`.
pub(crate) fn resolve_wallet_path(opt: Option<PathBuf>) -> PathBuf {
    opt.unwrap_or_else(default_wallet_path)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WalletKeystore {
    pub version: u8,
    pub alg: String,
    pub alg_id: u8,
    pub seed_hex: String,
    pub wallet_id: String,
}

impl fmt::Debug for WalletKeystore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletKeystore")
            .field("version", &self.version)
            .field("alg", &self.alg)
            .field("alg_id", &self.alg_id)
            .field("seed_hex", &"<redacted>")
            .field("wallet_id", &self.wallet_id)
            .finish()
    }
}

impl Drop for WalletKeystore {
    fn drop(&mut self) {
        zeroize_string(&mut self.seed_hex);
    }
}

impl WalletKeystore {
    pub fn generate(alg: &str, seed_opt: Option<[u8; 32]>) -> Result<(Self, AuthKeypair), String> {
        let (alg_id, norm_alg) = match alg.to_ascii_lowercase().as_str() {
            "ed25519" | "1" => (SIG_ALG_ED25519, "ed25519"),
            "mldsa44" | "ml-dsa-44" | "2" => (SIG_ALG_ML_DSA_44, "mldsa44"),
            other => {
                return Err(format!(
                    "unsupported alg '{other}' (expected 'ed25519' or 'mldsa44')"
                ));
            }
        };
        let mut seed = match seed_opt {
            Some(s) => s,
            None => {
                let mut buf = [0u8; 32];
                if let Err(e) = getrandom::fill(&mut buf) {
                    zeroize_bytes(&mut buf);
                    return Err(format!("OS CSPRNG failed: {e}"));
                }
                buf
            }
        };
        let kp_res = AuthKeypair::from_seed(alg_id, &seed).map_err(|e| e.to_string());
        let seed_hex = hex::encode(seed);
        zeroize_bytes(&mut seed);
        let kp = match kp_res {
            Ok(kp) => kp,
            Err(e) => {
                let mut sh = seed_hex;
                zeroize_string(&mut sh);
                return Err(e);
            }
        };
        let wallet_id = hex::encode(kp.wallet_id());
        let ks = Self {
            version: 1,
            alg: norm_alg.to_string(),
            alg_id,
            seed_hex,
            wallet_id,
        };
        Ok((ks, kp))
    }

    pub fn save_restricted(&self, path: &Path) -> Result<(), String> {
        let mut txt = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let res = write_restricted_file(path, &txt);
        zeroize_bytes(&mut txt);
        res
    }

    pub fn load(path: &Path) -> Result<(Self, AuthKeypair), String> {
        if matches!(
            fs::symlink_metadata(path),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            return Err(format!(
                "wallet file not found at '{}': run `lemmarium-cli wallet new` to create one, or pass `-k <PATH>` (for `balance`/`account`, you can also pass a 64-hex address directly)",
                path.display()
            ));
        }
        verify_restricted_file_permissions(path)?;
        let mut raw = fs::read(path)
            .map_err(|e| format!("failed to read wallet '{}': {e}", path.display()))?;
        let ks_res: Result<Self, String> = serde_json::from_slice(&raw)
            .map_err(|e| format!("invalid wallet JSON '{}': {e}", path.display()));
        zeroize_bytes(&mut raw);
        let ks = ks_res?;

        if ks.version != 1 {
            return Err(format!(
                "unsupported wallet '{}' version {} (expected 1)",
                path.display(),
                ks.version
            ));
        }
        let expected_alg = match ks.alg_id {
            SIG_ALG_ED25519 => "ed25519",
            SIG_ALG_ML_DSA_44 => "mldsa44",
            other => {
                return Err(format!(
                    "corrupted wallet '{}': unsupported alg_id {other}",
                    path.display()
                ));
            }
        };
        if ks.alg != expected_alg {
            return Err(format!(
                "corrupted wallet '{}': alg '{}' does not match alg_id {} (expected '{expected_alg}')",
                path.display(),
                ks.alg,
                ks.alg_id
            ));
        }

        let mut seed = parse_hash32_str(&ks.seed_hex, "seed_hex")?;
        let kp_res = AuthKeypair::from_seed(ks.alg_id, &seed).map_err(|e| e.to_string());
        zeroize_bytes(&mut seed);
        let kp = kp_res?;

        let derived = hex::encode(kp.wallet_id());
        if derived != ks.wallet_id {
            return Err("wallet_id mismatch with derived public key".into());
        }
        Ok((ks, kp))
    }
}

/// Build and offline-sign a `TxHeader` (`SPEC-01 §1.0`), automatically omitting `sender_pubkey_opt`
/// once cached on-chain (`pubkey_cached == true`, saving `1,317 B` on ML-DSA-44!).
pub fn build_signed_tx_header(
    kp: &AuthKeypair,
    network: Network,
    chain_context_hash: Hash32,
    seq_num: u64,
    block_ref: u64,
    pubkey_cached: bool,
    payload_head: TxPayloadHead,
) -> Result<TxHeader, String> {
    let sender: WalletId = kp.wallet_id();
    let placeholder_sig = AuthSig {
        alg_id: kp.alg_id(),
        sig_bytes: Vec::new(),
    };
    let mut hdr = TxHeader {
        version: 1,
        network,
        chain_context_hash,
        sender,
        sender_pubkey_opt: if pubkey_cached {
            None
        } else {
            Some(kp.public_key())
        },
        seq_num,
        block_ref,
        payload_head,
        sig: placeholder_sig,
    };
    let cid = hdr.tx_cid();
    hdr.sig = kp.sign_deterministic(&cid).map_err(|e| e.to_string())?;
    Ok(hdr)
}

/// Allocate the lowest unused sequence slot in `[base_seq + 1 ..= base_seq + 64]` skipping `pending_seqs`.
pub fn allocate_next_seq(base_seq: u64, bitmap: u64, pending_seqs: &[u64]) -> Result<u64, String> {
    for offset in 0..64u64 {
        let bit = 1u64 << offset;
        let seq = base_seq.saturating_add(1).saturating_add(offset);
        if (bitmap & bit) == 0 && !pending_seqs.contains(&seq) {
            return Ok(seq);
        }
    }
    Err(format!(
        "all 64 sequence slots in [{}..={}] are occupied or pending",
        base_seq + 1,
        base_seq + 64
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_wallet_dir(tag: &str) -> std::path::PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_cli_wallet_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn wallet_keystore_debug_redacts_seed_and_zeroize_clears_string() {
        let seed = [0xABu8; 32];
        let (ks, _kp) = WalletKeystore::generate("mldsa44", Some(seed)).unwrap();
        let dbg = format!("{ks:?}");
        assert!(
            dbg.contains("<redacted>"),
            "Debug output must redact seed_hex: {dbg}"
        );
        assert!(
            !dbg.contains(&ks.seed_hex),
            "Debug output MUST NEVER leak seed_hex: {dbg}"
        );

        let mut secret = "deadbeef".repeat(8);
        zeroize_string(&mut secret);
        assert!(secret.is_empty());
    }

    #[test]
    fn wallet_keystore_load_validates_version_alg_consistency_and_permissions() {
        let dir = temp_wallet_dir("validate");
        let path = dir.join("wallet.json");
        let seed = [0x42u8; 32];
        let (ks, kp) = WalletKeystore::generate("mldsa44", Some(seed)).unwrap();
        ks.save_restricted(&path).unwrap();

        // Valid round-trip load succeeds
        let (loaded_ks, loaded_kp) = WalletKeystore::load(&path).unwrap();
        assert_eq!(loaded_ks.wallet_id, ks.wallet_id);
        assert_eq!(loaded_kp.wallet_id(), kp.wallet_id());

        // Unsupported version != 1 rejected
        let mut bad_ver = ks.clone();
        bad_ver.version = 2;
        bad_ver.save_restricted(&path).unwrap();
        let err = WalletKeystore::load(&path)
            .err()
            .expect("version != 1 must fail");
        assert!(
            err.contains("version"),
            "expected version mismatch error, got: {err}"
        );

        // Inconsistent alg vs alg_id rejected
        let mut bad_alg = ks.clone();
        bad_alg.alg = "ed25519".into(); // alg_id is still SIG_ALG_ML_DSA_44 (2)
        bad_alg.save_restricted(&path).unwrap();
        let err = WalletKeystore::load(&path)
            .err()
            .expect("inconsistent alg/alg_id must fail");
        assert!(
            err.contains("does not match alg_id"),
            "expected alg/alg_id mismatch error, got: {err}"
        );

        // Unknown alg_id rejected
        let mut unknown_alg = ks.clone();
        unknown_alg.alg_id = 99;
        unknown_alg.save_restricted(&path).unwrap();
        let err = WalletKeystore::load(&path)
            .err()
            .expect("unsupported alg_id must fail");
        assert!(
            err.contains("unsupported alg_id"),
            "expected unsupported alg_id error, got: {err}"
        );

        // Restore valid file and test Unix permissions + symlink rejection
        ks.save_restricted(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            let err = WalletKeystore::load(&path)
                .err()
                .expect("permissive mode must fail");
            assert!(
                err.contains("SECURITY VIOLATION") && err.contains("permissive"),
                "expected permissive mode rejection, got: {err}"
            );
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

            let link_path = dir.join("wallet_link.json");
            symlink(&path, &link_path).unwrap();
            let err = WalletKeystore::load(&link_path)
                .err()
                .expect("symlink must be rejected");
            assert!(
                err.contains("SECURITY VIOLATION") && err.contains("symlink"),
                "expected symlink rejection, got: {err}"
            );
        }

        // Missing wallet file returns an actionable hint instead of a raw OS error
        let missing_path = dir.join("does_not_exist.json");
        let missing_err = WalletKeystore::load(&missing_path)
            .err()
            .expect("missing wallet must fail");
        assert!(
            missing_err.contains("wallet file not found")
                && missing_err.contains("lemmarium-cli wallet new"),
            "expected friendly missing-wallet hint, got: {missing_err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
