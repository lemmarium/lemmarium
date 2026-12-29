//! Local offline wallet keystore & `TxHeader` signer (`SPEC-01 §1.0`, `SPEC-05 §3.2`).

use std::fs;
use std::path::Path;

use lemmarium_crypto::{
    AuthKeypair, AuthSig, Hash32, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, WalletId,
};
use lemmarium_node::admin::write_restricted_file;
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_protocol::types::{Network, TxHeader, TxPayloadHead};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WalletKeystore {
    pub version: u8,
    pub alg: String,
    pub alg_id: u8,
    pub seed_hex: String,
    pub wallet_id: String,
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
        let seed = match seed_opt {
            Some(s) => s,
            None => {
                let mut buf = [0u8; 32];
                getrandom::fill(&mut buf).map_err(|e| format!("OS CSPRNG failed: {e}"))?;
                buf
            }
        };
        let kp = AuthKeypair::from_seed(alg_id, &seed).map_err(|e| e.to_string())?;
        let wallet_id = hex::encode(kp.wallet_id());
        let ks = Self {
            version: 1,
            alg: norm_alg.to_string(),
            alg_id,
            seed_hex: hex::encode(seed),
            wallet_id,
        };
        Ok((ks, kp))
    }

    pub fn save_restricted(&self, path: &Path) -> Result<(), String> {
        let txt = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        write_restricted_file(path, txt.as_bytes())
    }

    pub fn load(path: &Path) -> Result<(Self, AuthKeypair), String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read wallet '{}': {e}", path.display()))?;
        let ks: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid wallet JSON '{}': {e}", path.display()))?;
        let seed = parse_hash32_str(&ks.seed_hex, "seed_hex")?;
        let kp = AuthKeypair::from_seed(ks.alg_id, &seed).map_err(|e| e.to_string())?;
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
