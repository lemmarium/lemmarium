//! Shared operator/coordinator I/O helpers backing both `lemmarium-node` and `lemmarium-genesis`.

pub mod genesis_tool;
pub mod keys;

use std::collections::BTreeMap;

use clap::ValueEnum;
use lemmarium_protocol::types::Network;
use serde::{Deserialize, Serialize};

use crate::rpc::strict_json::parse_hash32_str;

pub const DEFAULT_P2P_PORT: u16 = 31415;

/// Official Cloudflare R2 mirror for Stripped Mathlib v4.36.0 (`SPEC-04 §3.2`).
pub const DEFAULT_MATHLIB_MIRROR_URL: &str = "https://r2.lemmarium.org/mathlib/v4.36.0/";

/// Official Cloudflare R2 base URL for public zero-private-key network genesis bundles.
pub const DEFAULT_NETWORKS_BASE_URL: &str = "https://r2.lemmarium.org/networks";

/// Official pinned `SPEC-04` `mathlib_manifest_sha256` for `mathlib-v4.36.0` on `r2.lemmarium.org`.
pub const OFFICIAL_MATHLIB_V4_36_0_MANIFEST_SHA256: &str =
    "d6eb8e7211d2fe816e2fda3b84ad374cdcf4b90827a6a6829cf46e39619d5c8e";

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyAlgArg {
    Mldsa44,
    Ed25519,
}

/// Public-only operator descriptor emitted by `lemmarium-node keygen` / `lemmarium-node init`
/// and consumed by `lemmarium-genesis ceremony`. Contains ZERO private keys or seeds!
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicOperatorIdentity {
    pub version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub alg: String,
    pub alg_id: u8,
    pub node_id: String,
    pub auth_pubkey: (u8, String),
    pub seed_pubkey: (u8, String),
    pub endpoint_id: String,
    pub reward_wallet: String,
    pub is_archive: bool,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
}

pub fn network_str(net: Network) -> &'static str {
    match net {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Devnet => "devnet",
    }
}

/// Parse a `SHA256SUMS.txt` file (`<64-hex>  <filename>`) into `filename -> lowercase_hex`.
pub fn parse_sha256sums(content: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hex_str = parts
            .next()
            .ok_or_else(|| format!("SHA256SUMS line {} missing hash", idx + 1))?;
        let raw_name = parts
            .next()
            .ok_or_else(|| format!("SHA256SUMS line {} missing filename", idx + 1))?;
        let parsed = parse_hash32_str(hex_str, "SHA256SUMS entry")?;
        let clean_name = raw_name
            .trim_start_matches('*')
            .trim_start_matches("./")
            .to_string();
        map.insert(clean_name, hex::encode(parsed));
    }
    Ok(map)
}
