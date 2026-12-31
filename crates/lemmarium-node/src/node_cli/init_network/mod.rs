//! Formal Operator Key Ceremony (`lemmarium-node keygen`) and Multi-Party Network Genesis
//! & Bootstrap Bundle Generator (`lemmarium-node init-network`, `SPEC-01 §5.1 / §5.3`).
//!
//! Supports BOTH:
//! 1. **External Multi-Party Ceremony**: Each operator runs `lemmarium-node keygen` on their own
//!    server (producing a `0600` local `keys/node.key.json` + a public-only JSON descriptor) and
//!    the coordinator combines public descriptors via `pubkey_file = "..."` without ever seeing
//!    any operator's private seed!
//! 2. **Self-Contained Devnet/Staging Ceremony (`--generate-keys`)**: Generates fresh OS CSPRNG
//!    `0600` `<out>/nodes/<name>/keys/node.key.json` directories alongside `genesis.cbor`,
//!    `genesis.json`, `genesis-goals.cbor.zst`, `bootstrap.toml`, and `network-manifest.json`.
//!    Strictly forbids `--generate-keys` on `mainnet`.

mod artifacts;
mod ceremony;
mod devnet;
mod keygen;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::Args;
use lemmarium_protocol::types::Network;
use serde::{Deserialize, Serialize};

use super::KeyAlgArg;

pub(crate) use self::ceremony::run_init_network_cli;
pub(crate) use self::devnet::run_init_devnet_cli;
pub(crate) use self::keygen::run_keygen_cli;

pub(crate) const DEFAULT_P2P_PORT: u16 = 31415;
/// Official Cloudflare R2 mirror for Stripped Mathlib v4.36.0 (`SPEC-04 §3.2`).
pub(crate) const DEFAULT_MATHLIB_MIRROR_URL: &str = "https://r2.lemmarium.org/mathlib/v4.36.0/";
/// Official pinned `SPEC-04` `mathlib_manifest_sha256` for `mathlib-v4.36.0` on `r2.lemmarium.org`.
pub(crate) const OFFICIAL_MATHLIB_V4_36_0_MANIFEST_SHA256: &str =
    "d6eb8e7211d2fe816e2fda3b84ad374cdcf4b90827a6a6829cf46e39619d5c8e";

/// CLI arguments for `lemmarium-node keygen`.
#[derive(Args, Debug, Clone)]
pub(crate) struct KeygenArgs {
    /// Structured node home directory where `0600` `<home>/keys/node.key.json` is stored or loaded
    /// (defaults to `$LEMMARIUM_HOME` or `./lemmarium-home`)
    #[arg(long)]
    pub(crate) home: Option<PathBuf>,

    /// Signature algorithm for newly generated keys (`mldsa44` default, or `ed25519`)
    #[arg(long, value_enum, default_value_t = KeyAlgArg::Mldsa44)]
    pub(crate) alg: KeyAlgArg,

    /// Optional human-readable operator label embedded in public ceremony JSON
    #[arg(long)]
    pub(crate) name: Option<String>,

    /// Optional 32-byte `WalletId` hex address for rewards (defaults to deterministic wallet derived from `node_id`)
    #[arg(long)]
    pub(crate) reward_wallet: Option<String>,

    /// Mark this node as an Archive DA node (`is_archive = true`) in the exported public descriptor
    #[arg(long)]
    pub(crate) archive: bool,

    /// Repeatable public UDP `IP:PORT` or DNS `hostname:PORT` addresses for `bootstrap.toml` `direct_addrs`
    /// (optional — only needed for permanent public bootstrap entrypoints; regular nodes can omit this!)
    #[arg(long = "direct-addr")]
    pub(crate) direct_addrs: Vec<String>,

    /// Optional output path to write the public-only JSON descriptor (NEVER writes secret seeds)
    #[arg(long)]
    pub(crate) out_pub: Option<PathBuf>,
}

/// CLI arguments for `lemmarium-node init-network`.
#[derive(Args, Debug, Clone)]
pub(crate) struct InitNetworkArgs {
    /// Path to the network ceremony TOML specification file
    #[arg(short = 's', long, default_value = "network-spec.toml")]
    pub(crate) spec: PathBuf,

    /// Output directory where `genesis.cbor`, `genesis.json`, `genesis-goals.cbor.zst`,
    /// `bootstrap.toml`, and `network-manifest.json` will be written
    #[arg(short = 'o', long, default_value = "./genesis")]
    pub(crate) out: PathBuf,

    /// Generate fresh CSPRNG `0600` `<out>/nodes/<name>/keys/node.key.json` for nodes without
    /// external `pubkey_file` / inline pubkeys (Devnet/Testnet staging ONLY; forbidden on Mainnet)
    #[arg(short = 'g', long)]
    pub(crate) generate_keys: bool,

    /// Allow overwriting existing genesis artifacts inside `--out`
    #[arg(short = 'f', long)]
    pub(crate) force: bool,
}

/// Human-friendly one-line CLI arguments for `lemmarium-node init-devnet`.
///
/// Eliminates hand-writing 40-line TOML specs: writes `<out>/network-spec.toml`, public-only
/// `<out>/genesis/*` (zero private keys!), and separated `0600` `<out>/keys/seed-*.key.json`.
#[derive(Args, Debug, Clone)]
pub(crate) struct InitDevnetArgs {
    /// Permanent public entrypoint (`HOST[:PORT]` or `IP[:PORT]`, default port `31415`) for `seed-0`
    #[arg(short = 'e', long, default_value = "127.0.0.1:31415")]
    pub(crate) entrypoint: String,

    /// Path to `foundation-manifest-*.json` (auto-reads `mathlib_manifest_sha256`; auto-detected if in CWD)
    #[arg(short = 'm', long)]
    pub(crate) manifest: Option<PathBuf>,

    /// Explicit 64-hex `mathlib_manifest_sha256` (alternative to `--manifest`)
    #[arg(long)]
    pub(crate) manifest_sha256: Option<String>,

    /// Initial Lean/Mathlib foundation ID
    #[arg(long, default_value = "mathlib-v4.36.0")]
    pub(crate) foundation: String,

    /// Total genesis seed validators (default `4` for real 3/4 BFT; requires `--single-node` if `< 4`)
    #[arg(short = 'n', long, default_value_t = 4)]
    pub(crate) nodes: usize,

    /// Number of initial Archive DA seeds (`seed-0 .. seed-(archives-1)`, default `2`)
    #[arg(long, default_value_t = 2)]
    pub(crate) archives: usize,

    /// Allow single-node bootstrap (`allow_single_node_bootstrap = true`; default `false` = real 4-node BFT)
    #[arg(long)]
    pub(crate) single_node: bool,

    /// Target block cadence in seconds (`devnet_overrides.block_duration_sec`, default `60`)
    #[arg(long, default_value_t = 60)]
    pub(crate) block_time: u64,

    /// Optional directory containing starter `*.lean` goal files (`def GoalStatement`)
    #[arg(long)]
    pub(crate) goals_dir: Option<PathBuf>,

    /// Optional public RPC URL recorded in `bootstrap.toml` `default_rpc_urls` (defaults to `https://devnet.lemmarium.org`)
    #[arg(long)]
    pub(crate) rpc_url: Option<String>,

    /// Optional Mathlib foundation mirror recorded in `bootstrap.toml` `mathlib_mirrors` (defaults to `https://r2.lemmarium.org/mathlib/v4.36.0/`)
    #[arg(long)]
    pub(crate) mathlib_mirror: Option<String>,

    /// Disable public iroh relays (default enabled strictly for STUN/NAT hole-punching signaling; relay data is always forbidden)
    #[arg(long)]
    pub(crate) no_public_relays: bool,

    /// Output directory (`<out>/genesis/` public bundle + `<out>/keys/` private `0600` keystores)
    #[arg(short = 'o', long, default_value = "./devnet-out")]
    pub(crate) out: PathBuf,

    /// Allow overwriting existing files inside `--out`
    #[arg(short = 'f', long)]
    pub(crate) force: bool,
}

/// Public-only operator descriptor emitted by `lemmarium-node keygen` and consumed by `init-network`.
/// Contains ZERO private keys or seeds!
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PublicOperatorIdentity {
    pub(crate) version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    pub(crate) alg: String,
    pub(crate) alg_id: u8,
    pub(crate) node_id: String,
    pub(crate) auth_pubkey: (u8, String),
    pub(crate) seed_pubkey: (u8, String),
    pub(crate) endpoint_id: String,
    pub(crate) reward_wallet: String,
    pub(crate) is_archive: bool,
    #[serde(default)]
    pub(crate) direct_addrs: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ResolvedNodeSummary {
    name: String,
    is_seed: bool,
    is_archive: bool,
    node_id: String,
    endpoint_id: String,
    reward_wallet: String,
    direct_addrs: Vec<String>,
    generated_local_key: bool,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ResolvedGoalSummary {
    goal_id: String,
    title: String,
    foundation: String,
    escrow_lemma: u64,
    statement_sha256: String,
}

/// Summary returned by `run_init_network_cli` (and serialized into `network-manifest.json`).
#[derive(Clone, Debug, Serialize)]
pub(crate) struct InitNetworkManifest {
    pub(crate) version: u8,
    pub(crate) network: String,
    pub(crate) initial_foundation: String,
    pub(crate) genesis_hash: String,
    pub(crate) genesis_goals_merkle_root: String,
    pub(crate) mathlib_manifest_sha256: String,
    pub(crate) seed_count: usize,
    pub(crate) archive_seed_count: usize,
    pub(crate) goal_count: usize,
    pub(crate) artifacts: BTreeMap<String, String>,
    pub(crate) nodes: Vec<ResolvedNodeSummary>,
    pub(crate) goals: Vec<ResolvedGoalSummary>,
}

pub(super) fn network_str(net: Network) -> &'static str {
    match net {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Devnet => "devnet",
    }
}
