//! Coordinator Genesis & Ceremony Generator (`lemmarium-genesis`, `SPEC-01 §5.1 / §5.3`).
//!
//! Decoupled from the regular `lemmarium-node` runtime daemon:
//! - `lemmarium-genesis devnet`: generates a 100% Mainnet-aligned Devnet bundle (`block_duration_sec = 60`,
//!   `blocks_per_epoch = 60`, `export_profile = 0 [PROP_ONLY]`, `seal_grace_blocks = 10`, default 1 seed
//!   with progressive `1/1 -> 2/2 -> 2/3 -> 3/4 -> 4/5` BFT scaling) into `<out>/public/` (ready for
//!   direct R2 upload with `SHA256SUMS.txt`) and separated `0600` `<out>/keys/seed-*.key.json`.
//! - `lemmarium-genesis ceremony`: formal zero-private-key Testnet/Mainnet multi-party ceremony from
//!   `network-spec.toml` + external `*.pub.json` descriptors, emitting `SHA256SUMS.txt`.
//! - `lemmarium-genesis verify`: pre-upload integrity & anti-key-leak verification of a public genesis dir.

mod artifacts;
mod ceremony;
mod devnet;
mod verify;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::Args;
use serde::{Deserialize, Serialize};

pub use self::ceremony::run_ceremony_cli;
pub use self::devnet::run_devnet_cli;
pub use self::verify::{GenesisVerifyReport, VerifyArgs, run_verify_cli, verify_genesis_bundle_dir};

/// CLI arguments for `lemmarium-genesis ceremony`.
#[derive(Args, Debug, Clone)]
pub struct CeremonyArgs {
    /// Path to the network ceremony TOML specification file
    #[arg(short = 's', long, default_value = "network-spec.toml")]
    pub spec: PathBuf,

    /// Output directory where `genesis.cbor`, `genesis.json`, `genesis-goals.cbor.zst`,
    /// `bootstrap.toml`, `network-manifest.json`, and `SHA256SUMS.txt` will be written
    #[arg(short = 'o', long, default_value = "./genesis")]
    pub out: PathBuf,

    /// Generate fresh CSPRNG `0600` `<keys-dir>/<name>/keys/node.key.json` for nodes without
    /// external `pubkey_file` / inline pubkeys (Devnet-only; strictly forbidden on Testnet/Mainnet
    /// and requires `--keys-dir <DIR>` outside `--out`)
    #[arg(short = 'g', long)]
    pub generate_keys: bool,

    /// External output directory for Devnet `--generate-keys` private `0600` keystores
    /// (required when `--generate-keys` is set; MUST be strictly outside `--out`)
    #[arg(long)]
    pub keys_dir: Option<PathBuf>,

    /// Allow overwriting existing genesis artifacts inside `--out`
    #[arg(short = 'f', long)]
    pub force: bool,
}

/// One-command Devnet genesis generator (`lemmarium-genesis devnet`).
///
/// Writes `<out>/network-spec.toml`, 100% public R2-ready `<out>/public/*` (with `SHA256SUMS.txt`
/// and ZERO private keys), and separated `0600` `<out>/keys/seed-*.key.json`.
#[derive(Args, Debug, Clone)]
pub struct DevnetArgs {
    /// Permanent public entrypoint (`HOST[:PORT]` or `IP[:PORT]`, default port `31415`) for `seed-0`
    #[arg(short = 'e', long, default_value = "127.0.0.1:31415")]
    pub entrypoint: String,

    /// Required 64-hex `WalletId` receiving genesis seed block/committee/archive rewards
    /// (generate offline first via `lemmarium-cli wallet new` -> `lemmarium-cli wallet info`)
    #[arg(long)]
    pub reward_wallet: String,

    /// Path to `foundation-manifest-*.json` (auto-reads `mathlib_manifest_sha256`; auto-detected if in CWD)
    #[arg(short = 'm', long)]
    pub manifest: Option<PathBuf>,

    /// Explicit 64-hex `mathlib_manifest_sha256` (alternative to `--manifest`)
    #[arg(long)]
    pub manifest_sha256: Option<String>,

    /// Initial Lean/Mathlib foundation ID
    #[arg(long, default_value = "mathlib-v4.36.0")]
    pub foundation: String,

    /// Total genesis seed validators (default `1` with progressive BFT scaling `1/1 -> 2/2 -> 2/3 -> 3/4 -> 4/5` as peers bond; pass `--nodes 4` for classic 4-seed start)
    #[arg(short = 'n', long, default_value_t = 1)]
    pub nodes: usize,

    /// Number of initial Archive DA seeds (`seed-0 .. seed-(archives-1)`, default `1`, clamped to `--nodes`)
    #[arg(long, default_value_t = 1)]
    pub archives: usize,

    /// Force `allow_single_node_bootstrap = true` even when `--nodes >= 4` (enabled automatically when `--nodes < 4`)
    #[arg(long)]
    pub single_node: bool,

    /// Target block cadence in seconds (`devnet_overrides.block_duration_sec`, default `60` = Mainnet cadence)
    #[arg(long, default_value_t = 60)]
    pub block_time: u64,

    /// Blocks per epoch (`devnet_overrides.blocks_per_epoch`, default `60` = 1 hour at 60s/block)
    #[arg(long, default_value_t = 60)]
    pub epoch_blocks: u64,

    /// Path to a `lemmarium-genesis-goals` `manifest.toml` (auto-discovered from `../lemmarium-genesis-goals/manifest.toml` or `./lemmarium-genesis-goals/manifest.toml` by default!)
    #[arg(long, conflicts_with_all = ["goals_dir", "no_goals"])]
    pub goals_manifest: Option<PathBuf>,

    /// Optional directory containing flat starter `*.lean` goal files (`def GoalStatement`, 10 QED each)
    #[arg(long, conflicts_with_all = ["goals_manifest", "no_goals"])]
    pub goals_dir: Option<PathBuf>,

    /// Emit 0 seed goals (skip auto-discovering `lemmarium-genesis-goals/manifest.toml`)
    #[arg(long, conflicts_with_all = ["goals_manifest", "goals_dir"])]
    pub no_goals: bool,

    /// Optional public RPC URL recorded in `bootstrap.toml` `default_rpc_urls` (defaults to `https://devnet-api.lemmarium.org`)
    #[arg(long)]
    pub rpc_url: Option<String>,

    /// Optional Mathlib foundation mirror recorded in `bootstrap.toml` `mathlib_mirrors` (defaults to `https://r2.lemmarium.org/mathlib/v4.36.0/`)
    #[arg(long)]
    pub mathlib_mirror: Option<String>,

    /// Disable public iroh relays (default enabled strictly for STUN/NAT hole-punching signaling; relay data is always forbidden)
    #[arg(long)]
    pub no_public_relays: bool,

    /// Output directory (`<out>/public/` R2-ready bundle + `<out>/keys/` private `0600` keystores)
    #[arg(short = 'o', long, default_value = "./devnet-out")]
    pub out: PathBuf,

    /// Allow overwriting existing files inside `--out`
    #[arg(short = 'f', long)]
    pub force: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResolvedNodeSummary {
    pub name: String,
    pub is_seed: bool,
    pub is_archive: bool,
    pub node_id: String,
    pub endpoint_id: String,
    pub reward_wallet: String,
    pub direct_addrs: Vec<String>,
    pub generated_local_key: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResolvedGoalSummary {
    pub goal_id: String,
    pub title: String,
    pub foundation: String,
    pub escrow_lemma: u64,
    pub statement_sha256: String,
}

/// Summary returned by `run_ceremony_cli` / `run_devnet_cli` (and serialized into `network-manifest.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InitNetworkManifest {
    pub version: u8,
    pub network: String,
    pub initial_foundation: String,
    pub genesis_hash: String,
    pub genesis_goals_merkle_root: String,
    pub mathlib_manifest_sha256: String,
    pub seed_count: usize,
    pub archive_seed_count: usize,
    pub goal_count: usize,
    pub artifacts: BTreeMap<String, String>,
    pub nodes: Vec<ResolvedNodeSummary>,
    pub goals: Vec<ResolvedGoalSummary>,
}
