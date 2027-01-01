//! Pre-upload public genesis bundle verifier (`lemmarium-genesis verify <DIR>`).

use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use lemmarium_crypto::sha256;
use serde::Serialize;

use crate::cli_support::keys::{
    load_bootstrap_config_syntax_only, load_genesis_file, load_genesis_goals_file,
};
use crate::cli_support::{network_str, parse_sha256sums};

use super::InitNetworkManifest;

/// CLI arguments for `lemmarium-genesis verify`.
#[derive(Args, Debug, Clone)]
pub struct VerifyArgs {
    /// Directory containing public genesis artifacts (`SHA256SUMS.txt`, `genesis.cbor`, `genesis.json`, `bootstrap.toml`, ...)
    pub dir: PathBuf,

    /// Emit verification report as machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct GenesisVerifyReport {
    pub ok: bool,
    pub dir: String,
    pub network: String,
    pub genesis_hash: String,
    pub initial_foundation: String,
    pub mathlib_manifest_sha256: String,
    pub seed_count: usize,
    pub archive_seed_count: usize,
    pub goal_count: usize,
    pub bootstrap_peer_count: usize,
    pub allow_single_node_bootstrap: bool,
    pub block_duration_sec: u64,
    pub blocks_per_epoch: u64,
    pub export_profile: u8,
    pub seal_grace_blocks: u64,
    pub earned_bond_floor_lemma: u64,
    pub verified_sha256_files: Vec<String>,
}

fn scan_for_private_key_leaks(dir: &Path) -> Result<(), String> {
    if dir.join("nodes").exists() {
        return Err(format!(
            "SECURITY VIOLATION: private key staging directory '{}' found inside public genesis directory",
            dir.join("nodes").display()
        ));
    }
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to scan directory '{}': {e}", dir.display()))?;
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.ends_with(".key.json") || name_str == "keys" {
            return Err(format!(
                "SECURITY VIOLATION: private key artifact '{}' found inside public genesis directory '{}'",
                name_str,
                dir.display()
            ));
        }
    }
    Ok(())
}

/// Strictly verify a public genesis bundle directory before uploading to Cloudflare R2 or distributing.
pub fn verify_genesis_bundle_dir(dir: &Path) -> Result<GenesisVerifyReport, String> {
    if !dir.is_dir() {
        return Err(format!("'{}' does not exist or is not a directory", dir.display()));
    }
    scan_for_private_key_leaks(dir)?;

    let sums_path = dir.join("SHA256SUMS.txt");
    if !sums_path.is_file() {
        return Err(format!(
            "missing required '{}' (run `lemmarium-genesis devnet` or `lemmarium-genesis ceremony` to generate it)",
            sums_path.display()
        ));
    }
    let sums_txt = fs::read_to_string(&sums_path)
        .map_err(|e| format!("failed to read '{}': {e}", sums_path.display()))?;
    let sums = parse_sha256sums(&sums_txt)?;
    if sums.is_empty() {
        return Err(format!("'{}' contains no checksum entries", sums_path.display()));
    }
    for required in ["genesis.cbor", "genesis.json", "bootstrap.toml"] {
        if !sums.contains_key(required) {
            return Err(format!(
                "'{}' is missing required entry '{required}'",
                sums_path.display()
            ));
        }
    }

    let mut verified_files = Vec::with_capacity(sums.len());
    for (fname, expected_hex) in &sums {
        if fname.contains('/') || fname.contains('\\') || fname.contains("..") {
            return Err(format!(
                "SECURITY VIOLATION: illegal path '{fname}' in SHA256SUMS.txt"
            ));
        }
        let fpath = dir.join(fname);
        let bytes = fs::read(&fpath)
            .map_err(|e| format!("SHA256SUMS entry '{}' missing or unreadable: {e}", fpath.display()))?;
        let actual_hex = hex::encode(sha256(&bytes));
        if actual_hex != *expected_hex {
            return Err(format!(
                "SECURITY VIOLATION: SHA-256 mismatch for '{fname}' (expected {expected_hex}, got {actual_hex})"
            ));
        }
        verified_files.push(fname.clone());
    }

    let gen_cbor = load_genesis_file(&dir.join("genesis.cbor"))?;
    let gen_json = load_genesis_file(&dir.join("genesis.json"))?;
    if gen_cbor != gen_json {
        return Err("PARITY VIOLATION: genesis.cbor and genesis.json decode to different GenesisConfig values".into());
    }
    gen_cbor
        .validate()
        .map_err(|e| format!("GenesisConfig validation failed: {e:?}"))?;
    let params = gen_cbor
        .derive_protocol_params()
        .map_err(|e| format!("ProtocolParams derivation failed: {e:?}"))?;

    let goals_path = dir.join("genesis-goals.cbor.zst");
    let goals = if goals_path.is_file() {
        load_genesis_goals_file(&goals_path)?
    } else {
        Vec::new()
    };
    gen_cbor
        .validate_with_goals(&goals)
        .map_err(|e| format!("genesis-goals.cbor.zst validation failed: {e:?}"))?;

    let boot_cfg = load_bootstrap_config_syntax_only(&dir.join("bootstrap.toml"))?;
    let genesis_hash_hex = hex::encode(gen_cbor.genesis_hash());

    let manifest_path = dir.join("network-manifest.json");
    if manifest_path.is_file() {
        let raw = fs::read(&manifest_path)
            .map_err(|e| format!("read network-manifest.json: {e}"))?;
        let manifest: InitNetworkManifest = serde_json::from_slice(&raw)
            .map_err(|e| format!("invalid network-manifest.json: {e}"))?;
        if manifest.genesis_hash != genesis_hash_hex {
            return Err(format!(
                "network-manifest.json genesis_hash ({}) mismatches genesis.cbor ({genesis_hash_hex})",
                manifest.genesis_hash
            ));
        }
        for (fname, m_sha) in &manifest.artifacts {
            if let Some(s_sha) = sums.get(fname)
                && s_sha != m_sha
            {
                return Err(format!(
                    "network-manifest.json digest for '{fname}' ({m_sha}) mismatches SHA256SUMS.txt ({s_sha})"
                ));
            }
        }
    }

    let archive_seed_count = gen_cbor.genesis_seeds.iter().filter(|s| s.is_archive).count();
    Ok(GenesisVerifyReport {
        ok: true,
        dir: dir.display().to_string(),
        network: network_str(gen_cbor.network).to_string(),
        genesis_hash: genesis_hash_hex,
        initial_foundation: gen_cbor.initial_foundation,
        mathlib_manifest_sha256: hex::encode(gen_cbor.mathlib_manifest_sha256),
        seed_count: gen_cbor.genesis_seeds.len(),
        archive_seed_count,
        goal_count: goals.len(),
        bootstrap_peer_count: boot_cfg.peers.len(),
        allow_single_node_bootstrap: params.allow_single_node_bootstrap,
        block_duration_sec: params.block_duration_sec,
        blocks_per_epoch: params.blocks_per_epoch,
        export_profile: params.export_profile,
        seal_grace_blocks: params.seal_grace_blocks,
        earned_bond_floor_lemma: params.earned_bond_floor_lemma,
        verified_sha256_files: verified_files,
    })
}

pub fn run_verify_cli(args: &VerifyArgs) -> Result<GenesisVerifyReport, String> {
    let report = verify_genesis_bundle_dir(&args.dir)?;
    if args.json {
        let txt = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("serialize verify report: {e}"))?;
        println!("{txt}");
    } else {
        println!(
            "Lemmarium Genesis Bundle VERIFIED (OK)\n  Directory:                   {}\n  Network:                     {}\n  Genesis Hash:                {}\n  Foundation:                  {} (manifest={})\n  Seeds / Archive / Goals:     {} / {} / {}\n  Bootstrap Entrypoints:       {}\n  Derived ProtocolParams:      block={}s | epoch={} blocks | export_profile={} | seal_grace={} | bond_floor={} lemma | single_node_bootstrap={}\n  Verified SHA256SUMS.txt:     {} file(s) ({})",
            report.dir,
            report.network,
            report.genesis_hash,
            report.initial_foundation,
            &report.mathlib_manifest_sha256[..16],
            report.seed_count,
            report.archive_seed_count,
            report.goal_count,
            report.bootstrap_peer_count,
            report.block_duration_sec,
            report.blocks_per_epoch,
            report.export_profile,
            report.seal_grace_blocks,
            report.earned_bond_floor_lemma,
            report.allow_single_node_bootstrap,
            report.verified_sha256_files.len(),
            report.verified_sha256_files.join(", "),
        );
    }
    Ok(report)
}
