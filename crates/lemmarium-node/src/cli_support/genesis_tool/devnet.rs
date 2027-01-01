//! One-command Mainnet-aligned Devnet initializer (`lemmarium-genesis devnet`).

use std::fs;
use std::path::PathBuf;

use lemmarium_crypto::Hash32;

use crate::admin::{write_restricted_file, zeroize_bytes};
use crate::cli_support::keys::{parse_prefixed_hash32, validate_bootstrap_addr_str};
use crate::cli_support::{
    DEFAULT_MATHLIB_MIRROR_URL, DEFAULT_P2P_PORT, OFFICIAL_MATHLIB_V4_36_0_MANIFEST_SHA256,
};
use crate::rpc::strict_json::parse_hash32_str;
use crate::wal::atomic_write_file;

use super::artifacts::read_mathlib_manifest_hash_from_file;
use super::ceremony::run_ceremony_cli;
use super::verify::verify_genesis_bundle_dir;
use super::{CeremonyArgs, DevnetArgs, InitNetworkManifest};

fn normalize_entrypoint_addr(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--entrypoint cannot be empty".into());
    }
    if let Ok(valid) = validate_bootstrap_addr_str(trimmed, "--entrypoint") {
        return Ok(valid);
    }
    let with_port = if let Ok(v6) = trimmed.parse::<std::net::Ipv6Addr>() {
        format!("[{v6}]:{DEFAULT_P2P_PORT}")
    } else if !trimmed.contains(':') {
        format!("{trimmed}:{DEFAULT_P2P_PORT}")
    } else {
        trimmed.to_string()
    };
    validate_bootstrap_addr_str(&with_port, "--entrypoint")
}

fn resolve_devnet_manifest_hash(args: &DevnetArgs) -> Result<Hash32, String> {
    if let Some(hex_str) = &args.manifest_sha256 {
        return parse_prefixed_hash32(hex_str, "--manifest-sha256");
    }
    if let Some(path) = &args.manifest {
        return read_mathlib_manifest_hash_from_file(path);
    }
    let default_name = format!("foundation-manifest-{}.json", args.foundation);
    for cand in [
        PathBuf::from(&default_name),
        PathBuf::from("foundation").join(&default_name),
        PathBuf::from("foundation-manifest.json"),
    ] {
        if cand.is_file() {
            return read_mathlib_manifest_hash_from_file(&cand);
        }
    }
    if args.foundation == "mathlib-v4.36.0" {
        return parse_hash32_str(
            OFFICIAL_MATHLIB_V4_36_0_MANIFEST_SHA256,
            "OFFICIAL_MATHLIB_V4_36_0_MANIFEST_SHA256",
        );
    }
    Err(format!(
        "missing Mathlib manifest hash: pass --manifest <foundation-manifest.json> or --manifest-sha256 <64-hex> (also checked ./{default_name})"
    ))
}

fn clean_abs_path_str(p: &std::path::Path) -> String {
    let abs = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let raw = abs.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped.replace('\\', "/")
}

fn auto_discover_goals_manifest() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from("lemmarium-genesis-goals").join("manifest.toml"),
        PathBuf::from("..").join("lemmarium-genesis-goals").join("manifest.toml"),
        PathBuf::from("manifest.toml"),
    ];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for ancestor in dir.ancestors().take(5) {
            candidates.push(ancestor.join("lemmarium-genesis-goals").join("manifest.toml"));
        }
    }
    candidates
        .into_iter()
        .find(|p| p.is_file() && p.parent().is_some_and(|d| d.join("goals").is_dir()))
}

fn toml_escape_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// One-command Devnet genesis generator (`lemmarium-genesis devnet`):
/// writes `<out>/network-spec.toml`, 100% public R2-ready `<out>/public/*` (with `SHA256SUMS.txt`
/// and ZERO private keys), and separated `0600` `<out>/keys/seed-*.key.json`.
pub fn run_devnet_cli(args: &DevnetArgs) -> Result<InitNetworkManifest, String> {
    if args.nodes == 0 || args.nodes > 64 {
        return Err(format!("--nodes must be 1..=64, got {}", args.nodes));
    }
    if args.block_time == 0 {
        return Err("--block-time must be >= 1 second".into());
    }
    if args.epoch_blocks == 0 {
        return Err("--epoch-blocks must be >= 1 block".into());
    }
    let reward_wallet = parse_hash32_str(args.reward_wallet.trim(), "--reward-wallet")?;
    if reward_wallet == [0u8; 32] {
        return Err(
            "--reward-wallet cannot be the all-zero burn address; generate a real wallet first via `lemmarium-cli wallet new`".into(),
        );
    }
    let reward_wallet_hex = hex::encode(reward_wallet);
    let entrypoint = normalize_entrypoint_addr(&args.entrypoint)?;
    let manifest_hash = resolve_devnet_manifest_hash(args)?;
    let manifest_hex = hex::encode(manifest_hash);
    let archive_count = args.archives.min(args.nodes);
    let allow_single_node = args.single_node || args.nodes < 4;

    let public_dir = args.out.join("public");
    let keys_dir = args.out.join("keys");
    if !args.force && (public_dir.join("genesis.json").exists() || keys_dir.exists()) {
        return Err(format!(
            "refusing to overwrite existing Devnet output in '{}' (pass -f / --force to overwrite)",
            args.out.display()
        ));
    }
    fs::create_dir_all(&args.out)
        .map_err(|e| format!("failed to create {}: {e}", args.out.display()))?;

    let mut spec = String::new();
    spec.push_str("# Auto-generated by `lemmarium-genesis devnet` (Mainnet-aligned protocol params)\n");
    spec.push_str("network = \"devnet\"\n");
    spec.push_str(&format!(
        "initial_foundation = \"{}\"\n",
        toml_escape_str(&args.foundation)
    ));
    spec.push_str(&format!("mathlib_manifest_sha256 = \"sha256:{manifest_hex}\"\n"));
    spec.push_str(&format!(
        "allow_public_iroh_relays = {}\n",
        !args.no_public_relays
    ));
    spec.push_str("iroh_relays = []\n");
    let rpc_url = args
        .rpc_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://devnet-api.lemmarium.org");
    spec.push_str(&format!(
        "default_rpc_urls = [\"{}\"]\n",
        toml_escape_str(rpc_url)
    ));
    let mathlib_mirror = args
        .mathlib_mirror
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_MATHLIB_MIRROR_URL);
    spec.push_str(&format!(
        "mathlib_mirrors = [\"{}\"]\n",
        toml_escape_str(mathlib_mirror)
    ));

    let resolved_manifest = if args.no_goals || args.goals_dir.is_some() {
        None
    } else if let Some(ref explicit) = args.goals_manifest {
        Some(explicit.clone())
    } else {
        auto_discover_goals_manifest()
    };

    if let Some(ref gm_path) = resolved_manifest {
        let gm_clean = clean_abs_path_str(gm_path);
        spec.push_str(&format!(
            "goals_manifest = \"{}\"\n",
            toml_escape_str(&gm_clean)
        ));
    }

    // Only emit explicit Devnet overrides (cadence / epoch / progressive bootstrap);
    // ALL other parameters (`export_profile = 0 [PROP_ONLY]`, `seal_grace_blocks = 10`,
    // `earned_bond_floor_lemma = 25 QED`, goal delays, commit window, lease expiry)
    // strictly inherit Mainnet V1!
    spec.push_str("\n[devnet_overrides]\n");
    if allow_single_node {
        spec.push_str("allow_single_node_bootstrap = true\n");
    }
    spec.push_str(&format!("block_duration_sec = {}\n", args.block_time));
    spec.push_str(&format!("blocks_per_epoch = {}\n\n", args.epoch_blocks));

    for i in 0..args.nodes {
        spec.push_str("[[nodes]]\n");
        spec.push_str(&format!("name = \"seed-{i}\"\n"));
        spec.push_str("is_seed = true\n");
        spec.push_str(&format!("is_archive = {}\n", i < archive_count));
        spec.push_str(&format!("reward_wallet = \"{reward_wallet_hex}\"\n"));
        if i == 0 {
            spec.push_str(&format!(
                "direct_addrs = [\"{}\"]\n",
                toml_escape_str(&entrypoint)
            ));
        }
        spec.push('\n');
    }

    if let Some(gdir) = &args.goals_dir {
        let mut lean_files: Vec<PathBuf> = fs::read_dir(gdir)
            .map_err(|e| format!("failed to read --goals-dir '{}': {e}", gdir.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("lean"))
            })
            .collect();
        lean_files.sort();
        for path in lean_files {
            let abs_str = clean_abs_path_str(&path);
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("goal")
                .replace('_', "-");
            let title = stem.replace('-', " ");
            spec.push_str("[[goals]]\n");
            spec.push_str(&format!("goal_id = \"devnet/{}\"\n", toml_escape_str(&stem)));
            spec.push_str(&format!("title = \"{}\"\n", toml_escape_str(&title)));
            spec.push_str("escrow_qed = 10\n");
            spec.push_str(&format!(
                "statement_file = \"{}\"\n\n",
                toml_escape_str(&abs_str)
            ));
        }
    }

    let spec_path = args.out.join("network-spec.toml");
    atomic_write_file(&spec_path, spec.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", spec_path.display()))?;

    let keys_staging_dir = args.out.join(".keys-staging");
    if keys_staging_dir.exists() {
        let _ = fs::remove_dir_all(&keys_staging_dir);
    }

    let manifest = run_ceremony_cli(&CeremonyArgs {
        spec: spec_path.clone(),
        out: public_dir.clone(),
        generate_keys: true,
        keys_dir: Some(keys_staging_dir.clone()),
        force: args.force,
    })?;

    // Separate private `0600` keystores from external staging into `<out>/keys/seed-*.key.json`
    // so `<out>/public/` NEVER touches a private key at any point and is safe for R2 upload!
    fs::create_dir_all(&keys_dir)
        .map_err(|e| format!("failed to create {}: {e}", keys_dir.display()))?;
    for i in 0..args.nodes {
        let src = keys_staging_dir
            .join(format!("seed-{i}"))
            .join("keys")
            .join("node.key.json");
        let dst = keys_dir.join(format!("seed-{i}.key.json"));
        let mut raw = fs::read(&src)
            .map_err(|e| format!("failed to read generated key {}: {e}", src.display()))?;
        let write_res = write_restricted_file(&dst, &raw);
        zeroize_bytes(&mut raw);
        write_res?;
    }
    if keys_staging_dir.exists() {
        fs::remove_dir_all(&keys_staging_dir).map_err(|e| {
            format!(
                "failed to clean temporary private key directory {}: {e}",
                keys_staging_dir.display()
            )
        })?;
    }

    // Final pre-upload integrity & anti-key-leak verification of `<out>/public/`
    let _ = verify_genesis_bundle_dir(&public_dir)?;

    let archive_desc = if archive_count == 0 {
        "none".to_string()
    } else if archive_count == 1 {
        "seed-0 Archive".to_string()
    } else {
        format!("seed-0..seed-{} Archive", archive_count - 1)
    };
    let total_escrow_qed: u128 = manifest
        .goals
        .iter()
        .map(|g| g.escrow_lemma as u128)
        .sum::<u128>()
        / lemmarium_protocol::LEMMA_PER_QED as u128;
    let goals_source = if let Some(ref gm) = resolved_manifest {
        format!("{} goals ({} QED) from {}", manifest.goal_count, total_escrow_qed, gm.display())
    } else if let Some(ref gd) = args.goals_dir {
        format!("{} goals ({} QED) from {}", manifest.goal_count, total_escrow_qed, gd.display())
    } else {
        "0 goals (pass --goals-manifest <manifest.toml> or place lemmarium-genesis-goals/ beside repo)".to_string()
    };
    eprintln!(
        "\n[lemmarium-genesis devnet] Ready! genesis_hash={}\n  Public R2 bundle (ZERO private keys + SHA256SUMS.txt): {}\n  Bootstrap entrypoint:                                  {}\n  Reward Wallet:                                         {}\n  Genesis Goals:                                         {}\n  Cadence / Epoch:                                       {}s block / {} blocks/epoch (allow_single_node_bootstrap={})\n  Private 0600 seed keys ({} seed(s), {}):               {}\n  Next:\n    1. Upload `{}` to R2 `networks/devnet/` (or distribute to operators)\n    2. Place `{}` at `/var/lib/lemmarium/keys/node.key.json` on seed-0\n    3. Run `sudo lemmarium-node init --network devnet --reward-wallet {} --archive` -> `sudo systemctl enable --now lemmarium-node`",
        manifest.genesis_hash,
        public_dir.display(),
        entrypoint,
        reward_wallet_hex,
        goals_source,
        args.block_time,
        args.epoch_blocks,
        allow_single_node,
        args.nodes,
        archive_desc,
        keys_dir.display(),
        public_dir.display(),
        keys_dir.join("seed-0.key.json").display(),
        reward_wallet_hex,
    );
    Ok(manifest)
}
