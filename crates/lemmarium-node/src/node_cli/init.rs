//! Single deterministic `<home>` node initialization entrypoint (`lemmarium-node init`).
//!
//! Strictly separates the 3 operational layers:
//! 1. **Shared Read-Only Runtime (`install-node.sh`)**: installs binaries + `/opt/lemmarium/{lean-v4.36.0, harness, foundation}`
//!    (or `~/.local/share/lemmarium-runtime/` in user mode). Never touches `<home>` or generates keys.
//! 2. **Per-Node Instance Initialization (`lemmarium-node init`)**: creates the clean 3-directory `<home>`
//!    (`config/`, `keys/`, `data/`), fetches & verifies the target network's public genesis bundle
//!    (`SHA256SUMS.txt` + `genesis.cbor`/`genesis.json` + `genesis-goals.cbor.zst` + `bootstrap.toml`),
//!    writes `<home>/config/node.json` & `<home>/config/node.env`, ensures persistent `0600`
//!    `<home>/keys/node.key.json` (preserving any pre-generated key), and exports zero-private-key
//!    `<home>/config/node.pub.json`. NEVER starts the node automatically!
//! 3. **Pure Execution (`lemmarium-node --home <DIR>`)**: strictly reads `<home>/config/` + `<home>/keys/`
//!    and writes runtime state into `<home>/data/`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Args;
use lemmarium_crypto::sha256;
use lemmarium_node::cli_support::keys::{
    load_bootstrap_config_syntax_only, load_genesis_file, load_genesis_goals_file,
};
use lemmarium_node::cli_support::{
    DEFAULT_NETWORKS_BASE_URL, KeyAlgArg, PublicOperatorIdentity, parse_sha256sums,
};
use lemmarium_node::rpc::codec::network_to_str;
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_protocol::types::Network;

use super::config::{
    NodeConfigFile, NodeHomeLayout, is_effective_root, load_node_config_file,
    save_node_config_file, user_home_dir,
};
use super::keygen::ensure_node_identity_and_export;
use super::{NetworkArg, StorageModeArg, VerifierBackendArg};

#[derive(Args, Debug, Clone)]
pub(crate) struct InitArgs {
    /// Structured node home directory (`config/`, `keys/`, `data/`;
    /// defaults to `$LEMMARIUM_HOME`, `/var/lib/lemmarium` for root/`--system`, or `~/.lemmarium/node`)
    #[arg(long)]
    pub(crate) home: Option<PathBuf>,

    /// Target Lemmarium network (`devnet`, `testnet`, `mainnet`; default `devnet`)
    #[arg(short = 'n', long, value_enum, default_value_t = NetworkArg::Devnet)]
    pub(crate) network: NetworkArg,

    /// Configure this node in permanent Archive DA mode (`16 GiB` RAM recommended)
    #[arg(long)]
    pub(crate) archive: bool,

    /// Force system-wide home layout (`/var/lib/lemmarium`)
    #[arg(long, conflicts_with = "user")]
    pub(crate) system: bool,

    /// Force per-user home layout (`~/.lemmarium/node`)
    #[arg(long, conflicts_with = "system")]
    pub(crate) user: bool,

    /// Local directory containing public genesis artifacts (`genesis.cbor`/`genesis.json`, `genesis-goals.cbor.zst`, `bootstrap.toml`, optional `SHA256SUMS.txt`)
    #[arg(long)]
    pub(crate) genesis_dir: Option<PathBuf>,

    /// Override HTTPS base URL to fetch public genesis bundle when missing locally
    /// (defaults to `https://r2.lemmarium.org/networks/<network>/`)
    #[arg(long)]
    pub(crate) genesis_url: Option<String>,

    /// Pin and verify exact 64-hex `genesis_hash`
    #[arg(long)]
    pub(crate) genesis_hash: Option<String>,

    /// Force re-fetching public genesis files from `--genesis-url` (or re-copying from `--genesis-dir`)
    #[arg(long)]
    pub(crate) refresh_genesis: bool,

    /// Required 64-hex `WalletId` receiving block/committee/archive rewards
    /// (generate offline first via `lemmarium-cli wallet new` -> `lemmarium-cli wallet info`)
    #[arg(long)]
    pub(crate) reward_wallet: String,

    /// Signature algorithm for newly generated keys (`mldsa44` default, or `ed25519`; existing `keys/node.key.json` is preserved)
    #[arg(long, value_enum, default_value_t = KeyAlgArg::Mldsa44)]
    pub(crate) alg: KeyAlgArg,

    /// Optional repeatable public UDP `IP:PORT` or DNS `hostname:PORT` recorded in `<home>/config/node.pub.json`
    #[arg(long = "direct-addr")]
    pub(crate) direct_addrs: Vec<String>,

    /// Overwrite existing `<home>/config/node.json` with a fresh starter template (never overwrites `keys/node.key.json`)
    #[arg(short = 'f', long)]
    pub(crate) force: bool,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(crate) struct InitSummary {
    pub(crate) is_system: bool,
    pub(crate) layout: NodeHomeLayout,
    pub(crate) network: NetworkArg,
    pub(crate) archive: bool,
    pub(crate) genesis_hash: String,
    pub(crate) identity: PublicOperatorIdentity,
}

fn network_arg_str(n: NetworkArg) -> &'static str {
    network_to_str(n.into())
}

pub(crate) fn resolve_init_layout(args: &InitArgs) -> (bool, NodeHomeLayout) {
    let sys_base = PathBuf::from("/var/lib/lemmarium");
    let user_base = user_home_dir().join(".lemmarium").join("node");

    let is_system = if args.system {
        true
    } else if args.user {
        false
    } else {
        is_effective_root()
    };

    let chosen_home = if let Some(ref p) = args.home {
        p.clone()
    } else if let Ok(env_home) = std::env::var("LEMMARIUM_HOME")
        && !env_home.trim().is_empty()
    {
        PathBuf::from(env_home.trim())
    } else if is_system {
        sys_base
    } else {
        user_base
    };

    (is_system, NodeHomeLayout::from_home(chosen_home))
}

pub(crate) fn default_genesis_url(network: NetworkArg) -> String {
    format!("{DEFAULT_NETWORKS_BASE_URL}/{}/", network_arg_str(network))
}

fn is_loopback_http_authority(rest: &str) -> bool {
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_host, tail)) = after_open.split_once(']') else {
            return false;
        };
        let port_ok = tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        return v6_host.eq_ignore_ascii_case("::1") && port_ok;
    }
    let (host, port_ok) = match authority.split_once(':') {
        Some((h, p)) => (h, !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())),
        None => (authority, true),
    };
    port_ok && (host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1")
}

/// Validate `--genesis-url` transport security (`I11`):
/// - Production networks (`Mainnet | Testnet`) strictly require `https://`.
/// - `Devnet` requires `https://` by default and allows plaintext `http://` ONLY for loopback
///   local testing (`127.0.0.1`, `localhost`, `[::1]`).
pub(crate) fn validate_genesis_base_url(
    base_url: &str,
    network: Network,
) -> Result<String, String> {
    let base = base_url.trim().trim_end_matches('/');
    if let Some(rest) = base.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            return Err(format!("invalid --genesis-url '{base_url}' (missing host)"));
        }
        return Ok(base.to_string());
    }
    if let Some(rest) = base.strip_prefix("http://") {
        if network.is_production() {
            return Err(format!(
                "SECURITY VIOLATION: plaintext http:// --genesis-url '{base_url}' is forbidden on {network:?}; use https://"
            ));
        }
        if !is_loopback_http_authority(rest) {
            return Err(format!(
                "SECURITY VIOLATION: plaintext http:// --genesis-url '{base_url}' is only permitted for loopback Devnet testing (127.0.0.1 / localhost / [::1]); use https://"
            ));
        }
        return Ok(base.to_string());
    }
    Err(format!(
        "invalid --genesis-url '{base_url}' (must start with https://)"
    ))
}

fn build_curl_args(url: &str, dest: &Path) -> Vec<OsString> {
    let mut args = vec![OsString::from("-fsSL")];
    if url.starts_with("https://") {
        // I11: Forbid protocol downgrade redirects (e.g. https:// -> http:// or file://).
        args.extend([
            OsString::from("--proto"),
            OsString::from("=https"),
            OsString::from("--proto-redir"),
            OsString::from("=https"),
        ]);
    } else {
        args.extend([
            OsString::from("--proto"),
            OsString::from("=http"),
            OsString::from("--proto-redir"),
            OsString::from("=http"),
        ]);
    }
    args.extend([
        OsString::from("--retry"),
        OsString::from("3"),
        OsString::from("--retry-delay"),
        OsString::from("2"),
        OsString::from("-A"),
        OsString::from("lemmarium-node/1.0"),
        OsString::from("-o"),
        dest.as_os_str().to_os_string(),
        OsString::from(url),
    ]);
    args
}

fn verify_staged_artifacts_against_sums(
    dir: &Path,
    files: &[&str],
    sums: &BTreeMap<String, String>,
) -> Result<(), String> {
    for fname in files {
        let Some(exp_hex) = sums.get(*fname) else {
            return Err(format!(
                "SECURITY VIOLATION: SHA256SUMS.txt is missing required checksum entry for '{fname}'"
            ));
        };
        let bytes = fs::read(dir.join(fname))
            .map_err(|e| format!("read staged {fname}: {e}"))?;
        let actual_hex = hex::encode(sha256(&bytes));
        if actual_hex != *exp_hex {
            return Err(format!(
                "SECURITY VIOLATION: SHA-256 mismatch for '{fname}' (expected {exp_hex}, got {actual_hex})"
            ));
        }
    }
    Ok(())
}

fn curl_download_file(url: &str, dest: &Path, required: bool) -> Result<bool, String> {
    let status = Command::new("curl")
        .args(build_curl_args(url, dest))
        .status()
        .map_err(|e| format!("failed to invoke `curl` to download '{url}': {e}"))?;
    if status.success() {
        Ok(true)
    } else if !required {
        let _ = fs::remove_file(dest);
        Ok(false)
    } else {
        let _ = fs::remove_file(dest);
        Err(format!(
            "failed to download required genesis asset '{url}' (curl exited with {status})"
        ))
    }
}

fn verify_and_install_genesis_from_url(
    base_url: &str,
    network: Network,
    cfg_dir: &Path,
) -> Result<(), String> {
    let base = validate_genesis_base_url(base_url, network)?;

    let tmp_dir = std::env::temp_dir().join(format!(
        "lemmarium_init_genesis_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("failed to create staging dir '{}': {e}", tmp_dir.display()))?;

    let result = (|| -> Result<(), String> {
        eprintln!("[lemmarium-node init] Fetching public genesis bundle from {base}/ ...");
        // I11: `SHA256SUMS.txt` is MANDATORY for remote genesis bootstrap (fail closed!).
        let sums_path = tmp_dir.join("SHA256SUMS.txt");
        curl_download_file(&format!("{base}/SHA256SUMS.txt"), &sums_path, true).map_err(|e| {
            format!(
                "SECURITY VIOLATION: remote genesis bootstrap requires '{base}/SHA256SUMS.txt': {e}"
            )
        })?;
        let txt = fs::read_to_string(&sums_path)
            .map_err(|e| format!("read SHA256SUMS.txt: {e}"))?;
        let expected_sums = parse_sha256sums(&txt)?;
        if expected_sums.is_empty() {
            return Err(format!(
                "SECURITY VIOLATION: remote '{base}/SHA256SUMS.txt' contains no checksum entries"
            ));
        }

        let mut downloaded: Vec<&str> = Vec::new();
        let has_cbor = curl_download_file(
            &format!("{base}/genesis.cbor"),
            &tmp_dir.join("genesis.cbor"),
            false,
        )?;
        if has_cbor {
            downloaded.push("genesis.cbor");
        }
        let has_json = curl_download_file(
            &format!("{base}/genesis.json"),
            &tmp_dir.join("genesis.json"),
            !has_cbor,
        )?;
        if has_json {
            downloaded.push("genesis.json");
        }
        let goals_required = expected_sums.contains_key("genesis-goals.cbor.zst");
        if curl_download_file(
            &format!("{base}/genesis-goals.cbor.zst"),
            &tmp_dir.join("genesis-goals.cbor.zst"),
            goals_required,
        )? {
            downloaded.push("genesis-goals.cbor.zst");
        }
        curl_download_file(
            &format!("{base}/bootstrap.toml"),
            &tmp_dir.join("bootstrap.toml"),
            true,
        )?;
        downloaded.push("bootstrap.toml");

        // I11: Every installed remote artifact MUST have a matching entry in `SHA256SUMS.txt`!
        verify_staged_artifacts_against_sums(&tmp_dir, &downloaded, &expected_sums)?;

        fs::create_dir_all(cfg_dir)
            .map_err(|e| format!("failed to create config dir '{}': {e}", cfg_dir.display()))?;
        for fname in &downloaded {
            fs::copy(tmp_dir.join(fname), cfg_dir.join(fname)).map_err(|e| {
                format!(
                    "failed to install '{fname}' into '{}': {e}",
                    cfg_dir.display()
                )
            })?;
        }
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    result
}

fn copy_local_genesis_dir(src_dir: &Path, dst_dir: &Path) -> Result<(), String> {
    if !src_dir.is_dir() {
        return Err(format!(
            "--genesis-dir '{}' does not exist or is not a directory",
            src_dir.display()
        ));
    }

    // If `--genesis-dir` ships a `SHA256SUMS.txt`, verify every present artifact BEFORE copying!
    let sums_path = src_dir.join("SHA256SUMS.txt");
    let expected_sums = if sums_path.is_file() {
        let txt = fs::read_to_string(&sums_path)
            .map_err(|e| format!("read '{}': {e}", sums_path.display()))?;
        Some(parse_sha256sums(&txt)?)
    } else {
        None
    };

    fs::create_dir_all(dst_dir)
        .map_err(|e| format!("failed to create config dir '{}': {e}", dst_dir.display()))?;
    let src_canon = fs::canonicalize(src_dir).unwrap_or_else(|_| src_dir.to_path_buf());
    let dst_canon = fs::canonicalize(dst_dir).unwrap_or_else(|_| dst_dir.to_path_buf());

    let files = [
        "genesis.cbor",
        "genesis.json",
        "genesis-goals.cbor.zst",
        "bootstrap.toml",
        "network-manifest.json",
    ];
    let mut found_genesis = false;
    for fname in files {
        let s = src_dir.join(fname);
        if !s.is_file() {
            continue;
        }
        if let Some(ref sums) = expected_sums {
            let Some(exp_hex) = sums.get(fname) else {
                return Err(format!(
                    "SECURITY VIOLATION: SHA256SUMS.txt in --genesis-dir omits installed artifact '{fname}'"
                ));
            };
            let bytes = fs::read(&s).map_err(|e| format!("read '{}': {e}", s.display()))?;
            let actual_hex = hex::encode(sha256(&bytes));
            if actual_hex != *exp_hex {
                return Err(format!(
                    "SECURITY VIOLATION: SHA-256 mismatch for '{}' in --genesis-dir (expected {exp_hex}, got {actual_hex})",
                    s.display()
                ));
            }
        }
        if src_canon != dst_canon {
            fs::copy(&s, dst_dir.join(fname)).map_err(|e| {
                format!(
                    "failed to copy '{}' -> '{}': {e}",
                    s.display(),
                    dst_dir.join(fname).display()
                )
            })?;
        }
        if fname == "genesis.cbor" || fname == "genesis.json" {
            found_genesis = true;
        }
    }
    if !found_genesis {
        return Err(format!(
            "--genesis-dir '{}' contains neither genesis.cbor nor genesis.json",
            src_dir.display()
        ));
    }
    Ok(())
}

fn ensure_home_dirs(layout: &NodeHomeLayout) -> Result<(), String> {
    for d in [&layout.config_dir, &layout.keys_dir, &layout.data_dir] {
        fs::create_dir_all(d)
            .map_err(|e| format!("failed to create directory '{}': {e}", d.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for restricted in [&layout.keys_dir, &layout.data_dir] {
            let _ = fs::set_permissions(restricted, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

fn write_or_update_node_config(
    layout: &NodeHomeLayout,
    args: &InitArgs,
) -> Result<(PathBuf, PathBuf), String> {
    let node_json_path = layout.node_config_path();
    let mut node_cfg = if node_json_path.is_file() && !args.force {
        load_node_config_file(&node_json_path)?
    } else {
        NodeConfigFile::starter_template(args.network, args.archive)
    };

    node_cfg.network = Some(args.network);
    if args.archive || args.force || node_cfg.storage_mode.is_none() {
        node_cfg.storage_mode = Some(if args.archive {
            StorageModeArg::Archive
        } else {
            StorageModeArg::Hot
        });
    }
    node_cfg.reward_wallet = Some(args.reward_wallet.trim().to_string());
    if node_cfg.preflight.is_none() {
        node_cfg.preflight = Some(true);
    }
    if node_cfg.listen.p2p_udp.is_none() {
        node_cfg.listen.p2p_udp = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 31415));
    }
    if node_cfg.listen.rpc.is_none() {
        node_cfg.listen.rpc = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31416));
    }
    if node_cfg.listen.admin.is_none() {
        node_cfg.listen.admin = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31417));
    }
    if node_cfg.listen.metrics.is_none() {
        node_cfg.listen.metrics = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31418));
    }
    if node_cfg.bundles.serve_catalog.is_none() {
        node_cfg.bundles.serve_catalog = Some(true);
    }
    if args.archive || args.force || node_cfg.bundles.serve_snapshots.is_none() {
        node_cfg.bundles.serve_snapshots = Some(args.archive);
    }
    if node_cfg.bundles.export_on_start.is_none() {
        node_cfg.bundles.export_on_start = Some(true);
    }
    if node_cfg.verifier.backend.is_none() {
        node_cfg.verifier.backend = Some(VerifierBackendArg::Sandbox);
    }
    let is_linux = cfg!(target_os = "linux");
    if node_cfg.verifier.use_bwrap.is_none() {
        node_cfg.verifier.use_bwrap = Some(is_linux);
    }
    if node_cfg.verifier.use_cgroup.is_none() {
        node_cfg.verifier.use_cgroup = Some(is_linux);
    }

    save_node_config_file(&node_json_path, &node_cfg)?;

    let env_path = layout.config_dir.join("node.env");
    let existing = fs::read_to_string(&env_path).unwrap_or_default();
    let mut lines: Vec<String> = if existing.is_empty() {
        vec!["# Managed by `lemmarium-node init` (tune ports/storage/verifier in config/node.json)".into()]
    } else {
        existing.lines().map(ToString::to_string).collect()
    };
    let prefix = "LEMMARIUM_HOME=";
    let entry = format!("LEMMARIUM_HOME={}", layout.home_dir.display());
    if let Some(slot) = lines.iter_mut().find(|l| l.starts_with(prefix)) {
        *slot = entry;
    } else {
        lines.push(entry);
    }
    fs::write(&env_path, format!("{}\n", lines.join("\n")))
        .map_err(|e| format!("write '{}': {e}", env_path.display()))?;

    Ok((node_json_path, env_path))
}

/// Initialize `<home>` (`config/`, `keys/`, `data/`) deterministically and idempotently.
/// NEVER starts the node process or enables systemd automatically.
pub(crate) fn run_init_cli(args: &InitArgs) -> Result<InitSummary, String> {
    let reward_wallet = parse_hash32_str(args.reward_wallet.trim(), "--reward-wallet")?;
    if reward_wallet == [0u8; 32] {
        return Err(
            "--reward-wallet cannot be the all-zero burn address; generate a real wallet first via `lemmarium-cli wallet new`".into(),
        );
    }
    let (is_system, layout) = resolve_init_layout(args);
    ensure_home_dirs(&layout)?;

    // 1. Install public genesis bundle into `<home>/config/`
    if let Some(ref src_dir) = args.genesis_dir {
        copy_local_genesis_dir(src_dir, &layout.config_dir)?;
    }

    let local_genesis = layout.discover_genesis();
    let local_bootstrap = layout.config_dir.join("bootstrap.toml");
    if args.refresh_genesis || local_genesis.is_none() || !local_bootstrap.is_file() {
        if args.genesis_dir.is_none() {
            let url = args
                .genesis_url
                .clone()
                .unwrap_or_else(|| default_genesis_url(args.network));
            verify_and_install_genesis_from_url(&url, args.network.into(), &layout.config_dir)?;
        }
    }

    let genesis_path = layout.discover_genesis().ok_or_else(|| {
        format!(
            "missing genesis.cbor / genesis.json in '{}' (pass --genesis-dir <DIR> or --genesis-url <URL>)",
            layout.config_dir.display()
        )
    })?;
    if !local_bootstrap.is_file() {
        return Err(format!(
            "missing bootstrap.toml in '{}' (pass --genesis-dir <DIR> or --genesis-url <URL>)",
            layout.config_dir.display()
        ));
    }

    // 2. Cryptographically verify genesis network, hash pin, goals Merkle root & bootstrap syntax
    let genesis = load_genesis_file(&genesis_path)?;
    let expected_net: Network = args.network.into();
    if genesis.network != expected_net {
        return Err(format!(
            "genesis file '{}' is for {:?}, which does not match --network {:?}",
            genesis_path.display(),
            genesis.network,
            expected_net
        ));
    }
    if let Some(ref gh_hex) = args.genesis_hash {
        let expected_gh = parse_hash32_str(gh_hex.trim(), "--genesis-hash")?;
        if genesis.genesis_hash() != expected_gh {
            return Err(format!(
                "SECURITY VIOLATION: genesis_hash mismatch (expected {}, got {})",
                hex::encode(expected_gh),
                hex::encode(genesis.genesis_hash())
            ));
        }
    }
    let goals = match layout.discover_genesis_goals() {
        Some(p) => load_genesis_goals_file(&p)?,
        None => Vec::new(),
    };
    genesis
        .validate_with_goals(&goals)
        .map_err(|e| format!("genesis validation failed: {e:?}"))?;
    let _ = genesis
        .derive_protocol_params()
        .map_err(|e| format!("genesis parameter derivation failed: {e:?}"))?;
    let _ = load_bootstrap_config_syntax_only(&local_bootstrap)?;

    // 3. Write/update `<home>/config/node.json` + `<home>/config/node.env`
    let (node_json_path, _) = write_or_update_node_config(&layout, args)?;

    // 4. Load or generate `0600` `<home>/keys/node.key.json` & export public `<home>/config/node.pub.json`
    let pub_path = layout.config_dir.join("node.pub.json");
    let identity = ensure_node_identity_and_export(
        &layout,
        args.alg,
        None,
        reward_wallet,
        args.archive,
        &args.direct_addrs,
        Some(&pub_path),
    )?;

    #[cfg(unix)]
    if is_system && is_effective_root() {
        let has_user = Command::new("id")
            .args(["-u", "lemmarium"])
            .output()
            .is_ok_and(|o| o.status.success());
        if has_user {
            let _ = Command::new("chown")
                .args(["-R", "lemmarium:lemmarium"])
                .arg(&layout.home_dir)
                .status();
        }
    }

    let genesis_hash = hex::encode(genesis.genesis_hash());
    let home_disp = layout.home_dir.display();
    let sudo_pfx = if is_system { "sudo " } else { "" };
    let start_hint = if is_system {
        "sudo systemctl enable --now lemmarium-node\n  sudo journalctl -u lemmarium-node -f"
            .to_string()
    } else {
        format!(
            "lemmarium-node --home {home_disp}\n  # or systemd user daemon: systemctl --user enable --now lemmarium-node"
        )
    };
    println!(
        "Lemmarium Node Home Initialized (NOT started)\n  Home Directory:  {home_disp}\n  Network:         {}\n  Storage Mode:    {}\n  Genesis Hash:    {genesis_hash}\n  Node ID:         {}\n  Endpoint ID:     {}\n  Reward Wallet:   {}\n  Config File:     {}\n  Public Identity: {} (ZERO private keys)\n\nNext steps:\n  1. Run readiness check:  {sudo_pfx}lemmarium-node doctor --home {home_disp} --bench\n  2. Start the node:       {start_hint}",
        network_arg_str(args.network),
        if args.archive { "archive" } else { "hot" },
        identity.node_id,
        identity.endpoint_id,
        identity.reward_wallet,
        node_json_path.display(),
        pub_path.display(),
    );

    Ok(InitSummary {
        is_system,
        layout,
        network: args.network,
        archive: args.archive,
        genesis_hash,
        identity,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_cli::{Cli, NodeCommand};
    use clap::Parser;
    use lemmarium_node::cli_support::genesis_tool::{DevnetArgs, run_devnet_cli};
    use std::sync::atomic::{AtomicU64, Ordering};

    static INIT_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_init_dir(tag: &str) -> PathBuf {
        let n = INIT_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_init_test_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn init_subcommand_creates_clean_3_folder_home_is_idempotent_and_fails_closed_on_tamper() {
        let dir = temp_init_dir("local_gen");
        let gen_out = dir.join("devnet-out");
        let manifest = run_devnet_cli(&DevnetArgs {
            entrypoint: "seed0.devnet.lemmarium.invalid".into(),
            reward_wallet: "cd".repeat(32),
            manifest: None,
            manifest_sha256: None,
            foundation: "mathlib-v4.36.0".into(),
            nodes: 1,
            archives: 1,
            single_node: false,
            block_time: 60,
            epoch_blocks: 60,
            goals_manifest: None,
            goals_dir: None,
            no_goals: true,
            rpc_url: None,
            mathlib_mirror: None,
            no_public_relays: false,
            out: gen_out.clone(),
            force: false,
        })
        .unwrap();

        let home_dir = dir.join("node-home");
        let pub_dir = gen_out.join("public");
        // Missing `--reward-wallet` MUST be refused at CLI parse time so operators never silently burn rewards.
        assert!(
            Cli::try_parse_from([
                "lemmarium-node",
                "init",
                "--home",
                home_dir.to_str().unwrap(),
                "--network",
                "devnet",
            ])
            .is_err(),
            "lemmarium-node init without --reward-wallet must be rejected"
        );
        let zero_wallet = "00".repeat(32);
        let zero_cli = Cli::try_parse_from([
            "lemmarium-node",
            "init",
            "--home",
            home_dir.to_str().unwrap(),
            "--network",
            "devnet",
            "--reward-wallet",
            &zero_wallet,
            "--genesis-dir",
            pub_dir.to_str().unwrap(),
        ])
        .unwrap();
        let Some(NodeCommand::Init(zero_args)) = zero_cli.command else {
            panic!("expected Init subcommand");
        };
        assert!(
            run_init_cli(&zero_args).is_err(),
            "all-zero --reward-wallet must be rejected"
        );

        let test_reward_wallet = "ab".repeat(32);
        let cli = Cli::try_parse_from([
            "lemmarium-node",
            "init",
            "--home",
            home_dir.to_str().unwrap(),
            "--network",
            "devnet",
            "--archive",
            "--reward-wallet",
            &test_reward_wallet,
            "--genesis-dir",
            pub_dir.to_str().unwrap(),
            "--genesis-hash",
            &manifest.genesis_hash,
        ])
        .unwrap();
        let Some(NodeCommand::Init(init_args)) = cli.command else {
            panic!("expected Init subcommand");
        };

        let summary1 = run_init_cli(&init_args).expect("init with valid local genesis must succeed");
        assert_eq!(summary1.genesis_hash, manifest.genesis_hash);
        assert!(summary1.archive);
        assert_eq!(summary1.identity.reward_wallet, test_reward_wallet);

        // Clean 3-folder `<home>` layout ONLY (`config/`, `keys/`, `data/`) — NO runtime clutter!
        assert!(home_dir.join("config/genesis.cbor").is_file());
        assert!(home_dir.join("config/genesis.json").is_file());
        assert!(home_dir.join("config/genesis-goals.cbor.zst").is_file());
        assert!(home_dir.join("config/bootstrap.toml").is_file());
        assert!(home_dir.join("config/node.json").is_file());
        assert!(home_dir.join("config/node.env").is_file());
        assert!(home_dir.join("config/node.pub.json").is_file());
        assert!(home_dir.join("keys/node.key.json").is_file());
        assert!(home_dir.join("data").is_dir());
        assert!(!home_dir.join("foundation").exists());
        assert!(!home_dir.join("harness").exists());
        // Public descriptor MUST contain zero private seeds
        let pub_txt = fs::read_to_string(home_dir.join("config/node.pub.json")).unwrap();
        assert!(!pub_txt.contains("seed_hex"));

        // Edit `node.json` custom tuning and re-run `init` -> preserves both keypair AND tuning!
        let mut edited = load_node_config_file(&home_dir.join("config/node.json")).unwrap();
        assert_eq!(edited.bundles.export_on_start, Some(true));
        edited.storage.hot_cache_mib = Some(1024);
        save_node_config_file(&home_dir.join("config/node.json"), &edited).unwrap();

        let summary2 = run_init_cli(&init_args).expect("idempotent re-init must succeed");
        assert_eq!(summary2.identity.node_id, summary1.identity.node_id);
        assert_eq!(summary2.identity.endpoint_id, summary1.identity.endpoint_id);
        let after = load_node_config_file(&home_dir.join("config/node.json")).unwrap();
        assert_eq!(after.storage.hot_cache_mib, Some(1024));

        // Mismatched `--genesis-hash` MUST fail closed
        let mut bad_hash = init_args.clone();
        bad_hash.genesis_hash = Some("00".repeat(32));
        assert!(
            run_init_cli(&bad_hash)
                .unwrap_err()
                .contains("SECURITY VIOLATION")
        );

        // Mismatched `--network` MUST fail closed
        let mut bad_net = init_args.clone();
        bad_net.network = NetworkArg::Mainnet;
        assert!(
            run_init_cli(&bad_net)
                .unwrap_err()
                .contains("does not match --network")
        );

        // Tampered file inside `--genesis-dir` vs `SHA256SUMS.txt` MUST fail closed
        let mut boot_txt = fs::read_to_string(pub_dir.join("bootstrap.toml")).unwrap();
        boot_txt.push_str("# tampered\n");
        fs::write(pub_dir.join("bootstrap.toml"), boot_txt).unwrap();
        let err = run_init_cli(&init_args).expect_err("tampered --genesis-dir must fail SHA256SUMS");
        assert!(err.contains("SHA-256 mismatch"), "unexpected err: {err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_enforces_https_only_proto_redir_and_mandatory_sha256sums_i11() {
        // 1. Mainnet & Testnet reject ALL plaintext http:// URLs (even loopback!)
        for net in [Network::Mainnet, Network::Testnet] {
            assert!(
                validate_genesis_base_url("http://r2.lemmarium.org/networks/mainnet/", net)
                    .unwrap_err()
                    .contains("SECURITY VIOLATION")
            );
            assert!(
                validate_genesis_base_url("http://127.0.0.1:8080/", net)
                    .unwrap_err()
                    .contains("SECURITY VIOLATION")
            );
            assert_eq!(
                validate_genesis_base_url("https://r2.lemmarium.org/networks/mainnet/", net)
                    .unwrap(),
                "https://r2.lemmarium.org/networks/mainnet"
            );
        }

        // 2. Devnet allows http:// ONLY for loopback (rejecting non-loopback and userinfo spoofing)
        assert!(validate_genesis_base_url("http://127.0.0.1:8080/devnet/", Network::Devnet).is_ok());
        assert!(validate_genesis_base_url("http://localhost:8080/devnet/", Network::Devnet).is_ok());
        assert!(validate_genesis_base_url("http://[::1]:8080/devnet/", Network::Devnet).is_ok());
        assert!(
            validate_genesis_base_url("http://evil.example.com/devnet/", Network::Devnet)
                .unwrap_err()
                .contains("SECURITY VIOLATION")
        );
        assert!(
            validate_genesis_base_url("http://127.0.0.1@evil.example.com/devnet/", Network::Devnet)
                .unwrap_err()
                .contains("SECURITY VIOLATION")
        );
        assert!(validate_genesis_base_url("file:///etc/passwd", Network::Devnet).is_err());

        // 3. `build_curl_args` locks HTTPS URLs to `--proto =https --proto-redir =https`
        let https_args: Vec<String> = build_curl_args(
            "https://r2.lemmarium.org/networks/mainnet/genesis.cbor",
            Path::new("out.cbor"),
        )
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
        assert!(https_args.windows(2).any(|w| w == ["--proto", "=https"]));
        assert!(
            https_args
                .windows(2)
                .any(|w| w == ["--proto-redir", "=https"])
        );

        // 4. `verify_staged_artifacts_against_sums` fails closed if ANY downloaded file is omitted
        let dir = temp_init_dir("i11_sums");
        fs::write(dir.join("genesis.cbor"), b"gen-bytes").unwrap();
        fs::write(dir.join("bootstrap.toml"), b"boot-bytes").unwrap();
        let mut sums = BTreeMap::new();
        sums.insert(
            "genesis.cbor".to_string(),
            hex::encode(sha256(b"gen-bytes")),
        );
        let omit_err = verify_staged_artifacts_against_sums(
            &dir,
            &["genesis.cbor", "bootstrap.toml"],
            &sums,
        )
        .expect_err("omitted artifact in SHA256SUMS.txt MUST fail closed");
        assert!(
            omit_err.contains("SECURITY VIOLATION") && omit_err.contains("bootstrap.toml"),
            "unexpected err: {omit_err}"
        );

        sums.insert(
            "bootstrap.toml".to_string(),
            hex::encode(sha256(b"boot-bytes")),
        );
        verify_staged_artifacts_against_sums(&dir, &["genesis.cbor", "bootstrap.toml"], &sums)
            .expect("complete matching SHA256SUMS.txt must pass");

        let _ = fs::remove_dir_all(&dir);
    }
}
