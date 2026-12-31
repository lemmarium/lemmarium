//! Human-friendly manual network join subcommand (`lemmarium-node join`).
//!
//! Designed to pair with `install-node.sh`:
//! 1. `curl -sSfL https://r2.lemmarium.org/install-node.sh | sudo sh` installs binaries, Lean 4.36.0,
//!    Stripped Mathlib v4.36.0, generates a local `0600` node identity, and runs `doctor --bench`
//!    without starting or joining any network.
//! 2. The operator manually invokes `lemmarium-node join [--archive] [--daemon]` to fetch/verify
//!    the target network's public genesis bundle (if not already placed locally) and join the mesh.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Args;
use lemmarium_crypto::sha256;
use lemmarium_node::rpc::codec::network_to_str;
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_protocol::types::Network;

use super::config::{
    NodeConfigFile, NodeRuntimeConfig, load_node_config_file, merge_cli_and_file_config,
    save_node_config_file,
};
use super::keys::{load_bootstrap_config_syntax_only, load_genesis_file};
use super::{
    Cli, KeyAlgArg, NetworkArg, StorageModeArg, VerifierBackendArg,
};

/// Official Cloudflare R2 base URL for public zero-private-key network genesis bundles.
pub(crate) const DEFAULT_NETWORKS_BASE_URL: &str = "https://r2.lemmarium.org/networks";

#[derive(Args, Debug, Clone)]
pub(crate) struct JoinArgs {
    /// Target network (`devnet`, `testnet`, `mainnet`; default `devnet`)
    #[arg(short = 'n', long, value_enum, default_value_t = NetworkArg::Devnet)]
    pub(crate) network: NetworkArg,

    /// Join as a permanent Archive DA node (`16 GiB` RAM recommended)
    #[arg(long)]
    pub(crate) archive: bool,

    /// Sync/verify genesis, configure `node.env`, and enable/start the `systemd` daemon instead of foreground run
    #[arg(long)]
    pub(crate) daemon: bool,

    /// Force system-wide install layout (`/etc/lemmarium`, `/var/lib/lemmarium`, `/opt/lemmarium`)
    #[arg(long, conflicts_with = "user")]
    pub(crate) system: bool,

    /// Force per-user install layout (`~/.config/lemmarium`, `~/.local/share/lemmarium`)
    #[arg(long, conflicts_with = "system")]
    pub(crate) user: bool,

    /// Optional local directory containing `genesis.cbor`/`genesis.json`, `genesis-goals.cbor.zst`, `bootstrap.toml`
    #[arg(long)]
    pub(crate) genesis_dir: Option<PathBuf>,

    /// Optional HTTPS base URL to fetch public genesis files when missing locally
    /// (defaults to `https://r2.lemmarium.org/networks/<network>/`)
    #[arg(long)]
    pub(crate) genesis_url: Option<String>,

    /// Optional pinned 64-hex `genesis_hash` verified before joining
    #[arg(long)]
    pub(crate) genesis_hash: Option<String>,

    /// Force re-fetching public genesis files from `--genesis-url` (or copying from `--genesis-dir`)
    #[arg(long)]
    pub(crate) refresh_genesis: bool,

    /// Override config directory containing `genesis.*`, `bootstrap.toml`, and `node.env`
    #[arg(long)]
    pub(crate) config_dir: Option<PathBuf>,

    /// Override persistent node data directory (`keys/`, `state.sqlite`, `consensus.wal`)
    #[arg(long)]
    pub(crate) data_dir: Option<PathBuf>,

    /// Override Stripped Mathlib foundation directory
    #[arg(long)]
    pub(crate) foundation_dir: Option<PathBuf>,

    /// Override Lean harness directory
    #[arg(long)]
    pub(crate) harness_dir: Option<PathBuf>,

    /// Override P2P UDP bind address (default `0.0.0.0:31415`)
    #[arg(long)]
    pub(crate) bind: Option<SocketAddr>,

    /// Override Public JSON-RPC 2.0 / WS listen address (default `127.0.0.1:31416`)
    #[arg(long)]
    pub(crate) rpc_listen: Option<SocketAddr>,

    /// Override Loopback-Only Local Admin RPC listen address (default `127.0.0.1:31417`)
    #[arg(long)]
    pub(crate) admin_listen: Option<SocketAddr>,

    /// Optional Prometheus `/metrics` listen address (e.g. `127.0.0.1:31418`)
    #[arg(long)]
    pub(crate) metrics_listen: Option<SocketAddr>,

    /// Optional 64-hex `WalletId` receiving block/committee/archive rewards
    #[arg(long)]
    pub(crate) reward_wallet: Option<String>,

    /// Skip startup `doctor` preflight check before joining (not recommended)
    #[arg(long)]
    pub(crate) skip_preflight: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedNodeLayout {
    pub(crate) is_system: bool,
    pub(crate) config_dir: PathBuf,
    pub(crate) data_dir: PathBuf,
    pub(crate) foundation_dir: PathBuf,
    pub(crate) harness_dir: PathBuf,
}

pub(crate) enum JoinExecution {
    Foreground(Box<NodeRuntimeConfig>),
    DaemonStarted,
}

fn network_arg_str(n: NetworkArg) -> &'static str {
    network_to_str(n.into())
}

fn find_local_genesis(cfg_dir: &Path) -> Option<PathBuf> {
    if cfg_dir.join("genesis.cbor").is_file() {
        Some(cfg_dir.join("genesis.cbor"))
    } else if cfg_dir.join("genesis.json").is_file() {
        Some(cfg_dir.join("genesis.json"))
    } else {
        None
    }
}

fn is_effective_root() -> bool {
    #[cfg(unix)]
    {
        Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|s| s.trim() == "0")
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn user_home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub(crate) fn resolve_node_layout(args: &JoinArgs) -> ResolvedNodeLayout {
    let home = user_home_dir();
    let user_base = home.join(".local").join("share").join("lemmarium");
    let sys_foundation = PathBuf::from("/var/lib/lemmarium/foundation");

    let is_system = if args.system {
        true
    } else if args.user {
        false
    } else {
        is_effective_root()
            || (sys_foundation.is_dir() && !user_base.join("foundation").is_dir())
    };

    let (def_cfg, def_data, def_found, def_harness) = if is_system {
        (
            PathBuf::from("/etc/lemmarium"),
            PathBuf::from("/var/lib/lemmarium/data"),
            PathBuf::from("/var/lib/lemmarium/foundation"),
            PathBuf::from("/opt/lemmarium/harness"),
        )
    } else {
        (
            home.join(".config").join("lemmarium"),
            user_base.join("data"),
            user_base.join("foundation"),
            user_base.join("harness"),
        )
    };

    ResolvedNodeLayout {
        is_system,
        config_dir: args.config_dir.clone().unwrap_or(def_cfg),
        data_dir: args.data_dir.clone().unwrap_or(def_data),
        foundation_dir: args.foundation_dir.clone().unwrap_or(def_found),
        harness_dir: args.harness_dir.clone().unwrap_or(def_harness),
    }
}

pub(crate) fn default_genesis_url(network: NetworkArg) -> String {
    format!("{DEFAULT_NETWORKS_BASE_URL}/{}/", network_arg_str(network))
}

/// Parse a `SHA256SUMS.txt` file (`<64-hex>  <filename>`) into `filename -> lowercase_hex`.
pub(crate) fn parse_sha256sums(content: &str) -> Result<BTreeMap<String, String>, String> {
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

fn curl_download_file(url: &str, dest: &Path, required: bool) -> Result<bool, String> {
    let status = Command::new("curl")
        .args([
            "-fsSL",
            "--retry",
            "3",
            "--retry-delay",
            "2",
            "-A",
            "lemmarium-node/1.0",
            "-o",
        ])
        .arg(dest)
        .arg(url)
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

fn verify_and_install_genesis_from_url(base_url: &str, cfg_dir: &Path) -> Result<(), String> {
    let base = base_url.trim().trim_end_matches('/');
    if !base.starts_with("http://") && !base.starts_with("https://") {
        return Err(format!(
            "invalid --genesis-url '{base_url}' (must start with http:// or https://)"
        ));
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "lemmarium_join_genesis_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("failed to create staging dir '{}': {e}", tmp_dir.display()))?;

    let result = (|| -> Result<(), String> {
        eprintln!("[lemmarium-node join] Fetching public genesis bundle from {base}/ ...");
        let sums_path = tmp_dir.join("SHA256SUMS.txt");
        let expected_sums = if curl_download_file(&format!("{base}/SHA256SUMS.txt"), &sums_path, false)? {
            let txt = fs::read_to_string(&sums_path)
                .map_err(|e| format!("read SHA256SUMS.txt: {e}"))?;
            Some(parse_sha256sums(&txt)?)
        } else {
            None
        };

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
        if curl_download_file(
            &format!("{base}/genesis-goals.cbor.zst"),
            &tmp_dir.join("genesis-goals.cbor.zst"),
            false,
        )? {
            downloaded.push("genesis-goals.cbor.zst");
        }
        curl_download_file(
            &format!("{base}/bootstrap.toml"),
            &tmp_dir.join("bootstrap.toml"),
            true,
        )?;
        downloaded.push("bootstrap.toml");

        if let Some(sums) = expected_sums {
            for fname in &downloaded {
                if let Some(exp_hex) = sums.get(*fname) {
                    let bytes = fs::read(tmp_dir.join(fname))
                        .map_err(|e| format!("read staged {fname}: {e}"))?;
                    let actual_hex = hex::encode(sha256(&bytes));
                    if actual_hex != *exp_hex {
                        return Err(format!(
                            "SECURITY VIOLATION: SHA-256 mismatch for '{fname}' (expected {exp_hex}, got {actual_hex})"
                        ));
                    }
                }
            }
        }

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
    fs::create_dir_all(dst_dir)
        .map_err(|e| format!("failed to create config dir '{}': {e}", dst_dir.display()))?;
    let src_canon = fs::canonicalize(src_dir).unwrap_or_else(|_| src_dir.to_path_buf());
    let dst_canon = fs::canonicalize(dst_dir).unwrap_or_else(|_| dst_dir.to_path_buf());
    if src_canon == dst_canon {
        return Ok(());
    }
    let mut copied_genesis = false;
    for fname in [
        "genesis.cbor",
        "genesis.json",
        "genesis-goals.cbor.zst",
        "bootstrap.toml",
        "network-manifest.json",
    ] {
        let s = src_dir.join(fname);
        if s.is_file() {
            fs::copy(&s, dst_dir.join(fname)).map_err(|e| {
                format!(
                    "failed to copy '{}' -> '{}': {e}",
                    s.display(),
                    dst_dir.join(fname).display()
                )
            })?;
            if fname == "genesis.cbor" || fname == "genesis.json" {
                copied_genesis = true;
            }
        }
    }
    if !copied_genesis {
        return Err(format!(
            "--genesis-dir '{}' contains neither genesis.cbor nor genesis.json",
            src_dir.display()
        ));
    }
    Ok(())
}

pub(crate) fn update_node_config_and_env(
    cfg_dir: &Path,
    args: &JoinArgs,
    layout: &ResolvedNodeLayout,
    genesis_path: &Path,
    genesis_goals_path: Option<&Path>,
    bootstrap_path: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    if let Some(ref rw) = args.reward_wallet {
        let _ = parse_hash32_str(rw.trim(), "--reward-wallet")?;
    }
    let node_json_path = cfg_dir.join("node.json");
    let mut node_cfg = if node_json_path.is_file() {
        load_node_config_file(&node_json_path)?
    } else {
        NodeConfigFile::starter_template(args.network, args.archive)
    };

    node_cfg.network = Some(args.network);
    node_cfg.data_dir = Some(layout.data_dir.clone());
    node_cfg.genesis = Some(genesis_path.to_path_buf());
    node_cfg.genesis_goals = genesis_goals_path.map(Path::to_path_buf);
    node_cfg.bootstrap = Some(bootstrap_path.to_path_buf());
    node_cfg.storage_mode = Some(if args.archive {
        StorageModeArg::Archive
    } else {
        StorageModeArg::Hot
    });
    if let Some(ref rw) = args.reward_wallet {
        node_cfg.reward_wallet = Some(rw.trim().to_string());
    }
    node_cfg.preflight = Some(!args.skip_preflight);
    node_cfg.status_out = Some(layout.data_dir.join("status.json"));
    if let Some(bind) = args.bind {
        node_cfg.listen.p2p_udp = Some(bind);
    } else if node_cfg.listen.p2p_udp.is_none() {
        node_cfg.listen.p2p_udp = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 31415));
    }
    if let Some(rpc) = args.rpc_listen {
        node_cfg.listen.rpc = Some(rpc);
    } else if node_cfg.listen.rpc.is_none() {
        node_cfg.listen.rpc = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31416));
    }
    if let Some(admin) = args.admin_listen {
        node_cfg.listen.admin = Some(admin);
    } else if node_cfg.listen.admin.is_none() {
        node_cfg.listen.admin = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31417));
    }
    if let Some(ml) = args.metrics_listen {
        node_cfg.listen.metrics = Some(ml);
    }
    node_cfg.bundles.serve_catalog = Some(true);
    node_cfg.bundles.serve_snapshots = Some(args.archive);
    node_cfg.verifier.backend = Some(VerifierBackendArg::Sandbox);
    if layout.harness_dir.is_dir() {
        node_cfg.verifier.harness_dir = Some(layout.harness_dir.clone());
    }
    if layout.foundation_dir.is_dir() {
        node_cfg.verifier.foundation_dir = Some(layout.foundation_dir.clone());
    }
    let is_linux = cfg!(target_os = "linux");
    node_cfg.verifier.use_bwrap = Some(is_linux);
    node_cfg.verifier.use_cgroup = Some(is_linux);

    fs::create_dir_all(cfg_dir)
        .map_err(|e| format!("create dir '{}': {e}", cfg_dir.display()))?;
    save_node_config_file(&node_json_path, &node_cfg)?;

    let env_path = cfg_dir.join("node.env");
    let existing = fs::read_to_string(&env_path).unwrap_or_default();
    let mut lines: Vec<String> = if existing.is_empty() {
        vec!["# Managed by `lemmarium-node join` (fine-grained tuning lives in node.json)".into()]
    } else {
        existing.lines().map(ToString::to_string).collect()
    };

    let updates: Vec<(&str, String)> = vec![
        ("LEMMARIUM_CONFIG", node_json_path.display().to_string()),
        ("LEMMARIUM_NETWORK", network_arg_str(args.network).to_string()),
        ("LEMMARIUM_DATA_DIR", layout.data_dir.display().to_string()),
        (
            "LEMMARIUM_FOUNDATION_DIR",
            layout.foundation_dir.display().to_string(),
        ),
        (
            "LEMMARIUM_HARNESS_DIR",
            layout.harness_dir.display().to_string(),
        ),
    ];

    for (key, val) in updates {
        let prefix = format!("{key}=");
        if let Some(slot) = lines.iter_mut().find(|l| l.starts_with(&prefix)) {
            *slot = format!("{key}={val}");
        } else {
            lines.push(format!("{key}={val}"));
        }
    }
    if !lines.iter().any(|l| l.starts_with("LEMMARIUM_EXTRA_ARGS=")) {
        lines.push("LEMMARIUM_EXTRA_ARGS=".to_string());
    }
    fs::write(&env_path, format!("{}\n", lines.join("\n")))
        .map_err(|e| format!("write '{}': {e}", env_path.display()))?;

    Ok((node_json_path, env_path))
}

/// Resolve paths, ensure & verify public genesis bundle, and either launch via `systemd` (`--daemon`)
/// or return a fully populated `Cli` ready for immediate foreground execution.
pub(crate) fn prepare_join_execution(args: &JoinArgs) -> Result<JoinExecution, String> {
    let layout = resolve_node_layout(args);
    let cfg_dir = &layout.config_dir;

    if let Some(ref src_dir) = args.genesis_dir {
        copy_local_genesis_dir(src_dir, cfg_dir)?;
    }

    let local_genesis = find_local_genesis(cfg_dir);
    let local_bootstrap = cfg_dir.join("bootstrap.toml");

    if args.refresh_genesis || local_genesis.is_none() || !local_bootstrap.is_file() {
        if args.genesis_dir.is_none() {
            let url = args
                .genesis_url
                .clone()
                .unwrap_or_else(|| default_genesis_url(args.network));
            verify_and_install_genesis_from_url(&url, cfg_dir)?;
        }
    }

    let genesis_path = find_local_genesis(cfg_dir).ok_or_else(|| {
        format!(
            "missing genesis.cbor / genesis.json in '{}' (pass --genesis-dir <DIR> or --genesis-url <URL>)",
            cfg_dir.display()
        )
    })?;
    if !local_bootstrap.is_file() {
        return Err(format!(
            "missing bootstrap.toml in '{}' (pass --genesis-dir <DIR> or --genesis-url <URL>)",
            cfg_dir.display()
        ));
    }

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
    let _ = load_bootstrap_config_syntax_only(&local_bootstrap)?;

    let genesis_goals_path = cfg_dir
        .join("genesis-goals.cbor.zst")
        .is_file()
        .then(|| cfg_dir.join("genesis-goals.cbor.zst"));

    if args.daemon {
        let (node_json_path, _) = update_node_config_and_env(
            cfg_dir,
            args,
            &layout,
            &genesis_path,
            genesis_goals_path.as_deref(),
            &local_bootstrap,
        )?;
        #[cfg(unix)]
        if layout.is_system && is_effective_root() {
            let _ = Command::new("chown")
                .args(["-R", "lemmarium:lemmarium"])
                .arg(cfg_dir)
                .status();
            let _ = Command::new("chown")
                .args(["-R", "lemmarium:lemmarium"])
                .arg(&layout.data_dir)
                .status();
        }
        let mut sc = Command::new("systemctl");
        if !layout.is_system {
            sc.arg("--user");
        }
        let status = sc
            .args(["enable", "--now", "lemmarium-node"])
            .status()
            .map_err(|e| format!("failed to run `systemctl`: {e}"))?;
        if !status.success() {
            return Err(format!(
                "`systemctl enable --now lemmarium-node` failed with {status}"
            ));
        }
        let logs_cmd = if layout.is_system {
            "sudo journalctl -u lemmarium-node -f"
        } else {
            "journalctl --user -u lemmarium-node -f"
        };
        eprintln!(
            "[lemmarium-node join] Daemon started (network={}, archive={}, config={}, genesis_hash={}).\n  Watch logs:   {logs_cmd}\n  Local status: lemmarium-cli status --rpc http://127.0.0.1:31416",
            network_arg_str(args.network),
            args.archive,
            node_json_path.display(),
            hex::encode(genesis.genesis_hash()),
        );
        return Ok(JoinExecution::DaemonStarted);
    }

    let existing_cfg = {
        let p = cfg_dir.join("node.json");
        if p.is_file() {
            load_node_config_file(&p)?
        } else {
            let mut base = NodeConfigFile::default();
            base.verifier.use_bwrap = Some(cfg!(target_os = "linux"));
            base.verifier.use_cgroup = Some(cfg!(target_os = "linux"));
            base
        }
    };

    let bind = args
        .bind
        .or(existing_cfg.listen.p2p_udp)
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 31415));
    let rpc_listen = args
        .rpc_listen
        .or(existing_cfg.listen.rpc)
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31416));
    let admin_listen = args
        .admin_listen
        .or(existing_cfg.listen.admin)
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31417));

    let mut overlay = Cli::default_empty();
    overlay.data_dir = Some(layout.data_dir.clone());
    overlay.network = Some(args.network);
    overlay.genesis = Some(genesis_path);
    overlay.genesis_goals = genesis_goals_path;
    overlay.bootstrap = Some(local_bootstrap);
    overlay.bind = Some(bind);
    overlay.storage_mode = Some(if args.archive {
        StorageModeArg::Archive
    } else {
        StorageModeArg::Hot
    });
    overlay.archive = args.archive;
    overlay.reward_wallet = args.reward_wallet.clone();
    overlay.key_alg = Some(KeyAlgArg::Mldsa44);
    overlay.serve_snapshots = args.archive;
    overlay.serve_catalog = true;
    overlay.rpc_listen = Some(rpc_listen);
    overlay.admin_listen = Some(admin_listen);
    overlay.metrics_listen = args.metrics_listen;
    overlay.verifier = Some(VerifierBackendArg::Sandbox);
    overlay.harness_dir = layout.harness_dir.is_dir().then_some(layout.harness_dir);
    overlay.foundation_dir = layout
        .foundation_dir
        .is_dir()
        .then_some(layout.foundation_dir);
    overlay.preflight = Some(!args.skip_preflight);
    overlay.status_out = Some(layout.data_dir.join("status.json"));

    let runtime_cfg = merge_cli_and_file_config(&overlay, existing_cfg);
    Ok(JoinExecution::Foreground(Box::new(runtime_cfg)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_cli::init_network::{InitDevnetArgs, run_init_devnet_cli};
    use clap::Parser;
    use std::sync::atomic::{AtomicU64, Ordering};

    static JOIN_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_join_dir(tag: &str) -> PathBuf {
        let n = JOIN_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_join_test_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn join_subcommand_parses_and_resolves_local_genesis_with_hash_pin() {
        let dir = temp_join_dir("local_gen");
        let ceremony_out = dir.join("ceremony");
        let manifest = run_init_devnet_cli(&InitDevnetArgs {
            entrypoint: "seed0.devnet.lemmarium.invalid".into(),
            manifest: None,
            manifest_sha256: None,
            foundation: "mathlib-v4.36.0".into(),
            nodes: 4,
            archives: 2,
            single_node: false,
            block_time: 60,
            goals_dir: None,
            rpc_url: None,
            mathlib_mirror: None,
            no_public_relays: false,
            out: ceremony_out.clone(),
            force: false,
        })
        .unwrap();

        let cfg_dir = dir.join("cfg");
        let data_dir = dir.join("data");
        let cli = Cli::try_parse_from([
            "lemmarium-node",
            "join",
            "--network",
            "devnet",
            "--archive",
            "--genesis-dir",
            ceremony_out.join("genesis").to_str().unwrap(),
            "--genesis-hash",
            &manifest.genesis_hash,
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .expect("join CLI must parse cleanly");

        let join_args = match cli.command {
            Some(crate::node_cli::NodeCommand::Join(a)) => a,
            other => panic!("expected Join subcommand, got {other:?}"),
        };

        let exec = prepare_join_execution(&join_args).expect("join plan must succeed");
        match exec {
            JoinExecution::Foreground(run_cli) => {
                assert_eq!(run_cli.network, NetworkArg::Devnet);
                assert!(run_cli.is_archive());
                assert_eq!(run_cli.bind.port(), 31415);
                assert_eq!(run_cli.rpc_listen.unwrap().port(), 31416);
                assert_eq!(run_cli.admin_listen.unwrap().port(), 31417);
                assert!(run_cli.genesis.as_ref().unwrap().is_file());
                assert!(run_cli.bootstrap.as_ref().unwrap().is_file());
            }
            JoinExecution::DaemonStarted => panic!("expected foreground plan"),
        }

        // Wrong genesis_hash MUST fail closed!
        let mut bad_args = join_args.clone();
        bad_args.genesis_hash = Some("00".repeat(32));
        let err = prepare_join_execution(&bad_args)
            .err()
            .expect("wrong genesis_hash must fail closed");
        assert!(err.contains("SECURITY VIOLATION"));

        // SHA256SUMS parser handles standard & binary-mode entries
        let sums = parse_sha256sums(&format!(
            "# comment\n{}  genesis.cbor\n{} *bootstrap.toml\n",
            "aa".repeat(32),
            "bb".repeat(32)
        ))
        .unwrap();
        assert_eq!(sums.get("genesis.cbor").unwrap(), &"aa".repeat(32));
        assert_eq!(sums.get("bootstrap.toml").unwrap(), &"bb".repeat(32));

        // Verify `update_node_config_and_env` persists node.json + node.env overrides (`--daemon`)
        let mut daemon_args = join_args.clone();
        daemon_args.bind = Some("0.0.0.0:31515".parse().unwrap());
        daemon_args.rpc_listen = Some("127.0.0.1:31516".parse().unwrap());
        daemon_args.admin_listen = Some("127.0.0.1:31517".parse().unwrap());
        daemon_args.metrics_listen = Some("127.0.0.1:31518".parse().unwrap());
        daemon_args.reward_wallet = Some("11".repeat(32));
        daemon_args.skip_preflight = true;
        let layout = resolve_node_layout(&daemon_args);
        let (node_json_path, env_path) = update_node_config_and_env(
            &cfg_dir,
            &daemon_args,
            &layout,
            &cfg_dir.join("genesis.cbor"),
            Some(&cfg_dir.join("genesis-goals.cbor.zst")),
            &cfg_dir.join("bootstrap.toml"),
        )
        .unwrap();
        let saved_cfg = load_node_config_file(&node_json_path).unwrap();
        assert_eq!(saved_cfg.listen.p2p_udp, Some("0.0.0.0:31515".parse().unwrap()));
        assert_eq!(saved_cfg.listen.rpc, Some("127.0.0.1:31516".parse().unwrap()));
        assert_eq!(saved_cfg.listen.admin, Some("127.0.0.1:31517".parse().unwrap()));
        assert_eq!(saved_cfg.listen.metrics, Some("127.0.0.1:31518".parse().unwrap()));
        assert_eq!(saved_cfg.bundles.serve_snapshots, Some(true));
        assert_eq!(saved_cfg.reward_wallet.as_deref(), Some("11".repeat(32).as_str()));
        assert_eq!(saved_cfg.preflight, Some(false));
        let env_txt = fs::read_to_string(&env_path).unwrap();
        assert!(env_txt.contains("LEMMARIUM_CONFIG="));

        let _ = fs::remove_dir_all(&dir);
    }
}
