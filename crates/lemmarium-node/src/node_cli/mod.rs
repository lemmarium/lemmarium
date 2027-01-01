//! Binary-private CLI argument definitions, validation, and verifier builder for `lemmarium-node`.

pub(crate) mod cluster;
pub(crate) mod config;
pub(crate) mod doctor;
pub(crate) mod init;
pub(crate) mod keygen;

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use lemmarium_crypto::{Hash32, WalletId};
pub(crate) use lemmarium_node::cli_support::KeyAlgArg;
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_protocol::snapshot::MAX_SNAPSHOT_CHUNK_BYTES;
use lemmarium_protocol::types::Network;
use lemmarium_verifier::{
    HarnessBackend, HarnessIpcConfig, HarnessIpcVerifier, MockVerifier, ProofVerifier,
};
use serde::{Deserialize, Serialize};

use self::config::{
    MAX_ROUND_TIMEOUT_MS, MIN_ROUND_TIMEOUT_MS, NodeRuntimeConfig,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum NetworkArg {
    Devnet,
    Testnet,
    Mainnet,
}

impl From<NetworkArg> for Network {
    fn from(v: NetworkArg) -> Self {
        match v {
            NetworkArg::Devnet => Network::Devnet,
            NetworkArg::Testnet => Network::Testnet,
            NetworkArg::Mainnet => Network::Mainnet,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum StorageModeArg {
    Hot,
    Archive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum SyncModeArg {
    Full,
    Checkpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum VerifierBackendArg {
    Mock,
    Sandbox,
    ShadowNanoda,
    Shadow,
}

#[derive(Subcommand, Debug)]
pub(crate) enum NodeCommand {
    /// Initialize `<home>` (`config/`, `keys/`, `data/`): fetch & verify public genesis, write `node.json`, ensure `0600` keys & export `node.pub.json`
    Init(init::InitArgs),
    /// Generate or inspect `<home>/config/node.json` configuration (`init`, `show`)
    Config(config::ConfigArgs),
    /// Verify host hardware, Linux bwrap+seccomp/cgroup v2 sandbox, Lean 4.36.0 & Stripped Mathlib readiness
    Doctor(doctor::DoctorArgs),
    /// Generate or inspect persistent `0600` `<home>/keys/node.key.json` and export public ceremony descriptor
    Keygen(keygen::KeygenArgs),
    /// Internal multi-process WAN cluster benchmark runner (local netns WAN stress harness)
    #[command(hide = true)]
    Cluster(cluster::ClusterArgs),
}

#[derive(Parser, Debug)]
#[command(
    name = "lemmarium-node",
    version,
    about = "Lemmarium consensus, Archive DA, Public JSON-RPC 2.0 / WS, and Local Admin node daemon"
)]
pub(crate) struct Cli {
    /// Optional operator utility subcommand (`init`, `config`, `doctor`, `keygen`)
    #[command(subcommand)]
    pub(crate) command: Option<NodeCommand>,

    /// Structured node home directory (`config/`, `keys/`, `data/`;
    /// defaults to `$LEMMARIUM_HOME`, `/var/lib/lemmarium` for root, or `~/.lemmarium/node`)
    #[arg(long)]
    pub(crate) home: Option<PathBuf>,

    /// Target Lemmarium network (`devnet`, `testnet`, `mainnet`; overrides `config/node.json`)
    #[arg(short = 'n', long, value_enum)]
    pub(crate) network: Option<NetworkArg>,

    /// Shorthand override for Archive DA mode (`storage_mode = "archive"`)
    #[arg(long)]
    pub(crate) archive: bool,

    /// Boot an immediate standalone 1-node Devnet (`allow_single_node_bootstrap = true`, `block_duration_sec = 60`, `blocks_per_epoch = 60`, persisted into `<home>/config/genesis.cbor`)
    #[arg(long)]
    pub(crate) devnet_single_node: bool,

    /// Initial synchronization strategy (`full` genesis replay vs `checkpoint` verified state snapshot)
    #[arg(long, value_enum)]
    pub(crate) sync_mode: Option<SyncModeArg>,

    /// Trusted checkpoint anchor `<height>:<manifest_sha256_hex>` (required with `--sync-mode checkpoint`)
    #[arg(long)]
    pub(crate) trusted_checkpoint: Option<String>,

    /// Optional public RPC base URL serving `/bundles/state/{height}/chunk/{index}` for `--sync-mode checkpoint`
    /// (defaults to `bootstrap.toml` `default_rpc_urls`)
    #[arg(long)]
    pub(crate) checkpoint_url: Option<String>,

    /// Devnet-only opt-in fault-injection marker for controlled dispute/slashing experiments
    /// (strictly forbidden on Testnet/Mainnet; NEVER enable on honest validators)
    #[arg(long, hide = true)]
    pub(crate) devnet_fault_pass_marker: Option<String>,
}

impl Cli {
    pub(crate) fn default_empty() -> Self {
        Self {
            command: None,
            home: None,
            network: None,
            archive: false,
            devnet_single_node: false,
            sync_mode: None,
            trusted_checkpoint: None,
            checkpoint_url: None,
            devnet_fault_pass_marker: None,
        }
    }
}

pub(crate) struct ValidatedNodeArgs {
    pub(crate) reward_wallet: Option<WalletId>,
    pub(crate) trusted_checkpoint: Option<(u64, Hash32)>,
    pub(crate) verifier: Arc<dyn ProofVerifier>,
}

fn parse_trusted_checkpoint(raw: &str) -> Result<(u64, Hash32), String> {
    let (h_str, hash_str) = raw.split_once(':').ok_or_else(|| {
        "--trusted-checkpoint must use '<height>:<64-hex-manifest-sha256>' format".to_string()
    })?;
    let height: u64 = h_str
        .parse()
        .map_err(|e| format!("invalid checkpoint height '{h_str}': {e}"))?;
    if height == 0 {
        return Err("--trusted-checkpoint height must be >= 1".into());
    }
    let digest = parse_hash32_str(hash_str.trim(), "--trusted-checkpoint digest")?;
    Ok((height, digest))
}

pub(crate) fn build_verifier_from_config(
    cfg: &NodeRuntimeConfig,
) -> Result<Arc<dyn ProofVerifier>, String> {
    let network: Network = cfg.network.into();
    let effective = cfg.effective_verifier();
    if effective == VerifierBackendArg::Mock && network.is_production() {
        return Err(format!(
            "SECURITY VIOLATION: verifier.backend='mock' is strictly forbidden on {network:?} (use sandbox | shadow-nanoda | shadow)"
        ));
    }
    let backend = match effective {
        VerifierBackendArg::Mock => {
            eprintln!(
                "[WARN][SECURITY] verifier.backend='mock' explicitly enabled on {network:?}; proofs are NOT Lean-verified (inline @mock directives disabled)"
            );
            return Ok(Arc::new(MockVerifier::new_strict()));
        }
        VerifierBackendArg::Sandbox => HarnessBackend::Sandbox,
        VerifierBackendArg::ShadowNanoda => HarnessBackend::ShadowNanoda,
        VerifierBackendArg::Shadow => HarnessBackend::Shadow,
    };
    let harness_dir = cfg.layout.resolve_harness_dir(cfg.harness_dir.as_deref());
    let mut ipc_cfg = HarnessIpcConfig::new(backend, harness_dir);
    ipc_cfg.python_bin = cfg.python_bin.clone();
    ipc_cfg.use_bwrap = cfg.effective_use_bwrap();
    ipc_cfg.use_cgroup = cfg.effective_use_cgroup();
    ipc_cfg.foundation_dir = cfg
        .layout
        .resolve_foundation_dir(cfg.foundation_dir.as_deref());
    ipc_cfg.lean_bin = cfg.layout.resolve_lean_bin(None);
    // Enforce fail-closed production sandbox & cgroup isolation guard (`P3C-08`, `P3D-07`)
    ipc_cfg
        .validate_for_network(network)
        .map_err(|e| e.to_string())?;
    let ipc = HarnessIpcVerifier::new(ipc_cfg)?;
    Ok(Arc::new(ipc))
}

pub(crate) fn validate_early_config(cfg: &NodeRuntimeConfig) -> Result<ValidatedNodeArgs, String> {
    if let Some(admin_addr) = cfg.admin_listen
        && !admin_addr.ip().is_loopback()
    {
        return Err(format!(
            "SECURITY VIOLATION: listen.admin MUST bind a loopback address (127.0.0.1 / ::1), got {admin_addr}"
        ));
    }
    if cfg.verify_lanes == 0 || cfg.verify_lanes > lemmarium_node::p2p::node::MAX_VERIFY_LANES {
        return Err(format!(
            "verifier.verify_lanes must be within 1..={}, got {}",
            lemmarium_node::p2p::node::MAX_VERIFY_LANES,
            cfg.verify_lanes
        ));
    }
    if cfg.bundle_chunk_bytes == 0 || cfg.bundle_chunk_bytes > MAX_SNAPSHOT_CHUNK_BYTES {
        return Err(format!(
            "bundles.chunk_bytes must be within 1..={MAX_SNAPSHOT_CHUNK_BYTES}, got {}",
            cfg.bundle_chunk_bytes
        ));
    }
    if !(MIN_ROUND_TIMEOUT_MS..=MAX_ROUND_TIMEOUT_MS).contains(&cfg.round_timeout_ms) {
        return Err(format!(
            "runtime.round_timeout_ms must be within {MIN_ROUND_TIMEOUT_MS}..={MAX_ROUND_TIMEOUT_MS}, got {}",
            cfg.round_timeout_ms
        ));
    }
    if cfg.worker_threads == Some(0) {
        return Err("runtime.worker_threads must be >= 1 when specified".into());
    }
    if cfg.devnet_single_node && cfg.network != NetworkArg::Devnet {
        return Err("--devnet-single-node is ONLY allowed with --network devnet".into());
    }
    if let Some(ref marker) = cfg.devnet_fault_pass_marker {
        if cfg.network != NetworkArg::Devnet {
            return Err(format!(
                "SECURITY VIOLATION: devnet_fault_pass_marker is strictly forbidden on {:?}",
                cfg.network
            ));
        }
        if marker.trim().is_empty() {
            return Err("devnet_fault_pass_marker must not be empty".into());
        }
    }
    let reward_wallet = match &cfg.reward_wallet {
        Some(hex_str) => {
            let parsed = parse_hash32_str(hex_str.trim(), "reward_wallet")?;
            if parsed == [0u8; 32] {
                return Err(
                    "reward_wallet cannot be the all-zero burn address; pass a real WalletId from `lemmarium-cli wallet new`".into(),
                );
            }
            Some(parsed)
        }
        None => None,
    };
    let trusted_cp = match &cfg.trusted_checkpoint {
        Some(raw) => Some(parse_trusted_checkpoint(raw)?),
        None => None,
    };
    let network: Network = cfg.network.into();
    if let Some(ref url) = cfg.checkpoint_url {
        lemmarium_node::snapshot::fetch::validate_checkpoint_base_url(url, network)?;
    }
    if cfg.sync_mode == SyncModeArg::Checkpoint {
        if trusted_cp.is_none() {
            return Err(
                "--sync-mode checkpoint requires --trusted-checkpoint <height>:<manifest_sha256_hex>"
                    .into(),
            );
        }
        if cfg.is_archive() {
            return Err(
                "--sync-mode checkpoint is incompatible with --archive (storage_mode='archive'): \
                 Archive DA nodes require full historical blocks and shards via --sync-mode full"
                    .into(),
            );
        }
        if cfg.devnet_single_node {
            return Err(
                "--sync-mode checkpoint cannot be combined with --devnet-single-node".into(),
            );
        }
    }
    let verifier = build_verifier_from_config(cfg)?;
    Ok(ValidatedNodeArgs {
        reward_wallet,
        trusted_checkpoint: trusted_cp,
        verifier,
    })
}

#[cfg(test)]
mod tests {
    use super::config::{
        NodeConfigFile, NodeHomeLayout, NodeRuntimeTuningConfig, NodeVerifierConfig,
        load_node_config_file, merge_cli_and_file_config, resolve_runtime_config,
        save_node_config_file,
    };
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NODE_CLI_TEST_CTR: AtomicU64 = AtomicU64::new(0);

    fn temp_home_dir(tag: &str) -> PathBuf {
        let n = NODE_CLI_TEST_CTR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_node_home_test_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn production_networks_reject_mock_verifier_and_default_to_sandbox() {
        let home = temp_home_dir("prod");
        let layout = NodeHomeLayout::from_home(&home);
        for (net, net_arg) in [
            ("mainnet", NetworkArg::Mainnet),
            ("testnet", NetworkArg::Testnet),
        ] {
            let file_mock = NodeConfigFile {
                network: Some(net_arg),
                verifier: NodeVerifierConfig {
                    backend: Some(VerifierBackendArg::Mock),
                    ..Default::default()
                },
                ..Default::default()
            };
            let cfg_mock =
                merge_cli_and_file_config(layout.clone(), &Cli::default_empty(), file_mock);
            let err = validate_early_config(&cfg_mock)
                .err()
                .expect("mock must fail");
            assert!(
                err.contains("SECURITY VIOLATION") && err.contains("mock"),
                "unexpected error for {net}: {err}"
            );

            let cli_default = Cli::try_parse_from([
                "lemmarium-node",
                "--home",
                home.to_str().unwrap(),
                "--network",
                net,
            ])
            .unwrap();
            let cfg_default = resolve_runtime_config(&cli_default).unwrap();
            assert_eq!(cfg_default.effective_verifier(), VerifierBackendArg::Sandbox);
            #[cfg(target_os = "linux")]
            {
                assert!(cfg_default.effective_use_bwrap());
                assert!(cfg_default.effective_use_cgroup());
            }

            let file_no_bwrap = NodeConfigFile {
                network: Some(net_arg),
                verifier: NodeVerifierConfig {
                    backend: Some(VerifierBackendArg::Sandbox),
                    use_bwrap: Some(false),
                    ..Default::default()
                },
                ..Default::default()
            };
            let cfg_no_bwrap =
                merge_cli_and_file_config(layout.clone(), &Cli::default_empty(), file_no_bwrap);
            assert!(!cfg_no_bwrap.effective_use_bwrap());
            let err_bwrap = build_verifier_from_config(&cfg_no_bwrap)
                .err()
                .expect("disabling bwrap on production must fail closed");
            assert!(err_bwrap.contains("SECURITY VIOLATION"));

            let file_no_cgroup = NodeConfigFile {
                network: Some(net_arg),
                verifier: NodeVerifierConfig {
                    backend: Some(VerifierBackendArg::Sandbox),
                    use_cgroup: Some(false),
                    ..Default::default()
                },
                ..Default::default()
            };
            let cfg_no_cgroup =
                merge_cli_and_file_config(layout.clone(), &Cli::default_empty(), file_no_cgroup);
            assert!(!cfg_no_cgroup.effective_use_cgroup());
            let err_cg = build_verifier_from_config(&cfg_no_cgroup)
                .err()
                .expect("disabling cgroup on production must fail closed");
            assert!(err_cg.contains("SECURITY VIOLATION"));
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn verify_lanes_defaults_to_serial_one_and_validates_bounds_from_node_json() {
        let home = temp_home_dir("lanes");
        let layout = NodeHomeLayout::from_home(&home);
        let cli_default =
            Cli::try_parse_from(["lemmarium-node", "--home", home.to_str().unwrap()]).unwrap();
        let cfg_default = resolve_runtime_config(&cli_default).unwrap();
        assert_eq!(cfg_default.verify_lanes, 1);
        assert!(validate_early_config(&cfg_default).is_ok());

        for bad_lanes in [0usize, 17usize] {
            let file_bad = NodeConfigFile {
                verifier: NodeVerifierConfig {
                    verify_lanes: Some(bad_lanes),
                    ..Default::default()
                },
                ..Default::default()
            };
            let cfg_bad =
                merge_cli_and_file_config(layout.clone(), &Cli::default_empty(), file_bad);
            assert!(validate_early_config(&cfg_bad).is_err());
        }

        let file_two = NodeConfigFile {
            verifier: NodeVerifierConfig {
                verify_lanes: Some(2),
                ..Default::default()
            },
            ..Default::default()
        };
        let cfg_two = merge_cli_and_file_config(layout, &Cli::default_empty(), file_two);
        assert_eq!(cfg_two.verify_lanes, 2);
        assert!(validate_early_config(&cfg_two).is_ok());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn devnet_defaults_to_sandbox_and_checkpoint_sync_mode_fails_closed() {
        let home = temp_home_dir("cp");
        let layout = NodeHomeLayout::from_home(&home);
        let cli_dev = Cli::try_parse_from([
            "lemmarium-node",
            "--home",
            home.to_str().unwrap(),
            "--network",
            "devnet",
        ])
        .unwrap();
        let cfg_dev = resolve_runtime_config(&cli_dev).unwrap();
        // I1: ALL networks (including Devnet) MUST default to Sandbox when `verifier.backend` is unset!
        assert_eq!(cfg_dev.effective_verifier(), VerifierBackendArg::Sandbox);
        assert!(validate_early_config(&cfg_dev).is_ok());

        // Explicit Devnet mock uses `MockVerifier::new_strict()` (ignores untrusted inline `@mock`).
        let file_mock = NodeConfigFile {
            network: Some(NetworkArg::Devnet),
            verifier: NodeVerifierConfig {
                backend: Some(VerifierBackendArg::Mock),
                ..Default::default()
            },
            ..Default::default()
        };
        let cfg_mock = merge_cli_and_file_config(layout, &Cli::default_empty(), file_mock);
        assert_eq!(cfg_mock.effective_verifier(), VerifierBackendArg::Mock);
        assert!(validate_early_config(&cfg_mock).is_ok());

        // `--sync-mode checkpoint` without `--trusted-checkpoint` fails closed
        let cli_cp_missing = Cli::try_parse_from([
            "lemmarium-node",
            "--home",
            home.to_str().unwrap(),
            "--sync-mode",
            "checkpoint",
        ])
        .unwrap();
        let cfg_cp_missing = resolve_runtime_config(&cli_cp_missing).unwrap();
        assert!(validate_early_config(&cfg_cp_missing).is_err());

        let cp_anchor = format!("10:{}", "ab".repeat(32));
        // `--sync-mode checkpoint` combined with `--archive` fails closed
        let cli_cp_arch = Cli::try_parse_from([
            "lemmarium-node",
            "--home",
            home.to_str().unwrap(),
            "--archive",
            "--sync-mode",
            "checkpoint",
            "--trusted-checkpoint",
            &cp_anchor,
        ])
        .unwrap();
        let cfg_cp_arch = resolve_runtime_config(&cli_cp_arch).unwrap();
        let err_arch = validate_early_config(&cfg_cp_arch)
            .err()
            .expect("--sync-mode checkpoint with --archive must fail closed");
        assert!(err_arch.contains("archive"), "unexpected error: {err_arch}");

        // Non-loopback plaintext HTTP `--checkpoint-url` fails closed
        let cli_cp_http = Cli::try_parse_from([
            "lemmarium-node",
            "--home",
            home.to_str().unwrap(),
            "--sync-mode",
            "checkpoint",
            "--trusted-checkpoint",
            &cp_anchor,
            "--checkpoint-url",
            "http://192.168.1.99:31416",
        ])
        .unwrap();
        let cfg_cp_http = resolve_runtime_config(&cli_cp_http).unwrap();
        let err_http = validate_early_config(&cfg_cp_http)
            .err()
            .expect("non-loopback plaintext http checkpoint_url must fail closed");
        assert!(
            err_http.contains("SECURITY VIOLATION"),
            "unexpected error: {err_http}"
        );

        // Valid hot node checkpoint config with HTTPS URL passes early validation
        let cli_cp_ok = Cli::try_parse_from([
            "lemmarium-node",
            "--home",
            home.to_str().unwrap(),
            "--sync-mode",
            "checkpoint",
            "--trusted-checkpoint",
            &cp_anchor,
            "--checkpoint-url",
            "https://devnet-api.lemmarium.org",
        ])
        .unwrap();
        let cfg_cp_ok = resolve_runtime_config(&cli_cp_ok).unwrap();
        let val_ok = validate_early_config(&cfg_cp_ok)
            .expect("valid hot node checkpoint config must pass validation");
        assert_eq!(val_ok.trusted_checkpoint.map(|(h, _)| h), Some(10));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn default_round_timeout_matches_spec_01_and_allows_local_node_json_override() {
        let home = temp_home_dir("rt");
        let layout = NodeHomeLayout::from_home(&home);
        for net in ["devnet", "testnet", "mainnet"] {
            let cli_net = Cli::try_parse_from([
                "lemmarium-node",
                "--home",
                home.to_str().unwrap(),
                "--network",
                net,
            ])
            .unwrap();
            let cfg_net = resolve_runtime_config(&cli_net).unwrap();
            assert_eq!(
                cfg_net.round_timeout_ms, 8_000,
                "default round_timeout_ms for {net} must match SPEC-01 §3.3 (8000 ms)"
            );
        }

        let file_override = NodeConfigFile {
            runtime: NodeRuntimeTuningConfig {
                round_timeout_ms: Some(12_000),
                ..Default::default()
            },
            ..Default::default()
        };
        let cfg_override =
            merge_cli_and_file_config(layout.clone(), &Cli::default_empty(), file_override);
        assert_eq!(cfg_override.round_timeout_ms, 12_000);
        assert!(validate_early_config(&cfg_override).is_ok());

        for bad in [50u64, 60_001u64] {
            let file_bad = NodeConfigFile {
                runtime: NodeRuntimeTuningConfig {
                    round_timeout_ms: Some(bad),
                    ..Default::default()
                },
                ..Default::default()
            };
            let cfg_bad =
                merge_cli_and_file_config(layout.clone(), &Cli::default_empty(), file_bad);
            assert!(validate_early_config(&cfg_bad).is_err());
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn home_layout_auto_discovers_config_files_and_strips_verbose_cli_flags() {
        let home = temp_home_dir("autodiscover");
        let layout = NodeHomeLayout::from_home(&home);
        std::fs::create_dir_all(&layout.config_dir).unwrap();

        // Populate structured `<home>/config/`
        let tmpl = NodeConfigFile::starter_template(NetworkArg::Devnet, false);
        save_node_config_file(&layout.node_config_path(), &tmpl).unwrap();
        assert_eq!(load_node_config_file(&layout.node_config_path()).unwrap(), tmpl);
        std::fs::write(layout.config_dir.join("genesis.json"), "{}").unwrap();
        std::fs::write(layout.config_dir.join("genesis-goals.cbor.zst"), b"stub").unwrap();
        std::fs::write(layout.config_dir.join("bootstrap.toml"), "").unwrap();

        // Unknown / genesis-locked fields still fail closed
        let bad_path = home.join("bad.json");
        std::fs::write(&bad_path, r#"{ "runtime": { "block_interval_ms": 1000 } }"#).unwrap();
        assert!(load_node_config_file(&bad_path).is_err());

        // Single `--home` discovers everything automatically and `--archive` / `--network` override
        let cli = Cli::try_parse_from([
            "lemmarium-node",
            "--home",
            home.to_str().unwrap(),
            "--network",
            "testnet",
            "--archive",
        ])
        .unwrap();
        let merged = resolve_runtime_config(&cli).unwrap();
        assert_eq!(merged.network, NetworkArg::Testnet);
        assert!(merged.is_archive());
        assert_eq!(
            merged.genesis.as_deref(),
            Some(layout.config_dir.join("genesis.json").as_path())
        );
        assert_eq!(
            merged.genesis_goals.as_deref(),
            Some(layout.config_dir.join("genesis-goals.cbor.zst").as_path())
        );
        assert_eq!(
            merged.bootstrap.as_deref(),
            Some(layout.config_dir.join("bootstrap.toml").as_path())
        );
        assert_eq!(merged.status_out, Some(layout.status_out_path()));
        assert_eq!(merged.hot_cache_mib, Some(512));

        // All legacy path/listen/tuning/cluster flags must no longer exist at top level
        for removed in [
            "--config",
            "--data-dir",
            "--genesis",
            "--genesis-goals",
            "--bootstrap",
            "--recovery",
            "--recovery-bundle",
            "--bind",
            "--rpc-listen",
            "--admin-listen",
            "--metrics-listen",
            "--storage-mode",
            "--reward-wallet",
            "--verifier",
            "--harness-dir",
            "--foundation-dir",
            "--status-out",
            "--cluster",
            "--block-interval-ms",
            "--round-timeout-ms",
            "--verify-lanes",
            "--use-bwrap",
        ] {
            assert!(
                Cli::try_parse_from(["lemmarium-node", removed, "1"]).is_err(),
                "removed flag '{removed}' must no longer be accepted on top-level CLI"
            );
        }

        // Decoupled coordinator subcommands & legacy `join` MUST no longer exist on `lemmarium-node`
        for removed_sub in ["init-devnet", "init-network", "join"] {
            assert!(
                Cli::try_parse_from(["lemmarium-node", removed_sub]).is_err(),
                "removed subcommand '{removed_sub}' must no longer be accepted on lemmarium-node"
            );
        }

        // Hidden `cluster` subcommand still parses cleanly for WAN stress scripts
        assert!(
            Cli::try_parse_from([
                "lemmarium-node",
                "cluster",
                "--spec",
                "cluster.json",
                "--index",
                "0",
                "--home",
                home.to_str().unwrap(),
            ])
            .is_ok()
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn devnet_fault_pass_marker_fails_closed_on_production_and_validates_non_empty() {
        let home = temp_home_dir("fault_marker");
        let layout = NodeHomeLayout::from_home(&home);

        // Mainnet and Testnet MUST reject `devnet_fault_pass_marker` with SECURITY VIOLATION
        for net_arg in [NetworkArg::Mainnet, NetworkArg::Testnet] {
            let file_cfg = NodeConfigFile {
                network: Some(net_arg),
                devnet_fault_pass_marker: Some("@devnet-fault-pass".into()),
                ..Default::default()
            };
            let cfg = merge_cli_and_file_config(layout.clone(), &Cli::default_empty(), file_cfg);
            let err = validate_early_config(&cfg)
                .err()
                .expect("production network must reject devnet_fault_pass_marker");
            assert!(
                err.contains("SECURITY VIOLATION") && err.contains("devnet_fault_pass_marker"),
                "unexpected error for {net_arg:?}: {err}"
            );
        }

        // Empty/whitespace marker on Devnet must fail
        let file_empty = NodeConfigFile {
            network: Some(NetworkArg::Devnet),
            devnet_fault_pass_marker: Some("   ".into()),
            ..Default::default()
        };
        let cfg_empty =
            merge_cli_and_file_config(layout.clone(), &Cli::default_empty(), file_empty);
        assert!(validate_early_config(&cfg_empty).is_err());

        // Non-empty marker on Devnet passes early config validation
        let cli_ok = Cli::try_parse_from([
            "lemmarium-node",
            "--home",
            home.to_str().unwrap(),
            "--network",
            "devnet",
            "--devnet-fault-pass-marker",
            "@devnet-fault-pass",
        ])
        .unwrap();
        let cfg_ok = resolve_runtime_config(&cli_ok).unwrap();
        assert_eq!(
            cfg_ok.devnet_fault_pass_marker.as_deref(),
            Some("@devnet-fault-pass")
        );
        assert!(validate_early_config(&cfg_ok).is_ok());

        let _ = std::fs::remove_dir_all(&home);
    }
}
