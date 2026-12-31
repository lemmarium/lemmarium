//! Binary-private CLI argument definitions, validation, and verifier builder for `lemmarium-node`.

pub(crate) mod cluster;
pub(crate) mod config;
pub(crate) mod doctor;
pub(crate) mod init_network;
pub(crate) mod join;
pub(crate) mod keys;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use lemmarium_crypto::{Hash32, WalletId};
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
pub(crate) enum KeyAlgArg {
    Mldsa44,
    Ed25519,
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
    /// Generate or inspect declarative `node.json` configuration (`init`, `show`)
    Config(config::ConfigArgs),
    /// Verify host hardware, Linux bwrap+seccomp/cgroup v2 sandbox, Lean 4.36.0 & Stripped Mathlib readiness
    Doctor(doctor::DoctorArgs),
    /// Generate or inspect persistent 0600 node identity keys and export public-only ceremony descriptor
    Keygen(init_network::KeygenArgs),
    /// Generate verified SPEC-01 genesis.cbor, genesis.json, genesis-goals.cbor.zst, and bootstrap.toml
    InitNetwork(init_network::InitNetworkArgs),
    /// One-line Devnet ceremony: auto-generates 4-node genesis, single-entrypoint bootstrap.toml, and separated 0600 keys/
    InitDevnet(init_network::InitDevnetArgs),
    /// Manually join a Lemmarium network using installed foundation/harness/keys (auto-fetches verified public genesis from r2.lemmarium.org if missing)
    Join(join::JoinArgs),
}

#[derive(Parser, Debug)]
#[command(
    name = "lemmarium-node",
    version,
    about = "Lemmarium consensus, Archive DA, Public JSON-RPC 2.0 / WS, and Local Admin node daemon"
)]
pub(crate) struct Cli {
    /// Optional operator utility subcommand (`config`, `join`, `doctor`, `keygen`, `init-network`, `init-devnet`)
    #[command(subcommand)]
    pub(crate) command: Option<NodeCommand>,

    /// Path to declarative JSON node configuration (`node.json`); auto-loads `<data_dir>/node.json` if omitted
    #[arg(short = 'c', long)]
    pub(crate) config: Option<PathBuf>,

    // -----------------------------------------------------------------------
    // Core Identity, Network & Storage (`SPEC-01 / SPEC-03 / SPEC-04`)
    // -----------------------------------------------------------------------
    /// Persistent data directory (SQLite state, WAL, archive sectors, bundles, keys, webui.token; default `./lemmarium-data`)
    #[arg(long)]
    pub(crate) data_dir: Option<PathBuf>,

    /// Target Lemmarium network (`devnet`, `testnet`, `mainnet`; default `devnet`)
    #[arg(long, value_enum)]
    pub(crate) network: Option<NetworkArg>,

    /// Path to `genesis.json` (`SPEC-01 §5.1`) or canonical CBOR `genesis.cbor` (required for multi-node join without `--cluster`)
    #[arg(long)]
    pub(crate) genesis: Option<PathBuf>,

    /// Optional path to `genesis-goals.cbor.zst` seed goals archive
    #[arg(long)]
    pub(crate) genesis_goals: Option<PathBuf>,

    /// Optional path to `bootstrap.toml` (`SPEC-01 §5.3`, multi-address + relay signaling)
    #[arg(long)]
    pub(crate) bootstrap: Option<PathBuf>,

    /// Optional path to `SPEC-04 §4.2` 6-field social-recovery `recovery.toml` (activates at `halt_block`)
    #[arg(long)]
    pub(crate) recovery: Option<PathBuf>,

    /// Optional path to `SPEC-01 §3.3` ordered canonical CBOR `recovery_bundle.cbor` (`Vec<RecoveryTuple>`)
    #[arg(long)]
    pub(crate) recovery_bundle: Option<PathBuf>,

    /// Local UDP bind address for QUIC BBRv3 P2P transport (default `127.0.0.1:31415`; use `:0` for ephemeral port)
    #[arg(long)]
    pub(crate) bind: Option<SocketAddr>,

    /// Historical source retention mode (`hot` bounded LRU cache vs `archive` permanent DA + Pack Sectors)
    #[arg(long, value_enum)]
    pub(crate) storage_mode: Option<StorageModeArg>,

    /// Shorthand alias for `--storage-mode archive`
    #[arg(long)]
    pub(crate) archive: bool,

    /// 32-byte `WalletId` hex address receiving block/committee/archive rewards (NEVER accepts private keys!)
    #[arg(long)]
    pub(crate) reward_wallet: Option<String>,

    /// Signature algorithm used when generating a new persistent `<data_dir>/keys/node.key.json`
    #[arg(long, value_enum)]
    pub(crate) key_alg: Option<KeyAlgArg>,

    // -----------------------------------------------------------------------
    // Sync & Rolling Checkpoint Bundles (`SPEC-03 §3` & `SPEC-05 §2.1, §4.2`)
    // -----------------------------------------------------------------------
    /// Initial synchronization strategy (`full` genesis replay vs `checkpoint` snapshot anchor;
    /// note: `checkpoint` fails closed until automated remote snapshot download is wired in Phase 4)
    #[arg(long, value_enum)]
    pub(crate) sync_mode: Option<SyncModeArg>,

    /// Trusted checkpoint anchor `<height>:<manifest_sha256_hex>` (required with `--sync-mode checkpoint`)
    #[arg(long)]
    pub(crate) trusted_checkpoint: Option<String>,

    /// Enable rolling `state` (plus `goals` & `stubs`) checkpoint bundle serving (`GET /bundles/...`)
    #[arg(long)]
    pub(crate) serve_snapshots: bool,

    /// Enable rolling `goals` & `stubs` zero-trust catalog bundle serving (`GET /bundles/...`)
    #[arg(long)]
    pub(crate) serve_catalog: bool,

    /// Export initial checkpoint bundles for enabled kinds as soon as block height >= 1
    #[arg(long)]
    pub(crate) export_bundles_on_start: bool,

    // -----------------------------------------------------------------------
    // Public RPC & Physically Isolated Local Admin (`SPEC-05 §2.1 & §6`)
    // -----------------------------------------------------------------------
    /// Bind address for Public 4-route JSON-RPC 2.0 + WebSocket server (zero `admin_*` routes!)
    #[arg(long)]
    pub(crate) rpc_listen: Option<SocketAddr>,

    /// Bind address for physically isolated Local Admin JSON-RPC 2.0 server (MUST be 127.0.0.1 / ::1;
    /// writes startup 256-bit Bearer token ONLY to `<data_dir>/webui.token` and never logs it)
    #[arg(long)]
    pub(crate) admin_listen: Option<SocketAddr>,

    /// Optional bind address for Prometheus `/metrics` exporter (recommended loopback e.g. `127.0.0.1:31418`)
    #[arg(long)]
    pub(crate) metrics_listen: Option<SocketAddr>,

    // -----------------------------------------------------------------------
    // Devnet & Verifier Paths (fine-grained numeric tuning lives in `node.json`)
    // -----------------------------------------------------------------------
    /// Boot an immediate standalone 1-node Devnet (`allow_single_node_bootstrap = true`, `block_duration_sec = 2`, persisted keys)
    #[arg(long)]
    pub(crate) devnet_single_node: bool,

    /// Proof verification backend (`mock` [devnet only], `sandbox` [real Lean 4.36.0],
    /// `shadow-nanoda`, `shadow`; defaults to `sandbox` on `mainnet`/`testnet`, `mock` on `devnet`)
    #[arg(long, value_enum)]
    pub(crate) verifier: Option<VerifierBackendArg>,

    /// Path to Lemmarium Lean 4.36.0 harness directory (contains `verifier/cli.py`, defaults to `LEMMARIUM_HARNESS_DIR` or `./harness`)
    #[arg(long)]
    pub(crate) harness_dir: Option<PathBuf>,

    /// Path to packaged Stripped Mathlib + Harness foundation root (`LEMMARIUM_FOUNDATION_DIR`)
    #[arg(long)]
    pub(crate) foundation_dir: Option<PathBuf>,

    /// Run `lemmarium-node doctor` preflight readiness checks before starting the daemon (fails closed; accepts `=false` to override `node.json`)
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub(crate) preflight: Option<bool>,

    /// Periodically atomically write JSON `NodeMetricsSnapshot` to this path
    #[arg(long)]
    pub(crate) status_out: Option<PathBuf>,

    // -----------------------------------------------------------------------
    // Multi-Process WAN Stress Cluster Mode (`scripts/wsl_netns_*wan_stress.sh`)
    // -----------------------------------------------------------------------
    /// Run in deterministic multi-process cluster mode from a `cluster.json` file
    #[arg(long)]
    pub(crate) cluster: Option<PathBuf>,

    /// Node index inside `--cluster` JSON (required with `--cluster` unless `--gen-heavy-body` is set)
    #[arg(long)]
    pub(crate) index: Option<usize>,

    /// Pre-generated canonical CBOR heavy `BlockBody` file (cluster mode)
    #[arg(long)]
    pub(crate) heavy_body_file: Option<PathBuf>,

    /// Pre-generate shared heavy ML-DSA-44 `BlockBody` CBOR once from `--cluster` and exit
    #[arg(long)]
    pub(crate) gen_heavy_body: Option<PathBuf>,

    /// Disable full-cluster directory pre-seeding in `--cluster` mode (only seed each node's
    /// sparse `gossip_bootstrap` + `peers` so the remaining peers are discovered cold via PeerDir, `#32`)
    #[arg(long)]
    pub(crate) cold_discovery: bool,
}

impl Cli {
    pub(crate) fn default_empty() -> Self {
        Self {
            command: None,
            config: None,
            data_dir: None,
            network: None,
            genesis: None,
            genesis_goals: None,
            bootstrap: None,
            recovery: None,
            recovery_bundle: None,
            bind: None,
            storage_mode: None,
            archive: false,
            reward_wallet: None,
            key_alg: None,
            sync_mode: None,
            trusted_checkpoint: None,
            serve_snapshots: false,
            serve_catalog: false,
            export_bundles_on_start: false,
            rpc_listen: None,
            admin_listen: None,
            metrics_listen: None,
            devnet_single_node: false,
            verifier: None,
            harness_dir: None,
            foundation_dir: None,
            preflight: None,
            status_out: None,
            cluster: None,
            index: None,
            heavy_body_file: None,
            gen_heavy_body: None,
            cold_discovery: false,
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

pub(crate) fn resolve_harness_dir(cli_opt: Option<&Path>) -> PathBuf {
    if let Some(p) = cli_opt {
        return p.to_path_buf();
    }
    if let Ok(env_p) = std::env::var("LEMMARIUM_HARNESS_DIR")
        && !env_p.trim().is_empty()
    {
        return PathBuf::from(env_p);
    }
    let cwd_harness = PathBuf::from("harness");
    if cwd_harness.join("verifier").join("cli.py").is_file() {
        return cwd_harness;
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        for cand in [
            exe_dir.join("harness"),
            exe_dir.parent().map(|p| p.join("harness")).unwrap_or_default(),
        ] {
            if !cand.as_os_str().is_empty() && cand.join("verifier").join("cli.py").is_file() {
                return cand;
            }
        }
    }
    cwd_harness
}

pub(crate) fn resolve_foundation_dir(cli_opt: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = cli_opt {
        return Some(p.to_path_buf());
    }
    if let Ok(env_p) = std::env::var("LEMMARIUM_FOUNDATION_DIR")
        && !env_p.trim().is_empty()
    {
        return Some(PathBuf::from(env_p));
    }
    None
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
        VerifierBackendArg::Mock => return Ok(Arc::new(MockVerifier::new())),
        VerifierBackendArg::Sandbox => HarnessBackend::Sandbox,
        VerifierBackendArg::ShadowNanoda => HarnessBackend::ShadowNanoda,
        VerifierBackendArg::Shadow => HarnessBackend::Shadow,
    };
    let harness_dir = resolve_harness_dir(cfg.harness_dir.as_deref());
    let mut ipc_cfg = HarnessIpcConfig::new(backend, harness_dir);
    ipc_cfg.python_bin = cfg.python_bin.clone();
    ipc_cfg.use_bwrap = cfg.effective_use_bwrap();
    ipc_cfg.use_cgroup = cfg.effective_use_cgroup();
    ipc_cfg.foundation_dir = resolve_foundation_dir(cfg.foundation_dir.as_deref());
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
            "SECURITY VIOLATION: admin listen address MUST bind a loopback address (127.0.0.1 / ::1), got {admin_addr}"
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
    let reward_wallet = match &cfg.reward_wallet {
        Some(hex_str) => Some(parse_hash32_str(hex_str.trim(), "--reward-wallet")?),
        None => None,
    };
    let trusted_cp = match &cfg.trusted_checkpoint {
        Some(raw) => Some(parse_trusted_checkpoint(raw)?),
        None => None,
    };
    if cfg.sync_mode == SyncModeArg::Checkpoint {
        if trusted_cp.is_none() {
            return Err(
                "--sync-mode checkpoint requires --trusted-checkpoint <height>:<manifest_sha256_hex>"
                    .into(),
            );
        }
        return Err(
            "--sync-mode checkpoint remote snapshot download wiring is pending Phase 4; \
             refusing to silently fall back to full sync (use --sync-mode full or LiveP2pNode::import_snapshot)"
                .into(),
        );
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
        NodeConfigFile, NodeRuntimeTuningConfig, NodeVerifierConfig, load_node_config_file,
        merge_cli_and_file_config, resolve_runtime_config, save_node_config_file,
    };
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NODE_CLI_TEST_CTR: AtomicU64 = AtomicU64::new(0);

    fn temp_cfg_dir(tag: &str) -> PathBuf {
        let n = NODE_CLI_TEST_CTR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_node_cfg_test_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn production_networks_reject_mock_verifier_and_default_to_sandbox() {
        for net in ["mainnet", "testnet"] {
            let cli_mock =
                Cli::try_parse_from(["lemmarium-node", "--network", net, "--verifier", "mock"])
                    .unwrap();
            let cfg_mock = resolve_runtime_config(&cli_mock).unwrap();
            let err = validate_early_config(&cfg_mock)
                .err()
                .expect("mock must fail");
            assert!(
                err.contains("SECURITY VIOLATION") && err.contains("mock"),
                "unexpected error for {net}: {err}"
            );

            let cli_default = Cli::try_parse_from(["lemmarium-node", "--network", net]).unwrap();
            let cfg_default = resolve_runtime_config(&cli_default).unwrap();
            assert_eq!(cfg_default.effective_verifier(), VerifierBackendArg::Sandbox);
            #[cfg(target_os = "linux")]
            {
                assert!(cfg_default.effective_use_bwrap());
                assert!(cfg_default.effective_use_cgroup());
            }

            let file_no_bwrap = NodeConfigFile {
                network: Some(if net == "mainnet" {
                    NetworkArg::Mainnet
                } else {
                    NetworkArg::Testnet
                }),
                verifier: NodeVerifierConfig {
                    backend: Some(VerifierBackendArg::Sandbox),
                    use_bwrap: Some(false),
                    ..Default::default()
                },
                ..Default::default()
            };
            let cfg_no_bwrap = merge_cli_and_file_config(&Cli::default_empty(), file_no_bwrap);
            assert!(!cfg_no_bwrap.effective_use_bwrap());
            let err_bwrap = build_verifier_from_config(&cfg_no_bwrap)
                .err()
                .expect("disabling bwrap on production must fail closed");
            assert!(err_bwrap.contains("SECURITY VIOLATION"));

            let file_no_cgroup = NodeConfigFile {
                network: Some(if net == "mainnet" {
                    NetworkArg::Mainnet
                } else {
                    NetworkArg::Testnet
                }),
                verifier: NodeVerifierConfig {
                    backend: Some(VerifierBackendArg::Sandbox),
                    use_cgroup: Some(false),
                    ..Default::default()
                },
                ..Default::default()
            };
            let cfg_no_cgroup = merge_cli_and_file_config(&Cli::default_empty(), file_no_cgroup);
            assert!(!cfg_no_cgroup.effective_use_cgroup());
            let err_cg = build_verifier_from_config(&cfg_no_cgroup)
                .err()
                .expect("disabling cgroup on production must fail closed");
            assert!(err_cg.contains("SECURITY VIOLATION"));
        }
    }

    #[test]
    fn verify_lanes_defaults_to_serial_one_and_validates_bounds_from_node_json() {
        let cli_default = Cli::try_parse_from(["lemmarium-node"]).unwrap();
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
            let cfg_bad = merge_cli_and_file_config(&Cli::default_empty(), file_bad);
            assert!(validate_early_config(&cfg_bad).is_err());
        }

        let file_two = NodeConfigFile {
            verifier: NodeVerifierConfig {
                verify_lanes: Some(2),
                ..Default::default()
            },
            ..Default::default()
        };
        let cfg_two = merge_cli_and_file_config(&Cli::default_empty(), file_two);
        assert_eq!(cfg_two.verify_lanes, 2);
        assert!(validate_early_config(&cfg_two).is_ok());
    }

    #[test]
    fn devnet_defaults_to_mock_and_checkpoint_sync_mode_fails_closed() {
        let cli_dev = Cli::try_parse_from(["lemmarium-node", "--network", "devnet"]).unwrap();
        let cfg_dev = resolve_runtime_config(&cli_dev).unwrap();
        assert_eq!(cfg_dev.effective_verifier(), VerifierBackendArg::Mock);
        assert!(validate_early_config(&cfg_dev).is_ok());

        let cp_anchor = format!("10:{}", "ab".repeat(32));
        let cli_cp = Cli::try_parse_from([
            "lemmarium-node",
            "--sync-mode",
            "checkpoint",
            "--trusted-checkpoint",
            &cp_anchor,
        ])
        .unwrap();
        let cfg_cp = resolve_runtime_config(&cli_cp).unwrap();
        let err = validate_early_config(&cfg_cp)
            .err()
            .expect("--sync-mode checkpoint must fail closed");
        assert!(err.contains("Phase 4"), "unexpected error: {err}");
    }

    #[test]
    fn default_round_timeout_matches_spec_01_and_allows_local_node_json_override() {
        let cli_default = Cli::try_parse_from(["lemmarium-node"]).unwrap();
        let cfg_default = resolve_runtime_config(&cli_default).unwrap();
        assert_eq!(cfg_default.round_timeout_ms, 8_000);

        for net in ["devnet", "testnet", "mainnet"] {
            let cli_net = Cli::try_parse_from(["lemmarium-node", "--network", net]).unwrap();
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
        let cfg_override = merge_cli_and_file_config(&Cli::default_empty(), file_override);
        assert_eq!(cfg_override.round_timeout_ms, 12_000);
        assert!(validate_early_config(&cfg_override).is_ok());

        // Out-of-range round_timeout_ms must fail closed
        for bad in [50u64, 60_001u64] {
            let file_bad = NodeConfigFile {
                runtime: NodeRuntimeTuningConfig {
                    round_timeout_ms: Some(bad),
                    ..Default::default()
                },
                ..Default::default()
            };
            let cfg_bad = merge_cli_and_file_config(&Cli::default_empty(), file_bad);
            assert!(validate_early_config(&cfg_bad).is_err());
        }
    }

    #[test]
    fn node_json_rejects_unknown_fields_including_genesis_locked_block_interval() {
        let dir = temp_cfg_dir("deny_unknown");
        let bad_path = dir.join("bad.json");
        std::fs::write(
            &bad_path,
            r#"{ "runtime": { "block_interval_ms": 1000 } }"#,
        )
        .unwrap();
        let err = load_node_config_file(&bad_path)
            .expect_err("block_interval_ms is genesis-locked and must be rejected in node.json");
        assert!(err.contains("unknown field"));

        let good_path = dir.join("node.json");
        let tmpl = NodeConfigFile::starter_template(NetworkArg::Devnet, true);
        save_node_config_file(&good_path, &tmpl).unwrap();
        let loaded = load_node_config_file(&good_path).unwrap();
        assert_eq!(loaded, tmpl);

        // CLI explicit flags override node.json
        let cli = Cli::try_parse_from([
            "lemmarium-node",
            "--config",
            good_path.to_str().unwrap(),
            "--network",
            "testnet",
            "--rpc-listen",
            "127.0.0.1:39999",
        ])
        .unwrap();
        let merged = resolve_runtime_config(&cli).unwrap();
        assert_eq!(merged.network, NetworkArg::Testnet);
        assert_eq!(
            merged.rpc_listen,
            Some("127.0.0.1:39999".parse::<SocketAddr>().unwrap())
        );
        assert_eq!(merged.hot_cache_mib, Some(512));

        // Stripped numeric/tuning flags must no longer parse on CLI
        for removed in [
            "--block-interval-ms",
            "--round-timeout-ms",
            "--verify-lanes",
            "--bundle-interval",
            "--bundle-chunk-bytes",
            "--hot-cache-mib",
            "--use-bwrap",
            "--use-cgroup",
            "--python-bin",
            "--export-profile",
            "--max-height",
            "--max-run-secs",
            "--worker-threads",
        ] {
            assert!(
                Cli::try_parse_from(["lemmarium-node", removed, "1"]).is_err(),
                "removed flag '{removed}' must no longer be accepted on CLI"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
