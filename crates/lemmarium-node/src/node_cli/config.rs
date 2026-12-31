//! Declarative JSON configuration (`node.json`) for `lemmarium-node`.
//!
//! Strictly separates two parameter domains:
//! 1. **Network-wide Genesis-locked parameters** (e.g., `block_duration_sec`, `export_profile`,
//!    `blocks_per_epoch`, `max_tx_cu`): derived exclusively from `GenesisConfig` / `ProtocolParams`
//!    and NEVER overridable via `node.json` or CLI.
//! 2. **Per-node locally tunable parameters** (listen addresses, storage cache, bundle export
//!    cadence/chunk sizing, Lean verifier sandbox & lanes, local BFT liveness timeout & Tokio
//!    runtime sizing): declared in strict (`deny_unknown_fields`) `node.json` so any node can
//!    adjust them locally at any time without affecting network consensus.
//!
//! Resolution precedence:
//! 1. Built-in defaults
//! 2. `node.json` (explicit `-c/--config <PATH>`, or auto-discovered `<data_dir>/node.json`)
//! 3. Explicit operational CLI flags passed on this invocation

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use lemmarium_node::bundles::{
    BundleConfig, DEFAULT_BUNDLE_INTERVAL_BLOCKS, DEFAULT_RETAINED_CHECKPOINTS,
};
use lemmarium_node::wal::atomic_write_file;
use lemmarium_protocol::snapshot::MAX_SNAPSHOT_CHUNK_BYTES;
use lemmarium_protocol::types::Network;
use serde::{Deserialize, Serialize};

use super::{
    Cli, KeyAlgArg, NetworkArg, StorageModeArg, SyncModeArg, VerifierBackendArg,
};

pub(crate) const DEFAULT_ROUND_TIMEOUT_MS: u64 = 8_000;
pub(crate) const MIN_ROUND_TIMEOUT_MS: u64 = 100;
pub(crate) const MAX_ROUND_TIMEOUT_MS: u64 = 60_000;
pub(crate) const DEFAULT_VERIFY_LANES: usize = 1;
pub(crate) const DEFAULT_PYTHON_BIN: &str = "python3";

pub(crate) fn default_p2p_bind() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31415)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeListenConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) p2p_udp: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rpc: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) admin: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) metrics: Option<SocketAddr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeStorageConfig {
    /// Hot-node bounded LRU source cache size in MiB (default `512`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) hot_cache_mib: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeBundlesConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) serve_snapshots: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) serve_catalog: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) export_on_start: Option<bool>,
    /// Automatic rolling bundle export cadence in blocks (`0` disables; default `360`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) interval_blocks: Option<u64>,
    /// Maximum bytes per static bundle chunk (`1..=1_048_576`; default `1_048_576`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) chunk_bytes: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeVerifierConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) backend: Option<VerifierBackendArg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) harness_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) foundation_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) python_bin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) use_bwrap: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) use_cgroup: Option<bool>,
    /// Maximum concurrent Lean 4 proof verification lanes (`1..=16`; default `1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) verify_lanes: Option<usize>,
}

/// Optional per-node local runtime & liveness tuning (adjustable per machine at any time).
/// Never carries Genesis-locked consensus parameters such as `block_duration_sec` or `export_profile`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeRuntimeTuningConfig {
    /// Local BFT liveness base round timeout in ms (`100..=60000`, SPEC-01 §3.3 default `8000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) round_timeout_ms: Option<u64>,
    /// Override local Tokio async worker thread count (defaults to host CPU count).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) worker_threads: Option<usize>,
    /// Optional local height stop limit (`0` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_height: Option<u64>,
    /// Optional local auto-shutdown deadline in seconds (`0` = run until Ctrl-C).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_run_secs: Option<u64>,
}

impl NodeRuntimeTuningConfig {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeConfigFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) network: Option<NetworkArg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) data_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) genesis: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) genesis_goals: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) bootstrap: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) recovery: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) recovery_bundle: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) storage_mode: Option<StorageModeArg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reward_wallet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) key_alg: Option<KeyAlgArg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sync_mode: Option<SyncModeArg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) trusted_checkpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) preflight: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) status_out: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) devnet_single_node: Option<bool>,
    #[serde(default)]
    pub(crate) listen: NodeListenConfig,
    #[serde(default)]
    pub(crate) storage: NodeStorageConfig,
    #[serde(default)]
    pub(crate) bundles: NodeBundlesConfig,
    #[serde(default)]
    pub(crate) verifier: NodeVerifierConfig,
    #[serde(default, skip_serializing_if = "NodeRuntimeTuningConfig::is_empty")]
    pub(crate) runtime: NodeRuntimeTuningConfig,
}

impl NodeConfigFile {
    /// Clean starter template for operator deployments (omits default local runtime overrides).
    pub(crate) fn starter_template(network: NetworkArg, archive: bool) -> Self {
        let is_linux = cfg!(target_os = "linux");
        Self {
            network: Some(network),
            data_dir: Some(PathBuf::from("/var/lib/lemmarium/data")),
            genesis: Some(PathBuf::from("/etc/lemmarium/genesis.cbor")),
            genesis_goals: Some(PathBuf::from("/etc/lemmarium/genesis-goals.cbor.zst")),
            bootstrap: Some(PathBuf::from("/etc/lemmarium/bootstrap.toml")),
            recovery: None,
            recovery_bundle: None,
            storage_mode: Some(if archive {
                StorageModeArg::Archive
            } else {
                StorageModeArg::Hot
            }),
            reward_wallet: None,
            key_alg: Some(KeyAlgArg::Mldsa44),
            sync_mode: None,
            trusted_checkpoint: None,
            preflight: Some(true),
            status_out: Some(PathBuf::from("/var/lib/lemmarium/data/status.json")),
            devnet_single_node: None,
            listen: NodeListenConfig {
                p2p_udp: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 31415)),
                rpc: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31416)),
                admin: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31417)),
                metrics: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31418)),
            },
            storage: NodeStorageConfig {
                hot_cache_mib: Some(512),
            },
            bundles: NodeBundlesConfig {
                serve_snapshots: Some(archive),
                serve_catalog: Some(true),
                export_on_start: Some(false),
                interval_blocks: Some(DEFAULT_BUNDLE_INTERVAL_BLOCKS),
                chunk_bytes: Some(MAX_SNAPSHOT_CHUNK_BYTES),
            },
            verifier: NodeVerifierConfig {
                backend: Some(VerifierBackendArg::Sandbox),
                harness_dir: Some(PathBuf::from("/opt/lemmarium/harness")),
                foundation_dir: Some(PathBuf::from("/var/lib/lemmarium/foundation")),
                python_bin: Some(DEFAULT_PYTHON_BIN.to_string()),
                use_bwrap: Some(is_linux),
                use_cgroup: Some(is_linux),
                verify_lanes: Some(DEFAULT_VERIFY_LANES),
            },
            runtime: NodeRuntimeTuningConfig::default(),
        }
    }
}

/// Fully merged, validated per-node runtime configuration used by `main.rs`, `join.rs`,
/// `cluster.rs`, and `doctor.rs`.
#[derive(Clone, Debug)]
pub(crate) struct NodeRuntimeConfig {
    pub(crate) data_dir: PathBuf,
    pub(crate) network: NetworkArg,
    pub(crate) genesis: Option<PathBuf>,
    pub(crate) genesis_goals: Option<PathBuf>,
    pub(crate) bootstrap: Option<PathBuf>,
    pub(crate) recovery: Option<PathBuf>,
    pub(crate) recovery_bundle: Option<PathBuf>,
    pub(crate) bind: SocketAddr,
    pub(crate) storage_mode: StorageModeArg,
    pub(crate) hot_cache_mib: Option<u64>,
    pub(crate) reward_wallet: Option<String>,
    pub(crate) key_alg: KeyAlgArg,
    pub(crate) sync_mode: SyncModeArg,
    pub(crate) trusted_checkpoint: Option<String>,
    pub(crate) serve_snapshots: bool,
    pub(crate) serve_catalog: bool,
    pub(crate) bundle_interval: u64,
    pub(crate) bundle_chunk_bytes: u32,
    pub(crate) export_bundles_on_start: bool,
    pub(crate) rpc_listen: Option<SocketAddr>,
    pub(crate) admin_listen: Option<SocketAddr>,
    pub(crate) metrics_listen: Option<SocketAddr>,
    pub(crate) devnet_single_node: bool,
    pub(crate) verifier: Option<VerifierBackendArg>,
    pub(crate) harness_dir: Option<PathBuf>,
    pub(crate) foundation_dir: Option<PathBuf>,
    pub(crate) preflight: bool,
    pub(crate) python_bin: String,
    pub(crate) use_bwrap: Option<bool>,
    pub(crate) use_cgroup: Option<bool>,
    pub(crate) verify_lanes: usize,
    pub(crate) round_timeout_ms: u64,
    pub(crate) max_height: u64,
    pub(crate) max_run_secs: Option<u64>,
    pub(crate) worker_threads: Option<usize>,
    pub(crate) status_out: Option<PathBuf>,
    pub(crate) cluster: Option<PathBuf>,
    pub(crate) index: Option<usize>,
    pub(crate) heavy_body_file: Option<PathBuf>,
    pub(crate) gen_heavy_body: Option<PathBuf>,
    pub(crate) cold_discovery: bool,
}

impl NodeRuntimeConfig {
    pub(crate) fn is_archive(&self) -> bool {
        self.storage_mode == StorageModeArg::Archive
    }

    pub(crate) fn effective_verifier(&self) -> VerifierBackendArg {
        self.verifier.unwrap_or_else(|| {
            let network: Network = self.network.into();
            if network.is_production() {
                VerifierBackendArg::Sandbox
            } else {
                VerifierBackendArg::Mock
            }
        })
    }

    pub(crate) fn effective_use_bwrap(&self) -> bool {
        self.use_bwrap.unwrap_or_else(|| {
            let network: Network = self.network.into();
            cfg!(target_os = "linux") && network.is_production()
        })
    }

    pub(crate) fn effective_use_cgroup(&self) -> bool {
        self.use_cgroup.unwrap_or_else(|| {
            let network: Network = self.network.into();
            cfg!(target_os = "linux") && network.is_production()
        })
    }

    pub(crate) fn effective_bundle_config(&self) -> BundleConfig {
        BundleConfig {
            serve_snapshots: self.serve_snapshots,
            serve_catalog: self.serve_catalog,
            bundle_interval: self.bundle_interval,
            chunk_size_bytes: self.bundle_chunk_bytes.clamp(1, MAX_SNAPSHOT_CHUNK_BYTES),
            max_retained_checkpoints: DEFAULT_RETAINED_CHECKPOINTS,
        }
    }

    /// Export effective configuration as a `NodeConfigFile` JSON view.
    pub(crate) fn to_config_file(&self) -> NodeConfigFile {
        NodeConfigFile {
            network: Some(self.network),
            data_dir: Some(self.data_dir.clone()),
            genesis: self.genesis.clone(),
            genesis_goals: self.genesis_goals.clone(),
            bootstrap: self.bootstrap.clone(),
            recovery: self.recovery.clone(),
            recovery_bundle: self.recovery_bundle.clone(),
            storage_mode: Some(self.storage_mode),
            reward_wallet: self.reward_wallet.clone(),
            key_alg: Some(self.key_alg),
            sync_mode: (self.sync_mode != SyncModeArg::Full).then_some(self.sync_mode),
            trusted_checkpoint: self.trusted_checkpoint.clone(),
            preflight: Some(self.preflight),
            status_out: self.status_out.clone(),
            devnet_single_node: self.devnet_single_node.then_some(true),
            listen: NodeListenConfig {
                p2p_udp: Some(self.bind),
                rpc: self.rpc_listen,
                admin: self.admin_listen,
                metrics: self.metrics_listen,
            },
            storage: NodeStorageConfig {
                hot_cache_mib: self.hot_cache_mib,
            },
            bundles: NodeBundlesConfig {
                serve_snapshots: Some(self.serve_snapshots),
                serve_catalog: Some(self.serve_catalog),
                export_on_start: Some(self.export_bundles_on_start),
                interval_blocks: Some(self.bundle_interval),
                chunk_bytes: Some(self.bundle_chunk_bytes),
            },
            verifier: NodeVerifierConfig {
                backend: Some(self.effective_verifier()),
                harness_dir: self.harness_dir.clone(),
                foundation_dir: self.foundation_dir.clone(),
                python_bin: Some(self.python_bin.clone()),
                use_bwrap: Some(self.effective_use_bwrap()),
                use_cgroup: Some(self.effective_use_cgroup()),
                verify_lanes: Some(self.verify_lanes),
            },
            runtime: NodeRuntimeTuningConfig {
                round_timeout_ms: (self.round_timeout_ms != DEFAULT_ROUND_TIMEOUT_MS)
                    .then_some(self.round_timeout_ms),
                worker_threads: self.worker_threads,
                max_height: (self.max_height != 0).then_some(self.max_height),
                max_run_secs: self.max_run_secs,
            },
        }
    }
}

pub(crate) fn load_node_config_file(path: &Path) -> Result<NodeConfigFile, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read node config '{}': {e}", path.display()))?;
    serde_json::from_str::<NodeConfigFile>(&raw)
        .map_err(|e| format!("invalid node config JSON '{}': {e}", path.display()))
}

pub(crate) fn save_node_config_file(path: &Path, cfg: &NodeConfigFile) -> Result<(), String> {
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("serialize node config: {e}"))?;
    atomic_write_file(path, format!("{json}\n").as_bytes())
        .map_err(|e| format!("failed to write node config '{}': {e}", path.display()))
}

pub(crate) fn resolve_runtime_config(cli: &Cli) -> Result<NodeRuntimeConfig, String> {
    let file_cfg = if let Some(ref cfg_path) = cli.config {
        load_node_config_file(cfg_path)?
    } else {
        let probe_data_dir = cli
            .data_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("./lemmarium-data"));
        let auto_path = probe_data_dir.join("node.json");
        if auto_path.is_file() {
            load_node_config_file(&auto_path)?
        } else {
            NodeConfigFile::default()
        }
    };
    Ok(merge_cli_and_file_config(cli, file_cfg))
}

pub(crate) fn merge_cli_and_file_config(cli: &Cli, file: NodeConfigFile) -> NodeRuntimeConfig {
    let storage_mode = if cli.archive {
        StorageModeArg::Archive
    } else if let Some(sm) = cli.storage_mode {
        sm
    } else {
        file.storage_mode.unwrap_or(StorageModeArg::Hot)
    };

    NodeRuntimeConfig {
        data_dir: cli
            .data_dir
            .clone()
            .or(file.data_dir)
            .unwrap_or_else(|| PathBuf::from("./lemmarium-data")),
        network: cli.network.or(file.network).unwrap_or(NetworkArg::Devnet),
        genesis: cli.genesis.clone().or(file.genesis),
        genesis_goals: cli.genesis_goals.clone().or(file.genesis_goals),
        bootstrap: cli.bootstrap.clone().or(file.bootstrap),
        recovery: cli.recovery.clone().or(file.recovery),
        recovery_bundle: cli.recovery_bundle.clone().or(file.recovery_bundle),
        bind: cli
            .bind
            .or(file.listen.p2p_udp)
            .unwrap_or_else(default_p2p_bind),
        storage_mode,
        hot_cache_mib: file.storage.hot_cache_mib,
        reward_wallet: cli.reward_wallet.clone().or(file.reward_wallet),
        key_alg: cli.key_alg.or(file.key_alg).unwrap_or(KeyAlgArg::Mldsa44),
        sync_mode: cli.sync_mode.or(file.sync_mode).unwrap_or(SyncModeArg::Full),
        trusted_checkpoint: cli.trusted_checkpoint.clone().or(file.trusted_checkpoint),
        serve_snapshots: cli.serve_snapshots || file.bundles.serve_snapshots.unwrap_or(false),
        serve_catalog: cli.serve_catalog || file.bundles.serve_catalog.unwrap_or(false),
        bundle_interval: file
            .bundles
            .interval_blocks
            .unwrap_or(DEFAULT_BUNDLE_INTERVAL_BLOCKS),
        bundle_chunk_bytes: file
            .bundles
            .chunk_bytes
            .unwrap_or(MAX_SNAPSHOT_CHUNK_BYTES),
        export_bundles_on_start: cli.export_bundles_on_start
            || file.bundles.export_on_start.unwrap_or(false),
        rpc_listen: cli.rpc_listen.or(file.listen.rpc),
        admin_listen: cli.admin_listen.or(file.listen.admin),
        metrics_listen: cli.metrics_listen.or(file.listen.metrics),
        devnet_single_node: cli.devnet_single_node || file.devnet_single_node.unwrap_or(false),
        verifier: cli.verifier.or(file.verifier.backend),
        harness_dir: cli.harness_dir.clone().or(file.verifier.harness_dir),
        foundation_dir: cli.foundation_dir.clone().or(file.verifier.foundation_dir),
        preflight: cli.preflight.unwrap_or_else(|| file.preflight.unwrap_or(false)),
        python_bin: file
            .verifier
            .python_bin
            .unwrap_or_else(|| DEFAULT_PYTHON_BIN.to_string()),
        use_bwrap: file.verifier.use_bwrap,
        use_cgroup: file.verifier.use_cgroup,
        verify_lanes: file.verifier.verify_lanes.unwrap_or(DEFAULT_VERIFY_LANES),
        round_timeout_ms: file
            .runtime
            .round_timeout_ms
            .unwrap_or(DEFAULT_ROUND_TIMEOUT_MS),
        max_height: file.runtime.max_height.unwrap_or(0),
        max_run_secs: file.runtime.max_run_secs,
        worker_threads: file.runtime.worker_threads,
        status_out: cli.status_out.clone().or(file.status_out),
        cluster: cli.cluster.clone(),
        index: cli.index,
        heavy_body_file: cli.heavy_body_file.clone(),
        gen_heavy_body: cli.gen_heavy_body.clone(),
        cold_discovery: cli.cold_discovery,
    }
}

/// CLI arguments for `lemmarium-node config`.
#[derive(Args, Debug, Clone)]
pub(crate) struct ConfigArgs {
    #[command(subcommand)]
    pub(crate) action: ConfigAction,
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum ConfigAction {
    /// Generate a starter `node.json` configuration file with operator-friendly defaults
    Init {
        /// Output path for `node.json` (defaults to `./node.json`)
        #[arg(short = 'o', long, default_value = "./node.json")]
        out: PathBuf,
        /// Target network profile (`devnet`, `testnet`, `mainnet`)
        #[arg(short = 'n', long, value_enum, default_value_t = NetworkArg::Devnet)]
        network: NetworkArg,
        /// Configure starter template for Archive DA mode
        #[arg(long)]
        archive: bool,
        /// Overwrite existing file if present
        #[arg(long)]
        force: bool,
    },
    /// Show the effective merged configuration as pretty JSON
    Show {
        /// Optional path to `node.json`
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,
    },
}

pub(crate) fn run_config_cli(args: &ConfigArgs) -> Result<(), String> {
    match &args.action {
        ConfigAction::Init {
            out,
            network,
            archive,
            force,
        } => {
            if out.exists() && !force {
                return Err(format!(
                    "refusing to overwrite existing '{}' (pass --force to replace)",
                    out.display()
                ));
            }
            let tmpl = NodeConfigFile::starter_template(*network, *archive);
            save_node_config_file(out, &tmpl)?;
            println!("Wrote starter node config: {}", out.display());
            Ok(())
        }
        ConfigAction::Show { config } => {
            let file = match config {
                Some(p) => load_node_config_file(p)?,
                None => {
                    let default_p = PathBuf::from("./node.json");
                    if default_p.is_file() {
                        load_node_config_file(&default_p)?
                    } else {
                        NodeConfigFile::default()
                    }
                }
            };
            let cli_empty = Cli::default_empty();
            let resolved = merge_cli_and_file_config(&cli_empty, file);
            let json = serde_json::to_string_pretty(&resolved.to_config_file())
                .map_err(|e| e.to_string())?;
            println!("{json}");
            Ok(())
        }
    }
}
