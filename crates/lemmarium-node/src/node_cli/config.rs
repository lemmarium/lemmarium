//! Structured node home directory (`--home <DIR>`) and declarative JSON configuration
//! (`<home>/config/node.json`) for `lemmarium-node`.
//!
//! ## Standard Node Home Layout (`--home <DIR>`)
//!
//! Strictly separates per-node mutable instance state (`<home>`) from the shared read-only
//! software/verification runtime (`/opt/lemmarium/` for system installs, or
//! `~/.local/share/lemmarium-runtime/` for rootless user installs):
//!
//! ```text
//! <home>/                         # Default: /var/lib/lemmarium (root) or ~/.lemmarium/node
//! ├── config/
//! │   ├── node.json               # Per-node declarative settings (`deny_unknown_fields`)
//! │   ├── node.env                # Systemd `LEMMARIUM_HOME` pointer
//! │   ├── node.pub.json           # Exported public-only operator descriptor (zero private keys)
//! │   ├── genesis.json / .cbor    # Network-locked Genesis (auto-discovered)
//! │   ├── genesis-goals.cbor.zst  # Optional seed goals (auto-discovered)
//! │   ├── bootstrap.toml          # Optional bootstrap peers & relay signaling (auto-discovered)
//! │   ├── recovery.toml           # Optional social-recovery file (auto-discovered)
//! │   └── recovery_bundle.cbor    # Optional social-recovery bundle (auto-discovered)
//! ├── keys/
//! │   └── node.key.json           # 0600 persistent node identity keys
//! └── data/
//!     ├── state.sqlite            # Chain state DB
//!     ├── consensus.wal           # BFT WAL
//!     ├── archive/                # Archive DA sectors
//!     ├── bundles/                # Exported rolling checkpoint bundles
//!     ├── status.json             # Live node metrics snapshot
//!     └── webui.token             # 0600 loopback Admin Bearer token
//! ```
//!
//! Strictly separates two parameter domains:
//! 1. **Genesis-locked network parameters** (`block_duration_sec`, `export_profile`, etc.):
//!    derived exclusively from `GenesisConfig` / `ProtocolParams` and NEVER overridable via
//!    `node.json` or CLI.
//! 2. **Per-node locally tunable parameters** (listen addresses, storage cache, bundle cadence,
//!    verifier lanes/sandbox, local BFT liveness timeout & Tokio worker threads): declared in
//!    `<home>/config/node.json` so any node can adjust them locally at any time.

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

pub(crate) fn is_effective_root() -> bool {
    #[cfg(unix)]
    {
        std::process::Command::new("id")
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

pub(crate) fn user_home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Shared read-only runtime root for rootless user installs (`~/.local/share/lemmarium-runtime`).
pub(crate) fn user_runtime_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|h| {
            PathBuf::from(h)
                .join(".local")
                .join("share")
                .join("lemmarium-runtime")
        })
}

/// Resolve `--home` -> `$LEMMARIUM_HOME` -> `/var/lib/lemmarium` (root) -> `~/.lemmarium/node` (non-root).
pub(crate) fn resolve_home_dir(cli_home: Option<&Path>) -> PathBuf {
    if let Some(p) = cli_home {
        return p.to_path_buf();
    }
    if let Ok(env_p) = std::env::var("LEMMARIUM_HOME")
        && !env_p.trim().is_empty()
    {
        return PathBuf::from(env_p.trim());
    }
    if is_effective_root() {
        return PathBuf::from("/var/lib/lemmarium");
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        return PathBuf::from(home).join(".lemmarium").join("node");
    }
    PathBuf::from("./lemmarium-home")
}

/// Structured 3-directory node home layout rooted at `<home>` (`config/`, `keys/`, `data/`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NodeHomeLayout {
    pub(crate) home_dir: PathBuf,
    pub(crate) config_dir: PathBuf,
    pub(crate) keys_dir: PathBuf,
    pub(crate) data_dir: PathBuf,
}

impl NodeHomeLayout {
    pub(crate) fn from_home(home: impl Into<PathBuf>) -> Self {
        let home_dir = home.into();
        Self {
            config_dir: home_dir.join("config"),
            keys_dir: home_dir.join("keys"),
            data_dir: home_dir.join("data"),
            home_dir,
        }
    }

    pub(crate) fn node_config_path(&self) -> PathBuf {
        self.config_dir.join("node.json")
    }

    pub(crate) fn status_out_path(&self) -> PathBuf {
        self.data_dir.join("status.json")
    }

    pub(crate) fn key_file_path(&self) -> PathBuf {
        self.keys_dir.join("node.key.json")
    }

    /// Auto-discover `genesis.cbor` or `genesis.json` inside `<home>/config/`.
    pub(crate) fn discover_genesis(&self) -> Option<PathBuf> {
        let cbor = self.config_dir.join("genesis.cbor");
        if cbor.is_file() {
            return Some(cbor);
        }
        let json = self.config_dir.join("genesis.json");
        if json.is_file() {
            return Some(json);
        }
        None
    }

    pub(crate) fn discover_genesis_goals(&self) -> Option<PathBuf> {
        let p = self.config_dir.join("genesis-goals.cbor.zst");
        p.is_file().then_some(p)
    }

    pub(crate) fn discover_bootstrap(&self) -> Option<PathBuf> {
        let p = self.config_dir.join("bootstrap.toml");
        p.is_file().then_some(p)
    }

    pub(crate) fn discover_recovery(&self) -> Option<PathBuf> {
        let p = self.config_dir.join("recovery.toml");
        p.is_file().then_some(p)
    }

    pub(crate) fn discover_recovery_bundle(&self) -> Option<PathBuf> {
        let p = self.config_dir.join("recovery_bundle.cbor");
        p.is_file().then_some(p)
    }

    /// Resolve shared read-only Lean harness directory:
    /// 1. Explicit `verifier.harness_dir` in `node.json`
    /// 2. `$LEMMARIUM_HARNESS_DIR`
    /// 3. System shared `/opt/lemmarium/harness`
    /// 4. User shared `~/.local/share/lemmarium-runtime/harness`
    /// 5. Legacy `<home>/harness`, `./harness`, or sibling of executable
    pub(crate) fn resolve_harness_dir(&self, config_override: Option<&Path>) -> PathBuf {
        if let Some(p) = config_override {
            return p.to_path_buf();
        }
        if let Ok(env_p) = std::env::var("LEMMARIUM_HARNESS_DIR")
            && !env_p.trim().is_empty()
        {
            return PathBuf::from(env_p.trim());
        }
        let is_valid_harness = |p: &Path| {
            p.join("verifier").join("cli.py").is_file() || p.join("tools").join("doctor.py").is_file()
        };
        let sys_harness = PathBuf::from("/opt/lemmarium/harness");
        if is_valid_harness(&sys_harness) {
            return sys_harness;
        }
        if let Some(rt) = user_runtime_dir() {
            let user_harness = rt.join("harness");
            if is_valid_harness(&user_harness) {
                return user_harness;
            }
        }
        let legacy_home_harness = self.home_dir.join("harness");
        if is_valid_harness(&legacy_home_harness) {
            return legacy_home_harness;
        }
        if let Ok(cwd) = std::env::current_dir() {
            for ancestor in cwd.ancestors().take(4) {
                let cand = ancestor.join("harness");
                if is_valid_harness(&cand) {
                    return cand;
                }
            }
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(exe_dir) = exe.parent()
        {
            for ancestor in exe_dir.ancestors().take(5) {
                let cand = ancestor.join("harness");
                if is_valid_harness(&cand) {
                    return cand;
                }
            }
        }
        PathBuf::from("harness")
    }

    /// Resolve shared read-only Stripped Mathlib foundation directory:
    /// 1. Explicit `verifier.foundation_dir` in `node.json`
    /// 2. `$LEMMARIUM_FOUNDATION_DIR`
    /// 3. System shared `/opt/lemmarium/foundation`
    /// 4. User shared `~/.local/share/lemmarium-runtime/foundation`
    /// 5. Legacy fallback (`/var/lib/lemmarium/foundation`, `~/.local/share/lemmarium/foundation`, `<home>/foundation`)
    pub(crate) fn resolve_foundation_dir(&self, config_override: Option<&Path>) -> Option<PathBuf> {
        if let Some(p) = config_override {
            return Some(p.to_path_buf());
        }
        if let Ok(env_p) = std::env::var("LEMMARIUM_FOUNDATION_DIR")
            && !env_p.trim().is_empty()
        {
            return Some(PathBuf::from(env_p.trim()));
        }
        let opt_f = PathBuf::from("/opt/lemmarium/foundation");
        if opt_f.is_dir() {
            return Some(opt_f);
        }
        if let Some(rt) = user_runtime_dir() {
            let user_rt_f = rt.join("foundation");
            if user_rt_f.is_dir() {
                return Some(user_rt_f);
            }
        }
        let legacy_home_f = self.home_dir.join("foundation");
        if legacy_home_f.is_dir() {
            return Some(legacy_home_f);
        }
        let legacy_sys_f = PathBuf::from("/var/lib/lemmarium/foundation");
        if legacy_sys_f.is_dir() {
            return Some(legacy_sys_f);
        }
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            let legacy_user_f = PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("lemmarium")
                .join("foundation");
            if legacy_user_f.is_dir() {
                return Some(legacy_user_f);
            }
        }
        None
    }

    /// Resolve shared read-only Lean 4.36.0 `lean` binary:
    /// 1. Explicit `--lean-bin`
    /// 2. `$LEMMARIUM_LEAN_BIN`
    /// 3. System shared `/opt/lemmarium/lean-v4.36.0/bin/lean`
    /// 4. User shared `~/.local/share/lemmarium-runtime/lean-v4.36.0/bin/lean`
    pub(crate) fn resolve_lean_bin(&self, cli_override: Option<&Path>) -> Option<PathBuf> {
        if let Some(p) = cli_override {
            return Some(p.to_path_buf());
        }
        if let Ok(env_p) = std::env::var("LEMMARIUM_LEAN_BIN")
            && !env_p.trim().is_empty()
        {
            return Some(PathBuf::from(env_p.trim()));
        }
        let opt_lean = PathBuf::from("/opt/lemmarium/lean-v4.36.0/bin/lean");
        if opt_lean.is_file() {
            return Some(opt_lean);
        }
        if let Some(rt) = user_runtime_dir() {
            let user_lean = rt.join("lean-v4.36.0").join("bin").join("lean");
            if user_lean.is_file() {
                return Some(user_lean);
            }
        }
        None
    }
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

/// Declarative per-node configuration file (`<home>/config/node.json`).
///
/// Path fields (`genesis`, `genesis_goals`, `bootstrap`, `recovery`, `recovery_bundle`,
/// `status_out`) are optional escape-hatch overrides; when omitted, `lemmarium-node`
/// automatically discovers them from the structured `--home` directory layout.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeConfigFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) network: Option<NetworkArg>,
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
    pub(crate) checkpoint_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) preflight: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) devnet_single_node: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) devnet_fault_pass_marker: Option<String>,
    // Optional path overrides (omitted from standard templates; auto-discovered from `<home>`)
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
    pub(crate) status_out: Option<PathBuf>,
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
    /// Clean, path-free starter template for `<home>/config/node.json`.
    pub(crate) fn starter_template(network: NetworkArg, archive: bool) -> Self {
        let is_linux = cfg!(target_os = "linux");
        Self {
            network: Some(network),
            storage_mode: Some(if archive {
                StorageModeArg::Archive
            } else {
                StorageModeArg::Hot
            }),
            reward_wallet: None,
            key_alg: Some(KeyAlgArg::Mldsa44),
            sync_mode: None,
            trusted_checkpoint: None,
            checkpoint_url: None,
            preflight: Some(true),
            devnet_single_node: None,
            devnet_fault_pass_marker: None,
            genesis: None,
            genesis_goals: None,
            bootstrap: None,
            recovery: None,
            recovery_bundle: None,
            status_out: None,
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
                export_on_start: Some(true),
                interval_blocks: Some(DEFAULT_BUNDLE_INTERVAL_BLOCKS),
                chunk_bytes: Some(MAX_SNAPSHOT_CHUNK_BYTES),
            },
            verifier: NodeVerifierConfig {
                backend: Some(VerifierBackendArg::Sandbox),
                harness_dir: None,
                foundation_dir: None,
                python_bin: Some(DEFAULT_PYTHON_BIN.to_string()),
                use_bwrap: Some(is_linux),
                use_cgroup: Some(is_linux),
                verify_lanes: Some(DEFAULT_VERIFY_LANES),
            },
            runtime: NodeRuntimeTuningConfig::default(),
        }
    }
}

/// Fully merged, validated per-node runtime configuration resolved from `--home` + `config/node.json` + CLI.
#[derive(Clone, Debug)]
pub(crate) struct NodeRuntimeConfig {
    pub(crate) layout: NodeHomeLayout,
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
    pub(crate) checkpoint_url: Option<String>,
    pub(crate) serve_snapshots: bool,
    pub(crate) serve_catalog: bool,
    pub(crate) bundle_interval: u64,
    pub(crate) bundle_chunk_bytes: u32,
    pub(crate) export_bundles_on_start: bool,
    pub(crate) rpc_listen: Option<SocketAddr>,
    pub(crate) admin_listen: Option<SocketAddr>,
    pub(crate) metrics_listen: Option<SocketAddr>,
    pub(crate) devnet_single_node: bool,
    pub(crate) devnet_fault_pass_marker: Option<String>,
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
}

impl NodeRuntimeConfig {
    pub(crate) fn is_archive(&self) -> bool {
        self.storage_mode == StorageModeArg::Archive
    }

    /// Resolve effective verifier backend (`I1`): ALWAYS defaults to `VerifierBackendArg::Sandbox`
    /// on all networks (including Devnet) so omitting `verifier.backend` never silently falls back to `Mock`.
    pub(crate) fn effective_verifier(&self) -> VerifierBackendArg {
        self.verifier.unwrap_or(VerifierBackendArg::Sandbox)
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
            storage_mode: Some(self.storage_mode),
            reward_wallet: self.reward_wallet.clone(),
            key_alg: Some(self.key_alg),
            sync_mode: (self.sync_mode != SyncModeArg::Full).then_some(self.sync_mode),
            trusted_checkpoint: self.trusted_checkpoint.clone(),
            checkpoint_url: self.checkpoint_url.clone(),
            preflight: Some(self.preflight),
            devnet_single_node: self.devnet_single_node.then_some(true),
            devnet_fault_pass_marker: self.devnet_fault_pass_marker.clone(),
            genesis: self.genesis.clone(),
            genesis_goals: self.genesis_goals.clone(),
            bootstrap: self.bootstrap.clone(),
            recovery: self.recovery.clone(),
            recovery_bundle: self.recovery_bundle.clone(),
            status_out: self.status_out.clone(),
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
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("serialize node config: {e}"))?;
    atomic_write_file(path, format!("{json}\n").as_bytes())
        .map_err(|e| format!("failed to write node config '{}': {e}", path.display()))
}

pub(crate) fn resolve_runtime_config(cli: &Cli) -> Result<NodeRuntimeConfig, String> {
    let layout = NodeHomeLayout::from_home(resolve_home_dir(cli.home.as_deref()));
    let cfg_path = layout.node_config_path();
    let file_cfg = if cfg_path.is_file() {
        load_node_config_file(&cfg_path)?
    } else {
        NodeConfigFile::default()
    };
    Ok(merge_cli_and_file_config(layout, cli, file_cfg))
}

pub(crate) fn merge_cli_and_file_config(
    layout: NodeHomeLayout,
    cli: &Cli,
    file: NodeConfigFile,
) -> NodeRuntimeConfig {
    let storage_mode = if cli.archive {
        StorageModeArg::Archive
    } else {
        file.storage_mode.unwrap_or(StorageModeArg::Hot)
    };
    let genesis = file.genesis.or_else(|| layout.discover_genesis());
    let genesis_goals = file
        .genesis_goals
        .or_else(|| layout.discover_genesis_goals());
    let bootstrap = file.bootstrap.or_else(|| layout.discover_bootstrap());
    let recovery = file.recovery.or_else(|| layout.discover_recovery());
    let recovery_bundle = file
        .recovery_bundle
        .or_else(|| layout.discover_recovery_bundle());
    let status_out = Some(file.status_out.unwrap_or_else(|| layout.status_out_path()));

    NodeRuntimeConfig {
        layout,
        network: cli.network.or(file.network).unwrap_or(NetworkArg::Devnet),
        genesis,
        genesis_goals,
        bootstrap,
        recovery,
        recovery_bundle,
        bind: file.listen.p2p_udp.unwrap_or_else(default_p2p_bind),
        storage_mode,
        hot_cache_mib: file.storage.hot_cache_mib,
        reward_wallet: file.reward_wallet,
        key_alg: file.key_alg.unwrap_or(KeyAlgArg::Mldsa44),
        sync_mode: cli.sync_mode.or(file.sync_mode).unwrap_or(SyncModeArg::Full),
        trusted_checkpoint: cli.trusted_checkpoint.clone().or(file.trusted_checkpoint),
        checkpoint_url: cli.checkpoint_url.clone().or(file.checkpoint_url),
        serve_snapshots: file.bundles.serve_snapshots.unwrap_or(false),
        serve_catalog: file.bundles.serve_catalog.unwrap_or(false),
        bundle_interval: file
            .bundles
            .interval_blocks
            .unwrap_or(DEFAULT_BUNDLE_INTERVAL_BLOCKS),
        bundle_chunk_bytes: file
            .bundles
            .chunk_bytes
            .unwrap_or(MAX_SNAPSHOT_CHUNK_BYTES),
        export_bundles_on_start: file.bundles.export_on_start.unwrap_or(
            file.bundles.serve_catalog.unwrap_or(false)
                || file.bundles.serve_snapshots.unwrap_or(false),
        ),
        rpc_listen: file.listen.rpc,
        admin_listen: file.listen.admin,
        metrics_listen: file.listen.metrics,
        devnet_single_node: cli.devnet_single_node || file.devnet_single_node.unwrap_or(false),
        devnet_fault_pass_marker: cli
            .devnet_fault_pass_marker
            .clone()
            .or(file.devnet_fault_pass_marker),
        verifier: file.verifier.backend,
        harness_dir: file.verifier.harness_dir,
        foundation_dir: file.verifier.foundation_dir,
        preflight: file.preflight.unwrap_or(false),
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
        status_out,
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
    /// Generate a starter `<home>/config/node.json` configuration file
    Init {
        /// Node home directory (defaults to `$LEMMARIUM_HOME`, `/var/lib/lemmarium` for root, or `~/.lemmarium/node`)
        #[arg(long)]
        home: Option<PathBuf>,
        /// Target network profile (`devnet`, `testnet`, `mainnet`)
        #[arg(short = 'n', long, value_enum, default_value_t = NetworkArg::Devnet)]
        network: NetworkArg,
        /// Configure starter template for Archive DA mode
        #[arg(long)]
        archive: bool,
        /// Overwrite existing `config/node.json` if present
        #[arg(long)]
        force: bool,
    },
    /// Show the effective merged configuration & discovered layout for `<home>` as pretty JSON
    Show {
        /// Node home directory (defaults to `$LEMMARIUM_HOME`, `/var/lib/lemmarium` for root, or `~/.lemmarium/node`)
        #[arg(long)]
        home: Option<PathBuf>,
    },
}

pub(crate) fn run_config_cli(args: &ConfigArgs) -> Result<(), String> {
    match &args.action {
        ConfigAction::Init {
            home,
            network,
            archive,
            force,
        } => {
            let layout = NodeHomeLayout::from_home(resolve_home_dir(home.as_deref()));
            let out = layout.node_config_path();
            if out.exists() && !force {
                return Err(format!(
                    "refusing to overwrite existing '{}' (pass --force to replace)",
                    out.display()
                ));
            }
            let tmpl = NodeConfigFile::starter_template(*network, *archive);
            save_node_config_file(&out, &tmpl)?;
            println!("Wrote starter node config: {}", out.display());
            Ok(())
        }
        ConfigAction::Show { home } => {
            let layout = NodeHomeLayout::from_home(resolve_home_dir(home.as_deref()));
            let cfg_path = layout.node_config_path();
            let file = if cfg_path.is_file() {
                load_node_config_file(&cfg_path)?
            } else {
                NodeConfigFile::default()
            };
            let cli_empty = Cli::default_empty();
            let resolved = merge_cli_and_file_config(layout.clone(), &cli_empty, file);
            let out = serde_json::json!({
                "home_dir": layout.home_dir.display().to_string(),
                "config_file": cfg_path.display().to_string(),
                "keys_file": layout.key_file_path().display().to_string(),
                "data_dir": layout.data_dir.display().to_string(),
                "config": resolved.to_config_file(),
            });
            let json = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
            println!("{json}");
            Ok(())
        }
    }
}
