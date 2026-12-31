//! Binary-private CLI argument definitions, validation, and verifier builder for `lemmarium-node`.

pub(crate) mod cluster;
pub(crate) mod doctor;
pub(crate) mod init_network;
pub(crate) mod join;
pub(crate) mod keys;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use lemmarium_crypto::{Hash32, WalletId};
use lemmarium_node::bundles::{
    BundleConfig, DEFAULT_BUNDLE_INTERVAL_BLOCKS, DEFAULT_RETAINED_CHECKPOINTS,
};
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_protocol::snapshot::MAX_SNAPSHOT_CHUNK_BYTES;
use lemmarium_protocol::types::Network;
use lemmarium_verifier::{
    HarnessBackend, HarnessIpcConfig, HarnessIpcVerifier, MockVerifier, ProofVerifier,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum StorageModeArg {
    Hot,
    Archive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum SyncModeArg {
    Full,
    Checkpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum KeyAlgArg {
    Mldsa44,
    Ed25519,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum VerifierBackendArg {
    Mock,
    Sandbox,
    ShadowNanoda,
    Shadow,
}

#[derive(Subcommand, Debug)]
pub(crate) enum NodeCommand {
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
    /// Optional operator utility subcommand (`join`, `doctor`, `keygen`, `init-network`, `init-devnet`)
    #[command(subcommand)]
    pub(crate) command: Option<NodeCommand>,

    // -----------------------------------------------------------------------
    // Core Identity, Network & Storage (`SPEC-01 / SPEC-03 / SPEC-04`)
    // -----------------------------------------------------------------------
    /// Persistent data directory (SQLite state, WAL, archive sectors, bundles, keys, webui.token)
    #[arg(long, default_value = "./lemmarium-data")]
    pub(crate) data_dir: PathBuf,

    /// Target Lemmarium network (`devnet`, `testnet`, `mainnet`)
    #[arg(long, value_enum, default_value_t = NetworkArg::Devnet)]
    pub(crate) network: NetworkArg,

    /// Path to `genesis.json` (`SPEC-01 §5.1`) or canonical CBOR `genesis.cbor` (required for multi-node join without `--cluster`)
    #[arg(long)]
    pub(crate) genesis: Option<PathBuf>,

    /// Optional path to `genesis-goals.cbor.zst` seed goals archive
    #[arg(long)]
    pub(crate) genesis_goals: Option<PathBuf>,

    /// Optional path to `bootstrap.toml` (`SPEC-01 §5.3`, multi-address + relay signaling) or legacy JSON peer array
    #[arg(long)]
    pub(crate) bootstrap: Option<PathBuf>,

    /// Optional path to `SPEC-04 §4.2` 6-field social-recovery `recovery.toml` (activates at `halt_block`)
    #[arg(long)]
    pub(crate) recovery: Option<PathBuf>,

    /// Optional path to `SPEC-01 §3.3` ordered canonical CBOR `recovery_bundle.cbor` (`Vec<RecoveryTuple>`)
    #[arg(long)]
    pub(crate) recovery_bundle: Option<PathBuf>,

    /// Local UDP bind address for QUIC BBRv3 P2P transport (default `127.0.0.1:31415`; use `:0` for ephemeral port)
    #[arg(long, default_value = "127.0.0.1:31415")]
    pub(crate) bind: SocketAddr,

    /// Historical source retention mode (`hot` bounded LRU cache vs `archive` permanent DA + Pack Sectors)
    #[arg(long, value_enum, default_value_t = StorageModeArg::Hot)]
    pub(crate) storage_mode: StorageModeArg,

    /// Shorthand alias for `--storage-mode archive`
    #[arg(long)]
    pub(crate) archive: bool,

    /// Override hot-node bounded LRU source cache size in MiB (default 512 MiB)
    #[arg(long)]
    pub(crate) hot_cache_mib: Option<u64>,

    /// 32-byte `WalletId` hex address receiving block/committee/archive rewards (NEVER accepts private keys!)
    #[arg(long)]
    pub(crate) reward_wallet: Option<String>,

    /// Signature algorithm used when generating a new persistent `<data_dir>/keys/node.key.json`
    #[arg(long, value_enum, default_value_t = KeyAlgArg::Mldsa44)]
    pub(crate) key_alg: KeyAlgArg,

    // -----------------------------------------------------------------------
    // Sync & Rolling Checkpoint Bundles (`SPEC-03 §3` & `SPEC-05 §2.1, §4.2`)
    // -----------------------------------------------------------------------
    /// Initial synchronization strategy (`full` genesis replay vs `checkpoint` snapshot anchor;
    /// note: `checkpoint` fails closed until automated remote snapshot download is wired in Phase 4)
    #[arg(long, value_enum, default_value_t = SyncModeArg::Full)]
    pub(crate) sync_mode: SyncModeArg,

    /// Trusted checkpoint anchor `<height>:<manifest_sha256_hex>` (required with `--sync-mode checkpoint`)
    #[arg(long)]
    pub(crate) trusted_checkpoint: Option<String>,

    /// Enable rolling `state` (plus `goals` & `stubs`) checkpoint bundle serving (`GET /bundles/...`)
    #[arg(long)]
    pub(crate) serve_snapshots: bool,

    /// Enable rolling `goals` & `stubs` zero-trust catalog bundle serving (`GET /bundles/...`)
    #[arg(long)]
    pub(crate) serve_catalog: bool,

    /// Automatic rolling bundle export cadence in blocks (`0` disables periodic auto-export)
    #[arg(long, default_value_t = DEFAULT_BUNDLE_INTERVAL_BLOCKS)]
    pub(crate) bundle_interval: u64,

    /// Maximum bytes per static bundle chunk (`1 ..= 1048576`, default 1 MiB)
    #[arg(long, default_value_t = MAX_SNAPSHOT_CHUNK_BYTES)]
    pub(crate) bundle_chunk_bytes: u32,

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
    // Devnet & Runtime Tuning
    // -----------------------------------------------------------------------
    /// Boot an immediate standalone 1-node Devnet (`allow_single_node_bootstrap = true`, persisted keys)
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

    /// Run `lemmarium-node doctor` preflight readiness checks before starting the daemon (fails closed)
    #[arg(long)]
    pub(crate) preflight: bool,

    /// Python interpreter used to launch the Lean harness IPC (`python3` by default)
    #[arg(long, default_value = "python3")]
    pub(crate) python_bin: String,

    /// Enable `x86_64` Linux `bwrap --unshare-all --die-with-parent --seccomp` (`lmr-seccomp-v1` syscall allowlist)
    /// sandbox isolation inside Lean verifier (defaults to `true` on Linux for `mainnet`/`testnet`, `false` on `devnet`)
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub(crate) use_bwrap: Option<bool>,

    /// Enable Linux `systemd-run` cgroup v2 (`MemoryMax=6G`, `TasksMax=48`) isolation inside Lean verifier
    /// (defaults to `true` on Linux for `mainnet`/`testnet`, `false` on `devnet`)
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub(crate) use_cgroup: Option<bool>,

    /// Maximum concurrent Lean 4 proof verification lanes (`1..=16`; default `1` = serial, safe
    /// for 8 GiB RAM machines since each sandbox lane allows up to 6 GiB RSS; increase explicitly
    /// on 16+ GiB servers)
    #[arg(long, default_value_t = 1)]
    pub(crate) verify_lanes: usize,

    /// Override `export_profile` in `--devnet-single-node` (`0` = PROP_ONLY, `1` = SLIM_ROUTE_C)
    #[arg(long)]
    pub(crate) export_profile: Option<u8>,

    /// Target block production interval in milliseconds (default 2000 ms in single-node devnet, 60000 ms otherwise)
    #[arg(long)]
    pub(crate) block_interval_ms: Option<u64>,

    /// Base BFT round timeout in milliseconds (SPEC-01 §3.3 default 8000 ms; exponential backoff `base * 1.5^r`, capped at 60s)
    #[arg(long, default_value_t = 8_000)]
    pub(crate) round_timeout_ms: u64,

    /// Stop automatic block production after reaching this height (`0` = unlimited)
    #[arg(long, default_value_t = 0)]
    pub(crate) max_height: u64,

    /// Optional auto-shutdown deadline in seconds (`0` = run until Ctrl-C; defaults to 120s in `--cluster` mode)
    #[arg(long)]
    pub(crate) max_run_secs: Option<u64>,

    /// Override Tokio async worker thread count (useful for 64+ process multi-node benchmarks)
    #[arg(long)]
    pub(crate) worker_threads: Option<usize>,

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
    pub(crate) fn is_archive(&self) -> bool {
        self.archive || self.storage_mode == StorageModeArg::Archive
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
}

pub(crate) struct ValidatedCliArgs {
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
    let legacy = PathBuf::from("../lemmarium-harness");
    if legacy.join("verifier").join("cli.py").is_file() {
        return legacy;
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

pub(crate) fn build_verifier_from_cli(cli: &Cli) -> Result<Arc<dyn ProofVerifier>, String> {
    let network: Network = cli.network.into();
    let effective = cli.effective_verifier();
    if effective == VerifierBackendArg::Mock && network.is_production() {
        return Err(format!(
            "SECURITY VIOLATION: --verifier mock is strictly forbidden on {network:?} (use sandbox | shadow-nanoda | shadow)"
        ));
    }
    let backend = match effective {
        VerifierBackendArg::Mock => return Ok(Arc::new(MockVerifier::new())),
        VerifierBackendArg::Sandbox => HarnessBackend::Sandbox,
        VerifierBackendArg::ShadowNanoda => HarnessBackend::ShadowNanoda,
        VerifierBackendArg::Shadow => HarnessBackend::Shadow,
    };
    let harness_dir = resolve_harness_dir(cli.harness_dir.as_deref());
    let mut cfg = HarnessIpcConfig::new(backend, harness_dir);
    cfg.python_bin = cli.python_bin.clone();
    cfg.use_bwrap = cli.effective_use_bwrap();
    cfg.use_cgroup = cli.effective_use_cgroup();
    cfg.foundation_dir = resolve_foundation_dir(cli.foundation_dir.as_deref());
    // Enforce fail-closed production sandbox & cgroup isolation guard (`P3C-08`, `P3D-07`)
    cfg.validate_for_network(network)
        .map_err(|e| e.to_string())?;
    let ipc = HarnessIpcVerifier::new(cfg)?;
    Ok(Arc::new(ipc))
}

pub(crate) fn validate_early_cli(cli: &Cli) -> Result<ValidatedCliArgs, String> {
    if let Some(admin_addr) = cli.admin_listen
        && !admin_addr.ip().is_loopback()
    {
        return Err(format!(
            "SECURITY VIOLATION: --admin-listen MUST bind a loopback address (127.0.0.1 / ::1), got {admin_addr}"
        ));
    }
    if cli.verify_lanes == 0 || cli.verify_lanes > lemmarium_node::p2p::node::MAX_VERIFY_LANES {
        return Err(format!(
            "--verify-lanes must be within 1..={}, got {}",
            lemmarium_node::p2p::node::MAX_VERIFY_LANES,
            cli.verify_lanes
        ));
    }
    if cli.bundle_chunk_bytes == 0 || cli.bundle_chunk_bytes > MAX_SNAPSHOT_CHUNK_BYTES {
        return Err(format!(
            "--bundle-chunk-bytes must be within 1..={MAX_SNAPSHOT_CHUNK_BYTES}, got {}",
            cli.bundle_chunk_bytes
        ));
    }
    if cli.devnet_single_node && cli.network != NetworkArg::Devnet {
        return Err("--devnet-single-node is ONLY allowed with --network devnet".into());
    }
    if let Some(ep) = cli.export_profile
        && ep > 1
    {
        return Err(format!(
            "--export-profile must be 0 (PROP_ONLY) or 1 (SLIM_ROUTE_C), got {ep}"
        ));
    }
    let reward_wallet = match &cli.reward_wallet {
        Some(hex_str) => Some(parse_hash32_str(hex_str.trim(), "--reward-wallet")?),
        None => None,
    };
    let trusted_cp = match &cli.trusted_checkpoint {
        Some(raw) => Some(parse_trusted_checkpoint(raw)?),
        None => None,
    };
    if cli.sync_mode == SyncModeArg::Checkpoint {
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
    let verifier = build_verifier_from_cli(cli)?;
    Ok(ValidatedCliArgs {
        reward_wallet,
        trusted_checkpoint: trusted_cp,
        verifier,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_networks_reject_mock_verifier_and_default_to_sandbox() {
        for net in ["mainnet", "testnet"] {
            let cli_mock =
                Cli::try_parse_from(["lemmarium-node", "--network", net, "--verifier", "mock"])
                    .unwrap();
            let err = validate_early_cli(&cli_mock).err().expect("mock must fail");
            assert!(
                err.contains("SECURITY VIOLATION") && err.contains("mock"),
                "unexpected error for {net}: {err}"
            );

            let cli_default = Cli::try_parse_from(["lemmarium-node", "--network", net]).unwrap();
            assert_eq!(cli_default.effective_verifier(), VerifierBackendArg::Sandbox);
            #[cfg(target_os = "linux")]
            {
                assert!(cli_default.effective_use_bwrap());
                assert!(cli_default.effective_use_cgroup());
            }

            let cli_no_bwrap = Cli::try_parse_from([
                "lemmarium-node",
                "--network",
                net,
                "--verifier",
                "sandbox",
                "--use-bwrap=false",
            ])
            .unwrap();
            assert!(!cli_no_bwrap.effective_use_bwrap());
            let err_bwrap = build_verifier_from_cli(&cli_no_bwrap)
                .err()
                .expect("disabling bwrap on production must fail closed");
            assert!(err_bwrap.contains("SECURITY VIOLATION"));

            let cli_no_cgroup = Cli::try_parse_from([
                "lemmarium-node",
                "--network",
                net,
                "--verifier",
                "sandbox",
                "--use-cgroup=false",
            ])
            .unwrap();
            assert!(!cli_no_cgroup.effective_use_cgroup());
            let err_cg = build_verifier_from_cli(&cli_no_cgroup)
                .err()
                .expect("disabling cgroup on production must fail closed");
            assert!(err_cg.contains("SECURITY VIOLATION"));
        }
    }

    #[test]
    fn verify_lanes_defaults_to_serial_one_and_validates_bounds() {
        let cli_default = Cli::try_parse_from(["lemmarium-node"]).unwrap();
        assert_eq!(cli_default.verify_lanes, 1);
        assert!(validate_early_cli(&cli_default).is_ok());

        let cli_zero = Cli::try_parse_from(["lemmarium-node", "--verify-lanes", "0"]).unwrap();
        assert!(validate_early_cli(&cli_zero).is_err());

        let cli_many = Cli::try_parse_from(["lemmarium-node", "--verify-lanes", "17"]).unwrap();
        assert!(validate_early_cli(&cli_many).is_err());

        let cli_two = Cli::try_parse_from(["lemmarium-node", "--verify-lanes", "2"]).unwrap();
        assert_eq!(cli_two.verify_lanes, 2);
        assert!(validate_early_cli(&cli_two).is_ok());
    }

    #[test]
    fn devnet_defaults_to_mock_and_checkpoint_sync_mode_fails_closed() {
        let cli_dev = Cli::try_parse_from(["lemmarium-node", "--network", "devnet"]).unwrap();
        assert_eq!(cli_dev.effective_verifier(), VerifierBackendArg::Mock);
        assert!(validate_early_cli(&cli_dev).is_ok());

        let cp_anchor = format!("10:{}", "ab".repeat(32));
        let cli_cp = Cli::try_parse_from([
            "lemmarium-node",
            "--sync-mode",
            "checkpoint",
            "--trusted-checkpoint",
            &cp_anchor,
        ])
        .unwrap();
        let err = validate_early_cli(&cli_cp)
            .err()
            .expect("--sync-mode checkpoint must fail closed");
        assert!(err.contains("Phase 4"), "unexpected error: {err}");
    }

    #[test]
    fn default_round_timeout_matches_spec_01_and_allows_override() {
        let cli_default = Cli::try_parse_from(["lemmarium-node"]).unwrap();
        assert_eq!(cli_default.round_timeout_ms, 8_000);

        for net in ["devnet", "testnet", "mainnet"] {
            let cli_net = Cli::try_parse_from(["lemmarium-node", "--network", net]).unwrap();
            assert_eq!(
                cli_net.round_timeout_ms, 8_000,
                "default round_timeout_ms for {net} must match SPEC-01 §3.3 (8000 ms)"
            );
        }

        let cli_override =
            Cli::try_parse_from(["lemmarium-node", "--round-timeout-ms", "12000"]).unwrap();
        assert_eq!(cli_override.round_timeout_ms, 12_000);
    }
}
