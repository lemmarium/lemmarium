#![forbid(unsafe_code)]

//! `lemmarium-node`: Official Lemmarium consensus, committee, Archive DA,
//! Public JSON-RPC 2.0 / WebSocket, and Isolated Local Admin daemon (`SPEC-01..SPEC-05`).
//!
//! Supports:
//! 1. **Standalone single-node Devnet** (`--devnet-single-node`): instant local node with
//!    persistent `<data_dir>/keys/node.key.json`, default seed goal `"devnet/welcome"`,
//!    optional `--archive`, `--rpc-listen`, `--admin-listen`, `--serve-catalog`, `--serve-snapshots`.
//! 2. **Multi-node network join** (`--genesis <path> [--genesis-goals <path>] [--bootstrap <path>]`):
//!    joins Devnet / Testnet / Mainnet using canonical CBOR genesis and explicit bootstrap peers.
//! 3. **Deterministic multi-process WAN cluster mode** (`--cluster <path> --index <N>`):
//!    drives real Linux `ip netns + veth + tc netem` 8 -> 64+ OS process stress benchmarks.

mod node_cli;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use iroh::EndpointId;
use lemmarium_crypto::{Hash32, NodeId, WalletId, sha256};
use lemmarium_node::admin::{AdminServerHandle, start_admin_rpc_server};
use lemmarium_node::bundles::{BundleKind, DEFAULT_BUNDLE_INTERVAL_BLOCKS};
use lemmarium_node::dir_lock::DataDirLock;
use lemmarium_node::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
use lemmarium_node::p2p::rpc_bridge::{LiveNodeHandle, NodeEvent};
use lemmarium_node::rpc::{
    MetricsServerHandle, RpcServerHandle, start_metrics_server, start_public_rpc_server,
};
use lemmarium_node::wal::atomic_write_file;
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::LipRegistry;
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{
    DevnetOverrides, GenesisConfig, GenesisGoalEntry, GenesisSeed,
};
use lemmarium_protocol::snapshot::MAX_SNAPSHOT_CHUNK_BYTES;
use lemmarium_protocol::types::{Network, RecoveryTuple};
use lemmarium_verifier::ProofVerifier;

use lemmarium_node::cli_support::keys::{
    BootstrapConfig, load_bootstrap_config, load_genesis_file, load_genesis_goals_file,
    load_or_create_node_keys, load_recovery_bundle, load_recovery_toml,
};
use crate::node_cli::cluster::run_cluster_command;
use crate::node_cli::config::{NodeRuntimeConfig, resolve_runtime_config, run_config_cli};
use crate::node_cli::doctor::{run_doctor_cli, run_startup_preflight};
use crate::node_cli::init::run_init_cli;
use crate::node_cli::keygen::run_keygen_cli;
use crate::node_cli::{Cli, NodeCommand, SyncModeArg, validate_early_config};

pub(crate) struct AttachedServices {
    rpc: Option<RpcServerHandle>,
    admin: Option<AdminServerHandle>,
    metrics: Option<MetricsServerHandle>,
    export_task: Option<tokio::task::JoinHandle<()>>,
}

impl AttachedServices {
    pub(crate) async fn shutdown(self) {
        if let Some(t) = self.export_task {
            t.abort();
        }
        if let Some(metrics) = self.metrics {
            metrics.shutdown().await;
        }
        if let Some(admin) = self.admin {
            admin.shutdown().await;
        }
        if let Some(rpc) = self.rpc {
            rpc.shutdown().await;
        }
    }
}

pub(crate) async fn attach_services(
    node: &LiveP2pNode,
    cfg: &NodeRuntimeConfig,
    data_dir: &Path,
) -> Result<AttachedServices, String> {
    if let Some(mib) = cfg.hot_cache_mib {
        let bytes = (mib as usize).saturating_mul(1024 * 1024);
        node.set_hot_cache_max_bytes(bytes);
    }

    let bundle_cfg = cfg.effective_bundle_config();
    if bundle_cfg.serve_snapshots
        || bundle_cfg.serve_catalog
        || bundle_cfg.bundle_interval != DEFAULT_BUNDLE_INTERVAL_BLOCKS
        || bundle_cfg.chunk_size_bytes != MAX_SNAPSHOT_CHUNK_BYTES
    {
        node.configure_bundles(bundle_cfg.clone());
    }

    let export_task = if cfg.export_bundles_on_start
        && (bundle_cfg.serve_snapshots || bundle_cfg.serve_catalog)
    {
        let handle = node.handle();
        let serve_snap = bundle_cfg.serve_snapshots;
        let serve_cat = bundle_cfg.serve_catalog || bundle_cfg.serve_snapshots;
        let export_all = move |h: &LiveNodeHandle| {
            if serve_snap {
                let _ = h.export_bundle_now(BundleKind::State);
            }
            if serve_cat {
                let _ = h.export_bundle_now(BundleKind::Goals);
                let _ = h.export_bundle_now(BundleKind::Stubs);
            }
        };
        if handle.latest_height() >= 1 {
            export_all(&handle);
            None
        } else {
            let mut rx = handle.subscribe_events();
            Some(tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(NodeEvent::FinalizedHeader { height, .. }) if height >= 1 => {
                            export_all(&handle);
                            break;
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if handle.latest_height() >= 1 {
                                export_all(&handle);
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }))
        }
    } else {
        None
    };

    let rpc = if let Some(addr) = cfg.rpc_listen {
        let srv = start_public_rpc_server(addr, node.handle()).await?;
        eprintln!("[lemmarium-node] Public RPC listening on {}", srv.base_url());
        Some(srv)
    } else {
        None
    };

    let admin = if let Some(addr) = cfg.admin_listen {
        let token_path = data_dir.join("webui.token");
        let srv = start_admin_rpc_server(addr, token_path.clone(), node.handle()).await?;
        // SECURITY INVARIANT (`SPEC-05 §6`): NEVER print the bearer token itself!
        eprintln!(
            "[lemmarium-node] Isolated Local Admin RPC listening on {} (bearer token written to {})",
            srv.base_url(),
            token_path.display()
        );
        Some(srv)
    } else {
        None
    };

    let metrics = if let Some(addr) = cfg.metrics_listen {
        if !addr.ip().is_loopback() {
            eprintln!(
                "[lemmarium-node][WARN] --metrics-listen {addr} is non-loopback; prefer 127.0.0.1:31418 behind a private scrape tunnel or firewall"
            );
        }
        let srv = start_metrics_server(addr, node.handle()).await?;
        eprintln!(
            "[lemmarium-node] Prometheus metrics listening on {}/metrics",
            srv.base_url()
        );
        Some(srv)
    } else {
        None
    };

    Ok(AttachedServices {
        rpc,
        admin,
        metrics,
        export_task,
    })
}

const BOOTSTRAP_MAX_CONCURRENT_DIALS: usize = 8;
const BOOTSTRAP_BACKOFF_INITIAL: Duration = Duration::from_secs(2);
const BOOTSTRAP_BACKOFF_MAX: Duration = Duration::from_secs(30);
const BOOTSTRAP_IDLE_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Per-bootstrap-peer exponential dial backoff state (`#41`): `2s -> 4s -> 8s -> 16s -> 30s`
/// on consecutive failures, resetting to `2s` on success.
#[derive(Clone, Debug)]
pub(crate) struct BootstrapPeerState {
    pub(crate) node_id: NodeId,
    pub(crate) endpoint_id: EndpointId,
    pub(crate) backoff: Duration,
    pub(crate) next_attempt_at: Instant,
}

impl BootstrapPeerState {
    pub(crate) fn new(node_id: NodeId, endpoint_id: EndpointId, now: Instant) -> Self {
        Self {
            node_id,
            endpoint_id,
            backoff: BOOTSTRAP_BACKOFF_INITIAL,
            next_attempt_at: now,
        }
    }

    pub(crate) fn record_success(&mut self, now: Instant) {
        self.backoff = BOOTSTRAP_BACKOFF_INITIAL;
        self.next_attempt_at = now + self.backoff;
    }

    pub(crate) fn record_failure(&mut self, now: Instant) {
        let delay = self.backoff;
        self.next_attempt_at = now + delay;
        self.backoff = delay.saturating_mul(2).min(BOOTSTRAP_BACKOFF_MAX);
    }
}

/// Dial ready disconnected bootstrap peers in parallel with bounded concurrency (`<= max_concurrent`),
/// rotating the starting offset across rounds, skipping self and already-connected peers, and
/// updating each peer's exponential backoff (`#41`).
///
/// Returns `(attempted, succeeded)`.
pub(crate) async fn dial_bootstrap_round_concurrent(
    node: Arc<LiveP2pNode>,
    my_nid: NodeId,
    states: &mut [BootstrapPeerState],
    round_cursor: &mut usize,
    max_concurrent: usize,
) -> (usize, usize) {
    if states.is_empty() {
        return (0, 0);
    }
    let connected: BTreeSet<NodeId> = node.connected_peers().await.into_iter().collect();
    let now = Instant::now();
    let len = states.len();
    let start = *round_cursor % len;
    *round_cursor = (start + 1) % len;

    let mut ready_indices = Vec::new();
    for offset in 0..len {
        let idx = (start + offset) % len;
        let st = &mut states[idx];
        if st.node_id == my_nid {
            continue;
        }
        if connected.contains(&st.node_id) {
            st.backoff = BOOTSTRAP_BACKOFF_INITIAL;
            st.next_attempt_at = now;
            continue;
        }
        if now >= st.next_attempt_at {
            ready_indices.push(idx);
        }
    }

    if ready_indices.is_empty() {
        return (0, 0);
    }

    let cap = max_concurrent.max(1);
    let mut join_set: tokio::task::JoinSet<(usize, bool)> = tokio::task::JoinSet::new();
    let mut next_pos = 0usize;
    let mut attempted = 0usize;
    let mut succeeded = 0usize;

    while next_pos < ready_indices.len() && join_set.len() < cap {
        let idx = ready_indices[next_pos];
        next_pos += 1;
        let nid = states[idx].node_id;
        let ep_id = states[idx].endpoint_id;
        let dial_node = node.clone();
        attempted += 1;
        join_set.spawn(async move {
            let ok = dial_node.connect_peer(nid, ep_id).await.is_ok();
            (idx, ok)
        });
    }

    while let Some(res) = join_set.join_next().await {
        if let Ok((idx, ok)) = res {
            let finish_now = Instant::now();
            if ok {
                succeeded += 1;
                states[idx].record_success(finish_now);
            } else {
                states[idx].record_failure(finish_now);
            }
        }
        if next_pos < ready_indices.len() {
            let idx = ready_indices[next_pos];
            next_pos += 1;
            let nid = states[idx].node_id;
            let ep_id = states[idx].endpoint_id;
            let dial_node = node.clone();
            attempted += 1;
            join_set.spawn(async move {
                let ok = dial_node.connect_peer(nid, ep_id).await.is_ok();
                (idx, ok)
            });
        }
    }

    (attempted, succeeded)
}

/// Long-running bounded-concurrency parallel bootstrap dialer (`#41`):
/// dials up to `BOOTSTRAP_MAX_CONCURRENT_DIALS` (`8`) ready bootstrap peers in parallel so
/// unreachable/offline prefix entries never block healthy tail peers.
pub(crate) async fn run_parallel_bootstrap_dialer(
    node: Arc<LiveP2pNode>,
    my_nid: NodeId,
    bootstrap_peers: Vec<(NodeId, EndpointId)>,
) {
    let now = Instant::now();
    let mut seen = BTreeSet::new();
    let mut states: Vec<BootstrapPeerState> = bootstrap_peers
        .into_iter()
        .filter(|&(nid, _)| nid != my_nid && seen.insert(nid))
        .map(|(nid, ep_id)| BootstrapPeerState::new(nid, ep_id, now))
        .collect();
    if states.is_empty() {
        return;
    }
    let mut cursor = 0usize;
    loop {
        let (attempted, _) = dial_bootstrap_round_concurrent(
            node.clone(),
            my_nid,
            &mut states,
            &mut cursor,
            BOOTSTRAP_MAX_CONCURRENT_DIALS,
        )
        .await;
        let delay = if attempted == 0 {
            BOOTSTRAP_IDLE_POLL_INTERVAL
        } else {
            Duration::from_millis(250)
        };
        tokio::time::sleep(delay).await;
    }
}

pub(crate) async fn run_event_loop(
    node: &LiveP2pNode,
    status_out: Option<&Path>,
    deadline: Option<Instant>,
) {
    let mut ctrl_c = std::pin::pin!(tokio::signal::ctrl_c());
    loop {
        if let Some(out_path) = status_out {
            let snap = node.metrics_snapshot().await;
            if let Ok(json) = serde_json::to_vec_pretty(&snap) {
                let _ = atomic_write_file(out_path, &json);
            }
        }

        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            break;
        }

        tokio::select! {
            _ = &mut ctrl_c => {
                eprintln!("[lemmarium-node] Received Ctrl-C, shutting down cleanly...");
                break;
            }
            _ = tokio::time::sleep(Duration::from_millis(300)) => {}
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cli = Cli::parse();

    // Operator utility subcommands (`init`, `config`, `doctor`, `keygen`, hidden `cluster`)
    // execute cleanly without polluting pure runtime execution (`lemmarium-node --home <DIR>`).
    if let Some(cmd) = cli.command.take() {
        match cmd {
            NodeCommand::Init(args) => {
                let _ = run_init_cli(&args)?;
                return Ok(());
            }
            NodeCommand::Config(args) => {
                run_config_cli(&args)?;
                return Ok(());
            }
            NodeCommand::Doctor(args) => {
                run_doctor_cli(&args)?;
                return Ok(());
            }
            NodeCommand::Keygen(args) => {
                let _ = run_keygen_cli(&args)?;
                return Ok(());
            }
            NodeCommand::Cluster(args) => {
                return run_cluster_command(args);
            }
        }
    }

    let cfg = resolve_runtime_config(&cli)?;

    let validated = validate_early_config(&cfg)?;
    if cfg.preflight {
        run_startup_preflight(&cfg)?;
    }

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();
    if let Some(wt) = cfg.worker_threads {
        rt_builder.worker_threads(wt.max(1));
        rt_builder.max_blocking_threads((wt * 4).clamp(4, 16));
    }
    let rt = rt_builder.build()?;

    rt.block_on(run_standalone_node(
        cfg,
        validated.reward_wallet,
        validated.trusted_checkpoint,
        validated.verifier,
    ))
}

/// Atomically persist `<home>/config/genesis.cbor` for `--devnet-single-node` strictly AFTER
/// `LiveP2pNode::start_with_verifier` holds `DataDirLock` and has validated genesis against SQLite.
fn persist_devnet_genesis(config_dir: &Path, genesis: &GenesisConfig) -> Result<(), String> {
    fs::create_dir_all(config_dir).map_err(|e| {
        format!(
            "failed to create devnet config dir {}: {e}",
            config_dir.display()
        )
    })?;
    let gen_path = config_dir.join("genesis.cbor");
    let canonical = genesis.encode_canonical();
    let needs_write = match fs::symlink_metadata(&gen_path) {
        Err(_) => true,
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "SECURITY VIOLATION: devnet genesis path '{}' must not be a symlink",
                gen_path.display()
            ));
        }
        Ok(_) => fs::read(&gen_path).ok().as_deref() != Some(canonical.as_slice()),
    };
    if needs_write {
        atomic_write_file(&gen_path, &canonical).map_err(|e| {
            format!(
                "failed to persist devnet genesis {}: {e}",
                gen_path.display()
            )
        })?;
    }
    Ok(())
}

async fn run_standalone_node(
    cfg: NodeRuntimeConfig,
    reward_wallet_opt: Option<WalletId>,
    trusted_cp_opt: Option<(u64, Hash32)>,
    verifier: Arc<dyn ProofVerifier>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !cfg.devnet_single_node && cfg.genesis.is_none() {
        return Err(format!(
            "missing network genesis under '{}': run `lemmarium-node init --home {} --reward-wallet <YOUR_64_HEX_WALLET_ID>` to initialize `<home>` \
             from official R2 or a local `--genesis-dir`, or pass `--devnet-single-node` for an instant local 1-node Devnet",
            cfg.layout.config_dir.display(),
            cfg.layout.home_dir.display()
        )
        .into());
    }

    let network: Network = cfg.network.into();
    let is_archive = cfg.is_archive();

    // Fail fast before creating keys or mutating `<home>` if another instance already holds
    // the exclusive writer lock (`#06`). Hold this pre-flight guard through key initialization and
    // drop it right before handing long-lived ownership to `LiveP2pNode::start_with_verifier`.
    let preflight_lock = DataDirLock::acquire(&cfg.layout.data_dir)?;

    let reward_wallet = reward_wallet_opt.ok_or_else(|| {
        format!(
            "missing required `reward_wallet` in '{}/node.json' (never auto-derived): run `lemmarium-node init --home {} --reward-wallet <YOUR_64_HEX_WALLET_ID>` or set `\"reward_wallet\"` in `config/node.json`",
            cfg.layout.config_dir.display(),
            cfg.layout.home_dir.display()
        )
    })?;
    if reward_wallet == [0u8; 32] {
        return Err("reward_wallet cannot be the all-zero burn address".into());
    }

    let (auth_keypair, bls_secret, iroh_secret) =
        load_or_create_node_keys(&cfg.layout.home_dir, cfg.key_alg)?;
    let my_nid = auth_keypair.public_key().derive_node_id();

    let (genesis, genesis_goals, params, bootstrap_cfg) = if cfg.devnet_single_node {
        let goals = vec![GenesisGoalEntry {
            goal_id: "devnet/welcome".into(),
            title: "Devnet Welcome Seed Goal".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 10 * LEMMA_PER_QED,
            statement_raw_bytes: b"module\n@[expose] public def GoalStatement : Prop := True\n"
                .to_vec(),
        }];
        let goal_entries: Vec<(Vec<u8>, Vec<u8>)> = goals
            .iter()
            .map(|g| (g.goal_id.as_bytes().to_vec(), g.encode_canonical()))
            .collect();
        let goal_refs: Vec<(&[u8], &[u8])> = goal_entries
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();

        // #27: Embed canonical SPEC-01:706 8th-slot `DevnetOverrides` (`allow_single_node_bootstrap = true`,
        // `block_duration_sec = 60`, `blocks_per_epoch = 60`; all other params Mainnet-aligned) into
        // the persisted `<home>/config/genesis.cbor` and derive `params` via
        // `GenesisConfig::derive_protocol_params()`, so re-importing the exported `genesis.cbor`
        // reproduces 100% identical block cadence, consensus parameters, and State[0]!
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: sha256(&[b"lemmarium-devnet-single-".as_slice(), &my_nid].concat()),
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: sha256(b"mathlib-v4.36.0-manifest"),
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: auth_keypair.public_key(),
                seed_pubkey: bls_secret.public_key(),
                reward_wallet,
                is_archive,
            }],
            genesis_goals_merkle_root: merkle_root(&goal_refs),
            devnet_overrides: Some(DevnetOverrides {
                allow_single_node_bootstrap: Some(true),
                block_duration_sec: Some(60),
                blocks_per_epoch: Some(60),
                ..Default::default()
            }),
        };
        let params = genesis
            .derive_protocol_params()
            .map_err(|e| format!("devnet single-node genesis derivation failed: {e:?}"))?;
        (genesis, goals, params, BootstrapConfig::empty())
    } else if let Some(genesis_path) = &cfg.genesis {
        let genesis = load_genesis_file(genesis_path)?;
        if genesis.network != network {
            return Err(format!(
                "genesis network {:?} does not match --network {:?}",
                genesis.network, network
            )
            .into());
        }
        let goals = match &cfg.genesis_goals {
            Some(p) => load_genesis_goals_file(p)?,
            None => Vec::new(),
        };
        // #27: Unified parameter derivation from `GenesisConfig` (applies Devnet 8th-slot
        // `devnet_overrides` automatically while keeping Mainnet/Testnet locked to `mainnet_v1`).
        let params = genesis
            .derive_protocol_params()
            .map_err(|e| format!("genesis parameter derivation failed: {e:?}"))?;
        let bootstrap_cfg = match &cfg.bootstrap {
            Some(p) => load_bootstrap_config(p)?,
            None => BootstrapConfig::empty(),
        };
        if bootstrap_cfg.is_isolated() {
            eprintln!(
                "[WARN][lemmarium-node] Starting in isolated network mode: no --bootstrap peers or \
                 iroh_relays configured; this node can only accept inbound connections until peers are added"
            );
        }
        (genesis, goals, params, bootstrap_cfg)
    } else {
        unreachable!("validated above that either --devnet-single-node or --genesis is set");
    };

    // #09: Load optional `--recovery-bundle` (`Vec<RecoveryTuple>`) and/or `--recovery` (`recovery.toml`).
    let mut initial_recoveries: Vec<RecoveryTuple> = Vec::new();
    if let Some(bundle_path) = &cfg.recovery_bundle {
        initial_recoveries.extend(load_recovery_bundle(bundle_path)?);
    }
    if let Some(rec_path) = &cfg.recovery {
        let rec = load_recovery_toml(rec_path)?;
        if !initial_recoveries.iter().any(|existing| existing == &rec) {
            initial_recoveries.push(rec);
        }
    }
    for rec in &initial_recoveries {
        if rec.network != network {
            return Err(format!(
                "recovery network {:?} does not match --network {:?}",
                rec.network, network
            )
            .into());
        }
    }

    let relay_mode = bootstrap_cfg.relay_mode();
    let bootstrap_peers = bootstrap_cfg.peers;
    let lookup = bootstrap_cfg.lookup;
    let bootstrap_rpc_urls = bootstrap_cfg.default_rpc_urls;

    if cfg.sync_mode == SyncModeArg::Checkpoint {
        let (cp_h, cp_sha) = trusted_cp_opt.ok_or(
            "--sync-mode checkpoint requires --trusted-checkpoint <height>:<manifest_sha256_hex>",
        )?;
        let candidate_urls: Vec<String> = match &cfg.checkpoint_url {
            Some(u) => vec![u.clone()],
            None => bootstrap_rpc_urls,
        };
        let hot_cache_bytes = cfg
            .hot_cache_mib
            .map(|mib| (mib as usize).saturating_mul(1024 * 1024));
        match lemmarium_node::snapshot::fetch::bootstrap_checkpoint_into_data_dir(
            &cfg.layout.data_dir,
            &genesis,
            &genesis_goals,
            &params,
            my_nid,
            hot_cache_bytes,
            cp_h,
            cp_sha,
            &candidate_urls,
        )
        .await?
        {
            lemmarium_node::snapshot::fetch::CheckpointBootstrapOutcome::AlreadyAtOrPast {
                local_height,
            } => {
                eprintln!(
                    "[lemmarium-node][checkpoint] Local SQLite already at height={local_height} (>= trusted checkpoint {cp_h}); skipping snapshot download and resuming normal sync"
                );
            }
            lemmarium_node::snapshot::fetch::CheckpointBootstrapOutcome::Imported {
                height,
                source_url,
                payload_bytes,
                chunks,
                stubs_imported,
                elapsed_ms,
            } => {
                eprintln!(
                    "[lemmarium-node][checkpoint] Verified & imported trusted checkpoint height={height} sha256={} ({payload_bytes} B across {chunks} chunk(s), stubs={stubs_imported}) from {source_url} in {elapsed_ms} ms; resuming P2P sync from height {}",
                    hex::encode(cp_sha),
                    height + 1
                );
            }
        }
    } else if let Some((cp_h, cp_sha)) = trusted_cp_opt {
        eprintln!(
            "[WARN][lemmarium-node] --trusted-checkpoint {}:{} was supplied with --sync-mode full and ignored; pass --sync-mode checkpoint to bootstrap from a verified state snapshot",
            cp_h,
            hex::encode(cp_sha)
        );
    }

    // Network block cadence is strictly Genesis-locked (`params.block_duration_sec`); never
    // overridable per-node via CLI or `node.json`.
    let block_interval_ms = params.block_duration_sec.max(1).saturating_mul(1_000);
    let max_auto_height = if cfg.max_height == 0 {
        u64::MAX
    } else {
        cfg.max_height
    };
    let bootstrap_eps: Vec<EndpointId> = bootstrap_peers
        .iter()
        .filter(|&&(nid, _)| nid != my_nid)
        .map(|&(_, ep)| ep)
        .collect();
    if !bootstrap_peers.is_empty() && bootstrap_eps.is_empty() {
        eprintln!(
            "[lemmarium-node] Running as sole configured bootstrap entrypoint; listening for inbound peers"
        );
    }

    // Release the pre-flight guard right before handing long-lived `DataDirLock` ownership to
    // `LiveP2pNode::start_with_verifier` (`#06`).
    drop(preflight_lock);

    let node = Arc::new(
        LiveP2pNode::start_with_verifier_recoveries_and_lanes(
            LiveNodeConfig {
                genesis: genesis.clone(),
                genesis_goals,
                params,
                lips: LipRegistry::new(),
                auth_keypair,
                bls_secret,
                iroh_secret,
                is_archive,
                data_dir: Some(cfg.layout.data_dir.clone()),
                round_timeout: Duration::from_millis(cfg.round_timeout_ms),
                block_interval: Duration::from_millis(block_interval_ms),
                auto_produce_blocks: true,
                max_auto_height,
                byzantine: ByzantineMode::Honest,
                transport: P2pTransportMode::UdpWithRelay {
                    bind_addr: cfg.bind,
                    static_lookup: lookup,
                    relay_mode,
                },
            },
            bootstrap_eps,
            initial_recoveries,
            verifier,
            cfg.verify_lanes,
        )
        .await?,
    );

    if let Some(ref marker) = cfg.devnet_fault_pass_marker {
        node.set_devnet_fault_pass_marker(Some(marker.clone()))?;
        eprintln!(
            "[WARN][DEVNET_FAULT_INJECT] Opt-in Devnet fault-pass marker enabled on node={}; DO NOT run on honest/archive validators (signers WILL be slashed on 0x02 challenge!)",
            hex::encode(node.node_id())
        );
    }

    if cfg.devnet_single_node
        && let Err(e) = persist_devnet_genesis(&cfg.layout.config_dir, &genesis)
    {
        if let Ok(owned) = Arc::try_unwrap(node) {
            owned.shutdown().await;
        }
        return Err(e.into());
    }

    for &(nid, ep_id) in &bootstrap_peers {
        if nid != my_nid {
            node.register_known_endpoint(nid, ep_id).await;
        }
    }

    let services = attach_services(&node, &cfg, &cfg.layout.data_dir).await?;

    eprintln!(
        "[lemmarium-node] Started | network={:?} verifier={:?} verify_lanes={} block_duration_sec={} node_id={} endpoint_id={} archive={} serve_catalog={} serve_snapshots={} genesis_hash={}",
        network,
        cfg.effective_verifier(),
        cfg.verify_lanes,
        block_interval_ms / 1_000,
        hex::encode(node.node_id()),
        node.endpoint_id(),
        is_archive,
        cfg.serve_catalog || cfg.serve_snapshots,
        cfg.serve_snapshots,
        hex::encode(genesis.genesis_hash())
    );

    let dial_task = if !bootstrap_peers.is_empty() {
        let dial_node = node.clone();
        Some(tokio::spawn(run_parallel_bootstrap_dialer(
            dial_node,
            my_nid,
            bootstrap_peers,
        )))
    } else {
        None
    };

    let deadline = cfg
        .max_run_secs
        .filter(|&s| s > 0)
        .map(|s| Instant::now() + Duration::from_secs(s));

    run_event_loop(&node, cfg.status_out.as_deref(), deadline).await;

    if let Some(t) = dial_task {
        t.abort();
    }
    services.shutdown().await;
    if let Ok(owned) = Arc::try_unwrap(node) {
        owned.shutdown().await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use iroh::address_lookup::memory::MemoryLookup;
    use lemmarium_protocol::params::ProtocolParams;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_main_dir(tag: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_node_main_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn persist_devnet_genesis_writes_atomically_and_preserves_matching_file() {
        let dir = temp_main_dir("persist_genesis");
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: sha256(b"test-devnet-seed"),
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: sha256(b"test-manifest"),
            genesis_seeds: Vec::new(),
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: None,
        };
        let gen_path = dir.join("genesis.cbor");
        assert!(!gen_path.exists());

        persist_devnet_genesis(&dir, &genesis).expect("first persist must succeed");
        assert_eq!(fs::read(&gen_path).unwrap(), genesis.encode_canonical());

        // Calling again with the same genesis is idempotent and preserves exact bytes.
        persist_devnet_genesis(&dir, &genesis).expect("idempotent persist must succeed");
        assert_eq!(fs::read(&gen_path).unwrap(), genesis.encode_canonical());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn persist_devnet_genesis_rejects_symlink() {
        use std::os::unix::fs::symlink;

        let dir = temp_main_dir("persist_genesis_symlink");
        let decoy = dir.join("decoy.cbor");
        fs::write(&decoy, b"untouched").unwrap();
        symlink(&decoy, dir.join("genesis.cbor")).unwrap();

        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: sha256(b"test-devnet-seed"),
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: sha256(b"test-manifest"),
            genesis_seeds: Vec::new(),
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: None,
        };
        let err = persist_devnet_genesis(&dir, &genesis)
            .expect_err("symlink at genesis.cbor must fail closed");
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("symlink"),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read(&decoy).unwrap(), b"untouched");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn standalone_startup_fails_fast_when_data_dir_locked_without_clobbering_files() {
        let home = temp_main_dir("locked_startup");
        let cfg_dir = home.join("config");
        let data_dir = home.join("data");
        fs::create_dir_all(&cfg_dir).unwrap();
        let existing_genesis = b"original-active-node-genesis-bytes";
        let gen_path = cfg_dir.join("genesis.cbor");
        fs::write(&gen_path, existing_genesis).unwrap();
        fs::write(
            cfg_dir.join("node.json"),
            r#"{ "listen": { "p2p_udp": "127.0.0.1:0" } }"#,
        )
        .unwrap();

        let active_lock = DataDirLock::acquire(&data_dir).expect("acquire active DataDirLock");

        let cli = Cli::try_parse_from([
            "lemmarium-node",
            "--devnet-single-node",
            "--home",
            home.to_str().unwrap(),
        ])
        .unwrap();
        let cfg = resolve_runtime_config(&cli).unwrap();
        let validated = validate_early_config(&cfg).unwrap();

        let err = run_standalone_node(
            cfg,
            validated.reward_wallet,
            validated.trusted_checkpoint,
            validated.verifier,
        )
        .await
        .expect_err("second standalone node on locked data_dir must fail fast");
        assert!(
            err.to_string().contains("DATA_DIR_LOCKED"),
            "expected DATA_DIR_LOCKED error, got: {err}"
        );
        assert_eq!(fs::read(&gen_path).unwrap(), existing_genesis);
        assert!(
            !home.join("keys").join("node.key.json").exists(),
            "keys/node.key.json must not be created while data_dir is locked"
        );
        assert!(
            !data_dir.join("state.sqlite").exists(),
            "state.sqlite must not be created while data_dir is locked"
        );
        assert!(
            !data_dir.join("consensus.wal").exists(),
            "consensus.wal must not be created while data_dir is locked"
        );

        drop(active_lock);
        let _ = fs::remove_dir_all(&home);
    }

    #[tokio::test]
    async fn standalone_startup_rejects_missing_or_zero_reward_wallet_i12() {
        let home = temp_main_dir("missing_rw_i12");
        let cfg_dir = home.join("config");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("node.json"),
            r#"{ "listen": { "p2p_udp": "127.0.0.1:0" } }"#,
        )
        .unwrap();

        let cli = Cli::try_parse_from([
            "lemmarium-node",
            "--devnet-single-node",
            "--home",
            home.to_str().unwrap(),
        ])
        .unwrap();
        let cfg = resolve_runtime_config(&cli).unwrap();
        let validated = validate_early_config(&cfg).unwrap();
        assert!(validated.reward_wallet.is_none());
        let err = run_standalone_node(
            cfg,
            validated.reward_wallet,
            validated.trusted_checkpoint,
            validated.verifier,
        )
        .await
        .expect_err("standalone node without reward_wallet MUST fail closed (never derive black-hole wallet)");
        assert!(
            err.to_string().contains("missing required `reward_wallet`"),
            "unexpected error: {err}"
        );

        fs::write(
            cfg_dir.join("node.json"),
            format!(
                r#"{{ "reward_wallet": "{}", "listen": {{ "p2p_udp": "127.0.0.1:0" }} }}"#,
                "00".repeat(32)
            ),
        )
        .unwrap();
        let cli_zero = Cli::try_parse_from([
            "lemmarium-node",
            "--devnet-single-node",
            "--home",
            home.to_str().unwrap(),
        ])
        .unwrap();
        let cfg_zero = resolve_runtime_config(&cli_zero).unwrap();
        let err_zero = validate_early_config(&cfg_zero)
            .err()
            .expect("all-zero reward_wallet in node.json MUST be rejected");
        assert!(err_zero.contains("all-zero"), "unexpected error: {err_zero}");

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn audit_41_bootstrap_backoff_ladder_and_success_reset() {
        let now = Instant::now();
        let ep = iroh::SecretKey::from_bytes(&[0x41; 32]).public();
        let mut st = BootstrapPeerState::new([0x11; 32], ep, now);
        assert_eq!(st.backoff, Duration::from_secs(2));
        assert_eq!(st.next_attempt_at, now);

        let expected_delays = [2u64, 4, 8, 16, 30, 30];
        let mut cursor_t = now;
        for secs in expected_delays {
            st.record_failure(cursor_t);
            assert_eq!(
                st.next_attempt_at.duration_since(cursor_t),
                Duration::from_secs(secs),
                "unexpected exponential backoff delay"
            );
            cursor_t = st.next_attempt_at;
        }

        // Success resets backoff back to 2s
        st.record_success(cursor_t);
        assert_eq!(st.backoff, Duration::from_secs(2));
        assert_eq!(
            st.next_attempt_at.duration_since(cursor_t),
            Duration::from_secs(2)
        );
    }

    #[tokio::test]
    async fn audit_41_parallel_bootstrap_connects_healthy_tail_under_1s_past_3_offline_peers() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};

        use iroh::{EndpointAddr, SecretKey, TransportAddr};
        use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519};

        let make_sk = |tag: u8| {
            let mut sa = [0u8; 32];
            sa[0] = tag;
            sa[1] = 0x41;
            let mut sb = [0u8; 32];
            sb[0] = tag;
            sb[1] = 0x42;
            let mut si = [0u8; 32];
            si[0] = tag;
            si[1] = 0x43;
            (
                AuthKeypair::from_seed(SIG_ALG_ED25519, &sa).unwrap(),
                BlsSecretKey::keygen_ietf(&sb, b"audit-41-bls").unwrap(),
                SecretKey::from_bytes(&si),
            )
        };

        let (h_auth, h_bls, h_iroh) = make_sk(1);
        let (d_auth, d_bls, d_iroh) = make_sk(2);
        let mut params = ProtocolParams::devnet_v1();
        params.allow_single_node_bootstrap = true;

        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: sha256(b"audit-41-parallel-bootstrap"),
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: sha256(b"audit-41-manifest"),
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: h_auth.public_key(),
                seed_pubkey: h_bls.public_key(),
                reward_wallet: [0x01; 32],
                is_archive: false,
            }],
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: None,
        };

        let lookup = MemoryLookup::new();
        let healthy = LiveP2pNode::start(
            LiveNodeConfig {
                genesis: genesis.clone(),
                genesis_goals: Vec::new(),
                params: params.clone(),
                lips: LipRegistry::new(),
                auth_keypair: h_auth,
                bls_secret: h_bls,
                iroh_secret: h_iroh,
                is_archive: false,
                data_dir: None,
                round_timeout: Duration::from_secs(5),
                block_interval: Duration::from_secs(60),
                auto_produce_blocks: false,
                max_auto_height: 0,
                byzantine: ByzantineMode::Honest,
                transport: P2pTransportMode::Udp {
                    bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    static_lookup: lookup.clone(),
                },
            },
            vec![],
        )
        .await
        .unwrap();

        let dialer = Arc::new(
            LiveP2pNode::start(
                LiveNodeConfig {
                    genesis,
                    genesis_goals: Vec::new(),
                    params,
                    lips: LipRegistry::new(),
                    auth_keypair: d_auth,
                    bls_secret: d_bls,
                    iroh_secret: d_iroh,
                    is_archive: false,
                    data_dir: None,
                    round_timeout: Duration::from_secs(5),
                    block_interval: Duration::from_secs(60),
                    auto_produce_blocks: false,
                    max_auto_height: 0,
                    byzantine: ByzantineMode::Honest,
                    transport: P2pTransportMode::Udp {
                        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                        static_lookup: lookup.clone(),
                    },
                },
                vec![],
            )
            .await
            .unwrap(),
        );
        lookup.add_endpoint_info(healthy.endpoint_addr());
        lookup.add_endpoint_info(dialer.endpoint_addr());

        // Bind 3 silent blackhole UDP sockets at the front of `--bootstrap`.
        // A sequential dialer would stall for 3 * 5s = 15s before touching the healthy 4th peer!
        let mut blackholes = Vec::new();
        let mut bootstrap_peers = Vec::new();
        for idx in 0u8..3 {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = sock.local_addr().unwrap();
            let ep = SecretKey::from_bytes(&[0xD0 + idx; 32]).public();
            let nid: NodeId = [0xE0 + idx; 32];
            lookup.add_endpoint_info(EndpointAddr::from_parts(ep, [TransportAddr::Ip(addr)]));
            dialer.register_known_endpoint(nid, ep).await;
            blackholes.push(sock);
            bootstrap_peers.push((nid, ep));
        }
        // Put the healthy peer strictly LAST (index 3) behind the 3 offline prefix peers!
        dialer
            .register_known_endpoint(healthy.node_id(), healthy.endpoint_id())
            .await;
        bootstrap_peers.push((healthy.node_id(), healthy.endpoint_id()));

        let start = Instant::now();
        let dial_task = tokio::spawn(run_parallel_bootstrap_dialer(
            dialer.clone(),
            dialer.node_id(),
            bootstrap_peers.clone(),
        ));

        let mut connected_at = None;
        while start.elapsed() < Duration::from_secs(2) {
            if dialer.connected_peers().await.contains(&healthy.node_id()) {
                connected_at = Some(start.elapsed());
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        dial_task.abort();
        let _ = dial_task.await;

        let elapsed = connected_at.expect("healthy tail peer MUST connect despite 3 offline prefix peers");
        assert!(
            elapsed < Duration::from_secs(1),
            "parallel bootstrap dialer must connect healthy tail peer in < 1s (got {elapsed:?})"
        );

        // Verify `dial_bootstrap_round_concurrent` skips already-connected healthy peer and
        // respects per-peer backoff while advancing `round_cursor`.
        let now = Instant::now();
        let mut states: Vec<BootstrapPeerState> = bootstrap_peers
            .iter()
            .map(|&(nid, ep)| {
                let mut s = BootstrapPeerState::new(nid, ep, now);
                if nid != healthy.node_id() {
                    s.record_failure(now); // put offline peers in backoff
                }
                s
            })
            .collect();
        let mut cursor = 0usize;
        let (attempted, succeeded) = dial_bootstrap_round_concurrent(
            dialer.clone(),
            dialer.node_id(),
            &mut states,
            &mut cursor,
            BOOTSTRAP_MAX_CONCURRENT_DIALS,
        )
        .await;
        assert_eq!(attempted, 0, "connected healthy peer & backed-off offline peers must not be redialed");
        assert_eq!(succeeded, 0);
        assert_eq!(cursor, 1, "round cursor must rotate across rounds");

        drop(blackholes);
        healthy.shutdown().await;
        if let Ok(owned) = Arc::try_unwrap(dialer) {
            owned.shutdown().await;
        }
    }

    #[tokio::test]
    async fn audit_27_devnet_single_node_genesis_reimport_continues_producing_blocks() {
        use lemmarium_protocol::params::{EXPORT_PROFILE_PROP_ONLY, MIN_EARNED_BOND_FLOOR_LEMMA};

        // Phase 1: Start via `--devnet-single-node --home <dir>` and verify the persisted
        // `<home>/config/genesis.cbor` carries Mainnet-aligned Devnet defaults (`block_duration_sec = 60`,
        // `blocks_per_epoch = 60`, `export_profile = 0 [PROP_ONLY]`, `seal_grace_blocks = 10`,
        // `earned_bond_floor_lemma = 25 QED`, `allow_single_node_bootstrap = true`).
        let dir1 = temp_main_dir("audit27_defaults");
        let cfg_dir1 = dir1.join("config");
        fs::create_dir_all(&cfg_dir1).unwrap();
        fs::write(
            cfg_dir1.join("node.json"),
            r#"{
  "reward_wallet": "1111111111111111111111111111111111111111111111111111111111111111",
  "listen": { "p2p_udp": "127.0.0.1:0" },
  "runtime": { "round_timeout_ms": 1000, "max_run_secs": 1 }
}"#,
        )
        .unwrap();
        let cli1 = Cli::try_parse_from([
            "lemmarium-node",
            "--home",
            dir1.to_str().unwrap(),
            "--devnet-single-node",
        ])
        .unwrap();
        let cfg1 = resolve_runtime_config(&cli1).unwrap();
        let val1 = validate_early_config(&cfg1).unwrap();
        run_standalone_node(
            cfg1,
            val1.reward_wallet,
            val1.trusted_checkpoint,
            val1.verifier,
        )
        .await
        .expect("devnet-single-node phase 1 must run and persist config/genesis.cbor");

        let gen_path1 = cfg_dir1.join("genesis.cbor");
        assert!(gen_path1.exists(), "config/genesis.cbor must be persisted on disk");
        let loaded_gen = load_genesis_file(&gen_path1).expect("persisted genesis.cbor must validate");
        assert!(
            loaded_gen
                .devnet_overrides
                .as_ref()
                .is_some_and(|ov| ov.allow_single_node_bootstrap == Some(true)
                    && ov.block_duration_sec == Some(60)
                    && ov.blocks_per_epoch == Some(60)),
            "persisted genesis.cbor must embed SPEC-01:706 allow_single_node_bootstrap + 60s/60-block Devnet overrides"
        );
        let derived_params = loaded_gen.derive_protocol_params().unwrap();
        assert!(derived_params.allow_single_node_bootstrap);
        assert_eq!(derived_params.min_genesis_nodes, 1);
        assert_eq!(derived_params.block_duration_sec, 60);
        assert_eq!(derived_params.blocks_per_epoch, 60);
        assert_eq!(derived_params.export_profile, EXPORT_PROFILE_PROP_ONLY);
        assert_eq!(derived_params.seal_grace_blocks, 10);
        assert_eq!(derived_params.earned_bond_floor_lemma, MIN_EARNED_BOND_FLOOR_LEMMA);
        let _ = fs::remove_dir_all(&dir1);

        // Phase 2: Fast 1s Devnet genesis (`block_duration_sec = 1`) proves auto-discovered
        // `<home>/config/genesis.cbor` drives block cadence from Genesis and continues cleanly across restarts!
        let dir2 = temp_main_dir("audit27_reimport_fast");
        let cfg_dir2 = dir2.join("config");
        fs::create_dir_all(&cfg_dir2).unwrap();
        let (auth, bls, _) = load_or_create_node_keys(&dir2, crate::node_cli::KeyAlgArg::Mldsa44).unwrap();
        let nid = auth.public_key().derive_node_id();
        let fast_gen = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: sha256(b"audit27-fast-reimport"),
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: sha256(b"mathlib-v4.36.0-manifest"),
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: auth.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: sha256(&[b"lemmarium-reward-wallet-".as_slice(), &nid].concat()),
                is_archive: false,
            }],
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: Some(DevnetOverrides {
                allow_single_node_bootstrap: Some(true),
                block_duration_sec: Some(1),
                blocks_per_epoch: Some(60),
                ..Default::default()
            }),
        };
        persist_devnet_genesis(&cfg_dir2, &fast_gen).unwrap();

        let node_cfg_path2 = cfg_dir2.join("node.json");
        fs::write(
            &node_cfg_path2,
            r#"{
  "network": "devnet",
  "reward_wallet": "1111111111111111111111111111111111111111111111111111111111111111",
  "listen": { "p2p_udp": "127.0.0.1:0" },
  "runtime": { "round_timeout_ms": 1000, "max_height": 1, "max_run_secs": 4 }
}"#,
        )
        .unwrap();
        let cli_a = Cli::try_parse_from(["lemmarium-node", "--home", dir2.to_str().unwrap()]).unwrap();
        let cfg_a = resolve_runtime_config(&cli_a).unwrap();
        let val_a = validate_early_config(&cfg_a).unwrap();
        run_standalone_node(cfg_a, val_a.reward_wallet, val_a.trusted_checkpoint, val_a.verifier)
            .await
            .expect("fast genesis run 1 must produce h >= 1");

        // Restart on the SAME `--home` with ZERO `--devnet-single-node` flags
        let status_path = dir2.join("data").join("status.json");
        fs::write(
            &node_cfg_path2,
            r#"{
  "network": "devnet",
  "reward_wallet": "1111111111111111111111111111111111111111111111111111111111111111",
  "listen": { "p2p_udp": "127.0.0.1:0" },
  "runtime": { "round_timeout_ms": 1000, "max_height": 3, "max_run_secs": 5 }
}"#,
        )
        .unwrap();
        let cli_b = Cli::try_parse_from(["lemmarium-node", "--home", dir2.to_str().unwrap()]).unwrap();
        let cfg_b = resolve_runtime_config(&cli_b).unwrap();
        let val_b = validate_early_config(&cfg_b).unwrap();
        run_standalone_node(cfg_b, val_b.reward_wallet, val_b.trusted_checkpoint, val_b.verifier)
            .await
            .expect("re-imported genesis node must continue producing blocks cleanly");

        let status_json: serde_json::Value =
            serde_json::from_slice(&fs::read(&status_path).unwrap()).unwrap();
        let h_final = status_json["latest_height"].as_u64().unwrap_or(0);
        assert!(
            h_final >= 2,
            "re-imported genesis node must advance past h=1 to h >= 2, got h={h_final}"
        );

        let _ = fs::remove_dir_all(&dir2);
    }

    #[tokio::test]
    async fn audit_10_bootstrap_toml_multi_addr_failover_connects_second_reachable_addr() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};

        use iroh::SecretKey;
        use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519};

        let dir = temp_main_dir("audit10_multiaddr");
        let (a_auth, a_bls, a_iroh) = (
            AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x61; 32]).unwrap(),
            BlsSecretKey::keygen_ietf(&[0x62; 32], b"a10-a").unwrap(),
            SecretKey::from_bytes(&[0x63; 32]),
        );
        let (b_auth, b_bls, b_iroh) = (
            AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x64; 32]).unwrap(),
            BlsSecretKey::keygen_ietf(&[0x65; 32], b"a10-b").unwrap(),
            SecretKey::from_bytes(&[0x66; 32]),
        );
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: sha256(b"audit-10-failover"),
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: sha256(b"audit-10-manifest"),
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: a_auth.public_key(),
                seed_pubkey: a_bls.public_key(),
                reward_wallet: [0x11; 32],
                is_archive: false,
            }],
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: Some(DevnetOverrides {
                allow_single_node_bootstrap: Some(true),
                ..Default::default()
            }),
        };
        let params = genesis.derive_protocol_params().unwrap();

        let seed_node = LiveP2pNode::start(
            LiveNodeConfig {
                genesis: genesis.clone(),
                genesis_goals: Vec::new(),
                params: params.clone(),
                lips: LipRegistry::new(),
                auth_keypair: a_auth,
                bls_secret: a_bls,
                iroh_secret: a_iroh,
                is_archive: false,
                data_dir: None,
                round_timeout: Duration::from_secs(5),
                block_interval: Duration::from_secs(60),
                auto_produce_blocks: false,
                max_auto_height: 0,
                byzantine: ByzantineMode::Honest,
                transport: P2pTransportMode::Udp {
                    bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    static_lookup: MemoryLookup::new(),
                },
            },
            vec![],
        )
        .await
        .unwrap();

        // Bind a dead blackhole UDP port as the FIRST direct_addr, and seed_node's live addr as SECOND!
        let dead_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();
        let live_addr = seed_node
            .endpoint_addr()
            .ip_addrs()
            .next()
            .copied()
            .expect("seed_node bound IP addr");

        let boot_toml = format!(
            "allow_public_iroh_relays = false\nbootstrap_peers = [\n  {{ endpoint_id = \"{}\", node_id = \"{}\", direct_addrs = [\"{}\", \"{}\"] }},\n]\n",
            seed_node.endpoint_id(),
            hex::encode(seed_node.node_id()),
            dead_addr,
            live_addr,
        );
        let boot_path = dir.join("bootstrap.toml");
        fs::write(&boot_path, boot_toml).unwrap();
        let boot_cfg = load_bootstrap_config(&boot_path).unwrap();
        let boot_eps: Vec<EndpointId> = boot_cfg.peers.iter().map(|&(_, ep)| ep).collect();
        let relay_mode = boot_cfg.relay_mode();

        let dialer = Arc::new(
            LiveP2pNode::start(
                LiveNodeConfig {
                    genesis,
                    genesis_goals: Vec::new(),
                    params,
                    lips: LipRegistry::new(),
                    auth_keypair: b_auth,
                    bls_secret: b_bls,
                    iroh_secret: b_iroh,
                    is_archive: false,
                    data_dir: None,
                    round_timeout: Duration::from_secs(5),
                    block_interval: Duration::from_secs(60),
                    auto_produce_blocks: false,
                    max_auto_height: 0,
                    byzantine: ByzantineMode::Honest,
                    transport: P2pTransportMode::UdpWithRelay {
                        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                        static_lookup: boot_cfg.lookup,
                        relay_mode,
                    },
                },
                boot_eps,
            )
            .await
            .unwrap(),
        );
        for &(nid, ep) in &boot_cfg.peers {
            dialer.register_known_endpoint(nid, ep).await;
        }
        dialer
            .connect_peer(seed_node.node_id(), seed_node.endpoint_id())
            .await
            .expect("multi-addr bootstrap.toml must connect via 2nd reachable direct_addr");
        assert!(dialer.connected_peers().await.contains(&seed_node.node_id()));

        drop(dead_sock);
        seed_node.shutdown().await;
        if let Ok(owned) = Arc::try_unwrap(dialer) {
            owned.shutdown().await;
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
