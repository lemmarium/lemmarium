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

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use iroh::EndpointId;
use iroh::address_lookup::memory::MemoryLookup;
use lemmarium_crypto::{Hash32, WalletId, sha256};
use lemmarium_node::admin::{AdminServerHandle, start_admin_rpc_server};
use lemmarium_node::bundles::{BundleKind, DEFAULT_BUNDLE_INTERVAL_BLOCKS};
use lemmarium_node::dir_lock::DataDirLock;
use lemmarium_node::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
use lemmarium_node::p2p::rpc_bridge::{LiveNodeHandle, NodeEvent};
use lemmarium_node::rpc::{RpcServerHandle, start_public_rpc_server};
use lemmarium_node::wal::atomic_write_file;
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::LipRegistry;
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::snapshot::MAX_SNAPSHOT_CHUNK_BYTES;
use lemmarium_protocol::types::Network;
use lemmarium_verifier::ProofVerifier;

use crate::node_cli::cluster::{
    ClusterConfig, build_cluster_genesis_and_peers, build_heavy_mldsa_airdrop_body,
    run_cluster_node,
};
use crate::node_cli::keys::{
    load_bootstrap_peers, load_genesis_goals_file, load_or_create_node_keys,
};
use crate::node_cli::{Cli, validate_early_cli};

pub(crate) struct AttachedServices {
    rpc: Option<RpcServerHandle>,
    admin: Option<AdminServerHandle>,
    export_task: Option<tokio::task::JoinHandle<()>>,
}

impl AttachedServices {
    pub(crate) async fn shutdown(self) {
        if let Some(t) = self.export_task {
            t.abort();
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
    cli: &Cli,
    data_dir: &Path,
) -> Result<AttachedServices, String> {
    if let Some(mib) = cli.hot_cache_mib {
        let bytes = (mib as usize).saturating_mul(1024 * 1024);
        node.set_hot_cache_max_bytes(bytes);
    }

    let bundle_cfg = cli.effective_bundle_config();
    if bundle_cfg.serve_snapshots
        || bundle_cfg.serve_catalog
        || bundle_cfg.bundle_interval != DEFAULT_BUNDLE_INTERVAL_BLOCKS
        || bundle_cfg.chunk_size_bytes != MAX_SNAPSHOT_CHUNK_BYTES
    {
        node.configure_bundles(bundle_cfg.clone());
    }

    let export_task = if cli.export_bundles_on_start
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

    let rpc = if let Some(addr) = cli.rpc_listen {
        let srv = start_public_rpc_server(addr, node.handle()).await?;
        eprintln!("[lemmarium-node] Public RPC listening on {}", srv.base_url());
        Some(srv)
    } else {
        None
    };

    let admin = if let Some(addr) = cli.admin_listen {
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

    Ok(AttachedServices {
        rpc,
        admin,
        export_task,
    })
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
    let cli = Cli::parse();
    let validated = validate_early_cli(&cli)?;

    // Fast pre-generation mode for `--cluster` 64+ process WAN stress suites
    if let Some(out_path) = &cli.gen_heavy_body {
        let cluster_path = cli
            .cluster
            .as_ref()
            .ok_or("--gen-heavy-body requires --cluster <PATH>")?;
        let cluster: ClusterConfig = serde_json::from_slice(&fs::read(cluster_path)?)?;
        let (genesis, _, _) = build_cluster_genesis_and_peers(&cluster);
        let gh = genesis.genesis_hash();
        let body = build_heavy_mldsa_airdrop_body(
            Network::Devnet,
            gh,
            cluster.heavy_block_height.saturating_sub(1),
            cluster.heavy_block_tx_count,
        );
        let raw = body.encode_canonical();
        fs::write(out_path, &raw)?;
        println!(
            "Generated heavy ML-DSA-44 BlockBody: h={} txs={} bytes={} -> {}",
            cluster.heavy_block_height,
            body.ledger_txs.len(),
            raw.len(),
            out_path.display()
        );
        return Ok(());
    }

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();
    if let Some(wt) = cli.worker_threads {
        rt_builder.worker_threads(wt.max(1));
        rt_builder.max_blocking_threads((wt * 4).clamp(4, 16));
    }
    let rt = rt_builder.build()?;

    if let Some(cluster_path) = cli.cluster.clone() {
        rt.block_on(run_cluster_node(cli, cluster_path, validated.verifier))
    } else {
        rt.block_on(run_standalone_node(
            cli,
            validated.reward_wallet,
            validated.trusted_checkpoint,
            validated.verifier,
        ))
    }
}

/// Atomically persist `<data_dir>/genesis.cbor` for `--devnet-single-node` strictly AFTER
/// `LiveP2pNode::start_with_verifier` holds `DataDirLock` and has validated genesis against SQLite.
fn persist_devnet_genesis(data_dir: &Path, genesis: &GenesisConfig) -> Result<(), String> {
    let gen_path = data_dir.join("genesis.cbor");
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
    cli: Cli,
    reward_wallet_opt: Option<WalletId>,
    trusted_cp_opt: Option<(u64, Hash32)>,
    verifier: Arc<dyn ProofVerifier>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !cli.devnet_single_node && cli.genesis.is_none() {
        return Err(
            "missing network genesis: pass --devnet-single-node for an instant local 1-node Devnet, \
             --genesis <PATH> to join a multi-node network, or --cluster <PATH> for cluster stress testing"
                .into(),
        );
    }

    let network: Network = cli.network.into();
    let is_archive = cli.is_archive();

    // Fail fast before creating keys or mutating `<data_dir>` if another instance already holds
    // the exclusive writer lock (`#06`). Hold this pre-flight guard through key initialization and
    // drop it right before handing long-lived ownership to `LiveP2pNode::start_with_verifier`.
    let preflight_lock = DataDirLock::acquire(&cli.data_dir)?;

    let (auth_keypair, bls_secret, iroh_secret) =
        load_or_create_node_keys(&cli.data_dir, cli.key_alg)?;
    let my_nid = auth_keypair.public_key().derive_node_id();
    let reward_wallet = reward_wallet_opt
        .unwrap_or_else(|| sha256(&[b"lemmarium-reward-wallet-".as_slice(), &my_nid].concat()));

    let (genesis, genesis_goals, params, bootstrap_peers, lookup) = if cli.devnet_single_node {
        let mut params = ProtocolParams::devnet_v1();
        params.allow_single_node_bootstrap = true;
        params.min_genesis_nodes = 1;
        params.steady_witness_count = 1;
        params.committee_size_m = 1;
        params.committee_quorum_k = 1;
        params.da_required_copies = 1;
        params.seal_sector_chunks = 2;
        params.seal_sloth_rounds = 2;
        params.seal_grace_blocks = 2;
        if let Some(ep) = cli.export_profile {
            params.export_profile = ep;
        }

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
        };
        (genesis, goals, params, Vec::new(), MemoryLookup::new())
    } else if let Some(genesis_path) = &cli.genesis {
        let raw = fs::read(genesis_path)
            .map_err(|e| format!("failed to read genesis {}: {e}", genesis_path.display()))?;
        let genesis = GenesisConfig::decode_canonical(&raw)
            .map_err(|e| format!("invalid canonical CBOR genesis: {e:?}"))?;
        if genesis.network != network {
            return Err(format!(
                "genesis network {:?} does not match --network {:?}",
                genesis.network, network
            )
            .into());
        }
        let goals = match &cli.genesis_goals {
            Some(p) => load_genesis_goals_file(p)?,
            None => Vec::new(),
        };
        let params = match network {
            Network::Devnet => ProtocolParams::devnet_v1(),
            Network::Testnet | Network::Mainnet => ProtocolParams::mainnet_v1(),
        };
        let (peers, lookup) = match &cli.bootstrap {
            Some(p) => load_bootstrap_peers(p)?,
            None => (Vec::new(), MemoryLookup::new()),
        };
        (genesis, goals, params, peers, lookup)
    } else {
        unreachable!("validated above that either --devnet-single-node or --genesis is set");
    };

    if let Some((cp_h, cp_sha)) = trusted_cp_opt {
        eprintln!(
            "[lemmarium-node] Trusted checkpoint anchor recorded (height={} manifest_sha256={}); \
             note: automatic remote snapshot download for --sync-mode checkpoint is not yet wired, continuing with normal sync",
            cp_h,
            hex::encode(cp_sha)
        );
    }

    let block_interval_ms = cli
        .block_interval_ms
        .unwrap_or(if cli.devnet_single_node { 2_000 } else { 60_000 });
    let max_auto_height = if cli.max_height == 0 {
        u64::MAX
    } else {
        cli.max_height
    };
    let bootstrap_eps: Vec<EndpointId> = bootstrap_peers.iter().map(|&(_, ep)| ep).collect();

    // Release the pre-flight guard right before handing long-lived `DataDirLock` ownership to
    // `LiveP2pNode::start_with_verifier` (`#06`).
    drop(preflight_lock);

    let node = Arc::new(
        LiveP2pNode::start_with_verifier(
            LiveNodeConfig {
                genesis: genesis.clone(),
                genesis_goals,
                params,
                lips: LipRegistry::new(),
                auth_keypair,
                bls_secret,
                iroh_secret,
                is_archive,
                data_dir: Some(cli.data_dir.clone()),
                round_timeout: Duration::from_millis(cli.round_timeout_ms),
                block_interval: Duration::from_millis(block_interval_ms),
                auto_produce_blocks: true,
                max_auto_height,
                byzantine: ByzantineMode::Honest,
                transport: P2pTransportMode::Udp {
                    bind_addr: cli.bind,
                    static_lookup: lookup,
                },
            },
            bootstrap_eps,
            verifier,
        )
        .await?,
    );

    if cli.devnet_single_node
        && let Err(e) = persist_devnet_genesis(&cli.data_dir, &genesis)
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

    let services = attach_services(&node, &cli, &cli.data_dir).await?;

    eprintln!(
        "[lemmarium-node] Started | network={:?} verifier={:?} node_id={} endpoint_id={} archive={} serve_catalog={} serve_snapshots={} genesis_hash={}",
        network,
        cli.verifier,
        hex::encode(node.node_id()),
        node.endpoint_id(),
        is_archive,
        cli.serve_catalog || cli.serve_snapshots,
        cli.serve_snapshots,
        hex::encode(genesis.genesis_hash())
    );

    let dial_task = if !bootstrap_peers.is_empty() {
        let dial_node = node.clone();
        Some(tokio::spawn(async move {
            loop {
                for &(nid, ep_id) in &bootstrap_peers {
                    if nid != my_nid {
                        let _ = dial_node.connect_peer(nid, ep_id).await;
                    }
                }
                tokio::time::sleep(Duration::from_millis(2_000)).await;
            }
        }))
    } else {
        None
    };

    let deadline = cli
        .max_run_secs
        .filter(|&s| s > 0)
        .map(|s| Instant::now() + Duration::from_secs(s));

    run_event_loop(&node, cli.status_out.as_deref(), deadline).await;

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
        let dir = temp_main_dir("locked_startup");
        let existing_genesis = b"original-active-node-genesis-bytes";
        let gen_path = dir.join("genesis.cbor");
        fs::write(&gen_path, existing_genesis).unwrap();

        let active_lock = DataDirLock::acquire(&dir).expect("acquire active DataDirLock");

        let cli = Cli::try_parse_from([
            "lemmarium-node",
            "--devnet-single-node",
            "--data-dir",
            dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
        ])
        .unwrap();
        let validated = validate_early_cli(&cli).unwrap();

        let err = run_standalone_node(
            cli,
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
            !dir.join("keys").join("node.key.json").exists(),
            "keys/node.key.json must not be created while data_dir is locked"
        );
        assert!(
            !dir.join("state.sqlite").exists(),
            "state.sqlite must not be created while data_dir is locked"
        );
        assert!(
            !dir.join("consensus.wal").exists(),
            "consensus.wal must not be created while data_dir is locked"
        );

        drop(active_lock);
        let _ = fs::remove_dir_all(&dir);
    }
}
