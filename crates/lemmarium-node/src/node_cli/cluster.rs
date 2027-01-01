//! Deterministic multi-process WAN cluster runner (`--cluster <path> --index <N>`).

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Args;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::{EndpointAddr, EndpointId, SecretKey, TransportAddr};
use lemmarium_crypto::{
    AuthKeypair, AuthSig, BlsSecretKey, NodeId, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, sha256,
};
use lemmarium_node::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::LipRegistry;
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisSeed, ProtocolParams};
use lemmarium_protocol::types::{BlockBody, Network, TxHeader, TxPayloadHead};
use lemmarium_verifier::{MockVerifier, ProofVerifier};
use serde::{Deserialize, Serialize};

use crate::{attach_services, run_event_loop};

use super::Cli;
use super::config::{NodeConfigFile, NodeHomeLayout, merge_cli_and_file_config, resolve_home_dir};

/// Hidden internal subcommand arguments for `lemmarium-node cluster` (local netns WAN stress harness).
#[derive(Args, Debug, Clone)]
pub(crate) struct ClusterArgs {
    /// Path to deterministic `cluster.json` topology file
    #[arg(long)]
    pub(crate) spec: PathBuf,
    /// Structured home directory for this cluster node (`<home>/data/...`)
    #[arg(long)]
    pub(crate) home: Option<PathBuf>,
    /// Node index inside `--spec` JSON (required unless `--gen-heavy-body` is set)
    #[arg(long)]
    pub(crate) index: Option<usize>,
    /// Override Archive DA mode for this cluster node
    #[arg(long)]
    pub(crate) archive: bool,
    /// Optional explicit status output path (defaults to `<home>/data/status.json`)
    #[arg(long)]
    pub(crate) status_out: Option<PathBuf>,
    /// Pre-generated canonical CBOR heavy `BlockBody` file
    #[arg(long)]
    pub(crate) heavy_body_file: Option<PathBuf>,
    /// Pre-generate shared heavy ML-DSA-44 `BlockBody` CBOR once from `--spec` and exit
    #[arg(long)]
    pub(crate) gen_heavy_body: Option<PathBuf>,
    /// Disable full-cluster directory pre-seeding (only seed sparse `gossip_bootstrap ∪ peers`, `#32`)
    #[arg(long)]
    pub(crate) cold_discovery: bool,
    /// Override Tokio async worker thread count (useful for 64+ process benchmarks)
    #[arg(long)]
    pub(crate) worker_threads: Option<usize>,
    /// Auto-shutdown deadline in seconds (`0` = run until Ctrl-C; defaults to `120`)
    #[arg(long)]
    pub(crate) max_run_secs: Option<u64>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ClusterNodeSpec {
    pub(crate) idx: usize,
    pub(crate) addr: SocketAddr,
    pub(crate) is_archive: bool,
    #[serde(default)]
    pub(crate) byzantine: String,
    /// Optional sparse `/lemmarium/wire/1` peer indices (`K = 8..12` for large-scale topologies).
    /// When empty, dials all other nodes in the cluster (full mesh, backward compatible with 8-node runs).
    #[serde(default)]
    pub(crate) peers: Vec<usize>,
    /// Optional decentralized `iroh-gossip` bootstrap peer indices (2-3 peers for large-scale runs).
    /// When empty, passes all other cluster endpoints.
    #[serde(default)]
    pub(crate) gossip_bootstrap: Vec<usize>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ClusterConfig {
    pub(crate) witness_count: usize,
    pub(crate) target_height: u64,
    pub(crate) round_timeout_ms: u64,
    pub(crate) block_interval_ms: u64,
    /// Optional height at which proposer packs a large `0xF0` ML-DSA-44 payload (`heavy_block_tx_count` txs).
    #[serde(default)]
    pub(crate) heavy_block_height: u64,
    #[serde(default)]
    pub(crate) heavy_block_tx_count: usize,
    /// When `false` (or `--cold-discovery` is passed), `MemoryLookup` and `known_endpoints` are
    /// seeded ONLY with each node's sparse `gossip_bootstrap ∪ peers` instead of all cluster nodes (`#32`).
    #[serde(default = "default_true")]
    pub(crate) preseed_directory: bool,
    pub(crate) nodes: Vec<ClusterNodeSpec>,
}

pub(crate) type PeerInfo = (usize, NodeId, EndpointId);

pub(crate) fn derive_cluster_node_keys(idx: usize) -> (AuthKeypair, BlsSecretKey, SecretKey) {
    let mut seed = [0u8; 32];
    seed[0] = (idx as u8).wrapping_add(1);
    seed[1] = (idx >> 8) as u8;
    seed[2] = 0x4D;
    seed[3] = 0x33;
    let auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &seed).expect("ed25519");
    let bls = BlsSecretKey::keygen_ietf(&seed, b"lemmarium-m3-proc").expect("bls");
    let iroh_seed = sha256(&[b"iroh-m3-".as_slice(), &seed].concat());
    let iroh_sk = SecretKey::from_bytes(&iroh_seed);
    (auth, bls, iroh_sk)
}

pub(crate) fn parse_byzantine(s: &str) -> ByzantineMode {
    match s {
        "equivocate" => ByzantineMode::EquivocateVotes,
        "poison" => ByzantineMode::PoisonShards,
        "silent" => ByzantineMode::Silent,
        _ => ByzantineMode::Honest,
    }
}

/// Build a heavy valid Devnet block body (`N` `0xF0` Devnet airdrops using `ML-DSA-44` first-spend
/// senders -> `~3.85 KiB` per tx! `400` txs ≈ `~1.54 MiB`, `800` txs ≈ `~3.08 MiB`!).
pub(crate) fn build_heavy_mldsa_airdrop_body(
    network: Network,
    chain_ctx: [u8; 32],
    block_ref: u64,
    count: usize,
) -> BlockBody {
    let mut txs = Vec::with_capacity(count);
    for i in 0..count {
        let seed = sha256(&[b"heavy-m3-wallet-".as_slice(), &(i as u64).to_be_bytes()].concat());
        let kp = AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &seed).expect("mldsa");
        let pk = kp.public_key();
        let sender = pk.derive_wallet_id();
        let recip = sha256(&[b"heavy-recip-".as_slice(), &(i as u64).to_be_bytes()].concat());
        let mut hdr = TxHeader {
            version: 1,
            network,
            chain_context_hash: chain_ctx,
            sender,
            sender_pubkey_opt: Some(pk),
            seq_num: 1,
            block_ref,
            payload_head: TxPayloadHead::DevnetAirdrop { recipient: recip },
            sig: AuthSig {
                alg_id: kp.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let cid = hdr.tx_cid();
        hdr.sig = kp.sign_deterministic(&cid).unwrap();
        txs.push(hdr);
    }
    BlockBody {
        ledger_txs: txs,
        ..Default::default()
    }
}

pub(crate) fn build_cluster_genesis_and_peers(
    cluster: &ClusterConfig,
) -> (GenesisConfig, Vec<PeerInfo>, MemoryLookup) {
    build_cluster_genesis_and_peers_scoped(cluster, None, true)
}

/// Build cluster `GenesisConfig`, peer IDs, and `MemoryLookup`, optionally restricting `lookup`
/// to ONLY `for_node_idx`'s sparse initial bootstrap + wire neighbors when `preseed_directory == false` (`#32`).
pub(crate) fn build_cluster_genesis_and_peers_scoped(
    cluster: &ClusterConfig,
    for_node_idx: Option<usize>,
    preseed_directory: bool,
) -> (GenesisConfig, Vec<PeerInfo>, MemoryLookup) {
    let allowed_seed_indices: Option<BTreeSet<usize>> = if preseed_directory {
        None
    } else if let Some(my_idx) = for_node_idx
        && let Some(spec) = cluster.nodes.iter().find(|n| n.idx == my_idx)
    {
        let mut set = BTreeSet::new();
        set.insert(my_idx);
        set.extend(spec.gossip_bootstrap.iter().copied());
        set.extend(spec.peers.iter().copied());
        Some(set)
    } else {
        None
    };

    let mut seeds = Vec::with_capacity(cluster.nodes.len());
    let mut peer_infos = Vec::with_capacity(cluster.nodes.len());
    let lookup = MemoryLookup::new();

    for spec in &cluster.nodes {
        let (auth, bls, iroh_sk) = derive_cluster_node_keys(spec.idx);
        let nid = auth.public_key().derive_node_id();
        let ep_id = iroh_sk.public();
        seeds.push(GenesisSeed {
            auth_pubkey: auth.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: sha256(&[(spec.idx as u8), (spec.idx >> 8) as u8]),
            is_archive: spec.is_archive,
        });
        if allowed_seed_indices
            .as_ref()
            .is_none_or(|allowed| allowed.contains(&spec.idx))
        {
            let ep_addr = EndpointAddr::from_parts(ep_id, [TransportAddr::Ip(spec.addr)]);
            lookup.add_endpoint_info(ep_addr);
        }
        peer_infos.push((spec.idx, nid, ep_id));
    }
    seeds.sort_by_key(GenesisSeed::node_id);

    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: sha256(b"lemmarium-m3-netns-genesis"),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x33; 32],
        genesis_seeds: seeds,
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };
    (genesis, peer_infos, lookup)
}

pub(crate) fn run_cluster_command(args: ClusterArgs) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(out_path) = &args.gen_heavy_body {
        let cluster: ClusterConfig = serde_json::from_slice(&fs::read(&args.spec)?)?;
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
    if let Some(wt) = args.worker_threads {
        rt_builder.worker_threads(wt.max(1));
        rt_builder.max_blocking_threads((wt * 4).clamp(4, 16));
    }
    let rt = rt_builder.build()?;
    let verifier: Arc<dyn ProofVerifier> = Arc::new(MockVerifier::new_strict());
    rt.block_on(run_cluster_node(args, verifier))
}

pub(crate) async fn run_cluster_node(
    args: ClusterArgs,
    verifier: Arc<dyn ProofVerifier>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cluster: ClusterConfig = serde_json::from_slice(&fs::read(&args.spec)?)?;
    let my_idx = args.index.ok_or("missing --index for `cluster` mode")?;
    let max_run_secs = args.max_run_secs.unwrap_or(120);
    let preseed_dir = cluster.preseed_directory && !args.cold_discovery;
    let layout = NodeHomeLayout::from_home(resolve_home_dir(args.home.as_deref()));
    let mut cli_overlay = Cli::default_empty();
    cli_overlay.archive = args.archive;
    let runtime_cfg = merge_cli_and_file_config(layout.clone(), &cli_overlay, NodeConfigFile::default());
    let status_out = args.status_out.unwrap_or_else(|| layout.status_out_path());

    let my_spec = cluster
        .nodes
        .iter()
        .find(|n| n.idx == my_idx)
        .ok_or("index not found in cluster.json")?
        .clone();

    let mut params = ProtocolParams::devnet_v1();
    params.steady_witness_count = cluster.witness_count;

    let (genesis, peer_infos, lookup) =
        build_cluster_genesis_and_peers_scoped(&cluster, Some(my_idx), preseed_dir);
    let gh = genesis.genesis_hash();
    let (my_auth, my_bls, my_iroh_sk) = derive_cluster_node_keys(my_idx);

    let bootstrap_eps: Vec<_> = if my_spec.gossip_bootstrap.is_empty() {
        peer_infos
            .iter()
            .filter(|(idx, _, _)| *idx != my_idx)
            .map(|(_, _, ep)| *ep)
            .collect()
    } else {
        my_spec
            .gossip_bootstrap
            .iter()
            .filter(|&&idx| idx != my_idx)
            .filter_map(|&idx| {
                peer_infos
                    .iter()
                    .find(|(p_idx, _, _)| *p_idx == idx)
                    .map(|(_, _, ep)| *ep)
            })
            .collect()
    };

    let node = Arc::new(
        LiveP2pNode::start_with_verifier(
            LiveNodeConfig {
                genesis,
                genesis_goals: Vec::new(),
                params,
                lips: LipRegistry::new(),
                auth_keypair: my_auth,
                bls_secret: my_bls,
                iroh_secret: my_iroh_sk,
                is_archive: my_spec.is_archive || runtime_cfg.is_archive(),
                data_dir: Some(layout.data_dir.clone()),
                round_timeout: Duration::from_millis(cluster.round_timeout_ms),
                block_interval: Duration::from_millis(cluster.block_interval_ms),
                auto_produce_blocks: true,
                max_auto_height: cluster.target_height,
                byzantine: parse_byzantine(&my_spec.byzantine),
                transport: P2pTransportMode::Udp {
                    bind_addr: my_spec.addr,
                    static_lookup: lookup,
                },
            },
            bootstrap_eps,
            verifier,
        )
        .await?,
    );

    let services = attach_services(&node, &runtime_cfg, &layout.data_dir).await?;

    // Register known endpoints: full cluster when `preseed_dir == true` (pre-seeded propagation
    // benchmark), or ONLY sparse `gossip_bootstrap ∪ peers` when `preseed_dir == false` (`#32` cold discovery)!
    let cold_seed_set: Option<BTreeSet<usize>> = if preseed_dir {
        None
    } else {
        let mut s = BTreeSet::new();
        s.extend(my_spec.gossip_bootstrap.iter().copied());
        s.extend(my_spec.peers.iter().copied());
        Some(s)
    };
    for &(idx, nid, ep_id) in &peer_infos {
        if idx != my_idx
            && cold_seed_set
                .as_ref()
                .is_none_or(|allowed| allowed.contains(&idx))
        {
            node.register_known_endpoint(nid, ep_id).await;
        }
    }

    // Queue heavy ML-DSA-44 block body if configured and not already past `heavy_block_height`
    if cluster.heavy_block_height > 0
        && cluster.heavy_block_tx_count > 0
        && node.latest_height() < cluster.heavy_block_height
    {
        let heavy_body = if let Some(path) = &args.heavy_body_file {
            let raw = fs::read(path)?;
            BlockBody::decode_canonical(&raw).map_err(|e| format!("decode heavy body: {e:?}"))?
        } else {
            build_heavy_mldsa_airdrop_body(
                Network::Devnet,
                gh,
                cluster.heavy_block_height - 1,
                cluster.heavy_block_tx_count,
            )
        };
        node.queue_body_for_height(cluster.heavy_block_height, heavy_body);
    }

    // Determine sparse `/lemmarium/wire/1` neighbor subset (or full mesh when `peers` is empty)
    let dial_peers: Vec<(usize, NodeId, EndpointId)> = if my_spec.peers.is_empty() {
        peer_infos
            .iter()
            .copied()
            .filter(|(idx, _, _)| *idx != my_idx)
            .collect()
    } else {
        my_spec
            .peers
            .iter()
            .filter(|&&idx| idx != my_idx)
            .filter_map(|&idx| {
                peer_infos
                    .iter()
                    .copied()
                    .find(|(p_idx, _, _)| *p_idx == idx)
            })
            .collect()
    };

    // Dial sparse neighbors concurrently in background (staggered slightly on startup for 64+ procs)
    let dial_node = node.clone();
    let dial_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis((my_idx as u64 % 32) * 20)).await;
        let dial_sem = Arc::new(tokio::sync::Semaphore::new(4));
        loop {
            let mut futs = Vec::with_capacity(dial_peers.len());
            for &(idx, nid, ep_id) in &dial_peers {
                if idx != my_idx {
                    let n = dial_node.clone();
                    let sem = dial_sem.clone();
                    futs.push(tokio::spawn(async move {
                        let Ok(_p) = sem.acquire_owned().await else {
                            return;
                        };
                        let _ = n.connect_peer(nid, ep_id).await;
                    }));
                }
            }
            for f in futs {
                let _ = f.await;
            }
            tokio::time::sleep(Duration::from_millis(1_500)).await;
        }
    });

    let deadline = if max_run_secs == 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_secs(max_run_secs))
    };

    run_event_loop(&node, Some(status_out.as_path()), deadline).await;

    dial_task.abort();
    services.shutdown().await;
    if let Ok(owned) = Arc::try_unwrap(node) {
        owned.shutdown().await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_32_cold_discovery_restricts_memory_lookup_to_sparse_neighbors_only() {
        let mut nodes = Vec::new();
        for idx in 0..8usize {
            nodes.push(ClusterNodeSpec {
                idx,
                addr: format!("127.0.0.1:{}", 19000 + idx).parse().unwrap(),
                is_archive: idx < 2,
                byzantine: String::new(),
                peers: vec![(idx + 1) % 8],
                gossip_bootstrap: vec![(idx + 2) % 8],
            });
        }
        let cfg = ClusterConfig {
            witness_count: 5,
            target_height: 3,
            round_timeout_ms: 4_000,
            block_interval_ms: 1_000,
            heavy_block_height: 0,
            heavy_block_tx_count: 0,
            preseed_directory: false,
            nodes,
        };

        let (_, peer_infos, cold_lookup) = build_cluster_genesis_and_peers_scoped(&cfg, Some(0), false);
        for &(idx, _, ep) in &peer_infos {
            let expected_present = matches!(idx, 0..=2);
            assert_eq!(
                cold_lookup.get_endpoint_info(ep).is_some(),
                expected_present,
                "cold lookup mismatch for peer idx={idx}"
            );
        }

        let (_, _, full_lookup) = build_cluster_genesis_and_peers_scoped(&cfg, Some(0), true);
        for &(idx, _, ep) in &peer_infos {
            assert!(
                full_lookup.get_endpoint_info(ep).is_some(),
                "preseeded lookup must contain peer idx={idx}"
            );
        }
    }
}
