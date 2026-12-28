#![forbid(unsafe_code)]

//! Standalone real multi-process `lemmarium-p2p-node` binary for Windows `127.0.0.1`
//! and Linux `ip netns + veth + tc netem` global WAN stress testing.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::address_lookup::memory::MemoryLookup;
use iroh::{EndpointAddr, SecretKey, TransportAddr};
use lemmarium_crypto::{
    AuthKeypair, BlsSecretKey, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, sha256,
};
use lemmarium_node::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::LipRegistry;
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisSeed, ProtocolParams};
use lemmarium_protocol::types::{BlockBody, Network, TxHeader, TxPayloadHead};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ClusterNodeSpec {
    idx: usize,
    addr: SocketAddr,
    is_archive: bool,
    #[serde(default)]
    byzantine: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ClusterConfig {
    witness_count: usize,
    target_height: u64,
    round_timeout_ms: u64,
    block_interval_ms: u64,
    /// Optional height at which proposer packs a large `0x10` transfer payload (`mldsa_tx_count` txs).
    #[serde(default)]
    heavy_block_height: u64,
    #[serde(default)]
    heavy_block_tx_count: usize,
    nodes: Vec<ClusterNodeSpec>,
}

fn derive_node_keys(idx: usize) -> (AuthKeypair, BlsSecretKey, SecretKey) {
    let mut seed = [0u8; 32];
    seed[0] = (idx as u8).wrapping_add(1);
    seed[1] = 0x4D;
    seed[2] = 0x33;
    let auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &seed).expect("ed25519");
    let bls = BlsSecretKey::keygen_ietf(&seed, b"lemmarium-m3-proc").expect("bls");
    let iroh_seed = sha256(&[b"iroh-m3-".as_slice(), &seed].concat());
    let iroh_sk = SecretKey::from_bytes(&iroh_seed);
    (auth, bls, iroh_sk)
}

fn parse_byzantine(s: &str) -> ByzantineMode {
    match s {
        "equivocate" => ByzantineMode::EquivocateVotes,
        "poison" => ByzantineMode::PoisonShards,
        "silent" => ByzantineMode::Silent,
        _ => ByzantineMode::Honest,
    }
}

/// Build a heavy valid Devnet block body (`N` `0xF0` Devnet airdrops using `ML-DSA-44` first-spend
/// senders -> `~3.85 KiB` per tx! `250` txs ≈ `~1 MiB`, `950` txs ≈ `~3.7 MiB`!).
fn build_heavy_mldsa_airdrop_body(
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
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let mut my_idx: Option<usize> = None;
    let mut cluster_path: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut status_out: Option<PathBuf> = None;
    let mut max_run_secs: u64 = 120;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--index" => {
                i += 1;
                my_idx = Some(args[i].parse()?);
            }
            "--cluster" => {
                i += 1;
                cluster_path = Some(PathBuf::from(&args[i]));
            }
            "--data-dir" => {
                i += 1;
                data_dir = Some(PathBuf::from(&args[i]));
            }
            "--status-out" => {
                i += 1;
                status_out = Some(PathBuf::from(&args[i]));
            }
            "--max-run-secs" => {
                i += 1;
                max_run_secs = args[i].parse()?;
            }
            other => {
                return Err(format!("unknown arg: {other}").into());
            }
        }
        i += 1;
    }

    let my_idx = my_idx.ok_or("missing --index")?;
    let cluster_path = cluster_path.ok_or("missing --cluster")?;
    let data_dir = data_dir.ok_or("missing --data-dir")?;
    let status_out = status_out.ok_or("missing --status-out")?;

    let cluster: ClusterConfig = serde_json::from_slice(&std::fs::read(&cluster_path)?)?;
    let my_spec = cluster
        .nodes
        .iter()
        .find(|n| n.idx == my_idx)
        .ok_or("index not found in cluster.json")?
        .clone();

    let mut params = ProtocolParams::devnet_v1();
    params.steady_witness_count = cluster.witness_count;

    let mut seeds = Vec::new();
    let mut peer_infos = Vec::new();
    let lookup = MemoryLookup::new();

    for spec in &cluster.nodes {
        let (auth, bls, iroh_sk) = derive_node_keys(spec.idx);
        let nid = auth.public_key().derive_node_id();
        let ep_id = iroh_sk.public();
        seeds.push(GenesisSeed {
            auth_pubkey: auth.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: sha256(&[spec.idx as u8]),
            is_archive: spec.is_archive,
        });
        let ep_addr = EndpointAddr::from_parts(ep_id, [TransportAddr::Ip(spec.addr)]);
        lookup.add_endpoint_info(ep_addr);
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
    };
    let gh = genesis.genesis_hash();

    let (my_auth, my_bls, my_iroh_sk) = derive_node_keys(my_idx);
    let bootstrap_eps: Vec<_> = peer_infos
        .iter()
        .filter(|(idx, _, _)| *idx != my_idx)
        .map(|(_, _, ep)| *ep)
        .collect();

    let node = Arc::new(
        LiveP2pNode::start(
            LiveNodeConfig {
                genesis,
                genesis_goals: Vec::new(),
                params,
                lips: LipRegistry::new(),
                auth_keypair: my_auth,
                bls_secret: my_bls,
                iroh_secret: my_iroh_sk,
                is_archive: my_spec.is_archive,
                data_dir: Some(data_dir),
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
        )
        .await?,
    );

    // If configured and not already past `heavy_block_height`, queue a heavy ML-DSA-44 block body
    if cluster.heavy_block_height > 0
        && cluster.heavy_block_tx_count > 0
        && node.latest_height() < cluster.heavy_block_height
    {
        let heavy_body = build_heavy_mldsa_airdrop_body(
            Network::Devnet,
            gh,
            cluster.heavy_block_height - 1,
            cluster.heavy_block_tx_count,
        );
        eprintln!(
            "[node-{my_idx}] queued heavy ML-DSA-44 body for h={}: {} txs, {} bytes",
            cluster.heavy_block_height,
            heavy_body.ledger_txs.len(),
            heavy_body.encode_canonical().len()
        );
        node.queue_body_for_height(cluster.heavy_block_height, heavy_body);
    }

    // Dial peers concurrently in background (never blocks status JSON writes during partitions or kills!)
    let started = Instant::now();
    let deadline = started + Duration::from_secs(max_run_secs);
    let dial_node = node.clone();
    let dial_peers = peer_infos.clone();
    let dial_task = tokio::spawn(async move {
        loop {
            let mut futs = Vec::new();
            for &(idx, nid, ep_id) in &dial_peers {
                if idx != my_idx {
                    let n = dial_node.clone();
                    futs.push(tokio::spawn(async move {
                        let _ = n.connect_peer(nid, ep_id).await;
                    }));
                }
            }
            for f in futs {
                let _ = f.await;
            }
            tokio::time::sleep(Duration::from_millis(800)).await;
        }
    });

    loop {
        let snap = node.metrics_snapshot().await;
        let tmp_path = status_out.with_extension("json.tmp");
        if let Ok(json) = serde_json::to_vec_pretty(&snap)
            && std::fs::write(&tmp_path, &json).is_ok()
        {
            let _ = std::fs::rename(&tmp_path, &status_out);
        }

        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    dial_task.abort();
    if let Ok(owned) = Arc::try_unwrap(node) {
        owned.shutdown().await;
    }
    Ok(())
}
