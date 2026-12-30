//! 100-Node Single-Process Real-QUIC Global WAN Simulation (`LiveP2pNode` + `WanFaultNetwork`).
//!
//! Runs **100 live `LiveP2pNode` instances** inside one multi-threaded Tokio runtime over the
//! programmable 4-continent `WanFaultNetwork` (100% real `iroh 1.7.0` QUIC + `LemmariumBbr3` +
//! TLS 1.3 + dual isolated `iroh-gossip 0.103.0` + Stream 0 `0x40 PEER_HELLO` + S2d `0x82/0x79/0x7A`
//! RS-FEC + `0x74/0x75` fallback + in-memory SQLite/4-JMT, NO Lean verifier):
//! - **4 continents** (`25 CN / 25 US / 25 EU / 25 SA`): real `30/200/500/1,000 ms` RTT,
//!   `40 Mbps` NIC per node, ~3% RTT loss + Gilbert-Elliott bursts + 0.5% ECMP reorder
//! - **Realistic Geo-RTT sparse overlay (`K = 10` per node)**: 7 intra-continent peers +
//!   3 cross-continent bridge peers (1 per remote continent), plus decentralized 3-peer gossip bootstrap
//! - **3-block multi-regime torture**:
//!   - `h = 1`: Light block (`~30 KiB`, 100 Ed25519 txs, single-shard S2d) across 100/100 nodes
//!   - `h = 2`: Medium block (`~820 KiB`, 210 first-spend `ML-DSA-44` txs, `4 + 1` Cauchy RS-FEC)
//!     + concurrent `0x80` tx traffic + **5% sudden node death (`5` isolated nodes)** -> P50/P95/P99/MAX
//!   - `h = 3`: Reconnect the 5 isolated nodes (`0x74/0x75` catch-up for `h = 2`) + light block `h = 3`
//!     -> assert **100/100 identical 4-JMT state roots** and **`Event::Lagged == 0`**!

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use iroh::SecretKey;
use lemmarium_crypto::{
    AuthKeypair, BlsSecretKey, NodeId, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, sha256,
};
use lemmarium_node::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
use lemmarium_node::p2p::wan_fault_transport::{Region, WanFaultNetwork, WanFaultProfile};
use lemmarium_node::storage::SqliteChainStore;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{
    BlockHistoryView, LipRegistry, bls_seed_reveal_digest, build_candidate_block, select_witnesses,
};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisSeed, ProtocolParams};
use lemmarium_protocol::types::{
    Block, BlockBody, FinalityCert, Network, TxHeader, TxPayloadHead,
};
use lemmarium_simnet::{percentile, sign_vote};

struct NodeKeys {
    node_id: NodeId,
    auth: AuthKeypair,
    bls: BlsSecretKey,
    iroh_sk: SecretKey,
}

fn clone_auth(idx: usize, salt: u8) -> AuthKeypair {
    let mut seed = [0u8; 32];
    seed[0] = (idx as u8).wrapping_add(1);
    seed[1] = (idx >> 8) as u8;
    seed[2] = salt;
    AuthKeypair::from_seed(SIG_ALG_ED25519, &seed).unwrap()
}

fn clone_bls(idx: usize, salt: u8) -> BlsSecretKey {
    let mut seed = [0u8; 32];
    seed[0] = (idx as u8).wrapping_add(1);
    seed[1] = (idx >> 8) as u8;
    seed[2] = salt;
    BlsSecretKey::keygen_ietf(&seed, b"lemmarium-m3-100").unwrap()
}

fn clone_iroh(idx: usize, salt: u8) -> SecretKey {
    let mut seed = [0u8; 32];
    seed[0] = (idx as u8).wrapping_add(1);
    seed[1] = (idx >> 8) as u8;
    seed[2] = salt;
    let h = sha256(&[b"iroh-m3-100-".as_slice(), &seed].concat());
    SecretKey::from_bytes(&h)
}

fn make_cluster(n: usize, salt: u8) -> (GenesisConfig, ProtocolParams, Vec<NodeKeys>) {
    let mut params = ProtocolParams::devnet_v1();
    params.steady_witness_count = 5;
    let mut keys = Vec::with_capacity(n);
    let mut seeds = Vec::with_capacity(n);
    for i in 0..n {
        let auth = clone_auth(i, salt);
        let bls = clone_bls(i, salt);
        let iroh_sk = clone_iroh(i, salt);
        let nid = auth.public_key().derive_node_id();
        seeds.push(GenesisSeed {
            auth_pubkey: auth.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: sha256(&[(i as u8), (i >> 8) as u8, salt]),
            is_archive: i < 8,
        });
        keys.push(NodeKeys {
            node_id: nid,
            auth,
            bls,
            iroh_sk,
        });
    }
    seeds.sort_by_key(GenesisSeed::node_id);
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: sha256(&[b"lemmarium-m3-100-quic-".as_slice(), &[salt]].concat()),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x15; 32],
        genesis_seeds: seeds,
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };
    (genesis, params, keys)
}

fn build_signed_block(
    store: &mut SqliteChainStore,
    params: &ProtocolParams,
    keys: &[NodeKeys],
    gh: [u8; 32],
    height: u64,
    timestamp_utc: u64,
    body: BlockBody,
) -> (usize, Block) {
    let prev = height - 1;
    let roster = store.roster_at(prev).unwrap();
    let meta = store.block_meta(prev).unwrap();
    let wits = select_witnesses(&roster, &meta.next_block_seed, height, params);
    let prop_idx = keys.iter().position(|k| k.node_id == wits[0]).unwrap();

    let reveal = keys[prop_idx].bls.sign_pop(&bls_seed_reveal_digest(
        Network::Devnet,
        &gh,
        height,
        &meta.next_block_seed,
    ));
    let (hdr, built_body, apply_res) = build_candidate_block(
        store,
        store,
        &LipRegistry::new(),
        height,
        wits[0],
        0,
        timestamp_utc,
        reveal,
        body,
        &BTreeMap::new(),
        false,
    )
    .unwrap();
    let hh = hdr.header_hash();
    let mut precommits = Vec::new();
    for &wid in &wits {
        let idx = keys.iter().position(|k| k.node_id == wid).unwrap();
        let v = sign_vote(&keys[idx].auth, Network::Devnet, &gh, height, 0, Some(hh), true);
        precommits.push((wid, v.sig));
    }
    precommits.sort_by_key(|(id, _)| *id);
    let blk = Block {
        header: hdr,
        body: built_body,
        finality_cert: FinalityCert {
            round: 0,
            precommits,
        },
    };
    store
        .commit_block_atomic(&blk, &BTreeMap::new(), &apply_res)
        .unwrap();
    (prop_idx, blk)
}

fn build_airdrop_body(
    gh: [u8; 32],
    block_ref: u64,
    count: usize,
    sig_alg: u8,
    tag: &[u8],
) -> BlockBody {
    let mut txs = Vec::with_capacity(count);
    for j in 0..count {
        let seed = sha256(&[tag, &(j as u64).to_be_bytes()].concat());
        let kp = AuthKeypair::from_seed(sig_alg, &seed).unwrap();
        let pk = kp.public_key();
        let mut hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: gh,
            sender: pk.derive_wallet_id(),
            sender_pubkey_opt: Some(pk),
            seq_num: 1,
            block_ref,
            payload_head: TxPayloadHead::DevnetAirdrop {
                recipient: sha256(&[b"r-".as_slice(), tag, &(j as u64).to_be_bytes()].concat()),
            },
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

#[tokio::test(flavor = "multi_thread", worker_threads = 12)]
async fn test_m3_scale_100_live_quic_nodes_global_wan_medium_and_light_blocks() {
    let t_total = Instant::now();
    let salt = 0x64;
    let n_nodes = 100usize;
    let (genesis, params, keys) = make_cluster(n_nodes, salt);
    let gh = genesis.genesis_hash();
    let regions = [Region::Cn, Region::Us, Region::Eu, Region::Sa];

    // 100% real continental RTTs (`30/200/500/1000ms`), 40 Mbps NIC, ~3% RTT loss + bursts + reorder!
    let wan = WanFaultNetwork::new(WanFaultProfile::global_40mbps_lossy(10_000));

    // Start all 100 real `LiveP2pNode` instances across the 4 continents
    // with decentralized 3-peer gossip bootstrap (2 intra-continent + 1 cross-continent).
    let mut nodes_arc: Vec<Arc<LiveP2pNode>> = Vec::with_capacity(n_nodes);
    for i in 0..n_nodes {
        let region = regions[i % 4];
        let mut bootstrap = Vec::new();
        if i >= 4 {
            bootstrap.push(keys[i - 4].iroh_sk.public());
        }
        if i >= 8 {
            bootstrap.push(keys[i - 8].iroh_sk.public());
        }
        if i >= 1 {
            bootstrap.push(keys[(i * 7) % i].iroh_sk.public());
        }
        let nd = LiveP2pNode::start(
            LiveNodeConfig {
                genesis: genesis.clone(),
                genesis_goals: Vec::new(),
                params: params.clone(),
                lips: LipRegistry::new(),
                auth_keypair: clone_auth(i, salt),
                bls_secret: clone_bls(i, salt),
                iroh_secret: clone_iroh(i, salt),
                is_archive: i < 8,
                data_dir: None,
                round_timeout: Duration::from_secs(60),
                block_interval: Duration::from_secs(60),
                auto_produce_blocks: false,
                max_auto_height: 0,
                byzantine: ByzantineMode::Honest,
                transport: P2pTransportMode::WanFault {
                    network: wan.clone(),
                    region,
                },
            },
            bootstrap,
        )
        .await
        .unwrap();
        nodes_arc.push(Arc::new(nd));
    }

    // Build realistic SPEC-03 Geo-RTT sparse overlay (K = 10 per node: 7 intra-continent + 3 cross-continent)
    // Dial in parallel with bounded concurrency so 100 nodes establish ~500 bidirectional QUIC links cleanly.
    let mut edges: Vec<(usize, usize)> = Vec::new();
    for i in 0..n_nodes {
        let continent = i % 4;
        let local_idx = i / 4; // 0..25 within continent
        let mut targets = BTreeSet::new();
        // 7 intra-continent neighbors (ring + chords across 25 regional nodes -> diameter <= 2)
        for &step in &[1usize, 2, 5, 9, 13, 18, 24] {
            let nb = ((local_idx + step) % 25) * 4 + continent;
            if nb != i {
                targets.insert(nb);
            }
        }
        // 3 cross-continent bridge peers (1 in each of the 3 remote continents)
        for rc in 0..4 {
            if rc != continent {
                let nb = ((local_idx * 3 + rc * 7) % 25) * 4 + rc;
                targets.insert(nb);
            }
        }
        for j in targets {
            if i < j {
                edges.push((i, j));
            }
        }
    }

    let dial_sem = Arc::new(tokio::sync::Semaphore::new(64));
    let mut handles = Vec::with_capacity(edges.len());
    for (i, j) in edges {
        let sem = dial_sem.clone();
        let n_ref = nodes_arc[i].clone();
        let pid = keys[j].node_id;
        let pep = keys[j].iroh_sk.public();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.unwrap();
            let _ = n_ref.connect_peer(pid, pep).await;
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    // Let HyParView/Plumtree gossip settle across the 100-node global overlay
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let setup_s = t_total.elapsed().as_secs_f64();

    // Reference store to pre-build valid signed blocks h=1, h=2, h=3
    let mut ref_store = SqliteChainStore::open_in_memory(
        &genesis,
        &[],
        params.clone(),
        LipRegistry::new(),
    )
    .unwrap();

    // --- HEIGHT 1: Light Block (~30 KiB, 100 Ed25519 txs, single-shard S2d) ---
    let body1 = build_airdrop_body(gh, 0, 100, SIG_ALG_ED25519, b"100n-h1-light-");
    let body1_len = body1.encode_canonical().len();
    let (prop1, blk1) = build_signed_block(
        &mut ref_store,
        &params,
        &keys,
        gh,
        1,
        1_700_000_060,
        body1,
    );
    let t_h1 = Instant::now();
    nodes_arc[prop1]
        .seed_finalized_block_s2d(blk1)
        .await
        .unwrap();
    let mut arr1: BTreeMap<usize, f64> = BTreeMap::new();
    arr1.insert(prop1, 0.0);
    while t_h1.elapsed() < Duration::from_secs(20) {
        for (i, nd) in nodes_arc.iter().enumerate() {
            if !arr1.contains_key(&i) && nd.latest_height() >= 1 {
                arr1.insert(i, t_h1.elapsed().as_secs_f64() * 1000.0);
            }
        }
        if arr1.len() == n_nodes {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    if arr1.len() != n_nodes {
        for (i, nd) in nodes_arc.iter().enumerate() {
            if !arr1.contains_key(&i) {
                let m = nd.metrics_snapshot().await;
                let peers = nd.connected_peers().await;
                eprintln!(
                    "[STUCK h=1] node={i} h={} peers={} s2d=({}) scores={:?} m={:?}",
                    nd.latest_height(),
                    peers.len(),
                    nd.s2d_debug_summary(),
                    nd.peer_score_summary(),
                    m
                );
            }
        }
        let pm = nodes_arc[prop1].metrics_snapshot().await;
        eprintln!(
            "[PROP1={prop1}] peers={} s2d=({}) scores={:?} m={:?}",
            nodes_arc[prop1].connected_peers().await.len(),
            nodes_arc[prop1].s2d_debug_summary(),
            nodes_arc[prop1].peer_score_summary(),
            pm
        );
    }
    assert_eq!(
        arr1.len(),
        n_nodes,
        "100/100 nodes must commit light block h=1 (got {}/{})",
        arr1.len(),
        n_nodes
    );
    let mut lats1: Vec<f64> = arr1
        .iter()
        .filter(|&(&i, _)| i != prop1)
        .map(|(_, &ms)| ms)
        .collect();
    lats1.sort_by(|a, b| a.total_cmp(b));

    // --- HEIGHT 2: Medium Block (~820 KiB, 210 ML-DSA-44 first-spend txs, 4+1 RS-FEC) ---
    // + Concurrent 0x80 tx gossip + 5% sudden node death (5 isolated nodes across continents)!
    let body2 = build_airdrop_body(gh, 1, 210, SIG_ALG_ML_DSA_44, b"100n-h2-med-");
    let body2_len = body2.encode_canonical().len();
    assert!(
        body2_len > 750_000 && body2_len < 1_050_000,
        "expected ~820 KiB medium block body, got {body2_len}"
    );
    let (prop2, blk2) = build_signed_block(
        &mut ref_store,
        &params,
        &keys,
        gh,
        2,
        1_700_000_120,
        body2,
    );

    let dead_nodes: Vec<usize> = [7usize, 26, 51, 74, 93]
        .into_iter()
        .map(|x| if x == prop2 { (x + 1) % n_nodes } else { x })
        .collect();
    let dead_set: BTreeSet<usize> = dead_nodes.iter().copied().collect();

    // Background 0x80 tx gossip burst during h=2 dissemination
    let storm_stop = Arc::new(AtomicBool::new(false));
    let storm_stop_c = storm_stop.clone();
    let storm_node = nodes_arc[(prop2 + 3) % n_nodes].clone();
    let storm_task = tokio::spawn(async move {
        let payload = vec![0x80u8; 16 * 1024];
        for _ in 0..25 {
            if storm_stop_c.load(Ordering::Acquire) {
                break;
            }
            let _ = storm_node.broadcast_tx_gossip(payload.clone()).await;
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    });

    // Kill 5 nodes (5% churn) 120ms into h=2 dissemination!
    let wan_kill = wan.clone();
    let dead_eps: Vec<_> = dead_nodes.iter().map(|&i| keys[i].iroh_sk.public()).collect();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        for ep in dead_eps {
            wan_kill.isolate_node(ep);
        }
    });

    let wan_before_h2 = wan.collect_stats();
    let t_h2 = Instant::now();
    nodes_arc[prop2]
        .seed_finalized_block_s2d(blk2)
        .await
        .unwrap();

    let survivors: Vec<usize> = (0..n_nodes).filter(|i| !dead_set.contains(i)).collect();
    let mut arr2: BTreeMap<usize, f64> = BTreeMap::new();
    arr2.insert(prop2, 0.0);
    while t_h2.elapsed() < Duration::from_secs(25) {
        for &i in &survivors {
            if !arr2.contains_key(&i) && nodes_arc[i].latest_height() >= 2 {
                arr2.insert(i, t_h2.elapsed().as_secs_f64() * 1000.0);
            }
        }
        if arr2.len() == survivors.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    storm_stop.store(true, Ordering::Release);
    let _ = storm_task.await;

    if arr2.len() != survivors.len() {
        for &i in &survivors {
            if !arr2.contains_key(&i) {
                let nd = &nodes_arc[i];
                let m = nd.metrics_snapshot().await;
                let peers = nd.connected_peers().await;
                eprintln!(
                    "[STUCK h=2] node={i} h={} peers={} s2d=({}) scores={:?} m={:?}",
                    nd.latest_height(),
                    peers.len(),
                    nd.s2d_debug_summary(),
                    nd.peer_score_summary(),
                    m
                );
            }
        }
    }
    assert_eq!(
        arr2.len(),
        survivors.len(),
        "ALL {}/{} surviving nodes must reconstruct & commit ~820 KiB ML-DSA-44 block h=2!",
        arr2.len(),
        survivors.len()
    );
    let mut lats2: Vec<f64> = arr2
        .iter()
        .filter(|&(&i, _)| i != prop2)
        .map(|(_, &ms)| ms)
        .collect();
    lats2.sort_by(|a, b| a.total_cmp(b));

    let wan_after_h2 = wan.collect_stats();
    let prop2_ep = keys[prop2].iroh_sk.public();
    let prop2_tx_mib = wan_after_h2[&prop2_ep]
        .tx_bytes
        .saturating_sub(wan_before_h2[&prop2_ep].tx_bytes) as f64
        / 1_048_576.0;
    let total_h2_tx_mib: f64 = wan_after_h2
        .iter()
        .map(|(ep, s)| s.tx_bytes.saturating_sub(wan_before_h2[ep].tx_bytes))
        .sum::<u64>() as f64
        / 1_048_576.0;
    let total_h2_lost: u64 = wan_after_h2
        .iter()
        .map(|(ep, s)| s.loss_dropped.saturating_sub(wan_before_h2[ep].loss_dropped))
        .sum();

    // --- HEIGHT 3: Reconnect the 5 isolated nodes (0x74/0x75 catch-up) + Light Block h=3 ---
    for &i in &dead_nodes {
        wan.reconnect_node(keys[i].iroh_sk.public());
    }
    // Re-establish one neighbor link for each healed node so 0x40 height triggers 0x74 catch-up immediately
    for &i in &dead_nodes {
        let helper = (i + 4) % n_nodes;
        let _ = nodes_arc[i]
            .connect_peer(keys[helper].node_id, keys[helper].iroh_sk.public())
            .await;
    }

    let body3 = build_airdrop_body(gh, 2, 60, SIG_ALG_ED25519, b"100n-h3-light-");
    let (prop3, blk3) = build_signed_block(
        &mut ref_store,
        &params,
        &keys,
        gh,
        3,
        1_700_000_180,
        body3,
    );
    let t_h3 = Instant::now();
    nodes_arc[prop3]
        .seed_finalized_block_s2d(blk3)
        .await
        .unwrap();

    while t_h3.elapsed() < Duration::from_secs(20) {
        let min_h = nodes_arc.iter().map(|nd| nd.latest_height()).min().unwrap();
        if min_h >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let expected_roots = ref_store.current_roots();
    let mut lagged_total = 0u64;
    let mut pulls_total = 0u64;
    let mut busy_total = 0u64;
    let mut fb74_total = 0u64;
    let mut avg_peers = 0usize;
    for (i, nd) in nodes_arc.iter().enumerate() {
        if nd.latest_height() != 3 {
            let m = nd.metrics_snapshot().await;
            let peers = nd.connected_peers().await;
            eprintln!(
                "[STUCK h=3] node={i} ({:?}) dead={} h={} peers={} s2d=({}) scores={:?} m={:?}",
                regions[i % 4],
                dead_set.contains(&i),
                nd.latest_height(),
                peers.len(),
                nd.s2d_debug_summary(),
                nd.peer_score_summary(),
                m
            );
        }
        assert_eq!(
            nd.latest_height(),
            3,
            "node {i} ({:?}) must converge to h=3 (including 0x74 heal if previously dead)",
            regions[i % 4]
        );
        assert_eq!(
            nd.state_roots(),
            expected_roots,
            "node {i} 4-JMT state roots must match reference store at h=3!"
        );
        let snap = nd.metrics_snapshot().await;
        lagged_total += snap.gossip_blk_lagged + snap.gossip_tx_lagged;
        pulls_total += snap.shard_pulls_sent;
        busy_total += snap.shard_pulls_busy;
        fb74_total += snap.block_fallbacks_0x74;
        avg_peers += snap.connected_peers;
    }
    assert_eq!(lagged_total, 0, "Event::Lagged must be 0 across all 100 real-QUIC nodes!");

    println!(
        "[M3-100-LIVE-QUIC] PASSED | 100 real iroh QUIC BBRv3 nodes (4 continents, 1000ms EU-SA, 40Mbps, ~3% loss, avg_deg={:.1}, setup={:.1}s) | h=1 light({:.1}KiB): P50={:.0}ms P95={:.0}ms P99={:.0}ms MAX={:.0}ms | h=2 med({:.1}KiB ML-DSA RS4+1, 5 dead): P50={:.0}ms P95={:.0}ms P99={:.0}ms MAX={:.0}ms propTX={:.2}MiB totalTX={:.1}MiB udp_lost={} | h=3 5-node 0x74 heal=OK | 100/100 4-JMT roots=IDENTICAL | pulls={} busy={} fb74={} lagged=0 | wall={:.1}s",
        avg_peers as f64 / n_nodes as f64,
        setup_s,
        body1_len as f64 / 1024.0,
        percentile(&lats1, 50.0),
        percentile(&lats1, 95.0),
        percentile(&lats1, 99.0),
        lats1.last().copied().unwrap_or(0.0),
        body2_len as f64 / 1024.0,
        percentile(&lats2, 50.0),
        percentile(&lats2, 95.0),
        percentile(&lats2, 99.0),
        lats2.last().copied().unwrap_or(0.0),
        prop2_tx_mib,
        total_h2_tx_mib,
        total_h2_lost,
        pulls_total,
        busy_total,
        fb74_total,
        t_total.elapsed().as_secs_f64()
    );

    wan.shutdown();
    let mut shut_handles = Vec::with_capacity(nodes_arc.len());
    for nd in nodes_arc {
        if let Ok(owned) = Arc::try_unwrap(nd) {
            shut_handles.push(tokio::spawn(async move {
                owned.shutdown().await;
            }));
        }
    }
    for h in shut_handles {
        let _ = h.await;
    }
}
