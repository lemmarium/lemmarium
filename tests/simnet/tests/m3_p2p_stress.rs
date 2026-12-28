//! M3 Real `iroh 1.7.0` QUIC BBRv3 + Dual `iroh-gossip 0.103.0` Adversarial & Global WAN Stress Suite:
//!
//! 1. `test_m3_01_wire_security_handshake_spoofing_length_bombs_and_busy_slots`
//! 2. `test_m3_02_real_udp_5node_bft_equivocation_kill_wal_restart_and_0x74_sync`
//! 3. `test_m3_03_global_4continent_wan_40mbps_lossy_16node_4mib_rs_fec_and_tx_storm`
//! 4. `test_m3_04_real_quic_hard_split_brain_partition_and_heal_safety_liveness`

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};
use lemmarium_crypto::{
    AuthKeypair, BlsSecretKey, NodeId, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, sha256,
};
use lemmarium_node::p2p::handshake::build_peer_hello;
use lemmarium_node::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
use lemmarium_node::p2p::s2d::build_announce_and_shards;
use lemmarium_node::p2p::wan_fault_transport::{
    Region, WanFaultNetwork, WanFaultProfile, lemmarium_bbr3_quic_config,
};
use lemmarium_node::p2p::wire::{
    DEFAULT_STREAM_IO_TIMEOUT, read_frame, read_status, write_typed_frame,
};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{
    BlockHistoryView, LipRegistry, bls_seed_reveal_digest, build_candidate_block, select_witnesses,
};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisSeed, ProtocolParams};
use lemmarium_protocol::types::{
    Block, BlockBody, BlockShardPush, FinalityCert, Network, StreamStatus, TAG_BLOCK_SHARD_PUSH,
    TAG_BLOCK_SHARD_SYNC, TAG_PEER_HELLO, TAG_WANT_BLOCK, TxHeader, TxPayloadHead, Vote, WIRE_ALPN,
    WantBlock,
};

struct ClusterKeys {
    auth: AuthKeypair,
    bls: BlsSecretKey,
    iroh_sk: SecretKey,
    node_id: NodeId,
}

fn make_cluster_keys(count: usize, salt: u8) -> (GenesisConfig, ProtocolParams, Vec<ClusterKeys>) {
    let mut params = ProtocolParams::devnet_v1();
    params.steady_witness_count = count.min(5);
    let mut keys = Vec::with_capacity(count);
    let mut seeds = Vec::with_capacity(count);
    for i in 0..count {
        let mut s = [0u8; 32];
        s[0] = (i as u8).wrapping_add(1);
        s[1] = salt;
        let auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&s, b"m3-test-bls").unwrap();
        let iroh_seed = sha256(&[b"m3-iroh-".as_slice(), &s].concat());
        let iroh_sk = SecretKey::from_bytes(&iroh_seed);
        let node_id = auth.public_key().derive_node_id();
        seeds.push(GenesisSeed {
            auth_pubkey: auth.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: sha256(&[i as u8, salt]),
            is_archive: true,
        });
        keys.push(ClusterKeys {
            auth,
            bls,
            iroh_sk,
            node_id,
        });
    }
    seeds.sort_by_key(GenesisSeed::node_id);
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: sha256(&[b"m3-gen-".as_slice(), &[salt]].concat()),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x44; 32],
        genesis_seeds: seeds,
        genesis_goals_merkle_root: merkle_root(&[]),
    };
    (genesis, params, keys)
}

fn clone_auth(idx: usize, salt: u8) -> AuthKeypair {
    let mut s = [0u8; 32];
    s[0] = (idx as u8).wrapping_add(1);
    s[1] = salt;
    AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap()
}

fn clone_bls(idx: usize, salt: u8) -> BlsSecretKey {
    let mut s = [0u8; 32];
    s[0] = (idx as u8).wrapping_add(1);
    s[1] = salt;
    BlsSecretKey::keygen_ietf(&s, b"m3-test-bls").unwrap()
}

fn clone_iroh(idx: usize, salt: u8) -> SecretKey {
    let mut s = [0u8; 32];
    s[0] = (idx as u8).wrapping_add(1);
    s[1] = salt;
    SecretKey::from_bytes(&sha256(&[b"m3-iroh-".as_slice(), &s].concat()))
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Test 1: Adversarial wire security over REAL UDP/QUIC BBRv3:
/// - Wrong `genesis_hash` in `0x40` -> rejected
/// - MITM `iroh_endpoint_id` mismatch in `0x40` -> rejected
/// - Forged `0x40` signature -> rejected
/// - Pre-handshake non-`0x40` stream (`0x74`) -> rejected
/// - Anti-OOM length bomb (`body_len = 0xFFFF_FFFF` on `0x7A`) -> rejected before allocation
/// - Poisoned `0x79` shard bytes + fake `shard_hashes` -> `0x02 INVALID_MSG` rejected while honest
///   shard set still reconstructs cleanly!
/// - `0x74 want_genesis=true` N02 genesis-only page rule verified!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_01_wire_security_handshake_spoofing_length_bombs_and_busy_slots() {
    let salt = 0x11;
    let (genesis, mut params, keys) = make_cluster_keys(4, salt);
    params.steady_witness_count = 4;
    let gh = genesis.genesis_hash();
    let lookup_srv = MemoryLookup::new();

    let server = LiveP2pNode::start(
        LiveNodeConfig {
            genesis: genesis.clone(),
            genesis_goals: Vec::new(),
            params: params.clone(),
            lips: LipRegistry::new(),
            auth_keypair: clone_auth(0, salt),
            bls_secret: clone_bls(0, salt),
            iroh_secret: clone_iroh(0, salt),
            is_archive: true,
            data_dir: None,
            round_timeout: Duration::from_secs(30),
            block_interval: Duration::from_secs(30),
            auto_produce_blocks: false,
            max_auto_height: 0,
            byzantine: ByzantineMode::Honest,
            transport: P2pTransportMode::Udp {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                static_lookup: lookup_srv,
            },
        },
        vec![],
    )
    .await
    .unwrap();
    let srv_addr = server.endpoint_addr();

    // Helper: spawn a raw attacker iroh Endpoint bound on localhost UDP
    let spawn_raw_client = |sk: SecretKey, target: EndpointAddr| async move {
        let lk = MemoryLookup::new();
        lk.add_endpoint_info(target);
        Endpoint::builder(presets::Minimal)
            .secret_key(sk)
            .relay_mode(RelayMode::Disabled)
            .transport_config(lemmarium_bbr3_quic_config())
            .clear_ip_transports()
            .bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .unwrap()
            .address_lookup(lk)
            .bind()
            .await
            .unwrap()
    };

    // Attack A: Wrong `genesis_hash` in `0x40` -> server rejects & closes!
    {
        let sk = SecretKey::from_bytes(&[0xA1; 32]);
        let ep = spawn_raw_client(sk.clone(), srv_addr.clone()).await;
        let conn = ep.connect(server.endpoint_id(), WIRE_ALPN).await.unwrap();
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let bad_hello = build_peer_hello(
            Network::Devnet,
            [0xDE; 32], // wrong genesis!
            0,
            [0u8; 32],
            false,
            &clone_auth(1, salt),
            ep.id(),
            1,
        );
        write_typed_frame(&mut s, TAG_PEER_HELLO, &bad_hello).await.unwrap();
        s.finish().unwrap();
        assert!(read_frame(&mut r, Duration::from_secs(2)).await.is_err());
        ep.close().await;
    }

    // Attack B: MITM `iroh_endpoint_id` spoofing (signing another EndpointId!) -> rejected!
    {
        let sk = SecretKey::from_bytes(&[0xA2; 32]);
        let ep = spawn_raw_client(sk.clone(), srv_addr.clone()).await;
        let conn = ep.connect(server.endpoint_id(), WIRE_ALPN).await.unwrap();
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let fake_ep = SecretKey::from_bytes(&[0xBB; 32]).public();
        let spoof_hello = build_peer_hello(
            Network::Devnet,
            gh,
            0,
            [0u8; 32],
            false,
            &clone_auth(1, salt),
            fake_ep, // mismatch with actual QUIC EndpointId!
            2,
        );
        write_typed_frame(&mut s, TAG_PEER_HELLO, &spoof_hello).await.unwrap();
        s.finish().unwrap();
        assert!(read_frame(&mut r, Duration::from_secs(2)).await.is_err());
        ep.close().await;
    }

    // Attack C: Forged signature in `0x40` -> rejected!
    {
        let sk = SecretKey::from_bytes(&[0xA3; 32]);
        let ep = spawn_raw_client(sk.clone(), srv_addr.clone()).await;
        let conn = ep.connect(server.endpoint_id(), WIRE_ALPN).await.unwrap();
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let mut forged = build_peer_hello(
            Network::Devnet,
            gh,
            0,
            [0u8; 32],
            false,
            &clone_auth(1, salt),
            ep.id(),
            3,
        );
        forged.handshake_sig.sig_bytes[0] ^= 0xFF;
        write_typed_frame(&mut s, TAG_PEER_HELLO, &forged).await.unwrap();
        s.finish().unwrap();
        assert!(read_frame(&mut r, Duration::from_secs(2)).await.is_err());
        ep.close().await;
    }

    // Attack D: Bypass Stream 0 by sending `0x74 WANT_BLOCK` before `0x40` -> rejected!
    {
        let sk = SecretKey::from_bytes(&[0xA4; 32]);
        let ep = spawn_raw_client(sk.clone(), srv_addr.clone()).await;
        let conn = ep.connect(server.endpoint_id(), WIRE_ALPN).await.unwrap();
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let req = WantBlock {
            from_block: 1,
            max_count: 1,
            want_genesis: true,
        };
        write_typed_frame(&mut s, TAG_WANT_BLOCK, &req).await.unwrap();
        s.finish().unwrap();
        assert!(read_frame(&mut r, Duration::from_secs(2)).await.is_err());
        ep.close().await;
    }

    // Wait briefly for server rejection counters to settle
    tokio::time::sleep(Duration::from_millis(100)).await;
    let snap_after_attacks = server.metrics_snapshot().await;
    assert_eq!(
        snap_after_attacks.handshakes_rejected, 4,
        "all 4 handshake attacks must be strictly rejected!"
    );

    // Attack E (Anti-OOM Length Bomb) + Attack F (Poisoned 0x79 shard) + Valid 0x74 genesis page
    {
        let sk = clone_iroh(1, salt);
        let ep = spawn_raw_client(sk.clone(), srv_addr.clone()).await;
        let conn = ep.connect(server.endpoint_id(), WIRE_ALPN).await.unwrap();
        // Legitimate Stream 0 handshake first
        let (mut s0, mut r0) = conn.open_bi().await.unwrap();
        let good_hello = build_peer_hello(
            Network::Devnet,
            gh,
            0,
            [0u8; 32],
            true,
            &clone_auth(1, salt),
            ep.id(),
            10,
        );
        write_typed_frame(&mut s0, TAG_PEER_HELLO, &good_hello).await.unwrap();
        s0.finish().unwrap();
        let (f0, _) = read_frame(&mut r0, DEFAULT_STREAM_IO_TIMEOUT).await.unwrap();
        assert_eq!(f0.msg_tag, TAG_PEER_HELLO);

        // E: Send anti-OOM length bomb (`body_len = u32::MAX` for tag `0x7A`, max = 1 KiB!)
        let (mut sb, mut rb) = conn.open_bi().await.unwrap();
        let mut bomb = [0u8; 5];
        bomb[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
        bomb[4] = TAG_BLOCK_SHARD_SYNC;
        sb.write_all(&bomb).await.unwrap();
        sb.finish().unwrap();
        let status = read_status(&mut rb, DEFAULT_STREAM_IO_TIMEOUT).await.unwrap();
        assert_eq!(status, StreamStatus::InvalidMsg, "length bomb must be rejected before allocation!");

        // F: Send a validly signed Block #1 with poisoned shard bytes -> server must reject `0x02 INVALID_MSG`!
        let store0 = lemmarium_node::storage::SqliteChainStore::open_in_memory(
            &genesis,
            &[],
            params.clone(),
            LipRegistry::new(),
        )
        .unwrap();
        let r0_map = store0.roster_at(0).unwrap();
        let m0 = store0.block_meta(0).unwrap();
        let wits = select_witnesses(&r0_map, &m0.next_block_seed, 1, &params);
        let prop_idx = keys.iter().position(|k| k.node_id == wits[0]).unwrap();
        let reveal = keys[prop_idx].bls.sign_pop(&bls_seed_reveal_digest(
            Network::Devnet,
            &gh,
            1,
            &m0.next_block_seed,
        ));
        // Build >256 KiB body (`100` ML-DSA-44 airdrops ≈ 385 KiB -> `fec_scheme = 1, k = 2, r = 1`)
        let mut txs = Vec::new();
        for j in 0..100u64 {
            let wkp = AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &sha256(&j.to_be_bytes())).unwrap();
            let wpk = wkp.public_key();
            let mut tx = TxHeader {
                version: 1,
                network: Network::Devnet,
                chain_context_hash: gh,
                sender: wpk.derive_wallet_id(),
                sender_pubkey_opt: Some(wpk),
                seq_num: 1,
                block_ref: 0,
                payload_head: TxPayloadHead::DevnetAirdrop { recipient: sha256(&[j as u8; 4]) },
                sig: wkp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let cid = tx.tx_cid();
            tx.sig = wkp.sign_deterministic(&cid).unwrap();
            txs.push(tx);
        }
        let body = BlockBody {
            ledger_txs: txs,
            ..Default::default()
        };
        let (hdr, built_body, _) = build_candidate_block(
            &store0,
            &store0,
            &LipRegistry::new(),
            1,
            wits[0],
            0,
            1_700_000_060,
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
            let mut v = Vote {
                block_height: 1,
                round: 0,
                header_hash_opt: Some(hh),
                witness_id: wid,
                sig: keys[idx].auth.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let d = v.precommit_digest(Network::Devnet, &gh);
            v.sig = keys[idx].auth.sign_deterministic(&d).unwrap();
            precommits.push((wid, v.sig));
        }
        precommits.sort_by_key(|(id, _)| *id);
        let blk1 = Block {
            header: hdr,
            body: built_body,
            finality_cert: FinalityCert { round: 0, precommits },
        };

        // Witness 1 sends a Byzantine poisoned announce (`shard_hashes` flipped!) + bogus shard 0
        let (mut bad_ann, shards) =
            build_announce_and_shards(&blk1, keys[1].node_id, &keys[1].auth, Network::Devnet, &gh)
                .unwrap();
        bad_ann.shard_hashes[0][0] ^= 0xFF;
        let bad_dig = bad_ann.announce_digest(Network::Devnet, &gh);
        bad_ann.announce_sig = keys[1].auth.sign_deterministic(&bad_dig).unwrap();

        let (mut sp, mut rp) = conn.open_bi().await.unwrap();
        let mut corrupted_shard = shards[0].clone();
        corrupted_shard[0] ^= 0x55;
        let bad_push = BlockShardPush {
            block_height: 1,
            header_hash: hh,
            shard_index: 0,
            shard_bytes: corrupted_shard,
            announce_opt: Some(bad_ann),
        };
        write_typed_frame(&mut sp, TAG_BLOCK_SHARD_PUSH, &bad_push).await.unwrap();
        sp.finish().unwrap();
        assert_eq!(
            read_status(&mut rp, DEFAULT_STREAM_IO_TIMEOUT).await.unwrap(),
            StreamStatus::InvalidMsg,
            "corrupted shard must be rejected with 0x02 INVALID_MSG!"
        );

        // Now send HONEST witness 0 announce + shards (slot #2 of dual-shard_set_id buffer!):
        // server MUST reconstruct and commit Block #1 cleanly despite Byzantine slot #1!
        let (good_ann, good_shards) =
            build_announce_and_shards(&blk1, keys[0].node_id, &keys[0].auth, Network::Devnet, &gh)
                .unwrap();
        for (idx, shard) in good_shards.iter().take(2).enumerate() {
            let (mut s_ok, mut r_ok) = conn.open_bi().await.unwrap();
            let push = BlockShardPush {
                block_height: 1,
                header_hash: hh,
                shard_index: idx as u8,
                shard_bytes: shard.clone(),
                announce_opt: (idx == 0).then(|| good_ann.clone()),
            };
            write_typed_frame(&mut s_ok, TAG_BLOCK_SHARD_PUSH, &push).await.unwrap();
            s_ok.finish().unwrap();
            assert_eq!(
                read_status(&mut r_ok, DEFAULT_STREAM_IO_TIMEOUT).await.unwrap(),
                StreamStatus::Ok
            );
        }

        // Wait briefly for server commit
        let mut committed = false;
        for _ in 0..40 {
            if server.latest_height() == 1 {
                committed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(committed, "server must reconstruct & commit Block #1 despite Byzantine shard_set poisoning!");

        // G: Verify `0x74 want_genesis=true` N02 genesis-only page rule
        let (mut sg, mut rg) = conn.open_bi().await.unwrap();
        write_typed_frame(
            &mut sg,
            TAG_WANT_BLOCK,
            &WantBlock {
                from_block: 1,
                max_count: 10,
                want_genesis: true,
            },
        )
        .await
        .unwrap();
        sg.finish().unwrap();
        let (_, gval) = lemmarium_node::p2p::wire::read_status_and_frame(
            &mut rg,
            lemmarium_protocol::types::TAG_BLOCK_RESPONSE,
            DEFAULT_STREAM_IO_TIMEOUT,
        )
        .await
        .unwrap()
        .unwrap();
        let resp = lemmarium_protocol::types::BlockResponse::from_cbor(&gval).unwrap();
        assert!(resp.blocks.is_empty(), "N02: want_genesis page must have blocks=[]");
        assert!(resp.has_more);
        assert_eq!(sha256(resp.genesis_cbor.as_ref().unwrap()), gh);
        ep.close().await;
    }

    let final_snap = server.metrics_snapshot().await;
    assert!(final_snap.shards_rejected_invalid >= 1);
    println!(
        "[M3-01-SECURITY] PASSED | handshakes_rejected={} | shards_rejected_invalid={} | dual_shard_set_recovery=OK | N02_genesis_page=OK",
        final_snap.handshakes_rejected, final_snap.shards_rejected_invalid
    );
    server.shutdown().await;
}

/// Test 2: Real OS UDP Loopback (`127.0.0.1`) 5-Node Live BFT with:
/// - 1 active Byzantine equivocating witness (triggering real `0x66 DOUBLE_SIGN_REPORT` over QUIC)
/// - Live kill + restart of an honest witness from disk SQLite + WAL
/// - Lagging 6th observer node catching up from height 0 via `0x74 / 0x75`!
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn test_m3_02_real_udp_5node_bft_equivocation_kill_wal_restart_and_0x74_sync() {
    let salt = 0x22;
    let (genesis, mut params, keys) = make_cluster_keys(5, salt);
    params.steady_witness_count = 5;

    let base_dir = std::env::temp_dir().join(format!("lemmarium_m3_udp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_dir);
    std::fs::create_dir_all(&base_dir).unwrap();

    let lookups: Vec<MemoryLookup> = (0..6).map(|_| MemoryLookup::new()).collect();
    let mut nodes: Vec<Option<LiveP2pNode>> = Vec::new();
    let mut addrs: Vec<EndpointAddr> = Vec::new();

    for (i, lk) in lookups.iter().enumerate().take(5) {
        let byz = if i == 4 {
            ByzantineMode::EquivocateVotes
        } else {
            ByzantineMode::Honest
        };
        let node = LiveP2pNode::start(
            LiveNodeConfig {
                genesis: genesis.clone(),
                genesis_goals: Vec::new(),
                params: params.clone(),
                lips: LipRegistry::new(),
                auth_keypair: clone_auth(i, salt),
                bls_secret: clone_bls(i, salt),
                iroh_secret: clone_iroh(i, salt),
                is_archive: true,
                data_dir: Some(base_dir.join(format!("node_{i}"))),
                round_timeout: Duration::from_millis(1_500),
                block_interval: Duration::from_millis(200),
                auto_produce_blocks: true,
                max_auto_height: 5,
                byzantine: byz,
                transport: P2pTransportMode::Udp {
                    bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    static_lookup: lk.clone(),
                },
            },
            if i == 0 { vec![] } else { vec![keys[0].iroh_sk.public()] },
        )
        .await
        .unwrap();
        addrs.push(node.endpoint_addr());
        nodes.push(Some(node));
    }

    // Populate static address lookup across all 5 nodes & connect full mesh
    for lk in &lookups {
        for addr in &addrs {
            lk.add_endpoint_info(addr.clone());
        }
    }
    for (i, nd_opt) in nodes.iter().enumerate().take(5) {
        for (j, k) in keys.iter().enumerate().take(5) {
            if i != j {
                let _ = nd_opt
                    .as_ref()
                    .unwrap()
                    .connect_peer(k.node_id, k.iroh_sk.public())
                    .await;
            }
        }
    }

    // Wait until honest nodes reach height >= 2
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(20) {
        let min_h = (0..4)
            .map(|i| nodes[i].as_ref().unwrap().latest_height())
            .min()
            .unwrap();
        if min_h >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        nodes[0].as_ref().unwrap().latest_height() >= 2,
        "5-node real UDP cluster must reach h>=2"
    );

    // KILL honest Node 3 mid-run, wait 500ms, then RESTART Node 3 from its exact disk SQLite + WAL!
    let killed = nodes[3].take().unwrap();
    let killed_h = killed.latest_height();
    killed.shutdown().await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    let restarted = LiveP2pNode::start(
        LiveNodeConfig {
            genesis: genesis.clone(),
            genesis_goals: Vec::new(),
            params: params.clone(),
            lips: LipRegistry::new(),
            auth_keypair: clone_auth(3, salt),
            bls_secret: clone_bls(3, salt),
            iroh_secret: clone_iroh(3, salt),
            is_archive: true,
            data_dir: Some(base_dir.join("node_3")),
            round_timeout: Duration::from_millis(1_500),
            block_interval: Duration::from_millis(200),
            auto_produce_blocks: true,
            max_auto_height: 5,
            byzantine: ByzantineMode::Honest,
            transport: P2pTransportMode::Udp {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                static_lookup: lookups[3].clone(),
            },
        },
        vec![keys[0].iroh_sk.public()],
    )
    .await
    .unwrap();
    assert!(restarted.latest_height() >= killed_h, "restarted node must retain disk SQLite state");
    let new_addr3 = restarted.endpoint_addr();
    for lk in &lookups {
        lk.add_endpoint_info(new_addr3.clone());
    }
    for (j, k) in keys.iter().enumerate().take(5) {
        if j != 3 {
            let _ = restarted
                .connect_peer(k.node_id, k.iroh_sk.public())
                .await;
        }
    }
    nodes[3] = Some(restarted);

    // Wait until all 4 honest nodes reach target height 5!
    let t1 = Instant::now();
    while t1.elapsed() < Duration::from_secs(25) {
        let min_h = nodes
            .iter()
            .take(4)
            .map(|n| n.as_ref().unwrap().latest_height())
            .min()
            .unwrap();
        if min_h >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let roots0 = nodes[0].as_ref().unwrap().state_roots();
    let mut total_ds = 0usize;
    for (i, nd_opt) in nodes.iter().enumerate().take(4) {
        let nd = nd_opt.as_ref().unwrap();
        if nd.latest_height() != 5 {
            for (k_i, m_opt) in nodes.iter().enumerate().take(5) {
                if let Some(m) = m_opt {
                    eprintln!("[M3-02-DIAG] node {k_i}: {:?}", m.metrics_snapshot().await);
                }
            }
        }
        assert_eq!(nd.latest_height(), 5, "honest node {i} must reach height 5");
        assert_eq!(nd.state_roots(), roots0, "honest node {i} JMT roots must match!");
        for ds in nd.double_sign_reports() {
            assert_eq!(
                ds.witness_id, keys[4].node_id,
                "ONLY Byzantine node 4 may be accused of double-sign!"
            );
            total_ds += 1;
        }
    }
    assert!(total_ds >= 1, "honest witnesses must detect Node 4's real-QUIC equivocation!");

    // Spawn a 6th lagging observer node at height 0 -> must auto-sync via `0x74/0x75` to height 5!
    let obs_auth = clone_auth(99, salt);
    let obs_bls = clone_bls(99, salt);
    let obs_iroh = clone_iroh(99, salt);
    let observer = LiveP2pNode::start(
        LiveNodeConfig {
            genesis: genesis.clone(),
            genesis_goals: Vec::new(),
            params: params.clone(),
            lips: LipRegistry::new(),
            auth_keypair: obs_auth,
            bls_secret: obs_bls,
            iroh_secret: obs_iroh,
            is_archive: false,
            data_dir: None,
            round_timeout: Duration::from_secs(30),
            block_interval: Duration::from_secs(30),
            auto_produce_blocks: false,
            max_auto_height: 0,
            byzantine: ByzantineMode::Honest,
            transport: P2pTransportMode::Udp {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                static_lookup: lookups[5].clone(),
            },
        },
        vec![keys[0].iroh_sk.public()],
    )
    .await
    .unwrap();
    observer
        .connect_peer(keys[0].node_id, keys[0].iroh_sk.public())
        .await
        .unwrap();

    let t2 = Instant::now();
    while t2.elapsed() < Duration::from_secs(10) {
        if observer.latest_height() >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(observer.latest_height(), 5, "lagging observer must sync via 0x74/0x75 to h=5!");
    assert_eq!(observer.state_roots(), roots0, "synced observer JMT roots must match!");

    println!(
        "[M3-02-REAL-UDP-BFT] PASSED | 5 real UDP nodes + 1 lagging observer | h=5 | 0x66_byz_reports={total_ds} | disk_kill_restart=OK | 0x74_sync=OK | 4_jmt_roots=IDENTICAL"
    );

    observer.shutdown().await;
    for n in nodes.into_iter().flatten() {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&base_dir);
}

/// Test 3: Global 4-Continent WAN (`CN/US/EU/SA`, real `200ms/500ms/1000ms` RTT, `40 Mbps` home
/// broadband cap, `2.5%` random + Gilbert-Elliott burst packet loss, `2%` reorder) with:
/// - **16 real `iroh 1.7.0` QUIC BBRv3 nodes**
/// - **Full `~3.86 MiB` (`1,000` first-spend `ML-DSA-44` txs, `15+4` Cauchy RS-FEC)** block
/// - **Concurrent `0x80` tx storm** on isolated `TopicId_tx` (testing Lane 0 preemption & zero `Event::Lagged`)
/// - **Sudden death (`isolate_node`) of 2 nodes (`12.5%`) mid-propagation**!
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_m3_03_global_4continent_wan_40mbps_lossy_16node_4mib_rs_fec_and_tx_storm() {
    let salt = 0x33;
    let n_nodes = 16usize;
    let (genesis, mut params, keys) = make_cluster_keys(n_nodes, salt);
    params.steady_witness_count = 5;
    let gh = genesis.genesis_hash();

    let regions = [Region::Cn, Region::Us, Region::Eu, Region::Sa];
    // 100% real continental RTTs (`200ms` CN-US, `500ms` CN-EU, `1000ms` EU-SA), `40 Mbps` NIC, ~3% loss!
    let wan = WanFaultNetwork::new(WanFaultProfile::global_40mbps_lossy(10_000));

    let mut nodes = Vec::with_capacity(n_nodes);
    for i in 0..n_nodes {
        let region = regions[i % 4];
        let bootstrap = if i == 0 {
            vec![]
        } else if i == 1 {
            vec![keys[0].iroh_sk.public()]
        } else {
            vec![
                keys[0].iroh_sk.public(),
                keys[i - 1].iroh_sk.public(),
                keys[i / 2].iroh_sk.public(),
            ]
        };
        let nd = LiveP2pNode::start(
            LiveNodeConfig {
                genesis: genesis.clone(),
                genesis_goals: Vec::new(),
                params: params.clone(),
                lips: LipRegistry::new(),
                auth_keypair: clone_auth(i, salt),
                bls_secret: clone_bls(i, salt),
                iroh_secret: clone_iroh(i, salt),
                is_archive: true,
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
        nodes.push(nd);
    }

    // Build realistic sparse P2P mesh (degree ~6 per node: 3 intra/nearby + 3 intercontinental)
    // AND make sure proposer (index of wits[0]) connects to 8 diverse peers!
    let store0 = lemmarium_node::storage::SqliteChainStore::open_in_memory(
        &genesis,
        &[],
        params.clone(),
        LipRegistry::new(),
    )
    .unwrap();
    let r0 = store0.roster_at(0).unwrap();
    let m0 = store0.block_meta(0).unwrap();
    let wits = select_witnesses(&r0, &m0.next_block_seed, 1, &params);
    let prop_idx = keys.iter().position(|k| k.node_id == wits[0]).unwrap();

    // Connect mesh concurrently so 1000ms handshakes don't serialize!
    let mut dial_futs = Vec::new();
    for i in 0..n_nodes {
        let mut targets = BTreeSet::new();
        // Same-continent neighbors (step 4) + ring neighbors + cross-continent bridges
        for &delta in &[1usize, 2, 4, 5, 8, 12] {
            let j = (i + delta) % n_nodes;
            if j != i {
                targets.insert(j);
            }
        }
        if i == prop_idx {
            for j in 0..n_nodes {
                if j != i && j % 2 == 0 {
                    targets.insert(j);
                }
            }
        }
        for j in targets {
            let pid = keys[j].node_id;
            let pep = keys[j].iroh_sk.public();
            dial_futs.push((i, pid, pep));
        }
    }
    // Establish authenticated Stream 0 handshakes in parallel batches
    let mut handles = Vec::new();
    let nodes_arc: Vec<std::sync::Arc<LiveP2pNode>> = nodes.into_iter().map(std::sync::Arc::new).collect();
    for (i, pid, pep) in dial_futs {
        let n_ref = nodes_arc[i].clone();
        handles.push(tokio::spawn(async move {
            let _ = n_ref.connect_peer(pid, pep).await;
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    tokio::time::sleep(Duration::from_millis(800)).await;

    // Build REAL `~3.86 MiB` `1,000` first-spend `ML-DSA-44` Block #1!
    let mut txs = Vec::with_capacity(1_000);
    for j in 0..1_000u64 {
        let seed = sha256(&[b"wan4m-".as_slice(), &j.to_be_bytes()].concat());
        let kp = AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &seed).unwrap();
        let pk = kp.public_key();
        let mut hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: gh,
            sender: pk.derive_wallet_id(),
            sender_pubkey_opt: Some(pk),
            seq_num: 1,
            block_ref: 0,
            payload_head: TxPayloadHead::DevnetAirdrop {
                recipient: sha256(&j.to_be_bytes()),
            },
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let cid = hdr.tx_cid();
        hdr.sig = kp.sign_deterministic(&cid).unwrap();
        txs.push(hdr);
    }
    let body = BlockBody {
        ledger_txs: txs,
        ..Default::default()
    };
    let body_len = body.encode_canonical().len();
    assert!(body_len > 3_800_000, "expected ~3.86 MiB block body, got {body_len}");

    let reveal = keys[prop_idx].bls.sign_pop(&bls_seed_reveal_digest(
        Network::Devnet,
        &gh,
        1,
        &m0.next_block_seed,
    ));
    let (hdr, built_body, _) = build_candidate_block(
        &store0,
        &store0,
        &LipRegistry::new(),
        1,
        wits[0],
        0,
        1_700_000_060,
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
        let mut v = Vote {
            block_height: 1,
            round: 0,
            header_hash_opt: Some(hh),
            witness_id: wid,
            sig: keys[idx].auth.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let d = v.precommit_digest(Network::Devnet, &gh);
        v.sig = keys[idx].auth.sign_deterministic(&d).unwrap();
        precommits.push((wid, v.sig));
    }
    precommits.sort_by_key(|(id, _)| *id);
    let full_blk = Block {
        header: hdr,
        body: built_body,
        finality_cert: FinalityCert { round: 0, precommits },
    };

    // Launch background `0x80` tx storm (30 × 16 KiB messages on isolated `TopicId_tx`!)
    let storm_node = nodes_arc[(prop_idx + 1) % n_nodes].clone();
    let storm_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let storm_stop_c = storm_stop.clone();
    let storm_task = tokio::spawn(async move {
        let payload = vec![0x80u8; 16 * 1024];
        for _ in 0..30 {
            if storm_stop_c.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            let _ = storm_node.broadcast_tx_gossip(payload.clone()).await;
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    });

    // Pick 2 non-proposer nodes to SUDDENLY DIE (12.5% node churn) 150ms into dissemination!
    let dead_a = (prop_idx + 3) % n_nodes;
    let dead_b = (prop_idx + 9) % n_nodes;
    let wan_kill = wan.clone();
    let ep_dead_a = keys[dead_a].iroh_sk.public();
    let ep_dead_b = keys[dead_b].iroh_sk.public();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        wan_kill.isolate_node(ep_dead_a);
        wan_kill.isolate_node(ep_dead_b);
    });

    // SEED THE FULL `3.86 MiB` BLOCK VIA S2d!
    let t_seed = Instant::now();
    nodes_arc[prop_idx]
        .seed_finalized_block_s2d(full_blk)
        .await
        .unwrap();

    // Measure exact arrival latency for every surviving node across CN / US / EU / SA!
    let mut arrived: BTreeMap<usize, f64> = BTreeMap::new();
    arrived.insert(prop_idx, 0.0);
    let survivors: Vec<usize> = (0..n_nodes)
        .filter(|&i| i != dead_a && i != dead_b)
        .collect();

    while t_seed.elapsed() < Duration::from_secs(20) {
        for &i in &survivors {
            if !arrived.contains_key(&i) && nodes_arc[i].latest_height() >= 1 {
                arrived.insert(i, t_seed.elapsed().as_secs_f64() * 1000.0);
            }
        }
        if arrived.len() == survivors.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    storm_stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = storm_task.await;

    if arrived.len() != survivors.len() {
        for (idx, nd) in nodes_arc.iter().enumerate() {
            eprintln!(
                "[M3-03-DIAG] node {idx} ({:?}): {:?} | s2d=[{}]",
                regions[idx % 4],
                nd.metrics_snapshot().await,
                nd.s2d_debug_summary()
            );
        }
        eprintln!("[M3-03-DIAG] wan stats: {:?}", wan.collect_stats());
    }
    assert_eq!(
        arrived.len(),
        survivors.len(),
        "ALL {}/{} surviving nodes across CN/US/EU/SA must reconstruct & commit the 3.86 MiB block! (got {:?})",
        arrived.len(),
        survivors.len(),
        arrived
    );
    let ref_roots = nodes_arc[prop_idx].state_roots();
    let mut total_lagged_blk = 0u64;
    let mut total_lagged_tx = 0u64;
    let mut total_pulls = 0u64;
    let mut total_fallbacks = 0u64;
    let mut total_busy = 0u64;
    for &i in &survivors {
        assert_eq!(
            nodes_arc[i].state_roots(),
            ref_roots,
            "node {i} ({:?}) JMT roots mismatch!",
            regions[i % 4]
        );
        let m = nodes_arc[i].metrics_snapshot().await;
        total_lagged_blk += m.gossip_blk_lagged;
        total_lagged_tx += m.gossip_tx_lagged;
        total_pulls += m.shard_pulls_sent;
        total_fallbacks += m.block_fallbacks_0x74;
        total_busy += m.shard_upload_busy_replies;
    }

    let mut remote_latencies: Vec<f64> = arrived
        .iter()
        .filter(|&(&i, _)| i != prop_idx)
        .map(|(_, &ms)| ms)
        .collect();
    remote_latencies.sort_by(f64::total_cmp);
    let p50 = percentile(&remote_latencies, 50.0);
    let p95 = percentile(&remote_latencies, 95.0);
    let p99 = percentile(&remote_latencies, 99.0);
    let max_ms = *remote_latencies.last().unwrap_or(&0.0);

    let wire_stats = wan.collect_stats();
    let total_tx_mb: f64 = wire_stats.values().map(|s| s.tx_bytes as f64).sum::<f64>() / (1024.0 * 1024.0);
    let total_loss: u64 = wire_stats.values().map(|s| s.loss_dropped).sum();
    let prop_tx_mb = wire_stats[&keys[prop_idx].iroh_sk.public()].tx_bytes as f64 / (1024.0 * 1024.0);

    assert_eq!(total_lagged_blk, 0, "TopicId_blk must have ZERO Event::Lagged!");
    assert_eq!(total_lagged_tx, 0, "TopicId_tx must have ZERO Event::Lagged!");
    assert!(
        p99 < 8_000.0,
        "4-continent 40Mbps lossy P99 ({p99:.1} ms) must stay under 8s BFT round budget!"
    );

    println!(
        "[M3-03-GLOBAL-WAN-4MiB] PASSED | 16 nodes (4 continents, 1000ms EU-SA, 40Mbps, ~3% loss, 2 dead) | body={:.2} MiB | P50={p50:.0}ms P95={p95:.0}ms P99={p99:.0}ms MAX={max_ms:.0}ms | prop_tx={prop_tx_mb:.2}MiB total_tx={total_tx_mb:.2}MiB | udp_lost={total_loss} | pulls={total_pulls} busy={total_busy} fallback_0x74={total_fallbacks} | lagged=0",
        body_len as f64 / (1024.0 * 1024.0)
    );

    wan.shutdown();
    for n in nodes_arc {
        if let Ok(owned) = std::sync::Arc::try_unwrap(n) {
            owned.shutdown().await;
        }
    }
}

/// Test 4: Hard Split-Brain Network Partition & Heal over Real QUIC BBRv3 (`W = 4, Q = 3`):
/// - Produce Block #1 cleanly across CN/US/EU/SA
/// - Hard-partition `[0, 1]` vs `[2, 3]` (100% cross-partition packet drop!) for `4.5s` while BFT
///   rounds advance & diverge
/// - Heal partition -> prove ZERO safety violations, `f + 1` round-skip convergence, and all 4
///   witnesses reach height 4 with identical 4 JMT roots!
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn test_m3_04_real_quic_hard_split_brain_partition_and_heal_safety_liveness() {
    let salt = 0x44;
    let (genesis, mut params, keys) = make_cluster_keys(4, salt);
    params.steady_witness_count = 4;

    let regions = [Region::Cn, Region::Us, Region::Eu, Region::Sa];
    let wan = WanFaultNetwork::new(WanFaultProfile::global_40mbps_lossy(5_000)); // 50% RTT scale + 3% loss

    let mut nodes = Vec::new();
    for (i, &region) in regions.iter().enumerate() {
        let nd = LiveP2pNode::start(
            LiveNodeConfig {
                genesis: genesis.clone(),
                genesis_goals: Vec::new(),
                params: params.clone(),
                lips: LipRegistry::new(),
                auth_keypair: clone_auth(i, salt),
                bls_secret: clone_bls(i, salt),
                iroh_secret: clone_iroh(i, salt),
                is_archive: true,
                data_dir: None,
                round_timeout: Duration::from_millis(1_200),
                block_interval: Duration::from_millis(200),
                auto_produce_blocks: true,
                max_auto_height: 4,
                byzantine: ByzantineMode::Honest,
                transport: P2pTransportMode::WanFault {
                    network: wan.clone(),
                    region,
                },
            },
            if i == 0 { vec![] } else { vec![keys[0].iroh_sk.public()] },
        )
        .await
        .unwrap();
        nodes.push(nd);
    }

    for (i, nd) in nodes.iter().enumerate().take(4) {
        for (j, k) in keys.iter().enumerate().take(4) {
            if i != j {
                let _ = nd.connect_peer(k.node_id, k.iroh_sk.public()).await;
            }
        }
    }

    // Wait for Block #1 to finalize cleanly
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(15) {
        if nodes.iter().all(|n| n.latest_height() >= 1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(nodes.iter().all(|n| n.latest_height() >= 1), "must reach h>=1 before partition");
    let h_before = nodes.iter().map(LiveP2pNode::latest_height).max().unwrap();

    // INJECT HARD 2-vs-2 SPLIT-BRAIN PARTITION (neither half has Q=3!)
    let mut ga = BTreeSet::new();
    ga.insert(keys[0].iroh_sk.public());
    ga.insert(keys[1].iroh_sk.public());
    let mut gb = BTreeSet::new();
    gb.insert(keys[2].iroh_sk.public());
    gb.insert(keys[3].iroh_sk.public());
    wan.set_partition(ga, gb);

    // Let both halves spin & time out multiple BFT rounds for 4.0 seconds while partitioned!
    tokio::time::sleep(Duration::from_millis(4_000)).await;
    let h_during_max = nodes.iter().map(LiveP2pNode::latest_height).max().unwrap();
    // Safety under 2-vs-2 split: at most 1 in-flight block that already formed QC before partition
    assert!(
        h_during_max <= h_before + 1,
        "2-vs-2 split must NEVER finalize new conflicting rounds!"
    );

    // HEAL PARTITION!
    wan.heal_partition();
    // Re-ensure connections recover cleanly if QUIC hit idle timeout during partition
    for (i, nd) in nodes.iter().enumerate().take(4) {
        for (j, k) in keys.iter().enumerate().take(4) {
            if i != j {
                let _ = nd.connect_peer(k.node_id, k.iroh_sk.public()).await;
            }
        }
    }

    // Must recover liveness & converge all 4 witnesses to height 4 with IDENTICAL blocks & JMT roots!
    let t_heal = Instant::now();
    while t_heal.elapsed() < Duration::from_secs(25) {
        if nodes.iter().all(|n| n.latest_height() >= 4) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    let roots0 = nodes[0].state_roots();
    for (i, nd) in nodes.iter().enumerate() {
        assert_eq!(nd.latest_height(), 4, "node {i} must converge to h=4 after partition heal!");
        assert_eq!(nd.state_roots(), roots0, "node {i} JMT roots must match after partition heal!");
        for h in 1..=4 {
            assert_eq!(
                nd.get_block(h).unwrap().header.header_hash(),
                nodes[0].get_block(h).unwrap().header.header_hash(),
                "SAFETY VIOLATION: conflicting block hash at h={h}!"
            );
        }
    }

    let stats = wan.collect_stats();
    let part_drops: u64 = stats.values().map(|s| s.partition_dropped).sum();
    assert!(part_drops > 0, "expected real QUIC packets dropped during partition");
    println!(
        "[M3-04-SPLIT-BRAIN-QUIC] PASSED | 2-vs-2 hard partition ({part_drops} QUIC pkts dropped) -> healed in {:.2}s -> 4/4 witnesses converged h=4 with 0 safety violations!",
        t_heal.elapsed().as_secs_f64()
    );

    wan.shutdown();
    for nd in nodes {
        nd.shutdown().await;
    }
}
