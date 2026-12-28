//! M3 Archive DA (`0x70..0x78`), Epoch Zstd Segments, `0x76` Audits, and New-Node Full / Archive /
//! Trusted Checkpoint Snapshot Sync over REAL `iroh 1.7.0` QUIC BBRv3 UDP networking!
//!
//! 1. `test_m3_da_01_out_of_order_0x77_0x80_quorum_audit_0x76_corrupt_evict_and_compaction`
//! 2. `test_m3_da_02_new_node_full_genesis_sync_new_archive_backfill_and_audit_promotion`
//! 3. `test_m3_da_03_trusted_checkpoint_snapshot_sync_tamper_rejection_and_tail_catchup`

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use iroh::address_lookup::memory::MemoryLookup;
use iroh::SecretKey;
use lemmarium_crypto::{AuthKeypair, BlsSecretKey, Hash32, NodeId, SIG_ALG_ED25519, sha256};
use lemmarium_node::archive::encode_wire_zstd;
use lemmarium_node::committee::run_committee_verification;
use lemmarium_node::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::LipRegistry;
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::state_leaves::RosterNodeLeaf;
use lemmarium_protocol::types::{
    DOMAIN_BLS_POP_V1, DOMAIN_NODE_REG_V1, DaPushSource, Network, NodeRegisterSpec, SourceResponse,
    StreamStatus, TxHeader, TxPayloadHead, sign_digest,
};
use lemmarium_simnet::{SimWallet, build_challenge_tx, build_proof_submit_tx};
use lemmarium_verifier::MockVerifier;

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lemmarium_m3_da_{tag}_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct NodeSecrets {
    auth: AuthKeypair,
    bls: BlsSecretKey,
    iroh_sk: SecretKey,
    node_id: NodeId,
    is_archive: bool,
}

fn make_node_secrets(idx: u8, salt: u8, is_archive: bool) -> NodeSecrets {
    let mut s = [0u8; 32];
    s[0] = idx.wrapping_add(1);
    s[1] = salt;
    let auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&s, b"m3-da-bls").unwrap();
    let iroh_sk = SecretKey::from_bytes(&sha256(&[b"m3-da-iroh-".as_slice(), &s].concat()));
    let node_id = auth.public_key().derive_node_id();
    NodeSecrets {
        auth,
        bls,
        iroh_sk,
        node_id,
        is_archive,
    }
}

fn clone_node_secrets(idx: u8, salt: u8, is_archive: bool) -> NodeSecrets {
    make_node_secrets(idx, salt, is_archive)
}

fn make_da_genesis(
    salt: u8,
    archive_flags: &[bool],
) -> (GenesisConfig, Vec<GenesisGoalEntry>, ProtocolParams, Vec<NodeSecrets>) {
    let mut params = ProtocolParams::devnet_v1();
    params.steady_witness_count = archive_flags.len().min(5);
    params.archive_audit_interval_blocks = 5;
    params.da_required_copies = 2;
    params.tx_inclusion_window_blocks = 20;
    params.lease_expiry_blocks = 60;

    let mut nodes = Vec::with_capacity(archive_flags.len());
    let mut seeds = Vec::with_capacity(archive_flags.len());
    for (i, &is_arch) in archive_flags.iter().enumerate() {
        let ns = make_node_secrets(i as u8, salt, is_arch);
        seeds.push(GenesisSeed {
            auth_pubkey: ns.auth.public_key(),
            seed_pubkey: ns.bls.public_key(),
            reward_wallet: sha256(&[i as u8, salt, 0x77]),
            is_archive: is_arch,
        });
        nodes.push(ns);
    }
    seeds.sort_by_key(GenesisSeed::node_id);

    let goals = vec![GenesisGoalEntry {
        goal_id: "g-da-seed".into(),
        title: "DA Seed Goal".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 15 * LEMMA_PER_QED,
        statement_raw_bytes: b"def DaSeedGoal : Prop := True\n".to_vec(),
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
        genesis_seed: sha256(&[b"m3-da-gen-".as_slice(), &[salt]].concat()),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x55; 32],
        genesis_seeds: seeds,
        genesis_goals_merkle_root: merkle_root(&goal_refs),
    };
    (genesis, goals, params, nodes)
}

#[allow(clippy::too_many_arguments)]
async fn spawn_udp_node(
    genesis: &GenesisConfig,
    goals: &[GenesisGoalEntry],
    params: &ProtocolParams,
    sec: NodeSecrets,
    data_dir: PathBuf,
    auto_produce_blocks: bool,
    max_auto_height: u64,
    block_interval: Duration,
    lookup: MemoryLookup,
    bootstrap_gossip: Vec<iroh::EndpointId>,
) -> LiveP2pNode {
    LiveP2pNode::start(
        LiveNodeConfig {
            genesis: genesis.clone(),
            genesis_goals: goals.to_vec(),
            params: params.clone(),
            lips: LipRegistry::new(),
            auth_keypair: sec.auth,
            bls_secret: sec.bls,
            iroh_secret: sec.iroh_sk,
            is_archive: sec.is_archive,
            data_dir: Some(data_dir),
            round_timeout: Duration::from_secs(6),
            block_interval,
            auto_produce_blocks,
            max_auto_height,
            byzantine: ByzantineMode::Honest,
            transport: P2pTransportMode::Udp {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                static_lookup: lookup,
            },
        },
        bootstrap_gossip,
    )
    .await
    .expect("spawn LiveP2pNode")
}

async fn connect_full_mesh(nodes: &[LiveP2pNode], lookups: &[MemoryLookup]) {
    let addrs: Vec<_> = nodes.iter().map(LiveP2pNode::endpoint_addr).collect();
    for lk in lookups {
        for a in &addrs {
            lk.add_endpoint_info(a.clone());
        }
    }
    for i in 0..nodes.len() {
        for j in (i + 1)..nodes.len() {
            nodes[i]
                .connect_peer(nodes[j].node_id(), nodes[j].endpoint_id())
                .await
                .expect("connect_peer");
        }
    }
}

async fn wait_all_height(nodes: &[LiveP2pNode], target_h: u64, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if nodes.iter().all(|n| n.latest_height() >= target_h) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for height {target_h}; heights={:?}",
            nodes.iter().map(LiveP2pNode::latest_height).collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn make_lean_source(tag: &str, size_bytes: usize) -> String {
    let mut src = format!("-- Lemmarium Archive DA test module {tag}\ntheorem thm_{tag} : True := trivial\n");
    let mut line = 0usize;
    while src.len() < size_bytes {
        src.push_str(&format!("-- padding line {tag}_{line:04}: deterministic Lean source bytes\n"));
        line += 1;
    }
    src
}

#[allow(clippy::too_many_arguments)]
fn make_signed_compile_tx_and_record(
    wallet: &mut SimWallet,
    genesis: &GenesisConfig,
    params: &ProtocolParams,
    ref_h: u64,
    ref_seed: Hash32,
    roster_ref: &BTreeMap<NodeId, RosterNodeLeaf>,
    node_keys: &BTreeMap<NodeId, &AuthKeypair>,
    module_name: &str,
    source_utf8: &str,
) -> (TxHeader, lemmarium_protocol::types::TxExecutionRecord, DaPushSource) {
    let gh = genesis.genesis_hash();
    let tx_hdr = build_proof_submit_tx(
        wallet,
        Network::Devnet,
        gh,
        ref_h,
        module_name,
        "mathlib-v4.36.0",
        10,
        BTreeMap::new(),
        None,
        source_utf8,
    );
    let verifier = MockVerifier::new();
    let run = run_committee_verification(
        &verifier,
        Network::Devnet,
        gh,
        gh,
        roster_ref,
        &ref_seed,
        params,
        node_keys,
        tx_hdr.clone(),
        source_utf8.to_string(),
        Vec::new(),
        &[],
        5_000,
    )
    .expect("committee PASS");
    let zstd_blob = encode_wire_zstd(source_utf8.as_bytes()).unwrap();
    let push = DaPushSource {
        tx_header: tx_hdr.clone(),
        blobs: vec![(0, zstd_blob)],
    };
    (tx_hdr, run.record, push)
}

fn genesis_roster_map(genesis: &GenesisConfig, params: &ProtocolParams) -> BTreeMap<NodeId, RosterNodeLeaf> {
    genesis
        .genesis_seeds
        .iter()
        .map(|s| {
            (
                s.node_id(),
                RosterNodeLeaf {
                    auth_pubkey: s.auth_pubkey.clone(),
                    seed_pubkey: s.seed_pubkey.clone(),
                    reward_wallet: s.reward_wallet,
                    is_archive: s.is_archive,
                    joined_block: 0,
                    lease_until_block: params.lease_expiry_blocks,
                    kernel_stack: "lean-cpp-4.36.0".into(),
                    supported_foundations_sorted: vec![genesis.initial_foundation.clone()],
                    supported_features_sorted: Vec::new(),
                    leave_deferred: false,
                },
            )
        })
        .collect()
}

/// Test 1: Full Archive DA lifecycle over REAL 4-node UDP QUIC (`2 Archive + 2 Non-Archive`):
/// - Out-of-order `0x77` BEFORE `0x80` (both `< 2s` live wakeup AND `> 2s` timeout + late Gossip promotion!)
/// - Automatic replica convergence (`Archive #2` pulls missing blobs via `0x72` & emits `0x78`!)
/// - Dual-replica quorum (`da_required_copies = 2`) -> `0x14 DA_CONFIRMED` written on all 4 nodes
/// - `0x02 PROOF_CHALLENGE` (`role = 5`): Archive replies `0x00 || 0x78`, Non-Archive replies `0x00` ONLY!
/// - Hot node LRU eviction & strict two-level `0x73` miss (`Evicted(None)` vs `0x01 NOT_FOUND`)
/// - Offline Epoch Zstd compaction (`level = 19`) while still serving standard wire `level = 3` on `0x72/0x73`
/// - Real `0x76 ARCHIVE_AUDIT_PROOF` at `h = 5` (both archives PASS) + corrupt-blob fault injection at `h = 10`
///   (bad archive fails `0x76` and is evicted from `active_archives`, good archive stays active!)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_da_01_out_of_order_0x77_0x80_quorum_audit_0x76_corrupt_evict_and_compaction() {
    let salt = 0x41;
    let (genesis, goals, params, secrets) = make_da_genesis(salt, &[true, true, false, false]);
    let gh = genesis.genesis_hash();
    let root_dir = temp_test_dir("t1");

    let lookups: Vec<MemoryLookup> = (0..4).map(|_| MemoryLookup::new()).collect();
    let mut nodes: Vec<LiveP2pNode> = Vec::new();
    for (i, sec) in secrets.into_iter().enumerate() {
        let dir = root_dir.join(format!("node_{i}"));
        let bootstrap = if i == 0 {
            vec![]
        } else {
            lookups[i].add_endpoint_info(nodes[0].endpoint_addr());
            vec![nodes[0].endpoint_id()]
        };
        let n = spawn_udp_node(
            &genesis,
            &goals,
            &params,
            sec,
            dir,
            true,
            10,
            Duration::from_millis(550),
            lookups[i].clone(),
            bootstrap,
        )
        .await;
        nodes.push(n);
    }
    connect_full_mesh(&nodes, &lookups).await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Limit Hot Witness #2's hot cache to 2048 B so a 9 KiB blob is immediately evicted!
    nodes[2].set_hot_cache_max_bytes(2048);

    // Fund prover wallet at Block 1 via 0xF0 Devnet Airdrop
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 200);
    let mut prover = SimWallet::from_seed(SIG_ALG_ED25519, 201);
    for _ in 0..4 {
        let fund_tx = faucet.sign_tx(
            Network::Devnet,
            gh,
            0,
            None,
            None,
            TxPayloadHead::DevnetAirdrop {
                recipient: prover.wallet_id,
            },
        );
        faucet.pubkey_cached = true;
        for n in &nodes {
            n.submit_ledger_tx(fund_tx.clone());
        }
    }

    // Wait for Block 1 to finalize so wallet is funded and `ref_h = 1` has a real block seed
    wait_all_height(&nodes, 1, Duration::from_secs(20)).await;
    let blk1 = nodes[0].get_block(1).expect("block 1");
    let ref_seed = blk1.header.next_block_seed;
    let roster_ref = genesis_roster_map(&genesis, &params);
    let auth_copies: Vec<AuthKeypair> = (0..4)
        .map(|i| clone_node_secrets(i as u8, salt, i < 2).auth)
        .collect();
    let key_map: BTreeMap<NodeId, &AuthKeypair> = auth_copies
        .iter()
        .map(|k| (k.public_key().derive_node_id(), k))
        .collect();

    // -------------------------------------------------------------------------
    // 1A: Out-of-order `0x77` BEFORE `0x80` (`< 2s` window live wakeup!)
    // -------------------------------------------------------------------------
    let src_a = make_lean_source("alpha", 9_500); // 3 × 4 KiB chunks -> real Merkle tree depth 2!
    let (tx_a, rec_a, push_a) = make_signed_compile_tx_and_record(
        &mut prover,
        &genesis,
        &params,
        1,
        ref_seed,
        &roster_ref,
        &key_map,
        "Lemmarium.DaAlpha",
        &src_a,
    );
    let cid_a = tx_a.tx_cid();

    // Push `0x77` to Archive #0 FIRST (before `0x80` exists anywhere!), while broadcasting `0x80` 250ms later
    let push_fut = nodes[2].push_source_da_to_peer(nodes[0].node_id(), push_a.clone());
    let delayed_confirm = async {
        tokio::time::sleep(Duration::from_millis(250)).await;
        nodes[2].submit_confirmed_tx_record(rec_a.clone()).await.unwrap();
    };
    let (push_res_a, _) = tokio::join!(push_fut, delayed_confirm);
    let rcpt_a0 = push_res_a
        .expect("0x77 IO ok")
        .expect("0x77 woke up inside 2s window with Ok")
        .expect("Archive #0 returned 0x78 DaReceipt");
    assert_eq!(rcpt_a0.tx_cid, cid_a);
    assert_eq!(rcpt_a0.archive_node_id, nodes[0].node_id());
    assert!(
        nodes[0].has_archived_blob(&cid_a, 0),
        "Archive #0 must persist tx_a on disk"
    );

    // -------------------------------------------------------------------------
    // 1B: Out-of-order `0x77` BEFORE `0x80` (`> 2s` timeout -> 0x01 NOT_FOUND, then late `0x80` auto-promotes!)
    // -------------------------------------------------------------------------
    let src_b = make_lean_source("beta", 10_500);
    let (tx_b, rec_b, push_b) = make_signed_compile_tx_and_record(
        &mut prover,
        &genesis,
        &params,
        1,
        ref_seed,
        &roster_ref,
        &key_map,
        "Lemmarium.DaBeta",
        &src_b,
    );
    let cid_b = tx_b.tx_cid();

    let push_res_b = nodes[3]
        .push_source_da_to_peer(nodes[0].node_id(), push_b.clone())
        .await
        .expect("0x77 IO ok");
    assert_eq!(
        push_res_b,
        Err(StreamStatus::NotFound),
        "0x77 with no 0x80 after 2s must return single 0x01 NOT_FOUND and stay staged"
    );
    assert_eq!(nodes[0].staging_count(), 1, "tx_b must remain in 32 MiB staging pool");

    // Now broadcast `0x80(tx_b)` on TopicId_tx -> Archive #0 auto-promotes from staging & Archive #1
    // automatically pulls via `0x72` and emits its own independent `0x78`!
    nodes[3].submit_confirmed_tx_record(rec_b.clone()).await.unwrap();

    // Wait for both `tx_a` & `tx_b` to be included (`0x11`) AND reach 2-replica `0x14 DA_CONFIRMED`
    // AND pass the first real `0x76 ARCHIVE_AUDIT_PROOF` block at `h = 5`!
    wait_all_height(&nodes, 5, Duration::from_secs(30)).await;

    // Verify all 4 nodes agree byte-for-byte on 4 JMT roots, both stubs confirmed, both DA-confirmed (`0x14`),
    // and both Archive #0 & Archive #1 converged (`has_archived_blob`) and passed Block 5 audit!
    let r0 = nodes[0].state_roots();
    for (idx, n) in nodes.iter().enumerate() {
        assert_eq!(n.state_roots(), r0, "node {idx} state roots diverged at h=5");
        assert!(n.has_stub_leaf(&cid_a), "node {idx} missing 0x11 for tx_a");
        assert!(n.has_stub_leaf(&cid_b), "node {idx} missing 0x11 for tx_b");
        assert!(
            n.is_da_confirmed(&cid_a).is_some(),
            "node {idx} missing 0x14 DA_CONFIRMED for tx_a"
        );
        assert!(
            n.is_da_confirmed(&cid_b).is_some(),
            "node {idx} missing 0x14 DA_CONFIRMED for tx_b"
        );
    }
    assert!(nodes[1].has_archived_blob(&cid_a, 0), "Archive #1 must converge tx_a via 0x72");
    assert!(nodes[1].has_archived_blob(&cid_b, 0), "Archive #1 must converge tx_b via 0x72");

    let blk5 = nodes[0].get_block(5).expect("block 5");
    let mut expected_both_archives = vec![nodes[0].node_id(), nodes[1].node_id()];
    expected_both_archives.sort();
    assert_eq!(
        blk5.body.passed_archive_nodes, expected_both_archives,
        "both archives must pass real 0x76 Merkle chunk audit at h=5"
    );
    assert_eq!(nodes[0].active_archives(), expected_both_archives);

    // -------------------------------------------------------------------------
    // 1C: `0x02 PROOF_CHALLENGE` (`role = 5`) Archive vs Non-Archive witness split (`SPEC-03 §2.1 #2`)
    // -------------------------------------------------------------------------
    let evidence_raw = b"-- counterexample witness proof\ntheorem contra : False := sorry\n";
    let chal_tx = build_challenge_tx(
        &mut prover,
        Network::Devnet,
        gh,
        5,
        3,
        cid_a,
        "mathlib-v4.36.0",
        5 * LEMMA_PER_QED,
        50_000_000,
        evidence_raw,
    );
    let chal_push = DaPushSource {
        tx_header: chal_tx.clone(),
        blobs: vec![(0, encode_wire_zstd(evidence_raw).unwrap())],
    };
    let arch_chal_res = nodes[3]
        .push_source_da_to_peer(nodes[0].node_id(), chal_push.clone())
        .await
        .expect("0x77 IO ok")
        .expect("archive challenge ok");
    assert!(
        arch_chal_res.is_some(),
        "Archive node must immediately return 0x00 || 0x78 DaReceipt for 0x02 role=5"
    );
    let hot_chal_res = nodes[3]
        .push_source_da_to_peer(nodes[2].node_id(), chal_push)
        .await
        .expect("0x77 IO ok")
        .expect("non-archive challenge ok");
    assert!(
        hot_chal_res.is_none(),
        "Non-archive witness MUST return single-byte 0x00 and NEVER forge 0x78!"
    );

    // -------------------------------------------------------------------------
    // 1D: Hot node LRU eviction & strict two-level `0x73` miss contract (`SPEC-03 §2.1 #2`)
    // -------------------------------------------------------------------------
    // Hot Witness #2 has 2048 B cap -> inserting 9500 B is immediately evicted, yet tx_a IS in ArchivableList!
    nodes[2].insert_hot_source_for_test(cid_a, 0, src_a.as_bytes().to_vec());
    let evicted_resp = nodes[3]
        .request_source_from_peer(nodes[2].node_id(), cid_a, 0)
        .await
        .expect("0x72 IO ok")
        .expect("evicted hot node returns Ok(SourceResponse)");
    assert_eq!(
        evicted_resp,
        SourceResponse {
            tx_cid: cid_a,
            blob_index: 0,
            blob_zstd: None,
        },
        "evicted hot node MUST return 0x00 || SourceResponse(blob_zstd = None)"
    );
    let unknown_resp = nodes[3]
        .request_source_from_peer(nodes[2].node_id(), [0xEE; 32], 0)
        .await
        .expect("0x72 IO ok");
    assert_eq!(
        unknown_resp,
        Err(StreamStatus::NotFound),
        "unknown (tx_cid, blob_index) MUST return outer 0x01 NOT_FOUND"
    );

    // -------------------------------------------------------------------------
    // 1E: Offline Epoch Zstd Compaction (level 19) + standard wire level-3 serving
    // -------------------------------------------------------------------------
    let (compacted_n, old_sz, new_sz) = nodes[0].compact_archive_epoch(0, 19).expect("compact epoch 0");
    assert!(compacted_n >= 2, "at least 2 blobs compacted on disk");
    assert!(new_sz <= old_sz, "level-19 compaction should not bloat repetitive Lean source");
    assert!(root_dir.join("node_0/archive/epoch_0.zst").exists());

    let arch_hit = nodes[3]
        .request_source_from_peer(nodes[0].node_id(), cid_a, 0)
        .await
        .expect("0x72 IO ok")
        .expect("archive hit");
    let raw_got = lemmarium_node::archive::decode_wire_zstd(
        arch_hit.blob_zstd.as_deref().expect("Some(zstd)"),
        src_a.len(),
    )
    .expect("wire decode ok");
    assert_eq!(raw_got, src_a.as_bytes(), "compacted archive must serve exact original bytes");

    // -------------------------------------------------------------------------
    // 1F: Bad-Archive Fault Injection at `h = 10` -> fails `0x76` & evicted from `active_archives`!
    // -------------------------------------------------------------------------
    nodes[1].corrupt_archive_blob_for_test(cid_a, 0);
    nodes[1].corrupt_archive_blob_for_test(cid_b, 0);

    wait_all_height(&nodes, 10, Duration::from_secs(30)).await;
    let blk10 = nodes[0].get_block(10).expect("block 10");
    assert_eq!(
        blk10.body.passed_archive_nodes,
        vec![nodes[0].node_id()],
        "ONLY honest Archive #0 may pass h=10 audit; corrupted Archive #1 MUST fail!"
    );
    let r10 = nodes[0].state_roots();
    for (idx, n) in nodes.iter().enumerate() {
        assert_eq!(n.state_roots(), r10, "node {idx} state roots diverged at h=10");
        assert_eq!(
            n.active_archives(),
            vec![nodes[0].node_id()],
            "node {idx} must drop corrupted Archive #1 from active_archives"
        );
    }

    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}

/// Test 2: Real 4-node network produces 10+ blocks with 5 real compiled transactions ->
/// spawns TWO brand-new nodes from scratch (`h = 0`):
/// 1. New Node A (`--sync-mode=full`): `0x74(want_genesis=true)` + `0x74/0x75` + `0x70/0x71` zero-trust replay!
/// 2. New Archive Node B (`0x11 NODE_BOND(is_archive=true)` -> full sync -> `0x72/0x73` backfill pivoting past
///    an evicted hot witness to an archive peer -> independently passes `0x76` at `h = 15` and is promoted into `active_archives`!)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_da_02_new_node_full_genesis_sync_new_archive_backfill_and_audit_promotion() {
    let salt = 0x52;
    let (genesis, goals, params, secrets) = make_da_genesis(salt, &[true, true, false, false]);
    let gh = genesis.genesis_hash();
    let root_dir = temp_test_dir("t2");

    let lookups: Vec<MemoryLookup> = (0..4).map(|_| MemoryLookup::new()).collect();
    let mut nodes: Vec<LiveP2pNode> = Vec::new();
    for (i, sec) in secrets.into_iter().enumerate() {
        let dir = root_dir.join(format!("node_{i}"));
        let bootstrap = if i == 0 {
            vec![]
        } else {
            lookups[i].add_endpoint_info(nodes[0].endpoint_addr());
            vec![nodes[0].endpoint_id()]
        };
        let n = spawn_udp_node(
            &genesis,
            &goals,
            &params,
            sec,
            dir,
            true,
            10,
            Duration::from_millis(450),
            lookups[i].clone(),
            bootstrap,
        )
        .await;
        nodes.push(n);
    }
    connect_full_mesh(&nodes, &lookups).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    // Evict everything on Hot Witness #2 so Node B's backfill MUST pivot past it!
    nodes[2].set_hot_cache_max_bytes(0);

    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 210);
    let mut prover = SimWallet::from_seed(SIG_ALG_ED25519, 211);
    let mut bonder = SimWallet::from_seed(SIG_ALG_ED25519, 212);
    // Fund prover with 10 QED and bonder with 30 QED (each 0xF0 DevnetAirdrop mints 1 QED;
    // Archive node bond requires `earned_bond_floor_lemma = 25 QED`!).
    for _ in 0..10 {
        let tx = faucet.sign_tx(
            Network::Devnet,
            gh,
            0,
            None,
            None,
            TxPayloadHead::DevnetAirdrop {
                recipient: prover.wallet_id,
            },
        );
        faucet.pubkey_cached = true;
        for n in &nodes {
            n.submit_ledger_tx(tx.clone());
        }
    }
    for _ in 0..30 {
        let tx = faucet.sign_tx(
            Network::Devnet,
            gh,
            0,
            None,
            None,
            TxPayloadHead::DevnetAirdrop {
                recipient: bonder.wallet_id,
            },
        );
        for n in &nodes {
            n.submit_ledger_tx(tx.clone());
        }
    }

    wait_all_height(&nodes, 1, Duration::from_secs(20)).await;
    let blk1 = nodes[0].get_block(1).expect("block 1");
    let ref_seed = blk1.header.next_block_seed;
    let roster_ref = genesis_roster_map(&genesis, &params);
    let auth_copies: Vec<AuthKeypair> = (0..4)
        .map(|i| clone_node_secrets(i as u8, salt, i < 2).auth)
        .collect();
    let key_map: BTreeMap<NodeId, &AuthKeypair> = auth_copies
        .iter()
        .map(|k| (k.public_key().derive_node_id(), k))
        .collect();

    // Submit 5 real compiled `0x01` transactions (each 6-10 KiB) & push DA sources to both archives
    let mut tx_cids = Vec::new();
    for k in 0..5usize {
        let src = make_lean_source(&format!("hist{k}"), 6_500 + k * 900);
        let (tx_h, rec, push) = make_signed_compile_tx_and_record(
            &mut prover,
            &genesis,
            &params,
            1,
            ref_seed,
            &roster_ref,
            &key_map,
            &format!("Lemmarium.Hist{k}"),
            &src,
        );
        let cid = tx_h.tx_cid();
        tx_cids.push(cid);
        nodes[0].submit_confirmed_tx_record(rec).await.unwrap();
        let r0 = nodes[2]
            .push_source_da_to_peer(nodes[0].node_id(), push.clone())
            .await
            .unwrap()
            .unwrap();
        assert!(r0.is_some());
        let r1 = nodes[2]
            .push_source_da_to_peer(nodes[1].node_id(), push)
            .await
            .unwrap()
            .unwrap();
        assert!(r1.is_some());
    }

    // Wait for cluster to reach `h = 10` (all 5 compiled txs in `0x11` & `0x14`, passing h=5 & h=10 audits!)
    wait_all_height(&nodes, 10, Duration::from_secs(35)).await;
    assert_eq!(nodes[0].archivable_items().len(), 5, "5 ArchivableList items committed");
    for cid in &tx_cids {
        assert!(nodes[0].is_da_confirmed(cid).is_some(), "all 5 txs DA confirmed");
    }

    // -------------------------------------------------------------------------
    // 2A: Brand-new non-archive Node A joins from scratch (`h = 0`) via `--sync-mode=full`
    // -------------------------------------------------------------------------
    let lk_a = MemoryLookup::new();
    for n in &nodes {
        lk_a.add_endpoint_info(n.endpoint_addr());
    }
    let node_a = spawn_udp_node(
        &genesis,
        &goals,
        &params,
        make_node_secrets(8, salt, false),
        root_dir.join("new_node_a"),
        false,
        0,
        Duration::from_secs(30),
        lk_a,
        vec![nodes[0].endpoint_id()],
    )
    .await;
    for (i, n) in nodes.iter().enumerate() {
        lookups[i].add_endpoint_info(node_a.endpoint_addr());
        node_a.connect_peer(n.node_id(), n.endpoint_id()).await.unwrap();
    }
    let synced_a_h = node_a
        .sync_from_genesis_full(&[nodes[0].node_id(), nodes[1].node_id()])
        .await
        .expect("Node A full genesis sync");
    assert_eq!(synced_a_h, 10, "Node A must sync exact tip h=10");
    assert_eq!(node_a.state_roots(), nodes[0].state_roots(), "Node A 4 JMT roots match h=10");
    let snap_a = node_a.metrics_snapshot().await;
    assert!(
        snap_a.tx_record_pulls_0x70 >= 1,
        "Node A must have pulled missing TxExecutionRecords via 0x70/0x71!"
    );
    assert_eq!(node_a.archivable_items(), nodes[0].archivable_items());

    // -------------------------------------------------------------------------
    // 2B: Brand-new Archive Node B joins from scratch -> full sync to h=10 -> `0x72/0x73` backfill
    //     (pivoting past evicted Hot Witness #2!) -> bonds via `0x11 NODE_BOND(is_archive=true)`
    //     -> independently passes `0x76` at `h = 15` and is promoted into `active_archives`!
    // -------------------------------------------------------------------------
    let new_arch_sec = make_node_secrets(9, salt, true);
    let new_arch_id = new_arch_sec.node_id;
    let mut reg_spec = NodeRegisterSpec {
        auth_pubkey: new_arch_sec.auth.public_key(),
        seed_pubkey: new_arch_sec.bls.public_key(),
        seed_pop_sig: new_arch_sec.bls.sign_pop(&[0u8; 32]),
        reward_wallet: bonder.wallet_id,
        is_archive: true,
        kernel_stack: "lean-cpp-4.36.0".into(),
        supported_foundations_sorted: vec!["mathlib-v4.36.0".into()],
        supported_features_sorted: Vec::new(),
        node_sig: new_arch_sec.auth.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let reg_dig = sign_digest(
        DOMAIN_NODE_REG_V1,
        Network::Devnet,
        &gh,
        reg_spec.node_reg_unsigned_body(&bonder.wallet_id, &new_arch_id),
    );
    reg_spec.node_sig = new_arch_sec.auth.sign_deterministic(&reg_dig).unwrap();
    let pop_dig = sign_digest(
        DOMAIN_BLS_POP_V1,
        Network::Devnet,
        &gh,
        reg_spec.bls_pop_unsigned_body(&new_arch_id),
    );
    reg_spec.seed_pop_sig = new_arch_sec.bls.sign_pop(&pop_dig);
    let bond_tx = bonder.sign_tx(
        Network::Devnet,
        gh,
        10,
        None,
        None,
        TxPayloadHead::NodeBond {
            node_id: new_arch_id,
            amount_lemma: params.earned_bond_floor_lemma,
            max_fee_lemma: 50_000_000,
            register_opt: Some(reg_spec),
        },
    );

    let lk_b = MemoryLookup::new();
    for n in &nodes {
        lk_b.add_endpoint_info(n.endpoint_addr());
    }
    let node_b = spawn_udp_node(
        &genesis,
        &goals,
        &params,
        new_arch_sec,
        root_dir.join("new_archive_b"),
        true,
        15,
        Duration::from_millis(450),
        lk_b,
        vec![nodes[0].endpoint_id()],
    )
    .await;
    for (i, n) in nodes.iter().enumerate() {
        lookups[i].add_endpoint_info(node_b.endpoint_addr());
        node_b.connect_peer(n.node_id(), n.endpoint_id()).await.unwrap();
    }
    let synced_b_h = node_b
        .sync_from_genesis_full(&[nodes[0].node_id(), nodes[1].node_id()])
        .await
        .expect("Archive Node B full genesis sync");
    assert_eq!(synced_b_h, 10);
    assert_eq!(node_b.state_roots(), nodes[0].state_roots());

    // Put evicted Hot Witness #2 FIRST in peer list to prove `0x73(None)` pivots cleanly to Archive #0!
    let backfilled = node_b
        .backfill_archive_sources_from_peers(&[nodes[2].node_id(), nodes[0].node_id(), nodes[1].node_id()])
        .await
        .expect("Archive Node B backfill all 5 sources via 0x72/0x73");
    assert_eq!(backfilled, 5, "Node B must backfill all 5 historical blobs");
    assert_eq!(node_b.archived_blob_count(), 5);

    // Now submit `0x11 NODE_BOND(is_archive = true)` for Node B and advance the live 5-node cluster to `h = 15`!
    for n in &nodes {
        n.submit_ledger_tx(bond_tx.clone());
        n.set_max_auto_height(15);
    }
    node_b.submit_ledger_tx(bond_tx);

    // Wait for live 5-node cluster (4 original + Archive Node B) to pass audit block `h = 15`!
    wait_all_height(&nodes, 15, Duration::from_secs(35)).await;
    let _ = node_b
        .sync_from_genesis_full(&[nodes[0].node_id()])
        .await;
    let _ = node_a.sync_from_genesis_full(&[nodes[0].node_id()]).await;

    let blk15 = nodes[0].get_block(15).expect("block 15");
    assert!(
        blk15.body.passed_archive_nodes.contains(&new_arch_id),
        "New Archive Node B must independently pass 0x76 audit at h=15! passed={:?}",
        blk15.body.passed_archive_nodes
    );
    let active_15 = nodes[0].active_archives();
    assert!(
        active_15.contains(&new_arch_id) && active_15.len() == 3,
        "New Archive Node B must be promoted into active_archives (total 3): got {}",
        active_15.len()
    );
    let r15 = nodes[0].state_roots();
    assert_eq!(node_a.latest_height(), 15);
    assert_eq!(node_a.state_roots(), r15, "Node A full-sync 4 JMT roots must match h=15");
    assert_eq!(node_b.latest_height(), 15);
    assert_eq!(node_b.state_roots(), r15, "Node B archive 4 JMT roots must match h=15");

    node_a.shutdown().await;
    node_b.shutdown().await;
    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}

/// Test 3: Trusted Checkpoint Snapshot Export (`H_cp = 10`), 1-bit Tamper Rejection,
/// Fast Zero-Trust Import into New Node C, and Seamless Live Tail Catch-Up (`h = 11..=15`)!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_da_03_trusted_checkpoint_snapshot_sync_tamper_rejection_and_tail_catchup() {
    let salt = 0x63;
    let (genesis, goals, params, secrets) = make_da_genesis(salt, &[true, true, false, false]);
    let gh = genesis.genesis_hash();
    let root_dir = temp_test_dir("t3");

    let lookups: Vec<MemoryLookup> = (0..4).map(|_| MemoryLookup::new()).collect();
    let mut nodes: Vec<LiveP2pNode> = Vec::new();
    for (i, sec) in secrets.into_iter().enumerate() {
        let dir = root_dir.join(format!("node_{i}"));
        let bootstrap = if i == 0 {
            vec![]
        } else {
            lookups[i].add_endpoint_info(nodes[0].endpoint_addr());
            vec![nodes[0].endpoint_id()]
        };
        let n = spawn_udp_node(
            &genesis,
            &goals,
            &params,
            sec,
            dir,
            true,
            10,
            Duration::from_millis(450),
            lookups[i].clone(),
            bootstrap,
        )
        .await;
        nodes.push(n);
    }
    connect_full_mesh(&nodes, &lookups).await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 220);
    let mut prover = SimWallet::from_seed(SIG_ALG_ED25519, 221);
    for _ in 0..4 {
        let tx = faucet.sign_tx(
            Network::Devnet,
            gh,
            0,
            None,
            None,
            TxPayloadHead::DevnetAirdrop {
                recipient: prover.wallet_id,
            },
        );
        faucet.pubkey_cached = true;
        for n in &nodes {
            n.submit_ledger_tx(tx.clone());
        }
    }

    wait_all_height(&nodes, 1, Duration::from_secs(20)).await;
    let blk1 = nodes[0].get_block(1).expect("block 1");
    let roster_ref = genesis_roster_map(&genesis, &params);
    let auth_copies: Vec<AuthKeypair> = (0..4)
        .map(|i| clone_node_secrets(i as u8, salt, i < 2).auth)
        .collect();
    let key_map: BTreeMap<NodeId, &AuthKeypair> = auth_copies
        .iter()
        .map(|k| (k.public_key().derive_node_id(), k))
        .collect();

    // Commit 3 real compiled txs before `H_cp = 10` so `ArchivableList[10]` is non-empty!
    for k in 0..3usize {
        let src = make_lean_source(&format!("snap{k}"), 5_000 + k * 700);
        let (_, rec, push) = make_signed_compile_tx_and_record(
            &mut prover,
            &genesis,
            &params,
            1,
            blk1.header.next_block_seed,
            &roster_ref,
            &key_map,
            &format!("Lemmarium.Snap{k}"),
            &src,
        );
        nodes[0].submit_confirmed_tx_record(rec).await.unwrap();
        let _ = nodes[2].push_source_da_to_peer(nodes[0].node_id(), push.clone()).await;
        let _ = nodes[2].push_source_da_to_peer(nodes[1].node_id(), push).await;
    }

    wait_all_height(&nodes, 10, Duration::from_secs(30)).await;

    // Export trusted checkpoint snapshot at `H_cp = 10` using 4 KiB chunks (forces multi-chunk verification!)
    let (manifest, chunks) = nodes[0].export_snapshot(4096).expect("export snapshot at h=10");
    assert_eq!(manifest.height, 10);
    assert!(chunks.len() >= 2, "multi-chunk snapshot expected (got {})", chunks.len());
    let trusted_manifest_sha = manifest.manifest_sha256();

    // Spawn brand-new Node C at `h = 0`
    let lk_c = MemoryLookup::new();
    for n in &nodes {
        lk_c.add_endpoint_info(n.endpoint_addr());
    }
    let node_c = spawn_udp_node(
        &genesis,
        &goals,
        &params,
        make_node_secrets(12, salt, false),
        root_dir.join("new_node_c_snap"),
        false,
        0,
        Duration::from_secs(30),
        lk_c,
        vec![],
    )
    .await;

    // Negative test 1: 1-bit flip in chunk 0 -> MUST reject and leave Node C at h = 0!
    let mut bad_chunks = chunks.clone();
    bad_chunks[0][0] ^= 0x01;
    assert!(
        node_c
            .import_snapshot(&manifest, &trusted_manifest_sha, &bad_chunks)
            .is_err(),
        "1-bit corrupted snapshot chunk MUST be rejected"
    );
    assert_eq!(node_c.latest_height(), 0, "failed snapshot import must not mutate SQLite");

    // Negative test 2: 1-bit flip in trusted manifest anchor hash -> MUST reject!
    let mut bad_anchor = trusted_manifest_sha;
    bad_anchor[31] ^= 0x80;
    assert!(
        node_c
            .import_snapshot(&manifest, &bad_anchor, &chunks)
            .is_err(),
        "mismatched manifest_sha256 anchor MUST be rejected"
    );
    assert_eq!(node_c.latest_height(), 0);

    // Positive test: valid snapshot import -> instant jump to `H_cp = 10` with exact 4 JMT roots & ArchivableList!
    node_c
        .import_snapshot(&manifest, &trusted_manifest_sha, &chunks)
        .expect("valid snapshot import");
    assert_eq!(node_c.latest_height(), 10);
    assert_eq!(node_c.state_roots(), nodes[0].state_roots());
    assert_eq!(node_c.archivable_items(), nodes[0].archivable_items());
    assert_eq!(node_c.archivable_items().len(), 3);

    // Connect Node C to cluster and restart 4 nodes with `max_auto_height = 15` (crossing audit block `h = 15`!)
    // so Node C must catch up `11..=15` seamlessly from its snapshot state AND verify Block 15's audit!
    for n in nodes {
        n.shutdown().await;
    }
    let lookups2: Vec<MemoryLookup> = (0..4).map(|_| MemoryLookup::new()).collect();
    let mut restarted = Vec::new();
    for (i, lk) in lookups2.iter().enumerate() {
        let dir = root_dir.join(format!("node_{i}"));
        let n = spawn_udp_node(
            &genesis,
            &goals,
            &params,
            clone_node_secrets(i as u8, salt, i < 2),
            dir,
            true,
            15,
            Duration::from_millis(450),
            lk.clone(),
            vec![],
        )
        .await;
        restarted.push(n);
    }
    connect_full_mesh(&restarted, &lookups2).await;
    wait_all_height(&restarted, 15, Duration::from_secs(30)).await;

    // Now have snapshot-bootstrapped Node C catch up `11..=15` from restarted Archive #0!
    let lk_c2 = MemoryLookup::new();
    for n in &restarted {
        lk_c2.add_endpoint_info(n.endpoint_addr());
    }
    // Re-open Node C from disk (also proving snapshot persisted cleanly across restart!)
    node_c.shutdown().await;
    let node_c_reopened = spawn_udp_node(
        &genesis,
        &goals,
        &params,
        make_node_secrets(12, salt, false),
        root_dir.join("new_node_c_snap"),
        false,
        0,
        Duration::from_secs(30),
        lk_c2,
        vec![],
    )
    .await;
    assert_eq!(node_c_reopened.latest_height(), 10, "reopened Node C resumes at H_cp=10");
    for (i, n) in restarted.iter().enumerate() {
        lookups2[i].add_endpoint_info(node_c_reopened.endpoint_addr());
        node_c_reopened
            .connect_peer(n.node_id(), n.endpoint_id())
            .await
            .unwrap();
    }
    // Pull tail blocks `11..=15` via `0x74/0x75` (`want_genesis = false`, NOT re-fetching genesis!)
    let mut cur = node_c_reopened.latest_height();
    while cur < 15 {
        let resp = node_c_reopened
            .request_blocks_from_peer(
                restarted[0].node_id(),
                lemmarium_protocol::types::WantBlock {
                    from_block: cur + 1,
                    max_count: 16,
                    want_genesis: false,
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert!(!resp.blocks.is_empty());
        let _ = node_c_reopened
            .sync_blocks_tail(&[restarted[0].node_id()])
            .await
            .unwrap();
        cur = node_c_reopened.latest_height();
    }
    assert_eq!(node_c_reopened.latest_height(), 15);
    assert_eq!(
        node_c_reopened.state_roots(),
        restarted[0].state_roots(),
        "snapshot-bootstrapped Node C must match full-history nodes bit-for-bit after crossing audit block h=15!"
    );

    node_c_reopened.shutdown().await;
    for n in restarted {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}
