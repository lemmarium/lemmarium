//! M3 Archive DA (`0x70..0x78`), `rc17` Zero-ZK Per-Node Sector DRG + Sloth-256 PoRep,
//! Single-Copy `256 MiB` Pack (`pack_*.sealed` + `< 32 MiB` `tail.zst`), Dual-Mode `0x76` Audits,
//! and New-Node Full / Archive / Trusted Checkpoint Snapshot Sync over REAL `iroh 1.7.0` QUIC BBRv3 UDP!
//!
//! 1. `test_m3_da_01_sector_drg_sloth_seal_single_copy_0x72_decode_anti_theft_and_bitrot`
//! 2. `test_m3_da_02_new_archive_cold_sync_backfill_multi_sector_seal_and_fake_root_rejection`
//! 3. `test_m3_da_03_trusted_checkpoint_snapshot_with_0x07_seal_leaves_and_post_cp_sealed_audit`

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use iroh::SecretKey;
use iroh::address_lookup::memory::MemoryLookup;
use lemmarium_crypto::{AuthKeypair, BlsSecretKey, Hash32, NodeId, SIG_ALG_ED25519, sha256};
use lemmarium_node::archive::{decode_wire_zstd, encode_wire_zstd};
use lemmarium_simnet::committee::run_committee_verification;
use lemmarium_node::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::LipRegistry;
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::state_leaves::RosterNodeLeaf;
use lemmarium_protocol::types::{
    ArchiveSealCommitment, DOMAIN_BLS_POP_V1, DOMAIN_NODE_REG_V1, DaPushSource, Network,
    NodeRegisterSpec, SourceResponse, StreamStatus, TxHeader, TxPayloadHead, sign_digest,
};
use lemmarium_simnet::{SimWallet, build_challenge_tx, build_proof_submit_tx, temp_test_dir};
use lemmarium_verifier::MockVerifier;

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

fn make_da_genesis(
    salt: u8,
    archive_flags: &[bool],
) -> (
    GenesisConfig,
    Vec<GenesisGoalEntry>,
    ProtocolParams,
    Vec<NodeSecrets>,
) {
    let mut params = ProtocolParams::devnet_v1();
    params.steady_witness_count = archive_flags.len().min(5);
    params.archive_audit_interval_blocks = 5;
    params.da_required_copies = 2;
    params.tx_inclusion_window_blocks = 20;
    params.lease_expiry_blocks = 60;
    // Fast devnet/SimNet Sector geometry exercising 100% identical Mainnet DRG + Sloth + Pack + 0x07 + 0x76 code path!
    params.seal_sector_chunks = 4; // 4 × 4 KiB = 16 KiB (512 DRG nodes) per Sector
    params.seal_sloth_rounds = 4;
    params.seal_grace_blocks = 2;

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
        devnet_overrides: None,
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
            nodes
                .iter()
                .map(LiveP2pNode::latest_height)
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn make_lean_source(tag: &str, size_bytes: usize) -> String {
    let mut src = format!(
        "-- Lemmarium Archive DA rc17 module {tag}\ntheorem thm_{tag} : True := trivial\n"
    );
    let mut line = 0usize;
    while src.len() < size_bytes {
        src.push_str(&format!(
            "-- padding line {tag}_{line:04}: deterministic Lean source bytes\n"
        ));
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
) -> (
    TxHeader,
    lemmarium_protocol::types::TxExecutionRecord,
    DaPushSource,
) {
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

fn genesis_roster_map(
    genesis: &GenesisConfig,
    params: &ProtocolParams,
) -> BTreeMap<NodeId, RosterNodeLeaf> {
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

fn build_node_bond_tx(
    bonder: &mut SimWallet,
    gh: Hash32,
    block_ref: u64,
    params: &ProtocolParams,
    sec: &NodeSecrets,
) -> TxHeader {
    let nid = sec.node_id;
    let mut reg_spec = NodeRegisterSpec {
        auth_pubkey: sec.auth.public_key(),
        seed_pubkey: sec.bls.public_key(),
        seed_pop_sig: sec.bls.sign_pop(&[0u8; 32]),
        reward_wallet: bonder.wallet_id,
        is_archive: sec.is_archive,
        kernel_stack: "lean-cpp-4.36.0".into(),
        supported_foundations_sorted: vec!["mathlib-v4.36.0".into()],
        supported_features_sorted: Vec::new(),
        node_sig: sec.auth.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let reg_dig = sign_digest(
        DOMAIN_NODE_REG_V1,
        Network::Devnet,
        &gh,
        reg_spec.node_reg_unsigned_body(&bonder.wallet_id, &nid),
    );
    reg_spec.node_sig = sec.auth.sign_deterministic(&reg_dig).unwrap();
    let pop_dig = sign_digest(
        DOMAIN_BLS_POP_V1,
        Network::Devnet,
        &gh,
        reg_spec.bls_pop_unsigned_body(&nid),
    );
    reg_spec.seed_pop_sig = sec.bls.sign_pop(&pop_dig);
    bonder.sign_tx(
        Network::Devnet,
        gh,
        block_ref,
        None,
        None,
        TxPayloadHead::NodeBond {
            node_id: nid,
            amount_lemma: params.earned_bond_floor_lemma,
            max_fee_lemma: 50_000_000,
            register_opt: Some(reg_spec),
        },
    )
}

/// Test 1 (`rc17`): Full Zero-ZK Sector DRG + Sloth-256 PoRep lifecycle over REAL 4-node UDP QUIC:
/// - Out-of-order `0x77` BEFORE `0x80` (`< 2s` live wakeup AND `> 2s` timeout + late Gossip promotion)
/// - Automatic replica convergence (`Archive #1` pulls via `0x72` & emits `0x78`) -> `0x14 DA_CONFIRMED`
/// - Exact 2 Sectors (`8` chunks) auto-sealed into single-copy `archive/pack_000000.sealed` with
///   `tail.zst == 0 B` (ZERO duplicate raw or cold Zstd copies!) & distinct per-node `0x07` super-roots
/// - On-the-fly Sloth-256 decode serving `0x72 WANT_SOURCE` directly out of `pack_000000.sealed`
/// - Mode 1 Mandatory Sealed `0x76` PoRep audit PASSES on hot witnesses (0 raw/sealed files!) at `h = 5`
/// - `0x02 role = 5` Archive vs Non-Archive `0x77` contract + hot node `0x73` two-level miss (`Evicted(None)` vs `0x01`)
/// - Red-team Attack A (stolen proof re-signed by Archive #1) -> `StreamStatus::InvalidMsg`
/// - Red-team Attack B (Mode 0 plaintext downgrade while `S_required >= 1`) -> `StreamStatus::InvalidMsg`
/// - Red-team Attack C (1-bit disk bit-rot inside `node_1/archive/pack_000000.sealed`) -> Archive #1 FAILS
///   `h = 10` Sealed PoRep audit and is evicted from `active_archives` on all 4 nodes!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_da_01_sector_drg_sloth_seal_single_copy_0x72_decode_anti_theft_and_bitrot() {
    let salt = 0x41;
    let (genesis, goals, params, secrets) = make_da_genesis(salt, &[true, true, false, false]);
    let gh = genesis.genesis_hash();
    let root_dir = temp_test_dir("m3_da_rc17_t1");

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
            0, // Pause at h = 0 until Block 1 funding txs are queued!
            Duration::from_millis(500),
            lookups[i].clone(),
            bootstrap,
        )
        .await;
        nodes.push(n);
    }
    connect_full_mesh(&nodes, &lookups).await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Limit Hot Witness #2's hot cache to 2048 B so a 9.5 KiB blob is immediately evicted!
    nodes[2].set_hot_cache_max_bytes(2048);

    // Fund prover wallet with ~12 QED across Blocks 1..2 (SPEC-01 §1.9: max 1 airdrop per recipient/block!)
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 200);
    let mut prover = SimWallet::from_seed(SIG_ALG_ED25519, 201);
    let mut tmp_funders = Vec::new();
    let direct_tx = faucet.sign_tx(
        Network::Devnet,
        gh,
        0,
        None,
        Some(true),
        TxPayloadHead::DevnetAirdrop {
            recipient: prover.wallet_id,
        },
    );
    for n in &nodes {
        n.submit_ledger_tx(direct_tx.clone());
    }
    for k in 0u64..12 {
        let tmp = SimWallet::from_seed32(SIG_ALG_ED25519, sha256(&[b"da1-tmp-".as_slice(), &k.to_be_bytes()].concat()));
        let drop_tx = faucet.sign_tx(
            Network::Devnet,
            gh,
            0,
            None,
            Some(true),
            TxPayloadHead::DevnetAirdrop {
                recipient: tmp.wallet_id,
            },
        );
        for n in &nodes {
            n.submit_ledger_tx(drop_tx.clone());
        }
        tmp_funders.push(tmp);
    }
    for n in &nodes {
        n.set_max_auto_height(1);
    }
    wait_all_height(&nodes, 1, Duration::from_secs(20)).await;
    for mut tmp in tmp_funders {
        let xfer = tmp.sign_tx(
            Network::Devnet,
            gh,
            1,
            None,
            Some(true),
            TxPayloadHead::QedTransfer {
                to_wallet: prover.wallet_id,
                amount_lemma: 990_000_000,
                max_fee_lemma: 10_000_000,
                memo_opt: None,
            },
        );
        for n in &nodes {
            n.submit_ledger_tx(xfer.clone());
        }
    }
    for n in &nodes {
        n.set_max_auto_height(2);
    }
    wait_all_height(&nodes, 2, Duration::from_secs(20)).await;
    let blk2 = nodes[0].get_block(2).expect("block 2");
    let ref_seed = blk2.header.next_block_seed;
    let roster_ref = genesis_roster_map(&genesis, &params);
    let auth_copies: Vec<AuthKeypair> = (0..4)
        .map(|i| make_node_secrets(i as u8, salt, i < 2).auth)
        .collect();
    let key_map: BTreeMap<NodeId, &AuthKeypair> = auth_copies
        .iter()
        .map(|k| (k.public_key().derive_node_id(), k))
        .collect();

    // -------------------------------------------------------------------------
    // 1A: Out-of-order `0x77` BEFORE `0x80` (`< 2s` live wakeup): 9,500 B = 3 chunks
    // -------------------------------------------------------------------------
    let src_a = make_lean_source("alpha", 9_500);
    assert_eq!(src_a.len().div_ceil(4096), 3);
    let (tx_a, rec_a, push_a) = make_signed_compile_tx_and_record(
        &mut prover,
        &genesis,
        &params,
        2,
        ref_seed,
        &roster_ref,
        &key_map,
        "SimArchive.DaAlpha",
        &src_a,
    );
    let cid_a = tx_a.tx_cid();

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
    assert!(nodes[0].has_archived_blob(&cid_a, 0));

    // -------------------------------------------------------------------------
    // 1B: Out-of-order `0x77` BEFORE `0x80` (`> 2s` timeout -> 0x01, then late `0x80` promotes!):
    //     18,000 B = 5 chunks -> total 3 + 5 = 8 chunks = EXACTLY 2 Sectors (crosses Sector 0 -> 1!)
    // -------------------------------------------------------------------------
    let src_b = make_lean_source("beta", 18_000);
    assert_eq!(src_b.len().div_ceil(4096), 5);
    let (tx_b, rec_b, push_b) = make_signed_compile_tx_and_record(
        &mut prover,
        &genesis,
        &params,
        2,
        ref_seed,
        &roster_ref,
        &key_map,
        "SimArchive.DaBeta",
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
        "0x77 with no 0x80 after 2s must return 0x01 NOT_FOUND and stay staged"
    );
    assert_eq!(nodes[0].staging_count(), 1);

    nodes[3].submit_confirmed_tx_record(rec_b.clone()).await.unwrap();

    // Give TopicId_tx Gossip + Archive #1 automatic 0x72 pull a moment before producing Blocks 2..=5
    let converge_deadline = Instant::now() + Duration::from_secs(10);
    while !(nodes[1].has_archived_blob(&cid_a, 0) && nodes[1].has_archived_blob(&cid_b, 0)) {
        assert!(Instant::now() < converge_deadline, "Archive #1 failed to converge blobs via 0x72");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Advance cluster through Block 2 (commits 8 chunks = 2 Sectors!), Block 3-4 (`0x32` commits `0x07`),
    // and Audit Block 5 (`S_required(5) = 2` -> Mode 1 Mandatory DRG + Sloth-256 Sealed PoRep!)
    for n in &nodes {
        n.set_max_auto_height(5);
    }
    wait_all_height(&nodes, 5, Duration::from_secs(30)).await;

    // -------------------------------------------------------------------------
    // 1C: Verify Single-Copy `1x` Disk Storage, Zero Inode Explosion, Per-Node `0x07`, & Mode 1 `0x76`!
    // -------------------------------------------------------------------------
    let r5 = nodes[0].state_roots();
    for (idx, n) in nodes.iter().enumerate() {
        assert_eq!(n.state_roots(), r5, "node {idx} state roots diverged at h=5");
        assert!(n.has_stub_leaf(&cid_a), "node {idx} missing 0x11 for tx_a");
        assert!(n.has_stub_leaf(&cid_b), "node {idx} missing 0x11 for tx_b");
        assert!(n.is_da_confirmed(&cid_a).is_some(), "node {idx} missing 0x14 for tx_a");
        assert!(n.is_da_confirmed(&cid_b).is_some(), "node {idx} missing 0x14 for tx_b");
    }

    // Both Archive #0 and Archive #1 sealed both Sectors into a single `pack_000000.sealed`,
    // compacted `tail.zst` to LITERALLY `0 bytes`, and hold distinct per-node `0x07` super-roots!
    for arch_idx in [0usize, 1usize] {
        assert_eq!(
            nodes[arch_idx].sealed_sector_count(),
            2,
            "Archive #{arch_idx} must have sealed 2 Sectors"
        );
        assert_eq!(
            nodes[arch_idx].tail_zst_bytes(),
            0,
            "Archive #{arch_idx} 1x single-copy invariant violated: tail.zst MUST be 0 B!"
        );
        assert_eq!(
            nodes[arch_idx].pack_file_count(),
            1,
            "Archive #{arch_idx} must pack both sectors into 1 pack_000000.sealed file"
        );
        assert!(root_dir
            .join(format!("node_{arch_idx}/archive/pack_000000.sealed"))
            .exists());
    }
    let seal_0 = nodes[2]
        .on_chain_seal_commitment(&nodes[0].node_id())
        .expect("Hot Witness #2 must see Archive #0 0x07 ArchiveSealLeaf");
    let seal_1 = nodes[2]
        .on_chain_seal_commitment(&nodes[1].node_id())
        .expect("Hot Witness #2 must see Archive #1 0x07 ArchiveSealLeaf");
    assert_eq!(seal_0.sealed_sectors, 2);
    assert_eq!(seal_1.sealed_sectors, 2);
    assert_ne!(
        seal_0.replica_super_root, seal_1.replica_super_root,
        "Per-node DRG + Sloth sealing MUST produce distinct replica_super_roots!"
    );

    let blk5 = nodes[0].get_block(5).expect("block 5");
    let mut expected_both_archives = vec![nodes[0].node_id(), nodes[1].node_id()];
    expected_both_archives.sort();
    assert_eq!(
        blk5.body.passed_archive_nodes, expected_both_archives,
        "both archives must pass Mode 1 Sealed DRG + Sloth-256 0x76 PoRep at h=5!"
    );
    assert_eq!(nodes[0].active_archives(), expected_both_archives);

    // -------------------------------------------------------------------------
    // 1D: On-the-fly Sloth-256 Decode via `0x72 WANT_SOURCE` AFTER `tail.zst == 0 B`!
    // -------------------------------------------------------------------------
    for (cid, orig) in [(cid_a, src_a.as_bytes()), (cid_b, src_b.as_bytes())] {
        let hit = nodes[3]
            .request_source_from_peer(nodes[0].node_id(), cid, 0)
            .await
            .expect("0x72 IO ok")
            .expect("Archive #0 hit from pack_000000.sealed");
        let raw_got = decode_wire_zstd(hit.blob_zstd.as_deref().expect("Some(zstd)"), orig.len())
            .expect("wire level-3 decode ok");
        assert_eq!(
            raw_got, orig,
            "on-the-fly Sloth-256 decode from pack_000000.sealed must match original Lean source byte-for-byte"
        );
    }

    // -------------------------------------------------------------------------
    // 1E: `0x02 PROOF_CHALLENGE` (`role = 5`) Archive vs Non-Archive split + Hot LRU two-level `0x73` miss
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
        10 * LEMMA_PER_QED,
        50_000_000,
        evidence_raw,
    );
    let chal_push = DaPushSource {
        tx_header: chal_tx,
        blobs: vec![(0, encode_wire_zstd(evidence_raw).unwrap())],
    };
    let arch_chal_res = nodes[3]
        .push_source_da_to_peer(nodes[0].node_id(), chal_push.clone())
        .await
        .expect("0x77 IO ok")
        .expect("archive challenge ok");
    assert!(arch_chal_res.is_some(), "Archive must return 0x00 || 0x78 for 0x02 role=5");
    let hot_chal_res = nodes[3]
        .push_source_da_to_peer(nodes[2].node_id(), chal_push)
        .await
        .expect("0x77 IO ok")
        .expect("non-archive challenge ok");
    assert!(hot_chal_res.is_none(), "Non-archive MUST reply single byte 0x00 only");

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
        }
    );
    let unknown_resp = nodes[3]
        .request_source_from_peer(nodes[2].node_id(), [0xEE; 32], 0)
        .await
        .expect("0x72 IO ok");
    assert_eq!(unknown_resp, Err(StreamStatus::NotFound));

    // -------------------------------------------------------------------------
    // 1F: Pause at `h = 8` -> Inject Real 1-Bit Disk Bit-Rot on `node_1/archive/pack_000000.sealed`
    //     BEFORE Block 9 triggers `h = 10` audit proof generation!
    //     Then pause at `h = 9` -> Live-QUIC Red-Team Attacks A (Stolen Proof), B (Plaintext Downgrade),
    //     and C (1-Bit Sealed-Node Tamper) -> Unpause `h = 10` -> Bit-Rotted Archive #1 Evicted!
    // -------------------------------------------------------------------------
    for n in &nodes {
        n.set_max_auto_height(8);
    }
    wait_all_height(&nodes, 8, Duration::from_secs(25)).await;

    // Flip 1 real byte inside Archive #1's `pack_000000.sealed` on disk BEFORE Block 9 commits!
    let rotted = nodes[1]
        .corrupt_all_sealed_sectors_for_test()
        .expect("inject 1-bit disk rot on Archive #1");
    assert_eq!(rotted, 2);

    // Advance to `h = 9`: Block 9 triggers `h = 10` audit emission; Archive #1 fails local disk
    // authenticity check while healthy Archive #0 succeeds!
    for n in &nodes {
        n.set_max_auto_height(9);
    }
    wait_all_height(&nodes, 9, Duration::from_secs(20)).await;

    // Build Archive #0's genuine Mode 1 Sealed PoRep for `h = 10`
    let valid_p10 = nodes[0]
        .build_audit_proof_for_test(10)
        .expect("build h=10 proof ok")
        .expect("Mode 1 proof present");
    assert!(
        valid_p10.seal_proof_opt.is_some(),
        "h=10 proof MUST carry Mode 1 SealAuditProof"
    );

    // Red-Team Attack A: Archive #1 steals Archive #0's SealAuditProof, swaps archive_node_id to #1,
    // re-signs with Archive #1's own valid AuthKeypair, and submits over real QUIC to Hot Witness #2!
    let mut stolen_p10 = valid_p10.clone();
    stolen_p10.archive_node_id = nodes[1].node_id();
    let stolen_dig = stolen_p10.sign_digest(Network::Devnet, &gh);
    stolen_p10.sig = auth_copies[1].sign_deterministic(&stolen_dig).unwrap();
    let stolen_status = nodes[1]
        .send_archive_audit_proof_to_peer(nodes[2].node_id(), stolen_p10)
        .await
        .expect("QUIC send stolen 0x76");
    assert_eq!(
        stolen_status,
        StreamStatus::InvalidMsg,
        "Attack A (stolen replica proof under different node_id) MUST be rejected with InvalidMsg!"
    );

    // Red-Team Attack B: Plaintext downgrade (`seal_proof_opt = None`) while `S_required(10) == 2 >= 1`!
    let mut downgraded_p10 = valid_p10.clone();
    downgraded_p10.seal_proof_opt = None;
    let down_dig = downgraded_p10.sign_digest(Network::Devnet, &gh);
    downgraded_p10.sig = auth_copies[0].sign_deterministic(&down_dig).unwrap();
    let down_status = nodes[0]
        .send_archive_audit_proof_to_peer(nodes[2].node_id(), downgraded_p10)
        .await
        .expect("QUIC send downgraded 0x76");
    assert_eq!(
        down_status,
        StreamStatus::InvalidMsg,
        "Attack B (Mode 0 plaintext downgrade when S_required >= 1) MUST be rejected with InvalidMsg!"
    );

    // Red-Team Attack C: 1-bit flip inside `seal_proof_opt.sealed_node` re-signed by Archive #0 ->
    // Hot Witness #2 (with 0 raw & 0 sealed files!) MUST catch it cryptographically!
    let mut tampered_seal_p10 = valid_p10.clone();
    tampered_seal_p10
        .seal_proof_opt
        .as_mut()
        .unwrap()
        .sealed_node[0] ^= 0x01;
    let tamp_dig = tampered_seal_p10.sign_digest(Network::Devnet, &gh);
    tampered_seal_p10.sig = auth_copies[0].sign_deterministic(&tamp_dig).unwrap();
    let tamp_status = nodes[0]
        .send_archive_audit_proof_to_peer(nodes[2].node_id(), tampered_seal_p10)
        .await
        .expect("QUIC send tampered sealed_node 0x76");
    assert_eq!(
        tamp_status,
        StreamStatus::InvalidMsg,
        "Attack C (1-bit tampered sealed_node) MUST be rejected by hot witness with InvalidMsg!"
    );

    // Confirm bit-rotted Archive #1 cannot even build a valid h=10 proof locally
    assert!(
        nodes[1].build_audit_proof_for_test(10).is_err(),
        "Bit-rotted Archive #1 must fail disk pack integrity check on h=10"
    );

    // Unpause to `h = 10` -> healthy Archive #0 passes Mode 1 Sealed PoRep, bit-rotted Archive #1 is evicted!
    for n in &nodes {
        n.set_max_auto_height(10);
    }
    wait_all_height(&nodes, 10, Duration::from_secs(25)).await;

    let blk10 = nodes[0].get_block(10).expect("block 10");
    assert_eq!(
        blk10.body.passed_archive_nodes,
        vec![nodes[0].node_id()],
        "ONLY healthy Archive #0 may pass h=10 Mode 1 Sealed PoRep; bit-rotted Archive #1 MUST fail!"
    );
    let r10 = nodes[0].state_roots();
    for (idx, n) in nodes.iter().enumerate() {
        assert_eq!(n.state_roots(), r10, "node {idx} state roots diverged at h=10");
        assert_eq!(
            n.active_archives(),
            vec![nodes[0].node_id()],
            "node {idx} must drop bit-rotted Archive #1 from active_archives"
        );
    }

    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}

/// Test 2 (`rc17`): Multi-Sector cold sync (`--sync-mode=full`), Late-Joining Honest Archive Backfill
/// (decoded live from `.sealed` Pack!) + Independent Per-Node Sealing + Promotion, AND Dishonest
/// Empty-Disk Fake-Seal-Root Rejection!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_da_02_new_archive_cold_sync_backfill_multi_sector_seal_and_fake_root_rejection() {
    let salt = 0x52;
    let (genesis, goals, params, secrets) = make_da_genesis(salt, &[true, true, false, false]);
    let gh = genesis.genesis_hash();
    let root_dir = temp_test_dir("m3_da_rc17_t2");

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
            0, // Pause at h = 0 until Block 1 funding airdrops are queued!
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
    // Fund prover (`>= 1 QED`) and bonder (`>= 55 QED` for 2 × 25 QED Archive bonds) cleanly across
    // Blocks 1..2 respecting SPEC-01 §1.9 (<= 1 `0xF0` airdrop per recipient per block)!
    for recip in [prover.wallet_id, bonder.wallet_id] {
        let tx = faucet.sign_tx(
            Network::Devnet,
            gh,
            0,
            None,
            Some(true),
            TxPayloadHead::DevnetAirdrop { recipient: recip },
        );
        for n in &nodes {
            n.submit_ledger_tx(tx.clone());
        }
    }
    let mut tmp_bonders = Vec::new();
    for k in 0u64..56 {
        let tmp = SimWallet::from_seed32(SIG_ALG_ED25519, sha256(&[b"da2-tmp-".as_slice(), &k.to_be_bytes()].concat()));
        let tx = faucet.sign_tx(
            Network::Devnet,
            gh,
            0,
            None,
            Some(true),
            TxPayloadHead::DevnetAirdrop {
                recipient: tmp.wallet_id,
            },
        );
        for n in &nodes {
            n.submit_ledger_tx(tx.clone());
        }
        tmp_bonders.push(tmp);
    }
    for n in &nodes {
        n.set_max_auto_height(1);
    }
    wait_all_height(&nodes, 1, Duration::from_secs(20)).await;
    for mut tmp in tmp_bonders {
        let xfer = tmp.sign_tx(
            Network::Devnet,
            gh,
            1,
            None,
            Some(true),
            TxPayloadHead::QedTransfer {
                to_wallet: bonder.wallet_id,
                amount_lemma: 990_000_000,
                max_fee_lemma: 10_000_000,
                memo_opt: None,
            },
        );
        for n in &nodes {
            n.submit_ledger_tx(xfer.clone());
        }
    }
    for n in &nodes {
        n.set_max_auto_height(2);
    }
    wait_all_height(&nodes, 2, Duration::from_secs(20)).await;
    let blk2 = nodes[0].get_block(2).expect("block 2");
    let ref_seed = blk2.header.next_block_seed;
    let roster_ref = genesis_roster_map(&genesis, &params);
    let auth_copies: Vec<AuthKeypair> = (0..4)
        .map(|i| make_node_secrets(i as u8, salt, i < 2).auth)
        .collect();
    let key_map: BTreeMap<NodeId, &AuthKeypair> = auth_copies
        .iter()
        .map(|k| (k.public_key().derive_node_id(), k))
        .collect();

    // Submit 5 real compiled `0x01` txs: sizes 6500, 7400, 8300, 9200, 10100 B ->
    // chunks: 2 + 2 + 3 + 3 + 3 = 13 chunks = 3 complete Sectors (12 chunks) + 1 tail chunk in `tail.zst`!
    let mut tx_cids = Vec::new();
    for k in 0..5usize {
        let src = make_lean_source(&format!("hist{k}"), 6_500 + k * 900);
        let (tx_h, rec, push) = make_signed_compile_tx_and_record(
            &mut prover,
            &genesis,
            &params,
            2,
            ref_seed,
            &roster_ref,
            &key_map,
            &format!("SimArchive.Hist{k}"),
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

    for n in &nodes {
        n.set_max_auto_height(10);
    }
    wait_all_height(&nodes, 10, Duration::from_secs(35)).await;
    assert_eq!(nodes[0].archivable_items().len(), 5);
    for cid in &tx_cids {
        assert!(nodes[0].is_da_confirmed(cid).is_some());
    }
    assert_eq!(nodes[0].sealed_sector_count(), 3, "13 chunks -> 3 sealed sectors");
    assert!(
        nodes[0].tail_zst_bytes() > 0,
        "13th chunk (from the 5th blob spanning chunks 10..13) stays in active unsealed tail.zst!"
    );

    // -------------------------------------------------------------------------
    // 2A: Brand-new Non-Archive Node A syncs from scratch (`--sync-mode=full`) to h = 10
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
    assert_eq!(synced_a_h, 10);
    assert_eq!(node_a.state_roots(), nodes[0].state_roots());
    let snap_a = node_a.metrics_snapshot().await;
    assert!(snap_a.tx_record_pulls_0x70 >= 1);
    assert_eq!(node_a.archivable_items(), nodes[0].archivable_items());

    // -------------------------------------------------------------------------
    // 2B: Brand-new HONEST Archive Node B syncs to h = 10 -> backfills all 5 blobs via `0x72`
    //     (pivoting past evicted Hot Witness #2 and pulling live Sloth-decoded blobs from Archive #0's
    //     `pack_000000.sealed`!) -> independently seals 3 Sectors with its OWN unique super-root!
    // -------------------------------------------------------------------------
    let sec_b = make_node_secrets(9, salt, true);
    let node_b_id = sec_b.node_id;
    let bond_tx_b = build_node_bond_tx(&mut bonder, gh, 10, &params, &sec_b);

    let lk_b = MemoryLookup::new();
    for n in &nodes {
        lk_b.add_endpoint_info(n.endpoint_addr());
    }
    let node_b = spawn_udp_node(
        &genesis,
        &goals,
        &params,
        sec_b,
        root_dir.join("new_archive_b"),
        true,
        12, // Pause at 12 so Dishonest Archive D can inject its fake 0x32 before audit h = 15!
        Duration::from_millis(450),
        lk_b.clone(),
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

    let backfilled = node_b
        .backfill_archive_sources_from_peers(&[
            nodes[2].node_id(),
            nodes[0].node_id(),
            nodes[1].node_id(),
        ])
        .await
        .expect("Archive Node B backfill all 5 blobs via 0x72/0x73");
    assert_eq!(backfilled, 5);
    assert_eq!(node_b.sealed_sector_count(), 3, "Node B must independently seal all 3 historical Sectors!");
    let comm_0 = nodes[0].local_seal_commitment().unwrap();
    let comm_b = node_b.local_seal_commitment().unwrap();
    assert_eq!(comm_b.sealed_sectors, 3);
    assert_ne!(
        comm_b.replica_super_root, comm_0.replica_super_root,
        "Backfilled Archive B MUST have a distinct per-node replica_super_root from Archive #0!"
    );

    // -------------------------------------------------------------------------
    // 2C: Brand-new DISHONEST Empty-Disk Archive Node D joins with `is_archive = true`,
    //     holds 0 blobs & 0 sealed sectors, and submits a FAKE `0x32` `replica_super_root`!
    // -------------------------------------------------------------------------
    let sec_d = make_node_secrets(10, salt, true);
    let node_d_id = sec_d.node_id;
    let bond_tx_d = build_node_bond_tx(&mut bonder, gh, 10, &params, &sec_d);

    let lk_d = MemoryLookup::new();
    for n in &nodes {
        lk_d.add_endpoint_info(n.endpoint_addr());
    }
    lk_d.add_endpoint_info(node_b.endpoint_addr());
    let node_d = spawn_udp_node(
        &genesis,
        &goals,
        &params,
        sec_d,
        root_dir.join("fake_archive_d"),
        true,
        12,
        Duration::from_millis(450),
        lk_d,
        vec![nodes[0].endpoint_id()],
    )
    .await;
    lk_b.add_endpoint_info(node_d.endpoint_addr());
    for (i, n) in nodes.iter().enumerate() {
        lookups[i].add_endpoint_info(node_d.endpoint_addr());
        node_d.connect_peer(n.node_id(), n.endpoint_id()).await.unwrap();
    }
    node_d
        .connect_peer(node_b.node_id(), node_b.endpoint_id())
        .await
        .unwrap();
    let synced_d_h = node_d
        .sync_from_genesis_full(&[nodes[0].node_id(), nodes[1].node_id()])
        .await
        .expect("Fake Archive D full genesis sync");
    assert_eq!(synced_d_h, 10);
    assert_eq!(node_d.archived_blob_count(), 0, "Fake Archive D holds 0 blobs on disk");
    assert_eq!(node_d.sealed_sector_count(), 0, "Fake Archive D holds 0 sealed sectors");

    // Submit BOTH `0x11 NODE_BOND` txs and advance to `h = 12` so both B & D enter Roster[11]
    for n in &nodes {
        n.submit_ledger_tx(bond_tx_b.clone());
        n.submit_ledger_tx(bond_tx_d.clone());
        n.set_max_auto_height(12);
    }
    node_b.submit_ledger_tx(bond_tx_b);
    node_b.submit_ledger_tx(bond_tx_d);

    wait_all_height(&nodes, 12, Duration::from_secs(25)).await;
    let _ = node_b.sync_blocks_tail(&[nodes[0].node_id()]).await;
    let _ = node_d.sync_blocks_tail(&[nodes[0].node_id()]).await;

    // Honest Archive B submits real `0x32` (auto or explicit), while Fake Archive D submits a BOGUS `0x32` root!
    let _ = node_b.submit_node_heartbeat_now().await;
    let fake_root = [0xDEu8; 32];
    node_d
        .submit_custom_seal_heartbeat_for_test(Some(ArchiveSealCommitment {
            sealed_sectors: 3,
            replica_super_root: fake_root,
        }))
        .await
        .expect("Fake Archive D submits bogus 0x32 seal root");

    // Advance cluster to Audit Block `h = 15`!
    for n in &nodes {
        n.set_max_auto_height(15);
    }
    node_b.set_max_auto_height(15);
    node_d.set_max_auto_height(15);
    wait_all_height(&nodes, 15, Duration::from_secs(35)).await;
    let _ = node_a.sync_blocks_tail(&[nodes[0].node_id()]).await;
    let _ = node_b.sync_blocks_tail(&[nodes[0].node_id()]).await;
    let _ = node_d.sync_blocks_tail(&[nodes[0].node_id()]).await;

    // Verify Dishonest Archive D's bogus `0x07` leaf DID land on-chain (zero censorship!),
    // YET Honest Archive B PASSED Mode 1 Sealed `0x76` & was promoted, while Fake Archive D FAILED & stayed out!
    let onchain_d = nodes[0]
        .on_chain_seal_commitment(&node_d_id)
        .expect("Dishonest Archive D's bogus 0x07 commitment recorded on-chain");
    assert_eq!(onchain_d.replica_super_root, fake_root);

    let blk15 = nodes[0].get_block(15).expect("block 15");
    assert!(
        blk15.body.passed_archive_nodes.contains(&node_b_id),
        "Honest Archive B must PASS Mode 1 Sealed 0x76 at h=15! passed={:?}",
        blk15.body.passed_archive_nodes
    );
    assert!(
        !blk15.body.passed_archive_nodes.contains(&node_d_id),
        "Dishonest Fake-Root Archive D MUST NOT pass Mode 1 Sealed 0x76 at h=15!"
    );
    let active_15 = nodes[0].active_archives();
    assert!(
        active_15.contains(&node_b_id) && !active_15.contains(&node_d_id) && active_15.len() == 3,
        "ONLY Honest Archive B (+ original #0, #1) may be in active_archives (total 3, no Fake D!): got {:?}",
        active_15.len()
    );

    let r15 = nodes[0].state_roots();
    assert_eq!(node_a.latest_height(), 15);
    assert_eq!(node_a.state_roots(), r15);
    assert_eq!(node_b.latest_height(), 15);
    assert_eq!(node_b.state_roots(), r15);
    assert_eq!(node_d.latest_height(), 15);
    assert_eq!(node_d.state_roots(), r15);

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_d.shutdown().await;
    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}

/// Test 3 (`rc17`): Trusted Checkpoint Snapshot Export (`H_cp = 10`) WITH `0x07` `ArchiveSealLeaf`s
/// & cumulative `ArchivableList` chunk spans, 1-bit Tamper Rejection, Fast Zero-Trust Import into
/// Fresh Hot Witness Node C, and Seamless Live Tail Catch-Up Across Mode 1 Sealed Audit Block `h = 15`!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_da_03_trusted_checkpoint_snapshot_with_0x07_seal_leaves_and_post_cp_sealed_audit() {
    let salt = 0x63;
    let (genesis, goals, params, secrets) = make_da_genesis(salt, &[true, true, false, false]);
    let gh = genesis.genesis_hash();
    let root_dir = temp_test_dir("m3_da_rc17_t3");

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
            1,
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
        .map(|i| make_node_secrets(i as u8, salt, i < 2).auth)
        .collect();
    let key_map: BTreeMap<NodeId, &AuthKeypair> = auth_copies
        .iter()
        .map(|k| (k.public_key().derive_node_id(), k))
        .collect();

    // Commit 3 real compiled txs at `h = 2` totaling 3 + 3 + 3 = 9 chunks -> 2 complete Sectors sealed
    // well BEFORE `H_cp = 10` (`h = 2 <= H_cp - seal_grace_blocks = 8`).
    for k in 0..3usize {
        let src = make_lean_source(&format!("snap{k}"), 9_500 + k * 500);
        let (_, rec, push) = make_signed_compile_tx_and_record(
            &mut prover,
            &genesis,
            &params,
            1,
            blk1.header.next_block_seed,
            &roster_ref,
            &key_map,
            &format!("SimArchive.Snap{k}"),
            &src,
        );
        nodes[0].submit_confirmed_tx_record(rec).await.unwrap();
        let _ = nodes[2]
            .push_source_da_to_peer(nodes[0].node_id(), push.clone())
            .await;
        let _ = nodes[2]
            .push_source_da_to_peer(nodes[1].node_id(), push)
            .await;
    }

    // Pause at `h = 8` and commit a 4th tx (`13,000 B` = 4 chunks -> total 13 chunks -> Sector #2 completes!)
    // at `h = 9` (`= H_cp - 1`, strictly INSIDE `seal_grace_blocks = 2` right before `H_cp = 10`!)
    // This explicitly guards the `rc17` snapshot `included_height` grace-boundary invariant:
    //   - `S_required(11)` MUST be `2` (excluding `h = 9` because `11 - 1 - 2 = 8 < 9`)
    //   - `S_required(12)` MUST be `3` (including `h = 9` because `12 - 1 - 2 = 9 >= 9`)!
    for n in &nodes {
        n.set_max_auto_height(8);
    }
    wait_all_height(&nodes, 8, Duration::from_secs(30)).await;
    let blk8 = nodes[0].get_block(8).expect("block 8");
    let src_grace = make_lean_source("snap_grace_h9", 13_000);
    assert_eq!(src_grace.len().div_ceil(4096), 4);
    let (_, rec_g, push_g) = make_signed_compile_tx_and_record(
        &mut prover,
        &genesis,
        &params,
        8,
        blk8.header.next_block_seed,
        &roster_ref,
        &key_map,
        "SimArchive.SnapGraceH9",
        &src_grace,
    );
    nodes[0].submit_confirmed_tx_record(rec_g).await.unwrap();
    let _ = nodes[2]
        .push_source_da_to_peer(nodes[0].node_id(), push_g.clone())
        .await;
    let _ = nodes[2]
        .push_source_da_to_peer(nodes[1].node_id(), push_g)
        .await;

    for n in &nodes {
        n.set_max_auto_height(10);
    }
    wait_all_height(&nodes, 10, Duration::from_secs(20)).await;

    let arch0_seal = nodes[0]
        .on_chain_seal_commitment(&nodes[0].node_id())
        .expect("Archive #0 0x07 leaf present before snapshot H_cp = 10");
    assert!(arch0_seal.sealed_sectors >= 2);
    assert_eq!(
        nodes[0].required_sealed_sectors_at(11),
        2,
        "Full-history node MUST exclude h=9 in-grace Sector #2 from S_required(11)!"
    );
    assert_eq!(
        nodes[0].required_sealed_sectors_at(12),
        3,
        "Full-history node MUST include h=9 Sector #2 once grace expires at S_required(12)!"
    );

    // Export trusted checkpoint snapshot at `H_cp = 10` using 4 KiB chunks (multi-chunk verification!)
    let (manifest, chunks) = nodes[0]
        .export_snapshot(4096)
        .expect("export snapshot at h=10");
    assert_eq!(manifest.height, 10);
    assert!(chunks.len() >= 2);
    let trusted_manifest_sha = manifest.manifest_sha256();

    // Spawn brand-new Hot Witness Node C at `h = 0`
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
            .is_err()
    );
    assert_eq!(node_c.latest_height(), 0);

    // Negative test 2: 1-bit flip in trusted manifest anchor hash -> MUST reject!
    let mut bad_anchor = trusted_manifest_sha;
    bad_anchor[31] ^= 0x80;
    assert!(
        node_c
            .import_snapshot(&manifest, &bad_anchor, &chunks)
            .is_err()
    );
    assert_eq!(node_c.latest_height(), 0);

    // Positive test: valid snapshot import -> preserves `0x07` ArchiveSealLeafs, exact `included_height`
    // grace boundaries, AND exact 4 JMT roots!
    node_c
        .import_snapshot(&manifest, &trusted_manifest_sha, &chunks)
        .expect("valid snapshot import");
    assert_eq!(node_c.latest_height(), 10);
    assert_eq!(node_c.state_roots(), nodes[0].state_roots());
    assert_eq!(node_c.archivable_items(), nodes[0].archivable_items());
    assert_eq!(
        node_c.required_sealed_sectors_at(11),
        2,
        "Snapshot-imported node MUST match full-history S_required(11) == 2 (no in-grace consensus split!)"
    );
    assert_eq!(
        node_c.required_sealed_sectors_at(12),
        3,
        "Snapshot-imported node MUST match full-history S_required(12) == 3!"
    );
    assert_eq!(
        node_c.on_chain_seal_commitment(&nodes[0].node_id()),
        Some(arch0_seal),
        "Snapshot import MUST preserve Tree 1 0x07 ArchiveSealLeafs!"
    );

    // Restart 4-node cluster from disk and advance `11..=15` (proving `pack_000000.sealed` + SQLite
    // survive restart cleanly AND crossing Mode 1 Sealed Audit Block `h = 15` with `S_required(15) == 3`!)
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
            make_node_secrets(i as u8, salt, i < 2),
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
    assert!(
        restarted[0].sealed_sector_count() >= 2,
        "Restarted Archive #0 must reload sealed_sectors from disk SQLite + pack_000000.sealed!"
    );
    connect_full_mesh(&restarted, &lookups2).await;
    wait_all_height(&restarted, 15, Duration::from_secs(30)).await;

    let blk15 = restarted[0].get_block(15).expect("block 15");
    let mut both_arch = vec![restarted[0].node_id(), restarted[1].node_id()];
    both_arch.sort();
    assert_eq!(
        blk15.body.passed_archive_nodes, both_arch,
        "Restarted archives must both pass post-restart Mode 1 Sealed 0x76 PoRep at h=15!"
    );

    // Reopen snapshot-bootstrapped Hot Witness Node C from disk and catch up `11..=15` via `0x74/0x75`!
    let lk_c2 = MemoryLookup::new();
    for n in &restarted {
        lk_c2.add_endpoint_info(n.endpoint_addr());
    }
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
    assert_eq!(node_c_reopened.latest_height(), 10);
    for (i, n) in restarted.iter().enumerate() {
        lookups2[i].add_endpoint_info(node_c_reopened.endpoint_addr());
        node_c_reopened
            .connect_peer(n.node_id(), n.endpoint_id())
            .await
            .unwrap();
    }
    let final_h = node_c_reopened
        .sync_blocks_tail(&[restarted[0].node_id()])
        .await
        .expect("tail sync 11..=15");
    assert_eq!(final_h, 15);
    assert_eq!(
        node_c_reopened.state_roots(),
        restarted[0].state_roots(),
        "Snapshot-bootstrapped Hot Witness Node C must match full-history nodes bit-for-bit after crossing Mode 1 Sealed Audit h=15!"
    );

    node_c_reopened.shutdown().await;
    for n in restarted {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}
