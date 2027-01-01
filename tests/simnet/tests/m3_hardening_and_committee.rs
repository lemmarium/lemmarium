//! M3 P2P Consensus, Fast-Path Committee (`0x50/0x51/0x53 -> 0x80/0x81`), Signed `PeerDirectory`,
//! Channel 2 `0x32` Heartbeats, Automatic `0x66` Double-Sign Slashing, and Archive DA Hardening
//! over REAL `iroh 1.7.0` QUIC BBRv3 UDP networking!
//!
//! 1. `test_m3_harden_01_live_committee_0x50_0x51_0x53_forged_mempool_rejection_and_da_retry`
//! 2. `test_m3_harden_02_sparse_peer_directory_0x32_heartbeat_0x66_auto_slash_and_restart_manifest`
//! 3. `test_m3_harden_03_live_0x02_dispute_0x55_0x56_review_panel_0x60_genesis_ready_and_attempt_expansion`

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::SecretKey;
use iroh::address_lookup::memory::MemoryLookup;
use lemmarium_crypto::{AuthKeypair, BlsSecretKey, NodeId, SIG_ALG_ED25519, sha256};
use lemmarium_node::archive::{encode_wire_zstd, sign_da_receipt};
use lemmarium_simnet::committee::run_committee_verification;
use lemmarium_node::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{LipRegistry, select_committee};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::state_leaves::{CaseLeaf, RosterNodeLeaf, StubLeaf};
use lemmarium_protocol::types::{
    DaPushSource, DoubleSignReport, LedgerTxForward, Network, ReviewRuling, StreamStatus,
    TAG_COMMITTEE_CONFIRM, TAG_DA_RECEIPT, TAG_DOUBLE_SIGN_REPORT, TAG_LEDGER_TX_FORWARD,
    TxEnvelope, TxPayloadHead, Vote, calc_case_id,
};
use lemmarium_simnet::{SimWallet, build_challenge_tx, build_proof_submit_tx, temp_test_dir};
use lemmarium_verifier::{MockRule, MockVerifier};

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
    let bls = BlsSecretKey::keygen_ietf(&s, b"m3-harden-bls").unwrap();
    let iroh_sk = SecretKey::from_bytes(&sha256(&[b"m3-harden-iroh-".as_slice(), &s].concat()));
    let node_id = auth.public_key().derive_node_id();
    NodeSecrets {
        auth,
        bls,
        iroh_sk,
        node_id,
        is_archive,
    }
}

fn make_genesis(
    salt: u8,
    archive_flags: &[bool],
) -> (GenesisConfig, Vec<GenesisGoalEntry>, ProtocolParams, Vec<NodeSecrets>) {
    let mut params = ProtocolParams::devnet_v1();
    params.steady_witness_count = archive_flags.len().min(5);
    params.archive_audit_interval_blocks = 10;
    params.da_required_copies = 2;
    params.tx_inclusion_window_blocks = 24;
    params.lease_expiry_blocks = 60;

    let mut nodes = Vec::with_capacity(archive_flags.len());
    let mut seeds = Vec::with_capacity(archive_flags.len());
    for (i, &is_arch) in archive_flags.iter().enumerate() {
        let ns = make_node_secrets(i as u8, salt, is_arch);
        seeds.push(GenesisSeed {
            auth_pubkey: ns.auth.public_key(),
            seed_pubkey: ns.bls.public_key(),
            reward_wallet: sha256(&[i as u8, salt, 0x99]),
            is_archive: is_arch,
        });
        nodes.push(ns);
    }
    seeds.sort_by_key(GenesisSeed::node_id);

    let goals = vec![GenesisGoalEntry {
        goal_id: "g-harden-seed".into(),
        title: "Hardening Seed Goal".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 15 * LEMMA_PER_QED,
        statement_raw_bytes: b"def HardenSeedGoal : Prop := True\n".to_vec(),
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
        genesis_seed: sha256(&[b"m3-harden-gen-".as_slice(), &[salt]].concat()),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x66; 32],
        genesis_seeds: seeds,
        genesis_goals_merkle_root: merkle_root(&goal_refs),
        devnet_overrides: None,
    };
    (genesis, goals, params, nodes)
}

#[allow(clippy::too_many_arguments)]
async fn spawn_node_with_verifier(
    genesis: &GenesisConfig,
    goals: &[GenesisGoalEntry],
    params: &ProtocolParams,
    sec: NodeSecrets,
    data_dir: PathBuf,
    auto_produce_blocks: bool,
    max_auto_height: u64,
    block_interval: Duration,
    byzantine: ByzantineMode,
    lookup: MemoryLookup,
    bootstrap_gossip: Vec<iroh::EndpointId>,
    verifier: Arc<dyn lemmarium_verifier::ProofVerifier>,
) -> LiveP2pNode {
    LiveP2pNode::start_with_verifier(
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
            round_timeout: Duration::from_secs(5),
            block_interval,
            auto_produce_blocks,
            max_auto_height,
            byzantine,
            transport: P2pTransportMode::Udp {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                static_lookup: lookup,
            },
        },
        bootstrap_gossip,
        verifier,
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

/// Test 1: Full live `0x50 -> ProofVerifier -> 0x51 -> 0x53 -> 0x80/0x81` committee pipeline,
/// forged mempool poisoning rejection (`0x80`, `0x64`, `0x66`, `0x77`), AND periodic Archive DA
/// convergence retry loop!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_harden_01_live_committee_0x50_0x51_0x53_forged_mempool_rejection_and_da_retry() {
    let salt = 0x71;
    let (genesis, goals, params, secrets) = make_genesis(salt, &[true, true, false, false]);
    let gh = genesis.genesis_hash();
    let root_dir = temp_test_dir("m3_harden_t1");
    let shared_verifier = Arc::new(MockVerifier::new());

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
        let n = spawn_node_with_verifier(
            &genesis,
            &goals,
            &params,
            sec,
            dir,
            true,
            0, // Pause at h = 0 until Block 1 funding airdrop is submitted!
            Duration::from_millis(450),
            ByzantineMode::Honest,
            lookups[i].clone(),
            bootstrap,
            shared_verifier.clone(),
        )
        .await;
        nodes.push(n);
    }
    connect_full_mesh(&nodes, &lookups).await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    // 1. Fund prover (`1 QED`) via `submit_tx_envelope` (direct ledger `0xF0` forwarded over `0x64`!)
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 101);
    let mut prover = SimWallet::from_seed(SIG_ALG_ED25519, 102);
    let fund_hdr = faucet.sign_tx(
        Network::Devnet,
        gh,
        0,
        None,
        Some(true),
        TxPayloadHead::DevnetAirdrop {
            recipient: prover.wallet_id,
        },
    );
    nodes[2]
        .submit_tx_envelope(TxEnvelope {
            header: fund_hdr,
            blobs: Vec::new(),
        })
        .await
        .expect("submit 0xF0");
    tokio::time::sleep(Duration::from_millis(120)).await;
    for n in &nodes {
        n.set_max_auto_height(40);
    }
    wait_all_height(&nodes, 1, Duration::from_secs(15)).await;
    faucet.pubkey_cached = true;

    // 2. Submit a REAL `0x01 PROOF_SUBMIT` `TxEnvelope` via `submit_tx_envelope` -> drives
    //    `0x50 -> MockVerifier -> 0x51 -> 0x53 -> 0x80` + `0x77` DA push end-to-end!
    let src_pass = "theorem live_committee_pass : True := trivial\n";
    let hdr_pass = build_proof_submit_tx(
        &mut prover,
        Network::Devnet,
        gh,
        1,
        "SimHardening.LivePass",
        "mathlib-v4.36.0",
        5,
        BTreeMap::new(),
        None,
        src_pass,
    );
    let cid_pass = hdr_pass.tx_cid();
    let env_pass = TxEnvelope {
        header: hdr_pass,
        blobs: vec![encode_wire_zstd(src_pass.as_bytes()).unwrap()],
    };
    nodes[2]
        .submit_tx_envelope(env_pass)
        .await
        .expect("submit live PASS compile tx");

    // 3. Submit a scripted-REJECT `0x01 PROOF_SUBMIT` -> drives `0x50 -> MockVerifier -> 0x51 -> 0x53 -> 0x81`!
    let src_rej = "theorem live_committee_reject : False := by sorry\n";
    let hdr_rej = build_proof_submit_tx(
        &mut prover,
        Network::Devnet,
        gh,
        1,
        "SimHardening.LiveReject",
        "mathlib-v4.36.0",
        5,
        BTreeMap::new(),
        None,
        src_rej,
    );
    let cid_rej = hdr_rej.tx_cid();
    shared_verifier.set_rule(
        None,
        Some(cid_rej),
        MockRule {
            verdict_kind: Some(2),
            reject_kind: Some(2),
            error: Some("scripted type error".into()),
            ..Default::default()
        },
    );
    let env_rej = TxEnvelope {
        header: hdr_rej,
        blobs: vec![encode_wire_zstd(src_rej.as_bytes()).unwrap()],
    };
    nodes[2]
        .submit_tx_envelope(env_rej)
        .await
        .expect("submit live REJECT compile tx");

    // Wait for both `cid_pass` (`0x11` + `0x14 DA_CONFIRMED`) and `cid_rej` (`0x15`) to commit on ALL 4 nodes!
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let pass_ok = nodes
            .iter()
            .all(|n| n.has_stub_leaf(&cid_pass) && n.is_da_confirmed(&cid_pass).is_some());
        let rej_ok = nodes
            .iter()
            .all(|n| n.has_reject_leaf(&cid_rej) && !n.has_stub_leaf(&cid_rej));
        if pass_ok && rej_ok {
            break;
        }
        if Instant::now() >= deadline {
            let mut diag = Vec::new();
            for n in &nodes {
                let m = n.metrics_snapshot().await;
                let b1_txs = n.get_block(1).map(|b| b.body.ledger_txs.len()).unwrap_or(99);
                diag.push((
                    m.latest_height,
                    b1_txs,
                    m.committee_proposes_handled,
                    m.committee_commits_sent,
                    m.committee_reveals_sent,
                    m.committee_records_sealed,
                    m.invalid_tx_records_rejected,
                    m.invalid_ledger_txs_rejected,
                    m.gossip_tx_received,
                ));
            }
            panic!(
                "timed out waiting for live committee 0x80 PASS + 0x81 REJECT to commit; pass={:?}, rej={:?}, diag={diag:?}",
                nodes
                    .iter()
                    .map(|n| (n.has_stub_leaf(&cid_pass), n.is_da_confirmed(&cid_pass)))
                    .collect::<Vec<_>>(),
                nodes.iter().map(|n| n.has_reject_leaf(&cid_rej)).collect::<Vec<_>>()
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Verify genuine `0x50 -> 0x51 -> 0x53 -> 0x80/0x81` telemetry fired across the cluster!
    let mut total_proposes = 0u64;
    let mut total_commits = 0u64;
    let mut total_reveals = 0u64;
    let mut total_sealed = 0u64;
    for n in &nodes {
        let m = n.metrics_snapshot().await;
        total_proposes += m.committee_proposes_handled;
        total_commits += m.committee_commits_sent;
        total_reveals += m.committee_reveals_sent;
        total_sealed += m.committee_records_sealed;
    }
    assert!(total_proposes >= 6, "expected >=6 0x50 handled (2 txs * 3 checkers), got {total_proposes}");
    assert!(total_commits >= 6, "expected >=6 0x51 commits sent, got {total_commits}");
    assert!(total_reveals >= 4, "expected >=4 0x53 reveals sent, got {total_reveals}");
    assert!(total_sealed >= 2, "expected >=2 committee records sealed, got {total_sealed}");

    // 4. Adversarial forged-frame injection tests (`0x80`, `0x64`, `0x66`, `0x77`)
    // 4a. Forged `0x80` on `TopicId_tx` Gossip (tampered wallet signature!)
    let mut forged_hdr = build_proof_submit_tx(
        &mut prover,
        Network::Devnet,
        gh,
        1,
        "SimHardening.Forged",
        "mathlib-v4.36.0",
        5,
        BTreeMap::new(),
        None,
        "theorem forged_tx : True := trivial\n",
    );
    let blk1 = nodes[0].get_block(1).unwrap();
    let roster_ref = genesis_roster_map(&genesis, &params);
    let auth_copies: Vec<AuthKeypair> = (0..4)
        .map(|i| make_node_secrets(i as u8, salt, i < 2).auth)
        .collect();
    let key_map: BTreeMap<NodeId, &AuthKeypair> = auth_copies
        .iter()
        .map(|k| (k.public_key().derive_node_id(), k))
        .collect();
    let mut forged_rec = run_committee_verification(
        &MockVerifier::new(),
        Network::Devnet,
        gh,
        gh,
        &roster_ref,
        &blk1.header.next_block_seed,
        &params,
        &key_map,
        forged_hdr.clone(),
        "theorem forged_tx : True := trivial\n".into(),
        Vec::new(),
        &[],
        5_000,
    )
    .expect("build base rec")
    .record;
    // Flip a byte in the first attestation signature!
    forged_rec.outcome_cert.attestations[0].sig.sig_bytes[0] ^= 0xFF;
    let mut bad_gossip = vec![TAG_COMMITTEE_CONFIRM];
    bad_gossip.extend_from_slice(&forged_rec.encode_canonical());
    nodes[2].broadcast_tx_gossip(bad_gossip).await.unwrap();

    // 4b. Forged `0x64 LEDGER_TX_FORWARD` over wire `/lemmarium/wire/1`
    let mut bad_ledger = faucet.sign_tx(
        Network::Devnet,
        gh,
        1,
        None,
        None,
        TxPayloadHead::DevnetAirdrop {
            recipient: prover.wallet_id,
        },
    );
    bad_ledger.sig.sig_bytes[0] ^= 0xAA;
    let st_64 = nodes[2]
        .send_raw_wire_frame_to_peer(
            nodes[0].node_id(),
            TAG_LEDGER_TX_FORWARD,
            LedgerTxForward {
                tx_header: bad_ledger,
            }
            .encode_canonical(),
        )
        .await
        .expect("wire 0x64 IO");
    assert_eq!(st_64, StreamStatus::InvalidMsg, "forged 0x64 must return InvalidMsg");

    // 4c. Forged `0x66 DOUBLE_SIGN_REPORT` over wire `/lemmarium/wire/1`
    let bad_vote = Vote {
        block_height: 1,
        round: 0,
        header_hash_opt: Some([0x11; 32]),
        witness_id: nodes[0].node_id(),
        sig: lemmarium_crypto::AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: vec![0u8; 64],
        },
    };
    let mut bad_vote_b = bad_vote.clone();
    bad_vote_b.header_hash_opt = Some([0x22; 32]);
    let bad_ds = DoubleSignReport {
        block_height: 1,
        round: 0,
        step: 1,
        witness_id: nodes[0].node_id(),
        vote_a: bad_vote,
        vote_b: bad_vote_b,
        whistleblower_node_id: nodes[2].node_id(),
        whistleblower_sig: lemmarium_crypto::AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: vec![0u8; 64],
        },
    };
    let st_66 = nodes[2]
        .send_raw_wire_frame_to_peer(
            nodes[0].node_id(),
            TAG_DOUBLE_SIGN_REPORT,
            bad_ds.encode_canonical(),
        )
        .await
        .expect("wire 0x66 IO");
    assert_eq!(st_66, StreamStatus::InvalidMsg, "forged 0x66 must return InvalidMsg");

    // 4d. Forged `0x77 DA_PUSH_SOURCE` (tampered TxHeader signature!) must be rejected before staging!
    forged_hdr.sig.sig_bytes[0] ^= 0x55;
    let bad_push = DaPushSource {
        tx_header: forged_hdr,
        blobs: vec![(0, encode_wire_zstd(b"theorem forged_tx : True := trivial\n").unwrap())],
    };
    let st_77 = nodes[2]
        .push_source_da_to_peer(nodes[0].node_id(), bad_push)
        .await
        .expect("wire 0x77 IO");
    assert_eq!(st_77, Err(StreamStatus::InvalidMsg), "forged 0x77 must return InvalidMsg");
    assert_eq!(nodes[0].staging_count(), 0, "forged 0x77 must NOT enter staging");

    // Wait briefly for forged `0x80` gossip to hit Node 0 and verify rejection counters incremented!
    let reject_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let m0 = nodes[0].metrics_snapshot().await;
        if m0.invalid_tx_records_rejected >= 1
            && m0.invalid_ledger_txs_rejected >= 1
            && m0.invalid_double_signs_rejected >= 1
        {
            break;
        }
        assert!(
            Instant::now() < reject_deadline,
            "expected all 3 invalid rejection counters >= 1 on node 0, got {:?}",
            (
                m0.invalid_tx_records_rejected,
                m0.invalid_ledger_txs_rejected,
                m0.invalid_double_signs_rejected
            )
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 5. Periodic Archive DA Convergence Retry Loop:
    //    Commit a PASS `0x80` (`cid_retry`) WITHOUT pushing `0x77` to ANY archive yet!
    let src_retry = "theorem da_retry_converge : True := trivial\n";
    let ref_h_now = nodes[0].latest_height();
    let ref_blk = nodes[0].get_block(ref_h_now).unwrap();
    let hdr_retry = build_proof_submit_tx(
        &mut prover,
        Network::Devnet,
        gh,
        ref_h_now,
        "SimHardening.DaRetry",
        "mathlib-v4.36.0",
        5,
        BTreeMap::new(),
        None,
        src_retry,
    );
    let cid_retry = hdr_retry.tx_cid();
    let rec_retry = run_committee_verification(
        &MockVerifier::new(),
        Network::Devnet,
        gh,
        gh,
        &roster_ref,
        &ref_blk.header.next_block_seed,
        &params,
        &key_map,
        hdr_retry.clone(),
        src_retry.into(),
        Vec::new(),
        &[],
        5_000,
    )
    .expect("build retry rec")
    .record;
    nodes[2]
        .submit_confirmed_tx_record(rec_retry)
        .await
        .expect("broadcast retry 0x80");

    // Wait until `cid_retry` commits as `0x11` StubLeaf WITHOUT `0x14` DA confirmation
    let stub_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if nodes.iter().all(|n| n.has_stub_leaf(&cid_retry)) {
            break;
        }
        assert!(Instant::now() < stub_deadline, "cid_retry never landed as 0x11 stub");
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(
        nodes[0].is_da_confirmed(&cid_retry).is_none(),
        "cid_retry must NOT yet be DA confirmed before source exists on any archive"
    );

    // Now push `0x77` ONLY to Archive #0 (Archive #1 has NEVER seen the blob!).
    // Archive #1's periodic `2s` DA retry loop MUST discover the unconfirmed `0x11` stub in SQLite,
    // pull the blob via `0x72` from Archive #0, sign `0x78`, and converge `0x14` across all 4 nodes!
    let push_retry = DaPushSource {
        tx_header: hdr_retry,
        blobs: vec![(0, encode_wire_zstd(src_retry.as_bytes()).unwrap())],
    };
    let r0 = nodes[2]
        .push_source_da_to_peer(nodes[0].node_id(), push_retry)
        .await
        .expect("0x77 retry IO")
        .expect("0x77 retry Ok");
    assert!(r0.is_some(), "Archive #0 should sign 0x78 immediately for committed stub");

    let retry_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if nodes.iter().all(|n| n.is_da_confirmed(&cid_retry).is_some())
            && nodes[1].has_archived_blob(&cid_retry, 0)
        {
            break;
        }
        assert!(
            Instant::now() < retry_deadline,
            "Archive #1 periodic DA retry failed to converge 0x14; arch1_has_blob={}, da_states={:?}",
            nodes[1].has_archived_blob(&cid_retry, 0),
            nodes.iter().map(|n| n.is_da_confirmed(&cid_retry)).collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}

/// Test 2: Sparse line-topology signed `PeerDirectory` (`/lemmarium/peerdir/1`) multi-hop discovery,
/// Channel 2 `0x32 NODE_HEARTBEAT` + `ProposeEvidence.node_controls` verification, automatic
/// `0x66 DOUBLE_SIGN_REPORT` on-chain slashing, AND persistent `manifest_hash` lookup across witness restart!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_harden_02_sparse_peer_directory_0x32_heartbeat_0x66_auto_slash_and_restart_manifest()
{
    let salt = 0x72;
    let (genesis, goals, params, secrets) =
        make_genesis(salt, &[true, true, false, false, false]);
    let gh = genesis.genesis_hash();
    let root_dir = temp_test_dir("m3_harden_t2");
    let shared_verifier = Arc::new(MockVerifier::new());

    // Sparse LINE topology: `N0 -- N1 -- N2 -- N3 -- N4`!
    // Each node's `MemoryLookup` ONLY knows its immediate predecessor (NO full-mesh pre-seeding!).
    let lookups: Vec<MemoryLookup> = (0..5).map(|_| MemoryLookup::new()).collect();
    let mut nodes: Vec<LiveP2pNode> = Vec::new();
    for (i, sec) in secrets.into_iter().enumerate() {
        let dir = root_dir.join(format!("node_{i}"));
        let bootstrap = if i == 0 {
            vec![]
        } else {
            lookups[i].add_endpoint_info(nodes[i - 1].endpoint_addr());
            vec![nodes[i - 1].endpoint_id()]
        };
        let n = spawn_node_with_verifier(
            &genesis,
            &goals,
            &params,
            sec,
            dir,
            true,
            50,
            Duration::from_millis(500),
            ByzantineMode::Honest,
            lookups[i].clone(),
            bootstrap,
            shared_verifier.clone(),
        )
        .await;
        nodes.push(n);
    }

    // Connect ONLY adjacent pairs `(i, i + 1)` — NO direct edge between N0 and N2/N3/N4!
    for i in 0..4 {
        lookups[i].add_endpoint_info(nodes[i + 1].endpoint_addr());
        lookups[i + 1].add_endpoint_info(nodes[i].endpoint_addr());
        nodes[i]
            .connect_peer(nodes[i + 1].node_id(), nodes[i + 1].endpoint_id())
            .await
            .expect("sparse line neighbor connect");
    }

    // 1. Multi-hop signed PeerDirectory convergence across 4 hops (`N0 <-> N1 <-> N2 <-> N3 <-> N4`)
    //    AND real BFT consensus over dynamically discovered remote witnesses!
    let n4_id = nodes[4].node_id();
    let n4_ep = nodes[4].endpoint_id();
    let pd_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        for n in &nodes {
            n.sync_peer_directory_now().await;
        }
        let n0_learned_n4 = nodes[0].resolved_endpoint_id(&n4_id).await == Some(n4_ep);
        let all_discovered = nodes.iter().all(|n| n.peer_directory_len() >= 5);
        let consensus_ok = nodes.iter().all(|n| n.latest_height() >= 2);
        if n0_learned_n4 && all_discovered && consensus_ok {
            break;
        }
        assert!(
            Instant::now() < pd_deadline,
            "sparse PeerDirectory / BFT failed to converge; n0_learned_n4={n0_learned_n4}, pd_lens={:?}, heights={:?}",
            nodes.iter().map(LiveP2pNode::peer_directory_len).collect::<Vec<_>>(),
            nodes.iter().map(LiveP2pNode::latest_height).collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // 2. Submit a real `0x01` compile tx (so SQLite persists its `manifest_hash` for Step 5 restart check!)
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 151);
    let mut prover = SimWallet::from_seed(SIG_ALG_ED25519, 152);
    let fund_ref_h = nodes[0].latest_height();
    for _ in 0..3 {
        let fund_hdr = faucet.sign_tx(
            Network::Devnet,
            gh,
            fund_ref_h,
            None,
            None,
            TxPayloadHead::DevnetAirdrop {
                recipient: prover.wallet_id,
            },
        );
        nodes[0]
            .submit_tx_envelope(TxEnvelope {
                header: fund_hdr,
                blobs: Vec::new(),
            })
            .await
            .expect("fund prover");
    }
    let funded_h = fund_ref_h + 2;
    wait_all_height(&nodes, funded_h, Duration::from_secs(15)).await;

    let src_persist = "theorem persistent_manifest_check : True := trivial\n";
    let hdr_persist = build_proof_submit_tx(
        &mut prover,
        Network::Devnet,
        gh,
        funded_h,
        "SimHardening.PersistManifest",
        "mathlib-v4.36.0",
        5,
        BTreeMap::new(),
        None,
        src_persist,
    );
    let cid_persist = hdr_persist.tx_cid();
    let expected_mh = hdr_persist.manifest_hash();
    nodes[0]
        .submit_tx_envelope(TxEnvelope {
            header: hdr_persist,
            blobs: vec![encode_wire_zstd(src_persist.as_bytes()).unwrap()],
        })
        .await
        .expect("submit persist tx");

    let stub_dl = Instant::now() + Duration::from_secs(15);
    loop {
        if nodes.iter().all(|n| n.has_stub_leaf(&cid_persist)) {
            break;
        }
        if Instant::now() >= stub_dl {
            let mut diag = Vec::new();
            for n in &nodes {
                let m = n.metrics_snapshot().await;
                diag.push((
                    m.latest_height,
                    m.committee_proposes_handled,
                    m.committee_commits_sent,
                    m.committee_reveals_sent,
                    m.committee_records_sealed,
                    m.invalid_tx_records_rejected,
                ));
            }
            panic!("cid_persist failed to commit; diag={diag:?}");
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    // 3. Channel 2 `0x32 NODE_HEARTBEAT` + `ProposeEvidence.node_controls` verification:
    //    Advance 2 blocks first, check `N2`'s lease, send `0x32`, verify lease extends!
    let target_h = nodes[0].latest_height() + 2;
    wait_all_height(&nodes, target_h, Duration::from_secs(15)).await;
    let n2_id = nodes[2].node_id();
    let lease_before = nodes[0].roster_lease_until(&n2_id).expect("N2 in roster");
    nodes[2]
        .submit_node_heartbeat_now()
        .await
        .expect("submit 0x32 heartbeat");
    let hb_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let cur_lease = nodes[0].roster_lease_until(&n2_id).unwrap_or(0);
        if cur_lease > lease_before {
            break;
        }
        assert!(
            Instant::now() < hb_deadline,
            "0x32 heartbeat never extended lease for N2 (before={lease_before}, cur={cur_lease})"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 4. Automatic `0x66 DOUBLE_SIGN_REPORT` packing & on-chain slashing:
    //    Restart `N4` in `ByzantineMode::EquivocateVotes`!
    let n4 = nodes.pop().unwrap();
    n4.shutdown().await;
    let n4_sec = make_node_secrets(4, salt, false);
    let n4_lk = MemoryLookup::new();
    for n in &nodes {
        n4_lk.add_endpoint_info(n.endpoint_addr());
    }
    let n4_byz = spawn_node_with_verifier(
        &genesis,
        &goals,
        &params,
        n4_sec,
        root_dir.join("node_4"),
        true,
        50,
        Duration::from_millis(450),
        ByzantineMode::EquivocateVotes,
        n4_lk,
        vec![nodes[3].endpoint_id()],
        shared_verifier.clone(),
    )
    .await;
    for (idx, n) in nodes.iter().enumerate() {
        lookups[idx].add_endpoint_info(n4_byz.endpoint_addr());
        let _ = n4_byz.connect_peer(n.node_id(), n.endpoint_id()).await;
    }

    // Wait until all 4 honest nodes slash `N4` on-chain (`is_node_revoked(&n4_id) == true`)
    // AND advance at least 2 more heights cleanly with the remaining 4 honest witnesses (`W=4, Q=3`)!
    let slash_deadline = Instant::now() + Duration::from_secs(20);
    let slashed_at_h = loop {
        if nodes.iter().all(|n| n.is_node_revoked(&n4_id)) {
            break nodes[0].latest_height();
        }
        assert!(
            Instant::now() < slash_deadline,
            "N4 was not automatically slashed on-chain via 0x66; reports={:?}, heights={:?}",
            nodes.iter().map(|n| n.double_sign_reports().len()).collect::<Vec<_>>(),
            nodes.iter().map(LiveP2pNode::latest_height).collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    wait_all_height(&nodes, slashed_at_h + 2, Duration::from_secs(15)).await;
    n4_byz.shutdown().await;

    // 5. Persistent `manifest_hash` lookup across witness restart:
    //    Restart `N0` from disk (wiping all in-memory `pending_records` & `tx_manifest_hashes`!),
    //    verify `stored_manifest_hash(&cid_persist) == Some(expected_mh)`, AND verify `N0` rejects
    //    a forged `0x78 DaReceipt` carrying a bogus `manifest_hash`!
    let n0_old = nodes.remove(0);
    n0_old.shutdown().await;
    let n0_sec = make_node_secrets(0, salt, true);
    let n0_lk = MemoryLookup::new();
    for n in &nodes {
        n0_lk.add_endpoint_info(n.endpoint_addr());
    }
    let n0_restarted = spawn_node_with_verifier(
        &genesis,
        &goals,
        &params,
        n0_sec,
        root_dir.join("node_0"),
        true,
        50,
        Duration::from_millis(500),
        ByzantineMode::Honest,
        n0_lk,
        vec![nodes[0].endpoint_id()],
        shared_verifier.clone(),
    )
    .await;
    lookups[1].add_endpoint_info(n0_restarted.endpoint_addr());
    n0_restarted
        .connect_peer(nodes[0].node_id(), nodes[0].endpoint_id())
        .await
        .expect("restarted N0 reconnects to N1");

    assert_eq!(
        n0_restarted.stored_manifest_hash(&cid_persist),
        Some(expected_mh),
        "restarted witness MUST recover manifest_hash from SQLite tx_records"
    );

    // Send a `0x78 DaReceipt` signed by valid Archive #1 (`nodes[0]`) but with a BOGUS `manifest_hash`!
    let arch1_sec = make_node_secrets(1, salt, true);
    let bogus_mh = sha256(b"bogus-manifest-hash");
    let bad_rcpt = sign_da_receipt(
        cid_persist,
        bogus_mh,
        arch1_sec.node_id,
        &arch1_sec.auth,
        Network::Devnet,
        &gh,
    );
    let st_78 = nodes[0]
        .send_raw_wire_frame_to_peer(
            n0_restarted.node_id(),
            TAG_DA_RECEIPT,
            bad_rcpt.encode_canonical(),
        )
        .await
        .expect("wire 0x78 IO");
    assert_eq!(
        st_78,
        StreamStatus::InvalidMsg,
        "restarted witness MUST reject 0x78 DaReceipt with mismatched manifest_hash using SQLite lookup!"
    );

    n0_restarted.shutdown().await;
    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}

/// Test 3: End-to-end live-QUIC `0x60 GENESIS_READY` ignition barrier, automatic Committee
/// `attempt = 0 -> 1` (`3 -> 5`) expansion when 2 of 3 initial checkers hit Priority-0 infra error,
/// AND full `0x02 PROOF_CHALLENGE` -> `0x24 IN_REVIEW` -> `0x55 REVIEW_VOTE` -> `0x56 REVIEW_CERT`
/// `UPHELD_COMMITTEE_LIE` slashing & stub revocation across an 8-node UDP QUIC cluster!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_harden_03_live_0x02_dispute_0x55_0x56_review_panel_0x60_genesis_ready_and_attempt_expansion()
{
    let salt = 0x83;
    let flags = [true, true, false, false, false, false, false, false];
    let (genesis, goals, params, secrets) = make_genesis(salt, &flags);
    let gh = genesis.genesis_hash();
    let root_dir = temp_test_dir("m3_harden_t3");
    let shared_verifier = Arc::new(MockVerifier::new());

    let lookups: Vec<MemoryLookup> = (0..8).map(|_| MemoryLookup::new()).collect();
    let mut nodes: Vec<LiveP2pNode> = Vec::new();
    for (i, sec) in secrets.into_iter().enumerate() {
        let dir = root_dir.join(format!("node_{i}"));
        let bootstrap = if i == 0 {
            vec![]
        } else {
            lookups[i].add_endpoint_info(nodes[0].endpoint_addr());
            vec![nodes[0].endpoint_id()]
        };
        let n = spawn_node_with_verifier(
            &genesis,
            &goals,
            &params,
            sec,
            dir,
            true,
            0, // Pause at h = 0 until 0x60 GenesisReady + Block 1 funding are submitted!
            Duration::from_millis(450),
            ByzantineMode::Honest,
            lookups[i].clone(),
            bootstrap,
            shared_verifier.clone(),
        )
        .await;
        n.set_committee_attempt_timeout_for_test(Duration::from_millis(500));
        nodes.push(n);
    }
    connect_full_mesh(&nodes, &lookups).await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    // -------------------------------------------------------------------------
    // 3A: `0x60 GENESIS_READY` ignition barrier across all 8 nodes
    // -------------------------------------------------------------------------
    for n in &nodes {
        n.broadcast_genesis_ready()
            .await
            .expect("broadcast 0x60 GENESIS_READY");
    }
    let gr_deadline = Instant::now() + Duration::from_secs(10);
    while nodes[0].genesis_ready_count(&gh) < 8 {
        assert!(
            Instant::now() < gr_deadline,
            "0x60 GENESIS_READY did not reach 8/8 (got {})",
            nodes[0].genesis_ready_count(&gh)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let snap0 = nodes[0].metrics_snapshot().await;
    assert!(snap0.genesis_ready_received >= 7);

    // Fund prover (>= 3 QED) and challenger (>= 15 QED >= challenge_min_bond_lemma 10 QED + fees!)
    // cleanly across Blocks 1..2 respecting SPEC-01 §1.9 (<= 1 airdrop per recipient/block)!
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 180);
    let mut prover = SimWallet::from_seed(SIG_ALG_ED25519, 181);
    let mut challenger = SimWallet::from_seed(SIG_ALG_ED25519, 182);
    for recip in [prover.wallet_id, challenger.wallet_id] {
        let hdr = faucet.sign_tx(
            Network::Devnet,
            gh,
            0,
            None,
            Some(true),
            TxPayloadHead::DevnetAirdrop { recipient: recip },
        );
        nodes[0]
            .submit_tx_envelope(TxEnvelope {
                header: hdr,
                blobs: Vec::new(),
            })
            .await
            .expect("airdrop");
    }
    let mut tmp_chals = Vec::new();
    for k in 0u64..15 {
        let tmp = SimWallet::from_seed32(SIG_ALG_ED25519, sha256(&[b"h3-chal-".as_slice(), &k.to_be_bytes()].concat()));
        let hdr = faucet.sign_tx(
            Network::Devnet,
            gh,
            0,
            None,
            Some(true),
            TxPayloadHead::DevnetAirdrop {
                recipient: tmp.wallet_id,
            },
        );
        nodes[0]
            .submit_tx_envelope(TxEnvelope {
                header: hdr,
                blobs: Vec::new(),
            })
            .await
            .expect("airdrop tmp");
        tmp_chals.push(tmp);
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    for n in &nodes {
        n.set_max_auto_height(1);
    }
    wait_all_height(&nodes, 1, Duration::from_secs(20)).await;
    faucet.pubkey_cached = true;
    for mut tmp in tmp_chals {
        let xfer = tmp.sign_tx(
            Network::Devnet,
            gh,
            1,
            None,
            Some(true),
            TxPayloadHead::QedTransfer {
                to_wallet: challenger.wallet_id,
                amount_lemma: 990_000_000,
                max_fee_lemma: 10_000_000,
                memo_opt: None,
            },
        );
        nodes[0]
            .submit_tx_envelope(TxEnvelope {
                header: xfer,
                blobs: Vec::new(),
            })
            .await
            .expect("transfer to challenger");
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    for n in &nodes {
        n.set_max_auto_height(2);
    }
    wait_all_height(&nodes, 2, Duration::from_secs(20)).await;
    for n in &nodes {
        n.set_max_auto_height(60);
    }

    // -------------------------------------------------------------------------
    // 3B: Live Committee `attempt = 0 -> 1` (`m = 3 -> 5`) automatic expansion!
    //     Inject Priority-0 infra errors on 2 of the 3 `attempt = 0` checkers ->
    //     `attempt = 0` stalls at 1/2 -> auto-escalates to `attempt = 1` (5 checkers, 3 healthy) ->
    //     seals `TxExecutionRecord` and commits `0x11 StubLeaf`!
    // -------------------------------------------------------------------------
    let blk2 = nodes[0].get_block(2).expect("block 2");
    let roster_2 = genesis_roster_map(&genesis, &params);
    let src_exp = "theorem live_attempt_escalation : True := trivial\n";
    let hdr_exp = build_proof_submit_tx(
        &mut prover,
        Network::Devnet,
        gh,
        2,
        "SimHardening.AttemptEscalation",
        "mathlib-v4.36.0",
        5,
        BTreeMap::new(),
        None,
        src_exp,
    );
    let cid_exp = hdr_exp.tx_cid();
    let (pool0, req_k) = select_committee(
        &roster_2,
        &blk2.header.next_block_seed,
        2,
        &hdr_exp.sender,
        hdr_exp.seq_num,
        "mathlib-v4.36.0",
        0,
        Network::Devnet,
        &params,
    )
    .expect("select attempt 0 committee");
    assert_eq!(pool0.len(), 3);
    assert_eq!(req_k, 2);

    // Fault 2 of 3 initial checkers with Priority-0 infra error so attempt=0 CANNOT reach quorum!
    for &down_nid in &pool0[..2] {
        shared_verifier.set_rule(
            Some(down_nid),
            Some(cid_exp),
            MockRule {
                raise_infra_error: Some("simulated sandbox offline".into()),
                ..Default::default()
            },
        );
    }
    nodes[2]
        .submit_tx_envelope(TxEnvelope {
            header: hdr_exp,
            blobs: vec![encode_wire_zstd(src_exp.as_bytes()).unwrap()],
        })
        .await
        .expect("submit escalation compile tx");

    let esc_deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if nodes.iter().all(|n| n.has_stub_leaf(&cid_exp)) {
            break;
        }
        assert!(
            Instant::now() < esc_deadline,
            "attempt=0->1 escalated tx did not commit 0x11; escalations={}",
            nodes[2].metrics_snapshot().await.committee_attempt_escalations
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let snap2 = nodes[2].metrics_snapshot().await;
    assert!(
        snap2.committee_attempt_escalations >= 1,
        "submitter MUST have auto-escalated committee from attempt 0 to attempt 1!"
    );

    // -------------------------------------------------------------------------
    // 3C: Live `0x02 PROOF_CHALLENGE` -> `0x24 IN_REVIEW` -> `0x55 REVIEW_VOTE` -> `0x56 REVIEW_CERT`
    //     (`UPHELD_COMMITTEE_LIE` slashes offending checker(s) + revokes `0x11 StubLeaf`!)
    //     NOTE: Disable automatic review worker here because this test intentionally casts
    //     manual contradictory `verdict = 1` votes against a valid `MockVerifier` proof to
    //     test `0x55/0x56` wire mechanics and non-panel rejection; full automatic honest
    //     review (`UPHELD_COMMITTEE_LIE` + `DISMISSED`) is tested in `test_m3_harden_04` below.
    // -------------------------------------------------------------------------
    for n in &nodes {
        n.set_auto_review_disputes(false);
    }
    let stub_exp = nodes[0]
        .get_stub_leaf(&cid_exp)
        .expect("stub_exp committed");
    assert!(stub_exp.signers_sorted.len() >= 2);
    let cur_h = nodes[0].latest_height();
    let chal_hdr = build_challenge_tx(
        &mut challenger,
        Network::Devnet,
        gh,
        cur_h,
        1, // challenge_kind = 1 (SPEC-01 §1.2: empty content_manifest)
        cid_exp,
        "mathlib-v4.36.0",
        12 * LEMMA_PER_QED, // >= 10 QED min challenge bond
        50_000_000,
        b"",
    );
    let chal_env = TxEnvelope {
        header: chal_hdr,
        blobs: Vec::new(),
    };
    nodes[0]
        .submit_tx_envelope(chal_env)
        .await
        .expect("submit live 0x02 PROOF_CHALLENGE");

    let case_id = calc_case_id(&cid_exp, 0);
    let case_deadline = Instant::now() + Duration::from_secs(20);
    let case_leaf = loop {
        if nodes.iter().all(|n| {
            n.get_case_leaf(&case_id)
                .is_some_and(|c| c.status == CaseLeaf::STATUS_IN_REVIEW)
        }) {
            break nodes[0].get_case_leaf(&case_id).unwrap();
        }
        assert!(
            Instant::now() < case_deadline,
            "0x02 case did not enter STATUS_IN_REVIEW on all 8 nodes"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    };

    let panel = nodes[0].review_panel_for_case(&case_id);
    assert_eq!(
        panel.len(),
        params.review_panel_size,
        "5-reviewer panel must be deterministically elected from non-excluded nodes"
    );

    // Build `UPHELD_COMMITTEE_LIE` ruling targeting one offending committee signer (so 7 honest nodes remain!)
    let offender = stub_exp.signers_sorted[0];
    let ruling = ReviewRuling {
        case_id,
        panel_height: case_leaf.panel_height,
        panel_epoch: case_leaf.panel_epoch,
        target_tx_cid: cid_exp,
        verdict: 1, // UPHELD_COMMITTEE_LIE
        offending_nodes: vec![offender],
    };

    // Negative test: a node NOT in `panel` MUST fail to submit a `0x55 REVIEW_VOTE`!
    let non_panel_idx = nodes
        .iter()
        .position(|n| !panel.contains(&n.node_id()))
        .expect("at least one non-panel node");
    assert!(
        nodes[non_panel_idx]
            .submit_review_vote(ruling.clone())
            .await
            .is_err(),
        "non-panel node MUST NOT be allowed to sign 0x55 REVIEW_VOTE!"
    );

    // Positive test: 4 of 5 elected panel reviewers vote over live QUIC `0x55` -> auto-seals `0x56` ->
    // packed into `body.resolved_disputes` -> revokes `cid_exp` & slashes `offender`!
    let panel_indices: Vec<usize> = panel
        .iter()
        .map(|nid| nodes.iter().position(|n| n.node_id() == *nid).unwrap())
        .collect();
    for &idx in &panel_indices[..params.review_quorum] {
        let _ = nodes[idx]
            .submit_review_vote(ruling.clone())
            .await
            .expect("panel reviewer submits 0x55 REVIEW_VOTE");
    }

    let ruling_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if nodes.iter().all(|n| {
            n.get_case_leaf(&case_id)
                .is_some_and(|c| c.status == CaseLeaf::STATUS_UPHELD_LIE)
                && n.get_stub_leaf(&cid_exp)
                    .is_some_and(|s| s.status == StubLeaf::STATUS_REVOKED_UNSOUND)
                && n.is_node_revoked(&offender)
        }) {
            break;
        }
        assert!(
            Instant::now() < ruling_deadline,
            "0x56 REVIEW_CERT ruling did not finalize across all 8 nodes; case={:?}, stub={:?}, revoked={}",
            nodes[0].get_case_leaf(&case_id).map(|c| c.status),
            nodes[0].get_stub_leaf(&cid_exp).map(|s| s.status),
            nodes[0].is_node_revoked(&offender),
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    // Verify all 8 nodes converge to bit-identical 4 JMT roots after UPHELD_LIE ruling!
    let r_end = nodes[0].state_roots();
    for (idx, n) in nodes.iter().enumerate() {
        assert_eq!(n.state_roots(), r_end, "node {idx} state roots diverged after 0x56 ruling");
    }

    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn committee_in_flight_singleflight_deduplicates_escalated_slow_verification() {
    use std::sync::Mutex as StdMutex;
    use lemmarium_crypto::Hash32;
    use lemmarium_verifier::{ProofVerifier, VerifierInfraError, VerifyRequest, VerifyResult};

    struct CountingSlowVerifier {
        inner: MockVerifier,
        delay: Duration,
        calls: Arc<StdMutex<BTreeMap<(NodeId, Hash32), usize>>>,
    }

    impl ProofVerifier for CountingSlowVerifier {
        fn verify(&self, req: &VerifyRequest) -> Result<VerifyResult, VerifierInfraError> {
            let cid = req.tx_header.tx_cid();
            *self
                .calls
                .lock()
                .unwrap()
                .entry((req.node_id, cid))
                .or_insert(0) += 1;
            std::thread::sleep(self.delay);
            self.inner.verify(req)
        }
    }

    let salt = 0x84;
    let flags = [true, true, false, false, false, false];
    let (genesis, goals, params, secrets) = make_genesis(salt, &flags);
    let gh = genesis.genesis_hash();
    let root_dir = temp_test_dir("m3_harden_singleflight");
    let calls: Arc<StdMutex<BTreeMap<(NodeId, Hash32), usize>>> =
        Arc::new(StdMutex::new(BTreeMap::new()));
    let verifier: Arc<dyn ProofVerifier> = Arc::new(CountingSlowVerifier {
        inner: MockVerifier::new(),
        delay: Duration::from_millis(650),
        calls: calls.clone(),
    });

    let lookups: Vec<MemoryLookup> = (0..6).map(|_| MemoryLookup::new()).collect();
    let mut nodes: Vec<LiveP2pNode> = Vec::new();
    for (i, sec) in secrets.into_iter().enumerate() {
        let dir = root_dir.join(format!("node_{i}"));
        let bootstrap = if i == 0 {
            vec![]
        } else {
            lookups[i].add_endpoint_info(nodes[0].endpoint_addr());
            vec![nodes[0].endpoint_id()]
        };
        let n = spawn_node_with_verifier(
            &genesis,
            &goals,
            &params,
            sec,
            dir,
            true,
            10,
            Duration::from_millis(450),
            ByzantineMode::Honest,
            lookups[i].clone(),
            bootstrap,
            verifier.clone(),
        )
        .await;
        // Force aggressive escalation (180ms < 650ms compile time) so `attempt = 1` & `attempt = 2`
        // arrive on `attempt = 0` checkers WHILE `attempt = 0` is still blocked inside `verify()`.
        n.set_committee_attempt_timeout_for_test(Duration::from_millis(180));
        nodes.push(n);
    }
    connect_full_mesh(&nodes, &lookups).await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    for n in &nodes {
        n.broadcast_genesis_ready()
            .await
            .expect("broadcast 0x60 GENESIS_READY");
    }
    wait_all_height(&nodes, 1, Duration::from_secs(15)).await;

    // Fund prover
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 210);
    let mut prover = SimWallet::from_seed(SIG_ALG_ED25519, 211);
    let airdrop_hdr = faucet.sign_tx(
        Network::Devnet,
        gh,
        0,
        None,
        Some(true),
        TxPayloadHead::DevnetAirdrop {
            recipient: prover.wallet_id,
        },
    );
    nodes[0]
        .submit_tx_envelope(TxEnvelope {
            header: airdrop_hdr,
            blobs: Vec::new(),
        })
        .await
        .expect("airdrop");
    wait_all_height(&nodes, 2, Duration::from_secs(15)).await;

    // Submit a slow proof: `attempt = 0` starts compiling (650ms), `attempt = 1` fires at 180ms,
    // `attempt = 2` fires at 360ms -> overlapping checkers MUST deduplicate via `in_flight_verifications`!
    let src = "theorem slow_singleflight : True := trivial\n";
    let proof_hdr = build_proof_submit_tx(
        &mut prover,
        Network::Devnet,
        gh,
        2,
        "SimHardening.SlowSingleflight",
        "mathlib-v4.36.0",
        10,
        BTreeMap::new(),
        None,
        src,
    );
    let tx_cid = proof_hdr.tx_cid();
    nodes[0]
        .submit_tx_envelope(TxEnvelope {
            header: proof_hdr,
            blobs: vec![encode_wire_zstd(src.as_bytes()).unwrap()],
        })
        .await
        .expect("submit slow proof");

    let deadline = Instant::now() + Duration::from_secs(20);
    while nodes[0].get_stub_leaf(&tx_cid).is_none() {
        assert!(
            Instant::now() < deadline,
            "slow proof did not finalize after in-flight singleflight deduplication"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    let snap0 = nodes[0].metrics_snapshot().await;
    assert!(
        snap0.committee_attempt_escalations >= 1,
        "expected >= 1 escalation during 650ms slow compile with 180ms timeout (got {})",
        snap0.committee_attempt_escalations
    );
    let recorded = calls.lock().unwrap().clone();
    assert!(
        !recorded.is_empty(),
        "expected at least one checker verification call"
    );
    for ((nid, cid), count) in &recorded {
        assert_eq!(
            *count,
            1,
            "checker {} ran duplicate verify() ({count}x) for overlapping attempts of tx {}!",
            hex::encode(&nid[..4]),
            hex::encode(&cid[..4])
        );
    }

    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_harden_04_auto_review_panel_upheld_slash_and_dismissed() {
    let root_dir = temp_test_dir("m3_harden_04_auto_review");
    // 8 nodes: nodes 0 & 1 are Archive DA; nodes 2..=5 are honest hot validators; nodes 6 & 7 are
    // disposable Devnet fault-injection hot validators (opt-in `set_devnet_fault_pass_marker`).
    let archive_flags = [true, true, false, false, false, false, false, false];
    let (genesis, goals, params, secrets) = make_genesis(0x74, &archive_flags);
    let gh = genesis.genesis_hash();

    let lookups: Vec<MemoryLookup> = (0..8).map(|_| MemoryLookup::new()).collect();
    let mut nodes: Vec<LiveP2pNode> = Vec::with_capacity(8);
    for (i, sec) in secrets.into_iter().enumerate() {
        let bootstrap = if i == 0 {
            vec![]
        } else {
            lookups[i].add_endpoint_info(nodes[0].endpoint_addr());
            vec![nodes[0].endpoint_id()]
        };
        let n = spawn_node_with_verifier(
            &genesis,
            &goals,
            &params,
            sec,
            root_dir.join(format!("n{i}")),
            true,
            0,
            Duration::from_millis(450),
            ByzantineMode::Honest,
            lookups[i].clone(),
            bootstrap,
            Arc::new(MockVerifier::new()),
        )
        .await;
        if i == 6 || i == 7 {
            n.set_devnet_fault_pass_marker(Some("@devnet-fault-pass".into()))
                .expect("devnet fault-pass marker allowed on Devnet");
        }
        nodes.push(n);
    }
    let fault_nids = [nodes[6].node_id(), nodes[7].node_id()];

    connect_full_mesh(&nodes, &lookups).await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    for n in &nodes {
        n.broadcast_genesis_ready()
            .await
            .expect("broadcast 0x60 GENESIS_READY");
    }

    // Fund prover (~3 QED) & challenger (~25 QED) cleanly in 2 deterministic blocks:
    // Block 1: 1-QED airdrops to prover + 28 distinct helper wallets.
    // Block 2: helper wallets transfer to prover (2) & challenger (26).
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 240);
    let mut prover = SimWallet::from_seed(SIG_ALG_ED25519, 241);
    let mut challenger = SimWallet::from_seed(SIG_ALG_ED25519, 242);
    let airdrop_prover = faucet.sign_tx(
        Network::Devnet,
        gh,
        0,
        None,
        Some(true),
        TxPayloadHead::DevnetAirdrop {
            recipient: prover.wallet_id,
        },
    );
    nodes[0]
        .submit_tx_envelope(TxEnvelope {
            header: airdrop_prover,
            blobs: Vec::new(),
        })
        .await
        .expect("airdrop prover");

    let mut tmp_wallets = Vec::new();
    for k in 0u64..28 {
        let tmp = SimWallet::from_seed32(
            SIG_ALG_ED25519,
            sha256(&[b"h4-fund-".as_slice(), &k.to_be_bytes()].concat()),
        );
        let hdr = faucet.sign_tx(
            Network::Devnet,
            gh,
            0,
            None,
            Some(true),
            TxPayloadHead::DevnetAirdrop {
                recipient: tmp.wallet_id,
            },
        );
        nodes[0]
            .submit_tx_envelope(TxEnvelope {
                header: hdr,
                blobs: Vec::new(),
            })
            .await
            .expect("airdrop tmp");
        tmp_wallets.push(tmp);
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    for n in &nodes {
        n.set_max_auto_height(1);
    }
    wait_all_height(&nodes, 1, Duration::from_secs(20)).await;

    for (idx, mut tmp) in tmp_wallets.into_iter().enumerate() {
        let to_wallet = if idx < 2 {
            prover.wallet_id
        } else {
            challenger.wallet_id
        };
        let xfer = tmp.sign_tx(
            Network::Devnet,
            gh,
            1,
            None,
            Some(true),
            TxPayloadHead::QedTransfer {
                to_wallet,
                amount_lemma: 990_000_000,
                max_fee_lemma: 10_000_000,
                memo_opt: None,
            },
        );
        nodes[0]
            .submit_tx_envelope(TxEnvelope {
                header: xfer,
                blobs: Vec::new(),
            })
            .await
            .expect("transfer funding");
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    for n in &nodes {
        n.set_max_auto_height(2);
    }
    wait_all_height(&nodes, 2, Duration::from_secs(20)).await;
    for n in &nodes {
        n.set_max_auto_height(u64::MAX);
    }

    // -------------------------------------------------------------------------
    // Part A: Frivolous `0x02 PROOF_CHALLENGE (kind=1)` against a VALID proof
    //         -> automatic 5-node review panel MUST vote `DISMISSED` (verdict=3)
    //            with ZERO manual `submit_review_vote` calls!
    // -------------------------------------------------------------------------
    let valid_ref = nodes.iter().map(LiveP2pNode::latest_height).min().unwrap();
    let valid_src = "module\npublic theorem valid_auto_review : True := trivial\n";
    let valid_hdr = build_proof_submit_tx(
        &mut prover,
        Network::Devnet,
        gh,
        valid_ref,
        "SimAutoReview.ValidProof",
        "mathlib-v4.36.0",
        5,
        BTreeMap::new(),
        None,
        valid_src,
    );
    let valid_cid = valid_hdr.tx_cid();
    nodes[0]
        .submit_tx_envelope(TxEnvelope {
            header: valid_hdr,
            blobs: vec![encode_wire_zstd(valid_src.as_bytes()).unwrap()],
        })
        .await
        .expect("submit valid proof");

    let valid_deadline = Instant::now() + Duration::from_secs(20);
    while !nodes.iter().all(|n| n.has_stub_leaf(&valid_cid)) {
        if Instant::now() >= valid_deadline {
            let snap0 = nodes[0].metrics_snapshot().await;
            let heights: Vec<u64> = nodes.iter().map(LiveP2pNode::latest_height).collect();
            let pool = nodes[0].committee_for_tx_preview(valid_ref, &prover.wallet_id, 1, "mathlib-v4.36.0", 0);
            let b1_txs = nodes[0].get_block(1).map(|b| b.body.ledger_txs.len());
            let b2_txs = nodes[0].get_block(2).map(|b| b.body.ledger_txs.len());
            let mut commits = Vec::new();
            let mut proposes = Vec::new();
            for n in &nodes {
                let s = n.metrics_snapshot().await;
                commits.push(s.committee_commits_sent);
                proposes.push(s.committee_proposes_handled);
            }
            panic!(
                "valid proof did not finalize; heights={heights:?}, b1_txs={b1_txs:?}, b2_txs={b2_txs:?}, valid_ref={valid_ref}, pool={pool:?}, proposes={proposes:?}, commits={commits:?}, sealed={}, invalid_rec={}",
                snap0.committee_records_sealed, snap0.invalid_tx_records_rejected
            );
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    let chal_valid_hdr = build_challenge_tx(
        &mut challenger,
        Network::Devnet,
        gh,
        nodes.iter().map(LiveP2pNode::latest_height).min().unwrap(),
        1,
        valid_cid,
        "mathlib-v4.36.0",
        12 * LEMMA_PER_QED,
        50_000_000,
        b"",
    );
    nodes[0]
        .submit_tx_envelope(TxEnvelope {
            header: chal_valid_hdr,
            blobs: Vec::new(),
        })
        .await
        .expect("submit 0x02 challenge on valid proof");

    let case_id_dismissed = calc_case_id(&valid_cid, 0);
    let dismiss_deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if nodes.iter().all(|n| {
            n.get_case_leaf(&case_id_dismissed)
                .is_some_and(|c| c.status == CaseLeaf::STATUS_DISMISSED)
                && n.get_stub_leaf(&valid_cid)
                    .is_some_and(|s| s.status == StubLeaf::STATUS_CONFIRMED)
        }) {
            break;
        }
        assert!(
            Instant::now() < dismiss_deadline,
            "automatic review panel did not auto-DISMISS valid proof; case={:?}, stub={:?}",
            nodes[0].get_case_leaf(&case_id_dismissed).map(|c| c.status),
            nodes[0].get_stub_leaf(&valid_cid).map(|s| s.status),
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // -------------------------------------------------------------------------
    // Part B: Controlled Devnet fault-injection (`bogus_src` rejected by honest
    //         verifier, accepted by opt-in disposable nodes 6 & 7) using
    //         deterministic `select_committee` `seq_num` targeting (waiting 1
    //         block if `dynamic_proposer_pause` temporarily pauses one of our
    //         2 fault nodes at the current `block_ref`)
    //         -> automatic 5-node honest review panel MUST seal `UPHELD_COMMITTEE_LIE`
    //            (verdict=1), revoke `bogus_cid`, and slash ONLY nodes 6 & 7!
    // -------------------------------------------------------------------------
    let base_seq = prover.next_seq;
    let find_deadline = Instant::now() + Duration::from_secs(15);
    let (bogus_ref, target_seq) = loop {
        let cur_ref = nodes.iter().map(LiveP2pNode::latest_height).min().unwrap();
        if let Some(seq) = (base_seq..base_seq + 64).find(|&seq| {
            nodes[0]
                .committee_for_tx_preview(cur_ref, &prover.wallet_id, seq, "mathlib-v4.36.0", 0)
                .is_some_and(|(pool, _)| {
                    pool.contains(&fault_nids[0]) && pool.contains(&fault_nids[1])
                })
        }) {
            break (cur_ref, seq);
        }
        assert!(
            Instant::now() < find_deadline,
            "could not find a (block_ref, seq_num) targeting both disposable fault nodes"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    prover.next_seq = target_seq;

    let bogus_src = concat!(
        "module\n",
        "public theorem bogus_auto_review : True := by\n",
        "  let _ := \"@mock verdict=reject reject_kind=3\"\n",
        "  let _ := \"@devnet-fault-pass\"\n",
        "  sorry\n",
    );
    let bogus_hdr = build_proof_submit_tx(
        &mut prover,
        Network::Devnet,
        gh,
        bogus_ref,
        "SimAutoReview.BogusProof",
        "mathlib-v4.36.0",
        5,
        BTreeMap::new(),
        None,
        bogus_src,
    );
    let bogus_cid = bogus_hdr.tx_cid();
    nodes[0]
        .submit_tx_envelope(TxEnvelope {
            header: bogus_hdr,
            blobs: vec![encode_wire_zstd(bogus_src.as_bytes()).unwrap()],
        })
        .await
        .expect("submit bogus proof");

    let bogus_deadline = Instant::now() + Duration::from_secs(20);
    let bogus_stub = loop {
        if nodes.iter().all(|n| n.has_stub_leaf(&bogus_cid)) {
            break nodes[0].get_stub_leaf(&bogus_cid).unwrap();
        }
        assert!(
            Instant::now() < bogus_deadline,
            "forged 0x01 proof did not finalize via 2/3 fault-injected committee"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    };
    let mut expected_offenders = fault_nids.to_vec();
    expected_offenders.sort();
    assert_eq!(
        bogus_stub.signers_sorted, expected_offenders,
        "ONLY the 2 fault-injected nodes should have signed fake PASS (honest 3rd seat rejected!)"
    );

    let chal_bogus_hdr = build_challenge_tx(
        &mut challenger,
        Network::Devnet,
        gh,
        nodes.iter().map(LiveP2pNode::latest_height).min().unwrap(),
        1,
        bogus_cid,
        "mathlib-v4.36.0",
        12 * LEMMA_PER_QED,
        50_000_000,
        b"",
    );
    nodes[0]
        .submit_tx_envelope(TxEnvelope {
            header: chal_bogus_hdr,
            blobs: Vec::new(),
        })
        .await
        .expect("submit 0x02 challenge on bogus proof");

    let case_id_upheld = calc_case_id(&bogus_cid, 0);
    let upheld_deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if nodes[..6].iter().all(|n| {
            n.get_case_leaf(&case_id_upheld)
                .is_some_and(|c| c.status == CaseLeaf::STATUS_UPHELD_LIE)
                && n.get_stub_leaf(&bogus_cid)
                    .is_some_and(|s| s.status == StubLeaf::STATUS_REVOKED_UNSOUND)
                && n.is_node_revoked(&fault_nids[0])
                && n.is_node_revoked(&fault_nids[1])
        }) {
            break;
        }
        assert!(
            Instant::now() < upheld_deadline,
            "automatic review panel did not uphold & slash bogus proof; case={:?}, stub={:?}, rev6={}, rev7={}",
            nodes[0].get_case_leaf(&case_id_upheld).map(|c| c.status),
            nodes[0].get_stub_leaf(&bogus_cid).map(|s| s.status),
            nodes[0].is_node_revoked(&fault_nids[0]),
            nodes[0].is_node_revoked(&fault_nids[1]),
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Verify ZERO honest nodes (0..6) were revoked and all 6 honest nodes share bit-identical JMT roots!
    let r_end = nodes[0].state_roots();
    for (idx, n) in nodes[..6].iter().enumerate() {
        assert!(
            !nodes[0].is_node_revoked(&n.node_id()),
            "honest node {idx} must NEVER be revoked!"
        );
        assert_eq!(
            n.state_roots(),
            r_end,
            "honest node {idx} state roots diverged after automatic UPHELD_COMMITTEE_LIE ruling"
        );
    }

    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}
