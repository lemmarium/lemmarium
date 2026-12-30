use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, SIG_ALG_ED25519};
use lemmarium_protocol::executor::{BlockHistoryView, LipRegistry};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::types::{Network, RecoveryTuple, Vote};

use crate::bft::{BftAction, BftEngine, BftHeightConfig, BftStep};
use crate::storage::SqliteChainStore;
use crate::wal::{ConsensusWal, WalContext, WalError};

use super::{
    collect_prior_round_prevotes_for_relay, evaluate_round_clock, handle_bft_wal_result,
    rotate_wal_for_recovery_if_needed,
};

#[test]
fn round0_timeout_boundaries_respect_block_interval_and_ignition_reset() {
    let block_interval = Duration::from_secs(60);
    let round_timeout = Duration::from_secs(8);
    let t0 = Instant::now();

    // t = 59s: not yet ready for height, MUST NOT time out
    assert_eq!(
        evaluate_round_clock(
            0,
            t0 + Duration::from_secs(59),
            t0,
            t0,
            block_interval,
            round_timeout,
        ),
        (false, false)
    );
    // t = 60s: height becomes ready for proposal; round-0 clock starts NOW, MUST NOT time out!
    assert_eq!(
        evaluate_round_clock(
            0,
            t0 + Duration::from_secs(60),
            t0,
            t0,
            block_interval,
            round_timeout,
        ),
        (true, false)
    );
    // t = 60s + RTT (300ms): non-proposers receiving proposal across WAN MUST NOT time out!
    assert_eq!(
        evaluate_round_clock(
            0,
            t0 + Duration::from_millis(60_300),
            t0,
            t0,
            block_interval,
            round_timeout,
        ),
        (true, false)
    );
    // t = 67.9s: still inside 8s round-0 timeout window
    assert_eq!(
        evaluate_round_clock(
            0,
            t0 + Duration::from_millis(67_900),
            t0,
            t0,
            block_interval,
            round_timeout,
        ),
        (true, false)
    );
    // t = 68.1s: past 60s + 8s round-0 deadline -> MUST time out
    assert_eq!(
        evaluate_round_clock(
            0,
            t0 + Duration::from_millis(68_100),
            t0,
            t0,
            block_interval,
            round_timeout,
        ),
        (true, true)
    );

    // Ignition completed late at t = 90s (resetting `round_started_at = t0 + 90s`):
    // round 0 MUST receive a full 8s window AFTER ignition completes!
    let ignition_done = t0 + Duration::from_secs(90);
    assert_eq!(
        evaluate_round_clock(
            0,
            ignition_done + Duration::from_millis(7_900),
            t0,
            ignition_done,
            block_interval,
            round_timeout,
        ),
        (true, false)
    );
    assert_eq!(
        evaluate_round_clock(
            0,
            ignition_done + Duration::from_millis(8_100),
            t0,
            ignition_done,
            block_interval,
            round_timeout,
        ),
        (true, true)
    );

    // Round 1 (`r > 0`) uses exponential backoff `8s * 1.5 = 12s` directly from `round_started_at`
    let r1_start = t0 + Duration::from_secs(68);
    assert_eq!(
        evaluate_round_clock(
            1,
            r1_start + Duration::from_millis(11_900),
            t0,
            r1_start,
            block_interval,
            round_timeout,
        ),
        (true, false)
    );
    assert_eq!(
        evaluate_round_clock(
            1,
            r1_start + Duration::from_millis(12_100),
            t0,
            r1_start,
            block_interval,
            round_timeout,
        ),
        (true, true)
    );
}

#[test]
fn prior_round_prevote_relay_filters_and_deduplicates_on_round_advance() {
    let kps: Vec<AuthKeypair> = (0u8..4)
        .map(|i| AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x40 + i; 32]).unwrap())
        .collect();
    let mut witnesses: Vec<[u8; 32]> = kps
        .iter()
        .map(|kp| kp.public_key().derive_node_id())
        .collect();
    witnesses.sort_unstable();
    let mut witness_pubkeys = BTreeMap::new();
    for kp in &kps {
        witness_pubkeys.insert(kp.public_key().derive_node_id(), kp.public_key());
    }
    let ctx = [0xAA; 32];
    let cfg = BftHeightConfig {
        network: Network::Devnet,
        chain_context_hash: ctx,
        height: 1,
        witnesses: witnesses.clone(),
        witness_pubkeys,
        quorum: 3,
        enabled_sig_algs: vec![SIG_ALG_ED25519],
    };
    let self_kp = kps
        .iter()
        .find(|kp| kp.public_key().derive_node_id() == witnesses[0])
        .unwrap();
    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(witnesses[0], cfg, &wal);

    // Ingest two verified round-0 non-nil prevotes from peers before timing out to round 1
    let fake_hh = [0x77; 32];
    for peer_kp in kps.iter().filter(|kp| kp.public_key().derive_node_id() != witnesses[0]).take(2) {
        let mut v = Vote {
            block_height: 1,
            round: 0,
            header_hash_opt: Some(fake_hh),
            witness_id: peer_kp.public_key().derive_node_id(),
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: Vec::new(),
            },
        };
        let dig = v.prevote_digest(Network::Devnet, &ctx);
        v.sig = peer_kp.sign_deterministic(&dig).unwrap();
        let _ = eng.on_prevote(v, self_kp, &mut wal).unwrap();
    }

    let acts = eng.on_round_timeout(0, self_kp, &mut wal).unwrap();
    assert_eq!(eng.round, 1);

    let (targets, relay_votes) =
        collect_prior_round_prevotes_for_relay(&eng, witnesses[0], &acts);
    assert_eq!(targets.len(), 3);
    assert!(!targets.contains(&witnesses[0]));
    assert_eq!(relay_votes.len(), 2, "must relay peer round-0 prevotes while deduplicating our own broadcast NIL prevote");
    assert!(relay_votes.iter().all(|v| v.round == 0 && v.header_hash_opt == Some(fake_hh)));
    assert!(acts.iter().any(|a| matches!(a, BftAction::BroadcastPrevote(v) if v.witness_id == witnesses[0])));
}

#[test]
fn recovery_wal_rotation_only_rotates_on_registered_transition_height() {
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x51; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0x52; 32], b"bft-driver-rot").unwrap();
    let nid = kp.public_key().derive_node_id();
    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;

    let g_entry = GenesisGoalEntry {
        goal_id: "g0".into(),
        title: "Goal 0".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 1_000_000_000,
        statement_raw_bytes: b"def Goal0 : Prop := True\n".to_vec(),
    };
    let enc = lemmarium_protocol::cbor::CanonicalCbor::encode_canonical(&g_entry);
    let groot = merkle_root(&[(b"g0".as_slice(), enc.as_slice())]);
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x11; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x33; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x44; 32],
            is_archive: true,
        }],
        genesis_goals_merkle_root: groot,
        devnet_overrides: None,
    };
    let genesis_hash = genesis.genesis_hash();
    let mut store =
        SqliteChainStore::open_in_memory(&genesis, &[g_entry], params, LipRegistry::new())
            .unwrap();

    let old_ctx = WalContext {
        network: Network::Devnet,
        genesis_hash,
        chain_context_hash: genesis_hash,
        node_id: nid,
    };
    let mut wal = ConsensusWal::in_memory_bound(old_ctx);

    // No recovery registered -> MUST NOT rotate
    assert!(
        !rotate_wal_for_recovery_if_needed(&store, &mut wal, Network::Devnet, genesis_hash, nid, 1)
            .unwrap()
    );
    assert_eq!(wal.context().unwrap().chain_context_hash, genesis_hash);

    // Register a valid 4-seed recovery (`SPEC-01:396`) at halt_block = 0 -> height 1 is a recovery transition!
    let halt_meta = store.block_meta(0).unwrap();
    let mut recovery_seeds = vec![GenesisSeed {
        auth_pubkey: kp.public_key(),
        seed_pubkey: bls.public_key(),
        reward_wallet: [0x44; 32],
        is_archive: true,
    }];
    for extra in 1u8..4 {
        let ekp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x70 + extra; 32]).unwrap();
        let ebls = BlsSecretKey::keygen_ietf(&[0x80 + extra; 32], b"wal-rot-extra").unwrap();
        recovery_seeds.push(GenesisSeed {
            auth_pubkey: ekp.public_key(),
            seed_pubkey: ebls.public_key(),
            reward_wallet: [0x44 + extra; 32],
            is_archive: true,
        });
    }
    recovery_seeds.sort_by_key(GenesisSeed::node_id);
    let rec = RecoveryTuple {
        version: 1,
        network: Network::Devnet,
        prev_chain_hash: genesis_hash,
        halt_block: 0,
        halt_block_hash: halt_meta.header_hash,
        recovery_seeds,
    };
    let expected_new_ctx = rec.recovery_hash();
    store.register_recovery(rec).unwrap();

    // Non-transition height 2 does not match `halt_block + 1`
    assert!(
        !rotate_wal_for_recovery_if_needed(&store, &mut wal, Network::Devnet, genesis_hash, nid, 2)
            .unwrap()
    );
    // Exact recovery transition height 1 rotates WAL context cleanly!
    assert!(
        rotate_wal_for_recovery_if_needed(&store, &mut wal, Network::Devnet, genesis_hash, nid, 1)
            .unwrap()
    );
    assert_eq!(wal.context().unwrap().chain_context_hash, expected_new_ctx);
}

#[test]
fn handle_bft_wal_result_records_safety_halt_reason_fail_closed() {
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x61; 32]).unwrap();
    let nid = kp.public_key().derive_node_id();
    let mut witness_pubkeys = BTreeMap::new();
    witness_pubkeys.insert(nid, kp.public_key());
    let cfg = BftHeightConfig {
        network: Network::Devnet,
        chain_context_hash: [0xBB; 32],
        height: 7,
        witnesses: vec![nid],
        witness_pubkeys,
        quorum: 1,
        enabled_sig_algs: vec![SIG_ALG_ED25519],
    };
    let wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(nid, cfg, &wal);
    assert_ne!(eng.step, BftStep::SafetyHalted);
    assert!(eng.safety_halt_reason().is_none());

    let acts = handle_bft_wal_result(&mut eng, Err(WalError::Io("disk full".into())));
    assert_eq!(acts, vec![BftAction::SafetyHalt("consensus WAL failure")]);
    assert_eq!(eng.step, BftStep::SafetyHalted);
    let reason = eng
        .safety_halt_reason()
        .expect("safety_halt_reason MUST be recorded on WAL failure");
    assert!(
        reason.contains("disk full"),
        "expected concrete WAL error in reason, got: {reason}"
    );
}

#[tokio::test]
async fn audit_18_pre_prune_upgrade_preserves_servable_shards_on_commit() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use iroh::SecretKey;
    use iroh::address_lookup::memory::MemoryLookup;
    use lemmarium_crypto::{SIG_ALG_ML_DSA_44, sha256};
    use lemmarium_protocol::cbor::CanonicalCbor;
    use lemmarium_protocol::executor::{
        bls_seed_reveal_digest, build_candidate_block, select_witnesses,
    };
    use lemmarium_protocol::fec::s2d_fec_params;
    use lemmarium_protocol::types::{
        Block, BlockBody, BlockShardPush, FinalityCert, TxHeader, TxPayloadHead,
    };

    use crate::p2p::s2d::{ShardIngestOutcome, build_announce_and_shards};

    use super::super::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
    use super::finalize_and_commit_block;

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x71; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0x72; 32], b"audit-18-test").unwrap();
    let iroh_sk = SecretKey::from_bytes(&[0x73; 32]);
    let nid = kp.public_key().derive_node_id();

    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x18; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x44; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x18; 32],
            is_archive: true,
        }],
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };
    let gh = genesis.genesis_hash();

    let node = LiveP2pNode::start(
        LiveNodeConfig {
            genesis,
            genesis_goals: vec![],
            params: params.clone(),
            lips: LipRegistry::new(),
            auth_keypair: AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x71; 32]).unwrap(),
            bls_secret: bls.clone(),
            iroh_secret: iroh_sk,
            is_archive: false,
            data_dir: None,
            round_timeout: Duration::from_secs(5),
            block_interval: Duration::from_secs(5),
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
    .expect("start single-node devnet");

    // Build > 256 KiB valid Block #1 (`75` ML-DSA-44 airdrops ≈ 290 KiB -> `fec_scheme = 1, k = 2, r = 1`, 3 shards).
    let mut ledger_txs = Vec::new();
    for j in 0..75u64 {
        let wkp =
            AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &sha256(&j.to_be_bytes())).unwrap();
        let wpk = wkp.public_key();
        let mut tx = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: gh,
            sender: wpk.derive_wallet_id(),
            sender_pubkey_opt: Some(wpk),
            seq_num: 1,
            block_ref: 0,
            payload_head: TxPayloadHead::DevnetAirdrop {
                recipient: sha256(&[b"r-".as_slice(), &j.to_be_bytes()].concat()),
            },
            sig: wkp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let cid = tx.tx_cid();
        tx.sig = wkp.sign_deterministic(&cid).unwrap();
        ledger_txs.push(tx);
    }
    let body = BlockBody {
        ledger_txs,
        ..Default::default()
    };
    assert!(
        body.encode_canonical().len() > 262_144,
        "test block body must exceed 256 KiB multi-shard RS-FEC threshold"
    );

    let blk1 = {
        let core = node.inner.core.lock().unwrap();
        let prev_meta = core.store.block_meta(0).unwrap();
        let roster = core.store.roster_at(0).unwrap();
        let witnesses = select_witnesses(&roster, &prev_meta.next_block_seed, 1, &params);
        assert_eq!(witnesses, vec![nid]);
        let reveal = bls.sign_pop(&bls_seed_reveal_digest(
            Network::Devnet,
            &gh,
            1,
            &prev_meta.next_block_seed,
        ));
        let empty_recs = BTreeMap::new();
        let (hdr, built_body, _) = build_candidate_block(
            &core.store,
            &core.store,
            &core.lips,
            1,
            nid,
            0,
            1_700_000_060,
            reveal,
            body,
            &empty_recs,
            false,
        )
        .unwrap();
        let hh = hdr.header_hash();
        let mut v = Vote {
            block_height: 1,
            round: 0,
            header_hash_opt: Some(hh),
            witness_id: nid,
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let dig = v.precommit_digest(Network::Devnet, &gh);
        v.sig = kp.sign_deterministic(&dig).unwrap();
        Block {
            header: hdr,
            body: built_body,
            finality_cert: FinalityCert {
                round: 0,
                precommits: vec![(nid, v.sig)],
            },
        }
    };
    let hh = blk1.header.header_hash();

    // Register verified `0x82` announce + ONLY shard 0 (1 of k=2 needed -> incomplete assembly,
    // simulating a relay that received partial shards before catching up via `0x74` fallback!).
    let (ann, expected_shards) =
        build_announce_and_shards(&blk1, nid, &kp, Network::Devnet, &gh).unwrap();
    assert!(ann.inline_body_opt.is_none());
    assert_eq!(expected_shards.len(), 3, "expected k=2, r=1 (3 shards)");
    let fec = s2d_fec_params(ann.body_cbor_len as usize).unwrap();
    {
        let mut core = node.inner.core.lock().unwrap();
        core.s2d.on_verified_announce(ann, fec).unwrap();
        let push0 = BlockShardPush {
            block_height: 1,
            header_hash: hh,
            shard_index: 0,
            shard_bytes: expected_shards[0].clone(),
            announce_opt: None,
        };
        let ingest = core.s2d.on_shard_push(nid, &push0).unwrap();
        assert!(matches!(ingest, ShardIngestOutcome::StoredNew { .. }));
        assert!(core.s2d.has_active_inflight());
        assert!(core.s2d.get_shard(1, &hh, 0).is_some());
        assert!(core.s2d.get_shard(1, &hh, 1).is_none());
        assert!(core.s2d.get_shard(1, &hh, 2).is_none());
    }

    // Commit via `finalize_and_commit_block` (the exact `0x74` fallback commit path):
    // `#18` MUST upgrade via `mark_completed_before_prune` BEFORE `prune_committed_through(1)`!
    assert!(
        finalize_and_commit_block(&node.inner, &blk1),
        "finalize_and_commit_block must commit Block #1"
    );
    assert_eq!(node.latest_height(), 1);

    {
        let core = node.inner.core.lock().unwrap();
        assert!(
            !core.s2d.has_active_inflight(),
            "committed height 1 must no longer be tracked as incomplete"
        );
        for (idx, expected) in expected_shards.iter().enumerate() {
            let got = core.s2d.get_shard(1, &hh, idx as u8);
            assert_eq!(
                got.as_deref(),
                Some(expected.as_slice()),
                "shard {idx} MUST be upgraded and preserved servable after commit+prune (#18)"
            );
        }
    }

    node.shutdown().await;
}
