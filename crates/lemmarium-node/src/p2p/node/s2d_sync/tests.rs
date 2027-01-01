use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use iroh::address_lookup::memory::MemoryLookup;
use iroh::{EndpointAddr, SecretKey, TransportAddr};
use lemmarium_crypto::{AuthKeypair, BlsSecretKey, NodeId, SIG_ALG_ED25519};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{
    BlockHistoryView, LipRegistry, apply_block, bls_seed_reveal_digest, build_candidate_block,
    select_witnesses,
};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::types::{Block, BlockBody, FinalityCert, Network, Vote};

use super::{
    FallbackInFlightGuard, PullBlocksOptions, PullBlocksStatus, S2D_FALLBACK_PEER_RESPONSE_TIMEOUT,
    S2D_FALLBACK_TOTAL_DEADLINE, SyncOutcome, pull_blocks_via_0x74_with_options,
};
use crate::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};

struct TestKeys {
    auth_seed: [u8; 32],
    auth: AuthKeypair,
    bls: BlsSecretKey,
    iroh: SecretKey,
}

impl TestKeys {
    fn clone_auth(&self) -> AuthKeypair {
        AuthKeypair::from_seed(SIG_ALG_ED25519, &self.auth_seed).unwrap()
    }
}

fn make_keys(tag: u8) -> TestKeys {
    let mut s_auth = [0u8; 32];
    s_auth[0] = tag;
    s_auth[1] = 0xE1;
    let mut s_bls = [0u8; 32];
    s_bls[0] = tag;
    s_bls[1] = 0xE2;
    let mut s_iroh = [0u8; 32];
    s_iroh[0] = tag;
    s_iroh[1] = 0xE3;
    TestKeys {
        auth_seed: s_auth,
        auth: AuthKeypair::from_seed(SIG_ALG_ED25519, &s_auth).unwrap(),
        bls: BlsSecretKey::keygen_ietf(&s_bls, b"worker-2e-test").unwrap(),
        iroh: SecretKey::from_bytes(&s_iroh),
    }
}

fn make_genesis(
    keys: &[TestKeys],
    goals: &[GenesisGoalEntry],
    seed_byte: u8,
) -> GenesisConfig {
    let encoded_goals: Vec<(Vec<u8>, Vec<u8>)> = goals
        .iter()
        .map(|g| (g.goal_id.as_bytes().to_vec(), g.encode_canonical()))
        .collect();
    let goal_refs: Vec<(&[u8], &[u8])> = encoded_goals
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let mut genesis_seeds: Vec<GenesisSeed> = keys
        .iter()
        .enumerate()
        .map(|(idx, k)| GenesisSeed {
            auth_pubkey: k.auth.public_key(),
            seed_pubkey: k.bls.public_key(),
            reward_wallet: [idx as u8 + 1; 32],
            is_archive: true,
        })
        .collect();
    genesis_seeds.sort_by_key(GenesisSeed::node_id);
    GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [seed_byte; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x22; 32],
        genesis_seeds,
        genesis_goals_merkle_root: merkle_root(&goal_refs),
        devnet_overrides: None,
    }
}

fn make_cfg(
    genesis: GenesisConfig,
    goals: Vec<GenesisGoalEntry>,
    params: ProtocolParams,
    keys: &TestKeys,
    static_lookup: MemoryLookup,
) -> LiveNodeConfig {
    LiveNodeConfig {
        genesis,
        genesis_goals: goals,
        params,
        lips: LipRegistry::new(),
        auth_keypair: keys.clone_auth(),
        bls_secret: keys.bls.clone(),
        iroh_secret: keys.iroh.clone(),
        is_archive: true,
        data_dir: None,
        round_timeout: Duration::from_secs(5),
        block_interval: Duration::from_secs(60),
        auto_produce_blocks: false,
        max_auto_height: 0,
        byzantine: ByzantineMode::Honest,
        transport: P2pTransportMode::Udp {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            static_lookup,
        },
    }
}

fn build_signed_block(
    node: &LiveP2pNode,
    all_keys: &[TestKeys],
    timestamp_utc: u64,
) -> Block {
    let core = node.inner.core.lock().unwrap();
    let h = core.store.latest_height() + 1;
    let prev_meta = core.store.block_meta(h - 1).unwrap();
    let ctx = core.store.active_chain_hash(h);
    let roster = core.store.roster_at(h - 1).unwrap();
    let params = core.store.params_at(h);
    let witnesses = select_witnesses(&roster, &prev_meta.next_block_seed, h, &params);
    let proposer_id = witnesses[0];
    let proposer_keys = all_keys
        .iter()
        .find(|k| k.auth.public_key().derive_node_id() == proposer_id)
        .expect("proposer keys");
    let reveal = proposer_keys.bls.sign_pop(&bls_seed_reveal_digest(
        node.inner.network,
        &ctx,
        h,
        &prev_meta.next_block_seed,
    ));
    let empty_recs = BTreeMap::new();
    let (hdr, built_body, _) = build_candidate_block(
        &core.store,
        &core.store,
        &core.lips,
        h,
        proposer_id,
        0,
        timestamp_utc,
        reveal,
        BlockBody::default(),
        &empty_recs,
        false,
    )
    .unwrap();
    let _ = apply_block(
        &core.store,
        &core.store,
        &core.lips,
        &hdr,
        &built_body,
        &empty_recs,
    )
    .unwrap();
    let hh = hdr.header_hash();
    let mut precommits = Vec::new();
    for w in &witnesses {
        let k = all_keys
            .iter()
            .find(|k| k.auth.public_key().derive_node_id() == *w)
            .unwrap();
        let v = Vote {
            block_height: h,
            round: 0,
            header_hash_opt: Some(hh),
            witness_id: *w,
            sig: k.auth.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let dig = v.precommit_digest(node.inner.network, &ctx);
        let sig = k.auth.sign_deterministic(&dig).unwrap();
        precommits.push((*w, sig));
    }
    precommits.sort_by_key(|(nid, _)| *nid);
    Block {
        header: hdr,
        body: built_body,
        finality_cert: FinalityCert {
            round: 0,
            precommits,
        },
    }
}

#[tokio::test]
async fn audit_17_sync_outcome_and_multi_peer_genesis_fallback_past_corrupt_peer() {
    let keys: Vec<TestKeys> = (10..15).map(make_keys).collect();
    let mut params = ProtocolParams::devnet_v1();
    params.lease_expiry_blocks = 200;
    let goals = vec![GenesisGoalEntry {
        goal_id: "g-sync-17".into(),
        title: "Audit #17 Sync Goal".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 5 * LEMMA_PER_QED,
        statement_raw_bytes: b"def SyncGoal17 : Prop := True\n".to_vec(),
    }];
    let genesis = make_genesis(&keys[..4], &goals, 0x17);
    let lookup = MemoryLookup::new();

    let healthy = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            goals.clone(),
            params.clone(),
            &keys[0],
            lookup.clone(),
        ),
        vec![],
    )
    .await
    .unwrap();
    let corrupt = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            goals.clone(),
            params.clone(),
            &keys[1],
            lookup.clone(),
        ),
        vec![],
    )
    .await
    .unwrap();
    let header_only = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            goals.clone(),
            params.clone(),
            &keys[2],
            lookup.clone(),
        ),
        vec![],
    )
    .await
    .unwrap();
    let client = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            goals.clone(),
            params.clone(),
            &keys[3],
            lookup.clone(),
        ),
        vec![],
    )
    .await
    .unwrap();
    let client2 = LiveP2pNode::start(
        make_cfg(genesis, goals, params, &keys[4], lookup.clone()),
        vec![],
    )
    .await
    .unwrap();

    for n in [&healthy, &corrupt, &header_only, &client, &client2] {
        lookup.add_endpoint_info(n.endpoint_addr());
    }

    // Seed 2 valid finalized blocks on `healthy` (and export a h=2 header-only snapshot for `header_only`)
    let b1 = build_signed_block(&healthy, &keys[..4], 1_700_000_001);
    healthy.seed_finalized_block_s2d(b1.clone()).await.unwrap();
    corrupt.seed_finalized_block_s2d(b1).await.unwrap();
    let b2 = build_signed_block(&healthy, &keys[..4], 1_700_000_061);
    healthy.seed_finalized_block_s2d(b2.clone()).await.unwrap();
    corrupt.seed_finalized_block_s2d(b2).await.unwrap();
    assert_eq!(healthy.latest_height(), 2);

    // Corrupt `corrupt`'s genesis_goals_zstd so its 0x75 genesis page fails verification!
    corrupt.inner.core.lock().unwrap().genesis_goals_zstd = vec![0xDE, 0xAD, 0xBE, 0xEF];

    // Import h=2 snapshot into `header_only` (it has height=2, but get_block(1) == None!)
    let (snap_manifest, snap_chunks) = healthy.export_snapshot(65_536).unwrap();
    let snap_sha = snap_manifest.manifest_sha256();
    header_only
        .import_snapshot(&snap_manifest, &snap_sha, &snap_chunks)
        .unwrap();
    assert_eq!(header_only.latest_height(), 2);
    assert!(header_only.get_block(1).is_none());

    // 1. Empty peer list -> `NoPeersAvailable` (and legacy API returns `Err`)
    assert_eq!(
        client.sync_blocks_tail_detailed(&[]).await,
        SyncOutcome::NoPeersAvailable { height: 0 }
    );
    assert_eq!(
        client.sync_from_genesis_full_detailed(&[]).await,
        Ok(SyncOutcome::NoPeersAvailable { height: 0 })
    );
    assert!(client.sync_blocks_tail(&[]).await.is_err());

    // 2. Unreachable/unknown peer -> `AllPeersBusyOrFailed` (tail) and `Err` (genesis)
    let unknown_peer: NodeId = [0x99; 32];
    assert!(matches!(
        client.sync_blocks_tail_detailed(&[unknown_peer]).await,
        SyncOutcome::AllPeersBusyOrFailed { height: 0, .. }
    ));
    assert!(
        client
            .sync_from_genesis_full_detailed(&[unknown_peer])
            .await
            .is_err()
    );

    // 3. Corrupt FIRST peer + Healthy SECOND peer -> falls back past corrupt peer, hard-bans it,
    //    verifies genesis page & syncs all blocks from healthy peer!
    client
        .connect_peer(corrupt.node_id(), corrupt.endpoint_id())
        .await
        .unwrap();
    client
        .connect_peer(healthy.node_id(), healthy.endpoint_id())
        .await
        .unwrap();
    // Give `corrupt` a strictly higher pre-sync score + low RTT so `rank_peers_for_pull`
    // deterministically tries `corrupt` FIRST before falling back to `healthy`!
    {
        let now = Instant::now();
        let mut core = client.inner.core.lock().unwrap();
        core.peer_scores
            .record_block_delivered(corrupt.node_id(), true, Some(1.0), now);
        let ranked_before = super::rank_peers_for_pull_locked(
            &mut core,
            &[corrupt.node_id(), healthy.node_id()],
            now,
        );
        assert_eq!(
            ranked_before.first().copied(),
            Some(corrupt.node_id()),
            "corrupt peer must be ranked first so genesis fallback is genuinely exercised"
        );
    }
    let res = client
        .sync_from_genesis_full_detailed(&[corrupt.node_id(), healthy.node_id()])
        .await
        .expect("genesis sync must fall back past corrupt first peer to healthy second peer");
    assert_eq!(
        res,
        SyncOutcome::Advanced {
            from: 0,
            to: 2,
            reached_peer_tip: true,
        }
    );
    assert_eq!(client.latest_height(), 2);
    assert_eq!(client.state_roots(), healthy.state_roots());
    {
        let core = client.inner.core.lock().unwrap();
        assert!(
            core.peer_scores
                .is_hard_banned(Some(&corrupt.node_id()), None, Instant::now()),
            "corrupt genesis peer must be hard-banned in PeerScoreTable"
        );
        assert!(
            core.peer_scores
                .score_of(&healthy.node_id(), true, Instant::now())
                > 0.0,
            "healthy peer must gain positive score after valid sync delivery"
        );
    }

    // 4. Already at tip -> `UpToDate { height: 2 }` and legacy `Ok(2)`
    assert_eq!(
        client
            .sync_blocks_tail_detailed(&[healthy.node_id()])
            .await,
        SyncOutcome::UpToDate { height: 2 }
    );
    assert_eq!(
        client.sync_blocks_tail(&[healthy.node_id()]).await.unwrap(),
        2
    );

    // 5. Header-only checkpoint peer at height 2 -> `AllPeersBusyOrFailed` (NOT `UpToDate`!)
    client2
        .connect_peer(header_only.node_id(), header_only.endpoint_id())
        .await
        .unwrap();
    let hdr_only_res = client2
        .sync_from_genesis_full_detailed(&[header_only.node_id()])
        .await
        .expect("genesis page itself is valid on header-only peer");
    assert!(
        matches!(
            hdr_only_res,
            SyncOutcome::AllPeersBusyOrFailed { height: 0, .. }
        ),
        "header-only peer must yield AllPeersBusyOrFailed rather than UpToDate: {hdr_only_res:?}"
    );
    assert!(
        client2
            .sync_from_genesis_full(&[header_only.node_id()])
            .await
            .is_err()
    );

    for n in [healthy, corrupt, header_only, client, client2] {
        n.shutdown().await;
    }
}

#[tokio::test]
async fn audit_19_single_block_fallback_early_exit_and_raii_guard_cleanup() {
    let keys: Vec<TestKeys> = (20..22).map(make_keys).collect();
    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    params.lease_expiry_blocks = 200;
    let genesis = make_genesis(&keys[..1], &[], 0x19);
    let lookup = MemoryLookup::new();

    let peer = LiveP2pNode::start(
        make_cfg(genesis.clone(), vec![], params.clone(), &keys[0], lookup.clone()),
        vec![],
    )
    .await
    .unwrap();
    let client = LiveP2pNode::start(
        make_cfg(genesis, vec![], params, &keys[1], lookup.clone()),
        vec![],
    )
    .await
    .unwrap();
    lookup.add_endpoint_info(peer.endpoint_addr());
    lookup.add_endpoint_info(client.endpoint_addr());

    // Seed 3 blocks on `peer`
    for i in 1u64..=3 {
        let b = build_signed_block(&peer, &keys[..1], 1_700_000_000 + i * 60);
        peer.seed_finalized_block_s2d(b).await.unwrap();
    }
    assert_eq!(peer.latest_height(), 3);

    // 1. RAII `FallbackInFlightGuard` unconditionally clears `fallback_in_flight` on drop!
    {
        let now = Instant::now();
        let mut core = client.inner.core.lock().unwrap();
        core.s2d.mark_fallback_started(1, now);
        assert!(core.s2d.is_fallback_in_flight(1, now));
    }
    {
        let _guard = FallbackInFlightGuard::new(client.inner.clone(), 1);
        assert!(
            client
                .inner
                .core
                .lock()
                .unwrap()
                .s2d
                .is_fallback_in_flight(1, Instant::now())
        );
    }
    assert!(
        !client
            .inner
            .core
            .lock()
            .unwrap()
            .s2d
            .is_fallback_in_flight(1, Instant::now()),
        "FallbackInFlightGuard must clear fallback_in_flight on Drop"
    );

    // 2. Targeted 1-block fallback (`max_count = 1`) commits strictly 1 block (`h = 1`),
    //    leaving heights 2..=3 for normal pagination!
    client
        .connect_peer(peer.node_id(), peer.endpoint_id())
        .await
        .unwrap();
    let report_1 = pull_blocks_via_0x74_with_options(
        client.inner.clone(),
        &[peer.node_id()],
        1,
        1,
        PullBlocksOptions {
            preserve_caller_order: true,
            stop_if_committed_height: Some(1),
            overall_deadline: Some(Instant::now() + S2D_FALLBACK_TOTAL_DEADLINE),
            per_peer_response_timeout: S2D_FALLBACK_PEER_RESPONSE_TIMEOUT,
        },
    )
    .await;
    assert_eq!(report_1.status, PullBlocksStatus::Committed);
    assert_eq!(
        client.latest_height(),
        1,
        "1-block S2d fallback must commit strictly 1 block (SPEC-01:565)"
    );

    // 3. Register a silent blackhole UDP peer that would normally block connect for 5s.
    let blackhole_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let blackhole_addr = blackhole_sock.local_addr().unwrap();
    let blackhole_ep = SecretKey::from_bytes(&[0xBBu8; 32]).public();
    let blackhole_nid: NodeId = [0xBBu8; 32];
    lookup.add_endpoint_info(EndpointAddr::from_parts(
        blackhole_ep,
        [TransportAddr::Ip(blackhole_addr)],
    ));
    client
        .register_known_endpoint(blackhole_nid, blackhole_ep)
        .await;

    // Already-committed early exit (`h = 1` already committed!) MUST skip blackhole immediately!
    let t_early = Instant::now();
    let report_early = pull_blocks_via_0x74_with_options(
        client.inner.clone(),
        &[blackhole_nid, peer.node_id()],
        1,
        1,
        PullBlocksOptions {
            preserve_caller_order: true,
            stop_if_committed_height: Some(1),
            overall_deadline: Some(Instant::now() + S2D_FALLBACK_TOTAL_DEADLINE),
            per_peer_response_timeout: S2D_FALLBACK_PEER_RESPONSE_TIMEOUT,
        },
    )
    .await;
    assert_eq!(report_early.status, PullBlocksStatus::AlreadyCommitted);
    assert!(
        t_early.elapsed() < Duration::from_millis(250),
        "already-committed fallback must exit immediately without dialing peers, took {:?}",
        t_early.elapsed()
    );

    // 4. Overall deadline strictly bounds an unreachable fallback task!
    let t_dl = Instant::now();
    let report_dl = pull_blocks_via_0x74_with_options(
        client.inner.clone(),
        &[blackhole_nid],
        2,
        1,
        PullBlocksOptions {
            preserve_caller_order: true,
            stop_if_committed_height: Some(2),
            overall_deadline: Some(Instant::now() + Duration::from_millis(250)),
            per_peer_response_timeout: Duration::from_millis(250),
        },
    )
    .await;
    assert_eq!(report_dl.status, PullBlocksStatus::Failed);
    assert!(
        t_dl.elapsed() < Duration::from_secs(1),
        "overall fallback deadline must bound unreachable peer waits, took {:?}",
        t_dl.elapsed()
    );
    // Verify timeout was recorded in PeerScoreTable
    {
        let core = client.inner.core.lock().unwrap();
        let health = core
            .peer_scores
            .get(&blackhole_nid)
            .expect("blackhole peer timeout must be recorded in PeerScoreTable");
        assert!(health.consecutive_failures >= 1);
    }
    // Keep `sync_recheck_needed` observable and ensure blackhole socket stays alive through test
    let _ = client.inner.sync_recheck_needed.load(Ordering::Acquire);
    drop(blackhole_sock);

    peer.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn batched_0x74_page_sync_commits_25_blocks_and_releases_peer_slot_immediately() {
    let keys: Vec<TestKeys> = (1..=4).map(make_keys).collect();
    let mut genesis = make_genesis(&keys, &[], 0x44);
    for seed in &mut genesis.genesis_seeds {
        seed.is_archive = false;
    }
    let mut params = ProtocolParams::devnet_v1();
    params.blocks_per_epoch = 60;

    let lookup = MemoryLookup::new();
    let peer = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            Vec::new(),
            params.clone(),
            &keys[0],
            lookup.clone(),
        ),
        Vec::new(),
    )
    .await
    .unwrap();
    let client = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            Vec::new(),
            params.clone(),
            &keys[1],
            lookup.clone(),
        ),
        Vec::new(),
    )
    .await
    .unwrap();

    lookup.add_endpoint_info(peer.endpoint_addr());
    lookup.add_endpoint_info(client.endpoint_addr());
    client
        .register_known_endpoint(peer.node_id(), peer.endpoint_id())
        .await;
    peer.register_known_endpoint(client.node_id(), client.endpoint_id())
        .await;

    // Produce 25 finalized blocks on peer (> old 16-block page size)
    for h in 1..=25u64 {
        let blk = build_signed_block(&peer, &keys, 1_700_000_000 + h * 60);
        assert!(crate::p2p::node::bft_driver::finalize_and_commit_block(
            &peer.inner,
            &blk
        ));
    }
    assert_eq!(peer.latest_height(), 25);

    // 1. Single lagging `0x74` page pull (64 blocks/page) must commit all 25 blocks in ONE pass
    //    and immediately drain/drop `recv` so peer's single `block_sync_sem` permit is released!
    let report = pull_blocks_via_0x74_with_options(
        client.inner.clone(),
        &[peer.node_id()],
        1,
        super::block_pull::LAGGING_BLOCK_SYNC_PAGE_SIZE,
        PullBlocksOptions::default(),
    )
    .await;
    assert_eq!(report.status, PullBlocksStatus::Committed);
    assert_eq!(client.latest_height(), 25);
    assert_eq!(
        client.inner.core.lock().unwrap().store.current_roots(),
        peer.inner.core.lock().unwrap().store.current_roots()
    );

    // 2. Verify draining/dropping `recv` released `peer`'s single `roster_block_sync_sem`
    //    permit promptly (well under the 3s/15s `send.stopped()` fallback timeout) AND that
    //    a follow-up pull commits 26..=30 cleanly!
    let t_release = Instant::now();
    while peer.inner.roster_block_sync_sem.available_permits() == 0
        && t_release.elapsed() < Duration::from_secs(1)
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        peer.inner.roster_block_sync_sem.available_permits(),
        1,
        "peer's single 0x74 upload permit must release immediately once client drains/drops recv"
    );

    for h in 26..=30u64 {
        let blk = build_signed_block(&peer, &keys, 1_700_000_000 + h * 60);
        assert!(crate::p2p::node::bft_driver::finalize_and_commit_block(
            &peer.inner,
            &blk
        ));
    }
    let t2 = Instant::now();
    let mut report2 = pull_blocks_via_0x74_with_options(
        client.inner.clone(),
        &[peer.node_id()],
        26,
        super::block_pull::LAGGING_BLOCK_SYNC_PAGE_SIZE,
        PullBlocksOptions::default(),
    )
    .await;
    if report2.status == PullBlocksStatus::Busy {
        // Background gossip-triggered `0x74` pull on `client` may race on the same 1-permit slot.
        tokio::time::sleep(Duration::from_millis(100)).await;
        if client.latest_height() < 30 {
            report2 = pull_blocks_via_0x74_with_options(
                client.inner.clone(),
                &[peer.node_id()],
                client.latest_height() + 1,
                super::block_pull::LAGGING_BLOCK_SYNC_PAGE_SIZE,
                PullBlocksOptions::default(),
            )
            .await;
        }
    }
    assert!(
        client.latest_height() == 30
            || matches!(
                report2.status,
                PullBlocksStatus::Committed | PullBlocksStatus::AlreadyCommitted
            ),
        "follow-up 0x74 pull must reach height 30 cleanly: height={}, status={:?}, err={:?}",
        client.latest_height(),
        report2.status,
        report2.last_error
    );
    assert_eq!(client.latest_height(), 30);
    assert!(
        t2.elapsed() < Duration::from_secs(2),
        "follow-up 0x74 pull should complete without 3s FIN stall, took {:?}",
        t2.elapsed()
    );

    peer.shutdown().await;
    client.shutdown().await;
}
