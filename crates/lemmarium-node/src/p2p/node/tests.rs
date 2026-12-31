use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use iroh::SecretKey;
use iroh::address_lookup::memory::MemoryLookup;
use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::executor::{
    BlockHistoryView, LipRegistry, apply_block, bls_seed_reveal_digest, build_candidate_block,
    select_witnesses,
};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::types::{
    Block, BlockBody, FinalityCert, Network, TAG_BLOCK_FINALIZED_ANNOUNCE, Vote,
};

use crate::archive::{MAX_GENESIS_GOALS_ZSTD_BYTES, decode_genesis_goals_zstd};
use crate::bft::BftStep;
use crate::p2p::s2d::build_announce_and_shards;
use crate::wal::WAL_STEP_PREVOTE;

use super::{
    ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode, committee_disputes, s2d_sync,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_node_dir(tag: &str) -> PathBuf {
    let n = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "lemmarium_node_1e_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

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
    s_auth[1] = 0xA1;
    let mut s_bls = [0u8; 32];
    s_bls[0] = tag;
    s_bls[1] = 0xB2;
    let mut s_iroh = [0u8; 32];
    s_iroh[0] = tag;
    s_iroh[1] = 0xC3;
    TestKeys {
        auth_seed: s_auth,
        auth: AuthKeypair::from_seed(SIG_ALG_ED25519, &s_auth).unwrap(),
        bls: BlsSecretKey::keygen_ietf(&s_bls, b"worker-1e-test").unwrap(),
        iroh: SecretKey::from_bytes(&s_iroh),
    }
}

fn make_genesis(
    network: Network,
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
        network,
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
    data_dir: Option<PathBuf>,
    static_lookup: MemoryLookup,
    auto_max_height: Option<u64>,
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
        data_dir,
        round_timeout: Duration::from_millis(800),
        block_interval: Duration::from_millis(50),
        auto_produce_blocks: auto_max_height.is_some(),
        max_auto_height: auto_max_height.unwrap_or(0),
        byzantine: ByzantineMode::Honest,
        transport: P2pTransportMode::Udp {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            static_lookup,
        },
    }
}

fn build_signed_block_for_height(
    node: &LiveP2pNode,
    all_keys: &[TestKeys],
    body: BlockBody,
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
        body,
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
async fn audit_06_21_dir_lock_and_bound_wal_context_enforcement() {
    let dir = temp_node_dir("dirlock_wal");
    let keys0 = make_keys(1);
    let keys1 = make_keys(2);
    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    let genesis = make_genesis(Network::Devnet, std::slice::from_ref(&keys0), &[], 0x11);

    let node1 = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            vec![],
            params.clone(),
            &keys0,
            Some(dir.clone()),
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .expect("first node acquires exclusive DataDirLock");

    // #06: Second concurrent node on the SAME data_dir MUST fail with DATA_DIR_LOCKED!
    let lock_err = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            vec![],
            params.clone(),
            &keys0,
            Some(dir.clone()),
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .err()
    .expect("concurrent start on locked data_dir must fail");
    assert!(
        lock_err.contains("DATA_DIR_LOCKED"),
        "expected DATA_DIR_LOCKED, got: {lock_err}"
    );

    // Shutting down node1 releases the OS lock cleanly.
    node1.shutdown().await;

    // #21: Restarting on the same data_dir with a DIFFERENT node_id MUST fail closed with ContextMismatch!
    let mismatch_err = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            vec![],
            params.clone(),
            &keys1,
            Some(dir.clone()),
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .err()
    .expect("mismatched node_id WAL must fail closed");
    assert!(
        mismatch_err.contains("ContextMismatch"),
        "expected ContextMismatch error, got: {mismatch_err}"
    );

    // Restarting with matching identity & domain succeeds!
    let node2 = LiveP2pNode::start(
        make_cfg(
            genesis,
            vec![],
            params,
            &keys0,
            Some(dir.clone()),
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .expect("restart with matching identity must succeed");
    node2.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn audit_39_genesis_goals_zstd_large_payload_and_codec_roundtrip() {
    let keys0 = make_keys(3);
    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;

    // Construct > 320 KiB raw canonical CBOR genesis goals (exceeds 256 KiB `encode_wire_zstd` cap,
    // well within SPEC-01:707 `<= 16 MiB` raw & `<= 1 MiB` compressed)!
    let mut goals = Vec::new();
    let stmt_body = "theorem large_genesis_goal : True := trivial\n".repeat(70); // ~3.1 KiB
    for i in 0..120u32 {
        goals.push(GenesisGoalEntry {
            goal_id: format!("g-{i:04}"),
            title: format!("Large Genesis Goal {i}"),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 1_000_000_000,
            statement_raw_bytes: format!("-- goal {i}\n{stmt_body}").into_bytes(),
        });
    }
    let expected_raw = encode_cbor(&CborValue::Array(
        goals.iter().map(CanonicalCbor::to_cbor).collect(),
    ));
    assert!(
        expected_raw.len() > 300 * 1024,
        "test fixture must exceed 256 KiB encode_wire_zstd limit"
    );
    let genesis = make_genesis(Network::Devnet, std::slice::from_ref(&keys0), &goals, 0x39);

    let node = LiveP2pNode::start(
        make_cfg(
            genesis,
            goals,
            params,
            &keys0,
            None,
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .expect("large genesis goals must encode via encode_genesis_goals_zstd");

    let stored_zstd = node.inner.core.lock().unwrap().genesis_goals_zstd.clone();
    assert!(
        !stored_zstd.is_empty() && stored_zstd.len() <= MAX_GENESIS_GOALS_ZSTD_BYTES,
        "genesis_goals_zstd must be non-empty and <= 1 MiB"
    );
    let decoded = decode_genesis_goals_zstd(&stored_zstd)
        .expect("decode_genesis_goals_zstd must decode cleanly");
    assert_eq!(decoded, expected_raw);
    node.shutdown().await;
}

#[tokio::test]
async fn audit_08_production_auto_ignition_self_sign_and_background_broadcast() {
    let keys: Vec<TestKeys> = (10..14).map(make_keys).collect();
    let params = ProtocolParams::mainnet_v1();
    let genesis = make_genesis(Network::Testnet, &keys, &[], 0x08);
    let gh = genesis.genesis_hash();
    let lookup = MemoryLookup::new();

    let mut nodes = Vec::new();
    for k in &keys {
        let n = LiveP2pNode::start(
            make_cfg(
                genesis.clone(),
                vec![],
                params.clone(),
                k,
                None,
                lookup.clone(),
                Some(1),
            ),
            vec![],
        )
        .await
        .expect("start testnet seed");
        lookup.add_endpoint_info(n.endpoint_addr());
        // #08: Immediate startup self-sign before any peer connects!
        assert_eq!(
            n.genesis_ready_count(&gh),
            1,
            "production seed must self-sign GenesisReady at startup"
        );
        nodes.push(n);
    }

    // Connect all 4 seeds WITHOUT ever manually calling `broadcast_genesis_ready()`!
    for i in 0..nodes.len() {
        for j in (i + 1)..nodes.len() {
            nodes[i]
                .connect_peer(nodes[j].node_id(), nodes[j].endpoint_id())
                .await
                .expect("connect peer");
        }
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if nodes.iter().all(|n| n.latest_height() >= 1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for (idx, n) in nodes.iter().enumerate() {
        assert!(
            n.latest_height() >= 1,
            "testnet seed {idx} failed to auto-ignite and commit Block #1 (ready={})",
            n.genesis_ready_count(&gh)
        );
    }
    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test]
async fn audit_15_16_snapshot_floor_guard_equal_height_noop_and_wal_failure_safety_halt() {
    let src_dir = temp_node_dir("snap_src");
    let dst_dir = temp_node_dir("snap_dst");
    let keys0 = make_keys(20);
    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    params.lease_expiry_blocks = 200;
    let genesis = make_genesis(Network::Devnet, std::slice::from_ref(&keys0), &[], 0x15);

    let src = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            vec![],
            params.clone(),
            &keys0,
            Some(src_dir.clone()),
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .unwrap();

    // Commit height 1 and export snapshot h=1
    let b1 = build_signed_block_for_height(&src, std::slice::from_ref(&keys0), BlockBody::default(), 1_700_000_001);
    src.seed_finalized_block_s2d(b1).await.unwrap();
    assert_eq!(src.latest_height(), 1);
    let (man1, chunks1) = src.export_snapshot(65_536).unwrap();
    let sha1 = man1.manifest_sha256();

    // Commit heights 2 & 3 and export snapshot h=3
    let b2 = build_signed_block_for_height(&src, std::slice::from_ref(&keys0), BlockBody::default(), 1_700_000_061);
    src.seed_finalized_block_s2d(b2).await.unwrap();
    let b3 = build_signed_block_for_height(&src, std::slice::from_ref(&keys0), BlockBody::default(), 1_700_000_121);
    src.seed_finalized_block_s2d(b3).await.unwrap();
    assert_eq!(src.latest_height(), 3);
    let (man3, chunks3) = src.export_snapshot(65_536).unwrap();
    let sha3 = man3.manifest_sha256();

    let dst = LiveP2pNode::start(
        make_cfg(
            genesis,
            vec![],
            params,
            &keys0,
            Some(dst_dir.clone()),
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .unwrap();

    // 1. Import h=1 cleanly
    dst.import_snapshot(&man1, &sha1, &chunks1).unwrap();
    assert_eq!(dst.latest_height(), 1);

    // 2. #15: Idempotent equal-height import returns Ok(()) WITHOUT clobbering active caches
    dst.inner.core.lock().unwrap().proposed_rounds.insert((2, 0));
    dst.import_snapshot(&man1, &sha1, &chunks1).unwrap();
    assert!(
        dst.inner.core.lock().unwrap().proposed_rounds.contains(&(2, 0)),
        "equal-height idempotent snapshot import must not clobber active caches"
    );

    // 3. #15: WAL max_signed_height floor guard rejects downgrade below WAL signed height (h=2 > h=1)
    {
        let mut core = dst.inner.core.lock().unwrap();
        let v2 = Vote {
            block_height: 2,
            round: 0,
            header_hash_opt: None,
            witness_id: dst.node_id(),
            sig: keys0.auth.sign_deterministic(&[0x55; 32]).unwrap(),
        };
        core.wal
            .record_vote_before_send(2, 0, WAL_STEP_PREVOTE, None, || v2)
            .unwrap();
        assert_eq!(core.wal.max_signed_height(), 2);
    }
    let floor_err = dst
        .import_snapshot(&man1, &sha1, &chunks1)
        .expect_err("snapshot below WAL max_signed_height must be rejected");
    assert!(
        floor_err.contains("downgrade rejected"),
        "unexpected floor error: {floor_err}"
    );

    // 4. #16: Force WAL truncation I/O failure AFTER SQLite commits h=3 by placing a directory at
    //    `<dst_dir>/consensus.wal.tmp`, verifying memory caches are STILL purged, BFT is rebuilt
    //    at h=4, AND node enters SafetyHalted fail-closed!
    let blocker_tmp = dst_dir.join("consensus.wal.tmp");
    std::fs::create_dir_all(&blocker_tmp).unwrap();
    let wal_err = dst
        .import_snapshot(&man3, &sha3, &chunks3)
        .expect_err("WAL cleanup failure must surface Err after SQLite commit");
    assert!(
        wal_err.contains("snapshot committed h=3 but WAL cleanup failed"),
        "unexpected wal failure msg: {wal_err}"
    );
    assert_eq!(dst.latest_height(), 3);
    {
        let core = dst.inner.core.lock().unwrap();
        assert!(
            core.proposed_rounds.is_empty(),
            "stale memory caches MUST be purged even when WAL cleanup fails"
        );
        assert_eq!(
            core.bft.cfg.height, 4,
            "BftEngine MUST be rebuilt at h_cp + 1 even when WAL cleanup fails"
        );
        assert_eq!(core.bft.step, BftStep::SafetyHalted);
    }
    assert!(
        dst.safety_halt_reason()
            .is_some_and(|r| r.contains("snapshot committed h=3 in SQLite but WAL cleanup failed"))
    );
    assert_eq!(
        dst.metrics_snapshot().await.safety_halt_reason,
        dst.safety_halt_reason()
    );

    let _ = std::fs::remove_dir_all(&blocker_tmp);
    src.shutdown().await;
    dst.shutdown().await;
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
}

#[tokio::test]
async fn audit_20_conflicting_committed_finality_cert_verified_halt_vs_forged_ignore() {
    let keys: Vec<TestKeys> = (30..34).map(make_keys).collect();
    let mut params = ProtocolParams::devnet_v1();
    params.lease_expiry_blocks = 200;
    let genesis = make_genesis(Network::Devnet, &keys, &[], 0x20);

    let node = LiveP2pNode::start(
        make_cfg(
            genesis,
            vec![],
            params,
            &keys[0],
            None,
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .unwrap();

    // Commit genuine Block #1
    let real_b1 = build_signed_block_for_height(&node, &keys, BlockBody::default(), 1_700_000_001);
    let real_hh = real_b1.header.header_hash();
    let ctx = node.inner.core.lock().unwrap().store.active_chain_hash(1);

    // Build a conflicting Block #1 (different timestamp -> different header_hash) BEFORE committing real_b1!
    let fork_b1 = build_signed_block_for_height(&node, &keys, BlockBody::default(), 1_700_000_009);
    assert_ne!(fork_b1.header.header_hash(), real_hh);

    node.seed_finalized_block_s2d(real_b1).await.unwrap();
    assert_eq!(node.latest_height(), 1);
    assert!(node.safety_halt_reason().is_none());

    // 1. Forged conflicting FinalityCert (corrupted signatures) MUST be ignored (NO SafetyHalt!)
    let mut forged_b1 = fork_b1.clone();
    for (_, sig) in &mut forged_b1.finality_cert.precommits {
        sig.sig_bytes[0] ^= 0xFF;
    }
    let (forged_ann, _) = build_announce_and_shards(
        &forged_b1,
        keys[0].auth.public_key().derive_node_id(),
        &keys[0].auth,
        Network::Devnet,
        &ctx,
    )
    .unwrap();
    let mut forged_bytes = vec![TAG_BLOCK_FINALIZED_ANNOUNCE];
    forged_bytes.extend_from_slice(&forged_ann.encode_canonical());
    s2d_sync::handle_block_announce_0x82(node.inner.clone(), &forged_bytes).await;
    assert!(
        node.safety_halt_reason().is_none(),
        "forged conflicting FinalityCert MUST NOT trigger SafetyHalt"
    );

    // 2. Cryptographically VALID conflicting FinalityCert MUST trigger SafetyHalt and expose reason!
    let (valid_fork_ann, _) = build_announce_and_shards(
        &fork_b1,
        keys[0].auth.public_key().derive_node_id(),
        &keys[0].auth,
        Network::Devnet,
        &ctx,
    )
    .unwrap();
    let mut valid_bytes = vec![TAG_BLOCK_FINALIZED_ANNOUNCE];
    valid_bytes.extend_from_slice(&valid_fork_ann.encode_canonical());
    s2d_sync::handle_block_announce_0x82(node.inner.clone(), &valid_bytes).await;

    let halt_reason = node
        .safety_halt_reason()
        .expect("valid conflicting FinalityCert MUST trigger SafetyHalt");
    assert!(
        halt_reason.contains("conflicting valid FinalityCert detected at committed height h=1"),
        "unexpected halt reason: {halt_reason}"
    );
    assert_eq!(
        node.metrics_snapshot().await.safety_halt_reason.as_deref(),
        Some(halt_reason.as_str())
    );

    node.shutdown().await;
}

#[tokio::test]
async fn audit_28_four_seat_guard_auto_heartbeat_recovery_respects_local_leave_intent() {
    let keys: Vec<TestKeys> = (40..44).map(make_keys).collect();
    let mut params = ProtocolParams::devnet_v1();
    params.lease_expiry_blocks = 200;
    let genesis = make_genesis(Network::Devnet, &keys, &[], 0x28);

    let node = LiveP2pNode::start(
        make_cfg(
            genesis,
            vec![],
            params,
            &keys[0],
            None,
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .unwrap();
    let nid = node.node_id();

    // Commit Block #1 dropping node0 on a 4-seat roster -> four-seat guard sets `leave_deferred = true`!
    let mut body = BlockBody::default();
    body.dropped_nodes.push((nid, 1));
    let b1 = build_signed_block_for_height(&node, &keys, body, 1_700_000_001);
    node.seed_finalized_block_s2d(b1).await.unwrap();
    assert_eq!(node.latest_height(), 1);
    {
        let core = node.inner.core.lock().unwrap();
        let me = core.store.roster_at(1).unwrap().get(&nid).unwrap().clone();
        assert!(me.leave_deferred, "four-seat guard must mark leave_deferred = true");
        assert!(!core.local_leave_intended);
    }

    // 1. With `local_leave_intended == false`: auto-heartbeat MUST trigger to clear `leave_deferred`!
    committee_disputes::maybe_emit_auto_heartbeat(node.inner.clone()).await;
    assert_eq!(node.metrics_snapshot().await.heartbeats_sent, 1);
    assert!(
        node.inner
            .core
            .lock()
            .unwrap()
            .pending_node_updates
            .contains_key(&nid)
    );

    // 2. Explicit local graceful leave sets `local_leave_intended = true` -> auto-heartbeat MUST NOT fire!
    node.submit_node_leave_now().await.unwrap();
    {
        let mut core = node.inner.core.lock().unwrap();
        assert!(core.local_leave_intended);
        core.pending_local_hb = None; // bypass retry wait to verify intent guard
    }
    committee_disputes::maybe_emit_auto_heartbeat(node.inner.clone()).await;
    assert_eq!(
        node.metrics_snapshot().await.heartbeats_sent,
        1,
        "auto-heartbeat must not override intentional local graceful leave"
    );

    // 3. Explicit manual heartbeat clears `local_leave_intended` back to `false`!
    node.submit_node_heartbeat_now().await.unwrap();
    assert!(!node.inner.core.lock().unwrap().local_leave_intended);
    assert_eq!(node.metrics_snapshot().await.heartbeats_sent, 2);

    node.shutdown().await;
}

#[tokio::test]
async fn audit_11_rotated_peer_dir_batch_covers_160_mldsa44_roster_records_and_prioritizes_witnesses() {
    use std::collections::BTreeSet;

    use iroh::{EndpointAddr, TransportAddr};
    use lemmarium_crypto::{SIG_ALG_ML_DSA_44, sha256};

    use crate::p2p::peer_dir::{MAX_PEER_DIR_FRAME_BYTES, PeerDirectory, SignedEndpointRecord};

    let keys: Vec<TestKeys> = (50..54).map(make_keys).collect();
    let mut params = ProtocolParams::devnet_v1();
    params.lease_expiry_blocks = 200;
    let genesis = make_genesis(Network::Devnet, &keys, &[], 0x11);
    let gh = genesis.genesis_hash();

    let node = LiveP2pNode::start(
        make_cfg(
            genesis,
            vec![],
            params,
            &keys[0],
            None,
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .unwrap();

    let protected_witnesses = {
        let core = node.inner.core.lock().unwrap();
        committee_disputes::active_protected_witnesses(&core)
    };
    assert_eq!(protected_witnesses.len(), 4);

    // Insert all 4 genesis witnesses + 156 additional ML-DSA-44 roster records (~3.8 KiB each)
    let mut full_roster: BTreeSet<[u8; 32]> = protected_witnesses.clone();
    {
        let mut core = node.inner.core.lock().unwrap();
        for k in &keys[1..] {
            let ep_addr = EndpointAddr::from_parts(
                k.iroh.public(),
                [TransportAddr::Ip("127.0.0.1:24001".parse().unwrap())],
            );
            let rec = SignedEndpointRecord::build_signed(
                Network::Devnet,
                &gh,
                &k.auth,
                &ep_addr,
                10,
                true,
            );
            core.peer_dir
                .insert_verified_with_roster(rec, &full_roster);
        }
        for i in 0u32..156 {
            let seed = sha256(&format!("audit11-mldsa-{i}").into_bytes());
            let kp = AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &seed).unwrap();
            let ep = SecretKey::from_bytes(&seed).public();
            let sa: SocketAddr = format!("127.0.0.1:{}", 25_000 + (i as u16)).parse().unwrap();
            let ep_addr = EndpointAddr::from_parts(ep, [TransportAddr::Ip(sa)]);
            let rec = SignedEndpointRecord::build_signed(
                Network::Devnet,
                &gh,
                &kp,
                &ep_addr,
                10,
                true,
            );
            full_roster.insert(rec.node_id);
            assert!(
                core.peer_dir
                    .insert_verified_with_roster(rec, &full_roster)
                    .0
            );
        }
    }
    assert_eq!(full_roster.len(), 160);

    let mut seen = BTreeSet::new();
    for round in 0..3 {
        let (batch, _) =
            committee_disputes::encode_rotated_peer_dir_batch(&node.inner, &full_roster);
        assert!(
            batch.len() <= MAX_PEER_DIR_FRAME_BYTES,
            "round {round} batch exceeded 256 KiB cap"
        );
        let decoded = PeerDirectory::decode_batch(&batch).unwrap();
        assert_eq!(
            decoded[0].node_id,
            node.node_id(),
            "self record must always be priority_ids[0]"
        );
        let prefix_ids: BTreeSet<[u8; 32]> =
            decoded.iter().take(4).map(|r| r.node_id).collect();
        assert_eq!(
            prefix_ids, protected_witnesses,
            "active protected witnesses must always lead priority_ids"
        );
        for rec in decoded {
            seen.insert(rec.node_id);
        }
    }
    assert_eq!(
        seen, full_roster,
        "3 rounds of rotated batch encoding must cover all 160 ML-DSA-44 roster records"
    );
    assert!(node.inner.core.lock().unwrap().dir_roster_cursor > 0);

    node.shutdown().await;
}

#[tokio::test]
async fn audit_12_clock_rewind_persisted_dir_seq_and_incoming_higher_seq_self_bump() {
    use iroh::{EndpointAddr, TransportAddr};

    use crate::p2p::peer_dir::{PeerDirectory, SignedEndpointRecord};

    let dir_a = temp_node_dir("audit12_a");
    let keys_a = make_keys(60);
    let keys_b = make_keys(61);
    let keys_pair = vec![keys_a, keys_b];
    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    let genesis = make_genesis(Network::Devnet, &keys_pair, &[], 0x12);
    let gh = genesis.genesis_hash();
    let nid_a = keys_pair[0].auth.public_key().derive_node_id();
    let seq_key = committee_disputes::dir_seq_meta_key(&nid_a);

    // 1. Start Node A on ephemeral port P1, then simulate a far-future clock (+10,000s) persisted
    //    in SQLite `meta` AND cached by Peer Node B before Node A crashes/restarts with rewound clock!
    let node_a1 = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            vec![],
            params.clone(),
            &keys_pair[0],
            Some(dir_a.clone()),
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .unwrap();
    let p1_addr = node_a1.endpoint_addr();
    let p1_ips: Vec<SocketAddr> = p1_addr.ip_addrs().copied().collect();
    let future_seq = committee_disputes::current_unix_ms().saturating_add(10_000_000);
    {
        let core = node_a1.inner.core.lock().unwrap();
        assert!(core.store.get_meta_u64(&seq_key).is_some());
        core.store.set_meta_u64(&seq_key, future_seq).unwrap();
    }
    let pre_restart_a_rec = SignedEndpointRecord::build_signed(
        Network::Devnet,
        &gh,
        &keys_pair[0].auth,
        &p1_addr,
        future_seq,
        true,
    );
    node_a1.shutdown().await;

    // Peer B caches Node A's pre-restart record `(P1, future_seq)`
    let lookup_b = MemoryLookup::new();
    let node_b = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            vec![],
            params.clone(),
            &keys_pair[1],
            None,
            lookup_b.clone(),
            None,
        ),
        vec![],
    )
    .await
    .unwrap();
    let mut pre_dir = PeerDirectory::new();
    pre_dir.insert_verified(pre_restart_a_rec.clone());
    let (mut rc, mut oc) = (0usize, 0usize);
    let pre_batch = pre_dir.encode_batch_rotated(
        &std::collections::BTreeSet::new(),
        &[],
        &mut rc,
        &mut oc,
        64 * 1024,
    );
    committee_disputes::ingest_peer_dir_batch(&node_b.inner, &pre_batch).await;
    assert_eq!(
        lookup_b
            .get_endpoint_info(keys_pair[0].iroh.public())
            .unwrap()
            .ip_addrs()
            .copied()
            .collect::<Vec<_>>(),
        p1_ips
    );

    // 2. Restart Node A on SAME `dir_a` with wall clock 10,000s BEHIND `future_seq` and a new
    //    ephemeral port P2: Node A MUST start at `future_seq + 1` (persisted) and outrank P1!
    let node_a2 = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            vec![],
            params.clone(),
            &keys_pair[0],
            Some(dir_a.clone()),
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .unwrap();
    let p2_ips: Vec<SocketAddr> = node_a2.endpoint_addr().ip_addrs().copied().collect();
    let (a2_seq, a2_persisted, a2_batch) = {
        let core = node_a2.inner.core.lock().unwrap();
        let s = core.self_dir_seq;
        let p = core.store.get_meta_u64(&seq_key).unwrap();
        let (mut rc, mut oc) = (0usize, 0usize);
        let b = core.peer_dir.encode_batch_rotated(
            &std::collections::BTreeSet::new(),
            &[],
            &mut rc,
            &mut oc,
            64 * 1024,
        );
        (s, p, b)
    };
    assert_eq!(a2_seq, future_seq + 1);
    assert_eq!(a2_persisted, future_seq + 1);

    // Feed Node A2's batch to Peer B -> Peer B immediately upgrades to `(P2, future_seq + 1)`!
    committee_disputes::ingest_peer_dir_batch(&node_b.inner, &a2_batch).await;
    assert_eq!(
        node_b
            .inner
            .core
            .lock()
            .unwrap()
            .peer_dir
            .get(&nid_a)
            .unwrap()
            .seq,
        future_seq + 1
    );
    assert_eq!(
        lookup_b
            .get_endpoint_info(keys_pair[0].iroh.public())
            .unwrap()
            .ip_addrs()
            .copied()
            .collect::<Vec<_>>(),
        p2_ips
    );
    node_a2.shutdown().await;
    node_b.shutdown().await;

    // 3. Incoming higher-seq self-record recovery (even on fresh/wiped DB!) + forged spam rejection
    let node_a3 = LiveP2pNode::start(
        make_cfg(
            genesis,
            vec![],
            params,
            &keys_pair[0],
            None,
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .unwrap();
    let seq_before = node_a3.inner.core.lock().unwrap().self_dir_seq;
    let a3_cur_addrs: Vec<String> = {
        let mut v: Vec<String> = node_a3
            .endpoint_addr()
            .ip_addrs()
            .map(ToString::to_string)
            .collect();
        v.sort();
        v.dedup();
        v
    };

    // 3a. Forged self-record with `seq = u64::MAX` MUST be rejected!
    let stale_sa: SocketAddr = "127.0.0.1:49999".parse().unwrap();
    let stale_ep_addr = EndpointAddr::from_parts(
        keys_pair[0].iroh.public(),
        [TransportAddr::Ip(stale_sa)],
    );
    let mut forged_self = SignedEndpointRecord::build_signed(
        Network::Devnet,
        &gh,
        &keys_pair[0].auth,
        &stale_ep_addr,
        u64::MAX,
        true,
    );
    forged_self.sig.sig_bytes[0] ^= 0xFF;
    let forged_batch = encode_cbor(&CborValue::Array(vec![forged_self.to_cbor()]));
    committee_disputes::ingest_peer_dir_batch(&node_a3.inner, &forged_batch).await;
    assert_eq!(
        node_a3.inner.core.lock().unwrap().self_dir_seq,
        seq_before,
        "forged high-seq self-record must never bump self_dir_seq"
    );

    // 3b. Verified higher-seq self-record (stale port) MUST bump to `higher_seq + 1`, persist
    //     in SQLite `meta`, and re-sign with Node A3's CURRENT local addresses!
    let higher_seq = seq_before.saturating_add(50_000);
    let valid_higher_self = SignedEndpointRecord::build_signed(
        Network::Devnet,
        &gh,
        &keys_pair[0].auth,
        &stale_ep_addr,
        higher_seq,
        true,
    );
    let valid_batch = encode_cbor(&CborValue::Array(vec![valid_higher_self.to_cbor()]));
    committee_disputes::ingest_peer_dir_batch(&node_a3.inner, &valid_batch).await;
    {
        let core = node_a3.inner.core.lock().unwrap();
        assert_eq!(core.self_dir_seq, higher_seq + 1);
        assert_eq!(core.store.get_meta_u64(&seq_key), Some(higher_seq + 1));
        let own_rec = core.peer_dir.get(&nid_a).unwrap();
        assert_eq!(own_rec.seq, higher_seq + 1);
        assert_eq!(
            own_rec.direct_addrs, a3_cur_addrs,
            "re-published self record must carry current local addresses, not stale port"
        );
    }

    node_a3.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir_a);
}

#[tokio::test]
async fn audit_13_pre_bond_discovered_peer_populates_memory_lookup_after_node_bond() {
    use iroh::{EndpointAddr, TransportAddr};
    use lemmarium_protocol::types::{
        DOMAIN_BLS_POP_V1, DOMAIN_NODE_REG_V1, NodeRegisterSpec, TxHeader, TxPayloadHead,
        sign_digest,
    };

    use crate::p2p::peer_dir::SignedEndpointRecord;

    let keys0 = make_keys(70);
    let keys_new = make_keys(71);
    let funder_keys = make_keys(72);
    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    params.lease_expiry_blocks = 200;
    params.archive_audit_interval_blocks = 100;
    let genesis = make_genesis(Network::Devnet, std::slice::from_ref(&keys0), &[], 0x13);
    let gh = genesis.genesis_hash();

    let lookup = MemoryLookup::new();
    let node = LiveP2pNode::start(
        make_cfg(
            genesis,
            vec![],
            params.clone(),
            &keys0,
            None,
            lookup.clone(),
            None,
        ),
        vec![],
    )
    .await
    .unwrap();

    let new_nid = keys_new.auth.public_key().derive_node_id();
    let new_ep = keys_new.iroh.public();
    let new_sa: SocketAddr = "127.0.0.1:41234".parse().unwrap();
    let new_rec = SignedEndpointRecord::build_signed(
        Network::Devnet,
        &gh,
        &keys_new.auth,
        &EndpointAddr::from_parts(new_ep, [TransportAddr::Ip(new_sa)]),
        42,
        true,
    );
    let batch = encode_cbor(&CborValue::Array(vec![new_rec.to_cbor()]));

    // 1. Discover `keys_new` BEFORE `NODE_BOND`: cached in `peer_dir`, NOT in `MemoryLookup`!
    committee_disputes::ingest_peer_dir_batch(&node.inner, &batch).await;
    assert!(
        node.inner.core.lock().unwrap().peer_dir.get(&new_nid).is_some(),
        "unbonded record must be cached in PeerDirectory"
    );
    assert!(
        lookup.get_endpoint_info(new_ep).is_none(),
        "unbonded peer must NOT be projected into MemoryLookup before NODE_BOND"
    );

    // 2. Blocks #1..=#26: Fund a wallet via 26 `DevnetAirdrop` txs (1 QED/block -> 26 QED > 25 QED bond floor + fee)
    let funder_wallet = funder_keys.auth.public_key().derive_wallet_id();
    for seq in 1u64..=26 {
        let mut airdrop_tx = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: gh,
            sender: funder_wallet,
            sender_pubkey_opt: (seq == 1).then(|| funder_keys.auth.public_key()),
            seq_num: seq,
            block_ref: seq - 1,
            payload_head: TxPayloadHead::DevnetAirdrop {
                recipient: funder_wallet,
            },
            sig: funder_keys.auth.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let ad_cid = airdrop_tx.tx_cid();
        airdrop_tx.sig = funder_keys.auth.sign_deterministic(&ad_cid).unwrap();
        let mut body_airdrop = BlockBody::default();
        body_airdrop.ledger_txs.push(airdrop_tx);
        let b_airdrop = build_signed_block_for_height(
            &node,
            std::slice::from_ref(&keys0),
            body_airdrop,
            1_700_000_000 + seq * 60,
        );
        node.seed_finalized_block_s2d(b_airdrop).await.unwrap();
    }
    assert_eq!(node.latest_height(), 26);
    // Still unbonded after height 26 -> must STILL NOT be in `MemoryLookup`!
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        lookup.get_endpoint_info(new_ep).is_none(),
        "unbonded peer must stay absent from MemoryLookup before NODE_BOND"
    );

    // 3. Block #27: Execute `0x11 NODE_BOND` registering `keys_new` into the on-chain Roster!
    let mut reg_spec = NodeRegisterSpec {
        auth_pubkey: keys_new.auth.public_key(),
        seed_pubkey: keys_new.bls.public_key(),
        seed_pop_sig: keys_new.bls.sign_pop(&[0u8; 32]),
        reward_wallet: funder_wallet,
        is_archive: false,
        kernel_stack: "lean-cpp-4.36.0".to_string(),
        supported_foundations_sorted: vec!["mathlib-v4.36.0".to_string()],
        supported_features_sorted: Vec::new(),
        node_sig: keys_new.auth.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let pop_dig = sign_digest(
        DOMAIN_BLS_POP_V1,
        Network::Devnet,
        &gh,
        reg_spec.bls_pop_unsigned_body(&new_nid),
    );
    reg_spec.seed_pop_sig = keys_new.bls.sign_pop(&pop_dig);
    let reg_dig = sign_digest(
        DOMAIN_NODE_REG_V1,
        Network::Devnet,
        &gh,
        reg_spec.node_reg_unsigned_body(&funder_wallet, &new_nid),
    );
    reg_spec.node_sig = keys_new.auth.sign_deterministic(&reg_dig).unwrap();

    let mut bond_tx = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: gh,
        sender: funder_wallet,
        sender_pubkey_opt: None,
        seq_num: 27,
        block_ref: 26,
        payload_head: TxPayloadHead::NodeBond {
            node_id: new_nid,
            amount_lemma: params.earned_bond_floor_lemma,
            max_fee_lemma: params.transfer_base_fee_lemma.saturating_mul(10),
            register_opt: Some(reg_spec),
        },
        sig: funder_keys.auth.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let bond_cid = bond_tx.tx_cid();
    bond_tx.sig = funder_keys.auth.sign_deterministic(&bond_cid).unwrap();
    let mut body_bond = BlockBody::default();
    body_bond.ledger_txs.push(bond_tx);
    let b_bond = build_signed_block_for_height(
        &node,
        std::slice::from_ref(&keys0),
        body_bond,
        1_700_000_000 + 27 * 60,
    );
    node.seed_finalized_block_s2d(b_bond).await.unwrap();
    assert_eq!(node.latest_height(), 27);

    // 4a. Background height-advance monitor MUST automatically populate `MemoryLookup` without
    //     requiring any new PeerDirectory `seq`!
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if lookup.get_endpoint_info(new_ep).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let info = lookup
        .get_endpoint_info(new_ep)
        .expect("newly-bonded peer must be projected into MemoryLookup on height advance");
    assert_eq!(info.ip_addrs().copied().collect::<Vec<_>>(), vec![new_sa]);

    // 4b. Even if `MemoryLookup` lacked the entry and the EXACT SAME `seq = 42` batch arrives
    //     again (`insert_verified_with_roster` returns `inserted == false`), `ingest_peer_dir_batch`
    //     MUST still project the bonded peer into `MemoryLookup`!
    lookup.remove_endpoint_info(new_ep);
    assert!(lookup.get_endpoint_info(new_ep).is_none());
    committee_disputes::ingest_peer_dir_batch(&node.inner, &batch).await;
    let info2 = lookup
        .get_endpoint_info(new_ep)
        .expect("same-seq re-ingest for newly-bonded peer must still populate MemoryLookup");
    assert_eq!(info2.ip_addrs().copied().collect::<Vec<_>>(), vec![new_sa]);

    node.shutdown().await;
}

#[tokio::test]
async fn audit_14_port_rotations_replace_memory_lookup_preserving_static_bootstrap_and_peer_scores_summary() {
    use iroh::{EndpointAddr, TransportAddr};

    use crate::p2p::peer_dir::SignedEndpointRecord;
    use crate::p2p::peer_score::PeerScoreSummary;

    let keys: Vec<TestKeys> = (80..83).map(make_keys).collect();
    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    let genesis = make_genesis(Network::Devnet, &keys, &[], 0x14);
    let gh = genesis.genesis_hash();

    let ep1 = keys[1].iroh.public();
    let ep2 = keys[2].iroh.public();
    let static_sa2: SocketAddr = "127.0.0.1:29002".parse().unwrap();

    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(EndpointAddr::from_parts(
        ep2,
        [TransportAddr::Ip(static_sa2)],
    ));

    // Pass `ep2` as a static bootstrap peer; leave `ep1` purely dynamic.
    let node = LiveP2pNode::start(
        make_cfg(genesis, vec![], params, &keys[0], None, lookup.clone(), None),
        vec![ep2],
    )
    .await
    .unwrap();

    // 1. 32 port rotations on SAME `EndpointId` (`ep1`) -> `MemoryLookup` retains ONLY 1 address!
    for step in 1u16..=32 {
        let sa: SocketAddr = format!("127.0.0.1:{}", 35_000 + step).parse().unwrap();
        let rec = SignedEndpointRecord::build_signed(
            Network::Devnet,
            &gh,
            &keys[1].auth,
            &EndpointAddr::from_parts(ep1, [TransportAddr::Ip(sa)]),
            u64::from(step),
            true,
        );
        let batch = encode_cbor(&CborValue::Array(vec![rec.to_cbor()]));
        committee_disputes::ingest_peer_dir_batch(&node.inner, &batch).await;
    }
    let ips1: Vec<SocketAddr> = lookup
        .get_endpoint_info(ep1)
        .expect("ep1 must be in MemoryLookup")
        .ip_addrs()
        .copied()
        .collect();
    assert_eq!(
        ips1,
        vec!["127.0.0.1:35032".parse::<SocketAddr>().unwrap()],
        "MemoryLookup must keep ONLY the latest 1 address after 32 port rotations"
    );

    // 2. 5 dynamic port rotations on static-bootstrap peer `ep2` -> preserves `static_sa2` AND
    //    retains ONLY the latest dynamic port (all 4 old dynamic ports evicted)!
    for step in 1u16..=5 {
        let sa: SocketAddr = format!("127.0.0.1:{}", 36_000 + step).parse().unwrap();
        let rec = SignedEndpointRecord::build_signed(
            Network::Devnet,
            &gh,
            &keys[2].auth,
            &EndpointAddr::from_parts(ep2, [TransportAddr::Ip(sa)]),
            u64::from(step),
            true,
        );
        let batch = encode_cbor(&CborValue::Array(vec![rec.to_cbor()]));
        committee_disputes::ingest_peer_dir_batch(&node.inner, &batch).await;
    }
    let ips2: Vec<SocketAddr> = lookup
        .get_endpoint_info(ep2)
        .expect("ep2 must be in MemoryLookup")
        .ip_addrs()
        .copied()
        .collect();
    assert_eq!(ips2.len(), 2);
    assert!(ips2.contains(&static_sa2), "static bootstrap addr must be preserved");
    assert!(
        ips2.contains(&"127.0.0.1:36005".parse::<SocketAddr>().unwrap()),
        "latest dynamic addr must be present"
    );

    // 3. PeerScoreTable summary exposure via both `peer_score_summary()` and `metrics_snapshot()`
    {
        let mut core = node.inner.core.lock().unwrap();
        let now = Instant::now();
        core.peer_scores.record_shard_delivered(
            keys[1].auth.public_key().derive_node_id(),
            true,
            Some(25.0),
            now,
        );
        // Space 3 distinct-window timeouts across the 2s burst-coalesce window
        // (using `now - 6s`, `now - 3s`, `now` so cooldown is active at current `Instant::now()`).
        let t_base = now.checked_sub(Duration::from_secs(6)).unwrap_or(now);
        for k in 0..3u64 {
            core.peer_scores.record_timeout(
                keys[2].auth.public_key().derive_node_id(),
                true,
                t_base + Duration::from_secs(k * 3),
            );
        }
    }
    let expected_summary = PeerScoreSummary {
        tracked: 2,
        healthy: 1,
        soft_isolated: 1,
        hard_banned: 0,
    };
    assert_eq!(node.peer_score_summary(), expected_summary);
    assert_eq!(node.metrics_snapshot().await.peer_scores, expected_summary);

    node.shutdown().await;
}

#[tokio::test]
async fn audit_24_node_restarted_without_genesis_goals_still_serves_valid_0x75_genesis_page() {
    use lemmarium_protocol::LEMMA_PER_QED;

    let dir = temp_node_dir("audit24_restart");
    let keys: Vec<TestKeys> = (60..62).map(make_keys).collect();
    let goals = vec![
        GenesisGoalEntry {
            goal_id: "seed/g1".into(),
            title: "Seed Goal 1".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 5 * LEMMA_PER_QED,
            statement_raw_bytes: b"module\n@[expose] public def GoalStatement : Prop := True\n"
                .to_vec(),
        },
        GenesisGoalEntry {
            goal_id: "seed/g2".into(),
            title: "Seed Goal 2".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 3 * LEMMA_PER_QED,
            statement_raw_bytes: b"module\n@[expose] public def GoalStatement : Prop := 2 = 2\n"
                .to_vec(),
        },
    ];
    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    let genesis = make_genesis(Network::Devnet, &keys[..1], &goals, 0x24);

    // 1. Initial boot with `--genesis-goals` persists immutable validated `genesis_goals_zstd`.
    {
        let lookup = MemoryLookup::new();
        let cfg = make_cfg(
            genesis.clone(),
            goals.clone(),
            params.clone(),
            &keys[0],
            Some(dir.clone()),
            lookup,
            None,
        );
        let node_a = LiveP2pNode::start(cfg, vec![]).await.unwrap();
        node_a.shutdown().await;
    }

    // 2. Restart Node A on the SAME `data_dir` OMITTING `genesis_goals` (`Vec::new()`).
    let lookup = MemoryLookup::new();
    let cfg_a_restart = make_cfg(
        genesis.clone(),
        Vec::new(),
        params.clone(),
        &keys[0],
        Some(dir.clone()),
        lookup.clone(),
        None,
    );
    let node_a = LiveP2pNode::start(cfg_a_restart, vec![]).await.unwrap();

    let cfg_b = make_cfg(genesis, goals, params, &keys[1], None, lookup.clone(), None);
    let node_b = LiveP2pNode::start(cfg_b, vec![]).await.unwrap();

    lookup.add_endpoint_info(node_a.endpoint_addr());
    lookup.add_endpoint_info(node_b.endpoint_addr());
    node_b
        .connect_peer(node_a.node_id(), node_a.endpoint_id())
        .await
        .unwrap();

    let res = node_b.sync_from_genesis_full(&[node_a.node_id()]).await;
    assert!(
        res.is_ok(),
        "restarted node omitting --genesis-goals must still serve valid 0x75 genesis page: {res:?}"
    );

    node_b.shutdown().await;
    node_a.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn audit_29_same_block_ref_node_control_merge_is_order_independent() {
    use lemmarium_protocol::types::{NodeControl, NodeControlEnvelope};

    let keys: Vec<TestKeys> = (62..63).map(make_keys).collect();
    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    let genesis = make_genesis(Network::Devnet, &keys, &[], 0x29);
    let gh = genesis.genesis_hash();
    let nid = keys[0].auth.public_key().derive_node_id();

    let sign_ctrl = |block_ref: u64, control: NodeControl| -> NodeControlEnvelope {
        let mut env = NodeControlEnvelope {
            version: 1,
            node_id: nid,
            block_ref,
            control,
            sig: lemmarium_crypto::AuthSig {
                alg_id: keys[0].auth.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let dig = env.sign_digest(Network::Devnet, &gh);
        env.sig = keys[0].auth.sign_deterministic(&dig).unwrap();
        env
    };

    let hb_a = sign_ctrl(
        0,
        NodeControl::Heartbeat {
            is_archive: false,
            supported_foundations: vec!["mathlib-v4.36.0".into()],
            supported_features: vec![],
            seal_commitment_opt: None,
        },
    );
    let hb_b = sign_ctrl(
        0,
        NodeControl::Heartbeat {
            is_archive: true,
            supported_foundations: vec!["mathlib-v4.36.0".into()],
            supported_features: vec![7],
            seal_commitment_opt: None,
        },
    );
    let leave_0 = sign_ctrl(0, NodeControl::Leave);
    let hb_ref1 = sign_ctrl(
        1,
        NodeControl::Heartbeat {
            is_archive: true,
            supported_foundations: vec!["mathlib-v4.36.0".into()],
            supported_features: vec![],
            seal_commitment_opt: None,
        },
    );

    let expected_hb_winner = if hb_a.encode_canonical() >= hb_b.encode_canonical() {
        hb_a.clone()
    } else {
        hb_b.clone()
    };

    let node = LiveP2pNode::start(
        make_cfg(
            genesis,
            Vec::new(),
            params,
            &keys[0],
            None,
            MemoryLookup::new(),
            None,
        ),
        vec![],
    )
    .await
    .unwrap();

    // 1. Both arrival orders of `(hb_a, hb_b)` at equal `block_ref = 0` pick the exact same winner!
    for seq in [[&hb_a, &hb_b], [&hb_b, &hb_a]] {
        let mut core = node.inner.core.lock().unwrap();
        core.pending_node_updates.clear();
        core.pending_node_leaves.clear();
        for env in seq {
            committee_disputes::insert_pending_node_control(&mut core, env.clone());
        }
        let (chosen, _) = core
            .pending_node_updates
            .get(&nid)
            .expect("heartbeat must be present");
        assert_eq!(
            chosen, &expected_hb_winner,
            "same-ref heartbeat merge must be 100% order-independent"
        );
    }

    // 2. All 6 arrival permutations of `(hb_a, hb_b, leave_0)` pick `leave_0` (`NODE_LEAVE > HEARTBEAT`)!
    let perms = [
        [&hb_a, &hb_b, &leave_0],
        [&hb_a, &leave_0, &hb_b],
        [&hb_b, &hb_a, &leave_0],
        [&hb_b, &leave_0, &hb_a],
        [&leave_0, &hb_a, &hb_b],
        [&leave_0, &hb_b, &hb_a],
    ];
    for seq in perms {
        let mut core = node.inner.core.lock().unwrap();
        core.pending_node_updates.clear();
        core.pending_node_leaves.clear();
        for env in seq {
            committee_disputes::insert_pending_node_control(&mut core, env.clone());
        }
        assert!(core.pending_node_updates.is_empty());
        assert_eq!(core.pending_node_leaves.get(&nid), Some(&leave_0));
    }

    // 3. Strictly newer `block_ref = 1` heartbeat supersedes older `block_ref = 0` leave!
    {
        let mut core = node.inner.core.lock().unwrap();
        committee_disputes::insert_pending_node_control(&mut core, hb_ref1.clone());
        assert!(core.pending_node_leaves.is_empty());
        assert_eq!(
            core.pending_node_updates.get(&nid).map(|(e, _)| e),
            Some(&hb_ref1)
        );
    }

    node.shutdown().await;
}

#[tokio::test]
async fn audit_30_auto_heartbeat_tracks_archive_toggle_lip_window_withdrawal_and_2_block_retry() {
    use super::{LocalLipSignal, bft_driver};

    let keys: Vec<TestKeys> = (63..64).map(make_keys).collect();
    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    params.min_genesis_nodes = 1;
    params.steady_witness_count = 1;
    params.blocks_per_epoch = 4;
    params.reward_bucket_blocks = 1;
    params.lease_expiry_blocks = 100;
    let genesis = make_genesis(Network::Devnet, &keys, &[], 0x30);
    let nid = keys[0].auth.public_key().derive_node_id();

    let mut cfg = make_cfg(
        genesis,
        Vec::new(),
        params,
        &keys[0],
        None,
        MemoryLookup::new(),
        None,
    );
    cfg.is_archive = true;
    let node = LiveP2pNode::start(cfg, vec![]).await.unwrap();

    let commit_next = |node: &LiveP2pNode, include_node_updates: bool| {
        let block = {
            let core = node.inner.core.lock().unwrap();
            let h = core.store.latest_height() + 1;
            let prev_meta = core.store.block_meta(h - 1).unwrap();
            let ctx = core.store.active_chain_hash(h);
            let reveal = keys[0].bls.sign_pop(&bls_seed_reveal_digest(
                Network::Devnet,
                &ctx,
                h,
                &prev_meta.next_block_seed,
            ));
            let mut body = BlockBody::default();
            if include_node_updates {
                for (_, upd) in core.pending_node_updates.values() {
                    body.node_updates.push(upd.clone());
                }
            }
            let params_h = core.store.params_at(h);
            if h.is_multiple_of(params_h.archive_audit_interval_blocks)
                && core.store.archivable_list_len(h - 1) == 0
            {
                body.passed_archive_nodes = lemmarium_protocol::executor::compute_archive_audit_slice(
                    &core.store,
                    &core.store,
                    h,
                    &std::collections::BTreeSet::new(),
                );
            }
            let (hdr, built_body, _) = build_candidate_block(
                &core.store,
                &core.store,
                &core.lips,
                h,
                nid,
                0,
                1_700_000_000 + h * 10,
                reveal,
                body,
                &BTreeMap::new(),
                false,
            )
            .unwrap();
            let hh = hdr.header_hash();
            let vote = Vote {
                block_height: h,
                round: 0,
                header_hash_opt: Some(hh),
                witness_id: nid,
                sig: keys[0].auth.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let sig = keys[0]
                .auth
                .sign_deterministic(&vote.precommit_digest(Network::Devnet, &ctx))
                .unwrap();
            Block {
                header: hdr,
                body: built_body,
                finality_cert: FinalityCert {
                    round: 0,
                    precommits: vec![(nid, sig)],
                },
            }
        };
        assert!(
            bft_driver::finalize_and_commit_block(&node.inner, &block),
            "commit h={} must succeed",
            block.header.block_height
        );
    };

    // 1. Commit h=1: node is on-chain archive=true with plenty of lease left (101 >> 51).
    commit_next(&node, false);
    assert!(
        node.inner
            .core
            .lock()
            .unwrap()
            .store
            .roster_at(1)
            .unwrap()[&nid]
            .is_archive
    );

    // 2. Disable archive at runtime (`#30`): auto-heartbeat fires immediately despite fresh lease!
    node.set_local_archive_intent(false);
    committee_disputes::maybe_emit_auto_heartbeat(node.inner.clone()).await;
    assert_eq!(node.metrics_snapshot().await.heartbeats_sent, 1);
    assert!(
        !node.inner.core.lock().unwrap().pending_node_updates[&nid]
            .1
            .is_archive
    );

    // 3. Drop the heartbeat across 2 consecutive blocks (`h=2`, `h=3`):
    //    - At h=2 (`sent_at=1`, delta=1 < 2): waits cleanly without spamming.
    //    - At h=3 (`sent_at=1`, delta=2 >= 2): re-anchors (`block_ref=3`) and retries!
    commit_next(&node, false);
    committee_disputes::maybe_emit_auto_heartbeat(node.inner.clone()).await;
    assert_eq!(
        node.metrics_snapshot().await.heartbeats_sent,
        1,
        "must wait 2 blocks before retrying unconfirmed heartbeat"
    );

    commit_next(&node, false);
    committee_disputes::maybe_emit_auto_heartbeat(node.inner.clone()).await;
    assert_eq!(
        node.metrics_snapshot().await.heartbeats_sent,
        2,
        "must automatically re-anchor and retry after 2 unconfirmed blocks"
    );
    assert_eq!(
        node.inner.core.lock().unwrap().pending_node_updates[&nid]
            .0
            .block_ref,
        3
    );

    // 4. Finalize the heartbeat in h=4 -> on-chain `is_archive == false`, confirmation clears tracker!
    commit_next(&node, true);
    assert!(
        !node.inner
            .core
            .lock()
            .unwrap()
            .store
            .roster_at(4)
            .unwrap()[&nid]
            .is_archive
    );
    committee_disputes::maybe_emit_auto_heartbeat(node.inner.clone()).await;
    assert_eq!(node.metrics_snapshot().await.heartbeats_sent, 2);
    assert!(node.inner.core.lock().unwrap().pending_local_hb.is_none());

    // 5. LIP signaling entry in epoch 1 (`heights 4..7`, `next_h = 5 -> epoch 1`) and automatic
    //    withdrawal when entering epoch 2 (`h = 7`, `next_h = 8 -> epoch 2 > expire = 1`)!
    node.set_local_lip_signals(vec![LocalLipSignal {
        lip_id: 77,
        signal_start_epoch: 1,
        signal_expire_epoch: 1,
    }]);
    committee_disputes::maybe_emit_auto_heartbeat(node.inner.clone()).await;
    assert_eq!(node.metrics_snapshot().await.heartbeats_sent, 3);
    commit_next(&node, true);
    assert_eq!(
        node.inner
            .core
            .lock()
            .unwrap()
            .store
            .roster_at(5)
            .unwrap()[&nid]
            .supported_features_sorted,
        vec![77]
    );

    commit_next(&node, false); // h=6 (next=7 -> still epoch 1)
    committee_disputes::maybe_emit_auto_heartbeat(node.inner.clone()).await;
    assert_eq!(node.metrics_snapshot().await.heartbeats_sent, 3);

    commit_next(&node, false); // h=7 (next=8 -> epoch 2 > signal_expire_epoch=1 -> withdraw!)
    committee_disputes::maybe_emit_auto_heartbeat(node.inner.clone()).await;
    assert_eq!(
        node.metrics_snapshot().await.heartbeats_sent,
        4,
        "expired LIP voting window must automatically trigger withdrawal heartbeat"
    );
    commit_next(&node, true); // h=8
    assert!(
        node.inner
            .core
            .lock()
            .unwrap()
            .store
            .roster_at(8)
            .unwrap()[&nid]
            .supported_features_sorted
            .is_empty(),
        "LIP 77 must be withdrawn on-chain after voting window expiry"
    );

    node.shutdown().await;
}

#[tokio::test]
async fn audit_09_social_recovery_halt_resume_fresh_replay_and_chained_second_recovery() {
    use std::sync::Arc;

    use lemmarium_crypto::NodeId;
    use lemmarium_protocol::types::RecoveryTuple;
    use lemmarium_verifier::MockVerifier;

    use super::{SyncOutcome, bft_driver};

    let dir = temp_node_dir("audit09_recovery");
    // 3 disjoint 4-node seed sets: initial [0..4], recovery #1 [4..8], recovery #2 [8..12]
    let keys: Vec<TestKeys> = (64..76).map(make_keys).collect();
    let key_by_nid: BTreeMap<NodeId, usize> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| (k.auth.public_key().derive_node_id(), i))
        .collect();
    let mut params = ProtocolParams::devnet_v1();
    params.lease_expiry_blocks = 100;

    let make_seeds = |slice: &[TestKeys], wallet_base: u8| -> Vec<GenesisSeed> {
        let mut seeds: Vec<GenesisSeed> = slice
            .iter()
            .enumerate()
            .map(|(i, k)| GenesisSeed {
                auth_pubkey: k.auth.public_key(),
                seed_pubkey: k.bls.public_key(),
                reward_wallet: [wallet_base + i as u8; 32],
                is_archive: true,
            })
            .collect();
        seeds.sort_by_key(GenesisSeed::node_id);
        seeds
    };

    let genesis = make_genesis(Network::Devnet, &keys[0..4], &[], 0x09);
    let gh = genesis.genesis_hash();
    let nid0 = keys[0].auth.public_key().derive_node_id();

    let sign_and_commit = |node: &LiveP2pNode| -> Block {
        let blk = {
            let core = node.inner.core.lock().unwrap();
            let h = core.store.latest_height() + 1;
            let prev_meta = core.store.block_meta(h - 1).unwrap();
            let ctx = core.store.active_chain_hash(h);
            let witnesses = core.bft.cfg.witnesses.clone();
            assert_eq!(witnesses.len(), 4, "expected 4-seed BFT witness set at h={h}");
            let proposer_id = witnesses[0];
            let proposer = &keys[key_by_nid[&proposer_id]];
            let reveal = proposer.bls.sign_pop(&bls_seed_reveal_digest(
                Network::Devnet,
                &ctx,
                h,
                &prev_meta.next_block_seed,
            ));
            let mut body = BlockBody::default();
            let params_h = core.store.params_at(h);
            if h.is_multiple_of(params_h.archive_audit_interval_blocks)
                && core.store.archivable_list_len(h - 1) == 0
            {
                body.passed_archive_nodes =
                    lemmarium_protocol::executor::compute_archive_audit_slice(
                        &core.store,
                        &core.store,
                        h,
                        &std::collections::BTreeSet::new(),
                    );
            }
            let (hdr, built_body, _) = build_candidate_block(
                &core.store,
                &core.store,
                &core.lips,
                h,
                proposer_id,
                0,
                1_700_000_000 + h * 10,
                reveal,
                body,
                &BTreeMap::new(),
                false,
            )
            .unwrap();
            let hh = hdr.header_hash();
            let mut precommits = Vec::new();
            for &wid in &witnesses {
                let wkey = &keys[key_by_nid[&wid]];
                let vote = Vote {
                    block_height: h,
                    round: 0,
                    header_hash_opt: Some(hh),
                    witness_id: wid,
                    sig: wkey.auth.sign_deterministic(&[0u8; 32]).unwrap(),
                };
                let sig = wkey
                    .auth
                    .sign_deterministic(&vote.precommit_digest(Network::Devnet, &ctx))
                    .unwrap();
                precommits.push((wid, sig));
            }
            precommits.sort_by_key(|(id, _)| *id);
            Block {
                header: hdr,
                body: built_body,
                finality_cert: FinalityCert {
                    round: 0,
                    precommits,
                },
            }
        };
        assert!(
            bft_driver::finalize_and_commit_block(&node.inner, &blk),
            "commit h={} must succeed",
            blk.header.block_height
        );
        blk
    };

    // 1. Produce h=1..=2 under `genesis_hash` with seeds [0..4], write an unfinalized old-domain
    //    WAL vote at h=3, and halt cleanly at H1 = 2!
    let blk2_hash = {
        let mut cfg = make_cfg(
            genesis.clone(),
            Vec::new(),
            params.clone(),
            &keys[0],
            Some(dir.clone()),
            MemoryLookup::new(),
            None,
        );
        cfg.is_archive = true;
        let node = LiveP2pNode::start(cfg, vec![]).await.unwrap();
        let _ = sign_and_commit(&node);
        let blk2 = sign_and_commit(&node);
        assert_eq!(node.latest_height(), 2);
        // Simulate an unfinalized pre-halt old-domain vote at h=3 in WAL (`#21` + `#09`)
        {
            let mut core = node.inner.core.lock().unwrap();
            let nil_vote = Vote {
                block_height: 3,
                round: 0,
                header_hash_opt: None,
                witness_id: nid0,
                sig: keys[0].auth.sign_deterministic(&[0xAB; 32]).unwrap(),
            };
            core.wal
                .record_vote_before_send(3, 0, WAL_STEP_PREVOTE, None, || nil_vote)
                .unwrap();
        }
        let h2 = blk2.header.header_hash();
        node.shutdown().await;
        h2
    };

    // 2. Social Recovery #1 at H1 = 2 (`SPEC-01:396` 4-seed replacement [4..8]): restart on
    //    same `data_dir` with `rec1` to verify old-domain WAL rotation & BFT recovery_view switch!
    let rec1_seeds = make_seeds(&keys[4..8], 0x40);
    let rec1_nids: std::collections::BTreeSet<NodeId> =
        rec1_seeds.iter().map(GenesisSeed::node_id).collect();
    let rec1 = RecoveryTuple {
        version: 1,
        network: Network::Devnet,
        prev_chain_hash: gh,
        halt_block: 2,
        halt_block_hash: blk2_hash,
        recovery_seeds: rec1_seeds,
    };

    let lookup = MemoryLookup::new();
    let mut cfg_rec1 = make_cfg(
        genesis.clone(),
        Vec::new(),
        params.clone(),
        &keys[0],
        Some(dir.clone()),
        lookup.clone(),
        None,
    );
    cfg_rec1.is_archive = true;
    let recovered = LiveP2pNode::start_with_verifier_and_recoveries(
        cfg_rec1,
        vec![],
        vec![rec1.clone()],
        Arc::new(MockVerifier::new()),
    )
    .await
    .expect("restarting halted node with 4-seed recovery #1 must rotate old-domain WAL and activate recovery");
    assert_eq!(recovered.active_chain_hash(2), gh);
    assert_eq!(recovered.active_chain_hash(3), rec1.recovery_hash());
    let w_after_rec1: std::collections::BTreeSet<NodeId> = recovered
        .inner
        .core
        .lock()
        .unwrap()
        .bft
        .cfg
        .witnesses
        .iter()
        .copied()
        .collect();
    assert_eq!(
        w_after_rec1, rec1_nids,
        "BFT witnesses at H1+1 must switch to recovery #1 4-seed set"
    );

    // Produce h=3 (recovery #1 transition block) and h=4 under `rec1.recovery_hash()`!
    let _blk3 = sign_and_commit(&recovered);
    let blk4 = sign_and_commit(&recovered);
    assert_eq!(recovered.latest_height(), 4);

    // 3. Chained Social Recovery #2 at H2 = 4 (`prev_chain_hash = rec1.recovery_hash()`):
    //    switch to 4-seed set [8..12] via runtime `register_recovery`, then produce h=5!
    let rec2_seeds = make_seeds(&keys[8..12], 0x80);
    let rec2_nids: std::collections::BTreeSet<NodeId> =
        rec2_seeds.iter().map(GenesisSeed::node_id).collect();
    let rec2 = RecoveryTuple {
        version: 1,
        network: Network::Devnet,
        prev_chain_hash: rec1.recovery_hash(),
        halt_block: 4,
        halt_block_hash: blk4.header.header_hash(),
        recovery_seeds: rec2_seeds,
    };
    recovered
        .register_recovery(rec2.clone())
        .expect("chained 2nd recovery at H2=4 must succeed");
    assert_eq!(recovered.active_chain_hash(5), rec2.recovery_hash());
    let w_after_rec2: std::collections::BTreeSet<NodeId> = recovered
        .inner
        .core
        .lock()
        .unwrap()
        .bft
        .cfg
        .witnesses
        .iter()
        .copied()
        .collect();
    assert_eq!(w_after_rec2, rec2_nids);
    let _blk5 = sign_and_commit(&recovered);
    assert_eq!(recovered.latest_height(), 5);

    // 4. Fresh empty node (`h = 0`) loads `[rec1, rec2]` (exact `--recovery-bundle` path)
    //    and replays ALL 5 blocks across BOTH 4-seed recovery boundaries via `0x74/0x75`!
    let fresh = LiveP2pNode::start_with_verifier_and_recoveries(
        make_cfg(
            genesis,
            Vec::new(),
            params,
            &keys[8],
            None,
            lookup.clone(),
            None,
        ),
        vec![],
        vec![rec1.clone(), rec2.clone()],
        Arc::new(MockVerifier::new()),
    )
    .await
    .expect("fresh node must accept valid chained recovery_bundle");
    lookup.add_endpoint_info(recovered.endpoint_addr());
    lookup.add_endpoint_info(fresh.endpoint_addr());
    fresh
        .connect_peer(recovered.node_id(), recovered.endpoint_id())
        .await
        .unwrap();

    let sync_out = fresh
        .sync_from_genesis_full_detailed(&[recovered.node_id()])
        .await
        .expect("fresh node with recovery_bundle must replay across both recoveries cleanly");
    assert!(
        matches!(sync_out, SyncOutcome::Advanced { from: 0, to: 5, .. }),
        "unexpected sync outcome: {sync_out:?}"
    );
    assert_eq!(fresh.latest_height(), 5);
    assert_eq!(fresh.state_roots(), recovered.state_roots());
    assert_eq!(fresh.active_chain_hash(2), gh);
    assert_eq!(fresh.active_chain_hash(3), rec1.recovery_hash());
    assert_eq!(fresh.active_chain_hash(5), rec2.recovery_hash());

    fresh.shutdown().await;
    recovered.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_entrypoint_star_converges_to_direct_mesh_and_ignites_4_of_4_testnet() {
    let keys: Vec<TestKeys> = (0..4).map(|i| make_keys(0xB0 + i)).collect();
    let genesis = make_genesis(Network::Testnet, &keys, &[], 0x5A);
    let params = ProtocolParams::mainnet_v1();

    // 1. `seed-0` boots FIRST as the sole permanent public entrypoint:
    //    empty `MemoryLookup` and empty `bootstrap_gossip_peers` (knows ZERO peers ahead of time!).
    let seed0_lookup = MemoryLookup::new();
    let seed0 = LiveP2pNode::start(
        make_cfg(
            genesis.clone(),
            Vec::new(),
            params.clone(),
            &keys[0],
            None,
            seed0_lookup,
            Some(3),
        ),
        vec![],
    )
    .await
    .expect("seed-0 must start cleanly");
    let seed0_nid = seed0.node_id();
    let seed0_ep = seed0.endpoint_id();
    let seed0_addr = seed0.endpoint_addr();

    // 2. `seed-1..3` boot knowing ONLY `seed-0` (zero prior knowledge of each other's EndpointId or IP!).
    let mut others = Vec::new();
    for k in &keys[1..4] {
        let lk = MemoryLookup::new();
        lk.add_endpoint_info(seed0_addr.clone());
        let n = LiveP2pNode::start(
            make_cfg(
                genesis.clone(),
                Vec::new(),
                params.clone(),
                k,
                None,
                lk,
                Some(3),
            ),
            vec![seed0_ep],
        )
        .await
        .expect("seed-k must start cleanly");
        n.connect_peer(seed0_nid, seed0_ep)
            .await
            .expect("seed-k must connect directly to seed-0");
        others.push(n);
    }

    let mut all_nodes = vec![seed0];
    all_nodes.extend(others);

    // 3. Wait for star -> direct-UDP mesh discovery + automatic 4-of-4 `0x60 GENESIS_READY` ignition
    //    + live BFT block commitment across all 4 nodes!
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let min_h = all_nodes.iter().map(LiveP2pNode::latest_height).min().unwrap_or(0);
        if min_h >= 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "single-entrypoint star failed to converge & ignite 4-of-4 Testnet: heights={:?}, peers={:?}",
            all_nodes.iter().map(LiveP2pNode::latest_height).collect::<Vec<_>>(),
            futures_util::future::join_all(all_nodes.iter().map(|n| n.metrics_snapshot()))
                .await
                .into_iter()
                .map(|m| (m.connected_peers, m.genesis_ready_received, m.peer_dir_records_learned))
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let ref_roots = all_nodes[0].state_roots();
    for (idx, n) in all_nodes.iter().enumerate() {
        assert!(n.latest_height() >= 2, "node {idx} height < 2");
        assert_eq!(n.state_roots(), ref_roots, "node {idx} state_roots diverged");
        let snap = n.metrics_snapshot().await;
        assert_eq!(
            snap.relay_only_rejected, 0,
            "node {idx} must have 0 relay-only rejections on direct UDP mesh"
        );
        assert_eq!(
            snap.connected_peers, 3,
            "node {idx} must have converged from 1-peer star to full 3-peer direct mesh"
        );
    }

    for n in all_nodes {
        n.shutdown().await;
    }
}
