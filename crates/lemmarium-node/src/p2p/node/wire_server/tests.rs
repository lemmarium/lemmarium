use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{Connection, presets};
use iroh::{Endpoint, RelayMode, SecretKey};
use tokio::sync::{RwLock, Semaphore};

use crate::p2p::wire::{ROSTER_PEER_INBOUND_BUDGET_KIB, UNBONDED_PEER_INBOUND_BUDGET_KIB};

use super::conn_pool::remove_peer_if_matching_in_map;
use super::{
    MAX_CONCURRENT_HANDSHAKES_PER_EP, MAX_STREAMS_PER_PEER, PeerSession,
    acquire_endpoint_handshake_slot, maybe_upgrade_peer_byte_sem_for_roster,
    refresh_session_byte_sem_on_replace,
};

async fn open_two_loopback_conns(
    seed: u8,
) -> (Endpoint, Endpoint, Connection, Connection, Vec<Connection>) {
    let alpn = b"/lemmarium/test-r3a/1";
    let srv_sk = SecretKey::from_bytes(&[seed; 32]);
    let cli_sk = SecretKey::from_bytes(&[seed.wrapping_add(1); 32]);
    let srv_id = srv_sk.public();

    let srv = Endpoint::builder(presets::Minimal)
        .secret_key(srv_sk)
        .alpns(vec![alpn.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap()
        .address_lookup(MemoryLookup::new())
        .bind()
        .await
        .unwrap();
    let srv_addr = srv.addr();

    let srv_clone = srv.clone();
    let accept_task = tokio::spawn(async move {
        let mut accepted = Vec::new();
        for _ in 0..2 {
            if let Some(inc) = srv_clone.accept().await
                && let Ok(c) = inc.await
            {
                accepted.push(c);
            }
        }
        accepted
    });

    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(srv_addr);
    let cli = Endpoint::builder(presets::Minimal)
        .secret_key(cli_sk)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap()
        .address_lookup(lookup)
        .bind()
        .await
        .unwrap();

    let conn_old = cli.connect(srv_id, alpn).await.unwrap();
    let conn_new = cli.connect(srv_id, alpn).await.unwrap();
    let accepted = accept_task.await.unwrap();
    assert_eq!(accepted.len(), 2);
    assert_ne!(conn_old.stable_id(), conn_new.stable_id());
    (cli, srv, conn_old, conn_new, accepted)
}

#[test]
fn r3a02_endpoint_handshake_slot_cap_and_raii_drop() {
    let map = StdMutex::new(BTreeMap::new());
    let ep_a = SecretKey::from_bytes(&[0x11; 32]).public();
    let ep_b = SecretKey::from_bytes(&[0x22; 32]).public();

    let g1 = acquire_endpoint_handshake_slot(&map, ep_a, MAX_CONCURRENT_HANDSHAKES_PER_EP)
        .expect("slot 1 for ep_a");
    let g2 = acquire_endpoint_handshake_slot(&map, ep_a, MAX_CONCURRENT_HANDSHAKES_PER_EP)
        .expect("slot 2 for ep_a");
    assert!(
        acquire_endpoint_handshake_slot(&map, ep_a, MAX_CONCURRENT_HANDSHAKES_PER_EP).is_none(),
        "3rd concurrent handshake for same EndpointId MUST be rejected"
    );
    let gb = acquire_endpoint_handshake_slot(&map, ep_b, MAX_CONCURRENT_HANDSHAKES_PER_EP)
        .expect("distinct EndpointId must still acquire slot");

    drop(g1);
    let g3 = acquire_endpoint_handshake_slot(&map, ep_a, MAX_CONCURRENT_HANDSHAKES_PER_EP)
        .expect("dropping guard must release per-EndpointId handshake slot");
    drop(g2);
    drop(g3);
    drop(gb);
    assert!(
        map.lock().unwrap().is_empty(),
        "active_handshakes_by_ep MUST remove zeroed entries on drop"
    );
}

#[tokio::test]
async fn r3a03_remove_peer_if_matching_preserves_live_reconnected_session() {
    let (cli, srv, conn_old, conn_new, accepted) = open_two_loopback_conns(0x41).await;
    let peer_nid = [0xAA; 32];
    let old_id = conn_old.stable_id();
    let new_id = conn_new.stable_id();

    let peers = RwLock::new(HashMap::new());
    peers.write().await.insert(
        peer_nid,
        PeerSession {
            conn: conn_new.clone(),
            connected_at: Instant::now(),
            is_inbound: false,
            stream_sem: Arc::new(Semaphore::new(MAX_STREAMS_PER_PEER)),
            byte_sem: Arc::new(Semaphore::new(ROSTER_PEER_INBOUND_BUDGET_KIB)),
            byte_sem_is_roster: Arc::new(AtomicBool::new(true)),
        },
    );

    // Superseded connection dies and tries to clean up `peer_nid`: MUST NOT evict `conn_new`!
    conn_old.close(2u32.into(), b"superseded");
    assert!(conn_old.close_reason().is_some());
    assert!(conn_new.close_reason().is_none());
    assert!(
        !remove_peer_if_matching_in_map(&peers, &peer_nid, old_id).await,
        "stale dead connection MUST NOT remove freshly reconnected live PeerSession"
    );
    {
        let guard = peers.read().await;
        let sess = guard
            .get(&peer_nid)
            .expect("live reconnected session must remain registered");
        assert_eq!(sess.conn.stable_id(), new_id);
    }

    // Matching `stable_id` removes cleanly
    assert!(
        remove_peer_if_matching_in_map(&peers, &peer_nid, new_id).await,
        "matching stable_id must remove session"
    );
    assert!(peers.read().await.is_empty());

    // Already-closed registered session is also removed even if caller passes a different id
    peers.write().await.insert(
        peer_nid,
        PeerSession {
            conn: conn_old,
            connected_at: Instant::now(),
            is_inbound: false,
            stream_sem: Arc::new(Semaphore::new(MAX_STREAMS_PER_PEER)),
            byte_sem: Arc::new(Semaphore::new(UNBONDED_PEER_INBOUND_BUDGET_KIB)),
            byte_sem_is_roster: Arc::new(AtomicBool::new(false)),
        },
    );
    assert!(
        remove_peer_if_matching_in_map(&peers, &peer_nid, usize::MAX).await,
        "closed session must be pruned"
    );
    assert!(peers.read().await.is_empty());

    conn_new.close(0u32.into(), b"done");
    drop(accepted);
    cli.close().await;
    srv.close().await;
}

#[tokio::test]
async fn r3a04_byte_sem_dynamic_upgrade_and_demotion_on_reconnect() {
    // 1. Dynamic one-shot upgrade from 2 MiB (unbonded) -> 8 MiB (Roster)
    let byte_sem = Arc::new(Semaphore::new(UNBONDED_PEER_INBOUND_BUDGET_KIB));
    let is_roster_flag = Arc::new(AtomicBool::new(false));
    assert_eq!(byte_sem.available_permits(), UNBONDED_PEER_INBOUND_BUDGET_KIB);

    assert!(!maybe_upgrade_peer_byte_sem_for_roster(
        &byte_sem,
        &is_roster_flag,
        false
    ));
    assert_eq!(byte_sem.available_permits(), UNBONDED_PEER_INBOUND_BUDGET_KIB);
    assert!(byte_sem.clone().try_acquire_many_owned(4096).is_err());

    // Peer joins Roster -> upgraded once by +6144 KiB to 8 MiB!
    assert!(maybe_upgrade_peer_byte_sem_for_roster(
        &byte_sem,
        &is_roster_flag,
        true
    ));
    assert!(is_roster_flag.load(Ordering::Acquire));
    assert_eq!(byte_sem.available_permits(), ROSTER_PEER_INBOUND_BUDGET_KIB);
    // Idempotent on subsequent streams (never double-adds permits!)
    assert!(!maybe_upgrade_peer_byte_sem_for_roster(
        &byte_sem,
        &is_roster_flag,
        true
    ));
    assert_eq!(byte_sem.available_permits(), ROSTER_PEER_INBOUND_BUDGET_KIB);
    let big_permit = byte_sem
        .clone()
        .try_acquire_many_owned(4096)
        .expect("promoted Roster peer must immediately be able to reserve > 2 MiB frames");
    drop(big_permit);

    // 2. Session replacement on reconnect handles BOTH promotion AND demotion cleanly
    let (cli, srv, conn_a, conn_b, accepted) = open_two_loopback_conns(0x51).await;
    let mut sess = PeerSession {
        conn: conn_a,
        connected_at: Instant::now(),
        is_inbound: true,
        stream_sem: Arc::new(Semaphore::new(MAX_STREAMS_PER_PEER)),
        byte_sem: Arc::new(Semaphore::new(UNBONDED_PEER_INBOUND_BUDGET_KIB)),
        byte_sem_is_roster: Arc::new(AtomicBool::new(false)),
    };

    // Reconnect after Roster promotion upgrades in-place to 8 MiB
    refresh_session_byte_sem_on_replace(&mut sess, true);
    assert!(sess.byte_sem_is_roster.load(Ordering::Acquire));
    assert_eq!(
        sess.byte_sem.available_permits(),
        ROSTER_PEER_INBOUND_BUDGET_KIB
    );
    let old_roster_sem = sess.byte_sem.clone();

    // Reconnect after Roster exit/slashing (demotion) allocates a fresh 2 MiB semaphore!
    sess.conn = conn_b;
    refresh_session_byte_sem_on_replace(&mut sess, false);
    assert!(!sess.byte_sem_is_roster.load(Ordering::Acquire));
    assert_eq!(
        sess.byte_sem.available_permits(),
        UNBONDED_PEER_INBOUND_BUDGET_KIB
    );
    assert!(
        !Arc::ptr_eq(&old_roster_sem, &sess.byte_sem),
        "demoted peer reconnect MUST allocate a fresh 2 MiB semaphore"
    );

    sess.conn.close(0u32.into(), b"done");
    drop(accepted);
    cli.close().await;
    srv.close().await;
}

#[test]
fn peer_score_eviction_and_handshake_violation_classification() {
    use std::collections::BTreeSet;

    use lemmarium_crypto::sha256;
    use lemmarium_protocol::types::FrameError;

    use crate::p2p::handshake::HandshakeError;
    use crate::p2p::peer_score::PeerScoreTable;
    use crate::p2p::wire::WireIoError;

    use super::{is_handshake_protocol_violation, select_eviction_victim_for_arrival};

    // 1. Handshake error classification: explicit crypto/framing violations vs soft network errors
    assert!(is_handshake_protocol_violation(
        &HandshakeError::InvalidSignature
    ));
    assert!(is_handshake_protocol_violation(
        &HandshakeError::NetworkOrGenesisMismatch
    ));
    assert!(is_handshake_protocol_violation(&HandshakeError::WrongTag(
        0x74
    )));
    assert!(is_handshake_protocol_violation(
        &HandshakeError::EndpointIdBindingMismatch
    ));
    assert!(is_handshake_protocol_violation(&HandshakeError::Io(
        WireIoError::Frame(FrameError::EmptyBody)
    )));
    assert!(!is_handshake_protocol_violation(&HandshakeError::Io(
        WireIoError::Timeout
    )));
    assert!(!is_handshake_protocol_violation(&HandshakeError::Io(
        WireIoError::BudgetExhausted
    )));
    assert!(!is_handshake_protocol_violation(
        &HandshakeError::Connection("reset".into())
    ));
    assert!(!is_handshake_protocol_violation(
        &HandshakeError::SelfConnection
    ));

    // 2. Score-aware connection slot eviction with active-witness red-line protection
    let now = Instant::now();
    let wit_a = sha256(b"wit-a");
    let wit_b = sha256(b"wit-b");
    let roster_good = sha256(b"roster-good");
    let roster_flaky = sha256(b"roster-flaky");
    let roster_incoming = sha256(b"roster-incoming");
    let unbonded_good = sha256(b"unbonded-good");
    let unbonded_bad = sha256(b"unbonded-bad");
    let unbonded_incoming = sha256(b"unbonded-incoming");

    let mut protected = BTreeSet::new();
    protected.insert(wit_a);
    protected.insert(wit_b);

    let mut roster = BTreeSet::new();
    roster.insert(wit_a);
    roster.insert(wit_b);
    roster.insert(roster_good);
    roster.insert(roster_flaky);
    roster.insert(roster_incoming);

    let mut table = PeerScoreTable::new();
    // Degrade wit_a heavily -> MUST STILL NEVER be evicted!
    table.record_protocol_violation(wit_a, None, true, now);
    table.record_block_delivered(roster_good, true, Some(20.0), now);
    for _ in 0..4 {
        table.record_timeout(roster_flaky, true, now);
    }
    table.record_healthy_heartbeat(unbonded_good, false, now);
    table.record_timeout(unbonded_bad, false, now);

    // Arriving unbonded peer never evicts anyone
    let connected = vec![wit_a, roster_good, roster_flaky, unbonded_good, unbonded_bad];
    assert_eq!(
        select_eviction_victim_for_arrival(
            &mut table,
            &connected,
            unbonded_incoming,
            false,
            &protected,
            &roster,
            now,
        ),
        None
    );

    // Arriving roster peer evicts the lowest-score non-roster peer first
    assert_eq!(
        select_eviction_victim_for_arrival(
            &mut table,
            &connected,
            roster_incoming,
            true,
            &protected,
            &roster,
            now,
        ),
        Some(unbonded_bad)
    );

    // When only roster/witness peers are connected:
    // - Healthy arriving roster peer evicts degraded non-witness roster peer (never wit_a!)
    let connected_roster_only = vec![wit_a, roster_good, roster_flaky];
    assert_eq!(
        select_eviction_victim_for_arrival(
            &mut table,
            &connected_roster_only,
            roster_incoming,
            true,
            &protected,
            &roster,
            now,
        ),
        Some(roster_flaky)
    );

    // - Equal-score healthy arriving roster peer does NOT churn-evict healthy roster peer
    let connected_healthy_only = vec![wit_a, roster_good];
    assert_eq!(
        select_eviction_victim_for_arrival(
            &mut table,
            &connected_healthy_only,
            roster_incoming,
            true,
            &protected,
            &roster,
            now,
        ),
        None
    );

    // - Arriving active witness `wit_b` ALWAYS reclaims a non-witness roster slot (never `wit_a`)
    assert_eq!(
        select_eviction_victim_for_arrival(
            &mut table,
            &connected_healthy_only,
            wit_b,
            true,
            &protected,
            &roster,
            now,
        ),
        Some(roster_good)
    );
}

#[tokio::test]
async fn peer_score_inbound_hard_ban_rejects_malicious_non_witness_and_exempts_active_witness() {
    use std::time::Duration;

    use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519};
    use lemmarium_protocol::executor::LipRegistry;
    use lemmarium_protocol::merkle::merkle_root;
    use lemmarium_protocol::params::{GenesisConfig, GenesisSeed, ProtocolParams};
    use lemmarium_protocol::types::Network;

    use super::super::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};

    let make_keys = |tag: u8| {
        let mut s_auth = [0u8; 32];
        s_auth[0] = tag;
        s_auth[1] = 0xD1;
        let mut s_bls = [0u8; 32];
        s_bls[0] = tag;
        s_bls[1] = 0xD2;
        let mut s_iroh = [0u8; 32];
        s_iroh[0] = tag;
        s_iroh[1] = 0xD3;
        (
            AuthKeypair::from_seed(SIG_ALG_ED25519, &s_auth).unwrap(),
            BlsSecretKey::keygen_ietf(&s_bls, b"wire-hard-ban-test").unwrap(),
            SecretKey::from_bytes(&s_iroh),
        )
    };

    // 4 genesis seeds => all 4 are active witnesses at h = 1 (`W = 4 <= 5`).
    let (srv_auth, srv_bls, srv_iroh) = make_keys(1);
    let (wit_auth, wit_bls, wit_iroh) = make_keys(2);
    let (s3_auth, s3_bls, _) = make_keys(3);
    let (s4_auth, s4_bls, _) = make_keys(4);
    // Two unbonded non-witness peers (`bad` = hard-banned; `soft` = soft dial cooldown only).
    let (bad_auth, bad_bls, bad_iroh) = make_keys(5);
    let (soft_auth, soft_bls, soft_iroh) = make_keys(6);

    let mut genesis_seeds = vec![
        GenesisSeed {
            auth_pubkey: srv_auth.public_key(),
            seed_pubkey: srv_bls.public_key(),
            reward_wallet: [1u8; 32],
            is_archive: false,
        },
        GenesisSeed {
            auth_pubkey: wit_auth.public_key(),
            seed_pubkey: wit_bls.public_key(),
            reward_wallet: [2u8; 32],
            is_archive: false,
        },
        GenesisSeed {
            auth_pubkey: s3_auth.public_key(),
            seed_pubkey: s3_bls.public_key(),
            reward_wallet: [3u8; 32],
            is_archive: false,
        },
        GenesisSeed {
            auth_pubkey: s4_auth.public_key(),
            seed_pubkey: s4_bls.public_key(),
            reward_wallet: [4u8; 32],
            is_archive: false,
        },
    ];
    genesis_seeds.sort_by_key(GenesisSeed::node_id);

    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x2D; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x77; 32],
        genesis_seeds,
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };
    let params = ProtocolParams::devnet_v1();
    let lookup = MemoryLookup::new();

    let mk_cfg = |auth, bls, iroh_sk, lk| LiveNodeConfig {
        genesis: genesis.clone(),
        genesis_goals: vec![],
        params: params.clone(),
        lips: LipRegistry::new(),
        auth_keypair: auth,
        bls_secret: bls,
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
            static_lookup: lk,
        },
    };

    let srv = LiveP2pNode::start(mk_cfg(srv_auth, srv_bls, srv_iroh, lookup.clone()), vec![])
        .await
        .unwrap();
    let wit = LiveP2pNode::start(mk_cfg(wit_auth, wit_bls, wit_iroh, lookup.clone()), vec![])
        .await
        .unwrap();
    let bad = LiveP2pNode::start(mk_cfg(bad_auth, bad_bls, bad_iroh, lookup.clone()), vec![])
        .await
        .unwrap();
    let soft = LiveP2pNode::start(
        mk_cfg(soft_auth, soft_bls, soft_iroh, lookup.clone()),
        vec![],
    )
    .await
    .unwrap();

    lookup.add_endpoint_info(srv.endpoint_addr());
    lookup.add_endpoint_info(wit.endpoint_addr());
    lookup.add_endpoint_info(bad.endpoint_addr());
    lookup.add_endpoint_info(soft.endpoint_addr());

    // Hard-ban BOTH malicious non-witness `bad` AND active witness `wit`;
    // put `soft` into soft `dial_cooldown_until` (3 timeouts, NO hard ban).
    {
        let mut core = srv.inner.core.lock().unwrap();
        let now = Instant::now();
        core.peer_scores.record_protocol_violation(
            bad.node_id(),
            Some(bad.endpoint_id()),
            false,
            now,
        );
        core.peer_scores.record_protocol_violation(
            wit.node_id(),
            Some(wit.endpoint_id()),
            true,
            now,
        );
        let t_base = now.checked_sub(Duration::from_secs(6)).unwrap_or(now);
        for k in 0..3u64 {
            core.peer_scores
                .record_timeout(soft.node_id(), false, t_base + Duration::from_secs(k * 3));
        }
        assert!(core.peer_scores.is_hard_banned(
            Some(&bad.node_id()),
            Some(&bad.endpoint_id()),
            now
        ));
        assert!(core.peer_scores.is_hard_banned(
            Some(&wit.node_id()),
            Some(&wit.endpoint_id()),
            now
        ));
        assert!(core.peer_scores.is_soft_isolated(&soft.node_id(), now));
    }

    // 1. Hard-banned non-witness `bad` MUST be rejected inbound and NEVER consume a session slot!
    let _ = bad.connect_peer(srv.node_id(), srv.endpoint_id()).await;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if srv.metrics_snapshot().await.handshakes_rejected >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        srv.metrics_snapshot().await.handshakes_rejected >= 1,
        "hard-banned non-witness inbound handshake MUST be rejected"
    );
    assert!(
        !srv.inner.peers.read().await.contains_key(&bad.node_id()),
        "hard-banned non-witness MUST NOT enter active peers map"
    );

    // 2. Soft-isolated peer `soft` MUST STILL be allowed inbound so recovered peers can heal!
    soft.connect_peer(srv.node_id(), srv.endpoint_id())
        .await
        .expect("soft dial cooldown must NEVER reject inbound handshakes");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if srv.inner.peers.read().await.contains_key(&soft.node_id()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        srv.inner.peers.read().await.contains_key(&soft.node_id()),
        "soft-isolated peer must be admitted inbound"
    );

    // 3. Active witness `wit` MUST be exempt from inbound hard-ban (witness red-line)!
    wit.connect_peer(srv.node_id(), srv.endpoint_id())
        .await
        .expect("active witness must be exempted from inbound hard-ban");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if srv.inner.peers.read().await.contains_key(&wit.node_id()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        srv.inner.peers.read().await.contains_key(&wit.node_id()),
        "active witness MUST be admitted inbound despite hard-ban record"
    );

    soft.shutdown().await;
    bad.shutdown().await;
    wit.shutdown().await;
    srv.shutdown().await;
}
