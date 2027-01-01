//! `LiveP2pNode` startup orchestration: storage/WAL open, QUIC endpoint, gossip topics, and router spawn.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointId, RelayMode};
use iroh_gossip::{Gossip, JoinOptions, TopicId};
use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::types::{
    GOSSIP_BLK_MAX_MESSAGE_BYTES, GOSSIP_TX_MAX_MESSAGE_BYTES, GenesisReady, RecoveryTuple,
    WIRE_ALPN, gossip_blk_topic_id, gossip_tx_topic_id,
};
use lemmarium_verifier::{MockVerifier, ProofVerifier};
use tokio::sync::{Notify, RwLock, Semaphore, broadcast};

use crate::archive::{ArchiveDaStore, DEFAULT_HOT_CACHE_MAX_BYTES};
use crate::bft::BftEngine;
use crate::bundles::{BundleConfig, BundleStore};
use crate::dir_lock::DataDirLock;
use crate::p2p::bbr3::lemmarium_bbr3_quic_config;
use crate::p2p::committee::CommitteeManager;
use crate::p2p::direct_path::DirectPathOnlyHook;
use crate::p2p::peer_dir::{PEER_DIR_ALPN, PeerDirectory, SignedEndpointRecord};
use crate::p2p::peer_score::PeerScoreTable;
use crate::p2p::s2d::{
    GeoRttSelector, MAX_SHARD_PUSH_CONCURRENCY, MAX_SHARD_UPLOAD_SLOTS, S2dAssembler,
};
use crate::p2p::wire::{ROSTER_INBOUND_BUDGET_KIB, UNBONDED_INBOUND_BUDGET_KIB};
use crate::p2p::{GOSSIP_BLK_ALPN, GOSSIP_TX_ALPN};
use crate::storage::SqliteChainStore;
use crate::wal::{ConsensusWal, WalContext};

use super::recovery::{apply_initial_recoveries, open_wal_with_recovery_rotation};
use super::{
    CommitteeStderrCache, DEFAULT_VERIFY_LANES, LiveNodeConfig, LiveP2pNode, LocalHeartbeatTarget,
    MAX_VERIFY_LANES, NodeCore, NodeInner, NodeMetrics, P2pTransportMode, bft_driver,
    committee_disputes, driver, wire_server,
};

/// Tight per-topic `iroh-gossip` internal subscription ring capacities (`C3`) bounding buffered
/// unconsumed gossip frames before byte-weighted worker queues take over.
const GOSSIP_BLK_SUBSCRIPTION_CAPACITY: usize = 128;
const GOSSIP_TX_SUBSCRIPTION_CAPACITY: usize = 128;

impl LiveP2pNode {
    /// Devnet/SimNet test convenience wrapper backed by `MockVerifier`.
    /// Production callers (`Mainnet` / `Testnet`) MUST call `start_with_verifier*` explicitly.
    pub async fn start(
        cfg: LiveNodeConfig,
        bootstrap_gossip_peers: Vec<EndpointId>,
    ) -> Result<Self, String> {
        #[cfg(not(test))]
        if cfg.genesis.network.is_production() {
            return Err(
                "LiveP2pNode::start uses MockVerifier and is forbidden on Mainnet/Testnet; call start_with_verifier* explicitly"
                    .into(),
            );
        }
        Self::start_with_verifier(cfg, bootstrap_gossip_peers, Arc::new(MockVerifier::new())).await
    }

    /// Start a live QUIC P2P node with a caller-supplied pluggable `ProofVerifier`
    /// (`MockVerifier` on Windows/SimNet or `HarnessIpcVerifier` on Linux Devnet/Mainnet).
    pub async fn start_with_verifier(
        cfg: LiveNodeConfig,
        bootstrap_gossip_peers: Vec<EndpointId>,
        verifier: Arc<dyn ProofVerifier>,
    ) -> Result<Self, String> {
        Self::start_with_verifier_and_recoveries(cfg, bootstrap_gossip_peers, Vec::new(), verifier)
            .await
    }

    /// Start a live QUIC P2P node with pluggable `ProofVerifier` and optional ordered social
    /// recovery tuples (`--recovery` / `--recovery-bundle`, `#09`), defaulting to
    /// `DEFAULT_VERIFY_LANES` (`1` serial lane, safe for 16 GiB RAM hosts).
    pub async fn start_with_verifier_and_recoveries(
        cfg: LiveNodeConfig,
        bootstrap_gossip_peers: Vec<EndpointId>,
        initial_recoveries: Vec<RecoveryTuple>,
        verifier: Arc<dyn ProofVerifier>,
    ) -> Result<Self, String> {
        Self::start_with_verifier_recoveries_and_lanes(
            cfg,
            bootstrap_gossip_peers,
            initial_recoveries,
            verifier,
            DEFAULT_VERIFY_LANES,
        )
        .await
    }

    /// Start a live QUIC P2P node with explicit local Lean verification concurrency (`verify_lanes`).
    pub async fn start_with_verifier_recoveries_and_lanes(
        cfg: LiveNodeConfig,
        bootstrap_gossip_peers: Vec<EndpointId>,
        initial_recoveries: Vec<RecoveryTuple>,
        verifier: Arc<dyn ProofVerifier>,
        verify_lanes: usize,
    ) -> Result<Self, String> {
        let genesis_hash = cfg.genesis.genesis_hash();
        let verify_lanes = verify_lanes.clamp(1, MAX_VERIFY_LANES);
        let genesis_cbor = cfg.genesis.encode_canonical();
        let node_id = cfg.auth_keypair.public_key().derive_node_id();
        let endpoint_id = cfg.iroh_secret.public();

        let (dir_lock, store, wal, archive, planned_recoveries) = if let Some(dir) =
            &cfg.data_dir
        {
            // #06: Acquire exclusive OS kernel lock on `<data_dir>/.lemmarium.lock` strictly BEFORE
            // opening `state.sqlite`, `consensus.wal`, or `ArchiveDaStore`!
            let dir_lock = DataDirLock::acquire(dir)?;
            let db_path = dir.join("state.sqlite");
            let wal_path = dir.join("consensus.wal");
            let mut store = SqliteChainStore::open(
                &db_path,
                &cfg.genesis,
                &cfg.genesis_goals,
                cfg.params.clone(),
                cfg.lips.clone(),
            )
            .map_err(|e| e.to_string())?;
            // #25: Enforce hot-node SQLite retention budget (`DEFAULT_HOT_CACHE_MAX_BYTES`) right from startup!
            store
                .set_hot_storage_policy(cfg.is_archive, DEFAULT_HOT_CACHE_MAX_BYTES)
                .map_err(|e| e.to_string())?;
            let h_db = store.latest_height();
            let h_next = h_db + 1;
            let pre_ctx = store.active_chain_hash(h_next);
            let planned = apply_initial_recoveries(&mut store, initial_recoveries)?;
            let active_ctx = store.active_chain_hash(h_next);
            let new_wal_ctx = WalContext {
                network: cfg.genesis.network,
                genesis_hash,
                chain_context_hash: active_ctx,
                node_id,
            };
            let wal = open_wal_with_recovery_rotation(
                &wal_path,
                h_db,
                cfg.genesis.network,
                genesis_hash,
                node_id,
                pre_ctx,
                new_wal_ctx,
                store.recovery_for_block(h_next).map(|r| r.prev_chain_hash),
            )?;
            let archive = ArchiveDaStore::open(dir, cfg.is_archive, DEFAULT_HOT_CACHE_MAX_BYTES)
                .map_err(|e| e.to_string())?;
            (Some(dir_lock), store, wal, archive, planned)
        } else {
            let mut store = SqliteChainStore::open_in_memory(
                &cfg.genesis,
                &cfg.genesis_goals,
                cfg.params.clone(),
                cfg.lips.clone(),
            )
            .map_err(|e| e.to_string())?;
            store
                .set_hot_storage_policy(cfg.is_archive, DEFAULT_HOT_CACHE_MAX_BYTES)
                .map_err(|e| e.to_string())?;
            let h_db = store.latest_height();
            let h_next = h_db + 1;
            let planned = apply_initial_recoveries(&mut store, initial_recoveries)?;
            let active_ctx = store.active_chain_hash(h_next);
            let wal_ctx = WalContext {
                network: cfg.genesis.network,
                genesis_hash,
                chain_context_hash: active_ctx,
                node_id,
            };
            let wal = ConsensusWal::in_memory_bound(wal_ctx);
            let archive =
                ArchiveDaStore::open_in_memory(cfg.is_archive, DEFAULT_HOT_CACHE_MAX_BYTES)
                    .map_err(|e| e.to_string())?;
            (None, store, wal, archive, planned)
        };

        // #24: Derive `genesis_goals_zstd` strictly from the immutable validated copy persisted in SQLite `meta`.
        let genesis_goals_zstd = store.genesis_goals_zstd().ok_or_else(|| {
            "SQLite DB is missing persisted meta['genesis_goals_zstd']".to_string()
        })?;

        let next_h = store.latest_height() + 1;
        let bft_cfg = bft_driver::make_bft_config_for_height(&store, next_h);
        let bft = BftEngine::new(node_id, bft_cfg, &wal);

        let relay_only_rejected = Arc::new(AtomicU64::new(0));
        let (endpoint, udp_lookup) = match cfg.transport {
            P2pTransportMode::Udp {
                bind_addr,
                static_lookup,
            } => {
                let lookup_clone = static_lookup.clone();
                let ep = Endpoint::builder(presets::Minimal)
                    .secret_key(cfg.iroh_secret)
                    .relay_mode(RelayMode::Disabled)
                    .hooks(DirectPathOnlyHook::new(relay_only_rejected.clone()))
                    .transport_config(lemmarium_bbr3_quic_config())
                    .clear_ip_transports()
                    .bind_addr(bind_addr)
                    .map_err(|e| e.to_string())?
                    .address_lookup(static_lookup)
                    .bind()
                    .await
                    .map_err(|e| e.to_string())?;
                (ep, Some(lookup_clone))
            }
            P2pTransportMode::UdpWithRelay {
                bind_addr,
                static_lookup,
                relay_mode,
            } => {
                let lookup_clone = static_lookup.clone();
                let ep = Endpoint::builder(presets::Minimal)
                    .secret_key(cfg.iroh_secret)
                    .relay_mode(relay_mode)
                    .hooks(DirectPathOnlyHook::new(relay_only_rejected.clone()))
                    .transport_config(lemmarium_bbr3_quic_config())
                    .clear_ip_transports()
                    .bind_addr(bind_addr)
                    .map_err(|e| e.to_string())?
                    .address_lookup(static_lookup)
                    .bind()
                    .await
                    .map_err(|e| e.to_string())?;
                (ep, Some(lookup_clone))
            }
            #[cfg(any(test, feature = "test-support"))]
            P2pTransportMode::WanFault { network, region } => {
                let ep = network
                    .spawn_endpoint(cfg.iroh_secret, region)
                    .await
                    .map_err(|e| e.to_string())?;
                (ep, None)
            }
        };

        // #14: Snapshot static operator-configured bootstrap addresses from `static_lookup`
        // before moving `bootstrap_gossip_peers` into gossip subscriptions so later
        // `MemoryLookup::set_endpoint_info` replacements & non-roster prunes preserve them!
        let mut initial_static_addrs: BTreeMap<EndpointId, BTreeSet<SocketAddr>> = BTreeMap::new();
        if let Some(ref lk) = udp_lookup {
            for &ep in &bootstrap_gossip_peers {
                if let Some(info) = lk.get_endpoint_info(ep) {
                    let addrs: BTreeSet<SocketAddr> = info.ip_addrs().copied().collect();
                    if !addrs.is_empty() {
                        initial_static_addrs.insert(ep, addrs);
                    }
                }
            }
        }

        // Dual isolated `iroh-gossip` instances on the same Endpoint (`SPEC-01 §0.4`):
        // - `gossip_blk`: 32 KiB + 1 KiB cap (Lane 0)
        // - `gossip_tx`:  256 KiB + 1 KiB cap (Lane 1)
        let gossip_blk = Gossip::builder()
            .alpn(GOSSIP_BLK_ALPN)
            .max_message_size(GOSSIP_BLK_MAX_MESSAGE_BYTES)
            .spawn(endpoint.clone());
        let gossip_tx = Gossip::builder()
            .alpn(GOSSIP_TX_ALPN)
            .max_message_size(GOSSIP_TX_MAX_MESSAGE_BYTES)
            .spawn(endpoint.clone());

        let blk_tid = TopicId::from_bytes(gossip_blk_topic_id(cfg.genesis.network, &genesis_hash));
        let tx_tid = TopicId::from_bytes(gossip_tx_topic_id(cfg.genesis.network, &genesis_hash));

        let blk_topic = gossip_blk
            .subscribe_with_opts(
                blk_tid,
                JoinOptions::with_bootstrap(bootstrap_gossip_peers.clone())
                    .with_subscription_capacity(GOSSIP_BLK_SUBSCRIPTION_CAPACITY),
            )
            .await
            .map_err(|e| e.to_string())?;
        let tx_topic = gossip_tx
            .subscribe_with_opts(
                tx_tid,
                JoinOptions::with_bootstrap(bootstrap_gossip_peers)
                    .with_subscription_capacity(GOSSIP_TX_SUBSCRIPTION_CAPACITY),
            )
            .await
            .map_err(|e| e.to_string())?;

        let (gossip_blk_tx, gossip_blk_rx) = blk_topic.split();
        let (gossip_tx_tx, gossip_tx_rx) = tx_topic.split();

        let now = Instant::now();
        // #12: Clock-rewind-safe persisted directory sequence number.
        // Load persisted `dir_seq_<node_id_hex>` from SQLite `meta`, bump strictly past any
        // previously persisted sequence (or current Unix-ms if higher), and persist BEFORE signing
        // our startup `SignedEndpointRecord` so restarts after a VM/NTP clock rewind + port change
        // immediately outrank pre-restart cached records on peers!
        let unix_ms = committee_disputes::current_unix_ms();
        let dir_seq_key = committee_disputes::dir_seq_meta_key(&node_id);
        let persisted_seq = store.get_meta_u64(&dir_seq_key).unwrap_or(0);
        let init_peer_dir_seq = if persisted_seq == 0 {
            unix_ms
        } else {
            persisted_seq.saturating_add(1).max(unix_ms)
        };
        if init_peer_dir_seq != persisted_seq {
            store
                .set_meta_u64(&dir_seq_key, init_peer_dir_seq)
                .map_err(|e| format!("failed to persist startup peer dir seq: {e}"))?;
        }
        let mut peer_dir = PeerDirectory::new();
        let self_dir_rec = SignedEndpointRecord::build_signed(
            cfg.genesis.network,
            &genesis_hash,
            &cfg.auth_keypair,
            &endpoint.addr(),
            init_peer_dir_seq,
            true,
        );
        peer_dir.insert_verified(self_dir_rec);

        // F-16 & #09: Populate `archive_peers` from authoritative effective pre-roster for `next_h`.
        let eff_pre_roster = bft_driver::resolve_effective_pre_roster(&store, next_h);
        let initial_archive_peers: BTreeSet<NodeId> = eff_pre_roster
            .as_ref()
            .map(|r| {
                r.iter()
                    .filter_map(|(&nid, leaf)| leaf.is_archive.then_some(nid))
                    .collect()
            })
            .unwrap_or_default();
        let initial_foundations: Vec<String> = eff_pre_roster
            .as_ref()
            .and_then(|r| r.get(&node_id))
            .map(|leaf| leaf.supported_foundations_sorted.clone())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec![cfg.genesis.initial_foundation.clone()]);
        let initial_hb_target = LocalHeartbeatTarget {
            is_archive: cfg.is_archive,
            supported_foundations: initial_foundations,
            lip_signals: Vec::new(),
        };

        // #08 & #09: On production networks (`Mainnet | Testnet`), if starting at an unpersisted
        // ignition or social-recovery height and this node is an authorized seed, immediately
        // self-sign our own `0x60 GENESIS_READY` and insert it into `genesis_ready_sigs`.
        let mut initial_genesis_ready_sigs: BTreeMap<Hash32, BTreeMap<NodeId, GenesisReady>> =
            BTreeMap::new();
        if let Some((ctx, gr)) = bft_driver::build_self_genesis_ready_if_seed(
            cfg.genesis.network,
            &cfg.auth_keypair,
            node_id,
            &store,
            next_h,
        )? {
            initial_genesis_ready_sigs
                .entry(ctx)
                .or_default()
                .insert(node_id, gr);
        }

        let data_dir_saved = cfg.data_dir.clone();
        let bundles = BundleStore::new(data_dir_saved.clone(), BundleConfig::default());
        let (event_tx, _) = broadcast::channel(8192);
        let (header_event_tx, _) = broadcast::channel(2048);
        let inner = Arc::new(NodeInner {
            node_id,
            endpoint_id,
            network: cfg.genesis.network,
            genesis_hash,
            is_archive: cfg.is_archive,
            data_dir: data_dir_saved,
            _dir_lock: dir_lock,
            auth_keypair: cfg.auth_keypair,
            bls_secret: cfg.bls_secret,
            byzantine: cfg.byzantine,
            verifier,
            udp_lookup,
            static_bootstrap_addrs: StdMutex::new(initial_static_addrs),
            round_timeout: cfg.round_timeout,
            block_interval: cfg.block_interval,
            auto_produce_blocks: cfg.auto_produce_blocks,
            max_auto_height: AtomicU64::new(cfg.max_auto_height),
            endpoint: endpoint.clone(),
            gossip_blk_tx,
            gossip_tx_tx,
            core: StdMutex::new(NodeCore {
                genesis_cbor,
                genesis_goals_zstd,
                lips: cfg.lips,
                store,
                wal,
                archive,
                bundles,
                bft,
                s2d: S2dAssembler::new(64),
                geo: GeoRttSelector::default(),
                committee: CommitteeManager::new(),
                peer_dir,
                peer_scores: PeerScoreTable::new(),
                cached_roster_key: None,
                cached_roster_ids: Arc::new(BTreeSet::new()),
                self_dir_seq: init_peer_dir_seq,
                dir_roster_cursor: 0,
                dir_other_cursor: 0,
                dir_peer_cursor: 0,
                pending_ledger_txs: Vec::new(),
                pending_records: BTreeMap::new(),
                records_by_cert: BTreeMap::new(),
                tx_manifest_hashes: BTreeMap::new(),
                pending_da_receipts: BTreeMap::new(),
                local_promoted_receipts: BTreeMap::new(),
                pending_archive_audits: BTreeMap::new(),
                emitted_audit_heights: BTreeSet::new(),
                archive_peers: initial_archive_peers,
                pending_node_updates: BTreeMap::new(),
                pending_node_leaves: BTreeMap::new(),
                last_committed_control_ref: BTreeMap::new(),
                local_heartbeat_target: initial_hb_target,
                pending_local_hb: None,
                local_leave_intended: false,
                planned_recoveries,
                queued_bodies: BTreeMap::new(),
                double_signs: Vec::new(),
                broadcast_double_signs: BTreeSet::new(),
                pending_double_signs: Vec::new(),
                pending_disputes: Vec::new(),
                pending_review_votes: BTreeMap::new(),
                pending_review_certs: BTreeMap::new(),
                genesis_ready_sigs: initial_genesis_ready_sigs,
                committee_escalations: BTreeMap::new(),
                rpc_tracked: BTreeMap::new(),
                rpc_seq_locks: BTreeMap::new(),
                committee_stderr_previews: CommitteeStderrCache::default(),
                proposed_rounds: BTreeSet::new(),
                round_started_at: now,
                last_block_committed_at: now,
                max_seen_peer_height: 0,
            }),
            peers: RwLock::new(HashMap::new()),
            known_endpoints: RwLock::new(HashMap::new()),
            event_tx,
            header_event_tx,
            verify_sem: Arc::new(Semaphore::new(verify_lanes)),
            in_flight_verifications: StdMutex::new(HashMap::new()),
            committee_queue_sem: Arc::new(Semaphore::new(verify_lanes.saturating_mul(4).max(8))),
            handshake_sem: Arc::new(Semaphore::new(64)),
            unbonded_handshake_sem: Arc::new(Semaphore::new(16)),
            active_handshakes_by_ep: StdMutex::new(BTreeMap::new()),
            inbound_bytes_sem: Arc::new(Semaphore::new(ROSTER_INBOUND_BUDGET_KIB)),
            unbonded_inbound_bytes_sem: Arc::new(Semaphore::new(UNBONDED_INBOUND_BUDGET_KIB)),
            peer_dir_sem: Arc::new(Semaphore::new(8)),
            unbonded_peer_dir_sem: Arc::new(Semaphore::new(2)),
            proposal_upload_sem: Arc::new(Semaphore::new(4)),
            tx_rec_upload_roster_sem: Arc::new(Semaphore::new(6)),
            tx_rec_upload_unbonded_sem: Arc::new(Semaphore::new(2)),
            active_tx_rec_upload_peers: StdMutex::new(BTreeMap::new()),
            source_upload_roster_sem: Arc::new(Semaphore::new(6)),
            source_upload_unbonded_sem: Arc::new(Semaphore::new(2)),
            active_source_upload_peers: StdMutex::new(BTreeMap::new()),
            shard_upload_sem: Arc::new(Semaphore::new(MAX_SHARD_UPLOAD_SLOTS)),
            unbonded_shard_upload_sem: Arc::new(Semaphore::new(2)),
            active_shard_upload_peers: StdMutex::new(BTreeMap::new()),
            shard_push_sem: Arc::new(Semaphore::new(MAX_SHARD_PUSH_CONCURRENCY)),
            block_sync_sem: Arc::new(Semaphore::new(1)),
            // Keep monolithic `0x74` upload concurrency at `1` so 40 Mbps NICs never suffer
            // multi-block send-window bufferbloat pileup (`F-17` still isolates Roster vs unbonded!).
            roster_block_sync_sem: Arc::new(Semaphore::new(1)),
            s2d_pull_scheduled: AtomicBool::new(false),
            sync_in_flight: AtomicBool::new(false),
            sync_recheck_needed: AtomicBool::new(false),
            sync_page_size: AtomicU16::new(16),
            da_retry_in_flight: AtomicBool::new(false),
            archive_seal_in_flight: AtomicBool::new(false),
            archive_audit_in_flight: AtomicBool::new(false),
            confirm_notify: Arc::new(Notify::new()),
            metrics: NodeMetrics {
                relay_only_rejected,
                ..NodeMetrics::default()
            },
            stopped: AtomicBool::new(false),
            nonce_counter: AtomicU64::new(1),
            committee_attempt_timeout_override_ms: AtomicU64::new(0),
            auto_review_disputes: AtomicBool::new(true),
            review_in_flight: StdMutex::new(BTreeSet::new()),
            review_voted_epochs: StdMutex::new(BTreeSet::new()),
            devnet_fault_pass_marker: StdMutex::new(None),
        });

        let wire_handler = wire_server::LemmariumWireHandler {
            node: inner.clone(),
        };
        let peer_dir_handler = wire_server::PeerDirHandler {
            node: inner.clone(),
        };
        let router = Router::builder(endpoint.clone())
            .accept(WIRE_ALPN, wire_handler)
            .accept(PEER_DIR_ALPN, peer_dir_handler)
            .accept(GOSSIP_BLK_ALPN, gossip_blk.clone())
            .accept(GOSSIP_TX_ALPN, gossip_tx.clone())
            .spawn();

        let mut tasks = Vec::new();
        // 1. Gossip `TopicId_blk` (`0x82`) receiver
        {
            let node = inner.clone();
            tasks.push(tokio::spawn(async move {
                wire_server::run_gossip_blk_loop(node, gossip_blk_rx).await;
            }));
        }

        // 2. Gossip `TopicId_tx` (`0x80 / 0x81`) receiver
        {
            let node = inner.clone();
            tasks.push(tokio::spawn(async move {
                wire_server::run_gossip_tx_loop(node, gossip_tx_rx).await;
            }));
        }

        // 3. Consensus + S2d pull + `0x74` fallback + PeerDirectory + Archive DA retry + Auto-Heartbeat driver
        {
            let node = inner.clone();
            tasks.push(tokio::spawn(async move {
                driver::run_background_driver_loop(node).await;
            }));
        }

        Ok(Self {
            inner,
            router,
            gossip_blk,
            gossip_tx,
            tasks,
        })
    }
}
