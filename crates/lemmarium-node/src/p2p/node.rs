//! Live async `LiveP2pNode` uniting real `iroh 1.7.0` QUIC BBRv3, dual isolated `iroh-gossip`
//! topics (`TopicId_blk <= 32 KiB` & `TopicId_tx <= 256 KiB`), Stream 0 `0x40 PEER_HELLO`,
//! `BftEngine`, disk `ConsensusWal`, disk `SqliteChainStore`, `S2dAssembler` (`0x82/0x79/0x7A`),
//! `0x74/0x75` block sync fallback, and Lane 0 preemption.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_lite::StreamExt;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{Connection, presets};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use iroh_gossip::{Event, Gossip, GossipSender, JoinOptions, TopicId};
use lemmarium_crypto::{AuthKeypair, AuthPubKey, BlsSecretKey, Hash32, NodeId, sha256};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{
    BlockHistoryView, LipRegistry, apply_block, bls_seed_reveal_digest, build_candidate_block,
    select_witnesses,
};
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, ProtocolParams};
use lemmarium_protocol::state_leaves::PREFIX_ROSTER_NODE;
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    Block, BlockBody, BlockFinalizedAnnounce, BlockPropose, BlockResponse, BlockShardPush,
    BlockShardSync, DoubleSignReport, GOSSIP_BLK_MAX_MESSAGE_BYTES, GOSSIP_MIN_SUBSCRIPTION_CAPACITY,
    GOSSIP_TX_MAX_MESSAGE_BYTES, LedgerTxForward, Network, ProposeEvidence, StreamStatus,
    TAG_BLOCK_FINALIZED_ANNOUNCE, TAG_BLOCK_PRECOMMIT, TAG_BLOCK_PREVOTE, TAG_BLOCK_PROPOSE,
    TAG_BLOCK_RESPONSE, TAG_BLOCK_SHARD_PUSH, TAG_BLOCK_SHARD_SYNC, TAG_COMMITTEE_CONFIRM,
    TAG_DOUBLE_SIGN_REPORT, TAG_LEDGER_TX_FORWARD, TAG_WANT_BLOCK, TAG_WANT_PROPOSAL,
    TxExecutionRecord, TxHeader, Vote, WIRE_ALPN, WantBlock, WantProposal, gossip_blk_topic_id,
    gossip_tx_topic_id,
};
use tokio::sync::{RwLock, Semaphore};

use crate::bft::{BftAction, BftEngine, BftHeightConfig, BftStep};
use crate::p2p::handshake::{
    build_peer_hello, perform_inbound_handshake, perform_outbound_handshake,
};
use crate::p2p::s2d::{
    AnnounceOutcome, GeoRttSelector, MAX_SHARD_PUSH_CONCURRENCY, MAX_SHARD_UPLOAD_PER_PEER,
    MAX_SHARD_UPLOAD_SLOTS, S2dAssembler, SHARD_PULL_INTERVAL, ShardIngestOutcome,
    build_announce_and_shards, verify_announce,
};
use crate::p2p::wan_fault_transport::{Region, WanFaultNetwork, lemmarium_bbr3_quic_config};
use crate::p2p::wire::{
    DEFAULT_STREAM_IO_TIMEOUT, read_frame, read_status, read_status_and_frame, write_status,
    write_status_and_frame, write_status_and_frame_timeout, write_typed_frame,
    write_typed_frame_timeout,
};
use crate::p2p::{GOSSIP_BLK_ALPN, GOSSIP_TX_ALPN};
use crate::storage::SqliteChainStore;
use crate::wal::ConsensusWal;

/// Optional adversarial behavior for live-QUIC Byzantine torture testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ByzantineMode {
    #[default]
    Honest,
    /// Broadcasts conflicting `0x62 PREVOTE`s for `Some(H)` and `Some(H_fork)` in the same round.
    EquivocateVotes,
    /// Broadcasts poisoned `0x82` shard hashes + corrupted `0x79` shard bytes.
    PoisonShards,
    /// Online peer that refuses to propose or vote.
    Silent,
}

/// Transport mode for `LiveP2pNode`.
pub enum P2pTransportMode {
    /// Real OS UDP socket (e.g. `127.0.0.1:0` or Linux `netns` `10.x.x.x:port`).
    Udp {
        bind_addr: SocketAddr,
        static_lookup: MemoryLookup,
    },
    /// Real `iroh 1.7.0` QUIC BBRv3 over programmable multi-continent WAN fault-injection transport.
    WanFault {
        network: WanFaultNetwork,
        region: Region,
    },
}

/// Runtime configuration for a `LiveP2pNode`.
pub struct LiveNodeConfig {
    pub genesis: GenesisConfig,
    pub genesis_goals: Vec<GenesisGoalEntry>,
    pub params: ProtocolParams,
    pub lips: LipRegistry,
    pub auth_keypair: AuthKeypair,
    pub bls_secret: BlsSecretKey,
    pub iroh_secret: SecretKey,
    pub is_archive: bool,
    pub data_dir: Option<PathBuf>,
    pub round_timeout: Duration,
    pub block_interval: Duration,
    pub auto_produce_blocks: bool,
    pub max_auto_height: u64,
    pub byzantine: ByzantineMode,
    pub transport: P2pTransportMode,
}

#[derive(Debug, Default)]
pub struct NodeMetrics {
    pub handshakes_ok: AtomicU64,
    pub handshakes_rejected: AtomicU64,
    pub blocks_committed: AtomicU64,
    pub shards_pushed_ok: AtomicU64,
    pub shards_rejected_invalid: AtomicU64,
    pub shard_pulls_sent: AtomicU64,
    pub shard_pulls_busy: AtomicU64,
    pub shard_pulls_not_found: AtomicU64,
    pub shard_pulls_timeout: AtomicU64,
    pub shard_upload_busy_replies: AtomicU64,
    pub block_fallbacks_0x74: AtomicU64,
    pub double_signs_detected: AtomicU64,
    pub gossip_blk_received: AtomicU64,
    pub gossip_blk_lagged: AtomicU64,
    pub gossip_tx_received: AtomicU64,
    pub gossip_tx_lagged: AtomicU64,
    pub tx_lane0_throttles: AtomicU64,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct NodeMetricsSnapshot {
    pub latest_height: u64,
    pub state_roots_hex: [String; 4],
    pub handshakes_ok: u64,
    pub handshakes_rejected: u64,
    pub blocks_committed: u64,
    pub shards_pushed_ok: u64,
    pub shards_rejected_invalid: u64,
    pub shard_pulls_sent: u64,
    pub shard_pulls_busy: u64,
    pub shard_pulls_not_found: u64,
    pub shard_pulls_timeout: u64,
    pub shard_upload_busy_replies: u64,
    pub block_fallbacks_0x74: u64,
    pub double_signs_detected: u64,
    pub gossip_blk_received: u64,
    pub gossip_blk_lagged: u64,
    pub gossip_tx_received: u64,
    pub gossip_tx_lagged: u64,
    pub tx_lane0_throttles: u64,
    pub connected_peers: usize,
}

struct PeerSession {
    conn: Connection,
}

struct NodeCore {
    genesis_cbor: Vec<u8>,
    lips: LipRegistry,
    store: SqliteChainStore,
    wal: ConsensusWal,
    bft: BftEngine,
    s2d: S2dAssembler,
    geo: GeoRttSelector,
    pending_ledger_txs: Vec<TxHeader>,
    pending_records: BTreeMap<Hash32, TxExecutionRecord>,
    /// Optional explicit bodies queued for specific heights (used by stress tests to inject 4 MiB blocks!).
    queued_bodies: BTreeMap<u64, BlockBody>,
    double_signs: Vec<DoubleSignReport>,
    proposed_rounds: BTreeSet<(u64, u32)>,
    round_started_at: Instant,
    last_block_committed_at: Instant,
    max_seen_peer_height: u64,
    block_arrival_times_ms: BTreeMap<u64, f64>,
}

struct NodeInner {
    node_id: NodeId,
    endpoint_id: EndpointId,
    network: Network,
    genesis_hash: Hash32,
    is_archive: bool,
    auth_keypair: AuthKeypair,
    bls_secret: BlsSecretKey,
    byzantine: ByzantineMode,
    round_timeout: Duration,
    block_interval: Duration,
    auto_produce_blocks: bool,
    max_auto_height: u64,
    endpoint: Endpoint,
    gossip_blk_tx: GossipSender,
    gossip_tx_tx: GossipSender,
    core: StdMutex<NodeCore>,
    peers: RwLock<HashMap<NodeId, PeerSession>>,
    known_endpoints: RwLock<HashMap<NodeId, EndpointId>>,
    shard_upload_sem: Arc<Semaphore>,
    /// Per-peer upload fairness guard (`<= MAX_SHARD_UPLOAD_PER_PEER` concurrent `WantShard` uploads
    /// per remote peer so 1-2 slow high-RTT peers can never monopolize all upload slots!).
    active_shard_upload_peers: StdMutex<BTreeMap<NodeId, usize>>,
    shard_push_sem: Arc<Semaphore>,
    block_sync_sem: Arc<Semaphore>,
    sync_in_flight: AtomicBool,
    metrics: NodeMetrics,
    stopped: AtomicBool,
    nonce_counter: AtomicU64,
}

/// Handle to a running async `LiveP2pNode` over real `iroh 1.7.0` QUIC BBRv3.
pub struct LiveP2pNode {
    inner: Arc<NodeInner>,
    router: Router,
    gossip_blk: Gossip,
    gossip_tx: Gossip,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl LiveP2pNode {
    pub async fn start(
        cfg: LiveNodeConfig,
        bootstrap_gossip_peers: Vec<EndpointId>,
    ) -> Result<Self, String> {
        let genesis_hash = cfg.genesis.genesis_hash();
        let genesis_cbor = cfg.genesis.encode_canonical();
        let node_id = cfg.auth_keypair.public_key().derive_node_id();
        let endpoint_id = cfg.iroh_secret.public();

        let (store, wal) = if let Some(dir) = &cfg.data_dir {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            let db_path = dir.join("state.sqlite");
            let wal_path = dir.join("consensus.wal");
            let store = SqliteChainStore::open(
                &db_path,
                &cfg.genesis,
                &cfg.genesis_goals,
                cfg.params.clone(),
                cfg.lips.clone(),
            )
            .map_err(|e| e.to_string())?;
            let h_db = store.latest_height();
            let wal = ConsensusWal::open_and_recover(&wal_path, h_db).map_err(|e| e.to_string())?;
            (store, wal)
        } else {
            let store = SqliteChainStore::open_in_memory(
                &cfg.genesis,
                &cfg.genesis_goals,
                cfg.params.clone(),
                cfg.lips.clone(),
            )
            .map_err(|e| e.to_string())?;
            let wal = ConsensusWal::in_memory();
            (store, wal)
        };

        let next_h = store.latest_height() + 1;
        let bft_cfg = make_bft_config_for_height(&store, next_h);
        let bft = BftEngine::new(node_id, bft_cfg, &wal);

        let endpoint = match cfg.transport {
            P2pTransportMode::Udp {
                bind_addr,
                static_lookup,
            } => Endpoint::builder(presets::Minimal)
                .secret_key(cfg.iroh_secret)
                .relay_mode(RelayMode::Disabled)
                .transport_config(lemmarium_bbr3_quic_config())
                .clear_ip_transports()
                .bind_addr(bind_addr)
                .map_err(|e| e.to_string())?
                .address_lookup(static_lookup)
                .bind()
                .await
                .map_err(|e| e.to_string())?,
            P2pTransportMode::WanFault { network, region } => network
                .spawn_endpoint(cfg.iroh_secret, region)
                .await
                .map_err(|e| e.to_string())?,
        };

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
                    .with_subscription_capacity(GOSSIP_MIN_SUBSCRIPTION_CAPACITY),
            )
            .await
            .map_err(|e| e.to_string())?;
        let tx_topic = gossip_tx
            .subscribe_with_opts(
                tx_tid,
                JoinOptions::with_bootstrap(bootstrap_gossip_peers)
                    .with_subscription_capacity(GOSSIP_MIN_SUBSCRIPTION_CAPACITY),
            )
            .await
            .map_err(|e| e.to_string())?;

        let (gossip_blk_tx, gossip_blk_rx) = blk_topic.split();
        let (gossip_tx_tx, gossip_tx_rx) = tx_topic.split();

        let now = Instant::now();
        let inner = Arc::new(NodeInner {
            node_id,
            endpoint_id,
            network: cfg.genesis.network,
            genesis_hash,
            is_archive: cfg.is_archive,
            auth_keypair: cfg.auth_keypair,
            bls_secret: cfg.bls_secret,
            byzantine: cfg.byzantine,
            round_timeout: cfg.round_timeout,
            block_interval: cfg.block_interval,
            auto_produce_blocks: cfg.auto_produce_blocks,
            max_auto_height: cfg.max_auto_height,
            endpoint: endpoint.clone(),
            gossip_blk_tx,
            gossip_tx_tx,
            core: StdMutex::new(NodeCore {
                genesis_cbor,
                lips: cfg.lips,
                store,
                wal,
                bft,
                s2d: S2dAssembler::new(64),
                geo: GeoRttSelector::default(),
                pending_ledger_txs: Vec::new(),
                pending_records: BTreeMap::new(),
                queued_bodies: BTreeMap::new(),
                double_signs: Vec::new(),
                proposed_rounds: BTreeSet::new(),
                round_started_at: now,
                last_block_committed_at: now,
                max_seen_peer_height: 0,
                block_arrival_times_ms: BTreeMap::new(),
            }),
            peers: RwLock::new(HashMap::new()),
            known_endpoints: RwLock::new(HashMap::new()),
            shard_upload_sem: Arc::new(Semaphore::new(MAX_SHARD_UPLOAD_SLOTS)),
            active_shard_upload_peers: StdMutex::new(BTreeMap::new()),
            shard_push_sem: Arc::new(Semaphore::new(MAX_SHARD_PUSH_CONCURRENCY)),
            block_sync_sem: Arc::new(Semaphore::new(1)),
            sync_in_flight: AtomicBool::new(false),
            metrics: NodeMetrics::default(),
            stopped: AtomicBool::new(false),
            nonce_counter: AtomicU64::new(1),
        });

        let wire_handler = WireHandler {
            node: inner.clone(),
        };
        let router = Router::builder(endpoint.clone())
            .accept(WIRE_ALPN, wire_handler)
            .accept(GOSSIP_BLK_ALPN, gossip_blk.clone())
            .accept(GOSSIP_TX_ALPN, gossip_tx.clone())
            .spawn();

        let mut tasks = Vec::new();
        // 1. Gossip `TopicId_blk` (`0x82`) receiver
        {
            let node = inner.clone();
            let mut rx = gossip_blk_rx;
            tasks.push(tokio::spawn(async move {
                while !node.stopped.load(Ordering::Acquire) {
                    let next = tokio::time::timeout(Duration::from_millis(200), rx.next()).await;
                    match next {
                        Ok(Some(Ok(Event::Received(msg)))) => {
                            node.metrics.gossip_blk_received.fetch_add(1, Ordering::Relaxed);
                            handle_gossip_blk_bytes(node.clone(), &msg.content).await;
                        }
                        Ok(Some(Ok(Event::Lagged))) => {
                            node.metrics.gossip_blk_lagged.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(Some(Ok(_))) => {}
                        Ok(Some(Err(_))) | Ok(None) => break,
                        Err(_) => {}
                    }
                }
            }));
        }

        // 2. Gossip `TopicId_tx` (`0x80 / 0x81`) receiver
        {
            let node = inner.clone();
            let mut rx = gossip_tx_rx;
            tasks.push(tokio::spawn(async move {
                while !node.stopped.load(Ordering::Acquire) {
                    let next = tokio::time::timeout(Duration::from_millis(200), rx.next()).await;
                    match next {
                        Ok(Some(Ok(Event::Received(_msg)))) => {
                            node.metrics.gossip_tx_received.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(Some(Ok(Event::Lagged))) => {
                            node.metrics.gossip_tx_lagged.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(Some(Ok(_))) => {}
                        Ok(Some(Err(_))) | Ok(None) => break,
                        Err(_) => {}
                    }
                }
            }));
        }

        // 3. Consensus + S2d pull + `0x74` fallback periodic driver
        {
            let node = inner.clone();
            tasks.push(tokio::spawn(async move {
                let mut last_pull = Instant::now();
                let mut last_sync = Instant::now();
                let mut replayed_wal = false;
                while !node.stopped.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    if node.stopped.load(Ordering::Acquire) {
                        break;
                    }

                    // On startup, once we have >= 1 peer, replay any persisted WAL votes for current height
                    if !replayed_wal && !node.peers.read().await.is_empty() {
                        replayed_wal = true;
                        let replay_acts = {
                            let core = node.core.lock().unwrap();
                            core.bft.replay_wal_votes_for_current_round(&core.wal)
                        };
                        if !replay_acts.is_empty() {
                            dispatch_bft_actions(node.clone(), replay_acts).await;
                        }
                    }

                    // Auto-propose & BFT round timeout tick
                    if node.auto_produce_blocks && node.byzantine != ByzantineMode::Silent {
                        let (should_propose, should_timeout, cur_round) = {
                            let core = node.core.lock().unwrap();
                            let h = core.bft.cfg.height;
                            let r = core.bft.round;
                            if h > node.max_auto_height
                                || core.bft.step == BftStep::Finalized
                                || core.bft.step == BftStep::SafetyHalted
                            {
                                (false, false, r)
                            } else {
                                let ready_for_height = core.last_block_committed_at.elapsed()
                                    >= node.block_interval
                                    || r > 0;
                                let is_prop = core.bft.proposer_for_round(r) == node.node_id;
                                let not_yet = !core.proposed_rounds.contains(&(h, r));
                                // SPEC-01 §3.2: exponential round timeout backoff `base * 1.5^r` (capped at 60s)
                                // so heavy 3-4 MiB proposals across 40 Mbps / 1000ms WAN always reach GST liveness!
                                let r_exp = r.min(8) as i32;
                                let mult = 1.5_f64.powi(r_exp);
                                let cur_timeout = Duration::from_secs_f64(
                                    (node.round_timeout.as_secs_f64() * mult).min(60.0),
                                );
                                let timed_out = ready_for_height
                                    && core.round_started_at.elapsed() >= cur_timeout;
                                (ready_for_height && is_prop && not_yet, timed_out, r)
                            }
                        };

                        if should_propose {
                            let acts = try_propose_current_round(&node);
                            if !acts.is_empty() {
                                dispatch_bft_actions(node.clone(), acts).await;
                            }
                        } else if should_timeout {
                            let acts = {
                                let mut core = node.core.lock().unwrap();
                                if core.bft.round == cur_round
                                    && core.bft.step != BftStep::Finalized
                                    && core.bft.step != BftStep::SafetyHalted
                                {
                                    core.round_started_at = Instant::now();
                                    let NodeCore { bft, wal, .. } = &mut *core;
                                    bft.on_round_timeout(cur_round, &node.auth_keypair, wal)
                                        .unwrap_or_default()
                                } else {
                                    Vec::new()
                                }
                            };
                            if !acts.is_empty() {
                                dispatch_bft_actions(node.clone(), acts).await;
                            }
                        }
                    }

                    // Periodic `250 ms` S2d rarest-first `0x7A(WANT_SHARD)` pulls & `2.5 s` `0x74` fallback
                    // Spawned non-blockingly so dead peers NEVER freeze BFT timers!
                    if last_pull.elapsed() >= SHARD_PULL_INTERVAL {
                        last_pull = Instant::now();
                        let node_c = node.clone();
                        tokio::spawn(async move {
                            run_s2d_pull_and_fallback_tick(node_c).await;
                        });
                    }

                    // Periodic lagging catch-up check (`0x74 WANT_BLOCK`), strictly skipped while S2d
                    // is actively assembling a tip block OR when no peer is known to be ahead (prevents
                    // healthy nodes from hijacking `0x74` during fresh S2d propagation!).
                    if last_sync.elapsed() >= Duration::from_millis(1_500) {
                        last_sync = Instant::now();
                        let should_sync = {
                            let core = node.core.lock().unwrap();
                            let local_h = core.store.latest_height();
                            !core.s2d.has_active_inflight()
                                && (core.max_seen_peer_height > local_h + 1
                                    || (core.max_seen_peer_height > local_h
                                        && core.last_block_committed_at.elapsed()
                                            >= Duration::from_secs(4))
                                    || (node.auto_produce_blocks
                                        && core.last_block_committed_at.elapsed()
                                            >= Duration::from_secs(5)))
                        };
                        if should_sync
                            && node
                                .sync_in_flight
                                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                                .is_ok()
                        {
                            let node_c = node.clone();
                            tokio::spawn(async move {
                                run_lagging_block_sync_tick(node_c.clone()).await;
                                node_c.sync_in_flight.store(false, Ordering::Release);
                            });
                        }
                    }
                }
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

    pub fn node_id(&self) -> NodeId {
        self.inner.node_id
    }

    pub fn endpoint_id(&self) -> EndpointId {
        self.inner.endpoint_id
    }

    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.inner.endpoint.addr()
    }

    pub fn latest_height(&self) -> u64 {
        self.inner.core.lock().unwrap().store.latest_height()
    }

    pub fn state_roots(&self) -> [Hash32; 4] {
        self.inner.core.lock().unwrap().store.current_roots()
    }

    pub fn get_block(&self, height: u64) -> Option<Block> {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .get_block(height)
            .ok()
            .flatten()
    }

    pub fn s2d_debug_summary(&self) -> String {
        self.inner.core.lock().unwrap().s2d.debug_summary()
    }

    pub fn double_sign_reports(&self) -> Vec<DoubleSignReport> {
        self.inner.core.lock().unwrap().double_signs.clone()
    }

    pub fn block_arrival_ms(&self, height: u64) -> Option<f64> {
        self.inner
            .core
            .lock()
            .unwrap()
            .block_arrival_times_ms
            .get(&height)
            .copied()
    }

    /// Queue a custom `BlockBody` (e.g. a full `3.86 MiB` `ML-DSA-44` block) to be proposed at `height`.
    pub fn queue_body_for_height(&self, height: u64, body: BlockBody) {
        self.inner
            .core
            .lock()
            .unwrap()
            .queued_bodies
            .insert(height, body);
    }

    pub fn submit_ledger_tx(&self, tx: TxHeader) {
        self.inner.core.lock().unwrap().pending_ledger_txs.push(tx);
    }

    /// Register a peer's `NodeId -> EndpointId` mapping without eagerly opening a QUIC connection
    /// (allows sparse `K`-peer overlays while letting dynamically VRF-elected witnesses dial each
    /// other on demand via `get_or_connect_peer`).
    pub async fn register_known_endpoint(&self, peer_node_id: NodeId, peer_ep: EndpointId) {
        self.inner
            .known_endpoints
            .write()
            .await
            .insert(peer_node_id, peer_ep);
    }

    /// Register a peer's `NodeId -> EndpointId` mapping and eagerly establish an authenticated
    /// Stream 0 `0x40 PEER_HELLO` `/lemmarium/wire/1` connection.
    pub async fn connect_peer(&self, peer_node_id: NodeId, peer_ep: EndpointId) -> Result<(), String> {
        self.inner
            .known_endpoints
            .write()
            .await
            .insert(peer_node_id, peer_ep);
        get_or_connect_peer(self.inner.clone(), peer_node_id, Some(peer_ep))
            .await
            .map(|_| ())
    }

    /// Directly seed a finalized block via S2d (`0x82` on `TopicId_blk` + Wave-1 striped `0x79` pushes)
    /// — useful for dedicated `4 MiB` global WAN S2d fanout benchmarks!
    pub async fn seed_finalized_block_s2d(&self, block: Block) -> Result<(), String> {
        // Commit locally first if contiguous
        let h = block.header.block_height;
        {
            let mut core = self.inner.core.lock().unwrap();
            if h == core.store.latest_height() + 1 {
                let res = apply_block(
                    &core.store,
                    &core.store,
                    &core.lips,
                    &block.header,
                    &block.body,
                    &core.pending_records,
                )
                .map_err(|e| e.to_string())?;
                let NodeCore {
                    store,
                    wal,
                    pending_records,
                    ..
                } = &mut *core;
                store
                    .commit_block_and_clean_wal(wal, &block, pending_records, &res)
                    .map_err(|e| e.to_string())?;
                let next_cfg = make_bft_config_for_height(&core.store, h + 1);
                core.bft = BftEngine::new(self.inner.node_id, next_cfg, &core.wal);
                core.last_block_committed_at = Instant::now();
                core.round_started_at = Instant::now();
                self.inner.metrics.blocks_committed.fetch_add(1, Ordering::Relaxed);
            }
        }
        announce_and_seed_s2d(self.inner.clone(), block).await;
        Ok(())
    }

    /// Broadcast an `0x80` tx payload on `TopicId_tx` honoring Lane 0 preemption!
    pub async fn broadcast_tx_gossip(&self, raw_frame_bytes: Vec<u8>) -> Result<(), String> {
        let inflight = self.inner.core.lock().unwrap().s2d.has_active_inflight();
        if inflight {
            self.inner
                .metrics
                .tx_lane0_throttles
                .fetch_add(1, Ordering::Relaxed);
            // Yield bandwidth to Lane 0 active tip shard transfers (`SPEC-01 §0.4 / SPEC-03 §1`)
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        self.inner
            .gossip_tx_tx
            .broadcast(Bytes::from(raw_frame_bytes))
            .await
            .map_err(|e| e.to_string())
    }

    /// Explicitly pull a shard via `0x7A(WANT_SHARD)` from `peer_node_id` (for testing `0x03 BUSY_OR_FULL`).
    pub async fn request_shard_from_peer(
        &self,
        peer_node_id: NodeId,
        height: u64,
        header_hash: Hash32,
        shard_index: u8,
    ) -> Result<Result<BlockShardPush, StreamStatus>, String> {
        let conn = get_or_connect_peer(self.inner.clone(), peer_node_id, None).await?;
        send_want_shard(&conn, height, header_hash, shard_index).await
    }

    /// Explicitly pull blocks via `0x74 WANT_BLOCK` from `peer_node_id`.
    pub async fn request_blocks_from_peer(
        &self,
        peer_node_id: NodeId,
        req: WantBlock,
    ) -> Result<Result<BlockResponse, StreamStatus>, String> {
        let conn = get_or_connect_peer(self.inner.clone(), peer_node_id, None).await?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        write_typed_frame(&mut send, TAG_WANT_BLOCK, &req)
            .await
            .map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        match read_status_and_frame(&mut recv, TAG_BLOCK_RESPONSE, DEFAULT_STREAM_IO_TIMEOUT)
            .await
            .map_err(|e| e.to_string())?
        {
            Ok((_, val)) => {
                let resp = BlockResponse::from_cbor(&val).map_err(|e| e.to_string())?;
                Ok(Ok(resp))
            }
            Err(status) => Ok(Err(status)),
        }
    }

    pub async fn metrics_snapshot(&self) -> NodeMetricsSnapshot {
        let connected_peers = self.inner.peers.read().await.len();
        let (latest_height, roots) = {
            let core = self.inner.core.lock().unwrap();
            (core.store.latest_height(), core.store.current_roots())
        };
        let m = &self.inner.metrics;
        NodeMetricsSnapshot {
            latest_height,
            state_roots_hex: roots.map(hex::encode),
            handshakes_ok: m.handshakes_ok.load(Ordering::Relaxed),
            handshakes_rejected: m.handshakes_rejected.load(Ordering::Relaxed),
            blocks_committed: m.blocks_committed.load(Ordering::Relaxed),
            shards_pushed_ok: m.shards_pushed_ok.load(Ordering::Relaxed),
            shards_rejected_invalid: m.shards_rejected_invalid.load(Ordering::Relaxed),
            shard_pulls_sent: m.shard_pulls_sent.load(Ordering::Relaxed),
            shard_pulls_busy: m.shard_pulls_busy.load(Ordering::Relaxed),
            shard_pulls_not_found: m.shard_pulls_not_found.load(Ordering::Relaxed),
            shard_pulls_timeout: m.shard_pulls_timeout.load(Ordering::Relaxed),
            shard_upload_busy_replies: m.shard_upload_busy_replies.load(Ordering::Relaxed),
            block_fallbacks_0x74: m.block_fallbacks_0x74.load(Ordering::Relaxed),
            double_signs_detected: m.double_signs_detected.load(Ordering::Relaxed),
            gossip_blk_received: m.gossip_blk_received.load(Ordering::Relaxed),
            gossip_blk_lagged: m.gossip_blk_lagged.load(Ordering::Relaxed),
            gossip_tx_received: m.gossip_tx_received.load(Ordering::Relaxed),
            gossip_tx_lagged: m.gossip_tx_lagged.load(Ordering::Relaxed),
            tx_lane0_throttles: m.tx_lane0_throttles.load(Ordering::Relaxed),
            connected_peers,
        }
    }

    /// Gracefully shut down the node (or simulate crash stop, flushing SQLite/WAL cleanly).
    pub async fn shutdown(self) {
        self.inner.stopped.store(true, Ordering::Release);
        for t in self.tasks {
            t.abort();
        }
        let _ = self.gossip_blk.shutdown().await;
        let _ = self.gossip_tx.shutdown().await;
        let _ = self.router.shutdown().await;
    }
}

// ---------------------------------------------------------------------------
// Internal `/lemmarium/wire/1` ProtocolHandler & Stream Dispatcher
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct WireHandler {
    node: Arc<NodeInner>,
}

impl std::fmt::Debug for WireHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireHandler")
            .field("node_id", &hex::encode(&self.node.node_id[..4]))
            .finish()
    }
}

impl ProtocolHandler for WireHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let node = self.node.clone();
        let local_hello = make_local_hello(&node);
        let enabled_algs = {
            let core = node.core.lock().unwrap();
            let h = core.store.latest_height() + 1;
            core.store.params_at(h).enabled_sig_algs
        };
        let verified = match perform_inbound_handshake(
            &conn,
            &local_hello,
            node.network,
            &node.genesis_hash,
            &enabled_algs,
            |nid| lookup_roster_pk(&node, nid),
        )
        .await
        {
            Ok(v) => v,
            Err(_) => {
                node.metrics
                    .handshakes_rejected
                    .fetch_add(1, Ordering::Relaxed);
                conn.close(1u32.into(), b"peer_hello_rejected");
                return Ok(());
            }
        };

        node.metrics.handshakes_ok.fetch_add(1, Ordering::Relaxed);
        let peer_nid = verified.node_id;
        {
            let mut core = node.core.lock().unwrap();
            core.geo.record_rtt(peer_nid, verified.initial_rtt);
            core.max_seen_peer_height = core.max_seen_peer_height.max(verified.latest_block);
        }
        node.known_endpoints
            .write()
            .await
            .insert(peer_nid, verified.endpoint_id);
        node.peers
            .write()
            .await
            .entry(peer_nid)
            .and_modify(|sess| {
                if sess.conn.close_reason().is_some() {
                    sess.conn = conn.clone();
                }
            })
            .or_insert(PeerSession { conn: conn.clone() });

        run_authenticated_connection_loop(node, peer_nid, conn).await;
        Ok(())
    }
}

fn run_authenticated_connection_loop(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    conn: Connection,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(async move {
        while !node.stopped.load(Ordering::Acquire) {
            let Ok((send, recv)) = conn.accept_bi().await else {
                break;
            };
            let node_c = node.clone();
            tokio::spawn(async move {
                handle_wire_stream(node_c, peer_node_id, send, recv).await;
            });
        }
    })
}

async fn handle_wire_stream(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
) {
    let (frame, val) = match read_frame(&mut recv, Duration::from_secs(25)).await {
        Ok(x) => x,
        Err(_) => {
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            let _ = send.finish();
            return;
        }
    };

    match frame.msg_tag {
        TAG_BLOCK_PROPOSE => {
            let Ok(prop) = BlockPropose::from_cbor(&val) else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            let _ = write_status(&mut send, StreamStatus::Ok).await;
            let _ = send.finish();

            let acts = {
                let mut core = node.core.lock().unwrap();
                if prop.block_height != core.bft.cfg.height {
                    Vec::new()
                } else {
                    let NodeCore {
                        lips,
                        store,
                        wal,
                        bft,
                        pending_records,
                        ..
                    } = &mut *core;
                    bft.on_propose(prop, &node.auth_keypair, wal, |hdr, body| {
                        apply_block(store, store, lips, hdr, body, pending_records).is_ok()
                    })
                    .unwrap_or_default()
                }
            };
            if !acts.is_empty() {
                dispatch_bft_actions(node, acts).await;
            }
        }
        TAG_BLOCK_PREVOTE => {
            let Ok(vote) = Vote::from_cbor(&val) else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            let _ = write_status(&mut send, StreamStatus::Ok).await;
            let _ = send.finish();

            let acts = {
                let mut core = node.core.lock().unwrap();
                if vote.block_height != core.bft.cfg.height {
                    Vec::new()
                } else {
                    let prev_r = core.bft.round;
                    let NodeCore { bft, wal, .. } = &mut *core;
                    let a = bft
                        .on_prevote(vote, &node.auth_keypair, wal)
                        .unwrap_or_default();
                    if core.bft.round > prev_r {
                        core.round_started_at = Instant::now();
                    }
                    a
                }
            };
            if !acts.is_empty() {
                dispatch_bft_actions(node, acts).await;
            }
        }
        TAG_BLOCK_PRECOMMIT => {
            let Ok(vote) = Vote::from_cbor(&val) else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            let _ = write_status(&mut send, StreamStatus::Ok).await;
            let _ = send.finish();

            let acts = {
                let mut core = node.core.lock().unwrap();
                if vote.block_height != core.bft.cfg.height {
                    Vec::new()
                } else {
                    let prev_r = core.bft.round;
                    let NodeCore { bft, wal, .. } = &mut *core;
                    let a = bft
                        .on_precommit(vote, &node.auth_keypair, wal)
                        .unwrap_or_default();
                    if core.bft.round > prev_r {
                        core.round_started_at = Instant::now();
                    }
                    a
                }
            };
            if !acts.is_empty() {
                dispatch_bft_actions(node, acts).await;
            }
        }
        TAG_LEDGER_TX_FORWARD => {
            if let Ok(fwd) = LedgerTxForward::from_cbor(&val) {
                node.core.lock().unwrap().pending_ledger_txs.push(fwd.tx_header);
                let _ = write_status(&mut send, StreamStatus::Ok).await;
            } else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            }
            let _ = send.finish();
        }
        TAG_WANT_PROPOSAL => {
            let Ok(req) = WantProposal::from_cbor(&val) else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            let maybe_prop = {
                let core = node.core.lock().unwrap();
                core.bft.on_want_proposal(peer_node_id, &req)
            };
            if let Some(BftAction::RespondProposal { propose, .. }) = maybe_prop {
                let _ = write_status_and_frame_timeout(
                    &mut send,
                    TAG_BLOCK_PROPOSE,
                    propose.encode_canonical(),
                    Duration::from_secs(25),
                )
                .await;
            } else {
                let _ = write_status(&mut send, StreamStatus::NotFound).await;
            }
            let _ = send.finish();
        }
        TAG_DOUBLE_SIGN_REPORT => {
            if let Ok(ds) = DoubleSignReport::from_cbor(&val) {
                node.metrics
                    .double_signs_detected
                    .fetch_add(1, Ordering::Relaxed);
                node.core.lock().unwrap().double_signs.push(ds);
                let _ = write_status(&mut send, StreamStatus::Ok).await;
            } else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            }
            let _ = send.finish();
        }
        TAG_WANT_BLOCK => {
            let Ok(req) = WantBlock::from_cbor(&val) else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            let Ok(_permit) = node.block_sync_sem.clone().try_acquire_owned() else {
                let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
                let _ = send.finish();
                return;
            };
            let resp_opt = build_block_response(&node, &req);
            match resp_opt {
                Some(resp) => {
                    if write_status_and_frame_timeout(
                        &mut send,
                        TAG_BLOCK_RESPONSE,
                        resp.encode_canonical(),
                        Duration::from_secs(25),
                    )
                    .await
                    .is_ok()
                    {
                        let _ = send.finish();
                        // Hold `block_sync_sem` permit until the peer ACTUALLY receives & ACKs the stream
                        // (prevents `noq` send_window bufferbloat pileup across concurrent 0x74 uploads!).
                        let _ = tokio::time::timeout(Duration::from_secs(20), send.stopped()).await;
                        return;
                    }
                }
                None => {
                    let _ = write_status(&mut send, StreamStatus::NotFound).await;
                }
            }
            let _ = send.finish();
        }
        TAG_BLOCK_SHARD_PUSH => {
            let Ok(push) = BlockShardPush::from_cbor(&val) else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            let outcome = ingest_shard_push_verified(&node, peer_node_id, &push);
            match outcome {
                Ok(res) => {
                    let _ = write_status(&mut send, StreamStatus::Ok).await;
                    let _ = send.finish();
                    post_process_shard_ingest(node, peer_node_id, push, res, true).await;
                }
                Err(status) => {
                    if status == StreamStatus::InvalidMsg {
                        node.metrics
                            .shards_rejected_invalid
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = write_status(&mut send, status).await;
                    let _ = send.finish();
                }
            }
        }
        TAG_BLOCK_SHARD_SYNC => {
            let Ok(sync_msg) = BlockShardSync::from_cbor(&val) else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            match sync_msg {
                BlockShardSync::Have {
                    block_height,
                    header_hash,
                    have_bitmask,
                } => {
                    let trigger_pull = {
                        let mut core = node.core.lock().unwrap();
                        core.s2d.on_peer_have(
                            peer_node_id,
                            block_height,
                            header_hash,
                            have_bitmask,
                        );
                        core.s2d.has_active_inflight()
                    };
                    let _ = write_status(&mut send, StreamStatus::Ok).await;
                    let _ = send.finish();
                    if trigger_pull {
                        let node_c = node.clone();
                        tokio::spawn(async move {
                            run_s2d_pull_and_fallback_tick(node_c).await;
                        });
                    }
                }
                BlockShardSync::WantShard {
                    block_height,
                    header_hash,
                    shard_index,
                } => {
                    let shard_opt = node
                        .core
                        .lock()
                        .unwrap()
                        .s2d
                        .get_shard(block_height, &header_hash, shard_index);
                    let Some(shard_bytes) = shard_opt else {
                        let _ = write_status(&mut send, StreamStatus::NotFound).await;
                        let _ = send.finish();
                        return;
                    };
                    // Enforce per-peer fairness (`<= MAX_SHARD_UPLOAD_PER_PEER` concurrent WantShard per peer) + global cap.
                    let peer_slot_ok = {
                        let mut counts = node.active_shard_upload_peers.lock().unwrap();
                        let cur = counts.entry(peer_node_id).or_insert(0);
                        if *cur < MAX_SHARD_UPLOAD_PER_PEER {
                            *cur += 1;
                            true
                        } else {
                            false
                        }
                    };
                    if !peer_slot_ok {
                        node.metrics
                            .shard_upload_busy_replies
                            .fetch_add(1, Ordering::Relaxed);
                        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
                        let _ = send.finish();
                        return;
                    }
                    struct PeerUploadGuard<'a> {
                        map: &'a StdMutex<BTreeMap<NodeId, usize>>,
                        peer: NodeId,
                    }
                    impl Drop for PeerUploadGuard<'_> {
                        fn drop(&mut self) {
                            let mut g = self.map.lock().unwrap();
                            if let Some(c) = g.get_mut(&self.peer) {
                                *c = c.saturating_sub(1);
                                if *c == 0 {
                                    g.remove(&self.peer);
                                }
                            }
                        }
                    }
                    let _peer_guard = PeerUploadGuard {
                        map: &node.active_shard_upload_peers,
                        peer: peer_node_id,
                    };

                    let Ok(_permit) = node.shard_upload_sem.clone().try_acquire_owned() else {
                        node.metrics
                            .shard_upload_busy_replies
                            .fetch_add(1, Ordering::Relaxed);
                        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
                        let _ = send.finish();
                        return;
                    };
                    let push = BlockShardPush {
                        block_height,
                        header_hash,
                        shard_index,
                        shard_bytes,
                        announce_opt: None,
                    };
                    if write_status_and_frame(
                        &mut send,
                        TAG_BLOCK_SHARD_PUSH,
                        push.encode_canonical(),
                    )
                    .await
                    .is_ok()
                    {
                        let _ = send.finish();
                        // Hold `shard_upload_sem` + per-peer guard until the peer ACKs FIN
                        // (capped at 4s so a stalled peer never jams a 40 Mbps upload slot).
                        let _ = tokio::time::timeout(Duration::from_secs(4), send.stopped()).await;
                        return;
                    }
                    let _ = send.finish();
                }
            }
        }
        _ => {
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            let _ = send.finish();
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers: Handshake, PeerPool, BFT Actions, S2d Cascade, and `0x74` Sync
// ---------------------------------------------------------------------------

#[inline]
fn bft_quorum_q(w: usize) -> usize {
    (2 * w) / 3 + 1
}

fn make_bft_config_for_height(store: &SqliteChainStore, height: u64) -> BftHeightConfig {
    let roster = store.roster_at(height - 1).expect("roster exists");
    let prev_meta = store.block_meta(height - 1).expect("prev meta exists");
    let params = store.params_at(height);
    let witnesses = select_witnesses(&roster, &prev_meta.next_block_seed, height, &params);
    let quorum = bft_quorum_q(witnesses.len());
    let witness_pubkeys = witnesses
        .iter()
        .map(|id| (*id, roster[id].auth_pubkey.clone()))
        .collect();
    BftHeightConfig {
        network: store.network(),
        chain_context_hash: store.active_chain_hash(height),
        height,
        witnesses,
        witness_pubkeys,
        quorum,
        enabled_sig_algs: params.enabled_sig_algs,
    }
}

fn make_local_hello(node: &NodeInner) -> lemmarium_protocol::types::PeerHello {
    let (latest_block, latest_block_hash) = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height();
        let meta = core.store.block_meta(h).expect("meta exists");
        (h, meta.header_hash)
    };
    let nonce = node.nonce_counter.fetch_add(1, Ordering::Relaxed);
    build_peer_hello(
        node.network,
        node.genesis_hash,
        latest_block,
        latest_block_hash,
        node.is_archive,
        &node.auth_keypair,
        node.endpoint_id,
        nonce,
    )
}

fn lookup_roster_pk(node: &NodeInner, nid: &NodeId) -> Option<AuthPubKey> {
    let core = node.core.lock().unwrap();
    let h = core.store.latest_height();
    let roster = core.store.roster_at(h)?;
    roster.get(nid).map(|leaf| leaf.auth_pubkey.clone())
}

async fn get_or_connect_peer(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    explicit_ep: Option<EndpointId>,
) -> Result<Connection, String> {
    if let Some(sess) = node.peers.read().await.get(&peer_node_id)
        && sess.conn.close_reason().is_none()
    {
        return Ok(sess.conn.clone());
    }
    let ep_id = match explicit_ep {
        Some(e) => e,
        None => *node
            .known_endpoints
            .read()
            .await
            .get(&peer_node_id)
            .ok_or_else(|| "unknown peer EndpointId".to_string())?,
    };
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        node.endpoint.connect(ep_id, WIRE_ALPN),
    )
    .await
    .map_err(|_| "connect timeout".to_string())?
    .map_err(|e| e.to_string())?;

    let local_hello = make_local_hello(&node);
    let enabled_algs = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height() + 1;
        core.store.params_at(h).enabled_sig_algs
    };
    let verified = perform_outbound_handshake(
        &conn,
        &local_hello,
        node.network,
        &node.genesis_hash,
        &enabled_algs,
        |nid| lookup_roster_pk(&node, nid),
    )
    .await
    .map_err(|e| {
        node.metrics
            .handshakes_rejected
            .fetch_add(1, Ordering::Relaxed);
        conn.close(1u32.into(), b"outbound_hello_failed");
        e.to_string()
    })?;

    if verified.node_id != peer_node_id {
        conn.close(1u32.into(), b"node_id_mismatch");
        return Err("peer NodeId mismatch after 0x40".into());
    }
    node.metrics.handshakes_ok.fetch_add(1, Ordering::Relaxed);
    {
        let mut core = node.core.lock().unwrap();
        core.geo.record_rtt(peer_node_id, verified.initial_rtt);
        core.max_seen_peer_height = core.max_seen_peer_height.max(verified.latest_block);
    }
    node.peers
        .write()
        .await
        .entry(peer_node_id)
        .and_modify(|sess| {
            if sess.conn.close_reason().is_some() {
                sess.conn = conn.clone();
            }
        })
        .or_insert(PeerSession { conn: conn.clone() });

    // Spawn inbound stream accept loop on this outbound connection as well (symmetric QUIC reuse!)
    let node_c = node.clone();
    let conn_c = conn.clone();
    tokio::spawn(async move {
        run_authenticated_connection_loop(node_c, peer_node_id, conn_c).await;
    });

    Ok(conn)
}

fn try_propose_current_round(node: &NodeInner) -> Vec<BftAction> {
    let mut core = node.core.lock().unwrap();
    let h = core.bft.cfg.height;
    let r = core.bft.round;
    if !core.proposed_rounds.insert((h, r)) {
        return Vec::new();
    }
    let prev_meta = core.store.block_meta(h - 1).expect("prev meta");
    let ctx = core.store.active_chain_hash(h);
    let now_utc = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let ts = now_utc.max(prev_meta.timestamp_utc + 1);
    let reveal = node.bls_secret.sign_pop(&bls_seed_reveal_digest(
        node.network,
        &ctx,
        h,
        &prev_meta.next_block_seed,
    ));

    let mut body = if let Some(queued) = core.queued_bodies.get(&h).cloned() {
        queued
    } else {
        BlockBody {
            ledger_txs: core.pending_ledger_txs.clone(),
            ..Default::default()
        }
    };

    // SPEC-01 §6.1 Phase 6a: on archive audit blocks (`h % archive_audit_interval_blocks == 0`),
    // if `ArchivableList[h-1]` is empty, all archives in the current `audit_slice` pass by default!
    let params_h = core.store.params_at(h);
    if h.is_multiple_of(params_h.archive_audit_interval_blocks)
        && body.passed_archive_nodes.is_empty()
        && core.store.archivable_list_len(h - 1) == 0
        && let Some(roster_prev) = core.store.roster_at(h - 1)
    {
        let pre_archives: Vec<NodeId> = roster_prev
            .iter()
            .filter(|(_, v)| v.is_archive)
            .map(|(&nid, _)| nid)
            .collect();
        if !pre_archives.is_empty() {
            let gas_cursor = core
                .store
                .get_leaf(
                    StateTreeId::Gas,
                    &lemmarium_protocol::state_leaves::key_gas_singleton(),
                )
                .and_then(|raw| {
                    lemmarium_protocol::state_leaves::GasSingletonLeaf::decode_canonical(&raw).ok()
                })
                .map(|g| g.audit_cursor as usize)
                .unwrap_or(0);
            let start = gas_cursor % pre_archives.len();
            let end = pre_archives.len().min(start + params_h.max_archive_audits_per_block);
            body.passed_archive_nodes = pre_archives[start..end].to_vec();
        }
    }

    let NodeCore {
        store,
        wal,
        bft,
        pending_records,
        ..
    } = &mut *core;

    bft.try_propose(&node.auth_keypair, wal, |round| {
        let (hdr, body_built, _) = build_candidate_block(
            store,
            store,
            &LipRegistry::new(),
            h,
            node.node_id,
            round,
            ts,
            reveal.clone(),
            body.clone(),
            pending_records,
            false,
        )
        .ok()?;
        Some((hdr, body_built, ProposeEvidence::default()))
    })
    .unwrap_or_default()
}

fn dispatch_bft_actions(
    node: Arc<NodeInner>,
    actions: Vec<BftAction>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(async move {
    for act in actions {
        match act {
            BftAction::BroadcastPropose(prop) => {
                let mut targets: Vec<NodeId> = {
                    let core = node.core.lock().unwrap();
                    let mut ts: Vec<NodeId> = core
                        .bft
                        .cfg
                        .witnesses
                        .iter()
                        .copied()
                        .filter(|&t| t != node.node_id)
                        .collect();
                    // Send to lowest-RTT witnesses first so they prevote fast and immediately
                    // serve `0x65 WANT_PROPOSAL` relay to distant continents!
                    ts.sort_by(|a, b| {
                        core.geo
                            .rtt_ms(a)
                            .total_cmp(&core.geo.rtt_ms(b))
                            .then_with(|| a.cmp(b))
                    });
                    ts
                };
                // Pace heavy (`> 256 KiB`) proposals at concurrency=2 so 4 × 3-4 MiB BBRv3 flows
                // never burst-overflow a single 40 Mbps home broadband uplink (`tc tbf`) into RTO!
                let is_heavy =
                    prop.body.ledger_txs.len() > 32 || prop.body.executed_tx_refs.len() > 32;
                let max_conc = if is_heavy { 2 } else { targets.len().max(1) };
                let prop_sem = Arc::new(Semaphore::new(max_conc));
                let node_outer = node.clone();
                tokio::spawn(async move {
                    for t in targets.drain(..) {
                        let Ok(permit) = prop_sem.clone().acquire_owned().await else {
                            break;
                        };
                        let node_c = node_outer.clone();
                        let p_c = prop.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Ok(conn) = get_or_connect_peer(node_c.clone(), t, None).await {
                                let res = send_one_way_typed_timeout(
                                    &conn,
                                    TAG_BLOCK_PROPOSE,
                                    &p_c,
                                    Duration::from_secs(25),
                                )
                                .await;
                                if res.is_err() && conn.close_reason().is_some() {
                                    node_c.peers.write().await.remove(&t);
                                }
                            }
                        });
                    }
                });
            }
            BftAction::BroadcastPrevote(vote) => {
                let targets = {
                    let core = node.core.lock().unwrap();
                    core.bft.cfg.witnesses.clone()
                };
                // Byzantine equivocation mode: ALSO broadcast a conflicting vote for a fake hash!
                let mut extra_votes = vec![vote.clone()];
                if node.byzantine == ByzantineMode::EquivocateVotes {
                    let ctx = {
                        let core = node.core.lock().unwrap();
                        core.store.active_chain_hash(vote.block_height)
                    };
                    let fake_h = sha256(&[b"byz-equiv-".as_slice(), &vote.round.to_be_bytes()].concat());
                    let mut v2 = Vote {
                        block_height: vote.block_height,
                        round: vote.round,
                        header_hash_opt: Some(fake_h),
                        witness_id: node.node_id,
                        sig: node.auth_keypair.sign_deterministic(&[0u8; 32]).unwrap(),
                    };
                    let d = v2.prevote_digest(node.network, &ctx);
                    v2.sig = node.auth_keypair.sign_deterministic(&d).unwrap();
                    extra_votes.push(v2);
                }
                for v_send in extra_votes {
                    for &t in &targets {
                        if t == node.node_id {
                            continue;
                        }
                        let node_c = node.clone();
                        let vc = v_send.clone();
                        tokio::spawn(async move {
                            if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                                let _ = send_one_way_typed(&conn, TAG_BLOCK_PREVOTE, &vc).await;
                            }
                        });
                    }
                }
            }
            BftAction::BroadcastPrecommit(vote) => {
                let targets = {
                    let core = node.core.lock().unwrap();
                    core.bft.cfg.witnesses.clone()
                };
                for t in targets {
                    if t == node.node_id {
                        continue;
                    }
                    let node_c = node.clone();
                    let vc = vote.clone();
                    tokio::spawn(async move {
                        if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                            let _ = send_one_way_typed(&conn, TAG_BLOCK_PRECOMMIT, &vc).await;
                        }
                    });
                }
            }
            BftAction::RequestProposal {
                mut target_witnesses,
                request,
            } => {
                // Prefer lowest-RTT non-proposer witness that already prevoted `Some(hh)`!
                {
                    let core = node.core.lock().unwrap();
                    let prop_id = core.bft.proposer_for_round(request.round);
                    target_witnesses.sort_by(|a, b| {
                        (*a == prop_id)
                            .cmp(&(*b == prop_id))
                            .then_with(|| core.geo.rtt_ms(a).total_cmp(&core.geo.rtt_ms(b)))
                            .then_with(|| a.cmp(b))
                    });
                }
                let node_c = node.clone();
                tokio::spawn(async move {
                    for t in target_witnesses {
                        if t == node_c.node_id {
                            continue;
                        }
                        let Ok(conn) = get_or_connect_peer(node_c.clone(), t, None).await else {
                            continue;
                        };
                        let Ok((mut send, mut recv)) = conn.open_bi().await else {
                            continue;
                        };
                        if write_typed_frame(&mut send, TAG_WANT_PROPOSAL, &request)
                            .await
                            .is_err()
                        {
                            continue;
                        }
                        let _ = send.finish();
                        if let Ok(Ok((_, val))) = read_status_and_frame(
                            &mut recv,
                            TAG_BLOCK_PROPOSE,
                            Duration::from_secs(25),
                        )
                        .await
                            && let Ok(prop) = BlockPropose::from_cbor(&val)
                        {
                            let acts = {
                                let mut core = node_c.core.lock().unwrap();
                                let NodeCore {
                                    lips,
                                    store,
                                    wal,
                                    bft,
                                    pending_records,
                                    ..
                                } = &mut *core;
                                bft.on_propose(prop, &node_c.auth_keypair, wal, |hdr, body| {
                                    apply_block(store, store, lips, hdr, body, pending_records)
                                        .is_ok()
                                })
                                .unwrap_or_default()
                            };
                            if !acts.is_empty() {
                                dispatch_bft_actions(node_c.clone(), acts).await;
                            }
                            break;
                        }
                    }
                });
            }
            BftAction::RespondProposal { .. } => {}
            BftAction::EmitDoubleSign(ds) => {
                node.metrics
                    .double_signs_detected
                    .fetch_add(1, Ordering::Relaxed);
                node.core.lock().unwrap().double_signs.push(ds.clone());
                let peers: Vec<NodeId> = node.peers.read().await.keys().copied().collect();
                for t in peers {
                    let node_c = node.clone();
                    let dsc = ds.clone();
                    tokio::spawn(async move {
                        if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                            let _ = send_one_way_typed(&conn, TAG_DOUBLE_SIGN_REPORT, &dsc).await;
                        }
                    });
                }
            }
            BftAction::FinalizeBlock(block) => {
                if try_commit_block_and_advance(&node, &block) {
                    announce_and_seed_s2d(node.clone(), block).await;
                }
            }
            BftAction::SafetyHalt(_reason) => {
                // Halt this height cleanly (BftEngine is already in SafetyHalted)
            }
        }
    }
    })
}

fn try_commit_block_and_advance(node: &NodeInner, block: &Block) -> bool {
    let mut core = node.core.lock().unwrap();
    let h = block.header.block_height;
    let cur_h = core.store.latest_height();
    if h != cur_h + 1 {
        return false;
    }
    let res = match apply_block(
        &core.store,
        &core.store,
        &core.lips,
        &block.header,
        &block.body,
        &core.pending_records,
    ) {
        Ok(r) => r,
        Err(_) => return false,
    };
    let NodeCore {
        store,
        wal,
        pending_records,
        ..
    } = &mut *core;
    if store
        .commit_block_and_clean_wal(wal, block, pending_records, &res)
        .is_err()
    {
        return false;
    }
    core.queued_bodies.remove(&h);
    // Remove included ledger txs from pending pool
    let included_cids: BTreeSet<Hash32> = block
        .body
        .ledger_txs
        .iter()
        .map(TxHeader::tx_cid)
        .collect();
    core.pending_ledger_txs
        .retain(|tx| !included_cids.contains(&tx.tx_cid()));

    // Advance BftEngine to height `h + 1`
    let next_cfg = make_bft_config_for_height(&core.store, h + 1);
    core.bft = BftEngine::new(node.node_id, next_cfg, &core.wal);
    core.last_block_committed_at = Instant::now();
    core.round_started_at = Instant::now();
    let arrival_ms = core
        .block_arrival_times_ms
        .entry(h)
        .or_insert(0.0);
    let _ = arrival_ms;
    node.metrics
        .blocks_committed
        .fetch_add(1, Ordering::Relaxed);
    true
}

/// Wave-1 S2d announcement (`0x82` on `TopicId_blk`) + striped `0x79` shard push to direct peers.
async fn announce_and_seed_s2d(node: Arc<NodeInner>, block: Block) {
    let h = block.header.block_height;
    let hh = block.header.header_hash();
    let (ctx, is_witness_for_h) = {
        let core = node.core.lock().unwrap();
        let ctx = core.store.active_chain_hash(h);
        let roster = core.store.roster_at(h - 1);
        let meta = core.store.block_meta(h - 1);
        let is_w = match (roster, meta) {
            (Some(r), Some(m)) => {
                let params = core.store.params_at(h);
                select_witnesses(&r, &m.next_block_seed, h, &params).contains(&node.node_id)
            }
            _ => false,
        };
        (ctx, is_w)
    };
    if !is_witness_for_h {
        return;
    }

    let Ok((mut ann, mut shards)) =
        build_announce_and_shards(&block, node.node_id, &node.auth_keypair, node.network, &ctx)
    else {
        return;
    };

    // Byzantine shard poisoning mode: corrupt shard hashes & shard bytes!
    if node.byzantine == ByzantineMode::PoisonShards {
        for sh in &mut ann.shard_hashes {
            sh[0] ^= 0xFF;
        }
        let dig = ann.announce_digest(node.network, &ctx);
        ann.announce_sig = node.auth_keypair.sign_deterministic(&dig).unwrap();
        for s in &mut shards {
            if !s.is_empty() {
                s[0] ^= 0xAA;
            }
        }
    } else {
        node.core
            .lock()
            .unwrap()
            .s2d
            .register_completed_local(block.clone(), ann.clone(), shards.clone());
    }

    // 1. Broadcast `0x82 BLOCK_FINALIZED_ANNOUNCE` on isolated `TopicId_blk` (`<= 32 KiB`)
    let mut ann_frame = Vec::new();
    ann_frame.push(TAG_BLOCK_FINALIZED_ANNOUNCE);
    ann_frame.extend_from_slice(&ann.encode_canonical());
    let _ = node.gossip_blk_tx.broadcast(Bytes::from(ann_frame)).await;

    // If `<= 2 KiB` inline fast-path succeeded, also stripe shard 0 only if > 2 KiB
    if ann.inline_body_opt.is_some() {
        return;
    }

    // 2. Wave-1 striped `0x79` shard seeding to all connected peers (round-robin stripe!)
    let peers: Vec<NodeId> = node.peers.read().await.keys().copied().collect();
    if peers.is_empty() {
        return;
    }
    let total_shards = shards.len();
    let full_mask = if total_shards >= 32 {
        u32::MAX
    } else {
        (1u32 << total_shards) - 1
    };
    let ranked_peers = {
        let core = node.core.lock().unwrap();
        core.geo.select_neighbors(&peers, peers.len(), h)
    };
    // Advertise proposer `0x7A(HAVE, full_mask)` after a 900ms head-start so Wave-1 pushes
    // claim uncontested 40 Mbps uplink first and peers start serving each other, while STILL
    // providing a fast repair backstop if Wave-1 peers die!
    if node.byzantine != ByzantineMode::PoisonShards {
        let node_have = node.clone();
        let peers_have = ranked_peers.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(900)).await;
            broadcast_have_bitmask(node_have, &peers_have, h, hh, full_mask).await;
        });
    }
    let node_seed = node.clone();
    tokio::spawn(async move {
        let peer_count = ranked_peers.len();
        for (idx, shard) in shards.into_iter().enumerate() {
            let Ok(permit) = node_seed.shard_push_sem.clone().acquire_owned().await else {
                break;
            };
            let target = ranked_peers[idx % peer_count];
            let backup_target = ranked_peers[(idx + peer_count / 2 + 1) % peer_count];
            let push = BlockShardPush {
                block_height: h,
                header_hash: hh,
                shard_index: idx as u8,
                shard_bytes: shard,
                announce_opt: Some(ann.clone()),
            };
            let node_c = node_seed.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let mut ok = false;
                if let Ok(conn) = get_or_connect_peer(node_c.clone(), target, None).await {
                    let res = send_one_way_typed_timeout(
                        &conn,
                        TAG_BLOCK_SHARD_PUSH,
                        &push,
                        Duration::from_millis(2_500),
                    )
                    .await;
                    if res.is_ok() {
                        ok = true;
                    } else if conn.close_reason().is_some() {
                        node_c.peers.write().await.remove(&target);
                    }
                }
                if !ok
                    && backup_target != target
                    && let Ok(conn2) = get_or_connect_peer(node_c.clone(), backup_target, None).await
                {
                    let _ = send_one_way_typed_timeout(
                        &conn2,
                        TAG_BLOCK_SHARD_PUSH,
                        &push,
                        Duration::from_secs(5),
                    )
                    .await;
                }
            });
        }
    });
}

async fn handle_gossip_blk_bytes(node: Arc<NodeInner>, bytes: &[u8]) {
    if bytes.is_empty() || bytes[0] != TAG_BLOCK_FINALIZED_ANNOUNCE {
        return;
    }
    let Ok(ann) = BlockFinalizedAnnounce::decode_canonical(&bytes[1..]) else {
        return;
    };
    let h = ann.header.block_height;
    {
        let mut core = node.core.lock().unwrap();
        core.max_seen_peer_height = core.max_seen_peer_height.max(h);
    }
    let outcome = verify_and_register_announce(&node, ann);
    match outcome {
        Ok(AnnounceOutcome::ReconstructedInline { block, .. }) => {
            try_commit_block_and_advance(&node, &block);
        }
        Ok(AnnounceOutcome::Registered { .. }) => {}
        Ok(AnnounceOutcome::AlreadyCompleted | AnnounceOutcome::ShardSetCapReached) => {}
        Err("height_ahead_need_sync") => {
            // Node is lagging behind `h`: trigger `0x74 WANT_BLOCK` catch-up!
            let _ = h;
            run_lagging_block_sync_tick(node).await;
        }
        Err(_) => {
            node.metrics
                .shards_rejected_invalid
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn verify_and_register_announce(
    node: &NodeInner,
    ann: BlockFinalizedAnnounce,
) -> Result<AnnounceOutcome, &'static str> {
    let mut core = node.core.lock().unwrap();
    let h = ann.header.block_height;
    if h == 0 || h <= core.store.latest_height() {
        return Ok(AnnounceOutcome::AlreadyCompleted);
    }
    if h > core.store.latest_height() + 1 {
        return Err("height_ahead_need_sync");
    }
    let roster = core.store.roster_at(h - 1).ok_or("missing roster")?;
    let prev_meta = core.store.block_meta(h - 1).ok_or("missing prev meta")?;
    let params = core.store.params_at(h);
    let witnesses = select_witnesses(&roster, &prev_meta.next_block_seed, h, &params);
    let quorum = bft_quorum_q(witnesses.len());
    let wit_pks: BTreeMap<NodeId, AuthPubKey> = witnesses
        .iter()
        .map(|id| (*id, roster[id].auth_pubkey.clone()))
        .collect();
    let ctx = core.store.active_chain_hash(h);
    let fec = verify_announce(
        &ann,
        node.network,
        &ctx,
        &witnesses,
        &wit_pks,
        quorum,
        &params.enabled_sig_algs,
    )?;
    core.s2d.on_verified_announce(ann, fec)
}

fn ingest_shard_push_verified(
    node: &NodeInner,
    from_peer: NodeId,
    push: &BlockShardPush,
) -> Result<ShardIngestOutcome, StreamStatus> {
    if let Some(ann) = &push.announce_opt
        && verify_and_register_announce(node, ann.clone()).is_err()
    {
        return Err(StreamStatus::InvalidMsg);
    }
    let mut core = node.core.lock().unwrap();
    let res = core.s2d.on_shard_push(from_peer, push)?;
    node.metrics.shards_pushed_ok.fetch_add(1, Ordering::Relaxed);
    Ok(res)
}

async fn post_process_shard_ingest(
    node: Arc<NodeInner>,
    from_peer: NodeId,
    push: BlockShardPush,
    outcome: ShardIngestOutcome,
    is_pushed: bool,
) {
    let peers: Vec<NodeId> = node
        .peers
        .read()
        .await
        .keys()
        .copied()
        .filter(|&p| p != from_peer)
        .collect();

    match outcome {
        ShardIngestOutcome::Duplicate => {}
        ShardIngestOutcome::StoredNew {
            shard_index,
            have_bitmask,
            should_send_have,
            ..
        } => {
            // Bounded 1-hop Cut-Through forward ONLY for Wave-1 seeded shards (`is_pushed && announce_opt.is_some()`):
            // forwards 1 copy to the lowest-RTT neighbor without `announce_opt` (stopping recursive push storms!)
            // so total network bandwidth stays ~1.08x instead of 3.4x duplicate push congestion, while
            // immediate `0x7A(HAVE)` + rarest-first non-proposer `0x7A(WANT_SHARD)` finishes the swarm!
            if is_pushed && push.announce_opt.is_some() {
                let candidates: Vec<NodeId> = {
                    let core = node.core.lock().unwrap();
                    let eligible: Vec<NodeId> = peers
                        .iter()
                        .copied()
                        .filter(|p| {
                            !core.s2d.peer_already_has(
                                push.block_height,
                                &push.header_hash,
                                p,
                                shard_index,
                            )
                        })
                        .collect();
                    let my_salt = u64::from_be_bytes(node.node_id[0..8].try_into().unwrap())
                        ^ push.block_height.wrapping_mul(31)
                        ^ (shard_index as u64).wrapping_mul(0x9E37_79B9);
                    // Bounded 1-hop Cut-Through to 2 neighbors (1 lowest-RTT same-continent peer +
                    // 1 cross-continent bridge): seeds every continent locally at 30ms RTT in ~1s
                    // while `announce_opt: None` prevents any recursive 2-hop push amplification!
                    core.geo.select_neighbors(&eligible, 2, my_salt)
                };
                let fwd_push = BlockShardPush {
                    block_height: push.block_height,
                    header_hash: push.header_hash,
                    shard_index,
                    shard_bytes: push.shard_bytes,
                    announce_opt: None,
                };
                let node_fwd = node.clone();
                tokio::spawn(async move {
                    for target in candidates {
                        let Ok(permit) = node_fwd.shard_push_sem.clone().acquire_owned().await else {
                            break;
                        };
                        let node_c = node_fwd.clone();
                        let p_c = fwd_push.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Ok(conn) = get_or_connect_peer(node_c.clone(), target, None).await
                            {
                                let res = send_one_way_typed_timeout(
                                    &conn,
                                    TAG_BLOCK_SHARD_PUSH,
                                    &p_c,
                                    Duration::from_secs(4),
                                )
                                .await;
                                if res.is_err() && conn.close_reason().is_some() {
                                    node_c.peers.write().await.remove(&target);
                                }
                            }
                        });
                    }
                });
            }
            if should_send_have {
                broadcast_have_bitmask(node, &peers, push.block_height, push.header_hash, have_bitmask)
                    .await;
            }
        }
        ShardIngestOutcome::Reconstructed {
            block,
            have_bitmask,
            ..
        } => {
            // Commit reconstructed block + inform BftEngine (`on_finalized_block`) + advertise full HAVE
            // to ALL connected peers (including `from_peer`, which may still be missing other shards!).
            {
                let mut core = node.core.lock().unwrap();
                let _ = core.bft.on_finalized_block((*block).clone(), |_, _| true);
            }
            try_commit_block_and_advance(&node, &block);
            let all_peers: Vec<NodeId> = node.peers.read().await.keys().copied().collect();
            broadcast_have_bitmask(
                node,
                &all_peers,
                push.block_height,
                push.header_hash,
                have_bitmask,
            )
            .await;
        }
    }
}

async fn broadcast_have_bitmask(
    node: Arc<NodeInner>,
    peers: &[NodeId],
    block_height: u64,
    header_hash: Hash32,
    have_bitmask: u32,
) {
    let msg = BlockShardSync::Have {
        block_height,
        header_hash,
        have_bitmask,
    };
    for &p in peers {
        let node_c = node.clone();
        let m_c = msg.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, p, None).await {
                let _ = send_one_way_typed(&conn, TAG_BLOCK_SHARD_SYNC, &m_c).await;
            }
        });
    }
}

fn run_s2d_pull_and_fallback_tick(
    node: Arc<NodeInner>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(async move {
    let peers: Vec<NodeId> = {
        let guard = node.peers.read().await;
        guard
            .iter()
            .filter(|(_, sess)| sess.conn.close_reason().is_none())
            .map(|(id, _)| *id)
            .collect()
    };
    if peers.is_empty() {
        return;
    }
    let now = Instant::now();
    let (pulls, fallbacks) = {
        let mut core = node.core.lock().unwrap();
        let NodeCore { s2d, geo, .. } = &mut *core;
        let pulls = s2d.plan_rarest_pulls(now, MAX_SHARD_UPLOAD_PER_PEER, &peers, geo);
        let fallbacks = s2d.take_fallback_heights(now);
        (pulls, fallbacks)
    };

    for (h, hh, shard_idx, peer) in pulls {
        node.metrics.shard_pulls_sent.fetch_add(1, Ordering::Relaxed);
        let node_c = node.clone();
        tokio::spawn(async move {
            let Ok(conn) = get_or_connect_peer(node_c.clone(), peer, None).await else {
                node_c.core.lock().unwrap().s2d.finish_inflight_pull(
                    h,
                    hh,
                    shard_idx,
                    peer,
                    Some(Duration::from_secs(10)),
                );
                return;
            };
            match send_want_shard(&conn, h, hh, shard_idx).await {
                Ok(Ok(push)) => {
                    {
                        let mut core = node_c.core.lock().unwrap();
                        if let Some(rtt) = conn.rtt(iroh::endpoint::PathId::ZERO) {
                            core.geo.record_rtt(peer, rtt);
                        }
                        core.s2d.finish_inflight_pull(h, hh, shard_idx, peer, None);
                    }
                    if let Ok(res) = ingest_shard_push_verified(&node_c, peer, &push) {
                        let need_more = matches!(res, ShardIngestOutcome::StoredNew { .. });
                        post_process_shard_ingest(node_c.clone(), peer, push, res, false).await;
                        if need_more {
                            // Event-driven sliding window refill: immediately pipeline next missing shard
                            // without waiting for the 150ms polling tick!
                            let node_next = node_c.clone();
                            tokio::spawn(Box::pin(async move {
                                run_s2d_pull_and_fallback_tick(node_next).await;
                            }));
                        }
                    }
                }
                Ok(Err(st)) => {
                    match st {
                        StreamStatus::BusyOrFull => {
                            node_c
                                .metrics
                                .shard_pulls_busy
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        StreamStatus::NotFound => {
                            node_c
                                .metrics
                                .shard_pulls_not_found
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        _ => {}
                    }
                    // Live peer replied `BusyOrFull`/`NotFound`: brief 300ms backoff + immediate pivot!
                    node_c.core.lock().unwrap().s2d.finish_inflight_pull(
                        h,
                        hh,
                        shard_idx,
                        peer,
                        Some(Duration::from_millis(300)),
                    );
                    let node_next = node_c.clone();
                    tokio::spawn(Box::pin(async move {
                        run_s2d_pull_and_fallback_tick(node_next).await;
                    }));
                }
                Err(_) => {
                    node_c
                        .metrics
                        .shard_pulls_timeout
                        .fetch_add(1, Ordering::Relaxed);
                    // Dead connection -> 12s quarantine; single timeout -> 1.5s backoff (escalates if repeated!)
                    let backoff = if conn.close_reason().is_some() {
                        node_c.peers.write().await.remove(&peer);
                        Duration::from_secs(12)
                    } else {
                        Duration::from_millis(1_500)
                    };
                    node_c.core.lock().unwrap().s2d.finish_inflight_pull(
                        h,
                        hh,
                        shard_idx,
                        peer,
                        Some(backoff),
                    );
                }
            }
        });
    }

    for (h, preferred_holders) in fallbacks {
        node.metrics
            .block_fallbacks_0x74
            .fetch_add(1, Ordering::Relaxed);
        let node_c = node.clone();
        let mut ordered_peers = preferred_holders;
        // Sort `0x74` fallback holders by lowest Geo-RTT so we never pull a monolithic 3.86 MiB block
        // over a 1000ms EU<->SA link when a 30ms intra-continent peer holds it!
        {
            let core = node.core.lock().unwrap();
            ordered_peers.sort_by(|a, b| {
                core.geo
                    .rtt_ms(a)
                    .total_cmp(&core.geo.rtt_ms(b))
                    .then_with(|| a.cmp(b))
            });
        }
        for &p in &peers {
            if !ordered_peers.contains(&p) {
                ordered_peers.push(p);
            }
        }
        tokio::spawn(async move {
            pull_blocks_via_0x74(node_c, &ordered_peers, h, 4).await;
        });
    }
    })
}

async fn run_lagging_block_sync_tick(node: Arc<NodeInner>) {
    let local_h = {
        let core = node.core.lock().unwrap();
        if core.s2d.has_active_inflight() {
            return;
        }
        core.store.latest_height()
    };
    let peers: Vec<NodeId> = {
        let guard = node.peers.read().await;
        guard
            .iter()
            .filter(|(_, sess)| sess.conn.close_reason().is_none())
            .map(|(id, _)| *id)
            .collect()
    };
    if peers.is_empty() {
        return;
    }
    pull_blocks_via_0x74(node, &peers, local_h + 1, 16).await;
}

async fn pull_blocks_via_0x74(
    node: Arc<NodeInner>,
    peers: &[NodeId],
    from_block: u64,
    max_count: u16,
) {
    let req = WantBlock {
        from_block,
        max_count,
        want_genesis: false,
    };
    for &p in peers {
        let Ok(conn) = get_or_connect_peer(node.clone(), p, None).await else {
            continue;
        };
        let Ok((mut send, mut recv)) =
            tokio::time::timeout(Duration::from_secs(2), conn.open_bi())
                .await
                .unwrap_or_else(|_| Err(iroh::endpoint::ConnectionError::LocallyClosed))
        else {
            if conn.close_reason().is_some() {
                node.peers.write().await.remove(&p);
            }
            continue;
        };
        if write_typed_frame(&mut send, TAG_WANT_BLOCK, &req)
            .await
            .is_err()
        {
            if conn.close_reason().is_some() {
                node.peers.write().await.remove(&p);
            }
            continue;
        }
        let _ = send.finish();
        match read_status_and_frame(&mut recv, TAG_BLOCK_RESPONSE, Duration::from_secs(25)).await {
            Ok(Ok((_, val))) => {
                if let Ok(resp) = BlockResponse::from_cbor(&val)
                    && !resp.blocks.is_empty()
                {
                    let mut committed_any = false;
                    for blk in resp.blocks {
                        let fc_ok = {
                            let mut core = node.core.lock().unwrap();
                            let h = blk.header.block_height;
                            if h == core.store.latest_height() + 1 {
                                let acts = core.bft.on_finalized_block(blk.clone(), |_, _| true);
                                matches!(acts.as_slice(), [BftAction::FinalizeBlock(_)])
                            } else {
                                false
                            }
                        };
                        if fc_ok && try_commit_block_and_advance(&node, &blk) {
                            committed_any = true;
                            let completed_have = node
                                .core
                                .lock()
                                .unwrap()
                                .s2d
                                .mark_completed_from_block(&blk);
                            if let Some((hh, full_mask)) = completed_have {
                                broadcast_have_bitmask(
                                    node.clone(),
                                    peers,
                                    blk.header.block_height,
                                    hh,
                                    full_mask,
                                )
                                .await;
                            }
                        }
                    }
                    if committed_any {
                        break;
                    }
                }
            }
            Ok(Err(_)) => {}
            Err(_) => {
                if conn.close_reason().is_some() {
                    node.peers.write().await.remove(&p);
                }
            }
        }
    }
}

fn build_block_response(node: &NodeInner, req: &WantBlock) -> Option<BlockResponse> {
    let core = node.core.lock().unwrap();
    if req.want_genesis {
        // SPEC-01 §3.4 N02: genesis-only page (`blocks = []`, `has_more = true`)
        return Some(BlockResponse {
            genesis_cbor: Some(core.genesis_cbor.clone()),
            genesis_goals_zstd: Some(Vec::new()),
            blocks: Vec::new(),
            has_more: true,
        });
    }
    let latest = core.store.latest_height();
    if req.from_block == 0 || req.from_block > latest {
        return None;
    }
    let mut blocks = Vec::new();
    let mut total_bytes = 0usize;
    let soft_budget = 7_800_000usize;
    let mut h = req.from_block;
    let end = (req.from_block + req.max_count as u64 - 1).min(latest);
    while h <= end {
        let blk = core.store.get_block(h).ok().flatten()?;
        let sz = blk.encode_canonical().len();
        if !blocks.is_empty() && total_bytes + sz > soft_budget {
            break;
        }
        total_bytes += sz;
        blocks.push(blk);
        h += 1;
    }
    let has_more = h <= latest;
    Some(BlockResponse {
        genesis_cbor: None,
        genesis_goals_zstd: None,
        blocks,
        has_more,
    })
}

async fn send_one_way_typed<T: CanonicalCbor>(
    conn: &Connection,
    msg_tag: u8,
    value: &T,
) -> Result<StreamStatus, String> {
    send_one_way_typed_timeout(conn, msg_tag, value, DEFAULT_STREAM_IO_TIMEOUT).await
}

async fn send_one_way_typed_timeout<T: CanonicalCbor>(
    conn: &Connection,
    msg_tag: u8,
    value: &T,
    timeout: Duration,
) -> Result<StreamStatus, String> {
    tokio::time::timeout(timeout, async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        write_typed_frame_timeout(&mut send, msg_tag, value, timeout)
            .await
            .map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        read_status(&mut recv, timeout)
            .await
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "Timeout".to_string())?
}

async fn send_want_shard(
    conn: &Connection,
    block_height: u64,
    header_hash: Hash32,
    shard_index: u8,
) -> Result<Result<BlockShardPush, StreamStatus>, String> {
    // Split status-header timeout (3.0s: fast dead-peer detection without false positives on loaded
    // 1000ms links!) from 256 KiB payload read timeout (8.0s).
    let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(3), conn.open_bi())
        .await
        .map_err(|_| "Timeout(open_bi)".to_string())?
        .map_err(|e| format!("open_bi: {e}"))?;
    let req = BlockShardSync::WantShard {
        block_height,
        header_hash,
        shard_index,
    };
    write_typed_frame_timeout(&mut send, TAG_BLOCK_SHARD_SYNC, &req, Duration::from_secs(3))
        .await
        .map_err(|e| format!("write_req: {e}"))?;
    send.finish().map_err(|e| format!("finish: {e}"))?;
    let status = read_status(&mut recv, Duration::from_secs(3))
        .await
        .map_err(|e| format!("read_status: {e}"))?;
    if status != StreamStatus::Ok {
        return Ok(Err(status));
    }
    let (frame, val) = read_frame(&mut recv, Duration::from_secs(6))
        .await
        .map_err(|e| format!("read_frame: {e}"))?;
    if frame.msg_tag != TAG_BLOCK_SHARD_PUSH {
        return Err(format!("unexpected shard tag {}", frame.msg_tag));
    }
    let push = BlockShardPush::from_cbor(&val).map_err(|e| e.to_string())?;
    Ok(Ok(push))
}

/// Silence unused import lint when `PREFIX_ROSTER_NODE` / `StateTreeId` / `TAG_COMMITTEE_CONFIRM`
/// are imported for protocol consistency.
const _: (u8, StateTreeId, u8) = (PREFIX_ROSTER_NODE, StateTreeId::Roster, TAG_COMMITTEE_CONFIRM);
