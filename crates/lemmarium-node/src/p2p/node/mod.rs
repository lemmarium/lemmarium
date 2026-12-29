//! Live async `LiveP2pNode` uniting real `iroh 1.7.0` QUIC BBRv3, dual isolated `iroh-gossip`
//! topics (`TopicId_blk <= 32 KiB` & `TopicId_tx <= 256 KiB`), Stream 0 `0x40 PEER_HELLO`,
//! `BftEngine`, disk `ConsensusWal`, disk `SqliteChainStore`, `S2dAssembler` (`0x82/0x79/0x7A`),
//! `0x74/0x75` block sync fallback, and Lane 0 preemption.

mod archive_da;
mod bft_driver;
mod committee_disputes;
mod s2d_sync;
mod wire_server;

pub(super) use archive_da::{maybe_seal_new_sectors_and_heartbeat, seal_pending_sectors_inner};
pub(super) use committee_disputes::submit_tx_envelope_inner;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{Connection, presets};
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use iroh_gossip::{Gossip, GossipSender, JoinOptions, TopicId};
use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, Hash32, NodeId, WalletId};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::executor::{BlockHistoryView, LipRegistry};
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, ProtocolParams};
use lemmarium_protocol::state_leaves::{
    CaseLeaf, PREFIX_CASE, PREFIX_REJECT, PREFIX_REVOKED, PREFIX_STUB, StubLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchiveAuditProof, Block, BlockBody, DaReceipt, DoubleSignReport, GOSSIP_BLK_MAX_MESSAGE_BYTES,
    GOSSIP_MIN_SUBSCRIPTION_CAPACITY, GOSSIP_TX_MAX_MESSAGE_BYTES, GenesisReady, Network,
    NodeControlEnvelope, NodeHeartbeatUpdate, ReviewCert, ReviewRuling, TxEnvelope,
    TxExecutionRecord, TxHeader, WIRE_ALPN, gossip_blk_topic_id, gossip_tx_topic_id,
};
use lemmarium_verifier::{MockVerifier, ProofVerifier};
use tokio::sync::{Notify, RwLock, Semaphore, broadcast};

use crate::archive::{ArchiveDaStore, DEFAULT_HOT_CACHE_MAX_BYTES, encode_wire_zstd};
use crate::bft::BftEngine;
use crate::bundles::{BundleConfig, BundleStore};
use crate::p2p::committee::CommitteeManager;
use crate::p2p::peer_dir::{PEER_DIR_ALPN, PeerDirectory, SignedEndpointRecord};
use crate::p2p::s2d::{
    GeoRttSelector, MAX_SHARD_PUSH_CONCURRENCY, MAX_SHARD_UPLOAD_SLOTS, S2dAssembler,
    SHARD_PULL_INTERVAL,
};
use crate::p2p::wan_fault_transport::{Region, WanFaultNetwork, lemmarium_bbr3_quic_config};
use crate::p2p::wire::{ROSTER_INBOUND_BUDGET_KIB, UNBONDED_INBOUND_BUDGET_KIB};
use crate::p2p::{GOSSIP_BLK_ALPN, GOSSIP_TX_ALPN};
use crate::storage::SqliteChainStore;
use crate::wal::ConsensusWal;

pub(super) const MAX_PENDING_LEDGER_TXS: usize = 4096;
const DEFAULT_COMMITTEE_ATTEMPT_TIMEOUT_MS: u64 = 12_000;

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
    pub da_pushes_received: AtomicU64,
    pub da_receipts_signed: AtomicU64,
    pub da_receipts_received: AtomicU64,
    pub archive_audits_sent: AtomicU64,
    pub archive_audits_verified: AtomicU64,
    pub source_pulls_0x72: AtomicU64,
    pub tx_record_pulls_0x70: AtomicU64,
    pub invalid_tx_records_rejected: AtomicU64,
    pub invalid_ledger_txs_rejected: AtomicU64,
    pub invalid_double_signs_rejected: AtomicU64,
    pub committee_proposes_handled: AtomicU64,
    pub committee_commits_sent: AtomicU64,
    pub committee_reveals_sent: AtomicU64,
    pub committee_records_sealed: AtomicU64,
    pub committee_attempt_escalations: AtomicU64,
    pub review_votes_received: AtomicU64,
    pub review_certs_sealed: AtomicU64,
    pub genesis_ready_received: AtomicU64,
    pub heartbeats_sent: AtomicU64,
    pub peer_dir_records_learned: AtomicU64,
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
    pub da_pushes_received: u64,
    pub da_receipts_signed: u64,
    pub da_receipts_received: u64,
    pub archive_audits_sent: u64,
    pub archive_audits_verified: u64,
    pub source_pulls_0x72: u64,
    pub tx_record_pulls_0x70: u64,
    pub invalid_tx_records_rejected: u64,
    pub invalid_ledger_txs_rejected: u64,
    pub invalid_double_signs_rejected: u64,
    pub committee_proposes_handled: u64,
    pub committee_commits_sent: u64,
    pub committee_reveals_sent: u64,
    pub committee_records_sealed: u64,
    pub committee_attempt_escalations: u64,
    pub review_votes_received: u64,
    pub review_certs_sealed: u64,
    pub genesis_ready_received: u64,
    pub heartbeats_sent: u64,
    pub peer_dir_records_learned: u64,
    pub connected_peers: usize,
}

type ReviewVoteKey = (Hash32, u64, u32, Hash32);
type ReviewVoteBucket = BTreeMap<NodeId, (ReviewRuling, AuthSig)>;

pub(super) struct PeerSession {
    pub(super) conn: Connection,
    pub(super) connected_at: Instant,
    pub(super) is_inbound: bool,
    pub(super) stream_sem: Arc<Semaphore>,
    pub(super) byte_sem: Arc<Semaphore>,
    pub(super) byte_sem_is_roster: Arc<AtomicBool>,
}

#[derive(Clone, Debug)]
pub(super) struct RpcTrackedTx {
    pub(super) sender: WalletId,
    pub(super) seq_num: u64,
    pub(super) expires_at_block: u64,
    pub(super) in_flight_compile: bool,
    pub(super) status: String,
    pub(super) stderr_preview: Option<String>,
}

pub(super) struct NodeCore {
    pub(super) genesis_cbor: Vec<u8>,
    pub(super) genesis_goals_zstd: Vec<u8>,
    pub(super) lips: LipRegistry,
    pub(super) store: SqliteChainStore,
    pub(super) wal: ConsensusWal,
    pub(super) archive: ArchiveDaStore,
    pub(super) bundles: BundleStore,
    pub(super) bft: BftEngine,
    pub(super) s2d: S2dAssembler,
    pub(super) geo: GeoRttSelector,
    pub(super) committee: CommitteeManager,
    pub(super) peer_dir: PeerDirectory,
    pub(super) pending_ledger_txs: Vec<TxHeader>,
    pub(super) pending_records: BTreeMap<Hash32, TxExecutionRecord>,
    /// Multi-quorum certificate cache keyed by `(tx_cid, cert_hash)` so honest proposers
    /// choosing different valid `k`-of-`m` subsets of the same committee never stall BFT!
    pub(super) records_by_cert: BTreeMap<(Hash32, Hash32), TxExecutionRecord>,
    pub(super) tx_manifest_hashes: BTreeMap<Hash32, Hash32>,
    pub(super) pending_da_receipts: BTreeMap<Hash32, BTreeMap<NodeId, DaReceipt>>,
    /// Recently promoted `0x78` receipts so an open `0x77` stream waiting on `confirm_notify` can reply once!
    pub(super) local_promoted_receipts: BTreeMap<Hash32, DaReceipt>,
    pub(super) pending_archive_audits: BTreeMap<u64, BTreeMap<NodeId, ArchiveAuditProof>>,
    pub(super) emitted_audit_heights: BTreeSet<u64>,
    pub(super) archive_peers: BTreeSet<NodeId>,
    /// Verified `0x32 NODE_HEARTBEAT` & `0x31 NODE_LEAVE` envelopes queued for next proposal (`NODE_LEAVE > NODE_HEARTBEAT`).
    pub(super) pending_node_updates: BTreeMap<NodeId, (NodeControlEnvelope, NodeHeartbeatUpdate)>,
    pub(super) pending_node_leaves: BTreeMap<NodeId, NodeControlEnvelope>,
    /// Last executed `block_ref` per `node_id` for `0x31/0x32` anti-replay across `[h-2, h-1]` (`F-19`).
    pub(super) last_committed_control_ref: BTreeMap<NodeId, u64>,
    pub(super) last_heartbeat_sent_height: u64,
    /// Optional explicit bodies queued for specific heights (used by stress tests to inject 4 MiB blocks!).
    pub(super) queued_bodies: BTreeMap<u64, BlockBody>,
    /// Historical double-sign reports detected/received (retained for metrics/diagnostics, bounded).
    pub(super) double_signs: Vec<DoubleSignReport>,
    /// Deduplication set `(witness_id, block_height)` for outbound `0x66` broadcasts (`F-12`).
    pub(super) broadcast_double_signs: BTreeSet<(NodeId, u64)>,
    /// Active verified `0x66` reports waiting to be packed into `body.double_sign_slashes`.
    pub(super) pending_double_signs: Vec<DoubleSignReport>,
    /// Active verified `0x02 PROOF_CHALLENGE` headers waiting to be packed into `body.filed_disputes`.
    pub(super) pending_disputes: Vec<TxHeader>,
    /// Active verified `0x55 REVIEW_VOTE` tallies keyed by `(case_id, panel_height, panel_epoch, ruling_hash)`.
    pub(super) pending_review_votes: BTreeMap<ReviewVoteKey, ReviewVoteBucket>,
    /// Sealed/verified `0x56 REVIEW_CERT` rulings keyed by `case_id` waiting for `body.resolved_disputes`.
    pub(super) pending_review_certs: BTreeMap<Hash32, ReviewCert>,
    /// Verified `0x60 GENESIS_READY` ignition barrier signatures keyed by `chain_context_hash`.
    pub(super) genesis_ready_sigs: BTreeMap<Hash32, BTreeMap<NodeId, GenesisReady>>,
    /// Submitted compile txs tracked for automatic committee `attempt = 0 -> 1 -> 2 -> 3` expansion!
    pub(super) committee_escalations: BTreeMap<Hash32, (TxEnvelope, u8, Instant)>,
    /// RPC-submitted transactions tracked for `N07` sequence idempotency/expiry & `W(w)` concurrency caps.
    pub(super) rpc_tracked: BTreeMap<Hash32, RpcTrackedTx>,
    pub(super) rpc_seq_locks: BTreeMap<(WalletId, u64), Hash32>,
    pub(super) proposed_rounds: BTreeSet<(u64, u32)>,
    pub(super) round_started_at: Instant,
    pub(super) last_block_committed_at: Instant,
    pub(super) max_seen_peer_height: u64,
}

pub(super) struct NodeInner {
    pub(super) node_id: NodeId,
    pub(super) endpoint_id: EndpointId,
    pub(super) network: Network,
    pub(super) genesis_hash: Hash32,
    pub(super) is_archive: bool,
    pub(super) data_dir: Option<PathBuf>,
    pub(super) auth_keypair: AuthKeypair,
    pub(super) bls_secret: BlsSecretKey,
    pub(super) byzantine: ByzantineMode,
    pub(super) verifier: Arc<dyn ProofVerifier>,
    pub(super) udp_lookup: Option<MemoryLookup>,
    pub(super) round_timeout: Duration,
    pub(super) block_interval: Duration,
    pub(super) auto_produce_blocks: bool,
    pub(super) max_auto_height: AtomicU64,
    pub(super) endpoint: Endpoint,
    pub(super) gossip_blk_tx: GossipSender,
    pub(super) gossip_tx_tx: GossipSender,
    pub(super) core: StdMutex<NodeCore>,
    pub(super) peers: RwLock<HashMap<NodeId, PeerSession>>,
    pub(super) known_endpoints: RwLock<HashMap<NodeId, EndpointId>>,
    pub(super) event_tx: broadcast::Sender<crate::p2p::rpc_bridge::NodeEvent>,
    /// Dedicated finalized-header broadcast channel (`P3C-10`, capacity `2048`) isolated from high-volume `TxStatus` bursts.
    pub(in crate::p2p) header_event_tx: broadcast::Sender<crate::p2p::rpc_bridge::NodeEvent>,
    /// Bounded concurrency semaphore for `spawn_blocking(verifier.verify)` (`F-09`).
    pub(super) verify_sem: Arc<Semaphore>,
    /// Bounded background worker queue cap for inbound `0x50 COMMITTEE_PROPOSE` (`R2A-05`).
    pub(super) committee_queue_sem: Arc<Semaphore>,
    /// Pre-handshake inbound accept concurrency cap (`64`, `R2A-02`).
    pub(super) handshake_sem: Arc<Semaphore>,
    /// Isolated unbonded pre-handshake concurrency cap (`16` of `64`, permanently reserving `>= 48`
    /// slots for known on-chain Roster endpoints, `R3A-02`).
    pub(super) unbonded_handshake_sem: Arc<Semaphore>,
    /// Per-`EndpointId` concurrent in-flight handshake counter (`<= 2`, `R3A-02`).
    pub(super) active_handshakes_by_ep: StdMutex<BTreeMap<EndpointId, usize>>,
    /// Roster global inbound wire frame byte-budget semaphore (`112 MiB`, `1 KiB` permits, `R2A-03`).
    pub(super) inbound_bytes_sem: Arc<Semaphore>,
    /// Isolated unbonded global inbound wire frame byte-budget semaphore (`16 MiB`, `1 KiB` permits, `R2A-03`).
    pub(super) unbonded_inbound_bytes_sem: Arc<Semaphore>,
    /// Concurrency cap for inbound `/lemmarium/peerdir/1` requests (`F-15`).
    pub(super) peer_dir_sem: Arc<Semaphore>,
    /// Isolated unbonded concurrency cap for `/lemmarium/peerdir/1` (`2` of `8`, `R2A-07`).
    pub(super) unbonded_peer_dir_sem: Arc<Semaphore>,
    /// Bounded concurrency cap for witness-only `0x65 WANT_PROPOSAL` uploads (`R2A-08`).
    pub(super) proposal_upload_sem: Arc<Semaphore>,
    /// Roster & unbonded upload isolation for `0x70 WANT_TX_RECORD` (`R2A-08`).
    pub(super) tx_rec_upload_roster_sem: Arc<Semaphore>,
    pub(super) tx_rec_upload_unbonded_sem: Arc<Semaphore>,
    pub(super) active_tx_rec_upload_peers: StdMutex<BTreeMap<NodeId, usize>>,
    /// Roster & unbonded upload isolation for `0x72 WANT_SOURCE` (`R2A-08`).
    pub(super) source_upload_roster_sem: Arc<Semaphore>,
    pub(super) source_upload_unbonded_sem: Arc<Semaphore>,
    pub(super) active_source_upload_peers: StdMutex<BTreeMap<NodeId, usize>>,
    pub(super) shard_upload_sem: Arc<Semaphore>,
    /// Cap unbonded peers to `2` of the `8` shard upload slots so `>= 6` stay reserved for on-chain `Roster` peers (`F-17`).
    pub(super) unbonded_shard_upload_sem: Arc<Semaphore>,
    /// Per-peer upload fairness guard (`<= MAX_SHARD_UPLOAD_PER_PEER` concurrent `WantShard` uploads
    /// per remote peer so 1-2 slow high-RTT peers can never monopolize all upload slots!).
    pub(super) active_shard_upload_peers: StdMutex<BTreeMap<NodeId, usize>>,
    pub(super) shard_push_sem: Arc<Semaphore>,
    pub(super) block_sync_sem: Arc<Semaphore>,
    /// Dedicated `0x74 WANT_BLOCK` upload slots reserved for on-chain `Roster` peers (`F-17`).
    pub(super) roster_block_sync_sem: Arc<Semaphore>,
    /// Coalescing flag preventing `0x7A(HAVE)` floods from spawning unbounded pull ticks (`F-17`).
    pub(super) s2d_pull_scheduled: AtomicBool,
    pub(super) sync_in_flight: AtomicBool,
    /// Coalesced recheck flag set when a future `0x82` or `has_more` arrives while `0x74` sync is already running.
    pub(super) sync_recheck_needed: AtomicBool,
    pub(super) da_retry_in_flight: AtomicBool,
    pub(super) archive_seal_in_flight: AtomicBool,
    pub(super) archive_audit_in_flight: AtomicBool,
    pub(super) confirm_notify: Arc<Notify>,
    pub(super) metrics: NodeMetrics,
    pub(super) stopped: AtomicBool,
    pub(super) nonce_counter: AtomicU64,
    pub(super) peer_dir_seq: AtomicU64,
    pub(super) committee_attempt_timeout_ms: AtomicU64,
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
        Self::start_with_verifier(cfg, bootstrap_gossip_peers, Arc::new(MockVerifier::new())).await
    }

    /// Start a live QUIC P2P node with a caller-supplied pluggable `ProofVerifier`
    /// (`MockVerifier` on Windows/SimNet or `HarnessIpcVerifier` on Linux Devnet/Mainnet).
    pub async fn start_with_verifier(
        cfg: LiveNodeConfig,
        bootstrap_gossip_peers: Vec<EndpointId>,
        verifier: Arc<dyn ProofVerifier>,
    ) -> Result<Self, String> {
        let genesis_hash = cfg.genesis.genesis_hash();
        let verify_lanes = cfg.params.nominal_lanes_per_node.max(2);
        let genesis_cbor = cfg.genesis.encode_canonical();
        let genesis_goals_cbor = encode_cbor(&CborValue::Array(
            cfg.genesis_goals.iter().map(CanonicalCbor::to_cbor).collect(),
        ));
        let genesis_goals_zstd = encode_wire_zstd(&genesis_goals_cbor).unwrap_or_default();
        let node_id = cfg.auth_keypair.public_key().derive_node_id();
        let endpoint_id = cfg.iroh_secret.public();

        let (store, wal, archive) = if let Some(dir) = &cfg.data_dir {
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
            let archive = ArchiveDaStore::open(dir, cfg.is_archive, DEFAULT_HOT_CACHE_MAX_BYTES)
                .map_err(|e| e.to_string())?;
            (store, wal, archive)
        } else {
            let store = SqliteChainStore::open_in_memory(
                &cfg.genesis,
                &cfg.genesis_goals,
                cfg.params.clone(),
                cfg.lips.clone(),
            )
            .map_err(|e| e.to_string())?;
            let wal = ConsensusWal::in_memory();
            let archive =
                ArchiveDaStore::open_in_memory(cfg.is_archive, DEFAULT_HOT_CACHE_MAX_BYTES)
                    .map_err(|e| e.to_string())?;
            (store, wal, archive)
        };

        let next_h = store.latest_height() + 1;
        let bft_cfg = bft_driver::make_bft_config_for_height(&store, next_h);
        let bft = BftEngine::new(node_id, bft_cfg, &wal);

        let (endpoint, udp_lookup) = match cfg.transport {
            P2pTransportMode::Udp {
                bind_addr,
                static_lookup,
            } => {
                let lookup_clone = static_lookup.clone();
                let ep = Endpoint::builder(presets::Minimal)
                    .secret_key(cfg.iroh_secret)
                    .relay_mode(RelayMode::Disabled)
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
            P2pTransportMode::WanFault { network, region } => {
                let ep = network
                    .spawn_endpoint(cfg.iroh_secret, region)
                    .await
                    .map_err(|e| e.to_string())?;
                (ep, None)
            }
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
        // F-15: Initialize peer_dir_seq from monotonic Unix-ms timestamp so restarts never
        // emit stale seq=1 records rejected by peers caching higher sequences!
        let init_peer_dir_seq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(1)
            .max(1);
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

        // F-16: Populate `archive_peers` exclusively from authoritative on-chain `Roster[h]` `is_archive == true`.
        let initial_archive_peers: BTreeSet<NodeId> = store
            .roster_at(store.latest_height())
            .map(|r| {
                r.into_iter()
                    .filter_map(|(nid, leaf)| leaf.is_archive.then_some(nid))
                    .collect()
            })
            .unwrap_or_default();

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
            auth_keypair: cfg.auth_keypair,
            bls_secret: cfg.bls_secret,
            byzantine: cfg.byzantine,
            verifier,
            udp_lookup,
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
                last_heartbeat_sent_height: 0,
                queued_bodies: BTreeMap::new(),
                double_signs: Vec::new(),
                broadcast_double_signs: BTreeSet::new(),
                pending_double_signs: Vec::new(),
                pending_disputes: Vec::new(),
                pending_review_votes: BTreeMap::new(),
                pending_review_certs: BTreeMap::new(),
                genesis_ready_sigs: BTreeMap::new(),
                committee_escalations: BTreeMap::new(),
                rpc_tracked: BTreeMap::new(),
                rpc_seq_locks: BTreeMap::new(),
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
            committee_queue_sem: Arc::new(Semaphore::new(verify_lanes.saturating_mul(4))),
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
            da_retry_in_flight: AtomicBool::new(false),
            archive_seal_in_flight: AtomicBool::new(false),
            archive_audit_in_flight: AtomicBool::new(false),
            confirm_notify: Arc::new(Notify::new()),
            metrics: NodeMetrics::default(),
            stopped: AtomicBool::new(false),
            nonce_counter: AtomicU64::new(1),
            peer_dir_seq: AtomicU64::new(init_peer_dir_seq.saturating_add(1)),
            committee_attempt_timeout_ms: AtomicU64::new(DEFAULT_COMMITTEE_ATTEMPT_TIMEOUT_MS),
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
                let mut last_pull = Instant::now();
                let mut last_sync = Instant::now();
                let mut last_peer_dir_sync = Instant::now();
                let mut last_da_retry = Instant::now();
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
                            bft_driver::dispatch_bft_actions(node.clone(), replay_acts).await;
                        }
                    }

                    // Auto-propose & BFT round timeout tick + Committee `attempt > 0` escalation
                    committee_disputes::maybe_escalate_committee_attempts(node.clone()).await;
                    if node.is_archive {
                        archive_da::maybe_seal_new_sectors_and_heartbeat(node.clone()).await;
                        let next_h = node.core.lock().unwrap().store.latest_height() + 1;
                        archive_da::maybe_emit_archive_audit_for_height(node.clone(), next_h).await;
                    }
                    bft_driver::run_bft_auto_produce_tick(&node).await;

                    // Periodic `SHARD_PULL_INTERVAL` (`100 ms`) S2d rarest-first `0x7A(WANT_SHARD)` pulls
                    // & `6.0 s` `0x74` fallback. Spawned non-blockingly so dead peers NEVER freeze BFT timers!
                    if last_pull.elapsed() >= SHARD_PULL_INTERVAL {
                        last_pull = Instant::now();
                        let node_c = node.clone();
                        tokio::spawn(async move {
                            s2d_sync::run_s2d_pull_and_fallback_tick(node_c).await;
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
                                && (node.sync_recheck_needed.load(Ordering::Acquire)
                                    || core.max_seen_peer_height > local_h + 1
                                    || (core.max_seen_peer_height > local_h
                                        && core.last_block_committed_at.elapsed()
                                            >= Duration::from_secs(4))
                                    || (node.auto_produce_blocks
                                        && core.last_block_committed_at.elapsed()
                                            >= Duration::from_secs(5)))
                        };
                        if should_sync {
                            s2d_sync::spawn_lagging_block_sync_if_idle(node.clone());
                        }
                    }

                    // Periodic off-chain signed PeerDirectory sync (`/lemmarium/peerdir/1`) + auto `0x32` heartbeat.
                    // Strictly yields to Lane 0 active tip block S2d shard transfers (`SPEC-01 §0.4 / SPEC-03 §1`)!
                    if last_peer_dir_sync.elapsed() >= Duration::from_secs(4) {
                        last_peer_dir_sync = Instant::now();
                        let s2d_busy = node.core.lock().unwrap().s2d.has_active_inflight();
                        let node_pd = node.clone();
                        tokio::spawn(async move {
                            if !s2d_busy {
                                committee_disputes::sync_peer_directory_with_peers(
                                    node_pd.clone(),
                                    3,
                                )
                                .await;
                            }
                            committee_disputes::maybe_emit_auto_heartbeat(node_pd).await;
                        });
                    }

                    // Periodic Archive DA convergence retry loop (`SPEC-03 §2.2`): retries `0x72` & re-emits `0x78`
                    // for any committed `0x11` stub or pending `PASS` record not yet `0x14` DA-confirmed!
                    if node.is_archive
                        && last_da_retry.elapsed() >= Duration::from_millis(2_000)
                        && node
                            .da_retry_in_flight
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                    {
                        last_da_retry = Instant::now();
                        let node_da = node.clone();
                        tokio::spawn(async move {
                            archive_da::run_archive_da_convergence_retry_tick(node_da.clone())
                                .await;
                            node_da.da_retry_in_flight.store(false, Ordering::Release);
                        });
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

    /// Obtain a lightweight cloneable handle for the HTTP/WS RPC and Admin servers.
    pub fn handle(&self) -> crate::p2p::rpc_bridge::LiveNodeHandle {
        crate::p2p::rpc_bridge::LiveNodeHandle::new(self.inner.clone())
    }

    /// Update rolling checkpoint bundle serving configuration (`--serve-snapshots`, `--serve-catalog`, `--bundle-interval`).
    pub fn configure_bundles(&self, cfg: BundleConfig) {
        let mut core = self.inner.core.lock().unwrap();
        core.bundles = BundleStore::new(self.inner.data_dir.clone(), cfg);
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

    pub fn set_max_auto_height(&self, max_h: u64) {
        self.inner.max_auto_height.store(max_h, Ordering::Release);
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
        let mut core = self.inner.core.lock().unwrap();
        let cid = tx.tx_cid();
        if !core.pending_ledger_txs.iter().any(|t| t.tx_cid() == cid)
            && core.pending_ledger_txs.len() < MAX_PENDING_LEDGER_TXS
        {
            core.pending_ledger_txs.push(tx);
        }
    }

    pub fn peer_directory_len(&self) -> usize {
        self.inner.core.lock().unwrap().peer_dir.len()
    }

    pub async fn resolved_endpoint_id(&self, nid: &NodeId) -> Option<EndpointId> {
        self.inner.known_endpoints.read().await.get(nid).copied()
    }

    pub fn roster_lease_until(&self, nid: &NodeId) -> Option<u64> {
        let core = self.inner.core.lock().unwrap();
        let h = core.store.latest_height();
        core.store
            .roster_at(h)
            .and_then(|r| r.get(nid).map(|leaf| leaf.lease_until_block))
    }

    pub fn is_node_revoked(&self, nid: &NodeId) -> bool {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, nid))
            .is_some()
    }

    pub fn has_stub_leaf(&self, tx_cid: &Hash32) -> bool {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, tx_cid))
            .is_some()
    }

    pub fn get_stub_leaf(&self, tx_cid: &Hash32) -> Option<StubLeaf> {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, tx_cid))
            .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
    }

    pub fn get_case_leaf(&self, case_id: &Hash32) -> Option<CaseLeaf> {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_CASE, case_id))
            .and_then(|raw| CaseLeaf::decode_canonical(&raw).ok())
    }

    pub fn set_committee_attempt_timeout_for_test(&self, d: Duration) {
        self.inner
            .committee_attempt_timeout_ms
            .store(d.as_millis().max(1) as u64, Ordering::Release);
    }

    pub fn has_reject_leaf(&self, tx_cid: &Hash32) -> bool {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, tx_cid))
            .is_some()
    }

    pub fn stored_manifest_hash(&self, tx_cid: &Hash32) -> Option<Hash32> {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .get_tx_manifest_hash(tx_cid)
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
            da_pushes_received: m.da_pushes_received.load(Ordering::Relaxed),
            da_receipts_signed: m.da_receipts_signed.load(Ordering::Relaxed),
            da_receipts_received: m.da_receipts_received.load(Ordering::Relaxed),
            archive_audits_sent: m.archive_audits_sent.load(Ordering::Relaxed),
            archive_audits_verified: m.archive_audits_verified.load(Ordering::Relaxed),
            source_pulls_0x72: m.source_pulls_0x72.load(Ordering::Relaxed),
            tx_record_pulls_0x70: m.tx_record_pulls_0x70.load(Ordering::Relaxed),
            invalid_tx_records_rejected: m.invalid_tx_records_rejected.load(Ordering::Relaxed),
            invalid_ledger_txs_rejected: m.invalid_ledger_txs_rejected.load(Ordering::Relaxed),
            invalid_double_signs_rejected: m.invalid_double_signs_rejected.load(Ordering::Relaxed),
            committee_proposes_handled: m.committee_proposes_handled.load(Ordering::Relaxed),
            committee_commits_sent: m.committee_commits_sent.load(Ordering::Relaxed),
            committee_reveals_sent: m.committee_reveals_sent.load(Ordering::Relaxed),
            committee_records_sealed: m.committee_records_sealed.load(Ordering::Relaxed),
            committee_attempt_escalations: m.committee_attempt_escalations.load(Ordering::Relaxed),
            review_votes_received: m.review_votes_received.load(Ordering::Relaxed),
            review_certs_sealed: m.review_certs_sealed.load(Ordering::Relaxed),
            genesis_ready_received: m.genesis_ready_received.load(Ordering::Relaxed),
            heartbeats_sent: m.heartbeats_sent.load(Ordering::Relaxed),
            peer_dir_records_learned: m.peer_dir_records_learned.load(Ordering::Relaxed),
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
