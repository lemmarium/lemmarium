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
use lemmarium_crypto::{AuthKeypair, AuthPubKey, BlsSecretKey, Hash32, NodeId, sha256, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::executor::{
    BlockHistoryView, LipRegistry, apply_block, bls_seed_reveal_digest, build_candidate_block,
    compute_archive_audit_slice, required_sealed_sectors, select_committee, select_reviewers,
    select_witnesses, verify_archive_audit_proof, verify_da_receipt,
    verify_double_sign_report_for_pool, verify_ledger_tx_header_for_pool,
    verify_node_control_envelope, verify_proof_challenge_for_pool, verify_propose_evidence,
    verify_review_cert_for_pool, verify_review_vote_for_pool, verify_tx_execution_record_for_pool,
};
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, ProtocolParams};
use lemmarium_protocol::snapshot::StateSnapshotManifest;
use lemmarium_protocol::state_leaves::{
    ArchiveSealLeaf, CaseLeaf, GasSingletonLeaf, PREFIX_ARCHIVE_SEAL, PREFIX_CASE,
    PREFIX_DA_CONFIRMED, PREFIX_REJECT, PREFIX_ROSTER_NODE, PREFIX_STUB, StubLeaf, WalletLeaf,
    key_gas_singleton, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchivableItem, ArchiveAuditProof, ArchiveSealCommitment, Block, BlockBody,
    BlockFinalizedAnnounce, BlockPropose, BlockResponse, BlockShardPush, BlockShardSync,
    CommitteeCommit, CommitteeOutcome, CommitteePropose, CommitteeReveal, DaPushSource, DaReceipt,
    DoubleSignReport, GOSSIP_BLK_MAX_MESSAGE_BYTES, GOSSIP_MIN_SUBSCRIPTION_CAPACITY,
    GOSSIP_TX_MAX_MESSAGE_BYTES, GenesisReady, LedgerTxForward, Network, NodeControl,
    NodeControlEnvelope, NodeHeartbeatUpdate, ProposeEvidence, ReviewCert, ReviewRuling,
    ReviewVote, SourceResponse, StreamStatus, TAG_ARCHIVE_AUDIT_PROOF,
    TAG_BLOCK_FINALIZED_ANNOUNCE, TAG_BLOCK_PRECOMMIT, TAG_BLOCK_PREVOTE, TAG_BLOCK_PROPOSE,
    TAG_BLOCK_RESPONSE, TAG_BLOCK_SHARD_PUSH, TAG_BLOCK_SHARD_SYNC, TAG_COMMITTEE_COMMIT,
    TAG_COMMITTEE_CONFIRM, TAG_COMMITTEE_PROPOSE, TAG_COMMITTEE_REJECT, TAG_COMMITTEE_REVEAL,
    TAG_DA_PUSH_SOURCE, TAG_DA_RECEIPT, TAG_DOUBLE_SIGN_REPORT, TAG_GENESIS_READY,
    TAG_LEDGER_TX_FORWARD, TAG_NODE_HEARTBEAT, TAG_NODE_LEAVE, TAG_REVIEW_CERT, TAG_REVIEW_VOTE,
    TAG_SOURCE_RESPONSE, TAG_TX_RECORD_RESPONSE, TAG_WANT_BLOCK, TAG_WANT_PROPOSAL,
    TAG_WANT_SOURCE, TAG_WANT_TX_RECORD, TxEnvelope, TxExecutionRecord, TxHeader, TxPayloadHead,
    TxRecordResponse, Vote, WIRE_ALPN, WantBlock, WantProposal, WantSource, WantTxRecord,
    gossip_blk_topic_id, gossip_tx_topic_id,
};
use lemmarium_verifier::{DepStubInput, MockVerifier, ProofVerifier, VerifyRequest};
use tokio::sync::{Notify, RwLock, Semaphore, broadcast};

use crate::archive::{
    ArchiveDaStore, DEFAULT_HOT_CACHE_MAX_BYTES, DaPushOutcome, SourceLookupOutcome,
    decode_wire_zstd, encode_wire_zstd, sign_da_receipt,
};
use crate::bft::{BftAction, BftEngine, BftHeightConfig, BftStep};
use crate::bundles::{BundleConfig, BundleStore};
use crate::p2p::committee::CommitteeManager;
use crate::p2p::handshake::{
    build_peer_hello, perform_inbound_handshake, perform_outbound_handshake,
};
use crate::p2p::peer_dir::{
    MAX_PEER_DIR_FRAME_BYTES, PEER_DIR_ALPN, PeerDirectory, SignedEndpointRecord,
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
use crate::snapshot::{export_checkpoint_snapshot, import_checkpoint_snapshot};
use crate::storage::SqliteChainStore;
use crate::wal::ConsensusWal;

const MAX_PENDING_RECORDS: usize = 4096;
const MAX_PENDING_LEDGER_TXS: usize = 4096;
const MAX_PENDING_DA_RECEIPTS: usize = 4096;
const MAX_PENDING_DOUBLE_SIGNS: usize = 256;
const MAX_PENDING_DISPUTES: usize = 256;
const MAX_PENDING_REVIEW_CERTS: usize = 256;
const MAX_COMMITTEE_ESCALATIONS: usize = 64;
const MAX_COMMITTEE_ATTEMPT: u8 = 3;
const DEFAULT_COMMITTEE_ATTEMPT_TIMEOUT_MS: u64 = 12_000;
const MAX_STUB_LEAN_RAW_BYTES: usize = 65_536;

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
type ReviewVoteBucket = BTreeMap<NodeId, (ReviewRuling, lemmarium_crypto::AuthSig)>;

pub(super) struct PeerSession {
    pub(super) conn: Connection,
}

#[derive(Clone, Debug)]
pub(super) struct RpcTrackedTx {
    pub(super) sender: lemmarium_crypto::WalletId,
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
    pub(super) last_heartbeat_sent_height: u64,
    /// Optional explicit bodies queued for specific heights (used by stress tests to inject 4 MiB blocks!).
    pub(super) queued_bodies: BTreeMap<u64, BlockBody>,
    /// Historical double-sign reports detected/received (retained for metrics/diagnostics).
    pub(super) double_signs: Vec<DoubleSignReport>,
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
    pub(super) rpc_seq_locks: BTreeMap<(lemmarium_crypto::WalletId, u64), Hash32>,
    pub(super) proposed_rounds: BTreeSet<(u64, u32)>,
    pub(super) round_started_at: Instant,
    pub(super) last_block_committed_at: Instant,
    pub(super) max_seen_peer_height: u64,
    pub(super) block_arrival_times_ms: BTreeMap<u64, f64>,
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
    pub(super) shard_upload_sem: Arc<Semaphore>,
    /// Per-peer upload fairness guard (`<= MAX_SHARD_UPLOAD_PER_PEER` concurrent `WantShard` uploads
    /// per remote peer so 1-2 slow high-RTT peers can never monopolize all upload slots!).
    pub(super) active_shard_upload_peers: StdMutex<BTreeMap<NodeId, usize>>,
    pub(super) shard_push_sem: Arc<Semaphore>,
    pub(super) block_sync_sem: Arc<Semaphore>,
    pub(super) sync_in_flight: AtomicBool,
    pub(super) da_retry_in_flight: AtomicBool,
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
    /// (`MockVerifier` on Windows/SimNet or `LinuxSandboxVerifier` on Linux Devnet/Mainnet).
    pub async fn start_with_verifier(
        cfg: LiveNodeConfig,
        bootstrap_gossip_peers: Vec<EndpointId>,
        verifier: Arc<dyn ProofVerifier>,
    ) -> Result<Self, String> {
        let genesis_hash = cfg.genesis.genesis_hash();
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
            let archive =
                ArchiveDaStore::open(dir, cfg.is_archive, DEFAULT_HOT_CACHE_MAX_BYTES)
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
            let archive = ArchiveDaStore::open_in_memory(cfg.is_archive, DEFAULT_HOT_CACHE_MAX_BYTES)
                .map_err(|e| e.to_string())?;
            (store, wal, archive)
        };

        let next_h = store.latest_height() + 1;
        let bft_cfg = make_bft_config_for_height(&store, next_h);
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
        let mut peer_dir = PeerDirectory::new();
        let self_dir_rec = SignedEndpointRecord::build_signed(
            cfg.genesis.network,
            &genesis_hash,
            &cfg.auth_keypair,
            &endpoint.addr(),
            1,
            true,
        );
        peer_dir.insert_verified(self_dir_rec);

        let data_dir_saved = cfg.data_dir.clone();
        let bundles = BundleStore::new(data_dir_saved.clone(), BundleConfig::default());
        let (event_tx, _) = broadcast::channel(512);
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
                archive_peers: BTreeSet::new(),
                pending_node_updates: BTreeMap::new(),
                pending_node_leaves: BTreeMap::new(),
                last_heartbeat_sent_height: 0,
                queued_bodies: BTreeMap::new(),
                double_signs: Vec::new(),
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
                block_arrival_times_ms: BTreeMap::new(),
            }),
            peers: RwLock::new(HashMap::new()),
            known_endpoints: RwLock::new(HashMap::new()),
            event_tx,
            shard_upload_sem: Arc::new(Semaphore::new(MAX_SHARD_UPLOAD_SLOTS)),
            active_shard_upload_peers: StdMutex::new(BTreeMap::new()),
            shard_push_sem: Arc::new(Semaphore::new(MAX_SHARD_PUSH_CONCURRENCY)),
            block_sync_sem: Arc::new(Semaphore::new(1)),
            sync_in_flight: AtomicBool::new(false),
            da_retry_in_flight: AtomicBool::new(false),
            confirm_notify: Arc::new(Notify::new()),
            metrics: NodeMetrics::default(),
            stopped: AtomicBool::new(false),
            nonce_counter: AtomicU64::new(1),
            peer_dir_seq: AtomicU64::new(2),
            committee_attempt_timeout_ms: AtomicU64::new(DEFAULT_COMMITTEE_ATTEMPT_TIMEOUT_MS),
        });

        let wire_handler = WireHandler {
            node: inner.clone(),
        };
        let peer_dir_handler = PeerDirHandler {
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
                        Ok(Some(Ok(Event::Received(msg)))) => {
                            node.metrics.gossip_tx_received.fetch_add(1, Ordering::Relaxed);
                            handle_gossip_tx_bytes(node.clone(), &msg.content).await;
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
                            dispatch_bft_actions(node.clone(), replay_acts).await;
                        }
                    }

                    // Auto-propose & BFT round timeout tick + Committee `attempt > 0` escalation
                    maybe_escalate_committee_attempts(node.clone()).await;
                    if node.is_archive {
                        maybe_seal_new_sectors_and_heartbeat(node.clone()).await;
                        let next_h = node.core.lock().unwrap().store.latest_height() + 1;
                        maybe_emit_archive_audit_for_height(node.clone(), next_h).await;
                    }
                    if node.auto_produce_blocks && node.byzantine != ByzantineMode::Silent {
                        let (should_propose, should_timeout, cur_round) = {
                            let core = node.core.lock().unwrap();
                            let h = core.bft.cfg.height;
                            let r = core.bft.round;
                            if h > node.max_auto_height.load(Ordering::Acquire)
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

                    // Periodic off-chain signed PeerDirectory sync (`/lemmarium/peerdir/1`) + auto `0x32` heartbeat.
                    // Strictly yields to Lane 0 active tip block S2d shard transfers (`SPEC-01 §0.4 / SPEC-03 §1`)!
                    if last_peer_dir_sync.elapsed() >= Duration::from_secs(4) {
                        last_peer_dir_sync = Instant::now();
                        let s2d_busy = node.core.lock().unwrap().s2d.has_active_inflight();
                        let node_pd = node.clone();
                        tokio::spawn(async move {
                            if !s2d_busy {
                                sync_peer_directory_with_peers(node_pd.clone(), 3).await;
                            }
                            maybe_emit_auto_heartbeat(node_pd).await;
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
                            run_archive_da_convergence_retry_tick(node_da.clone()).await;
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
        let mut core = self.inner.core.lock().unwrap();
        let cid = tx.tx_cid();
        if !core.pending_ledger_txs.iter().any(|t| t.tx_cid() == cid)
            && core.pending_ledger_txs.len() < MAX_PENDING_LEDGER_TXS
        {
            core.pending_ledger_txs.push(tx);
        }
    }

    /// Submit a complete wallet-signed `TxEnvelope` through the full live P2P network:
    /// - `0x02 PROOF_CHALLENGE`: verifies header + `role = 5` evidence blobs, pushes `0x77` to
    ///   archives & witnesses, queues into `pending_disputes`, and forwards `0x64` to all witnesses!
    /// - Direct ledger tx (`0x10 / 0x11 / 0x21 / 0x23 / 0xF0`): verifies and broadcasts `0x64 LEDGER_TX_FORWARD`
    ///   to all current height `W` witnesses.
    /// - Compiled tx (`0x01 / 0x03 / 0x20 / 0x22`): verifies envelope & blobs, selects committee at `block_ref`,
    ///   dispatches `0x50 COMMITTEE_PROPOSE(attempt = 0)` (with automatic `attempt = 1..=3` expansion
    ///   on timeout!), and pushes `0x77 DA_PUSH_SOURCE` to active Archive peers!
    pub async fn submit_tx_envelope(&self, env: TxEnvelope) -> Result<Hash32, String> {
        submit_tx_envelope_inner(self.inner.clone(), env).await
    }

    /// Manually trigger a signed `0x32 NODE_HEARTBEAT` to all current height witnesses.
    pub async fn submit_node_heartbeat_now(&self) -> Result<(), String> {
        emit_node_control_now(self.inner.clone(), false).await
    }

    /// Manually trigger a signed `0x31 NODE_LEAVE` graceful exit request to all current height witnesses.
    pub async fn submit_node_leave_now(&self) -> Result<(), String> {
        emit_node_control_now(self.inner.clone(), true).await
    }

    /// Trigger an immediate off-chain signed `PeerDirectory` sync with connected peers.
    pub async fn sync_peer_directory_now(&self) {
        sync_peer_directory_with_peers(self.inner.clone(), 8).await;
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
            .get_leaf(
                StateTreeId::Roster,
                &key_hash32(lemmarium_protocol::state_leaves::PREFIX_REVOKED, nid),
            )
            .is_some()
    }

    /// Submit a verified `0x80 COMMITTEE_CONFIRM` / `0x81 COMMITTEE_REJECT` `TxExecutionRecord`:
    /// ingests locally (promoting any earlier out-of-order `0x77` staging entry!) and broadcasts
    /// on isolated `TopicId_tx`.
    pub async fn submit_confirmed_tx_record(&self, record: TxExecutionRecord) -> Result<(), String> {
        let tag = if record.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
            TAG_COMMITTEE_CONFIRM
        } else {
            TAG_COMMITTEE_REJECT
        };
        let mut raw = Vec::new();
        raw.push(tag);
        raw.extend_from_slice(&record.encode_canonical());
        ingest_committee_record(self.inner.clone(), record).await;
        self.broadcast_tx_gossip(raw).await
    }

    /// Push source blobs via `0x77 DA_PUSH_SOURCE` to `peer_node_id` over `/lemmarium/wire/1`.
    /// Returns:
    /// - `Ok(Ok(Some(receipt)))` when an Archive peer replied `0x00 || Frame(0x78 DA_RECEIPT)`
    /// - `Ok(Ok(None))` when a non-archive peer replied single-byte `0x00` (e.g. `0x02` challenge ack)
    /// - `Ok(Err(status))` when peer returned `0x01..0x04` (e.g. `0x01 NOT_FOUND` after 2s wait)
    pub async fn push_source_da_to_peer(
        &self,
        peer_node_id: NodeId,
        push: DaPushSource,
    ) -> Result<Result<Option<DaReceipt>, StreamStatus>, String> {
        let conn = get_or_connect_peer(self.inner.clone(), peer_node_id, None).await?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        write_typed_frame_timeout(&mut send, TAG_DA_PUSH_SOURCE, &push, Duration::from_secs(8))
            .await
            .map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        let status = read_status(&mut recv, Duration::from_secs(8))
            .await
            .map_err(|e| e.to_string())?;
        if status != StreamStatus::Ok {
            return Ok(Err(status));
        }
        // Single-reply stream: either EOF immediately (single-byte `0x00` ack) OR `Frame(0x78)`.
        match read_frame(&mut recv, Duration::from_secs(4)).await {
            Ok((frame, val)) => {
                if frame.msg_tag != TAG_DA_RECEIPT {
                    return Err(format!("unexpected 0x77 response tag 0x{:02x}", frame.msg_tag));
                }
                let rcpt = DaReceipt::from_cbor(&val).map_err(|e| e.to_string())?;
                Ok(Ok(Some(rcpt)))
            }
            Err(_) => Ok(Ok(None)),
        }
    }

    /// Pull a single source blob via `0x72 WANT_SOURCE` -> `0x73 SOURCE_RESPONSE`.
    pub async fn request_source_from_peer(
        &self,
        peer_node_id: NodeId,
        tx_cid: Hash32,
        blob_index: u16,
    ) -> Result<Result<SourceResponse, StreamStatus>, String> {
        let conn = get_or_connect_peer(self.inner.clone(), peer_node_id, None).await?;
        send_want_source(&self.inner, &conn, tx_cid, blob_index).await
    }

    /// Pull `TxExecutionRecord`s via `0x70 WANT_TX_RECORD` -> `0x71 TX_RECORD_RESPONSE`.
    pub async fn request_tx_records_from_peer(
        &self,
        peer_node_id: NodeId,
        req: WantTxRecord,
    ) -> Result<Result<TxRecordResponse, StreamStatus>, String> {
        let conn = get_or_connect_peer(self.inner.clone(), peer_node_id, None).await?;
        send_want_tx_records(&self.inner, &conn, &req).await
    }

    /// Full zero-trust sync from Genesis (`--sync-mode=full`, `SPEC-03 §2.4 & §4.1`):
    /// 1. Pulls & verifies the `0x74(want_genesis = true)` genesis-only page (`blocks == []`, `has_more == true`)
    /// 2. Paginates `0x74/0x75` (`want_genesis = false`) + `0x70/0x71` missing `TxExecutionRecord`s
    ///    all the way to peer tip, verifying every `FinalityCert` & 4 JMT roots!
    pub async fn sync_from_genesis_full(&self, peers: &[NodeId]) -> Result<u64, String> {
        // Step 1: Verify `want_genesis = true` genesis-only page contract (`N02`)
        let mut genesis_verified = false;
        for attempt in 0..5u32 {
            let mut saw_busy = false;
            for &p in peers {
                let req = WantBlock {
                    from_block: 0,
                    max_count: 1,
                    want_genesis: true,
                };
                match self.request_blocks_from_peer(p, req).await {
                    Ok(Ok(resp)) => {
                        if !resp.blocks.is_empty() || !resp.has_more {
                            return Err("peer violated 0x75 genesis-only page invariant (blocks must be empty, has_more=true)".into());
                        }
                        let Some(gen_cbor) = resp.genesis_cbor else {
                            return Err("0x75 genesis page missing genesis_cbor".into());
                        };
                        let parsed_gen =
                            GenesisConfig::decode_canonical(&gen_cbor).map_err(|e| e.to_string())?;
                        if parsed_gen.genesis_hash() != self.inner.genesis_hash {
                            return Err("0x75 genesis_cbor hash mismatch".into());
                        }
                        if let Some(goals_zstd) = resp.genesis_goals_zstd
                            && !goals_zstd.is_empty()
                        {
                            let _ = decode_wire_zstd(&goals_zstd, 1024 * 1024)
                                .map_err(|e| format!("invalid genesis_goals_zstd: {e}"))?;
                        }
                        genesis_verified = true;
                        break;
                    }
                    Ok(Err(StreamStatus::BusyOrFull)) => {
                        saw_busy = true;
                    }
                    _ => {}
                }
            }
            if genesis_verified {
                break;
            }
            if saw_busy && attempt + 1 < 5 {
                tokio::time::sleep(Duration::from_millis(120)).await;
            } else {
                break;
            }
        }
        if !genesis_verified {
            return Err("failed to fetch verified genesis page from any peer".into());
        }

        // Step 2: Paginated `0x74/0x75` + `0x70/0x71` catch-up until no peer has further blocks
        self.sync_blocks_tail(peers).await
    }

    /// Paginated tail block catch-up (`0x74/0x75` `want_genesis = false` + `0x70/0x71` missing
    /// `TxExecutionRecord`s) from `latest_height() + 1` to peer tip. Used after trusted checkpoint
    /// snapshot import (`--trusted-checkpoint`) and as Step 2 of full genesis sync.
    pub async fn sync_blocks_tail(&self, peers: &[NodeId]) -> Result<u64, String> {
        let mut busy_retries = 0u32;
        loop {
            let before = self.latest_height();
            let outcome = pull_blocks_via_0x74(self.inner.clone(), peers, before + 1, 16).await;
            let after = self.latest_height();
            if after > before {
                busy_retries = 0;
                continue;
            }
            if outcome == PullBlocksOutcome::Busy && busy_retries < 5 {
                busy_retries += 1;
                tokio::time::sleep(Duration::from_millis(120)).await;
                continue;
            }
            break;
        }
        Ok(self.latest_height())
    }

    /// Late-joining Archive node full historical source backfill (`SPEC-03 §2.3 & §4.1 rc17`):
    /// walks `ArchivableList[latest_height]`, pulls every missing `(tx_cid, blob_index)` via
    /// `0x72/0x73` from `peers` (pivoting cleanly past `0x01 NOT_FOUND` and `blob_zstd = None`
    /// evicted hot nodes!), verifies `raw_bytes` + `chunk_root`, persists into `tail.zst`, and
    /// immediately seals all completed historical Sectors into single-copy `pack_*.sealed`!
    pub async fn backfill_archive_sources_from_peers(&self, peers: &[NodeId]) -> Result<usize, String> {
        let items = {
            let core = self.inner.core.lock().unwrap();
            let h = core.store.latest_height();
            core.store
                .get_archivable_items_through(h)
                .map_err(|e| e.to_string())?
        };
        let mut fetched = 0usize;
        for item in items {
            let already_have = self
                .inner
                .core
                .lock()
                .unwrap()
                .archive
                .has_archived_blob(&item.tx_cid, item.blob_index);
            if already_have {
                continue;
            }
            let mut got_raw: Option<Vec<u8>> = None;
            for &p in peers {
                match self
                    .request_source_from_peer(p, item.tx_cid, item.blob_index)
                    .await
                {
                    Ok(Ok(SourceResponse {
                        blob_zstd: Some(z), ..
                    })) => {
                        if let Ok(raw) = decode_wire_zstd(&z, item.raw_bytes as usize)
                            && raw.len() == item.raw_bytes as usize
                            && lemmarium_protocol::merkle::chunk_root(&raw).ok()
                                == Some(item.chunk_root)
                        {
                            got_raw = Some(raw);
                            break;
                        }
                    }
                    // Evicted hot node (`blob_zstd == None`) or `NotFound` -> pivot to next peer!
                    _ => continue,
                }
            }
            let Some(raw) = got_raw else {
                return Err(format!(
                    "failed to backfill archivable item ({}, idx={}) from any peer",
                    hex::encode(&item.tx_cid[..4]),
                    item.blob_index
                ));
            };
            self.inner
                .core
                .lock()
                .unwrap()
                .archive
                .store_verified_archivable_blob(&item, &raw)
                .map_err(|e| e.to_string())?;
            fetched += 1;
        }
        if self.inner.is_archive {
            maybe_seal_new_sectors_and_heartbeat(self.inner.clone()).await;
        }
        Ok(fetched)
    }

    /// Export a `SPEC-03 §4.1` checkpoint snapshot at this node's current tip `H_cp`.
    pub fn export_snapshot(
        &self,
        chunk_size_bytes: u32,
    ) -> Result<(StateSnapshotManifest, Vec<Vec<u8>>), String> {
        let core = self.inner.core.lock().unwrap();
        export_checkpoint_snapshot(&core.store, Some(&core.archive), chunk_size_bytes)
            .map_err(|e| e.to_string())
    }

    /// Strictly verify and atomically import a `SPEC-03 §4.1` checkpoint snapshot, advancing
    /// SQLite, JMT caches, WAL, and `BftEngine` to `H_cp + 1`.
    pub fn import_snapshot(
        &self,
        manifest: &StateSnapshotManifest,
        expected_manifest_sha256: &Hash32,
        chunks: &[Vec<u8>],
    ) -> Result<(), String> {
        let mut core = self.inner.core.lock().unwrap();
        import_checkpoint_snapshot(&mut core.store, manifest, expected_manifest_sha256, chunks)
            .map_err(|e| e.to_string())?;
        let h_cp = core.store.latest_height();
        let _ = core.wal.truncate_committed_through(h_cp);
        let next_cfg = make_bft_config_for_height(&core.store, h_cp + 1);
        core.bft = BftEngine::new(self.inner.node_id, next_cfg, &core.wal);
        core.last_block_committed_at = Instant::now();
        core.round_started_at = Instant::now();
        Ok(())
    }

    pub fn archivable_items(&self) -> Vec<ArchivableItem> {
        let core = self.inner.core.lock().unwrap();
        let h = core.store.latest_height();
        core.store
            .get_archivable_items_through(h)
            .unwrap_or_default()
    }

    pub fn active_archives(&self) -> Vec<NodeId> {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Gas, &key_gas_singleton())
            .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
            .map(|g| g.active_archives_sorted)
            .unwrap_or_default()
    }

    /// Returns `Some(da_confirmed_height)` if `0x14 || tx_cid` has been written in Tree 1 (`Stubs`).
    pub fn is_da_confirmed(&self, tx_cid: &Hash32) -> Option<u64> {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_DA_CONFIRMED, tx_cid))
            .and_then(|raw| lemmarium_protocol::state_leaves::U64Leaf::decode_canonical(&raw).ok())
            .map(|u| u.0)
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

    /// Deterministically compute the active review panel for `case_id` (`IN_REVIEW`).
    pub fn review_panel_for_case(&self, case_id: &Hash32) -> Vec<NodeId> {
        let core = self.inner.core.lock().unwrap();
        let Some(case_leaf) = core
            .store
            .get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_CASE, case_id))
            .and_then(|raw| CaseLeaf::decode_canonical(&raw).ok())
        else {
            return Vec::new();
        };
        if case_leaf.status != CaseLeaf::STATUS_IN_REVIEW {
            return Vec::new();
        }
        let panel_params = core.store.params_at(case_leaf.panel_height);
        let Some(panel_roster) = core.store.roster_at(case_leaf.panel_height) else {
            return Vec::new();
        };
        let Some(panel_meta) = core.store.block_meta(case_leaf.panel_height) else {
            return Vec::new();
        };
        select_reviewers(
            &panel_roster,
            &panel_meta.next_block_seed,
            case_leaf.panel_height,
            case_id,
            case_leaf.panel_epoch,
            &case_leaf.review_foundation,
            &case_leaf.excluded_nodes_sorted,
            &case_leaf.excluded_wallets_sorted,
            &panel_params,
        )
    }

    /// Sign and broadcast a `0x55 REVIEW_VOTE` for `ruling` to the active review panel & current witnesses;
    /// automatically seals & broadcasts `0x56 REVIEW_CERT` when `>= review_quorum` matching votes are collected!
    pub async fn submit_review_vote(
        &self,
        ruling: ReviewRuling,
    ) -> Result<Option<ReviewCert>, String> {
        let (vote, targets) = {
            let core = self.inner.core.lock().unwrap();
            let panel_ctx = core.store.active_chain_hash(ruling.panel_height);
            let mut vote = ReviewVote {
                ruling,
                reviewer_node_id: self.inner.node_id,
                sig: lemmarium_crypto::AuthSig {
                    alg_id: self.inner.auth_keypair.alg_id(),
                    sig_bytes: Vec::new(),
                },
            };
            let dig = vote.sign_digest(self.inner.network, &panel_ctx);
            vote.sig = self
                .inner
                .auth_keypair
                .sign_deterministic(&dig)
                .map_err(|e| e.to_string())?;
            let (panel, _) = verify_review_vote_for_pool(&core.store, &core.store, &vote)
                .map_err(|e| e.to_string())?;
            let mut targets: BTreeSet<NodeId> = panel.into_iter().collect();
            targets.extend(core.bft.cfg.witnesses.iter().copied());
            (vote, targets)
        };

        let maybe_cert = ingest_review_vote(&self.inner, vote.clone())?;
        for t in targets {
            if t == self.inner.node_id {
                continue;
            }
            let node_c = self.inner.clone();
            let vc = vote.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_REVIEW_VOTE,
                        &vc,
                        Duration::from_secs(3),
                    )
                    .await;
                }
            });
        }
        if let Some(ref cert) = maybe_cert {
            broadcast_review_cert_to_witnesses(self.inner.clone(), cert.clone()).await;
        }
        Ok(maybe_cert)
    }

    /// Sign and broadcast `0x60 GENESIS_READY` ignition barrier frame to all connected peers,
    /// returning the current verified `GenesisReady` signer count for `active_chain_hash`.
    pub async fn broadcast_genesis_ready(&self) -> Result<usize, String> {
        let (msg, count) = {
            let mut core = self.inner.core.lock().unwrap();
            let h = core.store.latest_height();
            let ctx = core.store.active_chain_hash(h + 1);
            let mut msg = GenesisReady {
                chain_context_hash: ctx,
                seed_node_id: self.inner.node_id,
                sig: lemmarium_crypto::AuthSig {
                    alg_id: self.inner.auth_keypair.alg_id(),
                    sig_bytes: Vec::new(),
                },
            };
            let dig = msg.sign_digest(self.inner.network);
            msg.sig = self
                .inner
                .auth_keypair
                .sign_deterministic(&dig)
                .map_err(|e| e.to_string())?;
            let entry = core.genesis_ready_sigs.entry(ctx).or_default();
            entry.insert(self.inner.node_id, msg.clone());
            (msg, entry.len())
        };
        let peers: Vec<NodeId> = self.inner.peers.read().await.keys().copied().collect();
        for p in peers {
            let node_c = self.inner.clone();
            let mc = msg.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c, p, None).await {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_GENESIS_READY,
                        &mc,
                        Duration::from_secs(3),
                    )
                    .await;
                }
            });
        }
        Ok(count)
    }

    pub fn genesis_ready_count(&self, chain_ctx: &Hash32) -> usize {
        self.inner
            .core
            .lock()
            .unwrap()
            .genesis_ready_sigs
            .get(chain_ctx)
            .map_or(0, BTreeMap::len)
    }

    pub fn set_committee_attempt_timeout_for_test(&self, d: Duration) {
        self.inner
            .committee_attempt_timeout_ms
            .store(d.as_millis().max(1) as u64, Ordering::Release);
    }

    pub fn required_sealed_sectors_at(&self, audit_height: u64) -> u64 {
        let core = self.inner.core.lock().unwrap();
        required_sealed_sectors(&core.store, audit_height)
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

    /// Send an arbitrary raw frame (`msg_tag`, canonical CBOR bytes) over `/lemmarium/wire/1`
    /// and read back the single-byte `StreamStatus` (used by adversarial wire hardening tests).
    pub async fn send_raw_wire_frame_to_peer(
        &self,
        peer_node_id: NodeId,
        msg_tag: u8,
        cbor_payload: Vec<u8>,
    ) -> Result<StreamStatus, String> {
        let conn = get_or_connect_peer(self.inner.clone(), peer_node_id, None).await?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        crate::p2p::wire::write_frame_timeout(&mut send, msg_tag, cbor_payload, Duration::from_secs(5))
            .await
            .map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        read_status(&mut recv, Duration::from_secs(5))
            .await
            .map_err(|e| e.to_string())
    }

    pub fn archived_blob_count(&self) -> usize {
        self.inner.core.lock().unwrap().archive.archived_blob_count()
    }

    pub fn has_archived_blob(&self, tx_cid: &Hash32, blob_index: u16) -> bool {
        self.inner
            .core
            .lock()
            .unwrap()
            .archive
            .has_archived_blob(tx_cid, blob_index)
    }

    pub fn staging_count(&self) -> usize {
        self.inner.core.lock().unwrap().archive.staging_count()
    }

    pub fn corrupt_archive_blob_for_test(&self, tx_cid: Hash32, blob_index: u16) {
        self.inner
            .core
            .lock()
            .unwrap()
            .archive
            .corrupt_blob_for_test(tx_cid, blob_index);
    }

    pub fn set_hot_cache_max_bytes(&self, max_bytes: usize) {
        self.inner
            .core
            .lock()
            .unwrap()
            .archive
            .set_hot_cache_max_bytes(max_bytes);
    }

    pub fn sealed_sector_count(&self) -> u64 {
        self.inner
            .core
            .lock()
            .unwrap()
            .archive
            .sealed_sector_count()
    }

    pub fn local_seal_commitment(&self) -> Option<ArchiveSealCommitment> {
        self.inner.core.lock().unwrap().archive.seal_commitment()
    }

    pub fn on_chain_seal_commitment(&self, nid: &NodeId) -> Option<ArchiveSealLeaf> {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ARCHIVE_SEAL, nid))
            .and_then(|raw| ArchiveSealLeaf::decode_canonical(&raw).ok())
    }

    pub fn tail_zst_bytes(&self) -> u64 {
        self.inner.core.lock().unwrap().archive.tail_zst_bytes()
    }

    pub fn pack_file_count(&self) -> usize {
        self.inner.core.lock().unwrap().archive.pack_file_count()
    }

    /// Synchronously seal any completed sectors currently ready on disk.
    pub fn seal_pending_sectors_now(
        &self,
    ) -> Result<(u64, Option<ArchiveSealCommitment>), String> {
        seal_pending_sectors_inner(&self.inner)
    }

    /// Test-only real disk bit-rot injection inside `pack_<P>.sealed`.
    pub fn corrupt_sealed_pack_byte_for_test(
        &self,
        sector_id: u64,
        byte_offset: usize,
    ) -> Result<(), String> {
        self.inner
            .core
            .lock()
            .unwrap()
            .archive
            .corrupt_sealed_pack_byte_for_test(sector_id, byte_offset)
            .map_err(|e| e.to_string())
    }

    /// Test-only real disk bit-rot injection across ALL sealed sectors on disk.
    pub fn corrupt_all_sealed_sectors_for_test(&self) -> Result<usize, String> {
        self.inner
            .core
            .lock()
            .unwrap()
            .archive
            .corrupt_all_sealed_sectors_for_test()
            .map_err(|e| e.to_string())
    }

    /// Test-only helper: submit a `0x32 NODE_HEARTBEAT` with an explicit `seal_commitment_opt`
    /// (e.g., to simulate a dishonest archive committing a bogus `replica_super_root`!).
    pub async fn submit_custom_seal_heartbeat_for_test(
        &self,
        seal_commitment_opt: Option<ArchiveSealCommitment>,
    ) -> Result<(), String> {
        emit_node_control_with_seal_override(
            self.inner.clone(),
            false,
            Some(seal_commitment_opt),
        )
        .await
    }

    /// Test-only helper: build this Archive node's `0x76 ARCHIVE_AUDIT_PROOF` for `audit_height`
    /// without sending it (allows adversarial tamper / stolen-proof replay tests).
    pub fn build_audit_proof_for_test(
        &self,
        audit_height: u64,
    ) -> Result<Option<ArchiveAuditProof>, String> {
        let core = self.inner.core.lock().unwrap();
        let params_h = core.store.params_at(audit_height);
        let arch_len = core.store.archivable_list_len(audit_height.saturating_sub(1));
        let req_sectors = required_sealed_sectors(&core.store, audit_height);
        let committed_sealed_sectors = core
            .store
            .get_leaf(
                StateTreeId::Roster,
                &key_hash32(PREFIX_ARCHIVE_SEAL, &self.inner.node_id),
            )
            .and_then(|raw| ArchiveSealLeaf::decode_canonical(&raw).ok())
            .map(|l| l.sealed_sectors)
            .unwrap_or(0);
        let Some(prev_meta) = core.store.block_meta(audit_height.saturating_sub(1)) else {
            return Err("missing prev block meta".into());
        };
        let ctx = core.store.active_chain_hash(audit_height);
        core.archive
            .build_audit_proof(
                audit_height,
                &prev_meta.next_block_seed,
                arch_len,
                req_sectors,
                committed_sealed_sectors,
                params_h.seal_sector_chunks,
                |idx| core.store.archivable_item_at(audit_height - 1, idx),
                |gc| core.store.archivable_item_by_global_chunk(audit_height - 1, gc),
                self.inner.network,
                &ctx,
                self.inner.node_id,
                &self.inner.auth_keypair,
            )
            .map_err(|e| e.to_string())
    }

    /// Test-only helper: send a raw `0x76 ARCHIVE_AUDIT_PROOF` over `/lemmarium/wire/1` to `peer_node_id`
    /// and return its exact `StreamStatus`.
    pub async fn send_archive_audit_proof_to_peer(
        &self,
        peer_node_id: NodeId,
        proof: ArchiveAuditProof,
    ) -> Result<StreamStatus, String> {
        self.send_raw_wire_frame_to_peer(
            peer_node_id,
            TAG_ARCHIVE_AUDIT_PROOF,
            proof.encode_canonical(),
        )
        .await
    }

    pub fn insert_hot_source_for_test(&self, tx_cid: Hash32, blob_index: u16, raw: Vec<u8>) {
        self.inner
            .core
            .lock()
            .unwrap()
            .archive
            .insert_hot_cache(tx_cid, blob_index, raw);
    }

    /// Trigger an archive audit proof emission check immediately for `height`.
    pub async fn emit_archive_audit_if_due(&self, height: u64) {
        maybe_emit_archive_audit_for_height(self.inner.clone(), height).await;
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
                let block_recs = resolve_records_for_body(
                    &core.store,
                    &core.pending_records,
                    &core.records_by_cert,
                    &block.body,
                );
                let res = apply_block(
                    &core.store,
                    &core.store,
                    &core.lips,
                    &block.header,
                    &block.body,
                    &block_recs,
                )
                .map_err(|e| e.to_string())?;
                let NodeCore { store, wal, .. } = &mut *core;
                store
                    .commit_block_and_clean_wal(wal, &block, &block_recs, &res)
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
            if verified.is_archive {
                core.archive_peers.insert(peer_nid);
            }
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

#[derive(Clone)]
struct PeerDirHandler {
    node: Arc<NodeInner>,
}

impl std::fmt::Debug for PeerDirHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerDirHandler")
            .field("node_id", &hex::encode(&self.node.node_id[..4]))
            .finish()
    }
}

impl ProtocolHandler for PeerDirHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let node = self.node.clone();
        if let Ok((mut send, mut recv)) = conn.accept_bi().await {
            if let Ok(Ok(raw)) = tokio::time::timeout(
                Duration::from_secs(3),
                recv.read_to_end(MAX_PEER_DIR_FRAME_BYTES),
            )
            .await
            {
                ingest_peer_dir_batch(&node, &raw).await;
            }
            let reply = node
                .core
                .lock()
                .unwrap()
                .peer_dir
                .encode_batch(MAX_PEER_DIR_FRAME_BYTES);
            let _ = tokio::time::timeout(Duration::from_secs(3), send.write_all(&reply)).await;
            let _ = send.finish();
        }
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

            // Lane 0 bounded `0x70 WANT_TX_RECORD` cold pull if this proposal cites any `executed_tx_refs`
            // not yet seen locally via `TopicId_tx` Gossip (`SPEC-03 §1.2`).
            if !prop.body.executed_tx_refs.is_empty() {
                ensure_missing_tx_records(
                    node.clone(),
                    &prop.body.executed_tx_refs,
                    vec![peer_node_id],
                )
                .await;
            }

            let acts = {
                let mut core = node.core.lock().unwrap();
                if prop.block_height != core.bft.cfg.height {
                    Vec::new()
                } else {
                    let is_fresh = prop.locked_qc.is_none();
                    let evidence = prop.evidence.clone();
                    let NodeCore {
                        lips,
                        store,
                        wal,
                        bft,
                        pending_records,
                        records_by_cert,
                        tx_manifest_hashes,
                        ..
                    } = &mut *core;
                    bft.on_propose(prop, &node.auth_keypair, wal, |hdr, body| {
                        let block_recs =
                            resolve_records_for_body(store, pending_records, records_by_cert, body);
                        if apply_block(store, store, lips, hdr, body, &block_recs).is_err() {
                            return false;
                        }
                        if is_fresh
                            && verify_propose_evidence(
                                store,
                                store,
                                hdr,
                                body,
                                &evidence,
                                |cid| lookup_manifest_hash(store, pending_records, tx_manifest_hashes, cid),
                            )
                            .is_err()
                        {
                            return false;
                        }
                        true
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
                let accepted = {
                    let mut core = node.core.lock().unwrap();
                    let h_next = core.store.latest_height() + 1;
                    let cid = fwd.tx_header.tx_cid();
                    if matches!(
                        fwd.tx_header.payload_head,
                        TxPayloadHead::ProofChallenge { .. }
                    ) {
                        if core.pending_disputes.iter().any(|t| t.tx_cid() == cid) {
                            true
                        } else if core.pending_disputes.len() >= MAX_PENDING_DISPUTES {
                            false
                        } else if verify_proof_challenge_for_pool(
                            &core.store,
                            &core.store,
                            &fwd.tx_header,
                            h_next,
                        )
                        .is_ok()
                        {
                            core.pending_disputes.push(fwd.tx_header);
                            true
                        } else {
                            node.metrics
                                .invalid_ledger_txs_rejected
                                .fetch_add(1, Ordering::Relaxed);
                            false
                        }
                    } else if core.pending_ledger_txs.iter().any(|t| t.tx_cid() == cid) {
                        true
                    } else if core.pending_ledger_txs.len() >= MAX_PENDING_LEDGER_TXS {
                        false
                    } else if verify_ledger_tx_header_for_pool(
                        &core.store,
                        &core.store,
                        &fwd.tx_header,
                        h_next,
                    )
                    .is_ok()
                    {
                        core.pending_ledger_txs.push(fwd.tx_header);
                        true
                    } else {
                        node.metrics
                            .invalid_ledger_txs_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        false
                    }
                };
                let _ = write_status(
                    &mut send,
                    if accepted {
                        StreamStatus::Ok
                    } else {
                        StreamStatus::InvalidMsg
                    },
                )
                .await;
            } else {
                node.metrics
                    .invalid_ledger_txs_rejected
                    .fetch_add(1, Ordering::Relaxed);
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            }
            let _ = send.finish();
        }
        TAG_NODE_HEARTBEAT | TAG_NODE_LEAVE => {
            if let Ok(env) = NodeControlEnvelope::from_cbor(&val)
                && env.control.tag() == frame.msg_tag
            {
                let accepted = {
                    let mut core = node.core.lock().unwrap();
                    let h_next = core.store.latest_height() + 1;
                    if verify_node_control_envelope(&core.store, &env, h_next).is_ok() {
                        match &env.control {
                            NodeControl::Leave => {
                                // SPEC-01 §2.0: NODE_LEAVE > NODE_HEARTBEAT
                                core.pending_node_updates.remove(&env.node_id);
                                core.pending_node_leaves.insert(env.node_id, env);
                            }
                            NodeControl::Heartbeat {
                                is_archive,
                                supported_foundations,
                                supported_features,
                                seal_commitment_opt,
                            } => {
                                if !core.pending_node_leaves.contains_key(&env.node_id) {
                                    let upd = NodeHeartbeatUpdate {
                                        node_id: env.node_id,
                                        is_archive: *is_archive,
                                        supported_foundations: supported_foundations.clone(),
                                        supported_features: supported_features.clone(),
                                        seal_commitment_opt: *seal_commitment_opt,
                                    };
                                    core.pending_node_updates
                                        .insert(env.node_id, (env, upd));
                                }
                            }
                        }
                        true
                    } else {
                        false
                    }
                };
                let _ = write_status(
                    &mut send,
                    if accepted {
                        StreamStatus::Ok
                    } else {
                        StreamStatus::InvalidMsg
                    },
                )
                .await;
            } else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            }
            let _ = send.finish();
        }
        TAG_COMMITTEE_PROPOSE => {
            if let Ok(prop) = CommitteePropose::from_cbor(&val) {
                let _ = write_status(&mut send, StreamStatus::Ok).await;
                let _ = send.finish();
                let _ = handle_committee_propose(node, Some(peer_node_id), prop).await;
                return;
            }
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            let _ = send.finish();
        }
        TAG_COMMITTEE_COMMIT => {
            if let Ok(commit) = CommitteeCommit::from_cbor(&val) {
                let ok = handle_committee_commit(node, commit).await;
                let _ = write_status(
                    &mut send,
                    if ok {
                        StreamStatus::Ok
                    } else {
                        StreamStatus::InvalidMsg
                    },
                )
                .await;
            } else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            }
            let _ = send.finish();
        }
        TAG_COMMITTEE_REVEAL => {
            if let Ok(reveal) = CommitteeReveal::from_cbor(&val) {
                let ok = handle_committee_reveal(node, reveal).await;
                let _ = write_status(
                    &mut send,
                    if ok {
                        StreamStatus::Ok
                    } else {
                        StreamStatus::InvalidMsg
                    },
                )
                .await;
            } else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            }
            let _ = send.finish();
        }
        TAG_REVIEW_VOTE => {
            if let Ok(vote) = ReviewVote::from_cbor(&val) {
                match ingest_review_vote(&node, vote) {
                    Ok(maybe_cert) => {
                        let _ = write_status(&mut send, StreamStatus::Ok).await;
                        let _ = send.finish();
                        if let Some(cert) = maybe_cert {
                            broadcast_review_cert_to_witnesses(node, cert).await;
                        }
                        return;
                    }
                    Err(_) => {
                        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                    }
                }
            } else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            }
            let _ = send.finish();
        }
        TAG_REVIEW_CERT => {
            if let Ok(cert) = ReviewCert::from_cbor(&val) {
                let accepted = {
                    let mut core = node.core.lock().unwrap();
                    let h_next = core.store.latest_height() + 1;
                    if core.pending_review_certs.contains_key(&cert.ruling.case_id) {
                        true
                    } else if core.pending_review_certs.len() >= MAX_PENDING_REVIEW_CERTS {
                        false
                    } else if verify_review_cert_for_pool(&core.store, &core.store, &cert, h_next)
                        .is_ok()
                    {
                        core.pending_review_certs
                            .insert(cert.ruling.case_id, cert);
                        true
                    } else {
                        false
                    }
                };
                let _ = write_status(
                    &mut send,
                    if accepted {
                        StreamStatus::Ok
                    } else {
                        StreamStatus::InvalidMsg
                    },
                )
                .await;
            } else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            }
            let _ = send.finish();
        }
        TAG_GENESIS_READY => {
            if let Ok(gr) = GenesisReady::from_cbor(&val) {
                let accepted = {
                    let mut core = node.core.lock().unwrap();
                    let h_next = core.store.latest_height() + 1;
                    let params = core.store.params_at(h_next);
                    let expected_ctx = core.store.active_chain_hash(h_next);
                    let pk_opt = core
                        .store
                        .roster_at(core.store.latest_height())
                        .and_then(|r| r.get(&gr.seed_node_id).map(|l| l.auth_pubkey.clone()));
                    if gr.chain_context_hash == expected_ctx
                        && let Some(pk) = pk_opt
                        && verify_auth_sig(
                            &pk,
                            &gr.sign_digest(node.network),
                            &gr.sig,
                            &params.enabled_sig_algs,
                        )
                        .is_ok()
                    {
                        node.metrics
                            .genesis_ready_received
                            .fetch_add(1, Ordering::Relaxed);
                        core.genesis_ready_sigs
                            .entry(gr.chain_context_hash)
                            .or_default()
                            .insert(gr.seed_node_id, gr);
                        true
                    } else {
                        false
                    }
                };
                let _ = write_status(
                    &mut send,
                    if accepted {
                        StreamStatus::Ok
                    } else {
                        StreamStatus::InvalidMsg
                    },
                )
                .await;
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
                let accepted = {
                    let mut core = node.core.lock().unwrap();
                    let h_next = core.store.latest_height() + 1;
                    let dup = core.pending_double_signs.iter().any(|x| {
                        x.witness_id == ds.witness_id
                            && x.block_height == ds.block_height
                            && x.round == ds.round
                            && x.step == ds.step
                    });
                    if dup {
                        true
                    } else if core.pending_double_signs.len() >= MAX_PENDING_DOUBLE_SIGNS {
                        false
                    } else if verify_double_sign_report_for_pool(
                        &core.store,
                        &core.store,
                        &ds,
                        h_next,
                    )
                    .is_ok()
                    {
                        node.metrics
                            .double_signs_detected
                            .fetch_add(1, Ordering::Relaxed);
                        core.double_signs.push(ds.clone());
                        core.pending_double_signs.push(ds);
                        true
                    } else {
                        node.metrics
                            .invalid_double_signs_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        false
                    }
                };
                let _ = write_status(
                    &mut send,
                    if accepted {
                        StreamStatus::Ok
                    } else {
                        StreamStatus::InvalidMsg
                    },
                )
                .await;
            } else {
                node.metrics
                    .invalid_double_signs_rejected
                    .fetch_add(1, Ordering::Relaxed);
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            }
            let _ = send.finish();
        }
        TAG_WANT_TX_RECORD => {
            let Ok(req) = WantTxRecord::from_cbor(&val) else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            let resp = build_tx_record_response(&node, &req);
            let _ = write_status_and_frame_timeout(
                &mut send,
                TAG_TX_RECORD_RESPONSE,
                resp.encode_canonical(),
                Duration::from_secs(25),
            )
            .await;
            let _ = send.finish();
        }
        TAG_WANT_SOURCE => {
            let Ok(req) = WantSource::from_cbor(&val) else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            let outcome = {
                let core = node.core.lock().unwrap();
                let known = core
                    .store
                    .has_archivable_item(&req.tx_cid, req.blob_index)
                    .unwrap_or(false);
                core.archive
                    .serve_want_source(&req.tx_cid, req.blob_index, known)
            };
            match outcome {
                Ok(SourceLookupOutcome::Hit(resp)) | Ok(SourceLookupOutcome::Evicted(resp)) => {
                    let _ = write_status_and_frame(
                        &mut send,
                        TAG_SOURCE_RESPONSE,
                        resp.encode_canonical(),
                    )
                    .await;
                }
                Ok(SourceLookupOutcome::NotFound) => {
                    let _ = write_status(&mut send, StreamStatus::NotFound).await;
                }
                Err(_) => {
                    let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                }
            }
            let _ = send.finish();
        }
        TAG_ARCHIVE_AUDIT_PROOF => {
            let Ok(proof) = ArchiveAuditProof::from_cbor(&val) else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            let accepted = verify_and_store_archive_audit(&node, proof);
            let _ = write_status(
                &mut send,
                if accepted {
                    StreamStatus::Ok
                } else {
                    StreamStatus::InvalidMsg
                },
            )
            .await;
            let _ = send.finish();
        }
        TAG_DA_PUSH_SOURCE => {
            let Ok(push) = DaPushSource::from_cbor(&val) else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            node.metrics
                .da_pushes_received
                .fetch_add(1, Ordering::Relaxed);
            if verify_tx_header_signature_only(&node, &push.tx_header).is_err() {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            }
            let tx_cid = push.tx_header.tx_cid();
            let is_challenge = matches!(
                push.tx_header.payload_head,
                lemmarium_protocol::types::TxPayloadHead::ProofChallenge { .. }
            );
            let outcome = {
                let mut core = node.core.lock().unwrap();
                let h_next = core.store.latest_height() + 1;
                let ctx = core.store.active_chain_hash(h_next);
                core.archive.ingest_da_push(
                    &push,
                    node.network,
                    &ctx,
                    node.node_id,
                    &node.auth_keypair,
                    Instant::now(),
                )
            };
            match outcome {
                Ok(DaPushOutcome::SignedReceipt(rcpt)) => {
                    node.metrics
                        .da_receipts_signed
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = write_status_and_frame(
                        &mut send,
                        TAG_DA_RECEIPT,
                        rcpt.encode_canonical(),
                    )
                    .await;
                    let _ = send.finish();
                    if !is_challenge {
                        let _ = verify_and_store_da_receipt(&node, rcpt.clone());
                        broadcast_da_receipt_to_witnesses(node, rcpt).await;
                    }
                }
                Ok(DaPushOutcome::ChallengeAckOnly) | Ok(DaPushOutcome::CachedHotOnly) => {
                    // Non-archive witness replies single byte `0x00` and NEVER forges `0x78` (`SPEC-03 §2.1 #2`).
                    let _ = write_status(&mut send, StreamStatus::Ok).await;
                    let _ = send.finish();
                }
                Ok(DaPushOutcome::StagedWaitingConfirm) => {
                    // Out-of-order `0x77` arrived before `0x80`: wait up to `2 s` for `0x80` (`SPEC-03 §2.1 #3`),
                    // replying strictly ONCE on this stream!
                    let deadline = Instant::now() + Duration::from_secs(2);
                    let mut maybe_rcpt: Option<DaReceipt> = None;
                    loop {
                        let existing = {
                            let mut core = node.core.lock().unwrap();
                            core.local_promoted_receipts.remove(&tx_cid)
                        };
                        if let Some(r) = existing {
                            maybe_rcpt = Some(r);
                            break;
                        }
                        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                            break;
                        };
                        let notified = node.confirm_notify.notified();
                        if tokio::time::timeout(rem, notified).await.is_err() {
                            break;
                        }
                    }
                    if let Some(rcpt) = maybe_rcpt {
                        let _ = write_status_and_frame(
                            &mut send,
                            TAG_DA_RECEIPT,
                            rcpt.encode_canonical(),
                        )
                        .await;
                    } else {
                        // Single `0x01 NOT_FOUND` reply on timeout; staged blobs remain in bounded 32 MiB LRU
                        // and will auto-promote + push `0x78` when `0x80` arrives later!
                        let _ = write_status(&mut send, StreamStatus::NotFound).await;
                    }
                    let _ = send.finish();
                }
                Err(_) => {
                    let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                    let _ = send.finish();
                }
            }
        }
        TAG_DA_RECEIPT => {
            let Ok(rcpt) = DaReceipt::from_cbor(&val) else {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            let ok = verify_and_store_da_receipt(&node, rcpt);
            let _ = write_status(
                &mut send,
                if ok {
                    StreamStatus::Ok
                } else {
                    StreamStatus::InvalidMsg
                },
            )
            .await;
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
        if verified.is_archive {
            core.archive_peers.insert(peer_node_id);
        }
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

    let params_h = core.store.params_at(h);

    let body_was_queued = core.queued_bodies.contains_key(&h);
    let mut body = if let Some(queued) = core.queued_bodies.get(&h).cloned() {
        queued
    } else {
        // Pre-filter `pending_disputes` (`0x02`) & `pending_ledger_txs` sharing `(sender, seq_num)` tracking!
        let mut seen_sender_seq: BTreeSet<(lemmarium_crypto::WalletId, u64)> = BTreeSet::new();
        let mut resolved = Vec::new();
        for cert in core.pending_review_certs.values() {
            if resolved.len() >= params_h.max_disputes_per_block {
                break;
            }
            if verify_review_cert_for_pool(&core.store, &core.store, cert, h).is_ok() {
                resolved.push(cert.clone());
            }
        }
        resolved.sort_by_key(|c| c.ruling.case_id);

        let mut filed = Vec::new();
        let mut seen_dispute_targets = BTreeSet::new();
        for tx in &core.pending_disputes {
            if filed.len() >= params_h.max_disputes_per_block {
                break;
            }
            if seen_sender_seq.contains(&(tx.sender, tx.seq_num)) {
                continue;
            }
            if let TxPayloadHead::ProofChallenge { target_tx_cid, .. } = &tx.payload_head
                && !seen_dispute_targets.contains(target_tx_cid)
                && verify_proof_challenge_for_pool(&core.store, &core.store, tx, h).is_ok()
            {
                seen_dispute_targets.insert(*target_tx_cid);
                seen_sender_seq.insert((tx.sender, tx.seq_num));
                filed.push(tx.clone());
            }
        }
        filed.sort_by_key(TxHeader::tx_cid);

        let mut front = Vec::new();
        let mut commits = Vec::new();
        for tx in &core.pending_ledger_txs {
            if seen_sender_seq.contains(&(tx.sender, tx.seq_num)) {
                continue;
            }
            if verify_ledger_tx_header_for_pool(&core.store, &core.store, tx, h).is_ok() {
                seen_sender_seq.insert((tx.sender, tx.seq_num));
                if tx.payload_head.tag() == lemmarium_protocol::types::TAG_TX_GOAL_COMMIT {
                    commits.push(tx.clone());
                } else {
                    front.push(tx.clone());
                }
            }
        }
        front.extend(commits);
        // Pack valid pending `0x66 DOUBLE_SIGN_REPORT` slashes
        let mut slashes = Vec::new();
        let mut slash_seen = BTreeSet::new();
        for ds in &core.pending_double_signs {
            let k = (ds.witness_id, ds.block_height, ds.round, ds.step);
            if slash_seen.insert(k)
                && verify_double_sign_report_for_pool(&core.store, &core.store, ds, h).is_ok()
            {
                slashes.push(ds.clone());
            }
        }
        BlockBody {
            filed_disputes: filed,
            resolved_disputes: resolved,
            double_sign_slashes: slashes,
            ledger_txs: front,
            ..Default::default()
        }
    };

    // 1. Pack ready confirmed `TxExecutionRecord`s into `body.executed_tx_refs` (strictly ascending, in-window)
    if body.executed_tx_refs.is_empty() && !core.pending_records.is_empty() {
        let mut refs: Vec<(Hash32, Hash32)> = Vec::new();
        for (&tx_cid, rec) in &core.pending_records {
            let already_stub = core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &tx_cid))
                .is_some();
            let already_rej = core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &tx_cid))
                .is_some();
            if already_stub || already_rej {
                continue;
            }
            if rec.tx_header.block_ref >= h
                || h > rec
                    .tx_header
                    .block_ref
                    .saturating_add(params_h.tx_inclusion_window_blocks)
            {
                continue;
            }
            refs.push((tx_cid, rec.outcome_cert.cert_hash()));
        }
        refs.sort_by_key(|a| a.0);
        refs.truncate(params_h.max_executed_txs_per_block);
        body.executed_tx_refs = refs;
    }

    // 2. Pack ready `da_confirmed_txs` + supporting `evidence.da_receipts` (`SPEC-01 §6.1 / SPEC-03 §2.2`)
    let mut evidence = ProposeEvidence::default();
    let mut slashed_phase2: BTreeSet<NodeId> = BTreeSet::new();
    for ds in &body.double_sign_slashes {
        slashed_phase2.insert(ds.witness_id);
    }
    for cert in &body.resolved_disputes {
        if cert.ruling.verdict == 1 {
            slashed_phase2.extend(cert.ruling.offending_nodes.iter().copied());
        }
    }
    if body.da_confirmed_txs.is_empty() && !core.pending_da_receipts.is_empty() {
        let valid_archives: BTreeSet<NodeId> = core
            .store
            .get_leaf(StateTreeId::Gas, &key_gas_singleton())
            .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
            .map(|g| {
                g.active_archives_sorted
                    .into_iter()
                    .filter(|nid| !slashed_phase2.contains(nid))
                    .collect()
            })
            .unwrap_or_default();
        if !valid_archives.is_empty() {
            let req_copies = params_h.da_required_copies.min(valid_archives.len()).max(1);
            let max_first = params_h.max_da_receipts_per_block / req_copies;
            let same_block_pass: BTreeSet<Hash32> = body
                .executed_tx_refs
                .iter()
                .filter_map(|(cid, _)| {
                    core.pending_records.get(cid).and_then(|r| {
                        (r.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS)
                            .then_some(*cid)
                    })
                })
                .collect();
            let mut confirmed = Vec::new();
            let mut supporting = Vec::new();
            for (&tx_cid, by_arch) in &core.pending_da_receipts {
                if confirmed.len() >= max_first {
                    break;
                }
                let in_stubs = same_block_pass.contains(&tx_cid)
                    || core
                        .store
                        .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &tx_cid))
                        .is_some();
                let already_da = core
                    .store
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_DA_CONFIRMED, &tx_cid))
                    .is_some();
                if !in_stubs || already_da {
                    continue;
                }
                let exp_mh = lookup_manifest_hash(
                    &core.store,
                    &core.pending_records,
                    &core.tx_manifest_hashes,
                    &tx_cid,
                );
                let mut valid_rcpts = Vec::new();
                for (arch_id, rcpt) in by_arch {
                    if valid_archives.contains(arch_id)
                        && verify_da_receipt(&core.store, rcpt, h, exp_mh.as_ref(), &valid_archives)
                            .is_ok()
                    {
                        valid_rcpts.push(rcpt.clone());
                    }
                }
                if valid_rcpts.len() >= req_copies {
                    confirmed.push(tx_cid);
                    supporting.extend(valid_rcpts.into_iter().take(req_copies));
                }
            }
            confirmed.sort();
            body.da_confirmed_txs = confirmed;
            evidence.da_receipts = supporting;
        }
    }

    // 2b. Pack verified `0x32 NODE_HEARTBEAT` & `0x31 NODE_LEAVE` (`NODE_LEAVE > NODE_HEARTBEAT`)
    if body.dropped_nodes.is_empty() && !core.pending_node_leaves.is_empty() {
        let mut drops = Vec::new();
        for (&nid, env) in &core.pending_node_leaves {
            if !slashed_phase2.contains(&nid)
                && verify_node_control_envelope(&core.store, env, h).is_ok()
            {
                drops.push((nid, 1u8)); // 1 = GRACEFUL_LEAVE
                evidence.node_controls.push(env.clone());
            }
        }
        drops.sort_by_key(|x| x.0);
        body.dropped_nodes = drops;
    }
    if body.node_updates.is_empty() && !core.pending_node_updates.is_empty() {
        let leaving_ids: BTreeSet<NodeId> = body.dropped_nodes.iter().map(|(id, _)| *id).collect();
        let mut upds = Vec::new();
        for (&nid, (env, upd)) in &core.pending_node_updates {
            if !slashed_phase2.contains(&nid)
                && !leaving_ids.contains(&nid)
                && verify_node_control_envelope(&core.store, env, h).is_ok()
            {
                upds.push(upd.clone());
                evidence.node_controls.push(env.clone());
            }
        }
        upds.sort_by_key(|u| u.node_id);
        body.node_updates = upds;
    }

    // 3. SPEC-01 §6.1 Phase 6a: archive audit slice (`h % archive_audit_interval_blocks == 0`)
    if h.is_multiple_of(params_h.archive_audit_interval_blocks)
        && body.passed_archive_nodes.is_empty()
    {
        let slice = compute_archive_audit_slice(&core.store, &core.store, h, &slashed_phase2);
        if !slice.is_empty() {
            if core.store.archivable_list_len(h - 1) == 0 {
                // Empty `ArchivableList[h-1]`: all archives in `audit_slice` pass by default!
                body.passed_archive_nodes = slice;
            } else if let Some(proofs_for_h) = core.pending_archive_audits.get(&h) {
                let mut passed = Vec::new();
                let mut audit_ev = Vec::new();
                for &nid in &slice {
                    if let Some(proof) = proofs_for_h.get(&nid)
                        && verify_archive_audit_proof(&core.store, &core.store, proof, h, &slice)
                            .is_ok()
                    {
                        passed.push(nid);
                        audit_ev.push(proof.clone());
                    }
                }
                passed.sort();
                body.passed_archive_nodes = passed;
                evidence.archive_audits = audit_ev;
            }
        }
    }

    let NodeCore {
        lips,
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
            lips,
            h,
            node.node_id,
            round,
            ts,
            reveal.clone(),
            body.clone(),
            pending_records,
            !body_was_queued,
        )
        .ok()?;
        Some((hdr, body_built, evidence))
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
                            if !prop.body.executed_tx_refs.is_empty() {
                                ensure_missing_tx_records(
                                    node_c.clone(),
                                    &prop.body.executed_tx_refs,
                                    vec![t],
                                )
                                .await;
                            }
                            let acts = {
                                let mut core = node_c.core.lock().unwrap();
                                let is_fresh = prop.locked_qc.is_none();
                                let evidence = prop.evidence.clone();
                                let NodeCore {
                                    lips,
                                    store,
                                    wal,
                                    bft,
                                    pending_records,
                                    records_by_cert,
                                    tx_manifest_hashes,
                                    ..
                                } = &mut *core;
                                bft.on_propose(prop, &node_c.auth_keypair, wal, |hdr, body| {
                                    let block_recs = resolve_records_for_body(
                                        store,
                                        pending_records,
                                        records_by_cert,
                                        body,
                                    );
                                    if apply_block(store, store, lips, hdr, body, &block_recs)
                                        .is_err()
                                    {
                                        return false;
                                    }
                                    if is_fresh
                                        && verify_propose_evidence(
                                            store,
                                            store,
                                            hdr,
                                            body,
                                            &evidence,
                                            |cid| {
                                                lookup_manifest_hash(
                                                    store,
                                                    pending_records,
                                                    tx_manifest_hashes,
                                                    cid,
                                                )
                                            },
                                        )
                                        .is_err()
                                    {
                                        return false;
                                    }
                                    true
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
                {
                    let mut core = node.core.lock().unwrap();
                    core.double_signs.push(ds.clone());
                    let dup = core.pending_double_signs.iter().any(|x| {
                        x.witness_id == ds.witness_id
                            && x.block_height == ds.block_height
                            && x.round == ds.round
                            && x.step == ds.step
                    });
                    if !dup && core.pending_double_signs.len() < MAX_PENDING_DOUBLE_SIGNS {
                        core.pending_double_signs.push(ds.clone());
                    }
                }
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
                let next_h = block.header.block_height + 1;
                if try_commit_block_and_advance(&node, &block) {
                    if node.is_archive {
                        let node_a = node.clone();
                        tokio::spawn(async move {
                            maybe_seal_new_sectors_and_heartbeat(node_a.clone()).await;
                            maybe_emit_archive_audit_for_height(node_a, next_h).await;
                        });
                    }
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
    let block_recs = resolve_records_for_body(
        &core.store,
        &core.pending_records,
        &core.records_by_cert,
        &block.body,
    );
    let res = match apply_block(
        &core.store,
        &core.store,
        &core.lips,
        &block.header,
        &block.body,
        &block_recs,
    ) {
        Ok(r) => r,
        Err(_) => return false,
    };
    let NodeCore { store, wal, .. } = &mut *core;
    if store
        .commit_block_and_clean_wal(wal, block, &block_recs, &res)
        .is_err()
    {
        return false;
    }
    core.queued_bodies.remove(&h);
    // Remove included & expired entries across all bounded mempools!
    let params_h = core.store.params_at(h);
    let included_cids: BTreeSet<Hash32> = block
        .body
        .ledger_txs
        .iter()
        .map(TxHeader::tx_cid)
        .collect();
    core.pending_ledger_txs.retain(|tx| {
        !included_cids.contains(&tx.tx_cid())
            && h < tx.block_ref.saturating_add(params_h.tx_inclusion_window_blocks)
    });
    for (tx_cid, _) in &block.body.executed_tx_refs {
        core.archive.mark_confirmed(*tx_cid);
        core.committee.mark_tx_sealed(*tx_cid);
        core.committee_escalations.remove(tx_cid);
        core.pending_records.remove(tx_cid);
        core.records_by_cert.retain(|(cid, _), _| cid != tx_cid);
    }
    core.committee_escalations.retain(|_, (env, _, _)| {
        h < env
            .header
            .block_ref
            .saturating_add(params_h.tx_inclusion_window_blocks)
    });
    for cert in &block.body.resolved_disputes {
        let cid = cert.ruling.case_id;
        core.pending_review_certs.remove(&cid);
        core.pending_review_votes.retain(|(k_cid, _, _, _), _| *k_cid != cid);
    }
    core.pending_records.retain(|_, rec| {
        h < rec
            .tx_header
            .block_ref
            .saturating_add(params_h.tx_inclusion_window_blocks)
    });
    core.records_by_cert.retain(|_, rec| {
        h < rec
            .tx_header
            .block_ref
            .saturating_add(params_h.tx_inclusion_window_blocks)
    });
    for da_cid in &block.body.da_confirmed_txs {
        core.pending_da_receipts.remove(da_cid);
    }
    for ds in &block.body.double_sign_slashes {
        core.pending_double_signs.retain(|p| {
            !(p.witness_id == ds.witness_id
                && p.block_height == ds.block_height
                && p.round == ds.round
                && p.step == ds.step)
        });
    }
    core.pending_node_updates
        .retain(|_, (env, _)| h < env.block_ref.saturating_add(2));
    core.pending_node_leaves
        .retain(|_, env| h < env.block_ref.saturating_add(2));
    for upd in &block.body.node_updates {
        core.pending_node_updates.remove(&upd.node_id);
    }
    for (nid, _) in &block.body.dropped_nodes {
        core.pending_node_leaves.remove(nid);
    }
    core.committee
        .prune_expired(h, params_h.tx_inclusion_window_blocks);
    core.pending_archive_audits.retain(|&ah, _| ah > h);
    let filed_dispute_cids: Vec<Hash32> = block
        .body
        .filed_disputes
        .iter()
        .map(TxHeader::tx_cid)
        .collect();
    let filed_set: BTreeSet<Hash32> = filed_dispute_cids.iter().copied().collect();
    core.pending_disputes.retain(|tx| {
        !filed_set.contains(&tx.tx_cid())
            && h < tx.block_ref.saturating_add(params_h.tx_inclusion_window_blocks)
    });
    let _ = core.archive.on_block_committed(
        h,
        params_h.tx_inclusion_window_blocks,
        &filed_dispute_cids,
    );

    // Trigger rolling checkpoint auto-export when enabled (`SPEC-05 §2.1 & §4.2`)
    {
        let NodeCore {
            bundles,
            store,
            archive,
            ..
        } = &mut *core;
        bundles.maybe_auto_export(h, store, Some(archive));
    }

    // Emit WS `FinalizedHeader` & `TxStatus` lifecycle notifications and release N07 seq locks!
    let hh = block.header.header_hash();
    let _ = node
        .event_tx
        .send(crate::p2p::rpc_bridge::NodeEvent::FinalizedHeader {
            height: h,
            header_hash: hh,
            header: Box::new(block.header.clone()),
            finality_cert: block.finality_cert.clone(),
        });
    for cid in included_cids.iter().chain(filed_set.iter()) {
        if let Some(tr) = core.rpc_tracked.get_mut(cid) {
            tr.in_flight_compile = false;
            tr.status = "FINALIZED".to_string();
            let sk = (tr.sender, tr.seq_num);
            if core.rpc_seq_locks.get(&sk) == Some(cid) {
                core.rpc_seq_locks.remove(&sk);
            }
        }
        let _ = node
            .event_tx
            .send(crate::p2p::rpc_bridge::NodeEvent::TxStatus {
                tx_cid: *cid,
                status: "FINALIZED".to_string(),
                included_block: Some(h),
                da_confirmed: false,
            });
    }
    for (tx_cid, _) in &block.body.executed_tx_refs {
        let final_status = if let Some(raw) =
            core.store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, tx_cid))
            && let Ok(leaf) = StubLeaf::decode_canonical(&raw)
        {
            lemmarium_protocol::bundles::StubStateStatus::from_stub_leaf(&leaf)
                .as_str()
                .to_string()
        } else if core
            .store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, tx_cid))
            .is_some()
        {
            "REJECTED".to_string()
        } else {
            "FINALIZED".to_string()
        };
        let da_ok = core
            .store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_DA_CONFIRMED, tx_cid))
            .is_some();
        if let Some(tr) = core.rpc_tracked.get_mut(tx_cid) {
            tr.in_flight_compile = false;
            tr.status = final_status.clone();
            let sk = (tr.sender, tr.seq_num);
            if core.rpc_seq_locks.get(&sk) == Some(tx_cid) {
                core.rpc_seq_locks.remove(&sk);
            }
        }
        let _ = node
            .event_tx
            .send(crate::p2p::rpc_bridge::NodeEvent::TxStatus {
                tx_cid: *tx_cid,
                status: final_status,
                included_block: Some(h),
                da_confirmed: da_ok,
            });
    }
    for da_cid in &block.body.da_confirmed_txs {
        let inc_h = core
            .store
            .get_tx_index(da_cid)
            .ok()
            .flatten()
            .map(|(ih, _)| ih);
        let st = core
            .store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, da_cid))
            .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
            .map(|l| {
                lemmarium_protocol::bundles::StubStateStatus::from_stub_leaf(&l)
                    .as_str()
                    .to_string()
            })
            .unwrap_or_else(|| "FINALIZED".to_string());
        let _ = node
            .event_tx
            .send(crate::p2p::rpc_bridge::NodeEvent::TxStatus {
                tx_cid: *da_cid,
                status: st,
                included_block: inc_h,
                da_confirmed: true,
            });
    }
    crate::p2p::rpc_bridge::prune_expired_rpc_tracked(&mut core, &node.event_tx);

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
            if !block.body.executed_tx_refs.is_empty() {
                let peers: Vec<NodeId> = node.peers.read().await.keys().copied().collect();
                ensure_missing_tx_records(node.clone(), &block.body.executed_tx_refs, peers).await;
            }
            let next_h = block.header.block_height + 1;
            if try_commit_block_and_advance(&node, &block) && node.is_archive {
                let node_a = node.clone();
                tokio::spawn(async move {
                    maybe_seal_new_sectors_and_heartbeat(node_a.clone()).await;
                    maybe_emit_archive_audit_for_height(node_a, next_h).await;
                });
            }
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
            if !block.body.executed_tx_refs.is_empty() {
                let mut pull_peers = vec![from_peer];
                for &p in &peers {
                    if !pull_peers.contains(&p) {
                        pull_peers.push(p);
                    }
                }
                ensure_missing_tx_records(node.clone(), &block.body.executed_tx_refs, pull_peers)
                    .await;
            }
            // Commit reconstructed block + inform BftEngine (`on_finalized_block`) + advertise full HAVE
            // to ALL connected peers (including `from_peer`, which may still be missing other shards!).
            {
                let mut core = node.core.lock().unwrap();
                let _ = core.bft.on_finalized_block((*block).clone(), |_, _| true);
            }
            let next_h = block.header.block_height + 1;
            if try_commit_block_and_advance(&node, &block) && node.is_archive {
                let node_a = node.clone();
                tokio::spawn(async move {
                    maybe_seal_new_sectors_and_heartbeat(node_a.clone()).await;
                    maybe_emit_archive_audit_for_height(node_a, next_h).await;
                });
            }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PullBlocksOutcome {
    Committed,
    Idle,
    Busy,
}

async fn pull_blocks_via_0x74(
    node: Arc<NodeInner>,
    peers: &[NodeId],
    from_block: u64,
    max_count: u16,
) -> PullBlocksOutcome {
    let req = WantBlock {
        from_block,
        max_count,
        want_genesis: false,
    };
    let mut saw_busy = false;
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
                        if !blk.body.executed_tx_refs.is_empty() {
                            let mut pull_peers = vec![p];
                            for &other in peers {
                                if other != p {
                                    pull_peers.push(other);
                                }
                            }
                            ensure_missing_tx_records(
                                node.clone(),
                                &blk.body.executed_tx_refs,
                                pull_peers,
                            )
                            .await;
                        }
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
                            if node.is_archive {
                                let node_a = node.clone();
                                let next_h = blk.header.block_height + 1;
                                tokio::spawn(async move {
                                    maybe_seal_new_sectors_and_heartbeat(node_a.clone()).await;
                                    maybe_emit_archive_audit_for_height(node_a, next_h).await;
                                });
                            }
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
                        return PullBlocksOutcome::Committed;
                    }
                }
            }
            Ok(Err(StreamStatus::BusyOrFull)) => {
                saw_busy = true;
            }
            Ok(Err(_)) => {}
            Err(_) => {
                if conn.close_reason().is_some() {
                    node.peers.write().await.remove(&p);
                }
            }
        }
    }
    if saw_busy {
        PullBlocksOutcome::Busy
    } else {
        PullBlocksOutcome::Idle
    }
}

fn build_block_response(node: &NodeInner, req: &WantBlock) -> Option<BlockResponse> {
    let core = node.core.lock().unwrap();
    if req.want_genesis {
        // SPEC-01 §3.4 N02: genesis-only page (`blocks = []`, `has_more = true`)
        return Some(BlockResponse {
            genesis_cbor: Some(core.genesis_cbor.clone()),
            genesis_goals_zstd: Some(core.genesis_goals_zstd.clone()),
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

// ---------------------------------------------------------------------------
// Archive DA (`0x70..0x73`, `0x76..0x78`), `0x80` Gossip, & Audit Helpers
// ---------------------------------------------------------------------------

async fn handle_gossip_tx_bytes(node: Arc<NodeInner>, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let tag = bytes[0];
    if tag != TAG_COMMITTEE_CONFIRM && tag != TAG_COMMITTEE_REJECT {
        return;
    }
    let Ok(record) = TxExecutionRecord::decode_canonical(&bytes[1..]) else {
        return;
    };
    ingest_committee_record(node, record).await;
}

async fn ingest_committee_record(node: Arc<NodeInner>, record: TxExecutionRecord) {
    let tx_cid = record.tx_header.tx_cid();
    let manifest_hash = record.tx_header.manifest_hash();
    let is_pass = record.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS;
    let manifest = record.tx_header.payload_head.content_manifest().to_vec();

    // Cryptographic admission gate BEFORE mutating `pending_records` or promoting `0x77` staging!
    if is_pass
        && let Some(expected_stub_cid) = record.outcome_cert.outcome.stub_cid
    {
        let Some(ref z) = record.stub_lean_zstd else {
            node.metrics
                .invalid_tx_records_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Ok(raw) = decode_wire_zstd(z, MAX_STUB_LEAN_RAW_BYTES) else {
            node.metrics
                .invalid_tx_records_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        if sha256(&raw) != expected_stub_cid {
            node.metrics
                .invalid_tx_records_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
    }

    let cert_hash = record.outcome_cert.cert_hash();
    let promoted_rcpt = {
        let mut core = node.core.lock().unwrap();
        let h_next = core.store.latest_height() + 1;
        if core.records_by_cert.contains_key(&(tx_cid, cert_hash)) {
            return;
        }
        if verify_tx_execution_record_for_pool(&core.store, &core.store, &record, h_next).is_err() {
            node.metrics
                .invalid_tx_records_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        if core.records_by_cert.len() < MAX_PENDING_RECORDS * 2 {
            core.records_by_cert
                .insert((tx_cid, cert_hash), record.clone());
        }
        // First-seen-immutable (`SPEC-01 §3.2`) for proposer default selection:
        // alternate valid quorum subsets stay cached in `records_by_cert` for BFT verification,
        // without replacing our first-seen record in `pending_records`!
        if core.pending_records.contains_key(&tx_cid) {
            return;
        }
        if core.pending_records.len() >= MAX_PENDING_RECORDS {
            return;
        }
        core.tx_manifest_hashes.insert(tx_cid, manifest_hash);
        core.pending_records.insert(tx_cid, record);
        core.committee.mark_tx_sealed(tx_cid);
        let pre_status = if is_pass {
            "PRECONFIRMED"
        } else {
            "REJECTED_UNINCLUDED"
        };
        if let Some(tr) = core.rpc_tracked.get_mut(&tx_cid) {
            // Release wallet concurrency slot `W(w)` immediately once committee seals 0x80/0x81!
            tr.in_flight_compile = false;
            tr.status = pre_status.to_string();
        }
        let _ = node
            .event_tx
            .send(crate::p2p::rpc_bridge::NodeEvent::TxStatus {
                tx_cid,
                status: pre_status.to_string(),
                included_block: None,
                da_confirmed: false,
            });
        if is_pass {
            let ctx = core.store.active_chain_hash(h_next);
            let res = core.archive.on_committee_confirm_arrived(
                tx_cid,
                node.network,
                &ctx,
                node.node_id,
                &node.auth_keypair,
                Instant::now(),
            );
            match res {
                Ok(Some(rcpt)) => {
                    node.metrics
                        .da_receipts_signed
                        .fetch_add(1, Ordering::Relaxed);
                    core.local_promoted_receipts.insert(tx_cid, rcpt.clone());
                    Some(rcpt)
                }
                _ => None,
            }
        } else {
            core.archive.discard_staging(&tx_cid);
            None
        }
    };

    // Wake any `0x77` stream currently waiting in its 2s out-of-order window!
    node.confirm_notify.notify_waiters();

    if let Some(rcpt) = promoted_rcpt {
        let _ = verify_and_store_da_receipt(&node, rcpt.clone());
        broadcast_da_receipt_to_witnesses(node.clone(), rcpt).await;
        return;
    }

    // If this node is an Archive node, received a `PASS` `0x80` via Gossip, and does NOT yet hold
    // the blobs locally (e.g. wasn't a direct `0x77` target), automatically pull via `0x72` from
    // peers and emit `0x78` (`SPEC-01 §3.4` automatic replica convergence)!
    if node.is_archive && is_pass && !manifest.is_empty() {
        let missing: Vec<(u16, lemmarium_protocol::types::ContentBlobRef)> = {
            let core = node.core.lock().unwrap();
            manifest
                .iter()
                .enumerate()
                .filter(|(idx, _)| !core.archive.has_archived_blob(&tx_cid, *idx as u16))
                .map(|(idx, r)| (idx as u16, r.clone()))
                .collect()
        };
        if !missing.is_empty() {
            let node_c = node.clone();
            tokio::spawn(async move {
                let mut candidate_peers: Vec<NodeId> = {
                    let core = node_c.core.lock().unwrap();
                    core.archive_peers.iter().copied().collect()
                };
                for p in node_c.peers.read().await.keys().copied() {
                    if !candidate_peers.contains(&p) {
                        candidate_peers.push(p);
                    }
                }
                let mut all_ok = true;
                for (blob_idx, blob_ref) in missing {
                    let mut fetched = false;
                    for &p in &candidate_peers {
                        let Ok(conn) = get_or_connect_peer(node_c.clone(), p, None).await else {
                            continue;
                        };
                        if let Ok(Ok(SourceResponse {
                            blob_zstd: Some(z), ..
                        })) = send_want_source(&node_c, &conn, tx_cid, blob_idx).await
                            && let Ok(raw) = decode_wire_zstd(&z, blob_ref.raw_bytes as usize)
                            && raw.len() == blob_ref.raw_bytes as usize
                            && sha256(&raw) == blob_ref.cid
                            && lemmarium_protocol::merkle::chunk_root(&raw).ok()
                                == Some(blob_ref.chunk_root)
                        {
                            let item = ArchivableItem {
                                tx_cid,
                                blob_index: blob_idx,
                                content_role: blob_ref.role,
                                raw_bytes: blob_ref.raw_bytes,
                                chunk_root: blob_ref.chunk_root,
                            };
                            let mut core = node_c.core.lock().unwrap();
                            if core
                                .archive
                                .store_verified_archivable_blob(&item, &raw)
                                .is_ok()
                            {
                                fetched = true;
                                break;
                            }
                        }
                    }
                    if !fetched {
                        all_ok = false;
                        break;
                    }
                }
                if all_ok {
                    let rcpt = {
                        let core = node_c.core.lock().unwrap();
                        let h_next = core.store.latest_height() + 1;
                        let ctx = core.store.active_chain_hash(h_next);
                        sign_da_receipt(
                            tx_cid,
                            manifest_hash,
                            node_c.node_id,
                            &node_c.auth_keypair,
                            node_c.network,
                            &ctx,
                        )
                    };
                    node_c
                        .metrics
                        .da_receipts_signed
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = verify_and_store_da_receipt(&node_c, rcpt.clone());
                    broadcast_da_receipt_to_witnesses(node_c, rcpt).await;
                }
            });
        }
    }
}

async fn broadcast_da_receipt_to_witnesses(node: Arc<NodeInner>, rcpt: DaReceipt) {
    let targets: Vec<NodeId> = {
        let core = node.core.lock().unwrap();
        core.bft.cfg.witnesses.clone()
    };
    for t in targets {
        if t == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let rc = rcpt.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                let _ =
                    send_one_way_typed_timeout(&conn, TAG_DA_RECEIPT, &rc, Duration::from_secs(3))
                        .await;
            }
        });
    }
}

async fn maybe_emit_archive_audit_for_height(node: Arc<NodeInner>, audit_height: u64) {
    if !node.is_archive || audit_height == 0 {
        return;
    }
    let maybe_proof_and_targets = {
        let mut core = node.core.lock().unwrap();
        if core.emitted_audit_heights.contains(&audit_height) {
            return;
        }
        let latest_h = core.store.latest_height();
        if latest_h + 1 != audit_height {
            return;
        }
        let params_h = core.store.params_at(audit_height);
        if !audit_height.is_multiple_of(params_h.archive_audit_interval_blocks) {
            return;
        }
        let arch_len = core.store.archivable_list_len(audit_height - 1);
        if arch_len == 0 {
            return;
        }
        let empty_slashed = BTreeSet::new();
        let slice =
            compute_archive_audit_slice(&core.store, &core.store, audit_height, &empty_slashed);
        if !slice.contains(&node.node_id) {
            return;
        }
        core.emitted_audit_heights.insert(audit_height);
        let Some(prev_meta) = core.store.block_meta(audit_height - 1) else {
            return;
        };
        let req_sectors = required_sealed_sectors(&core.store, audit_height);
        let committed_sealed_sectors = core
            .store
            .get_leaf(
                StateTreeId::Roster,
                &key_hash32(PREFIX_ARCHIVE_SEAL, &node.node_id),
            )
            .and_then(|raw| ArchiveSealLeaf::decode_canonical(&raw).ok())
            .map(|l| l.sealed_sectors)
            .unwrap_or(0);
        let ctx = core.store.active_chain_hash(audit_height);
        let proof_res = core.archive.build_audit_proof(
            audit_height,
            &prev_meta.next_block_seed,
            arch_len,
            req_sectors,
            committed_sealed_sectors,
            params_h.seal_sector_chunks,
            |idx| core.store.archivable_item_at(audit_height - 1, idx),
            |gc| core.store.archivable_item_by_global_chunk(audit_height - 1, gc),
            node.network,
            &ctx,
            node.node_id,
            &node.auth_keypair,
        );
        match proof_res {
            Ok(Some(proof)) => {
                let targets = core.bft.cfg.witnesses.clone();
                core.pending_archive_audits
                    .entry(audit_height)
                    .or_default()
                    .insert(node.node_id, proof.clone());
                Some((proof, targets))
            }
            _ => None,
        }
    };

    if let Some((proof, targets)) = maybe_proof_and_targets {
        node.metrics
            .archive_audits_sent
            .fetch_add(1, Ordering::Relaxed);
        for t in targets {
            if t == node.node_id {
                continue;
            }
            let node_c = node.clone();
            let pc = proof.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_ARCHIVE_AUDIT_PROOF,
                        &pc,
                        Duration::from_secs(5),
                    )
                    .await;
                }
            });
        }
    }
}

fn verify_and_store_da_receipt(node: &NodeInner, rcpt: DaReceipt) -> bool {
    let mut core = node.core.lock().unwrap();
    let h_next = core.store.latest_height() + 1;
    let Some(roster_prev) = core.store.roster_at(h_next - 1) else {
        return false;
    };
    let all_archives: BTreeSet<NodeId> = roster_prev
        .iter()
        .filter(|(_, v)| v.is_archive)
        .map(|(&nid, _)| nid)
        .collect();
    let exp_mh = lookup_manifest_hash(
        &core.store,
        &core.pending_records,
        &core.tx_manifest_hashes,
        &rcpt.tx_cid,
    );
    if verify_da_receipt(&core.store, &rcpt, h_next, exp_mh.as_ref(), &all_archives).is_err() {
        return false;
    }
    if !core.pending_da_receipts.contains_key(&rcpt.tx_cid)
        && core.pending_da_receipts.len() >= MAX_PENDING_DA_RECEIPTS
    {
        return false;
    }
    node.metrics
        .da_receipts_received
        .fetch_add(1, Ordering::Relaxed);
    core.pending_da_receipts
        .entry(rcpt.tx_cid)
        .or_default()
        .insert(rcpt.archive_node_id, rcpt);
    true
}

fn verify_and_store_archive_audit(node: &NodeInner, proof: ArchiveAuditProof) -> bool {
    let mut core = node.core.lock().unwrap();
    let h_next = core.store.latest_height() + 1;
    if proof.block_height == h_next {
        let empty_slashed = BTreeSet::new();
        let slice =
            compute_archive_audit_slice(&core.store, &core.store, h_next, &empty_slashed);
        if verify_archive_audit_proof(&core.store, &core.store, &proof, h_next, &slice).is_err() {
            return false;
        }
        node.metrics
            .archive_audits_verified
            .fetch_add(1, Ordering::Relaxed);
        core.pending_archive_audits
            .entry(proof.block_height)
            .or_default()
            .insert(proof.archive_node_id, proof);
        true
    } else if proof.block_height == h_next + 1 {
        // Slightly ahead archive proof: buffer until `h_next + 1` where proposer re-verifies strictly!
        core.pending_archive_audits
            .entry(proof.block_height)
            .or_default()
            .insert(proof.archive_node_id, proof);
        true
    } else {
        false
    }
}

fn build_tx_record_response(node: &NodeInner, req: &WantTxRecord) -> TxRecordResponse {
    let core = node.core.lock().unwrap();
    let mut records = Vec::new();
    let mut missing = Vec::new();
    let mut total_bytes = 0usize;
    let soft_budget = 7_500_000usize;
    let mut consumed = 0usize;

    for &(tx_cid, cert_hash_opt) in &req.refs {
        let found = cert_hash_opt
            .and_then(|ch| core.records_by_cert.get(&(tx_cid, ch)).cloned())
            .or_else(|| core.pending_records.get(&tx_cid).cloned())
            .or_else(|| core.store.get_tx_record(&tx_cid).ok().flatten());
        match found {
            Some(rec)
                if cert_hash_opt
                    .is_none_or(|expected| rec.outcome_cert.cert_hash() == expected) =>
            {
                let sz = rec.encode_canonical().len();
                if consumed > 0 && total_bytes + sz > soft_budget {
                    break;
                }
                total_bytes += sz;
                records.push(rec);
                consumed += 1;
            }
            _ => {
                missing.push((tx_cid, cert_hash_opt));
                consumed += 1;
            }
        }
    }
    let has_more = consumed < req.refs.len();
    TxRecordResponse {
        records,
        missing,
        consumed_count: consumed as u16,
        has_more,
    }
}

async fn send_want_tx_records(
    node: &NodeInner,
    conn: &Connection,
    req: &WantTxRecord,
) -> Result<Result<TxRecordResponse, StreamStatus>, String> {
    node.metrics
        .tx_record_pulls_0x70
        .fetch_add(1, Ordering::Relaxed);
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    write_typed_frame(&mut send, TAG_WANT_TX_RECORD, req)
        .await
        .map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    match read_status_and_frame(&mut recv, TAG_TX_RECORD_RESPONSE, Duration::from_secs(25))
        .await
        .map_err(|e| e.to_string())?
    {
        Ok((_, val)) => {
            let resp = TxRecordResponse::from_cbor(&val).map_err(|e| e.to_string())?;
            Ok(Ok(resp))
        }
        Err(st) => Ok(Err(st)),
    }
}

async fn send_want_source(
    node: &NodeInner,
    conn: &Connection,
    tx_cid: Hash32,
    blob_index: u16,
) -> Result<Result<SourceResponse, StreamStatus>, String> {
    node.metrics.source_pulls_0x72.fetch_add(1, Ordering::Relaxed);
    let req = WantSource { tx_cid, blob_index };
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    write_typed_frame(&mut send, TAG_WANT_SOURCE, &req)
        .await
        .map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    match read_status_and_frame(&mut recv, TAG_SOURCE_RESPONSE, Duration::from_secs(10))
        .await
        .map_err(|e| e.to_string())?
    {
        Ok((_, val)) => {
            let resp = SourceResponse::from_cbor(&val).map_err(|e| e.to_string())?;
            Ok(Ok(resp))
        }
        Err(st) => Ok(Err(st)),
    }
}

fn has_record_for_cert(core: &NodeCore, cid: &Hash32, cert_hash: &Hash32) -> bool {
    core.records_by_cert.contains_key(&(*cid, *cert_hash))
        || core
            .pending_records
            .get(cid)
            .is_some_and(|r| r.outcome_cert.cert_hash() == *cert_hash)
        || core
            .store
            .get_tx_record(cid)
            .ok()
            .flatten()
            .is_some_and(|r| r.outcome_cert.cert_hash() == *cert_hash)
}

fn resolve_records_for_body(
    store: &SqliteChainStore,
    pending_records: &BTreeMap<Hash32, TxExecutionRecord>,
    records_by_cert: &BTreeMap<(Hash32, Hash32), TxExecutionRecord>,
    body: &BlockBody,
) -> BTreeMap<Hash32, TxExecutionRecord> {
    let mut map = BTreeMap::new();
    for &(cid, ch) in &body.executed_tx_refs {
        if let Some(rec) = records_by_cert.get(&(cid, ch)) {
            map.insert(cid, rec.clone());
        } else if let Some(rec) = pending_records.get(&cid)
            && rec.outcome_cert.cert_hash() == ch
        {
            map.insert(cid, rec.clone());
        } else if let Ok(Some(rec)) = store.get_tx_record(&cid)
            && rec.outcome_cert.cert_hash() == ch
        {
            map.insert(cid, rec);
        }
    }
    map
}

/// Pull any `TxExecutionRecord`s referenced by `refs` (matching exact `(tx_cid, cert_hash)`!)
/// via paginated `0x70 WANT_TX_RECORD` / `0x71 TX_RECORD_RESPONSE` (`SPEC-03 §2.4`).
async fn ensure_missing_tx_records(
    node: Arc<NodeInner>,
    refs: &[(Hash32, Hash32)],
    preferred_peers: Vec<NodeId>,
) {
    let mut remaining: Vec<(Hash32, Option<Hash32>)> = {
        let core = node.core.lock().unwrap();
        refs.iter()
            .filter(|(cid, ch)| !has_record_for_cert(&core, cid, ch))
            .map(|&(cid, ch)| (cid, Some(ch)))
            .collect()
    };
    if remaining.is_empty() {
        return;
    }
    let mut peers = preferred_peers;
    for p in node.peers.read().await.keys().copied() {
        if !peers.contains(&p) {
            peers.push(p);
        }
    }
    for &p in &peers {
        if remaining.is_empty() {
            break;
        }
        let Ok(conn) = get_or_connect_peer(node.clone(), p, None).await else {
            continue;
        };
        let mut cursor = 0usize;
        while cursor < remaining.len() {
            let end = (cursor + 64).min(remaining.len());
            let batch = remaining[cursor..end].to_vec();
            let req = WantTxRecord { refs: batch };
            let Ok(Ok(resp)) = send_want_tx_records(&node, &conn, &req).await else {
                break;
            };
            if resp.consumed_count == 0 || (resp.consumed_count as usize) > req.refs.len() {
                break; // anti-zero-progress guard (`SPEC-03 §2.4`)
            }
            {
                let mut core = node.core.lock().unwrap();
                for rec in resp.records {
                    let cid = rec.tx_header.tx_cid();
                    let ch = rec.outcome_cert.cert_hash();
                    let mh = rec.tx_header.manifest_hash();
                    core.tx_manifest_hashes.insert(cid, mh);
                    if core.records_by_cert.len() < MAX_PENDING_RECORDS * 2 {
                        core.records_by_cert.insert((cid, ch), rec.clone());
                    }
                    core.pending_records.entry(cid).or_insert(rec);
                }
            }
            cursor += resp.consumed_count as usize;
        }
        remaining.retain(|(cid, ch_opt)| {
            let core = node.core.lock().unwrap();
            match ch_opt {
                Some(ch) => !has_record_for_cert(&core, cid, ch),
                None => !core.pending_records.contains_key(cid),
            }
        });
    }
}

/// Persistent `manifest_hash` lookup across witness restarts:
/// checks in-memory `pending_records` -> disk SQLite `tx_records` -> volatile cache.
fn lookup_manifest_hash(
    store: &SqliteChainStore,
    pending_records: &BTreeMap<Hash32, TxExecutionRecord>,
    tx_manifest_hashes: &BTreeMap<Hash32, Hash32>,
    tx_cid: &Hash32,
) -> Option<Hash32> {
    if let Some(rec) = pending_records.get(tx_cid) {
        return Some(rec.tx_header.manifest_hash());
    }
    if let Some(mh) = store.get_tx_manifest_hash(tx_cid) {
        return Some(mh);
    }
    tx_manifest_hashes.get(tx_cid).copied()
}

fn verify_tx_header_signature_only(node: &NodeInner, hdr: &TxHeader) -> Result<(), String> {
    let core = node.core.lock().unwrap();
    let h_next = core.store.latest_height() + 1;
    let params = core.store.params_at(h_next);
    if hdr.network != node.network {
        return Err("TxHeader network mismatch".into());
    }
    let wallet_leaf = core
        .store
        .get_leaf(
            StateTreeId::Gas,
            &key_hash32(lemmarium_protocol::state_leaves::PREFIX_WALLET, &hdr.sender),
        )
        .and_then(|raw| WalletLeaf::decode_canonical(&raw).ok())
        .unwrap_or_default();
    let pk = lemmarium_protocol::consensus::resolve_wallet_pubkey(
        &hdr.sender,
        wallet_leaf.auth_pubkey_opt.as_ref(),
        hdr.sender_pubkey_opt.as_ref(),
    )
    .map_err(|_| "wallet pubkey resolution failed".to_string())?;
    let cid = hdr.tx_cid();
    verify_auth_sig(&pk, &cid, &hdr.sig, &params.enabled_sig_algs)
        .map_err(|_| "invalid TxHeader signature".to_string())
}

fn verify_tx_envelope_basic(node: &NodeInner, env: &TxEnvelope) -> Result<String, String> {
    verify_tx_header_signature_only(node, &env.header)?;
    let manifest = env.header.payload_head.content_manifest();
    if env.blobs.len() != manifest.len() {
        return Err("TxEnvelope blobs count != content_manifest len".into());
    }
    let mut primary_source_utf8 = String::new();
    for (idx, (bref, blob_zstd)) in manifest.iter().zip(env.blobs.iter()).enumerate() {
        let raw = decode_wire_zstd(blob_zstd, bref.raw_bytes as usize)
            .map_err(|e| format!("blob {idx} wire Zstd decode failed: {e}"))?;
        if raw.len() != bref.raw_bytes as usize {
            return Err(format!("blob {idx} raw_bytes mismatch"));
        }
        if sha256(&raw) != bref.cid {
            return Err(format!("blob {idx} sha256 cid mismatch"));
        }
        if chunk_root(&raw).ok() != Some(bref.chunk_root) {
            return Err(format!("blob {idx} chunk_root mismatch"));
        }
        if idx == 0 {
            primary_source_utf8 =
                String::from_utf8(raw).map_err(|_| "primary source is not UTF-8".to_string())?;
        }
    }
    Ok(primary_source_utf8)
}

fn select_committee_for_tx(
    store: &SqliteChainStore,
    hdr: &TxHeader,
    attempt: u8,
) -> Result<(Vec<NodeId>, usize), String> {
    let foundation = match &hdr.payload_head {
        TxPayloadHead::ProofSubmit { foundation, .. }
        | TxPayloadHead::ProofPatch { foundation, .. }
        | TxPayloadHead::GoalCreate { foundation, .. }
        | TxPayloadHead::GoalDecompose { foundation, .. } => foundation.as_str(),
        _ => return Err("not a compile tx".into()),
    };
    let roster_ref = store
        .roster_at(hdr.block_ref)
        .ok_or_else(|| "missing Roster[block_ref]".to_string())?;
    let meta_ref = store
        .block_meta(hdr.block_ref)
        .ok_or_else(|| "missing block_meta[block_ref]".to_string())?;
    let params_ref = store.params_at(hdr.block_ref);
    select_committee(
        &roster_ref,
        &meta_ref.next_block_seed,
        hdr.block_ref,
        &hdr.sender,
        hdr.seq_num,
        foundation,
        attempt,
        store.network(),
        &params_ref,
    )
    .ok_or_else(|| "no valid committee for block_ref".to_string())
}

// ---------------------------------------------------------------------------
// Fast-Path Committee (`0x50 -> ProofVerifier -> 0x51 -> 0x53 -> 0x80/0x81`)
// ---------------------------------------------------------------------------

async fn handle_committee_propose(
    node: Arc<NodeInner>,
    from_peer: Option<NodeId>,
    prop: CommitteePropose,
) -> Result<(), String> {
    let source_utf8 = verify_tx_envelope_basic(&node, &prop.tx_envelope)?;
    let tx_cid = prop.tx_envelope.header.tx_cid();
    let attempt = prop.attempt;
    let block_ref = prop.tx_envelope.header.block_ref;

    let (pool, required_votes, params_ref, ctx_ref, dep_stubs, goal_close_stmt) = {
        let mut core = node.core.lock().unwrap();
        let h_next = core.store.latest_height() + 1;
        let params_ref = core.store.params_at(block_ref);
        if h_next <= block_ref
            || h_next > block_ref.saturating_add(params_ref.tx_inclusion_window_blocks)
        {
            return Err("0x50 outside inclusion window".into());
        }
        let (pool, req) = select_committee_for_tx(&core.store, &prop.tx_envelope.header, attempt)?;
        if !pool.contains(&node.node_id) {
            return Err("local node not in committee pool".into());
        }
        if core.committee.is_tx_sealed(&tx_cid) || core.pending_records.contains_key(&tx_cid) {
            return Ok(());
        }
        // Cache source blobs in bounded hot cache so this Checker can serve `0x72` fallback!
        for (idx, (bref, bz)) in prop
            .tx_envelope
            .header
            .payload_head
            .content_manifest()
            .iter()
            .zip(prop.tx_envelope.blobs.iter())
            .enumerate()
        {
            if let Ok(raw) = decode_wire_zstd(bz, bref.raw_bytes as usize) {
                core.archive.insert_hot_cache(tx_cid, idx as u16, raw);
            }
        }
        let Some(sess) =
            core.committee
                .get_or_create(tx_cid, attempt, block_ref, pool.clone(), req)
        else {
            return Ok(());
        };
        if sess.tx_envelope.is_some() {
            // Already running verification for this `(tx_cid, attempt)`
            return Ok(());
        }
        sess.tx_envelope = Some(prop.tx_envelope.clone());
        sess.submitter_peer = from_peer;
        let ctx_ref = core.store.active_chain_hash(block_ref);
        // Drain any early `0x51 COMMITTEE_COMMIT` messages that raced ahead of `0x50`!
        let early = core.committee.drain_early_commits(&tx_cid, attempt);
        if !early.is_empty()
            && let Some(roster_ref) = core.store.roster_at(block_ref)
        {
            for cm in early {
                if pool.contains(&cm.checker_node_id)
                    && let Some(leaf) = roster_ref.get(&cm.checker_node_id)
                {
                    let d = cm.sign_digest(node.network, &ctx_ref);
                    if verify_auth_sig(&leaf.auth_pubkey, &d, &cm.sig, &params_ref.enabled_sig_algs)
                        .is_ok()
                        && let Some(s) = core.committee.get_mut(&tx_cid, attempt)
                    {
                        s.commits.entry(cm.checker_node_id).or_insert(cm);
                    }
                }
            }
        }
        let mut dep_stubs = Vec::new();
        let deps_lock_opt = match &prop.tx_envelope.header.payload_head {
            TxPayloadHead::ProofSubmit { deps_lock, .. }
            | TxPayloadHead::ProofPatch { deps_lock, .. }
            | TxPayloadHead::GoalCreate { deps_lock, .. }
            | TxPayloadHead::GoalDecompose { deps_lock, .. } => Some(deps_lock),
            _ => None,
        };
        if let Some(deps_lock) = deps_lock_opt {
            for (dep_mod, dep_cid) in deps_lock {
                let leaf_opt = core
                    .store
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, dep_cid))
                    .and_then(|raw| StubLeaf::decode_canonical(&raw).ok());
                let active_cid = match leaf_opt {
                    Some(leaf) => leaf.active_patch_cid_opt.unwrap_or(*dep_cid),
                    None => *dep_cid,
                };
                let dep_axioms = core
                    .store
                    .get_tx_index(&active_cid)
                    .ok()
                    .flatten()
                    .and_then(|(blk_h, _)| core.store.get_block_tx_records(blk_h).ok())
                    .and_then(|recs| {
                        recs.into_iter()
                            .find(|r| r.tx_header.tx_cid() == active_cid)
                            .map(|r| r.outcome_cert.outcome.transitive_axioms)
                    })
                    .unwrap_or_default();
                if let Ok(Some(raw_stub)) = core.store.get_active_stub_utf8(&active_cid)
                    && let Ok(stub_utf8) = String::from_utf8(raw_stub)
                {
                    dep_stubs.push(DepStubInput {
                        module_name: dep_mod.clone(),
                        tx_cid: *dep_cid,
                        stub_lean_utf8: stub_utf8,
                        transitive_axioms: dep_axioms,
                    });
                }
            }
        }
        let goal_close_stmt = if let TxPayloadHead::ProofSubmit {
            goal_close: Some(gc),
            ..
        } = &prop.tx_envelope.header.payload_head
        {
            core.store
                .get_goal_statement_raw(&gc.goal_id)
                .ok()
                .flatten()
                .and_then(|raw| String::from_utf8(raw).ok())
        } else {
            None
        };
        (pool, req, params_ref, ctx_ref, dep_stubs, goal_close_stmt)
    };

    node.metrics
        .committee_proposes_handled
        .fetch_add(1, Ordering::Relaxed);

    // Run `ProofVerifier::verify` on blocking threadpool so Tokio QUIC/BFT loops never block!
    let verify_req = VerifyRequest::from_tx(
        node.network,
        node.genesis_hash,
        prop.tx_envelope.header.clone(),
        source_utf8,
        node.node_id,
        &params_ref,
    )
    .with_context(dep_stubs, goal_close_stmt);
    let verifier = node.verifier.clone();
    let vres = tokio::task::spawn_blocking(move || verifier.verify(&verify_req))
        .await
        .map_err(|e| format!("verifier join error: {e}"))?
        .map_err(|e| format!("verifier infra error (Priority 0): {e}"))?;

    if vres.simulated_delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(vres.simulated_delay_ms)).await;
    }

    let outcome_hash = vres.outcome.outcome_hash();
    let n_ctr = node.nonce_counter.fetch_add(1, Ordering::Relaxed);
    let nonce = sha256(&[&node.node_id[..], &tx_cid[..], &n_ctr.to_be_bytes()].concat());
    let commit_hash = CommitteeCommit::calc_commit_hash(&outcome_hash, &nonce, &node.node_id);

    let mut commit = CommitteeCommit {
        tx_cid,
        attempt,
        checker_node_id: node.node_id,
        commit_hash,
        sig: lemmarium_crypto::AuthSig {
            alg_id: node.auth_keypair.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let c_dig = commit.sign_digest(node.network, &ctx_ref);
    commit.sig = node
        .auth_keypair
        .sign_deterministic(&c_dig)
        .map_err(|e| e.to_string())?;

    let mut reveal = CommitteeReveal {
        tx_cid,
        attempt,
        outcome: vres.outcome,
        checker_node_id: node.node_id,
        nonce,
        heartbeats_raw: vres.heartbeats_raw,
        sig: lemmarium_crypto::AuthSig {
            alg_id: node.auth_keypair.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let r_dig = reveal.sign_digest(node.network, &ctx_ref);
    reveal.sig = node
        .auth_keypair
        .sign_deterministic(&r_dig)
        .map_err(|e| e.to_string())?;

    let verifier_error = vres.error;
    let (reveal_dispatch, sealed_record) = {
        let mut core = node.core.lock().unwrap();
        if !verifier_error.is_empty()
            && let Some(tracked) = core.rpc_tracked.get_mut(&tx_cid)
        {
            tracked.stderr_preview = Some(crate::rpc::error::sanitize_stderr_preview(
                &verifier_error,
            ));
        }
        let Some(sess) =
            core.committee
                .get_or_create(tx_cid, attempt, block_ref, pool.clone(), required_votes)
        else {
            return Ok(());
        };
        sess.commits.insert(node.node_id, commit.clone());
        sess.reveals.insert(node.node_id, reveal.clone());
        sess.local_commit = Some(commit.clone());
        sess.local_reveal = Some(reveal);
        sess.local_stub_raw = vres.stub_lean_raw;
        let rev_disp = sess.take_new_reveal_targets(node.node_id);
        let sealed = sess.try_seal_record();
        (rev_disp, sealed)
    };

    // Broadcast `0x51 COMMITTEE_COMMIT` to all other committee pool members!
    node.metrics
        .committee_commits_sent
        .fetch_add(1, Ordering::Relaxed);
    for &peer in &pool {
        if peer == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let cm = commit.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, peer, None).await {
                let _ = send_one_way_typed_timeout(
                    &conn,
                    TAG_COMMITTEE_COMMIT,
                    &cm,
                    Duration::from_secs(3),
                )
                .await;
            }
        });
    }

    if let Some((rev, targets)) = reveal_dispatch {
        dispatch_committee_reveals(node.clone(), rev, targets).await;
    }
    if let Some(rec) = sealed_record {
        publish_sealed_committee_record(node, rec).await;
    }
    Ok(())
}

async fn handle_committee_commit(node: Arc<NodeInner>, commit: CommitteeCommit) -> bool {
    let (reveal_dispatch, sealed_record) = {
        let mut core = node.core.lock().unwrap();
        if core.committee.is_tx_sealed(&commit.tx_cid) {
            return true;
        }
        let Some(sess) = core.committee.get_mut(&commit.tx_cid, commit.attempt) else {
            // Buffer early `0x51 COMMITTEE_COMMIT` in bounded map until `0x50` arrives!
            return core.committee.buffer_early_commit(commit);
        };
        if !sess.pool.contains(&commit.checker_node_id) {
            return false;
        }
        let block_ref = sess.block_ref;
        let Some(roster_ref) = core.store.roster_at(block_ref) else {
            return false;
        };
        let Some(leaf) = roster_ref.get(&commit.checker_node_id) else {
            return false;
        };
        let params_ref = core.store.params_at(block_ref);
        let ctx_ref = core.store.active_chain_hash(block_ref);
        let digest = commit.sign_digest(node.network, &ctx_ref);
        if verify_auth_sig(&leaf.auth_pubkey, &digest, &commit.sig, &params_ref.enabled_sig_algs)
            .is_err()
        {
            return false;
        }
        let checker_id = commit.checker_node_id;
        let expected_ch = commit.commit_hash;
        let sess = core.committee.get_mut(&commit.tx_cid, commit.attempt).unwrap();
        sess.commits.entry(checker_id).or_insert(commit);
        // If this checker's `0x53 REVEAL` raced ahead of its `0x51 COMMIT` over a concurrent QUIC stream,
        // verify commit-reveal binding & signature now and promote it!
        if let Some(early_rev) = sess.early_reveals.remove(&checker_id) {
            let outcome_hash = early_rev.outcome.outcome_hash();
            let calc_ch = CommitteeCommit::calc_commit_hash(
                &outcome_hash,
                &early_rev.nonce,
                &early_rev.checker_node_id,
            );
            let rev_dig = early_rev.sign_digest(node.network, &ctx_ref);
            if calc_ch == expected_ch
                && verify_auth_sig(
                    &leaf.auth_pubkey,
                    &rev_dig,
                    &early_rev.sig,
                    &params_ref.enabled_sig_algs,
                )
                .is_ok()
            {
                sess.reveals.entry(checker_id).or_insert(early_rev);
            }
        }
        let rev_disp = sess.take_new_reveal_targets(node.node_id);
        let sealed = sess.try_seal_record();
        (rev_disp, sealed)
    };

    if let Some((rev, targets)) = reveal_dispatch {
        dispatch_committee_reveals(node.clone(), rev, targets).await;
    }
    if let Some(rec) = sealed_record {
        publish_sealed_committee_record(node, rec).await;
    }
    true
}

async fn handle_committee_reveal(node: Arc<NodeInner>, reveal: CommitteeReveal) -> bool {
    let sealed_record = {
        let mut core = node.core.lock().unwrap();
        if core.committee.is_tx_sealed(&reveal.tx_cid) {
            return true;
        }
        let Some(sess) = core.committee.get_mut(&reveal.tx_cid, reveal.attempt) else {
            return false;
        };
        if !sess.pool.contains(&reveal.checker_node_id) {
            return false;
        }
        // Strict commit-reveal binding (`SPEC-01 §3.2`): if `0x53` raced ahead of `0x51` over
        // concurrent QUIC streams, stage in bounded `early_reveals` until `0x51` arrives & binds!
        let Some(prior_commit) = sess.commits.get(&reveal.checker_node_id) else {
            if sess.early_reveals.len() < sess.pool.len() {
                sess.early_reveals
                    .entry(reveal.checker_node_id)
                    .or_insert(reveal);
            }
            return true;
        };
        let outcome_hash = reveal.outcome.outcome_hash();
        let expected_commit_hash = CommitteeCommit::calc_commit_hash(
            &outcome_hash,
            &reveal.nonce,
            &reveal.checker_node_id,
        );
        if prior_commit.commit_hash != expected_commit_hash {
            return false;
        }
        let block_ref = sess.block_ref;
        let Some(roster_ref) = core.store.roster_at(block_ref) else {
            return false;
        };
        let Some(leaf) = roster_ref.get(&reveal.checker_node_id) else {
            return false;
        };
        let params_ref = core.store.params_at(block_ref);
        let ctx_ref = core.store.active_chain_hash(block_ref);
        let digest = reveal.sign_digest(node.network, &ctx_ref);
        if verify_auth_sig(&leaf.auth_pubkey, &digest, &reveal.sig, &params_ref.enabled_sig_algs)
            .is_err()
        {
            return false;
        }
        let sess = core.committee.get_mut(&reveal.tx_cid, reveal.attempt).unwrap();
        sess.reveals
            .entry(reveal.checker_node_id)
            .or_insert(reveal);
        sess.try_seal_record()
    };

    if let Some(rec) = sealed_record {
        publish_sealed_committee_record(node, rec).await;
    }
    true
}

async fn dispatch_committee_reveals(
    node: Arc<NodeInner>,
    rev: CommitteeReveal,
    targets: Vec<NodeId>,
) {
    node.metrics
        .committee_reveals_sent
        .fetch_add(targets.len() as u64, Ordering::Relaxed);
    for peer in targets {
        let node_c = node.clone();
        let rc = rev.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, peer, None).await {
                let _ = send_one_way_typed_timeout(
                    &conn,
                    TAG_COMMITTEE_REVEAL,
                    &rc,
                    Duration::from_secs(5),
                )
                .await;
            }
        });
    }
}

async fn publish_sealed_committee_record(node: Arc<NodeInner>, rec: TxExecutionRecord) {
    node.metrics
        .committee_records_sealed
        .fetch_add(1, Ordering::Relaxed);
    let tag = if rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
        TAG_COMMITTEE_CONFIRM
    } else {
        TAG_COMMITTEE_REJECT
    };
    let mut raw = Vec::new();
    raw.push(tag);
    raw.extend_from_slice(&rec.encode_canonical());
    ingest_committee_record(node.clone(), rec).await;
    let _ = node.gossip_tx_tx.broadcast(Bytes::from(raw)).await;
}

// ---------------------------------------------------------------------------
// Off-chain Signed PeerDirectory (`/lemmarium/peerdir/1`)
// ---------------------------------------------------------------------------

async fn ingest_peer_dir_batch(node: &NodeInner, raw: &[u8]) {
    let Ok(records) = PeerDirectory::decode_batch(raw) else {
        return;
    };
    let enabled_algs = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height() + 1;
        core.store.params_at(h).enabled_sig_algs
    };
    let mut newly_learned: Vec<(NodeId, EndpointId, Option<EndpointAddr>)> = Vec::new();
    for rec in records {
        if rec.node_id == node.node_id {
            continue;
        }
        if rec
            .verify(node.network, &node.genesis_hash, &enabled_algs, |nid| {
                lookup_roster_pk(node, nid)
            })
            .is_err()
        {
            continue;
        }
        let Ok(ep_id) = EndpointId::from_bytes(&rec.iroh_endpoint_id) else {
            continue;
        };
        let ep_addr = rec.to_endpoint_addr();
        let nid = rec.node_id;
        let inserted = node.core.lock().unwrap().peer_dir.insert_verified(rec);
        if inserted {
            newly_learned.push((nid, ep_id, ep_addr));
        }
    }
    if !newly_learned.is_empty() {
        let mut known = node.known_endpoints.write().await;
        for (nid, ep_id, ep_addr) in newly_learned {
            known.insert(nid, ep_id);
            if let (Some(lk), Some(addr)) = (&node.udp_lookup, ep_addr) {
                lk.add_endpoint_info(addr);
            }
            node.metrics
                .peer_dir_records_learned
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn sync_peer_directory_with_peers(node: Arc<NodeInner>, max_peers: usize) {
    let batch = {
        let mut core = node.core.lock().unwrap();
        // Only re-sign own endpoint record if addresses actually changed (avoids O(N^2) seq churn!)
        let self_addr = node.endpoint.addr();
        let mut cur_addrs: Vec<String> = self_addr
            .ip_addrs()
            .take(8)
            .map(|a| a.to_string())
            .collect();
        cur_addrs.sort();
        cur_addrs.dedup();
        let needs_refresh = core
            .peer_dir
            .get(&node.node_id)
            .is_none_or(|r| r.direct_addrs != cur_addrs);
        if needs_refresh {
            let seq = node.peer_dir_seq.fetch_add(1, Ordering::Relaxed);
            let self_rec = SignedEndpointRecord::build_signed(
                node.network,
                &node.genesis_hash,
                &node.auth_keypair,
                &self_addr,
                seq,
                true,
            );
            core.peer_dir.insert_verified(self_rec);
        }
        core.peer_dir.encode_batch(MAX_PEER_DIR_FRAME_BYTES)
    };
    let peer_eps: Vec<EndpointId> = {
        let peers_guard = node.peers.read().await;
        let known_guard = node.known_endpoints.read().await;
        peers_guard
            .keys()
            .filter_map(|nid| known_guard.get(nid).copied())
            .take(max_peers)
            .collect()
    };
    for ep in peer_eps {
        let node_c = node.clone();
        let batch_c = batch.clone();
        tokio::spawn(async move {
            let Ok(Ok(conn)) = tokio::time::timeout(
                Duration::from_secs(2),
                node_c.endpoint.connect(ep, PEER_DIR_ALPN),
            )
            .await
            else {
                return;
            };
            let Ok(Ok((mut send, mut recv))) =
                tokio::time::timeout(Duration::from_secs(2), conn.open_bi()).await
            else {
                return;
            };
            if tokio::time::timeout(Duration::from_secs(2), send.write_all(&batch_c))
                .await
                .is_err()
            {
                return;
            }
            let _ = send.finish();
            if let Ok(Ok(reply)) = tokio::time::timeout(
                Duration::from_secs(2),
                recv.read_to_end(MAX_PEER_DIR_FRAME_BYTES),
            )
            .await
            {
                ingest_peer_dir_batch(&node_c, &reply).await;
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Periodic Archive DA Convergence Retry Loop (`SPEC-03 §2.2`)
// ---------------------------------------------------------------------------

async fn run_archive_da_convergence_retry_tick(node: Arc<NodeInner>) {
    if !node.is_archive {
        return;
    }
    let unconfirmed_cids: Vec<Hash32> = {
        let core = node.core.lock().unwrap();
        let mut cids = core.store.get_unconfirmed_da_tx_cids(32);
        for (&cid, rec) in &core.pending_records {
            if rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS
                && !rec.tx_header.payload_head.content_manifest().is_empty()
                && !cids.contains(&cid)
            {
                cids.push(cid);
            }
        }
        cids
    };
    if unconfirmed_cids.is_empty() {
        return;
    }
    let mut candidate_peers: Vec<NodeId> = {
        let core = node.core.lock().unwrap();
        core.archive_peers.iter().copied().collect()
    };
    for p in node.peers.read().await.keys().copied() {
        if !candidate_peers.contains(&p) {
            candidate_peers.push(p);
        }
    }

    for tx_cid in unconfirmed_cids {
        let (items, maybe_mh) = {
            let core = node.core.lock().unwrap();
            let items = core
                .store
                .get_archivable_items_for_tx(&tx_cid)
                .unwrap_or_default();
            let items = if !items.is_empty() {
                items
            } else if let Some(rec) = core.pending_records.get(&tx_cid) {
                rec.tx_header
                    .payload_head
                    .content_manifest()
                    .iter()
                    .enumerate()
                    .map(|(i, b)| ArchivableItem {
                        tx_cid,
                        blob_index: i as u16,
                        content_role: b.role,
                        raw_bytes: b.raw_bytes,
                        chunk_root: b.chunk_root,
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let mh = lookup_manifest_hash(
                &core.store,
                &core.pending_records,
                &core.tx_manifest_hashes,
                &tx_cid,
            );
            (items, mh)
        };
        if items.is_empty() {
            continue;
        }
        let mut all_present = true;
        for item in &items {
            let already = node
                .core
                .lock()
                .unwrap()
                .archive
                .has_archived_blob(&tx_cid, item.blob_index);
            if already {
                continue;
            }
            let mut fetched = false;
            for &p in &candidate_peers {
                let Ok(conn) = get_or_connect_peer(node.clone(), p, None).await else {
                    continue;
                };
                if let Ok(Ok(SourceResponse {
                    blob_zstd: Some(z), ..
                })) = send_want_source(&node, &conn, tx_cid, item.blob_index).await
                    && let Ok(raw) = decode_wire_zstd(&z, item.raw_bytes as usize)
                    && raw.len() == item.raw_bytes as usize
                    && chunk_root(&raw).ok() == Some(item.chunk_root)
                {
                    let mut core = node.core.lock().unwrap();
                    if core
                        .archive
                        .store_verified_archivable_blob(item, &raw)
                        .is_ok()
                    {
                        fetched = true;
                        break;
                    }
                }
            }
            if !fetched {
                all_present = false;
                break;
            }
        }
        if all_present && let Some(mh) = maybe_mh {
            let rcpt = {
                let core = node.core.lock().unwrap();
                let h_next = core.store.latest_height() + 1;
                let ctx = core.store.active_chain_hash(h_next);
                sign_da_receipt(
                    tx_cid,
                    mh,
                    node.node_id,
                    &node.auth_keypair,
                    node.network,
                    &ctx,
                )
            };
            let _ = verify_and_store_da_receipt(&node, rcpt.clone());
            broadcast_da_receipt_to_witnesses(node.clone(), rcpt).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Channel 2 Auto `0x32 NODE_HEARTBEAT` (`rc17` Sector Sealing) & `0x31 NODE_LEAVE` (`SPEC-01 §2`)
// ---------------------------------------------------------------------------

pub(super) fn seal_pending_sectors_inner(
    node: &NodeInner,
) -> Result<(u64, Option<ArchiveSealCommitment>), String> {
    if !node.is_archive {
        return Ok((0, None));
    }
    let mut core = node.core.lock().unwrap();
    let h = core.store.latest_height();
    let params = core.store.params_at(h.max(1));
    let sector_chunks = params.seal_sector_chunks;
    if sector_chunks == 0 {
        return Ok((0, core.archive.seal_commitment()));
    }
    let total_chunks = core.store.archivable_total_chunks(h);
    let completed_sectors = total_chunks / (sector_chunks as u64);
    if completed_sectors <= core.archive.sealed_sector_count() {
        return Ok((0, core.archive.seal_commitment()));
    }
    let NodeCore { store, archive, .. } = &mut *core;
    archive
        .seal_available_sectors(
            node.node_id,
            sector_chunks,
            params.seal_sloth_rounds,
            completed_sectors,
            |gc| store.archivable_item_by_global_chunk(h, gc),
            |cid, bi| store.get_archivable_chunk_span(cid, bi),
        )
        .map_err(|e| e.to_string())
}

pub(super) async fn maybe_seal_new_sectors_and_heartbeat(node: Arc<NodeInner>) {
    if !node.is_archive {
        return;
    }
    let _ = seal_pending_sectors_inner(&node);
    let should_send_seal_hb = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height();
        if h <= core.last_heartbeat_sent_height {
            false
        } else if let Some(comm) = core.archive.seal_commitment()
            && let Some(roster) = core.store.roster_at(h)
            && let Some(me) = roster.get(&node.node_id)
            && !me.leave_deferred
        {
            let on_chain = core
                .store
                .get_leaf(
                    StateTreeId::Roster,
                    &key_hash32(PREFIX_ARCHIVE_SEAL, &node.node_id),
                )
                .and_then(|raw| ArchiveSealLeaf::decode_canonical(&raw).ok())
                .map(|l| l.sealed_sectors)
                .unwrap_or(0);
            comm.sealed_sectors > on_chain
        } else {
            false
        }
    };
    if should_send_seal_hb {
        let _ = emit_node_control_now(node, false).await;
    }
}

async fn maybe_emit_auto_heartbeat(node: Arc<NodeInner>) {
    let should_send = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height();
        if h <= core.last_heartbeat_sent_height {
            false
        } else if let Some(roster) = core.store.roster_at(h)
            && let Some(me) = roster.get(&node.node_id)
        {
            let lease_window = core.store.params_at(h + 1).lease_expiry_blocks;
            let need_lease =
                !me.leave_deferred && me.lease_until_block <= h.saturating_add(lease_window / 2);
            let need_seal = node.is_archive
                && !me.leave_deferred
                && core.archive.seal_commitment().is_some_and(|c| {
                    let on_chain = core
                        .store
                        .get_leaf(
                            StateTreeId::Roster,
                            &key_hash32(PREFIX_ARCHIVE_SEAL, &node.node_id),
                        )
                        .and_then(|raw| ArchiveSealLeaf::decode_canonical(&raw).ok())
                        .map(|l| l.sealed_sectors)
                        .unwrap_or(0);
                    c.sealed_sectors > on_chain
                });
            need_lease || need_seal
        } else {
            false
        }
    };
    if should_send {
        let _ = emit_node_control_now(node, false).await;
    }
}

async fn emit_node_control_now(node: Arc<NodeInner>, is_leave: bool) -> Result<(), String> {
    emit_node_control_with_seal_override(node, is_leave, None).await
}

async fn emit_node_control_with_seal_override(
    node: Arc<NodeInner>,
    is_leave: bool,
    seal_override: Option<Option<ArchiveSealCommitment>>,
) -> Result<(), String> {
    let (env, msg_tag, witnesses) = {
        let mut core = node.core.lock().unwrap();
        let h = core.store.latest_height();
        let roster = core
            .store
            .roster_at(h)
            .ok_or_else(|| "missing Roster[h]".to_string())?;
        let me = roster
            .get(&node.node_id)
            .ok_or_else(|| "local node not in Roster[h]".to_string())?;
        let seal_commitment_opt = match seal_override {
            Some(ov) => ov,
            None => {
                if node.is_archive {
                    core.archive.seal_commitment()
                } else {
                    None
                }
            }
        };
        let control = if is_leave {
            NodeControl::Leave
        } else {
            NodeControl::Heartbeat {
                is_archive: node.is_archive,
                supported_foundations: me.supported_foundations_sorted.clone(),
                supported_features: me.supported_features_sorted.clone(),
                seal_commitment_opt,
            }
        };
        let msg_tag = control.tag();
        let ctx = core.store.active_chain_hash(h + 1);
        let mut env = NodeControlEnvelope {
            version: 1,
            node_id: node.node_id,
            block_ref: h,
            control,
            sig: lemmarium_crypto::AuthSig {
                alg_id: node.auth_keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let dig = env.sign_digest(node.network, &ctx);
        env.sig = node
            .auth_keypair
            .sign_deterministic(&dig)
            .map_err(|e| e.to_string())?;

        // Also store locally so if we are the proposer we pack our own control immediately
        match &env.control {
            NodeControl::Leave => {
                core.pending_node_updates.remove(&node.node_id);
                core.pending_node_leaves.insert(node.node_id, env.clone());
            }
            NodeControl::Heartbeat {
                is_archive,
                supported_foundations,
                supported_features,
                seal_commitment_opt,
            } => {
                core.last_heartbeat_sent_height = h;
                if !core.pending_node_leaves.contains_key(&node.node_id) {
                    let upd = NodeHeartbeatUpdate {
                        node_id: node.node_id,
                        is_archive: *is_archive,
                        supported_foundations: supported_foundations.clone(),
                        supported_features: supported_features.clone(),
                        seal_commitment_opt: *seal_commitment_opt,
                    };
                    core.pending_node_updates
                        .insert(node.node_id, (env.clone(), upd));
                }
            }
        }
        (env, msg_tag, core.bft.cfg.witnesses.clone())
    };

    if !is_leave {
        node.metrics.heartbeats_sent.fetch_add(1, Ordering::Relaxed);
    }
    for w in witnesses {
        if w == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let ec = env.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, w, None).await {
                let _ = send_one_way_typed_timeout(&conn, msg_tag, &ec, Duration::from_secs(3))
                    .await;
            }
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Dispute Review Panel (`0x55 -> 0x56`) & Committee `attempt > 0` Escalation
// ---------------------------------------------------------------------------

fn ingest_review_vote(node: &NodeInner, vote: ReviewVote) -> Result<Option<ReviewCert>, String> {
    let mut core = node.core.lock().unwrap();
    let (_, quorum) = verify_review_vote_for_pool(&core.store, &core.store, &vote)
        .map_err(|e| e.to_string())?;
    node.metrics
        .review_votes_received
        .fetch_add(1, Ordering::Relaxed);
    let case_id = vote.ruling.case_id;
    if core.pending_review_certs.contains_key(&case_id) {
        return Ok(None);
    }
    let key = (
        case_id,
        vote.ruling.panel_height,
        vote.ruling.panel_epoch,
        vote.ruling.ruling_hash(),
    );
    let votes_map = core.pending_review_votes.entry(key).or_default();
    votes_map.insert(vote.reviewer_node_id, (vote.ruling.clone(), vote.sig));
    if votes_map.len() >= quorum {
        let mut sorted_votes: Vec<(NodeId, lemmarium_crypto::AuthSig)> = votes_map
            .iter()
            .map(|(nid, (_, sig))| (*nid, sig.clone()))
            .collect();
        sorted_votes.sort_by_key(|(nid, _)| *nid);
        let cert = ReviewCert {
            ruling: vote.ruling,
            votes: sorted_votes,
        };
        if core.pending_review_certs.len() < MAX_PENDING_REVIEW_CERTS {
            core.pending_review_certs.insert(case_id, cert.clone());
        }
        node.metrics
            .review_certs_sealed
            .fetch_add(1, Ordering::Relaxed);
        return Ok(Some(cert));
    }
    Ok(None)
}

async fn broadcast_review_cert_to_witnesses(node: Arc<NodeInner>, cert: ReviewCert) {
    let targets: Vec<NodeId> = {
        let core = node.core.lock().unwrap();
        core.bft.cfg.witnesses.clone()
    };
    for t in targets {
        if t == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let cc = cert.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                let _ = send_one_way_typed_timeout(
                    &conn,
                    TAG_REVIEW_CERT,
                    &cc,
                    Duration::from_secs(5),
                )
                .await;
            }
        });
    }
}

async fn maybe_escalate_committee_attempts(node: Arc<NodeInner>) {
    let timeout = Duration::from_millis(node.committee_attempt_timeout_ms.load(Ordering::Acquire));
    let dispatches: Vec<(Vec<NodeId>, CommitteePropose)> = {
        let mut core = node.core.lock().unwrap();
        if core.committee_escalations.is_empty() {
            return;
        }
        let h_next = core.store.latest_height() + 1;
        let now = Instant::now();
        let mut to_remove = Vec::new();
        let mut ready = Vec::new();
        let cids: Vec<Hash32> = core.committee_escalations.keys().copied().collect();
        for cid in cids {
            let done = core.committee.is_tx_sealed(&cid)
                || core.pending_records.contains_key(&cid)
                || core
                    .store
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &cid))
                    .is_some()
                || core
                    .store
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &cid))
                    .is_some();
            if done {
                to_remove.push(cid);
                continue;
            }
            let (env_ref, cur_attempt, last_sent) = {
                let entry = &core.committee_escalations[&cid];
                (entry.0.clone(), entry.1, entry.2)
            };
            let win = core
                .store
                .params_at(env_ref.header.block_ref.max(1))
                .tx_inclusion_window_blocks;
            if h_next > env_ref.header.block_ref.saturating_add(win)
                || cur_attempt >= MAX_COMMITTEE_ATTEMPT
            {
                to_remove.push(cid);
                continue;
            }
            if last_sent.elapsed() >= timeout {
                let next_attempt = cur_attempt + 1;
                if let Ok((pool, _)) =
                    select_committee_for_tx(&core.store, &env_ref.header, next_attempt)
                {
                    if let Some(entry) = core.committee_escalations.get_mut(&cid) {
                        entry.1 = next_attempt;
                        entry.2 = now;
                    }
                    ready.push((
                        pool,
                        CommitteePropose {
                            tx_envelope: env_ref,
                            attempt: next_attempt,
                        },
                    ));
                }
            }
        }
        for cid in to_remove {
            core.committee_escalations.remove(&cid);
        }
        ready
    };

    for (pool, prop) in dispatches {
        node.metrics
            .committee_attempt_escalations
            .fetch_add(1, Ordering::Relaxed);
        for member in pool {
            if member == node.node_id {
                let node_c = node.clone();
                let prop_c = prop.clone();
                tokio::spawn(async move {
                    let _ = handle_committee_propose(node_c, None, prop_c).await;
                });
            } else {
                let node_c = node.clone();
                let prop_c = prop.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = get_or_connect_peer(node_c, member, None).await {
                        let _ = send_one_way_typed_timeout(
                            &conn,
                            TAG_COMMITTEE_PROPOSE,
                            &prop_c,
                            Duration::from_secs(5),
                        )
                        .await;
                    }
                });
            }
        }
    }
}

/// Core `TxEnvelope` submission path shared by `LiveP2pNode::submit_tx_envelope` and HTTP RPC `lmr_sendTx`.
pub(super) async fn submit_tx_envelope_inner(
    node: Arc<NodeInner>,
    env: TxEnvelope,
) -> Result<Hash32, String> {
    let tx_cid = env.header.tx_cid();
    if matches!(
        env.header.payload_head,
        TxPayloadHead::ProofChallenge { .. }
    ) {
        verify_tx_envelope_basic(&node, &env)?;
        let (witnesses, active_archives) = {
            let mut core = node.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            verify_proof_challenge_for_pool(&core.store, &core.store, &env.header, h_next)
                .map_err(|e| e.to_string())?;
            if !core.pending_disputes.iter().any(|t| t.tx_cid() == tx_cid)
                && core.pending_disputes.len() < MAX_PENDING_DISPUTES
            {
                core.pending_disputes.push(env.header.clone());
            }
            let archives = core
                .store
                .get_leaf(StateTreeId::Gas, &key_gas_singleton())
                .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
                .map(|g| g.active_archives_sorted)
                .unwrap_or_default();
            (core.bft.cfg.witnesses.clone(), archives)
        };
        let da_push = DaPushSource {
            tx_header: env.header.clone(),
            blobs: env
                .blobs
                .into_iter()
                .enumerate()
                .map(|(i, b)| (i as u16, b))
                .collect(),
        };
        let mut da_targets: BTreeSet<NodeId> = active_archives.into_iter().collect();
        da_targets.extend(witnesses.iter().copied());
        for target in da_targets {
            if target == node.node_id {
                let mut core = node.core.lock().unwrap();
                let h_next = core.store.latest_height() + 1;
                let ctx = core.store.active_chain_hash(h_next);
                let _ = core.archive.ingest_da_push(
                    &da_push,
                    node.network,
                    &ctx,
                    node.node_id,
                    &node.auth_keypair,
                    Instant::now(),
                );
            } else {
                let node_c = node.clone();
                let push_c = da_push.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = get_or_connect_peer(node_c, target, None).await
                        && let Ok((mut send, mut recv)) = conn.open_bi().await
                        && write_typed_frame_timeout(
                            &mut send,
                            TAG_DA_PUSH_SOURCE,
                            &push_c,
                            Duration::from_secs(8),
                        )
                        .await
                        .is_ok()
                    {
                        let _ = send.finish();
                        let _ = read_status(&mut recv, Duration::from_secs(4)).await;
                    }
                });
            }
        }
        let fwd = LedgerTxForward {
            tx_header: env.header,
        };
        for w in witnesses {
            if w == node.node_id {
                continue;
            }
            let node_c = node.clone();
            let fwd_c = fwd.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c, w, None).await {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_LEDGER_TX_FORWARD,
                        &fwd_c,
                        Duration::from_secs(3),
                    )
                    .await;
                }
            });
        }
        return Ok(tx_cid);
    }

    if !env.header.payload_head.is_compile_tx() {
        let witnesses = {
            let mut core = node.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            verify_ledger_tx_header_for_pool(&core.store, &core.store, &env.header, h_next)
                .map_err(|e| e.to_string())?;
            if !core.pending_ledger_txs.iter().any(|t| t.tx_cid() == tx_cid)
                && core.pending_ledger_txs.len() < MAX_PENDING_LEDGER_TXS
            {
                core.pending_ledger_txs.push(env.header.clone());
            }
            core.bft.cfg.witnesses.clone()
        };
        let fwd = LedgerTxForward {
            tx_header: env.header,
        };
        for w in witnesses {
            if w == node.node_id {
                continue;
            }
            let node_c = node.clone();
            let fwd_c = fwd.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c, w, None).await {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_LEDGER_TX_FORWARD,
                        &fwd_c,
                        Duration::from_secs(3),
                    )
                    .await;
                }
            });
        }
        return Ok(tx_cid);
    }

    // Compile tx (`0x01 / 0x03 / 0x20 / 0x22`): verify header + blobs, register for `attempt` escalation,
    // then dispatch `0x50(attempt = 0)` + `0x77`
    verify_tx_envelope_basic(&node, &env)?;
    let (pool, active_archives) = {
        let mut core = node.core.lock().unwrap();
        let (pool, _) = select_committee_for_tx(&core.store, &env.header, 0)?;
        if core.committee_escalations.len() < MAX_COMMITTEE_ESCALATIONS {
            core.committee_escalations
                .insert(tx_cid, (env.clone(), 0, Instant::now()));
        }
        let archives = core
            .store
            .get_leaf(StateTreeId::Gas, &key_gas_singleton())
            .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
            .map(|g| g.active_archives_sorted)
            .unwrap_or_default();
        (pool, archives)
    };

    let prop = CommitteePropose {
        tx_envelope: env.clone(),
        attempt: 0,
    };
    for member in pool {
        if member == node.node_id {
            let node_c = node.clone();
            let prop_c = prop.clone();
            tokio::spawn(async move {
                let _ = handle_committee_propose(node_c, None, prop_c).await;
            });
        } else {
            let node_c = node.clone();
            let prop_c = prop.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c, member, None).await {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_COMMITTEE_PROPOSE,
                        &prop_c,
                        Duration::from_secs(5),
                    )
                    .await;
                }
            });
        }
    }

    let da_push = DaPushSource {
        tx_header: env.header,
        blobs: env
            .blobs
            .into_iter()
            .enumerate()
            .map(|(i, b)| (i as u16, b))
            .collect(),
    };
    for arch in active_archives {
        if arch == node.node_id {
            let node_c = node.clone();
            let push_c = da_push.clone();
            tokio::spawn(async move {
                let outcome = {
                    let mut core = node_c.core.lock().unwrap();
                    let h_next = core.store.latest_height() + 1;
                    let ctx = core.store.active_chain_hash(h_next);
                    core.archive.ingest_da_push(
                        &push_c,
                        node_c.network,
                        &ctx,
                        node_c.node_id,
                        &node_c.auth_keypair,
                        Instant::now(),
                    )
                };
                if let Ok(DaPushOutcome::SignedReceipt(rcpt)) = outcome {
                    node_c
                        .metrics
                        .da_receipts_signed
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = verify_and_store_da_receipt(&node_c, rcpt.clone());
                    broadcast_da_receipt_to_witnesses(node_c, rcpt).await;
                }
            });
        } else {
            let node_c = node.clone();
            let push_c = da_push.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c.clone(), arch, None).await
                    && let Ok((mut send, mut recv)) = conn.open_bi().await
                    && write_typed_frame_timeout(
                        &mut send,
                        TAG_DA_PUSH_SOURCE,
                        &push_c,
                        Duration::from_secs(8),
                    )
                    .await
                    .is_ok()
                {
                    let _ = send.finish();
                    let _ = read_status(&mut recv, Duration::from_secs(4)).await;
                }
            });
        }
    }
    Ok(tx_cid)
}

/// Silence unused import lint when `PREFIX_ROSTER_NODE` is kept for protocol consistency.
const _: (u8, StateTreeId) = (PREFIX_ROSTER_NODE, StateTreeId::Roster);
