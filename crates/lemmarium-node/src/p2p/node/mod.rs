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
pub(super) use committee_disputes::{emit_node_control_now, submit_tx_envelope_inner};
pub use committee_disputes::{LocalHeartbeatTarget, LocalLipSignal};
pub use s2d_sync::SyncOutcome;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{Connection, presets};
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use iroh_gossip::{Gossip, GossipSender, JoinOptions, TopicId};
use lemmarium_crypto::{
    AuthKeypair, AuthSig, BlsSecretKey, Hash32, NodeId, WalletId, validate_seed_pubkey,
};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::executor::{BlockHistoryView, LipRegistry};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, ProtocolParams};
use lemmarium_protocol::state_leaves::{
    CaseLeaf, PREFIX_CASE, PREFIX_REJECT, PREFIX_REVOKED, PREFIX_STUB, StubLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchiveAuditProof, Block, BlockBody, DaReceipt, DoubleSignReport, GOSSIP_BLK_MAX_MESSAGE_BYTES,
    GOSSIP_MIN_SUBSCRIPTION_CAPACITY, GOSSIP_TX_MAX_MESSAGE_BYTES, GenesisReady, Network,
    NodeControlEnvelope, NodeHeartbeatUpdate, RecoveryTuple, ReviewCert, ReviewRuling, TxEnvelope,
    TxExecutionRecord, TxHeader, WIRE_ALPN, gossip_blk_topic_id, gossip_tx_topic_id,
};
use lemmarium_verifier::{MockVerifier, ProofVerifier, VerifyResult};
use tokio::sync::{Notify, RwLock, Semaphore, broadcast, watch};

use crate::archive::{ArchiveDaStore, DEFAULT_HOT_CACHE_MAX_BYTES, encode_genesis_goals_zstd};
use crate::bft::BftEngine;
use crate::bundles::{BundleConfig, BundleStore};
use crate::dir_lock::DataDirLock;
use crate::p2p::committee::CommitteeManager;
use crate::p2p::direct_path::DirectPathOnlyHook;
use crate::p2p::peer_dir::{PEER_DIR_ALPN, PeerDirectory, SignedEndpointRecord};
use crate::p2p::peer_score::{PeerScoreSummary, PeerScoreTable};
use crate::p2p::s2d::{
    GeoRttSelector, MAX_SHARD_PUSH_CONCURRENCY, MAX_SHARD_UPLOAD_SLOTS, S2dAssembler,
    SHARD_PULL_INTERVAL,
};
use crate::p2p::wan_fault_transport::{Region, WanFaultNetwork, lemmarium_bbr3_quic_config};
use crate::p2p::wire::{ROSTER_INBOUND_BUDGET_KIB, UNBONDED_INBOUND_BUDGET_KIB};
use crate::p2p::{GOSSIP_BLK_ALPN, GOSSIP_TX_ALPN};
use crate::storage::SqliteChainStore;
use crate::wal::{ConsensusWal, WalContext};

pub(super) const MAX_PENDING_LEDGER_TXS: usize = 4096;
pub(in crate::p2p) const MAX_COMMITTEE_STDERR_PREVIEWS: usize = 256;
/// Safe default concurrent Lean 4 proof verification lanes (`1` = serial, safe for 8 GiB RAM
/// validators where each `cgroup v2` lane permits up to `6 GiB` RSS). Operators with 16+ GiB
/// hosts may explicitly opt into multi-lane concurrency via `--verify-lanes <N>`.
pub const DEFAULT_VERIFY_LANES: usize = 1;
/// Hard ceiling for operator-configured `--verify-lanes`.
pub const MAX_VERIFY_LANES: usize = 16;

/// Singleflight receiver table for in-flight `ProofVerifier::verify` executions keyed by `tx_cid`.
pub(super) type InFlightVerifyRx = watch::Receiver<Option<Result<VerifyResult, String>>>;

/// Bounded non-consensus FIFO cache of sanitized Lean verifier diagnostics (`stderr_preview`)
/// captured by VRF-elected committee checkers so non-ingress committee nodes also serve
/// `stderr_preview` on `lmr_getTx` without unbounded memory growth.
#[derive(Default)]
pub(in crate::p2p) struct CommitteeStderrCache {
    entries: BTreeMap<Hash32, String>,
    order: VecDeque<Hash32>,
}

impl CommitteeStderrCache {
    pub(in crate::p2p) fn record(&mut self, tx_cid: Hash32, raw_error: &str) -> Option<String> {
        if raw_error.is_empty() {
            return None;
        }
        let sanitized = crate::rpc::error::sanitize_stderr_preview(raw_error);
        let is_new = !self.entries.contains_key(&tx_cid);
        self.entries.insert(tx_cid, sanitized.clone());
        if is_new {
            self.order.push_back(tx_cid);
            while self.order.len() > MAX_COMMITTEE_STDERR_PREVIEWS {
                if let Some(evicted) = self.order.pop_front() {
                    self.entries.remove(&evicted);
                }
            }
        }
        Some(sanitized)
    }

    pub(in crate::p2p) fn get(&self, tx_cid: &Hash32) -> Option<&String> {
        self.entries.get(tx_cid)
    }
}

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
    /// Real OS UDP socket (e.g. `127.0.0.1:0` or Linux `netns` `10.x.x.x:port`) with relays disabled.
    Udp {
        bind_addr: SocketAddr,
        static_lookup: MemoryLookup,
    },
    /// Real OS UDP socket with explicit `SPEC-01 §5.3` `iroh_relays` / `allow_public_iroh_relays`
    /// hole-punching signaling fallback policy (`#10`).
    UdpWithRelay {
        bind_addr: SocketAddr,
        static_lookup: MemoryLookup,
        relay_mode: RelayMode,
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
    pub relay_only_rejected: Arc<AtomicU64>,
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
    pub relay_only_rejected: u64,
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
    pub peer_scores: PeerScoreSummary,
    pub safety_halt_reason: Option<String>,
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
    pub(super) peer_scores: PeerScoreTable,
    pub(super) cached_roster_key: Option<(u64, Hash32)>,
    pub(super) cached_roster_ids: Arc<BTreeSet<NodeId>>,
    pub(super) self_dir_seq: u64,
    pub(super) dir_roster_cursor: usize,
    pub(super) dir_other_cursor: usize,
    pub(super) dir_peer_cursor: usize,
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
    /// Desired local capability & LIP signaling target for `0x32 NODE_HEARTBEAT` (`#30`).
    pub(super) local_heartbeat_target: LocalHeartbeatTarget,
    /// In-flight unconfirmed local `0x32 NODE_HEARTBEAT` attempt for 2-block confirmation retry (`#30`).
    pub(super) pending_local_hb: Option<committee_disputes::PendingLocalHeartbeat>,
    /// Set to `true` when the local operator explicitly requested graceful `0x31 NODE_LEAVE`,
    /// preventing automatic `0x32 NODE_HEARTBEAT` from clearing `leave_deferred = true` (`#28`).
    pub(super) local_leave_intended: bool,
    /// Validated future social-recovery tuples (`halt_block > latest_height`) loaded from
    /// `--recovery` / `--recovery-bundle` that activate automatically once `halt_block` commits (`#09`).
    pub(super) planned_recoveries: BTreeMap<u64, RecoveryTuple>,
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
    /// Bounded local diagnostic cache for committee-verified txs (including non-ingress committee nodes).
    pub(super) committee_stderr_previews: CommitteeStderrCache,
    pub(super) proposed_rounds: BTreeSet<(u64, u32)>,
    pub(super) round_started_at: Instant,
    pub(super) last_block_committed_at: Instant,
    pub(super) max_seen_peer_height: u64,
}

impl NodeCore {
    /// Cached `O(1)` lookup of active on-chain pre-roster `NodeId`s for `h_next = latest_height() + 1`,
    /// keyed by `(h_next, active_chain_hash(h_next))` so hot loops (`S2d` 100ms tick, `0x40` handshakes,
    /// `PeerDirectory` sync) NEVER re-decode `historical_rosters` from SQLite while tip height is unchanged!
    pub(super) fn active_roster_ids(&mut self) -> Arc<BTreeSet<NodeId>> {
        let h_next = self.store.latest_height() + 1;
        let key = (h_next, self.store.active_chain_hash(h_next));
        if self.cached_roster_key != Some(key) {
            let ids: BTreeSet<NodeId> =
                bft_driver::resolve_effective_pre_roster(&self.store, h_next)
                    .map(|r| r.into_keys().collect())
                    .unwrap_or_default();
            self.cached_roster_ids = Arc::new(ids);
            self.cached_roster_key = Some(key);
        }
        self.cached_roster_ids.clone()
    }

    pub(super) fn record_committee_stderr_preview(&mut self, tx_cid: Hash32, raw_error: &str) {
        if let Some(sanitized) = self.committee_stderr_previews.record(tx_cid, raw_error)
            && let Some(tracked) = self.rpc_tracked.get_mut(&tx_cid)
        {
            tracked.stderr_preview = Some(sanitized);
        }
    }
}

pub(super) struct NodeInner {
    pub(super) node_id: NodeId,
    pub(super) endpoint_id: EndpointId,
    pub(super) network: Network,
    pub(super) genesis_hash: Hash32,
    pub(super) is_archive: bool,
    pub(super) data_dir: Option<PathBuf>,
    /// Exclusive OS kernel lock on `<data_dir>/.lemmarium.lock` held for the full lifetime of
    /// `LiveP2pNode` and all background tasks (`#06`).
    pub(super) _dir_lock: Option<DataDirLock>,
    pub(super) auth_keypair: AuthKeypair,
    pub(super) bls_secret: BlsSecretKey,
    pub(super) byzantine: ByzantineMode,
    pub(super) verifier: Arc<dyn ProofVerifier>,
    pub(super) udp_lookup: Option<MemoryLookup>,
    /// Static operator-configured bootstrap addresses seeded from `P2pTransportMode::Udp { static_lookup, .. }`
    /// so `#14` `MemoryLookup::set_endpoint_info` replacement and `#13` non-roster pruning preserve them.
    pub(super) static_bootstrap_addrs: StdMutex<BTreeMap<EndpointId, BTreeSet<SocketAddr>>>,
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
    /// Singleflight deduplication map for in-flight `ProofVerifier::verify` calls keyed by `tx_cid`,
    /// preventing escalated `attempt = 1 / 2` proposals from spawning duplicate Lean sandboxes while
    /// `attempt = 0` is still verifying the exact same `tx_cid`.
    pub(super) in_flight_verifications: StdMutex<HashMap<Hash32, InFlightVerifyRx>>,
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
    /// Optional test-only fixed committee escalation timeout in milliseconds (`0` = use SPEC-01 §3.2
    /// dynamic `attempt_timeout_sec` formula based on `cu_declared` and `tx_inclusion_window_blocks`).
    pub(super) committee_attempt_timeout_override_ms: AtomicU64,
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

        // #24: Derive `genesis_goals_zstd` strictly from the immutable validated copy persisted
        // in SQLite `meta` so restarts omitting `--genesis-goals` never serve empty broken pages!
        let genesis_goals_zstd = match store.genesis_goals_zstd() {
            Some(z) => z,
            None => {
                if cfg.genesis.genesis_goals_merkle_root == merkle_root(&[]) {
                    let empty_cbor = encode_cbor(&CborValue::Array(Vec::new()));
                    encode_genesis_goals_zstd(&empty_cbor)
                        .map_err(|e| format!("empty genesis goals zstd encode failed: {e}"))?
                } else {
                    return Err(
                        "existing SQLite DB is missing persisted genesis_goals_zstd for non-empty \
                         genesis_goals_merkle_root; pass --genesis-goals <path> once to verify and backfill"
                            .into(),
                    );
                }
            }
        };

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
                let mut last_peer_score_maint = Instant::now();
                let mut last_da_retry = Instant::now();
                let mut last_genesis_ready: Option<Instant> = None;
                let mut last_observed_height = node.core.lock().unwrap().store.latest_height();
                let mut replayed_wal = false;
                while !node.stopped.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    if node.stopped.load(Ordering::Acquire) {
                        break;
                    }

                    // #13, #30 & PeerScoreTable roster sync: whenever committed tip height advances
                    // (block commit or snapshot import), immediately project newly-bonded
                    // pre-discovered Roster peers into `MemoryLookup`, prune exited non-roster
                    // endpoints, refresh `PeerScoreTable` roster flags, and reconcile local
                    // `0x32 NODE_HEARTBEAT` target / 2-block confirmation retry!
                    let cur_height = node.core.lock().unwrap().store.latest_height();
                    if cur_height != last_observed_height {
                        last_observed_height = cur_height;
                        committee_disputes::refresh_roster_lookup_from_directory(&node);
                        {
                            let mut core = node.core.lock().unwrap();
                            let roster_ids = core.active_roster_ids();
                            core.peer_scores.prune_expired(Instant::now());
                            core.peer_scores.sync_roster(&roster_ids);
                        }
                        let node_hb = node.clone();
                        tokio::spawn(async move {
                            committee_disputes::maybe_emit_auto_heartbeat(node_hb).await;
                        });
                    }

                    // Periodic `PeerScoreTable` maintenance: prune expired endpoint hard bans and
                    // keep cached `is_roster` flags aligned with the active on-chain Roster.
                    if last_peer_score_maint.elapsed() >= Duration::from_secs(10) {
                        last_peer_score_maint = Instant::now();
                        let mut core = node.core.lock().unwrap();
                        let roster_ids = core.active_roster_ids();
                        core.peer_scores.prune_expired(Instant::now());
                        core.peer_scores.sync_roster(&roster_ids);
                    }

                    // #08: On production networks (`Mainnet | Testnet`), automatically broadcast
                    // our signed `0x60 GENESIS_READY` every ~2 seconds while at an ignition or
                    // social-recovery height until that height commits, so seeds converge without
                    // manual CLI intervention (including staggered connects & lagging-seed restarts).
                    if node.network.is_production()
                        && last_genesis_ready
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
                    {
                        let should_broadcast_ignition = {
                            let core = node.core.lock().unwrap();
                            let h_next = core.store.latest_height() + 1;
                            bft_driver::is_ignition_height(&core.store, h_next)
                                && bft_driver::ignition_seed_pubkeys(&core.store, h_next)
                                    .is_some_and(|seeds| seeds.contains_key(&node.node_id))
                        };
                        if !should_broadcast_ignition {
                            last_genesis_ready = Some(Instant::now());
                        } else if !node.peers.read().await.is_empty()
                            || !node.known_endpoints.read().await.is_empty()
                        {
                            last_genesis_ready = Some(Instant::now());
                            let node_ig = node.clone();
                            tokio::spawn(async move {
                                let _ =
                                    committee_disputes::broadcast_genesis_ready_inner(&node_ig)
                                        .await;
                            });
                        }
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
                    let local_archive_active = node.is_archive
                        && node.core.lock().unwrap().local_heartbeat_target.is_archive;
                    if local_archive_active {
                        archive_da::maybe_seal_new_sectors_and_heartbeat(node.clone()).await;
                        let next_h = node.core.lock().unwrap().store.latest_height() + 1;
                        archive_da::maybe_emit_archive_audit_for_height(node.clone(), next_h).await;
                    }
                    bft_driver::run_bft_auto_produce_tick(&node).await;

                    // Periodic `SHARD_PULL_INTERVAL` (`100 ms`) S2d rarest-first `0x7A(WANT_SHARD)` pulls
                    // & `6.0 s` `0x74` fallback. Skip spawn completely when no S2d block is in-flight!
                    if last_pull.elapsed() >= SHARD_PULL_INTERVAL {
                        last_pull = Instant::now();
                        if node.core.lock().unwrap().s2d.has_active_inflight() {
                            let node_c = node.clone();
                            tokio::spawn(async move {
                                s2d_sync::run_s2d_pull_and_fallback_tick(node_c).await;
                            });
                        }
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

    /// Register a single validated `RecoveryTuple` at runtime (`#09`):
    /// - If `recovery.halt_block == latest_height`: activates immediately, rotates WAL domain,
    ///   clears old-domain mempool/BFT state, rebuilds `BftEngine` for `halt_block + 1` under
    ///   `recovery_hash` & `recovery_view`, and self-signs `0x60 GENESIS_READY` if production seed.
    /// - If `recovery.halt_block > latest_height`: validates chain linkage and queues into
    ///   `planned_recoveries` to activate automatically once `halt_block` commits during sync.
    pub fn register_recovery(&self, recovery: RecoveryTuple) -> Result<(), String> {
        self.register_recovery_bundle(vec![recovery])
    }

    /// Register an ordered chain of `RecoveryTuple`s at runtime (`#09`, `SPEC-01:401`).
    pub fn register_recovery_bundle(&self, bundle: Vec<RecoveryTuple>) -> Result<(), String> {
        if bundle.is_empty() {
            return Ok(());
        }
        let mut activated_at_tip = false;
        {
            let mut core = self.inner.core.lock().unwrap();
            let h_db = core.store.latest_height();
            let h_next = h_db + 1;
            let pre_ctx = core.store.active_chain_hash(h_next);
            let mut combined: Vec<RecoveryTuple> =
                core.planned_recoveries.values().cloned().collect();
            for rec in bundle {
                if !combined.iter().any(|existing| existing == &rec) {
                    combined.push(rec);
                }
            }
            let new_planned = apply_initial_recoveries(&mut core.store, combined)?;
            core.planned_recoveries = new_planned;
            let post_ctx = core.store.active_chain_hash(h_next);
            if post_ctx != pre_ctx {
                activated_at_tip = true;
                core.cached_roster_key = None;
                core.pending_ledger_txs.clear();
                core.pending_records.clear();
                core.records_by_cert.clear();
                core.pending_disputes.clear();
                core.pending_node_updates.clear();
                core.pending_node_leaves.clear();
                core.committee_escalations.clear();
                core.proposed_rounds.clear();
                core.pending_local_hb = None;
                if let Some(eff_roster) =
                    bft_driver::resolve_effective_pre_roster(&core.store, h_next)
                {
                    core.archive_peers = eff_roster
                        .iter()
                        .filter_map(|(&nid, leaf)| leaf.is_archive.then_some(nid))
                        .collect();
                    let roster_ids: BTreeSet<NodeId> = eff_roster.keys().copied().collect();
                    core.peer_scores.sync_roster(&roster_ids);
                }
                if let Some((ctx, gr)) = bft_driver::build_self_genesis_ready_if_seed(
                    self.inner.network,
                    &self.inner.auth_keypair,
                    self.inner.node_id,
                    &core.store,
                    h_next,
                )? {
                    core.genesis_ready_sigs
                        .entry(ctx)
                        .or_default()
                        .insert(self.inner.node_id, gr);
                }
                bft_driver::rebuild_bft_engine_for_height(&self.inner, &mut core, h_next);
                core.last_block_committed_at = Instant::now();
                core.round_started_at = Instant::now();
            }
        }
        if activated_at_tip {
            committee_disputes::refresh_roster_lookup_from_directory(&self.inner);
        }
        Ok(())
    }

    pub fn active_chain_hash(&self, height: u64) -> Hash32 {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .active_chain_hash(height)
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
            .committee_attempt_timeout_override_ms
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

    pub fn safety_halt_reason(&self) -> Option<String> {
        self.inner
            .core
            .lock()
            .unwrap()
            .bft
            .safety_halt_reason()
            .map(str::to_string)
    }

    pub fn peer_score_summary(&self) -> PeerScoreSummary {
        self.inner
            .core
            .lock()
            .unwrap()
            .peer_scores
            .summary(Instant::now())
    }

    pub async fn metrics_snapshot(&self) -> NodeMetricsSnapshot {
        let connected_peers = self.inner.peers.read().await.len();
        let (latest_height, roots, peer_scores, safety_halt_reason) = {
            let core = self.inner.core.lock().unwrap();
            (
                core.store.latest_height(),
                core.store.current_roots(),
                core.peer_scores.summary(Instant::now()),
                core.bft.safety_halt_reason().map(str::to_string),
            )
        };
        let m = &self.inner.metrics;
        NodeMetricsSnapshot {
            latest_height,
            state_roots_hex: roots.map(hex::encode),
            handshakes_ok: m.handshakes_ok.load(Ordering::Relaxed),
            handshakes_rejected: m.handshakes_rejected.load(Ordering::Relaxed),
            relay_only_rejected: m.relay_only_rejected.load(Ordering::Relaxed),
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
            peer_scores,
            safety_halt_reason,
        }
    }

    /// Gracefully shut down the node (or simulate crash stop, flushing SQLite/WAL cleanly).
    pub async fn shutdown(self) {
        self.inner.stopped.store(true, Ordering::Release);
        for t in &self.tasks {
            t.abort();
        }
        for t in self.tasks {
            let _ = t.await;
        }
        let _ = self.gossip_blk.shutdown().await;
        let _ = self.gossip_tx.shutdown().await;
        let _ = self.router.shutdown().await;
    }
}

/// Validate and apply an ordered chain of social-recovery tuples (`--recovery` / `--recovery-bundle`)
/// against `store` (`#09`, `#22`):
/// - Rejects any retroactive insertion below `latest_height` unless identically already registered.
/// - Enforces strict ascending `halt_block`, chained `prev_chain_hash` starting from `genesis_hash`,
///   and per-seed cryptographic/shape invariants (`min_seeds >= 4` on production, `>= 1` on devnet).
/// - Registers any recovery with `halt_block == latest_height` immediately into SQLite `recoveries`
///   and returns validated future recoveries (`halt_block > latest_height`) for `planned_recoveries`.
fn apply_initial_recoveries(
    store: &mut SqliteChainStore,
    recoveries: Vec<RecoveryTuple>,
) -> Result<BTreeMap<u64, RecoveryTuple>, String> {
    if recoveries.is_empty() {
        return Ok(BTreeMap::new());
    }
    let existing: BTreeMap<u64, RecoveryTuple> = store
        .get_recoveries_sorted()
        .into_iter()
        .map(|r| (r.halt_block, r))
        .collect();
    let tip = store.latest_height();
    let network = store.network();
    let base_params = store.base_params().clone();
    let min_seeds = 4usize;

    let mut merged = existing.clone();
    for rec in recoveries {
        if let Some(prev) = merged.get(&rec.halt_block) {
            if prev == &rec {
                continue;
            }
            return Err(format!(
                "conflicting social recovery tuple at halt_block={}",
                rec.halt_block
            ));
        }
        if rec.halt_block < tip {
            return Err(format!(
                "cannot register social recovery retroactively below latest_height: halt_block={} < latest_height={tip}",
                rec.halt_block
            ));
        }
        if rec.version != 1 {
            return Err(format!(
                "invalid recovery version: expected 1, got {}",
                rec.version
            ));
        }
        if rec.network != network {
            return Err(format!(
                "recovery network mismatch: expected {network:?}, got {:?}",
                rec.network
            ));
        }
        if rec.halt_block > i64::MAX as u64 {
            return Err("recovery halt_block exceeds i64::MAX".into());
        }
        if rec.recovery_seeds.len() < min_seeds {
            return Err(format!(
                "recovery_seeds count {} below minimum {min_seeds} for {network:?}",
                rec.recovery_seeds.len()
            ));
        }
        let mut prev_nid: Option<NodeId> = None;
        let mut seen_seed_pks = BTreeSet::new();
        for s in &rec.recovery_seeds {
            s.auth_pubkey
                .validate_shape()
                .map_err(|_| "recovery seed has invalid auth_pubkey shape".to_string())?;
            if !base_params.enabled_sig_algs.contains(&s.auth_pubkey.alg_id) {
                return Err("recovery seed uses disabled auth sig_alg".into());
            }
            validate_seed_pubkey(&s.seed_pubkey, &base_params.enabled_seed_algs)
                .map_err(|_| "recovery seed has invalid seed_pubkey".to_string())?;
            let nid = s.node_id();
            if let Some(prev) = prev_nid
                && prev >= nid
            {
                return Err("recovery_seeds must be strictly ascending with unique node_id".into());
            }
            prev_nid = Some(nid);
            if !seen_seed_pks.insert(s.seed_pubkey.clone()) {
                return Err("duplicate seed_pubkey in recovery_seeds".into());
            }
        }
        merged.insert(rec.halt_block, rec);
    }

    // Verify strict end-to-end `prev_chain_hash` linkage from `genesis_hash` across all recoveries
    let mut expected_prev = store.genesis_hash();
    for (&hb, rec) in &merged {
        if rec.prev_chain_hash != expected_prev {
            return Err(format!(
                "recovery at halt_block={hb} prev_chain_hash does not chain from prior context"
            ));
        }
        expected_prev = rec.recovery_hash();
    }

    let mut planned = BTreeMap::new();
    for (hb, rec) in merged {
        if existing.contains_key(&hb) {
            continue;
        }
        if hb == tip {
            store.register_recovery(rec).map_err(|e| e.to_string())?;
        } else {
            planned.insert(hb, rec);
        }
    }
    Ok(planned)
}

/// Open disk `ConsensusWal` at startup, atomically rotating away any unfinalized pre-recovery
/// domain votes ONLY when transitioning across an authorized social recovery at `h_db` (`#09`, `#21`).
#[allow(clippy::too_many_arguments)]
fn open_wal_with_recovery_rotation(
    wal_path: &std::path::Path,
    h_db: u64,
    network: Network,
    genesis_hash: Hash32,
    node_id: NodeId,
    pre_ctx: Hash32,
    new_wal_ctx: WalContext,
    active_recovery_prev_ctx: Option<Hash32>,
) -> Result<ConsensusWal, String> {
    let rotate_from = |old_ctx_hash: Hash32| -> Result<ConsensusWal, String> {
        let old_ctx = WalContext {
            network,
            genesis_hash,
            chain_context_hash: old_ctx_hash,
            node_id,
        };
        let mut wal = ConsensusWal::open_and_recover_bound(wal_path, h_db, old_ctx)
            .map_err(|e| format!("pre-recovery consensus WAL open/recover failed: {e}"))?;
        wal.rotate_domain_for_recovery(new_wal_ctx, h_db)
            .map_err(|e| format!("recovery WAL domain rotation failed: {e}"))?;
        Ok(wal)
    };

    if pre_ctx != new_wal_ctx.chain_context_hash && wal_path.exists() {
        if let Ok(wal) = rotate_from(pre_ctx) {
            return Ok(wal);
        }
    }

    match ConsensusWal::open_and_recover_bound(wal_path, h_db, new_wal_ctx) {
        Ok(wal) => Ok(wal),
        Err(ref e @ crate::wal::WalError::ContextMismatch { ref found, .. }) => {
            if let Some(prev_ctx) = active_recovery_prev_ctx
                && found.network == network
                && found.genesis_hash == genesis_hash
                && found.node_id == node_id
                && found.chain_context_hash == prev_ctx
            {
                rotate_from(prev_ctx)
            } else {
                Err(format!("consensus WAL open/recover failed: {e}"))
            }
        }
        Err(e) => Err(format!("consensus WAL open/recover failed: {e}")),
    }
}

#[cfg(test)]
mod tests;
