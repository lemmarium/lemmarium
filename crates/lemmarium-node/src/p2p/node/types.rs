//! Core configuration, metrics, shared runtime state (`NodeCore`, `NodeInner`), and `LiveP2pNode` handle.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::Connection;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointId, RelayMode, SecretKey};
use iroh_gossip::{Gossip, GossipSender};
use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, Hash32, NodeId, WalletId};
use lemmarium_protocol::executor::{BlockHistoryView, LipRegistry};
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, ProtocolParams};
use lemmarium_protocol::types::{
    ArchiveAuditProof, BlockBody, DaReceipt, DoubleSignReport, GenesisReady, Network,
    NodeControlEnvelope, NodeHeartbeatUpdate, RecoveryTuple, ReviewCert, ReviewRuling, TxEnvelope,
    TxExecutionRecord, TxHeader,
};
use lemmarium_verifier::{ProofVerifier, VerifyResult};
use tokio::sync::{Notify, RwLock, Semaphore, broadcast, watch};

use crate::archive::ArchiveDaStore;
use crate::bft::BftEngine;
use crate::bundles::BundleStore;
use crate::dir_lock::DataDirLock;
use crate::p2p::committee::CommitteeManager;
use crate::p2p::peer_dir::PeerDirectory;
use crate::p2p::peer_score::{PeerScoreSummary, PeerScoreTable};
use crate::p2p::s2d::{GeoRttSelector, S2dAssembler};
#[cfg(any(test, feature = "test-support"))]
use crate::p2p::wan_fault_transport::{Region, WanFaultNetwork};
use crate::storage::SqliteChainStore;
use crate::wal::ConsensusWal;

use super::{LocalHeartbeatTarget, bft_driver, committee_disputes};

pub(in crate::p2p) const MAX_PENDING_LEDGER_TXS: usize = 4096;
pub(in crate::p2p) const MAX_COMMITTEE_STDERR_PREVIEWS: usize = 256;
/// Safe default concurrent Lean 4 proof verification lanes (`1` = serial, safe for 8 GiB RAM
/// validators where each `cgroup v2` lane permits up to `6 GiB` RSS). Operators with 16+ GiB
/// hosts may explicitly opt into multi-lane concurrency via `--verify-lanes <N>`.
pub const DEFAULT_VERIFY_LANES: usize = 1;
/// Hard ceiling for operator-configured `--verify-lanes`.
pub const MAX_VERIFY_LANES: usize = 16;

/// Singleflight receiver table for in-flight `ProofVerifier::verify` executions keyed by `tx_cid`.
pub(in crate::p2p) type InFlightVerifyRx = watch::Receiver<Option<Result<VerifyResult, String>>>;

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
    #[cfg(any(test, feature = "test-support"))]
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

pub(in crate::p2p) type ReviewVoteKey = (Hash32, u64, u32, Hash32);
pub(in crate::p2p) type ReviewVoteBucket = BTreeMap<NodeId, (ReviewRuling, AuthSig)>;

pub(in crate::p2p) struct PeerSession {
    pub(in crate::p2p) conn: Connection,
    pub(in crate::p2p) connected_at: Instant,
    pub(in crate::p2p) is_inbound: bool,
    pub(in crate::p2p) stream_sem: Arc<Semaphore>,
    pub(in crate::p2p) byte_sem: Arc<Semaphore>,
    pub(in crate::p2p) byte_sem_is_roster: Arc<AtomicBool>,
}

#[derive(Clone, Debug)]
pub(in crate::p2p) struct RpcTrackedTx {
    pub(in crate::p2p) sender: WalletId,
    pub(in crate::p2p) seq_num: u64,
    pub(in crate::p2p) expires_at_block: u64,
    pub(in crate::p2p) in_flight_compile: bool,
    pub(in crate::p2p) status: String,
    pub(in crate::p2p) stderr_preview: Option<String>,
}

pub(in crate::p2p) struct NodeCore {
    pub(in crate::p2p) genesis_cbor: Vec<u8>,
    pub(in crate::p2p) genesis_goals_zstd: Vec<u8>,
    pub(in crate::p2p) lips: LipRegistry,
    pub(in crate::p2p) store: SqliteChainStore,
    pub(in crate::p2p) wal: ConsensusWal,
    pub(in crate::p2p) archive: ArchiveDaStore,
    pub(in crate::p2p) bundles: BundleStore,
    pub(in crate::p2p) bft: BftEngine,
    pub(in crate::p2p) s2d: S2dAssembler,
    pub(in crate::p2p) geo: GeoRttSelector,
    pub(in crate::p2p) committee: CommitteeManager,
    pub(in crate::p2p) peer_dir: PeerDirectory,
    pub(in crate::p2p) peer_scores: PeerScoreTable,
    pub(in crate::p2p) cached_roster_key: Option<(u64, Hash32)>,
    pub(in crate::p2p) cached_roster_ids: Arc<BTreeSet<NodeId>>,
    pub(in crate::p2p) self_dir_seq: u64,
    pub(in crate::p2p) dir_roster_cursor: usize,
    pub(in crate::p2p) dir_other_cursor: usize,
    pub(in crate::p2p) dir_peer_cursor: usize,
    pub(in crate::p2p) pending_ledger_txs: Vec<TxHeader>,
    pub(in crate::p2p) pending_records: BTreeMap<Hash32, TxExecutionRecord>,
    /// Multi-quorum certificate cache keyed by `(tx_cid, cert_hash)` so honest proposers
    /// choosing different valid `k`-of-`m` subsets of the same committee never stall BFT!
    pub(in crate::p2p) records_by_cert: BTreeMap<(Hash32, Hash32), TxExecutionRecord>,
    pub(in crate::p2p) tx_manifest_hashes: BTreeMap<Hash32, Hash32>,
    pub(in crate::p2p) pending_da_receipts: BTreeMap<Hash32, BTreeMap<NodeId, DaReceipt>>,
    /// Recently promoted `0x78` receipts so an open `0x77` stream waiting on `confirm_notify` can reply once!
    pub(in crate::p2p) local_promoted_receipts: BTreeMap<Hash32, DaReceipt>,
    pub(in crate::p2p) pending_archive_audits: BTreeMap<u64, BTreeMap<NodeId, ArchiveAuditProof>>,
    pub(in crate::p2p) emitted_audit_heights: BTreeSet<u64>,
    pub(in crate::p2p) archive_peers: BTreeSet<NodeId>,
    /// Verified `0x32 NODE_HEARTBEAT` & `0x31 NODE_LEAVE` envelopes queued for next proposal (`NODE_LEAVE > NODE_HEARTBEAT`).
    pub(in crate::p2p) pending_node_updates: BTreeMap<NodeId, (NodeControlEnvelope, NodeHeartbeatUpdate)>,
    pub(in crate::p2p) pending_node_leaves: BTreeMap<NodeId, NodeControlEnvelope>,
    /// Last executed `block_ref` per `node_id` for `0x31/0x32` anti-replay across `[h-2, h-1]` (`F-19`).
    pub(in crate::p2p) last_committed_control_ref: BTreeMap<NodeId, u64>,
    /// Desired local capability & LIP signaling target for `0x32 NODE_HEARTBEAT` (`#30`).
    pub(in crate::p2p) local_heartbeat_target: LocalHeartbeatTarget,
    /// In-flight unconfirmed local `0x32 NODE_HEARTBEAT` attempt for 2-block confirmation retry (`#30`).
    pub(in crate::p2p) pending_local_hb: Option<committee_disputes::PendingLocalHeartbeat>,
    /// Set to `true` when the local operator explicitly requested graceful `0x31 NODE_LEAVE`,
    /// preventing automatic `0x32 NODE_HEARTBEAT` from clearing `leave_deferred = true` (`#28`).
    pub(in crate::p2p) local_leave_intended: bool,
    /// Validated future social-recovery tuples (`halt_block > latest_height`) loaded from
    /// `--recovery` / `--recovery-bundle` that activate automatically once `halt_block` commits (`#09`).
    pub(in crate::p2p) planned_recoveries: BTreeMap<u64, RecoveryTuple>,
    /// Optional explicit bodies queued for specific heights (used by stress tests to inject 4 MiB blocks!).
    pub(in crate::p2p) queued_bodies: BTreeMap<u64, BlockBody>,
    /// Historical double-sign reports detected/received (retained for metrics/diagnostics, bounded).
    pub(in crate::p2p) double_signs: Vec<DoubleSignReport>,
    /// Deduplication set `(witness_id, block_height)` for outbound `0x66` broadcasts (`F-12`).
    pub(in crate::p2p) broadcast_double_signs: BTreeSet<(NodeId, u64)>,
    /// Active verified `0x66` reports waiting to be packed into `body.double_sign_slashes`.
    pub(in crate::p2p) pending_double_signs: Vec<DoubleSignReport>,
    /// Active verified `0x02 PROOF_CHALLENGE` headers waiting to be packed into `body.filed_disputes`.
    pub(in crate::p2p) pending_disputes: Vec<TxHeader>,
    /// Active verified `0x55 REVIEW_VOTE` tallies keyed by `(case_id, panel_height, panel_epoch, ruling_hash)`.
    pub(in crate::p2p) pending_review_votes: BTreeMap<ReviewVoteKey, ReviewVoteBucket>,
    /// Sealed/verified `0x56 REVIEW_CERT` rulings keyed by `case_id` waiting for `body.resolved_disputes`.
    pub(in crate::p2p) pending_review_certs: BTreeMap<Hash32, ReviewCert>,
    /// Verified `0x60 GENESIS_READY` ignition barrier signatures keyed by `chain_context_hash`.
    pub(in crate::p2p) genesis_ready_sigs: BTreeMap<Hash32, BTreeMap<NodeId, GenesisReady>>,
    /// Submitted compile txs tracked for automatic committee `attempt = 0 -> 1 -> 2 -> 3` expansion!
    pub(in crate::p2p) committee_escalations: BTreeMap<Hash32, (TxEnvelope, u8, Instant)>,
    /// RPC-submitted transactions tracked for `N07` sequence idempotency/expiry & `W(w)` concurrency caps.
    pub(in crate::p2p) rpc_tracked: BTreeMap<Hash32, RpcTrackedTx>,
    pub(in crate::p2p) rpc_seq_locks: BTreeMap<(WalletId, u64), Hash32>,
    /// Bounded local diagnostic cache for committee-verified txs (including non-ingress committee nodes).
    pub(in crate::p2p) committee_stderr_previews: CommitteeStderrCache,
    pub(in crate::p2p) proposed_rounds: BTreeSet<(u64, u32)>,
    pub(in crate::p2p) round_started_at: Instant,
    pub(in crate::p2p) last_block_committed_at: Instant,
    pub(in crate::p2p) max_seen_peer_height: u64,
}

impl NodeCore {
    /// Cached `O(1)` lookup of active on-chain pre-roster `NodeId`s for `h_next = latest_height() + 1`,
    /// keyed by `(h_next, active_chain_hash(h_next))` so hot loops (`S2d` 100ms tick, `0x40` handshakes,
    /// `PeerDirectory` sync) NEVER re-decode `historical_rosters` from SQLite while tip height is unchanged!
    pub(in crate::p2p) fn active_roster_ids(&mut self) -> Arc<BTreeSet<NodeId>> {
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

    pub(in crate::p2p) fn record_committee_stderr_preview(
        &mut self,
        tx_cid: Hash32,
        raw_error: &str,
    ) {
        if let Some(sanitized) = self.committee_stderr_previews.record(tx_cid, raw_error)
            && let Some(tracked) = self.rpc_tracked.get_mut(&tx_cid)
        {
            tracked.stderr_preview = Some(sanitized);
        }
    }
}

pub(in crate::p2p) struct NodeInner {
    pub(in crate::p2p) node_id: NodeId,
    pub(in crate::p2p) endpoint_id: EndpointId,
    pub(in crate::p2p) network: Network,
    pub(in crate::p2p) genesis_hash: Hash32,
    pub(in crate::p2p) is_archive: bool,
    pub(in crate::p2p) data_dir: Option<PathBuf>,
    /// Exclusive OS kernel lock on `<data_dir>/.lemmarium.lock` held for the full lifetime of
    /// `LiveP2pNode` and all background tasks (`#06`).
    pub(in crate::p2p) _dir_lock: Option<DataDirLock>,
    pub(in crate::p2p) auth_keypair: AuthKeypair,
    pub(in crate::p2p) bls_secret: BlsSecretKey,
    pub(in crate::p2p) byzantine: ByzantineMode,
    pub(in crate::p2p) verifier: Arc<dyn ProofVerifier>,
    pub(in crate::p2p) udp_lookup: Option<MemoryLookup>,
    /// Static operator-configured bootstrap addresses seeded from `P2pTransportMode::Udp { static_lookup, .. }`
    /// so `#14` `MemoryLookup::set_endpoint_info` replacement and `#13` non-roster pruning preserve them.
    pub(in crate::p2p) static_bootstrap_addrs: StdMutex<BTreeMap<EndpointId, BTreeSet<SocketAddr>>>,
    pub(in crate::p2p) round_timeout: Duration,
    pub(in crate::p2p) block_interval: Duration,
    pub(in crate::p2p) auto_produce_blocks: bool,
    pub(in crate::p2p) max_auto_height: AtomicU64,
    pub(in crate::p2p) endpoint: Endpoint,
    pub(in crate::p2p) gossip_blk_tx: GossipSender,
    pub(in crate::p2p) gossip_tx_tx: GossipSender,
    pub(in crate::p2p) core: StdMutex<NodeCore>,
    pub(in crate::p2p) peers: RwLock<HashMap<NodeId, PeerSession>>,
    pub(in crate::p2p) known_endpoints: RwLock<HashMap<NodeId, EndpointId>>,
    pub(in crate::p2p) event_tx: broadcast::Sender<crate::p2p::rpc_bridge::NodeEvent>,
    /// Dedicated finalized-header broadcast channel (`P3C-10`, capacity `2048`) isolated from high-volume `TxStatus` bursts.
    pub(in crate::p2p) header_event_tx: broadcast::Sender<crate::p2p::rpc_bridge::NodeEvent>,
    /// Bounded concurrency semaphore for `spawn_blocking(verifier.verify)` (`F-09`).
    pub(in crate::p2p) verify_sem: Arc<Semaphore>,
    /// Singleflight deduplication map for in-flight `ProofVerifier::verify` calls keyed by `tx_cid`,
    /// preventing escalated `attempt = 1 / 2` proposals from spawning duplicate Lean sandboxes while
    /// `attempt = 0` is still verifying the exact same `tx_cid`.
    pub(in crate::p2p) in_flight_verifications: StdMutex<HashMap<Hash32, InFlightVerifyRx>>,
    /// Bounded background worker queue cap for inbound `0x50 COMMITTEE_PROPOSE` (`R2A-05`).
    pub(in crate::p2p) committee_queue_sem: Arc<Semaphore>,
    /// Pre-handshake inbound accept concurrency cap (`64`, `R2A-02`).
    pub(in crate::p2p) handshake_sem: Arc<Semaphore>,
    /// Isolated unbonded pre-handshake concurrency cap (`16` of `64`, permanently reserving `>= 48`
    /// slots for known on-chain Roster endpoints, `R3A-02`).
    pub(in crate::p2p) unbonded_handshake_sem: Arc<Semaphore>,
    /// Per-`EndpointId` concurrent in-flight handshake counter (`<= 2`, `R3A-02`).
    pub(in crate::p2p) active_handshakes_by_ep: StdMutex<BTreeMap<EndpointId, usize>>,
    /// Roster global inbound wire frame byte-budget semaphore (`112 MiB`, `1 KiB` permits, `R2A-03`).
    pub(in crate::p2p) inbound_bytes_sem: Arc<Semaphore>,
    /// Isolated unbonded global inbound wire frame byte-budget semaphore (`16 MiB`, `1 KiB` permits, `R2A-03`).
    pub(in crate::p2p) unbonded_inbound_bytes_sem: Arc<Semaphore>,
    /// Concurrency cap for inbound `/lemmarium/peerdir/1` requests (`F-15`).
    pub(in crate::p2p) peer_dir_sem: Arc<Semaphore>,
    /// Isolated unbonded concurrency cap for `/lemmarium/peerdir/1` (`2` of `8`, `R2A-07`).
    pub(in crate::p2p) unbonded_peer_dir_sem: Arc<Semaphore>,
    /// Bounded concurrency cap for witness-only `0x65 WANT_PROPOSAL` uploads (`R2A-08`).
    pub(in crate::p2p) proposal_upload_sem: Arc<Semaphore>,
    /// Roster & unbonded upload isolation for `0x70 WANT_TX_RECORD` (`R2A-08`).
    pub(in crate::p2p) tx_rec_upload_roster_sem: Arc<Semaphore>,
    pub(in crate::p2p) tx_rec_upload_unbonded_sem: Arc<Semaphore>,
    pub(in crate::p2p) active_tx_rec_upload_peers: StdMutex<BTreeMap<NodeId, usize>>,
    /// Roster & unbonded upload isolation for `0x72 WANT_SOURCE` (`R2A-08`).
    pub(in crate::p2p) source_upload_roster_sem: Arc<Semaphore>,
    pub(in crate::p2p) source_upload_unbonded_sem: Arc<Semaphore>,
    pub(in crate::p2p) active_source_upload_peers: StdMutex<BTreeMap<NodeId, usize>>,
    pub(in crate::p2p) shard_upload_sem: Arc<Semaphore>,
    /// Cap unbonded peers to `2` of the `8` shard upload slots so `>= 6` stay reserved for on-chain `Roster` peers (`F-17`).
    pub(in crate::p2p) unbonded_shard_upload_sem: Arc<Semaphore>,
    /// Per-peer upload fairness guard (`<= MAX_SHARD_UPLOAD_PER_PEER` concurrent `WantShard` uploads
    /// per remote peer so 1-2 slow high-RTT peers can never monopolize all upload slots!).
    pub(in crate::p2p) active_shard_upload_peers: StdMutex<BTreeMap<NodeId, usize>>,
    pub(in crate::p2p) shard_push_sem: Arc<Semaphore>,
    pub(in crate::p2p) block_sync_sem: Arc<Semaphore>,
    /// Dedicated `0x74 WANT_BLOCK` upload slots reserved for on-chain `Roster` peers (`F-17`).
    pub(in crate::p2p) roster_block_sync_sem: Arc<Semaphore>,
    /// Coalescing flag preventing `0x7A(HAVE)` floods from spawning unbounded pull ticks (`F-17`).
    pub(in crate::p2p) s2d_pull_scheduled: AtomicBool,
    pub(in crate::p2p) sync_in_flight: AtomicBool,
    /// Coalesced recheck flag set when a future `0x82` or `has_more` arrives while `0x74` sync is already running.
    pub(in crate::p2p) sync_recheck_needed: AtomicBool,
    /// AIMD adaptive `0x74 WANT_BLOCK` lagging catch-up page size (`4..=64` blocks/page):
    /// starts conservatively at `16`, ramps `16 -> 32 -> 64` on fast links (`<= 2.5s`/page),
    /// and halves (`-> 8 -> 4`) on slow/lossy links (`>= 7s` or timeout) without stalling.
    pub(in crate::p2p) sync_page_size: AtomicU16,
    pub(in crate::p2p) da_retry_in_flight: AtomicBool,
    pub(in crate::p2p) archive_seal_in_flight: AtomicBool,
    pub(in crate::p2p) archive_audit_in_flight: AtomicBool,
    pub(in crate::p2p) confirm_notify: Arc<Notify>,
    pub(in crate::p2p) metrics: NodeMetrics,
    pub(in crate::p2p) stopped: AtomicBool,
    pub(in crate::p2p) nonce_counter: AtomicU64,
    /// Optional test-only fixed committee escalation timeout in milliseconds (`0` = use SPEC-01 §3.2
    /// dynamic `attempt_timeout_sec` formula based on `cu_declared` and `tx_inclusion_window_blocks`).
    pub(in crate::p2p) committee_attempt_timeout_override_ms: AtomicU64,
    /// Enable automatic dispute review panel execution (`0x02 -> 0x55 -> 0x56`; default `true`).
    pub(in crate::p2p) auto_review_disputes: AtomicBool,
    /// Currently executing background review evaluations keyed by `(case_id, panel_height, panel_epoch)`.
    pub(in crate::p2p) review_in_flight: StdMutex<BTreeSet<(Hash32, u64, u32)>>,
    /// Already-voted review panel epochs keyed by `(case_id, panel_height, panel_epoch)` (pruned when resolved/superseded).
    pub(in crate::p2p) review_voted_epochs: StdMutex<BTreeSet<(Hash32, u64, u32)>>,
    /// Optional Devnet-only fault-injection marker (strictly `None` by default; fail-closed on Testnet/Mainnet).
    /// When set on a Devnet node, fast-path `0x50` committee verification treats `0x01` sources containing
    /// this marker as a synthetic/substituted `PASS` while keeping raw bytes untouched in Archive DA —
    /// NEVER consulted inside the automatic dispute review panel worker!
    pub(in crate::p2p) devnet_fault_pass_marker: StdMutex<Option<String>>,
}

/// Handle to a running async `LiveP2pNode` over real `iroh 1.7.0` QUIC BBRv3.
pub struct LiveP2pNode {
    pub(in crate::p2p) inner: Arc<NodeInner>,
    pub(in crate::p2p) router: Router,
    pub(in crate::p2p) gossip_blk: Gossip,
    pub(in crate::p2p) gossip_tx: Gossip,
    pub(in crate::p2p) tasks: Vec<tokio::task::JoinHandle<()>>,
}
