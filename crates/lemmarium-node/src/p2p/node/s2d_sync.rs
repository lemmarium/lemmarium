//! S2d RS-FEC block dissemination (`0x82/0x79/0x7A`), rarest-first shard pull & fallback,
//! and `0x74/0x75` paginated block sync (genesis + tail catch-up).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::EndpointId;
use iroh::endpoint::{Connection, PathId, SendStream};
use lemmarium_crypto::{AuthPubKey, Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor};
use lemmarium_protocol::executor::{
    BlockHistoryView, apply_block, bft_quorum_for_roster, select_witnesses,
};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry};
use lemmarium_protocol::types::{
    Block, BlockFinalizedAnnounce, BlockHeader, BlockResponse, BlockShardPush, BlockShardSync,
    FinalityCert, StreamStatus, TAG_BLOCK_FINALIZED_ANNOUNCE, TAG_BLOCK_RESPONSE,
    TAG_BLOCK_SHARD_PUSH, TAG_BLOCK_SHARD_SYNC, TAG_WANT_BLOCK, Vote, WantBlock,
};

use crate::archive::decode_genesis_goals_zstd;
use crate::bft::{BftEngine, BftStep};
use crate::p2p::s2d::{
    AnnounceOutcome, MAX_SHARD_UPLOAD_PER_PEER, ShardIngestOutcome, build_announce_and_shards,
    full_shard_bitmask, verify_announce,
};
use crate::p2p::wire::{
    DEFAULT_STREAM_IO_TIMEOUT, WireIoError, read_frame_expected_tag, read_status,
    read_status_and_frame, write_status, write_status_and_frame, write_status_and_frame_timeout,
    write_typed_frame, write_typed_frame_timeout,
};

use super::archive_da::{
    ensure_missing_tx_records, resolve_records_for_body, spawn_post_commit_archive_tasks,
};
use super::bft_driver::{
    finalize_and_commit_block, make_bft_config_for_height, resolve_effective_pre_roster,
};
use super::wire_server::{
    get_or_connect_peer, is_on_chain_roster_peer, remove_peer_if_matching, send_one_way_typed,
    send_one_way_typed_timeout,
};
use super::{ByzantineMode, LiveP2pNode, NodeCore, NodeInner};

/// Explicit machine-readable outcome for paginated `0x74/0x75` tail and genesis block sync (`#17`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    Advanced {
        from: u64,
        to: u64,
        reached_peer_tip: bool,
    },
    UpToDate {
        height: u64,
    },
    NoPeersAvailable {
        height: u64,
    },
    AllPeersBusyOrFailed {
        height: u64,
        last_error: String,
    },
}

/// Overall bounded deadline for a single coalesced `S2d` 1-block `0x74` fallback task (`#19`).
const S2D_FALLBACK_TOTAL_DEADLINE: Duration = Duration::from_secs(12);
/// Per-peer response read timeout during targeted `S2d` 1-block `0x74` fallback (`#19`).
const S2D_FALLBACK_PEER_RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default per-peer response read timeout for regular paginated `0x74` block sync.
const DEFAULT_BLOCK_SYNC_RESPONSE_TIMEOUT: Duration = Duration::from_secs(25);

/// RAII Drop guard ensuring `s2d.fallback_in_flight` for `height` is always cleared on any exit
/// path (commit, early-exit already committed, timeout, cancellation, or panic) (`#19`).
struct FallbackInFlightGuard {
    node: Arc<NodeInner>,
    height: u64,
}

impl FallbackInFlightGuard {
    fn new(node: Arc<NodeInner>, height: u64) -> Self {
        Self { node, height }
    }
}

impl Drop for FallbackInFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut core) = self.node.core.lock() {
            core.s2d.mark_fallback_finished(self.height);
        }
    }
}

fn active_roster_ids_locked(core: &mut NodeCore) -> Arc<BTreeSet<NodeId>> {
    core.active_roster_ids()
}

fn is_roster_peer_locked(core: &mut NodeCore, peer: &NodeId) -> bool {
    core.active_roster_ids().contains(peer)
}

fn rank_peers_for_pull_locked(
    core: &mut NodeCore,
    candidates: &[NodeId],
    now: Instant,
) -> Vec<NodeId> {
    let roster = active_roster_ids_locked(core);
    core.peer_scores.rank_peers_for_pull(candidates, &roster, now)
}

async fn peer_endpoint_id_hint(node: &NodeInner, peer: &NodeId) -> Option<EndpointId> {
    if let Some(ep) = node
        .peers
        .read()
        .await
        .get(peer)
        .map(|sess| sess.conn.remote_id())
    {
        return Some(ep);
    }
    node.known_endpoints.read().await.get(peer).copied()
}

fn is_timeout_error_msg(msg: &str) -> bool {
    msg.contains("Timeout") || msg.contains("timeout")
}

fn is_already_accounted_connect_err(msg: &str) -> bool {
    msg.contains("cooldown") || msg.contains("hard-banned") || is_timeout_error_msg(msg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShardIngestError {
    /// Benign race/ordering mismatch (e.g. shard arrived before `0x82` announce or transient
    /// missing lookback state) — NEVER triggers a protocol-violation hard ban.
    Benign(StreamStatus),
    /// Peer pushed a shard for a future height (`> latest_height + 1`) — trigger lagging `0x74`
    /// catch-up without penalizing the honest ahead peer!
    HeightAhead,
    /// Verified cryptographic, envelope-mismatch, or shard-hash/RS-poisoning violation.
    ProtocolViolation(StreamStatus),
}

impl ShardIngestError {
    fn status(self) -> StreamStatus {
        match self {
            Self::Benign(st) | Self::ProtocolViolation(st) => st,
            Self::HeightAhead => StreamStatus::NotFound,
        }
    }
}

fn record_peer_io_error(node: &NodeInner, peer: NodeId, is_timeout: bool, now: Instant) {
    let mut core = node.core.lock().unwrap();
    let is_roster = is_roster_peer_locked(&mut core, &peer);
    if is_timeout {
        core.peer_scores.record_timeout(peer, is_roster, now);
    } else {
        core.peer_scores
            .record_disconnect_or_dead(peer, is_roster, now);
    }
}

fn record_peer_violation(
    node: &NodeInner,
    peer: NodeId,
    remote_ep: Option<EndpointId>,
    now: Instant,
) {
    let mut core = node.core.lock().unwrap();
    let is_roster = is_roster_peer_locked(&mut core, &peer);
    core.peer_scores
        .record_protocol_violation(peer, remote_ep, is_roster, now);
}

fn validate_genesis_page_response(
    resp: &BlockResponse,
    expected_genesis_hash: &Hash32,
) -> Result<(), String> {
    if !resp.blocks.is_empty() || !resp.has_more {
        return Err(
            "peer violated 0x75 genesis-only page invariant (blocks must be empty, has_more=true)"
                .into(),
        );
    }
    let Some(gen_cbor) = resp.genesis_cbor.as_deref() else {
        return Err("0x75 genesis page missing genesis_cbor".into());
    };
    let parsed_gen = GenesisConfig::decode_canonical(gen_cbor).map_err(|e| e.to_string())?;
    if parsed_gen.genesis_hash() != *expected_genesis_hash {
        return Err("0x75 genesis_cbor hash mismatch".into());
    }
    // F-24 + #39: Strictly verify `genesis_goals_zstd` decodes via the dedicated
    // SPEC-01:707 codec (`<= 1 MiB` compressed, `<= 16 MiB` raw) to a sorted
    // `GenesisGoalEntry` list whose Merkle root matches `parsed_gen.genesis_goals_merkle_root`!
    let goals_vec: Vec<GenesisGoalEntry> = if let Some(goals_zstd) =
        resp.genesis_goals_zstd.as_deref()
        && !goals_zstd.is_empty()
    {
        let goals_raw = decode_genesis_goals_zstd(goals_zstd)
            .map_err(|e| format!("invalid genesis_goals_zstd: {e}"))?;
        let cval = decode_strict_cbor(&goals_raw)
            .map_err(|e| format!("invalid genesis_goals CBOR: {e}"))?;
        let arr = cval
            .as_array()
            .map_err(|e| format!("genesis_goals not CBOR array: {e}"))?;
        let mut parsed_goals = Vec::with_capacity(arr.len());
        for item in arr {
            parsed_goals.push(
                GenesisGoalEntry::from_cbor(item)
                    .map_err(|e| format!("invalid GenesisGoalEntry: {e}"))?,
            );
        }
        parsed_goals
    } else {
        Vec::new()
    };
    for w in goals_vec.windows(2) {
        if w[0].goal_id.as_bytes() >= w[1].goal_id.as_bytes() {
            return Err("0x75 genesis_goals not strictly sorted ascending by goal_id".into());
        }
    }
    let encoded_goals: Vec<(Vec<u8>, Vec<u8>)> = goals_vec
        .iter()
        .map(|g| (g.goal_id.as_bytes().to_vec(), g.encode_canonical()))
        .collect();
    let goal_refs: Vec<(&[u8], &[u8])> = encoded_goals
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    if merkle_root(&goal_refs) != parsed_gen.genesis_goals_merkle_root {
        return Err("0x75 genesis_goals_merkle_root mismatch".into());
    }
    Ok(())
}

impl LiveP2pNode {
    /// Return `NodeId`s of currently connected, live (non-closed) `/lemmarium/wire/1` peers.
    pub async fn connected_peers(&self) -> Vec<NodeId> {
        let guard = self.inner.peers.read().await;
        let mut out: Vec<NodeId> = guard
            .iter()
            .filter(|(_, sess)| sess.conn.close_reason().is_none())
            .map(|(&id, _)| id)
            .collect();
        out.sort();
        out
    }

    /// Full zero-trust sync from Genesis (`--sync-mode=full`, `SPEC-03 §2.4 & §4.1`) returning an
    /// explicit [`SyncOutcome`] (`#17`):
    /// 1. Ranks candidate peers via `PeerScoreTable`, pulls & verifies the `0x74(want_genesis = true)`
    ///    genesis-only page (`blocks == []`, `has_more == true`), falling back across all healthy
    ///    candidates if an earlier peer serves a corrupt/invalid genesis page.
    /// 2. Paginates `0x74/0x75` (`want_genesis = false`) + `0x70/0x71` missing `TxExecutionRecord`s
    ///    all the way to peer tip, distinguishing `Advanced`, `UpToDate`, `NoPeersAvailable`, and
    ///    `AllPeersBusyOrFailed`.
    pub async fn sync_from_genesis_full_detailed(
        &self,
        peers: &[NodeId],
    ) -> Result<SyncOutcome, String> {
        let start_h = self.latest_height();
        let candidates: Vec<NodeId> = peers
            .iter()
            .copied()
            .filter(|&p| p != self.inner.node_id)
            .collect();
        if candidates.is_empty() {
            return Ok(SyncOutcome::NoPeersAvailable { height: start_h });
        }

        // Step 1: Verify `want_genesis = true` genesis-only page contract (`N02`, `#17`).
        // Loop through ALL ranked candidate peers so a single corrupt peer never aborts fallback
        // to healthy peers!
        let mut genesis_verified = false;
        let mut last_err: Option<String> = None;
        for attempt in 0..5u32 {
            let now = Instant::now();
            let ranked = {
                let mut core = self.inner.core.lock().unwrap();
                rank_peers_for_pull_locked(&mut core, &candidates, now)
            };
            if ranked.is_empty() {
                last_err.get_or_insert_with(|| "all candidate peers are hard-banned".into());
                break;
            }
            let mut saw_busy = false;
            for &p in &ranked {
                let req = WantBlock {
                    from_block: 0,
                    max_count: 1,
                    want_genesis: true,
                };
                let req_started = Instant::now();
                match self.request_blocks_from_peer(p, req).await {
                    Ok(Ok(resp)) => match validate_genesis_page_response(&resp, &self.inner.genesis_hash)
                    {
                        Ok(()) => {
                            let rtt_ms = req_started.elapsed().as_secs_f64() * 1000.0;
                            let mut core = self.inner.core.lock().unwrap();
                            let is_roster = is_roster_peer_locked(&mut core, &p);
                            core.peer_scores.record_block_delivered(
                                p,
                                is_roster,
                                Some(rtt_ms),
                                Instant::now(),
                            );
                            genesis_verified = true;
                            break;
                        }
                        Err(reason) => {
                            let remote_ep = peer_endpoint_id_hint(&self.inner, &p).await;
                            record_peer_violation(&self.inner, p, remote_ep, Instant::now());
                            last_err = Some(format!(
                                "peer {} invalid genesis page: {reason}",
                                hex::encode(&p[..4])
                            ));
                            continue;
                        }
                    },
                    Ok(Err(StreamStatus::BusyOrFull)) => {
                        saw_busy = true;
                        last_err = Some(format!(
                            "peer {} busy on 0x74 genesis page",
                            hex::encode(&p[..4])
                        ));
                    }
                    Ok(Err(status)) => {
                        last_err = Some(format!(
                            "peer {} returned {status:?} for 0x74 genesis page",
                            hex::encode(&p[..4])
                        ));
                    }
                    Err(io_err) => {
                        if !is_already_accounted_connect_err(&io_err) {
                            record_peer_io_error(
                                &self.inner,
                                p,
                                is_timeout_error_msg(&io_err),
                                Instant::now(),
                            );
                        }
                        last_err = Some(format!(
                            "peer {} genesis page request failed: {io_err}",
                            hex::encode(&p[..4])
                        ));
                    }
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
            return Err(last_err
                .unwrap_or_else(|| "failed to fetch verified genesis page from any peer".into()));
        }

        // Step 2: Paginated `0x74/0x75` + `0x70/0x71` catch-up until no peer has further blocks
        Ok(self.sync_blocks_tail_detailed(&candidates).await)
    }

    /// Full zero-trust sync from Genesis (`--sync-mode=full`, `SPEC-03 §2.4 & §4.1`):
    /// 1. Pulls & verifies the `0x74(want_genesis = true)` genesis-only page (`blocks == []`, `has_more == true`)
    ///    across all ranked candidate peers (falling back past corrupt peers, `#17`).
    /// 2. Paginates `0x74/0x75` (`want_genesis = false`) + `0x70/0x71` missing `TxExecutionRecord`s
    ///    all the way to peer tip, verifying every `FinalityCert` & 4 JMT roots!
    pub async fn sync_from_genesis_full(&self, peers: &[NodeId]) -> Result<u64, String> {
        match self.sync_from_genesis_full_detailed(peers).await? {
            SyncOutcome::Advanced { to, .. } => Ok(to),
            SyncOutcome::UpToDate { height } => Ok(height),
            SyncOutcome::NoPeersAvailable { height } => {
                Err(format!("no peers available for full genesis sync (height={height})"))
            }
            SyncOutcome::AllPeersBusyOrFailed { height, last_error } => Err(format!(
                "all peers busy or failed during full genesis sync (height={height}): {last_error}"
            )),
        }
    }

    /// Paginated tail block catch-up (`0x74/0x75` `want_genesis = false` + `0x70/0x71` missing
    /// `TxExecutionRecord`s) from `latest_height() + 1` to peer tip, returning an explicit
    /// machine-readable [`SyncOutcome`] (`#17`).
    pub async fn sync_blocks_tail_detailed(&self, peers: &[NodeId]) -> SyncOutcome {
        let start_h = self.latest_height();
        let candidates: Vec<NodeId> = peers
            .iter()
            .copied()
            .filter(|&p| p != self.inner.node_id)
            .collect();
        if candidates.is_empty() {
            return SyncOutcome::NoPeersAvailable { height: start_h };
        }

        let mut busy_retries = 0u32;
        let mut last_error: Option<String> = None;
        let mut saw_up_to_date = false;

        loop {
            let before = self.latest_height();
            let report = pull_blocks_via_0x74_with_options(
                self.inner.clone(),
                &candidates,
                before + 1,
                16,
                PullBlocksOptions::default(),
            )
            .await;
            let after = self.latest_height();
            if after > before {
                busy_retries = 0;
                saw_up_to_date = false;
                last_error = None;
                continue;
            }
            match report.status {
                PullBlocksStatus::Committed | PullBlocksStatus::AlreadyCommitted => {
                    busy_retries = 0;
                    saw_up_to_date = false;
                    last_error = None;
                    if after > before {
                        continue;
                    }
                    break;
                }
                PullBlocksStatus::UpToDate => {
                    saw_up_to_date = true;
                    break;
                }
                PullBlocksStatus::Busy => {
                    last_error = report.last_error;
                    if busy_retries < 5 {
                        busy_retries += 1;
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        continue;
                    }
                    break;
                }
                PullBlocksStatus::Failed => {
                    last_error = report.last_error;
                    break;
                }
            }
        }

        let end_h = self.latest_height();
        let known_tip = self.inner.core.lock().unwrap().max_seen_peer_height;
        if saw_up_to_date && end_h < known_tip {
            let err = format!(
                "no peer served block {} (known roster tip is {known_tip})",
                end_h + 1
            );
            if end_h > start_h {
                SyncOutcome::Advanced {
                    from: start_h,
                    to: end_h,
                    reached_peer_tip: false,
                }
            } else {
                SyncOutcome::AllPeersBusyOrFailed {
                    height: end_h,
                    last_error: err,
                }
            }
        } else if end_h > start_h {
            SyncOutcome::Advanced {
                from: start_h,
                to: end_h,
                reached_peer_tip: saw_up_to_date,
            }
        } else if saw_up_to_date {
            SyncOutcome::UpToDate { height: end_h }
        } else {
            SyncOutcome::AllPeersBusyOrFailed {
                height: end_h,
                last_error: last_error
                    .unwrap_or_else(|| "all peers busy or failed during 0x74 block sync".into()),
            }
        }
    }

    /// Paginated tail block catch-up (`0x74/0x75` `want_genesis = false` + `0x70/0x71` missing
    /// `TxExecutionRecord`s) from `latest_height() + 1` to peer tip. Used after trusted checkpoint
    /// snapshot import (`--trusted-checkpoint`) and as Step 2 of full genesis sync.
    pub async fn sync_blocks_tail(&self, peers: &[NodeId]) -> Result<u64, String> {
        match self.sync_blocks_tail_detailed(peers).await {
            SyncOutcome::Advanced { to, .. } => Ok(to),
            SyncOutcome::UpToDate { height } => Ok(height),
            SyncOutcome::NoPeersAvailable { height } => {
                Err(format!("no peers available for tail block sync (height={height})"))
            }
            SyncOutcome::AllPeersBusyOrFailed { height, last_error } => Err(format!(
                "all peers busy or failed during tail block sync (height={height}): {last_error}"
            )),
        }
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
                self.inner
                    .metrics
                    .blocks_committed
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        announce_and_seed_s2d(self.inner.clone(), block).await;
        Ok(())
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
                {
                    let mut core = self.inner.core.lock().unwrap();
                    let tip = core.store.latest_height();
                    for blk in &resp.blocks {
                        let h = blk.header.block_height;
                        if h >= 1 && h <= tip {
                            detect_and_halt_on_conflicting_committed_finality(
                                &self.inner,
                                &mut core,
                                &blk.header,
                                &blk.finality_cert,
                            );
                        }
                    }
                }
                Ok(Ok(resp))
            }
            Err(status) => Ok(Err(status)),
        }
    }
}

pub(super) async fn handle_want_block_0x74(
    node: &NodeInner,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(req) = WantBlock::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    // F-17: Reserve dedicated `roster_block_sync_sem` permits for on-chain `Roster` peers
    // so unbonded Sybils can never starve validators/checkers/archives on `0x74`!
    let is_roster = is_on_chain_roster_peer(node, &peer_node_id);
    let sync_sem = if is_roster {
        node.roster_block_sync_sem.clone()
    } else {
        node.block_sync_sem.clone()
    };
    let Ok(_permit) = sync_sem.try_acquire_owned() else {
        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
        let _ = send.finish();
        return;
    };
    let resp_opt = build_block_response(node, &req);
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
                // Hold permit until peer ACKs FIN: `15s` for on-chain Roster peers (prevents `noq`
                // send_window multi-block bufferbloat pileup on 40 Mbps lossy WAN links!) vs `3s`
                // for unbonded peers (`F-17` prevents slow-reader slot pinning).
                let ack_wait = if is_roster {
                    Duration::from_secs(15)
                } else {
                    Duration::from_secs(3)
                };
                let _ = tokio::time::timeout(ack_wait, send.stopped()).await;
                return;
            }
        }
        None => {
            let _ = write_status(&mut send, StreamStatus::NotFound).await;
        }
    }
    let _ = send.finish();
}

pub(super) async fn handle_shard_push_0x79(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    push: BlockShardPush,
    mut send: SendStream,
) {
    let outcome = ingest_shard_push_verified(&node, peer_node_id, &push);
    match outcome {
        Ok(res) => {
            if matches!(
                res,
                ShardIngestOutcome::StoredNew { .. } | ShardIngestOutcome::Reconstructed { .. }
            ) {
                let mut core = node.core.lock().unwrap();
                let is_roster = is_roster_peer_locked(&mut core, &peer_node_id);
                core.peer_scores
                    .record_shard_delivered(peer_node_id, is_roster, None, Instant::now());
            }
            let _ = write_status(&mut send, StreamStatus::Ok).await;
            let _ = send.finish();
            post_process_shard_ingest(node, peer_node_id, push, res, true).await;
        }
        Err(err) => {
            let status = err.status();
            match err {
                ShardIngestError::ProtocolViolation(_) => {
                    node.metrics
                        .shards_rejected_invalid
                        .fetch_add(1, Ordering::Relaxed);
                    let remote_ep = peer_endpoint_id_hint(&node, &peer_node_id).await;
                    record_peer_violation(&node, peer_node_id, remote_ep, Instant::now());
                }
                ShardIngestError::HeightAhead => {
                    node.sync_recheck_needed.store(true, Ordering::Release);
                    spawn_lagging_block_sync_if_idle(node.clone());
                }
                ShardIngestError::Benign(_) => {}
            }
            let _ = write_status(&mut send, status).await;
            let _ = send.finish();
        }
    }
}

pub(super) async fn handle_want_shard_0x7a(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(sync_msg) = BlockShardSync::from_cbor(val) else {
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
            // F-17: Reject spoofed far-future `HAVE` frames (`height == 0 || height > latest_height + 2`)
            // and coalesce pull ticks via `s2d_pull_scheduled` CAS!
            // F-16: Bonded on-chain `Roster` peers advertising `HAVE` within `[latest+1, latest+2]`
            // may safely advance `max_seen_peer_height` so recovering nodes never stall behind a tip block.
            let is_roster = is_on_chain_roster_peer(&node, &peer_node_id);
            let (valid_height, trigger_pull) = {
                let mut core = node.core.lock().unwrap();
                let latest = core.store.latest_height();
                if block_height == 0 || block_height > latest.saturating_add(2) {
                    (false, false)
                } else {
                    if is_roster {
                        core.max_seen_peer_height = core.max_seen_peer_height.max(block_height);
                    }
                    core.s2d
                        .on_peer_have(peer_node_id, block_height, header_hash, have_bitmask);
                    (true, core.s2d.has_active_inflight())
                }
            };
            let _ = write_status(
                &mut send,
                if valid_height {
                    StreamStatus::Ok
                } else {
                    StreamStatus::InvalidMsg
                },
            )
            .await;
            let _ = send.finish();
            if trigger_pull
                && node
                    .s2d_pull_scheduled
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                let node_c = node.clone();
                tokio::spawn(async move {
                    run_s2d_pull_and_fallback_tick(node_c.clone()).await;
                    node_c.s2d_pull_scheduled.store(false, Ordering::Release);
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

            // F-17: Cap unbonded peers to at most 2 of 8 shard upload slots so `>= 6` slots are
            // always reserved for on-chain `Roster` peers!
            let _unbonded_permit = if !is_on_chain_roster_peer(&node, &peer_node_id) {
                match node.unbonded_shard_upload_sem.clone().try_acquire_owned() {
                    Ok(p) => Some(p),
                    Err(_) => {
                        node.metrics
                            .shard_upload_busy_replies
                            .fetch_add(1, Ordering::Relaxed);
                        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
                        let _ = send.finish();
                        return;
                    }
                }
            } else {
                None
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
            if write_status_and_frame(&mut send, TAG_BLOCK_SHARD_PUSH, push.encode_canonical())
                .await
                .is_ok()
            {
                let _ = send.finish();
                // F-17: Hold permits until peer ACKs FIN, capped at `<= 3s`.
                let _ = tokio::time::timeout(Duration::from_secs(3), send.stopped()).await;
                return;
            }
            let _ = send.finish();
        }
    }
}

/// Wave-1 S2d announcement (`0x82` on `TopicId_blk`) + striped `0x79` shard push to direct peers.
pub(super) async fn announce_and_seed_s2d(node: Arc<NodeInner>, block: Block) {
    let h = block.header.block_height;
    let hh = block.header.header_hash();
    let (ctx, is_witness_for_h) = {
        let core = node.core.lock().unwrap();
        let ctx = core.store.active_chain_hash(h);
        // F-13: Use recovery-aware effective pre-roster so recovery-block witnesses seed S2d!
        let roster = resolve_effective_pre_roster(&core.store, h);
        let meta = h.checked_sub(1).and_then(|hp| core.store.block_meta(hp));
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

    // For `<= 2 KiB` inline fast-path blocks, `0x82` already carries `inline_body_opt` — skip shard striping.
    if ann.inline_body_opt.is_some() {
        return;
    }

    // 2. Wave-1 striped `0x79` shard seeding to all connected peers (round-robin stripe!)
    let peers: Vec<NodeId> = node.peers.read().await.keys().copied().collect();
    if peers.is_empty() {
        return;
    }
    let full_mask = full_shard_bitmask(shards.len());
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
                        remove_peer_if_matching(&node_c, &target, conn.stable_id()).await;
                    }
                }
                if !ok
                    && backup_target != target
                    && let Ok(conn2) =
                        get_or_connect_peer(node_c.clone(), backup_target, None).await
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

pub(super) async fn handle_block_announce_0x82(node: Arc<NodeInner>, bytes: &[u8]) {
    if bytes.is_empty() || bytes[0] != TAG_BLOCK_FINALIZED_ANNOUNCE {
        return;
    }
    let Ok(ann) = BlockFinalizedAnnounce::decode_canonical(&bytes[1..]) else {
        return;
    };
    let h = ann.header.block_height;
    let outcome = verify_and_register_announce(&node, ann);
    match outcome {
        Ok(AnnounceOutcome::ReconstructedInline { block, .. }) => {
            {
                let mut core = node.core.lock().unwrap();
                core.max_seen_peer_height = core.max_seen_peer_height.max(h);
            }
            if !block.body.executed_tx_refs.is_empty() {
                let peers: Vec<NodeId> = node.peers.read().await.keys().copied().collect();
                ensure_missing_tx_records(node.clone(), &block.body.executed_tx_refs, peers).await;
            }
            // F-02 + F-03: Single-pass `on_finalized_block` + `apply_block` + atomic commit!
            let next_h = block.header.block_height + 1;
            if finalize_and_commit_block(&node, &block) {
                spawn_post_commit_archive_tasks(&node, next_h);
            }
        }
        Ok(AnnounceOutcome::Registered { .. }) => {
            let mut core = node.core.lock().unwrap();
            core.max_seen_peer_height = core.max_seen_peer_height.max(h);
        }
        Ok(AnnounceOutcome::AlreadyCompleted | AnnounceOutcome::ShardSetCapReached) => {}
        Err("height_ahead_need_sync") => {
            // F-16 / R2A-11: NEVER bump `max_seen_peer_height` from an unverified future announce,
            // and coalesce lagging `0x74` catch-up behind `sync_in_flight` + `sync_recheck_needed`
            // with post-release recheck so a future `0x82` arriving mid-sync never loses its wakeup!
            node.sync_recheck_needed.store(true, Ordering::Release);
            spawn_lagging_block_sync_if_idle(node);
        }
        Err(_) => {
            node.metrics
                .shards_rejected_invalid
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// #20: Cryptographically verify an inbound `(header, finality_cert)` targeting an already-committed
/// height `1 <= h <= core.store.latest_height()` when `incoming_header_hash != local_meta.header_hash`.
///
/// - Normal duplicate/replay (`incoming_header_hash == local_meta.header_hash`): returns `false`.
/// - Missing historical lookback state OR forged/insufficient `FinalityCert`: ignored (`false`),
///   NEVER halting on unverified claims.
/// - Valid conflicting `FinalityCert` (`orig_round <= fc.round`, `>= quorum` distinct strictly
///   sorted valid witness precommits against historical `resolve_effective_pre_roster(h)`):
///   transitions `core.bft` to `SafetyHalted`, logs `[CRITICAL][SAFETY_HALT]`, and returns `true`.
fn detect_and_halt_on_conflicting_committed_finality(
    node: &NodeInner,
    core: &mut NodeCore,
    header: &BlockHeader,
    fc: &FinalityCert,
) -> bool {
    let h = header.block_height;
    if h == 0 || h > core.store.latest_height() {
        return false;
    }
    let Some(local_meta) = core.store.block_meta(h) else {
        return false;
    };
    let incoming_header_hash = header.header_hash();
    if incoming_header_hash == local_meta.header_hash {
        return false;
    }
    if header.orig_round > fc.round {
        return false;
    }
    let Some(roster) = resolve_effective_pre_roster(&core.store, h) else {
        return false;
    };
    let Some(prev_meta) = core.store.block_meta(h - 1) else {
        return false;
    };
    let params = core.store.params_at(h);
    let witnesses = select_witnesses(&roster, &prev_meta.next_block_seed, h, &params);
    let Some(quorum) = bft_quorum_for_roster(node.network, &params, witnesses.len()) else {
        return false;
    };
    if fc.precommits.len() < quorum || fc.precommits.len() > witnesses.len() {
        return false;
    }
    let ctx = core.store.active_chain_hash(h);
    let mut prev_nid: Option<NodeId> = None;
    for (nid, sig) in &fc.precommits {
        if let Some(p) = prev_nid
            && p >= *nid
        {
            return false;
        }
        prev_nid = Some(*nid);
        if !witnesses.contains(nid) {
            return false;
        }
        let Some(leaf) = roster.get(nid) else {
            return false;
        };
        let dummy = Vote {
            block_height: h,
            round: fc.round,
            header_hash_opt: Some(incoming_header_hash),
            witness_id: *nid,
            sig: sig.clone(),
        };
        let digest = dummy.precommit_digest(node.network, &ctx);
        if verify_auth_sig(&leaf.auth_pubkey, &digest, sig, &params.enabled_sig_algs).is_err() {
            return false;
        }
    }

    let reason = format!(
        "conflicting valid FinalityCert detected at committed height h={h}: local={} remote={}",
        hex::encode(&local_meta.header_hash[..8]),
        hex::encode(&incoming_header_hash[..8]),
    );
    if core.bft.safety_halt_reason() != Some(reason.as_str()) {
        eprintln!("[CRITICAL][SAFETY_HALT] {reason}");
        core.bft.set_safety_halt(reason);
    }
    true
}

fn verify_and_register_announce(
    node: &NodeInner,
    ann: BlockFinalizedAnnounce,
) -> Result<AnnounceOutcome, &'static str> {
    let mut core = node.core.lock().unwrap();
    let h = ann.header.block_height;
    if h == 0 {
        return Ok(AnnounceOutcome::AlreadyCompleted);
    }
    if h <= core.store.latest_height() {
        if detect_and_halt_on_conflicting_committed_finality(
            node,
            &mut core,
            &ann.header,
            &ann.finality_cert,
        ) {
            return Err("conflicting_finality_cert");
        }
        return Ok(AnnounceOutcome::AlreadyCompleted);
    }
    if h > core.store.latest_height() + 1 {
        return Err("height_ahead_need_sync");
    }
    // F-13: Resolve effective pre-roster (including `build_recovery_view`) & `bft_quorum_for_roster`!
    let roster = resolve_effective_pre_roster(&core.store, h).ok_or("missing roster")?;
    let prev_meta = core.store.block_meta(h - 1).ok_or("missing prev meta")?;
    let params = core.store.params_at(h);
    let witnesses = select_witnesses(&roster, &prev_meta.next_block_seed, h, &params);
    let quorum =
        bft_quorum_for_roster(node.network, &params, witnesses.len()).ok_or("invalid quorum")?;
    let wit_pks: BTreeMap<NodeId, AuthPubKey> = witnesses
        .iter()
        .filter_map(|id| roster.get(id).map(|leaf| (*id, leaf.auth_pubkey.clone())))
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
) -> Result<ShardIngestOutcome, ShardIngestError> {
    if let Some(ann) = &push.announce_opt {
        // R2A-06: Validate embedded `announce_opt` matches the push envelope before registering!
        if ann.header.block_height != push.block_height
            || ann.header.header_hash() != push.header_hash
        {
            return Err(ShardIngestError::ProtocolViolation(StreamStatus::InvalidMsg));
        }
        match verify_and_register_announce(node, ann.clone()) {
            Ok(AnnounceOutcome::ReconstructedInline { block, all_shards }) => {
                // R2A-06: Immediately surface `<= 2 KiB` inline reconstruction as `Reconstructed`
                // so `post_process_shard_ingest` commits the block instead of blackholing it!
                {
                    let mut core = node.core.lock().unwrap();
                    core.max_seen_peer_height =
                        core.max_seen_peer_height.max(ann.header.block_height);
                }
                node.metrics.shards_pushed_ok.fetch_add(1, Ordering::Relaxed);
                let have_bitmask = full_shard_bitmask(all_shards.len());
                return Ok(ShardIngestOutcome::Reconstructed {
                    block,
                    announce: Box::new(ann.clone()),
                    all_shards,
                    have_bitmask,
                });
            }
            Ok(AnnounceOutcome::Registered { .. }) => {
                let mut core = node.core.lock().unwrap();
                core.max_seen_peer_height = core.max_seen_peer_height.max(ann.header.block_height);
            }
            Ok(AnnounceOutcome::AlreadyCompleted | AnnounceOutcome::ShardSetCapReached) => {}
            Err("height_ahead_need_sync") => {
                return Err(ShardIngestError::HeightAhead);
            }
            Err("missing roster" | "missing prev meta") => {
                return Err(ShardIngestError::Benign(StreamStatus::NotFound));
            }
            Err(_) => {
                return Err(ShardIngestError::ProtocolViolation(StreamStatus::InvalidMsg));
            }
        }
    }
    let mut core = node.core.lock().unwrap();
    let res = core.s2d.on_shard_push(from_peer, push).map_err(|st| {
        if st == StreamStatus::InvalidMsg {
            ShardIngestError::ProtocolViolation(st)
        } else {
            ShardIngestError::Benign(st)
        }
    })?;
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
            ..
        } => {
            // Bounded 1-hop Cut-Through forward ONLY for Wave-1 seeded shards (`is_pushed && announce_opt.is_some()`):
            // forwards to 2 neighbors (1 low-RTT + 1 diverse bridge) without `announce_opt` (stopping recursive
            // push storms!) so network bandwidth stays bounded while immediate `0x7A(HAVE)` + rarest-first
            // non-proposer `0x7A(WANT_SHARD)` finishes the swarm!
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
                        let Ok(permit) = node_fwd.shard_push_sem.clone().acquire_owned().await
                        else {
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
                                    remove_peer_if_matching(&node_c, &target, conn.stable_id())
                                        .await;
                                }
                            }
                        });
                    }
                });
            }
            broadcast_have_bitmask(node, &peers, push.block_height, push.header_hash, have_bitmask)
                .await;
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
            // Immediately advertise `HAVE(full_mask)` concurrently so peers can start pulling
            // verified shards from `entry.completed` without waiting for our local SQLite commit!
            let all_peers: Vec<NodeId> = node.peers.read().await.keys().copied().collect();
            let node_have = node.clone();
            let bh = push.block_height;
            let hh = push.header_hash;
            tokio::spawn(async move {
                broadcast_have_bitmask(node_have, &all_peers, bh, hh, have_bitmask).await;
            });
            // F-02 + F-03: Single-pass `on_finalized_block` + `apply_block` + atomic commit!
            let next_h = block.header.block_height + 1;
            if finalize_and_commit_block(&node, &block) {
                spawn_post_commit_archive_tasks(&node, next_h);
            }
        }
    }
}

pub(super) async fn broadcast_have_bitmask(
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

pub(super) fn run_s2d_pull_and_fallback_tick(
    node: Arc<NodeInner>,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        if !node.core.lock().unwrap().s2d.has_active_inflight() {
            return;
        }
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
        let (pulls, fallbacks_ranked) = {
            let mut core = node.core.lock().unwrap();
            let roster = active_roster_ids_locked(&mut core);
            let ranked_peers = core.peer_scores.rank_peers_for_pull(&peers, &roster, now);
            let healthy_peers: Vec<NodeId> = ranked_peers
                .iter()
                .copied()
                .filter(|p| !core.peer_scores.is_soft_isolated(p, now))
                .collect();
            let pulls = {
                let NodeCore { s2d, geo, .. } = &mut *core;
                let primary =
                    s2d.plan_rarest_pulls(now, MAX_SHARD_UPLOAD_PER_PEER, &healthy_peers, geo);
                if primary.is_empty() && healthy_peers.len() < ranked_peers.len() {
                    s2d.plan_rarest_pulls(now, MAX_SHARD_UPLOAD_PER_PEER, &ranked_peers, geo)
                } else {
                    primary
                }
            };
            let raw_fallbacks = core.s2d.take_fallback_heights(now);
            let latest_h = core.store.latest_height();
            let mut prepared = Vec::with_capacity(raw_fallbacks.len());
            for (h, preferred_holders) in raw_fallbacks {
                if latest_h >= h {
                    core.s2d.mark_fallback_finished(h);
                    continue;
                }
                let mut ordered_peers = core
                    .peer_scores
                    .rank_peers_for_pull(&preferred_holders, &roster, now);
                for &p in &ranked_peers {
                    if !ordered_peers.contains(&p) {
                        ordered_peers.push(p);
                    }
                }
                if ordered_peers.is_empty() {
                    core.s2d.mark_fallback_finished(h);
                    continue;
                }
                prepared.push((h, ordered_peers));
            }
            (pulls, prepared)
        };

        for (h, hh, shard_idx, peer) in pulls {
            node.metrics.shard_pulls_sent.fetch_add(1, Ordering::Relaxed);
            let node_c = node.clone();
            tokio::spawn(async move {
                let conn = match get_or_connect_peer(node_c.clone(), peer, None).await {
                    Ok(c) => c,
                    Err(e) => {
                        if !is_already_accounted_connect_err(&e) {
                            record_peer_io_error(&node_c, peer, false, Instant::now());
                        }
                        node_c.core.lock().unwrap().s2d.finish_inflight_pull(
                            h,
                            hh,
                            shard_idx,
                            peer,
                            Some(Duration::from_secs(10)),
                        );
                        return;
                    }
                };
                let pull_started = Instant::now();
                match send_want_shard(&conn, h, hh, shard_idx).await {
                    Ok(Ok(push)) => {
                        // F-17: Strictly verify response matches requested `(h, hh, shard_idx)`!
                        let matches_req = push.block_height == h
                            && push.header_hash == hh
                            && push.shard_index == shard_idx;
                        if !matches_req {
                            node_c
                                .metrics
                                .shards_rejected_invalid
                                .fetch_add(1, Ordering::Relaxed);
                            let remote_ep = Some(conn.remote_id());
                            let mut core = node_c.core.lock().unwrap();
                            let is_roster = is_roster_peer_locked(&mut core, &peer);
                            core.peer_scores.record_protocol_violation(
                                peer,
                                remote_ep,
                                is_roster,
                                Instant::now(),
                            );
                            core.s2d.clear_peer_have_for_block(&peer, h, &hh);
                            core.s2d.finish_inflight_pull(
                                h,
                                hh,
                                shard_idx,
                                peer,
                                Some(Duration::from_secs(4)),
                            );
                            return;
                        }
                        match ingest_shard_push_verified(&node_c, peer, &push) {
                            Ok(res) => {
                                {
                                    let mut core = node_c.core.lock().unwrap();
                                    let rtt_ms = if let Some(rtt) = conn.rtt(PathId::ZERO) {
                                        core.geo.record_rtt(peer, rtt);
                                        rtt.as_secs_f64() * 1000.0
                                    } else {
                                        pull_started.elapsed().as_secs_f64() * 1000.0
                                    };
                                    let is_roster = is_roster_peer_locked(&mut core, &peer);
                                    core.peer_scores.record_shard_delivered(
                                        peer,
                                        is_roster,
                                        Some(rtt_ms),
                                        Instant::now(),
                                    );
                                    core.s2d.finish_inflight_pull(h, hh, shard_idx, peer, None);
                                }
                                let need_more = matches!(res, ShardIngestOutcome::StoredNew { .. });
                                post_process_shard_ingest(node_c.clone(), peer, push, res, false)
                                    .await;
                                if need_more {
                                    let node_next = node_c.clone();
                                    tokio::spawn(Box::pin(async move {
                                        run_s2d_pull_and_fallback_tick(node_next).await;
                                    }));
                                }
                            }
                            Err(err) => {
                                let is_violation =
                                    matches!(err, ShardIngestError::ProtocolViolation(_));
                                if is_violation {
                                    node_c
                                        .metrics
                                        .shards_rejected_invalid
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                let remote_ep = Some(conn.remote_id());
                                let mut core = node_c.core.lock().unwrap();
                                if is_violation {
                                    let is_roster = is_roster_peer_locked(&mut core, &peer);
                                    core.peer_scores.record_protocol_violation(
                                        peer,
                                        remote_ep,
                                        is_roster,
                                        Instant::now(),
                                    );
                                    core.s2d.clear_peer_have_for_block(&peer, h, &hh);
                                }
                                core.s2d.finish_inflight_pull(
                                    h,
                                    hh,
                                    shard_idx,
                                    peer,
                                    Some(if is_violation {
                                        Duration::from_secs(4)
                                    } else {
                                        Duration::from_millis(300)
                                    }),
                                );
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
                    Err(err_msg) => {
                        node_c
                            .metrics
                            .shard_pulls_timeout
                            .fetch_add(1, Ordering::Relaxed);
                        // Dead connection -> 12s quarantine + disconnect penalty; timeout -> 1.5s backoff + timeout penalty!
                        let backoff = if conn.close_reason().is_some() {
                            remove_peer_if_matching(&node_c, &peer, conn.stable_id()).await;
                            record_peer_io_error(&node_c, peer, false, Instant::now());
                            Duration::from_secs(12)
                        } else {
                            record_peer_io_error(
                                &node_c,
                                peer,
                                is_timeout_error_msg(&err_msg),
                                Instant::now(),
                            );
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

        for (target_h, ordered_peers) in fallbacks_ranked {
            node.metrics
                .block_fallbacks_0x74
                .fetch_add(1, Ordering::Relaxed);
            // #19: Construct RAII guard BEFORE spawn so `fallback_in_flight` is always cleaned up
            // even if the spawned task is dropped or aborted before completion.
            let fallback_guard = FallbackInFlightGuard::new(node.clone(), target_h);
            let node_c = node.clone();
            tokio::spawn(async move {
                let _guard = fallback_guard;
                let opts = PullBlocksOptions {
                    preserve_caller_order: true,
                    stop_if_committed_height: Some(target_h),
                    overall_deadline: Some(Instant::now() + S2D_FALLBACK_TOTAL_DEADLINE),
                    per_peer_response_timeout: S2D_FALLBACK_PEER_RESPONSE_TIMEOUT,
                };
                // SPEC-01:565 / #19: Targeted S2d fallback requests strictly 1 block (`max_count = 1`),
                // checks already-committed height before each peer dial, and bounds total wait to 12s!
                let _ = pull_blocks_via_0x74_with_options(node_c, &ordered_peers, target_h, 1, opts)
                    .await;
            });
        }
    })
}

/// Spawn the coalesced lagging `0x74` block-sync task if idle, re-checking `sync_recheck_needed`
/// AFTER releasing `sync_in_flight` to eliminate the classic store/CAS lost-wakeup race (`R2A-11`).
pub(super) fn spawn_lagging_block_sync_if_idle(node: Arc<NodeInner>) {
    if node
        .sync_in_flight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        tokio::spawn(async move {
            loop {
                run_lagging_block_sync_loop(node.clone()).await;
                node.sync_in_flight.store(false, Ordering::Release);
                if !node.stopped.load(Ordering::Acquire)
                    && node.sync_recheck_needed.load(Ordering::Acquire)
                    && !node.core.lock().unwrap().s2d.has_active_inflight()
                    && node
                        .sync_in_flight
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                break;
            }
        });
    }
}

async fn run_lagging_block_sync_loop(node: Arc<NodeInner>) {
    // Bounded follow-up passes: if we committed blocks AND another future `0x82` or `has_more`
    // arrived mid-sync (`sync_recheck_needed`), immediately pull the next page without stalling.
    for _ in 0..8 {
        node.sync_recheck_needed.store(false, Ordering::Release);
        let outcome = run_lagging_block_sync_tick(node.clone()).await;
        if outcome != PullBlocksStatus::Committed {
            break;
        }
        if !node.sync_recheck_needed.load(Ordering::Acquire) {
            let still_behind = {
                let core = node.core.lock().unwrap();
                core.max_seen_peer_height > core.store.latest_height()
            };
            if !still_behind {
                break;
            }
        }
    }
}

async fn run_lagging_block_sync_tick(node: Arc<NodeInner>) -> PullBlocksStatus {
    let local_h = {
        let core = node.core.lock().unwrap();
        if core.s2d.has_active_inflight() {
            return PullBlocksStatus::UpToDate;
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
        return PullBlocksStatus::Failed;
    }
    pull_blocks_via_0x74_with_options(
        node,
        &peers,
        local_h + 1,
        16,
        PullBlocksOptions::default(),
    )
    .await
    .status
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PullBlocksStatus {
    Committed,
    AlreadyCommitted,
    UpToDate,
    Busy,
    Failed,
}

#[derive(Debug, Clone)]
struct PullBlocksReport {
    status: PullBlocksStatus,
    last_error: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct PullBlocksOptions {
    preserve_caller_order: bool,
    stop_if_committed_height: Option<u64>,
    overall_deadline: Option<Instant>,
    per_peer_response_timeout: Duration,
}

impl Default for PullBlocksOptions {
    fn default() -> Self {
        Self {
            preserve_caller_order: false,
            stop_if_committed_height: None,
            overall_deadline: None,
            per_peer_response_timeout: DEFAULT_BLOCK_SYNC_RESPONSE_TIMEOUT,
        }
    }
}

async fn pull_blocks_via_0x74_with_options(
    node: Arc<NodeInner>,
    peers: &[NodeId],
    from_block: u64,
    max_count: u16,
    opts: PullBlocksOptions,
) -> PullBlocksReport {
    if let Some(target_h) = opts.stop_if_committed_height
        && node.core.lock().unwrap().store.latest_height() >= target_h
    {
        return PullBlocksReport {
            status: PullBlocksStatus::AlreadyCommitted,
            last_error: None,
        };
    }

    let ordered_peers: Vec<NodeId> = {
        let now = Instant::now();
        let mut core = node.core.lock().unwrap();
        if opts.preserve_caller_order {
            let mut seen = BTreeSet::new();
            peers
                .iter()
                .copied()
                .filter(|p| {
                    *p != node.node_id
                        && seen.insert(*p)
                        && !core.peer_scores.is_hard_banned(Some(p), None, now)
                })
                .collect()
        } else {
            let filtered: Vec<NodeId> = peers
                .iter()
                .copied()
                .filter(|&p| p != node.node_id)
                .collect();
            rank_peers_for_pull_locked(&mut core, &filtered, now)
        }
    };
    if ordered_peers.is_empty() {
        return PullBlocksReport {
            status: PullBlocksStatus::Failed,
            last_error: Some("all candidate peers are hard-banned or unavailable".into()),
        };
    }

    let req = WantBlock {
        from_block,
        max_count,
        want_genesis: false,
    };
    let mut saw_busy = false;
    let mut saw_not_found = false;
    let mut last_error: Option<String> = None;

    for &p in &ordered_peers {
        // #19: Skip all remaining peers immediately once another task has committed `target_h`!
        if let Some(target_h) = opts.stop_if_committed_height
            && node.core.lock().unwrap().store.latest_height() >= target_h
        {
            return PullBlocksReport {
                status: PullBlocksStatus::AlreadyCommitted,
                last_error: None,
            };
        }

        let remaining = if let Some(dl) = opts.overall_deadline {
            match dl.checked_duration_since(Instant::now()) {
                Some(rem) if !rem.is_zero() => rem,
                _ => {
                    last_error.get_or_insert_with(|| "0x74 fallback deadline exceeded".into());
                    break;
                }
            }
        } else {
            opts.per_peer_response_timeout
        };

        let connect_timeout = Duration::from_secs(5).min(remaining);
        let conn = match tokio::time::timeout(
            connect_timeout,
            get_or_connect_peer(node.clone(), p, None),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                if !is_already_accounted_connect_err(&e) {
                    record_peer_io_error(&node, p, false, Instant::now());
                }
                last_error = Some(format!(
                    "peer {} connect failed: {e}",
                    hex::encode(&p[..4])
                ));
                continue;
            }
            Err(_) => {
                record_peer_io_error(&node, p, true, Instant::now());
                last_error = Some(format!("peer {} connect timed out", hex::encode(&p[..4])));
                continue;
            }
        };

        if let Some(target_h) = opts.stop_if_committed_height
            && node.core.lock().unwrap().store.latest_height() >= target_h
        {
            return PullBlocksReport {
                status: PullBlocksStatus::AlreadyCommitted,
                last_error: None,
            };
        }

        let remaining = if let Some(dl) = opts.overall_deadline {
            match dl.checked_duration_since(Instant::now()) {
                Some(rem) if !rem.is_zero() => rem,
                _ => {
                    last_error.get_or_insert_with(|| "0x74 fallback deadline exceeded".into());
                    break;
                }
            }
        } else {
            opts.per_peer_response_timeout
        };

        let open_timeout = Duration::from_secs(2).min(remaining);
        let (mut send, mut recv) = match tokio::time::timeout(open_timeout, conn.open_bi()).await {
            Ok(Ok(streams)) => streams,
            Ok(Err(e)) => {
                if conn.close_reason().is_some() {
                    remove_peer_if_matching(&node, &p, conn.stable_id()).await;
                }
                record_peer_io_error(&node, p, false, Instant::now());
                last_error = Some(format!(
                    "peer {} open_bi failed: {e}",
                    hex::encode(&p[..4])
                ));
                continue;
            }
            Err(_) => {
                if conn.close_reason().is_some() {
                    remove_peer_if_matching(&node, &p, conn.stable_id()).await;
                    record_peer_io_error(&node, p, false, Instant::now());
                } else {
                    record_peer_io_error(&node, p, true, Instant::now());
                }
                last_error = Some(format!("peer {} open_bi timed out", hex::encode(&p[..4])));
                continue;
            }
        };

        let req_started = Instant::now();
        let write_timeout = Duration::from_secs(2).min(remaining);
        if let Err(e) =
            write_typed_frame_timeout(&mut send, TAG_WANT_BLOCK, &req, write_timeout).await
        {
            let is_timeout = matches!(e, WireIoError::Timeout);
            if conn.close_reason().is_some() {
                remove_peer_if_matching(&node, &p, conn.stable_id()).await;
                record_peer_io_error(&node, p, false, Instant::now());
            } else {
                record_peer_io_error(&node, p, is_timeout, Instant::now());
            }
            last_error = Some(format!(
                "peer {} write 0x74 failed: {e}",
                hex::encode(&p[..4])
            ));
            continue;
        }
        let _ = send.finish();

        let read_timeout = if let Some(dl) = opts.overall_deadline {
            match dl.checked_duration_since(Instant::now()) {
                Some(rem) if !rem.is_zero() => opts.per_peer_response_timeout.min(rem),
                _ => {
                    last_error.get_or_insert_with(|| "0x74 fallback deadline exceeded".into());
                    break;
                }
            }
        } else {
            opts.per_peer_response_timeout
        };

        // Split 1-byte status header timeout (`<= 4s`) from full block-page payload timeout so a
        // silently blackholed dead peer fails fast instead of blocking for 25s on peer #1!
        let status_timeout = Duration::from_secs(4).min(read_timeout);
        let status_and_frame = match read_status(&mut recv, status_timeout).await {
            Ok(StreamStatus::Ok) => {
                let frame_timeout = if let Some(dl) = opts.overall_deadline {
                    match dl.checked_duration_since(Instant::now()) {
                        Some(rem) if !rem.is_zero() => opts.per_peer_response_timeout.min(rem),
                        _ => {
                            last_error
                                .get_or_insert_with(|| "0x74 fallback deadline exceeded".into());
                            break;
                        }
                    }
                } else {
                    opts.per_peer_response_timeout
                };
                read_frame_expected_tag(&mut recv, TAG_BLOCK_RESPONSE, frame_timeout)
                    .await
                    .map(Ok)
            }
            Ok(st) => Ok(Err(st)),
            Err(e) => Err(e),
        };
        match status_and_frame {
            Ok(Ok((_, val))) => {
                let Ok(resp) = BlockResponse::from_cbor(&val) else {
                    record_peer_violation(&node, p, Some(conn.remote_id()), Instant::now());
                    last_error = Some(format!(
                        "peer {} returned invalid 0x75 BlockResponse CBOR",
                        hex::encode(&p[..4])
                    ));
                    continue;
                };
                // F-24: Reject zero-progress `has_more && blocks.is_empty()` responses!
                if resp.blocks.is_empty() {
                    if resp.has_more {
                        record_peer_violation(&node, p, Some(conn.remote_id()), Instant::now());
                    }
                    last_error = Some(format!(
                        "peer {} returned empty 0x75 block page",
                        hex::encode(&p[..4])
                    ));
                    continue;
                }

                let mut committed_any = false;
                let mut expected_h = from_block;
                for blk in resp.blocks {
                    enum BlockPrecheck {
                        Ready,
                        AlreadyCommittedSameHash,
                        HaltedOnValidConflict,
                        HeightAdvancedRace,
                        ProtocolViolation(&'static str),
                    }

                    // F-05 + F-24 + #20: Verify committed-height conflicting FinalityCerts,
                    // contiguous height, body_hash, executed_tx_refs quota, and `FinalityCert`
                    // Q(W) quorum BEFORE triggering any `0x70` pulls!
                    let precheck = {
                        let mut core = node.core.lock().unwrap();
                        let h = blk.header.block_height;
                        let latest = core.store.latest_height();
                        if h >= 1 && h <= latest {
                            let same_hash = core
                                .store
                                .block_meta(h)
                                .is_some_and(|m| m.header_hash == blk.header.header_hash());
                            if same_hash {
                                BlockPrecheck::AlreadyCommittedSameHash
                            } else if detect_and_halt_on_conflicting_committed_finality(
                                &node,
                                &mut core,
                                &blk.header,
                                &blk.finality_cert,
                            ) {
                                BlockPrecheck::HaltedOnValidConflict
                            } else {
                                BlockPrecheck::ProtocolViolation(
                                    "forged conflicting FinalityCert at committed height",
                                )
                            }
                        } else if h != expected_h {
                            BlockPrecheck::ProtocolViolation(
                                "non-contiguous block height in 0x75 response",
                            )
                        } else if h != latest + 1 {
                            BlockPrecheck::HeightAdvancedRace
                        } else {
                            let params = core.store.params_at(h);
                            if blk.body.executed_tx_refs.len() > params.max_executed_txs_per_block
                                || blk.body.encode_canonical().len() > params.max_block_body_bytes
                            {
                                BlockPrecheck::ProtocolViolation("block exceeds body/tx quota")
                            } else if !core.bft.verify_finality_cert_only(&blk) {
                                BlockPrecheck::ProtocolViolation(
                                    "invalid block header or FinalityCert",
                                )
                            } else {
                                BlockPrecheck::Ready
                            }
                        }
                    };

                    match precheck {
                        BlockPrecheck::AlreadyCommittedSameHash => {
                            expected_h = expected_h.max(blk.header.block_height.saturating_add(1));
                            if opts
                                .stop_if_committed_height
                                .is_some_and(|th| blk.header.block_height >= th)
                            {
                                break;
                            }
                            continue;
                        }
                        BlockPrecheck::HaltedOnValidConflict | BlockPrecheck::HeightAdvancedRace => {
                            break;
                        }
                        BlockPrecheck::ProtocolViolation(reason) => {
                            record_peer_violation(
                                &node,
                                p,
                                Some(conn.remote_id()),
                                Instant::now(),
                            );
                            last_error = Some(format!(
                                "peer {} protocol violation: {reason}",
                                hex::encode(&p[..4])
                            ));
                            break;
                        }
                        BlockPrecheck::Ready => {}
                    }

                    if !blk.body.executed_tx_refs.is_empty() {
                        let mut pull_peers = vec![p];
                        for &other in &ordered_peers {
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

                    // F-02 + F-03 + #18: Single-pass `on_finalized_block` + `apply_block` + atomic commit!
                    // `finalize_and_commit_block` upgrades any matching S2d assembly via
                    // `mark_completed_before_prune` BEFORE `prune_committed_through` and broadcasts
                    // `HAVE`; calling `mark_completed_from_block` below is strictly idempotent (`None`
                    // if already upgraded) and only broadcasts if an assembly was not yet upgraded.
                    if finalize_and_commit_block(&node, &blk) {
                        committed_any = true;
                        expected_h = expected_h.saturating_add(1);
                        spawn_post_commit_archive_tasks(&node, blk.header.block_height + 1);
                        let completed_have = node
                            .core
                            .lock()
                            .unwrap()
                            .s2d
                            .mark_completed_from_block(&blk);
                        if let Some((hh, full_mask)) = completed_have {
                            broadcast_have_bitmask(
                                node.clone(),
                                &ordered_peers,
                                blk.header.block_height,
                                hh,
                                full_mask,
                            )
                            .await;
                        }
                    } else {
                        let should_penalize = {
                            let core = node.core.lock().unwrap();
                            let h = blk.header.block_height;
                            if core.store.latest_height() >= h
                                || core.bft.step == BftStep::SafetyHalted
                            {
                                false
                            } else {
                                let resolved = resolve_records_for_body(
                                    &core.store,
                                    &core.pending_records,
                                    &core.records_by_cert,
                                    &blk.body,
                                );
                                resolved.len() == blk.body.executed_tx_refs.len()
                            }
                        };
                        if should_penalize {
                            record_peer_violation(
                                &node,
                                p,
                                Some(conn.remote_id()),
                                Instant::now(),
                            );
                            last_error = Some(format!(
                                "peer {} delivered block h={} failing execution/state verification",
                                hex::encode(&p[..4]),
                                blk.header.block_height
                            ));
                        } else {
                            last_error = Some(format!(
                                "failed to commit block h={} from peer {} (missing tx records or race)",
                                blk.header.block_height,
                                hex::encode(&p[..4])
                            ));
                        }
                        break;
                    }
                }

                if committed_any {
                    {
                        let mut core = node.core.lock().unwrap();
                        let rtt_ms = if let Some(rtt) = conn.rtt(PathId::ZERO) {
                            core.geo.record_rtt(p, rtt);
                            rtt.as_secs_f64() * 1000.0
                        } else {
                            req_started.elapsed().as_secs_f64() * 1000.0
                        };
                        let is_roster = is_roster_peer_locked(&mut core, &p);
                        core.peer_scores.record_block_delivered(
                            p,
                            is_roster,
                            Some(rtt_ms),
                            Instant::now(),
                        );
                    }
                    if resp.has_more {
                        // R2A-11: `committed_any` already verified Q(W) FinalityCerts on this
                        // page, so always schedule follow-up pages even from unbonded sync peers!
                        node.sync_recheck_needed.store(true, Ordering::Release);
                        if is_on_chain_roster_peer(&node, &p) {
                            let mut core = node.core.lock().unwrap();
                            let next_hint = core.store.latest_height().saturating_add(1);
                            core.max_seen_peer_height = core.max_seen_peer_height.max(next_hint);
                        }
                        // #19: After a targeted 1-block S2d fallback commits, hand remaining
                        // trailing heights back to normal coalesced pagination.
                        if opts.stop_if_committed_height.is_some() {
                            spawn_lagging_block_sync_if_idle(node.clone());
                        }
                    }
                    return PullBlocksReport {
                        status: PullBlocksStatus::Committed,
                        last_error: None,
                    };
                }
                if opts
                    .stop_if_committed_height
                    .is_some_and(|th| node.core.lock().unwrap().store.latest_height() >= th)
                {
                    return PullBlocksReport {
                        status: PullBlocksStatus::AlreadyCommitted,
                        last_error: None,
                    };
                }
            }
            Ok(Err(StreamStatus::BusyOrFull)) => {
                saw_busy = true;
                last_error = Some(format!("peer {} busy on 0x74", hex::encode(&p[..4])));
            }
            Ok(Err(StreamStatus::NotFound)) => {
                saw_not_found = true;
            }
            Ok(Err(st)) => {
                last_error = Some(format!(
                    "peer {} returned {st:?} on 0x74",
                    hex::encode(&p[..4])
                ));
            }
            Err(wire_err) => {
                let is_timeout = matches!(wire_err, WireIoError::Timeout);
                if conn.close_reason().is_some() {
                    remove_peer_if_matching(&node, &p, conn.stable_id()).await;
                    record_peer_io_error(&node, p, false, Instant::now());
                } else {
                    record_peer_io_error(&node, p, is_timeout, Instant::now());
                }
                last_error = Some(format!(
                    "peer {} 0x74 response failed: {wire_err}",
                    hex::encode(&p[..4])
                ));
            }
        }
    }

    if saw_busy {
        PullBlocksReport {
            status: PullBlocksStatus::Busy,
            last_error,
        }
    } else if saw_not_found {
        PullBlocksReport {
            status: PullBlocksStatus::UpToDate,
            last_error,
        }
    } else {
        PullBlocksReport {
            status: PullBlocksStatus::Failed,
            last_error,
        }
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
    let (_frame, val) =
        read_frame_expected_tag(&mut recv, TAG_BLOCK_SHARD_PUSH, Duration::from_secs(6))
            .await
            .map_err(|e| format!("read_frame_expected_tag: {e}"))?;
    let push = BlockShardPush::from_cbor(&val).map_err(|e| e.to_string())?;
    Ok(Ok(push))
}

#[cfg(test)]
mod tests {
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
}
