//! S2d RS-FEC block dissemination (`0x82/0x79/0x7A`), rarest-first shard pull & fallback,
//! and `0x74/0x75` paginated block sync (genesis + tail catch-up).

mod block_pull;
mod shards;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use iroh::EndpointId;
use lemmarium_crypto::NodeId;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::apply_block;
use lemmarium_protocol::types::{
    Block, BlockResponse, StreamStatus, TAG_BLOCK_RESPONSE, TAG_WANT_BLOCK, WantBlock,
};

use crate::bft::BftEngine;
use crate::p2p::wire::{DEFAULT_STREAM_IO_TIMEOUT, read_status_and_frame, write_typed_frame};

use super::archive_da::resolve_records_for_body;
use super::bft_driver::make_bft_config_for_height;
use super::wire_server::get_or_connect_peer;
use super::{LiveP2pNode, NodeCore, NodeInner};

pub(super) use self::block_pull::{handle_want_block_0x74, spawn_lagging_block_sync_if_idle};
pub(super) use self::shards::{
    announce_and_seed_s2d, broadcast_have_bitmask, handle_block_announce_0x82,
    handle_shard_push_0x79, handle_want_shard_0x7a, run_s2d_pull_and_fallback_tick,
};

use self::block_pull::{
    PullBlocksOptions, PullBlocksStatus, pull_blocks_via_0x74_with_options,
    validate_genesis_page_response,
};
use self::shards::detect_and_halt_on_conflicting_committed_finality;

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
pub(super) const S2D_FALLBACK_TOTAL_DEADLINE: Duration = Duration::from_secs(12);
/// Per-peer response read timeout during targeted `S2d` 1-block `0x74` fallback (`#19`).
pub(super) const S2D_FALLBACK_PEER_RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default per-peer response read timeout for regular paginated `0x74` block sync.
pub(super) const DEFAULT_BLOCK_SYNC_RESPONSE_TIMEOUT: Duration = Duration::from_secs(25);

/// RAII Drop guard ensuring `s2d.fallback_in_flight` for `height` is always cleared on any exit
/// path (commit, early-exit already committed, timeout, cancellation, or panic) (`#19`).
pub(super) struct FallbackInFlightGuard {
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

pub(super) fn active_roster_ids_locked(core: &mut NodeCore) -> Arc<BTreeSet<NodeId>> {
    core.active_roster_ids()
}

pub(super) fn is_roster_peer_locked(core: &mut NodeCore, peer: &NodeId) -> bool {
    core.active_roster_ids().contains(peer)
}

pub(super) fn rank_peers_for_pull_locked(
    core: &mut NodeCore,
    candidates: &[NodeId],
    now: Instant,
) -> Vec<NodeId> {
    let roster = active_roster_ids_locked(core);
    core.peer_scores.rank_peers_for_pull(candidates, &roster, now)
}

pub(super) async fn peer_endpoint_id_hint(node: &NodeInner, peer: &NodeId) -> Option<EndpointId> {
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

pub(super) fn is_timeout_error_msg(msg: &str) -> bool {
    msg.contains("Timeout") || msg.contains("timeout")
}

pub(super) fn is_already_accounted_connect_err(msg: &str) -> bool {
    msg.contains("cooldown") || msg.contains("hard-banned") || is_timeout_error_msg(msg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ShardIngestError {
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

pub(super) fn record_peer_io_error(node: &NodeInner, peer: NodeId, is_timeout: bool, now: Instant) {
    let mut core = node.core.lock().unwrap();
    let is_roster = is_roster_peer_locked(&mut core, &peer);
    if is_timeout {
        core.peer_scores.record_timeout(peer, is_roster, now);
    } else {
        core.peer_scores
            .record_disconnect_or_dead(peer, is_roster, now);
    }
}

pub(super) fn record_peer_violation(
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
                    saw_up_to_date = false;
                    last_error = None;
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
                let commit_out = store
                    .commit_block_then_clean_wal(wal, &block, &block_recs, &res)
                    .map_err(|e| e.to_string())?;
                if let Some(wal_err) = commit_out.wal_cleanup_err {
                    return Err(wal_err.to_string());
                }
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
        request_blocks_from_peer_inner(&self.inner, peer_node_id, req).await
    }
}

pub(in crate::p2p::node) async fn request_blocks_from_peer_inner(
    node: &Arc<NodeInner>,
    peer_node_id: NodeId,
    req: WantBlock,
) -> Result<Result<BlockResponse, StreamStatus>, String> {
    let conn = get_or_connect_peer(node.clone(), peer_node_id, None).await?;
    crate::p2p::direct_path::ensure_direct_path_before_send(&conn)?;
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
                let mut core = node.core.lock().unwrap();
                let tip = core.store.latest_height();
                for blk in &resp.blocks {
                    let h = blk.header.block_height;
                    if h >= 1 && h <= tip {
                        detect_and_halt_on_conflicting_committed_finality(
                            node,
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
