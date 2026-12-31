//! Periodic rarest-first missing-shard pull tick (`0x7A WANT_SHARD`) and bounded
//! 1-block `0x74 WANT_BLOCK` fallback execution.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use iroh::endpoint::{Connection, PathId};
use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::types::{
    BlockShardPush, BlockShardSync, StreamStatus, TAG_BLOCK_SHARD_PUSH, TAG_BLOCK_SHARD_SYNC,
};

use crate::p2p::s2d::{MAX_SHARD_UPLOAD_PER_PEER, ShardIngestOutcome};
use crate::p2p::wire::{read_frame_expected_tag, read_status, write_typed_frame_timeout};

use super::super::super::wire_server::{get_or_connect_peer, remove_peer_if_matching};
use super::super::super::{NodeCore, NodeInner};
use super::super::block_pull::{PullBlocksOptions, pull_blocks_via_0x74_with_options};
use super::super::{
    FallbackInFlightGuard, S2D_FALLBACK_PEER_RESPONSE_TIMEOUT, S2D_FALLBACK_TOTAL_DEADLINE,
    ShardIngestError, active_roster_ids_locked, is_already_accounted_connect_err,
    is_roster_peer_locked, is_timeout_error_msg, record_peer_io_error,
};
use super::fanout::post_process_shard_ingest;
use super::inbound::ingest_shard_push_verified;

pub(in crate::p2p::node) fn run_s2d_pull_and_fallback_tick(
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

async fn send_want_shard(
    conn: &Connection,
    block_height: u64,
    header_hash: Hash32,
    shard_index: u8,
) -> Result<Result<BlockShardPush, StreamStatus>, String> {
    crate::p2p::direct_path::ensure_direct_path_before_send(conn)?;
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
