//! Paginated `0x74 WANT_BLOCK` / `0x75 BLOCK_RESPONSE` genesis & lagging tail block sync.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use iroh::endpoint::{PathId, SendStream};
use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor};
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry};
use lemmarium_protocol::types::{
    BlockResponse, StreamStatus, TAG_BLOCK_RESPONSE, TAG_WANT_BLOCK, WantBlock,
};

use crate::archive::decode_genesis_goals_zstd;
use crate::bft::BftStep;
use crate::p2p::wire::{
    WireIoError, read_frame_expected_tag, read_status, write_status,
    write_status_and_frame_timeout, write_typed_frame_timeout,
};

use super::super::archive_da::{
    ensure_missing_tx_records, resolve_records_for_body, spawn_post_commit_archive_tasks,
};
use super::super::bft_driver::finalize_and_commit_block;
use super::super::wire_server::{
    get_or_connect_peer, is_on_chain_roster_peer, remove_peer_if_matching,
};
use super::super::NodeInner;
use super::shards::{broadcast_have_bitmask, detect_and_halt_on_conflicting_committed_finality};
use super::{
    DEFAULT_BLOCK_SYNC_RESPONSE_TIMEOUT, is_already_accounted_connect_err, is_roster_peer_locked,
    rank_peers_for_pull_locked, record_peer_io_error, record_peer_violation,
};

pub(super) fn validate_genesis_page_response(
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
    let parsed_gen =
        GenesisConfig::decode_canonical_checked(gen_cbor).map_err(|e| e.to_string())?;
    if parsed_gen.genesis_hash() != *expected_genesis_hash {
        return Err("0x75 genesis_cbor hash mismatch".into());
    }
    // F-24 + #39 + #40: Strictly verify `genesis_goals_zstd` decodes via the dedicated
    // SPEC-01:707 codec (`<= 1 MiB` compressed, `<= 16 MiB` raw) and passes the unified
    // `GenesisConfig::validate_with_goals` check (`<= 128 KiB` genesis, `>= 1 QED` escrow,
    // `1..=32 KiB` statement, sorted unique `goal_id`, checked supply, Merkle root match)!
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
    parsed_gen
        .validate_with_goals(&goals_vec)
        .map_err(|e| format!("0x75 genesis validation failed: {e}"))?;
    Ok(())
}

pub(in crate::p2p::node) async fn handle_want_block_0x74(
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

/// Spawn the coalesced lagging `0x74` block-sync task if idle, re-checking `sync_recheck_needed`
/// AFTER releasing `sync_in_flight` to eliminate the classic store/CAS lost-wakeup race (`R2A-11`).
pub(in crate::p2p::node) fn spawn_lagging_block_sync_if_idle(node: Arc<NodeInner>) {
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

pub(super) async fn run_lagging_block_sync_loop(node: Arc<NodeInner>) {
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

pub(super) async fn run_lagging_block_sync_tick(node: Arc<NodeInner>) -> PullBlocksStatus {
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
pub(super) enum PullBlocksStatus {
    Committed,
    AlreadyCommitted,
    UpToDate,
    Busy,
    Failed,
}

#[derive(Debug, Clone)]
pub(super) struct PullBlocksReport {
    pub(super) status: PullBlocksStatus,
    pub(super) last_error: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct PullBlocksOptions {
    pub(super) preserve_caller_order: bool,
    pub(super) stop_if_committed_height: Option<u64>,
    pub(super) overall_deadline: Option<Instant>,
    pub(super) per_peer_response_timeout: Duration,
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

pub(super) async fn pull_blocks_via_0x74_with_options(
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

        if let Err(e) = crate::p2p::direct_path::ensure_direct_path_before_send(&conn) {
            last_error = Some(e);
            continue;
        }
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

pub(super) fn build_block_response(node: &NodeInner, req: &WantBlock) -> Option<BlockResponse> {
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
