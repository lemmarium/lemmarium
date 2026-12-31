//! S2d RS-FEC block dissemination (`0x82` announce, `0x79` shard push, `0x7A` shard sync),
//! rarest-first pull, and bounded 1-block `0x74` fallback (`SPEC-01`).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::{Connection, PathId, SendStream};
use lemmarium_crypto::{AuthPubKey, Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::{BlockHistoryView, bft_quorum_for_roster, select_witnesses};
use lemmarium_protocol::types::{
    Block, BlockFinalizedAnnounce, BlockHeader, BlockShardPush, BlockShardSync, FinalityCert,
    StreamStatus, TAG_BLOCK_FINALIZED_ANNOUNCE, TAG_BLOCK_SHARD_PUSH, TAG_BLOCK_SHARD_SYNC, Vote,
};

use crate::p2p::s2d::{
    AnnounceOutcome, MAX_SHARD_UPLOAD_PER_PEER, ShardIngestOutcome, build_announce_and_shards,
    full_shard_bitmask, verify_announce,
};
use crate::p2p::wire::{
    read_frame_expected_tag, read_status, write_status, write_status_and_frame,
    write_typed_frame_timeout,
};

use super::super::archive_da::{ensure_missing_tx_records, spawn_post_commit_archive_tasks};
use super::super::bft_driver::{finalize_and_commit_block, resolve_effective_pre_roster};
use super::super::wire_server::{
    get_or_connect_peer, is_on_chain_roster_peer, remove_peer_if_matching, send_one_way_typed,
    send_one_way_typed_timeout,
};
use super::super::{ByzantineMode, NodeCore, NodeInner};
use super::block_pull::{
    PullBlocksOptions, pull_blocks_via_0x74_with_options, spawn_lagging_block_sync_if_idle,
};
use super::{
    FallbackInFlightGuard, S2D_FALLBACK_PEER_RESPONSE_TIMEOUT, S2D_FALLBACK_TOTAL_DEADLINE,
    ShardIngestError, active_roster_ids_locked, is_already_accounted_connect_err,
    is_roster_peer_locked, is_timeout_error_msg, peer_endpoint_id_hint, record_peer_io_error,
    record_peer_violation,
};

pub(in crate::p2p::node) async fn handle_shard_push_0x79(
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

pub(in crate::p2p::node) async fn handle_want_shard_0x7a(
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
pub(in crate::p2p::node) async fn announce_and_seed_s2d(node: Arc<NodeInner>, block: Block) {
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

pub(in crate::p2p::node) async fn handle_block_announce_0x82(node: Arc<NodeInner>, bytes: &[u8]) {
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
pub(super) fn detect_and_halt_on_conflicting_committed_finality(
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

pub(super) fn verify_and_register_announce(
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

pub(super) fn ingest_shard_push_verified(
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

pub(super) async fn post_process_shard_ingest(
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

pub(in crate::p2p::node) async fn broadcast_have_bitmask(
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

pub(super) async fn send_want_shard(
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
