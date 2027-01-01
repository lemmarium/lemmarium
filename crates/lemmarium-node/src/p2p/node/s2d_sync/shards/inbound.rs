//! Inbound S2d `0x82` announce, `0x79` shard push, and `0x7A` HAVE/WANT_SHARD handlers,
//! announce/shard cryptographic verification, and conflicting finality detection.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use iroh::endpoint::SendStream;
use lemmarium_crypto::{AuthPubKey, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::{
    CanonicalCbor, CborValue, MAX_CBOR_DEPTH, decode_strict_cbor_with_limits,
};
use lemmarium_protocol::executor::{BlockHistoryView, bft_quorum_for_roster, select_witnesses};
use lemmarium_protocol::types::{
    BlockFinalizedAnnounce, BlockHeader, BlockShardPush, BlockShardSync, FinalityCert,
    StreamStatus, TAG_BLOCK_FINALIZED_ANNOUNCE, TAG_BLOCK_SHARD_PUSH, Vote,
};

use crate::p2p::s2d::{
    AnnounceOutcome, MAX_SHARD_UPLOAD_PER_PEER, ShardIngestOutcome, full_shard_bitmask,
    verify_announce,
};
use crate::p2p::wire::{max_wire_cbor_items, write_status, write_status_and_frame};

use super::super::super::archive_da::{
    ensure_missing_tx_records, spawn_post_commit_archive_tasks,
};
use super::super::super::bft_driver::{finalize_and_commit_block, resolve_effective_pre_roster};
use super::super::super::wire_server::is_on_chain_roster_peer;
use super::super::super::{NodeCore, NodeInner};
use super::super::block_pull::spawn_lagging_block_sync_if_idle;
use super::super::{
    ShardIngestError, is_roster_peer_locked, peer_endpoint_id_hint, record_peer_violation,
};
use super::fanout::post_process_shard_ingest;
use super::pull_tick::run_s2d_pull_and_fallback_tick;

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

pub(in crate::p2p::node) async fn handle_block_announce_0x82(node: Arc<NodeInner>, bytes: &[u8]) {
    if bytes.is_empty() || bytes[0] != TAG_BLOCK_FINALIZED_ANNOUNCE {
        return;
    }
    let payload = &bytes[1..];
    let Ok(val) = decode_strict_cbor_with_limits(
        payload,
        MAX_CBOR_DEPTH,
        max_wire_cbor_items(payload.len()),
    ) else {
        return;
    };
    let Ok(ann) = BlockFinalizedAnnounce::from_cbor(&val) else {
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
        Ok(AnnounceOutcome::Registered) => {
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
pub(in crate::p2p::node::s2d_sync) fn detect_and_halt_on_conflicting_committed_finality(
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
                    have_bitmask,
                });
            }
            Ok(AnnounceOutcome::Registered) => {
                let mut core = node.core.lock().unwrap();
                core.max_seen_peer_height = core.max_seen_peer_height.max(ann.header.block_height);
            }
            Ok(AnnounceOutcome::AlreadyCompleted | AnnounceOutcome::ShardSetCapReached) => {}
            Err("height_ahead_need_sync") => {
                return Err(ShardIngestError::HeightAhead);
            }
            Err(
                "missing roster"
                | "missing prev meta"
                | "shard_set_id blacklisted after failed decode",
            ) => {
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
