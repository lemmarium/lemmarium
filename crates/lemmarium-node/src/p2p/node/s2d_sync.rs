//! S2d RS-FEC block dissemination (`0x82/0x79/0x7A`), rarest-first shard pull & fallback,
//! and `0x74/0x75` paginated block sync (genesis + tail catch-up).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::{Connection, ConnectionError, PathId, SendStream};
use lemmarium_crypto::{AuthPubKey, Hash32, NodeId};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::{BlockHistoryView, apply_block, select_witnesses};
use lemmarium_protocol::params::GenesisConfig;
use lemmarium_protocol::types::{
    Block, BlockFinalizedAnnounce, BlockResponse, BlockShardPush, BlockShardSync, StreamStatus,
    TAG_BLOCK_FINALIZED_ANNOUNCE, TAG_BLOCK_RESPONSE, TAG_BLOCK_SHARD_PUSH, TAG_BLOCK_SHARD_SYNC,
    TAG_WANT_BLOCK, WantBlock,
};

use crate::archive::decode_wire_zstd;
use crate::bft::{BftAction, BftEngine};
use crate::p2p::s2d::{
    AnnounceOutcome, MAX_SHARD_UPLOAD_PER_PEER, ShardIngestOutcome, build_announce_and_shards,
    full_shard_bitmask, verify_announce,
};
use crate::p2p::wire::{
    DEFAULT_STREAM_IO_TIMEOUT, read_frame, read_status, read_status_and_frame, write_status,
    write_status_and_frame, write_status_and_frame_timeout, write_typed_frame,
    write_typed_frame_timeout,
};

use super::archive_da::{
    ensure_missing_tx_records, resolve_records_for_body, spawn_post_commit_archive_tasks,
};
use super::bft_driver::{bft_quorum_q, commit_finalized_block, make_bft_config_for_height};
use super::wire_server::{get_or_connect_peer, send_one_way_typed, send_one_way_typed_timeout};
use super::{ByzantineMode, LiveP2pNode, NodeCore, NodeInner};

impl LiveP2pNode {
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
                Ok(Ok(resp))
            }
            Err(status) => Ok(Err(status)),
        }
    }
}

pub(super) async fn handle_want_block_0x74(
    node: &NodeInner,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(req) = WantBlock::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    let Ok(_permit) = node.block_sync_sem.clone().try_acquire_owned() else {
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

pub(super) async fn handle_shard_push_0x79(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(push) = BlockShardPush::from_cbor(val) else {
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
            let trigger_pull = {
                let mut core = node.core.lock().unwrap();
                core.s2d
                    .on_peer_have(peer_node_id, block_height, header_hash, have_bitmask);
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
            if write_status_and_frame(&mut send, TAG_BLOCK_SHARD_PUSH, push.encode_canonical())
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

/// Wave-1 S2d announcement (`0x82` on `TopicId_blk`) + striped `0x79` shard push to direct peers.
pub(super) async fn announce_and_seed_s2d(node: Arc<NodeInner>, block: Block) {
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
                        node_c.peers.write().await.remove(&target);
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
            if commit_finalized_block(&node, &block) {
                spawn_post_commit_archive_tasks(&node, next_h);
            }
        }
        Ok(AnnounceOutcome::Registered { .. }) => {}
        Ok(AnnounceOutcome::AlreadyCompleted | AnnounceOutcome::ShardSetCapReached) => {}
        Err("height_ahead_need_sync") => {
            // Node is lagging behind `h`: trigger `0x74 WANT_BLOCK` catch-up!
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
                                    node_c.peers.write().await.remove(&target);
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
            // Commit reconstructed block + inform BftEngine (`on_finalized_block`) + advertise full HAVE
            // to ALL connected peers (including `from_peer`, which may still be missing other shards!).
            {
                let mut core = node.core.lock().unwrap();
                let _ = core.bft.on_finalized_block((*block).clone(), |_, _| true);
            }
            let next_h = block.header.block_height + 1;
            if commit_finalized_block(&node, &block) {
                spawn_post_commit_archive_tasks(&node, next_h);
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

pub(super) fn run_s2d_pull_and_fallback_tick(
    node: Arc<NodeInner>,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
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
                            if let Some(rtt) = conn.rtt(PathId::ZERO) {
                                core.geo.record_rtt(peer, rtt);
                            }
                            core.s2d.finish_inflight_pull(h, hh, shard_idx, peer, None);
                        }
                        if let Ok(res) = ingest_shard_push_verified(&node_c, peer, &push) {
                            let need_more = matches!(res, ShardIngestOutcome::StoredNew { .. });
                            post_process_shard_ingest(node_c.clone(), peer, push, res, false).await;
                            if need_more {
                                // Event-driven sliding window refill: immediately pipeline next missing shard
                                // without waiting for the 100ms polling tick!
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

pub(super) async fn run_lagging_block_sync_tick(node: Arc<NodeInner>) {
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
                .unwrap_or_else(|_| Err(ConnectionError::LocallyClosed))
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
                        if fc_ok && commit_finalized_block(&node, &blk) {
                            committed_any = true;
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
