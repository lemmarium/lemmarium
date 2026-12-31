//! Outbound S2d Wave-1 striped shard seeding, bounded 1-hop cut-through forwarding,
//! post-reconstruction block commit, and `0x7A(HAVE)` bitmask fanout.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{BlockHistoryView, select_witnesses};
use lemmarium_protocol::types::{
    Block, BlockShardPush, BlockShardSync, TAG_BLOCK_FINALIZED_ANNOUNCE, TAG_BLOCK_SHARD_PUSH,
    TAG_BLOCK_SHARD_SYNC,
};

use crate::p2p::s2d::{ShardIngestOutcome, build_announce_and_shards, full_shard_bitmask};

use super::super::super::archive_da::{
    ensure_missing_tx_records, spawn_post_commit_archive_tasks,
};
use super::super::super::bft_driver::{finalize_and_commit_block, resolve_effective_pre_roster};
use super::super::super::wire_server::{
    get_or_connect_peer, remove_peer_if_matching, send_one_way_typed, send_one_way_typed_timeout,
};
use super::super::super::{ByzantineMode, NodeInner};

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
