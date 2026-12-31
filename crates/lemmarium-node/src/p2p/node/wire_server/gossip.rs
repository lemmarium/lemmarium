//! Dual-topic `iroh-gossip` receiver loops (`TopicId_blk` and `TopicId_tx`) and Lane 0 throttled broadcast.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use iroh_gossip::{Event, GossipReceiver};
use tokio::sync::{Semaphore, mpsc};

use super::super::{LiveP2pNode, NodeInner, archive_da, s2d_sync};

/// Bounded decoupled gossip ingress queue capacity & worker concurrency (`F-16`).
const GOSSIP_QUEUE_CAP: usize = 2048;
const GOSSIP_WORKERS: usize = 4;

impl LiveP2pNode {
    /// Broadcast an `0x80` tx payload on `TopicId_tx` honoring Lane 0 preemption!
    pub async fn broadcast_tx_gossip(&self, raw_frame_bytes: Vec<u8>) -> Result<(), String> {
        let inflight = self.inner.core.lock().unwrap().s2d.has_active_inflight();
        if inflight {
            self.inner
                .metrics
                .tx_lane0_throttles
                .fetch_add(1, Ordering::Relaxed);
            // Yield bandwidth to Lane 0 active tip shard transfers (`SPEC-01 §0.4 / SPEC-03 §1`)
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        self.inner
            .gossip_tx_tx
            .broadcast(Bytes::from(raw_frame_bytes))
            .await
            .map_err(|e| e.to_string())
    }
}

pub(in crate::p2p::node) async fn run_gossip_blk_loop(node: Arc<NodeInner>, mut rx: GossipReceiver) {
    // F-16: Decouple `rx.next()` from verification/sync via a bounded `mpsc(2048)` queue +
    // bounded worker semaphore so heavy sync never stalls gossip reception (`Event::Lagged`).
    let (q_tx, mut q_rx) = mpsc::channel::<Bytes>(GOSSIP_QUEUE_CAP);
    let worker_node = node.clone();
    let worker_task = tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(GOSSIP_WORKERS));
        while let Some(content) = q_rx.recv().await {
            if worker_node.stopped.load(Ordering::Acquire) {
                break;
            }
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let n_c = worker_node.clone();
            tokio::spawn(async move {
                let _permit = permit;
                s2d_sync::handle_block_announce_0x82(n_c, &content).await;
            });
        }
    });

    while !node.stopped.load(Ordering::Acquire) {
        let next = tokio::time::timeout(Duration::from_millis(200), rx.next()).await;
        match next {
            Ok(Some(Ok(Event::Received(msg)))) => {
                node.metrics
                    .gossip_blk_received
                    .fetch_add(1, Ordering::Relaxed);
                if q_tx.try_send(msg.content).is_err() {
                    // R2A-11: Schedule catch-up sync if an `0x82` block announce was dropped!
                    node.sync_recheck_needed.store(true, Ordering::Release);
                }
            }
            Ok(Some(Ok(Event::Lagged))) => {
                node.metrics
                    .gossip_blk_lagged
                    .fetch_add(1, Ordering::Relaxed);
                // R2A-11: Trigger `0x74` catch-up check after `TopicId_blk` lag!
                node.sync_recheck_needed.store(true, Ordering::Release);
            }
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => {}
        }
    }
    drop(q_tx);
    worker_task.abort();
}

pub(in crate::p2p::node) async fn run_gossip_tx_loop(node: Arc<NodeInner>, mut rx: GossipReceiver) {
    // F-16: Decouple `TopicId_tx` reception from heavy verification / DA promotion via bounded queue.
    let (q_tx, mut q_rx) = mpsc::channel::<Bytes>(GOSSIP_QUEUE_CAP);
    let worker_node = node.clone();
    let worker_task = tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(GOSSIP_WORKERS));
        while let Some(content) = q_rx.recv().await {
            if worker_node.stopped.load(Ordering::Acquire) {
                break;
            }
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let n_c = worker_node.clone();
            tokio::spawn(async move {
                let _permit = permit;
                archive_da::handle_gossip_tx_bytes(n_c, &content).await;
            });
        }
    });

    while !node.stopped.load(Ordering::Acquire) {
        let next = tokio::time::timeout(Duration::from_millis(200), rx.next()).await;
        match next {
            Ok(Some(Ok(Event::Received(msg)))) => {
                node.metrics
                    .gossip_tx_received
                    .fetch_add(1, Ordering::Relaxed);
                let _ = q_tx.try_send(msg.content);
            }
            Ok(Some(Ok(Event::Lagged))) => {
                node.metrics
                    .gossip_tx_lagged
                    .fetch_add(1, Ordering::Relaxed);
            }
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => {}
        }
    }
    drop(q_tx);
    worker_task.abort();
}
