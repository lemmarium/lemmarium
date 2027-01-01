//! Dual-topic `iroh-gossip` receiver loops (`TopicId_blk` and `TopicId_tx`) and Lane 0 throttled broadcast.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use iroh_gossip::{Event, GossipReceiver};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use super::super::{LiveP2pNode, NodeInner, archive_da, s2d_sync};

/// Bounded decoupled gossip ingress queue capacities, byte-weighted RAM budgets, and worker
/// concurrency (`F-16`, `C3`).
const GOSSIP_BLK_QUEUE_CAP: usize = 128;
const GOSSIP_TX_QUEUE_CAP: usize = 128;
const GOSSIP_BLK_QUEUE_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const GOSSIP_TX_QUEUE_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const GOSSIP_WORKERS: usize = 4;

fn try_enqueue_gossip_bytes(
    q_tx: &mpsc::Sender<(Bytes, OwnedSemaphorePermit)>,
    byte_budget: &Arc<Semaphore>,
    content: Bytes,
) -> bool {
    let cost = u32::try_from(content.len().max(1)).unwrap_or(u32::MAX);
    let Ok(byte_permit) = byte_budget.clone().try_acquire_many_owned(cost) else {
        return false;
    };
    q_tx.try_send((content, byte_permit)).is_ok()
}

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
    // F-16 / C3: Decouple `rx.next()` from verification/sync via a count- AND byte-bounded queue
    // (`<= 128` msgs, `<= 16 MiB`) + bounded worker semaphore so sync never stalls gossip reception.
    let byte_budget = Arc::new(Semaphore::new(GOSSIP_BLK_QUEUE_BUDGET_BYTES));
    let (q_tx, mut q_rx) = mpsc::channel::<(Bytes, OwnedSemaphorePermit)>(GOSSIP_BLK_QUEUE_CAP);
    let worker_node = node.clone();
    let worker_task = tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(GOSSIP_WORKERS));
        while let Some((content, byte_permit)) = q_rx.recv().await {
            if worker_node.stopped.load(Ordering::Acquire) {
                drop(byte_permit);
                break;
            }
            let Ok(permit) = sem.clone().acquire_owned().await else {
                drop(byte_permit);
                break;
            };
            let n_c = worker_node.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _byte_permit = byte_permit;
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
                if !try_enqueue_gossip_bytes(&q_tx, &byte_budget, msg.content) {
                    // R2A-11 / C3: Schedule catch-up sync if an `0x82` block announce was dropped!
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
    // F-16 / C3: Decouple `TopicId_tx` reception from heavy verification / DA promotion via a
    // count- AND byte-bounded queue (`<= 128` msgs, `<= 16 MiB`).
    let byte_budget = Arc::new(Semaphore::new(GOSSIP_TX_QUEUE_BUDGET_BYTES));
    let (q_tx, mut q_rx) = mpsc::channel::<(Bytes, OwnedSemaphorePermit)>(GOSSIP_TX_QUEUE_CAP);
    let worker_node = node.clone();
    let worker_task = tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(GOSSIP_WORKERS));
        while let Some((content, byte_permit)) = q_rx.recv().await {
            if worker_node.stopped.load(Ordering::Acquire) {
                drop(byte_permit);
                break;
            }
            let Ok(permit) = sem.clone().acquire_owned().await else {
                drop(byte_permit);
                break;
            };
            let n_c = worker_node.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _byte_permit = byte_permit;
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
                let _ = try_enqueue_gossip_bytes(&q_tx, &byte_budget, msg.content);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn c3_gossip_queue_enforces_byte_budget_and_releases_permits() {
        let budget = Arc::new(Semaphore::new(1024));
        let (tx, mut rx) = mpsc::channel::<(Bytes, OwnedSemaphorePermit)>(2);

        // First 600 B message consumes 600 permits
        assert!(try_enqueue_gossip_bytes(&tx, &budget, Bytes::from(vec![0xAA; 600])));
        assert_eq!(budget.available_permits(), 424);

        // Second 600 B message exceeds remaining 424 B budget -> rejected without leaking permits!
        assert!(!try_enqueue_gossip_bytes(&tx, &budget, Bytes::from(vec![0xBB; 600])));
        assert_eq!(budget.available_permits(), 424);

        // 400 B message fits in remaining budget and fills channel capacity (2)
        assert!(try_enqueue_gossip_bytes(&tx, &budget, Bytes::from(vec![0xCC; 400])));
        assert_eq!(budget.available_permits(), 24);

        // Channel full -> rejected and permits NOT leaked!
        assert!(!try_enqueue_gossip_bytes(&tx, &budget, Bytes::from(vec![0xDD; 10])));
        assert_eq!(budget.available_permits(), 24);

        // Receiving and dropping releases exact byte permits back to budget
        let (b1, p1) = rx.recv().await.unwrap();
        assert_eq!(b1.len(), 600);
        drop(p1);
        assert_eq!(budget.available_permits(), 624);

        let (b2, p2) = rx.recv().await.unwrap();
        assert_eq!(b2.len(), 400);
        drop(p2);
        assert_eq!(budget.available_permits(), 1024);
    }
}
