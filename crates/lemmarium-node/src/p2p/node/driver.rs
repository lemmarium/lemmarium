//! Background driver loop (BFT tick, S2d pull/fallback, PeerDirectory, Archive DA, auto-heartbeat) and shutdown.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::p2p::s2d::SHARD_PULL_INTERVAL;

use super::{LiveP2pNode, NodeInner, archive_da, bft_driver, committee_disputes, s2d_sync};

pub(super) async fn run_background_driver_loop(node: Arc<NodeInner>) {
    let mut last_pull = Instant::now();
    let mut last_sync = Instant::now();
    let mut last_peer_dir_sync = Instant::now();
    let mut last_peer_score_maint = Instant::now();
    let mut last_da_retry = Instant::now();
    let mut last_review_tick = Instant::now();
    let mut last_genesis_ready: Option<Instant> = None;
    let mut last_observed_height = node.core.lock().unwrap().store.latest_height();
    let mut replayed_wal = false;
    while !node.stopped.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if node.stopped.load(Ordering::Acquire) {
            break;
        }

        // #13, #30 & PeerScoreTable roster sync: whenever committed tip height advances
        // (block commit or snapshot import), immediately project newly-bonded
        // pre-discovered Roster peers into `MemoryLookup`, prune exited non-roster
        // endpoints, refresh `PeerScoreTable` roster flags, and reconcile local
        // `0x32 NODE_HEARTBEAT` target / 2-block confirmation retry!
        let cur_height = node.core.lock().unwrap().store.latest_height();
        if cur_height != last_observed_height {
            last_observed_height = cur_height;
            committee_disputes::refresh_roster_lookup_from_directory(&node);
            {
                let mut core = node.core.lock().unwrap();
                let roster_ids = core.active_roster_ids();
                core.peer_scores.prune_expired(Instant::now());
                core.peer_scores.sync_roster(&roster_ids);
            }
            let node_hb = node.clone();
            tokio::spawn(async move {
                committee_disputes::maybe_emit_auto_heartbeat(node_hb).await;
            });
            committee_disputes::maybe_spawn_review_panel_tasks(node.clone());
        }

        // Periodic `PeerScoreTable` maintenance: prune expired endpoint hard bans and
        // keep cached `is_roster` flags aligned with the active on-chain Roster.
        if last_peer_score_maint.elapsed() >= Duration::from_secs(10) {
            last_peer_score_maint = Instant::now();
            let mut core = node.core.lock().unwrap();
            let roster_ids = core.active_roster_ids();
            core.peer_scores.prune_expired(Instant::now());
            core.peer_scores.sync_roster(&roster_ids);
        }

        // #08: On production networks (`Mainnet | Testnet`), automatically broadcast
        // our signed `0x60 GENESIS_READY` every ~2 seconds while at an ignition or
        // social-recovery height until that height commits, so seeds converge without
        // manual CLI intervention (including staggered connects & lagging-seed restarts).
        if node.network.is_production()
            && last_genesis_ready.is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
        {
            let should_broadcast_ignition = {
                let core = node.core.lock().unwrap();
                let h_next = core.store.latest_height() + 1;
                bft_driver::is_ignition_height(&core.store, h_next)
                    && bft_driver::ignition_seed_pubkeys(&core.store, h_next)
                        .is_some_and(|seeds| seeds.contains_key(&node.node_id))
            };
            if !should_broadcast_ignition {
                last_genesis_ready = Some(Instant::now());
            } else if !node.peers.read().await.is_empty()
                || !node.known_endpoints.read().await.is_empty()
            {
                last_genesis_ready = Some(Instant::now());
                let node_ig = node.clone();
                tokio::spawn(async move {
                    let _ = committee_disputes::broadcast_genesis_ready_inner(&node_ig).await;
                });
            }
        }

        // On startup, once we have >= 1 peer, replay any persisted WAL votes for current height
        if !replayed_wal && !node.peers.read().await.is_empty() {
            replayed_wal = true;
            let replay_acts = {
                let core = node.core.lock().unwrap();
                core.bft.replay_wal_votes_for_current_round(&core.wal)
            };
            if !replay_acts.is_empty() {
                bft_driver::dispatch_bft_actions(node.clone(), replay_acts).await;
            }
        }

        // Auto-propose & BFT round timeout tick + Committee `attempt > 0` escalation
        committee_disputes::maybe_escalate_committee_attempts(node.clone()).await;
        if last_review_tick.elapsed() >= Duration::from_secs(2) {
            last_review_tick = Instant::now();
            committee_disputes::maybe_spawn_review_panel_tasks(node.clone());
        }
        let local_archive_active =
            node.is_archive && node.core.lock().unwrap().local_heartbeat_target.is_archive;
        if local_archive_active {
            archive_da::maybe_seal_new_sectors_and_heartbeat(node.clone()).await;
            let next_h = node.core.lock().unwrap().store.latest_height() + 1;
            archive_da::maybe_emit_archive_audit_for_height(node.clone(), next_h).await;
        }
        bft_driver::run_bft_auto_produce_tick(&node).await;

        // Periodic `SHARD_PULL_INTERVAL` (`100 ms`) S2d rarest-first `0x7A(WANT_SHARD)` pulls
        // & `6.0 s` `0x74` fallback. Skip spawn completely when no S2d block is in-flight!
        if last_pull.elapsed() >= SHARD_PULL_INTERVAL {
            last_pull = Instant::now();
            if node.core.lock().unwrap().s2d.has_active_inflight() {
                let node_c = node.clone();
                tokio::spawn(async move {
                    s2d_sync::run_s2d_pull_and_fallback_tick(node_c).await;
                });
            }
        }

        // Periodic lagging catch-up check (`0x74 WANT_BLOCK`), strictly skipped while S2d
        // is actively assembling a tip block OR when no peer is known to be ahead (prevents
        // healthy nodes from hijacking `0x74` during fresh S2d propagation!).
        if last_sync.elapsed() >= Duration::from_millis(1_500) {
            last_sync = Instant::now();
            let should_sync = {
                let core = node.core.lock().unwrap();
                let local_h = core.store.latest_height();
                !core.s2d.has_active_inflight()
                    && (node.sync_recheck_needed.load(Ordering::Acquire)
                        || core.max_seen_peer_height > local_h + 1
                        || (core.max_seen_peer_height > local_h
                            && core.last_block_committed_at.elapsed() >= Duration::from_secs(4))
                        || (node.auto_produce_blocks
                            && core.last_block_committed_at.elapsed() >= Duration::from_secs(5)))
            };
            if should_sync {
                s2d_sync::spawn_lagging_block_sync_if_idle(node.clone());
            }
        }

        // Periodic off-chain signed PeerDirectory sync (`/lemmarium/peerdir/1`) + auto `0x32` heartbeat.
        // Strictly yields to Lane 0 active tip block S2d shard transfers (`SPEC-01 §0.4 / SPEC-03 §1`)!
        if last_peer_dir_sync.elapsed() >= Duration::from_secs(4) {
            last_peer_dir_sync = Instant::now();
            let s2d_busy = node.core.lock().unwrap().s2d.has_active_inflight();
            let node_pd = node.clone();
            tokio::spawn(async move {
                if !s2d_busy {
                    committee_disputes::sync_peer_directory_with_peers(node_pd.clone(), 3).await;
                }
                committee_disputes::maybe_emit_auto_heartbeat(node_pd).await;
            });
        }

        // Periodic Archive DA convergence retry loop (`SPEC-03 §2.2`): retries `0x72` & re-emits `0x78`
        // for any committed `0x11` stub or pending `PASS` record not yet `0x14` DA-confirmed!
        if node.is_archive
            && last_da_retry.elapsed() >= Duration::from_millis(2_000)
            && node
                .da_retry_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            last_da_retry = Instant::now();
            let node_da = node.clone();
            tokio::spawn(async move {
                archive_da::run_archive_da_convergence_retry_tick(node_da.clone()).await;
                node_da.da_retry_in_flight.store(false, Ordering::Release);
            });
        }
    }
}

impl LiveP2pNode {
    /// Gracefully shut down the node (or simulate crash stop, flushing SQLite/WAL cleanly).
    pub async fn shutdown(self) {
        self.inner.stopped.store(true, Ordering::Release);
        for t in &self.tasks {
            t.abort();
        }
        for t in self.tasks {
            let _ = t.await;
        }
        let _ = self.gossip_blk.shutdown().await;
        let _ = self.gossip_tx.shutdown().await;
        let _ = self.router.shutdown().await;
    }
}
