//! Node status, Prometheus telemetry, peer roster version distribution, and LIP alert queries.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use lemmarium_crypto::NodeId;
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::executor::{BlockHistoryView, bft_quorum_for_roster};
use lemmarium_protocol::state_leaves::{
    GasSingletonLeaf, LipStateLeaf, PREFIX_LIP_STATE, key_gas_singleton,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{BlockHeader, FinalityCert};

use crate::p2p::node::NodeCore;
use crate::p2p::peer_dir::is_valid_software_version;

use super::super::{
    LiveNodeHandle, MAX_PUBLIC_PEERS_LIMIT, NodeStatusSnapshot, PrometheusMetricsSnapshot,
    PublicPeerInfo, UnknownLipAlert,
};

impl LiveNodeHandle {
    pub fn latest_height(&self) -> u64 {
        self.inner.core.lock().unwrap().store.latest_height()
    }

    pub fn get_header_and_cert(&self, height: u64) -> Option<(BlockHeader, FinalityCert)> {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .get_header_and_cert(height)
            .ok()
            .flatten()
    }

    pub async fn status_snapshot(&self) -> NodeStatusSnapshot {
        let connected_peers = self.inner.peers.read().await.len();
        let core = self.inner.core.lock().unwrap();
        let h = core.store.latest_height();
        let h_next = h + 1;
        let params = core.store.params_at(h_next);
        let meta = core.store.block_meta(h).expect("tip block_meta");
        let roster = core.store.roster_at(h).unwrap_or_default();
        let active_foundations = core.store.active_foundations_at(h_next);
        let supported_foundations = roster
            .get(&self.inner.node_id)
            .map(|l| l.supported_foundations_sorted.clone())
            .unwrap_or_else(|| active_foundations.clone());
        let gas = core
            .store
            .get_leaf(StateTreeId::Gas, &key_gas_singleton())
            .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok());
        let active_archive_count = gas
            .as_ref()
            .map(|g| g.active_archives_sorted.len())
            .unwrap_or_else(|| roster.values().filter(|l| l.is_archive).count());
        let chain_halted = bft_quorum_for_roster(self.inner.network, &params, roster.len())
            .is_none()
            || active_foundations.is_empty();
        let unknown_lip_alerts = compute_unknown_lip_alerts(&core, h, &roster, &params);
        let bundle_cfg = core.bundles.config();

        NodeStatusSnapshot {
            ok: !chain_halted,
            chain_halted,
            is_archive: self.inner.is_archive,
            serve_snapshots: bundle_cfg.serve_snapshots,
            serve_catalog: bundle_cfg.serve_catalog || bundle_cfg.serve_snapshots,
            connected_peers,
            supported_foundations,
            network: self.inner.network,
            genesis_hash: self.inner.genesis_hash,
            chain_context_hash: core.store.active_chain_hash(h_next),
            latest_height: h,
            latest_header_hash: meta.header_hash,
            recommended_block_ref: h,
            tx_inclusion_window_blocks: params.tx_inclusion_window_blocks,
            active_roster_count: roster.len(),
            active_archive_count,
            enabled_sig_algs: params.enabled_sig_algs,
            active_foundations,
            base_rate: meta.next_base_rate,
            ema_base_rate: meta.next_ema_base_rate,
            transfer_fee: meta.next_transfer_fee_lemma,
            unknown_lip_alerts,
        }
    }

    /// Collect point-in-time node telemetry for the Prometheus `/metrics` exporter.
    pub async fn prometheus_snapshot(&self) -> PrometheusMetricsSnapshot {
        let connected_peers = self.inner.peers.read().await.len();
        let in_flight_verifies = self.inner.in_flight_verifications.lock().unwrap().len();
        let m = &self.inner.metrics;
        let core = self.inner.core.lock().unwrap();
        let h = core.store.latest_height();
        let h_next = h + 1;
        let params = core.store.params_at(h_next);
        let current_epoch = h.checked_div(params.blocks_per_epoch).unwrap_or(0);
        let meta = core.store.block_meta(h);
        let roster = core.store.roster_at(h).unwrap_or_default();
        let active_foundations = core.store.active_foundations_at(h_next);
        let gas = core
            .store
            .get_leaf(StateTreeId::Gas, &key_gas_singleton())
            .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok());
        let active_archive_count = gas
            .as_ref()
            .map(|g| g.active_archives_sorted.len())
            .unwrap_or_else(|| roster.values().filter(|l| l.is_archive).count());
        let chain_halted = bft_quorum_for_roster(self.inner.network, &params, roster.len())
            .is_none()
            || active_foundations.is_empty();
        let unknown_lip_alerts_count = compute_unknown_lip_alerts(&core, h, &roster, &params).len();
        let safety_halted = core.bft.safety_halt_reason().is_some();
        let bft_round = core.bft.round;
        let roster_ids: std::collections::BTreeSet<NodeId> = roster.keys().copied().collect();
        let roster_peer_versions = core.peer_dir.roster_version_distribution(&roster_ids);
        let peer_scores = core.peer_scores.summary(Instant::now());
        let pending_ledger_txs = core.pending_ledger_txs.len();
        let pending_records = core.pending_records.len();
        let pending_disputes = core.pending_disputes.len();
        let sealed_sectors = core.archive.sealed_sector_count();
        let pack_files = core.archive.pack_file_count();
        let tail_zst_bytes = core.archive.tail_zst_bytes();
        let hot_cache_bytes = core.archive.hot_cache_bytes();
        let staging_bytes = core.archive.staging_bytes();
        let (base_rate_lemma, ema_base_rate_lemma, transfer_fee_lemma) = meta
            .map(|bm| {
                (
                    bm.next_base_rate,
                    bm.next_ema_base_rate,
                    bm.next_transfer_fee_lemma,
                )
            })
            .unwrap_or((
                lemmarium_protocol::params::MIN_BASE_RATE_LEMMA,
                lemmarium_protocol::params::MIN_BASE_RATE_LEMMA,
                0,
            ));

        PrometheusMetricsSnapshot {
            network: self.inner.network,
            is_archive: self.inner.is_archive,
            latest_height: h,
            current_epoch,
            chain_halted,
            safety_halted,
            bft_round,
            active_roster_count: roster.len(),
            active_archive_count,
            unknown_lip_alerts_count,
            base_rate_lemma,
            ema_base_rate_lemma,
            transfer_fee_lemma,
            connected_peers,
            roster_peer_versions,
            peer_scores,
            pending_ledger_txs,
            pending_records,
            pending_disputes,
            in_flight_verifies,
            sealed_sectors,
            pack_files,
            tail_zst_bytes,
            hot_cache_bytes,
            staging_bytes,
            blocks_committed: m.blocks_committed.load(Ordering::Relaxed),
            handshakes_ok: m.handshakes_ok.load(Ordering::Relaxed),
            handshakes_rejected: m.handshakes_rejected.load(Ordering::Relaxed),
            relay_only_rejected: m.relay_only_rejected.load(Ordering::Relaxed),
            shards_pushed_ok: m.shards_pushed_ok.load(Ordering::Relaxed),
            shards_rejected_invalid: m.shards_rejected_invalid.load(Ordering::Relaxed),
            shard_pulls_sent: m.shard_pulls_sent.load(Ordering::Relaxed),
            shard_pulls_timeout: m.shard_pulls_timeout.load(Ordering::Relaxed),
            block_fallbacks_0x74: m.block_fallbacks_0x74.load(Ordering::Relaxed),
            gossip_blk_received: m.gossip_blk_received.load(Ordering::Relaxed),
            gossip_blk_lagged: m.gossip_blk_lagged.load(Ordering::Relaxed),
            gossip_tx_received: m.gossip_tx_received.load(Ordering::Relaxed),
            gossip_tx_lagged: m.gossip_tx_lagged.load(Ordering::Relaxed),
            committee_proposes_handled: m.committee_proposes_handled.load(Ordering::Relaxed),
            committee_records_sealed: m.committee_records_sealed.load(Ordering::Relaxed),
            committee_attempt_escalations: m.committee_attempt_escalations.load(Ordering::Relaxed),
            da_pushes_received: m.da_pushes_received.load(Ordering::Relaxed),
            da_receipts_signed: m.da_receipts_signed.load(Ordering::Relaxed),
            archive_audits_sent: m.archive_audits_sent.load(Ordering::Relaxed),
            archive_audits_verified: m.archive_audits_verified.load(Ordering::Relaxed),
            source_pulls_0x72: m.source_pulls_0x72.load(Ordering::Relaxed),
            double_signs_detected: m.double_signs_detected.load(Ordering::Relaxed),
            heartbeats_sent: m.heartbeats_sent.load(Ordering::Relaxed),
        }
    }

    pub fn roster_peer_versions(&self) -> BTreeMap<String, usize> {
        let core = self.inner.core.lock().unwrap();
        let h = core.store.latest_height();
        let roster = core.store.roster_at(h).unwrap_or_default();
        let roster_ids: BTreeSet<NodeId> = roster.keys().copied().collect();
        core.peer_dir.roster_version_distribution(&roster_ids)
    }

    /// Bounded public peer directory snapshot for `lmr_getPeers` (`SPEC-05 §3.1`).
    /// Exposes ONLY `node_id`, `role`, cryptographically verified `software_version`,
    /// `connected`, and locally observed `last_seen_unix_ms` (zero IP / `EndpointId` leakage).
    pub async fn public_peers_snapshot(
        &self,
        roster_only: bool,
        limit: usize,
    ) -> Vec<PublicPeerInfo> {
        let capped_limit = limit.clamp(1, MAX_PUBLIC_PEERS_LIMIT);
        let connected_ids: BTreeSet<NodeId> =
            self.inner.peers.read().await.keys().copied().collect();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(1)
            .max(1);

        let core = self.inner.core.lock().unwrap();
        let h = core.store.latest_height();
        let roster = core.store.roster_at(h).unwrap_or_default();

        let mut candidate_ids: BTreeSet<NodeId> = BTreeSet::new();
        candidate_ids.insert(self.inner.node_id);
        candidate_ids.extend(connected_ids.iter().copied());
        for (&nid, _) in core.peer_dir.iter() {
            candidate_ids.insert(nid);
        }

        let mut out = Vec::with_capacity(candidate_ids.len());
        for nid in candidate_ids {
            let (is_roster, role) = match roster.get(&nid) {
                Some(leaf) if leaf.is_archive => (true, "archive"),
                Some(_) => (true, "validator"),
                None => (false, "observer"),
            };
            if roster_only && !is_roster {
                continue;
            }
            let connected = nid == self.inner.node_id || connected_ids.contains(&nid);
            let software_version = core
                .peer_dir
                .get(&nid)
                .filter(|rec| is_valid_software_version(&rec.software_version))
                .map(|rec| rec.software_version.clone())
                .or_else(|| {
                    (nid == self.inner.node_id).then(|| env!("CARGO_PKG_VERSION").to_string())
                });
            let last_seen_unix_ms = if connected {
                now_ms
            } else {
                core.peer_dir.last_seen_unix_ms(&nid).unwrap_or(0)
            };
            out.push(PublicPeerInfo {
                node_id: nid,
                role,
                software_version,
                connected,
                last_seen_unix_ms,
            });
        }

        // Anti-Sybil deterministic ordering: bonded roster peers first, then connected peers,
        // then most recently seen observers, then ascending `node_id`.
        out.sort_by(|a, b| {
            let a_obs = a.role == "observer";
            let b_obs = b.role == "observer";
            a_obs
                .cmp(&b_obs)
                .then_with(|| b.connected.cmp(&a.connected))
                .then_with(|| b.last_seen_unix_ms.cmp(&a.last_seen_unix_ms))
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        out.truncate(capped_limit);
        out
    }
}

fn compute_unknown_lip_alerts(
    core: &NodeCore,
    h: u64,
    roster: &BTreeMap<NodeId, lemmarium_protocol::state_leaves::RosterNodeLeaf>,
    params: &lemmarium_protocol::params::ProtocolParams,
) -> Vec<UnknownLipAlert> {
    let mut alerts = Vec::new();
    let mut on_chain_lips: BTreeMap<u32, LipStateLeaf> = BTreeMap::new();
    for (k, v) in core
        .store
        .scan_prefix(StateTreeId::Roster, &[PREFIX_LIP_STATE])
    {
        if k.len() == 5
            && let Ok(cv) = decode_strict_cbor(&v)
            && let Ok(lip) = LipStateLeaf::from_cbor(&cv)
        {
            let lid = u32::from_be_bytes(k[1..5].try_into().unwrap());
            on_chain_lips.insert(lid, lip);
        }
    }

    // Count warmed eligible voters (`SPEC-04 §2.2`)
    let mut eligible = 0u128;
    let mut votes: BTreeMap<u32, u128> = BTreeMap::new();
    for leaf in roster.values() {
        if !leaf.leave_deferred
            && (h + 1).saturating_sub(leaf.joined_block) >= params.blocks_per_epoch
        {
            eligible += 1;
            for &lid in &leaf.supported_features_sorted {
                if lid >= 1 {
                    *votes.entry(lid).or_insert(0) += 1;
                }
            }
        }
    }

    // 1. Check on-chain `0x04` LOCKED_IN / ACTIVE unknown LIPs
    for (&lid, state) in &on_chain_lips {
        if core.lips.known.contains_key(&lid) {
            continue;
        }
        let y = *votes.get(&lid).unwrap_or(&0);
        let support_bps = (y * 10_000)
            .checked_div(eligible)
            .map(|v| v.min(10_000) as u16)
            .unwrap_or(0);
        if state.status == LipStateLeaf::STATUS_ACTIVE {
            alerts.push(UnknownLipAlert {
                lip_id: lid,
                stage: "UPGRADE_REQUIRED",
                support_bps,
                activate_at_epoch_opt: Some(state.activate_at_epoch),
                blocks_remaining_opt: Some(0),
            });
        } else if state.status == LipStateLeaf::STATUS_LOCKED_IN {
            let act_h = state
                .activate_at_epoch
                .saturating_mul(params.blocks_per_epoch);
            alerts.push(UnknownLipAlert {
                lip_id: lid,
                stage: "LOCKED_IN",
                support_bps,
                activate_at_epoch_opt: Some(state.activate_at_epoch),
                blocks_remaining_opt: Some(act_h.saturating_sub(h)),
            });
        }
    }

    // 2. Check signaling unknown LIPs reaching >= 25% (`ADVISORY`)
    for (lid, yes) in votes {
        if core.lips.known.contains_key(&lid) || on_chain_lips.contains_key(&lid) {
            continue;
        }
        if let Some(raw_bps) = (yes * 10_000).checked_div(eligible) {
            let bps = raw_bps.min(10_000) as u16;
            if bps >= 2_500 {
                alerts.push(UnknownLipAlert {
                    lip_id: lid,
                    stage: "ADVISORY",
                    support_bps: bps,
                    activate_at_epoch_opt: None,
                    blocks_remaining_opt: None,
                });
            }
        }
    }

    alerts.sort_by_key(|a| a.lip_id);
    alerts
}
