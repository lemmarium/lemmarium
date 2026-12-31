//! Off-chain signed `PeerDirectory` (`/lemmarium/peerdir/1`) gossip, rotation, and endpoint
//! lookup synchronization.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iroh::{EndpointAddr, EndpointId, TransportAddr};
use lemmarium_crypto::NodeId;
use lemmarium_protocol::executor::BlockHistoryView;

use crate::p2p::direct_path::ensure_direct_path_before_send;
use crate::p2p::peer_dir::{
    MAX_DIRECT_ADDRS, MAX_PEER_DIR_FRAME_BYTES, PEER_DIR_ALPN, PeerDirectory,
    SignedEndpointRecord, direct_ip_addr_priority, prioritize_direct_ip_addrs,
};
use crate::p2p::peer_score::PeerScoreTable;

use super::super::bft_driver::resolve_effective_pre_roster;
use super::super::wire_server::{
    insert_known_endpoint_bounded, lookup_roster_pk, snapshot_active_roster_ids,
};
use super::super::{NodeCore, NodeInner};

// ---------------------------------------------------------------------------
// Off-chain Signed PeerDirectory (`/lemmarium/peerdir/1`)
// ---------------------------------------------------------------------------

pub(in crate::p2p::node) fn dir_seq_meta_key(node_id: &NodeId) -> String {
    format!("dir_seq_{}", hex::encode(node_id))
}

pub(in crate::p2p::node) fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(1)
        .max(1)
}

/// Union of current BFT height's active witnesses (`core.bft.cfg.witnesses`) and the next
/// height's witnesses whenever resolvable (`#11`, `PeerScoreTable` active-witness protection).
pub(in crate::p2p::node) fn active_protected_witnesses(core: &NodeCore) -> BTreeSet<NodeId> {
    let mut protected: BTreeSet<NodeId> = core.bft.cfg.witnesses.iter().copied().collect();
    let cur_h = core.bft.cfg.height;
    let next_h = cur_h.saturating_add(1);
    let latest_h = core.store.latest_height();

    if latest_h >= cur_h {
        let next_cfg = super::bft_driver::make_bft_config_for_height(&core.store, next_h);
        if next_cfg.quorum > 0 {
            protected.extend(next_cfg.witnesses);
        }
        let tip_next_h = latest_h.saturating_add(1);
        if tip_next_h != cur_h && tip_next_h != next_h {
            let tip_cfg = super::bft_driver::make_bft_config_for_height(&core.store, tip_next_h);
            if tip_cfg.quorum > 0 {
                protected.extend(tip_cfg.witnesses);
            }
        }
    } else if let Some(fin_hh) = core.bft.finalized_hash
        && let Some(prop) = core.bft.proposals.get(&fin_hh)
        && let Some(pre_roster) = resolve_effective_pre_roster(&core.store, cur_h)
    {
        let next_params = core.store.params_at(next_h);
        let next_witnesses = lemmarium_protocol::executor::select_witnesses(
            &pre_roster,
            &prop.header.next_block_seed,
            next_h,
            &next_params,
        );
        protected.extend(next_witnesses);
    }

    protected
}

/// Merge operator-configured `static_bootstrap_addrs` (placed first so they are never crowded out)
/// with the latest verified dynamic `SignedEndpointRecord` addresses, deduplicated and capped at
/// `MAX_DIRECT_ADDRS` (`#14`).
pub(super) fn merge_static_and_dynamic_addr(
    ep_id: EndpointId,
    dynamic_addrs: impl IntoIterator<Item = SocketAddr>,
    static_addrs: Option<&BTreeSet<SocketAddr>>,
) -> EndpointAddr {
    let mut merged: Vec<TransportAddr> = Vec::new();
    let mut seen: BTreeSet<SocketAddr> = BTreeSet::new();
    if let Some(s_addrs) = static_addrs {
        for &sa in s_addrs {
            if merged.len() >= MAX_DIRECT_ADDRS {
                break;
            }
            if seen.insert(sa) {
                merged.push(TransportAddr::Ip(sa));
            }
        }
    }
    let mut dyn_ranked: Vec<(u8, SocketAddr)> = dynamic_addrs
        .into_iter()
        .map(|sa| (direct_ip_addr_priority(&sa), sa))
        .collect();
    dyn_ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, sa) in dyn_ranked {
        if merged.len() >= MAX_DIRECT_ADDRS {
            break;
        }
        if seen.insert(sa) {
            merged.push(TransportAddr::Ip(sa));
        }
    }
    EndpointAddr::from_parts(ep_id, merged)
}

/// Record a direct UDP `SocketAddr` observed on an authenticated inbound Roster connection into
/// `udp_lookup`, preserving any static bootstrap addresses and existing known direct addresses.
pub(in crate::p2p::node) fn record_observed_direct_addr(
    node: &NodeInner,
    ep_id: EndpointId,
    observed: SocketAddr,
) {
    if ep_id == node.endpoint_id {
        return;
    }
    let Some(lk) = &node.udp_lookup else {
        return;
    };
    let mut dynamic: Vec<SocketAddr> = vec![observed];
    if let Some(existing) = lk.get_endpoint_info(ep_id) {
        dynamic.extend(existing.ip_addrs().copied());
    }
    let static_addrs = node
        .static_bootstrap_addrs
        .lock()
        .unwrap()
        .get(&ep_id)
        .cloned();
    let merged = merge_static_and_dynamic_addr(ep_id, dynamic, static_addrs.as_ref());
    lk.set_endpoint_info(merged);
}

fn prune_stale_endpoints_from_lookup(node: &NodeInner, stale_eps: &[EndpointId]) {
    if stale_eps.is_empty() {
        return;
    }
    let Some(lk) = &node.udp_lookup else {
        return;
    };
    let static_snapshot = node.static_bootstrap_addrs.lock().unwrap().clone();
    for &old_ep in stale_eps {
        if old_ep == node.endpoint_id {
            continue;
        }
        if let Some(static_addrs) = static_snapshot.get(&old_ep) {
            let restored =
                merge_static_and_dynamic_addr(old_ep, std::iter::empty(), Some(static_addrs));
            lk.set_endpoint_info(restored);
        } else {
            lk.remove_endpoint_info(old_ep);
        }
    }
}

/// Synchronize all cached active on-chain `Roster` records from `core.peer_dir` into `udp_lookup`
/// via `MemoryLookup::set_endpoint_info` (preserving `static_bootstrap_addrs`), and prune
/// non-roster directory endpoints not pinned in `static_bootstrap_addrs` (`#13`, `#14`).
pub(in crate::p2p::node) fn refresh_roster_lookup_from_directory(node: &NodeInner) {
    let (roster_ids, roster_addrs, non_roster_eps, roster_nid_eps) = {
        let mut core = node.core.lock().unwrap();
        let roster_ids = core.active_roster_ids();
        let has_lookup = node.udp_lookup.is_some();
        let roster_addrs = if has_lookup {
            core.peer_dir.roster_endpoint_addrs(&roster_ids)
        } else {
            Vec::new()
        };
        let non_roster_eps = if has_lookup {
            core.peer_dir.non_roster_endpoints(&roster_ids)
        } else {
            Vec::new()
        };
        let roster_nid_eps: Vec<(NodeId, EndpointId)> = core
            .peer_dir
            .roster_records(&roster_ids)
            .into_iter()
            .filter_map(|rec| {
                EndpointId::from_bytes(&rec.iroh_endpoint_id)
                    .ok()
                    .map(|ep| (rec.node_id, ep))
            })
            .collect();
        (roster_ids, roster_addrs, non_roster_eps, roster_nid_eps)
    };

    if let Ok(mut known) = node.known_endpoints.try_write() {
        for (nid, ep_id) in roster_nid_eps {
            if known.contains_key(&nid) || known.len() < super::wire_server::MAX_KNOWN_ENDPOINTS {
                known.insert(nid, ep_id);
            } else if let Some(victim) = known.keys().find(|id| !roster_ids.contains(*id)).copied()
            {
                known.remove(&victim);
                known.insert(nid, ep_id);
            }
        }
    }

    let Some(lk) = &node.udp_lookup else {
        return;
    };

    let static_snapshot: BTreeMap<EndpointId, BTreeSet<SocketAddr>> =
        node.static_bootstrap_addrs.lock().unwrap().clone();

    for ep_addr in roster_addrs {
        let merged = merge_static_and_dynamic_addr(
            ep_addr.id,
            ep_addr.ip_addrs().copied(),
            static_snapshot.get(&ep_addr.id),
        );
        lk.set_endpoint_info(merged);
    }

    for ep_id in non_roster_eps {
        if ep_id == node.endpoint_id {
            continue;
        }
        if let Some(static_addrs) = static_snapshot.get(&ep_id) {
            let restored =
                merge_static_and_dynamic_addr(ep_id, std::iter::empty(), Some(static_addrs));
            lk.set_endpoint_info(restored);
        } else {
            lk.remove_endpoint_info(ep_id);
        }
    }
}

/// Refresh and sign our own `SignedEndpointRecord` whenever our direct addresses/endpoint changed,
/// our local record is missing/behind `core.self_dir_seq`, or `force` is set (`#12`).
///
/// Persists `next_seq = core.self_dir_seq.saturating_add(1).max(unix_ms)` into SQLite `meta`
/// strictly BEFORE signing so clock rewinds + port changes can never emit stale sequences.
fn refresh_self_peer_dir_record_locked(
    node: &NodeInner,
    core: &mut NodeCore,
    roster_ids: &BTreeSet<NodeId>,
    force: bool,
) -> (bool, Vec<EndpointId>) {
    let self_addr = node.endpoint.addr();
    let cur_addrs = prioritize_direct_ip_addrs(self_addr.ip_addrs().copied());
    let cur_ep_bytes = *self_addr.id.as_bytes();
    let needs_refresh = force
        || core.peer_dir.get(&node.node_id).is_none_or(|r| {
            r.direct_addrs != cur_addrs
                || r.iroh_endpoint_id != cur_ep_bytes
                || r.seq < core.self_dir_seq
        });
    if !needs_refresh {
        return (false, Vec::new());
    }
    let next_seq = core.self_dir_seq.saturating_add(1).max(current_unix_ms());
    let key = dir_seq_meta_key(&node.node_id);
    if let Err(e) = core.store.set_meta_u64(&key, next_seq) {
        eprintln!(
            "[WARN][PEER_DIR] failed to persist self_dir_seq={next_seq} to SQLite meta: {e}"
        );
        return (false, Vec::new());
    }
    core.self_dir_seq = next_seq;
    let self_rec = SignedEndpointRecord::build_signed(
        node.network,
        &node.genesis_hash,
        &node.auth_keypair,
        &self_addr,
        next_seq,
        true,
    );
    let (_, evicted) = core
        .peer_dir
        .insert_verified_with_roster(self_rec, roster_ids);
    (true, evicted)
}

pub(in crate::p2p::node) async fn ingest_peer_dir_batch(node: &NodeInner, raw: &[u8]) {
    let _ = ingest_peer_dir_batch_inner(node, raw).await;
}

async fn ingest_peer_dir_batch_inner(node: &NodeInner, raw: &[u8]) -> bool {
    let Ok(records) = PeerDirectory::decode_batch(raw) else {
        return false;
    };
    if records.is_empty() {
        return false;
    }

    // Fast pre-filter against already-known `peer_dir` sequence numbers and cached `active_roster_ids`
    // BEFORE decoding pubkeys or verifying signatures: in steady state after directory convergence,
    // 99.9% of incoming records already have `existing.seq >= rec.seq`, avoiding redundant signature
    // verification and full `historical_rosters` SQLite decodes!
    let mut self_candidates: Vec<SignedEndpointRecord> = Vec::new();
    let mut grouped_by_node: BTreeMap<NodeId, Vec<SignedEndpointRecord>> = BTreeMap::new();
    for rec in records {
        if rec.node_id == node.node_id {
            self_candidates.push(rec);
            continue;
        }
        grouped_by_node.entry(rec.node_id).or_default().push(rec);
    }

    let (enabled_algs, roster_ids, cur_self_dir_seq, candidates_to_verify, same_seq_roster_refresh) = {
        let mut core = node.core.lock().unwrap();
        let h_next = core.store.latest_height() + 1;
        let algs = core.store.params_at(h_next).enabled_sig_algs;
        let ids = core.active_roster_ids();
        let cur_seq = core.self_dir_seq;
        let mut to_verify: Vec<(NodeId, Vec<SignedEndpointRecord>)> = Vec::new();
        let mut refresh_ids: Vec<(NodeId, EndpointId, Option<EndpointAddr>)> = Vec::new();
        for (nid, mut cands) in grouped_by_node {
            let existing_seq = core.peer_dir.get(&nid).map(|r| r.seq);
            cands.sort_by_key(|a| std::cmp::Reverse(a.seq));
            let newer: Vec<SignedEndpointRecord> = cands
                .into_iter()
                .take(4)
                .filter(|r| existing_seq.is_none_or(|prev| r.seq > prev))
                .collect();
            if !newer.is_empty() {
                to_verify.push((nid, newer));
            } else if node.udp_lookup.is_some()
                && ids.contains(&nid)
                && let Some(auth_rec) = core.peer_dir.get(&nid)
                && let Ok(auth_ep_id) = EndpointId::from_bytes(&auth_rec.iroh_endpoint_id)
            {
                // #13 & #14: Even for an already-cached same-seq record (no signature re-verify
                // needed!), still allow projecting the authoritative cached Roster record into
                // `MemoryLookup` when missing!
                let auth_addr = core.peer_dir.endpoint_addr_for_roster(&auth_ep_id, &ids);
                refresh_ids.push((nid, auth_ep_id, auth_addr));
            }
        }
        (algs, ids, cur_seq, to_verify, refresh_ids)
    };

    // #12: Check incoming copies of our own record (`rec.node_id == node.node_id`) strictly against
    // our local `auth_keypair.public_key()` ONLY if `rec.seq > cur_self_dir_seq` or `rec.seq == cur_self_dir_seq`
    // with differing addresses/endpoint!
    let self_addr_now = node.endpoint.addr();
    let cur_self_addrs = prioritize_direct_ip_addrs(self_addr_now.ip_addrs().copied());
    let cur_self_ep_bytes = *self_addr_now.id.as_bytes();

    let own_pk = node.auth_keypair.public_key();
    self_candidates.sort_by_key(|a| std::cmp::Reverse(a.seq));
    let mut verified_self_rec: Option<SignedEndpointRecord> = None;
    for rec in self_candidates.into_iter().take(4) {
        if rec.seq < cur_self_dir_seq {
            break;
        }
        if rec.seq == cur_self_dir_seq
            && rec.direct_addrs == cur_self_addrs
            && rec.iroh_endpoint_id == cur_self_ep_bytes
        {
            continue;
        }
        if rec
            .verify(node.network, &node.genesis_hash, &enabled_algs, |_| {
                Some(own_pk.clone())
            })
            .is_ok()
        {
            verified_self_rec = Some(rec);
            break;
        }
    }

    if verified_self_rec.is_none()
        && candidates_to_verify.is_empty()
        && same_seq_roster_refresh.is_empty()
    {
        return false;
    }

    let mut verified_recs: Vec<(SignedEndpointRecord, EndpointId)> = Vec::new();
    for (nid, candidates) in candidates_to_verify {
        let roster_pk = if roster_ids.contains(&nid) {
            lookup_roster_pk(node, &nid)
        } else {
            None
        };
        for rec in candidates {
            if rec
                .verify(node.network, &node.genesis_hash, &enabled_algs, |_| {
                    roster_pk.clone()
                })
                .is_err()
            {
                continue;
            }
            let Ok(ep_id) = EndpointId::from_bytes(&rec.iroh_endpoint_id) else {
                continue;
            };
            verified_recs.push((rec, ep_id));
            break;
        }
    }

    let mut newly_learned: Vec<(NodeId, EndpointId)> = Vec::new();
    let mut roster_known_updates: Vec<(NodeId, EndpointId)> = Vec::new();
    let mut lookup_updates: BTreeMap<EndpointId, EndpointAddr> = BTreeMap::new();
    let mut stale_eps: Vec<EndpointId> = Vec::new();
    let mut self_republished = false;

    for (nid, ep_id, auth_addr_opt) in same_seq_roster_refresh {
        if let Some(lk) = &node.udp_lookup
            && lk.get_endpoint_info(ep_id).is_none()
            && let Some(auth_addr) = auth_addr_opt
        {
            roster_known_updates.push((nid, ep_id));
            lookup_updates.insert(ep_id, auth_addr);
        }
    }

    if verified_self_rec.is_some() || !verified_recs.is_empty() {
        let mut core = node.core.lock().unwrap();
        if let Some(self_rec) = verified_self_rec {
            let equal_seq_addr_conflict = self_rec.seq == core.self_dir_seq
                && self_rec.seq < u64::MAX
                && (self_rec.direct_addrs != cur_self_addrs
                    || self_rec.iroh_endpoint_id != cur_self_ep_bytes);
            if self_rec.seq > core.self_dir_seq || equal_seq_addr_conflict {
                if self_rec.seq > core.self_dir_seq {
                    core.self_dir_seq = self_rec.seq;
                }
                let (republished, ev) =
                    refresh_self_peer_dir_record_locked(node, &mut core, &roster_ids, true);
                stale_eps.extend(ev);
                if republished {
                    self_republished = true;
                } else {
                    let key = dir_seq_meta_key(&node.node_id);
                    let _ = core.store.set_meta_u64(&key, core.self_dir_seq);
                }
            }
        }

        for (rec, ep_id) in verified_recs {
            let nid = rec.node_id;
            let (inserted, evicted_eps) =
                core.peer_dir.insert_verified_with_roster(rec, &roster_ids);
            if inserted {
                newly_learned.push((nid, ep_id));
                stale_eps.extend(evicted_eps);
            }
            if roster_ids.contains(&nid)
                && let Some(auth_rec) = core.peer_dir.get(&nid)
                && let Ok(auth_ep_id) = EndpointId::from_bytes(&auth_rec.iroh_endpoint_id)
            {
                if !inserted {
                    roster_known_updates.push((nid, auth_ep_id));
                }
                if node.udp_lookup.is_some()
                    && let Some(auth_addr) = core
                        .peer_dir
                        .endpoint_addr_for_roster(&auth_ep_id, &roster_ids)
                {
                    lookup_updates.insert(auth_ep_id, auth_addr);
                }
            }
        }
    }

    // R2A-07 & #14: Purge superseded/evicted EndpointIds from `MemoryLookup` BEFORE installing
    // updated authoritative Roster endpoints, while preserving static operator bootstrap addrs!
    prune_stale_endpoints_from_lookup(node, &stale_eps);

    if let Some(lk) = &node.udp_lookup
        && !lookup_updates.is_empty()
    {
        let static_snapshot = node.static_bootstrap_addrs.lock().unwrap().clone();
        for (ep_id, auth_addr) in lookup_updates {
            let merged = merge_static_and_dynamic_addr(
                ep_id,
                auth_addr.ip_addrs().copied(),
                static_snapshot.get(&ep_id),
            );
            lk.set_endpoint_info(merged);
        }
    }

    let learned_any = !newly_learned.is_empty() || !roster_known_updates.is_empty();
    for (nid, ep_id) in newly_learned {
        insert_known_endpoint_bounded(node, nid, ep_id).await;
        node.metrics
            .peer_dir_records_learned
            .fetch_add(1, Ordering::Relaxed);
    }
    for (nid, ep_id) in roster_known_updates {
        insert_known_endpoint_bounded(node, nid, ep_id).await;
    }

    // #13: Only rescan full directory -> MemoryLookup when new entries arrived or lookup exists.
    if node.udp_lookup.is_some() && (learned_any || self_republished) {
        refresh_roster_lookup_from_directory(node);
    }

    self_republished
}

pub(in crate::p2p::node) fn encode_rotated_peer_dir_batch(
    node: &NodeInner,
    roster_ids: &BTreeSet<NodeId>,
) -> (Vec<u8>, Vec<EndpointId>) {
    let mut core = node.core.lock().unwrap();
    let (_, stale_eps) = refresh_self_peer_dir_record_locked(node, &mut core, roster_ids, false);
    let mut priority_ids: Vec<NodeId> = Vec::new();
    priority_ids.push(node.node_id);
    for w in active_protected_witnesses(&core) {
        if w != node.node_id {
            priority_ids.push(w);
        }
    }
    let NodeCore {
        peer_dir,
        dir_roster_cursor,
        dir_other_cursor,
        ..
    } = &mut *core;
    let batch = peer_dir.encode_batch_rotated(
        roster_ids,
        &priority_ids,
        dir_roster_cursor,
        dir_other_cursor,
        MAX_PEER_DIR_FRAME_BYTES,
    );
    (batch, stale_eps)
}

/// Deterministically select up to `max_peers` connected peers for `/lemmarium/peerdir/1` sync
/// (`#42`, `PeerScoreTable`):
/// - Deduplicates and sorts connected peers by `NodeId` (eliminating fixed `HashMap` prefix bias).
/// - Skips peers in `peer_scores.is_dial_cooled_down` unless they are in `protected_witnesses`.
/// - Rotates the slice start via `*cursor` and advances `*cursor = cursor.wrapping_add(chosen.len())`
///   so every connected peer (including cross-region bridge peers) is covered across rounds.
pub(super) fn select_rotated_dir_sync_peers(
    connected: &[(NodeId, EndpointId)],
    peer_scores: &PeerScoreTable,
    protected_witnesses: &BTreeSet<NodeId>,
    cursor: &mut usize,
    max_peers: usize,
    now: Instant,
) -> Vec<(NodeId, EndpointId)> {
    if connected.is_empty() || max_peers == 0 {
        return Vec::new();
    }
    let sorted: BTreeMap<NodeId, EndpointId> = connected.iter().copied().collect();
    let eligible: Vec<(NodeId, EndpointId)> = sorted
        .into_iter()
        .filter(|(nid, _)| {
            !peer_scores.is_dial_cooled_down(nid, now) || protected_witnesses.contains(nid)
        })
        .collect();
    if eligible.is_empty() {
        return Vec::new();
    }
    let len = eligible.len();
    let start = *cursor % len;
    let count = max_peers.min(len);
    let mut chosen = Vec::with_capacity(count);
    for offset in 0..count {
        chosen.push(eligible[(start + offset) % len]);
    }
    *cursor = cursor.wrapping_add(chosen.len());
    chosen
}

async fn exchange_peer_dir_once(
    node: &NodeInner,
    ep: EndpointId,
    batch: &[u8],
) -> Option<Vec<u8>> {
    let conn = tokio::time::timeout(
        Duration::from_secs(6),
        node.endpoint.connect(ep, PEER_DIR_ALPN),
    )
    .await
    .ok()?
    .ok()?;
    ensure_direct_path_before_send(&conn).ok()?;
    let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(2), conn.open_bi())
        .await
        .ok()?
        .ok()?;
    tokio::time::timeout(Duration::from_secs(2), send.write_all(batch))
        .await
        .ok()?
        .ok()?;
    let _ = send.finish();
    tokio::time::timeout(
        Duration::from_secs(2),
        recv.read_to_end(MAX_PEER_DIR_FRAME_BYTES),
    )
    .await
    .ok()?
    .ok()
}

/// Perform an immediate one-shot `/lemmarium/peerdir/1` exchange with a single newly-connected
/// peer (e.g. a permanent public bootstrap entrypoint) so star topologies converge to a full
/// direct-UDP mesh in < 1s without waiting for the periodic 4s directory tick.
pub(in crate::p2p::node) async fn sync_peer_directory_with_single_peer(
    node: Arc<NodeInner>,
    ep: EndpointId,
) {
    if ep == node.endpoint_id
        || node.stopped.load(Ordering::Acquire)
        || node.core.lock().unwrap().s2d.has_active_inflight()
    {
        return;
    }
    let roster_ids = snapshot_active_roster_ids(&node);
    let (batch, stale_self_eps) = encode_rotated_peer_dir_batch(&node, &roster_ids);
    prune_stale_endpoints_from_lookup(&node, &stale_self_eps);
    let Some(reply) = exchange_peer_dir_once(&node, ep, &batch).await else {
        return;
    };
    let self_republished = ingest_peer_dir_batch_inner(&node, &reply).await;
    if self_republished {
        let roster_now = snapshot_active_roster_ids(&node);
        let (fresh_batch, fresh_stale) = encode_rotated_peer_dir_batch(&node, &roster_now);
        prune_stale_endpoints_from_lookup(&node, &fresh_stale);
        if let Some(reply2) = exchange_peer_dir_once(&node, ep, &fresh_batch).await {
            let _ = ingest_peer_dir_batch_inner(&node, &reply2).await;
        }
    }
}

pub(in crate::p2p::node) async fn sync_peer_directory_with_peers(node: Arc<NodeInner>, max_peers: usize) {
    let roster_ids = snapshot_active_roster_ids(&node);
    let (batch, stale_self_eps) = encode_rotated_peer_dir_batch(&node, &roster_ids);
    prune_stale_endpoints_from_lookup(&node, &stale_self_eps);

    let connected: Vec<(NodeId, EndpointId)> = {
        let peers_guard = node.peers.read().await;
        let known_guard = node.known_endpoints.read().await;
        peers_guard
            .iter()
            .filter(|(_, sess)| sess.conn.close_reason().is_none())
            .filter_map(|(nid, _)| known_guard.get(nid).copied().map(|ep| (*nid, ep)))
            .collect()
    };
    let chosen_peers = {
        let mut core = node.core.lock().unwrap();
        let protected = active_protected_witnesses(&core);
        let now = Instant::now();
        let NodeCore {
            peer_scores,
            dir_peer_cursor,
            ..
        } = &mut *core;
        select_rotated_dir_sync_peers(
            &connected,
            peer_scores,
            &protected,
            dir_peer_cursor,
            max_peers,
            now,
        )
    };
    for (_peer_nid, ep) in chosen_peers {
        let node_c = node.clone();
        let batch_c = batch.clone();
        tokio::spawn(async move {
            let Some(reply) = exchange_peer_dir_once(&node_c, ep, &batch_c).await else {
                return;
            };
            let self_republished = ingest_peer_dir_batch_inner(&node_c, &reply).await;
            if self_republished {
                // #12: Immediately push our newly bumped `rec.seq + 1` record back to this peer
                // so it evicts our stale pre-restart address right away!
                let roster_now = snapshot_active_roster_ids(&node_c);
                let (fresh_batch, fresh_stale) =
                    encode_rotated_peer_dir_batch(&node_c, &roster_now);
                prune_stale_endpoints_from_lookup(&node_c, &fresh_stale);
                if let Some(reply2) = exchange_peer_dir_once(&node_c, ep, &fresh_batch).await {
                    let _ = ingest_peer_dir_batch_inner(&node_c, &reply2).await;
                }
            }
        });
    }
}

