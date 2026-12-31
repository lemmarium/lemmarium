//! Automatic committee `attempt` timeout calculation and fallback re-proposal (`SPEC-01 §3.2`).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::state_leaves::{PREFIX_REJECT, PREFIX_STUB, key_hash32};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{CommitteePropose, TAG_COMMITTEE_PROPOSE};

use super::super::super::wire_server::{get_or_connect_peer, send_one_way_typed_timeout};
use super::super::super::NodeInner;
use super::super::MAX_COMMITTEE_ATTEMPT;
use super::admit::{handle_committee_propose, select_committee_for_tx};

/// SPEC-01 §3.2 dynamic per-transaction committee escalation timeout (`attempt_timeout_sec`):
/// `window_sec = tx_inclusion_window_blocks * effective_block_sec`
/// `attempt_timeout_sec = max(3, min(floor(window_sec / 3), max(min(15, floor(window_sec / 3)), floor(effective_block_sec * 3 / 4), ceil(cu_declared * 1.5))))`
///
/// Mainnet V1 (`window_sec = 900s`, `block_duration_sec = 60s`):
/// - `1..=30 CU -> 45s`
/// - `60 CU -> 90s`
/// - `200..=300 CU -> 300s`
pub(crate) fn calc_committee_attempt_timeout_sec(
    params: &ProtocolParams,
    effective_block_sec: u64,
    cu_declared: u16,
) -> u64 {
    let blk_sec = effective_block_sec.max(1);
    let window_sec = params.tx_inclusion_window_blocks.saturating_mul(blk_sec);
    let third_window = window_sec / 3;
    let floor_min_15 = 15u64.min(third_window);
    let three_quarter_blk = blk_sec.saturating_mul(3) / 4;
    let cu_scaled = (u64::from(cu_declared.max(1)).saturating_mul(3)).div_ceil(2);
    let target = floor_min_15.max(three_quarter_blk).max(cu_scaled);
    target.min(third_window).max(3)
}

pub(in crate::p2p::node) async fn maybe_escalate_committee_attempts(node: Arc<NodeInner>) {
    let override_ms = node
        .committee_attempt_timeout_override_ms
        .load(Ordering::Acquire);
    let dispatches: Vec<(Vec<NodeId>, CommitteePropose)> = {
        let mut core = node.core.lock().unwrap();
        if core.committee_escalations.is_empty() {
            return;
        }
        let h_next = core.store.latest_height() + 1;
        let now = Instant::now();
        let mut to_remove = Vec::new();
        let mut ready = Vec::new();
        let cids: Vec<Hash32> = core.committee_escalations.keys().copied().collect();
        for cid in cids {
            let done = core.committee.is_tx_sealed(&cid)
                || core.pending_records.contains_key(&cid)
                || core
                    .store
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &cid))
                    .is_some()
                || core
                    .store
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &cid))
                    .is_some();
            if done {
                to_remove.push(cid);
                continue;
            }
            let (env_ref, cur_attempt, last_sent) = {
                let entry = &core.committee_escalations[&cid];
                (entry.0.clone(), entry.1, entry.2)
            };
            let params_ref = core.store.params_at(env_ref.header.block_ref.max(1));
            let win = params_ref.tx_inclusion_window_blocks;
            if h_next > env_ref.header.block_ref.saturating_add(win)
                || cur_attempt >= MAX_COMMITTEE_ATTEMPT
            {
                to_remove.push(cid);
                continue;
            }
            let timeout = if override_ms > 0 {
                Duration::from_millis(override_ms)
            } else {
                let effective_blk_sec = if node.network == lemmarium_protocol::types::Network::Devnet
                    && node.block_interval.as_secs() > 0
                {
                    node.block_interval
                        .as_secs()
                        .min(params_ref.block_duration_sec.max(1))
                } else {
                    params_ref.block_duration_sec.max(1)
                };
                let cu = env_ref
                    .header
                    .payload_head
                    .compute_units_opt()
                    .unwrap_or(1);
                Duration::from_secs(calc_committee_attempt_timeout_sec(
                    &params_ref,
                    effective_blk_sec,
                    cu,
                ))
            };
            if last_sent.elapsed() >= timeout {
                let next_attempt = cur_attempt + 1;
                if let Ok((pool, _)) =
                    select_committee_for_tx(&core.store, &env_ref.header, next_attempt)
                {
                    if let Some(entry) = core.committee_escalations.get_mut(&cid) {
                        entry.1 = next_attempt;
                        entry.2 = now;
                    }
                    ready.push((
                        pool,
                        CommitteePropose {
                            tx_envelope: env_ref,
                            attempt: next_attempt,
                        },
                    ));
                } else if let Some(entry) = core.committee_escalations.get_mut(&cid) {
                    entry.1 = next_attempt;
                    entry.2 = now;
                }
            }
        }
        for cid in to_remove {
            core.committee_escalations.remove(&cid);
        }
        ready
    };

    for (pool, prop) in dispatches {
        node.metrics
            .committee_attempt_escalations
            .fetch_add(1, Ordering::Relaxed);
        for member in pool {
            if member == node.node_id {
                let node_c = node.clone();
                let prop_c = prop.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_committee_propose(node_c, prop_c).await {
                        eprintln!("WARN: escalated local committee_propose failed: {e}");
                    }
                });
            } else {
                let node_c = node.clone();
                let prop_c = prop.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = get_or_connect_peer(node_c, member, None).await {
                        let _ = send_one_way_typed_timeout(
                            &conn,
                            TAG_COMMITTEE_PROPOSE,
                            &prop_c,
                            Duration::from_secs(5),
                        )
                        .await;
                    }
                });
            }
        }
    }
}
