//! Local Geo-RTT `75% / 25%` neighbor selector (`SPEC-01 §3.1`, `SPEC-03 §1`).

use std::collections::BTreeMap;
use std::time::Duration;

use lemmarium_crypto::NodeId;

use super::MAX_GEO_RTT_ENTRIES;

/// Local Geo-RTT `75% / 25%` neighbor selector (`SPEC-01 §3.1`, `SPEC-03 §1`).
/// Strictly local routing heuristic — NEVER enters consensus, state, or witness selection.
#[derive(Clone, Debug, Default)]
pub struct GeoRttSelector {
    ewma_rtt_ms: BTreeMap<NodeId, f64>,
}

impl GeoRttSelector {
    pub fn record_rtt(&mut self, peer: NodeId, rtt: Duration) {
        let sample = rtt.as_secs_f64() * 1000.0;
        if !self.ewma_rtt_ms.contains_key(&peer) && self.ewma_rtt_ms.len() >= MAX_GEO_RTT_ENTRIES {
            // F-24: Bound EWMA map by evicting the slowest/stalest peer entry.
            if let Some(slowest) = self
                .ewma_rtt_ms
                .iter()
                .max_by(|a, b| a.1.total_cmp(b.1).then_with(|| a.0.cmp(b.0)))
                .map(|(&id, _)| id)
            {
                self.ewma_rtt_ms.remove(&slowest);
            }
        }
        self.ewma_rtt_ms
            .entry(peer)
            .and_modify(|cur| *cur = 0.7 * *cur + 0.3 * sample)
            .or_insert(sample);
    }

    pub fn rtt_ms(&self, peer: &NodeId) -> f64 {
        self.ewma_rtt_ms.get(peer).copied().unwrap_or(500.0)
    }

    /// Select up to `count` peers from `candidates`:
    /// `75%` lowest EWMA RTT (ceil for `count <= 2`: 1 lowest RTT + 1 diverse high-RTT/bridge peer
    /// to prevent regional islands while preserving fast continental cut-through!).
    pub fn select_neighbors(&self, candidates: &[NodeId], count: usize, salt: u64) -> Vec<NodeId> {
        if count == 0 || candidates.is_empty() {
            return Vec::new();
        }
        let mut ranked: Vec<(NodeId, f64)> = candidates
            .iter()
            .map(|&id| (id, self.rtt_ms(&id)))
            .collect();
        ranked.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        if ranked.len() <= count {
            return ranked.into_iter().map(|(id, _)| id).collect();
        }

        let geo_slots = ((count * 3) / 4).max(1);
        // Pick `geo_slots` from the lowest-RTT half (salted slightly to prevent closed 2-3 node cycles!)
        let near_pool_len = (ranked.len() / 2).max(geo_slots).min(ranked.len());
        let near_start = if near_pool_len > geo_slots {
            (salt as usize) % (near_pool_len - geo_slots + 1)
        } else {
            0
        };
        let mut selected: Vec<NodeId> = Vec::with_capacity(count);
        for item in ranked.iter().skip(near_start).take(geo_slots) {
            selected.push(item.0);
        }
        let rest: Vec<NodeId> = ranked
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| !selected.contains(id))
            .collect();
        let remaining_slots = count.saturating_sub(selected.len());
        if !rest.is_empty() && remaining_slots > 0 {
            let start = ((salt >> 7) as usize) % rest.len();
            for i in 0..remaining_slots.min(rest.len()) {
                selected.push(rest[(start + i) % rest.len()]);
            }
        }
        selected
    }
}
