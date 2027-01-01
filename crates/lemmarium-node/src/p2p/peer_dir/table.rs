//! Bounded off-chain `PeerDirectory` storage, roster-priority eviction, and rotated batch encoding.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use iroh::{EndpointAddr, EndpointId, TransportAddr};
use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::cbor::{
    CanonicalCbor, CborError, CborValue, MAX_CBOR_DEPTH, decode_strict_cbor_with_limits,
};

use crate::p2p::wire::max_wire_cbor_items;

use super::{
    MAX_DIRECT_ADDRS, MAX_PEER_DIR_ENTRIES, MAX_PEER_DIR_FRAME_BYTES, SignedEndpointRecord,
    is_valid_software_version,
};

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(1)
        .max(1)
}

/// Bounded off-chain peer directory storing cryptographically verified `NodeId -> EndpointAddr`.
#[derive(Clone, Debug, Default)]
pub struct PeerDirectory {
    entries: BTreeMap<NodeId, SignedEndpointRecord>,
    /// Local wall-clock Unix ms when each verified peer record (or active session) was last observed.
    /// Strictly bounded to keys present in `entries` (never trusts unverified remote clocks).
    observed_unix_ms: BTreeMap<NodeId, u64>,
}

impl PeerDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_verified(&mut self, rec: SignedEndpointRecord) -> bool {
        self.insert_verified_with_roster(rec, &BTreeSet::new()).0
    }

    /// Insert a verified endpoint record with on-chain `Roster[h]` eviction priority (`F-15`, `R2A-07`):
    /// when at `MAX_PEER_DIR_ENTRIES`, an on-chain roster peer evicts an unbonded/non-roster
    /// entry so Sybil spam can never lock bonded nodes out of the peer directory.
    ///
    /// Returns `(inserted, stale_endpoint_ids)` where `stale_endpoint_ids` lists any superseded
    /// or evicted `EndpointId`s no longer referenced by any remaining `PeerDirectory` entry so
    /// callers can remove them from `iroh::address_lookup::memory::MemoryLookup`.
    pub fn insert_verified_with_roster(
        &mut self,
        rec: SignedEndpointRecord,
        roster: &BTreeSet<NodeId>,
    ) -> (bool, Vec<EndpointId>) {
        if let Some(existing) = self.entries.get(&rec.node_id)
            && existing.seq >= rec.seq
        {
            return (false, Vec::new());
        }
        let mut candidate_stale: Vec<Hash32> = Vec::new();
        if !self.entries.contains_key(&rec.node_id) && self.entries.len() >= MAX_PEER_DIR_ENTRIES {
            if !roster.contains(&rec.node_id) {
                return (false, Vec::new());
            }
            let Some(victim) = self
                .entries
                .keys()
                .find(|nid| !roster.contains(*nid))
                .copied()
            else {
                return (false, Vec::new());
            };
            if let Some(evicted) = self.entries.remove(&victim) {
                self.observed_unix_ms.remove(&victim);
                candidate_stale.push(evicted.iroh_endpoint_id);
            }
        }
        let inserted_nid = rec.node_id;
        if let Some(replaced) = self.entries.insert(inserted_nid, rec) {
            candidate_stale.push(replaced.iroh_endpoint_id);
        }
        self.observed_unix_ms
            .insert(inserted_nid, current_unix_ms());
        let mut stale_eps = Vec::new();
        for old_ep_bytes in candidate_stale {
            if !self
                .entries
                .values()
                .any(|e| e.iroh_endpoint_id == old_ep_bytes)
                && let Ok(ep_id) = EndpointId::from_bytes(&old_ep_bytes)
                && !stale_eps.contains(&ep_id)
            {
                stale_eps.push(ep_id);
            }
        }
        (true, stale_eps)
    }

    /// Returns `true` iff `ep_id` is mapped to an active on-chain `Roster` peer in this directory (`R2A-07`).
    pub fn contains_roster_endpoint(&self, ep_id: &EndpointId, roster: &BTreeSet<NodeId>) -> bool {
        let target = ep_id.as_bytes();
        self.entries
            .iter()
            .any(|(nid, rec)| roster.contains(nid) && &rec.iroh_endpoint_id == target)
    }

    pub fn get(&self, node_id: &NodeId) -> Option<&SignedEndpointRecord> {
        self.entries.get(node_id)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&NodeId, &SignedEndpointRecord)> {
        self.entries.iter()
    }

    pub fn last_seen_unix_ms(&self, node_id: &NodeId) -> Option<u64> {
        self.observed_unix_ms.get(node_id).copied()
    }

    pub fn touch_last_seen(&mut self, node_id: &NodeId, unix_ms: u64) {
        if self.entries.contains_key(node_id) {
            let entry = self.observed_unix_ms.entry(*node_id).or_insert(0);
            if unix_ms > *entry {
                *entry = unix_ms;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Count advisory `software_version` distribution across active on-chain `roster` nodes.
    /// Restricting to bonded roster nodes prevents Sybil cardinality spam in telemetry & Prometheus.
    pub fn roster_version_distribution(&self, roster: &BTreeSet<NodeId>) -> BTreeMap<String, usize> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for (nid, rec) in &self.entries {
            if roster.contains(nid) && is_valid_software_version(&rec.software_version) {
                *counts.entry(rec.software_version.clone()).or_insert(0) += 1;
            }
        }
        counts
    }

    /// Returns all currently cached records whose `node_id` is in `roster` in deterministic
    /// `NodeId` order (`#13`), allowing callers to project newly-bonded roster nodes into
    /// `iroh::address_lookup::memory::MemoryLookup` after block commit, snapshot import, or recovery.
    pub fn roster_records(&self, roster: &BTreeSet<NodeId>) -> Vec<SignedEndpointRecord> {
        self.entries
            .iter()
            .filter(|(nid, _)| roster.contains(*nid))
            .map(|(_, rec)| rec.clone())
            .collect()
    }

    /// Compute the authoritative current `EndpointAddr` for `ep_id` across active `roster` records
    /// (`#14`), bounded to `MAX_DIRECT_ADDRS`. Callers should apply this with
    /// `MemoryLookup::set_endpoint_info` (replacing stale historical IP/ports instead of unioning)
    /// or `MemoryLookup::remove_endpoint_info` when `None`.
    pub fn endpoint_addr_for_roster(
        &self,
        ep_id: &EndpointId,
        roster: &BTreeSet<NodeId>,
    ) -> Option<EndpointAddr> {
        let target = ep_id.as_bytes();
        let mut matched = false;
        let mut unique_addrs: BTreeSet<SocketAddr> = BTreeSet::new();
        for (nid, rec) in &self.entries {
            if roster.contains(nid) && &rec.iroh_endpoint_id == target {
                matched = true;
                for s in &rec.direct_addrs {
                    if let Ok(sa) = s.parse::<SocketAddr>() {
                        unique_addrs.insert(sa);
                    }
                }
            }
        }
        if !matched {
            return None;
        }
        let addrs: Vec<TransportAddr> = unique_addrs
            .into_iter()
            .take(MAX_DIRECT_ADDRS)
            .map(TransportAddr::Ip)
            .collect();
        Some(EndpointAddr::from_parts(*ep_id, addrs))
    }

    /// Compute deduplicated, authoritative `EndpointAddr`s for every `EndpointId` owned by cached
    /// active `roster` records (`#13` + `#14`), ready for `MemoryLookup::set_endpoint_info`.
    pub fn roster_endpoint_addrs(&self, roster: &BTreeSet<NodeId>) -> Vec<EndpointAddr> {
        let mut by_ep: BTreeMap<EndpointId, BTreeSet<SocketAddr>> = BTreeMap::new();
        for (nid, rec) in &self.entries {
            if !roster.contains(nid) {
                continue;
            }
            let Ok(ep_id) = EndpointId::from_bytes(&rec.iroh_endpoint_id) else {
                continue;
            };
            let set = by_ep.entry(ep_id).or_default();
            for s in &rec.direct_addrs {
                if let Ok(sa) = s.parse::<SocketAddr>() {
                    set.insert(sa);
                }
            }
        }
        by_ep
            .into_iter()
            .map(|(ep_id, addrs)| {
                let transport_addrs: Vec<TransportAddr> = addrs
                    .into_iter()
                    .take(MAX_DIRECT_ADDRS)
                    .map(TransportAddr::Ip)
                    .collect();
                EndpointAddr::from_parts(ep_id, transport_addrs)
            })
            .collect()
    }

    /// Returns `EndpointId`s currently present in this directory that are NOT referenced by any
    /// active `roster` node (allowing callers to prune exited/unbonded endpoints from `MemoryLookup`).
    pub fn non_roster_endpoints(&self, roster: &BTreeSet<NodeId>) -> Vec<EndpointId> {
        let mut roster_eps: BTreeSet<Hash32> = BTreeSet::new();
        for (nid, rec) in &self.entries {
            if roster.contains(nid) {
                roster_eps.insert(rec.iroh_endpoint_id);
            }
        }
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for (nid, rec) in &self.entries {
            if !roster.contains(nid)
                && !roster_eps.contains(&rec.iroh_endpoint_id)
                && seen.insert(rec.iroh_endpoint_id)
                && let Ok(ep_id) = EndpointId::from_bytes(&rec.iroh_endpoint_id)
            {
                out.push(ep_id);
            }
        }
        out
    }

    /// Select a rotated peer-directory batch fitting within `max_bytes` of canonical CBOR (`#11`):
    ///
    /// 1. Pack verified records for `priority_ids` (deduped, preserving order — e.g. self plus
    ///    current/next-height witnesses) first while respecting `max_bytes`.
    /// 2. Collect remaining `roster` records in deterministic `NodeId`-sorted order, start from
    ///    `*roster_cursor % len`, wrap around and pack as many contiguous records as fit in
    ///    `max_bytes`, advancing `*roster_cursor`.
    /// 3. Fill any remaining byte budget from non-roster records starting at `*other_cursor % len`,
    ///    advancing `*other_cursor`.
    pub fn select_batch_rotated(
        &self,
        roster: &BTreeSet<NodeId>,
        priority_ids: &[NodeId],
        roster_cursor: &mut usize,
        other_cursor: &mut usize,
        max_bytes: usize,
    ) -> Vec<SignedEndpointRecord> {
        const CBOR_ARRAY_OVERHEAD: usize = 8;
        if max_bytes < CBOR_ARRAY_OVERHEAD {
            return Vec::new();
        }
        let mut selected: Vec<SignedEndpointRecord> = Vec::new();
        let mut included: BTreeSet<NodeId> = BTreeSet::new();
        let mut est = CBOR_ARRAY_OVERHEAD;

        // 1. Priority records first (deduped, preserving caller order)
        for nid in priority_ids {
            if included.contains(nid) {
                continue;
            }
            if let Some(rec) = self.entries.get(nid) {
                let encoded_len = rec.encode_canonical().len();
                if est + encoded_len <= max_bytes {
                    est += encoded_len;
                    selected.push(rec.clone());
                    included.insert(*nid);
                }
            }
        }

        // 2. Remaining on-chain roster records with wrap-around rotating cursor
        let remaining_roster: Vec<&SignedEndpointRecord> = self
            .entries
            .values()
            .filter(|r| roster.contains(&r.node_id) && !included.contains(&r.node_id))
            .collect();
        if !remaining_roster.is_empty() {
            let len = remaining_roster.len();
            let start = *roster_cursor % len;
            let mut advanced = 0usize;
            for offset in 0..len {
                let rec = remaining_roster[(start + offset) % len];
                let encoded_len = rec.encode_canonical().len();
                if CBOR_ARRAY_OVERHEAD + encoded_len > max_bytes {
                    // Single record cannot fit in any batch of `max_bytes`; advance past it.
                    advanced += 1;
                    continue;
                }
                if est + encoded_len > max_bytes {
                    break;
                }
                est += encoded_len;
                selected.push((*rec).clone());
                included.insert(rec.node_id);
                advanced += 1;
            }
            *roster_cursor = (start + advanced) % len;
        }

        // 3. Remaining non-roster records with wrap-around rotating cursor
        let remaining_other: Vec<&SignedEndpointRecord> = self
            .entries
            .values()
            .filter(|r| !roster.contains(&r.node_id) && !included.contains(&r.node_id))
            .collect();
        if !remaining_other.is_empty() {
            let len = remaining_other.len();
            let start = *other_cursor % len;
            let mut advanced = 0usize;
            for offset in 0..len {
                let rec = remaining_other[(start + offset) % len];
                let encoded_len = rec.encode_canonical().len();
                if CBOR_ARRAY_OVERHEAD + encoded_len > max_bytes {
                    advanced += 1;
                    continue;
                }
                if est + encoded_len > max_bytes {
                    break;
                }
                est += encoded_len;
                selected.push((*rec).clone());
                advanced += 1;
            }
            *other_cursor = (start + advanced) % len;
        }

        selected
    }

    /// Encode a rotated peer-directory sync batch (`#11`) into canonical CBOR bytes guaranteed to
    /// fit within `max_bytes` (for `max_bytes >= 8`), advancing `roster_cursor` and `other_cursor`.
    pub fn encode_batch_rotated(
        &self,
        roster: &BTreeSet<NodeId>,
        priority_ids: &[NodeId],
        roster_cursor: &mut usize,
        other_cursor: &mut usize,
        max_bytes: usize,
    ) -> Vec<u8> {
        let records = self.select_batch_rotated(
            roster,
            priority_ids,
            roster_cursor,
            other_cursor,
            max_bytes,
        );
        let items: Vec<CborValue> = records.iter().map(CanonicalCbor::to_cbor).collect();
        lemmarium_protocol::cbor::encode_cbor(&CborValue::Array(items))
    }

    pub fn decode_batch(bytes: &[u8]) -> Result<Vec<SignedEndpointRecord>, CborError> {
        if bytes.len() > MAX_PEER_DIR_FRAME_BYTES {
            return Err(CborError::ConstraintViolation("peer dir batch exceeds limit"));
        }
        let max_items = max_wire_cbor_items(bytes.len());
        let val = decode_strict_cbor_with_limits(bytes, MAX_CBOR_DEPTH, max_items)?;
        let arr = val.as_array()?;
        let mut out = Vec::with_capacity(arr.len().min(MAX_PEER_DIR_ENTRIES));
        for item in arr.iter().take(MAX_PEER_DIR_ENTRIES) {
            out.push(SignedEndpointRecord::from_cbor(item)?);
        }
        Ok(out)
    }
}
