//! Signed off-chain `NodeId -> iroh::EndpointId` peer directory (`PEER_DIR_ALPN`).
//!
//! Solves dynamic VRF routing in sparse topologies (`K << N` direct peers) without leaking
//! IP addresses into consensus state: every node signs its own `(node_id, endpoint_id, seq, addrs)`
//! record with its consensus `AuthKeypair`, and connected peers exchange verified records over
//! `/lemmarium/peerdir/1` so any Archive, Committee Checker, or Witness can dial dynamically
//! selected remote `NodeId`s on demand.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use iroh::{EndpointAddr, EndpointId, TransportAddr};
use lemmarium_crypto::{AuthKeypair, AuthPubKey, AuthSig, Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborError, CborValue, decode_strict_cbor};
use lemmarium_protocol::types::{Network, sign_digest};

/// Dedicated transport-layer ALPN for off-chain signed `NodeId -> EndpointId` directory sync.
pub const PEER_DIR_ALPN: &[u8] = b"/lemmarium/peerdir/1";

/// Domain separator for off-chain signed peer endpoint announcements.
pub const DOMAIN_PEER_ADDR_V1: &str = "LMR_PEER_ADDR_V1";

/// Maximum entries retained in the local `PeerDirectory` (anti-OOM bound).
pub const MAX_PEER_DIR_ENTRIES: usize = 4096;

/// Maximum serialized bytes for a single peer-directory sync payload (`256 KiB`).
pub const MAX_PEER_DIR_FRAME_BYTES: usize = 256 * 1024;

/// Maximum direct socket addresses carried per node record.
pub const MAX_DIRECT_ADDRS: usize = 8;

/// Maximum byte length for advisory `software_version` SemVer tag in `SignedEndpointRecord`.
pub const MAX_SOFTWARE_VERSION_LEN: usize = 32;

/// Validate advisory `software_version` string (`1..=32` safe SemVer ASCII characters, preventing
/// log / Prometheus label injection). Purely informational — never used for consensus gating.
pub fn is_valid_software_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= MAX_SOFTWARE_VERSION_LEN
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

/// Classify a `SocketAddr` by Internet reachability so globally-routable public IPs are always
/// retained ahead of Docker bridges, RFC1918 LAN interfaces, loopback, and link-local addresses
/// when truncating to `MAX_DIRECT_ADDRS` (`8`).
///
/// Priority order (lower = preferred):
/// - `0`: Globally routable IPv4
/// - `1`: Globally routable IPv6
/// - `2`: Private / CGNAT / ULA IPv4 or IPv6 (keeps LAN / Linux `netns` nodes routable)
/// - `3`: Loopback (`127.0.0.0/8`, `::1`, keeps local tests routable)
/// - `4`: Link-local / unspecified / multicast / broadcast / other
pub fn direct_ip_addr_priority(sa: &SocketAddr) -> u8 {
    match sa.ip() {
        IpAddr::V4(v4) => {
            if v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
            {
                4
            } else if v4.is_loopback() {
                3
            } else {
                let o = v4.octets();
                let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
                let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
                if v4.is_private() || is_cgnat || is_benchmark {
                    2
                } else {
                    0
                }
            }
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            if v6.is_unspecified() || v6.is_multicast() || is_link_local {
                4
            } else if v6.is_loopback() {
                3
            } else if is_ula {
                2
            } else {
                1
            }
        }
    }
}

/// Select up to `MAX_DIRECT_ADDRS` direct socket addresses, strictly prioritizing globally-routable
/// public IPs ahead of private/Docker/loopback interfaces, then canonicalizing into sorted order.
pub fn prioritize_direct_ip_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<String> {
    let mut ranked: Vec<(u8, String)> = addrs
        .into_iter()
        .map(|sa| (direct_ip_addr_priority(&sa), sa.to_string()))
        .collect();
    ranked.sort();
    ranked.dedup();
    ranked.truncate(MAX_DIRECT_ADDRS);
    let mut selected: Vec<String> = ranked.into_iter().map(|(_, s)| s).collect();
    selected.sort();
    selected.dedup();
    selected
}

/// Signed off-chain binding from consensus `NodeId` to transport `iroh::EndpointId`,
/// including an advisory `software_version` SemVer string for fleet upgrade telemetry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedEndpointRecord {
    pub node_id: NodeId,
    pub iroh_endpoint_id: Hash32,
    pub seq: u64,
    pub direct_addrs: Vec<String>,
    pub software_version: String,
    pub auth_pubkey_opt: Option<AuthPubKey>,
    pub sig: AuthSig,
}

impl SignedEndpointRecord {
    pub fn sign_digest(&self, network: Network, genesis_hash: &Hash32) -> Hash32 {
        sign_digest(
            DOMAIN_PEER_ADDR_V1,
            network,
            genesis_hash,
            CborValue::Array(vec![
                CborValue::hash32(&self.node_id),
                CborValue::hash32(&self.iroh_endpoint_id),
                CborValue::uint(self.seq),
                CborValue::Array(
                    self.direct_addrs
                        .iter()
                        .cloned()
                        .map(CborValue::Text)
                        .collect(),
                ),
                CborValue::text(&self.software_version),
            ]),
        )
    }

    pub fn build_signed(
        network: Network,
        genesis_hash: &Hash32,
        keypair: &AuthKeypair,
        endpoint_addr: &EndpointAddr,
        seq: u64,
        include_pubkey: bool,
    ) -> Self {
        Self::build_signed_with_version(
            network,
            genesis_hash,
            keypair,
            endpoint_addr,
            seq,
            include_pubkey,
            env!("CARGO_PKG_VERSION"),
        )
    }

    pub fn build_signed_with_version(
        network: Network,
        genesis_hash: &Hash32,
        keypair: &AuthKeypair,
        endpoint_addr: &EndpointAddr,
        seq: u64,
        include_pubkey: bool,
        software_version: &str,
    ) -> Self {
        let node_id = keypair.public_key().derive_node_id();
        let iroh_endpoint_id: Hash32 = *endpoint_addr.id.as_bytes();
        let direct_addrs = prioritize_direct_ip_addrs(endpoint_addr.ip_addrs().copied());
        let ver = if is_valid_software_version(software_version) {
            software_version.to_string()
        } else {
            env!("CARGO_PKG_VERSION").to_string()
        };
        let mut rec = Self {
            node_id,
            iroh_endpoint_id,
            seq,
            direct_addrs,
            software_version: ver,
            auth_pubkey_opt: include_pubkey.then(|| keypair.public_key()),
            sig: AuthSig {
                alg_id: keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let d = rec.sign_digest(network, genesis_hash);
        rec.sig = keypair
            .sign_deterministic(&d)
            .expect("local auth keypair signing must succeed");
        rec
    }

    pub fn to_endpoint_addr(&self) -> Option<EndpointAddr> {
        let ep_id = EndpointId::from_bytes(&self.iroh_endpoint_id).ok()?;
        let mut addrs = Vec::new();
        for s in &self.direct_addrs {
            if let Ok(sa) = s.parse::<SocketAddr>() {
                addrs.push(TransportAddr::Ip(sa));
            }
        }
        Some(EndpointAddr::from_parts(ep_id, addrs))
    }

    pub fn verify<F>(
        &self,
        network: Network,
        genesis_hash: &Hash32,
        enabled_algs: &[u8],
        roster_pk: F,
    ) -> Result<(), &'static str>
    where
        F: Fn(&NodeId) -> Option<AuthPubKey>,
    {
        if self.direct_addrs.len() > MAX_DIRECT_ADDRS {
            return Err("too many direct_addrs");
        }
        if self.direct_addrs.iter().any(|s| s.len() > 64) {
            return Err("direct_addr too long");
        }
        if !is_valid_software_version(&self.software_version) {
            return Err("invalid software_version");
        }
        if EndpointId::from_bytes(&self.iroh_endpoint_id).is_err() {
            return Err("invalid iroh EndpointId bytes");
        }
        let pk = match roster_pk(&self.node_id) {
            Some(rpk) => rpk,
            None => {
                let Some(ref provided) = self.auth_pubkey_opt else {
                    return Err("unknown node_id without auth_pubkey_opt");
                };
                if provided.derive_node_id() != self.node_id {
                    return Err("auth_pubkey_opt does not derive node_id");
                }
                provided.clone()
            }
        };
        let digest = self.sign_digest(network, genesis_hash);
        verify_auth_sig(&pk, &digest, &self.sig, enabled_algs)
            .map_err(|_| "invalid SignedEndpointRecord signature")
    }
}

impl CanonicalCbor for SignedEndpointRecord {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::hash32(&self.node_id),
            CborValue::hash32(&self.iroh_endpoint_id),
            CborValue::uint(self.seq),
            CborValue::Array(
                self.direct_addrs
                    .iter()
                    .cloned()
                    .map(CborValue::Text)
                    .collect(),
            ),
            CborValue::text(&self.software_version),
            CborValue::opt(self.auth_pubkey_opt.as_ref(), CanonicalCbor::to_cbor),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(7)?;
        let addrs_arr = a[3].as_array()?;
        if addrs_arr.len() > MAX_DIRECT_ADDRS {
            return Err(CborError::ConstraintViolation("direct_addrs > MAX_DIRECT_ADDRS"));
        }
        let mut direct_addrs = Vec::with_capacity(addrs_arr.len());
        for s in addrs_arr {
            direct_addrs.push(s.as_str()?.to_string());
        }
        let software_version = a[4].as_str()?.to_string();
        if !is_valid_software_version(&software_version) {
            return Err(CborError::ConstraintViolation("invalid software_version"));
        }
        Ok(Self {
            node_id: a[0].as_hash32()?,
            iroh_endpoint_id: a[1].as_hash32()?,
            seq: a[2].as_u64()?,
            direct_addrs,
            software_version,
            auth_pubkey_opt: a[5].as_opt(AuthPubKey::from_cbor)?,
            sig: AuthSig::from_cbor(&a[6])?,
        })
    }
}

/// Bounded off-chain peer directory storing cryptographically verified `NodeId -> EndpointAddr`.
#[derive(Clone, Debug, Default)]
pub struct PeerDirectory {
    entries: BTreeMap<NodeId, SignedEndpointRecord>,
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
                candidate_stale.push(evicted.iroh_endpoint_id);
            }
        }
        if let Some(replaced) = self.entries.insert(rec.node_id, rec) {
            candidate_stale.push(replaced.iroh_endpoint_id);
        }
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

    pub fn encode_batch(&self, max_bytes: usize) -> Vec<u8> {
        self.encode_batch_prioritized(max_bytes, &BTreeSet::new())
    }

    /// Encode a peer-directory sync batch prioritizing on-chain `Roster[h]` nodes FIRST (`F-15`),
    /// then remaining non-roster records up to `max_bytes`.
    pub fn encode_batch_prioritized(&self, max_bytes: usize, roster: &BTreeSet<NodeId>) -> Vec<u8> {
        let mut items = Vec::new();
        let mut est = 8usize;
        for rec in self
            .entries
            .values()
            .filter(|r| roster.contains(&r.node_id))
            .chain(self.entries.values().filter(|r| !roster.contains(&r.node_id)))
        {
            let encoded_len = rec.encode_canonical().len();
            if est + encoded_len > max_bytes {
                continue;
            }
            est += encoded_len;
            items.push(rec.to_cbor());
        }
        lemmarium_protocol::cbor::encode_cbor(&CborValue::Array(items))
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
        let val = decode_strict_cbor(bytes)?;
        let arr = val.as_array()?;
        let mut out = Vec::with_capacity(arr.len().min(MAX_PEER_DIR_ENTRIES));
        for item in arr.iter().take(MAX_PEER_DIR_ENTRIES) {
            out.push(SignedEndpointRecord::from_cbor(item)?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{SIG_ALG_ED25519, sha256};

    fn make_record(seed_u32: u32, seq: u64) -> SignedEndpointRecord {
        let seed = sha256(&seed_u32.to_be_bytes());
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &seed).unwrap();
        let node_id = kp.public_key().derive_node_id();
        let ep_secret = iroh::SecretKey::from_bytes(&seed);
        let ep_addr = EndpointAddr::from_parts(ep_secret.public(), Vec::new());
        let rec = SignedEndpointRecord::build_signed(
            Network::Devnet,
            &[0x42; 32],
            &kp,
            &ep_addr,
            seq,
            true,
        );
        assert_eq!(rec.node_id, node_id);
        rec
    }

    #[test]
    fn peer_dir_evicts_non_roster_for_roster_and_enforces_monotonic_seq() {
        let mut dir = PeerDirectory::new();
        let mut roster = BTreeSet::new();

        // Fill directory to MAX_PEER_DIR_ENTRIES with unbonded non-roster records
        for i in 0..(MAX_PEER_DIR_ENTRIES as u32) {
            let mut rec = make_record(i, 10);
            let (ins, evicted) = dir.insert_verified_with_roster(rec.clone(), &roster);
            assert!(ins);
            assert!(evicted.is_empty());
            // Equal or lower seq rejected
            assert!(!dir.insert_verified_with_roster(rec.clone(), &roster).0);
            rec.seq = 9;
            assert!(!dir.insert_verified_with_roster(rec, &roster).0);
        }
        assert_eq!(dir.len(), MAX_PEER_DIR_ENTRIES);

        // Additional non-roster record is rejected when full
        let sybil = make_record(999_999, 10);
        let (ins_sybil, ev_sybil) = dir.insert_verified_with_roster(sybil, &roster);
        assert!(!ins_sybil);
        assert!(ev_sybil.is_empty());

        // On-chain roster record MUST evict a non-roster victim and report its stale EndpointId (`R2A-07`)!
        let bonded = make_record(1_000_000, 10);
        roster.insert(bonded.node_id);
        let (ins_bonded, ev_bonded) = dir.insert_verified_with_roster(bonded.clone(), &roster);
        assert!(ins_bonded);
        assert_eq!(ev_bonded.len(), 1);
        assert_eq!(dir.len(), MAX_PEER_DIR_ENTRIES);
        assert!(dir.get(&bonded.node_id).is_some());

        // Higher seq with SAME EndpointId updates in-place with NO stale EndpointId reported
        let bonded_v2 = make_record(1_000_000, 11);
        let (ins_v2, ev_v2) = dir.insert_verified_with_roster(bonded_v2, &roster);
        assert!(ins_v2);
        assert!(ev_v2.is_empty());
        assert_eq!(dir.get(&bonded.node_id).unwrap().seq, 11);

        // Higher seq with ROTATED EndpointId reports the superseded old EndpointId (`R2A-07`)!
        let old_ep = EndpointId::from_bytes(&bonded.iroh_endpoint_id).unwrap();
        let seed_auth = sha256(&1_000_000u32.to_be_bytes());
        let kp_auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &seed_auth).unwrap();
        let new_ep_secret = iroh::SecretKey::from_bytes(&sha256(b"rotated-ep"));
        let new_ep_addr = EndpointAddr::from_parts(new_ep_secret.public(), Vec::new());
        let bonded_rotated = SignedEndpointRecord::build_signed(
            Network::Devnet,
            &[0x42; 32],
            &kp_auth,
            &new_ep_addr,
            12,
            true,
        );
        let (ins_rot, ev_rot) = dir.insert_verified_with_roster(bonded_rotated, &roster);
        assert!(ins_rot);
        assert_eq!(ev_rot, vec![old_ep]);
        assert!(dir.contains_roster_endpoint(&new_ep_secret.public(), &roster));
        assert!(!dir.contains_roster_endpoint(&old_ep, &roster));
    }

    #[test]
    fn peer_dir_encode_batch_prioritizes_on_chain_roster_first() {
        let mut dir = PeerDirectory::new();
        let mut roster = BTreeSet::new();
        let r1 = make_record(1, 5);
        let r2 = make_record(2, 5);
        let u1 = make_record(3, 5);
        let u2 = make_record(4, 5);
        roster.insert(r1.node_id);
        roster.insert(r2.node_id);

        for rec in [&u1, &u2, &r1, &r2] {
            assert!(dir.insert_verified_with_roster(rec.clone(), &roster).0);
        }

        // Tight budget that fits exactly 2 records
        let two_rec_budget = 8 + r1.encode_canonical().len() + r2.encode_canonical().len();
        let raw = dir.encode_batch_prioritized(two_rec_budget, &roster);
        let decoded = PeerDirectory::decode_batch(&raw).unwrap();
        assert_eq!(decoded.len(), 2);
        let ids: BTreeSet<NodeId> = decoded.into_iter().map(|r| r.node_id).collect();
        assert!(ids.contains(&r1.node_id));
        assert!(ids.contains(&r2.node_id));
    }

    fn make_mldsa44_record(seed_u32: u32, seq: u64, port: u16) -> SignedEndpointRecord {
        use lemmarium_crypto::SIG_ALG_ML_DSA_44;
        let seed = sha256(&seed_u32.to_be_bytes());
        let kp = AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &seed).unwrap();
        let ep_secret = iroh::SecretKey::from_bytes(&seed);
        let sa: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let ep_addr = EndpointAddr::from_parts(ep_secret.public(), [TransportAddr::Ip(sa)]);
        SignedEndpointRecord::build_signed(Network::Devnet, &[0x42; 32], &kp, &ep_addr, seq, true)
    }

    #[test]
    fn peer_dir_encode_batch_rotated_covers_160_mldsa44_roster_records_within_3_rounds() {
        let mut dir = PeerDirectory::new();
        let mut roster = BTreeSet::new();
        let mut all_ids = Vec::with_capacity(160);

        for i in 0u32..160 {
            let rec = make_mldsa44_record(50_000 + i, 1, 20_000 + (i as u16));
            // Sanity check ML-DSA-44 record size matches audit #11 (~3.8 KiB)
            let encoded_len = rec.encode_canonical().len();
            assert!(
                (3_700..=4_100).contains(&encoded_len),
                "unexpected ML-DSA-44 record size: {encoded_len}"
            );
            roster.insert(rec.node_id);
            all_ids.push(rec.node_id);
            assert!(dir.insert_verified_with_roster(rec, &roster).0);
        }

        // Control: legacy fixed-prefix `encode_batch_prioritized` gets stuck at ~68 IDs forever
        let mut legacy_seen = BTreeSet::new();
        for _ in 0..3 {
            let raw = dir.encode_batch_prioritized(MAX_PEER_DIR_FRAME_BYTES, &roster);
            assert!(raw.len() <= MAX_PEER_DIR_FRAME_BYTES);
            for r in PeerDirectory::decode_batch(&raw).unwrap() {
                legacy_seen.insert(r.node_id);
            }
        }
        assert!(
            legacy_seen.len() < 80,
            "expected legacy prefix encoding to saturate around 68, got {}",
            legacy_seen.len()
        );

        // #11 Fix: `encode_batch_rotated` with self + 5 active witnesses in `priority_ids`
        // (plus a duplicate priority ID to test deduping) covers 160/160 unique roster IDs in 3 rounds!
        let priority_ids = vec![
            all_ids[0],
            all_ids[1],
            all_ids[2],
            all_ids[3],
            all_ids[4],
            all_ids[5],
            all_ids[0], // duplicate must be ignored
        ];
        let mut roster_cursor = 0usize;
        let mut other_cursor = 0usize;
        let mut rotated_seen = BTreeSet::new();

        for round in 0..3 {
            let raw = dir.encode_batch_rotated(
                &roster,
                &priority_ids,
                &mut roster_cursor,
                &mut other_cursor,
                MAX_PEER_DIR_FRAME_BYTES,
            );
            assert!(
                raw.len() <= MAX_PEER_DIR_FRAME_BYTES,
                "round {round} exceeded 256 KiB limit: {}",
                raw.len()
            );
            let decoded = PeerDirectory::decode_batch(&raw).unwrap();
            // First 6 entries MUST be the deduped priority_ids in exact caller order
            let prefix: Vec<NodeId> = decoded.iter().take(6).map(|r| r.node_id).collect();
            assert_eq!(prefix, all_ids[..6]);
            // No duplicate NodeIds inside a single batch
            let batch_unique: BTreeSet<NodeId> = decoded.iter().map(|r| r.node_id).collect();
            assert_eq!(batch_unique.len(), decoded.len());
            rotated_seen.extend(batch_unique);
        }

        assert_eq!(
            rotated_seen.len(),
            160,
            "encode_batch_rotated must cover 160/160 roster IDs within 3 rounds"
        );
        assert_eq!(rotated_seen, roster);
    }

    #[test]
    fn peer_dir_rotated_other_cursor_and_roster_projection_helpers_13_and_14() {
        use iroh::address_lookup::memory::MemoryLookup;

        let mut dir = PeerDirectory::new();
        let mut roster = BTreeSet::new();

        let r1 = make_record(101, 1);
        let u1 = make_record(102, 1);
        let u2 = make_record(103, 1);
        let u3 = make_record(104, 1);
        roster.insert(r1.node_id);

        for rec in [&r1, &u1, &u2, &u3] {
            assert!(dir.insert_verified_with_roster(rec.clone(), &roster).0);
        }

        // Tight budget fitting 1 roster + 1 non-roster record: `other_cursor` rotates across all 3 non-roster peers
        let rec_len = r1.encode_canonical().len();
        let budget = 8 + rec_len * 2;
        let mut r_cur = 0usize;
        let mut o_cur = 0usize;
        let mut seen_non_roster = BTreeSet::new();
        for _ in 0..3 {
            let raw = dir.encode_batch_rotated(&roster, &[], &mut r_cur, &mut o_cur, budget);
            for rec in PeerDirectory::decode_batch(&raw).unwrap() {
                if !roster.contains(&rec.node_id) {
                    seen_non_roster.insert(rec.node_id);
                }
            }
        }
        assert_eq!(seen_non_roster.len(), 3);

        // #13: Previously-learned unbonded node `u1` joins on-chain `roster` without a new `seq`
        assert_eq!(dir.roster_records(&roster).len(), 1);
        assert_eq!(dir.non_roster_endpoints(&roster).len(), 3);
        roster.insert(u1.node_id);
        let roster_recs = dir.roster_records(&roster);
        assert_eq!(roster_recs.len(), 2);
        assert!(roster_recs.iter().any(|r| r.node_id == u1.node_id));
        assert_eq!(dir.non_roster_endpoints(&roster).len(), 2);

        // #14: Same EndpointId rotates IP/port 32 times -> authoritative `endpoint_addr_for_roster`
        // + `MemoryLookup::set_endpoint_info` retains ONLY the latest 1 address (not 32 stale ports)
        let seed_auth = sha256(&777u32.to_be_bytes());
        let kp_auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &seed_auth).unwrap();
        let ep_secret = iroh::SecretKey::from_bytes(&sha256(b"fixed-ep-777"));
        let ep_id = ep_secret.public();
        let mut rotating_roster = BTreeSet::new();
        rotating_roster.insert(kp_auth.public_key().derive_node_id());

        let lookup = MemoryLookup::new();
        for step in 1u16..=32 {
            let sa: SocketAddr = format!("127.0.0.1:{}", 30_000 + step).parse().unwrap();
            let ep_addr = EndpointAddr::from_parts(ep_id, [TransportAddr::Ip(sa)]);
            let rec = SignedEndpointRecord::build_signed(
                Network::Devnet,
                &[0x42; 32],
                &kp_auth,
                &ep_addr,
                u64::from(step),
                true,
            );
            assert!(dir.insert_verified_with_roster(rec, &rotating_roster).0);
            let auth_addr = dir
                .endpoint_addr_for_roster(&ep_id, &rotating_roster)
                .expect("authoritative addr must exist");
            lookup.set_endpoint_info(auth_addr);
        }

        let final_addr = dir
            .endpoint_addr_for_roster(&ep_id, &rotating_roster)
            .unwrap();
        let final_ips: Vec<SocketAddr> = final_addr.ip_addrs().copied().collect();
        assert_eq!(
            final_ips,
            vec!["127.0.0.1:30032".parse::<SocketAddr>().unwrap()]
        );
        let lookup_info = lookup.get_endpoint_info(ep_id).expect("stored in lookup");
        let lookup_ips: Vec<SocketAddr> = lookup_info.ip_addrs().copied().collect();
        assert_eq!(lookup_ips, final_ips);
    }

    #[test]
    fn prioritize_direct_ip_addrs_preserves_public_ips_over_docker_and_rfc1918() {
        let mut raw_addrs: Vec<SocketAddr> = vec![
            "169.254.1.2:9000".parse().unwrap(),
            "127.0.0.1:9000".parse().unwrap(),
            "[fe80::1]:9000".parse().unwrap(),
            "10.0.0.1:9000".parse().unwrap(),
            "192.168.1.10:9000".parse().unwrap(),
            "172.17.0.1:9000".parse().unwrap(),
            "172.18.0.1:9000".parse().unwrap(),
            "172.19.0.1:9000".parse().unwrap(),
            "172.20.0.1:9000".parse().unwrap(),
            "172.21.0.1:9000".parse().unwrap(),
            "172.22.0.1:9000".parse().unwrap(),
            // Globally routable IPv4 & IPv6 placed LAST in input:
            "8.8.4.4:9000".parse().unwrap(),
            "[2606:4700::1]:9000".parse().unwrap(),
        ];
        let prioritized = prioritize_direct_ip_addrs(raw_addrs.iter().copied());
        assert_eq!(prioritized.len(), MAX_DIRECT_ADDRS);
        assert!(
            prioritized.contains(&"8.8.4.4:9000".to_string()),
            "public IPv4 MUST survive MAX_DIRECT_ADDRS truncation: {prioritized:?}"
        );
        assert!(
            prioritized.contains(&"[2606:4700::1]:9000".to_string()),
            "public IPv6 MUST survive MAX_DIRECT_ADDRS truncation: {prioritized:?}"
        );
        assert!(
            !prioritized.contains(&"169.254.1.2:9000".to_string()),
            "link-local must be evicted before public/private addrs: {prioritized:?}"
        );

        // Local/LAN-only nodes still retain loopback & RFC1918 addresses cleanly!
        raw_addrs.retain(|a| a.ip().is_loopback() || a.to_string().starts_with("10."));
        let local_only = prioritize_direct_ip_addrs(raw_addrs);
        assert_eq!(
            local_only,
            vec!["10.0.0.1:9000".to_string(), "127.0.0.1:9000".to_string()]
        );
    }

    #[test]
    fn signed_endpoint_record_carries_signed_semver_and_aggregates_roster_versions() {
        assert!(is_valid_software_version("1.0.0-rc.17"));
        assert!(is_valid_software_version("1.0.0+build.42"));
        assert!(!is_valid_software_version(""));
        assert!(!is_valid_software_version("1.0.0\"\nfake_metric 99"));
        assert!(!is_valid_software_version(&"a".repeat(MAX_SOFTWARE_VERSION_LEN + 1)));

        let gh = [0x55; 32];
        let mut dir = PeerDirectory::new();
        let mut roster = BTreeSet::new();

        // 2 bonded nodes on 1.0.0-rc.17, 1 bonded node on 1.0.0-rc.18, 1 unbonded node on 9.9.9-spam
        let specs = [
            (1u8, "1.0.0-rc.17", true),
            (2u8, "1.0.0-rc.17", true),
            (3u8, "1.0.0-rc.18", true),
            (4u8, "9.9.9-spam", false),
        ];
        for (tag, ver, in_roster) in specs {
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[tag; 32]).unwrap();
            let ep = iroh::SecretKey::from_bytes(&[tag + 10; 32]).public();
            let addr = EndpointAddr::from_parts(ep, [TransportAddr::Ip("127.0.0.1:31415".parse().unwrap())]);
            let mut rec = SignedEndpointRecord::build_signed_with_version(
                Network::Devnet,
                &gh,
                &kp,
                &addr,
                1,
                true,
                ver,
            );
            assert_eq!(rec.software_version, ver);
            // Round-trip CBOR & verify signature
            let encoded = rec.encode_canonical();
            let decoded = SignedEndpointRecord::decode_canonical(&encoded).unwrap();
            assert_eq!(decoded, rec);
            decoded
                .verify(Network::Devnet, &gh, &[SIG_ALG_ED25519], |_| None)
                .expect("valid signed record must verify");

            // Tampering with software_version MUST break signature verification!
            rec.software_version = "9.9.9-tampered".into();
            assert!(
                rec.verify(Network::Devnet, &gh, &[SIG_ALG_ED25519], |_| None)
                    .is_err()
            );

            if in_roster {
                roster.insert(decoded.node_id);
            }
            dir.insert_verified_with_roster(decoded, &roster);
        }

        let dist = dir.roster_version_distribution(&roster);
        assert_eq!(dist.get("1.0.0-rc.17"), Some(&2));
        assert_eq!(dist.get("1.0.0-rc.18"), Some(&1));
        assert!(
            !dist.contains_key("9.9.9-spam"),
            "unbonded Sybil nodes MUST NOT pollute bonded roster version telemetry: {dist:?}"
        );
    }
}
