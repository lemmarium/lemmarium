//! Signed off-chain `NodeId -> iroh::EndpointId` peer directory (`PEER_DIR_ALPN`).
//!
//! Solves dynamic VRF routing in sparse topologies (`K << N` direct peers) without leaking
//! IP addresses into consensus state: every node signs its own `(node_id, endpoint_id, seq, addrs)`
//! record with its consensus `AuthKeypair`, and connected peers exchange verified records over
//! `/lemmarium/peerdir/1` so any Archive, Committee Checker, or Witness can dial dynamically
//! selected remote `NodeId`s on demand.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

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

/// Signed off-chain binding from consensus `NodeId` to transport `iroh::EndpointId`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedEndpointRecord {
    pub node_id: NodeId,
    pub iroh_endpoint_id: Hash32,
    pub seq: u64,
    pub direct_addrs: Vec<String>,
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
        let node_id = keypair.public_key().derive_node_id();
        let iroh_endpoint_id: Hash32 = *endpoint_addr.id.as_bytes();
        let mut direct_addrs: Vec<String> = endpoint_addr
            .ip_addrs()
            .take(MAX_DIRECT_ADDRS)
            .map(ToString::to_string)
            .collect();
        direct_addrs.sort();
        direct_addrs.dedup();
        let mut rec = Self {
            node_id,
            iroh_endpoint_id,
            seq,
            direct_addrs,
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
            CborValue::opt(self.auth_pubkey_opt.as_ref(), CanonicalCbor::to_cbor),
            self.sig.to_cbor(),
        ])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let a = v.as_array_exact(6)?;
        let addrs_arr = a[3].as_array()?;
        if addrs_arr.len() > MAX_DIRECT_ADDRS {
            return Err(CborError::ConstraintViolation("direct_addrs > MAX_DIRECT_ADDRS"));
        }
        let mut direct_addrs = Vec::with_capacity(addrs_arr.len());
        for s in addrs_arr {
            direct_addrs.push(s.as_str()?.to_string());
        }
        Ok(Self {
            node_id: a[0].as_hash32()?,
            iroh_endpoint_id: a[1].as_hash32()?,
            seq: a[2].as_u64()?,
            direct_addrs,
            auth_pubkey_opt: a[4].as_opt(AuthPubKey::from_cbor)?,
            sig: AuthSig::from_cbor(&a[5])?,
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
}
