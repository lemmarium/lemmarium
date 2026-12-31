//! Signed endpoint record wire codec, signature verification, and direct IP prioritization.

use std::net::{IpAddr, SocketAddr};

use iroh::{EndpointAddr, EndpointId};
use lemmarium_crypto::{AuthKeypair, AuthPubKey, AuthSig, Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborError, CborValue};
use lemmarium_protocol::types::{Network, sign_digest};

use super::{DOMAIN_PEER_ADDR_V1, MAX_DIRECT_ADDRS, MAX_SOFTWARE_VERSION_LEN};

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
