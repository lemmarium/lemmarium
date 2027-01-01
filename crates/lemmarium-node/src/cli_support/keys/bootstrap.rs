//! `SPEC-01 §5.3` `bootstrap.toml` parsing, multi-address validation, and DNS resolution (`#10`).

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::Path;

use iroh::address_lookup::memory::MemoryLookup;
use iroh::{EndpointAddr, EndpointId, RelayMode, RelayUrl, TransportAddr};
use lemmarium_crypto::NodeId;
use crate::p2p::peer_dir::{MAX_DIRECT_ADDRS, direct_ip_addr_priority};

use super::toml_mini::parse_toml_document;
use super::{parse_prefixed_hash32, read_file_bounded};

const MAX_BOOTSTRAP_FILE_BYTES: usize = 256 * 1024;

/// Parsed bootstrap peer directory + `SPEC-01 §5.3` relay hole-punching signaling policy (`#10`).
pub struct BootstrapConfig {
    pub peers: Vec<(NodeId, EndpointId)>,
    pub lookup: MemoryLookup,
    pub iroh_relays: Vec<RelayUrl>,
    pub allow_public_iroh_relays: bool,
    pub default_rpc_urls: Vec<String>,
}

impl BootstrapConfig {
    pub fn empty() -> Self {
        Self {
            peers: Vec::new(),
            lookup: MemoryLookup::new(),
            iroh_relays: Vec::new(),
            allow_public_iroh_relays: false,
            default_rpc_urls: Vec::new(),
        }
    }

    pub fn relay_mode(&self) -> RelayMode {
        if !self.iroh_relays.is_empty() {
            RelayMode::custom(self.iroh_relays.clone())
        } else if self.allow_public_iroh_relays {
            RelayMode::Default
        } else {
            RelayMode::Disabled
        }
    }

    pub fn is_isolated(&self) -> bool {
        self.peers.is_empty() && self.iroh_relays.is_empty() && !self.allow_public_iroh_relays
    }
}

/// Validate a bootstrap `direct_addrs` entry: accepts either a literal `SocketAddr`
/// (`1.2.3.4:31415` / `[2001:db8::1]:31415`) or an ASCII DNS `hostname:port`
/// (e.g. `seed0.devnet.lemmarium.org:31415`, port `1..=65535`).
///
/// Returns the canonical normalized address string (lowercase DNS hostname or normalized `SocketAddr`).
pub fn validate_bootstrap_addr_str(raw: &str, field: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(format!(
            "invalid {field} '{raw}': address must be 1..=255 bytes"
        ));
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return Err(format!("invalid {field} '{raw}': port must be 1..=65535"));
        }
        return Ok(sa.to_string());
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(format!(
            "invalid {field} '{raw}': expected IP:PORT or hostname:PORT without scheme/path"
        ));
    }
    let Some((host_raw, port_str)) = trimmed.rsplit_once(':') else {
        return Err(format!(
            "invalid {field} '{raw}': missing ':PORT' (expected IP:PORT or hostname:PORT)"
        ));
    };
    if host_raw.starts_with('[') || host_raw.contains(':') {
        return Err(format!(
            "invalid {field} '{raw}': malformed IPv6 literal (expected [ipv6]:PORT)"
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|e| format!("invalid {field} '{raw}': bad port '{port_str}': {e}"))?;
    if port == 0 {
        return Err(format!("invalid {field} '{raw}': port must be 1..=65535"));
    }
    let host = host_raw.strip_suffix('.').unwrap_or(host_raw);
    if host.is_empty() || host.len() > 253 {
        return Err(format!(
            "invalid {field} '{raw}': hostname length must be 1..=253"
        ));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels
        .iter()
        .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!(
            "invalid {field} '{raw}': malformed numeric IPv4 address"
        ));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(format!(
                "invalid {field} '{raw}': DNS label '{label}' length must be 1..=63"
            ));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(format!(
                "invalid {field} '{raw}': DNS label '{label}' contains illegal characters"
            ));
        }
    }
    Ok(format!("{}:{port}", host.to_ascii_lowercase()))
}

/// Validate and resolve a single bootstrap `IP:PORT` or DNS `hostname:PORT` entry.
fn resolve_bootstrap_addr_str(raw: &str, field: &str) -> Result<Vec<SocketAddr>, String> {
    let canonical = validate_bootstrap_addr_str(raw, field)?;
    if let Ok(sa) = canonical.parse::<SocketAddr>() {
        return Ok(vec![sa]);
    }
    let resolved_iter = canonical
        .as_str()
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve DNS {field} '{canonical}': {e}"))?;
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for sa in resolved_iter {
        if !addrs.contains(&sa) {
            addrs.push(sa);
        }
    }
    if addrs.is_empty() {
        return Err(format!(
            "DNS lookup for {field} '{canonical}' returned zero addresses"
        ));
    }
    addrs.sort_by(|a, b| {
        direct_ip_addr_priority(a)
            .cmp(&direct_ip_addr_priority(b))
            .then_with(|| a.to_string().cmp(&b.to_string()))
    });
    Ok(addrs)
}

/// Load bootstrap configuration from canonical `SPEC-01 §5.3` `bootstrap.toml` (multi-address
/// `bootstrap_peers[].direct_addrs` accepting `IP:PORT` or DNS `hostname:PORT`, `iroh_relays`,
/// `allow_public_iroh_relays`) (`#10`).
pub fn load_bootstrap_config(path: &Path) -> Result<BootstrapConfig, String> {
    load_bootstrap_config_with_options(path, true)
}

/// Validate a `bootstrap.toml` file strictly for schema and address syntax without
/// requiring live external DNS resolution (used by `lemmarium-node init-network` offline self-check).
pub fn load_bootstrap_config_syntax_only(path: &Path) -> Result<BootstrapConfig, String> {
    load_bootstrap_config_with_options(path, false)
}

fn load_bootstrap_config_with_options(
    path: &Path,
    resolve_dns: bool,
) -> Result<BootstrapConfig, String> {
    let raw_bytes = read_file_bounded(path, MAX_BOOTSTRAP_FILE_BYTES, "bootstrap")?;
    let raw = std::str::from_utf8(&raw_bytes)
        .map_err(|e| format!("bootstrap file {} is not valid UTF-8: {e}", path.display()))?;
    parse_bootstrap_toml_with_options(raw, resolve_dns)
}

#[cfg(test)]
pub(super) fn parse_bootstrap_toml(raw: &str) -> Result<BootstrapConfig, String> {
    parse_bootstrap_toml_with_options(raw, true)
}

pub(super) fn parse_bootstrap_toml_with_options(
    raw: &str,
    resolve_dns: bool,
) -> Result<BootstrapConfig, String> {
    let doc = parse_toml_document(raw)?;
    const ALLOWED: &[&str] = &[
        "iroh_relays",
        "allow_public_iroh_relays",
        "bootstrap_peers",
        "mathlib_mirrors",
        "default_rpc_urls",
    ];
    for k in doc.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            return Err(format!("unknown key '{k}' in bootstrap.toml"));
        }
    }

    let mut iroh_relays = Vec::new();
    if let Some(val) = doc.get("iroh_relays") {
        let arr = val.as_array("iroh_relays")?;
        for (i, item) in arr.iter().enumerate() {
            let s = item.as_str(&format!("iroh_relays[{i}]"))?;
            let url: RelayUrl = s
                .trim()
                .parse()
                .map_err(|e| format!("invalid iroh_relays[{i}] URL '{s}': {e}"))?;
            if !matches!(url.scheme(), "https" | "http") {
                return Err(format!(
                    "iroh_relays[{i}] URL '{s}' must use https:// or http://"
                ));
            }
            iroh_relays.push(url);
        }
    }

    let allow_public_iroh_relays = match doc.get("allow_public_iroh_relays") {
        Some(v) => v.as_bool("allow_public_iroh_relays")?,
        None => false,
    };

    // Validate optional informational string arrays so malformed files fail closed.
    if let Some(v) = doc.get("mathlib_mirrors") {
        for (i, item) in v.as_array("mathlib_mirrors")?.iter().enumerate() {
            let _ = item.as_str(&format!("mathlib_mirrors[{i}]"))?;
        }
    }
    let mut default_rpc_urls = Vec::new();
    if let Some(v) = doc.get("default_rpc_urls") {
        for (i, item) in v.as_array("default_rpc_urls")?.iter().enumerate() {
            let url = item.as_str(&format!("default_rpc_urls[{i}]"))?.trim();
            if !url.is_empty() && !default_rpc_urls.iter().any(|u: &String| u == url) {
                default_rpc_urls.push(url.to_string());
            }
        }
    }

    let lookup = MemoryLookup::new();
    let mut peers = Vec::new();
    if let Some(val) = doc.get("bootstrap_peers") {
        let arr = val.as_array("bootstrap_peers")?;
        for (i, item) in arr.iter().enumerate() {
            let tbl = item.as_table(&format!("bootstrap_peers[{i}]"))?;
            const PEER_KEYS: &[&str] = &["endpoint_id", "node_id", "direct_addrs"];
            for k in tbl.keys() {
                if !PEER_KEYS.contains(&k.as_str()) {
                    return Err(format!("unknown key '{k}' in bootstrap_peers[{i}]"));
                }
            }
            let ep_str = tbl
                .get("endpoint_id")
                .ok_or_else(|| format!("bootstrap_peers[{i}] missing 'endpoint_id'"))?
                .as_str(&format!("bootstrap_peers[{i}].endpoint_id"))?;
            let ep_id: EndpointId = ep_str
                .trim()
                .parse()
                .map_err(|e| format!("invalid bootstrap_peers[{i}].endpoint_id '{ep_str}': {e}"))?;
            let nid_str = tbl
                .get("node_id")
                .ok_or_else(|| format!("bootstrap_peers[{i}] missing 'node_id'"))?
                .as_str(&format!("bootstrap_peers[{i}].node_id"))?;
            let nid = parse_prefixed_hash32(nid_str, &format!("bootstrap_peers[{i}].node_id"))?;
            let addrs_arr = tbl
                .get("direct_addrs")
                .ok_or_else(|| format!("bootstrap_peers[{i}] missing 'direct_addrs'"))?
                .as_array(&format!("bootstrap_peers[{i}].direct_addrs"))?;
            let mut validated_addrs: Vec<String> = Vec::new();
            let mut parsed_addrs: Vec<SocketAddr> = Vec::new();
            let mut dns_errors: Vec<String> = Vec::new();
            for (j, a_val) in addrs_arr.iter().enumerate() {
                let field = format!("bootstrap_peers[{i}].direct_addrs[{j}]");
                let a_str = a_val.as_str(&field)?;
                let canonical = validate_bootstrap_addr_str(a_str, &field)?;
                if !validated_addrs.contains(&canonical) {
                    validated_addrs.push(canonical.clone());
                }
                if let Ok(sa) = canonical.parse::<SocketAddr>() {
                    if !parsed_addrs.contains(&sa) {
                        parsed_addrs.push(sa);
                    }
                } else if resolve_dns {
                    match resolve_bootstrap_addr_str(&canonical, &field) {
                        Ok(resolved) => {
                            let preview: Vec<String> =
                                resolved.iter().map(ToString::to_string).collect();
                            eprintln!(
                                "[lemmarium-node][bootstrap] Resolved DNS {canonical} -> [{}]",
                                preview.join(", ")
                            );
                            for sa in resolved {
                                if !parsed_addrs.contains(&sa) {
                                    parsed_addrs.push(sa);
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!("[WARN][bootstrap] {err}");
                            dns_errors.push(err);
                        }
                    }
                }
            }
            if validated_addrs.is_empty() && iroh_relays.is_empty() && !allow_public_iroh_relays {
                return Err(format!(
                    "bootstrap_peers[{i}] has empty direct_addrs with relays disabled"
                ));
            }
            if resolve_dns
                && !validated_addrs.is_empty()
                && parsed_addrs.is_empty()
                && iroh_relays.is_empty()
                && !allow_public_iroh_relays
            {
                return Err(format!(
                    "bootstrap_peers[{i}] failed to resolve any direct_addrs with relays disabled: {}",
                    dns_errors.join("; ")
                ));
            }
            parsed_addrs.sort_by(|a, b| {
                direct_ip_addr_priority(a)
                    .cmp(&direct_ip_addr_priority(b))
                    .then_with(|| a.to_string().cmp(&b.to_string()))
            });
            parsed_addrs.truncate(MAX_DIRECT_ADDRS);
            let mut transport_addrs: Vec<TransportAddr> =
                parsed_addrs.into_iter().map(TransportAddr::Ip).collect();
            if let Some(primary_relay) = iroh_relays.first() {
                transport_addrs.push(TransportAddr::Relay(primary_relay.clone()));
            }
            if !transport_addrs.is_empty() {
                lookup.add_endpoint_info(EndpointAddr::from_parts(ep_id, transport_addrs));
            }
            peers.push((nid, ep_id));
        }
    }

    Ok(BootstrapConfig {
        peers,
        lookup,
        iroh_relays,
        allow_public_iroh_relays,
        default_rpc_urls,
    })
}
