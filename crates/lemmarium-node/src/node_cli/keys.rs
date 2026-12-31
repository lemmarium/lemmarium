//! Persistent node key loading/generation, `genesis.json` / `genesis.cbor` loading (`#10`, `#27`, `#40`),
//! `genesis-goals.cbor.zst` decoding, `bootstrap.toml` / legacy JSON loading (`#10`), and
//! `recovery.toml` / `recovery_bundle.cbor` social-recovery loading (`#09`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::Path;

use iroh::address_lookup::memory::MemoryLookup;
use iroh::{EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey, TransportAddr};
use lemmarium_crypto::{
    AuthKeypair, AuthPubKey, BlsSecretKey, Hash32, NodeId, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44,
    SeedPubKey,
};
use lemmarium_node::admin::{
    verify_restricted_file_permissions, write_restricted_file, zeroize_bytes,
};
use lemmarium_node::archive::{MAX_GENESIS_GOALS_ZSTD_BYTES, decode_genesis_goals_zstd};
use lemmarium_node::p2p::peer_dir::{MAX_DIRECT_ADDRS, direct_ip_addr_priority};
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor};
use lemmarium_protocol::params::{
    DevnetOverrides, GenesisConfig, GenesisGoalEntry, GenesisSeed, MAX_GENESIS_CBOR_BYTES,
};
use lemmarium_protocol::types::{Network, RecoveryTuple};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use super::KeyAlgArg;

const MAX_GENESIS_JSON_BYTES: usize = 1024 * 1024;
const MAX_BOOTSTRAP_FILE_BYTES: usize = 256 * 1024;
const MAX_RECOVERY_TOML_BYTES: usize = 512 * 1024;
const MAX_RECOVERY_BUNDLE_CBOR_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct NodeKeyFile {
    version: u8,
    alg: String,
    alg_id: u8,
    auth_seed_hex: String,
    bls_seed_hex: String,
    iroh_seed_hex: String,
    node_id: String,
    endpoint_id: String,
}

impl Drop for NodeKeyFile {
    fn drop(&mut self) {
        let mut a = std::mem::take(&mut self.auth_seed_hex).into_bytes();
        let mut b = std::mem::take(&mut self.bls_seed_hex).into_bytes();
        let mut c = std::mem::take(&mut self.iroh_seed_hex).into_bytes();
        zeroize_bytes(&mut a);
        zeroize_bytes(&mut b);
        zeroize_bytes(&mut c);
    }
}

/// Parsed bootstrap peer directory + `SPEC-01 §5.3` relay hole-punching signaling policy (`#10`).
pub(crate) struct BootstrapConfig {
    pub(crate) peers: Vec<(NodeId, EndpointId)>,
    pub(crate) lookup: MemoryLookup,
    pub(crate) iroh_relays: Vec<RelayUrl>,
    pub(crate) allow_public_iroh_relays: bool,
}

impl BootstrapConfig {
    pub(crate) fn empty() -> Self {
        Self {
            peers: Vec::new(),
            lookup: MemoryLookup::new(),
            iroh_relays: Vec::new(),
            allow_public_iroh_relays: false,
        }
    }

    pub(crate) fn relay_mode(&self) -> RelayMode {
        if !self.iroh_relays.is_empty() {
            RelayMode::custom(self.iroh_relays.clone())
        } else if self.allow_public_iroh_relays {
            RelayMode::Default
        } else {
            RelayMode::Disabled
        }
    }

    pub(crate) fn is_isolated(&self) -> bool {
        self.peers.is_empty() && self.iroh_relays.is_empty() && !self.allow_public_iroh_relays
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyBootstrapPeerEntry {
    node_id: String,
    endpoint_id: String,
    #[serde(default)]
    addr: Option<String>,
    #[serde(default)]
    direct_addrs: Vec<String>,
}

/// Validate a bootstrap `direct_addrs` entry: accepts either a literal `SocketAddr`
/// (`1.2.3.4:9000` / `[2001:db8::1]:9000`) or an ASCII DNS `hostname:port`
/// (e.g. `seed0.devnet.lemmarium.org:9000`, port `1..=65535`).
///
/// Returns the canonical normalized address string (lowercase DNS hostname or normalized `SocketAddr`).
pub(crate) fn validate_bootstrap_addr_str(raw: &str, field: &str) -> Result<String, String> {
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
pub(crate) fn resolve_bootstrap_addr_str(
    raw: &str,
    field: &str,
) -> Result<Vec<SocketAddr>, String> {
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

pub(crate) fn load_or_create_node_keys(
    data_dir: &Path,
    alg: KeyAlgArg,
) -> Result<(AuthKeypair, BlsSecretKey, SecretKey), String> {
    let key_path = data_dir.join("keys").join("node.key.json");
    if fs::symlink_metadata(&key_path).is_ok() {
        verify_restricted_file_permissions(&key_path)?;
        let mut raw_bytes = fs::read(&key_path)
            .map_err(|e| format!("failed to read {}: {e}", key_path.display()))?;
        let kf_res: Result<NodeKeyFile, String> = serde_json::from_slice(&raw_bytes)
            .map_err(|e| format!("invalid {}: {e}", key_path.display()));
        zeroize_bytes(&mut raw_bytes);
        let kf = kf_res?;

        if kf.version != 1 {
            return Err(format!(
                "unsupported {} version {} (expected 1)",
                key_path.display(),
                kf.version
            ));
        }
        let expected_alg = match kf.alg_id {
            SIG_ALG_ML_DSA_44 => "mldsa44",
            SIG_ALG_ED25519 => "ed25519",
            other => {
                return Err(format!(
                    "corrupted {}: unsupported alg_id {other}",
                    key_path.display()
                ));
            }
        };
        if kf.alg != expected_alg {
            return Err(format!(
                "corrupted {}: alg '{}' does not match alg_id {}",
                key_path.display(),
                kf.alg,
                kf.alg_id
            ));
        }

        let mut auth_seed = parse_hash32_str(kf.auth_seed_hex.trim(), "auth_seed_hex")?;
        let mut bls_seed = match parse_hash32_str(kf.bls_seed_hex.trim(), "bls_seed_hex") {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut auth_seed);
                return Err(e);
            }
        };
        let mut iroh_seed = match parse_hash32_str(kf.iroh_seed_hex.trim(), "iroh_seed_hex") {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut auth_seed);
                zeroize_bytes(&mut bls_seed);
                return Err(e);
            }
        };

        let auth_res = AuthKeypair::from_seed(kf.alg_id, &auth_seed).map_err(|e| e.to_string());
        let bls_res = BlsSecretKey::keygen_ietf(&bls_seed, b"lemmarium-node-bls")
            .map_err(|e| e.to_string());
        let iroh_sk = SecretKey::from_bytes(&iroh_seed);

        zeroize_bytes(&mut auth_seed);
        zeroize_bytes(&mut bls_seed);
        zeroize_bytes(&mut iroh_seed);

        let auth = auth_res?;
        let bls = bls_res?;

        let derived_nid = hex::encode(auth.public_key().derive_node_id());
        if derived_nid != kf.node_id {
            return Err(format!(
                "corrupted {}: node_id mismatch",
                key_path.display()
            ));
        }
        let derived_endpoint_id = iroh_sk.public().to_string();
        if derived_endpoint_id != kf.endpoint_id {
            return Err(format!(
                "corrupted {}: endpoint_id mismatch",
                key_path.display()
            ));
        }
        return Ok((auth, bls, iroh_sk));
    }

    let (alg_id, alg_name) = match alg {
        KeyAlgArg::Mldsa44 => (SIG_ALG_ML_DSA_44, "mldsa44"),
        KeyAlgArg::Ed25519 => (SIG_ALG_ED25519, "ed25519"),
    };
    let mut auth_seed = [0u8; 32];
    let mut bls_seed = [0u8; 32];
    let mut iroh_seed = [0u8; 32];
    if let Err(e) = getrandom::fill(&mut auth_seed)
        .and_then(|()| getrandom::fill(&mut bls_seed))
        .and_then(|()| getrandom::fill(&mut iroh_seed))
    {
        zeroize_bytes(&mut auth_seed);
        zeroize_bytes(&mut bls_seed);
        zeroize_bytes(&mut iroh_seed);
        return Err(format!("OS CSPRNG failed: {e}"));
    }

    let auth_res = AuthKeypair::from_seed(alg_id, &auth_seed).map_err(|e| e.to_string());
    let bls_res =
        BlsSecretKey::keygen_ietf(&bls_seed, b"lemmarium-node-bls").map_err(|e| e.to_string());
    let iroh_sk = SecretKey::from_bytes(&iroh_seed);

    let kf_res = match (auth_res, bls_res) {
        (Ok(auth), Ok(bls)) => {
            let kf = NodeKeyFile {
                version: 1,
                alg: alg_name.to_string(),
                alg_id,
                auth_seed_hex: hex::encode(auth_seed),
                bls_seed_hex: hex::encode(bls_seed),
                iroh_seed_hex: hex::encode(iroh_seed),
                node_id: hex::encode(auth.public_key().derive_node_id()),
                endpoint_id: iroh_sk.public().to_string(),
            };
            Ok((auth, bls, kf))
        }
        (Err(e), _) | (_, Err(e)) => Err(e),
    };
    zeroize_bytes(&mut auth_seed);
    zeroize_bytes(&mut bls_seed);
    zeroize_bytes(&mut iroh_seed);

    let (auth, bls, kf) = kf_res?;
    let mut json = serde_json::to_vec_pretty(&kf).map_err(|e| e.to_string())?;
    let write_res = write_restricted_file(&key_path, &json);
    zeroize_bytes(&mut json);
    write_res?;
    Ok((auth, bls, iroh_sk))
}

pub(crate) fn read_file_bounded(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    let file =
        fs::File::open(path).map_err(|e| format!("failed to read {label} {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {label} {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

pub(crate) fn parse_prefixed_hash32(raw: &str, field: &str) -> Result<Hash32, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    parse_hash32_str(stripped, field)
}

pub(crate) fn parse_hex_bytes(raw: &str, field: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    hex::decode(stripped).map_err(|e| format!("invalid hex in {field}: {e}"))
}

pub(crate) fn parse_network_str(s: &str, field: &str) -> Result<Network, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" => Ok(Network::Mainnet),
        "testnet" => Ok(Network::Testnet),
        "devnet" => Ok(Network::Devnet),
        other => Err(format!(
            "invalid {field} '{other}' (expected mainnet|testnet|devnet or 1|2|3)"
        )),
    }
}

pub(crate) fn parse_network_u64(v: u64, field: &str) -> Result<Network, String> {
    match v {
        1 => Ok(Network::Mainnet),
        2 => Ok(Network::Testnet),
        3 => Ok(Network::Devnet),
        other => Err(format!("invalid {field} {other} (expected 1|2|3)")),
    }
}

/// Load a `GenesisConfig` from EITHER `SPEC-01 §5.1` `genesis.json` OR canonical CBOR `genesis.cbor`,
/// enforcing the unified `SPEC-01:706` validator (`<= 128 KiB` CBOR, strict production rejection of
/// ANY `devnet_overrides` key/slot, ascending unique `node_id`, unique `seed_pubkey`, etc.) (`#10`, `#27`, `#40`).
pub(crate) fn load_genesis_file(path: &Path) -> Result<GenesisConfig, String> {
    let is_json_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let raw = read_file_bounded(path, MAX_GENESIS_JSON_BYTES, "genesis")?;
    let first_non_ws = raw.iter().copied().find(|b| !b.is_ascii_whitespace());
    if is_json_ext || first_non_ws == Some(b'{') {
        let text = std::str::from_utf8(&raw)
            .map_err(|e| format!("genesis JSON {} is not valid UTF-8: {e}", path.display()))?;
        return parse_genesis_json(text);
    }
    if raw.len() > MAX_GENESIS_CBOR_BYTES {
        return Err(format!(
            "genesis CBOR {} exceeds maximum size of {} bytes",
            path.display(),
            MAX_GENESIS_CBOR_BYTES
        ));
    }
    GenesisConfig::decode_canonical_checked(&raw)
        .map_err(|e| format!("invalid canonical CBOR genesis {}: {e:?}", path.display()))
}

pub(crate) fn parse_genesis_json(text: &str) -> Result<GenesisConfig, String> {
    let root: JsonValue =
        serde_json::from_str(text).map_err(|e| format!("invalid genesis JSON: {e}"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| "genesis JSON root must be an object".to_string())?;
    const ALLOWED_KEYS: &[&str] = &[
        "version",
        "network",
        "genesis_seed",
        "initial_foundation",
        "mathlib_manifest_sha256",
        "genesis_seeds",
        "genesis_goals_merkle_root",
        "devnet_overrides",
    ];
    for k in obj.keys() {
        if !ALLOWED_KEYS.contains(&k.as_str()) {
            return Err(format!("unknown key '{k}' in genesis JSON"));
        }
    }

    let version = obj
        .get("version")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| "genesis JSON missing integer 'version'".to_string())?;
    if version != 1 {
        return Err(format!("unsupported genesis version {version} (expected 1)"));
    }

    let network = match obj.get("network") {
        Some(JsonValue::Number(n)) => parse_network_u64(
            n.as_u64()
                .ok_or_else(|| "genesis.network must be integer 1|2|3".to_string())?,
            "genesis.network",
        )?,
        Some(JsonValue::String(s)) => parse_network_str(s, "genesis.network")?,
        _ => return Err("genesis JSON missing 'network'".into()),
    };

    // SPEC-01:706: Production decoder MUST reject ANY `"devnet_overrides"` key in JSON (even `null`)!
    if network.is_production() && obj.contains_key("devnet_overrides") {
        return Err(
            "SECURITY VIOLATION: devnet_overrides key is strictly forbidden in Mainnet/Testnet genesis.json"
                .into(),
        );
    }

    let genesis_seed = parse_prefixed_hash32(
        obj.get("genesis_seed")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "genesis JSON missing string 'genesis_seed'".to_string())?,
        "genesis_seed",
    )?;
    let initial_foundation = obj
        .get("initial_foundation")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "genesis JSON missing string 'initial_foundation'".to_string())?
        .to_string();
    let mathlib_manifest_sha256 = parse_prefixed_hash32(
        obj.get("mathlib_manifest_sha256")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "genesis JSON missing string 'mathlib_manifest_sha256'".to_string())?,
        "mathlib_manifest_sha256",
    )?;
    let genesis_goals_merkle_root = parse_prefixed_hash32(
        obj.get("genesis_goals_merkle_root")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "genesis JSON missing string 'genesis_goals_merkle_root'".to_string())?,
        "genesis_goals_merkle_root",
    )?;

    let seeds_arr = obj
        .get("genesis_seeds")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "genesis JSON missing array 'genesis_seeds'".to_string())?;
    let mut genesis_seeds = Vec::with_capacity(seeds_arr.len());
    for (idx, item) in seeds_arr.iter().enumerate() {
        genesis_seeds.push(parse_seed_json(item, &format!("genesis_seeds[{idx}]"))?);
    }

    let devnet_overrides = match obj.get("devnet_overrides") {
        None | Some(JsonValue::Null) => None,
        Some(v) => Some(parse_devnet_overrides_json(v)?),
    };

    let genesis = GenesisConfig {
        version: 1,
        network,
        genesis_seed,
        initial_foundation,
        mathlib_manifest_sha256,
        genesis_seeds,
        genesis_goals_merkle_root,
        devnet_overrides,
    };
    genesis
        .validate()
        .map_err(|e| format!("genesis JSON validation failed: {e:?}"))?;
    Ok(genesis)
}

fn parse_seed_json(val: &JsonValue, ctx: &str) -> Result<GenesisSeed, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| format!("{ctx} must be a JSON object"))?;
    const ALLOWED: &[&str] = &["auth_pubkey", "seed_pubkey", "reward_wallet", "is_archive"];
    for k in obj.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            return Err(format!("unknown key '{k}' in {ctx}"));
        }
    }
    let auth_arr = obj
        .get("auth_pubkey")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| format!("{ctx}.auth_pubkey must be [alg_id, hex_string]"))?;
    if auth_arr.len() != 2 {
        return Err(format!("{ctx}.auth_pubkey must have exactly 2 elements"));
    }
    let auth_alg = u8::try_from(
        auth_arr[0]
            .as_u64()
            .ok_or_else(|| format!("{ctx}.auth_pubkey[0] must be u8 alg_id"))?,
    )
    .map_err(|_| format!("{ctx}.auth_pubkey[0] out of u8 range"))?;
    let auth_bytes = parse_hex_bytes(
        auth_arr[1]
            .as_str()
            .ok_or_else(|| format!("{ctx}.auth_pubkey[1] must be hex string"))?,
        &format!("{ctx}.auth_pubkey[1]"),
    )?;

    let seed_arr = obj
        .get("seed_pubkey")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| format!("{ctx}.seed_pubkey must be [alg_id, hex_string]"))?;
    if seed_arr.len() != 2 {
        return Err(format!("{ctx}.seed_pubkey must have exactly 2 elements"));
    }
    let seed_alg = u8::try_from(
        seed_arr[0]
            .as_u64()
            .ok_or_else(|| format!("{ctx}.seed_pubkey[0] must be u8 alg_id"))?,
    )
    .map_err(|_| format!("{ctx}.seed_pubkey[0] out of u8 range"))?;
    let seed_bytes = parse_hex_bytes(
        seed_arr[1]
            .as_str()
            .ok_or_else(|| format!("{ctx}.seed_pubkey[1] must be hex string"))?,
        &format!("{ctx}.seed_pubkey[1]"),
    )?;

    let reward_wallet = parse_prefixed_hash32(
        obj.get("reward_wallet")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("{ctx}.reward_wallet must be hex string"))?,
        &format!("{ctx}.reward_wallet"),
    )?;
    let is_archive = obj
        .get("is_archive")
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| format!("{ctx}.is_archive must be boolean"))?;

    Ok(GenesisSeed {
        auth_pubkey: AuthPubKey {
            alg_id: auth_alg,
            pk_bytes: auth_bytes,
        },
        seed_pubkey: SeedPubKey {
            seed_alg_id: seed_alg,
            pk_bytes: seed_bytes,
        },
        reward_wallet,
        is_archive,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DevnetOverridesJson {
    #[serde(default)]
    allow_single_node_bootstrap: Option<bool>,
    #[serde(default)]
    block_duration_sec: Option<u64>,
    #[serde(default)]
    blocks_per_epoch: Option<u64>,
    #[serde(default)]
    lease_expiry_blocks: Option<u64>,
    #[serde(default)]
    medium_goal_delay_blocks: Option<u64>,
    #[serde(default)]
    flagship_delay_blocks: Option<u64>,
    #[serde(default)]
    goal_commit_window_blocks: Option<u64>,
    #[serde(default)]
    feature_lockin_threshold_bps: Option<u16>,
    #[serde(default)]
    feature_grace_epochs: Option<u64>,
    #[serde(default)]
    earned_bond_floor_lemma: Option<u64>,
    #[serde(default)]
    max_tx_cu: Option<u16>,
}

fn parse_devnet_overrides_json(val: &JsonValue) -> Result<DevnetOverrides, String> {
    let parsed: DevnetOverridesJson = serde_json::from_value(val.clone())
        .map_err(|e| format!("invalid genesis.devnet_overrides: {e}"))?;
    Ok(DevnetOverrides {
        allow_single_node_bootstrap: parsed.allow_single_node_bootstrap,
        block_duration_sec: parsed.block_duration_sec,
        blocks_per_epoch: parsed.blocks_per_epoch,
        lease_expiry_blocks: parsed.lease_expiry_blocks,
        medium_goal_delay_blocks: parsed.medium_goal_delay_blocks,
        flagship_delay_blocks: parsed.flagship_delay_blocks,
        goal_commit_window_blocks: parsed.goal_commit_window_blocks,
        feature_lockin_threshold_bps: parsed.feature_lockin_threshold_bps,
        feature_grace_epochs: parsed.feature_grace_epochs,
        earned_bond_floor_lemma: parsed.earned_bond_floor_lemma,
        max_tx_cu: parsed.max_tx_cu,
    })
}

pub(crate) fn load_genesis_goals_file(path: &Path) -> Result<Vec<GenesisGoalEntry>, String> {
    let file =
        fs::File::open(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let mut compressed = Vec::new();
    file.take((MAX_GENESIS_GOALS_ZSTD_BYTES as u64).saturating_add(1))
        .read_to_end(&mut compressed)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if compressed.len() > MAX_GENESIS_GOALS_ZSTD_BYTES {
        return Err(format!(
            "genesis goals file {} exceeds maximum compressed size of {} bytes",
            path.display(),
            MAX_GENESIS_GOALS_ZSTD_BYTES
        ));
    }
    let raw = decode_genesis_goals_zstd(&compressed)
        .map_err(|e| format!("failed to decompress {}: {e}", path.display()))?;
    let cv = decode_strict_cbor(&raw).map_err(|e| format!("invalid genesis goals CBOR: {e:?}"))?;
    let CborValue::Array(items) = cv else {
        return Err("genesis-goals CBOR root must be an array".into());
    };
    items
        .iter()
        .map(|item| GenesisGoalEntry::from_cbor(item).map_err(|e| format!("{e:?}")))
        .collect()
}

/// Load bootstrap configuration from EITHER `SPEC-01 §5.3` `bootstrap.toml` (multi-address
/// `bootstrap_peers[].direct_addrs` accepting `IP:PORT` or DNS `hostname:PORT`, `iroh_relays`,
/// `allow_public_iroh_relays`) OR legacy JSON peer array (`[{ node_id, endpoint_id, addr | direct_addrs }]`) (`#10`).
pub(crate) fn load_bootstrap_config(path: &Path) -> Result<BootstrapConfig, String> {
    load_bootstrap_config_with_options(path, true)
}

/// Validate a `bootstrap.toml` / legacy JSON file strictly for schema and address syntax without
/// requiring live external DNS resolution (used by `lemmarium-node init-network` offline self-check).
pub(crate) fn load_bootstrap_config_syntax_only(path: &Path) -> Result<BootstrapConfig, String> {
    load_bootstrap_config_with_options(path, false)
}

fn load_bootstrap_config_with_options(
    path: &Path,
    resolve_dns: bool,
) -> Result<BootstrapConfig, String> {
    let raw_bytes = read_file_bounded(path, MAX_BOOTSTRAP_FILE_BYTES, "bootstrap")?;
    let raw = std::str::from_utf8(&raw_bytes)
        .map_err(|e| format!("bootstrap file {} is not valid UTF-8: {e}", path.display()))?;
    let is_json_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let first_non_ws = raw.bytes().find(|b| !b.is_ascii_whitespace());
    if is_json_ext || matches!(first_non_ws, Some(b'[') | Some(b'{')) {
        return parse_bootstrap_json_with_options(raw, resolve_dns);
    }
    parse_bootstrap_toml_with_options(raw, resolve_dns)
}

fn parse_bootstrap_json_with_options(
    raw: &str,
    resolve_dns: bool,
) -> Result<BootstrapConfig, String> {
    let entries: Vec<LegacyBootstrapPeerEntry> =
        serde_json::from_str(raw).map_err(|e| format!("invalid bootstrap JSON: {e}"))?;
    let lookup = MemoryLookup::new();
    let mut peers = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.into_iter().enumerate() {
        let nid = parse_hash32_str(entry.node_id.trim(), "bootstrap.node_id")?;
        let ep_id: EndpointId = entry
            .endpoint_id
            .trim()
            .parse()
            .map_err(|e| format!("invalid bootstrap[{idx}] endpoint_id '{}': {e}", entry.endpoint_id))?;
        let mut raw_addrs: Vec<String> = Vec::new();
        if let Some(a) = entry.addr {
            raw_addrs.push(validate_bootstrap_addr_str(
                &a,
                &format!("bootstrap[{idx}].addr"),
            )?);
        }
        for (j, a) in entry.direct_addrs.iter().enumerate() {
            let norm =
                validate_bootstrap_addr_str(a, &format!("bootstrap[{idx}].direct_addrs[{j}]"))?;
            if !raw_addrs.contains(&norm) {
                raw_addrs.push(norm);
            }
        }
        if raw_addrs.is_empty() {
            return Err(format!(
                "bootstrap[{idx}] must specify 'addr' or non-empty 'direct_addrs'"
            ));
        }
        let mut resolved_addrs: Vec<SocketAddr> = Vec::new();
        for (j, norm) in raw_addrs.iter().enumerate() {
            if let Ok(sa) = norm.parse::<SocketAddr>() {
                if !resolved_addrs.contains(&sa) {
                    resolved_addrs.push(sa);
                }
            } else if resolve_dns {
                let resolved = resolve_bootstrap_addr_str(
                    norm,
                    &format!("bootstrap[{idx}].direct_addrs[{j}]"),
                )?;
                for sa in resolved {
                    if !resolved_addrs.contains(&sa) {
                        resolved_addrs.push(sa);
                    }
                }
            }
        }
        resolved_addrs.truncate(MAX_DIRECT_ADDRS);
        if !resolved_addrs.is_empty() {
            lookup.add_endpoint_info(EndpointAddr::from_parts(
                ep_id,
                resolved_addrs.into_iter().map(TransportAddr::Ip),
            ));
        }
        peers.push((nid, ep_id));
    }
    Ok(BootstrapConfig {
        peers,
        lookup,
        iroh_relays: Vec::new(),
        allow_public_iroh_relays: false,
    })
}

#[cfg(test)]
pub(crate) fn parse_bootstrap_toml(raw: &str) -> Result<BootstrapConfig, String> {
    parse_bootstrap_toml_with_options(raw, true)
}

pub(crate) fn parse_bootstrap_toml_with_options(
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
    for opt_key in ["mathlib_mirrors", "default_rpc_urls"] {
        if let Some(v) = doc.get(opt_key) {
            for (i, item) in v.as_array(opt_key)?.iter().enumerate() {
                let _ = item.as_str(&format!("{opt_key}[{i}]"))?;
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
    })
}

/// Load a `SPEC-04 §4.2` 6-field social-recovery `recovery.toml` file (`#09`).
pub(crate) fn load_recovery_toml(path: &Path) -> Result<RecoveryTuple, String> {
    let raw_bytes = read_file_bounded(path, MAX_RECOVERY_TOML_BYTES, "recovery.toml")?;
    let raw = std::str::from_utf8(&raw_bytes)
        .map_err(|e| format!("recovery.toml {} is not valid UTF-8: {e}", path.display()))?;
    parse_recovery_toml(raw)
}

pub(crate) fn parse_recovery_toml(raw: &str) -> Result<RecoveryTuple, String> {
    let doc = parse_toml_document(raw)?;
    const ALLOWED: &[&str] = &[
        "version",
        "network",
        "prev_chain_hash",
        "halt_block",
        "halt_block_hash",
        "recovery_seeds",
    ];
    for k in doc.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            return Err(format!("unknown key '{k}' in recovery.toml"));
        }
    }
    let version = doc
        .get("version")
        .ok_or_else(|| "recovery.toml missing 'version'".to_string())?
        .as_u64("version")?;
    if version != 1 {
        return Err(format!(
            "unsupported recovery.toml version {version} (expected 1)"
        ));
    }
    let network = match doc.get("network") {
        Some(TomlValue::Int(n)) => parse_network_u64(*n, "recovery.network")?,
        Some(TomlValue::Str(s)) => parse_network_str(s, "recovery.network")?,
        _ => return Err("recovery.toml missing 'network'".into()),
    };
    let prev_chain_hash = parse_prefixed_hash32(
        doc.get("prev_chain_hash")
            .ok_or_else(|| "recovery.toml missing 'prev_chain_hash'".to_string())?
            .as_str("prev_chain_hash")?,
        "prev_chain_hash",
    )?;
    let halt_block = doc
        .get("halt_block")
        .ok_or_else(|| "recovery.toml missing 'halt_block'".to_string())?
        .as_u64("halt_block")?;
    let halt_block_hash = parse_prefixed_hash32(
        doc.get("halt_block_hash")
            .ok_or_else(|| "recovery.toml missing 'halt_block_hash'".to_string())?
            .as_str("halt_block_hash")?,
        "halt_block_hash",
    )?;
    let seeds_arr = doc
        .get("recovery_seeds")
        .ok_or_else(|| "recovery.toml missing 'recovery_seeds'".to_string())?
        .as_array("recovery_seeds")?;
    let mut recovery_seeds = Vec::with_capacity(seeds_arr.len());
    for (idx, item) in seeds_arr.iter().enumerate() {
        let tbl = item.as_table(&format!("recovery_seeds[{idx}]"))?;
        const SEED_KEYS: &[&str] = &["auth_pubkey", "seed_pubkey", "reward_wallet", "is_archive"];
        for k in tbl.keys() {
            if !SEED_KEYS.contains(&k.as_str()) {
                return Err(format!("unknown key '{k}' in recovery_seeds[{idx}]"));
            }
        }
        let auth_arr = tbl
            .get("auth_pubkey")
            .ok_or_else(|| format!("recovery_seeds[{idx}] missing 'auth_pubkey'"))?
            .as_array(&format!("recovery_seeds[{idx}].auth_pubkey"))?;
        if auth_arr.len() != 2 {
            return Err(format!(
                "recovery_seeds[{idx}].auth_pubkey must be [alg_id, hex]"
            ));
        }
        let auth_alg = u8::try_from(auth_arr[0].as_u64("auth_pubkey[0]")?)
            .map_err(|_| "auth_pubkey[0] out of u8 range".to_string())?;
        let auth_bytes = parse_hex_bytes(
            auth_arr[1].as_str("auth_pubkey[1]")?,
            &format!("recovery_seeds[{idx}].auth_pubkey[1]"),
        )?;

        let seed_arr = tbl
            .get("seed_pubkey")
            .ok_or_else(|| format!("recovery_seeds[{idx}] missing 'seed_pubkey'"))?
            .as_array(&format!("recovery_seeds[{idx}].seed_pubkey"))?;
        if seed_arr.len() != 2 {
            return Err(format!(
                "recovery_seeds[{idx}].seed_pubkey must be [alg_id, hex]"
            ));
        }
        let seed_alg = u8::try_from(seed_arr[0].as_u64("seed_pubkey[0]")?)
            .map_err(|_| "seed_pubkey[0] out of u8 range".to_string())?;
        let seed_bytes = parse_hex_bytes(
            seed_arr[1].as_str("seed_pubkey[1]")?,
            &format!("recovery_seeds[{idx}].seed_pubkey[1]"),
        )?;

        let reward_wallet = parse_prefixed_hash32(
            tbl.get("reward_wallet")
                .ok_or_else(|| format!("recovery_seeds[{idx}] missing 'reward_wallet'"))?
                .as_str(&format!("recovery_seeds[{idx}].reward_wallet"))?,
            &format!("recovery_seeds[{idx}].reward_wallet"),
        )?;
        let is_archive = tbl
            .get("is_archive")
            .ok_or_else(|| format!("recovery_seeds[{idx}] missing 'is_archive'"))?
            .as_bool(&format!("recovery_seeds[{idx}].is_archive"))?;

        recovery_seeds.push(GenesisSeed {
            auth_pubkey: AuthPubKey {
                alg_id: auth_alg,
                pk_bytes: auth_bytes,
            },
            seed_pubkey: SeedPubKey {
                seed_alg_id: seed_alg,
                pk_bytes: seed_bytes,
            },
            reward_wallet,
            is_archive,
        });
    }

    let rec = RecoveryTuple {
        version: 1,
        network,
        prev_chain_hash,
        halt_block,
        halt_block_hash,
        recovery_seeds,
    };
    validate_recovery_tuple_basic(&rec)?;
    Ok(rec)
}

/// Load a `SPEC-01 §3.3` canonical CBOR `recovery_bundle.cbor` (`Vec<RecoveryTuple>`) (`#09`).
pub(crate) fn load_recovery_bundle(path: &Path) -> Result<Vec<RecoveryTuple>, String> {
    let raw = read_file_bounded(path, MAX_RECOVERY_BUNDLE_CBOR_BYTES, "recovery_bundle.cbor")?;
    let cv = decode_strict_cbor(&raw)
        .map_err(|e| format!("invalid recovery_bundle.cbor {}: {e:?}", path.display()))?;
    let arr = cv
        .as_array()
        .map_err(|_| "recovery_bundle.cbor root must be a CBOR array".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    let mut prev_hb: Option<u64> = None;
    let mut prev_rec_hash: Option<Hash32> = None;
    for (idx, item) in arr.iter().enumerate() {
        let rec = RecoveryTuple::from_cbor(item)
            .map_err(|e| format!("invalid RecoveryTuple[{idx}] in recovery_bundle.cbor: {e:?}"))?;
        validate_recovery_tuple_basic(&rec)?;
        if let Some(last_hb) = prev_hb
            && rec.halt_block <= last_hb
        {
            return Err(format!(
                "recovery_bundle.cbor halt_block {} is not strictly ascending after {last_hb}",
                rec.halt_block
            ));
        }
        if let Some(exp_prev) = prev_rec_hash
            && rec.prev_chain_hash != exp_prev
        {
            return Err(format!(
                "recovery_bundle.cbor[{idx}] prev_chain_hash does not link to previous recovery_hash"
            ));
        }
        prev_hb = Some(rec.halt_block);
        prev_rec_hash = Some(rec.recovery_hash());
        out.push(rec);
    }
    Ok(out)
}

fn validate_recovery_tuple_basic(rec: &RecoveryTuple) -> Result<(), String> {
    if rec.version != 1 {
        return Err(format!("invalid recovery version {}", rec.version));
    }
    let min_seeds = 4usize;
    if rec.recovery_seeds.len() < min_seeds {
        return Err(format!(
            "recovery_seeds count {} below minimum {min_seeds} for {:?}",
            rec.recovery_seeds.len(),
            rec.network
        ));
    }
    let mut prev_nid: Option<NodeId> = None;
    let mut seen_seed_pks = BTreeSet::new();
    for s in &rec.recovery_seeds {
        s.auth_pubkey
            .validate_shape()
            .map_err(|_| "recovery seed has invalid auth_pubkey shape".to_string())?;
        let nid = s.node_id();
        if let Some(prev) = prev_nid
            && prev >= nid
        {
            return Err("recovery_seeds must be strictly ascending with unique node_id".into());
        }
        prev_nid = Some(nid);
        if !seen_seed_pks.insert(s.seed_pubkey.clone()) {
            return Err("duplicate seed_pubkey in recovery_seeds".into());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Zero-Dependency Strict TOML Mini-Parser (`#![forbid(unsafe_code)]`)
// Supports comments (`#`), basic/literal strings, booleans, u64 ints, arrays `[...]`,
// inline tables `{ k = v, ... }`, and `[[array_of_tables]]` sections for `bootstrap.toml`
// and `recovery.toml`.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TomlValue {
    Str(String),
    Bool(bool),
    Int(u64),
    Array(Vec<TomlValue>),
    Table(BTreeMap<String, TomlValue>),
}

impl TomlValue {
    pub(crate) fn as_str(&self, ctx: &str) -> Result<&str, String> {
        match self {
            Self::Str(s) => Ok(s.as_str()),
            _ => Err(format!("TOML field '{ctx}' must be a string")),
        }
    }

    pub(crate) fn as_bool(&self, ctx: &str) -> Result<bool, String> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(format!("TOML field '{ctx}' must be a boolean")),
        }
    }

    pub(crate) fn as_u64(&self, ctx: &str) -> Result<u64, String> {
        match self {
            Self::Int(n) => Ok(*n),
            _ => Err(format!("TOML field '{ctx}' must be a non-negative integer")),
        }
    }

    pub(crate) fn as_array(&self, ctx: &str) -> Result<&[TomlValue], String> {
        match self {
            Self::Array(a) => Ok(a.as_slice()),
            _ => Err(format!("TOML field '{ctx}' must be an array")),
        }
    }

    pub(crate) fn as_table(&self, ctx: &str) -> Result<&BTreeMap<String, TomlValue>, String> {
        match self {
            Self::Table(t) => Ok(t),
            _ => Err(format!("TOML field '{ctx}' must be a table")),
        }
    }
}

struct TomlParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> TomlParser<'a> {
    fn new(input: &'a str) -> Self {
        let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
        Self {
            src: trimmed.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws_and_comments(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else if b == b'#' {
                while let Some(c) = self.bump() {
                    if c == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn skip_inline_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_bare_key(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected TOML key at byte {}", self.pos));
        }
        Ok(std::str::from_utf8(&self.src[start..self.pos])
            .unwrap()
            .to_string())
    }

    fn parse_key(&mut self) -> Result<String, String> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            _ => self.parse_bare_key(),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err("expected '\"'".into());
        }
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .bump()
                        .ok_or_else(|| "unterminated escape in TOML string".to_string())?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        other => {
                            return Err(format!(
                                "unsupported escape '\\{}' in TOML string",
                                other as char
                            ));
                        }
                    }
                }
                b'\n' | b'\r' => return Err("unterminated TOML string before newline".into()),
                other => {
                    // Preserve multi-byte UTF-8 safely by slicing valid UTF-8 chunk
                    let start = self.pos - 1;
                    while let Some(&next) = self.src.get(self.pos) {
                        if next == b'"' || next == b'\\' || next == b'\n' || next == b'\r' {
                            break;
                        }
                        self.pos += 1;
                    }
                    let chunk = std::str::from_utf8(&self.src[start..self.pos])
                        .map_err(|e| format!("invalid UTF-8 in TOML string: {e}"))?;
                    let _ = other;
                    out.push_str(chunk);
                }
            }
        }
        Err("unterminated TOML basic string".into())
    }

    fn parse_literal_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'\'') {
            return Err("expected '\''".into());
        }
        let start = self.pos;
        while let Some(b) = self.bump() {
            if b == b'\'' {
                let s = std::str::from_utf8(&self.src[start..self.pos - 1])
                    .map_err(|e| format!("invalid UTF-8 in TOML literal string: {e}"))?;
                return Ok(s.to_string());
            }
            if b == b'\n' || b == b'\r' {
                return Err("unterminated TOML literal string before newline".into());
            }
        }
        Err("unterminated TOML literal string".into())
    }

    fn parse_value(&mut self, depth: usize) -> Result<TomlValue, String> {
        if depth > 16 {
            return Err("TOML nesting too deep".into());
        }
        self.skip_inline_ws();
        match self.peek() {
            Some(b'"') => Ok(TomlValue::Str(self.parse_basic_string()?)),
            Some(b'\'') => Ok(TomlValue::Str(self.parse_literal_string()?)),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_inline_table(depth + 1),
            Some(b't') if self.src[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(TomlValue::Bool(true))
            }
            Some(b'f') if self.src[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(TomlValue::Bool(false))
            }
            Some(b) if b.is_ascii_digit() => {
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() || c == b'_' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                let raw = std::str::from_utf8(&self.src[start..self.pos]).unwrap();
                let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
                let val: u64 = cleaned
                    .parse()
                    .map_err(|e| format!("invalid TOML integer '{raw}': {e}"))?;
                Ok(TomlValue::Int(val))
            }
            other => Err(format!(
                "unexpected TOML value token {:?} at byte {}",
                other.map(|b| b as char),
                self.pos
            )),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<TomlValue, String> {
        if self.bump() != Some(b'[') {
            return Err("expected '['".into());
        }
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(TomlValue::Array(items));
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(TomlValue::Array(items));
                }
                other => {
                    return Err(format!(
                        "expected ',' or ']' in TOML array at byte {}, got {:?}",
                        self.pos,
                        other.map(|b| b as char)
                    ));
                }
            }
        }
    }

    fn parse_inline_table(&mut self, depth: usize) -> Result<TomlValue, String> {
        if self.bump() != Some(b'{') {
            return Err("expected '{'".into());
        }
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(TomlValue::Table(map));
            }
            let key = self.parse_key()?;
            self.skip_inline_ws();
            if self.bump() != Some(b'=') {
                return Err(format!(
                    "expected '=' after key '{key}' in TOML inline table"
                ));
            }
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate key '{key}' in TOML inline table"));
            }
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(TomlValue::Table(map));
                }
                other => {
                    return Err(format!(
                        "expected ',' or '}}' in TOML inline table at byte {}, got {:?}",
                        self.pos,
                        other.map(|b| b as char)
                    ));
                }
            }
        }
    }

    fn expect_end_of_line_or_comment(&mut self) -> Result<(), String> {
        self.skip_inline_ws();
        match self.peek() {
            None => Ok(()),
            Some(b'\n') | Some(b'\r') => Ok(()),
            Some(b'#') => {
                while let Some(c) = self.bump() {
                    if c == b'\n' {
                        break;
                    }
                }
                Ok(())
            }
            Some(other) => Err(format!(
                "unexpected trailing token '{}' at byte {}",
                other as char, self.pos
            )),
        }
    }
}

pub(crate) fn parse_toml_document(raw: &str) -> Result<BTreeMap<String, TomlValue>, String> {
    enum ActiveSection {
        Table(String, BTreeMap<String, TomlValue>),
        ArrayTable(String, BTreeMap<String, TomlValue>),
    }

    let mut parser = TomlParser::new(raw);
    let mut root: BTreeMap<String, TomlValue> = BTreeMap::new();
    let mut active_section: Option<ActiveSection> = None;

    let flush_active = |root: &mut BTreeMap<String, TomlValue>,
                        active: &mut Option<ActiveSection>|
     -> Result<(), String> {
        match active.take() {
            Some(ActiveSection::Table(tbl_name, tbl)) => {
                if root.contains_key(&tbl_name) {
                    return Err(format!("duplicate TOML table '[{tbl_name}]'"));
                }
                root.insert(tbl_name, TomlValue::Table(tbl));
            }
            Some(ActiveSection::ArrayTable(arr_name, tbl)) => match root.entry(arr_name.clone()) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(TomlValue::Array(vec![TomlValue::Table(tbl)]));
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    if let TomlValue::Array(items) = o.get_mut() {
                        items.push(TomlValue::Table(tbl));
                    } else {
                        return Err(format!(
                            "cannot append [[{arr_name}]] to non-array TOML key"
                        ));
                    }
                }
            },
            None => {}
        }
        Ok(())
    };

    loop {
        parser.skip_ws_and_comments();
        let Some(b) = parser.peek() else {
            break;
        };
        if b == b'[' {
            parser.pos += 1;
            let is_array = parser.peek() == Some(b'[');
            if is_array {
                parser.pos += 1;
            }
            parser.skip_inline_ws();
            let name = parser.parse_key()?;
            parser.skip_inline_ws();
            if is_array {
                if parser.bump() != Some(b']') || parser.bump() != Some(b']') {
                    return Err(format!("expected ']]' closing [[{name}]]"));
                }
            } else if parser.bump() != Some(b']') {
                return Err(format!("expected ']' closing [{name}]"));
            }
            parser.expect_end_of_line_or_comment()?;
            flush_active(&mut root, &mut active_section)?;
            active_section = Some(if is_array {
                ActiveSection::ArrayTable(name, BTreeMap::new())
            } else {
                ActiveSection::Table(name, BTreeMap::new())
            });
            continue;
        }
        let key = parser.parse_key()?;
        parser.skip_inline_ws();
        if parser.bump() != Some(b'=') {
            return Err(format!(
                "expected '=' after TOML key '{key}' at byte {}",
                parser.pos
            ));
        }
        let val = parser.parse_value(0)?;
        parser.expect_end_of_line_or_comment()?;
        match active_section {
            Some(ActiveSection::Table(_, ref mut tbl))
            | Some(ActiveSection::ArrayTable(_, ref mut tbl)) => {
                if tbl.insert(key.clone(), val).is_some() {
                    return Err(format!("duplicate TOML key '{key}' in section"));
                }
            }
            None => {
                if root.insert(key.clone(), val).is_some() {
                    return Err(format!("duplicate top-level TOML key '{key}'"));
                }
            }
        }
    }

    flush_active(&mut root, &mut active_section)?;
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    use lemmarium_crypto::sha256;
    use lemmarium_node::archive::encode_genesis_goals_zstd;
    use lemmarium_protocol::LEMMA_PER_QED;
    use lemmarium_protocol::cbor::encode_cbor;
    use lemmarium_protocol::merkle::merkle_root;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_keys_dir(tag: &str) -> std::path::PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_node_keys_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_test_seed(tag: u8) -> GenesisSeed {
        let mut s = [0u8; 32];
        s[0] = tag;
        s[1] = 0x55;
        let auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&s, b"keys-test-bls").unwrap();
        GenesisSeed {
            auth_pubkey: auth.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [tag; 32],
            is_archive: true,
        }
    }

    #[test]
    fn load_genesis_goals_file_handles_empty_large_and_rejects_over_1_mib_compressed() {
        let dir = temp_keys_dir("genesis_goals");

        // 1. Empty canonical CBOR array `[]` (`0x80`) loads cleanly.
        let empty_path = dir.join("empty.cbor.zst");
        let empty_raw = encode_cbor(&CborValue::Array(Vec::new()));
        assert_eq!(empty_raw, vec![0x80]);
        fs::write(&empty_path, encode_genesis_goals_zstd(&empty_raw).unwrap()).unwrap();
        assert!(load_genesis_goals_file(&empty_path).unwrap().is_empty());

        // 2. Large (> 256 KiB raw, <= 1 MiB compressed) genesis goals file loads cleanly.
        let large_stmt = b"module\n@[expose] public def GoalStatement : Prop := True\n".repeat(400);
        let mut goals = Vec::new();
        for idx in 0..20usize {
            goals.push(GenesisGoalEntry {
                goal_id: format!("seed/goal-{idx:03}"),
                title: format!("Seed Goal #{idx}"),
                foundation: "mathlib-v4.36.0".into(),
                deps_lock: BTreeMap::new(),
                escrow_lemma: 10 * LEMMA_PER_QED,
                statement_raw_bytes: large_stmt.clone(),
            });
        }
        let raw_large = encode_cbor(&CborValue::Array(
            goals.iter().map(CanonicalCbor::to_cbor).collect(),
        ));
        assert!(raw_large.len() > 262_145);
        let large_zstd = encode_genesis_goals_zstd(&raw_large).unwrap();
        assert!(large_zstd.len() <= MAX_GENESIS_GOALS_ZSTD_BYTES);
        let large_path = dir.join("large.cbor.zst");
        fs::write(&large_path, &large_zstd).unwrap();
        let loaded = load_genesis_goals_file(&large_path).unwrap();
        assert_eq!(loaded.len(), goals.len());
        assert_eq!(loaded[0].goal_id, "seed/goal-000");

        // 3. Compressed file exceeding 1 MiB (`MAX_GENESIS_GOALS_ZSTD_BYTES`) is rejected before decode.
        let oversized_path = dir.join("oversized.cbor.zst");
        fs::write(
            &oversized_path,
            vec![0xAAu8; MAX_GENESIS_GOALS_ZSTD_BYTES + 1],
        )
        .unwrap();
        let err = load_genesis_goals_file(&oversized_path)
            .expect_err("file > 1 MiB compressed must fail");
        assert!(
            err.contains("exceeds maximum compressed size"),
            "unexpected error: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_10_genesis_json_matches_cbor_hash_and_rejects_production_devnet_overrides() {
        let dir = temp_keys_dir("genesis_json");
        let mut seeds: Vec<GenesisSeed> = (1..=4).map(make_test_seed).collect();
        seeds.sort_by_key(GenesisSeed::node_id);

        let empty_root = merkle_root(&[]);
        let expected = GenesisConfig {
            version: 1,
            network: Network::Testnet,
            genesis_seed: sha256(b"audit-10-seed"),
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: sha256(b"audit-10-manifest"),
            genesis_seeds: seeds.clone(),
            genesis_goals_merkle_root: empty_root,
            devnet_overrides: None,
        };

        let seeds_json: Vec<JsonValue> = seeds
            .iter()
            .map(|s| {
                serde_json::json!({
                    "auth_pubkey": [s.auth_pubkey.alg_id, hex::encode(&s.auth_pubkey.pk_bytes)],
                    "seed_pubkey": [s.seed_pubkey.seed_alg_id, hex::encode(&s.seed_pubkey.pk_bytes)],
                    "reward_wallet": hex::encode(s.reward_wallet),
                    "is_archive": s.is_archive,
                })
            })
            .collect();

        let json_doc = serde_json::json!({
            "version": 1,
            "network": "testnet",
            "genesis_seed": format!("sha256:{}", hex::encode(expected.genesis_seed)),
            "initial_foundation": expected.initial_foundation,
            "mathlib_manifest_sha256": format!("sha256:{}", hex::encode(expected.mathlib_manifest_sha256)),
            "genesis_seeds": seeds_json,
            "genesis_goals_merkle_root": format!("sha256:{}", hex::encode(empty_root)),
        });

        let json_path = dir.join("genesis.json");
        fs::write(&json_path, serde_json::to_vec_pretty(&json_doc).unwrap()).unwrap();
        let parsed = load_genesis_file(&json_path).expect("valid SPEC-01 genesis.json must load");
        assert_eq!(parsed, expected);
        assert_eq!(parsed.genesis_hash(), expected.genesis_hash());

        // Production network MUST reject ANY `devnet_overrides` key (even null!)
        let mut prod_with_ov = json_doc.clone();
        prod_with_ov
            .as_object_mut()
            .unwrap()
            .insert("devnet_overrides".into(), JsonValue::Null);
        let err = parse_genesis_json(&serde_json::to_string(&prod_with_ov).unwrap())
            .expect_err("production genesis.json with devnet_overrides key must fail");
        assert!(err.contains("devnet_overrides"), "{err}");

        // Devnet JSON WITH valid devnet_overrides round-trips & derives overrides cleanly!
        let mut dev_doc = json_doc;
        dev_doc
            .as_object_mut()
            .unwrap()
            .insert("network".into(), JsonValue::String("devnet".into()));
        dev_doc.as_object_mut().unwrap().insert(
            "devnet_overrides".into(),
            serde_json::json!({
                "allow_single_node_bootstrap": true,
                "block_duration_sec": 55
            }),
        );
        let parsed_dev = parse_genesis_json(&serde_json::to_string(&dev_doc).unwrap())
            .expect("valid devnet genesis.json with overrides must load");
        let params = parsed_dev.derive_protocol_params().unwrap();
        assert!(params.allow_single_node_bootstrap);
        assert_eq!(params.block_duration_sec, 55);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_10_bootstrap_toml_parses_multi_addrs_ipv6_and_relays() {
        let dir = temp_keys_dir("bootstrap_toml");
        let ep1 = SecretKey::from_bytes(&[0x11; 32]).public();
        let ep2 = SecretKey::from_bytes(&[0x22; 32]).public();
        let nid1 = hex::encode([0xA1u8; 32]);
        let nid2 = hex::encode([0xB2u8; 32]);

        let toml_text = format!(
            r#"
# Official SPEC-01 §5.3 bootstrap.toml
iroh_relays = [
  "https://relay1.lemmarium.org",
  "https://relay2.lemmarium.org",
]
allow_public_iroh_relays = true

bootstrap_peers = [
  {{ endpoint_id = "{ep1}", node_id = "{nid1}", direct_addrs = ["127.0.0.1:4001", "127.0.0.1:4002"] }},
  {{ endpoint_id = "{ep2}", node_id = "{nid2}", direct_addrs = ["[::1]:4003"] }},
]
mathlib_mirrors = ["https://r2.lemmarium.org/mathlib/"]
default_rpc_urls = ["https://rpc1.lemmarium.org"]
"#
        );

        let toml_path = dir.join("bootstrap.toml");
        fs::write(&toml_path, toml_text).unwrap();
        let cfg = load_bootstrap_config(&toml_path).expect("SPEC-01 bootstrap.toml must parse");
        assert_eq!(cfg.peers.len(), 2);
        assert_eq!(cfg.iroh_relays.len(), 2);
        assert!(cfg.allow_public_iroh_relays);
        assert!(!cfg.is_isolated());

        // Verify multi-address preservation in MemoryLookup!
        let info1 = cfg
            .lookup
            .get_endpoint_info(ep1)
            .expect("ep1 must be in MemoryLookup");
        let ips1: Vec<SocketAddr> = info1.ip_addrs().copied().collect();
        assert_eq!(ips1.len(), 2);
        assert!(ips1.contains(&"127.0.0.1:4001".parse().unwrap()));
        assert!(ips1.contains(&"127.0.0.1:4002".parse().unwrap()));

        let info2 = cfg
            .lookup
            .get_endpoint_info(ep2)
            .expect("ep2 must be in MemoryLookup");
        let ips2: Vec<SocketAddr> = info2.ip_addrs().copied().collect();
        assert_eq!(ips2, vec!["[::1]:4003".parse::<SocketAddr>().unwrap()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_09_recovery_toml_and_bundle_cbor_roundtrip() {
        let dir = temp_keys_dir("recovery_formats");
        let mut seeds: Vec<GenesisSeed> = (11..=14).map(make_test_seed).collect();
        seeds.sort_by_key(GenesisSeed::node_id);

        let prev_ctx = sha256(b"prev-chain-ctx");
        let halt_hash = sha256(b"halt-block-hash");
        let expected = RecoveryTuple {
            version: 1,
            network: Network::Testnet,
            prev_chain_hash: prev_ctx,
            halt_block: 7,
            halt_block_hash: halt_hash,
            recovery_seeds: seeds.clone(),
        };

        let mut seed_lines = String::new();
        for s in &seeds {
            seed_lines.push_str(&format!(
                "  {{ auth_pubkey = [{}, \"{}\"], seed_pubkey = [{}, \"{}\"], reward_wallet = \"{}\", is_archive = {} }},\n",
                s.auth_pubkey.alg_id,
                hex::encode(&s.auth_pubkey.pk_bytes),
                s.seed_pubkey.seed_alg_id,
                hex::encode(&s.seed_pubkey.pk_bytes),
                hex::encode(s.reward_wallet),
                s.is_archive,
            ));
        }

        let toml_text = format!(
            "version = 1\nnetwork = \"testnet\"\nprev_chain_hash = \"sha256:{}\"\nhalt_block = 7\nhalt_block_hash = \"sha256:{}\"\nrecovery_seeds = [\n{}]\n",
            hex::encode(prev_ctx),
            hex::encode(halt_hash),
            seed_lines
        );
        let toml_path = dir.join("recovery.toml");
        fs::write(&toml_path, toml_text).unwrap();
        let parsed = load_recovery_toml(&toml_path).expect("valid recovery.toml must parse");
        assert_eq!(parsed, expected);

        // Chained 2-entry `recovery_bundle.cbor` roundtrip!
        let rec2 = RecoveryTuple {
            version: 1,
            network: Network::Testnet,
            prev_chain_hash: expected.recovery_hash(),
            halt_block: 15,
            halt_block_hash: sha256(b"halt-block-15"),
            recovery_seeds: seeds,
        };
        let bundle_cbor = encode_cbor(&CborValue::Array(vec![expected.to_cbor(), rec2.to_cbor()]));
        let bundle_path = dir.join("recovery_bundle.cbor");
        fs::write(&bundle_path, bundle_cbor).unwrap();
        let loaded_bundle = load_recovery_bundle(&bundle_path).unwrap();
        assert_eq!(loaded_bundle, vec![expected, rec2]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dns_bootstrap_addr_validation_and_resolution() {
        // 1. Canonical normalization for IPv4, IPv6, and DNS hostnames
        assert_eq!(
            validate_bootstrap_addr_str("203.0.113.5:9000", "a").unwrap(),
            "203.0.113.5:9000"
        );
        assert_eq!(
            validate_bootstrap_addr_str("[::1]:9000", "a").unwrap(),
            "[::1]:9000"
        );
        assert_eq!(
            validate_bootstrap_addr_str("Seed0.Devnet.Lemmarium.Org:9000", "a").unwrap(),
            "seed0.devnet.lemmarium.org:9000"
        );
        assert_eq!(
            validate_bootstrap_addr_str("seed0.lemmarium.org.:9000", "a").unwrap(),
            "seed0.lemmarium.org:9000"
        );

        // 2. Reject malformed addresses, schemes, paths, zero ports, and bad labels
        for bad in [
            "",
            "127.0.0.1:0",
            "localhost:0",
            "seed0.lemmarium.org",
            "https://seed0.lemmarium.org:9000",
            "seed0.lemmarium.org:9000/path",
            "999.999.999.999:9000",
            "[::1:9000",
            "-bad.lemmarium.org:9000",
            "bad..lemmarium.org:9000",
            "bad host:9000",
        ] {
            assert!(
                validate_bootstrap_addr_str(bad, "test").is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        // 3. Live OS DNS resolution for `localhost:19900` inside `parse_bootstrap_toml`
        let ep1 = SecretKey::from_bytes(&[0x55; 32]).public();
        let nid1 = hex::encode([0x77u8; 32]);
        let live_toml = format!(
            r#"
allow_public_iroh_relays = false
iroh_relays = []

[[bootstrap_peers]]
node_id = "{nid1}"
endpoint_id = "{ep1}"
direct_addrs = ["localhost:19900"]
"#
        );
        let cfg = parse_bootstrap_toml(&live_toml).expect("localhost DNS bootstrap must resolve");
        assert_eq!(cfg.peers.len(), 1);
        let info = cfg
            .lookup
            .get_endpoint_info(ep1)
            .expect("resolved localhost must populate MemoryLookup");
        let ips: Vec<SocketAddr> = info.ip_addrs().copied().collect();
        assert!(
            !ips.is_empty() && ips.iter().all(|sa| sa.port() == 19900 && sa.ip().is_loopback()),
            "expected loopback port 19900, got {ips:?}"
        );

        // 4. Offline syntax-only check accepts unpropagated domain, whereas live parse fails closed
        //    when relays are disabled and DNS cannot resolve!
        let unresolvable_toml = format!(
            r#"
allow_public_iroh_relays = false
iroh_relays = []

[[bootstrap_peers]]
node_id = "{nid1}"
endpoint_id = "{ep1}"
direct_addrs = ["seed0.definitely-nonexistent.invalid:9000"]
"#
        );
        let syntax_cfg = parse_bootstrap_toml_with_options(&unresolvable_toml, false)
            .expect("syntax-only validation must accept valid DNS hostname offline");
        assert_eq!(syntax_cfg.peers.len(), 1);

        let err = parse_bootstrap_toml(&unresolvable_toml)
            .err()
            .expect("live bootstrap with relays disabled must fail closed on DNS failure");
        assert!(err.contains("failed to resolve"), "unexpected error: {err}");
    }
}
