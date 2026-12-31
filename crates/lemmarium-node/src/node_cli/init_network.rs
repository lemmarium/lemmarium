//! Formal Operator Key Ceremony (`lemmarium-node keygen`) and Multi-Party Network Genesis
//! & Bootstrap Bundle Generator (`lemmarium-node init-network`, `SPEC-01 §5.1 / §5.3`).
//!
//! Supports BOTH:
//! 1. **External Multi-Party Ceremony**: Each operator runs `lemmarium-node keygen` on their own
//!    server (producing a `0600` local `keys/node.key.json` + a public-only JSON descriptor) and
//!    the coordinator combines public descriptors via `pubkey_file = "..."` without ever seeing
//!    any operator's private seed!
//! 2. **Self-Contained Devnet/Staging Ceremony (`--generate-keys`)**: Generates fresh OS CSPRNG
//!    `0600` `<out>/nodes/<name>/keys/node.key.json` directories alongside `genesis.cbor`,
//!    `genesis.json`, `genesis-goals.cbor.zst`, `bootstrap.toml`, and `network-manifest.json`.
//!    Strictly forbids `--generate-keys` on `mainnet`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use iroh::{EndpointId, RelayUrl};
use lemmarium_crypto::{
    AuthPubKey, Hash32, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, SeedPubKey, sha256,
};
use lemmarium_node::admin::{write_restricted_file, zeroize_bytes};
use lemmarium_node::archive::encode_genesis_goals_zstd;
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_node::wal::atomic_write_file;
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::bundles::scan_static_escapes;
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::lean_canon::canonicalize_lean_source;
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{
    DevnetOverrides, GenesisConfig, GenesisGoalEntry, GenesisSeed,
};
use lemmarium_protocol::types::Network;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use super::KeyAlgArg;
use super::keys::{
    TomlValue, load_bootstrap_config_syntax_only, load_genesis_file, load_genesis_goals_file,
    load_or_create_node_keys, parse_hex_bytes, parse_network_str, parse_network_u64,
    parse_prefixed_hash32, parse_toml_document, read_file_bounded, validate_bootstrap_addr_str,
};

const MAX_NETWORK_SPEC_BYTES: usize = 512 * 1024;
const MAX_GOAL_LEAN_FILE_BYTES: usize = 256 * 1024;
const MAX_PUBKEY_JSON_BYTES: usize = 64 * 1024;
pub(crate) const DEFAULT_P2P_PORT: u16 = 31415;

/// CLI arguments for `lemmarium-node keygen`.
#[derive(Args, Debug, Clone)]
pub(crate) struct KeygenArgs {
    /// Node data directory where `0600` `<data_dir>/keys/node.key.json` is stored or loaded
    #[arg(long, default_value = "./lemmarium-data")]
    pub(crate) data_dir: PathBuf,

    /// Signature algorithm for newly generated keys (`mldsa44` default, or `ed25519`)
    #[arg(long, value_enum, default_value_t = KeyAlgArg::Mldsa44)]
    pub(crate) alg: KeyAlgArg,

    /// Optional human-readable operator label embedded in public ceremony JSON
    #[arg(long)]
    pub(crate) name: Option<String>,

    /// Optional 32-byte `WalletId` hex address for rewards (defaults to deterministic wallet derived from `node_id`)
    #[arg(long)]
    pub(crate) reward_wallet: Option<String>,

    /// Mark this node as an Archive DA node (`is_archive = true`) in the exported public descriptor
    #[arg(long)]
    pub(crate) archive: bool,

    /// Repeatable public UDP `IP:PORT` or DNS `hostname:PORT` addresses for `bootstrap.toml` `direct_addrs`
    /// (optional — only needed for permanent public bootstrap entrypoints; regular nodes can omit this!)
    #[arg(long = "direct-addr")]
    pub(crate) direct_addrs: Vec<String>,

    /// Optional output path to write the public-only JSON descriptor (NEVER writes secret seeds)
    #[arg(long)]
    pub(crate) out_pub: Option<PathBuf>,
}

/// CLI arguments for `lemmarium-node init-network`.
#[derive(Args, Debug, Clone)]
pub(crate) struct InitNetworkArgs {
    /// Path to the network ceremony TOML specification file
    #[arg(short = 's', long, default_value = "network-spec.toml")]
    pub(crate) spec: PathBuf,

    /// Output directory where `genesis.cbor`, `genesis.json`, `genesis-goals.cbor.zst`,
    /// `bootstrap.toml`, and `network-manifest.json` will be written
    #[arg(short = 'o', long, default_value = "./genesis")]
    pub(crate) out: PathBuf,

    /// Generate fresh CSPRNG `0600` `<out>/nodes/<name>/keys/node.key.json` for nodes without
    /// external `pubkey_file` / inline pubkeys (Devnet/Testnet staging ONLY; forbidden on Mainnet)
    #[arg(short = 'g', long)]
    pub(crate) generate_keys: bool,

    /// Allow overwriting existing genesis artifacts inside `--out`
    #[arg(short = 'f', long)]
    pub(crate) force: bool,
}

/// Human-friendly one-line CLI arguments for `lemmarium-node init-devnet`.
///
/// Eliminates hand-writing 40-line TOML specs: writes `<out>/network-spec.toml`, public-only
/// `<out>/genesis/*` (zero private keys!), and separated `0600` `<out>/keys/seed-*.key.json`.
#[derive(Args, Debug, Clone)]
pub(crate) struct InitDevnetArgs {
    /// Permanent public entrypoint (`HOST[:PORT]` or `IP[:PORT]`, default port `31415`) for `seed-0`
    #[arg(short = 'e', long, default_value = "127.0.0.1:31415")]
    pub(crate) entrypoint: String,

    /// Path to `foundation-manifest-*.json` (auto-reads `mathlib_manifest_sha256`; auto-detected if in CWD)
    #[arg(short = 'm', long)]
    pub(crate) manifest: Option<PathBuf>,

    /// Explicit 64-hex `mathlib_manifest_sha256` (alternative to `--manifest`)
    #[arg(long)]
    pub(crate) manifest_sha256: Option<String>,

    /// Initial Lean/Mathlib foundation ID
    #[arg(long, default_value = "mathlib-v4.36.0")]
    pub(crate) foundation: String,

    /// Total genesis seed validators (default `4` for real 3/4 BFT; requires `--single-node` if `< 4`)
    #[arg(short = 'n', long, default_value_t = 4)]
    pub(crate) nodes: usize,

    /// Number of initial Archive DA seeds (`seed-0 .. seed-(archives-1)`, default `2`)
    #[arg(long, default_value_t = 2)]
    pub(crate) archives: usize,

    /// Allow single-node bootstrap (`allow_single_node_bootstrap = true`; default `false` = real 4-node BFT)
    #[arg(long)]
    pub(crate) single_node: bool,

    /// Target block cadence in seconds (`devnet_overrides.block_duration_sec`, default `60`)
    #[arg(long, default_value_t = 60)]
    pub(crate) block_time: u64,

    /// Optional directory containing starter `*.lean` goal files (`def GoalStatement`)
    #[arg(long)]
    pub(crate) goals_dir: Option<PathBuf>,

    /// Optional public RPC URL recorded in `bootstrap.toml` `default_rpc_urls` (defaults to `https://devnet.lemmarium.org`)
    #[arg(long)]
    pub(crate) rpc_url: Option<String>,

    /// Optional Mathlib foundation mirror recorded in `bootstrap.toml` `mathlib_mirrors` (defaults to `https://r2.lemmarium.org/mathlib/v4.36.0/`)
    #[arg(long)]
    pub(crate) mathlib_mirror: Option<String>,

    /// Disable public iroh relays (default enabled strictly for STUN/NAT hole-punching signaling; relay data is always forbidden)
    #[arg(long)]
    pub(crate) no_public_relays: bool,

    /// Output directory (`<out>/genesis/` public bundle + `<out>/keys/` private `0600` keystores)
    #[arg(short = 'o', long, default_value = "./devnet-out")]
    pub(crate) out: PathBuf,

    /// Allow overwriting existing files inside `--out`
    #[arg(short = 'f', long)]
    pub(crate) force: bool,
}

/// Public-only operator descriptor emitted by `lemmarium-node keygen` and consumed by `init-network`.
/// Contains ZERO private keys or seeds!
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PublicOperatorIdentity {
    pub(crate) version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    pub(crate) alg: String,
    pub(crate) alg_id: u8,
    pub(crate) node_id: String,
    pub(crate) auth_pubkey: (u8, String),
    pub(crate) seed_pubkey: (u8, String),
    pub(crate) endpoint_id: String,
    pub(crate) reward_wallet: String,
    pub(crate) is_archive: bool,
    #[serde(default)]
    pub(crate) direct_addrs: Vec<String>,
}

pub(crate) fn run_keygen_cli(args: &KeygenArgs) -> Result<PublicOperatorIdentity, String> {
    let reward_wallet_opt = match &args.reward_wallet {
        Some(raw) => Some(parse_hash32_str(raw.trim(), "--reward-wallet")?),
        None => None,
    };
    let (auth, bls, iroh_sk) = load_or_create_node_keys(&args.data_dir, args.alg)?;
    let auth_pk = auth.public_key();
    let seed_pk = bls.public_key();
    let nid = auth_pk.derive_node_id();
    let reward_wallet = reward_wallet_opt
        .unwrap_or_else(|| sha256(&[b"lemmarium-reward-wallet-".as_slice(), &nid].concat()));
    let alg_name = match auth_pk.alg_id {
        SIG_ALG_ML_DSA_44 => "mldsa44",
        SIG_ALG_ED25519 => "ed25519",
        other => return Err(format!("unsupported auth key alg_id {other}")),
    };

    let mut direct_addrs = Vec::new();
    for (idx, raw) in args.direct_addrs.iter().enumerate() {
        let norm = validate_bootstrap_addr_str(raw, &format!("--direct-addr[{idx}]"))?;
        if !direct_addrs.contains(&norm) {
            direct_addrs.push(norm);
        }
    }

    let pub_doc = PublicOperatorIdentity {
        version: 1,
        name: args.name.clone(),
        alg: alg_name.to_string(),
        alg_id: auth_pk.alg_id,
        node_id: hex::encode(nid),
        auth_pubkey: (auth_pk.alg_id, hex::encode(&auth_pk.pk_bytes)),
        seed_pubkey: (seed_pk.seed_alg_id, hex::encode(&seed_pk.pk_bytes)),
        endpoint_id: iroh_sk.public().to_string(),
        reward_wallet: hex::encode(reward_wallet),
        is_archive: args.archive,
        direct_addrs,
    };

    let pretty = serde_json::to_string_pretty(&pub_doc)
        .map_err(|e| format!("failed to serialize public identity JSON: {e}"))?;
    if let Some(out_p) = &args.out_pub {
        if let Some(parent) = out_p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
        atomic_write_file(out_p, format!("{pretty}\n").as_bytes())
            .map_err(|e| format!("failed to write {}: {e}", out_p.display()))?;
        eprintln!(
            "[lemmarium-node keygen] Keystore: {} | Public descriptor written to {}",
            args.data_dir.join("keys").join("node.key.json").display(),
            out_p.display()
        );
    }
    println!("{pretty}");
    Ok(pub_doc)
}

fn network_str(net: Network) -> &'static str {
    match net {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Devnet => "devnet",
    }
}

fn parse_key_alg_str(raw: &str, ctx: &str) -> Result<KeyAlgArg, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mldsa44" | "ml-dsa-44" => Ok(KeyAlgArg::Mldsa44),
        "ed25519" => Ok(KeyAlgArg::Ed25519),
        other => Err(format!(
            "invalid {ctx} '{other}' (expected 'mldsa44' or 'ed25519')"
        )),
    }
}

fn parse_toml_pubkey_pair(val: &TomlValue, ctx: &str) -> Result<(u8, Vec<u8>), String> {
    let arr = val.as_array(ctx)?;
    if arr.len() != 2 {
        return Err(format!("{ctx} must be [alg_id, hex_string]"));
    }
    let alg = u8::try_from(arr[0].as_u64(&format!("{ctx}[0]"))?)
        .map_err(|_| format!("{ctx}[0] out of u8 range"))?;
    let bytes = parse_hex_bytes(arr[1].as_str(&format!("{ctx}[1]"))?, &format!("{ctx}[1]"))?;
    Ok((alg, bytes))
}

fn parse_devnet_overrides_toml(
    tbl: &BTreeMap<String, TomlValue>,
) -> Result<DevnetOverrides, String> {
    const ALLOWED: &[&str] = &[
        "allow_single_node_bootstrap",
        "block_duration_sec",
        "blocks_per_epoch",
        "lease_expiry_blocks",
        "medium_goal_delay_blocks",
        "flagship_delay_blocks",
        "goal_commit_window_blocks",
        "feature_lockin_threshold_bps",
        "feature_grace_epochs",
        "earned_bond_floor_lemma",
        "max_tx_cu",
    ];
    for k in tbl.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            return Err(format!("unknown key '{k}' in [devnet_overrides]"));
        }
    }
    let opt_u64 = |key: &str| -> Result<Option<u64>, String> {
        match tbl.get(key) {
            Some(v) => Ok(Some(v.as_u64(&format!("devnet_overrides.{key}"))?)),
            None => Ok(None),
        }
    };
    let opt_u16 = |key: &str| -> Result<Option<u16>, String> {
        match tbl.get(key) {
            Some(v) => {
                let n = v.as_u64(&format!("devnet_overrides.{key}"))?;
                let narrow = u16::try_from(n)
                    .map_err(|_| format!("devnet_overrides.{key} value {n} out of u16 range"))?;
                Ok(Some(narrow))
            }
            None => Ok(None),
        }
    };
    let allow_single_node_bootstrap = match tbl.get("allow_single_node_bootstrap") {
        Some(v) => Some(v.as_bool("devnet_overrides.allow_single_node_bootstrap")?),
        None => None,
    };
    Ok(DevnetOverrides {
        allow_single_node_bootstrap,
        block_duration_sec: opt_u64("block_duration_sec")?,
        blocks_per_epoch: opt_u64("blocks_per_epoch")?,
        lease_expiry_blocks: opt_u64("lease_expiry_blocks")?,
        medium_goal_delay_blocks: opt_u64("medium_goal_delay_blocks")?,
        flagship_delay_blocks: opt_u64("flagship_delay_blocks")?,
        goal_commit_window_blocks: opt_u64("goal_commit_window_blocks")?,
        feature_lockin_threshold_bps: opt_u16("feature_lockin_threshold_bps")?,
        feature_grace_epochs: opt_u64("feature_grace_epochs")?,
        earned_bond_floor_lemma: opt_u64("earned_bond_floor_lemma")?,
        max_tx_cu: opt_u16("max_tx_cu")?,
    })
}

fn serialize_devnet_overrides_json(ov: &DevnetOverrides) -> JsonValue {
    let mut map = serde_json::Map::new();
    if let Some(v) = ov.allow_single_node_bootstrap {
        map.insert("allow_single_node_bootstrap".into(), JsonValue::Bool(v));
    }
    if let Some(v) = ov.block_duration_sec {
        map.insert("block_duration_sec".into(), JsonValue::from(v));
    }
    if let Some(v) = ov.blocks_per_epoch {
        map.insert("blocks_per_epoch".into(), JsonValue::from(v));
    }
    if let Some(v) = ov.lease_expiry_blocks {
        map.insert("lease_expiry_blocks".into(), JsonValue::from(v));
    }
    if let Some(v) = ov.medium_goal_delay_blocks {
        map.insert("medium_goal_delay_blocks".into(), JsonValue::from(v));
    }
    if let Some(v) = ov.flagship_delay_blocks {
        map.insert("flagship_delay_blocks".into(), JsonValue::from(v));
    }
    if let Some(v) = ov.goal_commit_window_blocks {
        map.insert("goal_commit_window_blocks".into(), JsonValue::from(v));
    }
    if let Some(v) = ov.feature_lockin_threshold_bps {
        map.insert("feature_lockin_threshold_bps".into(), JsonValue::from(v));
    }
    if let Some(v) = ov.feature_grace_epochs {
        map.insert("feature_grace_epochs".into(), JsonValue::from(v));
    }
    if let Some(v) = ov.earned_bond_floor_lemma {
        map.insert("earned_bond_floor_lemma".into(), JsonValue::from(v));
    }
    if let Some(v) = ov.max_tx_cu {
        map.insert("max_tx_cu".into(), JsonValue::from(v));
    }
    JsonValue::Object(map)
}

fn serialize_genesis_json(genesis: &GenesisConfig) -> JsonValue {
    let seeds_json: Vec<JsonValue> = genesis
        .genesis_seeds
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

    let mut map = serde_json::Map::new();
    map.insert("version".into(), JsonValue::from(genesis.version));
    map.insert("network".into(), JsonValue::from(network_str(genesis.network)));
    map.insert(
        "genesis_seed".into(),
        JsonValue::from(format!("sha256:{}", hex::encode(genesis.genesis_seed))),
    );
    map.insert(
        "initial_foundation".into(),
        JsonValue::from(genesis.initial_foundation.clone()),
    );
    map.insert(
        "mathlib_manifest_sha256".into(),
        JsonValue::from(format!(
            "sha256:{}",
            hex::encode(genesis.mathlib_manifest_sha256)
        )),
    );
    map.insert("genesis_seeds".into(), JsonValue::Array(seeds_json));
    map.insert(
        "genesis_goals_merkle_root".into(),
        JsonValue::from(format!(
            "sha256:{}",
            hex::encode(genesis.genesis_goals_merkle_root)
        )),
    );
    if let Some(ov) = &genesis.devnet_overrides {
        map.insert(
            "devnet_overrides".into(),
            serialize_devnet_overrides_json(ov),
        );
    }
    JsonValue::Object(map)
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ResolvedNodeSummary {
    name: String,
    is_seed: bool,
    is_archive: bool,
    node_id: String,
    endpoint_id: String,
    reward_wallet: String,
    direct_addrs: Vec<String>,
    generated_local_key: bool,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ResolvedGoalSummary {
    goal_id: String,
    title: String,
    foundation: String,
    escrow_lemma: u64,
    statement_sha256: String,
}

fn format_toml_string_list(items: &[String]) -> String {
    if items.is_empty() {
        return "[]".to_string();
    }
    let mut out = String::from("[\n");
    for s in items {
        let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
        out.push_str(&format!("  \"{escaped}\",\n"));
    }
    out.push(']');
    out
}

fn write_bootstrap_toml_file(
    path: &Path,
    network: Network,
    allow_public_iroh_relays: bool,
    iroh_relays: &[String],
    mathlib_mirrors: &[String],
    default_rpc_urls: &[String],
    peers: &[&ResolvedNodeSummary],
) -> Result<(), String> {
    let mut out = String::new();
    out.push_str(&format!(
        "# Lemmarium SPEC-01 §5.3 Bootstrap Configuration (network={})\n",
        network_str(network)
    ));
    out.push_str(&format!(
        "allow_public_iroh_relays = {allow_public_iroh_relays}\n"
    ));
    out.push_str(&format!(
        "iroh_relays = {}\n",
        format_toml_string_list(iroh_relays)
    ));
    if !mathlib_mirrors.is_empty() {
        out.push_str(&format!(
            "mathlib_mirrors = {}\n",
            format_toml_string_list(mathlib_mirrors)
        ));
    }
    if !default_rpc_urls.is_empty() {
        out.push_str(&format!(
            "default_rpc_urls = {}\n",
            format_toml_string_list(default_rpc_urls)
        ));
    }
    out.push('\n');

    // Decouple permanent public bootstrap entrypoints from regular genesis seeds:
    // if at least one node specifies `direct_addrs` (e.g. a single domain entrypoint like
    // `seed0.devnet.lemmarium.org:9000`), emit ONLY those public entrypoints in `bootstrap.toml`
    // while keeping ALL genesis seeds in `genesis.json` / `genesis.cbor`! Other nodes join via
    // the entrypoint and automatically discover each other over `/lemmarium/peerdir/1`.
    let has_any_direct_entrypoint = peers.iter().any(|p| !p.direct_addrs.is_empty());
    for p in peers {
        if p.direct_addrs.is_empty()
            && (has_any_direct_entrypoint
                || (iroh_relays.is_empty() && !allow_public_iroh_relays))
        {
            continue;
        }
        out.push_str(&format!("# {}\n", p.name));
        out.push_str("[[bootstrap_peers]]\n");
        out.push_str(&format!("node_id = \"{}\"\n", p.node_id));
        out.push_str(&format!("endpoint_id = \"{}\"\n", p.endpoint_id));
        out.push_str(&format!(
            "direct_addrs = [{}]\n\n",
            p.direct_addrs
                .iter()
                .map(|a| format!("\"{a}\""))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    atomic_write_file(path, out.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn validate_safe_node_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(format!("node name '{name}' length must be 1..=64"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "node name '{name}' may contain only [A-Za-z0-9_-]"
        ));
    }
    Ok(())
}

fn parse_string_array(
    doc: &BTreeMap<String, TomlValue>,
    key: &str,
) -> Result<Vec<String>, String> {
    let Some(v) = doc.get(key) else {
        return Ok(Vec::new());
    };
    let arr = v.as_array(key)?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        out.push(item.as_str(&format!("{key}[{i}]"))?.to_string());
    }
    Ok(out)
}

fn read_mathlib_manifest_hash_from_file(path: &Path) -> Result<Hash32, String> {
    let raw = read_file_bounded(path, 16 * 1024 * 1024, "foundation-manifest.json")?;
    let val: JsonValue = serde_json::from_slice(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
    let hash_str = val
        .get("mathlib_manifest_sha256")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            format!(
                "{} missing string field 'mathlib_manifest_sha256'",
                path.display()
            )
        })?;
    parse_prefixed_hash32(hash_str, "foundation-manifest.mathlib_manifest_sha256")
}

/// Summary returned by `run_init_network_cli` (and serialized into `network-manifest.json`).
#[derive(Clone, Debug, Serialize)]
pub(crate) struct InitNetworkManifest {
    pub(crate) version: u8,
    pub(crate) network: String,
    pub(crate) initial_foundation: String,
    pub(crate) genesis_hash: String,
    pub(crate) genesis_goals_merkle_root: String,
    pub(crate) mathlib_manifest_sha256: String,
    pub(crate) seed_count: usize,
    pub(crate) archive_seed_count: usize,
    pub(crate) goal_count: usize,
    pub(crate) artifacts: BTreeMap<String, String>,
    pub(crate) nodes: Vec<ResolvedNodeSummary>,
    pub(crate) goals: Vec<ResolvedGoalSummary>,
}

pub(crate) fn run_init_network_cli(args: &InitNetworkArgs) -> Result<InitNetworkManifest, String> {
    let spec_bytes = read_file_bounded(&args.spec, MAX_NETWORK_SPEC_BYTES, "network spec")?;
    let spec_text = std::str::from_utf8(&spec_bytes)
        .map_err(|e| format!("network spec {} is not valid UTF-8: {e}", args.spec.display()))?;
    let doc = parse_toml_document(spec_text)?;
    let spec_dir = args
        .spec
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    const ALLOWED_TOP_KEYS: &[&str] = &[
        "network",
        "genesis_seed",
        "initial_foundation",
        "mathlib_manifest_sha256",
        "mathlib_manifest_file",
        "allow_public_iroh_relays",
        "iroh_relays",
        "mathlib_mirrors",
        "default_rpc_urls",
        "devnet_overrides",
        "nodes",
        "goals",
    ];
    for k in doc.keys() {
        if !ALLOWED_TOP_KEYS.contains(&k.as_str()) {
            return Err(format!("unknown top-level key '{k}' in network spec TOML"));
        }
    }

    let network = match doc.get("network") {
        Some(TomlValue::Str(s)) => parse_network_str(s, "network")?,
        Some(TomlValue::Int(n)) => parse_network_u64(*n, "network")?,
        _ => return Err("network spec missing 'network' (devnet|testnet|mainnet)".into()),
    };

    if args.generate_keys && network == Network::Mainnet {
        return Err(
            "SECURITY VIOLATION: --generate-keys is forbidden for mainnet ceremonies; \
             each operator must run `lemmarium-node keygen` locally and submit only their public descriptor"
                .into(),
        );
    }

    if !args.force {
        for protected in ["genesis.cbor", "genesis.json", "genesis-goals.cbor.zst"] {
            let p = args.out.join(protected);
            if p.exists() {
                return Err(format!(
                    "refusing to overwrite existing '{}' (pass --force to overwrite)",
                    p.display()
                ));
            }
        }
    }

    fs::create_dir_all(&args.out)
        .map_err(|e| format!("failed to create output dir {}: {e}", args.out.display()))?;

    let initial_foundation = doc
        .get("initial_foundation")
        .map(|v| v.as_str("initial_foundation"))
        .transpose()?
        .unwrap_or("mathlib-v4.36.0")
        .to_string();

    let genesis_seed: Hash32 = match doc.get("genesis_seed") {
        Some(v) => parse_prefixed_hash32(v.as_str("genesis_seed")?, "genesis_seed")?,
        None => {
            if network.is_production() {
                return Err(
                    "production network spec (testnet/mainnet) MUST explicitly pin 'genesis_seed'"
                        .into(),
                );
            }
            let mut rnd = [0u8; 32];
            getrandom::fill(&mut rnd).map_err(|e| format!("OS CSPRNG failed: {e}"))?;
            rnd
        }
    };

    let manifest_from_hex = doc
        .get("mathlib_manifest_sha256")
        .map(|v| {
            parse_prefixed_hash32(
                v.as_str("mathlib_manifest_sha256")?,
                "mathlib_manifest_sha256",
            )
        })
        .transpose()?;
    let manifest_from_file = doc
        .get("mathlib_manifest_file")
        .map(|v| {
            let rel = v.as_str("mathlib_manifest_file")?;
            let path = if Path::new(rel).is_absolute() {
                PathBuf::from(rel)
            } else {
                spec_dir.join(rel)
            };
            read_mathlib_manifest_hash_from_file(&path)
        })
        .transpose()?;
    let mathlib_manifest_sha256 = match (manifest_from_hex, manifest_from_file) {
        (Some(a), Some(b)) => {
            if a != b {
                return Err(format!(
                    "mathlib_manifest_sha256 ({}) does not match mathlib_manifest_file ({})",
                    hex::encode(a),
                    hex::encode(b)
                ));
            }
            a
        }
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => {
            return Err(
                "network spec must set 'mathlib_manifest_sha256' or 'mathlib_manifest_file'"
                    .into(),
            );
        }
    };

    let devnet_overrides = match doc.get("devnet_overrides") {
        Some(v) => {
            if network.is_production() {
                return Err(
                    "SECURITY VIOLATION: [devnet_overrides] is strictly forbidden on testnet/mainnet"
                        .into(),
                );
            }
            let tbl = v.as_table("devnet_overrides")?;
            let ov = parse_devnet_overrides_toml(tbl)?;
            if ov.is_all_none() { None } else { Some(ov) }
        }
        None => None,
    };

    let allow_public_iroh_relays = match doc.get("allow_public_iroh_relays") {
        Some(v) => v.as_bool("allow_public_iroh_relays")?,
        None => false,
    };
    let iroh_relays = parse_string_array(&doc, "iroh_relays")?;
    for (i, u) in iroh_relays.iter().enumerate() {
        let parsed: RelayUrl = u
            .trim()
            .parse()
            .map_err(|e| format!("invalid iroh_relays[{i}] URL '{u}': {e}"))?;
        if !matches!(parsed.scheme(), "https" | "http") {
            return Err(format!(
                "iroh_relays[{i}] URL '{u}' must use https:// or http://"
            ));
        }
    }
    let mathlib_mirrors = parse_string_array(&doc, "mathlib_mirrors")?;
    let default_rpc_urls = parse_string_array(&doc, "default_rpc_urls")?;

    // Resolve `[[nodes]]`
    let nodes_arr = doc
        .get("nodes")
        .ok_or_else(|| "network spec missing [[nodes]] entries".to_string())?
        .as_array("nodes")?;
    if nodes_arr.is_empty() {
        return Err("network spec [[nodes]] cannot be empty".into());
    }

    let mut seen_names = BTreeSet::new();
    let mut seeds: Vec<GenesisSeed> = Vec::new();
    let mut node_summaries: Vec<ResolvedNodeSummary> = Vec::with_capacity(nodes_arr.len());

    for (idx, item) in nodes_arr.iter().enumerate() {
        let ctx = format!("nodes[{idx}]");
        let tbl = item.as_table(&ctx)?;
        const ALLOWED_NODE_KEYS: &[&str] = &[
            "name",
            "is_seed",
            "is_archive",
            "key_alg",
            "pubkey_file",
            "auth_pubkey",
            "seed_pubkey",
            "endpoint_id",
            "reward_wallet",
            "direct_addrs",
        ];
        for k in tbl.keys() {
            if !ALLOWED_NODE_KEYS.contains(&k.as_str()) {
                return Err(format!("unknown key '{k}' in {ctx}"));
            }
        }
        let name = tbl
            .get("name")
            .ok_or_else(|| format!("{ctx} missing 'name'"))?
            .as_str(&format!("{ctx}.name"))?
            .to_string();
        validate_safe_node_name(&name)?;
        if !seen_names.insert(name.clone()) {
            return Err(format!("duplicate node name '{name}' in [[nodes]]"));
        }

        let is_seed = match tbl.get("is_seed") {
            Some(v) => v.as_bool(&format!("{ctx}.is_seed"))?,
            None => true,
        };

        let mut direct_addrs: Vec<String> = Vec::new();
        if let Some(v) = tbl.get("direct_addrs") {
            for (j, a) in v.as_array(&format!("{ctx}.direct_addrs"))?.iter().enumerate() {
                let field = format!("{ctx}.direct_addrs[{j}]");
                let s = a.as_str(&field)?;
                let norm = validate_bootstrap_addr_str(s, &field)?;
                if !direct_addrs.contains(&norm) {
                    direct_addrs.push(norm);
                }
            }
        }

        let has_pubkey_file = tbl.contains_key("pubkey_file");
        let has_inline_keys = tbl.contains_key("auth_pubkey") || tbl.contains_key("seed_pubkey");
        if has_pubkey_file && has_inline_keys {
            return Err(format!(
                "{ctx} cannot specify both 'pubkey_file' and inline 'auth_pubkey'/'seed_pubkey'"
            ));
        }

        let (auth_pubkey, seed_pubkey, endpoint_id, reward_wallet, is_archive, generated_local_key) =
            if let Some(pf_val) = tbl.get("pubkey_file") {
                let rel = pf_val.as_str(&format!("{ctx}.pubkey_file"))?;
                let path = if Path::new(rel).is_absolute() {
                    PathBuf::from(rel)
                } else {
                    spec_dir.join(rel)
                };
                let raw = read_file_bounded(&path, MAX_PUBKEY_JSON_BYTES, "pubkey_file")?;
                let desc: PublicOperatorIdentity = serde_json::from_slice(&raw)
                    .map_err(|e| format!("invalid pubkey_file {}: {e}", path.display()))?;
                if desc.version != 1 {
                    return Err(format!(
                        "unsupported pubkey_file {} version {}",
                        path.display(),
                        desc.version
                    ));
                }
                let auth_pk = AuthPubKey {
                    alg_id: desc.auth_pubkey.0,
                    pk_bytes: parse_hex_bytes(&desc.auth_pubkey.1, "pubkey_file.auth_pubkey")?,
                };
                auth_pk
                    .validate_shape()
                    .map_err(|_| format!("{ctx} pubkey_file has invalid auth_pubkey shape"))?;
                let derived_nid_hex = hex::encode(auth_pk.derive_node_id());
                if derived_nid_hex != desc.node_id {
                    return Err(format!(
                        "{ctx} pubkey_file node_id '{}' mismatches derived '{}'",
                        desc.node_id, derived_nid_hex
                    ));
                }
                let seed_pk = SeedPubKey {
                    seed_alg_id: desc.seed_pubkey.0,
                    pk_bytes: parse_hex_bytes(&desc.seed_pubkey.1, "pubkey_file.seed_pubkey")?,
                };
                let ep_id: EndpointId = desc
                    .endpoint_id
                    .trim()
                    .parse()
                    .map_err(|e| format!("{ctx} pubkey_file invalid endpoint_id: {e}"))?;
                let rw = match tbl.get("reward_wallet") {
                    Some(v) => parse_prefixed_hash32(
                        v.as_str(&format!("{ctx}.reward_wallet"))?,
                        &format!("{ctx}.reward_wallet"),
                    )?,
                    None => parse_prefixed_hash32(&desc.reward_wallet, "pubkey_file.reward_wallet")?,
                };
                let arch = match tbl.get("is_archive") {
                    Some(v) => v.as_bool(&format!("{ctx}.is_archive"))?,
                    None => desc.is_archive,
                };
                if direct_addrs.is_empty() {
                    for (j, raw_addr) in desc.direct_addrs.iter().enumerate() {
                        let norm = validate_bootstrap_addr_str(
                            raw_addr,
                            &format!("{ctx} pubkey_file.direct_addrs[{j}]"),
                        )?;
                        if !direct_addrs.contains(&norm) {
                            direct_addrs.push(norm);
                        }
                    }
                }
                (auth_pk, seed_pk, ep_id, rw, arch, false)
            } else if has_inline_keys {
                let (a_alg, a_bytes) = parse_toml_pubkey_pair(
                    tbl.get("auth_pubkey")
                        .ok_or_else(|| format!("{ctx} missing 'auth_pubkey'"))?,
                    &format!("{ctx}.auth_pubkey"),
                )?;
                let (s_alg, s_bytes) = parse_toml_pubkey_pair(
                    tbl.get("seed_pubkey")
                        .ok_or_else(|| format!("{ctx}.seed_pubkey"))?,
                    &format!("{ctx}.seed_pubkey"),
                )?;
                let auth_pk = AuthPubKey {
                    alg_id: a_alg,
                    pk_bytes: a_bytes,
                };
                auth_pk
                    .validate_shape()
                    .map_err(|_| format!("{ctx} invalid auth_pubkey shape"))?;
                let seed_pk = SeedPubKey {
                    seed_alg_id: s_alg,
                    pk_bytes: s_bytes,
                };
                let ep_str = tbl
                    .get("endpoint_id")
                    .ok_or_else(|| format!("{ctx} missing 'endpoint_id'"))?
                    .as_str(&format!("{ctx}.endpoint_id"))?;
                let ep_id: EndpointId = ep_str
                    .trim()
                    .parse()
                    .map_err(|e| format!("{ctx} invalid endpoint_id '{ep_str}': {e}"))?;
                let nid = auth_pk.derive_node_id();
                let rw = match tbl.get("reward_wallet") {
                    Some(v) => parse_prefixed_hash32(
                        v.as_str(&format!("{ctx}.reward_wallet"))?,
                        &format!("{ctx}.reward_wallet"),
                    )?,
                    None => sha256(&[b"lemmarium-reward-wallet-".as_slice(), &nid].concat()),
                };
                let arch = match tbl.get("is_archive") {
                    Some(v) => v.as_bool(&format!("{ctx}.is_archive"))?,
                    None => false,
                };
                (auth_pk, seed_pk, ep_id, rw, arch, false)
            } else if args.generate_keys {
                let alg = match tbl.get("key_alg") {
                    Some(v) => parse_key_alg_str(v.as_str(&format!("{ctx}.key_alg"))?, &ctx)?,
                    None => KeyAlgArg::Mldsa44,
                };
                let node_data_dir = args.out.join("nodes").join(&name);
                let (auth_kp, bls_sk, iroh_sk) = load_or_create_node_keys(&node_data_dir, alg)?;
                let auth_pk = auth_kp.public_key();
                let seed_pk = bls_sk.public_key();
                let nid = auth_pk.derive_node_id();
                let rw = match tbl.get("reward_wallet") {
                    Some(v) => parse_prefixed_hash32(
                        v.as_str(&format!("{ctx}.reward_wallet"))?,
                        &format!("{ctx}.reward_wallet"),
                    )?,
                    None => sha256(&[b"lemmarium-reward-wallet-".as_slice(), &nid].concat()),
                };
                let arch = match tbl.get("is_archive") {
                    Some(v) => v.as_bool(&format!("{ctx}.is_archive"))?,
                    None => false,
                };
                (auth_pk, seed_pk, iroh_sk.public(), rw, arch, true)
            } else {
                return Err(format!(
                    "{ctx} ('{name}') has neither 'pubkey_file' nor inline pubkeys; pass --generate-keys for Devnet/Testnet local key generation"
                ));
            };

        let nid = auth_pubkey.derive_node_id();
        if is_seed {
            seeds.push(GenesisSeed {
                auth_pubkey,
                seed_pubkey,
                reward_wallet,
                is_archive,
            });
        }
        node_summaries.push(ResolvedNodeSummary {
            name,
            is_seed,
            is_archive,
            node_id: hex::encode(nid),
            endpoint_id: endpoint_id.to_string(),
            reward_wallet: hex::encode(reward_wallet),
            direct_addrs,
            generated_local_key,
        });
    }

    // Sort genesis_seeds strictly ascending by `node_id` (`SPEC-01 §5.1`).
    seeds.sort_by_key(GenesisSeed::node_id);

    // Resolve optional `[[goals]]`
    let mut goals: Vec<GenesisGoalEntry> = Vec::new();
    let mut seen_goal_ids = BTreeSet::new();
    if let Some(goals_val) = doc.get("goals") {
        let goals_arr = goals_val.as_array("goals")?;
        for (idx, item) in goals_arr.iter().enumerate() {
            let ctx = format!("goals[{idx}]");
            let tbl = item.as_table(&ctx)?;
            const ALLOWED_GOAL_KEYS: &[&str] = &[
                "goal_id",
                "title",
                "foundation",
                "escrow_qed",
                "escrow_lemma",
                "statement_file",
                "statement",
            ];
            for k in tbl.keys() {
                if !ALLOWED_GOAL_KEYS.contains(&k.as_str()) {
                    return Err(format!("unknown key '{k}' in {ctx}"));
                }
            }
            let goal_id = tbl
                .get("goal_id")
                .ok_or_else(|| format!("{ctx} missing 'goal_id'"))?
                .as_str(&format!("{ctx}.goal_id"))?
                .to_string();
            if !seen_goal_ids.insert(goal_id.clone()) {
                return Err(format!("duplicate goal_id '{goal_id}' in [[goals]]"));
            }
            let title = tbl
                .get("title")
                .ok_or_else(|| format!("{ctx} missing 'title'"))?
                .as_str(&format!("{ctx}.title"))?
                .to_string();
            let foundation = tbl
                .get("foundation")
                .map(|v| v.as_str(&format!("{ctx}.foundation")))
                .transpose()?
                .unwrap_or(&initial_foundation)
                .to_string();

            let escrow_lemma = match (tbl.get("escrow_qed"), tbl.get("escrow_lemma")) {
                (Some(_), Some(_)) => {
                    return Err(format!(
                        "{ctx} cannot specify both 'escrow_qed' and 'escrow_lemma'"
                    ));
                }
                (Some(v), None) => v
                    .as_u64(&format!("{ctx}.escrow_qed"))?
                    .checked_mul(LEMMA_PER_QED)
                    .ok_or_else(|| format!("{ctx}.escrow_qed overflows u64 lemma"))?,
                (None, Some(v)) => v.as_u64(&format!("{ctx}.escrow_lemma"))?,
                (None, None) => {
                    return Err(format!(
                        "{ctx} must specify either 'escrow_qed' or 'escrow_lemma'"
                    ));
                }
            };

            let raw_src = match (tbl.get("statement_file"), tbl.get("statement")) {
                (Some(_), Some(_)) => {
                    return Err(format!(
                        "{ctx} cannot specify both 'statement_file' and 'statement'"
                    ));
                }
                (Some(v), None) => {
                    let rel = v.as_str(&format!("{ctx}.statement_file"))?;
                    let path = if Path::new(rel).is_absolute() {
                        PathBuf::from(rel)
                    } else {
                        spec_dir.join(rel)
                    };
                    let bytes =
                        read_file_bounded(&path, MAX_GOAL_LEAN_FILE_BYTES, "goal statement_file")?;
                    String::from_utf8(bytes).map_err(|e| {
                        format!("goal statement_file {} invalid UTF-8: {e}", path.display())
                    })?
                }
                (None, Some(v)) => v.as_str(&format!("{ctx}.statement"))?.to_string(),
                (None, None) => {
                    return Err(format!(
                        "{ctx} must specify either 'statement_file' or 'statement'"
                    ));
                }
            };

            // Enforce SPEC-02 canonicalization + static escape screening + GoalStatement presence!
            let canonical_src = canonicalize_lean_source(&raw_src).map_err(|e| {
                format!("{ctx} ('{goal_id}') Lean source canonicalization failed: {e}")
            })?;
            scan_static_escapes(&canonical_src).map_err(|e| {
                format!("{ctx} ('{goal_id}') failed static escape preflight: {e}")
            })?;
            if !canonical_src.contains("def GoalStatement") {
                return Err(format!(
                    "{ctx} ('{goal_id}') must declare `@[expose] public def GoalStatement : Prop := ...`"
                ));
            }

            goals.push(GenesisGoalEntry {
                goal_id,
                title,
                foundation,
                deps_lock: BTreeMap::new(),
                escrow_lemma,
                statement_raw_bytes: canonical_src.into_bytes(),
            });
        }
    }

    // Sort goals strictly ascending by `goal_id` (`SPEC-01 §5.1`).
    goals.sort_by(|a, b| a.goal_id.cmp(&b.goal_id));
    let goal_entries: Vec<(Vec<u8>, Vec<u8>)> = goals
        .iter()
        .map(|g| (g.goal_id.as_bytes().to_vec(), g.encode_canonical()))
        .collect();
    let goal_refs: Vec<(&[u8], &[u8])> = goal_entries
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let genesis_goals_merkle_root = merkle_root(&goal_refs);

    let genesis = GenesisConfig {
        version: 1,
        network,
        genesis_seed,
        initial_foundation: initial_foundation.clone(),
        mathlib_manifest_sha256,
        genesis_seeds: seeds,
        genesis_goals_merkle_root,
        devnet_overrides,
    };
    genesis
        .validate_with_goals(&goals)
        .map_err(|e| format!("GenesisConfig::validate_with_goals failed: {e:?}"))?;

    // Write artifacts atomically
    let genesis_cbor = genesis.encode_canonical();
    let genesis_cbor_path = args.out.join("genesis.cbor");
    atomic_write_file(&genesis_cbor_path, &genesis_cbor)
        .map_err(|e| format!("failed to write genesis.cbor: {e}"))?;

    let genesis_json_val = serialize_genesis_json(&genesis);
    let mut genesis_json_bytes = serde_json::to_vec_pretty(&genesis_json_val)
        .map_err(|e| format!("failed to serialize genesis.json: {e}"))?;
    genesis_json_bytes.push(b'\n');
    let genesis_json_path = args.out.join("genesis.json");
    atomic_write_file(&genesis_json_path, &genesis_json_bytes)
        .map_err(|e| format!("failed to write genesis.json: {e}"))?;

    let goals_cbor = encode_cbor(&CborValue::Array(
        goals.iter().map(CanonicalCbor::to_cbor).collect(),
    ));
    let goals_zstd = encode_genesis_goals_zstd(&goals_cbor)
        .map_err(|e| format!("failed to zstd-compress genesis-goals.cbor.zst: {e}"))?;
    let goals_path = args.out.join("genesis-goals.cbor.zst");
    atomic_write_file(&goals_path, &goals_zstd)
        .map_err(|e| format!("failed to write genesis-goals.cbor.zst: {e}"))?;

    let bootstrap_path = args.out.join("bootstrap.toml");
    let boot_peers: Vec<&ResolvedNodeSummary> = node_summaries.iter().collect();
    write_bootstrap_toml_file(
        &bootstrap_path,
        network,
        allow_public_iroh_relays,
        &iroh_relays,
        &mathlib_mirrors,
        &default_rpc_urls,
        &boot_peers,
    )?;

    // Self-verify EVERY generated file through the production decoders!
    let reloaded_cbor = load_genesis_file(&genesis_cbor_path)?;
    let reloaded_json = load_genesis_file(&genesis_json_path)?;
    if reloaded_cbor != genesis || reloaded_json != genesis {
        return Err("internal parity error: reloaded genesis.cbor/genesis.json mismatch".into());
    }
    let reloaded_goals = load_genesis_goals_file(&goals_path)?;
    if reloaded_goals != goals {
        return Err("internal parity error: reloaded genesis-goals.cbor.zst mismatch".into());
    }
    let _ = load_bootstrap_config_syntax_only(&bootstrap_path)?;

    let mut artifacts = BTreeMap::new();
    artifacts.insert("genesis.cbor".into(), hex::encode(sha256(&genesis_cbor)));
    artifacts.insert(
        "genesis.json".into(),
        hex::encode(sha256(&genesis_json_bytes)),
    );
    artifacts.insert(
        "genesis-goals.cbor.zst".into(),
        hex::encode(sha256(&goals_zstd)),
    );
    let boot_raw = fs::read(&bootstrap_path)
        .map_err(|e| format!("failed to re-read bootstrap.toml: {e}"))?;
    artifacts.insert("bootstrap.toml".into(), hex::encode(sha256(&boot_raw)));

    let goal_summaries: Vec<ResolvedGoalSummary> = goals
        .iter()
        .map(|g| ResolvedGoalSummary {
            goal_id: g.goal_id.clone(),
            title: g.title.clone(),
            foundation: g.foundation.clone(),
            escrow_lemma: g.escrow_lemma,
            statement_sha256: hex::encode(sha256(&g.statement_raw_bytes)),
        })
        .collect();

    let archive_seed_count = genesis.genesis_seeds.iter().filter(|s| s.is_archive).count();
    let manifest = InitNetworkManifest {
        version: 1,
        network: network_str(network).to_string(),
        initial_foundation,
        genesis_hash: hex::encode(genesis.genesis_hash()),
        genesis_goals_merkle_root: hex::encode(genesis_goals_merkle_root),
        mathlib_manifest_sha256: hex::encode(mathlib_manifest_sha256),
        seed_count: genesis.genesis_seeds.len(),
        archive_seed_count,
        goal_count: goals.len(),
        artifacts,
        nodes: node_summaries,
        goals: goal_summaries,
    };

    let manifest_path = args.out.join("network-manifest.json");
    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| format!("failed to serialize network-manifest.json: {e}"))?;
    manifest_bytes.push(b'\n');
    atomic_write_file(&manifest_path, &manifest_bytes)
        .map_err(|e| format!("failed to write network-manifest.json: {e}"))?;

    println!(
        "{}",
        String::from_utf8_lossy(&manifest_bytes).trim_end()
    );
    Ok(manifest)
}

fn normalize_entrypoint_addr(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--entrypoint cannot be empty".into());
    }
    if let Ok(valid) = validate_bootstrap_addr_str(trimmed, "--entrypoint") {
        return Ok(valid);
    }
    let with_port = if let Ok(v6) = trimmed.parse::<std::net::Ipv6Addr>() {
        format!("[{v6}]:{DEFAULT_P2P_PORT}")
    } else if !trimmed.contains(':') {
        format!("{trimmed}:{DEFAULT_P2P_PORT}")
    } else {
        trimmed.to_string()
    };
    validate_bootstrap_addr_str(&with_port, "--entrypoint")
}

fn resolve_devnet_manifest_hash(args: &InitDevnetArgs) -> Result<Hash32, String> {
    if let Some(hex_str) = &args.manifest_sha256 {
        return parse_prefixed_hash32(hex_str, "--manifest-sha256");
    }
    if let Some(path) = &args.manifest {
        return read_mathlib_manifest_hash_from_file(path);
    }
    let default_name = format!("foundation-manifest-{}.json", args.foundation);
    for cand in [
        PathBuf::from(&default_name),
        PathBuf::from("foundation").join(&default_name),
        PathBuf::from("foundation-manifest.json"),
    ] {
        if cand.is_file() {
            return read_mathlib_manifest_hash_from_file(&cand);
        }
    }
    if args.foundation == "mathlib-v4.36.0" {
        return parse_hash32_str(
            OFFICIAL_MATHLIB_V4_36_0_MANIFEST_SHA256,
            "OFFICIAL_MATHLIB_V4_36_0_MANIFEST_SHA256",
        );
    }
    Err(format!(
        "missing Mathlib manifest hash: pass --manifest <foundation-manifest.json> or --manifest-sha256 <64-hex> (also checked ./{default_name})"
    ))
}

/// Official Cloudflare R2 mirror for Stripped Mathlib v4.36.0 (`SPEC-04 §3.2`).
pub(crate) const DEFAULT_MATHLIB_MIRROR_URL: &str = "https://r2.lemmarium.org/mathlib/v4.36.0/";
/// Official pinned `SPEC-04` `mathlib_manifest_sha256` for `mathlib-v4.36.0` on `r2.lemmarium.org`.
pub(crate) const OFFICIAL_MATHLIB_V4_36_0_MANIFEST_SHA256: &str =
    "d6eb8e7211d2fe816e2fda3b84ad374cdcf4b90827a6a6829cf46e39619d5c8e";

fn toml_escape_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Human-friendly one-line Devnet initializer (`lemmarium-node init-devnet`):
/// generates `<out>/network-spec.toml`, public-only `<out>/genesis/*` (zero private keys),
/// and separated `0600` `<out>/keys/seed-*.key.json`.
pub(crate) fn run_init_devnet_cli(args: &InitDevnetArgs) -> Result<InitNetworkManifest, String> {
    if args.nodes == 0 || args.nodes > 64 {
        return Err(format!("--nodes must be 1..=64, got {}", args.nodes));
    }
    if !args.single_node && args.nodes < 4 {
        return Err(format!(
            "--nodes {} is below the 4-node BFT floor; pass --nodes 4 (recommended) or --single-node for solo devnet",
            args.nodes
        ));
    }
    if args.block_time == 0 {
        return Err("--block-time must be >= 1 second".into());
    }
    let entrypoint = normalize_entrypoint_addr(&args.entrypoint)?;
    let manifest_hash = resolve_devnet_manifest_hash(args)?;
    let manifest_hex = hex::encode(manifest_hash);
    let archive_count = args.archives.min(args.nodes);

    let genesis_dir = args.out.join("genesis");
    let keys_dir = args.out.join("keys");
    if !args.force && (genesis_dir.join("genesis.json").exists() || keys_dir.exists()) {
        return Err(format!(
            "refusing to overwrite existing Devnet output in '{}' (pass -f / --force to overwrite)",
            args.out.display()
        ));
    }
    fs::create_dir_all(&args.out)
        .map_err(|e| format!("failed to create {}: {e}", args.out.display()))?;

    let mut spec = String::new();
    spec.push_str("# Auto-generated by `lemmarium-node init-devnet`\n");
    spec.push_str("network = \"devnet\"\n");
    spec.push_str(&format!(
        "initial_foundation = \"{}\"\n",
        toml_escape_str(&args.foundation)
    ));
    spec.push_str(&format!("mathlib_manifest_sha256 = \"sha256:{manifest_hex}\"\n"));
    spec.push_str(&format!(
        "allow_public_iroh_relays = {}\n",
        !args.no_public_relays
    ));
    spec.push_str("iroh_relays = []\n");
    let rpc_url = args
        .rpc_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://devnet.lemmarium.org");
    spec.push_str(&format!(
        "default_rpc_urls = [\"{}\"]\n",
        toml_escape_str(rpc_url)
    ));
    let mathlib_mirror = args
        .mathlib_mirror
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_MATHLIB_MIRROR_URL);
    spec.push_str(&format!(
        "mathlib_mirrors = [\"{}\"]\n",
        toml_escape_str(mathlib_mirror)
    ));
    spec.push_str("\n[devnet_overrides]\n");
    if args.single_node {
        spec.push_str("allow_single_node_bootstrap = true\n");
    }
    spec.push_str(&format!("block_duration_sec = {}\n", args.block_time));
    spec.push_str("blocks_per_epoch = 60\n");
    spec.push_str("lease_expiry_blocks = 30\n");
    spec.push_str("medium_goal_delay_blocks = 2\n");
    spec.push_str("flagship_delay_blocks = 3\n");
    spec.push_str("goal_commit_window_blocks = 5\n");
    spec.push_str("earned_bond_floor_lemma = 500000000\n\n");

    for i in 0..args.nodes {
        spec.push_str("[[nodes]]\n");
        spec.push_str(&format!("name = \"seed-{i}\"\n"));
        spec.push_str("is_seed = true\n");
        spec.push_str(&format!("is_archive = {}\n", i < archive_count));
        if i == 0 {
            spec.push_str(&format!(
                "direct_addrs = [\"{}\"]\n",
                toml_escape_str(&entrypoint)
            ));
        }
        spec.push('\n');
    }

    if let Some(gdir) = &args.goals_dir {
        let mut lean_files: Vec<PathBuf> = fs::read_dir(gdir)
            .map_err(|e| format!("failed to read --goals-dir '{}': {e}", gdir.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("lean"))
            })
            .collect();
        lean_files.sort();
        for path in lean_files {
            let abs = fs::canonicalize(&path).unwrap_or(path);
            let stem = abs
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("goal")
                .replace('_', "-");
            let title = stem.replace('-', " ");
            spec.push_str("[[goals]]\n");
            spec.push_str(&format!("goal_id = \"devnet/{}\"\n", toml_escape_str(&stem)));
            spec.push_str(&format!("title = \"{}\"\n", toml_escape_str(&title)));
            spec.push_str("escrow_qed = 10\n");
            spec.push_str(&format!(
                "statement_file = \"{}\"\n\n",
                toml_escape_str(&abs.to_string_lossy())
            ));
        }
    }

    let spec_path = args.out.join("network-spec.toml");
    atomic_write_file(&spec_path, spec.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", spec_path.display()))?;

    let manifest = run_init_network_cli(&InitNetworkArgs {
        spec: spec_path.clone(),
        out: genesis_dir.clone(),
        generate_keys: true,
        force: args.force,
    })?;

    // Separate private `0600` keystores out of `genesis/nodes/` into `<out>/keys/seed-*.key.json`
    // so `<out>/genesis/` is 100% public and safe to copy directly into any shared offline kit!
    fs::create_dir_all(&keys_dir)
        .map_err(|e| format!("failed to create {}: {e}", keys_dir.display()))?;
    for i in 0..args.nodes {
        let src = genesis_dir
            .join("nodes")
            .join(format!("seed-{i}"))
            .join("keys")
            .join("node.key.json");
        let dst = keys_dir.join(format!("seed-{i}.key.json"));
        let mut raw = fs::read(&src)
            .map_err(|e| format!("failed to read generated key {}: {e}", src.display()))?;
        let write_res = write_restricted_file(&dst, &raw);
        zeroize_bytes(&mut raw);
        write_res?;
    }
    let tmp_nodes_dir = genesis_dir.join("nodes");
    if tmp_nodes_dir.exists() {
        fs::remove_dir_all(&tmp_nodes_dir).map_err(|e| {
            format!(
                "failed to clean temporary private key directory {}: {e}",
                tmp_nodes_dir.display()
            )
        })?;
    }

    eprintln!(
        "\n[init-devnet] Ready! genesis_hash={}\n  Public genesis (ZERO private keys): {}\n  Bootstrap entrypoint:               {}\n  Private 0600 node keys ({} seeds):  {} (seed-0..seed-{} Archive, rest Hot)\n  Next: pack public kit with `genesis/`, DM each seed-k.key.json privately, start seed-0 first.",
        manifest.genesis_hash,
        genesis_dir.display(),
        entrypoint,
        args.nodes,
        keys_dir.display(),
        archive_count.saturating_sub(1),
    );
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_ceremony_dir(tag: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_init_net_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn external_pubkey_ceremony_and_generate_keys_roundtrip() {
        let dir = temp_ceremony_dir("ceremony");
        let ops_dir = dir.join("operators");
        fs::create_dir_all(&ops_dir).unwrap();

        // 1. Simulate 4 independent operators running `lemmarium-node keygen` on separate machines
        for i in 0..4usize {
            let kg = KeygenArgs {
                data_dir: ops_dir.join(format!("op-{i}-data")),
                alg: KeyAlgArg::Mldsa44,
                name: Some(format!("val-{i}")),
                reward_wallet: None,
                archive: i % 2 == 0,
                direct_addrs: vec![format!("127.0.0.1:{}", 19200 + i)],
                out_pub: Some(ops_dir.join(format!("val-{i}.pub.json"))),
            };
            let pub_id = run_keygen_cli(&kg).expect("keygen must succeed");
            assert_eq!(pub_id.alg, "mldsa44");
            // Ensure private seed is NOT leaked into public JSON!
            let pub_text = fs::read_to_string(ops_dir.join(format!("val-{i}.pub.json"))).unwrap();
            assert!(!pub_text.contains("seed_hex"));
        }

        // 2. Write a real canonical Lean goal file & mock foundation-manifest.json
        let goals_dir = dir.join("goals");
        fs::create_dir_all(&goals_dir).unwrap();
        fs::write(
            goals_dir.join("square.lean"),
            "module\n-- comment gets stripped by canonicalizer\n@[expose] public def GoalStatement : Prop := ∀ a b : Int, (a + b) ^ 2 = a ^ 2 + 2 * a * b + b ^ 2\n",
        )
        .unwrap();
        let manifest_hash = hex::encode(sha256(b"test-mathlib-v4.36.0"));
        fs::write(
            dir.join("foundation-manifest.json"),
            serde_json::json!({ "mathlib_manifest_sha256": manifest_hash }).to_string(),
        )
        .unwrap();

        // 3. Coordinator compiles Testnet ceremony from ONLY public descriptors (zero private keys!)
        let spec_path = dir.join("testnet-spec.toml");
        let spec_toml = format!(
            r#"
network = "testnet"
genesis_seed = "sha256:{seed}"
initial_foundation = "mathlib-v4.36.0"
mathlib_manifest_file = "foundation-manifest.json"
allow_public_iroh_relays = false
iroh_relays = []
default_rpc_urls = ["http://127.0.0.1:18545"]

[[nodes]]
name = "val-0"
pubkey_file = "operators/val-0.pub.json"

[[nodes]]
name = "val-1"
pubkey_file = "operators/val-1.pub.json"

[[nodes]]
name = "val-2"
pubkey_file = "operators/val-2.pub.json"

[[nodes]]
name = "val-3"
pubkey_file = "operators/val-3.pub.json"

[[goals]]
goal_id = "testnet/binomial-square"
title = "Binomial Square Identity"
escrow_qed = 25
statement_file = "goals/square.lean"
"#,
            seed = hex::encode(sha256(b"testnet-ceremony-v1")),
        );
        fs::write(&spec_path, spec_toml).unwrap();

        let out_dir = dir.join("dist-testnet");
        let manifest = run_init_network_cli(&InitNetworkArgs {
            spec: spec_path,
            out: out_dir.clone(),
            generate_keys: false,
            force: false,
        })
        .expect("external-pubkey testnet ceremony must succeed");

        assert_eq!(manifest.network, "testnet");
        assert_eq!(manifest.seed_count, 4);
        assert_eq!(manifest.archive_seed_count, 2);
        assert_eq!(manifest.goal_count, 1);
        assert!(!out_dir.join("nodes").exists());

        // Verify genesis.json strictly omits devnet_overrides on testnet
        let gen_json_text = fs::read_to_string(out_dir.join("genesis.json")).unwrap();
        assert!(!gen_json_text.contains("devnet_overrides"));

        // Verify reloaded goals have canonicalized comment-free Lean source
        let loaded_goals = load_genesis_goals_file(&out_dir.join("genesis-goals.cbor.zst")).unwrap();
        assert_eq!(loaded_goals.len(), 1);
        let stmt = String::from_utf8(loaded_goals[0].statement_raw_bytes.clone()).unwrap();
        assert!(!stmt.contains("comment gets stripped"));
        assert!(stmt.contains("def GoalStatement"));

        // 4. Test self-contained Devnet `--generate-keys` with `[devnet_overrides]`
        let dev_spec_path = dir.join("devnet-spec.toml");
        let dev_toml = format!(
            r#"
network = "devnet"
initial_foundation = "mathlib-v4.36.0"
mathlib_manifest_sha256 = "sha256:{manifest_hash}"

[devnet_overrides]
block_duration_sec = 5
blocks_per_epoch = 60
lease_expiry_blocks = 30
medium_goal_delay_blocks = 2

[[nodes]]
name = "dev-0"
is_archive = true
direct_addrs = ["127.0.0.1:19300"]

[[nodes]]
name = "dev-1"
is_archive = false
direct_addrs = ["127.0.0.1:19301"]

[[nodes]]
name = "dev-2"
is_archive = true
direct_addrs = ["127.0.0.1:19302"]

[[nodes]]
name = "dev-3"
is_archive = false
direct_addrs = ["127.0.0.1:19303"]

[[goals]]
goal_id = "devnet/binomial-square"
title = "Binomial Square"
escrow_qed = 10
statement_file = "goals/square.lean"
"#
        );
        fs::write(&dev_spec_path, dev_toml).unwrap();
        let dev_out = dir.join("dist-devnet");
        let dev_manifest = run_init_network_cli(&InitNetworkArgs {
            spec: dev_spec_path,
            out: dev_out.clone(),
            generate_keys: true,
            force: false,
        })
        .expect("devnet --generate-keys ceremony must succeed");
        assert_eq!(dev_manifest.seed_count, 4);
        assert!(dev_out.join("nodes/dev-0/keys/node.key.json").is_file());
        let dev_gen = load_genesis_file(&dev_out.join("genesis.json")).unwrap();
        assert_eq!(dev_gen.derive_protocol_params().unwrap().block_duration_sec, 5);

        // 5. Production Mainnet MUST reject `--generate-keys` and `[devnet_overrides]`
        let main_spec = dir.join("mainnet-spec.toml");
        fs::write(
            &main_spec,
            format!(
                "network = \"mainnet\"\ngenesis_seed = \"sha256:{manifest_hash}\"\nmathlib_manifest_sha256 = \"sha256:{manifest_hash}\"\n[[nodes]]\nname = \"m0\"\n"
            ),
        )
        .unwrap();
        let err = run_init_network_cli(&InitNetworkArgs {
            spec: main_spec,
            out: dir.join("dist-main"),
            generate_keys: true,
            force: false,
        })
        .expect_err("mainnet must reject --generate-keys");
        assert!(err.contains("SECURITY VIOLATION"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_network_rejects_sorry_in_seed_goal() {
        let dir = temp_ceremony_dir("bad_goal");
        let manifest_hash = hex::encode(sha256(b"m"));
        let spec_path = dir.join("bad-spec.toml");
        fs::write(
            &spec_path,
            format!(
                r#"
network = "devnet"
mathlib_manifest_sha256 = "sha256:{manifest_hash}"
[devnet_overrides]
allow_single_node_bootstrap = true
[[nodes]]
name = "n0"
is_archive = true
direct_addrs = ["127.0.0.1:19400"]
[[goals]]
goal_id = "devnet/bad"
title = "Bad Goal"
escrow_qed = 10
statement = "module\n@[expose] public def GoalStatement : Prop := by sorry\n"
"#
            ),
        )
        .unwrap();
        let err = run_init_network_cli(&InitNetworkArgs {
            spec: spec_path,
            out: dir.join("out"),
            generate_keys: true,
            force: false,
        })
        .expect_err("seed goal containing sorry must be rejected");
        assert!(err.contains("static escape"), "unexpected error: {err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_domain_entrypoint_ceremony_decouples_identity_from_peer_addrs() {
        let dir = temp_ceremony_dir("single_domain_entrypoint");
        let ops_dir = dir.join("operators");
        fs::create_dir_all(&ops_dir).unwrap();

        // seed-0 registers ONLY a DNS domain entrypoint; seed-1..3 run keygen with ZERO direct_addrs!
        for i in 0..4usize {
            let direct_addrs = if i == 0 {
                vec!["Seed0.Devnet.Lemmarium.Invalid:9000".to_string()]
            } else {
                Vec::new()
            };
            let kg = KeygenArgs {
                data_dir: ops_dir.join(format!("seed-{i}-data")),
                alg: KeyAlgArg::Mldsa44,
                name: Some(format!("seed-{i}")),
                reward_wallet: None,
                archive: i < 2,
                direct_addrs,
                out_pub: Some(ops_dir.join(format!("seed-{i}.pub.json"))),
            };
            let pub_id = run_keygen_cli(&kg).expect("keygen must succeed");
            if i == 0 {
                assert_eq!(
                    pub_id.direct_addrs,
                    vec!["seed0.devnet.lemmarium.invalid:9000".to_string()]
                );
            } else {
                assert!(pub_id.direct_addrs.is_empty());
            }
        }

        let manifest_hash = hex::encode(sha256(b"mathlib-v4.36.0"));
        let spec_path = dir.join("devnet1-spec.toml");
        let spec_toml = format!(
            r#"
network = "testnet"
genesis_seed = "sha256:{seed}"
initial_foundation = "mathlib-v4.36.0"
mathlib_manifest_sha256 = "sha256:{manifest_hash}"
allow_public_iroh_relays = true
iroh_relays = []

[[nodes]]
name = "seed-0"
pubkey_file = "operators/seed-0.pub.json"

[[nodes]]
name = "seed-1"
pubkey_file = "operators/seed-1.pub.json"

[[nodes]]
name = "seed-2"
pubkey_file = "operators/seed-2.pub.json"

[[nodes]]
name = "seed-3"
pubkey_file = "operators/seed-3.pub.json"
"#,
            seed = hex::encode(sha256(b"devnet1-domain-entrypoint")),
        );
        fs::write(&spec_path, spec_toml).unwrap();

        let out_dir = dir.join("dist-devnet1");
        let manifest = run_init_network_cli(&InitNetworkArgs {
            spec: spec_path,
            out: out_dir.clone(),
            generate_keys: false,
            force: false,
        })
        .expect("single-domain-entrypoint ceremony must succeed offline");

        // 1. Genesis MUST include all 4 seeds with ZERO IPs or domain names!
        assert_eq!(manifest.seed_count, 4);
        assert_eq!(manifest.archive_seed_count, 2);
        let gen_text = fs::read_to_string(out_dir.join("genesis.json")).unwrap();
        assert!(!gen_text.contains("seed0.devnet.lemmarium.invalid"));
        let loaded_gen = load_genesis_file(&out_dir.join("genesis.json")).unwrap();
        assert_eq!(loaded_gen.genesis_seeds.len(), 4);

        // 2. bootstrap.toml MUST emit ONLY seed-0 (the single permanent domain entrypoint)!
        let boot_text = fs::read_to_string(out_dir.join("bootstrap.toml")).unwrap();
        assert_eq!(
            boot_text.matches("[[bootstrap_peers]]").count(),
            1,
            "bootstrap.toml must list only permanent entrypoint(s), got:\n{boot_text}"
        );
        assert!(boot_text.contains("seed0.devnet.lemmarium.invalid:9000"));
        assert!(boot_text.contains("allow_public_iroh_relays = true"));

        let boot_cfg = load_bootstrap_config_syntax_only(&out_dir.join("bootstrap.toml")).unwrap();
        assert_eq!(boot_cfg.peers.len(), 1);
        assert_eq!(hex::encode(boot_cfg.peers[0].0), manifest.nodes[0].node_id);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_devnet_one_liner_separates_public_genesis_from_private_keys() {
        let dir = temp_ceremony_dir("init_devnet_one_liner");
        let manifest_hash = hex::encode(sha256(b"mathlib-v4.36.0-one-liner"));
        let manifest_file = dir.join("foundation-manifest-mathlib-v4.36.0.json");
        fs::write(
            &manifest_file,
            serde_json::json!({ "mathlib_manifest_sha256": manifest_hash }).to_string(),
        )
        .unwrap();

        let out_dir = dir.join("devnet-out");
        let manifest = run_init_devnet_cli(&InitDevnetArgs {
            entrypoint: "seed0.devnet.lemmarium.invalid".into(), // bare hostname -> auto :31415!
            manifest: Some(manifest_file),
            manifest_sha256: None,
            foundation: "mathlib-v4.36.0".into(),
            nodes: 4,
            archives: 2,
            single_node: false,
            block_time: 60,
            goals_dir: None,
            rpc_url: Some("https://rpc.devnet.lemmarium.invalid".into()),
            mathlib_mirror: None,
            no_public_relays: false,
            out: out_dir.clone(),
            force: false,
        })
        .expect("init-devnet one-liner must succeed");

        assert_eq!(manifest.seed_count, 4);
        assert_eq!(manifest.archive_seed_count, 2);
        // Public genesis/ MUST contain zero private keys and zero nodes/ subdir!
        assert!(out_dir.join("genesis/genesis.json").is_file());
        assert!(out_dir.join("genesis/bootstrap.toml").is_file());
        assert!(!out_dir.join("genesis/nodes").exists());
        let boot = fs::read_to_string(out_dir.join("genesis/bootstrap.toml")).unwrap();
        assert_eq!(boot.matches("[[bootstrap_peers]]").count(), 1);
        assert!(boot.contains("seed0.devnet.lemmarium.invalid:31415"));
        assert!(boot.contains(DEFAULT_MATHLIB_MIRROR_URL));

        // Private keys MUST live cleanly under keys/seed-{0..3}.key.json!
        for i in 0..4 {
            assert!(out_dir.join(format!("keys/seed-{i}.key.json")).is_file());
        }
        // Default 4-node mode keeps allow_single_node_bootstrap = false (real 3/4 BFT)!
        let loaded_gen = load_genesis_file(&out_dir.join("genesis/genesis.json")).unwrap();
        assert!(!loaded_gen.derive_protocol_params().unwrap().allow_single_node_bootstrap);

        // Calling init-devnet with NO --manifest falls back to the pinned official mathlib-v4.36.0 hash!
        let out_dir_default = dir.join("devnet-default-manifest");
        let manifest2 = run_init_devnet_cli(&InitDevnetArgs {
            entrypoint: "seed0.devnet.lemmarium.invalid".into(),
            manifest: None,
            manifest_sha256: None,
            foundation: "mathlib-v4.36.0".into(),
            nodes: 4,
            archives: 2,
            single_node: false,
            block_time: 60,
            goals_dir: None,
            rpc_url: None,
            mathlib_mirror: None,
            no_public_relays: false,
            out: out_dir_default.clone(),
            force: false,
        })
        .expect("init-devnet without --manifest must use official pinned mathlib-v4.36.0 hash");
        assert_eq!(manifest2.seed_count, 4);
        let gen2 = load_genesis_file(&out_dir_default.join("genesis/genesis.json")).unwrap();
        assert_eq!(
            hex::encode(gen2.mathlib_manifest_sha256),
            OFFICIAL_MATHLIB_V4_36_0_MANIFEST_SHA256
        );
        let boot2 = fs::read_to_string(out_dir_default.join("genesis/bootstrap.toml")).unwrap();
        assert!(boot2.contains("https://devnet.lemmarium.org"));
        assert!(boot2.contains(DEFAULT_MATHLIB_MIRROR_URL));

        let _ = fs::remove_dir_all(&dir);
    }
}
