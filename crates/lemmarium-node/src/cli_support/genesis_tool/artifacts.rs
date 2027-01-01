//! Atomic serialization, self-verification, `SHA256SUMS.txt`, and manifest generation for
//! `genesis.cbor`, `genesis.json`, `genesis-goals.cbor.zst`, `bootstrap.toml`, and `network-manifest.json`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use lemmarium_crypto::{Hash32, sha256};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::params::{DevnetOverrides, GenesisConfig, GenesisGoalEntry};
use lemmarium_protocol::types::Network;
use serde_json::Value as JsonValue;

use crate::archive::encode_genesis_goals_zstd;
use crate::cli_support::keys::{
    load_bootstrap_config_syntax_only, load_genesis_file, load_genesis_goals_file,
    parse_prefixed_hash32, read_file_bounded,
};
use crate::cli_support::network_str;
use crate::wal::atomic_write_file;

use super::{InitNetworkManifest, ResolvedGoalSummary, ResolvedNodeSummary};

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
    // `seed0.devnet.lemmarium.org:31415`), emit ONLY those public entrypoints in `bootstrap.toml`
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

pub(super) fn read_mathlib_manifest_hash_from_file(path: &Path) -> Result<Hash32, String> {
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

pub(super) struct NetworkArtifactsInput<'a> {
    pub(super) out_dir: &'a Path,
    pub(super) genesis: &'a GenesisConfig,
    pub(super) goals: &'a [GenesisGoalEntry],
    pub(super) allow_public_iroh_relays: bool,
    pub(super) iroh_relays: &'a [String],
    pub(super) mathlib_mirrors: &'a [String],
    pub(super) default_rpc_urls: &'a [String],
    pub(super) node_summaries: Vec<ResolvedNodeSummary>,
}

/// Write `genesis.cbor`, `genesis.json`, `genesis-goals.cbor.zst`, `bootstrap.toml`,
/// `network-manifest.json`, and `SHA256SUMS.txt` atomically, then self-verify every artifact
/// via production decoders.
pub(super) fn write_and_verify_network_artifacts(
    input: NetworkArtifactsInput<'_>,
) -> Result<InitNetworkManifest, String> {
    let NetworkArtifactsInput {
        out_dir,
        genesis,
        goals,
        allow_public_iroh_relays,
        iroh_relays,
        mathlib_mirrors,
        default_rpc_urls,
        node_summaries,
    } = input;

    let genesis_cbor = genesis.encode_canonical();
    let genesis_cbor_path = out_dir.join("genesis.cbor");
    atomic_write_file(&genesis_cbor_path, &genesis_cbor)
        .map_err(|e| format!("failed to write genesis.cbor: {e}"))?;

    let genesis_json_val = serialize_genesis_json(genesis);
    let mut genesis_json_bytes = serde_json::to_vec_pretty(&genesis_json_val)
        .map_err(|e| format!("failed to serialize genesis.json: {e}"))?;
    genesis_json_bytes.push(b'\n');
    let genesis_json_path = out_dir.join("genesis.json");
    atomic_write_file(&genesis_json_path, &genesis_json_bytes)
        .map_err(|e| format!("failed to write genesis.json: {e}"))?;

    let goals_cbor = encode_cbor(&CborValue::Array(
        goals.iter().map(CanonicalCbor::to_cbor).collect(),
    ));
    let goals_zstd = encode_genesis_goals_zstd(&goals_cbor)
        .map_err(|e| format!("failed to zstd-compress genesis-goals.cbor.zst: {e}"))?;
    let goals_path = out_dir.join("genesis-goals.cbor.zst");
    atomic_write_file(&goals_path, &goals_zstd)
        .map_err(|e| format!("failed to write genesis-goals.cbor.zst: {e}"))?;

    let bootstrap_path = out_dir.join("bootstrap.toml");
    let boot_peers: Vec<&ResolvedNodeSummary> = node_summaries.iter().collect();
    write_bootstrap_toml_file(
        &bootstrap_path,
        genesis.network,
        allow_public_iroh_relays,
        iroh_relays,
        mathlib_mirrors,
        default_rpc_urls,
        &boot_peers,
    )?;

    // Self-verify EVERY generated file through the production decoders!
    let reloaded_cbor = load_genesis_file(&genesis_cbor_path)?;
    let reloaded_json = load_genesis_file(&genesis_json_path)?;
    if reloaded_cbor != *genesis || reloaded_json != *genesis {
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
        network: network_str(genesis.network).to_string(),
        initial_foundation: genesis.initial_foundation.clone(),
        genesis_hash: hex::encode(genesis.genesis_hash()),
        genesis_goals_merkle_root: hex::encode(genesis.genesis_goals_merkle_root),
        mathlib_manifest_sha256: hex::encode(genesis.mathlib_manifest_sha256),
        seed_count: genesis.genesis_seeds.len(),
        archive_seed_count,
        goal_count: goals.len(),
        artifacts: artifacts.clone(),
        nodes: node_summaries,
        goals: goal_summaries,
    };

    let manifest_path = out_dir.join("network-manifest.json");
    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| format!("failed to serialize network-manifest.json: {e}"))?;
    manifest_bytes.push(b'\n');
    atomic_write_file(&manifest_path, &manifest_bytes)
        .map_err(|e| format!("failed to write network-manifest.json: {e}"))?;

    // Emit canonical `SHA256SUMS.txt` ready for direct Cloudflare R2 upload & `lemmarium-node init` verification!
    let mut sums_txt = String::new();
    for (fname, digest) in &artifacts {
        sums_txt.push_str(&format!("{digest}  {fname}\n"));
    }
    let manifest_sha = hex::encode(sha256(&manifest_bytes));
    sums_txt.push_str(&format!("{manifest_sha}  network-manifest.json\n"));
    let sums_path = out_dir.join("SHA256SUMS.txt");
    atomic_write_file(&sums_path, sums_txt.as_bytes())
        .map_err(|e| format!("failed to write SHA256SUMS.txt: {e}"))?;

    Ok(manifest)
}
