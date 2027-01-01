//! Multi-validator `lemmarium-genesis ceremony` spec parsing, identity resolution & orchestration.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use iroh::{EndpointId, RelayUrl};
use lemmarium_crypto::{
    AuthPubKey, DEFAULT_ENABLED_SEED_ALGS, Hash32, SeedPubKey, validate_seed_pubkey,
};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::bundles::scan_static_escapes;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::lean_canon::canonicalize_lean_source;
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{
    DevnetOverrides, GenesisConfig, GenesisGoalEntry, GenesisSeed,
};

use crate::cli_support::keys::{
    TomlValue, load_or_create_node_keys, parse_hex_bytes, parse_network_str, parse_network_u64,
    parse_prefixed_hash32, parse_toml_document, read_file_bounded, validate_bootstrap_addr_str,
};
use crate::cli_support::{KeyAlgArg, PublicOperatorIdentity};

use super::artifacts::{
    NetworkArtifactsInput, read_mathlib_manifest_hash_from_file, write_and_verify_network_artifacts,
};
use super::{CeremonyArgs, InitNetworkManifest, ResolvedNodeSummary};

const MAX_NETWORK_SPEC_BYTES: usize = 512 * 1024;
const MAX_GOALS_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_GOAL_LEAN_FILE_BYTES: usize = 256 * 1024;
const MAX_PUBKEY_JSON_BYTES: usize = 64 * 1024;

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

fn resolve_ceremony_node_identity(
    tbl: &BTreeMap<String, TomlValue>,
    ctx: &str,
    name: &str,
    spec_dir: &Path,
    keys_dir: Option<&Path>,
    generate_keys: bool,
    direct_addrs: &mut Vec<String>,
) -> Result<(AuthPubKey, SeedPubKey, EndpointId, Hash32, bool, bool), String> {
    let has_pubkey_file = tbl.contains_key("pubkey_file");
    let has_inline_keys = tbl.contains_key("auth_pubkey") || tbl.contains_key("seed_pubkey");
    if has_pubkey_file && has_inline_keys {
        return Err(format!(
            "{ctx} cannot specify both 'pubkey_file' and inline 'auth_pubkey'/'seed_pubkey'"
        ));
    }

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
        validate_seed_pubkey(&seed_pk, DEFAULT_ENABLED_SEED_ALGS)
            .map_err(|e| format!("{ctx} pubkey_file has invalid seed_pubkey: {e}"))?;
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
        if rw == [0u8; 32] {
            return Err(format!("{ctx}.reward_wallet cannot be the all-zero burn address"));
        }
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
        Ok((auth_pk, seed_pk, ep_id, rw, arch, false))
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
        validate_seed_pubkey(&seed_pk, DEFAULT_ENABLED_SEED_ALGS)
            .map_err(|e| format!("{ctx} has invalid seed_pubkey: {e}"))?;
        let ep_str = tbl
            .get("endpoint_id")
            .ok_or_else(|| format!("{ctx} missing 'endpoint_id'"))?
            .as_str(&format!("{ctx}.endpoint_id"))?;
        let ep_id: EndpointId = ep_str
            .trim()
            .parse()
            .map_err(|e| format!("{ctx} invalid endpoint_id '{ep_str}': {e}"))?;
        let rw = match tbl.get("reward_wallet") {
            Some(v) => parse_prefixed_hash32(
                v.as_str(&format!("{ctx}.reward_wallet"))?,
                &format!("{ctx}.reward_wallet"),
            )?,
            None => {
                return Err(format!(
                    "{ctx} ('{name}') missing required 'reward_wallet' (64-hex WalletId from `lemmarium-cli wallet new`)"
                ));
            }
        };
        if rw == [0u8; 32] {
            return Err(format!("{ctx}.reward_wallet cannot be the all-zero burn address"));
        }
        let arch = match tbl.get("is_archive") {
            Some(v) => v.as_bool(&format!("{ctx}.is_archive"))?,
            None => false,
        };
        Ok((auth_pk, seed_pk, ep_id, rw, arch, false))
    } else if generate_keys {
        let alg = match tbl.get("key_alg") {
            Some(v) => parse_key_alg_str(v.as_str(&format!("{ctx}.key_alg"))?, ctx)?,
            None => KeyAlgArg::Mldsa44,
        };
        let rw = match tbl.get("reward_wallet") {
            Some(v) => parse_prefixed_hash32(
                v.as_str(&format!("{ctx}.reward_wallet"))?,
                &format!("{ctx}.reward_wallet"),
            )?,
            None => {
                return Err(format!(
                    "{ctx} ('{name}') missing required 'reward_wallet' (64-hex WalletId from `lemmarium-cli wallet new`)"
                ));
            }
        };
        if rw == [0u8; 32] {
            return Err(format!("{ctx}.reward_wallet cannot be the all-zero burn address"));
        }
        let keys_root = keys_dir.ok_or_else(|| {
            "SECURITY VIOLATION: --generate-keys requires --keys-dir <DIR> outside --out".to_string()
        })?;
        let node_data_dir = keys_root.join(name);
        fs::create_dir_all(&node_data_dir).map_err(|e| {
            format!(
                "failed to create key staging dir '{}': {e}",
                node_data_dir.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(keys_root, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&node_data_dir, fs::Permissions::from_mode(0o700));
        }
        let (auth_kp, bls_sk, iroh_sk) = load_or_create_node_keys(&node_data_dir, alg)?;
        let auth_pk = auth_kp.public_key();
        let seed_pk = bls_sk.public_key();
        validate_seed_pubkey(&seed_pk, DEFAULT_ENABLED_SEED_ALGS)
            .map_err(|e| format!("{ctx} generated invalid seed_pubkey: {e}"))?;
        let arch = match tbl.get("is_archive") {
            Some(v) => v.as_bool(&format!("{ctx}.is_archive"))?,
            None => false,
        };
        Ok((auth_pk, seed_pk, iroh_sk.public(), rw, arch, true))
    } else {
        Err(format!(
            "{ctx} ('{name}') has neither 'pubkey_file' nor inline pubkeys; pass --generate-keys for Devnet/staging local key generation"
        ))
    }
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

fn parse_single_goal_table(
    tbl: &BTreeMap<String, TomlValue>,
    ctx: &str,
    base_dir: &Path,
    default_foundation: &str,
    strict_keys: bool,
    seen_goal_ids: &mut BTreeSet<String>,
) -> Result<GenesisGoalEntry, String> {
    if strict_keys {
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
        .unwrap_or(default_foundation)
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
                base_dir.join(rel)
            };
            let bytes = read_file_bounded(&path, MAX_GOAL_LEAN_FILE_BYTES, "goal statement_file")?;
            String::from_utf8(bytes)
                .map_err(|e| format!("goal statement_file {} invalid UTF-8: {e}", path.display()))?
        }
        (None, Some(v)) => v.as_str(&format!("{ctx}.statement"))?.to_string(),
        (None, None) => {
            return Err(format!(
                "{ctx} must specify either 'statement_file' or 'statement'"
            ));
        }
    };

    let canonical_src = canonicalize_lean_source(&raw_src)
        .map_err(|e| format!("{ctx} ('{goal_id}') Lean source canonicalization failed: {e}"))?;
    scan_static_escapes(&canonical_src)
        .map_err(|e| format!("{ctx} ('{goal_id}') failed static escape preflight: {e}"))?;
    if !canonical_src.contains("def GoalStatement") {
        return Err(format!(
            "{ctx} ('{goal_id}') must declare `@[expose] public def GoalStatement : Prop := ...`"
        ));
    }

    Ok(GenesisGoalEntry {
        goal_id,
        title,
        foundation,
        deps_lock: BTreeMap::new(),
        escrow_lemma,
        statement_raw_bytes: canonical_src.into_bytes(),
    })
}

fn normalize_path_for_containment(path: &Path) -> Result<PathBuf, String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to resolve current directory: {e}"))?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    let mut tail = Vec::new();
    let mut probe = normalized.as_path();
    while !probe.exists() {
        let Some(name) = probe.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = probe.parent() else {
            break;
        };
        probe = parent;
    }
    let mut base = if probe.exists() {
        fs::canonicalize(probe).unwrap_or_else(|_| probe.to_path_buf())
    } else {
        probe.to_path_buf()
    };
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    Ok(base)
}

fn scan_ceremony_out_dir_for_private_key_leaks(out_dir: &Path) -> Result<(), String> {
    if out_dir.join("nodes").exists() {
        return Err(format!(
            "SECURITY VIOLATION: private key staging directory '{}' found inside public ceremony output directory",
            out_dir.join("nodes").display()
        ));
    }
    let entries = fs::read_dir(out_dir)
        .map_err(|e| format!("failed to scan output directory '{}': {e}", out_dir.display()))?;
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.ends_with(".key.json") || name_str == "keys" {
            return Err(format!(
                "SECURITY VIOLATION: private key artifact '{}' found inside public ceremony output directory '{}'",
                name_str,
                out_dir.display()
            ));
        }
    }
    Ok(())
}

pub fn run_ceremony_cli(args: &CeremonyArgs) -> Result<InitNetworkManifest, String> {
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
        "goals_manifest",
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

    if args.generate_keys && network.is_production() {
        return Err(format!(
            "SECURITY VIOLATION: --generate-keys is strictly forbidden for {network:?} ceremonies (Devnet-only); \
             each operator must run `lemmarium-node keygen` locally and submit only their public descriptor"
        ));
    }

    let validated_keys_dir = if args.generate_keys {
        let kdir = args.keys_dir.as_deref().ok_or_else(|| {
            "SECURITY VIOLATION: --generate-keys requires explicit --keys-dir <DIR> outside --out so private keys are never written into the public ceremony directory".to_string()
        })?;
        let norm_out = normalize_path_for_containment(&args.out)?;
        let norm_keys = normalize_path_for_containment(kdir)?;
        if norm_keys.starts_with(&norm_out) || norm_out.starts_with(&norm_keys) {
            return Err(format!(
                "SECURITY VIOLATION: --keys-dir '{}' must not overlap with public ceremony --out '{}'",
                kdir.display(),
                args.out.display()
            ));
        }
        Some(kdir)
    } else {
        None
    };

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
    scan_ceremony_out_dir_for_private_key_leaks(&args.out)?;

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

    let nodes_arr = doc
        .get("nodes")
        .ok_or_else(|| "network spec missing [[nodes]] entries".to_string())?
        .as_array("nodes")?;
    if nodes_arr.is_empty() {
        return Err("network spec [[nodes]] cannot be empty".into());
    }

    let mut seen_names = BTreeSet::new();
    let mut seen_node_ids: BTreeSet<Hash32> = BTreeSet::new();
    let mut seen_seed_pubkeys: BTreeSet<(u8, Vec<u8>)> = BTreeSet::new();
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

        let (auth_pubkey, seed_pubkey, endpoint_id, reward_wallet, is_archive, generated_local_key) =
            resolve_ceremony_node_identity(
                tbl,
                &ctx,
                &name,
                spec_dir,
                validated_keys_dir,
                args.generate_keys,
                &mut direct_addrs,
            )?;

        let nid = auth_pubkey.derive_node_id();
        if !seen_node_ids.insert(nid) {
            return Err(format!(
                "duplicate node_id '{}' in [[nodes]] (at {ctx} '{name}')",
                hex::encode(nid)
            ));
        }
        if !seen_seed_pubkeys.insert((seed_pubkey.seed_alg_id, seed_pubkey.pk_bytes.clone())) {
            return Err(format!(
                "duplicate seed_pubkey in [[nodes]] (at {ctx} '{name}')"
            ));
        }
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

    seeds.sort_by_key(GenesisSeed::node_id);

    let mut goals: Vec<GenesisGoalEntry> = Vec::new();
    let mut seen_goal_ids = BTreeSet::new();

    if let Some(gm_val) = doc.get("goals_manifest") {
        let rel = gm_val.as_str("goals_manifest")?;
        let manifest_path = if Path::new(rel).is_absolute() {
            PathBuf::from(rel)
        } else {
            spec_dir.join(rel)
        };
        let manifest_dir = manifest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let raw_bytes =
            read_file_bounded(&manifest_path, MAX_GOALS_MANIFEST_BYTES, "goals_manifest")?;
        let raw_text = std::str::from_utf8(&raw_bytes).map_err(|e| {
            format!(
                "goals_manifest {} is not valid UTF-8: {e}",
                manifest_path.display()
            )
        })?;
        let mdoc = parse_toml_document(raw_text)?;
        let meta_foundation = mdoc
            .get("meta")
            .and_then(|v| v.as_table("meta").ok())
            .and_then(|t| t.get("foundation"))
            .and_then(|v| v.as_str("meta.foundation").ok())
            .unwrap_or(&initial_foundation)
            .to_string();
        if let Some(mgoals_val) = mdoc.get("goals") {
            let mgoals_arr = mgoals_val.as_array("goals_manifest.goals")?;
            for (idx, item) in mgoals_arr.iter().enumerate() {
                let ctx = format!("goals_manifest.goals[{idx}]");
                let tbl = item.as_table(&ctx)?;
                let entry = parse_single_goal_table(
                    tbl,
                    &ctx,
                    manifest_dir,
                    &meta_foundation,
                    false,
                    &mut seen_goal_ids,
                )?;
                goals.push(entry);
            }
        }
    }

    if let Some(goals_val) = doc.get("goals") {
        let goals_arr = goals_val.as_array("goals")?;
        for (idx, item) in goals_arr.iter().enumerate() {
            let ctx = format!("goals[{idx}]");
            let tbl = item.as_table(&ctx)?;
            let entry = parse_single_goal_table(
                tbl,
                &ctx,
                spec_dir,
                &initial_foundation,
                true,
                &mut seen_goal_ids,
            )?;
            goals.push(entry);
        }
    }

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
        initial_foundation,
        mathlib_manifest_sha256,
        genesis_seeds: seeds,
        genesis_goals_merkle_root,
        devnet_overrides,
    };
    genesis
        .validate_with_goals(&goals)
        .map_err(|e| format!("GenesisConfig::validate_with_goals failed: {e:?}"))?;

    let manifest = write_and_verify_network_artifacts(NetworkArtifactsInput {
        out_dir: &args.out,
        genesis: &genesis,
        goals: &goals,
        allow_public_iroh_relays,
        iroh_relays: &iroh_relays,
        mathlib_mirrors: &mathlib_mirrors,
        default_rpc_urls: &default_rpc_urls,
        node_summaries,
    })?;
    scan_ceremony_out_dir_for_private_key_leaks(&args.out)?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519, sha256};
    use std::sync::atomic::{AtomicU64, Ordering};

    static CEREMONY_SEC_CTR: AtomicU64 = AtomicU64::new(0);

    fn tmp_ceremony_sec_dir(tag: &str) -> PathBuf {
        let n = CEREMONY_SEC_CTR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_ceremony_i12_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ceremony_forbids_generate_keys_on_testnet_validates_seed_pubkey_dedups_node_id_and_scans_leaks_i12() {
        let dir = tmp_ceremony_sec_dir("checks");
        let mh = hex::encode(sha256(b"mathlib-i12"));
        let seed_hex = hex::encode(sha256(b"seed-i12"));

        // 1. Testnet MUST forbid `--generate-keys` (Devnet-only!)
        let test_spec = dir.join("testnet-genkeys.toml");
        fs::write(
            &test_spec,
            format!(
                "network = \"testnet\"\ngenesis_seed = \"sha256:{seed_hex}\"\nmathlib_manifest_sha256 = \"sha256:{mh}\"\n[[nodes]]\nname = \"t0\"\n"
            ),
        )
        .unwrap();
        let err = run_ceremony_cli(&CeremonyArgs {
            spec: test_spec,
            out: dir.join("out-testnet-genkeys"),
            generate_keys: true,
            keys_dir: Some(dir.join("ext-keys")),
            force: false,
        })
        .expect_err("testnet must forbid --generate-keys");
        assert!(err.contains("SECURITY VIOLATION"), "unexpected err: {err}");

        // 1b. Devnet `--generate-keys` without `--keys-dir` or with `--keys-dir` inside `--out` MUST fail
        let dev_gen_spec = dir.join("dev-genkeys.toml");
        fs::write(
            &dev_gen_spec,
            format!(
                "network = \"devnet\"\nmathlib_manifest_sha256 = \"sha256:{mh}\"\n[devnet_overrides]\nallow_single_node_bootstrap = true\n[[nodes]]\nname = \"d0\"\nreward_wallet = \"{}\"\n",
                "aa".repeat(32)
            ),
        )
        .unwrap();
        let no_kdir_err = run_ceremony_cli(&CeremonyArgs {
            spec: dev_gen_spec.clone(),
            out: dir.join("out-dev-no-kdir"),
            generate_keys: true,
            keys_dir: None,
            force: false,
        })
        .expect_err("devnet --generate-keys without --keys-dir must fail");
        assert!(no_kdir_err.contains("--keys-dir"), "unexpected err: {no_kdir_err}");

        let overlap_out = dir.join("out-dev-overlap");
        let overlap_err = run_ceremony_cli(&CeremonyArgs {
            spec: dev_gen_spec,
            out: overlap_out.clone(),
            generate_keys: true,
            keys_dir: Some(overlap_out.join("nested-keys")),
            force: false,
        })
        .expect_err("overlapping --keys-dir inside --out must fail");
        assert!(
            overlap_err.contains("SECURITY VIOLATION"),
            "unexpected err: {overlap_err}"
        );

        // 2. Invalid `seed_pubkey` (all-zero invalid BLS G1 point) MUST be rejected
        let kp0 = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x11; 32]).unwrap();
        let ep0 = iroh::SecretKey::from_bytes(&[0x21; 32]).public();
        let rw = "aa".repeat(32);
        let bad_seed_spec = dir.join("bad-seed.toml");
        fs::write(
            &bad_seed_spec,
            format!(
                r#"
network = "devnet"
mathlib_manifest_sha256 = "sha256:{mh}"
[devnet_overrides]
allow_single_node_bootstrap = true
[[nodes]]
name = "n0"
auth_pubkey = [1, "{auth_pk}"]
seed_pubkey = [1, "{bad_bls}"]
endpoint_id = "{ep0}"
reward_wallet = "{rw}"
"#,
                auth_pk = hex::encode(&kp0.public_key().pk_bytes),
                bad_bls = "00".repeat(48),
            ),
        )
        .unwrap();
        let bad_seed_err = run_ceremony_cli(&CeremonyArgs {
            spec: bad_seed_spec,
            out: dir.join("out-bad-seed"),
            generate_keys: false,
            keys_dir: None,
            force: false,
        })
        .expect_err("invalid seed_pubkey must be rejected");
        assert!(
            bad_seed_err.contains("invalid seed_pubkey"),
            "unexpected err: {bad_seed_err}"
        );

        // 3. Duplicate `node_id` across two `[[nodes]]` entries MUST be rejected
        let bls0 = BlsSecretKey::keygen_ietf(&[0x31; 32], b"i12-0").unwrap();
        let bls1 = BlsSecretKey::keygen_ietf(&[0x32; 32], b"i12-1").unwrap();
        let ep1 = iroh::SecretKey::from_bytes(&[0x22; 32]).public();
        let dup_spec = dir.join("dup-nid.toml");
        fs::write(
            &dup_spec,
            format!(
                r#"
network = "devnet"
mathlib_manifest_sha256 = "sha256:{mh}"
[devnet_overrides]
allow_single_node_bootstrap = true
[[nodes]]
name = "n0"
auth_pubkey = [1, "{auth_pk}"]
seed_pubkey = [1, "{bls0_pk}"]
endpoint_id = "{ep0}"
reward_wallet = "{rw}"
[[nodes]]
name = "n1"
auth_pubkey = [1, "{auth_pk}"]
seed_pubkey = [1, "{bls1_pk}"]
endpoint_id = "{ep1}"
reward_wallet = "{rw}"
"#,
                auth_pk = hex::encode(&kp0.public_key().pk_bytes),
                bls0_pk = hex::encode(&bls0.public_key().pk_bytes),
                bls1_pk = hex::encode(&bls1.public_key().pk_bytes),
            ),
        )
        .unwrap();
        let dup_err = run_ceremony_cli(&CeremonyArgs {
            spec: dup_spec,
            out: dir.join("out-dup-nid"),
            generate_keys: false,
            keys_dir: None,
            force: false,
        })
        .expect_err("duplicate node_id must be rejected");
        assert!(
            dup_err.contains("duplicate node_id"),
            "unexpected err: {dup_err}"
        );

        // 4. Pre-existing private key artifact inside `out_dir` MUST be rejected
        let leak_out = dir.join("out-leak");
        fs::create_dir_all(&leak_out).unwrap();
        fs::write(leak_out.join("leaked.key.json"), "{}").unwrap();
        let ok_spec = dir.join("ok-spec.toml");
        fs::write(
            &ok_spec,
            format!(
                r#"
network = "devnet"
mathlib_manifest_sha256 = "sha256:{mh}"
[devnet_overrides]
allow_single_node_bootstrap = true
[[nodes]]
name = "n0"
auth_pubkey = [1, "{auth_pk}"]
seed_pubkey = [1, "{bls0_pk}"]
endpoint_id = "{ep0}"
reward_wallet = "{rw}"
"#,
                auth_pk = hex::encode(&kp0.public_key().pk_bytes),
                bls0_pk = hex::encode(&bls0.public_key().pk_bytes),
            ),
        )
        .unwrap();
        let leak_err = run_ceremony_cli(&CeremonyArgs {
            spec: ok_spec,
            out: leak_out,
            generate_keys: false,
            keys_dir: None,
            force: false,
        })
        .expect_err("private key artifact in ceremony out_dir must fail leak scan");
        assert!(
            leak_err.contains("SECURITY VIOLATION"),
            "unexpected err: {leak_err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
