//! Operator identity generation (`lemmarium-node keygen`) and ceremony node identity resolution.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use iroh::EndpointId;
use lemmarium_crypto::{
    AuthPubKey, Hash32, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, SeedPubKey, sha256,
};
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_node::wal::atomic_write_file;

use super::super::KeyAlgArg;
use super::super::config::{NodeHomeLayout, resolve_home_dir};
use super::super::keys::{
    TomlValue, load_or_create_node_keys, parse_hex_bytes, parse_prefixed_hash32,
    read_file_bounded, validate_bootstrap_addr_str,
};
use super::{KeygenArgs, PublicOperatorIdentity};

const MAX_PUBKEY_JSON_BYTES: usize = 64 * 1024;

pub(crate) fn run_keygen_cli(args: &KeygenArgs) -> Result<PublicOperatorIdentity, String> {
    let reward_wallet_opt = match &args.reward_wallet {
        Some(raw) => Some(parse_hash32_str(raw.trim(), "--reward-wallet")?),
        None => None,
    };
    let layout = NodeHomeLayout::from_home(resolve_home_dir(args.home.as_deref()));
    let (auth, bls, iroh_sk) = load_or_create_node_keys(&layout.home_dir, args.alg)?;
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
            layout.key_file_path().display(),
            out_p.display()
        );
    }
    println!("{pretty}");
    Ok(pub_doc)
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

/// Resolve a `[[nodes]]` entry from either an external `pubkey_file`, inline pubkeys, or
/// local `--generate-keys` CSPRNG keystore generation.
pub(super) fn resolve_ceremony_node_identity(
    tbl: &BTreeMap<String, TomlValue>,
    ctx: &str,
    name: &str,
    spec_dir: &Path,
    out_dir: &Path,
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
        Ok((auth_pk, seed_pk, ep_id, rw, arch, false))
    } else if generate_keys {
        let alg = match tbl.get("key_alg") {
            Some(v) => parse_key_alg_str(v.as_str(&format!("{ctx}.key_alg"))?, ctx)?,
            None => KeyAlgArg::Mldsa44,
        };
        let node_data_dir = out_dir.join("nodes").join(name);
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
        Ok((auth_pk, seed_pk, iroh_sk.public(), rw, arch, true))
    } else {
        Err(format!(
            "{ctx} ('{name}') has neither 'pubkey_file' nor inline pubkeys; pass --generate-keys for Devnet/Testnet local key generation"
        ))
    }
}
