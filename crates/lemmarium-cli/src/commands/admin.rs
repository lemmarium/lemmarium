//! Loopback Operator Admin RPC commands (`admin`) and restricted `node.key.json` loader.

use std::fs;
use std::path::{Path, PathBuf};

use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44};
use lemmarium_common::fs_utils::{verify_restricted_file_permissions, zeroize_bytes};
use lemmarium_common::strict_json::parse_hash32_str;
use serde_json::{Value, json};

use crate::rpc_client::RpcClient;
use crate::verify_helpers::validate_loopback_admin_url;
use crate::wallet::zeroize_string;
use crate::{AdminAction, Commands};

/// Resolve `--token-file` or auto-discover a local node `webui.token` from standard paths.
pub(super) fn resolve_admin_token_file(opt: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = opt {
        return Ok(p);
    }
    if let Ok(env_p) = std::env::var("LEMMARIUM_ADMIN_TOKEN_FILE")
        && !env_p.trim().is_empty()
    {
        return Ok(PathBuf::from(env_p.trim()));
    }
    let mut candidates = Vec::new();
    if let Ok(env_home) = std::env::var("LEMMARIUM_HOME")
        && !env_home.trim().is_empty()
    {
        candidates.push(PathBuf::from(env_home.trim()).join("data").join("webui.token"));
    }
    candidates.push(PathBuf::from("/var/lib/lemmarium/data/webui.token"));
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        candidates.push(
            PathBuf::from(&home)
                .join(".lemmarium")
                .join("node")
                .join("data")
                .join("webui.token"),
        );
        candidates.push(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("lemmarium")
                .join("data")
                .join("webui.token"),
        );
    }
    candidates.push(PathBuf::from("./lemmarium-home/data/webui.token"));
    candidates.push(PathBuf::from("./lemmarium-data/webui.token"));
    for cand in &candidates {
        if fs::symlink_metadata(cand).is_ok() {
            return Ok(cand.clone());
        }
    }
    let searched: Vec<String> = candidates
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    Err(format!(
        "could not auto-detect local node webui.token (checked: {}); pass --token-file <PATH>",
        searched.join(", ")
    ))
}

/// Securely call loopback `admin_signNodeRegister` (`R2C-10`: validates loopback URL and `0600`
/// token permissions before reading `webui.token`, and zeroizes token immediately after).
pub(super) async fn call_admin_sign_register(
    admin_rpc: &str,
    token_file_opt: Option<PathBuf>,
    funder_wallet: String,
    reward_wallet: String,
    is_archive: Option<bool>,
) -> Result<Value, String> {
    validate_loopback_admin_url(admin_rpc)?;
    let token_file = resolve_admin_token_file(token_file_opt)?;
    verify_restricted_file_permissions(&token_file)?;
    let mut token = fs::read_to_string(&token_file)
        .map_err(|e| format!("failed to read token file '{}': {e}", token_file.display()))?;
    let client = RpcClient::new(admin_rpc);
    let mut p = serde_json::Map::new();
    p.insert("funder_wallet".into(), Value::String(funder_wallet));
    p.insert("reward_wallet".into(), Value::String(reward_wallet));
    if let Some(a) = is_archive {
        p.insert("is_archive".into(), Value::Bool(a));
    }
    let res = client
        .admin_call(&token, "admin_signNodeRegister", Value::Object(p))
        .await;
    zeroize_string(&mut token);
    res
}

pub(super) async fn execute_admin_command(command: Commands) -> Result<Value, String> {
    match command {
        Commands::Admin {
            admin_rpc,
            token_file,
            action,
        } => {
            // P3C-07 & R2C-10: Reject non-loopback URL and verify restricted file permissions BEFORE reading `webui.token`,
            // then immediately zeroize `token` in RAM after the call!
            validate_loopback_admin_url(&admin_rpc)?;
            let token_file = resolve_admin_token_file(token_file)?;
            verify_restricted_file_permissions(&token_file)?;
            let mut token = fs::read_to_string(&token_file)
                .map_err(|e| format!("failed to read token file '{}': {e}", token_file.display()))?;
            let client = RpcClient::new(&admin_rpc);
            let res = match action {
                AdminAction::Info => {
                    client
                        .admin_call(&token, "admin_getNodeInfo", json!({}))
                        .await
                }
                AdminAction::Peers => {
                    client.admin_call(&token, "admin_getPeers", json!({})).await
                }
                AdminAction::ExportBundle { kind } => {
                    client
                        .admin_call(&token, "admin_exportBundle", json!({ "kind": kind }))
                        .await
                }
                AdminAction::SealSectors => {
                    client
                        .admin_call(&token, "admin_sealSectors", json!({}))
                        .await
                }
                AdminAction::SignRegister {
                    funder,
                    reward_wallet,
                    archive,
                    kernel_stack,
                    foundations,
                    out,
                } => {
                    let mut p = serde_json::Map::new();
                    p.insert("funder_wallet".into(), Value::String(funder));
                    p.insert("reward_wallet".into(), Value::String(reward_wallet));
                    if let Some(a) = archive {
                        p.insert("is_archive".into(), Value::Bool(a));
                    }
                    if let Some(ks) = kernel_stack {
                        p.insert("kernel_stack".into(), Value::String(ks));
                    }
                    if !foundations.is_empty() {
                        p.insert(
                            "supported_foundations".into(),
                            Value::Array(foundations.into_iter().map(Value::String).collect()),
                        );
                    }
                    let resp = client
                        .admin_call(&token, "admin_signNodeRegister", Value::Object(p))
                        .await?;
                    if let Some(out_path) = out {
                        let pretty = serde_json::to_vec_pretty(&resp).map_err(|e| e.to_string())?;
                        fs::write(&out_path, pretty).map_err(|e| {
                            format!("failed to write reg-spec '{}': {e}", out_path.display())
                        })?;
                    }
                    Ok(resp)
                }
                AdminAction::Leave => {
                    client
                        .admin_call(&token, "admin_nodeLeave", json!({}))
                        .await
                }
                AdminAction::Heartbeat { archive } => {
                    let params = match archive {
                        Some(a) => json!({ "is_archive": a }),
                        None => json!({}),
                    };
                    client
                        .admin_call(&token, "admin_nodeHeartbeat", params)
                        .await
                }
            };
            zeroize_string(&mut token);
            res
        }
        _ => unreachable!("dispatched by commands::execute"),
    }
}

/// Load a restricted `node.key.json` (`0600`, non-symlink) for local `node-bond --node-key`,
/// zeroizing all secret seed buffers immediately after deriving `(AuthKeypair, BlsSecretKey)`.
pub(super) fn load_node_key_pair_restricted(path: &Path) -> Result<(AuthKeypair, BlsSecretKey), String> {
    #[derive(serde::Deserialize)]
    struct NodeKeyJson {
        version: u8,
        alg: String,
        alg_id: u8,
        auth_seed_hex: String,
        bls_seed_hex: String,
        node_id: String,
    }
    verify_restricted_file_permissions(path)?;
    let mut raw = fs::read(path)
        .map_err(|e| format!("failed to read node key '{}': {e}", path.display()))?;
    let parsed_res: Result<NodeKeyJson, String> = serde_json::from_slice(&raw)
        .map_err(|e| format!("invalid node key JSON '{}': {e}", path.display()));
    zeroize_bytes(&mut raw);
    let mut nk = parsed_res?;
    if nk.version != 1 {
        zeroize_string(&mut nk.auth_seed_hex);
        zeroize_string(&mut nk.bls_seed_hex);
        return Err(format!("unsupported node key version {}", nk.version));
    }
    let expected_alg = match nk.alg_id {
        SIG_ALG_ML_DSA_44 => "mldsa44",
        SIG_ALG_ED25519 => "ed25519",
        other => {
            zeroize_string(&mut nk.auth_seed_hex);
            zeroize_string(&mut nk.bls_seed_hex);
            return Err(format!("unsupported node key alg_id {other}"));
        }
    };
    if nk.alg != expected_alg {
        zeroize_string(&mut nk.auth_seed_hex);
        zeroize_string(&mut nk.bls_seed_hex);
        return Err(format!(
            "corrupted node key '{}': alg '{}' does not match alg_id {}",
            path.display(),
            nk.alg,
            nk.alg_id
        ));
    }
    let auth_seed_res = parse_hash32_str(nk.auth_seed_hex.trim(), "auth_seed_hex");
    let bls_seed_res = parse_hash32_str(nk.bls_seed_hex.trim(), "bls_seed_hex");
    zeroize_string(&mut nk.auth_seed_hex);
    zeroize_string(&mut nk.bls_seed_hex);
    let mut auth_seed = auth_seed_res?;
    let mut bls_seed = match bls_seed_res {
        Ok(s) => s,
        Err(e) => {
            zeroize_bytes(&mut auth_seed);
            return Err(e);
        }
    };
    let auth_res = AuthKeypair::from_seed(nk.alg_id, &auth_seed).map_err(|e| e.to_string());
    let bls_res =
        BlsSecretKey::keygen_ietf(&bls_seed, b"lemmarium-node-bls").map_err(|e| e.to_string());
    zeroize_bytes(&mut auth_seed);
    zeroize_bytes(&mut bls_seed);
    let auth = auth_res?;
    let bls = bls_res?;
    if hex::encode(auth.public_key().derive_node_id()) != nk.node_id {
        return Err(format!("corrupted node key '{}': node_id mismatch", path.display()));
    }
    Ok((auth, bls))
}
