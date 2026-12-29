#![forbid(unsafe_code)]

//! `lemmarium-cli`: Official Lemmarium wallet, light-client JMT stub verifier,
//! zero-trust catalog syncer (`GoalBundle` / `StubBundle`), and local admin client (`SPEC-05`).

mod catalog;
mod rpc_client;
mod wallet;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use lemmarium_crypto::{Hash32, sha256};
use lemmarium_node::archive::encode_wire_zstd;
use lemmarium_node::rpc::codec::{
    parse_block_header, parse_network, parse_smt_proof, parse_stub_leaf,
};
use lemmarium_node::rpc::strict_json::{encode_base64_standard, parse_hash32_hex, parse_u64_dec_str};
use lemmarium_protocol::bundles::{
    FreshnessStatus, LightStubResponse, StubStateStatus, check_header_freshness,
    verify_light_stub_response,
};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::lean_canon::canonicalize_lean_source;
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::types::{ContentBlobRef, GoalCloseSpec, TxEnvelope, TxPayloadHead};
use serde_json::{Value, json};

use crate::catalog::run_catalog_sync;
use crate::rpc_client::RpcClient;
use crate::wallet::{WalletKeystore, allocate_next_seq, build_signed_tx_header};

#[derive(Parser)]
#[command(
    name = "lemmarium-cli",
    version,
    about = "Lemmarium SPEC-05 wallet, light-client JMT verifier, and zero-trust catalog syncer"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Offline wallet keypair management (ML-DSA-44 default / Ed25519 compat)
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },
    /// Probe `GET /health`
    Health {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Query `lmr_getStatus`
    Status {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Query `lmr_getAccount`
    Account {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        wallet_hex: String,
    },
    /// Submit `0xF0 DEVNET_AIRDROP` (Devnet only)
    Airdrop {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        wait: bool,
    },
    /// Sign offline & submit `0x10 QED_TRANSFER`
    Transfer {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        max_fee: Option<u64>,
        #[arg(long)]
        memo: Option<u64>,
        #[arg(long)]
        wait: bool,
    },
    /// Canonicalize Lean source, sign offline, and preflight or submit `0x01 PROOF_SUBMIT`
    SubmitProof {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        module: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        foundation: Option<String>,
        #[arg(long, default_value_t = 1)]
        cu: u16,
        #[arg(long, default_value_t = 0)]
        tip: u64,
        /// Repeatable upstream module dependency lock: `--dep <MOD_NAME>=<TX_CID_HEX>`
        #[arg(long = "dep")]
        deps: Vec<String>,
        /// Optional open `goal_id` to close via `Lemmarium.GoalCheck` (requires `--target-decl`)
        #[arg(long)]
        goal_id: Option<String>,
        /// Target declaration name proving or refuting `--goal-id`
        #[arg(long)]
        target_decl: Option<String>,
        #[arg(long)]
        preflight_only: bool,
        #[arg(long)]
        wait: bool,
    },
    /// Query `lmr_getTx`
    Tx {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        tx_cid: String,
    },
    /// Query `lmr_getGoal`
    Goal {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        goal_id: String,
    },
    /// Query `lmr_getSource`
    Source {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        tx_cid: String,
        blob_index: u16,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Query `lmr_getStub` with optional full `SPEC-05 §5` 256-bit JMT light-client verification
    Stub {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        tx_cid: Option<String>,
        #[arg(long)]
        module: Option<String>,
        #[arg(long)]
        decl: Option<String>,
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        peer_rpc: Option<String>,
        #[arg(long)]
        no_stub: bool,
        #[arg(long)]
        no_proof: bool,
    },
    /// Run `SPEC-05 §4.3` Zero-Trust Local Catalog Sync (`goals + stubs` bundles -> `results` catch-up -> optional WS watch)
    SyncCatalog {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        watch: bool,
    },
    /// Talk to physically isolated `127.0.0.1` Admin RPC using `webui.token`
    Admin {
        #[arg(long, default_value = "http://127.0.0.1:8546")]
        admin_rpc: String,
        #[arg(long)]
        token_file: PathBuf,
        #[command(subcommand)]
        action: AdminAction,
    },
}

#[derive(Subcommand)]
enum WalletAction {
    Keygen {
        #[arg(long, default_value = "mldsa44")]
        alg: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        seed_hex: Option<String>,
    },
    Show {
        #[arg(long)]
        key: PathBuf,
    },
}

#[derive(Subcommand)]
enum AdminAction {
    Info,
    Peers,
    ExportBundle { kind: String },
    SealSectors,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(val) => {
            println!("{}", serde_json::to_string_pretty(&val).unwrap());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<Value, String> {
    match cli.command {
        Commands::Wallet { action } => match action {
            WalletAction::Keygen { alg, out, seed_hex } => {
                let seed_opt = match seed_hex {
                    Some(sh) => {
                        let b = hex::decode(sh.trim()).map_err(|e| format!("bad seed_hex: {e}"))?;
                        if b.len() != 32 {
                            return Err("seed_hex must be 64 hex chars (32 bytes)".into());
                        }
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&b);
                        Some(arr)
                    }
                    None => None,
                };
                let (ks, _) = WalletKeystore::generate(&alg, seed_opt)?;
                ks.save_restricted(&out)?;
                Ok(json!({
                    "saved_to": out.display().to_string(),
                    "alg": ks.alg,
                    "alg_id": ks.alg_id,
                    "wallet_id": ks.wallet_id,
                }))
            }
            WalletAction::Show { key } => {
                let (ks, kp) = WalletKeystore::load(&key)?;
                Ok(json!({
                    "alg": ks.alg,
                    "alg_id": ks.alg_id,
                    "wallet_id": ks.wallet_id,
                    "node_id": hex::encode(kp.node_id()),
                    "pubkey_bytes": kp.public_key().pk_bytes.len(),
                }))
            }
        },
        Commands::Health { rpc } => {
            let client = RpcClient::new(&rpc);
            let (status, val) = client.get_health().await?;
            Ok(json!({ "http_status": status, "health": val }))
        }
        Commands::Status { rpc } => {
            let client = RpcClient::new(&rpc);
            client.call("lmr_getStatus", json!({})).await
        }
        Commands::Account { rpc, wallet_hex } => {
            let client = RpcClient::new(&rpc);
            client
                .call("lmr_getAccount", json!({ "wallet": wallet_hex }))
                .await
        }
        Commands::Airdrop { rpc, key, to, wait } => {
            let (_, kp) = WalletKeystore::load(&key)?;
            let client = RpcClient::new(&rpc);
            let recipient = match to {
                Some(h) => parse_hex32(&h, "to")?,
                None => kp.wallet_id(),
            };
            let (net, ctx, block_ref, seq, pubkey_cached, _transfer_fee, _foundations) =
                fetch_submit_context(&client, &kp.wallet_id()).await?;
            let hdr = build_signed_tx_header(
                &kp,
                net,
                ctx,
                seq,
                block_ref,
                pubkey_cached,
                TxPayloadHead::DevnetAirdrop { recipient },
            )?;
            let env = TxEnvelope {
                header: hdr,
                blobs: Vec::new(),
            };
            let env_b64 = encode_base64_standard(&env.encode_canonical());
            let mut out = client
                .call("lmr_sendTx", json!({ "envelope_b64": env_b64 }))
                .await?;
            if wait && let Some(cid) = out.get("tx_cid").and_then(Value::as_str) {
                let term = client.wait_for_tx_terminal(cid).await?;
                out["terminal"] = term;
            }
            Ok(out)
        }
        Commands::Transfer {
            rpc,
            key,
            to,
            amount,
            max_fee,
            memo,
            wait,
        } => {
            let (_, kp) = WalletKeystore::load(&key)?;
            let client = RpcClient::new(&rpc);
            let to_wallet = parse_hex32(&to, "to")?;
            let (net, ctx, block_ref, seq, pubkey_cached, transfer_fee, _foundations) =
                fetch_submit_context(&client, &kp.wallet_id()).await?;
            let hdr = build_signed_tx_header(
                &kp,
                net,
                ctx,
                seq,
                block_ref,
                pubkey_cached,
                TxPayloadHead::QedTransfer {
                    to_wallet,
                    amount_lemma: amount,
                    max_fee_lemma: max_fee.unwrap_or(transfer_fee.saturating_mul(2)),
                    memo_opt: memo,
                },
            )?;
            let env = TxEnvelope {
                header: hdr,
                blobs: Vec::new(),
            };
            let env_b64 = encode_base64_standard(&env.encode_canonical());
            let mut out = client
                .call("lmr_sendTx", json!({ "envelope_b64": env_b64 }))
                .await?;
            if wait && let Some(cid) = out.get("tx_cid").and_then(Value::as_str) {
                let term = client.wait_for_tx_terminal(cid).await?;
                out["terminal"] = term;
            }
            Ok(out)
        }
        Commands::SubmitProof {
            rpc,
            key,
            module,
            file,
            foundation,
            cu,
            tip,
            deps,
            goal_id,
            target_decl,
            preflight_only,
            wait,
        } => {
            let (_, kp) = WalletKeystore::load(&key)?;
            let mut deps_lock = BTreeMap::new();
            for entry in deps {
                let (m, cid_hex) = entry
                    .split_once('=')
                    .ok_or_else(|| format!("--dep must be '<MOD_NAME>=<TX_CID_HEX>', got '{entry}'"))?;
                let cid = parse_hash32_hex(&Value::String(cid_hex.to_string()), "--dep tx_cid")
                    .map_err(|e| e.message)?;
                deps_lock.insert(m.to_string(), cid);
            }
            let goal_close_pair = match (goal_id, target_decl) {
                (Some(gid), Some(decl)) => Some((gid, decl)),
                (None, None) => None,
                _ => {
                    return Err(
                        "--goal-id and --target-decl must either both be provided or both omitted"
                            .into(),
                    );
                }
            };
            let raw_src = fs::read_to_string(&file)
                .map_err(|e| format!("failed to read '{}': {e}", file.display()))?;
            let canon = canonicalize_lean_source(&raw_src)
                .map_err(|e| format!("SPEC-02 §1 canonicalization failed: {e}"))?;
            let canon_bytes = canon.as_bytes();
            let blob_zstd = encode_wire_zstd(canon_bytes).map_err(|e| e.to_string())?;
            let croot = chunk_root(canon_bytes).map_err(|e| e.to_string())?;
            let bref = ContentBlobRef {
                role: 1,
                cid: sha256(canon_bytes),
                raw_bytes: canon_bytes.len() as u32,
                chunk_root: croot,
            };

            let client = RpcClient::new(&rpc);
            let goal_close = match goal_close_pair {
                Some((gid, decl)) => {
                    let ginfo = client.call("lmr_getGoal", json!({ "goal_id": gid })).await?;
                    let reopen_epoch = ginfo["goal_leaf"]["reopen_epoch"]
                        .as_u64()
                        .unwrap_or(0) as u32;
                    Some(GoalCloseSpec {
                        goal_id: gid,
                        reopen_epoch,
                        target_decl: decl,
                        commit_salt_opt: None,
                    })
                }
                None => None,
            };
            let (net, ctx, block_ref, seq, pubkey_cached, _transfer_fee, foundations) =
                fetch_submit_context(&client, &kp.wallet_id()).await?;
            let chosen_foundation = foundation
                .or_else(|| foundations.into_iter().next())
                .ok_or("no active foundation reported by node")?;

            let hdr = build_signed_tx_header(
                &kp,
                net,
                ctx,
                seq,
                block_ref,
                pubkey_cached,
                TxPayloadHead::ProofSubmit {
                    module_name: module,
                    foundation: chosen_foundation,
                    compute_units: cu,
                    priority_tip_lemma: tip,
                    deps_lock,
                    tags: Vec::new(),
                    goal_close,
                    content_manifest: vec![bref],
                },
            )?;
            let env = TxEnvelope {
                header: hdr,
                blobs: vec![blob_zstd],
            };
            let env_b64 = encode_base64_standard(&env.encode_canonical());
            if preflight_only {
                return client
                    .call("lmr_preflightTx", json!({ "envelope_b64": env_b64 }))
                    .await;
            }
            let mut out = client
                .call("lmr_sendTx", json!({ "envelope_b64": env_b64 }))
                .await?;
            if wait && let Some(cid) = out.get("tx_cid").and_then(Value::as_str) {
                let term = client.wait_for_tx_terminal(cid).await?;
                out["terminal"] = term;
            }
            Ok(out)
        }
        Commands::Tx { rpc, tx_cid } => {
            let client = RpcClient::new(&rpc);
            client.call("lmr_getTx", json!({ "tx_cid": tx_cid })).await
        }
        Commands::Goal { rpc, goal_id } => {
            let client = RpcClient::new(&rpc);
            client
                .call("lmr_getGoal", json!({ "goal_id": goal_id }))
                .await
        }
        Commands::Source {
            rpc,
            tx_cid,
            blob_index,
            out,
        } => {
            let client = RpcClient::new(&rpc);
            let res = client
                .call(
                    "lmr_getSource",
                    json!({ "tx_cid": tx_cid, "blob_index": blob_index }),
                )
                .await?;
            if let (Some(path), Some(src)) = (out, res.get("source_utf8").and_then(Value::as_str)) {
                fs::write(&path, src.as_bytes()).map_err(|e| e.to_string())?;
            }
            Ok(res)
        }
        Commands::Stub {
            rpc,
            tx_cid,
            module,
            decl,
            verify,
            peer_rpc,
            no_stub,
            no_proof,
        } => {
            let client = RpcClient::new(&rpc);
            let mut params = serde_json::Map::new();
            if let Some(c) = tx_cid {
                params.insert("tx_cid".into(), Value::String(c));
            }
            if let Some(m) = module {
                params.insert("module_name".into(), Value::String(m));
            }
            if let Some(d) = decl {
                params.insert("decl_fqn".into(), Value::String(d));
            }
            params.insert("include_stub".into(), Value::Bool(!no_stub));
            params.insert("include_proof".into(), Value::Bool(!no_proof));

            let mut resp = client.call("lmr_getStub", Value::Object(params)).await?;
            if verify {
                let verification = run_light_stub_verification(
                    &client,
                    peer_rpc.as_deref(),
                    &resp,
                    !no_stub,
                )
                .await?;
                resp["light_client_verification"] = verification;
            }
            Ok(resp)
        }
        Commands::SyncCatalog { rpc, out, watch } => {
            let client = RpcClient::new(&rpc);
            let rep = run_catalog_sync(&client, &out, watch).await?;
            Ok(json!({
                "catalog_dir": out.display().to_string(),
                "cold_boot_height": rep.cold_boot_height.map(|h| h.to_string()),
                "goals_verified": rep.goals_verified,
                "stubs_verified": rep.stubs_verified,
                "blocks_applied": rep.blocks_applied.to_string(),
                "synced_height": rep.synced_height.to_string(),
            }))
        }
        Commands::Admin {
            admin_rpc,
            token_file,
            action,
        } => {
            let token = fs::read_to_string(&token_file)
                .map_err(|e| format!("failed to read token file '{}': {e}", token_file.display()))?;
            let client = RpcClient::new(&admin_rpc);
            match action {
                AdminAction::Info => client.admin_call(&token, "admin_getNodeInfo", json!({})).await,
                AdminAction::Peers => client.admin_call(&token, "admin_getPeers", json!({})).await,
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
            }
        }
    }
}

fn parse_hex32(s: &str, field: &str) -> Result<Hash32, String> {
    parse_hash32_hex(&Value::String(s.to_string()), field).map_err(|e| e.message)
}

async fn fetch_submit_context(
    client: &RpcClient,
    wallet_id: &Hash32,
) -> Result<(lemmarium_protocol::types::Network, Hash32, u64, u64, bool, u64, Vec<String>), String> {
    let status = client.call("lmr_getStatus", json!({})).await?;
    let chain = status
        .get("chain")
        .and_then(Value::as_object)
        .ok_or("missing chain in lmr_getStatus")?;
    let fees = status
        .get("fees")
        .and_then(Value::as_object)
        .ok_or("missing fees in lmr_getStatus")?;
    let net = parse_network(chain.get("network").ok_or("network")?, "network")
        .map_err(|e| e.message)?;
    let ctx = parse_hash32_hex(
        chain
            .get("chain_context_hash")
            .ok_or("chain_context_hash")?,
        "chain_context_hash",
    )
    .map_err(|e| e.message)?;
    let block_ref = parse_u64_dec_str(
        chain
            .get("recommended_block_ref")
            .ok_or("recommended_block_ref")?,
        "recommended_block_ref",
    )
    .map_err(|e| e.message)?;
    let transfer_fee = parse_u64_dec_str(
        fees.get("transfer_fee").ok_or("transfer_fee")?,
        "transfer_fee",
    )
    .map_err(|e| e.message)?;
    let foundations: Vec<String> = chain
        .get("active_foundations")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();

    let acc = client
        .call("lmr_getAccount", json!({ "wallet": hex::encode(wallet_id) }))
        .await?;
    let base_seq = parse_u64_dec_str(acc.get("base_seq").ok_or("base_seq")?, "base_seq")
        .map_err(|e| e.message)?;
    let bitmap = parse_u64_dec_str(
        acc.get("seq_bitmap_u64").ok_or("seq_bitmap_u64")?,
        "seq_bitmap_u64",
    )
    .map_err(|e| e.message)?;
    let pubkey_cached = acc
        .get("pubkey_cached")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let pending_seqs: Vec<u64> = acc
        .get("pending_seqs")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                .collect()
        })
        .unwrap_or_default();
    let seq = allocate_next_seq(base_seq, bitmap, &pending_seqs)?;
    Ok((net, ctx, block_ref, seq, pubkey_cached, transfer_fee, foundations))
}

async fn run_light_stub_verification(
    client: &RpcClient,
    peer_rpc_opt: Option<&str>,
    stub_resp: &Value,
    verify_body: bool,
) -> Result<Value, String> {
    let at_height = parse_u64_dec_str(
        stub_resp.get("at_height").ok_or("missing at_height")?,
        "at_height",
    )
    .map_err(|e| e.message)?;
    if at_height == 0 {
        return Err("cannot run JMT header verification at height 0 (no finalized blocks yet)".into());
    }
    let blocks_res = client
        .call(
            "lmr_getBlocks",
            json!({ "from_height": at_height.to_string(), "count": 1, "detail": "headers" }),
        )
        .await?;
    let hdr_val = blocks_res
        .get("blocks")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|b| b.get("header"))
        .ok_or_else(|| format!("BlockHeader #{at_height} unavailable"))?;
    let header = parse_block_header(hdr_val).map_err(|e| e.message)?;

    let peer_tip_opt = if let Some(peer_url) = peer_rpc_opt {
        let pc = RpcClient::new(peer_url);
        let st = pc.call("lmr_getStatus", json!({})).await?;
        st.get("chain")
            .and_then(|c| c.get("latest_height"))
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u64>().ok())
    } else {
        None
    };

    let now_utc = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let freshness = check_header_freshness(&header, now_utc, 60, peer_tip_opt);
    let freshness_banner = match &freshness {
        FreshnessStatus::Fresh => format!("Verified fresh at Block #{at_height}"),
        FreshnessStatus::StaleHeader { reason } => reason.clone(),
        FreshnessStatus::UnconfirmedFreshness { at_height: h } => {
            format!("Verified as of Block #{h} (freshness unconfirmed)")
        }
    };

    let claimed_str = stub_resp
        .get("state_status")
        .and_then(Value::as_str)
        .ok_or("missing state_status")?;
    let claimed_status = match claimed_str {
        "REVOKED" => StubStateStatus::Revoked,
        "TAINTED" => StubStateStatus::Tainted,
        "HEALED" => StubStateStatus::Healed,
        "FINALIZED" => StubStateStatus::Finalized,
        "PRECONFIRMED" => StubStateStatus::Preconfirmed,
        "UNKNOWN" => StubStateStatus::Unknown,
        other => return Err(format!("unknown state_status '{other}'")),
    };

    let Some(tx_cid_val) = stub_resp.get("tx_cid_opt").filter(|v| !v.is_null()) else {
        return Ok(json!({
            "verified": true,
            "status": claimed_str,
            "at_height": at_height.to_string(),
            "freshness_banner": freshness_banner,
            "note": "name lock absent on-chain",
        }));
    };
    let tx_cid = parse_hash32_hex(tx_cid_val, "tx_cid_opt").map_err(|e| e.message)?;

    let stub_leaf_opt = match stub_resp.get("stub_leaf_opt") {
        Some(v) if !v.is_null() => Some(parse_stub_leaf(v).map_err(|e| e.message)?),
        _ => None,
    };
    let patch_stub_leaf_opt = match stub_resp.get("patch_stub_leaf_opt") {
        Some(v) if !v.is_null() => Some(parse_stub_leaf(v).map_err(|e| e.message)?),
        _ => None,
    };
    let active_patch_cid_opt = match stub_resp.get("active_patch_cid_opt") {
        Some(v) if !v.is_null() => {
            Some(parse_hash32_hex(v, "active_patch_cid_opt").map_err(|e| e.message)?)
        }
        _ => None,
    };
    let da_confirmed_block_opt = match stub_resp.get("da_confirmed_block_opt") {
        Some(v) if !v.is_null() => {
            Some(parse_u64_dec_str(v, "da_confirmed_block_opt").map_err(|e| e.message)?)
        }
        _ => None,
    };
    let smt_proof_opt = match stub_resp.get("smt_proof_opt") {
        Some(v) if !v.is_null() => Some(parse_smt_proof(v).map_err(|e| e.message)?),
        _ => None,
    };
    let patch_smt_proof_opt = match stub_resp.get("patch_smt_proof_opt") {
        Some(v) if !v.is_null() => Some(parse_smt_proof(v).map_err(|e| e.message)?),
        _ => None,
    };
    let da_smt_proof_opt = match stub_resp.get("da_smt_proof_opt") {
        Some(v) if !v.is_null() => Some(parse_smt_proof(v).map_err(|e| e.message)?),
        _ => None,
    };
    let stub_lean_bytes_opt = stub_resp
        .get("stub_lean_utf8_opt")
        .and_then(Value::as_str)
        .map(str::as_bytes);

    let outcome = verify_light_stub_response(
        &header,
        &LightStubResponse {
            tx_cid,
            claimed_status,
            stub_leaf_opt: stub_leaf_opt.as_ref(),
            stub_lean_utf8_opt: stub_lean_bytes_opt,
            active_patch_cid_opt,
            patch_stub_leaf_opt: patch_stub_leaf_opt.as_ref(),
            da_confirmed_block_opt,
            smt_proof_opt: smt_proof_opt.as_ref(),
            patch_smt_proof_opt: patch_smt_proof_opt.as_ref(),
            da_smt_proof_opt: da_smt_proof_opt.as_ref(),
            preconfirm_record_opt: None,
        },
        verify_body,
        None,
    )
    .map_err(|e| format!("SPEC-05 §5 light-client JMT verification FAILED: {e}"))?;

    Ok(json!({
        "verified": true,
        "status": outcome.status.as_str(),
        "tx_cid": hex::encode(outcome.tx_cid),
        "effective_cid": hex::encode(outcome.effective_cid),
        "at_height": outcome.at_height.to_string(),
        "da_confirmed_block_opt": outcome.da_confirmed_block_opt.map(|h| h.to_string()),
        "freshness_banner": freshness_banner,
    }))
}
