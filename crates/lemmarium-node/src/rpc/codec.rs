//! `SPEC-05 §2.2` Strict Named-JSON Codecs for all Lemmarium Protocol Structures.
//!
//! Conventions enforced 100%:
//! - `u64` / `Lemma` / `UnixSec` -> canonical decimal string without leading zeros
//! - `Hash32` / `WalletId` / `NodeId` / raw bytes -> lowercase hex without `0x`
//! - `AuthPubKey` / `AuthSig` / `SeedPubKey` / `SeedReveal` -> `{"alg_id": u8, "bytes_hex": "..."}`
//! - `TxPayloadHead` -> internally-tagged `{"type": "<snake_case>", ...}`
//! - `Option<T>` -> explicit JSON `null` when `None`

use std::collections::BTreeMap;

use lemmarium_crypto::{AuthPubKey, AuthSig, Hash32, SeedPubKey, SeedReveal};
use lemmarium_protocol::bundles::{GoalBundleManifest, StubBundleManifest};
use lemmarium_protocol::merkle::SmtProof;
use lemmarium_protocol::snapshot::StateSnapshotManifest;
use lemmarium_protocol::state_leaves::{
    CaseLeaf, CommitLeaf, DirectCloseRef, GasSingletonLeaf, GoalLeaf, PayoutPlanLeaf, RouteLeaf,
    StubLeaf,
};
use lemmarium_protocol::state_view::StateTreeId;
use lemmarium_protocol::types::{
    ArchiveSealCommitment, BlockBody, BlockHeader, CommitteeAttestation, CommitteeOutcome,
    CommitteeOutcomeCert, ContentBlobRef, DoubleSignReport, ExportedDecl, FinalityCert,
    GoalCloseSpec, Network, NodeHeartbeatUpdate, NodeRegisterSpec, ReviewCert, ReviewRuling,
    SubgoalHeadSpec, TxExecutionRecord, TxHeader, TxPayloadHead, Vote,
};
use serde_json::{Map, Value, json};

use crate::archive::decode_wire_zstd;
use crate::bundles::BundleManifest;
use crate::rpc::error::RpcError;
use crate::rpc::strict_json::{
    deny_unknown_keys, parse_hash32_hex, parse_hash32_str, parse_hex_lower_bytes, parse_u8_int,
    parse_u16_int, parse_u32_int, parse_u64_dec_str, req_bool, req_field, req_str,
};

#[inline]
pub fn hex32(h: &Hash32) -> String {
    hex::encode(h)
}

#[inline]
pub fn u64_str(n: u64) -> String {
    n.to_string()
}

pub fn network_to_str(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Devnet => "devnet",
    }
}

pub fn parse_network(val: &Value, field: &str) -> Result<Network, RpcError> {
    if let Some(s) = val.as_str() {
        match s {
            "mainnet" | "MAINNET" => Ok(Network::Mainnet),
            "testnet" | "TESTNET" => Ok(Network::Testnet),
            "devnet" | "DEVNET" => Ok(Network::Devnet),
            _ => Err(RpcError::invalid_params(format!(
                "invalid network string '{s}' in '{field}'"
            ))),
        }
    } else if let Some(n) = val.as_u64() {
        Network::try_from(n as u8)
            .map_err(|_| RpcError::invalid_params(format!("invalid network id {n} in '{field}'")))
    } else {
        Err(RpcError::invalid_params(format!(
            "field '{field}' must be network name or id (1|2|3)"
        )))
    }
}

// ---------------------------------------------------------------------------
// Crypto-agile tagged objects (`{"alg_id": u8, "bytes_hex": "..."}`)
// ---------------------------------------------------------------------------

fn tagged_bytes_to_json(alg_id: u8, bytes: &[u8]) -> Value {
    json!({ "alg_id": alg_id, "bytes_hex": hex::encode(bytes) })
}

fn parse_tagged_bytes(val: &Value, field: &str) -> Result<(u8, Vec<u8>), RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params(format!("'{field}' must be an object")))?;
    deny_unknown_keys(obj, &["alg_id", "bytes_hex"])?;
    let alg_id = parse_u8_int(req_field(obj, "alg_id")?, "alg_id")?;
    let bytes = parse_hex_lower_bytes(req_field(obj, "bytes_hex")?, "bytes_hex")?;
    Ok((alg_id, bytes))
}

pub fn auth_pubkey_to_json(pk: &AuthPubKey) -> Value {
    tagged_bytes_to_json(pk.alg_id, &pk.pk_bytes)
}

pub fn parse_auth_pubkey(val: &Value, field: &str) -> Result<AuthPubKey, RpcError> {
    let (alg_id, pk_bytes) = parse_tagged_bytes(val, field)?;
    AuthPubKey::new(alg_id, pk_bytes)
        .map_err(|e| RpcError::invalid_params(format!("invalid '{field}': {e}")))
}

pub fn auth_sig_to_json(sig: &AuthSig) -> Value {
    tagged_bytes_to_json(sig.alg_id, &sig.sig_bytes)
}

pub fn parse_auth_sig(val: &Value, field: &str) -> Result<AuthSig, RpcError> {
    let (alg_id, sig_bytes) = parse_tagged_bytes(val, field)?;
    AuthSig::new(alg_id, sig_bytes)
        .map_err(|e| RpcError::invalid_params(format!("invalid '{field}': {e}")))
}

pub fn seed_pubkey_to_json(pk: &SeedPubKey) -> Value {
    tagged_bytes_to_json(pk.seed_alg_id, &pk.pk_bytes)
}

pub fn parse_seed_pubkey(val: &Value, field: &str) -> Result<SeedPubKey, RpcError> {
    let (seed_alg_id, pk_bytes) = parse_tagged_bytes(val, field)?;
    SeedPubKey::new(seed_alg_id, pk_bytes)
        .map_err(|e| RpcError::invalid_params(format!("invalid '{field}': {e}")))
}

pub fn seed_reveal_to_json(r: &SeedReveal) -> Value {
    tagged_bytes_to_json(r.seed_alg_id, &r.sig_bytes)
}

pub fn parse_seed_reveal(val: &Value, field: &str) -> Result<SeedReveal, RpcError> {
    let (seed_alg_id, sig_bytes) = parse_tagged_bytes(val, field)?;
    SeedReveal::new(seed_alg_id, sig_bytes)
        .map_err(|e| RpcError::invalid_params(format!("invalid '{field}': {e}")))
}

// ---------------------------------------------------------------------------
// TxHeader & TxPayloadHead (all 10 variants, internally tagged)
// ---------------------------------------------------------------------------

pub fn content_blob_ref_to_json(b: &ContentBlobRef) -> Value {
    json!({
        "role": b.role,
        "cid": hex32(&b.cid),
        "raw_bytes": b.raw_bytes,
        "chunk_root": hex32(&b.chunk_root),
    })
}

pub fn parse_content_blob_ref(val: &Value) -> Result<ContentBlobRef, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("ContentBlobRef must be an object"))?;
    deny_unknown_keys(obj, &["role", "cid", "raw_bytes", "chunk_root"])?;
    let role = parse_u8_int(req_field(obj, "role")?, "role")?;
    if !(1..=6).contains(&role) {
        return Err(RpcError::invalid_params("ContentBlobRef role must be 1..=6"));
    }
    let raw_bytes = parse_u32_int(req_field(obj, "raw_bytes")?, "raw_bytes")?;
    if raw_bytes == 0 {
        return Err(RpcError::invalid_params("ContentBlobRef raw_bytes must be >= 1"));
    }
    Ok(ContentBlobRef {
        role,
        cid: parse_hash32_hex(req_field(obj, "cid")?, "cid")?,
        raw_bytes,
        chunk_root: parse_hash32_hex(req_field(obj, "chunk_root")?, "chunk_root")?,
    })
}

fn parse_deps_lock(val: &Value) -> Result<BTreeMap<String, Hash32>, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("deps_lock must be an object"))?;
    let mut map = BTreeMap::new();
    for (k, v) in obj {
        map.insert(k.clone(), parse_hash32_hex(v, k)?);
    }
    Ok(map)
}

fn deps_lock_to_json(deps: &BTreeMap<String, Hash32>) -> Value {
    let mut m = Map::new();
    for (k, v) in deps {
        m.insert(k.clone(), Value::String(hex32(v)));
    }
    Value::Object(m)
}

fn parse_string_array(val: &Value, field: &str) -> Result<Vec<String>, RpcError> {
    let arr = val
        .as_array()
        .ok_or_else(|| RpcError::invalid_params(format!("'{field}' must be an array")))?;
    arr.iter()
        .map(|v| {
            v.as_str()
                .map(ToString::to_string)
                .ok_or_else(|| RpcError::invalid_params(format!("'{field}' entries must be strings")))
        })
        .collect()
}

fn parse_u32_array(val: &Value, field: &str) -> Result<Vec<u32>, RpcError> {
    let arr = val
        .as_array()
        .ok_or_else(|| RpcError::invalid_params(format!("'{field}' must be an array")))?;
    arr.iter().map(|v| parse_u32_int(v, field)).collect()
}

fn parse_content_manifest(val: &Value) -> Result<Vec<ContentBlobRef>, RpcError> {
    let arr = val
        .as_array()
        .ok_or_else(|| RpcError::invalid_params("content_manifest must be an array"))?;
    arr.iter().map(parse_content_blob_ref).collect()
}

pub fn tx_payload_head_to_json(p: &TxPayloadHead) -> Value {
    match p {
        TxPayloadHead::ProofSubmit {
            module_name,
            foundation,
            compute_units,
            priority_tip_lemma,
            deps_lock,
            tags,
            goal_close,
            content_manifest,
        } => json!({
            "type": "proof_submit",
            "module_name": module_name,
            "foundation": foundation,
            "compute_units": compute_units,
            "priority_tip_lemma": u64_str(*priority_tip_lemma),
            "deps_lock": deps_lock_to_json(deps_lock),
            "tags": tags,
            "goal_close": goal_close.as_ref().map(|gc| json!({
                "goal_id": gc.goal_id,
                "reopen_epoch": gc.reopen_epoch,
                "target_decl": gc.target_decl,
                "commit_salt_opt": gc.commit_salt_opt.as_ref().map(hex32),
            })),
            "content_manifest": content_manifest.iter().map(content_blob_ref_to_json).collect::<Vec<_>>(),
        }),
        TxPayloadHead::ProofChallenge {
            challenge_kind,
            target_tx_cid,
            foundation,
            max_bond_lemma,
            max_fee_lemma,
            content_manifest,
        } => json!({
            "type": "proof_challenge",
            "challenge_kind": challenge_kind,
            "target_tx_cid": hex32(target_tx_cid),
            "foundation": foundation,
            "max_bond_lemma": u64_str(*max_bond_lemma),
            "max_fee_lemma": u64_str(*max_fee_lemma),
            "content_manifest": content_manifest.iter().map(content_blob_ref_to_json).collect::<Vec<_>>(),
        }),
        TxPayloadHead::ProofPatch {
            target_tx_cid,
            foundation,
            compute_units,
            priority_tip_lemma,
            deps_lock,
            content_manifest,
        } => json!({
            "type": "proof_patch",
            "target_tx_cid": hex32(target_tx_cid),
            "foundation": foundation,
            "compute_units": compute_units,
            "priority_tip_lemma": u64_str(*priority_tip_lemma),
            "deps_lock": deps_lock_to_json(deps_lock),
            "content_manifest": content_manifest.iter().map(content_blob_ref_to_json).collect::<Vec<_>>(),
        }),
        TxPayloadHead::QedTransfer {
            to_wallet,
            amount_lemma,
            max_fee_lemma,
            memo_opt,
        } => json!({
            "type": "qed_transfer",
            "to_wallet": hex32(to_wallet),
            "amount_lemma": u64_str(*amount_lemma),
            "max_fee_lemma": u64_str(*max_fee_lemma),
            "memo_opt": memo_opt.map(u64_str),
        }),
        TxPayloadHead::NodeBond {
            node_id,
            amount_lemma,
            max_fee_lemma,
            register_opt,
        } => json!({
            "type": "node_bond",
            "node_id": hex32(node_id),
            "amount_lemma": u64_str(*amount_lemma),
            "max_fee_lemma": u64_str(*max_fee_lemma),
            "register_opt": register_opt.as_ref().map(|r| json!({
                "auth_pubkey": auth_pubkey_to_json(&r.auth_pubkey),
                "seed_pubkey": seed_pubkey_to_json(&r.seed_pubkey),
                "seed_pop_sig": seed_reveal_to_json(&r.seed_pop_sig),
                "reward_wallet": hex32(&r.reward_wallet),
                "is_archive": r.is_archive,
                "kernel_stack": r.kernel_stack,
                "supported_foundations_sorted": r.supported_foundations_sorted,
                "supported_features_sorted": r.supported_features_sorted,
                "node_sig": auth_sig_to_json(&r.node_sig),
            })),
        }),
        TxPayloadHead::GoalCreate {
            goal_id,
            title,
            foundation,
            deps_lock,
            compute_units,
            priority_tip_lemma,
            initial_escrow_lemma,
            content_manifest,
        } => json!({
            "type": "goal_create",
            "goal_id": goal_id,
            "title": title,
            "foundation": foundation,
            "deps_lock": deps_lock_to_json(deps_lock),
            "compute_units": compute_units,
            "priority_tip_lemma": u64_str(*priority_tip_lemma),
            "initial_escrow_lemma": u64_str(*initial_escrow_lemma),
            "content_manifest": content_manifest.iter().map(content_blob_ref_to_json).collect::<Vec<_>>(),
        }),
        TxPayloadHead::GoalSponsor {
            goal_id,
            amount_lemma,
            max_fee_lemma,
        } => json!({
            "type": "goal_sponsor",
            "goal_id": goal_id,
            "amount_lemma": u64_str(*amount_lemma),
            "max_fee_lemma": u64_str(*max_fee_lemma),
        }),
        TxPayloadHead::GoalDecompose {
            parent_goal_id,
            foundation,
            bridge_weight_bps,
            subgoals,
            sincerity_deposit_lemma,
            compute_units,
            priority_tip_lemma,
            deps_lock,
            content_manifest,
        } => json!({
            "type": "goal_decompose",
            "parent_goal_id": parent_goal_id,
            "foundation": foundation,
            "bridge_weight_bps": bridge_weight_bps,
            "subgoals": subgoals.iter().map(|s| json!({
                "goal_id": s.goal_id,
                "weight_bps": s.weight_bps,
            })).collect::<Vec<_>>(),
            "sincerity_deposit_lemma": u64_str(*sincerity_deposit_lemma),
            "compute_units": compute_units,
            "priority_tip_lemma": u64_str(*priority_tip_lemma),
            "deps_lock": deps_lock_to_json(deps_lock),
            "content_manifest": content_manifest.iter().map(content_blob_ref_to_json).collect::<Vec<_>>(),
        }),
        TxPayloadHead::GoalCommit {
            goal_id,
            reopen_epoch,
            commit_hash,
            window_blocks,
            max_deposit_lemma,
            max_fee_lemma,
        } => json!({
            "type": "goal_commit",
            "goal_id": goal_id,
            "reopen_epoch": reopen_epoch,
            "commit_hash": hex32(commit_hash),
            "window_blocks": u64_str(*window_blocks),
            "max_deposit_lemma": u64_str(*max_deposit_lemma),
            "max_fee_lemma": u64_str(*max_fee_lemma),
        }),
        TxPayloadHead::DevnetAirdrop { recipient } => json!({
            "type": "devnet_airdrop",
            "recipient": hex32(recipient),
        }),
    }
}

pub fn parse_tx_payload_head(val: &Value) -> Result<TxPayloadHead, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("payload_head must be a JSON object"))?;
    let ty = req_str(obj, "type")?;
    match ty {
        "proof_submit" => {
            deny_unknown_keys(
                obj,
                &[
                    "type",
                    "module_name",
                    "foundation",
                    "compute_units",
                    "priority_tip_lemma",
                    "deps_lock",
                    "tags",
                    "goal_close",
                    "content_manifest",
                ],
            )?;
            let goal_close = match req_field(obj, "goal_close")? {
                Value::Null => None,
                v => {
                    let g = v
                        .as_object()
                        .ok_or_else(|| RpcError::invalid_params("goal_close must be object|null"))?;
                    deny_unknown_keys(
                        g,
                        &["goal_id", "reopen_epoch", "target_decl", "commit_salt_opt"],
                    )?;
                    let commit_salt_opt = match req_field(g, "commit_salt_opt")? {
                        Value::Null => None,
                        sv => Some(parse_hash32_hex(sv, "commit_salt_opt")?),
                    };
                    Some(GoalCloseSpec {
                        goal_id: req_str(g, "goal_id")?.to_string(),
                        reopen_epoch: parse_u32_int(req_field(g, "reopen_epoch")?, "reopen_epoch")?,
                        target_decl: req_str(g, "target_decl")?.to_string(),
                        commit_salt_opt,
                    })
                }
            };
            Ok(TxPayloadHead::ProofSubmit {
                module_name: req_str(obj, "module_name")?.to_string(),
                foundation: req_str(obj, "foundation")?.to_string(),
                compute_units: parse_u16_int(req_field(obj, "compute_units")?, "compute_units")?,
                priority_tip_lemma: parse_u64_dec_str(
                    req_field(obj, "priority_tip_lemma")?,
                    "priority_tip_lemma",
                )?,
                deps_lock: parse_deps_lock(req_field(obj, "deps_lock")?)?,
                tags: parse_string_array(req_field(obj, "tags")?, "tags")?,
                goal_close,
                content_manifest: parse_content_manifest(req_field(obj, "content_manifest")?)?,
            })
        }
        "proof_challenge" => {
            deny_unknown_keys(
                obj,
                &[
                    "type",
                    "challenge_kind",
                    "target_tx_cid",
                    "foundation",
                    "max_bond_lemma",
                    "max_fee_lemma",
                    "content_manifest",
                ],
            )?;
            Ok(TxPayloadHead::ProofChallenge {
                challenge_kind: parse_u8_int(req_field(obj, "challenge_kind")?, "challenge_kind")?,
                target_tx_cid: parse_hash32_hex(req_field(obj, "target_tx_cid")?, "target_tx_cid")?,
                foundation: req_str(obj, "foundation")?.to_string(),
                max_bond_lemma: parse_u64_dec_str(
                    req_field(obj, "max_bond_lemma")?,
                    "max_bond_lemma",
                )?,
                max_fee_lemma: parse_u64_dec_str(
                    req_field(obj, "max_fee_lemma")?,
                    "max_fee_lemma",
                )?,
                content_manifest: parse_content_manifest(req_field(obj, "content_manifest")?)?,
            })
        }
        "proof_patch" => {
            deny_unknown_keys(
                obj,
                &[
                    "type",
                    "target_tx_cid",
                    "foundation",
                    "compute_units",
                    "priority_tip_lemma",
                    "deps_lock",
                    "content_manifest",
                ],
            )?;
            Ok(TxPayloadHead::ProofPatch {
                target_tx_cid: parse_hash32_hex(req_field(obj, "target_tx_cid")?, "target_tx_cid")?,
                foundation: req_str(obj, "foundation")?.to_string(),
                compute_units: parse_u16_int(req_field(obj, "compute_units")?, "compute_units")?,
                priority_tip_lemma: parse_u64_dec_str(
                    req_field(obj, "priority_tip_lemma")?,
                    "priority_tip_lemma",
                )?,
                deps_lock: parse_deps_lock(req_field(obj, "deps_lock")?)?,
                content_manifest: parse_content_manifest(req_field(obj, "content_manifest")?)?,
            })
        }
        "qed_transfer" => {
            deny_unknown_keys(
                obj,
                &["type", "to_wallet", "amount_lemma", "max_fee_lemma", "memo_opt"],
            )?;
            let memo_opt = match req_field(obj, "memo_opt")? {
                Value::Null => None,
                v => Some(parse_u64_dec_str(v, "memo_opt")?),
            };
            Ok(TxPayloadHead::QedTransfer {
                to_wallet: parse_hash32_hex(req_field(obj, "to_wallet")?, "to_wallet")?,
                amount_lemma: parse_u64_dec_str(req_field(obj, "amount_lemma")?, "amount_lemma")?,
                max_fee_lemma: parse_u64_dec_str(
                    req_field(obj, "max_fee_lemma")?,
                    "max_fee_lemma",
                )?,
                memo_opt,
            })
        }
        "node_bond" => {
            deny_unknown_keys(
                obj,
                &["type", "node_id", "amount_lemma", "max_fee_lemma", "register_opt"],
            )?;
            let register_opt = match req_field(obj, "register_opt")? {
                Value::Null => None,
                v => {
                    let r = v.as_object().ok_or_else(|| {
                        RpcError::invalid_params("register_opt must be object|null")
                    })?;
                    deny_unknown_keys(
                        r,
                        &[
                            "auth_pubkey",
                            "seed_pubkey",
                            "seed_pop_sig",
                            "reward_wallet",
                            "is_archive",
                            "kernel_stack",
                            "supported_foundations_sorted",
                            "supported_features_sorted",
                            "node_sig",
                        ],
                    )?;
                    Some(NodeRegisterSpec {
                        auth_pubkey: parse_auth_pubkey(req_field(r, "auth_pubkey")?, "auth_pubkey")?,
                        seed_pubkey: parse_seed_pubkey(req_field(r, "seed_pubkey")?, "seed_pubkey")?,
                        seed_pop_sig: parse_seed_reveal(
                            req_field(r, "seed_pop_sig")?,
                            "seed_pop_sig",
                        )?,
                        reward_wallet: parse_hash32_hex(
                            req_field(r, "reward_wallet")?,
                            "reward_wallet",
                        )?,
                        is_archive: req_bool(r, "is_archive")?,
                        kernel_stack: req_str(r, "kernel_stack")?.to_string(),
                        supported_foundations_sorted: parse_string_array(
                            req_field(r, "supported_foundations_sorted")?,
                            "supported_foundations_sorted",
                        )?,
                        supported_features_sorted: parse_u32_array(
                            req_field(r, "supported_features_sorted")?,
                            "supported_features_sorted",
                        )?,
                        node_sig: parse_auth_sig(req_field(r, "node_sig")?, "node_sig")?,
                    })
                }
            };
            Ok(TxPayloadHead::NodeBond {
                node_id: parse_hash32_hex(req_field(obj, "node_id")?, "node_id")?,
                amount_lemma: parse_u64_dec_str(req_field(obj, "amount_lemma")?, "amount_lemma")?,
                max_fee_lemma: parse_u64_dec_str(
                    req_field(obj, "max_fee_lemma")?,
                    "max_fee_lemma",
                )?,
                register_opt,
            })
        }
        "goal_create" => {
            deny_unknown_keys(
                obj,
                &[
                    "type",
                    "goal_id",
                    "title",
                    "foundation",
                    "deps_lock",
                    "compute_units",
                    "priority_tip_lemma",
                    "initial_escrow_lemma",
                    "content_manifest",
                ],
            )?;
            Ok(TxPayloadHead::GoalCreate {
                goal_id: req_str(obj, "goal_id")?.to_string(),
                title: req_str(obj, "title")?.to_string(),
                foundation: req_str(obj, "foundation")?.to_string(),
                deps_lock: parse_deps_lock(req_field(obj, "deps_lock")?)?,
                compute_units: parse_u16_int(req_field(obj, "compute_units")?, "compute_units")?,
                priority_tip_lemma: parse_u64_dec_str(
                    req_field(obj, "priority_tip_lemma")?,
                    "priority_tip_lemma",
                )?,
                initial_escrow_lemma: parse_u64_dec_str(
                    req_field(obj, "initial_escrow_lemma")?,
                    "initial_escrow_lemma",
                )?,
                content_manifest: parse_content_manifest(req_field(obj, "content_manifest")?)?,
            })
        }
        "goal_sponsor" => {
            deny_unknown_keys(obj, &["type", "goal_id", "amount_lemma", "max_fee_lemma"])?;
            Ok(TxPayloadHead::GoalSponsor {
                goal_id: req_str(obj, "goal_id")?.to_string(),
                amount_lemma: parse_u64_dec_str(req_field(obj, "amount_lemma")?, "amount_lemma")?,
                max_fee_lemma: parse_u64_dec_str(
                    req_field(obj, "max_fee_lemma")?,
                    "max_fee_lemma",
                )?,
            })
        }
        "goal_decompose" => {
            deny_unknown_keys(
                obj,
                &[
                    "type",
                    "parent_goal_id",
                    "foundation",
                    "bridge_weight_bps",
                    "subgoals",
                    "sincerity_deposit_lemma",
                    "compute_units",
                    "priority_tip_lemma",
                    "deps_lock",
                    "content_manifest",
                ],
            )?;
            let subs_arr = req_field(obj, "subgoals")?
                .as_array()
                .ok_or_else(|| RpcError::invalid_params("subgoals must be an array"))?;
            let mut subgoals = Vec::with_capacity(subs_arr.len());
            for s in subs_arr {
                let so = s
                    .as_object()
                    .ok_or_else(|| RpcError::invalid_params("subgoal entry must be an object"))?;
                deny_unknown_keys(so, &["goal_id", "weight_bps"])?;
                subgoals.push(SubgoalHeadSpec {
                    goal_id: req_str(so, "goal_id")?.to_string(),
                    weight_bps: parse_u16_int(req_field(so, "weight_bps")?, "weight_bps")?,
                });
            }
            Ok(TxPayloadHead::GoalDecompose {
                parent_goal_id: req_str(obj, "parent_goal_id")?.to_string(),
                foundation: req_str(obj, "foundation")?.to_string(),
                bridge_weight_bps: parse_u16_int(
                    req_field(obj, "bridge_weight_bps")?,
                    "bridge_weight_bps",
                )?,
                subgoals,
                sincerity_deposit_lemma: parse_u64_dec_str(
                    req_field(obj, "sincerity_deposit_lemma")?,
                    "sincerity_deposit_lemma",
                )?,
                compute_units: parse_u16_int(req_field(obj, "compute_units")?, "compute_units")?,
                priority_tip_lemma: parse_u64_dec_str(
                    req_field(obj, "priority_tip_lemma")?,
                    "priority_tip_lemma",
                )?,
                deps_lock: parse_deps_lock(req_field(obj, "deps_lock")?)?,
                content_manifest: parse_content_manifest(req_field(obj, "content_manifest")?)?,
            })
        }
        "goal_commit" => {
            deny_unknown_keys(
                obj,
                &[
                    "type",
                    "goal_id",
                    "reopen_epoch",
                    "commit_hash",
                    "window_blocks",
                    "max_deposit_lemma",
                    "max_fee_lemma",
                ],
            )?;
            Ok(TxPayloadHead::GoalCommit {
                goal_id: req_str(obj, "goal_id")?.to_string(),
                reopen_epoch: parse_u32_int(req_field(obj, "reopen_epoch")?, "reopen_epoch")?,
                commit_hash: parse_hash32_hex(req_field(obj, "commit_hash")?, "commit_hash")?,
                window_blocks: parse_u64_dec_str(
                    req_field(obj, "window_blocks")?,
                    "window_blocks",
                )?,
                max_deposit_lemma: parse_u64_dec_str(
                    req_field(obj, "max_deposit_lemma")?,
                    "max_deposit_lemma",
                )?,
                max_fee_lemma: parse_u64_dec_str(
                    req_field(obj, "max_fee_lemma")?,
                    "max_fee_lemma",
                )?,
            })
        }
        "devnet_airdrop" => {
            deny_unknown_keys(obj, &["type", "recipient"])?;
            Ok(TxPayloadHead::DevnetAirdrop {
                recipient: parse_hash32_hex(req_field(obj, "recipient")?, "recipient")?,
            })
        }
        other => Err(RpcError::invalid_params(format!(
            "unknown TxPayloadHead type '{other}'"
        ))),
    }
}

pub fn tx_header_to_json(h: &TxHeader) -> Value {
    json!({
        "version": h.version,
        "network": network_to_str(h.network),
        "chain_context_hash": hex32(&h.chain_context_hash),
        "sender": hex32(&h.sender),
        "sender_pubkey_opt": h.sender_pubkey_opt.as_ref().map(auth_pubkey_to_json),
        "seq_num": u64_str(h.seq_num),
        "block_ref": u64_str(h.block_ref),
        "payload_head": tx_payload_head_to_json(&h.payload_head),
        "sig": auth_sig_to_json(&h.sig),
    })
}

pub fn parse_tx_header(val: &Value, allow_null_sig: bool) -> Result<TxHeader, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("header must be a JSON object"))?;
    deny_unknown_keys(
        obj,
        &[
            "version",
            "network",
            "chain_context_hash",
            "sender",
            "sender_pubkey_opt",
            "seq_num",
            "block_ref",
            "payload_head",
            "sig",
        ],
    )?;
    let version = parse_u8_int(req_field(obj, "version")?, "version")?;
    let network = parse_network(req_field(obj, "network")?, "network")?;
    let chain_context_hash =
        parse_hash32_hex(req_field(obj, "chain_context_hash")?, "chain_context_hash")?;
    let sender = parse_hash32_hex(req_field(obj, "sender")?, "sender")?;
    let sender_pubkey_opt = match req_field(obj, "sender_pubkey_opt")? {
        Value::Null => None,
        v => Some(parse_auth_pubkey(v, "sender_pubkey_opt")?),
    };
    let seq_num = parse_u64_dec_str(req_field(obj, "seq_num")?, "seq_num")?;
    let block_ref = parse_u64_dec_str(req_field(obj, "block_ref")?, "block_ref")?;
    let payload_head = parse_tx_payload_head(req_field(obj, "payload_head")?)?;
    let sig = match obj.get("sig") {
        Some(Value::Null) | None if allow_null_sig => AuthSig {
            alg_id: lemmarium_crypto::SIG_ALG_ED25519,
            sig_bytes: vec![0u8; lemmarium_crypto::ED25519_SIG_LEN],
        },
        Some(v) => parse_auth_sig(v, "sig")?,
        None => return Err(RpcError::invalid_params("missing required field 'sig'")),
    };
    Ok(TxHeader {
        version,
        network,
        chain_context_hash,
        sender,
        sender_pubkey_opt,
        seq_num,
        block_ref,
        payload_head,
        sig,
    })
}

// ---------------------------------------------------------------------------
// BlockHeader, BlockBody, FinalityCert, TxExecutionRecord
// ---------------------------------------------------------------------------

pub fn block_header_to_json(h: &BlockHeader) -> Value {
    json!({
        "genesis_hash": hex32(&h.genesis_hash),
        "block_height": u64_str(h.block_height),
        "prev_block_hash": hex32(&h.prev_block_hash),
        "orig_proposer_id": hex32(&h.orig_proposer_id),
        "orig_round": h.orig_round,
        "timestamp_utc": u64_str(h.timestamp_utc),
        "body_hash": hex32(&h.body_hash),
        "proposer_bls_reveal": seed_reveal_to_json(&h.proposer_bls_reveal),
        "roster_merkle_root": hex32(&h.roster_merkle_root),
        "stubs_merkle_root": hex32(&h.stubs_merkle_root),
        "goals_state_merkle_root": hex32(&h.goals_state_merkle_root),
        "gas_state_merkle_root": hex32(&h.gas_state_merkle_root),
        "next_block_seed": hex32(&h.next_block_seed),
        "next_base_rate": u64_str(h.next_base_rate),
        "next_ema_base_rate": u64_str(h.next_ema_base_rate),
        "next_transfer_fee_lemma": u64_str(h.next_transfer_fee_lemma),
    })
}

pub fn parse_block_header(val: &Value) -> Result<BlockHeader, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("BlockHeader must be a JSON object"))?;
    deny_unknown_keys(
        obj,
        &[
            "genesis_hash",
            "block_height",
            "prev_block_hash",
            "orig_proposer_id",
            "orig_round",
            "timestamp_utc",
            "body_hash",
            "proposer_bls_reveal",
            "roster_merkle_root",
            "stubs_merkle_root",
            "goals_state_merkle_root",
            "gas_state_merkle_root",
            "next_block_seed",
            "next_base_rate",
            "next_ema_base_rate",
            "next_transfer_fee_lemma",
        ],
    )?;
    Ok(BlockHeader {
        genesis_hash: parse_hash32_hex(req_field(obj, "genesis_hash")?, "genesis_hash")?,
        block_height: parse_u64_dec_str(req_field(obj, "block_height")?, "block_height")?,
        prev_block_hash: parse_hash32_hex(req_field(obj, "prev_block_hash")?, "prev_block_hash")?,
        orig_proposer_id: parse_hash32_hex(
            req_field(obj, "orig_proposer_id")?,
            "orig_proposer_id",
        )?,
        orig_round: parse_u32_int(req_field(obj, "orig_round")?, "orig_round")?,
        timestamp_utc: parse_u64_dec_str(req_field(obj, "timestamp_utc")?, "timestamp_utc")?,
        body_hash: parse_hash32_hex(req_field(obj, "body_hash")?, "body_hash")?,
        proposer_bls_reveal: parse_seed_reveal(
            req_field(obj, "proposer_bls_reveal")?,
            "proposer_bls_reveal",
        )?,
        roster_merkle_root: parse_hash32_hex(
            req_field(obj, "roster_merkle_root")?,
            "roster_merkle_root",
        )?,
        stubs_merkle_root: parse_hash32_hex(
            req_field(obj, "stubs_merkle_root")?,
            "stubs_merkle_root",
        )?,
        goals_state_merkle_root: parse_hash32_hex(
            req_field(obj, "goals_state_merkle_root")?,
            "goals_state_merkle_root",
        )?,
        gas_state_merkle_root: parse_hash32_hex(
            req_field(obj, "gas_state_merkle_root")?,
            "gas_state_merkle_root",
        )?,
        next_block_seed: parse_hash32_hex(req_field(obj, "next_block_seed")?, "next_block_seed")?,
        next_base_rate: parse_u64_dec_str(req_field(obj, "next_base_rate")?, "next_base_rate")?,
        next_ema_base_rate: parse_u64_dec_str(
            req_field(obj, "next_ema_base_rate")?,
            "next_ema_base_rate",
        )?,
        next_transfer_fee_lemma: parse_u64_dec_str(
            req_field(obj, "next_transfer_fee_lemma")?,
            "next_transfer_fee_lemma",
        )?,
    })
}

pub fn finality_cert_to_json(fc: &FinalityCert) -> Value {
    json!({
        "round": fc.round,
        "precommits": fc.precommits.iter().map(|(nid, sig)| json!({
            "witness_id": hex32(nid),
            "sig": auth_sig_to_json(sig),
        })).collect::<Vec<_>>(),
    })
}

pub fn vote_to_json(v: &Vote) -> Value {
    json!({
        "block_height": u64_str(v.block_height),
        "round": v.round,
        "header_hash_opt": v.header_hash_opt.as_ref().map(hex32),
        "witness_id": hex32(&v.witness_id),
        "sig": auth_sig_to_json(&v.sig),
    })
}

pub fn review_ruling_to_json(r: &ReviewRuling) -> Value {
    json!({
        "case_id": hex32(&r.case_id),
        "panel_height": u64_str(r.panel_height),
        "panel_epoch": r.panel_epoch,
        "target_tx_cid": hex32(&r.target_tx_cid),
        "verdict": r.verdict,
        "offending_nodes": r.offending_nodes.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn review_cert_to_json(rc: &ReviewCert) -> Value {
    json!({
        "ruling": review_ruling_to_json(&rc.ruling),
        "votes": rc.votes.iter().map(|(nid, sig)| json!({
            "reviewer_node_id": hex32(nid),
            "sig": auth_sig_to_json(sig),
        })).collect::<Vec<_>>(),
    })
}

pub fn double_sign_report_to_json(ds: &DoubleSignReport) -> Value {
    json!({
        "witness_id": hex32(&ds.witness_id),
        "block_height": u64_str(ds.block_height),
        "round": ds.round,
        "step": ds.step,
        "vote_a": vote_to_json(&ds.vote_a),
        "vote_b": vote_to_json(&ds.vote_b),
        "whistleblower_node_id": hex32(&ds.whistleblower_node_id),
        "whistleblower_sig": auth_sig_to_json(&ds.whistleblower_sig),
    })
}

pub fn seal_commitment_to_json(sc: &ArchiveSealCommitment) -> Value {
    json!({
        "sealed_sectors": u64_str(sc.sealed_sectors),
        "replica_super_root": hex32(&sc.replica_super_root),
    })
}

pub fn node_heartbeat_update_to_json(u: &NodeHeartbeatUpdate) -> Value {
    json!({
        "node_id": hex32(&u.node_id),
        "is_archive": u.is_archive,
        "supported_foundations": u.supported_foundations,
        "supported_features": u.supported_features,
        "seal_commitment_opt": u.seal_commitment_opt.as_ref().map(seal_commitment_to_json),
    })
}

pub fn block_body_to_json(b: &BlockBody) -> Value {
    json!({
        "filed_disputes": b.filed_disputes.iter().map(tx_header_to_json).collect::<Vec<_>>(),
        "resolved_disputes": b.resolved_disputes.iter().map(review_cert_to_json).collect::<Vec<_>>(),
        "double_sign_slashes": b.double_sign_slashes.iter().map(double_sign_report_to_json).collect::<Vec<_>>(),
        "ledger_txs": b.ledger_txs.iter().map(tx_header_to_json).collect::<Vec<_>>(),
        "executed_tx_refs": b.executed_tx_refs.iter().map(|(cid, ch)| json!({
            "tx_cid": hex32(cid),
            "cert_hash": hex32(ch),
        })).collect::<Vec<_>>(),
        "da_confirmed_txs": b.da_confirmed_txs.iter().map(hex32).collect::<Vec<_>>(),
        "node_updates": b.node_updates.iter().map(node_heartbeat_update_to_json).collect::<Vec<_>>(),
        "dropped_nodes": b.dropped_nodes.iter().map(|(nid, r)| json!({
            "node_id": hex32(nid),
            "reason": r,
        })).collect::<Vec<_>>(),
        "passed_archive_nodes": b.passed_archive_nodes.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn exported_decl_to_json(d: &ExportedDecl) -> Value {
    json!({
        "name": d.name,
        "kind": d.kind,
        "type_hash": hex32(&d.type_hash),
    })
}

pub fn committee_outcome_to_json(o: &CommitteeOutcome) -> Value {
    json!({
        "tx_cid": hex32(&o.tx_cid),
        "block_ref": u64_str(o.block_ref),
        "verdict_kind": o.verdict_kind,
        "reject_kind": o.reject_kind,
        "verdict_hash": hex32(&o.verdict_hash),
        "stub_cid": o.stub_cid.as_ref().map(hex32),
        "goal_match": o.goal_match,
        "matched_decl": o.matched_decl,
        "used_dep_cids": o.used_dep_cids.iter().map(hex32).collect::<Vec<_>>(),
        "transitive_axioms": o.transitive_axioms,
        "exported_decls": o.exported_decls.iter().map(exported_decl_to_json).collect::<Vec<_>>(),
    })
}

pub fn committee_attestation_to_json(a: &CommitteeAttestation) -> Value {
    json!({
        "checker_node_id": hex32(&a.checker_node_id),
        "nonce": hex32(&a.nonce),
        "heartbeats_raw": u64_str(a.heartbeats_raw),
        "sig": auth_sig_to_json(&a.sig),
    })
}

pub fn committee_outcome_cert_to_json(c: &CommitteeOutcomeCert) -> Value {
    json!({
        "attempt": c.attempt,
        "outcome": committee_outcome_to_json(&c.outcome),
        "attestations": c.attestations.iter().map(committee_attestation_to_json).collect::<Vec<_>>(),
    })
}

pub fn tx_execution_record_to_json(r: &TxExecutionRecord) -> Value {
    let stub_lean_utf8_opt = r
        .stub_lean_zstd
        .as_deref()
        .and_then(|z| decode_wire_zstd(z, 65_536).ok())
        .and_then(|b| String::from_utf8(b).ok());
    let goal_statements_utf8: Vec<String> = r
        .goal_statements_zstd
        .iter()
        .filter_map(|z| decode_wire_zstd(z, 131_072).ok())
        .filter_map(|b| String::from_utf8(b).ok())
        .collect();
    json!({
        "tx_cid": hex32(&r.tx_header.tx_cid()),
        "tx_header": tx_header_to_json(&r.tx_header),
        "outcome_cert": committee_outcome_cert_to_json(&r.outcome_cert),
        "stub_lean_utf8_opt": stub_lean_utf8_opt,
        "goal_statements_utf8": goal_statements_utf8,
    })
}

// ---------------------------------------------------------------------------
// State Leaves, SmtProof, StateDeltas, and Bundle Manifests
// ---------------------------------------------------------------------------

pub fn stub_leaf_to_json(l: &StubLeaf) -> Value {
    json!({
        "tx_kind": l.tx_kind,
        "status": l.status,
        "foundation": l.foundation,
        "stub_cid_opt": l.stub_cid_opt.as_ref().map(hex32),
        "exported_decls_hash": hex32(&l.exported_decls_hash),
        "used_dep_cids_sorted": l.used_dep_cids_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "taint_reasons_sorted": l.taint_reasons_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "active_patch_cid_opt": l.active_patch_cid_opt.as_ref().map(hex32),
        "orig_revoked": l.orig_revoked,
        "sender": hex32(&l.sender),
        "cu_declared": l.cu_declared,
        "signers_sorted": l.signers_sorted.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn parse_stub_leaf(val: &Value) -> Result<StubLeaf, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("StubLeaf must be a JSON object"))?;
    deny_unknown_keys(
        obj,
        &[
            "tx_kind",
            "status",
            "foundation",
            "stub_cid_opt",
            "exported_decls_hash",
            "used_dep_cids_sorted",
            "taint_reasons_sorted",
            "active_patch_cid_opt",
            "orig_revoked",
            "sender",
            "cu_declared",
            "signers_sorted",
        ],
    )?;
    let parse_h32_arr = |k: &str| -> Result<Vec<Hash32>, RpcError> {
        let arr = req_field(obj, k)?
            .as_array()
            .ok_or_else(|| RpcError::invalid_params(format!("'{k}' must be an array")))?;
        arr.iter().map(|v| parse_hash32_hex(v, k)).collect()
    };
    let stub_cid_opt = match req_field(obj, "stub_cid_opt")? {
        Value::Null => None,
        v => Some(parse_hash32_hex(v, "stub_cid_opt")?),
    };
    let active_patch_cid_opt = match req_field(obj, "active_patch_cid_opt")? {
        Value::Null => None,
        v => Some(parse_hash32_hex(v, "active_patch_cid_opt")?),
    };
    Ok(StubLeaf {
        tx_kind: parse_u8_int(req_field(obj, "tx_kind")?, "tx_kind")?,
        status: parse_u8_int(req_field(obj, "status")?, "status")?,
        foundation: req_str(obj, "foundation")?.to_string(),
        stub_cid_opt,
        exported_decls_hash: parse_hash32_hex(
            req_field(obj, "exported_decls_hash")?,
            "exported_decls_hash",
        )?,
        used_dep_cids_sorted: parse_h32_arr("used_dep_cids_sorted")?,
        taint_reasons_sorted: parse_h32_arr("taint_reasons_sorted")?,
        active_patch_cid_opt,
        orig_revoked: req_bool(obj, "orig_revoked")?,
        sender: parse_hash32_hex(req_field(obj, "sender")?, "sender")?,
        cu_declared: parse_u16_int(req_field(obj, "cu_declared")?, "cu_declared")?,
        signers_sorted: parse_h32_arr("signers_sorted")?,
    })
}

pub fn direct_close_ref_to_json(d: &DirectCloseRef) -> Value {
    json!({
        "included_block": u64_str(d.included_block),
        "exec_idx": d.exec_idx,
        "tx_cid": hex32(&d.tx_cid),
        "goal_match": d.goal_match,
    })
}

pub fn goal_leaf_to_json(g: &GoalLeaf) -> Value {
    json!({
        "parent_id_opt": g.parent_id_opt,
        "foundation": g.foundation,
        "statement_cid": hex32(&g.statement_cid),
        "deps_lock": deps_lock_to_json(&g.deps_lock),
        "status": g.status,
        "reopen_epoch": g.reopen_epoch,
        "escrow_lemma": u64_str(g.escrow_lemma),
        "winning_route_opt": g.winning_route_opt.as_ref().map(hex32),
        "closed_by_tx_opt": g.closed_by_tx_opt.as_ref().map(hex32),
        "blocking_case_ids_sorted": g.blocking_case_ids_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "deferred_direct_closes_sorted": g.deferred_direct_closes_sorted.iter().map(direct_close_ref_to_json).collect::<Vec<_>>(),
    })
}

pub fn route_leaf_to_json(route_id: &Hash32, r: &RouteLeaf) -> Value {
    json!({
        "route_id": hex32(route_id),
        "parent_id": r.parent_id,
        "bridge_tx_cid": hex32(&r.bridge_tx_cid),
        "bridge_author": hex32(&r.bridge_author),
        "bridge_weight_bps": r.bridge_weight_bps,
        "subgoals": r.subgoals.iter().map(|(gid, w)| json!({
            "goal_id": gid,
            "weight_bps": w,
        })).collect::<Vec<_>>(),
        "status": r.status,
        "first_ready_block_opt": r.first_ready_block_opt.map(u64_str),
    })
}

pub fn commit_leaf_to_json(commit_tx_cid: &Hash32, c: &CommitLeaf) -> Value {
    json!({
        "commit_tx_cid": hex32(commit_tx_cid),
        "goal_id": c.goal_id,
        "reopen_epoch": c.reopen_epoch,
        "sender": hex32(&c.sender),
        "commit_hash": hex32(&c.commit_hash),
        "deposit_lemma": u64_str(c.deposit_lemma),
        "committed_block": u64_str(c.committed_block),
        "block_ledger_index": c.block_ledger_index,
        "expires_block": u64_str(c.expires_block),
        "revealed_by_opt": c.revealed_by_opt.as_ref().map(direct_close_ref_to_json),
    })
}

pub fn case_leaf_to_json(case_id: &Hash32, c: &CaseLeaf) -> Value {
    json!({
        "case_id": hex32(case_id),
        "target_tx_cid": hex32(&c.target_tx_cid),
        "case_nonce": c.case_nonce,
        "filed_block": u64_str(c.filed_block),
        "panel_height": u64_str(c.panel_height),
        "panel_epoch": c.panel_epoch,
        "review_foundation": c.review_foundation,
        "challenger": hex32(&c.challenger),
        "payout_wallet": hex32(&c.payout_wallet),
        "at_risk_nodes_sorted": c.at_risk_nodes_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "excluded_nodes_sorted": c.excluded_nodes_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "excluded_wallets_sorted": c.excluded_wallets_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "bond_lemma": u64_str(c.bond_lemma),
        "status": c.status,
    })
}

pub fn payout_plan_leaf_to_json(plan_id: &Hash32, p: &PayoutPlanLeaf) -> Value {
    json!({
        "plan_id": hex32(plan_id),
        "goal_id": p.goal_id,
        "reopen_epoch": p.reopen_epoch,
        "close_event_id": hex32(&p.close_event_id),
        "closed_block": u64_str(p.closed_block),
        "delay_blocks": u64_str(p.delay_blocks),
        "unlock_block_opt": p.unlock_block_opt.map(u64_str),
        "combined_escrow_lemma": u64_str(p.combined_escrow_lemma),
        "core_tx_cids_sorted": p.core_tx_cids_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "roll_up_subgoals_sorted": p.roll_up_subgoals_sorted,
        "payout_tier": p.payout_tier,
    })
}

pub fn gas_singleton_to_json(g: &GasSingletonLeaf) -> Value {
    json!({
        "base_rate": u64_str(g.base_rate),
        "ema_base_rate": u64_str(g.ema_base_rate),
        "epoch_rate_sum": u64_str(g.epoch_rate_sum),
        "epoch_rate_blocks": g.epoch_rate_blocks,
        "transfer_mult_bps": g.transfer_mult_bps,
        "total_supply": u64_str(g.total_supply),
        "total_minted": u64_str(g.total_minted),
        "total_burned": u64_str(g.total_burned),
        "audit_cursor": g.audit_cursor,
        "active_archives_sorted": g.active_archives_sorted.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn smt_proof_to_json(p: &SmtProof) -> Value {
    json!({
        "leaf_opt": p.leaf_opt.map(|(kh, vh)| json!({
            "key_hash": hex32(&kh),
            "value_hash": hex32(&vh),
        })),
        "siblings_top_down": p.siblings_top_down.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn parse_smt_proof(val: &Value) -> Result<SmtProof, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("SmtProof must be a JSON object"))?;
    deny_unknown_keys(obj, &["leaf_opt", "siblings_top_down"])?;
    let leaf_opt = match req_field(obj, "leaf_opt")? {
        Value::Null => None,
        v => {
            let lo = v
                .as_object()
                .ok_or_else(|| RpcError::invalid_params("leaf_opt must be object|null"))?;
            deny_unknown_keys(lo, &["key_hash", "value_hash"])?;
            Some((
                parse_hash32_hex(req_field(lo, "key_hash")?, "key_hash")?,
                parse_hash32_hex(req_field(lo, "value_hash")?, "value_hash")?,
            ))
        }
    };
    let sibs_arr = req_field(obj, "siblings_top_down")?
        .as_array()
        .ok_or_else(|| RpcError::invalid_params("siblings_top_down must be an array"))?;
    let mut siblings_top_down = Vec::with_capacity(sibs_arr.len());
    for s in sibs_arr {
        siblings_top_down.push(parse_hash32_hex(s, "siblings_top_down")?);
    }
    Ok(SmtProof {
        leaf_opt,
        siblings_top_down,
    })
}

/// Format 4-tree state leaf deltas (`SPEC-05 §3.4 detail = "results" | "full"`).
pub fn state_deltas_to_json(deltas: &[crate::storage::StateLeafMutation]) -> Value {
    let mut tree0 = Vec::new();
    let mut tree1 = Vec::new();
    let mut tree2 = Vec::new();
    let mut tree3_gas_singleton_opt: Option<Value> = None;
    let mut tree3_other = Vec::new();

    for (tree, k, v_opt) in deltas {
        let entry = json!({
            "leaf_key_hex": hex::encode(k),
            "leaf_value_cbor_hex": v_opt.as_ref().map(hex::encode),
        });
        match tree {
            StateTreeId::Roster => tree0.push(entry),
            StateTreeId::Stubs => tree1.push(entry),
            StateTreeId::Goals => tree2.push(entry),
            StateTreeId::Gas => {
                if k.as_slice() == [lemmarium_protocol::state_leaves::PREFIX_GAS_SINGLETON]
                    && let Some(raw) = v_opt
                    && let Ok(g) =
                        lemmarium_protocol::cbor::CanonicalCbor::decode_canonical(raw)
                {
                    tree3_gas_singleton_opt = Some(gas_singleton_to_json(&g));
                }
                tree3_other.push(entry);
            }
        }
    }

    json!({
        "tree0_roster_changes": tree0,
        "tree1_stub_and_name_changes": tree1,
        "tree2_goal_changes": tree2,
        "tree3_gas_singleton_opt": tree3_gas_singleton_opt,
        "tree3_account_changes": tree3_other,
    })
}

pub fn bundle_manifest_to_json(m: &BundleManifest) -> Value {
    let sha = hex32(&m.manifest_sha256());
    match m {
        BundleManifest::State(s) => state_snapshot_manifest_to_json(s, &sha),
        BundleManifest::Goals(g) => goal_bundle_manifest_to_json(g, &sha),
        BundleManifest::Stubs(s) => stub_bundle_manifest_to_json(s, &sha),
    }
}

pub fn state_snapshot_manifest_to_json(s: &StateSnapshotManifest, manifest_sha256: &str) -> Value {
    json!({
        "kind": "state",
        "manifest_sha256": manifest_sha256,
        "version": s.version,
        "network": network_to_str(s.network),
        "genesis_hash": hex32(&s.genesis_hash),
        "height": u64_str(s.height),
        "block_header_hash": hex32(&s.block_header_hash),
        "state_roots": s.state_roots.iter().map(hex32).collect::<Vec<_>>(),
        "chunk_size_bytes": s.chunk_size_bytes,
        "total_payload_bytes": u64_str(s.total_payload_bytes),
        "chunk_hashes": s.chunk_hashes.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn goal_bundle_manifest_to_json(g: &GoalBundleManifest, manifest_sha256: &str) -> Value {
    json!({
        "kind": "goals",
        "manifest_sha256": manifest_sha256,
        "version": g.version,
        "network": network_to_str(g.network),
        "genesis_hash": hex32(&g.genesis_hash),
        "height": u64_str(g.height),
        "block_header_hash": hex32(&g.block_header_hash),
        "goals_state_merkle_root": hex32(&g.goals_state_merkle_root),
        "goal_count": u64_str(g.goal_count),
        "open_goal_count": u64_str(g.open_goal_count),
        "chunk_size_bytes": g.chunk_size_bytes,
        "total_payload_bytes": u64_str(g.total_payload_bytes),
        "chunk_hashes": g.chunk_hashes.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn stub_bundle_manifest_to_json(s: &StubBundleManifest, manifest_sha256: &str) -> Value {
    json!({
        "kind": "stubs",
        "manifest_sha256": manifest_sha256,
        "version": s.version,
        "network": network_to_str(s.network),
        "genesis_hash": hex32(&s.genesis_hash),
        "height": u64_str(s.height),
        "block_header_hash": hex32(&s.block_header_hash),
        "stubs_merkle_root": hex32(&s.stubs_merkle_root),
        "active_stub_count": u64_str(s.active_stub_count),
        "chunk_size_bytes": s.chunk_size_bytes,
        "total_payload_bytes": u64_str(s.total_payload_bytes),
        "chunk_hashes": s.chunk_hashes.iter().map(hex32).collect::<Vec<_>>(),
    })
}

struct ManifestCommon {
    version: u8,
    network: Network,
    genesis_hash: Hash32,
    height: u64,
    block_header_hash: Hash32,
    chunk_size_bytes: u32,
    total_payload_bytes: u64,
    chunk_hashes: Vec<Hash32>,
}

fn parse_manifest_common(obj: &Map<String, Value>) -> Result<ManifestCommon, String> {
    let map_err = |e: RpcError| e.message;
    let hashes_arr = req_field(obj, "chunk_hashes")
        .map_err(map_err)?
        .as_array()
        .ok_or_else(|| "field 'chunk_hashes' must be an array".to_string())?;
    let mut chunk_hashes = Vec::with_capacity(hashes_arr.len());
    for h in hashes_arr {
        let s = h
            .as_str()
            .ok_or_else(|| "field 'chunk_hashes' entries must be lowercase hex strings".to_string())?;
        chunk_hashes.push(parse_hash32_str(s, "chunk_hashes")?);
    }
    Ok(ManifestCommon {
        version: parse_u8_int(req_field(obj, "version").map_err(map_err)?, "version")
            .map_err(map_err)?,
        network: parse_network(req_field(obj, "network").map_err(map_err)?, "network")
            .map_err(map_err)?,
        genesis_hash: parse_hash32_str(
            req_str(obj, "genesis_hash").map_err(map_err)?,
            "genesis_hash",
        )?,
        height: parse_u64_dec_str(req_field(obj, "height").map_err(map_err)?, "height")
            .map_err(map_err)?,
        block_header_hash: parse_hash32_str(
            req_str(obj, "block_header_hash").map_err(map_err)?,
            "block_header_hash",
        )?,
        chunk_size_bytes: parse_u32_int(
            req_field(obj, "chunk_size_bytes").map_err(map_err)?,
            "chunk_size_bytes",
        )
        .map_err(map_err)?,
        total_payload_bytes: parse_u64_dec_str(
            req_field(obj, "total_payload_bytes").map_err(map_err)?,
            "total_payload_bytes",
        )
        .map_err(map_err)?,
        chunk_hashes,
    })
}

/// Parse a `StateSnapshotManifest` from the JSON format produced by `state_snapshot_manifest_to_json`.
pub fn parse_state_snapshot_manifest(v: &Value) -> Result<StateSnapshotManifest, String> {
    let obj = v
        .as_object()
        .ok_or_else(|| "StateSnapshotManifest must be a JSON object".to_string())?;
    let c = parse_manifest_common(obj)?;
    let roots_arr = req_field(obj, "state_roots")
        .map_err(|e| e.message)?
        .as_array()
        .ok_or_else(|| "field 'state_roots' must be an array".to_string())?;
    if roots_arr.len() != 4 {
        return Err(format!(
            "field 'state_roots' must have exactly 4 entries, got {}",
            roots_arr.len()
        ));
    }
    let mut state_roots = [[0u8; 32]; 4];
    for (i, rv) in roots_arr.iter().enumerate() {
        let s = rv
            .as_str()
            .ok_or_else(|| format!("field 'state_roots[{i}]' must be a lowercase hex string"))?;
        state_roots[i] = parse_hash32_str(s, "state_roots")?;
    }
    Ok(StateSnapshotManifest {
        version: c.version,
        network: c.network,
        genesis_hash: c.genesis_hash,
        height: c.height,
        block_header_hash: c.block_header_hash,
        state_roots,
        chunk_size_bytes: c.chunk_size_bytes,
        total_payload_bytes: c.total_payload_bytes,
        chunk_hashes: c.chunk_hashes,
    })
}

/// Parse a `GoalBundleManifest` from the JSON format produced by `goal_bundle_manifest_to_json`.
pub fn parse_goal_bundle_manifest(v: &Value) -> Result<GoalBundleManifest, String> {
    let obj = v
        .as_object()
        .ok_or_else(|| "GoalBundleManifest must be a JSON object".to_string())?;
    let c = parse_manifest_common(obj)?;
    let map_err = |e: RpcError| e.message;
    Ok(GoalBundleManifest {
        version: c.version,
        network: c.network,
        genesis_hash: c.genesis_hash,
        height: c.height,
        block_header_hash: c.block_header_hash,
        goals_state_merkle_root: parse_hash32_str(
            req_str(obj, "goals_state_merkle_root").map_err(map_err)?,
            "goals_state_merkle_root",
        )?,
        goal_count: parse_u64_dec_str(
            req_field(obj, "goal_count").map_err(map_err)?,
            "goal_count",
        )
        .map_err(map_err)?,
        open_goal_count: parse_u64_dec_str(
            req_field(obj, "open_goal_count").map_err(map_err)?,
            "open_goal_count",
        )
        .map_err(map_err)?,
        chunk_size_bytes: c.chunk_size_bytes,
        total_payload_bytes: c.total_payload_bytes,
        chunk_hashes: c.chunk_hashes,
    })
}

/// Parse a `StubBundleManifest` from the JSON format produced by `stub_bundle_manifest_to_json`.
pub fn parse_stub_bundle_manifest(v: &Value) -> Result<StubBundleManifest, String> {
    let obj = v
        .as_object()
        .ok_or_else(|| "StubBundleManifest must be a JSON object".to_string())?;
    let c = parse_manifest_common(obj)?;
    let map_err = |e: RpcError| e.message;
    Ok(StubBundleManifest {
        version: c.version,
        network: c.network,
        genesis_hash: c.genesis_hash,
        height: c.height,
        block_header_hash: c.block_header_hash,
        stubs_merkle_root: parse_hash32_str(
            req_str(obj, "stubs_merkle_root").map_err(map_err)?,
            "stubs_merkle_root",
        )?,
        active_stub_count: parse_u64_dec_str(
            req_field(obj, "active_stub_count").map_err(map_err)?,
            "active_stub_count",
        )
        .map_err(map_err)?,
        chunk_size_bytes: c.chunk_size_bytes,
        total_payload_bytes: c.total_payload_bytes,
        chunk_hashes: c.chunk_hashes,
    })
}
